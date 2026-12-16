/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import * as shared from "@f0/deception-shared";
import { apiErrorSchema } from "@f0/deception-shared";
import type { RouteInfo } from "../route-access.js";
import { ANSWER_STATUSES, type ApiRoute } from "./registry.js";

/**
 * The OpenAPI 3.1 document of the API, built from the route registry
 * (registry.ts) and the access each route declares (route-access.ts,
 * collectRoutes). The same inputs always give the same bytes: paths and
 * components are sorted, each operation's keys come in one fixed order, and
 * zod's converter is deterministic.
 *
 * Request schemas (path, query, body) are converted as zod reads them
 * (`io: "input"`: a default is optional, a transform is skipped), answers
 * as the API writes them (`io: "output"`). A refinement is invisible to the
 * converter; the registry states it in the operation's description.
 *
 * A schema the shared package exports and more than one operation uses is
 * a component named by its export name. When one is used both ways and the
 * two forms differ (a default, a transform), the request form keeps the
 * name and the answer form is `<name>Output`. Answers are documented open
 * (openObject). Path and query schemas are spread into
 * `parameters`, never referenced whole.
 */

/** Where the committed document lives (the freshness test and write.ts). */
export const OPENAPI_DOC_PATH = fileURLToPath(new URL("../../../../docs/openapi.json", import.meta.url));

/** The API's version, from apps/api/package.json (two levels above both src/openapi and dist/openapi). */
export function apiVersion(): string {
  const pkg: unknown = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8"));
  return z.object({ version: z.string().min(1) }).parse(pkg).version;
}

export type JsonSchema = Record<string, unknown>;

export interface OpenApiOperation {
  operationId: string;
  tags: string[];
  summary: string;
  description?: string;
  security: Record<string, string[]>[];
  parameters?: JsonSchema[];
  requestBody?: { required: boolean; content: { "application/json": { schema: JsonSchema } } };
  responses: Record<string, JsonSchema>;
  "x-f0-permission": string | null;
  "x-f0-scopes": string[];
  "x-f0-step-up"?: true;
  "x-f0-audit"?: string;
}

export interface OpenApiDocument {
  openapi: "3.1.0";
  info: { title: string; version: string };
  tags: { name: string }[];
  paths: Record<string, Record<string, OpenApiOperation>>;
  components: {
    securitySchemes: Record<string, JsonSchema>;
    schemas: Record<string, JsonSchema>;
  };
}

type Io = "input" | "output";
type SlotKind = "params" | "query" | "body" | "answer";

interface Slot {
  kind: SlotKind;
  io: Io;
  schema: z.ZodType;
}

const METHOD_ORDER = ["GET", "PUT", "POST", "PATCH", "DELETE"] as const;

const STATUS_TEXT: Record<(typeof ANSWER_STATUSES)[number], string> = {
  200: "OK",
  201: "Created",
  202: "Accepted",
  204: "No Content",
  302: "Found",
};

const isZod = (v: unknown): v is z.ZodType => typeof v === "object" && v !== null && "_zod" in v;

/**
 * Export names that are another name for a schema exported under its own
 * name too (token-meta.ts: `reviewAtSchema = utcDatetimeSchema`): a
 * component takes the schema's own name.
 */
const ALIASES: ReadonlySet<string> = new Set(["reviewAtSchema"]);

/** Every zod schema the shared package exports, by its export name (the first name, sorted, when one has two not in ALIASES). */
function sharedNames(): Map<z.ZodType, string> {
  const names = new Map<z.ZodType, string>();
  const exports = shared as Record<string, unknown>;
  for (const key of Object.keys(exports).sort()) {
    const value = exports[key];
    if (isZod(value) && !names.has(value) && !ALIASES.has(key)) names.set(value, key);
  }
  return names;
}

/** The schemas of one route, each with the direction it is converted in. */
function slotsOf(route: ApiRoute): Slot[] {
  const slots: Slot[] = [];
  if (route.params) slots.push({ kind: "params", io: "input", schema: route.params });
  if (route.query) slots.push({ kind: "query", io: "input", schema: route.query });
  if (route.body) slots.push({ kind: "body", io: "input", schema: route.body });
  for (const status of ANSWER_STATUSES) {
    const answer = route.answers[status];
    if (answer) slots.push({ kind: "answer", io: "output", schema: answer });
  }
  slots.push({ kind: "answer", io: "output", schema: apiErrorSchema });
  return slots;
}

/**
 * Answers are open: a field a later release adds must not contradict the
 * document. zod's output mode closes every plain `z.object`
 * (`additionalProperties: false`); that is dropped. A strict object
 * (`.strict()`, a never catchall) stays closed, and a request schema is
 * converted as zod reads it.
 */
function openObject(ctx: { zodSchema: z.core.$ZodTypes; jsonSchema: object }): void {
  const def = ctx.zodSchema._zod.def;
  const json = ctx.jsonSchema as JsonSchema;
  if (def.type === "object" && def.catchall === undefined && json["additionalProperties"] === false) {
    delete json["additionalProperties"];
  }
}

/** zod's JSON Schema of `schema`, without the `$schema` keyword; an answer's (output) objects open (openObject). */
function toJson(schema: z.ZodType, io: Io, metadata?: z.core.$ZodRegistry<{ id?: string }>): JsonSchema {
  const json = z.toJSONSchema(schema, {
    io,
    ...(io === "output" ? { override: openObject } : {}),
    ...(metadata ? { metadata } : {}),
  }) as JsonSchema;
  delete json["$schema"];
  return json;
}

/** Whether `schema` converts to the same JSON Schema both ways (an output conversion that throws differs). */
function sameBothWays(schema: z.ZodType): boolean {
  try {
    return JSON.stringify(toJson(schema, "input")) === JSON.stringify(toJson(schema, "output"));
  } catch {
    return false;
  }
}

/** `#/$defs/<id>` references made `#/components/schemas/<id>`; every id must be a component. */
function rewriteRefs(value: unknown, components: ReadonlySet<string>): unknown {
  if (Array.isArray(value)) return value.map((v) => rewriteRefs(v, components));
  if (typeof value !== "object" || value === null) return value;
  const out: Record<string, unknown> = {};
  for (const [key, v] of Object.entries(value)) {
    if (key === "$ref" && typeof v === "string" && v.startsWith("#/$defs/")) {
      const id = v.slice("#/$defs/".length);
      if (!components.has(id)) throw new Error(`a reference to ${id}, which is no component`);
      out[key] = `#/components/schemas/${id}`;
    } else {
      out[key] = rewriteRefs(v, components);
    }
  }
  return out;
}

/** A conversion with its `$defs` dropped (each is a component) and its references pointed at the components. */
function placed(json: JsonSchema, components: ReadonlySet<string>): JsonSchema {
  const defs = json["$defs"];
  if (typeof defs === "object" && defs !== null) {
    for (const id of Object.keys(defs)) {
      if (!components.has(id)) throw new Error(`zod made a definition ${id} that is no component`);
    }
  }
  // Zod can reference a registered root from its own definitions. Inline that
  // root so components do not reference themselves and parameters can be spread.
  const ref = json["$ref"];
  if (typeof ref === "string" && ref.startsWith("#/$defs/") && defs && typeof defs === "object") {
    const id = ref.slice("#/$defs/".length);
    if (Object.hasOwn(defs, id)) return rewriteRefs((defs as JsonSchema)[id], components) as JsonSchema;
  }
  const { $defs: _defs, ...rest } = json;
  return rewriteRefs(rest, components) as JsonSchema;
}

/** `/a-b/c.d` as `ABCD`: each word of `segment` capitalised. */
const pascal = (segment: string): string =>
  segment
    .split(/[^A-Za-z0-9]+/)
    .filter((w) => w.length > 0)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join("");

/**
 * The operation's id, from its method and path below /api/v1: `GET
 * /api/v1/tokens/:id/files/:idx` is `getTokensByIdFilesByIdx`.
 */
export function operationId(route: Pick<ApiRoute, "method" | "path">): string {
  const words = route.path
    .replace(/^\/api\/v1\//, "")
    .split("/")
    .map((s) => (s.startsWith(":") ? `By${pascal(s.slice(1))}` : pascal(s)));
  return `${route.method.toLowerCase()}${words.join("")}`;
}

/** Fastify's `/a/:id` as OpenAPI's `/a/{id}`. */
const openApiPath = (path: string): string => path.replace(/:([A-Za-z0-9_]+)/g, "{$1}");

const pathParams = (path: string): string[] => [...path.matchAll(/:([A-Za-z0-9_]+)/g)].map((m) => m[1] ?? "");

function security(route: ApiRoute, info: RouteInfo): Record<string, string[]>[] {
  if (info.scopes.includes("open")) return route.credential === undefined ? [] : [{ [route.credential]: [] }];
  if (route.credential !== undefined) throw new Error(`${route.method} ${route.path}: a credential is named only for a scope open route`);
  if (info.permission !== undefined) return [{ session: [] }, { bearer: [] }];
  return [{ bearer: [] }];
}

/**
 * Whether `schema` holds a refinement (`.refine`, `.superRefine`) anywhere:
 * a constraint the JSON Schema cannot show. Transforms are not
 * refinements.
 */
export function hasRefinement(schema: z.ZodType): boolean {
  const seen = new Set<unknown>();
  const visit = (s: z.ZodType): boolean => {
    if (seen.has(s)) return false;
    seen.add(s);
    const def = s._zod.def as unknown as Record<string, unknown> & { checks?: { _zod: { def: { check: string } } }[] };
    if (def.checks?.some((c) => c._zod.def.check === "custom")) return true;
    const children: unknown[] = [];
    for (const [key, value] of Object.entries(def)) {
      if (key === "checks") continue;
      if (key === "shape" && typeof value === "object" && value !== null) children.push(...Object.values(value));
      else if (Array.isArray(value)) children.push(...value);
      else children.push(value);
    }
    return children.some((c) => isZod(c) && visit(c));
  };
  return visit(schema);
}

/**
 * The document for `routes`, each operation carrying the access its
 * RouteInfo declares. Throws when a route has no RouteInfo, when a path's
 * parameters and its params schema disagree, when a path or query schema is
 * not an object, or when a schema cannot be converted.
 */
export function buildOpenApi(routes: readonly ApiRoute[], access: readonly RouteInfo[], version: string): OpenApiDocument {
  const names = sharedNames();
  const opKey = (r: ApiRoute) => `${r.method} ${r.path}`;

  // Pass 1: which named schemas each operation uses, and in which direction.
  const all = new Map<string, z.ZodType>();
  const allRegistry = z.registry<{ id?: string }>();
  for (const [schema, name] of names) {
    allRegistry.add(schema, { id: name });
    all.set(name, schema);
  }
  const usage = new Map<string, { input: Set<string>; output: Set<string> }>();
  const use = (name: string, io: Io, op: string) => {
    let u = usage.get(name);
    if (!u) {
      u = { input: new Set(), output: new Set() };
      usage.set(name, u);
    }
    u[io].add(op);
  };
  for (const route of routes) {
    for (const slot of slotsOf(route)) {
      const json = toJson(slot.schema, slot.io, allRegistry);
      const defs = json["$defs"];
      if (typeof defs === "object" && defs !== null) for (const name of Object.keys(defs)) use(name, slot.io, opKey(route));
      const own = names.get(slot.schema);
      if (own !== undefined && (slot.kind === "body" || slot.kind === "answer")) use(own, slot.io, opKey(route));
    }
  }

  // The component id of each (schema, direction), and which ids are components.
  const ids: Record<Io, Map<z.ZodType, string>> = { input: new Map(), output: new Map() };
  const opsOf = new Map<string, Set<string>>();
  for (const [name, u] of [...usage].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const schema = all.get(name);
    if (!schema) continue;
    const both = u.input.size > 0 && u.output.size > 0;
    for (const io of ["input", "output"] as const) {
      if (u[io].size === 0) continue;
      const id = io === "output" && both && !sameBothWays(schema) ? `${name}Output` : name;
      ids[io].set(schema, id);
      const ops = opsOf.get(id) ?? new Set<string>();
      for (const op of u[io]) ops.add(op);
      opsOf.set(id, ops);
    }
  }
  const registries: Record<Io, z.core.$ZodRegistry<{ id?: string }>> = { input: z.registry(), output: z.registry() };
  const componentIds = new Set<string>();
  const componentSchemas: { id: string; io: Io; schema: z.ZodType }[] = [];
  for (const io of ["input", "output"] as const) {
    for (const [schema, id] of ids[io]) {
      if ((opsOf.get(id)?.size ?? 0) < 2) continue;
      registries[io].add(schema, { id });
      // A schema the same both ways is one component, converted once.
      if (componentIds.has(id)) continue;
      componentIds.add(id);
      componentSchemas.push({ id, io, schema });
    }
  }

  // Pass 2: the components and the operations.
  const schemas: Record<string, JsonSchema> = {};
  for (const { id, io, schema } of componentSchemas.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))) {
    schemas[id] = placed(toJson(schema, io, registries[io]), componentIds);
  }
  const convert = (slot: Slot): JsonSchema => {
    const own = ids[slot.io].get(slot.schema);
    if (own !== undefined && componentIds.has(own) && (slot.kind === "body" || slot.kind === "answer")) {
      return { $ref: `#/components/schemas/${own}` };
    }
    return placed(toJson(slot.schema, slot.io, registries[slot.io]), componentIds);
  };
  const parameters = (slot: Slot, where: "path" | "query", route: ApiRoute): JsonSchema[] => {
    const json = convert(slot);
    const properties = json["properties"];
    if (json["type"] !== "object" || typeof properties !== "object" || properties === null) {
      throw new Error(`${opKey(route)}: its ${slot.kind} schema is not an object`);
    }
    const required = Array.isArray(json["required"]) ? (json["required"] as unknown[]) : [];
    return Object.entries(properties).map(([name, schema]) => ({
      name,
      in: where,
      required: where === "path" || required.includes(name),
      schema,
    }));
  };

  const paths: Record<string, Record<string, OpenApiOperation>> = {};
  const tags = new Set<string>();
  const operationIds = new Set<string>();
  const sorted = [...routes].sort((a, b) =>
    a.path === b.path
      ? METHOD_ORDER.indexOf(a.method) - METHOD_ORDER.indexOf(b.method)
      : openApiPath(a.path) < openApiPath(b.path)
        ? -1
        : 1,
  );
  for (const route of sorted) {
    const info = access.find((r) => r.method === route.method && r.url === route.path);
    if (!info) throw new Error(`${opKey(route)}: no such route is registered with the server`);
    const declared = pathParams(route.path).sort();
    const given = Object.keys(route.params?.shape ?? {}).sort();
    if (JSON.stringify(declared) !== JSON.stringify(given)) {
      throw new Error(`${opKey(route)}: the path names ${declared.join(", ") || "no parameter"}, its params schema ${given.join(", ") || "none"}`);
    }
    const slots = slotsOf(route);
    const params: JsonSchema[] = [];
    let requestBody: OpenApiOperation["requestBody"];
    const responses: Record<string, JsonSchema> = {};
    for (const slot of slots) {
      if (slot.kind === "params") params.push(...parameters(slot, "path", route));
      else if (slot.kind === "query") params.push(...parameters(slot, "query", route));
      else if (slot.kind === "body") {
        requestBody = {
          required: !slot.schema.safeParse(undefined).success,
          content: { "application/json": { schema: convert(slot) } },
        };
      }
    }
    for (const status of ANSWER_STATUSES) {
      const answer = route.answers[status];
      if (answer === undefined) continue;
      responses[String(status)] =
        answer === null
          ? { description: STATUS_TEXT[status], ...(route.fileType ? { content: { [route.fileType]: { schema: { type: "string", format: "binary" } } } } : {}) }
          : { description: STATUS_TEXT[status], content: { "application/json": { schema: convert({ kind: "answer", io: "output", schema: answer }) } } };
    }
    responses["default"] = {
      description: "An error",
      content: { "application/json": { schema: convert({ kind: "answer", io: "output", schema: apiErrorSchema }) } },
    };
    tags.add(route.tag);
    const id = operationId(route);
    if (operationIds.has(id)) throw new Error(`${opKey(route)}: its operationId ${id} is another route's`);
    operationIds.add(id);
    const operation: OpenApiOperation = {
      operationId: id,
      tags: [route.tag],
      summary: route.summary,
      ...(route.description !== undefined ? { description: route.description } : {}),
      security: security(route, info),
      ...(params.length > 0 ? { parameters: params } : {}),
      ...(requestBody !== undefined ? { requestBody } : {}),
      responses,
      "x-f0-permission": info.permission ?? null,
      "x-f0-scopes": [...info.scopes],
      ...(info.stepUp === true ? { "x-f0-step-up": true as const } : {}),
      ...(info.audit !== undefined ? { "x-f0-audit": info.audit } : {}),
    };
    const path = openApiPath(route.path);
    paths[path] = { ...(paths[path] ?? {}), [route.method.toLowerCase()]: operation };
  }

  return {
    openapi: "3.1.0",
    info: { title: "f0_hpot API", version },
    tags: [...tags].sort().map((name) => ({ name })),
    paths,
    components: {
      securitySchemes: {
        session: { type: "apiKey", in: "cookie", name: "f0_session" },
        bearer: { type: "http", scheme: "bearer" },
      },
      schemas,
    },
  };
}

/** The document as committed: two-space indentation and a final newline. */
export function serializeOpenApi(doc: OpenApiDocument): string {
  return `${JSON.stringify(doc, null, 2)}\n`;
}
