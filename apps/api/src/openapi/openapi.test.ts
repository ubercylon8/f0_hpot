/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { readFileSync } from "node:fs";
import { Writable } from "node:stream";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { RouteInfo } from "../route-access.js";
import { buildServer } from "../server.js";
import { bearer, makeKey } from "../test-helpers.js";
import { API_ROUTES, findApiRoute, type ApiRoute } from "./registry.js";
import { incidentReportSchema, knownNetworkPatchSchema, tokenBulkSchema } from "@f0/deception-shared";
import { apiVersion, buildOpenApi, hasRefinement, OPENAPI_DOC_PATH, operationId, serializeOpenApi, type JsonSchema, type OpenApiDocument } from "./build.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);

let app: FastifyInstance;
let routes: RouteInfo[];
let readKey: string;

beforeAll(async () => {
  for (const v of ENV) saved[v] = process.env[v];
  process.env.F0_ADMIN_TOKEN = ADMIN;
  delete process.env.F0_OPEN_MODE;
  const silent = new Writable({ write: (_chunk, _encoding, done) => done() });
  const built = buildServer({ dbPath: ":memory:", logStream: silent });
  app = built.app;
  routes = built.routes;
  await app.ready();
  readKey = makeKey(built.db, "viewer").key;
});

afterAll(async () => {
  await app.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const name = (method: string, path: string) => `${method} ${path}`;
const served = () => routes.filter((r) => r.method !== "HEAD");
const documented = (): OpenApiDocument => buildOpenApi(API_ROUTES, routes, apiVersion());

/** Every operation of the document with the route it documents. */
function operations(doc: OpenApiDocument): { route: string; op: Record<string, unknown> }[] {
  const out: { route: string; op: Record<string, unknown> }[] = [];
  for (const [path, item] of Object.entries(doc.paths)) {
    for (const [method, op] of Object.entries(item)) {
      out.push({ route: name(method.toUpperCase(), path.replace(/\{([^}]+)\}/g, ":$1")), op: op as unknown as Record<string, unknown> });
    }
  }
  return out;
}

describe("the route registry", () => {
  it("names every route the server serves, and no other", () => {
    const registered = API_ROUTES.map((r) => name(r.method, r.path));
    const servedNames = new Set(served().map((r) => name(r.method, r.url)));
    const missing = [...servedNames].filter((r) => !registered.includes(r)).sort();
    const extra = registered.filter((r) => !servedNames.has(r)).sort();
    expect(
      { missing, extra },
      "apps/api/src/openapi/registry.ts must list every route: add the missing ones, drop the extra ones",
    ).toEqual({ missing: [], extra: [] });
    expect(new Set(registered).size, "a route is listed twice").toBe(registered.length);
  });

  it("finds a route by its method and Fastify path", () => {
    expect(findApiRoute("GET", "/api/v1/tokens/:id")?.path).toBe("/api/v1/tokens/:id");
    expect(findApiRoute("DELETE", "/api/v1/tokens/:id")?.method).toBe("DELETE");
    expect(findApiRoute("PUT", "/api/v1/tokens/:id")).toBeUndefined();
    expect(findApiRoute("GET", "/api/v1/tokens/abc")).toBeUndefined();
  });

  it("tells a schema with a refinement from one without", () => {
    expect(hasRefinement(knownNetworkPatchSchema)).toBe(true);
    expect(hasRefinement(tokenBulkSchema)).toBe(false);
  });

  it("states a constraint the converter drops (a refinement) in the operation's description", () => {
    const silent = API_ROUTES.filter(
      (r: ApiRoute) => [r.params, r.query, r.body].some((s) => s !== undefined && hasRefinement(s)) && !r.description,
    ).map((r) => name(r.method, r.path));
    expect(silent).toEqual([]);
  });
});

describe("the OpenAPI document", () => {
  it("converts every operation's schemas", () => {
    for (const route of API_ROUTES) {
      expect(() => buildOpenApi([route], routes, apiVersion()), name(route.method, route.path)).not.toThrow();
    }
  });

  it("is the committed docs/openapi.json", () => {
    const fresh = serializeOpenApi(documented());
    const committed = readFileSync(OPENAPI_DOC_PATH, "utf8");
    expect(fresh === committed, "docs/openapi.json is stale: run pnpm --filter @f0/deception-api openapi:write").toBe(true);
  });

  it("is built the same way twice", () => {
    expect(serializeOpenApi(documented())).toBe(serializeOpenApi(documented()));
  });

  it("is OpenAPI 3.1 with the API's version, its two credentials and one error shape", () => {
    const doc = documented();
    expect(doc.openapi).toBe("3.1.0");
    expect(doc.info).toEqual({ title: "f0_hpot API", version: apiVersion() });
    expect(apiVersion()).toMatch(/^\d+\.\d+\.\d+/);
    expect(doc.components.securitySchemes).toEqual({
      session: { type: "apiKey", in: "cookie", name: "f0_session" },
      bearer: { type: "http", scheme: "bearer" },
    });
    expect(Object.keys(doc.components.schemas)).toContain("apiErrorSchema");
    expect(Object.keys(doc.paths)).toEqual(Object.keys(doc.paths).sort());
    for (const { route, op } of operations(doc)) {
      const responses = op["responses"] as Record<string, unknown>;
      expect(responses["default"], route).toEqual({
        description: "An error",
        content: { "application/json": { schema: { $ref: "#/components/schemas/apiErrorSchema" } } },
      });
    }
    expect(doc.paths["/api/v1/tokens/{id}"]?.["get"]).toBeDefined();
  });

  it("gives each operation its own operationId, from its method and path", () => {
    const ops = operations(documented());
    const ids = ops.map(({ op }) => op["operationId"]);
    expect(new Set(ids).size).toBe(ops.length);
    for (const id of ids) expect(id).toMatch(/^[a-z]+[A-Z][A-Za-z0-9]*$/);
    expect(operationId({ method: "GET", path: "/api/v1/tokens/:id/files/:idx" })).toBe("getTokensByIdFilesByIdx");
    expect(operationId({ method: "POST", path: "/api/v1/incident-groups/bulk-ack" })).toBe("postIncidentGroupsBulkAck");
    expect(operationId({ method: "GET", path: "/api/v1/openapi.json" })).toBe("getOpenapiJson");
    // Two paths that differ only in what the id drops collide, and the build refuses.
    const twin: ApiRoute = { method: "POST", path: "/api/v1/auth/login/", tag: "auth", summary: "x", answers: { 204: null } };
    const access: RouteInfo[] = [...routes, { method: "POST", url: twin.path, scopes: ["open"] }];
    expect(() => buildOpenApi([...API_ROUTES, twin], access, apiVersion())).toThrow(/operationId postAuthLogin/);
  });

  it("documents the credential an open route checks itself, and none where it checks none", () => {
    const doc = documented();
    expect(doc.paths["/api/v1/auth/step-up"]?.["post"]?.security).toEqual([{ session: [] }]);
    expect(doc.paths["/api/v1/agent/heartbeat"]?.["post"]?.security).toEqual([{ bearer: [] }]);
    for (const path of ["/api/v1/auth/login", "/api/v1/auth/logout", "/api/v1/agent/enroll"]) {
      expect(doc.paths[path]?.["post"]?.security, path).toEqual([]);
    }
    expect(doc.paths["/api/v1/tokens"]?.["get"]?.security).toEqual([{ session: [] }, { bearer: [] }]);
    expect(doc.paths["/api/v1/internal/gateway-status"]?.["post"]?.security).toEqual([{ bearer: [] }]);
  });

  it("carries each route's access as the server declares it", () => {
    const doc = documented();
    const ops = operations(doc);
    expect(ops.length).toBe(served().length);
    for (const { route, op } of ops) {
      const info = served().find((r) => name(r.method, r.url) === route);
      expect(info, route).toBeDefined();
      if (!info) continue;
      expect(op["x-f0-permission"], route).toBe(info.permission ?? null);
      expect(op["x-f0-scopes"], route).toEqual(info.scopes);
      expect(op["x-f0-step-up"], route).toBe(info.stepUp);
      expect(op["x-f0-audit"], route).toBe(info.audit);
    }
  });

  it("documents answers open, and request bodies as zod reads them", () => {
    const doc = documented();
    const answer = (path: string, method: string, status: string) =>
      (doc.paths[path]?.[method]?.responses[status] as { content: { "application/json": { schema: JsonSchema } } } | undefined)
        ?.content["application/json"].schema;
    // A plain z.object answer names its fields and leaves others allowed.
    const network = doc.components.schemas["knownNetworkSchema"];
    expect(network?.["properties"]).toBeDefined();
    expect(network).not.toHaveProperty("additionalProperties");
    expect(answer("/api/v1/stats", "get", "200")).not.toHaveProperty("additionalProperties");
    // A strict request body stays closed.
    const keyBody = doc.paths["/api/v1/auth/keys"]?.["post"]?.requestBody?.content["application/json"].schema;
    expect(keyBody?.["additionalProperties"]).toBe(false);
  });

  it("documents both answers of the routes that answer in two shapes", () => {
    const doc = documented();
    const anyOf = (path: string) =>
      (doc.paths[path]?.["get"]?.responses["200"] as { content: { "application/json": { schema: JsonSchema } } }).content[
        "application/json"
      ].schema["anyOf"];
    expect(anyOf("/api/v1/tokens")).toHaveLength(2);
    expect(anyOf("/api/v1/agents")).toHaveLength(2);
  });

  it("documents as the incident body the schema the ingest handler parses", () => {
    expect(findApiRoute("POST", "/api/v1/incidents")?.body).toBe(incidentReportSchema);
    const handler = readFileSync(new URL("../routes/tokens.ts", import.meta.url), "utf8");
    expect(handler).toContain("const parsed = incidentReportSchema.safeParse(request.body);");
  });

  it("is served to a reader, and to no one without a key", async () => {
    const res = await app.inject({ method: "GET", url: "/api/v1/openapi.json", headers: bearer(readKey) });
    expect(res.statusCode).toBe(200);
    expect(res.headers["content-type"]).toMatch(/^application\/json/);
    expect(res.json()).toEqual(JSON.parse(serializeOpenApi(documented())));

    const anonymous = await app.inject({ method: "GET", url: "/api/v1/openapi.json" });
    expect(anonymous.statusCode).toBe(401);
  });

  it("holds no public IPv4 literal (the rule of scripts/ci/check-identifiers.sh)", () => {
    const text = serializeOpenApi(documented());
    const allowed = [
      /^(127|10)\./,
      /^0\.0\.0\.0$/,
      /^255\./,
      /^192\.168\./,
      /^172\.(1[6-9]|2[0-9]|3[01])\./,
      /^169\.254\./,
      /^(192\.0\.2|198\.51\.100|203\.0\.113)\./,
    ];
    const quads = [...text.matchAll(/\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g)].map((m) => m[0]);
    expect(quads.filter((q) => !allowed.some((a) => a.test(q)))).toEqual([]);
  });
});
