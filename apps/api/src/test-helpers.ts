/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { Writable } from "node:stream";
import type Database from "better-sqlite3";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import type { Role } from "@f0/deception-shared";
import { hashApiKey, newApiKey } from "./auth.js";
import type { Db } from "./db/index.js";
import { apiKeys } from "./db/schema.js";
import { newId } from "./ids.js";

/** Test fixtures shared by the API's test files. Not imported by the server. */

/**
 * A log stream that drops every line: for buildServer's `logStream`, so a
 * test's requests do not print (a line names the machine's host).
 */
export function quietLog(): Writable {
  return new Writable({ write: (_chunk, _enc, done) => done() });
}

/**
 * Store a console key with `role` (and `expiresAt`, null = never); the raw
 * key comes from newApiKey() and only its hash is kept.
 */
export function makeKey(
  db: Db,
  role: Role,
  opts: { label?: string; expiresAt?: string | null } = {},
): { id: string; key: string } {
  const id = newId("key");
  const key = newApiKey();
  db.insert(apiKeys)
    .values({
      id,
      keyHash: hashApiKey(key),
      label: opts.label ?? `${role} key`,
      role,
      createdAt: new Date().toISOString(),
      expiresAt: opts.expiresAt ?? null,
    })
    .run();
  return { id, key };
}

export const bearer = (key: string) => ({ authorization: `Bearer ${key}` });

type StatementMethod = "all" | "get" | "run" | "iterate";
const STATEMENT_METHODS: readonly StatementMethod[] = ["all", "get", "run", "iterate"];

/**
 * Counts, while installed, every execution on `db`'s connection: each call
 * of all, get, run or iterate on any of its statements, whenever it was
 * prepared (better-sqlite3's own BEGIN, SAVEPOINT and COMMIT included, so a
 * transaction counts as two more and a savepoint as two more). The wrap is
 * on the statements' shared prototype and counts only statements of this
 * connection. `stop()` removes it and answers the count, each
 * statement's SQL in the order run, and the arguments each was run with.
 */
function countOn(db: Db): { stop(): { count: number; sql: string[]; args: unknown[][] } } {
  const client = (db as unknown as { $client: Database.Database }).$client;
  const proto = Object.getPrototypeOf(client.prepare("SELECT 1")) as Record<StatementMethod, (...args: unknown[]) => unknown>;
  const originals = STATEMENT_METHODS.map((m) => [m, proto[m]] as const);
  const sql: string[] = [];
  const ran: unknown[][] = [];
  for (const [method, original] of originals) {
    proto[method] = function (this: Database.Statement, ...args: unknown[]) {
      if (this.database === client) {
        sql.push(this.source);
        ran.push(args);
      }
      return original.apply(this, args);
    };
  }
  return {
    stop() {
      for (const [method, original] of originals) proto[method] = original;
      return { count: sql.length, sql, args: ran };
    },
  };
}

/**
 * How many SQL statements `run` executes: every call of all, get, run or
 * iterate on a statement prepared meanwhile, so a statement prepared once
 * and run per agent counts each run. A statement prepared before `run`
 * (better-sqlite3's BEGIN and COMMIT among them) is not counted: the reads
 * alone (coverage.test.ts, COVERAGE_READS).
 */
export function statementsOf(db: Db, run: () => void): number {
  const client = (db as unknown as { $client: Database.Database }).$client;
  const prepare = client.prepare;
  let executions = 0;
  client.prepare = ((source: string) => {
    const statement = prepare.call(client, source);
    const counted = statement as unknown as Record<StatementMethod, (...args: unknown[]) => unknown>;
    for (const method of STATEMENT_METHODS) {
      const original = counted[method].bind(statement);
      counted[method] = (...args: unknown[]) => {
        executions++;
        return original(...args);
      };
    }
    return statement;
  }) as typeof client.prepare;
  try {
    run();
  } finally {
    client.prepare = prepare;
  }
  return executions;
}

/**
 * Every statement an async `run` (an inject, a worker tick) executes on
 * `db`, BEGIN, SAVEPOINT and COMMIT included (see countOn), their SQL in
 * order and the arguments each ran with. Nothing else may use `db` meanwhile (perf-guards.test.ts).
 */
export async function statementsOfAsync(db: Db, run: () => Promise<unknown>): Promise<{ count: number; sql: string[]; args: unknown[][] }> {
  const counter = countOn(db);
  try {
    await run();
  } catch (err) {
    counter.stop();
    throw err;
  }
  return counter.stop();
}

/** The agent's `sensorsVersion` as GET /api/v1/agents?view=summary answers it (`headers`: a console caller's). */
export async function sensorsVersionOf(app: FastifyInstance, headers: Record<string, string>, agentId: string): Promise<number> {
  const res = await app.inject({ method: "GET", url: "/api/v1/agents?view=summary", headers });
  if (res.statusCode !== 200) throw new Error(`sensorsVersionOf: agent summary answered ${res.statusCode}: ${res.body}`);
  const row = (res.json() as { id: string; sensorsVersion: number }[]).find((a) => a.id === agentId);
  if (row === undefined) throw new Error(`sensorsVersionOf: no agent ${agentId}`);
  return row.sensorsVersion;
}

/**
 * PUT /api/v1/agents/:id/sensors with `sensors`, from the agent's current
 * `sensorsVersion` (read first): a save as a console that loaded them now.
 */
export async function putSensors(
  app: FastifyInstance,
  headers: Record<string, string>,
  agentId: string,
  sensors: unknown[],
): Promise<LightMyRequestResponse> {
  const sensorsVersion = await sensorsVersionOf(app, headers, agentId);
  return app.inject({ method: "PUT", url: `/api/v1/agents/${agentId}/sensors`, headers, payload: { sensors, sensorsVersion } });
}

/** An agent-reported detection (detail.sensor marks it as one). */
export function agentEvent(
  tokenId: string,
  detail: Record<string, unknown> = {},
  timestamp: string = new Date().toISOString(),
  ip = "203.0.113.9",
): Record<string, unknown> {
  return {
    kind: "agent",
    tokenHint: tokenId,
    timestamp,
    sourceIp: ip,
    detail: { sensor: "ssh", source_ip: ip, ...detail },
  };
}

export interface AgentFixture {
  agentId: string;
  agentKey: string;
  /** bearer + x-agent-id */
  headers: Record<string, string>;
  /** PUT /agents/:id/sensors with one ssh sensor per token assigned so far (a token already assigned is a no-op). */
  assign(tokenId: string): Promise<void>;
  /** A honeypot token minted by saving an ssh sensor with no token_id. */
  sensorToken(): Promise<string>;
  report(body: {
    tokenId: string;
    severity?: string;
    eventId?: string;
    event: unknown;
  }): Promise<LightMyRequestResponse>;
}

/**
 * Enroll an agent through POST /api/v1/agent/enroll. Sets
 * F0_ENROLLMENT_TOKEN to a run-time value when it is unset (callers restore
 * their environment), and sends `opts.admin` headers on the console calls
 * it makes (sensor saves, agent listing). The agent reports `opts.platform`
 * (default `linux/amd64`).
 */
export async function agentFixture(
  app: FastifyInstance,
  opts: { hostname?: string; platform?: string; admin?: Record<string, string> } = {},
): Promise<AgentFixture> {
  if (!process.env.F0_ENROLLMENT_TOKEN) {
    process.env.F0_ENROLLMENT_TOKEN = randomBytes(18).toString("hex");
  }
  const admin = opts.admin ?? {};
  const enrolled = await app.inject({
    method: "POST",
    url: "/api/v1/agent/enroll",
    payload: {
      enrollment_token: process.env.F0_ENROLLMENT_TOKEN,
      hostname: opts.hostname ?? `host-${randomBytes(4).toString("hex")}`,
      platform: opts.platform ?? "linux/amd64",
    },
  });
  if (enrolled.statusCode !== 200 && enrolled.statusCode !== 201) {
    throw new Error(`agentFixture: enroll answered ${enrolled.statusCode}: ${enrolled.body}`);
  }
  const { agent_id: agentId, agent_key: agentKey } = enrolled.json() as {
    agent_id: string;
    agent_key: string;
  };
  const headers = { ...bearer(agentKey), "x-agent-id": agentId };
  const assigned: string[] = [];

  // Each ssh sensor after the first on a port of its own: two on one port
  // are refused (port_clash).
  const saveSensors = async (configs: Record<string, unknown>[]): Promise<void> => {
    const sensors = configs.map((config, i) => ({ kind: "ssh", enabled: true, config: i === 0 ? config : { ...config, port: 30000 + i } }));
    const res = await putSensors(app, admin, agentId, sensors);
    if (res.statusCode !== 200) {
      throw new Error(`agentFixture: sensor save answered ${res.statusCode}: ${res.body}`);
    }
  };
  const assignedConfigs = () => assigned.map((tokenId) => ({ token_id: tokenId }));

  return {
    agentId,
    agentKey,
    headers,
    async assign(tokenId) {
      if (assigned.includes(tokenId)) return;
      assigned.push(tokenId);
      await saveSensors(assignedConfigs());
    },
    async sensorToken() {
      await saveSensors([...assignedConfigs(), {}]);
      const res = await app.inject({ method: "GET", url: "/api/v1/agents", headers: admin });
      if (res.statusCode !== 200) {
        throw new Error(`agentFixture: agent list answered ${res.statusCode}: ${res.body}`);
      }
      const agent = (res.json() as { id: string; sensors: { config: { token_id?: unknown } }[] }[]).find(
        (a) => a.id === agentId,
      );
      const minted = agent?.sensors
        .map((s) => s.config.token_id)
        .find((t): t is string => typeof t === "string" && !assigned.includes(t));
      if (!minted) throw new Error("agentFixture: no token was minted for the new sensor");
      assigned.push(minted);
      return minted;
    },
    report(body) {
      return app.inject({ method: "POST", url: "/api/v1/incidents", headers, payload: body });
    },
  };
}

/**
 * TypeScript source with its comments blanked (each comment character
 * replaced by a space, line breaks kept, so line-based filters still line
 * up), for the guard tests that read sources. A comment marker inside a
 * string or template literal is text, not a comment, so a `/*` in one
 * string and a `*\/` in a later one cannot hide the code between them, and
 * a `/**\/` inside an SQL string stays in it. A lexer, not a parser: it does
 * not know regular expression literals, so a quote or comment marker inside
 * one can mislead it; quoted strings end at a line break, which bounds that
 * to the line. The guards also read the text with every block comment
 * removed, as before, and refuse what either reading shows.
 */
export function stripComments(text: string): string {
  let out = "";
  // The state of each open template literal: the `${` depth of its
  // innermost substitution (0: in the template's text).
  const templates: number[] = [];
  let i = 0;
  const blank = (s: string) => s.replace(/[^\n]/g, " ");
  while (i < text.length) {
    const ch = text[i]!;
    const next = text[i + 1];
    const inTemplateText = templates.length > 0 && templates[templates.length - 1] === 0;
    if (inTemplateText) {
      if (ch === "\\") {
        out += text.slice(i, i + 2);
        i += 2;
      } else if (ch === "`") {
        templates.pop();
        out += ch;
        i += 1;
      } else if (ch === "$" && next === "{") {
        templates[templates.length - 1] = 1;
        out += "${";
        i += 2;
      } else {
        out += ch;
        i += 1;
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      const end = text.indexOf("\n", i);
      const stop = end === -1 ? text.length : end;
      out += blank(text.slice(i, stop));
      i = stop;
    } else if (ch === "/" && next === "*") {
      const end = text.indexOf("*/", i + 2);
      const stop = end === -1 ? text.length : end + 2;
      out += blank(text.slice(i, stop));
      i = stop;
    } else if (ch === '"' || ch === "'") {
      let j = i + 1;
      while (j < text.length && text[j] !== ch && text[j] !== "\n") j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (ch === "`") {
      templates.push(0);
      out += ch;
      i += 1;
    } else {
      if (templates.length > 0) {
        const depth = templates[templates.length - 1]!;
        if (ch === "{") templates[templates.length - 1] = depth + 1;
        else if (ch === "}") templates[templates.length - 1] = depth - 1;
      }
      out += ch;
      i += 1;
    }
  }
  return out;
}

/**
 * The query plan SQLite gives each statement in `ran` (statementsOfAsync's
 * `sql` and `args`), transaction control left out: one line per step, as
 * EXPLAIN QUERY PLAN words it.
 */
export function plansOf(db: Db, ran: { sql: string[]; args: unknown[][] }): { sql: string; plan: string[] }[] {
  const client = (db as unknown as { $client: Database.Database }).$client;
  const out: { sql: string; plan: string[] }[] = [];
  ran.sql.forEach((source, i) => {
    if (/^\s*(BEGIN|COMMIT|END|ROLLBACK|SAVEPOINT|RELEASE)\b/i.test(source)) return;
    const rows = client.prepare(`EXPLAIN QUERY PLAN ${source}`).all(...(ran.args[i] ?? [])) as { detail: string }[];
    out.push({ sql: source, plan: rows.map((r) => r.detail) });
  });
  return out;
}
