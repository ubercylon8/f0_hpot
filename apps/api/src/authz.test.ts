/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { roleHas, roleSchema, type Permission } from "@f0/deception-shared";
import { StartupError } from "./auth.js";
import { createDb, migrate, type Db } from "./db/index.js";
import { apiKeys, enrollmentTokens } from "./db/schema.js";
import type { RouteInfo } from "./route-access.js";
import { hashEquals, secretEquals } from "./secret-compare.js";
import { buildServer } from "./server.js";
import { agentEvent, agentFixture, bearer, makeKey } from "./test-helpers.js";

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_OPEN_MODE",
  "F0_ENROLLMENT_TOKEN",
  "F0_AGENT_RELEASE_DIR",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const INTERNAL = "i".repeat(24);

interface Env {
  admin?: boolean;
  internal?: boolean;
  openMode?: boolean;
  dbPath?: string;
}

const open: FastifyInstance[] = [];
const tmpDirs: string[] = [];

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const d of tmpDirs.splice(0)) rmSync(d, { recursive: true, force: true });
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

function applyEnv(env: Env): void {
  if (env.admin) process.env.F0_ADMIN_TOKEN = ADMIN;
  else delete process.env.F0_ADMIN_TOKEN;
  if (env.internal) process.env.F0_INTERNAL_SECRET = INTERNAL;
  else delete process.env.F0_INTERNAL_SECRET;
  if (env.openMode) process.env.F0_OPEN_MODE = "1";
  else delete process.env.F0_OPEN_MODE;
  delete process.env.F0_AGENT_RELEASE_DIR;
}

function build(env: Env) {
  applyEnv(env);
  const built = buildServer({ dbPath: env.dbPath ?? ":memory:" });
  open.push(built.app);
  return built;
}

async function setup(env: Env, beforeReady?: (app: FastifyInstance) => void) {
  const built = build(env);
  beforeReady?.(built.app);
  await built.app.ready();
  return built;
}

describe("route declarations", () => {
  it("every route is classified, and every write route names an audit action", async () => {
    const { routes } = await setup({ admin: true });
    expect(routes.length).toBeGreaterThan(50);
    for (const r of routes) {
      expect(r.permission !== undefined || r.scopes.length > 0, `${r.method} ${r.url}`).toBe(true);
      if (r.permission && r.permission !== "read" && r.scopes.length === 0)
        expect(r.audit, `${r.method} ${r.url}`).toBeDefined();
    }
  });

  it("declares the scoped routes exactly as the table says", async () => {
    const { routes } = await setup({ admin: true });
    const find = (method: string, url: string): RouteInfo | undefined =>
      routes.find((r) => r.method === method && r.url === url);
    expect(find("POST", "/api/v1/incidents")).toMatchObject({
      permission: "tokens:write",
      scopes: ["internal", "agent"],
    });
    expect(find("GET", "/api/v1/agent-releases/:file")).toMatchObject({
      permission: "read",
      scopes: ["enrollment"],
    });
    expect(find("GET", "/api/v1/agent-bootstrap")).toMatchObject({
      permission: "agents:write",
      audit: "bootstrap_token.view",
    });
    for (const url of ["/api/v1/auth/login", "/api/v1/agent/enroll", "/api/v1/agent/heartbeat"]) {
      expect(find("POST", url)?.scopes, url).toEqual(["open"]);
    }
  });

  it("an undeclared route answers 500 route_unclassified to everyone", async () => {
    const { app } = await setup({ admin: true }, (a) => {
      a.get("/api/v1/unclassified", async () => "x");
    });
    for (const headers of [{}, bearer(ADMIN)]) {
      const res = await app.inject({ method: "GET", url: "/api/v1/unclassified", headers });
      expect(res.statusCode).toBe(500);
      expect(res.json()).toEqual({ error: "route_unclassified" });
    }
  });

  it("a declaration with an unknown permission or scope is treated as undeclared", async () => {
    const { app } = await setup({ admin: true }, (a) => {
      a.get("/api/v1/typo-permission", { config: { permission: "raed" as Permission } }, async () => "x");
      a.get("/api/v1/typo-scope", { config: { scope: "intenral" as "internal" } }, async () => "x");
      a.get("/api/v1/empty-scope", { config: { scope: [] } }, async () => "x");
    });
    for (const url of ["/api/v1/typo-permission", "/api/v1/typo-scope", "/api/v1/empty-scope"]) {
      const res = await app.inject({ method: "GET", url, headers: bearer(ADMIN) });
      expect(res.statusCode, url).toBe(500);
    }
  });

  it("sets request.principal for the handler", async () => {
    const { app, db } = await setup({ admin: true }, (a) => {
      a.get("/api/v1/whoami-test", { config: { permission: "read" } }, async (request) => ({
        kind: request.principal?.kind,
        role: request.principal?.role,
        label: request.principal?.label,
        via: request.principal?.via,
      }));
    });
    const k = makeKey(db, "analyst", { label: "triage desk" });
    const res = await app.inject({ method: "GET", url: "/api/v1/whoami-test", headers: bearer(k.key) });
    expect(res.json()).toEqual({ kind: "key", role: "analyst", label: "triage desk", via: "bearer" });
    const viaCookie = await app.inject({
      method: "GET",
      url: "/api/v1/whoami-test",
      headers: await sessionHeaders(app, k.key),
    });
    expect(viaCookie.json()).toEqual({ kind: "key", role: "analyst", label: "triage desk", via: "session" });
    const env = await app.inject({ method: "GET", url: "/api/v1/whoami-test", headers: bearer(ADMIN) });
    expect(env.json()).toMatchObject({ kind: "env_admin", role: "admin" });
  });
});

const MATRIX: { permission: Permission; method: "GET" | "POST"; url: string; payload?: object }[] = [
  { permission: "read", method: "GET", url: "/api/v1/tokens" },
  { permission: "incidents:triage", method: "POST", url: "/api/v1/incidents/bulk-ack", payload: { ids: ["inc_none"] } },
  { permission: "tokens:write", method: "POST", url: "/api/v1/tokens", payload: { type: "web_bug" } },
  { permission: "agents:write", method: "POST", url: "/api/v1/enrollment-tokens", payload: { label: "t" } },
  {
    permission: "channels:write",
    method: "POST",
    url: "/api/v1/alert-channels",
    payload: { kind: "webhook", label: "t", config: { url: "https://hook.example.com/x" } },
  },
  { permission: "releases:write", method: "POST", url: "/api/v1/release-keys", payload: { label: "t" } },
  { permission: "keys:manage", method: "POST", url: "/api/v1/auth/keys", payload: { label: "t", role: "viewer" } },
  { permission: "audit:read", method: "GET", url: "/api/v1/audit" },
]; // credentials:reveal is tested for each role against a real incident in vault.test.ts

/** Sign in with `key` and return the request headers a same-origin console request would carry. */
async function sessionHeaders(app: FastifyInstance, key: string): Promise<Record<string, string>> {
  const res = await app.inject({ method: "POST", url: "/api/v1/auth/login", payload: { key } });
  const cookie = String(res.headers["set-cookie"]).split(";")[0] ?? "";
  if (!cookie.startsWith("f0_session=")) throw new Error(`login answered ${res.statusCode} without a session`);
  return { cookie, "sec-fetch-site": "same-origin" };
}

// A session acts with exactly its key's role: the same matrix, through the cookie.
describe.each(roleSchema.options)("role %s", (role) => {
  it.each(MATRIX.flatMap((row) => [
    { ...row, via: "bearer" as const },
    { ...row, via: "session" as const },
  ]))("$permission on $method $url via $via", async (row) => {
    const { app, db } = await setup({ admin: true });
    const key = makeKey(db, role).key;
    const res = await app.inject({
      method: row.method,
      url: row.url,
      headers: row.via === "bearer" ? bearer(key) : await sessionHeaders(app, key),
      ...(row.payload ? { payload: row.payload } : {}),
    });
    if (roleHas(role, row.permission)) {
      expect(res.statusCode, res.body).toBeLessThan(300);
    } else {
      expect(res.statusCode).toBe(403);
      expect(res.json()).toEqual({ error: "forbidden", permission: row.permission });
    }
  });
});

describe("credentials and scopes", () => {
  it("no credential and an unknown key are 401", async () => {
    const { app } = await setup({ admin: true, internal: true });
    const get = (headers: Record<string, string>) =>
      app.inject({ method: "GET", url: "/api/v1/tokens", headers });
    expect((await get({})).statusCode).toBe(401);
    expect((await get(bearer(`f0k_${"x".repeat(40)}`))).statusCode).toBe(401);
    expect((await get(bearer("not-a-credential"))).statusCode).toBe(401);
    expect((await get({ authorization: `Basic ${ADMIN}` })).statusCode).toBe(401);
  });

  it("the gateway secret opens internal routes and nothing else", async () => {
    const { app } = await setup({ admin: true, internal: true });
    const gw = bearer(INTERNAL);
    const incident = await app.inject({
      method: "POST",
      url: "/api/v1/incidents",
      headers: gw,
      payload: { tokenId: "unknowntoken", event: { kind: "http" } },
    });
    expect(incident.statusCode).toBe(404);
    const config = await app.inject({
      method: "GET",
      url: "/api/v1/tokens/x/internal-config",
      headers: gw,
    });
    expect(config.statusCode).toBe(404);
    const status = await app.inject({
      method: "POST",
      url: "/api/v1/internal/gateway-status",
      headers: gw,
      payload: {},
    });
    expect([401, 403]).not.toContain(status.statusCode);
    const tokens = await app.inject({ method: "GET", url: "/api/v1/tokens", headers: gw });
    expect(tokens.statusCode).toBe(401);
    const bootstrap = await app.inject({ method: "GET", url: "/api/v1/agent-bootstrap", headers: gw });
    expect(bootstrap.statusCode).toBe(401);
  });

  it("a console key cannot call a gateway-only route", async () => {
    const { app, db } = await setup({ admin: true, internal: true });
    for (const headers of [bearer(makeKey(db, "admin").key), bearer(ADMIN)]) {
      const res = await app.inject({
        method: "POST",
        url: "/api/v1/internal/gateway-status",
        headers,
        payload: {},
      });
      expect(res.statusCode).toBe(403);
      expect(res.json()).toEqual({ error: "forbidden", permission: null });
      const page = await app.inject({ method: "GET", url: "/api/v1/tokens/x/internal-page", headers });
      expect(page.statusCode).toBe(403);
    }
  });

  it("a console key without tokens:write cannot report an incident", async () => {
    const { app, db } = await setup({ admin: true, internal: true });
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/incidents",
      headers: bearer(makeKey(db, "analyst").key),
      payload: { tokenId: "unknowntoken", event: { kind: "http" } },
    });
    expect(res.statusCode).toBe(403);
    expect(res.json()).toEqual({ error: "forbidden", permission: "tokens:write" });
  });

  it("an agent key opens incident reports and nothing else", async () => {
    const { app } = await setup({ admin: true, internal: true });
    const agent = await agentFixture(app, { admin: bearer(ADMIN) });
    const reported = await agent.report({
      tokenId: "unknowntoken",
      severity: "high",
      event: agentEvent("unknowntoken"),
    });
    // Admitted to the route; the token is not one this agent was given.
    expect(reported.statusCode).toBe(422);
    const tokens = await app.inject({ method: "GET", url: "/api/v1/tokens", headers: agent.headers });
    expect(tokens.statusCode).toBe(401);
    const status = await app.inject({
      method: "POST",
      url: "/api/v1/internal/gateway-status",
      headers: agent.headers,
      payload: {},
    });
    expect(status.statusCode).toBe(401);
    const config = await app.inject({
      method: "GET",
      url: "/api/v1/tokens/x/internal-config",
      headers: agent.headers,
    });
    expect(config.statusCode).toBe(401);
    // The agent key without its x-agent-id is not an agent credential.
    const bare = await app.inject({
      method: "POST",
      url: "/api/v1/incidents",
      headers: { authorization: agent.headers.authorization ?? "" },
      payload: { tokenId: "unknowntoken", severity: "high", event: agentEvent("unknowntoken") },
    });
    expect(bare.statusCode).toBe(401);
  });

  it("an enrollment token opens the binary download and nothing else", async () => {
    process.env.F0_ENROLLMENT_TOKEN = "e".repeat(24);
    const { app, db } = await setup({ admin: true });
    const dl = (headers: Record<string, string>) =>
      app.inject({ method: "GET", url: "/api/v1/agent-releases/f0-deception-agent-linux-amd64", headers });
    const bootstrapToken = process.env.F0_ENROLLMENT_TOKEN;
    expect([401, 403]).not.toContain((await dl(bearer(bootstrapToken))).statusCode);
    expect((await dl({})).statusCode).toBe(401);
    expect((await dl(bearer("not-a-credential"))).statusCode).toBe(401);

    const created = await app.inject({
      method: "POST",
      url: "/api/v1/enrollment-tokens",
      headers: bearer(ADMIN),
      payload: { label: "dl" },
    });
    const managed = (created.json() as { token: string }).token;
    expect([401, 403]).not.toContain((await dl(bearer(managed))).statusCode);

    for (const token of [bootstrapToken, managed]) {
      const list = await app.inject({ method: "GET", url: "/api/v1/agent-releases", headers: bearer(token) });
      expect(list.statusCode).toBe(401);
      const build = await app.inject({
        method: "POST",
        url: "/api/v1/agent-releases/build",
        headers: bearer(token),
        payload: { version: "v0.0.0" },
      });
      expect(build.statusCode).toBe(401);
    }
    expect([401, 403]).not.toContain((await dl(bearer(makeKey(db, "viewer").key))).statusCode);
  });

  it("an expired managed enrollment token does not open the download", async () => {
    const { app, db } = await setup({ admin: true });
    const created = await app.inject({
      method: "POST",
      url: "/api/v1/enrollment-tokens",
      headers: bearer(ADMIN),
      payload: { label: "old", expires_in_hours: 1 },
    });
    expect(created.statusCode).toBe(201);
    const { token, id } = created.json() as { token: string; id: string };
    db.update(enrollmentTokens)
      .set({ expiresAt: new Date(Date.now() - 1000).toISOString() })
      .where(eq(enrollmentTokens.id, id))
      .run();
    const res = await app.inject({
      method: "GET",
      url: "/api/v1/agent-releases/f0-deception-agent-linux-amd64",
      headers: bearer(token),
    });
    expect(res.statusCode).toBe(401);
  });

  it("an unknown path is 404", async () => {
    const { app } = await setup({ admin: true });
    for (const headers of [{}, bearer(ADMIN)]) {
      const res = await app.inject({ method: "GET", url: "/api/v1/no-such-route", headers });
      expect(res.statusCode).toBe(404);
    }
  });
});

describe("open mode", () => {
  it("refuses to start with no credentials and no F0_OPEN_MODE", () => {
    expect(() => build({ openMode: undefined })).toThrow(/F0_OPEN_MODE=1/);
    expect(() => build({ openMode: undefined })).toThrow(StartupError);
  });

  it("does not treat F0_OPEN_MODE values other than 1 as consent", () => {
    process.env.F0_OPEN_MODE = "true";
    delete process.env.F0_ADMIN_TOKEN;
    delete process.env.F0_INTERNAL_SECRET;
    expect(() => buildServer({ dbPath: ":memory:" })).toThrow(StartupError);
  });

  it("serves open with F0_OPEN_MODE=1, and closes once a key exists", async () => {
    const { app, db } = await setup({ openMode: true });
    let res = await app.inject({ method: "GET", url: "/api/v1/tokens" });
    expect(res.statusCode).toBe(200);
    const k = makeKey(db, "viewer");
    res = await app.inject({ method: "GET", url: "/api/v1/tokens" });
    expect(res.statusCode).toBe(401);
    res = await app.inject({ method: "GET", url: "/api/v1/tokens", headers: bearer(k.key) });
    expect(res.statusCode).toBe(200);
  });

  it("starts closed when only a key exists, and stays closed if that key is deleted", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "f0-authz-"));
    tmpDirs.push(dir);
    const dbPath = path.join(dir, "api.db");
    const seed: Db = createDb(dbPath);
    migrate(seed);
    const k = makeKey(seed, "viewer");

    const { app, db } = await setup({ dbPath });
    let res = await app.inject({ method: "GET", url: "/api/v1/tokens", headers: bearer(k.key) });
    expect(res.statusCode).toBe(200);
    db.delete(apiKeys).where(eq(apiKeys.id, k.id)).run();
    res = await app.inject({ method: "GET", url: "/api/v1/tokens" });
    expect(res.statusCode).toBe(401);
  });

  it("F0_OPEN_MODE=1 does not open an API that has an admin token", async () => {
    const { app } = await setup({ admin: true, openMode: true });
    const res = await app.inject({ method: "GET", url: "/api/v1/tokens" });
    expect(res.statusCode).toBe(401);
  });

  it("F0_OPEN_MODE=1 does not open an API that has only an internal secret", async () => {
    const { app } = await setup({ internal: true, openMode: true });
    const res = await app.inject({ method: "GET", url: "/api/v1/tokens" });
    expect(res.statusCode).toBe(401);
  });
});

describe("secret comparison", () => {
  it("compares secrets without leaking length", () => {
    expect(secretEquals("abc", "abc")).toBe(true);
    expect(secretEquals("abc", "abcd")).toBe(false);
    expect(secretEquals("", "abc")).toBe(false);
    expect(hashEquals("ab", "zz")).toBe(false);
    expect(hashEquals("ab", "ab")).toBe(true);
    expect(hashEquals("ab", "abab")).toBe(false);
    // Not hex: never equal, even to itself (an empty decode must not match).
    expect(hashEquals("zz", "zz")).toBe(false);
    expect(hashEquals("", "")).toBe(false);
  });

  it("timingSafeEqual is used in one file only", () => {
    const src = path.dirname(fileURLToPath(import.meta.url));
    const users: string[] = [];
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts")) {
          if (readFileSync(full, "utf8").includes("timingSafeEqual")) users.push(path.relative(src, full));
        }
      }
    };
    walk(src);
    expect(users).toEqual(["secret-compare.ts"]);
  });
});
