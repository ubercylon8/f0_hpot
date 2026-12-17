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

/** Routes declared in a way the access rules do not allow, each with why. */
function weakDeclarations(routes: RouteInfo[]): string[] {
  const out: string[] = [];
  for (const r of routes) {
    const name = `${r.method} ${r.url}`;
    if (r.permission === undefined && r.scopes.length === 0) out.push(`${name}: no access declared`);
    else if (r.method !== "GET" && r.method !== "HEAD" && r.permission === "read") {
      out.push(`${name}: a write that asks for read alone`);
    }
  }
  return out;
}

/** `METHOD path permission scopes` for every route but the HEADs (`-` for none). */
const ACCESS_TABLE = [
  "GET /api/v1/auth/users keys:manage -",
  "POST /api/v1/auth/users/:id/disable keys:manage -",
  "POST /api/v1/auth/users/:id/enable keys:manage -",
  "POST /api/v1/auth/users/:id/sessions/end keys:manage -",
  "GET /api/v1/auth/config - open",
  "GET /api/v1/auth/oidc/login - open",
  "GET /api/v1/auth/oidc/callback - open",
  "GET /api/v1/auth/oidc/step-up - open",
  "POST /api/v1/auth/login - open",
  "POST /api/v1/auth/logout - open",
  // Authenticates itself: the session's cookie and its key in the body.
  "POST /api/v1/auth/step-up - open",
  "GET /api/v1/auth/me read -",
  "POST /api/v1/auth/keys keys:manage -",
  "GET /api/v1/auth/keys read -",
  "DELETE /api/v1/auth/keys/:id keys:manage -",
  "GET /api/v1/campaigns read -",
  "POST /api/v1/campaigns/retire agents:write -",
  "POST /api/v1/tokens tokens:write -",
  "GET /api/v1/tokens read -",
  "GET /api/v1/tokens/:id read -",
  "POST /api/v1/tokens/bulk tokens:write -",
  "POST /api/v1/tokens/bulk-tags tokens:write -",
  "DELETE /api/v1/tokens/:id tokens:write -",
  "POST /api/v1/tokens/:id/checks tokens:write -",
  "PATCH /api/v1/tokens/:id/status tokens:write -",
  "PATCH /api/v1/tokens/:id tokens:write -",
  "POST /api/v1/tokens/:id/reclone tokens:write -",
  "GET /api/v1/tokens/:id/files/:idx read -",
  "POST /api/v1/tokens/:id/image tokens:write -",
  // The two cloud downloads carry a secret: declared credentials:reveal, and
  // their handlers ask for tokens:write as well (cloud-routes.test.ts).
  "GET /api/v1/tokens/:id/cloud/module credentials:reveal -",
  "POST /api/v1/tokens/:id/cloud/arm tokens:write -",
  "GET /api/v1/tokens/:id/cloud/credentials credentials:reveal -",
  "GET /api/v1/incidents read -",
  "GET /api/v1/incidents/:id read -",
  "POST /api/v1/incidents/:id/reveal credentials:reveal -",
  "PATCH /api/v1/incidents/:id/notes incidents:triage -",
  "PATCH /api/v1/incidents/:id/ack incidents:triage -",
  "POST /api/v1/incidents/bulk-ack incidents:triage -",
  "GET /api/v1/incident-groups read -",
  "POST /api/v1/incident-groups/:id/ack incidents:triage -",
  "POST /api/v1/incident-groups/bulk-ack incidents:triage -",
  "PATCH /api/v1/incident-groups/:id/workflow incidents:triage -",
  "PATCH /api/v1/incident-groups/:id/notes incidents:triage -",
  "GET /api/v1/tokens/:id/internal-config - internal",
  "GET /api/v1/tokens/:id/internal-page - internal",
  "GET /api/v1/tokens/:id/internal-image - internal",
  "GET /api/v1/tokens/:id/incidents read -",
  "POST /api/v1/incidents tokens:write internal,agent",
  "POST /api/v1/incidents/batch - internal",
  "GET /api/v1/alert-channels read -",
  "POST /api/v1/alert-channels channels:write -",
  "DELETE /api/v1/alert-channels/:id channels:write -",
  "PATCH /api/v1/alert-channels/:id channels:write -",
  "POST /api/v1/alert-channels/:id/test channels:write -",
  "POST /api/v1/internal/gateway-status - internal",
  "GET /api/v1/alert-channels/:id/deliveries read -",
  "POST /api/v1/alert-deliveries/:id/retry channels:write -",
  "GET /api/v1/known-networks read -",
  "POST /api/v1/known-networks channels:write -",
  "PATCH /api/v1/known-networks/:id channels:write -",
  "DELETE /api/v1/known-networks/:id channels:write -",
  "GET /api/v1/suppressions read -",
  "POST /api/v1/suppressions channels:write -",
  "PATCH /api/v1/suppressions/:id channels:write -",
  "POST /api/v1/suppressions/:id/end channels:write -",
  "POST /api/v1/agent/enroll - open",
  "POST /api/v1/agents/:id/reenroll agents:write -",
  "POST /api/v1/agents/:id/approve agents:write -",
  "POST /api/v1/agents/:id/reject agents:write -",
  "POST /api/v1/agent/heartbeat - open",
  "GET /api/v1/agent-bootstrap agents:write -",
  "GET /api/v1/agents read -",
  "GET /api/v1/agents/:id read -",
  "PATCH /api/v1/agents/:id agents:write -",
  "DELETE /api/v1/agents/:id agents:write -",
  "PUT /api/v1/agents/:id/sensors agents:write -",
  "POST /api/v1/agents/:id/deploy agents:write -",
  "POST /api/v1/agents/:id/deployments/retire agents:write -",
  "GET /api/v1/agents/:id/deployments read -",
  "GET /api/v1/agent-groups read -",
  "GET /api/v1/agent-groups/:id read -",
  "POST /api/v1/agent-groups agents:write -",
  "PUT /api/v1/agent-groups/:id agents:write -",
  "DELETE /api/v1/agent-groups/:id agents:write -",
  "POST /api/v1/agent-groups/:id/members agents:write -",
  "DELETE /api/v1/agent-groups/:id/members/:agentId agents:write -",
  "POST /api/v1/agents/:id/breadcrumbs agents:write -",
  "GET /api/v1/agents/:id/breadcrumbs read -",
  "GET /api/v1/breadcrumbs read -",
  "GET /api/v1/breadcrumbs/counts read -",
  "POST /api/v1/breadcrumbs/:id/retire agents:write -",
  "POST /api/v1/breadcrumbs/:id/abandon agents:write -",
  "POST /api/v1/breadcrumbs/:id/reveal credentials:reveal -",
  "POST /api/v1/agent-releases/build releases:write -",
  "GET /api/v1/agent-releases read -",
  "GET /api/v1/agent-releases/:file read enrollment",
  "DELETE /api/v1/agent-releases/:file releases:write -",
  "POST /api/v1/release-keys releases:write -",
  "GET /api/v1/release-keys read -",
  "DELETE /api/v1/release-keys/:id releases:write -",
  "POST /api/v1/agent-releases/sign releases:write -",
  "POST /api/v1/codesign-certs releases:write -",
  "GET /api/v1/codesign-certs read -",
  "DELETE /api/v1/codesign-certs/:id releases:write -",
  "POST /api/v1/agent-releases/codesign releases:write -",
  "POST /api/v1/enrollment-tokens agents:write -",
  "GET /api/v1/enrollment-tokens read -",
  "PATCH /api/v1/enrollment-tokens/:id agents:write -",
  "DELETE /api/v1/enrollment-tokens/:id agents:write -",
  "GET /api/v1/audit audit:read -",
  "GET /api/v1/reports/executive read -",
  "GET /api/v1/reports/executive.pdf read -",
  "GET /api/v1/stats read -",
  "GET /api/v1/coverage read -",
  "GET /api/v1/status read -",
  "GET /api/v1/openapi.json read -",
];

describe("placeholder credentials", () => {
  it("the API refuses to start while a token still begins with change-me, naming the variable", () => {
    for (const name of ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN"] as const) {
      applyEnv({ admin: true, internal: true });
      delete process.env.F0_ENROLLMENT_TOKEN;
      process.env[name] = "change-me-and-the-rest";
      let thrown: unknown;
      try {
        open.push(buildServer({ dbPath: ":memory:" }).app);
      } catch (err) {
        thrown = err;
      }
      expect(thrown, name).toBeInstanceOf(StartupError);
      const message = (thrown as Error).message;
      expect(message).toContain(name);
      expect(message).toContain("openssl rand -hex 32");
      expect(message).not.toContain("and-the-rest");
    }
  });

  it("starts with real values, and with the enrollment token unset", async () => {
    applyEnv({ admin: true, internal: true });
    delete process.env.F0_ENROLLMENT_TOKEN;
    const built = buildServer({ dbPath: ":memory:" });
    open.push(built.app);
    await built.app.ready();
    expect((await built.app.inject({ method: "GET", url: "/api/v1/status", headers: bearer(ADMIN) })).statusCode).toBe(200);
  });
});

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

  it("no route is undeclared, and none that changes something asks for read alone", async () => {
    const { routes } = await setup({ admin: true });
    expect(weakDeclarations(routes)).toEqual([]);

    // The check itself: it names a route registered either way.
    const planted = await setup({ admin: true }, (a) => {
      a.get("/api/v1/undeclared-test", async () => "x");
      a.post("/api/v1/read-write-test", { config: { permission: "read" } }, async () => "x");
      a.delete("/api/v1/read-delete-test", { config: { permission: "read", scope: "enrollment" } }, async () => "x");
      a.put("/api/v1/scoped-write-test", { config: { scope: "internal" } }, async () => "x");
    });
    expect(weakDeclarations(planted.routes)).toEqual([
      "GET /api/v1/undeclared-test: no access declared",
      "HEAD /api/v1/undeclared-test: no access declared",
      "POST /api/v1/read-write-test: a write that asks for read alone",
      "DELETE /api/v1/read-delete-test: a write that asks for read alone",
    ]);
  });

  it("the access table is exactly this one", async () => {
    // Every route with what it asks for: method, path, permission, scopes.
    // A route added, removed or re-declared fails here until this table
    // says the same, so the table never changes without being read.
    const { routes } = await setup({ admin: true });
    const line = (r: RouteInfo) => `${r.method} ${r.url} ${r.permission ?? "-"} ${r.scopes.join(",") || "-"}`;
    expect(routes.filter((r) => r.method !== "HEAD").map(line).sort()).toEqual([...ACCESS_TABLE].sort());
    // Fastify adds a HEAD for each GET, declared as its GET is.
    for (const head of routes.filter((r) => r.method === "HEAD")) {
      expect(ACCESS_TABLE, line(head)).toContain(line({ ...head, method: "GET" }));
    }
  });

  it("asks for step-up on every route that reveals a credential, on minting a key, on opening a re-enrollment and on approving an agent", async () => {
    const { routes } = await setup({ admin: true });
    const name = (r: RouteInfo) => `${r.method} ${r.url}`;
    const stepUp = routes.filter((r) => r.stepUp === true).map(name).sort();
    // A new key is a bearer that is never asked: minting one is a reveal by another road.
    // So is re-enrollment: the key it lets the next enrollment take receives the
    // agent's delivered breadcrumbs, passwords included; and approving a pending
    // agent, whose next heartbeat receives them. The bootstrap token is not
    // asked: an agent it enrolls is a new one, which holds no breadcrumb.
    const BEYOND_REVEAL = ["POST /api/v1/auth/keys", "POST /api/v1/agents/:id/reenroll", "POST /api/v1/agents/:id/approve"];
    const reveals = routes.filter((r) => r.permission === "credentials:reveal").map(name);
    expect(stepUp).toEqual([...reveals, ...BEYOND_REVEAL].sort());
    expect(stepUp.filter((r) => !r.startsWith("HEAD "))).toEqual([
      "GET /api/v1/tokens/:id/cloud/credentials",
      "GET /api/v1/tokens/:id/cloud/module",
      "POST /api/v1/agents/:id/approve",
      "POST /api/v1/agents/:id/reenroll",
      "POST /api/v1/auth/keys",
      "POST /api/v1/breadcrumbs/:id/reveal",
      "POST /api/v1/incidents/:id/reveal",
    ]);
  });

  it("a stepUp that is not a boolean makes the declaration unreadable", async () => {
    const { app } = await setup({ admin: true }, (a) => {
      a.get("/api/v1/typo-step-up", { config: { permission: "read", stepUp: "yes" as unknown as boolean } }, async () => "x");
    });
    const res = await app.inject({ method: "GET", url: "/api/v1/typo-step-up", headers: bearer(ADMIN) });
    expect(res.statusCode).toBe(500);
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
    for (const url of ["/api/v1/auth/login", "/api/v1/auth/step-up", "/api/v1/agent/enroll", "/api/v1/agent/heartbeat"]) {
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
