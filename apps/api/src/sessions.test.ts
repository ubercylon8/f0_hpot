/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createDb, migrate } from "./db/index.js";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { meResponseSchema } from "@f0/deception-shared";
import { newApiKey } from "./auth.js";
import { apiKeys, pipelineState, sessions } from "./db/schema.js";
import { buildServer } from "./server.js";
import { findSession, openSession, parseCookies } from "./sessions.js";
import { bearer, makeKey } from "./test-helpers.js";

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_OPEN_MODE",
  "F0_ENROLLMENT_TOKEN",
  "F0_TRUSTED_PROXIES",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const OTHER_ADMIN = "b".repeat(24);

const T0 = Date.parse("2026-12-11T12:00:00.000Z");
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const clock = { t: T0 };

const open: FastifyInstance[] = [];
const tmpDirs: string[] = [];

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const d of tmpDirs.splice(0)) rmSync(d, { recursive: true, force: true });
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
  clock.t = T0;
});

interface Env {
  adminToken?: string;
  openMode?: boolean;
  trustedProxies?: string;
  dbPath?: string;
}

async function setup(env: Env = { adminToken: ADMIN }) {
  if (env.adminToken) process.env.F0_ADMIN_TOKEN = env.adminToken;
  else delete process.env.F0_ADMIN_TOKEN;
  delete process.env.F0_INTERNAL_SECRET;
  if (env.openMode) process.env.F0_OPEN_MODE = "1";
  else delete process.env.F0_OPEN_MODE;
  if (env.trustedProxies) process.env.F0_TRUSTED_PROXIES = env.trustedProxies;
  else delete process.env.F0_TRUSTED_PROXIES;

  const built = buildServer({ dbPath: env.dbPath ?? ":memory:", now: () => clock.t });
  open.push(built.app);
  await built.app.ready();
  const { app, db } = built;

  const inject = (
    method: "GET" | "POST" | "DELETE",
    url: string,
    payload?: unknown,
    headers: Record<string, string> = {},
  ): Promise<LightMyRequestResponse> =>
    app.inject({
      method,
      url,
      headers,
      ...(payload !== undefined ? { payload: payload as Record<string, unknown> } : {}),
    });
  const get = (url: string, headers: Record<string, string> = {}) => inject("GET", url, undefined, headers);
  const login = (key: string, headers: Record<string, string> = {}) =>
    inject("POST", "/api/v1/auth/login", { key }, headers);
  return { app, db, inject, get, login };
}

function setCookieOf(res: LightMyRequestResponse): string {
  const raw = res.headers["set-cookie"];
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (typeof value !== "string") throw new Error(`no Set-Cookie (status ${res.statusCode})`);
  return value;
}

/** `f0_session=<value>` from the response's Set-Cookie. */
const cookieOf = (res: LightMyRequestResponse): string => setCookieOf(res).split(";")[0] ?? "";

const sha256 = (v: string) => createHash("sha256").update(v).digest("hex");

const SAME_ORIGIN = { "sec-fetch-site": "same-origin" };

describe("login and the cookie", () => {
  it("login sets the session cookie", async () => {
    const { db, login } = await setup();
    const adminKey = makeKey(db, "admin").key;
    const res = await login(adminKey);
    expect(res.statusCode).toBe(204);
    expect(String(res.headers["set-cookie"])).toMatch(
      /^f0_session=[A-Za-z0-9_-]{43}; HttpOnly; SameSite=Strict; Path=\/api; Max-Age=43200$/,
    );
  });

  it("adds Secure behind a trusted proxy that saw HTTPS, and only then", async () => {
    const { app, db } = await setup({ adminToken: ADMIN, trustedProxies: "127.0.0.1" });
    const key = makeKey(db, "admin").key;
    const viaLogin = (remoteAddress: string, headers: Record<string, string>) =>
      app.inject({ method: "POST", url: "/api/v1/auth/login", remoteAddress, headers, payload: { key } });

    const proxied = await viaLogin("127.0.0.1", { "x-forwarded-proto": "https" });
    expect(proxied.statusCode).toBe(204);
    expect(setCookieOf(proxied)).toMatch(/; Secure$/);

    const direct = await viaLogin("198.51.100.7", { "x-forwarded-proto": "https" });
    expect(direct.statusCode).toBe(204);
    expect(setCookieOf(direct)).not.toContain("Secure");

    const plain = await viaLogin("127.0.0.1", {});
    expect(plain.statusCode).toBe(204);
    expect(setCookieOf(plain)).not.toContain("Secure");
  });

  it("the cookie authenticates a read", async () => {
    const { db, login, get } = await setup();
    const cookie = cookieOf(await login(makeKey(db, "viewer").key));
    expect((await get("/api/v1/tokens", { cookie })).statusCode).toBe(200);
    expect((await get("/api/v1/tokens", { cookie: "f0_session=made-up-value" })).statusCode).toBe(401);
    expect((await get("/api/v1/tokens", { cookie: "other=1" })).statusCode).toBe(401);
  });

  it("stores only a hash of the session id", async () => {
    const { db, login } = await setup();
    const k = makeKey(db, "admin");
    const cookie = cookieOf(await login(k.key));
    const value = cookie.slice("f0_session=".length);
    const rows = db.select().from(sessions).all();
    expect(rows).toHaveLength(1);
    expect(JSON.stringify(rows)).not.toContain(value);
    expect(rows[0]).toMatchObject({
      idHash: sha256(value),
      keyId: k.id,
      adminTokenHash: null,
      createdAt: new Date(T0).toISOString(),
      // Signing in confirms the key (step-up, route-access.ts).
      confirmedAt: new Date(T0).toISOString(),
      expiresAt: new Date(T0 + 12 * HOUR).toISOString(),
      sourceIp: "127.0.0.1",
    });
  });

  it("cuts the stored user agent to 256 characters", async () => {
    const { db, login } = await setup();
    await login(makeKey(db, "admin").key, { "user-agent": "u".repeat(1000) });
    const row = db.select().from(sessions).get();
    expect(row?.userAgent).toBe("u".repeat(256));
  });

  it("an admin-token login opens a session tied to the token", async () => {
    const { db, login, get } = await setup();
    const cookie = cookieOf(await login(ADMIN));
    const row = db.select().from(sessions).get();
    expect(row).toMatchObject({ keyId: null, adminTokenHash: sha256(ADMIN) });
    const me = await get("/api/v1/auth/me", { cookie });
    expect(me.json()).toMatchObject({ kind: "env_admin", role: "admin" });
  });

  it("refuses a bad key, a gateway or enrollment credential, and an expired key", async () => {
    process.env.F0_ENROLLMENT_TOKEN = "e".repeat(24);
    const { db, login } = await setup();
    const expired = makeKey(db, "admin", { expiresAt: new Date(T0 - 1).toISOString() });
    for (const key of [newApiKey(), "e".repeat(24), expired.key]) {
      const res = await login(key);
      expect(res.statusCode).toBe(401);
      expect(res.headers["set-cookie"]).toBeUndefined();
    }
    expect(db.select().from(sessions).all()).toHaveLength(0);
  });

  it("open-mode login answers 204 without a cookie", async () => {
    const { login } = await setup({ openMode: true });
    const res = await login("anything");
    expect(res.statusCode).toBe(204);
    expect(res.headers["set-cookie"]).toBeUndefined();
  });
});

describe("session lifetime", () => {
  it("a session lasts 12 hours, absolute", async () => {
    const { db, login, get } = await setup();
    const cookie = cookieOf(await login(makeKey(db, "viewer").key));
    clock.t = T0 + 43_199_000;
    expect((await get("/api/v1/tokens", { cookie })).statusCode).toBe(200);
    clock.t = T0 + 43_199_999;
    expect((await get("/api/v1/tokens", { cookie })).statusCode).toBe(200);
    clock.t = T0 + 43_200_001;
    expect((await get("/api/v1/tokens", { cookie })).statusCode).toBe(401);
  });

  it("the role is read on every request", async () => {
    const { db, login, inject } = await setup();
    const k = makeKey(db, "operator");
    const cookie = cookieOf(await login(k.key));
    const post = () => inject("POST", "/api/v1/tokens", { type: "web_bug" }, { cookie, ...SAME_ORIGIN });
    expect((await post()).statusCode).toBe(201);
    db.update(apiKeys).set({ role: "viewer" }).where(eq(apiKeys.id, k.id)).run();
    const res = await post();
    expect(res.statusCode).toBe(403);
    expect(res.json()).toEqual({ error: "forbidden", permission: "tokens:write" });
  });

  it("revoking the key ends its sessions", async () => {
    const { db, login, get, inject } = await setup();
    const k = makeKey(db, "viewer");
    const cookie = cookieOf(await login(k.key));
    expect((await get("/api/v1/tokens", { cookie })).statusCode).toBe(200);
    expect((await inject("DELETE", `/api/v1/auth/keys/${k.id}`, undefined, bearer(ADMIN))).statusCode).toBe(200);
    expect((await get("/api/v1/tokens", { cookie })).statusCode).toBe(401);
    expect(db.select().from(sessions).all()).toHaveLength(0);
  });

  it("a session never outlives its key's expiry", async () => {
    const { db, login, get } = await setup();
    const k = makeKey(db, "viewer", { expiresAt: new Date(T0 + HOUR).toISOString() });
    const cookie = cookieOf(await login(k.key));
    clock.t = T0 + HOUR - 1;
    expect((await get("/api/v1/tokens", { cookie })).statusCode).toBe(200);
    clock.t = T0 + HOUR + 1;
    expect((await get("/api/v1/tokens", { cookie })).statusCode).toBe(401);
  });

  it("an admin-token session dies when the token changes", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "f0-sessions-"));
    tmpDirs.push(dir);
    const dbPath = path.join(dir, "api.db");

    const first = await setup({ adminToken: ADMIN, dbPath });
    const cookie = cookieOf(await first.login(ADMIN));
    await open.pop()?.close();

    // Same token after a restart: the session holds.
    const same = await setup({ adminToken: ADMIN, dbPath });
    expect((await same.get("/api/v1/tokens", { cookie })).statusCode).toBe(200);
    await open.pop()?.close();

    // Another token: the session is dead.
    const rotated = await setup({ adminToken: OTHER_ADMIN, dbPath });
    expect((await rotated.get("/api/v1/tokens", { cookie })).statusCode).toBe(401);
    expect((await rotated.get("/api/v1/tokens", bearer(OTHER_ADMIN))).statusCode).toBe(200);
  });

  it("logout ends the session and clears the cookie", async () => {
    const { db, login, get, inject } = await setup();
    const cookie = cookieOf(await login(makeKey(db, "viewer").key));
    const out = await inject("POST", "/api/v1/auth/logout", undefined, { cookie });
    expect(out.statusCode).toBe(204);
    expect(setCookieOf(out)).toBe("f0_session=; HttpOnly; SameSite=Strict; Path=/api; Max-Age=0");
    expect((await get("/api/v1/tokens", { cookie })).statusCode).toBe(401);
    expect(db.select().from(sessions).all()).toHaveLength(0);
  });

  it("logout without a session still clears the cookie", async () => {
    const { inject } = await setup();
    const out = await inject("POST", "/api/v1/auth/logout");
    expect(out.statusCode).toBe(204);
    expect(setCookieOf(out)).toContain("Max-Age=0");
  });
});

describe("the cross-site rule", () => {
  it("refuses a cross-site write made with the cookie", async () => {
    const { db, login, inject } = await setup();
    const cookie = cookieOf(await login(makeKey(db, "admin").key));
    const post = (h: Record<string, string>) =>
      inject("POST", "/api/v1/tokens", { type: "web_bug" }, { cookie, ...h });
    expect((await post({ "sec-fetch-site": "cross-site" })).statusCode).toBe(403);
    expect((await post({ "sec-fetch-site": "cross-site" })).json()).toEqual({ error: "cross_site" });
    expect((await post({ "sec-fetch-site": "same-site" })).statusCode).toBe(403);
    expect((await post({ "sec-fetch-site": "same-origin" })).statusCode).toBe(201);
    expect((await post({ origin: "https://evil.example.com" })).statusCode).toBe(403);
    expect((await post({ host: "console.example.com", origin: "https://console.example.com" })).statusCode).toBe(201);
    expect((await post({ origin: "null" })).statusCode).toBe(403);
    // Sec-Fetch-Site wins over a matching Origin.
    expect(
      (await post({ "sec-fetch-site": "cross-site", host: "console.example.com", origin: "https://console.example.com" }))
        .statusCode,
    ).toBe(403);
    expect((await post({})).statusCode).toBe(403);
  });

  it("does not apply the cross-site rule to reads or to bearer requests", async () => {
    const { db, login, get, inject } = await setup();
    const k = makeKey(db, "admin");
    const cookie = cookieOf(await login(k.key));
    const cross = { "sec-fetch-site": "cross-site" };
    expect((await get("/api/v1/tokens", { cookie, ...cross })).statusCode).toBe(200);
    expect(
      (await inject("POST", "/api/v1/tokens", { type: "web_bug" }, { ...bearer(k.key), ...cross })).statusCode,
    ).toBe(201);
  });

  it("a bearer wins over a cookie", async () => {
    const { db, login, inject } = await setup();
    const cookie = cookieOf(await login(makeKey(db, "admin").key));
    const viewer = makeKey(db, "viewer").key;
    const res = await inject("POST", "/api/v1/tokens", { type: "web_bug" }, { ...bearer(viewer), cookie, ...SAME_ORIGIN });
    expect(res.statusCode).toBe(403);
    expect(res.json()).toEqual({ error: "forbidden", permission: "tokens:write" });
    // A bearer that names nothing is not rescued by a good cookie.
    const bad = await inject("GET", "/api/v1/tokens", undefined, { ...bearer(newApiKey()), cookie });
    expect(bad.statusCode).toBe(401);
  });
});

describe("access keys", () => {
  it("an expired key is refused like an unknown one", async () => {
    const { db, get } = await setup();
    const k = makeKey(db, "admin", { expiresAt: new Date(clock.t - 1).toISOString() });
    const a = await get("/api/v1/tokens", bearer(k.key));
    const b = await get("/api/v1/tokens", bearer(newApiKey()));
    expect(a.statusCode).toBe(401);
    expect(a.json()).toEqual(b.json());
    // Not recorded as a use.
    expect(db.select().from(apiKeys).where(eq(apiKeys.id, k.id)).get()?.lastUsedAt).toBeNull();
  });

  it("a key works until its expiry", async () => {
    const { db, get } = await setup();
    const k = makeKey(db, "viewer", { expiresAt: new Date(T0 + HOUR).toISOString() });
    clock.t = T0 + HOUR - 1;
    expect((await get("/api/v1/tokens", bearer(k.key))).statusCode).toBe(200);
    clock.t = T0 + HOUR;
    expect((await get("/api/v1/tokens", bearer(k.key))).statusCode).toBe(401);
  });

  it("creates a key with a role, an expiry and its creator", async () => {
    const { db, inject, get } = await setup();
    const lead = makeKey(db, "admin", { label: "ops lead" });

    const created = await inject(
      "POST",
      "/api/v1/auth/keys",
      { label: "triage", role: "analyst", expires_in_days: 7 },
      bearer(lead.key),
    );
    expect(created.statusCode).toBe(201);
    const body = created.json() as { id: string; key: string; label: string; role: string; expiresAt: string };
    expect(body).toEqual({
      id: expect.any(String),
      key: expect.stringMatching(/^f0k_/),
      label: "triage",
      role: "analyst",
      expiresAt: new Date(T0 + 7 * DAY).toISOString(),
    });

    const forever = await inject("POST", "/api/v1/auth/keys", { label: "wall", role: "viewer" }, bearer(ADMIN));
    expect(forever.statusCode).toBe(201);
    expect(forever.json()).toMatchObject({ role: "viewer", expiresAt: null });

    const list = await get("/api/v1/auth/keys", bearer(ADMIN));
    expect(list.statusCode).toBe(200);
    const rows = list.json() as Record<string, unknown>[];
    expect(rows.find((r) => r.id === body.id)).toEqual({
      id: body.id,
      label: "triage",
      role: "analyst",
      createdAt: new Date(T0).toISOString(),
      lastUsedAt: null,
      bearerUses: 0,
      expiresAt: new Date(T0 + 7 * DAY).toISOString(),
      createdBy: "ops lead",
    });
    expect(rows.find((r) => r.label === "wall")).toMatchObject({ createdBy: "admin token", expiresAt: null });
    // The raw key and its hash are never listed.
    expect(list.body).not.toContain(body.key);
    expect(list.body).not.toContain("keyHash");

    // The new key carries its role.
    const write = await inject("POST", "/api/v1/tokens", { type: "web_bug" }, bearer(body.key));
    expect(write.statusCode).toBe(403);
    expect(db.select().from(apiKeys).where(eq(apiKeys.id, body.id)).get()?.bearerUses).toBe(1);

    // role is required; unknown fields and roles are refused.
    for (const payload of [
      { label: "x" },
      { label: "x", role: "root" },
      { label: "x", role: "viewer", expires_in_days: 0 },
      { label: "x", role: "viewer", extra: true },
    ]) {
      const res = await inject("POST", "/api/v1/auth/keys", payload, bearer(ADMIN));
      expect(res.statusCode, JSON.stringify(payload)).toBe(400);
    }
  });

  it("me describes the caller", async () => {
    const { db, get, login } = await setup();
    const k = makeKey(db, "analyst", { label: "triage desk" });
    const viaBearer = await get("/api/v1/auth/me", bearer(k.key));
    expect(viaBearer.statusCode).toBe(200);
    expect(meResponseSchema.parse(viaBearer.json())).toEqual({
      kind: "key",
      id: k.id,
      label: "triage desk",
      role: "analyst",
      permissions: ["read", "incidents:triage", "credentials:reveal"],
      expiresAt: null,
      sessionExpiresAt: null,
    });

    const cookie = cookieOf(await login(k.key));
    const viaCookie = await get("/api/v1/auth/me", { cookie });
    expect(viaCookie.json()).toMatchObject({
      kind: "key",
      role: "analyst",
      sessionExpiresAt: new Date(T0 + 12 * HOUR).toISOString(),
    });

    const expiring = makeKey(db, "viewer", { expiresAt: new Date(T0 + DAY).toISOString() });
    expect((await get("/api/v1/auth/me", bearer(expiring.key))).json()).toMatchObject({
      expiresAt: new Date(T0 + DAY).toISOString(),
    });

    expect((await get("/api/v1/auth/me")).statusCode).toBe(401);
  });

  it("me in open mode is the anonymous admin", async () => {
    const { get } = await setup({ openMode: true });
    const res = await get("/api/v1/auth/me");
    expect(res.statusCode).toBe(200);
    expect(meResponseSchema.parse(res.json())).toMatchObject({ kind: "anonymous", role: "admin" });
  });

  it("records the admin token's last use at most once a minute", async () => {
    const { db, get, login } = await setup();
    const lastUsed = () =>
      db.select().from(pipelineState).where(eq(pipelineState.key, "env_admin:last_used")).get()?.value;

    expect(lastUsed()).toBeUndefined();
    await get("/api/v1/tokens", bearer(makeKey(db, "admin").key));
    expect(lastUsed()).toBeUndefined();

    await get("/api/v1/tokens", bearer(ADMIN));
    expect(lastUsed()).toBe(new Date(T0).toISOString());

    clock.t = T0 + 30_000;
    await get("/api/v1/tokens", bearer(ADMIN));
    expect(lastUsed()).toBe(new Date(T0).toISOString());

    clock.t = T0 + 60_001;
    await get("/api/v1/tokens", bearer(ADMIN));
    expect(lastUsed()).toBe(new Date(T0 + 60_001).toISOString());

    // A session opened with the token counts as a use of it.
    const cookie = cookieOf(await login(ADMIN));
    clock.t = T0 + 125_000;
    await get("/api/v1/tokens", { cookie });
    expect(lastUsed()).toBe(new Date(T0 + 125_000).toISOString());
  });
});

describe("parseCookies", () => {
  it("parses cookies by hand", () => {
    expect(parseCookies("a=1; f0_session=xyz; b")).toEqual({ a: "1", f0_session: "xyz" });
    expect(parseCookies("x=" + "a".repeat(5000))).toEqual({});
    expect(parseCookies(undefined)).toEqual({});
  });

  it("splits on the first =, keeps the first of a repeated name, and reads at most 32 pairs", () => {
    expect(parseCookies("a=b=c")).toEqual({ a: "b=c" });
    expect(parseCookies("a=1; a=2")).toEqual({ a: "1" });
    expect(parseCookies("=x; ;  c = 3 ")).toEqual({ c: "3" });
    const many = Array.from({ length: 40 }, (_, i) => `c${i}=${i}`).join("; ");
    const parsed = parseCookies(many);
    expect(Object.keys(parsed)).toHaveLength(32);
    expect(parsed.c32).toBeUndefined();
    expect(Object.getPrototypeOf(parseCookies("__proto__=x"))).toBe(Object.prototype);
  });
});

describe("session owner migration", () => {
  it("keeps key and admin sessions and produces the fresh schema exactly once", () => {
    const db = createDb(":memory:");
    const fresh = createDb(":memory:");
    migrate(db);
    migrate(fresh);
    const key = makeKey(db, "viewer");
    db.run("DROP TABLE sessions");
    db.run(`CREATE TABLE sessions (
      id_hash TEXT PRIMARY KEY,
      key_id TEXT REFERENCES api_keys(id) ON DELETE CASCADE,
      admin_token_hash TEXT,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      source_ip TEXT,
      user_agent TEXT,
      confirmed_at TEXT,
      CONSTRAINT sessions_one_owner CHECK ((key_id IS NULL) <> (admin_token_hash IS NULL))
    )`);
    db.run("CREATE INDEX sessions_expires_idx ON sessions (expires_at)");
    db.run(`INSERT INTO sessions VALUES
      ('k','${key.id}',NULL,'start','end','127.0.0.1','browser','confirmed'),
      ('a',NULL,'hash','start','end',NULL,NULL,NULL)`);
    const rows = () => db.all("SELECT * FROM sessions ORDER BY id_hash");
    const expected = rows().map(row => ({ ...(row as object), user_id: null }));
    const ddl = (source: typeof db) => source.all(
      "SELECT name, sql FROM sqlite_master WHERE tbl_name='sessions' ORDER BY name",
    );
    migrate(db);
    expect(rows()).toEqual(expected);
    expect(ddl(db)).toEqual(ddl(fresh));
    expect(ddl(db)).toContainEqual(expect.objectContaining({ name: "sessions_expires_idx" }));
    const version = db.get("PRAGMA schema_version");
    migrate(db);
    expect(db.get("PRAGMA schema_version")).toEqual(version);
    expect(rows()).toEqual(expected);
    for (const source of [db, fresh]) {
      const id = makeKey(source, "viewer").id;
      const insert = (owner: string) => source.run(
        "INSERT INTO sessions(id_hash,created_at,expires_at,key_id,admin_token_hash) VALUES ('bad','a','b'," + owner + ")",
      );
      expect(() => insert("NULL,NULL")).toThrow(expect.objectContaining({
        cause: expect.objectContaining({ message: expect.stringContaining("sessions_one_owner") }),
      }));
      expect(() => insert(`'${id}','hash'`)).toThrow(expect.objectContaining({
        cause: expect.objectContaining({ message: expect.stringContaining("sessions_one_owner") }),
      }));
    }
    db.delete(apiKeys).where(eq(apiKeys.id, key.id)).run();
    expect(rows()).toEqual(expected.slice(0, 1));
  });
});

it("allows unconfirmed sessions and keeps key login confirmed by default", async () => {
  const { db, login } = await setup();
  const owner = { adminTokenHash: sha256(ADMIN) };
  const meta = { ip: "127.0.0.1", userAgent: undefined };
  const at = (value: string) => findSession(db, value, T0)?.confirmedAt;
  expect(at(openSession(db, owner, meta, T0, false).value)).toBeNull();
  expect(at(openSession(db, owner, meta, T0).value)).toBe(new Date(T0).toISOString());
  const cookie = cookieOf(await login(makeKey(db, "admin").key));
  expect(at(parseCookies(cookie).f0_session!)).toBe(new Date(T0).toISOString());
});

describe("executive exports", () => {
  it("requires read access, reports 28 complete days and serves a private PDF", async () => {
    const { get, db, login } = await setup();
    const k = makeKey(db, "viewer");
    const url = "/api/v1/reports/executive";
    expect((await get(url)).statusCode).toBe(401);
    expect((await get(url + ".pdf")).statusCode).toBe(401);
    const report = await get(url, bearer(k.key));
    expect(report.statusCode).toBe(200);
    expect(report.headers["cache-control"]).toBe("no-store");
    expect(report.json().trend.days).toHaveLength(28);
    expect(report.json()).not.toHaveProperty("topTokens");
    const cookie = cookieOf(await login(k.key));
    const pdf = await get(url + ".pdf", { cookie });
    expect(pdf.headers["content-type"]).toBe("application/pdf");
    expect(pdf.headers["cache-control"]).toBe("no-store");
    expect(pdf.rawPayload.subarray(0, 5).toString()).toBe("%PDF-");
    expect(pdf.headers["content-disposition"]).toMatch(/^attachment;/);
    expect(db.select().from(apiKeys).where(eq(apiKeys.id, k.id)).get()?.bearerUses).toBe(1);
  });
});
