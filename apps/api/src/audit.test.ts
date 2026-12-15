/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { desc, eq, sql } from "drizzle-orm";
import type { FastifyInstance, FastifyRequest, LightMyRequestResponse } from "fastify";
import { auditPageSchema } from "@f0/deception-shared";
import { AUDIT_DETAIL_MAX_BYTES, recordAudit, SYSTEM_ACTOR } from "./audit.js";
import { alertChannels, auditLog } from "./db/schema.js";
import { buildServer } from "./server.js";
import { bearer, makeKey, stripComments } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_AGENT_RELEASE_DIR"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const INTERNAL = "i".repeat(24);

const T0 = Date.parse("2026-12-11T12:00:00.000Z");
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const clock = { t: T0 };

const open: FastifyInstance[] = [];

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
  clock.t = T0;
});

interface Env {
  admin?: boolean;
  internal?: boolean;
  openMode?: boolean;
}

async function setup(env: Env = { admin: true }, beforeReady?: (app: FastifyInstance) => void) {
  if (env.admin) process.env.F0_ADMIN_TOKEN = ADMIN;
  else delete process.env.F0_ADMIN_TOKEN;
  if (env.internal) process.env.F0_INTERNAL_SECRET = INTERNAL;
  else delete process.env.F0_INTERNAL_SECRET;
  if (env.openMode) process.env.F0_OPEN_MODE = "1";
  else delete process.env.F0_OPEN_MODE;

  const built = buildServer({ dbPath: ":memory:", now: () => clock.t });
  open.push(built.app);
  beforeReady?.(built.app);
  await built.app.ready();
  const { app, db, routes } = built;

  const inject = (
    method: "GET" | "POST" | "PATCH" | "DELETE",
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
  const post = (url: string, payload: unknown, headers: Record<string, string> = {}) =>
    inject("POST", url, payload, headers);
  /** audit_log, newest first. */
  const rows = () => db.select().from(auditLog).orderBy(desc(auditLog.id)).all();
  const count = () => rows().length;
  return { app, db, routes, inject, get, post, rows, count };
}

/** A gateway event the web_bug token's own rule matches (only an agent's report skips the rule). */
function pixelEvent(tokenId: string): Record<string, unknown> {
  return {
    kind: "http",
    tokenHint: tokenId,
    timestamp: new Date().toISOString(),
    sourceIp: "198.51.100.7",
    http: { method: "GET", host: `${tokenId}.tokens.example.com`, path: `/${tokenId}/pixel.gif` },
  };
}

/** The `name=value` part of a response's Set-Cookie header. */
function cookieOf(res: LightMyRequestResponse): string {
  const header = res.headers["set-cookie"];
  return String(Array.isArray(header) ? header[0] : header).split(";")[0] ?? "";
}

describe("what is recorded", () => {
  it("records a write with its actor, target and outcome", async () => {
    const { db, post, rows } = await setup();
    const k = makeKey(db, "operator", { label: "ops-1" });
    const res = await post("/api/v1/tokens", { type: "web_bug" }, bearer(k.key));
    expect(res.statusCode).toBe(201);
    expect(rows()[0]).toMatchObject({
      actorKind: "key",
      actorId: k.id,
      actorLabel: "ops-1",
      role: "operator",
      action: "token.create",
      targetType: "token",
      targetId: (res.json() as { id: string }).id,
      outcome: "ok",
    });
    expect(rows()[0]?.sourceIp).toBeTruthy();
  });

  it("defaults the target to the route's :id", async () => {
    const { db, post, inject, rows } = await setup();
    const k = makeKey(db, "operator");
    const id = (await post("/api/v1/tokens", { type: "web_bug" }, bearer(k.key))).json<{ id: string }>().id;
    const res = await inject("PATCH", `/api/v1/tokens/${id}/status`, { status: "paused" }, bearer(k.key));
    expect(res.statusCode).toBe(200);
    expect(rows()[0]).toMatchObject({ action: "token.status", targetType: "token", targetId: id, outcome: "ok" });
  });

  it("records every 403", async () => {
    const { db, post, rows } = await setup();
    const k = makeKey(db, "viewer", { label: "eyes" });
    const res = await post("/api/v1/tokens", { type: "web_bug" }, bearer(k.key));
    expect(res.statusCode).toBe(403);
    expect(rows()[0]).toMatchObject({
      actorKind: "key",
      actorId: k.id,
      actorLabel: "eyes",
      role: "viewer",
      action: "token.create",
      outcome: "denied",
      detail: { method: "POST", route: "/api/v1/tokens", reason: "permission", permission: "tokens:write" },
    });
  });

  it("records a cross-site refusal", async () => {
    const { db, post, rows } = await setup();
    const k = makeKey(db, "operator");
    const cookie = cookieOf(await post("/api/v1/auth/login", { key: k.key }));
    const res = await post("/api/v1/tokens", { type: "web_bug" }, { cookie, "sec-fetch-site": "cross-site" });
    expect(res.statusCode).toBe(403);
    expect(res.json()).toEqual({ error: "cross_site" });
    expect(rows()[0]).toMatchObject({
      actorKind: "key",
      actorId: k.id,
      action: "token.create",
      outcome: "denied",
      detail: { method: "POST", route: "/api/v1/tokens", reason: "cross_site", permission: "tokens:write" },
    });
  });

  it("records a failed write as error", async () => {
    const { db, post, rows } = await setup();
    const k = makeKey(db, "operator");
    const res = await post("/api/v1/tokens", { type: "nope" }, bearer(k.key));
    expect(res.statusCode).toBe(400);
    expect(rows()[0]).toMatchObject({ action: "token.create", outcome: "error", actorId: k.id });
  });

  it("does not record reads", async () => {
    const { db, get, count } = await setup();
    const k = makeKey(db, "operator");
    const before = count();
    for (const url of ["/api/v1/tokens", "/api/v1/incidents", "/api/v1/auth/me", "/api/v1/auth/keys"]) {
      expect((await get(url, bearer(k.key))).statusCode, url).toBe(200);
    }
    expect(count()).toBe(before);
  });

  it("records sign-in, failed sign-in and sign-out", async () => {
    const { db, post, rows } = await setup();
    const k = makeKey(db, "analyst", { label: "desk" });

    const signedIn = await post("/api/v1/auth/login", { key: k.key });
    expect(signedIn.statusCode).toBe(204);
    const cookie = cookieOf(signedIn);
    expect(rows()[0]).toMatchObject({ action: "auth.login", outcome: "ok", actorKind: "key", actorId: k.id });

    const tried = `f0k_${randomBytes(24).toString("base64url")}`;
    expect((await post("/api/v1/auth/login", { key: tried })).statusCode).toBe(401);
    const failed = rows()[0];
    expect(failed).toMatchObject({ action: "auth.login_failed", outcome: "denied", actorKind: "anonymous" });
    expect(failed?.sourceIp).toBeTruthy();
    expect(JSON.stringify(failed)).not.toContain(tried);

    expect((await post("/api/v1/auth/login", { nope: 1 })).statusCode).toBe(401);
    expect(rows()[0]).toMatchObject({ action: "auth.login_failed", actorKind: "anonymous" });

    expect((await post("/api/v1/auth/logout", {}, { cookie })).statusCode).toBe(204);
    expect(rows()[0]).toMatchObject({ action: "auth.logout", outcome: "ok", actorKind: "key", actorId: k.id });

    const all = JSON.stringify(rows());
    expect(all).not.toContain(k.key);
    expect(all).not.toContain(cookie.slice("f0_session=".length));
  });

  it("records the admin token's sign-in as env_admin", async () => {
    const { post, rows } = await setup();
    expect((await post("/api/v1/auth/login", { key: ADMIN })).statusCode).toBe(204);
    expect(rows()[0]).toMatchObject({ action: "auth.login", actorKind: "env_admin", role: "admin" });
    expect(JSON.stringify(rows())).not.toContain(ADMIN);
  });

  it("records an expired key once an hour", async () => {
    const { db, get, rows } = await setup();
    const k = makeKey(db, "operator", { expiresAt: new Date(T0 - DAY).toISOString() });
    const expiredUses = () => rows().filter((r) => r.action === "key.expired_use");
    for (let i = 0; i < 3; i++) expect((await get("/api/v1/tokens", bearer(k.key))).statusCode).toBe(401);
    expect(expiredUses()).toHaveLength(1);
    expect(expiredUses()[0]).toMatchObject({ actorKind: "key", actorId: k.id, outcome: "denied" });
    expect(expiredUses()[0]?.sourceIp).toBeTruthy();
    clock.t += HOUR;
    expect((await get("/api/v1/tokens", bearer(k.key))).statusCode).toBe(401);
    expect(expiredUses()).toHaveLength(2);
    expect(JSON.stringify(rows())).not.toContain(k.key);
  });

  it("records open mode at start", async () => {
    const { rows } = await setup({ openMode: true });
    const events = rows().filter((r) => r.action === "system.open_mode");
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ actorKind: "system", outcome: "ok" });
  });

  it("records no open-mode event when credentials exist", async () => {
    const { rows } = await setup({ admin: true, openMode: true });
    expect(rows().filter((r) => r.action === "system.open_mode")).toHaveLength(0);
  });

  it("records an open-mode write as anonymous", async () => {
    const { post, rows } = await setup({ openMode: true });
    expect((await post("/api/v1/tokens", { type: "web_bug" })).statusCode).toBe(201);
    expect(rows()[0]).toMatchObject({ action: "token.create", actorKind: "anonymous", outcome: "ok" });
  });

  it("records a console principal's incident report, and not the gateway's", async () => {
    const { db, post, rows, count } = await setup({ admin: true, internal: true });
    const k = makeKey(db, "operator");
    const tokenId = (await post("/api/v1/tokens", { type: "web_bug" }, bearer(k.key))).json<{ id: string }>().id;

    const res = await post("/api/v1/incidents", { tokenId, event: pixelEvent(tokenId) }, bearer(k.key));
    expect(res.statusCode).toBe(201);
    expect(rows()[0]).toMatchObject({
      action: "incident.create",
      actorId: k.id,
      outcome: "ok",
      targetType: "incident",
      targetId: res.json<{ id: string }>().id,
    });

    const before = count();
    const gw = await post("/api/v1/incidents", { tokenId, event: pixelEvent(tokenId) }, bearer(INTERNAL));
    expect(gw.statusCode).toBe(201);
    expect(count()).toBe(before);

    const viewer = makeKey(db, "viewer");
    expect((await post("/api/v1/incidents", { tokenId, event: pixelEvent(tokenId) }, bearer(viewer.key))).statusCode).toBe(403);
    expect(rows()[0]).toMatchObject({
      action: "auth.forbidden",
      outcome: "denied",
      actorId: viewer.id,
      detail: { reason: "permission", permission: "tokens:write" },
    });
  });

  it("does not record open mode's unauthenticated incident reports, which may be the gateway's", async () => {
    const { post, count } = await setup({ openMode: true });
    const tokenId = (await post("/api/v1/tokens", { type: "web_bug" })).json<{ id: string }>().id;
    const before = count();
    expect((await post("/api/v1/incidents", { tokenId, event: pixelEvent(tokenId) })).statusCode).toBe(201);
    expect(count()).toBe(before);
  });

  it("never copies a request body into detail", async () => {
    const { post, rows } = await setup();
    const secret = randomBytes(16).toString("hex");
    const res = await post(
      "/api/v1/alert-channels",
      { kind: "webhook", label: "hook", config: { url: "https://hook.example.com/x", secret } },
      bearer(ADMIN),
    );
    expect(res.statusCode).toBe(201);
    expect(rows()[0]).toMatchObject({ action: "channel.create", targetType: "channel", targetId: res.json<{ id: string }>().id });

    const created = await post("/api/v1/auth/keys", { label: "new", role: "viewer" }, bearer(ADMIN));
    expect(created.statusCode).toBe(201);
    const { id, key } = created.json<{ id: string; key: string }>();
    expect(rows()[0]).toMatchObject({ action: "key.create", targetType: "key", targetId: id });

    const all = JSON.stringify(rows());
    expect(all).not.toContain(secret);
    expect(all).not.toContain(key);
    expect(all).not.toContain(ADMIN);
  });

  it("names the new row as the target of every create", async () => {
    const { post, rows } = await setup();
    const creates: [string, unknown, string, string][] = [
      ["/api/v1/enrollment-tokens", { label: "e" }, "enrollment_token.create", "enrollment_token"],
      ["/api/v1/release-keys", { label: "r" }, "release_key.create", "release_key"],
    ];
    for (const [url, payload, action, targetType] of creates) {
      const res = await post(url, payload, bearer(ADMIN));
      expect(res.statusCode, url).toBe(201);
      expect(rows()[0], url).toMatchObject({ action, targetType, targetId: res.json<{ id: string }>().id });
    }
  });

  it("a failed audit write never admits a refused request", async () => {
    const { db, post, get } = await setup();
    const viewer = makeKey(db, "viewer");
    const expired = makeKey(db, "admin", { expiresAt: new Date(T0 - DAY).toISOString() });
    db.run(sql`DROP TABLE audit_log`);
    expect((await post("/api/v1/tokens", { type: "web_bug" }, bearer(viewer.key))).statusCode).toBe(403);
    expect((await get("/api/v1/tokens", bearer(expired.key))).statusCode).toBeGreaterThanOrEqual(400);
    expect((await post("/api/v1/auth/login", { key: "f0k_wrong" })).statusCode).toBeGreaterThanOrEqual(400);
  });
});

describe("a row's detail is bounded", () => {
  const write = (db: Parameters<typeof recordAudit>[0], detail: Record<string, unknown>) =>
    recordAudit(db, { actor: SYSTEM_ACTOR, action: "system.retention", outcome: "ok", detail }, new Date(T0));

  it("a detail over 4 KiB is replaced by its size", async () => {
    const { db, rows } = await setup();
    expect(AUDIT_DETAIL_MAX_BYTES).toBe(4096);
    // {"note":"…"} is 11 bytes around the text.
    const atCap = { note: "x".repeat(AUDIT_DETAIL_MAX_BYTES - 11) };
    write(db, atCap);
    expect(rows()[0]?.detail).toEqual(atCap);
    write(db, { note: "x".repeat(AUDIT_DETAIL_MAX_BYTES - 10) });
    expect(rows()[0]?.detail).toEqual({ truncated: true, bytes: AUDIT_DETAIL_MAX_BYTES + 1 });
    // Counted in bytes, not characters.
    write(db, { note: "é".repeat(AUDIT_DETAIL_MAX_BYTES / 2) });
    expect(rows()[0]?.detail).toEqual({ truncated: true, bytes: AUDIT_DETAIL_MAX_BYTES + 11 });
  });

  it("an over-long keyId or certId is refused and leaves no large row", async () => {
    // An existing release directory, so the routes get as far as the id.
    process.env.F0_AGENT_RELEASE_DIR = tmpdir();
    const { db, post, rows } = await setup();
    const admin = bearer(ADMIN);
    for (const [url, body] of [
      ["/api/v1/agent-releases/sign", { keyId: "k".repeat(65) }],
      ["/api/v1/agent-releases/sign", { keyId: "k".repeat(1_000_000) }],
      ["/api/v1/agent-releases/codesign", { certId: "c".repeat(65) }],
      ["/api/v1/agent-releases/codesign", { certId: "c".repeat(1_000_000) }],
    ] as const) {
      const res = await post(url, body, admin);
      expect(res.statusCode, url).toBe(400);
      expect(res.body.length, url).toBeLessThan(1024);
    }
    await sleep(20);
    const stored = db.all<{ n: number }>(sql`SELECT max(length(detail)) AS n FROM audit_log`);
    expect(stored[0]?.n).toBeLessThan(200);
    expect(rows().filter((r) => r.action === "release.sign")).toHaveLength(2);
    // An id of the longest length allowed reaches the lookup.
    const ok = await post("/api/v1/agent-releases/sign", { keyId: "k".repeat(64) }, admin);
    expect(ok.statusCode).toBe(400);
    expect(ok.body).not.toMatch(/Too big/);
  });
});

describe("GET /api/v1/audit", () => {
  const page = (res: LightMyRequestResponse) => auditPageSchema.parse(res.json());

  it("lists newest first with keyset paging", async () => {
    const { post, get, rows } = await setup();
    for (let i = 0; i < 5; i++) {
      expect((await post("/api/v1/tokens", { type: "web_bug" }, bearer(ADMIN))).statusCode).toBe(201);
    }
    const newest = rows()[0]?.id;
    const first = await get("/api/v1/audit?limit=2", bearer(ADMIN));
    expect(first.statusCode).toBe(200);
    const p1 = page(first);
    expect(p1.entries.map((e) => e.id)).toEqual([newest, (newest ?? 0) - 1]);
    expect(p1.nextBefore).toBe(p1.entries[1]?.id);

    const p2 = page(await get(`/api/v1/audit?limit=2&before=${p1.nextBefore}`, bearer(ADMIN)));
    expect(p2.entries.map((e) => e.id)).toEqual([(newest ?? 0) - 2, (newest ?? 0) - 3]);
    expect(p2.entries.every((e) => e.action === "token.create")).toBe(true);

    const last = page(await get(`/api/v1/audit?limit=200`, bearer(ADMIN)));
    expect(last.nextBefore).toBeNull();
  });

  it("filters by action, actor, outcome and time", async () => {
    const { db, post, get } = await setup();
    const ops = makeKey(db, "operator", { label: "ops-2" });
    const viewer = makeKey(db, "viewer", { label: "eyes-2" });
    expect((await post("/api/v1/tokens", { type: "web_bug" }, bearer(ops.key))).statusCode).toBe(201);
    clock.t = T0 + HOUR;
    expect((await post("/api/v1/tokens", { type: "web_bug" }, bearer(viewer.key))).statusCode).toBe(403);
    expect((await post("/api/v1/enrollment-tokens", { label: "e" }, bearer(ops.key))).statusCode).toBe(201);
    clock.t = T0 + 2 * HOUR;

    const list = async (query: string) => {
      const res = await get(`/api/v1/audit?${query}`, bearer(ADMIN));
      expect(res.statusCode, query).toBe(200);
      return page(res).entries;
    };
    const byAction = await list("action=token.create");
    expect(byAction).toHaveLength(2);
    expect(byAction.every((e) => e.action === "token.create")).toBe(true);

    expect((await list("actor=ops-2")).map((e) => e.action)).toEqual(["enrollment_token.create", "token.create"]);
    expect((await list(`actor=${viewer.id}`)).map((e) => e.actorLabel)).toEqual(["eyes-2"]);

    const denied = await list("outcome=denied");
    expect(denied).toHaveLength(1);
    expect(denied[0]).toMatchObject({ actorId: viewer.id, action: "token.create" });

    const mid = new Date(T0 + HOUR / 2).toISOString();
    const late = await list(`since=${mid}&action=token.create`);
    expect(late.map((e) => e.outcome)).toEqual(["denied"]);
    const early = await list(`until=${mid}&action=token.create`);
    expect(early.map((e) => e.outcome)).toEqual(["ok"]);
  });

  it("refuses a limit above 200", async () => {
    const { get } = await setup();
    expect((await get("/api/v1/audit?limit=201", bearer(ADMIN))).statusCode).toBe(400);
    expect((await get("/api/v1/audit?limit=0", bearer(ADMIN))).statusCode).toBe(400);
    expect((await get("/api/v1/audit?action=nope", bearer(ADMIN))).statusCode).toBe(400);
    expect((await get("/api/v1/audit?limit=200", bearer(ADMIN))).statusCode).toBe(200);
  });

  it("only an admin reads the audit log, and reading it is recorded", async () => {
    const { db, get, rows } = await setup();
    const ops = makeKey(db, "operator");
    const admin = makeKey(db, "admin");
    expect((await get("/api/v1/audit", bearer(ops.key))).statusCode).toBe(403);
    expect(rows()[0]).toMatchObject({ action: "audit.view", outcome: "denied", actorId: ops.id });
    expect((await get("/api/v1/audit", bearer(admin.key))).statusCode).toBe(200);
    expect(rows()[0]).toMatchObject({ action: "audit.view", outcome: "ok", actorId: admin.id });
  });

  it("offers no way to change or delete a row", async () => {
    const { routes } = await setup();
    const audit = routes.filter((r) => r.url.startsWith("/api/v1/audit"));
    expect(audit.map((r) => `${r.method} ${r.url}`)).toEqual(expect.arrayContaining(["GET /api/v1/audit"]));
    expect(audit.map((r) => r.method)).toEqual(expect.not.arrayContaining(["POST", "PUT", "PATCH", "DELETE"]));
  });
});

/** A promise and the function that settles it. */
function deferred(): { promise: Promise<void>; resolve: () => void } {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("each request writes its row exactly once", () => {
  it("records a write whose client went away before the handler finished", async () => {
    const entered = deferred();
    const release = deferred();
    const { app, db, post, rows } = await setup({ admin: true }, (a) => {
      // Holds the DELETE open past the client's disconnect.
      a.addHook("preHandler", async (request) => {
        if (request.method !== "DELETE") return;
        entered.resolve();
        await release.promise;
      });
    });
    const k = makeKey(db, "operator", { label: "leaver" });
    const created = await post(
      "/api/v1/alert-channels",
      { kind: "webhook", label: "gone", config: { url: "https://hook.example.com/x" } },
      bearer(k.key),
    );
    expect(created.statusCode).toBe(201);
    const id = created.json<{ id: string }>().id;

    await app.listen({ port: 0, host: "127.0.0.1" });
    const address = app.server.address();
    if (address === null || typeof address === "string") throw new Error("no listening port");
    const socket = net.connect(address.port, "127.0.0.1");
    socket.on("error", () => {});
    socket.write(
      `DELETE /api/v1/alert-channels/${id} HTTP/1.1\r\nhost: localhost\r\n` +
        `authorization: Bearer ${k.key}\r\ncontent-length: 0\r\n\r\n`,
    );
    await entered.promise;
    socket.destroy();
    await sleep(50);
    release.resolve();

    const gone = () => db.select().from(alertChannels).where(eq(alertChannels.id, id)).get() === undefined;
    for (let i = 0; i < 100 && !gone(); i++) await sleep(10);
    expect(gone()).toBe(true);
    await sleep(50);
    const deletes = rows().filter((r) => r.action === "channel.delete");
    expect(deletes).toHaveLength(1);
    expect(deletes[0]).toMatchObject({ outcome: "ok", actorId: k.id, targetType: "channel", targetId: id });
  });

  it("writes one row, not two, for a completed write and for a refusal", async () => {
    const { db, post, count } = await setup();
    const ops = makeKey(db, "operator");
    const viewer = makeKey(db, "viewer");
    let before = count();
    expect((await post("/api/v1/tokens", { type: "web_bug" }, bearer(ops.key))).statusCode).toBe(201);
    await sleep(20);
    expect(count()).toBe(before + 1);
    before = count();
    expect((await post("/api/v1/tokens", { type: "web_bug" }, bearer(viewer.key))).statusCode).toBe(403);
    await sleep(20);
    expect(count()).toBe(before + 1);
  });

  it("records a handler that throws as one error row", async () => {
    const { db, post, rows, count } = await setup({ admin: true }, (a) => {
      a.post("/api/v1/throws-test", { config: { permission: "tokens:write", audit: "token.update" } }, async () => {
        throw new Error("handler failed");
      });
    });
    const k = makeKey(db, "operator");
    const before = count();
    expect((await post("/api/v1/throws-test", {}, bearer(k.key))).statusCode).toBe(500);
    await sleep(20);
    expect(count()).toBe(before + 1);
    expect(rows()[0]).toMatchObject({ action: "token.update", outcome: "error", actorId: k.id, detail: { status: 500 } });
  });

  it("logs a failed row write at error level and leaves the response alone", async () => {
    const logged: unknown[][] = [];
    const { db, post } = await setup({ admin: true }, (a) => {
      a.addHook("onRequest", async (request: FastifyRequest) => {
        const log = request.log;
        request.log = Object.create(log, {
          error: { value: (...args: unknown[]) => logged.push(args) },
        }) as typeof log;
      });
    });
    const k = makeKey(db, "operator");
    db.run(sql`DROP TABLE audit_log`);
    const secret = randomBytes(16).toString("hex");
    const res = await post(
      "/api/v1/alert-channels",
      { kind: "webhook", label: "hook", config: { url: "https://hook.example.com/x", secret } },
      bearer(k.key),
    );
    expect(res.statusCode).toBe(201);
    await sleep(20);
    const failures = logged.filter((args) => args[1] === "audit log write failed");
    expect(failures).toHaveLength(1);
    expect(failures[0]?.[0]).toMatchObject({ action: "channel.create", route: "/api/v1/alert-channels" });
    expect(JSON.stringify(logged)).not.toContain(secret);
  });
});

describe("a success that writes no audit row", () => {
  it("is claimed (request.audit.unchanged) only by the known-network and suppression edits", () => {
    // A handler that set the flag before a write would hide a change from the
    // audit log. The flag is a syntactic claim checked here: each place that
    // sets it is named by the route declared before it in its file.
    const src = path.dirname(fileURLToPath(import.meta.url));
    const claims: string[] = [];
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts")) {
          const text = stripComments(readFileSync(full, "utf8"));
          for (const m of text.matchAll(/\baudit\s*\.\s*unchanged\s*=(?!=)|\baudit\s*=\s*\{[^}]*\bunchanged\b/g)) {
            const routes = [...text.slice(0, m.index).matchAll(/\bapp\s*\.\s*(get|post|patch|put|delete)\(\s*"([^"]+)"/g)];
            const last = routes.at(-1);
            claims.push(last ? `${last[1]?.toUpperCase()} ${last[2]}` : `${path.relative(src, full)}: outside a route`);
          }
        }
      }
    };
    walk(src);
    expect(claims.sort()).toEqual(["PATCH /api/v1/known-networks/:id", "PATCH /api/v1/suppressions/:id"]);
  });
});
