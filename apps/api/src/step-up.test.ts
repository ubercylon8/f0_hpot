/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHash, randomBytes, randomInt } from "node:crypto";
import { Writable } from "node:stream";
import type Database from "better-sqlite3";
import { asc, eq } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { STEP_UP_WINDOW_MS } from "@f0/deception-shared";
import type { Db } from "./db/index.js";
import { apiKeys, auditLog, pipelineState, sessions } from "./db/schema.js";
import { buildServer } from "./server.js";
import { agentEvent, agentFixture, bearer, makeKey } from "./test-helpers.js";

// Step-up: a console session must have confirmed its key within the last
// five minutes before a credentials:reveal route answers. Bearer callers
// (MCP, scripts) are never asked.

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_OPEN_MODE",
  "F0_ENROLLMENT_TOKEN",
  "F0_MASTER_KEY",
  "F0_GATEWAY_ORIGIN",
  "F0_TOKEN_DOMAINS",
  "F0_AGENT_RELEASE_DIR",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const draw = (alphabet: string, n: number) => Array.from({ length: n }, () => alphabet[randomInt(alphabet.length)]).join("");
const awsArm = () => ({ accessKeyId: "AK" + "IA" + draw(B32, 16), secretAccessKey: draw(B64, 40) });

const T0 = Date.parse("2026-12-13T09:00:00.000Z");
const SECOND = 1000;
const MINUTE = 60 * SECOND;
const clock = { t: T0 };

const open: FastifyInstance[] = [];

beforeEach(() => {
  for (const v of ENV) delete process.env[v];
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
  process.env.F0_GATEWAY_ORIGIN = "https://ingest.example.com";
  process.env.F0_TOKEN_DOMAINS = "tokens.example.com,ingest.example.com";
  clock.t = T0;
});

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

async function setup() {
  // The server's log goes nowhere: these tests read answers and audit rows.
  const logStream = new Writable({ write: (_chunk, _enc, cb) => cb() });
  const built = buildServer({ dbPath: ":memory:", now: () => clock.t, logStream });
  open.push(built.app);
  await built.app.ready();
  return built;
}

/** Sign in with `key`: the headers a same-origin console request carries, and the cookie value. */
async function signIn(app: FastifyInstance, key: string): Promise<{ headers: Record<string, string>; value: string }> {
  const res = await app.inject({ method: "POST", url: "/api/v1/auth/login", payload: { key } });
  const cookie = String(res.headers["set-cookie"]).split(";")[0] ?? "";
  if (!cookie.startsWith("f0_session=")) throw new Error(`login answered ${res.statusCode} without a session`);
  return { headers: { cookie, "sec-fetch-site": "same-origin" }, value: cookie.slice("f0_session=".length) };
}

const stepUp = (app: FastifyInstance, headers: Record<string, string>, key: unknown) =>
  app.inject({ method: "POST", url: "/api/v1/auth/step-up", headers, payload: { key } });

const audits = (db: Db, action: string) =>
  db
    .select({
      outcome: auditLog.outcome,
      actorId: auditLog.actorId,
      actorKind: auditLog.actorKind,
      targetType: auditLog.targetType,
      targetId: auditLog.targetId,
      detail: auditLog.detail,
    })
    .from(auditLog)
    .where(eq(auditLog.action, action))
    .orderBy(asc(auditLog.id))
    .all();

const client = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

const STEP_UP_REQUIRED = {
  error: "step_up_required",
  message: "Confirm your access key to continue: this session last confirmed it more than 5 minutes ago.",
};

function expectAsked(res: LightMyRequestResponse, secret: string): void {
  expect(res.statusCode, res.body).toBe(401);
  expect(res.json()).toEqual(STEP_UP_REQUIRED);
  expect(res.body).not.toContain(secret);
}

/** An incident with a captured password, reported by an agent; its id and the password. */
async function capturedIncident(app: FastifyInstance): Promise<{ id: string; pw: string }> {
  const pw = `pw-${randomBytes(6).toString("hex")}`;
  const agent = await agentFixture(app, { admin: bearer(ADMIN) });
  const tokenId = await agent.sensorToken();
  const res = await agent.report({
    tokenId,
    severity: "high",
    event: agentEvent(tokenId, { event: "credential_attempt", user: "root", password: pw }),
  });
  expect(res.statusCode, res.body).toBe(201);
  return { id: (res.json() as { id: string }).id, pw };
}

const revealIncident = (app: FastifyInstance, id: string, headers: Record<string, string>) =>
  app.inject({ method: "POST", url: `/api/v1/incidents/${id}/reveal`, headers, payload: {} });

describe("step-up for the incident reveal", () => {
  it("a session reveals within 5 minutes of signing in, and is asked after", async () => {
    const { app, db } = await setup();
    const { id, pw } = await capturedIncident(app);
    const analyst = makeKey(db, "analyst");
    const { headers } = await signIn(app, analyst.key);

    clock.t = T0 + 4 * MINUTE + 59 * SECOND;
    const early = await revealIncident(app, id, headers);
    expect(early.statusCode, early.body).toBe(200);
    expect(early.json()).toEqual({ secrets: { password: pw } });

    clock.t = T0 + 5 * MINUTE + SECOND;
    expectAsked(await revealIncident(app, id, headers), pw);
    const refused = audits(db, "credential.reveal").filter((r) => r.outcome === "denied");
    expect(refused).toHaveLength(1);
    expect(refused[0]).toMatchObject({ actorKind: "key", actorId: analyst.id, detail: { reason: "step_up" } });
    expect(JSON.stringify(audits(db, "credential.reveal"))).not.toContain(pw);
    // The refusal names the incident as the reveal's own row does: a filter on it finds both.
    expect(audits(db, "credential.reveal").map((r) => [r.outcome, r.targetType, r.targetId])).toEqual([
      ["ok", "incident", id],
      ["denied", "incident", id],
    ]);
  });

  it("the session's own key confirms it for another 5 minutes", async () => {
    const { app, db } = await setup();
    const { id, pw } = await capturedIncident(app);
    const analyst = makeKey(db, "analyst");
    const { headers } = await signIn(app, analyst.key);
    clock.t = T0 + 20 * MINUTE;
    expectAsked(await revealIncident(app, id, headers), pw);

    const confirmed = await stepUp(app, headers, analyst.key);
    expect(confirmed.statusCode, confirmed.body).toBe(204);
    expect(audits(db, "auth.step_up")).toEqual([
      { outcome: "ok", actorId: analyst.id, actorKind: "key", targetType: null, targetId: null, detail: null },
    ]);
    expect(JSON.stringify(audits(db, "auth.step_up"))).not.toContain(analyst.key);
    expect((await revealIncident(app, id, headers)).statusCode).toBe(200);

    clock.t = T0 + 20 * MINUTE + STEP_UP_WINDOW_MS;
    expect((await revealIncident(app, id, headers)).statusCode).toBe(200);
    clock.t = T0 + 20 * MINUTE + STEP_UP_WINDOW_MS + SECOND;
    expectAsked(await revealIncident(app, id, headers), pw);
  });

  it("another key of the same role does not confirm the session", async () => {
    const { app, db } = await setup();
    const { id, pw } = await capturedIncident(app);
    const analyst = makeKey(db, "analyst");
    const other = makeKey(db, "analyst");
    const { headers } = await signIn(app, analyst.key);
    clock.t = T0 + 10 * MINUTE;

    for (const key of [other.key, ADMIN, `f0k_${"x".repeat(40)}`]) {
      const res = await stepUp(app, headers, key);
      expect(res.statusCode).toBe(401);
      expect(res.json()).toEqual({
        error: "step_up_failed",
        message: "That is not the key this session was signed in with.",
      });
    }
    const failed = audits(db, "auth.step_up_failed");
    expect(failed).toHaveLength(3);
    expect(failed.every((r) => r.outcome === "denied" && r.actorId === analyst.id)).toBe(true);
    expect(JSON.stringify(failed)).not.toContain(other.key);
    expect(audits(db, "auth.step_up")).toEqual([]);
    expectAsked(await revealIncident(app, id, headers), pw);
  });

  it("the admin token confirms an admin-token session", async () => {
    const { app, db } = await setup();
    const { id } = await capturedIncident(app);
    const { headers } = await signIn(app, ADMIN);
    clock.t = T0 + 10 * MINUTE;
    expect((await revealIncident(app, id, headers)).statusCode).toBe(401);
    const wrong = await stepUp(app, headers, makeKey(db, "admin").key);
    expect(wrong.statusCode).toBe(401);
    expect(wrong.json()).toMatchObject({ error: "step_up_failed" });
    expect((await stepUp(app, headers, ADMIN)).statusCode).toBe(204);
    expect(audits(db, "auth.step_up")).toMatchObject([{ outcome: "ok", actorKind: "env_admin" }]);
    expect((await revealIncident(app, id, headers)).statusCode).toBe(200);
  });

  it("step-up needs a live session, a same-origin request and a key", async () => {
    const { app, db } = await setup();
    const analyst = makeKey(db, "analyst");
    const { headers } = await signIn(app, analyst.key);

    // No session: a bearer is no session to confirm.
    const none = await stepUp(app, bearer(analyst.key), analyst.key);
    expect(none.statusCode).toBe(401);
    expect(none.json()).toMatchObject({ message: "authentication required" });
    expect((await stepUp(app, { cookie: "f0_session=gone", "sec-fetch-site": "same-origin" }, analyst.key)).statusCode).toBe(401);

    const crossSite = await stepUp(app, { ...headers, "sec-fetch-site": "cross-site" }, analyst.key);
    expect(crossSite.statusCode).toBe(403);
    expect(crossSite.json()).toEqual({ error: "cross_site" });
    const noOrigin = await stepUp(app, { cookie: headers.cookie ?? "" }, analyst.key);
    expect(noOrigin.statusCode).toBe(403);

    expect((await stepUp(app, headers, "")).statusCode).toBe(400);
    expect((await stepUp(app, headers, "k".repeat(257))).statusCode).toBe(400);
    expect((await stepUp(app, headers, 42)).statusCode).toBe(400);
    expect(audits(db, "auth.step_up")).toEqual([]);
    expect(audits(db, "auth.step_up_failed")).toEqual([]);

    // The session ends: step-up no longer finds it.
    clock.t = T0 + 13 * 60 * MINUTE;
    expect((await stepUp(app, headers, analyst.key)).statusCode).toBe(401);
  });

  it("a step-up does not lengthen the session", async () => {
    const { app, db } = await setup();
    const analyst = makeKey(db, "analyst");
    const { headers } = await signIn(app, analyst.key);
    clock.t = T0 + 11 * 60 * MINUTE;
    expect((await stepUp(app, headers, analyst.key)).statusCode).toBe(204);
    clock.t = T0 + 12 * 60 * MINUTE + SECOND;
    const after = await app.inject({ method: "GET", url: "/api/v1/auth/me", headers });
    expect(after.statusCode).toBe(401);
    expect(after.json()).toMatchObject({ message: "authentication required" });
  });

  it("a step-up with someone else's key or the admin token records no use of them", async () => {
    const { app, db } = await setup();
    const analyst = makeKey(db, "analyst");
    const other = makeKey(db, "analyst");
    const { headers } = await signIn(app, analyst.key);
    clock.t = T0 + 10 * MINUTE;
    for (const key of [other.key, ADMIN]) expect((await stepUp(app, headers, key)).statusCode).toBe(401);
    expect(db.select({ at: apiKeys.lastUsedAt }).from(apiKeys).where(eq(apiKeys.id, other.id)).get()).toEqual({ at: null });
    expect(db.select().from(pipelineState).where(eq(pipelineState.key, "env_admin:last_used")).all()).toEqual([]);
  });

  it("the 11th step-up in a minute is 429", async () => {
    const { app, db } = await setup();
    const analyst = makeKey(db, "analyst");
    const other = makeKey(db, "analyst");
    const { headers } = await signIn(app, analyst.key);
    for (let i = 0; i < 10; i++) expect((await stepUp(app, headers, other.key)).statusCode).toBe(401);
    expect((await stepUp(app, headers, analyst.key)).statusCode).toBe(429);
  });

  it("a bearer key reveals at any age, never asked", async () => {
    const { app, db } = await setup();
    const { id } = await capturedIncident(app);
    const analyst = makeKey(db, "analyst");
    for (const at of [T0, T0 + 6 * MINUTE, T0 + 30 * 24 * 60 * MINUTE]) {
      clock.t = at;
      expect((await revealIncident(app, id, bearer(analyst.key))).statusCode).toBe(200);
      expect((await revealIncident(app, id, bearer(ADMIN))).statusCode).toBe(200);
    }
    expect(audits(db, "credential.reveal").every((r) => r.outcome === "ok")).toBe(true);
  });

  it("a session from before the upgrade (confirmed_at null) is asked at once", async () => {
    const { app, db } = await setup();
    const { id, pw } = await capturedIncident(app);
    const analyst = makeKey(db, "analyst");
    const { headers, value } = await signIn(app, analyst.key);
    const idHash = createHash("sha256").update(value, "utf8").digest("hex");
    client(db).prepare("UPDATE sessions SET confirmed_at = NULL WHERE id_hash = ?").run(idHash);
    expectAsked(await revealIncident(app, id, headers), pw);
    expect((await stepUp(app, headers, analyst.key)).statusCode).toBe(204);
    expect(db.select({ c: sessions.confirmedAt }).from(sessions).where(eq(sessions.idHash, idHash)).get()).toEqual({
      c: new Date(T0).toISOString(),
    });
    expect((await revealIncident(app, id, headers)).statusCode).toBe(200);
  });

  it("a confirmation that does not parse, or one still ahead, is no confirmation", async () => {
    const { app, db } = await setup();
    const { id, pw } = await capturedIncident(app);
    const analyst = makeKey(db, "analyst");
    const { headers } = await signIn(app, analyst.key);
    client(db).prepare("UPDATE sessions SET confirmed_at = 'not a time'").run();
    expectAsked(await revealIncident(app, id, headers), pw);
    // A row stamped ahead of the clock (hand-edited, or a clock set back) is asked, not trusted for longer.
    client(db).prepare("UPDATE sessions SET confirmed_at = ?").run(new Date(T0 + 2 * MINUTE).toISOString());
    expectAsked(await revealIncident(app, id, headers), pw);
  });

  it("signing in again confirms the new session; other routes are never asked", async () => {
    const { app, db } = await setup();
    const analyst = makeKey(db, "analyst");
    const { headers } = await signIn(app, analyst.key);
    clock.t = T0 + 60 * MINUTE;
    expect((await app.inject({ method: "GET", url: "/api/v1/incidents", headers })).statusCode).toBe(200);
    expect((await app.inject({ method: "GET", url: "/api/v1/auth/me", headers })).statusCode).toBe(200);
    const fresh = await signIn(app, analyst.key);
    const reveal = await revealIncident(app, "inc_none", fresh.headers);
    expect(reveal.statusCode).toBe(404);
  });
});

describe("step-up for minting a key", () => {
  it("a stale admin session cannot mint a bearer key until it confirms its own", async () => {
    const { app, db } = await setup();
    const admin = makeKey(db, "admin");
    const { headers } = await signIn(app, admin.key);
    const mint = () =>
      app.inject({ method: "POST", url: "/api/v1/auth/keys", headers, payload: { label: "minted", role: "analyst" } });
    clock.t = T0 + 5 * MINUTE + SECOND;
    const refused = await mint();
    expect(refused.statusCode).toBe(401);
    expect(refused.json()).toEqual(STEP_UP_REQUIRED);
    expect(db.select().from(apiKeys).all()).toHaveLength(1);
    expect(audits(db, "key.create")).toMatchObject([{ outcome: "denied", actorId: admin.id, detail: { reason: "step_up" } }]);
    // A bearer (a script) is never asked.
    const scripted = await app.inject({
      method: "POST",
      url: "/api/v1/auth/keys",
      headers: bearer(admin.key),
      payload: { label: "scripted", role: "viewer" },
    });
    expect(scripted.statusCode, scripted.body).toBe(201);
    expect((await stepUp(app, headers, admin.key)).statusCode).toBe(204);
    const minted = await mint();
    expect(minted.statusCode, minted.body).toBe(201);
  });
});

/**
 * Agent ws01 is delivered one breadcrumb that leads to srv02's ssh
 * honeypot: both agents, the breadcrumb's id and a reveal of it.
 */
async function deliveredBreadcrumb(app: FastifyInstance) {
  const admin = bearer(ADMIN);
  const a = await agentFixture(app, { hostname: "ws01", admin });
  const b = await agentFixture(app, { hostname: "srv02", admin });
  const beat = await app.inject({
    method: "POST",
    url: "/api/v1/agent/heartbeat",
    headers: bearer(a.agentKey),
    payload: { agent_id: a.agentId, host_writes: { state: "ok", entries: 0 } },
  });
  expect(beat.statusCode, beat.body).toBe(200);
  const target = await b.sensorToken();
  const planted = await app.inject({
    method: "POST",
    url: `/api/v1/agents/${a.agentId}/breadcrumbs`,
    headers: admin,
    payload: {
      kind: "credentials_note",
      path: `/home/alice/notes/access-${randomBytes(3).toString("hex")}.txt`,
      target: { agentId: b.agentId, tokenId: target },
    },
  });
  expect(planted.statusCode, planted.body).toBe(201);
  const id = (planted.json() as { id: string }).id;
  const reveal = (headers: Record<string, string>) =>
    app.inject({ method: "POST", url: `/api/v1/breadcrumbs/${id}/reveal`, headers });
  return { a, b, id, reveal };
}

describe("step-up for re-enrollment and the bootstrap token", () => {
  const reenroll = (app: FastifyInstance, agentId: string, headers: Record<string, string>) =>
    app.inject({ method: "POST", url: `/api/v1/agents/${agentId}/reenroll`, headers });
  const reenrollUntil = (db: Db, agentId: string) =>
    client(db).prepare("SELECT reenroll_until AS until FROM agents WHERE id = ?").get(agentId) as { until: string | null };

  it("a stale session is asked before it opens a re-enrollment, whatever the agent holds; a bearer never is", async () => {
    const { app, db } = await setup();
    const { a, b, reveal } = await deliveredBreadcrumb(app);
    const pw = (await reveal(bearer(ADMIN))).json<{ password: string }>().password;
    const admin = makeKey(db, "admin");
    const { headers } = await signIn(app, admin.key);
    // Within the window a fresh session opens it at once.
    expect((await reenroll(app, b.agentId, headers)).statusCode).toBe(200);
    client(db).prepare("UPDATE agents SET reenroll_until = NULL").run();

    clock.t = T0 + 5 * MINUTE + SECOND;
    // The agent with a delivered breadcrumb: the window would hand its password to the next enrollment.
    expectAsked(await reenroll(app, a.agentId, headers), pw);
    // An agent with none is asked as well: the route asks, not what the agent holds today.
    expectAsked(await reenroll(app, b.agentId, headers), pw);
    expect(reenrollUntil(db, a.agentId)).toEqual({ until: null });
    expect(reenrollUntil(db, b.agentId)).toEqual({ until: null });
    expect(audits(db, "agent.reenroll_open").filter((r) => r.outcome === "denied")).toMatchObject([
      { actorId: admin.id, targetType: "agent", targetId: a.agentId, detail: { reason: "step_up" } },
      { actorId: admin.id, targetType: "agent", targetId: b.agentId, detail: { reason: "step_up" } },
    ]);

    // A script with the key is never asked.
    expect((await reenroll(app, b.agentId, bearer(admin.key))).statusCode).toBe(200);
    expect((await stepUp(app, headers, admin.key)).statusCode).toBe(204);
    const opened = await reenroll(app, a.agentId, headers);
    expect(opened.statusCode, opened.body).toBe(200);
    expect(reenrollUntil(db, a.agentId).until).not.toBeNull();
  });

  it("the bootstrap token is never asked: an agent it enrolls is new and receives no existing breadcrumb", async () => {
    const { app, db } = await setup();
    const { a, id, reveal } = await deliveredBreadcrumb(app);
    const pw = (await reveal(bearer(ADMIN))).json<{ password: string }>().password;
    const admin = makeKey(db, "admin");
    const { headers } = await signIn(app, admin.key);
    clock.t = T0 + 30 * MINUTE;

    const boot = await app.inject({ method: "GET", url: "/api/v1/agent-bootstrap", headers });
    expect(boot.statusCode, boot.body).toBe(200);
    const enrollmentToken = boot.json<{ enrollmentToken: string }>().enrollmentToken;
    expect(enrollmentToken).toBeTruthy();
    const enroll = (hostname: string) =>
      app.inject({
        method: "POST",
        url: "/api/v1/agent/enroll",
        payload: { enrollment_token: enrollmentToken, hostname, platform: "linux/amd64" },
      });
    // The host that holds the breadcrumb cannot be taken over: no window is open.
    const taken = await enroll("ws01");
    expect(taken.statusCode).toBe(409);
    expect(taken.body).not.toContain(pw);
    // A new host is a new agent, and its first heartbeat carries no breadcrumb.
    const fresh = await enroll("ws09");
    expect(fresh.statusCode, fresh.body).toBe(201);
    const f = fresh.json<{ agent_id: string; agent_key: string }>();
    expect(f.agent_id).not.toBe(a.agentId);
    const beat = await app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(f.agent_key),
      payload: { agent_id: f.agent_id, host_writes: { state: "ok", entries: 0 } },
    });
    expect(beat.statusCode, beat.body).toBe(200);
    expect(beat.body).not.toContain(pw);
    expect(beat.body).not.toContain(id);
  });
});

describe("step-up for the breadcrumb reveal and the cloud downloads", () => {
  it("the breadcrumb reveal asks a stale session, never a bearer", async () => {
    const { app, db } = await setup();
    const { reveal } = await deliveredBreadcrumb(app);

    const analyst = makeKey(db, "analyst");
    const { headers } = await signIn(app, analyst.key);
    const pw = (await reveal(bearer(analyst.key))).json<{ password: string }>().password;
    expect((await reveal(headers)).statusCode).toBe(200);

    clock.t = T0 + 5 * MINUTE + SECOND;
    expectAsked(await reveal(headers), pw);
    expect(audits(db, "breadcrumb.reveal").filter((r) => r.outcome === "denied")).toMatchObject([
      { actorId: analyst.id, detail: { reason: "step_up" } },
    ]);
    expect((await reveal(bearer(analyst.key))).statusCode).toBe(200);
    expect((await stepUp(app, headers, analyst.key)).statusCode).toBe(204);
    expect((await reveal(headers)).statusCode).toBe(200);
  });

  it("both cloud downloads ask a stale session, never a bearer", async () => {
    const { app, db } = await setup();
    const admin = bearer(ADMIN);
    const created = await app.inject({ method: "POST", url: "/api/v1/tokens", headers: admin, payload: { type: "aws_keys", memo: "m" } });
    expect(created.statusCode, created.body).toBe(201);
    const tokenId = (created.json() as { id: string }).id;
    const module = (headers: Record<string, string>) =>
      app.inject({ method: "GET", url: `/api/v1/tokens/${tokenId}/cloud/module`, headers });
    const credentials = (headers: Record<string, string>) =>
      app.inject({ method: "GET", url: `/api/v1/tokens/${tokenId}/cloud/credentials`, headers });
    expect((await module(admin)).statusCode).toBe(200);
    const key = awsArm();
    const armed = await app.inject({ method: "POST", url: `/api/v1/tokens/${tokenId}/cloud/arm`, headers: admin, payload: key });
    expect(armed.statusCode, armed.body).toBe(200);

    const owner = makeKey(db, "admin");
    const { headers } = await signIn(app, owner.key);
    expect((await module(headers)).statusCode).toBe(200);
    expect((await credentials(headers)).statusCode).toBe(200);

    clock.t = T0 + 5 * MINUTE + SECOND;
    expectAsked(await module(headers), key.secretAccessKey);
    expectAsked(await credentials(headers), key.secretAccessKey);
    expect(audits(db, "token.cloud_module").filter((r) => r.outcome === "denied")).toMatchObject([
      { actorId: owner.id, detail: { reason: "step_up" } },
    ]);
    expect(audits(db, "token.cloud_credentials").filter((r) => r.outcome === "denied")).toMatchObject([
      { actorId: owner.id, detail: { reason: "step_up" } },
    ]);
    expect((await module(bearer(owner.key))).statusCode).toBe(200);
    expect((await credentials(bearer(owner.key))).statusCode).toBe(200);

    expect((await stepUp(app, headers, owner.key)).statusCode).toBe(204);
    expect((await module(headers)).statusCode).toBe(200);
    expect((await credentials(headers)).statusCode).toBe(200);
  });
});
