/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { Writable } from "node:stream";
import type Database from "better-sqlite3";
import { asc, eq } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { AgentMonitor, PENDING_APPROVAL_ALERTS_PER_HOUR } from "./alerts/agent-monitor.js";
import { StartupError } from "./auth.js";
import { createDb, migrate, type Db } from "./db/index.js";
import { getBreadcrumb } from "./breadcrumbs/store.js";
import { agentDeployments, alerts, auditLog, enrollmentTokens } from "./db/schema.js";
import { createEnrollmentToken, enrollApprovalFromEnv, setEnrollmentTokenApproval } from "./enrollment.js";
import { buildServer } from "./server.js";
import { agentEvent, agentFixture, bearer, makeKey, putSensors, stripComments, type AgentFixture } from "./test-helpers.js";

// Enrolment approval: an agent enrolled (or re-enrolled) under a token that
// requires approval is pending, and is given nothing until an agents:write
// principal approves it.

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_OPEN_MODE",
  "F0_ENROLLMENT_TOKEN",
  "F0_ENROLL_APPROVAL",
  "F0_MASTER_KEY",
  "F0_AGENT_RELEASE_DIR",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const ENROLL = "e".repeat(24);
const T0 = Date.parse("2026-12-13T09:00:00.000Z");
const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const HOST_WRITES_OK = { state: "ok", entries: 0 };

const open: FastifyInstance[] = [];

beforeEach(() => {
  for (const v of ENV) delete process.env[v];
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_ENROLLMENT_TOKEN = ENROLL;
  process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
});

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const quiet = () => new Writable({ write: (_chunk, _enc, cb) => cb() });
const clientOf = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

interface Beat {
  poll_interval_seconds: number;
  sensors: { id: string; kind: string }[];
  deployments: { id: string }[];
  removals: { id: string }[];
  approval?: string;
}

interface Listed {
  id: string;
  hostname: string;
  approval: string;
  enrolledVia: string | null;
  pendingSince: string | null;
  sensors: { id: string; groupId: string | null }[];
}

async function setup(opts: { channel?: boolean } = {}) {
  // A clock the test moves: a second at every reading, and jumps on request.
  const clock = { t: T0 };
  const built = buildServer({ dbPath: ":memory:", logStream: quiet(), now: () => (clock.t += SECOND) });
  open.push(built.app);
  await built.app.ready();
  const { app, db, agentMonitor } = built;
  const admin = bearer(ADMIN);
  const call = (
    method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE",
    url: string,
    payload?: unknown,
    headers: Record<string, string> = admin,
  ) =>
    app.inject({ method, url, headers, ...(payload === undefined ? {} : { payload: payload as Record<string, unknown> }) });

  const addChannel = async () => {
    const channel = await call("POST", "/api/v1/alert-channels", {
      kind: "webhook",
      label: "ops",
      config: { url: "https://hook.example.com/h" },
    });
    expect(channel.statusCode, channel.body).toBe(201);
  };
  if (opts.channel !== false) await addChannel();

  /** A managed enrolment token: its id and raw value. */
  const managedToken = async (body: Record<string, unknown> = { label: "rack 4" }) => {
    const res = await call("POST", "/api/v1/enrollment-tokens", body);
    expect(res.statusCode, res.body).toBe(201);
    return res.json<{ id: string; token: string; approval: string }>();
  };
  const enroll = (enrollmentToken: string, hostname: string, remoteAddress = "192.0.2.44") =>
    app.inject({
      method: "POST",
      url: "/api/v1/agent/enroll",
      remoteAddress,
      payload: { enrollment_token: enrollmentToken, hostname, platform: "linux/amd64" },
    });
  const beat = async (agentId: string, key: string, extra: Record<string, unknown> = {}): Promise<Beat> => {
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(key),
      payload: { agent_id: agentId, host_writes: HOST_WRITES_OK, ...extra },
    });
    expect(res.statusCode, res.body).toBe(200);
    return res.json<Beat>();
  };
  const listed = async (agentId: string): Promise<Listed | undefined> => {
    const res = await call("GET", "/api/v1/agents");
    expect(res.statusCode, res.body).toBe(200);
    return res.json<Listed[]>().find((a) => a.id === agentId);
  };
  const systemAlerts = (code: string) =>
    db
      .select()
      .from(alerts)
      .where(eq(alerts.kind, "system"))
      .all()
      .map((a) => a.payload as unknown as { severity: string; system: { code: string; subject: string; message: string } })
      .filter((p) => p.system.code === code);
  const audits = (action: string) =>
    db
      .select({ outcome: auditLog.outcome, actorId: auditLog.actorId, targetId: auditLog.targetId, detail: auditLog.detail })
      .from(auditLog)
      .where(eq(auditLog.action, action))
      .orderBy(asc(auditLog.id))
      .all();
  const approve = (agentId: string, headers: Record<string, string> = admin) => call("POST", `/api/v1/agents/${agentId}/approve`, undefined, headers);
  const reject = (agentId: string, headers: Record<string, string> = admin) => call("POST", `/api/v1/agents/${agentId}/reject`, undefined, headers);
  const report = (agentId: string, key: string, tokenId: string) =>
    app.inject({
      method: "POST",
      url: "/api/v1/incidents",
      headers: { ...bearer(key), "x-agent-id": agentId },
      payload: { tokenId, severity: "high", event: agentEvent(tokenId) },
    });
  /** Sign in with `key`: the headers a same-origin console request carries. */
  const signIn = async (key: string): Promise<Record<string, string>> => {
    const res = await app.inject({ method: "POST", url: "/api/v1/auth/login", payload: { key } });
    const cookie = String(res.headers["set-cookie"]).split(";")[0] ?? "";
    if (!cookie.startsWith("f0_session=")) throw new Error(`login answered ${res.statusCode} without a session`);
    return { cookie, "sec-fetch-site": "same-origin" };
  };
  return { app, db, clock, admin, call, addChannel, managedToken, enroll, beat, listed, systemAlerts, audits, approve, reject, report, signIn, agentMonitor };
}

type Stack = Awaited<ReturnType<typeof setup>>;

/** A group with one ssh sensor on its own port, and `agentId` its member. */
async function groupWith(s: Stack, agentId: string): Promise<string> {
  const created = await s.call("POST", "/api/v1/agent-groups", {
    name: `g-${randomBytes(3).toString("hex")}`,
    sensors: [{ kind: "ssh", enabled: true, config: { port: 2299 } }],
  });
  expect(created.statusCode, created.body).toBe(201);
  const groupId = created.json<{ group: { id: string } }>().group.id;
  const added = await s.call("POST", `/api/v1/agent-groups/${groupId}/members`, { agentIds: [agentId] });
  expect(added.statusCode, added.body).toBe(200);
  return groupId;
}

/** A pending new agent enrolled with a managed token that requires approval, with an own sensor and a group row. */
async function pendingAgent(s: Stack) {
  const token = await s.managedToken();
  const enrolled = await s.enroll(token.token, "ws-pending");
  expect(enrolled.statusCode, enrolled.body).toBe(201);
  const { agent_id: agentId, agent_key: agentKey, approval } = enrolled.json<{
    agent_id: string;
    agent_key: string;
    approval: string;
  }>();
  expect(approval).toBe("pending");
  const saved = await putSensors(s.app, s.admin, agentId, [{ kind: "ssh", enabled: true, config: {} }]);
  expect(saved.statusCode, saved.body).toBe(200);
  const groupId = await groupWith(s, agentId);
  return { token, agentId, agentKey, groupId };
}

/**
 * Review Focus 3: agent A (enrolled with the bootstrap token, approved) with
 * a delivered breadcrumb, a second one planted and not yet delivered, own
 * sensors, a group row and a queued deployment; then re-enrolled under a
 * token that requires approval.
 */
async function reenrolledPending(s: Stack) {
  const a = await agentFixture(s.app, { hostname: "ws01", admin: s.admin });
  const b = await agentFixture(s.app, { hostname: "srv02", admin: s.admin });
  const fileToken = await mkToken(s);
  // An own sensor (its token minted), then a beat with a host-write record.
  await a.sensorToken();
  await s.beat(a.agentId, a.agentKey);
  const target = await b.sensorToken();
  const plant = async () => {
    const res = await s.call("POST", `/api/v1/agents/${a.agentId}/breadcrumbs`, {
      kind: "credentials_note",
      path: `/home/alice/notes/access-${randomBytes(3).toString("hex")}.txt`,
      target: { agentId: b.agentId, tokenId: target },
    });
    expect(res.statusCode, res.body).toBe(201);
    return res.json<{ id: string }>().id;
  };
  const delivered = await plant();
  await groupWith(s, a.agentId);
  const before = await s.beat(a.agentId, a.agentKey);
  expect(before.sensors.map((x) => x.id)).toContain(delivered);
  // Planted after the last beat: not delivered yet.
  const undelivered = await plant();
  const deploy = await s.call("POST", `/api/v1/agents/${a.agentId}/deploy`, { token_id: fileToken, target_dir: "/tmp/bait" });
  expect(deploy.statusCode, deploy.body).toBe(201);
  const deploymentId = deploy.json<{ id: string }>().id;

  const required = await s.managedToken({ label: "reinstall" });
  expect((await s.call("POST", `/api/v1/agents/${a.agentId}/reenroll`)).statusCode).toBe(200);
  const re = await s.enroll(required.token, "ws01");
  expect(re.statusCode, re.body).toBe(200);
  const body = re.json<{ agent_id: string; agent_key: string; approval: string }>();
  expect(body).toMatchObject({ agent_id: a.agentId, approval: "pending" });
  return { a, b, required, newKey: body.agent_key, delivered, undelivered, deploymentId, fileToken };
}

/** A web_bug token (a deployable file). */
async function mkToken(s: Stack): Promise<string> {
  const res = await s.call("POST", "/api/v1/tokens", { type: "web_bug", memo: "bait" });
  expect(res.statusCode, res.body).toBe(201);
  return res.json<{ id: string }>().id;
}

const crumb = (db: Db, id: string) => {
  const row = getBreadcrumb(db, id);
  return row === null ? null : { state: row.state, stateError: row.stateError, writeState: row.writeState };
};

describe("enrolment tokens carry an approval", () => {
  it("a managed token made now requires approval; PATCH switches it and is audited", async () => {
    const s = await setup();
    const made = await s.managedToken();
    expect(made.approval).toBe("required");
    const auto = await s.managedToken({ label: "lab", approval: "auto" });
    expect(auto.approval).toBe("auto");
    expect((await s.call("POST", "/api/v1/enrollment-tokens", { label: "x", approval: "yes" })).statusCode).toBe(400);

    const rows = (await s.call("GET", "/api/v1/enrollment-tokens")).json<{ id: string; approval: string }[]>();
    expect(rows.find((r) => r.id === made.id)?.approval).toBe("required");
    expect(rows.find((r) => r.id === auto.id)?.approval).toBe("auto");
    expect(s.audits("enrollment_token.create").filter((r) => r.outcome === "ok").map((r) => r.detail)).toEqual([
      expect.objectContaining({ approval: "required" }),
      expect.objectContaining({ approval: "auto" }),
    ]);

    const patched = await s.call("PATCH", `/api/v1/enrollment-tokens/${made.id}`, { approval: "auto" });
    expect(patched.statusCode, patched.body).toBe(200);
    expect(patched.json()).toEqual({ ok: true, approval: "auto" });
    const after = (await s.call("GET", "/api/v1/enrollment-tokens")).json<{ id: string; approval: string }[]>();
    expect(after.find((r) => r.id === made.id)?.approval).toBe("auto");
    expect(s.audits("enrollment_token.update")).toMatchObject([
      { outcome: "ok", targetId: made.id, detail: { approval: { from: "required", to: "auto" } } },
    ]);

    expect((await s.call("PATCH", `/api/v1/enrollment-tokens/${made.id}`, { approval: "maybe" })).statusCode).toBe(400);
    expect((await s.call("PATCH", `/api/v1/enrollment-tokens/${made.id}`, { approval: "auto", label: "x" })).statusCode).toBe(400);
    expect((await s.call("PATCH", "/api/v1/enrollment-tokens/etok_none", { approval: "auto" })).statusCode).toBe(404);
    // An analyst may not.
    const analyst = makeKey(s.db, "analyst");
    const refused = await s.call("PATCH", `/api/v1/enrollment-tokens/${made.id}`, { approval: "required" }, bearer(analyst.key));
    expect(refused.statusCode).toBe(403);
  });

  it("the migration marks existing tokens auto exactly once; a token made after it requires approval", () => {
    const db = createDb(":memory:");
    const client = clientOf(db);
    // The table as an earlier release made it, before approval.
    client.exec(`
      CREATE TABLE enrollment_tokens (id TEXT PRIMARY KEY, label TEXT NOT NULL, token_hash TEXT NOT NULL,
        expires_at TEXT, last_used_at TEXT, uses INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
    `);
    const at = new Date().toISOString();
    const insert = client.prepare("INSERT INTO enrollment_tokens (id, label, token_hash, created_at) VALUES (?, ?, ?, ?)");
    insert.run("etok_a", "rack a", "h1", at);
    insert.run("etok_b", "rack b", "h2", at);

    migrate(db);
    const approval = (id: string) =>
      db.select({ a: enrollmentTokens.approval }).from(enrollmentTokens).where(eq(enrollmentTokens.id, id)).get()?.a;
    expect([approval("etok_a"), approval("etok_b")]).toEqual(["auto", "auto"]);

    expect(setEnrollmentTokenApproval(db, "etok_b", "required")).toBe(true);
    expect(setEnrollmentTokenApproval(db, "etok_none", "required")).toBe(false);
    const made = createEnrollmentToken(db, "new rack", undefined, "required");
    migrate(db);
    expect([approval("etok_a"), approval("etok_b"), approval(made.id)]).toEqual(["auto", "required", "required"]);
  });

  it("F0_ENROLL_APPROVAL: unset or empty is auto; anything but the two stops the API at start", () => {
    expect(enrollApprovalFromEnv(undefined)).toBe("auto");
    expect(enrollApprovalFromEnv("")).toBe("auto");
    expect(enrollApprovalFromEnv("auto")).toBe("auto");
    expect(enrollApprovalFromEnv("required")).toBe("required");
    expect(() => enrollApprovalFromEnv("yes")).toThrow("F0_ENROLL_APPROVAL must be required or auto");
    process.env.F0_ENROLL_APPROVAL = "yes";
    let thrown: unknown;
    try {
      open.push(buildServer({ dbPath: ":memory:", logStream: quiet() }).app);
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(StartupError);
    expect((thrown as Error).message).toBe("F0_ENROLL_APPROVAL must be required or auto");
  });

  it("the bootstrap token approves automatically unless F0_ENROLL_APPROVAL=required", async () => {
    const s = await setup();
    const boot = await s.call("GET", "/api/v1/agent-bootstrap");
    expect(boot.json()).toEqual({ enrollmentToken: ENROLL, approval: "auto" });
    const auto = await s.enroll(ENROLL, "ws-auto");
    expect(auto.statusCode, auto.body).toBe(201);
    expect(auto.json()).toMatchObject({ approval: "approved" });
    const listedAuto = await s.listed(auto.json<{ agent_id: string }>().agent_id);
    expect(listedAuto).toMatchObject({ approval: "approved", enrolledVia: "bootstrap", pendingSince: null });

    process.env.F0_ENROLL_APPROVAL = "required";
    expect((await s.call("GET", "/api/v1/agent-bootstrap")).json()).toEqual({ enrollmentToken: ENROLL, approval: "required" });
    const held = await s.enroll(ENROLL, "ws-held");
    expect(held.statusCode, held.body).toBe(201);
    expect(held.json()).toMatchObject({ approval: "pending" });
    expect(s.systemAlerts("agent_pending_approval").map((a) => a.system.message)).toEqual([
      "Agent ws-held enrolled from 192.0.2.44 with bootstrap enrollment token and waits for approval: it runs nothing until someone approves it on the Agents page.",
    ]);
    expect(await s.listed(held.json<{ agent_id: string }>().agent_id)).toMatchObject({ approval: "pending", enrolledVia: "bootstrap" });
    expect(s.audits("agent.enroll").map((r) => (r.detail as { approval: string }).approval)).toEqual(["approved", "pending"]);
  });
});

describe("a pending agent is given nothing", () => {
  it("a new agent under a required token: pending, alerted, given empty sets, refused, and not watched for silence", async () => {
    const s = await setup();
    const { token, agentId, agentKey, groupId } = await pendingAgent(s);

    const row = await s.listed(agentId);
    expect(row).toMatchObject({ approval: "pending", enrolledVia: token.id, pendingSince: expect.any(String) });
    // The summary and the group's members say so too.
    const summary = (await s.call("GET", "/api/v1/agents?view=summary")).json<{ id: string; approval: string }[]>();
    expect(summary.find((a) => a.id === agentId)?.approval).toBe("pending");
    const group = (await s.call("GET", `/api/v1/agent-groups/${groupId}`)).json<{ members: { id: string; approval: string }[] }>();
    expect(group.members).toMatchObject([{ id: agentId, approval: "pending" }]);
    // Its sensor and its group row are kept for later.
    expect(row?.sensors.length).toBe(2);
    expect(row?.sensors.filter((x) => x.groupId !== null).length).toBe(1);
    const alerted = s.systemAlerts("agent_pending_approval");
    expect(alerted).toHaveLength(1);
    expect(alerted[0]).toMatchObject({
      severity: "medium",
      system: {
        code: "agent_pending_approval",
        subject: "ws-pending",
        message:
          "Agent ws-pending enrolled from 192.0.2.44 with rack 4 and waits for approval: it runs nothing until someone approves it on the Agents page.",
      },
    });
    expect(s.audits("agent.enroll")).toMatchObject([{ targetId: agentId, detail: { reenrolled: false, approval: "pending" } }]);

    const sensorId = row?.sensors[0]?.id ?? "";
    const answer = await s.beat(agentId, agentKey, {
      sensors: [{ id: sensorId, kind: "ssh", state: "failed", error: "bind: address in use", panics: 3 }],
    });
    expect(answer).toEqual({ poll_interval_seconds: expect.any(Number), sensors: [], deployments: [], removals: [], approval: "pending" });
    // Its state report is not stored, and raises nothing.
    const after = (await s.call("GET", "/api/v1/agents")).json<{ id: string; sensors: { id: string; state: string; panics: number }[] }[]>();
    expect(after.find((a) => a.id === agentId)?.sensors[0]).toMatchObject({ state: "unknown", panics: 0 });
    expect(s.systemAlerts("sensor_failed")).toEqual([]);

    // Its reports: 403, not audited and no refusal alert; the agent keeps them.
    const tokenId = (
      (await s.call("GET", "/api/v1/agents")).json<{ id: string; sensors: { config: { token_id?: string } }[] }[]>()
    ).find((a) => a.id === agentId)?.sensors[0]?.config.token_id;
    expect(tokenId).toBeTruthy();
    const reported = await s.report(agentId, agentKey, tokenId ?? "");
    expect(reported.statusCode).toBe(403);
    expect(reported.json()).toEqual({ error: "agent_pending", message: "this agent waits for approval in the console" });
    expect(s.audits("agent.report_refused")).toEqual([]);
    expect(s.audits("auth.forbidden")).toEqual([]);
    expect(s.systemAlerts("agent_report_refused")).toEqual([]);

    // Deploy and plant: 409.
    const fileToken = await mkToken(s);
    const deploy = await s.call("POST", `/api/v1/agents/${agentId}/deploy`, { token_id: fileToken, target_dir: "/tmp/bait" });
    expect(deploy.statusCode).toBe(409);
    expect(deploy.json()).toMatchObject({ error: "agent_pending" });
    const other = await agentFixture(s.app, { hostname: "srv03", admin: s.admin });
    const plant = await s.call("POST", `/api/v1/agents/${agentId}/breadcrumbs`, {
      kind: "credentials_note",
      path: "/home/alice/notes/access.txt",
      target: { agentId: other.agentId, tokenId: await other.sensorToken() },
    });
    expect(plant.statusCode).toBe(409);
    expect(plant.json()).toMatchObject({ error: "agent_pending" });

    // Silent for long after the API started: no agent_silent for the pending
    // agent (the approved one, as silent, is announced).
    s.agentMonitor.check(s.clock.t + 60 * MINUTE);
    expect(s.systemAlerts("agent_silent").map((a) => a.system.subject)).toEqual(["srv03"]);

    // An operator approves a new agent (no breadcrumbs), by bearer.
    const operator = makeKey(s.db, "operator");
    const approved = await s.approve(agentId, bearer(operator.key));
    expect(approved.statusCode, approved.body).toBe(200);
    expect(approved.json()).toEqual({ ok: true, approval: "approved" });
    expect(s.audits("agent.approve")).toMatchObject([
      {
        outcome: "ok",
        actorId: operator.id,
        targetId: agentId,
        detail: { enrolledVia: token.id, reenrolled: false, breadcrumbs: [], breadcrumbCount: 0 },
      },
    ]);
    expect(await s.listed(agentId)).toMatchObject({ approval: "approved", pendingSince: null, enrolledVia: token.id });
    const given = await s.beat(agentId, agentKey);
    expect(given.sensors.length).toBe(2);
    expect(given.approval).toBe("approved");
    expect((await s.report(agentId, agentKey, tokenId ?? "")).statusCode).toBe(201);

    const again = await s.approve(agentId);
    expect(again.statusCode).toBe(409);
    expect(again.json()).toMatchObject({ error: "agent_not_pending" });
    expect((await s.approve("agt_none")).statusCode).toBe(404);
  });

  it("Review Focus 3: a re-enrolment with delivered breadcrumbs, group rows and a queued deployment gets nothing until approved with step-up and credentials:reveal", async () => {
    const s = await setup();
    const { a, b, required, newKey, delivered, undelivered, deploymentId, fileToken } = await reenrolledPending(s);
    const stateBefore = crumb(s.db, delivered);
    expect(stateBefore?.writeState).toBe("delivered");
    expect(crumb(s.db, undelivered)?.writeState).toBe("none");
    expect(await s.listed(a.agentId)).toMatchObject({ approval: "pending", enrolledVia: required.id });
    expect(s.audits("agent.enroll").at(-1)).toMatchObject({ detail: { reenrolled: true, approval: "pending" } });

    // Its beats: empty, whatever they report.
    const answer = await s.beat(a.agentId, newKey, {
      sensors: [{ id: delivered, kind: "planted_credential", state: "failed", error: "refused", panics: 0 }],
      deployment_results: [{ id: deploymentId, ok: true }],
    });
    expect(answer).toEqual({ poll_interval_seconds: expect.any(Number), sensors: [], deployments: [], removals: [], approval: "pending" });
    expect(crumb(s.db, delivered)).toEqual(stateBefore);
    expect(crumb(s.db, undelivered)?.writeState).toBe("none");
    expect(s.db.select({ status: agentDeployments.status }).from(agentDeployments).where(eq(agentDeployments.id, deploymentId)).get()).toEqual({
      status: "pending",
    });
    // Only the host that re-enrolled stops: B is given its sensors.
    expect((await s.beat(b.agentId, b.agentKey)).sensors.length).toBeGreaterThan(0);

    // Its reports, deploy and plant.
    expect((await s.report(a.agentId, newKey, fileToken)).statusCode).toBe(403);
    const deploy = await s.call("POST", `/api/v1/agents/${a.agentId}/deploy`, { token_id: fileToken, target_dir: "/tmp/bait" });
    expect(deploy.json()).toMatchObject({ error: "agent_pending" });

    // An operator (no credentials:reveal) is refused: the approval hands over the breadcrumbs' files.
    const operator = makeKey(s.db, "operator");
    const refused = await s.approve(a.agentId, bearer(operator.key));
    expect(refused.statusCode).toBe(403);
    expect(refused.json()).toMatchObject({ error: "breadcrumbs_delivered" });
    // Audited as a permission refusal, naming the permission it lacked.
    expect(s.audits("agent.approve")).toMatchObject([
      { outcome: "denied", actorId: operator.id, targetId: a.agentId, detail: { reason: "permission", permission: "credentials:reveal" } },
    ]);
    // An admin session older than 5 minutes is asked to confirm its key.
    const adminKey = makeKey(s.db, "admin");
    const session = await s.signIn(adminKey.key);
    s.clock.t += 5 * MINUTE + SECOND;
    const stale = await s.approve(a.agentId, session);
    expect(stale.statusCode).toBe(401);
    expect(stale.json()).toMatchObject({ error: "step_up_required" });
    expect(await s.listed(a.agentId)).toMatchObject({ approval: "pending" });

    const confirmed = await s.app.inject({
      method: "POST",
      url: "/api/v1/auth/step-up",
      headers: session,
      payload: { key: adminKey.key },
    });
    expect(confirmed.statusCode).toBe(204);
    const approved = await s.approve(a.agentId, session);
    expect(approved.statusCode, approved.body).toBe(200);
    expect(s.audits("agent.approve").filter((r) => r.outcome === "ok")).toMatchObject([
      {
        actorId: adminKey.id,
        targetId: a.agentId,
        detail: { enrolledVia: required.id, reenrolled: true, breadcrumbs: expect.arrayContaining([delivered, undelivered]), breadcrumbCount: 2 },
      },
    ]);

    // The next beat delivers everything.
    const given = await s.beat(a.agentId, newKey);
    const ids = given.sensors.map((x) => x.id);
    expect(ids).toEqual(expect.arrayContaining([delivered, undelivered]));
    expect(given.sensors.filter((x) => x.kind === "ssh").length).toBe(2);
    expect(given.deployments.map((d) => d.id)).toEqual([deploymentId]);
    expect(given.approval).toBe("approved");
    expect(crumb(s.db, undelivered)?.writeState).toBe("delivered");
    expect((await s.approve(a.agentId, session)).json()).toMatchObject({ error: "agent_not_pending" });
  });

  it("rejecting a pending re-enrolment retires the agent as DELETE does; a new one is deleted", async () => {
    const s = await setup();
    const { a, required, delivered, undelivered } = await reenrolledPending(s);
    const res = await s.reject(a.agentId);
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toMatchObject({ ok: true, breadcrumbsOrphaned: 2 });
    expect(await s.listed(a.agentId)).toBeUndefined();
    // The row names the host and the credential it enrolled with: the agent's id resolves to nothing now.
    expect(s.audits("agent.reject")).toMatchObject([
      {
        outcome: "ok",
        targetId: a.agentId,
        detail: { host: "ws01", enrolledVia: required.id, breadcrumbsOrphaned: 2, breadcrumbs: expect.arrayContaining([delivered, undelivered]) },
      },
    ]);

    const fresh = await pendingAgent(s);
    const gone = await s.reject(fresh.agentId);
    expect(gone.json()).toEqual({ ok: true });
    expect(await s.listed(fresh.agentId)).toBeUndefined();
    expect(s.audits("agent.reject")[1]).toMatchObject({ targetId: fresh.agentId, detail: { host: "ws-pending", enrolledVia: fresh.token.id } });
    const beat = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(fresh.agentKey),
      payload: { agent_id: fresh.agentId },
    });
    expect(beat.statusCode).toBe(410);
    // Enrolled again within the hour: pending again, and its alert is not repeated (once an hour per host).
    const again = await s.enroll(fresh.token.token, "ws-pending");
    expect(again.json()).toMatchObject({ approval: "pending" });
    expect(s.systemAlerts("agent_pending_approval").map((a) => a.system.subject)).toEqual(["ws01", "ws-pending"]);

    // Only a pending agent is rejected here.
    const approved = await agentFixture(s.app, { hostname: "ws-approved", admin: s.admin });
    const notPending = await s.reject(approved.agentId);
    expect(notPending.statusCode).toBe(409);
    expect(notPending.json()).toMatchObject({ error: "agent_not_pending" });
    expect(await s.listed(approved.agentId)).toBeDefined();
    expect((await s.reject("agt_none")).statusCode).toBe(404);
    // DELETE names the host and its credential too, with no breadcrumb to list.
    expect((await s.call("DELETE", `/api/v1/agents/${approved.agentId}`)).statusCode).toBe(200);
    expect(s.audits("agent.revoke").at(-1)).toMatchObject({ targetId: approved.agentId, detail: { host: "ws-approved", enrolledVia: "bootstrap" } });
  });

  it("an approved agent re-enrolled under an auto token stays approved", async () => {
    const s = await setup();
    const a: AgentFixture = await agentFixture(s.app, { hostname: "ws07", admin: s.admin });
    const auto = await s.managedToken({ label: "lab", approval: "auto" });
    expect((await s.call("POST", `/api/v1/agents/${a.agentId}/reenroll`)).statusCode).toBe(200);
    const re = await s.enroll(auto.token, "ws07");
    expect(re.statusCode, re.body).toBe(200);
    expect(re.json()).toMatchObject({ approval: "approved" });
    expect(await s.listed(a.agentId)).toMatchObject({ approval: "approved", enrolledVia: auto.id, pendingSince: null });
    expect(s.systemAlerts("agent_pending_approval")).toEqual([]);
  });

  it("an alert no channel took at enrolment is raised by a later heartbeat, or by the monitor for an agent that never beats", async () => {
    const s = await setup({ channel: false });
    const token = await s.managedToken();
    const late = (await s.enroll(token.token, "ws-late")).json<{ agent_id: string; agent_key: string; approval: string }>();
    const quietAgent = (await s.enroll(token.token, "ws-quiet")).json<{ agent_id: string; approval: string }>();
    expect([late.approval, quietAgent.approval]).toEqual(["pending", "pending"]);
    expect(s.systemAlerts("agent_pending_approval")).toEqual([]);

    await s.addChannel();
    s.clock.t += HOUR;
    expect((await s.beat(late.agent_id, late.agent_key)).approval).toBe("pending");
    const raised = s.systemAlerts("agent_pending_approval");
    expect(raised.map((a) => a.system.subject)).toEqual(["ws-late"]);
    expect(raised[0]?.system.message).toBe(
      "Agent ws-late enrolled from 127.0.0.1 with rack 4 and waits for approval: it runs nothing until someone approves it on the Agents page.",
    );
    // A second beat in the hour raises nothing more.
    await s.beat(late.agent_id, late.agent_key);
    expect(s.systemAlerts("agent_pending_approval")).toHaveLength(1);

    // The one that never beats: the monitor's check (no address of it is known).
    s.agentMonitor.check(s.clock.t);
    const both = s.systemAlerts("agent_pending_approval");
    expect(both.map((a) => a.system.subject)).toEqual(["ws-late", "ws-quiet"]);
    expect(both[1]?.system.message).toBe(
      "Agent ws-quiet enrolled with rack 4 and waits for approval: it runs nothing until someone approves it on the Agents page.",
    );
    // Approved, it is no longer offered.
    expect((await s.approve(quietAgent.agent_id)).statusCode).toBe(200);
    s.agentMonitor.check(s.clock.t + 2 * HOUR);
    expect(s.systemAlerts("agent_pending_approval").map((a) => a.system.subject)).toEqual(["ws-late", "ws-quiet", "ws-late"]);
  });

  it("agent_pending_approval is capped at 10 an hour across hosts: the 11th waits until the oldest is an hour old", async () => {
    expect(PENDING_APPROVAL_ALERTS_PER_HOUR).toBe(10);
    const s = await setup({ channel: false });
    const token = await s.managedToken();
    // Eleven invented hostnames, from addresses of their own (the enrol limit is per address).
    const ids: string[] = [];
    for (let i = 0; i < 11; i++) {
      const res = await s.enroll(token.token, `inv-${i}`, `198.51.100.${10 + i}`);
      expect(res.statusCode, res.body).toBe(201);
      ids.push(res.json<{ agent_id: string }>().agent_id);
    }
    await s.addChannel();
    const t1 = s.clock.t + 2 * MINUTE;
    ids.forEach((id, i) => s.agentMonitor.enrollPending(id, `inv-${i}`, "198.51.100.9", t1));
    const subjects = () => s.systemAlerts("agent_pending_approval").map((a) => a.system.subject);
    expect(subjects()).toEqual(Array.from({ length: 10 }, (_, i) => `inv-${i}`));
    // Nothing more that hour, through the check either.
    s.agentMonitor.check(t1 + 30 * MINUTE);
    expect(subjects()).toHaveLength(10);
    // The cap is in the database: a fresh monitor (a restart) is held to it, up to the last millisecond.
    const restarted = new AgentMonitor(s.db, { maxAgeHours: 24, now: () => t1 });
    restarted.enrollPending(ids[10] ?? "", "inv-10", "198.51.100.9", t1 + HOUR - 1);
    expect(subjects()).toHaveLength(10);
    const later = new AgentMonitor(s.db, { maxAgeHours: 24, now: () => t1 });
    later.enrollPending(ids[10] ?? "", "inv-10", "198.51.100.9", t1 + HOUR);
    expect(subjects()).toEqual([...Array.from({ length: 10 }, (_, i) => `inv-${i}`), "inv-10"]);
  });
});

describe("approving an agent that holds a breadcrumb never delivered", () => {
  it("one planted and not yet delivered breadcrumb still asks for credentials:reveal", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "ws21", admin: s.admin });
    const b = await agentFixture(s.app, { hostname: "srv22", admin: s.admin });
    await s.beat(a.agentId, a.agentKey);
    const planted = await s.call("POST", `/api/v1/agents/${a.agentId}/breadcrumbs`, {
      kind: "credentials_note",
      path: "/home/alice/notes/access-p1.txt",
      target: { agentId: b.agentId, tokenId: await b.sensorToken() },
    });
    expect(planted.statusCode, planted.body).toBe(201);
    const id = planted.json<{ id: string }>().id;
    expect(crumb(s.db, id)?.writeState).toBe("none");

    const required = await s.managedToken({ label: "reinstall" });
    expect((await s.call("POST", `/api/v1/agents/${a.agentId}/reenroll`)).statusCode).toBe(200);
    const re = await s.enroll(required.token, "ws21");
    expect(re.json()).toMatchObject({ approval: "pending" });
    const newKey = re.json<{ agent_key: string }>().agent_key;
    expect((await s.beat(a.agentId, newKey)).sensors).toEqual([]);
    expect(crumb(s.db, id)?.writeState).toBe("none");

    const operator = makeKey(s.db, "operator");
    const refused = await s.approve(a.agentId, bearer(operator.key));
    expect(refused.statusCode).toBe(403);
    expect(refused.json()).toMatchObject({ error: "breadcrumbs_delivered" });
    expect(await s.listed(a.agentId)).toMatchObject({ approval: "pending" });
    const approved = await s.approve(a.agentId);
    expect(approved.statusCode, approved.body).toBe(200);
    expect(s.audits("agent.approve").at(-1)).toMatchObject({ outcome: "ok", detail: { breadcrumbs: [id], breadcrumbCount: 1 } });
  });
});

describe("the unaudited refusal", () => {
  it("routes/tokens.ts alone sets request.audit.unrecordedRefusal", () => {
    const src = dirname(fileURLToPath(import.meta.url));
    const setters: string[] = [];
    const walk = (d: string) => {
      for (const name of readdirSync(d)) {
        const p = join(d, name);
        if (statSync(p).isDirectory()) walk(p);
        else if (p.endsWith(".ts") && !p.endsWith(".test.ts") && /\bunrecordedRefusal\s*[:=]/.test(stripComments(readFileSync(p, "utf8"))))
          setters.push(relative(src, p));
      }
    };
    walk(src);
    // audit.ts compares it (`=== "agent_pending"`, checked below to be no assignment); tokens.ts sets it.
    expect(setters.sort()).toEqual(["audit.ts", "routes/tokens.ts"]);
    const tokens = stripComments(readFileSync(join(src, "routes/tokens.ts"), "utf8"));
    expect(tokens.match(/\bunrecordedRefusal\b/g)).toHaveLength(1);
    const audit = stripComments(readFileSync(join(src, "audit.ts"), "utf8"));
    expect(audit.match(/\bunrecordedRefusal\s*=(?!=)/g)).toBeNull();
  });
});
