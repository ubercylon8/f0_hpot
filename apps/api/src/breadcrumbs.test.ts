/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { Writable } from "node:stream";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { desc, eq } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import {
  breadcrumbAbandonSchema,
  breadcrumbAgentCountsSchema,
  breadcrumbListSchema,
  breadcrumbSchema,
  MAX_AGENT_SENSORS,
  type Breadcrumb,
} from "@f0/deception-shared";
import type Database from "better-sqlite3";
import type { Db } from "./db/index.js";
import { agentDeployments, auditLog, tokens } from "./db/schema.js";
import { buildServer } from "./server.js";
import { agentFixture, bearer, makeKey, putSensors, type AgentFixture } from "./test-helpers.js";
import { REVEALS_PER_MINUTE } from "./vault.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_ENROLLMENT_TOKEN", "F0_MASTER_KEY", "F0_AGENT_RELEASE_DIR"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);

interface Stack {
  app: FastifyInstance;
  db: Db;
  log: () => string;
  admin: Record<string, string>;
  /** linux, host writes ok, no sensors. */
  a: AgentFixture;
  /** an ssh sensor (port 2222), an smb sensor with a share, and an smb sensor without one. */
  b: AgentFixture;
  bSsh: string;
  bSmb: string;
  bSmbNoShare: string;
  bSensors: Record<string, unknown>[];
}

const open: FastifyInstance[] = [];

beforeEach(() => {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
  delete process.env.F0_INTERNAL_SECRET;
  delete process.env.F0_OPEN_MODE;
  delete process.env.F0_AGENT_RELEASE_DIR;
});

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const HOST_WRITES_OK = { state: "ok", entries: 0 };

async function heartbeat(app: FastifyInstance, agent: AgentFixture, extra: Record<string, unknown> = {}) {
  const res = await app.inject({
    method: "POST",
    url: "/api/v1/agent/heartbeat",
    headers: bearer(agent.agentKey),
    payload: { agent_id: agent.agentId, host_writes: HOST_WRITES_OK, ...extra },
  });
  expect(res.statusCode, res.body).toBe(200);
  return res.json() as {
    sensors: { id: string; kind: string; enabled: boolean; config: Record<string, unknown> }[];
    removals: { id: string; path: string }[];
    deployments: unknown[];
  };
}

async function agentSensors(app: FastifyInstance, admin: Record<string, string>, agentId: string) {
  const res = await app.inject({ method: "GET", url: "/api/v1/agents", headers: admin });
  const agent = (res.json() as { id: string; sensors: { kind: string; enabled: boolean; config: Record<string, unknown> }[] }[]).find(
    (x) => x.id === agentId,
  );
  return agent?.sensors ?? [];
}

async function saveSensors(app: FastifyInstance, admin: Record<string, string>, agentId: string, sensors: unknown[]) {
  return putSensors(app, admin, agentId, sensors);
}

async function setup(opts: { now?: () => number } = {}): Promise<Stack> {
  let text = "";
  const logStream = new Writable({
    write(chunk, _enc, cb) {
      text += String(chunk);
      cb();
    },
  });
  const built = buildServer({ dbPath: ":memory:", logStream, ...(opts.now ? { now: opts.now } : {}) });
  open.push(built.app);
  await built.app.ready();
  const admin = bearer(ADMIN);
  const a = await agentFixture(built.app, { hostname: "ws01", admin });
  const b = await agentFixture(built.app, { hostname: "srv02", admin });
  await heartbeat(built.app, a);
  const bSensors = [
    { kind: "ssh", enabled: true, config: {} },
    { kind: "smb", enabled: true, config: { share: "files", port: 445, domain: "CORP" } },
    { kind: "smb", enabled: true, config: { port: 4450 } },
  ];
  expect((await saveSensors(built.app, admin, b.agentId, bSensors)).statusCode).toBe(200);
  const stored = await agentSensors(built.app, admin, b.agentId);
  const tokenOf = (i: number) => stored[i]?.config["token_id"] as string;
  return {
    app: built.app,
    db: built.db,
    log: () => text,
    admin,
    a,
    b,
    bSsh: tokenOf(0),
    bSmb: tokenOf(1),
    bSmbNoShare: tokenOf(2),
    bSensors: stored.map((s) => ({ kind: s.kind, enabled: s.enabled, config: s.config })),
  };
}

function plant(
  s: Stack,
  body: Record<string, unknown>,
  headers: Record<string, string> = s.admin,
  agentId: string = s.a.agentId,
): Promise<LightMyRequestResponse> {
  return s.app.inject({ method: "POST", url: `/api/v1/agents/${agentId}/breadcrumbs`, headers, payload: body });
}

const sshPlant = (s: Stack, over: Record<string, unknown> = {}) => ({
  kind: "credentials_note",
  path: `/home/alice/notes/access-${randomBytes(3).toString("hex")}.txt`,
  target: { agentId: s.b.agentId, tokenId: s.bSsh },
  ...over,
});

async function planted(s: Stack, over: Record<string, unknown> = {}): Promise<Breadcrumb> {
  const res = await plant(s, sshPlant(s, over));
  expect(res.statusCode, res.body).toBe(201);
  return breadcrumbSchema.parse(res.json());
}

async function list(s: Stack, headers: Record<string, string> = s.admin): Promise<Breadcrumb[]> {
  const res = await s.app.inject({ method: "GET", url: "/api/v1/breadcrumbs", headers });
  expect(res.statusCode).toBe(200);
  return breadcrumbListSchema.parse(res.json());
}

async function one(s: Stack, id: string): Promise<Breadcrumb> {
  const found = (await list(s)).find((r) => r.id === id);
  if (!found) throw new Error(`breadcrumb ${id} not listed`);
  return found;
}

const reveal = (s: Stack, id: string, headers: Record<string, string>) =>
  s.app.inject({ method: "POST", url: `/api/v1/breadcrumbs/${id}/reveal`, headers });
const retire = (s: Stack, id: string, headers: Record<string, string> = s.admin) =>
  s.app.inject({ method: "POST", url: `/api/v1/breadcrumbs/${id}/retire`, headers });

async function passwordOf(s: Stack, id: string): Promise<string> {
  const res = await reveal(s, id, bearer(makeKey(s.db, "analyst").key));
  expect(res.statusCode, res.body).toBe(200);
  return (res.json() as { password: string }).password;
}

const auditRows = (db: Db, action?: string) =>
  db
    .select()
    .from(auditLog)
    .where(action === undefined ? undefined : eq(auditLog.action, action))
    .orderBy(desc(auditLog.id))
    .all();

const stateReport = (id: string, state: "running" | "failed", error?: string) => ({
  id,
  kind: "planted_credential",
  state,
  panics: 0,
  ...(error === undefined ? {} : { error }),
});

describe("planting", () => {
  it("plants: 201 without the password, which only reveal returns", async () => {
    const s = await setup();
    const res = await plant(s, sshPlant(s));
    expect(res.statusCode, res.body).toBe(201);
    const row = breadcrumbSchema.parse(res.json());
    expect(row).toMatchObject({
      agentId: s.a.agentId,
      hostname: "ws01",
      kind: "credentials_note",
      state: "pending",
      target: { agentId: s.b.agentId, hostname: "srv02", tokenId: s.bSsh, kind: "ssh", host: "srv02", port: 2222, present: true },
    });
    expect(row.username).toMatch(/^[a-z0-9._-]{3,32}$/);
    const password = await passwordOf(s, row.id);
    expect(password.length).toBeGreaterThanOrEqual(12);

    const agentList = await s.app.inject({ method: "GET", url: `/api/v1/agents/${s.a.agentId}/breadcrumbs`, headers: s.admin });
    const all = await s.app.inject({ method: "GET", url: "/api/v1/breadcrumbs", headers: s.admin });
    const agents = await s.app.inject({ method: "GET", url: "/api/v1/agents", headers: s.admin });
    for (const text of [res.body, agentList.body, all.body, agents.body, JSON.stringify(auditRows(s.db)), s.log()]) {
      expect(text).not.toContain(password);
    }
    for (const body of [res.json(), (agentList.json() as unknown[])[0]]) {
      for (const k of ["password", "content", "passwordHmac", "hmacKeyId", "seed"]) expect(body).not.toHaveProperty(k);
    }
    // The audit row of the plant names what was planted, never the password.
    const [audit] = auditRows(s.db, "breadcrumb.plant");
    expect(audit).toMatchObject({ outcome: "ok", targetType: "breadcrumb", targetId: row.id });
    expect(audit?.detail).toMatchObject({ kind: "credentials_note", path: row.path, targetTokenId: s.bSsh, username: row.username });
    // A reference token for the planted file, bound to the planting agent.
    const token = s.db.select().from(tokens).where(eq(tokens.id, row.tokenId)).get();
    expect(token).toMatchObject({ type: "honeypot", memo: "ws01 · breadcrumb credentials_note", status: "active" });
    const reported = await s.a.report({ tokenId: row.tokenId, severity: "high", event: { kind: "agent", tokenHint: row.tokenId, timestamp: new Date().toISOString(), sourceIp: "192.0.2.10", detail: { sensor: "planted_credential", source_ip: "192.0.2.10" } } });
    expect([200, 201]).toContain(reported.statusCode);
  });

  it("delivers the breadcrumb in A's heartbeat and nowhere in GET /agents", async () => {
    const s = await setup();
    const row = await planted(s);
    const password = await passwordOf(s, row.id);
    const answer = await heartbeat(s.app, s.a);
    expect(answer.removals).toEqual([]);
    const sensor = answer.sensors.find((x) => x.id === row.id);
    expect(sensor).toMatchObject({
      kind: "planted_credential",
      enabled: true,
      config: { path: row.path, token_id: row.tokenId, label: row.path, breadcrumb_id: row.id },
    });
    expect(String(sensor?.config["content"])).toContain(password);
    expect(String(sensor?.config["content"])).toContain(row.username);
    // B, the target, is not given it; the editor's listing does not show it.
    expect((await heartbeat(s.app, s.b)).sensors.map((x) => x.id)).not.toContain(row.id);
    const agents = await s.app.inject({ method: "GET", url: "/api/v1/agents", headers: s.admin });
    expect(agents.body).not.toContain(row.id);
    expect(agents.body).not.toContain(row.path);
  });

  it("a whole-set sensor save leaves the breadcrumb as it was", async () => {
    const s = await setup();
    expect((await saveSensors(s.app, s.admin, s.a.agentId, [{ kind: "ssh", enabled: true, config: {} }])).statusCode).toBe(200);
    const row = await planted(s);
    const before = (await heartbeat(s.app, s.a)).sensors.find((x) => x.id === row.id);
    const shown = await agentSensors(s.app, s.admin, s.a.agentId);
    expect(shown).toHaveLength(1);
    const resave = await saveSensors(s.app, s.admin, s.a.agentId, shown.map((x) => ({ kind: x.kind, enabled: x.enabled, config: x.config })));
    expect(resave.statusCode).toBe(200);
    const after = (await heartbeat(s.app, s.a)).sensors.find((x) => x.id === row.id);
    expect(after).toEqual(before);
    expect(await one(s, row.id)).toMatchObject({ state: "pending" });
  });

  it("counts breadcrumbs toward 64", async () => {
    const s = await setup();
    // Each on a port of its own: two on one port are refused (port_clash).
    const many = Array.from({ length: MAX_AGENT_SENSORS - 1 }, (_, i) => ({ kind: "http_login", enabled: true, config: { port: 20000 + i } }));
    expect((await saveSensors(s.app, s.admin, s.a.agentId, many)).statusCode).toBe(200);
    const row = await planted(s);
    const second = await plant(s, sshPlant(s));
    expect(second.statusCode).toBe(409);
    expect(second.json()).toMatchObject({ error: "sensor_cap" });
    const full = [...many, { kind: "http_login", enabled: true, config: { port: 21000 } }];
    const save = await saveSensors(s.app, s.admin, s.a.agentId, full);
    expect(save.statusCode).toBe(400);
    expect(save.json().message).toBe("64 sensors and 1 breadcrumbs are over the 64 an agent runs; retire breadcrumbs or remove sensors");
    // The heartbeat carries the 63 and the breadcrumb: 64 together.
    const answer = await heartbeat(s.app, s.a);
    expect(answer.sensors).toHaveLength(MAX_AGENT_SENSORS);
    expect(answer.sensors.at(-1)?.id).toBe(row.id);
  });

  it("refuses a target no current sensor carries", async () => {
    const s = await setup();
    const row = await planted(s);
    // B's ssh sensor removed by a save.
    expect((await saveSensors(s.app, s.admin, s.b.agentId, s.bSensors.slice(1))).statusCode).toBe(200);
    expect((await one(s, row.id)).target?.present).toBe(false);
    const res = await plant(s, sshPlant(s));
    expect(res.statusCode).toBe(400);
    expect(res.json()).toMatchObject({ error: "target_invalid" });
    // The breadcrumb is still delivered and can still be retired.
    expect((await heartbeat(s.app, s.a)).sensors.map((x) => x.id)).toContain(row.id);
    expect((await retire(s, row.id)).statusCode).toBe(200);
  });

  it("refuses a kind the target cannot take", async () => {
    const s = await setup();
    const rdp = await plant(s, sshPlant(s, { kind: "rdp_file", path: "/home/alice/Documents/jump.rdp" }));
    expect(rdp.statusCode).toBe(400);
    expect(rdp.json()).toMatchObject({ error: "target_invalid" });
    const script = await plant(
      s,
      sshPlant(s, { kind: "script", path: "/home/alice/scripts/check.sh", target: { agentId: s.b.agentId, tokenId: s.bSmbNoShare } }),
    );
    expect(script.statusCode).toBe(400);
    expect(script.json()).toMatchObject({ error: "target_invalid" });
    const unknownAgent = await plant(s, sshPlant(s, { target: { agentId: "agt_none", tokenId: s.bSsh } }));
    expect(unknownAgent.statusCode).toBe(400);
    // The token of another agent's sensor is not a target of this one.
    const wrongAgent = await plant(s, sshPlant(s, { target: { agentId: s.a.agentId, tokenId: s.bSsh } }));
    expect(wrongAgent.statusCode).toBe(400);
    // An smb target with a share and a domain renders with both.
    const ok = await plant(s, sshPlant(s, { kind: "script", path: "/home/alice/scripts/check.sh", target: { agentId: s.b.agentId, tokenId: s.bSmb } }));
    expect(ok.statusCode, ok.body).toBe(201);
    const content = String((await heartbeat(s.app, s.a)).sensors.find((x) => x.id === ok.json().id)?.config["content"]);
    expect(content).toContain("files");
  });

  it("one user name per target", async () => {
    const s = await setup();
    await planted(s, { username: "svc_backup" });
    const again = await plant(s, sshPlant(s, { username: "svc_backup" }));
    expect(again.statusCode).toBe(409);
    expect(again.json()).toMatchObject({ error: "username_in_use" });
    const other = await plant(s, sshPlant(s, { username: "svc_backup", target: { agentId: s.b.agentId, tokenId: s.bSmb } }));
    expect(other.statusCode, other.body).toBe(201);
    // The stored rule: no capital, nothing shorter than 3, whatever the looser shared schema takes.
    for (const username of ["Svc_Backup", "ab"]) {
      const res = await plant(s, sshPlant(s, { username }));
      expect(res.statusCode, username).toBe(400);
    }
  });

  it("refuses an agent too old to keep a manifest, or whose manifest is unreadable", async () => {
    const s = await setup();
    const c = await agentFixture(s.app, { hostname: "ws03", admin: s.admin });
    const old = await plant(s, sshPlant(s), s.admin, c.agentId);
    expect(old.statusCode).toBe(409);
    expect(old.json()).toMatchObject({ error: "agent_too_old" });
    await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(c.agentKey),
      payload: { agent_id: c.agentId, host_writes: { state: "unreadable", entries: 0, error: "bad manifest" } },
    });
    const unreadable = await plant(s, sshPlant(s), s.admin, c.agentId);
    expect(unreadable.statusCode).toBe(409);
    expect(unreadable.json()).toMatchObject({ error: "host_writes_unavailable" });
    expect(unreadable.json().message).toContain("unreadable");
    // Unknown agent, unknown platform, refused path, path in use.
    expect((await plant(s, sshPlant(s), s.admin, "agt_none")).statusCode).toBe(404);
    const plan9 = await agentFixture(s.app, { hostname: "ws04", platform: "plan9/amd64", admin: s.admin });
    await heartbeat(s.app, plan9);
    expect((await plant(s, sshPlant(s), s.admin, plan9.agentId)).json()).toMatchObject({ error: "platform_unknown" });
    const denied = await plant(s, sshPlant(s, { path: "/etc/cron.d/backup" }));
    expect(denied.statusCode).toBe(400);
    expect(denied.json()).toMatchObject({ error: "path_refused" });
    const row = await planted(s);
    const same = await plant(s, sshPlant(s, { path: `/home/alice//notes/${row.path.split("/").pop()}` }));
    expect(same.statusCode).toBe(409);
    expect(same.json()).toMatchObject({ error: "path_in_use" });
  });
});

describe("states and removals", () => {
  it("records the state the agent reports", async () => {
    let t = Date.parse("2026-12-12T10:00:00.000Z");
    const s = await setup({ now: () => t });
    const row = await planted(s);
    await heartbeat(s.app, s.a, { sensors: [stateReport(row.id, "running")] });
    expect(await one(s, row.id)).toMatchObject({ state: "planted", stateError: null });
    // A minute on (a change of state is audited at most once a minute).
    t += 61_000;
    const error = "path refused (exists_not_ours): /home/alice/notes/x.txt exists and this agent did not create it";
    await heartbeat(s.app, s.a, { sensors: [stateReport(row.id, "failed", error)] });
    const refused = await one(s, row.id);
    expect(refused.state).toBe("refused");
    expect(refused.stateError).toContain("path refused (exists_not_ours)");
    // Each change is audited, the agent as the actor, without its text.
    const audits = auditRows(s.db, "breadcrumb.state");
    expect(audits.map((r) => r.detail)).toEqual([
      { from: "planted", to: "refused" },
      { from: "pending", to: "planted" },
    ]);
    expect(audits[0]).toMatchObject({ actorKind: "agent", actorId: s.a.agentId, targetId: row.id });
    // The same report again changes nothing and writes nothing.
    await heartbeat(s.app, s.a, { sensors: [stateReport(row.id, "failed", error)] });
    expect(auditRows(s.db, "breadcrumb.state")).toHaveLength(2);
  });

  it("retires: the removal goes out, the file's sensor stops, the result lands", async () => {
    const s = await setup();
    const row = await planted(s);
    const res = await retire(s, row.id);
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ state: "retiring" });
    expect(auditRows(s.db, "breadcrumb.retire")[0]).toMatchObject({ outcome: "ok", targetId: row.id, detail: { from: "pending" } });
    const answer = await heartbeat(s.app, s.a);
    expect(answer.sensors.map((x) => x.id)).not.toContain(row.id);
    expect(answer.removals).toHaveLength(1);
    const removal = answer.removals[0]!;
    expect(removal.path).toBe(row.path);
    // Retiring again while the removal is out changes nothing.
    expect((await retire(s, row.id)).statusCode).toBe(200);
    expect((await heartbeat(s.app, s.a)).removals).toEqual([removal]);
    await heartbeat(s.app, s.a, { removal_results: [{ id: removal.id, outcome: "removed" }] });
    const done = await one(s, row.id);
    expect(done.state).toBe("retired");
    expect(done.retiredAt).not.toBeNull();
    expect((await heartbeat(s.app, s.a)).removals).toEqual([]);
    expect((await retire(s, row.id)).json()).toMatchObject({ error: "already_retired" });
  });

  it("missing (a result lost in a crash, asked again) is retired", async () => {
    const s = await setup();
    const row = await planted(s);
    await retire(s, row.id);
    const [removal] = (await heartbeat(s.app, s.a)).removals;
    await heartbeat(s.app, s.a, { removal_results: [{ id: removal!.id, outcome: "missing", error: "nothing is at the path" }] });
    expect(await one(s, row.id)).toMatchObject({ state: "retired", stateError: null });
  });

  it("retire of a file the agent no longer knows", async () => {
    const s = await setup();
    const row = await planted(s);
    await retire(s, row.id);
    const [removal] = (await heartbeat(s.app, s.a)).removals;
    await heartbeat(s.app, s.a, {
      removal_results: [{ id: removal!.id, outcome: "not_ours", error: `this agent did not create a file at ${row.path}; nothing was removed` }],
    });
    const refused = await one(s, row.id);
    expect(refused.state).toBe("retire_refused");
    expect(refused.stateError?.startsWith("not_ours: ")).toBe(true);
    // Not delivered while refused: the agent is not asked to plant it again.
    expect((await heartbeat(s.app, s.a)).sensors.map((x) => x.id)).not.toContain(row.id);
    expect((await retire(s, row.id)).json()).toMatchObject({ state: "retiring" });
  });

  it("retire of a file that was present says it was left in place", async () => {
    const s = await setup();
    const row = await planted(s);
    await retire(s, row.id);
    const [removal] = (await heartbeat(s.app, s.a)).removals;
    const error = `path refused (exists_not_ours): ${row.path} was found present, not created by this agent; left in place`;
    await heartbeat(s.app, s.a, { removal_results: [{ id: removal!.id, outcome: "not_ours", error }] });
    const refused = await one(s, row.id);
    expect(refused.state).toBe("retire_refused");
    expect(refused.stateError).toContain("left in place");
    expect(refused.stateError).toContain("exists_not_ours");
  });

  it("removing the planting agent orphans its breadcrumbs and keeps them", async () => {
    const s = await setup();
    const row = await planted(s);
    const res = await s.app.inject({ method: "DELETE", url: `/api/v1/agents/${s.a.agentId}`, headers: s.admin });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ ok: true, breadcrumbsOrphaned: 1 });
    expect(res.json().note).toContain("can no longer remove them");
    expect(auditRows(s.db, "agent.revoke")[0]?.detail).toMatchObject({ breadcrumbsOrphaned: 1, breadcrumbs: [row.id] });
    expect(await one(s, row.id)).toMatchObject({ state: "orphaned" });
    const again = await retire(s, row.id);
    expect(again.statusCode).toBe(409);
    expect(again.json()).toMatchObject({ error: "orphaned" });
    // The password can still be revealed (an incident may need it).
    expect((await reveal(s, row.id, bearer(makeKey(s.db, "analyst").key))).statusCode).toBe(200);
  });
});

describe("the reveal", () => {
  it("reveal is for credentials:reveal and audited without the value", async () => {
    const s = await setup();
    const row = await planted(s);
    const analyst = bearer(makeKey(s.db, "analyst").key);
    const res = await reveal(s, row.id, analyst);
    expect(res.statusCode).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    const { password } = res.json() as { password: string };
    expect(Object.keys(res.json())).toEqual(["password"]);
    for (const role of ["operator", "viewer"] as const) {
      const refused = await reveal(s, row.id, bearer(makeKey(s.db, role).key));
      expect(refused.statusCode, role).toBe(403);
      expect(refused.body).not.toContain(password);
    }
    const audits = auditRows(s.db, "breadcrumb.reveal");
    expect(audits.map((r) => r.outcome).sort()).toEqual(["denied", "denied", "ok"]);
    expect(JSON.stringify(audits)).not.toContain(password);
    expect(s.log()).not.toContain(password);
    expect((await reveal(s, "brc_none", analyst)).statusCode).toBe(404);
  });

  it("the 31st reveal in a minute, incidents and breadcrumbs together, is 429", async () => {
    const s = await setup();
    const row = await planted(s);
    const analyst = bearer(makeKey(s.db, "analyst").key);
    const half = Math.floor(REVEALS_PER_MINUTE / 2);
    for (let i = 0; i < half; i++) {
      const res = await s.app.inject({ method: "POST", url: "/api/v1/incidents/inc_none/reveal", headers: analyst });
      expect(res.statusCode).toBe(404);
    }
    for (let i = half; i < REVEALS_PER_MINUTE; i++) expect((await reveal(s, row.id, analyst)).statusCode).toBe(200);
    expect((await reveal(s, row.id, analyst)).statusCode).toBe(429);
    const incident = await s.app.inject({ method: "POST", url: "/api/v1/incidents/inc_none/reveal", headers: analyst });
    expect(incident.statusCode).toBe(429);
  });
});

describe("an attacker's view", () => {
  it("a viewer key reads the list, without a password, and can plant, retire and reveal nothing", async () => {
    const s = await setup();
    const row = await planted(s);
    const viewer = bearer(makeKey(s.db, "viewer").key);
    expect((await list(s, viewer)).map((r) => r.id)).toEqual([row.id]);
    expect((await plant(s, sshPlant(s), viewer)).statusCode).toBe(403);
    expect((await retire(s, row.id, viewer)).statusCode).toBe(403);
    expect((await reveal(s, row.id, viewer)).statusCode).toBe(403);
    expect(await one(s, row.id)).toMatchObject({ state: "pending" });
  });

  it("an operator plants and retires but cannot read a password: the reveal is the analyst's, and nothing else carries it", async () => {
    // The incident reveal and this one ask for credentials:reveal on every
    // request, audit it first and limit it (and a console session must have
    // confirmed its key within 5 minutes, step-up.test.ts); an operator
    // lacks the permission.
    const s = await setup();
    const operator = bearer(makeKey(s.db, "operator").key);
    const res = await plant(s, sshPlant(s), operator);
    expect(res.statusCode).toBe(201);
    const id = (res.json() as Breadcrumb).id;
    expect((await reveal(s, id, operator)).statusCode).toBe(403);
    const password = await passwordOf(s, id);
    for (const url of ["/api/v1/breadcrumbs", `/api/v1/agents/${s.a.agentId}/breadcrumbs`, "/api/v1/agents", "/api/v1/tokens", "/api/v1/audit"]) {
      const got = await s.app.inject({ method: "GET", url, headers: operator });
      expect(got.body, url).not.toContain(password);
    }
    expect((await retire(s, id, operator)).statusCode).toBe(200);
  });

  it("no route takes a password: a plant that brings one is refused", async () => {
    const s = await setup();
    const res = await plant(s, sshPlant(s, { password: "Chosen-password-1" }));
    expect(res.statusCode).toBe(400);
    expect(res.json()).toMatchObject({ error: "invalid_request" });
    expect(await list(s)).toEqual([]);
  });

  it("an agent's key opens none of the console's breadcrumb routes", async () => {
    const s = await setup();
    const row = await planted(s);
    for (const [method, url] of [
      ["POST", `/api/v1/agents/${s.a.agentId}/breadcrumbs`],
      ["GET", `/api/v1/agents/${s.a.agentId}/breadcrumbs`],
      ["GET", "/api/v1/breadcrumbs"],
      ["POST", `/api/v1/breadcrumbs/${row.id}/retire`],
      ["POST", `/api/v1/breadcrumbs/${row.id}/reveal`],
    ] as const) {
      const res = await s.app.inject({ method, url, headers: s.a.headers, payload: method === "POST" ? sshPlant(s) : undefined });
      expect(res.statusCode, url).toBe(401);
    }
  });

  it("agent B cannot see, move or retire agent A's breadcrumb, by state report or by removal result", async () => {
    const s = await setup();
    const row = await planted(s);
    expect((await heartbeat(s.app, s.b, { sensors: [stateReport(row.id, "failed", "x")] })).sensors.map((x) => x.id)).not.toContain(row.id);
    expect(await one(s, row.id)).toMatchObject({ state: "pending" });
    await retire(s, row.id);
    const [removal] = (await heartbeat(s.app, s.a)).removals;
    // B is not sent A's removal, and B naming it changes nothing.
    expect((await heartbeat(s.app, s.b)).removals).toEqual([]);
    await heartbeat(s.app, s.b, { removal_results: [{ id: removal!.id, outcome: "removed" }] });
    expect(await one(s, row.id)).toMatchObject({ state: "retiring" });
    expect(s.log()).toMatch(/1 breadcrumb state or removal report\(s\) ignored/);
  });

  it("an agent can call its own breadcrumb retired only once it is asked to remove it", async () => {
    // What a lying agent A can do: answer `removed` without removing the
    // file. It can do so only for a removal the console sent (the row is
    // retiring), so the console shows retired while the file may stay. That
    // is worth nothing beyond what A already holds: A runs as root on the
    // host and can keep, copy or delete the file whatever it reports, and
    // the row (password, HMAC) stays, so a use of the credential is still
    // attributed.
    const s = await setup();
    const row = await planted(s);
    await heartbeat(s.app, s.a, { removal_results: [{ id: "rmv_forged", outcome: "removed" }] });
    await heartbeat(s.app, s.a, { removal_results: [{ id: row.id, outcome: "removed" }] });
    expect(await one(s, row.id)).toMatchObject({ state: "pending" });
  });

  it("a replayed or forged removal result changes nothing", async () => {
    const s = await setup();
    const row = await planted(s);
    await retire(s, row.id);
    const [first] = (await heartbeat(s.app, s.a)).removals;
    await heartbeat(s.app, s.a, { removal_results: [{ id: first!.id, outcome: "changed", error: "changed since written" }] });
    expect(await one(s, row.id)).toMatchObject({ state: "retire_refused" });
    await retire(s, row.id);
    const [second] = (await heartbeat(s.app, s.a)).removals;
    expect(second!.id).not.toBe(first!.id);
    // The first attempt's result, sent again (or as `removed`), is not this attempt's.
    await heartbeat(s.app, s.a, { removal_results: [{ id: first!.id, outcome: "removed" }] });
    await heartbeat(s.app, s.a, { removal_results: [{ id: "rmv_" + "x".repeat(20), outcome: "removed" }] });
    expect(await one(s, row.id)).toMatchObject({ state: "retiring" });
    // This attempt's result, twice: the first settles it, the second is ignored.
    await heartbeat(s.app, s.a, { removal_results: [{ id: second!.id, outcome: "removed" }] });
    await heartbeat(s.app, s.a, { removal_results: [{ id: second!.id, outcome: "not_ours", error: "late" }] });
    expect(await one(s, row.id)).toMatchObject({ state: "retired", stateError: null });
    expect(auditRows(s.db, "breadcrumb.state").map((r) => (r.detail as { to: string }).to)).toEqual(["retired", "retire_refused"]);
  });

  it("an agent's text reaches no rendered file, log line or audit row as it was sent", async () => {
    const s = await setup();
    // A target agent whose reported host name is no plain host name.
    const c = await agentFixture(s.app, { hostname: "srv$(touch_x)", admin: s.admin });
    expect((await saveSensors(s.app, s.admin, c.agentId, [{ kind: "ssh", enabled: true, config: {} }])).statusCode).toBe(200);
    const cToken = (await agentSensors(s.app, s.admin, c.agentId))[0]?.config["token_id"] as string;
    const refused = await plant(s, sshPlant(s, { target: { agentId: c.agentId, tokenId: cToken } }));
    expect(refused.statusCode).toBe(400);
    expect(refused.json()).toMatchObject({ error: "render_refused" });
    expect(refused.json().message).toContain("targetHost");
    const given = await plant(s, sshPlant(s, { target: { agentId: c.agentId, tokenId: cToken }, targetHost: "srv03" }));
    expect(given.statusCode, given.body).toBe(201);
    const content = String((await heartbeat(s.app, s.a)).sensors.find((x) => x.id === given.json().id)?.config["content"]);
    expect(content).toContain("srv03");
    expect(content).not.toContain("touch_x");
    // A removal error with line breaks and controls.
    const row = await planted(s);
    await retire(s, row.id);
    const [removal] = (await heartbeat(s.app, s.a)).removals;
    const hostile = "refused\nINJECTED audit line\r\u2028x\u0000\u202e";
    await heartbeat(s.app, s.a, { removal_results: [{ id: removal!.id, outcome: "refused", error: hostile }] });
    const shown = await one(s, row.id);
    expect(shown.stateError).toMatch(/^refused: refused INJECTED audit line/);
    expect(shown.stateError).not.toMatch(/[\r\n\u2028\u0000\u202e]/);
    expect(s.log()).not.toContain("INJECTED");
    expect(JSON.stringify(auditRows(s.db))).not.toContain("INJECTED");
    // A failed state's text too.
    await heartbeat(s.app, s.a, { sensors: [stateReport(given.json().id, "failed", "bad\nINJECTED2")] });
    expect((await one(s, given.json().id)).stateError).toBe("bad INJECTED2");
    expect(s.log()).not.toContain("INJECTED2");
  });

  it("a plant racing a sensor save that removes its target ends one way or the other, never half", async () => {
    for (let round = 0; round < 6; round++) {
      const s = await setup();
      const [planting, saving] = await Promise.all([
        plant(s, sshPlant(s)),
        saveSensors(s.app, s.admin, s.b.agentId, s.bSensors.slice(1)),
      ]);
      expect(saving.statusCode).toBe(200);
      expect([201, 400]).toContain(planting.statusCode);
      const rows = await list(s);
      if (planting.statusCode === 201) {
        expect(rows).toHaveLength(1);
        expect(rows[0]?.target?.present).toBe(false);
      } else {
        expect(planting.json()).toMatchObject({ error: "target_invalid" });
        expect(rows).toEqual([]);
      }
      await s.app.close();
      open.pop();
    }
  });
});

describe("the first review", () => {
  const enroll = (s: Stack, hostname: string) =>
    s.app.inject({
      method: "POST",
      url: "/api/v1/agent/enroll",
      payload: { enrollment_token: process.env.F0_ENROLLMENT_TOKEN, hostname, platform: "linux/amd64" },
    });
  const reenroll = (s: Stack, agentId: string, headers: Record<string, string>) =>
    s.app.inject({ method: "POST", url: `/api/v1/agents/${agentId}/reenroll`, headers });
  const beatAs = (s: Stack, agentId: string, agentKey: string) =>
    s.app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(agentKey),
      payload: { agent_id: agentId, host_writes: HOST_WRITES_OK },
    });

  it("an operator cannot take a planted password through a re-enrolment (the reviewer's chain)", async () => {
    const s = await setup();
    const row = await planted(s);
    const password = await passwordOf(s, row.id);
    const operator = bearer(makeKey(s.db, "operator").key);
    // The chain: the enrolment token, the re-enrol window, an enrolment, a heartbeat.
    const boot = await s.app.inject({ method: "GET", url: "/api/v1/agent-bootstrap", headers: operator });
    expect(boot.statusCode).toBe(200);
    const refused = await reenroll(s, s.a.agentId, operator);
    expect(refused.statusCode).toBe(403);
    expect(refused.json()).toMatchObject({ error: "breadcrumbs_delivered" });
    expect(refused.json().message).toContain("credentials:reveal");
    expect(refused.json().message).toContain("retire");
    expect(auditRows(s.db, "agent.reenroll_open")[0]).toMatchObject({
      outcome: "denied",
      detail: { reason: "permission", permission: "credentials:reveal" },
    });
    const taken = await enroll(s, "ws01");
    expect(taken.statusCode).toBe(409);
    expect(taken.body).not.toContain(password);

    // Someone who may reveal credentials may open it; the rows name what the new key receives.
    const analystOperator = bearer(makeKey(s.db, "admin").key);
    const opened = await reenroll(s, s.a.agentId, analystOperator);
    expect(opened.statusCode).toBe(200);
    expect(auditRows(s.db, "agent.reenroll_open")[0]).toMatchObject({
      outcome: "ok",
      detail: { breadcrumbs: [row.id], breadcrumbCount: 1 },
    });
    // While the window is open no breadcrumb is planted on the agent.
    const during = await plant(s, sshPlant(s));
    expect(during.statusCode).toBe(409);
    expect(during.json()).toMatchObject({ error: "reenroll_open" });
    const again = await enroll(s, "ws01");
    expect(again.statusCode).toBe(200);
    const { agent_id, agent_key } = again.json() as { agent_id: string; agent_key: string };
    expect(agent_id).toBe(s.a.agentId);
    expect(auditRows(s.db, "agent.enroll")[0]?.detail).toMatchObject({ reenrolled: true, breadcrumbs: [row.id], breadcrumbCount: 1 });
    const beat = await beatAs(s, agent_id, agent_key);
    expect(beat.body).toContain(password);

    // An agent whose breadcrumbs are all retiring (no file is delivered) may be re-enrolled by an operator.
    await retire(s, row.id);
    const after = await reenroll(s, s.a.agentId, operator);
    expect(after.statusCode).toBe(200);
  });

  it("a newly enrolled agent, or one enrolled again after its removal, receives no other agent's breadcrumb", async () => {
    const s = await setup();
    const row = await planted(s);
    const password = await passwordOf(s, row.id);
    const fresh = await enroll(s, "ws05");
    expect(fresh.statusCode).toBe(201);
    const f = fresh.json() as { agent_id: string; agent_key: string };
    expect((await beatAs(s, f.agent_id, f.agent_key)).body).not.toContain(password);
    // The same host name in another case or with spaces is the enrolled host: refused.
    for (const name of ["WS01", " ws01 "]) expect((await enroll(s, name)).statusCode).toBe(409);
    // Removed, then enrolled again: a new agent, and the breadcrumb is orphaned, never delivered.
    expect((await s.app.inject({ method: "DELETE", url: `/api/v1/agents/${s.a.agentId}`, headers: s.admin })).statusCode).toBe(200);
    const back = await enroll(s, "ws01");
    expect(back.statusCode).toBe(201);
    const k = back.json() as { agent_id: string; agent_key: string };
    expect(k.agent_id).not.toBe(s.a.agentId);
    const beat = await beatAs(s, k.agent_id, k.agent_key);
    expect(beat.body).not.toContain(password);
    expect(beat.body).not.toContain(row.id);
  });

  it("a compromised agent cannot flood the audit log (the reviewer's loop)", async () => {
    let t = Date.parse("2026-12-12T10:00:00.000Z");
    const s = await setup({ now: () => t });
    const ids: string[] = [];
    for (let i = 0; i < MAX_AGENT_SENSORS; i++) ids.push((await planted(s)).id);
    const stateRows = () => auditRows(s.db, "breadcrumb.state");
    const beat = async (state: "running" | "failed", error?: string) => {
      await heartbeat(s.app, s.a, { sensors: ids.map((id) => stateReport(id, state, error)) });
      t += 1000;
    };
    // Ten beats, the error text new each time (the reviewer's loop wrote 640
    // rows): one row per breadcrumb for its change of state, one for the first
    // change of its text alone; the row keeps the newest text.
    for (let i = 0; i < 10; i++) await beat("failed", `no room ${i}`);
    expect(stateRows()).toHaveLength(2 * MAX_AGENT_SENSORS);
    expect(stateRows()[0]?.detail).toEqual({ from: "refused", to: "refused", errorChanged: true });
    expect((await one(s, ids[0]!)).stateError).toBe("no room 9");
    // Ten beats flapping within the minute: nothing more.
    for (let i = 0; i < 10; i++) await beat(i % 2 === 0 ? "running" : "failed", "no room");
    expect(stateRows()).toHaveLength(2 * MAX_AGENT_SENSORS);
    expect((await one(s, ids[0]!)).state).toBe("refused");
    // A minute on: one row each, counting the changes not written.
    t += 61_000;
    await beat("running");
    expect(stateRows()).toHaveLength(3 * MAX_AGENT_SENSORS);
    expect(stateRows()[0]?.detail).toEqual({ from: "refused", to: "planted", suppressed: 10, errorSuppressed: 8 });
    // A change of error text alone: written at most once per breadcrumb per 10 minutes.
    t += 20 * 60_000;
    await beat("failed", "a");
    expect(stateRows()).toHaveLength(4 * MAX_AGENT_SENSORS);
    t += 60_000;
    await beat("failed", "b");
    expect(stateRows()).toHaveLength(5 * MAX_AGENT_SENSORS);
    expect(stateRows()[0]?.detail).toEqual({ from: "refused", to: "refused", errorChanged: true });
    t += 60_000;
    await beat("failed", "c");
    expect(stateRows()).toHaveLength(5 * MAX_AGENT_SENSORS);
    expect((await one(s, ids[0]!)).stateError).toBe("c");
    t += 10 * 60_000;
    await beat("failed", "d");
    expect(stateRows()).toHaveLength(6 * MAX_AGENT_SENSORS);
    expect(stateRows()[0]?.detail).toEqual({ from: "refused", to: "refused", errorChanged: true, suppressed: 1 });
    expect(JSON.stringify(stateRows())).not.toContain("no room");
  });

  it("an agent that keeps reporting a breadcrumb the API refuses to deliver writes a row a minute at most", async () => {
    let t = Date.parse("2026-12-12T10:00:00.000Z");
    const s = await setup({ now: () => t });
    const row = await planted(s);
    // Re-enrolled as Windows: the Unix path is refused at delivery.
    expect((await reenroll(s, s.a.agentId, s.admin)).statusCode).toBe(200);
    const win = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/enroll",
      payload: { enrollment_token: process.env.F0_ENROLLMENT_TOKEN, hostname: "ws01", platform: "windows/amd64" },
    });
    const k = win.json() as { agent_id: string; agent_key: string };
    const a = { ...s.a, agentKey: k.agent_key };
    for (let i = 0; i < 10; i++) {
      await heartbeat(s.app, a, { sensors: [stateReport(row.id, "running")] });
      t += 1000;
    }
    expect(auditRows(s.db, "breadcrumb.state").length).toBeLessThanOrEqual(2);
    expect((await one(s, row.id)).state).toBe("refused");
  });

  it("refusing a delivery writes the state and its audit row together, or neither", async () => {
    let t = Date.parse("2026-12-12T10:00:00.000Z");
    const s = await setup({ now: () => t });
    const row = await planted(s);
    await heartbeat(s.app, s.a, { sensors: [stateReport(row.id, "running")] });
    // Past the minute in which a second change of state would not be audited.
    t += 61_000;
    const client = (s.db as unknown as { $client: Database.Database }).$client;
    client.exec(
      "CREATE TRIGGER no_state_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'breadcrumb.state' BEGIN SELECT RAISE(ABORT, 'audit refused'); END",
    );
    await reenroll(s, s.a.agentId, s.admin);
    const win = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/enroll",
      payload: { enrollment_token: process.env.F0_ENROLLMENT_TOKEN, hostname: "ws01", platform: "windows/amd64" },
    });
    const k = win.json() as { agent_id: string; agent_key: string };
    const res = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(k.agent_key),
      payload: { agent_id: k.agent_id, host_writes: HOST_WRITES_OK },
    });
    expect(res.statusCode).toBe(500);
    expect((await one(s, row.id)).state).toBe("planted");
  });

  it("a sensor save may not take a live breadcrumb's path, and a plant may not take a sensor's or a deployment's", async () => {
    const s = await setup();
    const row = await planted(s, { path: "/home/alice/notes/vpn.txt" });
    const at = async (sensor: Record<string, unknown>) => saveSensors(s.app, s.admin, s.a.agentId, [sensor]);
    for (const sensor of [
      { kind: "planted_credential", enabled: true, config: { path: "/home/alice/notes/vpn.txt" } },
      { kind: "file_watch", enabled: true, config: { path: "/home/alice//notes/vpn.txt" } },
      { kind: "file_watch", enabled: true, config: { path: "/home/alice/notes" } },
    ]) {
      const res = await at(sensor);
      expect(res.statusCode, JSON.stringify(sensor)).toBe(409);
      expect(res.json()).toMatchObject({ error: "breadcrumb_path" });
      expect(res.json().message).toContain(row.id);
    }
    expect((await at({ kind: "file_watch", enabled: true, config: { path: "/home/alice/other" } })).statusCode).toBe(200);
    // The other way round.
    expect((await at({ kind: "file_watch", enabled: true, config: { path: "/home/alice/watched" } })).statusCode).toBe(200);
    for (const path of ["/home/alice/watched", "/home/alice/watched/keys.txt"]) {
      const res = await plant(s, sshPlant(s, { path }));
      expect(res.statusCode, path).toBe(409);
      expect(res.json()).toMatchObject({ error: "path_in_use" });
    }
    s.db
      .insert(agentDeployments)
      .values({ id: "dep_x", agentId: s.a.agentId, tokenId: "tok_x", kind: "file", targetDir: "/home/alice/docs", filename: "q3.docx" })
      .run();
    const dep = await plant(s, sshPlant(s, { path: "/home/alice/docs/q3.docx" }));
    expect(dep.statusCode).toBe(409);
    expect(dep.json()).toMatchObject({ error: "path_in_use" });
  });

  it("abandons a refused retirement: the file is left, said so, and the path and user name are free", async () => {
    const s = await setup();
    const row = await planted(s, { username: "svc_report", path: "/home/alice/notes/db.txt" });
    const abandon = (headers: Record<string, string> = s.admin) =>
      s.app.inject({ method: "POST", url: `/api/v1/breadcrumbs/${row.id}/abandon`, headers });
    const early = await abandon();
    expect(early.statusCode).toBe(409);
    expect(early.json()).toMatchObject({ error: "not_abandonable" });
    await retire(s, row.id);
    const [removal] = (await heartbeat(s.app, s.a)).removals;
    await heartbeat(s.app, s.a, { removal_results: [{ id: removal!.id, outcome: "changed", error: "changed since it was written" }] });
    expect((await abandon(bearer(makeKey(s.db, "viewer").key))).statusCode).toBe(403);
    const res = await abandon(bearer(makeKey(s.db, "operator").key));
    expect(res.statusCode, res.body).toBe(200);
    const body = breadcrumbAbandonSchema.parse(res.json());
    expect(body.breadcrumb.state).toBe("abandoned");
    expect(body.note).toContain("left on the host");
    expect(body.note).toContain("(changed;");
    expect(body.breadcrumb.stateError).toBe("changed: changed since it was written");
    expect(auditRows(s.db, "breadcrumb.abandon")[0]).toMatchObject({
      outcome: "ok",
      targetId: row.id,
      detail: { from: "retire_refused", path: row.path, reason: "changed", note: body.note },
    });
    expect((await abandon()).json()).toMatchObject({ error: "not_abandonable" });
    expect((await retire(s, row.id)).json()).toMatchObject({ error: "abandoned" });
    // Final: not delivered, no removal; the path and the user name can be planted again.
    const beat = await heartbeat(s.app, s.a);
    expect(beat.sensors.map((x) => x.id)).not.toContain(row.id);
    expect(beat.removals).toEqual([]);
    expect((await plant(s, sshPlant(s, { username: "svc_report", path: "/home/alice/notes/db.txt" }))).statusCode).toBe(201);
  });

  it("the agent-removal audit row counts the orphans it does not list", async () => {
    const s = await setup();
    const ids: string[] = [];
    for (let i = 0; i < MAX_AGENT_SENSORS; i++) ids.push((await planted(s)).id);
    for (const id of ids.slice(0, 6)) await retire(s, id);
    for (let i = 0; i < 6; i++) ids.push((await planted(s)).id);
    const res = await s.app.inject({ method: "DELETE", url: `/api/v1/agents/${s.a.agentId}`, headers: s.admin });
    expect(res.json()).toMatchObject({ breadcrumbsOrphaned: 70 });
    const detail = auditRows(s.db, "agent.revoke")[0]?.detail as { breadcrumbs: string[]; breadcrumbsOrphaned: number; breadcrumbsNotListed: number };
    expect(detail.breadcrumbs).toHaveLength(64);
    expect(detail.breadcrumbsOrphaned).toBe(70);
    expect(detail.breadcrumbsNotListed).toBe(6);
  });

  it("a heartbeat that delivers 64 breadcrumbs and takes 64 reports costs a bounded number of statements", async () => {
    const s = await setup();
    const ids: string[] = [];
    for (let i = 0; i < MAX_AGENT_SENSORS; i++) ids.push((await planted(s)).id);
    await heartbeat(s.app, s.a, { sensors: ids.map((id) => stateReport(id, "running")) });
    const client = (s.db as unknown as { $client: Database.Database }).$client;
    const prepare = client.prepare.bind(client);
    let statements = 0;
    client.prepare = ((source: string) => {
      statements += 1;
      return prepare(source);
    }) as typeof client.prepare;
    const started = performance.now();
    const answer = await heartbeat(s.app, s.a, { sensors: ids.map((id) => stateReport(id, "running")) });
    const ms = performance.now() - started;
    client.prepare = prepare as typeof client.prepare;
    expect(answer.sensors).toHaveLength(MAX_AGENT_SENSORS);
    process.stderr.write(`heartbeat with 64 breadcrumbs: ${statements} statements, ${ms.toFixed(1)} ms\n`);
    expect(statements).toBeLessThan(80);
  });

  it("a breadcrumb whose reference token is revoked or deleted is shown so, and its reads are not silently lost", async () => {
    const s = await setup();
    const row = await planted(s);
    expect((await one(s, row.id)).tokenStatus).toBe("active");
    const read = () =>
      s.a.report({
        tokenId: row.tokenId,
        severity: "high",
        event: { kind: "agent", tokenHint: row.tokenId, timestamp: new Date().toISOString(), sourceIp: "192.0.2.10", detail: { sensor: "planted_credential" } },
      });
    expect([200, 201]).toContain((await read()).statusCode);
    expect((await s.app.inject({ method: "DELETE", url: `/api/v1/tokens/${row.tokenId}`, headers: s.admin })).statusCode).toBe(200);
    expect((await one(s, row.id)).tokenStatus).toBe("revoked");
    expect((await read()).statusCode).toBe(404);
    expect((await s.app.inject({ method: "DELETE", url: `/api/v1/tokens/${row.tokenId}?hard=true`, headers: s.admin })).statusCode).toBe(200);
    expect((await one(s, row.id)).tokenStatus).toBe("missing");
    expect((await read()).statusCode).toBe(422);
  });
});

describe("the second review", () => {
  const deploy = (s: Stack, tokenId: string, targetDir: string) =>
    s.app.inject({ method: "POST", url: `/api/v1/agents/${s.a.agentId}/deploy`, headers: s.admin, payload: { token_id: tokenId, target_dir: targetDir } });
  const webBug = async (s: Stack) => {
    const res = await s.app.inject({ method: "POST", url: "/api/v1/tokens", headers: s.admin, payload: { type: "web_bug", memo: "deploy" } });
    expect(res.statusCode).toBe(201);
    return (res.json() as { id: string }).id;
  };

  it("a deployment may not write a live breadcrumb's file, and a plant may not take a deployment's path, however spelt", async () => {
    const s = await setup();
    const first = await webBug(s);
    const row = await planted(s, { path: `/home/alice/drop/${first}.url` });
    // ("/home/alice/./drop" is refused before this, by the host path rules.)
    for (const dir of ["/home/alice/drop", "/home/alice/drop/", "/home/alice//drop", "/home/alice//drop//"]) {
      const res = await deploy(s, first, dir);
      expect(res.statusCode, dir).toBe(409);
      expect(res.json()).toMatchObject({ error: "breadcrumb_path" });
      expect(res.json().message).toContain(row.id);
    }
    expect(await heartbeat(s.app, s.a).then((a) => a.deployments)).toEqual([]);
    // The other way round.
    const second = await webBug(s);
    expect((await deploy(s, second, "/home/alice/other")).statusCode).toBe(201);
    for (const path of [`/home/alice/other/${second}.url`, `/home/alice//other/${second}.url`]) {
      const res = await plant(s, sshPlant(s, { path }));
      expect(res.statusCode, path).toBe(409);
      expect(res.json()).toMatchObject({ error: "path_in_use" });
    }
  });

  it("a sensor save sees a breadcrumb's path however it is spelt, on every platform", async () => {
    const s = await setup();
    await planted(s, { path: "/home/alice/notes/vpn.txt" });
    for (const path of ["/home/alice/notes/", "/home/alice/notes//", "/home/alice/./notes", "/home/alice/notes/.", "/home/alice/x/../notes/vpn.txt"]) {
      const res = await saveSensors(s.app, s.admin, s.a.agentId, [{ kind: "file_watch", enabled: true, config: { path } }]);
      expect(res.statusCode, path).toBe(409);
      expect(res.json()).toMatchObject({ error: "breadcrumb_path" });
    }
    // Case matters on Linux only.
    expect((await saveSensors(s.app, s.admin, s.a.agentId, [{ kind: "file_watch", enabled: true, config: { path: "/home/Alice/notes" } }])).statusCode).toBe(200);
    for (const [platform, hostname, path, spellings] of [
      ["windows/amd64", "ws06", "C:\\Users\\alice\\notes\\vpn.txt", ["c:/users/ALICE/notes/", "C:\\Users\\alice\\.\\Notes", "c:\\users\\alice\\notes\\VPN.TXT"]],
      ["darwin/arm64", "ws07", "/Users/alice/notes/vpn.txt", ["/users/ALICE/notes/", "/Users/alice/./Notes", "/Users/alice/notes//VPN.txt"]],
    ] as const) {
      const c = await agentFixture(s.app, { hostname, platform, admin: s.admin });
      await heartbeat(s.app, c);
      const res = await plant(s, sshPlant(s, { path }), s.admin, c.agentId);
      expect(res.statusCode, res.body).toBe(201);
      for (const spelt of spellings) {
        const save = await saveSensors(s.app, s.admin, c.agentId, [{ kind: "file_watch", enabled: true, config: { path: spelt } }]);
        expect(save.statusCode, `${platform} ${spelt}`).toBe(409);
      }
    }
  });

  it("a held-back change of state reaches the audit trail at the first beat after the interval", async () => {
    let t = Date.parse("2026-12-12T10:00:00.000Z");
    const s = await setup({ now: () => t });
    const row = await planted(s);
    const rows = () => auditRows(s.db, "breadcrumb.state").filter((r) => r.targetId === row.id);
    await heartbeat(s.app, s.a, { sensors: [stateReport(row.id, "running")] });
    t += 30_000;
    await heartbeat(s.app, s.a, { sensors: [stateReport(row.id, "failed", "gone")] });
    expect(rows()).toHaveLength(1);
    t += 10_000;
    await heartbeat(s.app, s.b);
    expect(rows()).toHaveLength(1);
    // Any heartbeat after the minute (here another agent's) writes it, as the reporting agent.
    t += 10 * 60_000;
    await heartbeat(s.app, s.b);
    expect(rows()).toHaveLength(2);
    expect(rows()[0]).toMatchObject({ actorKind: "agent", actorId: s.a.agentId, outcome: "error", detail: { from: "planted", to: "refused" } });
    // Written once.
    t += 10 * 60_000;
    await heartbeat(s.app, s.b);
    expect(rows()).toHaveLength(2);
    // What is held when the server closes is written then.
    t += 1000;
    await heartbeat(s.app, s.a, { sensors: [stateReport(row.id, "running")] });
    t += 1000;
    await heartbeat(s.app, s.a, { sensors: [stateReport(row.id, "failed", "again")] });
    expect(rows()).toHaveLength(3);
    await s.app.close();
    expect(rows()).toHaveLength(4);
    expect(rows()[0]?.detail).toEqual({ from: "planted", to: "refused" });
  });

  it("the abandon audit row keeps the reason code, never the agent's text", async () => {
    const s = await setup();
    const abandonAfter = async (outcome: string, error: string) => {
      const row = await planted(s);
      await retire(s, row.id);
      const removal = (await heartbeat(s.app, s.a)).removals.find((r) => r.path === row.path);
      await heartbeat(s.app, s.a, { removal_results: [{ id: removal!.id, outcome, error }] });
      const res = await s.app.inject({ method: "POST", url: `/api/v1/breadcrumbs/${row.id}/abandon`, headers: s.admin });
      expect(res.statusCode).toBe(200);
      return { row, res, audit: auditRows(s.db, "breadcrumb.abandon")[0] };
    };
    const hostile = "AGENT-TEXT changed by someone";
    const { row, res, audit } = await abandonAfter("changed", hostile);
    expect(audit?.detail).toMatchObject({ reason: "changed", path: row.path });
    expect(JSON.stringify(audit)).not.toContain("AGENT-TEXT");
    expect(res.json().note).not.toContain("AGENT-TEXT");
    expect(res.json().breadcrumb.stateError).toContain("AGENT-TEXT");
    for (const outcome of ["not_ours", "refused"]) {
      expect((await abandonAfter(outcome, "x")).audit?.detail).toMatchObject({ reason: outcome });
    }
  });
});

describe("the console's review", () => {
  const listed = (s: Stack, query: string) => s.app.inject({ method: "GET", url: `/api/v1/breadcrumbs${query}`, headers: s.admin });

  it("the list filters by state and says how many there are, beyond the rows it sends", async () => {
    const s = await setup();
    const first = await planted(s);
    const second = await planted(s);
    await retire(s, first.id);
    const all = await listed(s, "");
    expect(all.headers["x-total-count"]).toBe("2");
    const retiring = await listed(s, "?state=retiring");
    expect(retiring.statusCode).toBe(200);
    expect(breadcrumbListSchema.parse(retiring.json()).map((r) => r.id)).toEqual([first.id]);
    expect(retiring.headers["x-total-count"]).toBe("1");
    const either = await listed(s, `?state=pending,retiring&agent=${s.a.agentId}`);
    expect(breadcrumbListSchema.parse(either.json()).map((r) => r.id).sort()).toEqual([first.id, second.id].sort());
    expect(either.headers["x-total-count"]).toBe("2");
    const none = await listed(s, `?state=orphaned&agent=${s.b.agentId}`);
    expect(none.json()).toEqual([]);
    expect(none.headers["x-total-count"]).toBe("0");
    for (const bad of ["?state=gone", "?state=", "?state=pending,,retired", `?state=${"pending,".repeat(20)}pending`]) {
      expect((await listed(s, bad)).statusCode, bad).toBe(400);
    }
  });

  it("the counts give each agent's breadcrumbs in the states asked, the whole fleet in one answer", async () => {
    const s = await setup();
    const counts = (query: string, headers: Record<string, string> = s.admin) =>
      s.app.inject({ method: "GET", url: `/api/v1/breadcrumbs/counts${query}`, headers });
    const first = await planted(s);
    await planted(s);
    await planted(s);
    await retire(s, first.id);
    const live = await counts("?state=pending,planted,retiring");
    expect(live.statusCode, live.body).toBe(200);
    expect(breadcrumbAgentCountsSchema.parse(live.json())).toEqual([{ agentId: s.a.agentId, count: 3 }]);
    expect((await counts("?state=retiring")).json()).toEqual([{ agentId: s.a.agentId, count: 1 }]);
    expect((await counts("")).json()).toEqual([{ agentId: s.a.agentId, count: 3 }]);
    // An agent with none is not listed.
    expect((await counts("?state=orphaned")).json()).toEqual([]);
    for (const bad of ["?state=gone", "?state=", "?state=pending,,retired"]) {
      expect((await counts(bad)).statusCode, bad).toBe(400);
    }
    // A role that reads may count.
    expect((await counts("?state=retiring", bearer(makeKey(s.db, "viewer").key))).statusCode).toBe(200);
  });

  it("a refused path names its reason, as the deploy route does", async () => {
    const s = await setup();
    const res = await plant(s, sshPlant(s, { path: "/etc/cron.d/notes.txt" }));
    expect(res.statusCode).toBe(400);
    expect(res.json()).toMatchObject({ error: "path_refused", reason: "denied" });
  });
});

describe("the whole-branch review", () => {
  it("a re-enrolment forgets the host-write record: a plant waits for the new agent's first report", async () => {
    const s = await setup();
    const opened = await s.app.inject({ method: "POST", url: `/api/v1/agents/${s.a.agentId}/reenroll`, headers: s.admin });
    expect(opened.statusCode, opened.body).toBe(200);
    const again = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/enroll",
      payload: { enrollment_token: process.env.F0_ENROLLMENT_TOKEN, hostname: "ws01", platform: "linux/amd64" },
    });
    expect(again.statusCode, again.body).toBe(200);
    const listedAgent = (await s.app.inject({ method: "GET", url: "/api/v1/agents", headers: s.admin }))
      .json<{ id: string; hostWrites: unknown }[]>()
      .find((x) => x.id === s.a.agentId);
    expect(listedAgent?.hostWrites).toBeNull();
    const refused = await plant(s, sshPlant(s));
    expect(refused.statusCode).toBe(409);
    expect(refused.json()).toMatchObject({ error: "agent_too_old" });
    // Not heard from since it was re-enrolled: the message names both causes.
    expect(refused.json().message).toBe(
      "this agent has not reported a host-write record: it is of an earlier release (which creates a " +
        "planted file's directories anywhere and writes the file through a link at its path), or it has not " +
        "sent a heartbeat since it was enrolled; a breadcrumb is accepted once it reports one: upgrade it, or " +
        "wait for its first heartbeat",
    );
    const agentKey = again.json<{ agent_key: string }>().agent_key;
    await heartbeat(s.app, { ...s.a, agentKey });
    expect((await plant(s, sshPlant(s))).statusCode).toBe(201);
  });

  it("an agent's list puts the breadcrumbs that are not final first and counts them all", async () => {
    const s = await setup();
    const live = await planted(s);
    // 500 retired rows, newer than the live one: copies of it, written straight into the table.
    const client = (s.db as unknown as { $client: { exec(sql: string): void; prepare(sql: string): { run(...a: unknown[]): unknown } } }).$client;
    client.exec(`CREATE TEMP TABLE crumb_copy AS SELECT * FROM breadcrumbs WHERE id = '${live.id}'`);
    const rename = client.prepare(
      "UPDATE crumb_copy SET id = ?, state = 'retired', created_at = ?, password_hmac = lower(hex(randomblob(32)))",
    );
    const copy = client.prepare("INSERT INTO breadcrumbs SELECT * FROM crumb_copy");
    const t0 = Date.parse(live.plantedAt);
    for (let i = 0; i < 500; i++) {
      rename.run(`brc_copy${i}`, new Date(t0 + (i + 1) * 1000).toISOString());
      copy.run();
    }
    const res = await s.app.inject({ method: "GET", url: `/api/v1/agents/${s.a.agentId}/breadcrumbs`, headers: s.admin });
    expect(res.statusCode).toBe(200);
    const rows = breadcrumbListSchema.parse(res.json());
    expect(rows).toHaveLength(500);
    expect(rows[0]?.id).toBe(live.id);
    expect(rows[1]?.id).toBe("brc_copy499");
    expect(res.headers["x-total-count"]).toBe("501");
  });

  const TOO_OLD =
    "agent_too_old: this agent's heartbeat carries no host-write record: it is of an earlier release " +
    "(which creates a planted file's directories anywhere and writes the file through a link at its " +
    "path); it is delivered once the agent is upgraded and reports one";
  const oldBeat = (s: Stack, extra: Record<string, unknown> = {}) => heartbeat(s.app, s.a, { host_writes: undefined, ...extra });
  const crumbIds = (beat: { sensors: { id: string }[] }) => beat.sensors.map((x) => x.id).filter((id) => id.startsWith("brc_"));

  it("an agent without a host-write record is delivered no breadcrumb: pending ones are refused, planted ones stay, and later beats change nothing", async () => {
    const s = await setup();
    const kept = await planted(s);
    const waiting = await planted(s);
    const failed = await planted(s);
    await heartbeat(s.app, s.a, { sensors: [stateReport(kept.id, "running"), stateReport(failed.id, "failed", "no room")] });
    expect((await one(s, kept.id)).state).toBe("planted");
    expect((await one(s, failed.id)).state).toBe("refused");
    expect((await one(s, waiting.id)).state).toBe("pending");

    expect(crumbIds(await oldBeat(s))).toEqual([]);
    expect(await one(s, kept.id)).toMatchObject({ state: "planted", stateError: null });
    expect(await one(s, waiting.id)).toMatchObject({ state: "refused", stateError: TOO_OLD });
    expect(await one(s, failed.id)).toMatchObject({ state: "refused", stateError: TOO_OLD });
    expect(auditRows(s.db, "breadcrumb.state").find((r) => r.targetId === waiting.id)).toMatchObject({
      actorKind: "system",
      outcome: "error",
      detail: { from: "pending", to: "refused", by: "api", reason: TOO_OLD },
    });
    // Two more beats: nothing is rewritten, and no audit row is added.
    const rows = auditRows(s.db).length;
    const at = async () => Promise.all([kept, waiting, failed].map(async (c) => (await one(s, c.id)).stateAt));
    const before = await at();
    for (let i = 0; i < 2; i++) expect(crumbIds(await oldBeat(s))).toEqual([]);
    expect(await at()).toEqual(before);
    expect(auditRows(s.db).length).toBe(rows);
    // Upgraded: every one of them is delivered again.
    expect(crumbIds(await heartbeat(s.app, s.a)).sort()).toEqual([kept.id, waiting.id, failed.id].sort());
  });

  it("abandons a retirement the agent never answers: the file may still be on the host, and a late result changes nothing", async () => {
    const s = await setup();
    const row = await planted(s, { username: "svc_stuck", path: "/home/alice/notes/stuck.txt" });
    await heartbeat(s.app, s.a, { sensors: [stateReport(row.id, "running")] });
    expect((await retire(s, row.id)).statusCode).toBe(200);
    const [removal] = (await heartbeat(s.app, s.a)).removals;
    expect(removal?.path).toBe(row.path);
    await oldBeat(s);
    expect((await one(s, row.id)).state).toBe("retiring");
    const res = await s.app.inject({ method: "POST", url: `/api/v1/breadcrumbs/${row.id}/abandon`, headers: s.admin });
    expect(res.statusCode, res.body).toBe(200);
    const body = breadcrumbAbandonSchema.parse(res.json());
    expect(body.breadcrumb.state).toBe("abandoned");
    expect(body.note).toBe(
      `the file at ${row.path} may still be on the host of agent ${s.a.agentId}: its agent never confirmed its removal ` +
        "(unconfirmed); remove it there by hand if it should go. The breadcrumb's path and user name are free again",
    );
    expect(auditRows(s.db, "breadcrumb.abandon")[0]).toMatchObject({
      outcome: "ok",
      targetId: row.id,
      detail: { from: "retiring", path: row.path, reason: "unconfirmed", note: body.note },
    });
    // The removal is no longer sent; its late result is ignored without error.
    const late = await heartbeat(s.app, s.a, { removal_results: [{ id: removal!.id, outcome: "removed" }] });
    expect(late.removals).toEqual([]);
    expect(await one(s, row.id)).toMatchObject({ state: "abandoned" });
    // Final: the path and the user name can be planted again.
    expect((await plant(s, sshPlant(s, { username: "svc_stuck", path: "/home/alice/notes/stuck.txt" }))).statusCode).toBe(201);
  });
});
