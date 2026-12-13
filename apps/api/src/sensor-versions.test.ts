/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type Database from "better-sqlite3";
import { Writable } from "node:stream";
import { desc, eq } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createDb, migrate, type Db } from "./db/index.js";
import { agentGroups, agentGroupSensors, agents, agentSensors, alerts, auditLog, pipelineState } from "./db/schema.js";
import { newId } from "./ids.js";
import { bumpSensorsVersion, planOwnRows, sensorRuleErrors } from "./sensor-save.js";
import { buildServer } from "./server.js";
import { agentFixture, bearer, sensorsVersionOf, type AgentFixture } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_ENROLLMENT_TOKEN"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const open: FastifyInstance[] = [];

beforeEach(() => {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  delete process.env.F0_INTERNAL_SECRET;
  delete process.env.F0_OPEN_MODE;
});

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const quiet = () => new Writable({ write: (_chunk, _enc, done) => done() });
const clientOf = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

interface Listed {
  id: string;
  kind: string;
  enabled: boolean;
  groupId: string | null;
  config: Record<string, unknown>;
  state: string;
  panics: number;
}

async function setup() {
  // A clock that moves a second at every reading: a heartbeat is always
  // later than the save before it, as on a real host.
  const clock = { t: Date.parse("2026-12-13T00:00:00.000Z") };
  const built = buildServer({ dbPath: ":memory:", logStream: quiet(), now: () => (clock.t += 1000) });
  open.push(built.app);
  await built.app.ready();
  const { app, db } = built;
  const admin = bearer(ADMIN);
  const put = (agentId: string, body: Record<string, unknown>): Promise<LightMyRequestResponse> =>
    app.inject({ method: "PUT", url: `/api/v1/agents/${agentId}/sensors`, headers: admin, payload: body });
  const listed = async (agentId: string): Promise<{ sensorsVersion: number; sensors: Listed[] }> => {
    const res = await app.inject({ method: "GET", url: "/api/v1/agents", headers: admin });
    expect(res.statusCode, res.body).toBe(200);
    const row = (res.json() as { id: string; sensorsVersion: number; sensors: Listed[] }[]).find((a) => a.id === agentId);
    if (!row) throw new Error(`no agent ${agentId}`);
    return row;
  };
  const beat = (a: AgentFixture, sensors: unknown[]) =>
    app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(a.agentKey),
      payload: { agent_id: a.agentId, sensors, host_writes: { state: "ok", entries: 0 } },
    });
  const lastAudit = () =>
    db.select().from(auditLog).where(eq(auditLog.action, "agent.sensors_set")).orderBy(desc(auditLog.id)).limit(1).get();
  return { app, db, admin, put, listed, beat, lastAudit };
}

const SSH = { kind: "ssh", enabled: true, config: { port: 2201 } };
const HTTP = { kind: "http_login", enabled: true, config: { app_name: "Router Admin" } };

describe("sensors_version", () => {
  it("starts at 0, rises with a save, and refuses a second save from the same version", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    expect((await s.listed(a.agentId)).sensorsVersion).toBe(0);

    const first = await s.put(a.agentId, { sensors: [SSH], sensorsVersion: 0 });
    expect(first.statusCode, first.body).toBe(200);
    expect(first.json()).toEqual({ ok: true, sensorsVersion: 1 });
    const afterFirst = (await s.listed(a.agentId)).sensors;

    const second = await s.put(a.agentId, { sensors: [SSH, HTTP], sensorsVersion: 0 });
    expect(second.statusCode, second.body).toBe(409);
    expect(second.json()).toEqual({
      error: "sensors_changed",
      message: "These sensors were changed since you loaded them (version 0, now 1): load them again, then make your change.",
      sensorsVersion: 1,
    });
    const now = await s.listed(a.agentId);
    expect(now.sensorsVersion).toBe(1);
    expect(now.sensors).toEqual(afterFirst);
  });

  it("stays as it is when a save changes no row, so another editor's save from it is taken", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    expect((await s.put(a.agentId, { sensors: [SSH, HTTP], sensorsVersion: 0 })).json()).toEqual({ ok: true, sensorsVersion: 1 });
    const stored = (await s.listed(a.agentId)).sensors;
    const same = stored.map((x) => ({ id: x.id, kind: x.kind, enabled: x.enabled, config: x.config }));
    const again = await s.put(a.agentId, { sensors: same, sensorsVersion: 1 });
    expect(again.statusCode, again.body).toBe(200);
    expect(again.json()).toEqual({ ok: true, sensorsVersion: 1 });
    expect(s.lastAudit()!.detail).toMatchObject({ version: { from: 1, to: 1 }, kept: 2, changed: 0, added: 0, removed: 0 });
    // The other tab, loaded at 1, saves a change.
    const other = await s.put(a.agentId, { sensors: same.slice(0, 1), sensorsVersion: 1 });
    expect(other.json()).toEqual({ ok: true, sensorsVersion: 2 });
  });

  it("is checked again in the save's transaction: a change between the first check and the write refuses the save", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    expect((await s.put(a.agentId, { sensors: [SSH], sensorsVersion: 0 })).statusCode).toBe(200);
    const before = (await s.listed(a.agentId)).sensors;
    // Another change lands just before the save's own bump, after its first check passed.
    const client = clientOf(s.db);
    const prepare = client.prepare.bind(client);
    let raced = false;
    const spy = vi.spyOn(client, "prepare").mockImplementation(((text: string) => {
      if (!raced && text.startsWith('update "agents" set "sensors_version"')) {
        raced = true;
        prepare("UPDATE agents SET sensors_version = sensors_version + 1 WHERE id = ?").run(a.agentId);
      }
      return prepare(text);
    }) as typeof client.prepare);
    const res = await s.put(a.agentId, { sensors: [SSH, HTTP], sensorsVersion: 1 });
    spy.mockRestore();
    expect(raced).toBe(true);
    expect(res.statusCode, res.body).toBe(409);
    expect(res.json()).toMatchObject({ error: "sensors_changed", sensorsVersion: 2 });
    expect((await s.listed(a.agentId)).sensors).toEqual(before);
  });

  it("answers a save that names no version 400 sensors_version_required, writing nothing", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    const res = await s.put(a.agentId, { sensors: [SSH] });
    expect(res.statusCode).toBe(400);
    expect(res.json()).toEqual({
      error: "sensors_version_required",
      message: "load this agent's sensors again: a save names the version it was edited from",
    });
    const now = await s.listed(a.agentId);
    expect(now).toMatchObject({ sensorsVersion: 0, sensors: [] });
  });

  it("rises when a re-enrolment on Linux disables the agent's winlog sensor", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "dc02", platform: "windows/amd64", admin: s.admin });
    s.db
      .insert(agentSensors)
      .values({ id: newId("sns"), agentId: a.agentId, kind: "winlog", enabled: true, config: { tokens: [] }, createdAt: new Date().toISOString() })
      .run();
    const opened = await s.app.inject({ method: "POST", url: `/api/v1/agents/${a.agentId}/reenroll`, headers: s.admin, payload: {} });
    expect(opened.statusCode, opened.body).toBe(200);
    const enrolled = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/enroll",
      payload: { enrollment_token: process.env.F0_ENROLLMENT_TOKEN, hostname: "dc02", platform: "linux/amd64" },
    });
    expect(enrolled.statusCode, enrolled.body).toBe(200);
    const now = await s.listed(a.agentId);
    expect(now.sensors[0]).toMatchObject({ kind: "winlog", enabled: false });
    expect(now.sensorsVersion).toBe(1);
    const row = s.db.select().from(agentSensors).where(eq(agentSensors.agentId, a.agentId)).get()!;
    const enrolledAt = s.db.select({ at: agents.lastSeenAt }).from(agents).where(eq(agents.id, a.agentId)).get()!.at;
    expect(row.changedAt).toBe(enrolledAt);
  });

  it("does not rise when a re-enrolment changes no sensor", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "lx02", platform: "linux/amd64", admin: s.admin });
    expect((await s.put(a.agentId, { sensors: [SSH], sensorsVersion: 0 })).statusCode).toBe(200);
    expect((await s.app.inject({ method: "POST", url: `/api/v1/agents/${a.agentId}/reenroll`, headers: s.admin, payload: {} })).statusCode).toBe(200);
    const enrolled = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/enroll",
      payload: { enrollment_token: process.env.F0_ENROLLMENT_TOKEN, hostname: "lx02", platform: "linux/arm64" },
    });
    expect(enrolled.statusCode, enrolled.body).toBe(200);
    expect((await s.listed(a.agentId)).sensorsVersion).toBe(1);
  });
});

describe("sensor ids across saves", () => {
  it("keep an unchanged row's id, state and panics, and a changed row's id with its state cleared", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    expect((await s.put(a.agentId, { sensors: [SSH, HTTP], sensorsVersion: 0 })).statusCode).toBe(200);
    const [sa, sb] = (await s.listed(a.agentId)).sensors;
    if (!sa || !sb) throw new Error("two sensors expected");
    // The first heartbeat after the save gives the agent its sensors; the next one reports them.
    expect((await s.beat(a, [])).statusCode).toBe(200);
    const beat = await s.beat(a, [
      { id: sa.id, kind: "ssh", state: "running", panics: 2 },
      { id: sb.id, kind: "http_login", state: "running", panics: 1 },
    ]);
    expect(beat.statusCode, beat.body).toBe(200);

    const changedB = { ...sb.config, app_name: "NAS Login" };
    const res = await s.put(a.agentId, {
      sensors: [
        { id: sa.id, kind: "ssh", enabled: true, config: sa.config },
        { id: sb.id, kind: "http_login", enabled: true, config: changedB },
      ],
      sensorsVersion: 1,
    });
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toEqual({ ok: true, sensorsVersion: 2 });
    const [ka, kb] = (await s.listed(a.agentId)).sensors;
    expect(ka).toMatchObject({ id: sa.id, state: "running", panics: 2, groupId: null });
    expect(kb).toMatchObject({ id: sb.id, state: "unknown", config: changedB });
    const stored = s.db.select().from(agentSensors).where(eq(agentSensors.id, sb.id)).get()!;
    expect(stored).toMatchObject({ state: null, stateError: null, stateAt: null });

    const audit = s.lastAudit()!;
    expect(audit.outcome).toBe("ok");
    expect(audit.detail).toMatchObject({ version: { from: 1, to: 2 }, kept: 2, changed: 1, added: 0, removed: 0 });
  });

  it("keep both ids when an older console sends the same rows without them", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    expect((await s.put(a.agentId, { sensors: [SSH, HTTP], sensorsVersion: 0 })).statusCode).toBe(200);
    const before = (await s.listed(a.agentId)).sensors;
    expect((await s.beat(a, [])).statusCode).toBe(200);
    expect(
      (await s.beat(a, before.map((x) => ({ id: x.id, kind: x.kind, state: "running", panics: 0 })))).statusCode,
    ).toBe(200);
    const res = await s.put(a.agentId, {
      sensors: before.map((x) => ({ kind: x.kind, enabled: x.enabled, config: x.config })),
      sensorsVersion: 1,
    });
    expect(res.statusCode, res.body).toBe(200);
    const after = (await s.listed(a.agentId)).sensors;
    expect(after.map((x) => [x.id, x.state])).toEqual(before.map((x) => [x.id, "running"]));
    expect(s.lastAudit()!.detail).toMatchObject({ kept: 2, changed: 0, added: 0, removed: 0 });
  });

  it("delete a row the save leaves out, and add a new one under a new id", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    expect((await s.put(a.agentId, { sensors: [SSH, HTTP], sensorsVersion: 0 })).statusCode).toBe(200);
    const [sa, sb] = (await s.listed(a.agentId)).sensors;
    if (!sa || !sb) throw new Error("two sensors expected");
    const rdp = { kind: "rdp", enabled: true, config: {} };
    const res = await s.put(a.agentId, { sensors: [{ id: sa.id, kind: "ssh", enabled: true, config: sa.config }, rdp], sensorsVersion: 1 });
    expect(res.statusCode, res.body).toBe(200);
    const after = (await s.listed(a.agentId)).sensors;
    expect(after.map((x) => x.kind)).toEqual(["ssh", "rdp"]);
    expect(after[0]!.id).toBe(sa.id);
    expect(after.map((x) => x.id)).not.toContain(sb.id);
    expect(s.db.select().from(agentSensors).where(eq(agentSensors.id, sb.id)).get()).toBeUndefined();
    expect(s.lastAudit()!.detail).toMatchObject({ version: { from: 1, to: 2 }, kept: 1, changed: 0, added: 1, removed: 1 });
  });

  it("refuse an id that names no sensor of the agent: 400 sensor_unknown", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    const b = await agentFixture(s.app, { admin: s.admin });
    expect((await s.put(b.agentId, { sensors: [SSH], sensorsVersion: 0 })).statusCode).toBe(200);
    const theirs = (await s.listed(b.agentId)).sensors[0]!.id;
    for (const id of [theirs, "sns_zzzzzzzzzzzz"]) {
      const res = await s.put(a.agentId, { sensors: [HTTP, { ...SSH, id }], sensorsVersion: 0 });
      expect(res.statusCode, res.body).toBe(400);
      expect(res.json()).toEqual({ error: "sensor_unknown", message: `sensors.1: ${id} is not a sensor of this agent: load its sensors again` });
    }
    expect((await s.listed(a.agentId)).sensorsVersion).toBe(0);
  });

  it("refuse one id sent twice", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    expect((await s.put(a.agentId, { sensors: [SSH], sensorsVersion: 0 })).statusCode).toBe(200);
    const id = (await s.listed(a.agentId)).sensors[0]!.id;
    const res = await s.put(a.agentId, { sensors: [{ ...SSH, id }, { ...HTTP, id }], sensorsVersion: 1 });
    expect(res.statusCode, res.body).toBe(400);
    expect(res.json()).toMatchObject({ error: "sensor_unknown", message: `sensors.1: ${id} is named by sensors.0 too` });
  });

  it("refuse an id of a group's row 409 sensor_group_owned, and a save leaves group rows as they are", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    const groupRow = newId("sns");
    const at = new Date().toISOString();
    s.db.insert(agentGroups).values({ id: "agg_test", name: "test hosts", createdAt: at, updatedAt: at }).run();
    s.db
      .insert(agentGroupSensors)
      .values({ id: "ags_aaaaaaaaaaaa", groupId: "agg_test", position: 0, kind: "smb", enabled: true, config: {} })
      .run();
    s.db
      .insert(agentSensors)
      .values({
        id: groupRow,
        agentId: a.agentId,
        kind: "smb",
        enabled: true,
        config: {},
        createdAt: new Date().toISOString(),
        groupId: "agg_test",
        groupSensorId: "ags_aaaaaaaaaaaa",
      })
      .run();
    const owned = await s.put(a.agentId, { sensors: [SSH, { kind: "smb", enabled: true, config: { banner: "x" }, id: groupRow }], sensorsVersion: 0 });
    expect(owned.statusCode, owned.body).toBe(409);
    expect(owned.json()).toEqual({ error: "sensor_group_owned", message: "sensors.1 belongs to group test hosts: change it in the group" });

    const res = await s.put(a.agentId, { sensors: [SSH], sensorsVersion: 0 });
    expect(res.statusCode, res.body).toBe(200);
    const listed = (await s.listed(a.agentId)).sensors;
    expect(listed.map((x) => [x.kind, x.groupId])).toEqual([
      ["ssh", null],
      ["smb", "agg_test"],
    ]);
    expect(listed[1]!.id).toBe(groupRow);
    // An own http_login on 445, the group smb's port, clashes with it.
    const clash = await s.put(a.agentId, { sensors: [SSH, { kind: "http_login", enabled: true, config: { port: 445 } }], sensorsVersion: 1 });
    expect(clash.statusCode, clash.body).toBe(400);
    expect(clash.json()).toEqual({ error: "port_clash", message: "sensors.1 and sensors.0 of group test hosts both listen on port 445" });
  });
});

describe("a state reported before a change reached the agent", () => {
  it("is not stored and raises nothing; the next heartbeat's is stored", async () => {
    const s = await setup();
    const channel = await s.app.inject({
      method: "POST",
      url: "/api/v1/alert-channels",
      headers: s.admin,
      payload: { kind: "webhook", label: "A", config: { url: "https://a.example.invalid/h" } },
    });
    expect(channel.statusCode, channel.body).toBe(201);
    const sensorFailed = () =>
      s.db
        .select()
        .from(alerts)
        .where(eq(alerts.kind, "system"))
        .all()
        .filter((r) => (r.payload as { system?: { code?: string } }).system?.code === "sensor_failed").length;
    const owed = () => s.db.select().from(pipelineState).all().filter((r) => r.key.startsWith("sensor:owed:")).length;

    const a = await agentFixture(s.app, { admin: s.admin });
    expect((await s.put(a.agentId, { sensors: [{ kind: "ssh", enabled: true, config: { port: 2201 } }], sensorsVersion: 0 })).statusCode).toBe(200);
    const id = (await s.listed(a.agentId)).sensors[0]!.id;
    expect((await s.beat(a, [])).statusCode).toBe(200);
    const failed = { id, kind: "ssh", state: "failed", error: "bind: address in use", panics: 0 };
    expect((await s.beat(a, [failed])).statusCode).toBe(200);
    expect((await s.listed(a.agentId)).sensors[0]).toMatchObject({ id, state: "failed" });
    expect(sensorFailed()).toBe(1);

    // Moved to a free port: the agent's next report was collected before it got the change.
    const moved = await s.put(a.agentId, { sensors: [{ id, kind: "ssh", enabled: true, config: { ...(await s.listed(a.agentId)).sensors[0]!.config, port: 2299 } }], sensorsVersion: 1 });
    expect(moved.statusCode, moved.body).toBe(200);
    expect((await s.listed(a.agentId)).sensors[0]).toMatchObject({ id, state: "unknown" });
    expect((await s.beat(a, [failed])).statusCode).toBe(200);
    expect((await s.listed(a.agentId)).sensors[0]).toMatchObject({ id, state: "unknown" });
    expect([sensorFailed(), owed()]).toEqual([1, 0]);

    // The heartbeat after it describes the sensor as changed.
    expect((await s.beat(a, [{ id, kind: "ssh", state: "running", panics: 0 }])).statusCode).toBe(200);
    expect((await s.listed(a.agentId)).sensors[0]).toMatchObject({ id, state: "running" });
  });

  it("leaves an unchanged sensor's report stored", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    expect((await s.put(a.agentId, { sensors: [SSH, HTTP], sensorsVersion: 0 })).statusCode).toBe(200);
    const [sa, sb] = (await s.listed(a.agentId)).sensors;
    expect((await s.beat(a, [])).statusCode).toBe(200);
    expect((await s.put(a.agentId, { sensors: [{ ...SSH, id: sa!.id, config: sa!.config }, { ...HTTP, id: sb!.id, config: { ...sb!.config, app_name: "NAS" } }], sensorsVersion: 1 })).statusCode).toBe(200);
    expect(
      (
        await s.beat(a, [
          { id: sa!.id, kind: "ssh", state: "running", panics: 0 },
          { id: sb!.id, kind: "http_login", state: "failed", error: "old", panics: 0 },
        ])
      ).statusCode,
    ).toBe(200);
    expect((await s.listed(a.agentId)).sensors.map((x) => x.state)).toEqual(["running", "unknown"]);
  });

  it("is not stored when the change has the very time of the heartbeat before it: that answer may not have carried it", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    expect((await s.put(a.agentId, { sensors: [SSH], sensorsVersion: 0 })).statusCode).toBe(200);
    const id = (await s.listed(a.agentId)).sensors[0]!.id;
    expect((await s.beat(a, [])).statusCode).toBe(200);
    // A change written in the same millisecond as that heartbeat.
    const lastSeenAt = s.db.select({ at: agents.lastSeenAt }).from(agents).where(eq(agents.id, a.agentId)).get()?.at ?? null;
    expect(lastSeenAt).toEqual(expect.any(String));
    s.db.update(agentSensors).set({ changedAt: lastSeenAt, state: null }).where(eq(agentSensors.id, id)).run();
    expect((await s.beat(a, [{ id, kind: "ssh", state: "failed", error: "old", panics: 0 }])).statusCode).toBe(200);
    expect((await s.listed(a.agentId)).sensors[0]).toMatchObject({ id, state: "unknown" });
    // The heartbeat after it is stored.
    expect((await s.beat(a, [{ id, kind: "ssh", state: "running", panics: 0 }])).statusCode).toBe(200);
    expect((await s.listed(a.agentId)).sensors[0]).toMatchObject({ id, state: "running" });
  });
});

describe("port clash on a save", () => {
  it("refuses two ssh sensors on the default port, naming both", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    const ssh = { kind: "ssh", enabled: true, config: {} };
    const res = await s.put(a.agentId, { sensors: [ssh, ssh], sensorsVersion: 0 });
    expect(res.statusCode, res.body).toBe(400);
    expect(res.json()).toEqual({ error: "port_clash", message: "sensors.0 and sensors.1 both listen on port 2222" });
    expect(s.lastAudit()).toMatchObject({ outcome: "error", detail: { error: "port_clash" } });
    expect(await sensorsVersionOf(s.app, s.admin, a.agentId)).toBe(0);
  });

  it("refuses ssh on 445 beside an smb sensor", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    const res = await s.put(a.agentId, {
      sensors: [{ kind: "smb", enabled: true, config: {} }, { kind: "ssh", enabled: true, config: { port: 445 } }],
      sensorsVersion: 0,
    });
    expect(res.statusCode, res.body).toBe(400);
    expect(res.json()).toMatchObject({ error: "port_clash", message: "sensors.0 and sensors.1 both listen on port 445" });
  });

  it("saves a disabled duplicate", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    const res = await s.put(a.agentId, {
      sensors: [{ kind: "ssh", enabled: true, config: {} }, { kind: "ssh", enabled: false, config: {} }],
      sensorsVersion: 0,
    });
    expect(res.statusCode, res.body).toBe(200);
  });

  it("reads a numeric string port as the number it stores, and a non-numeric one as the agent does (its default)", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    const res = await s.put(a.agentId, {
      sensors: [
        { kind: "ssh", enabled: true, config: { port: "2200" } },
        { kind: "http_login", enabled: true, config: { port: "08082" } },
        { kind: "rdp", enabled: true, config: { port: 3390 } },
      ],
      sensorsVersion: 0,
    });
    expect(res.statusCode, res.body).toBe(200);
    const stored = (await s.listed(a.agentId)).sensors.map((x) => x.config["port"]);
    expect(stored).toEqual([2200, 8082, 3390]);
    // "2200" and 2200 are one port.
    const same = await s.put(a.agentId, {
      sensors: [{ kind: "ssh", enabled: true, config: { port: "2200" } }, { kind: "http_login", enabled: true, config: { port: 2200 } }],
      sensorsVersion: 1,
    });
    expect(same.json()).toMatchObject({ error: "port_clash", message: "sensors.0 and sensors.1 both listen on port 2200" });
  });
});

describe("a port that is no port", () => {
  it("is refused 400 port_invalid, naming the sensor, whether the sensor is enabled or not", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    for (const port of [0, 70000, 2222.5, -1, "abc", "22x", "0", "70000", "", null, true]) {
      for (const enabled of [true, false]) {
        const res = await s.put(a.agentId, { sensors: [HTTP, { kind: "ssh", enabled, config: { port } }], sensorsVersion: 0 });
        expect(res.statusCode, `${JSON.stringify(port)} ${enabled}`).toBe(400);
        expect(res.json()).toEqual({
          error: "port_invalid",
          message: "sensors.1.config.port: a port is a whole number from 1 to 65535 (or leave it out for the sensor's default)",
        });
      }
    }
    expect(s.lastAudit()).toMatchObject({ outcome: "error", detail: { error: "port_invalid", sensor: 1 } });
    expect(await sensorsVersionOf(s.app, s.admin, a.agentId)).toBe(0);
    // 1 and 65535 are ports; a kind that listens on none keeps a port key as sent.
    const edge = await s.put(a.agentId, {
      sensors: [
        { kind: "ssh", enabled: true, config: { port: 1 } },
        { kind: "rdp", enabled: true, config: { port: 65535 } },
        { kind: "file_watch", enabled: false, config: { path: "/srv/decoy", port: "abc" } },
      ],
      sensorsVersion: 0,
    });
    expect(edge.statusCode, edge.body).toBe(200);
  });
});

describe("the port migration", () => {
  it("rewrites a stored numeric string port as a number once, clearing that row's state and raising its agent's version", () => {
    const db = createDb(":memory:");
    const client = clientOf(db);
    // The tables as an earlier release made them, before sensors_version.
    client.exec(`
      CREATE TABLE agents (id TEXT PRIMARY KEY, agent_key_hash TEXT NOT NULL, hostname TEXT NOT NULL,
        platform TEXT NOT NULL DEFAULT 'unknown', version TEXT NOT NULL DEFAULT '0.0.0', status TEXT NOT NULL DEFAULT 'online',
        last_seen_at TEXT, created_at TEXT NOT NULL);
      CREATE TABLE agent_sensors (id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        kind TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, config TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL,
        state TEXT, state_error TEXT, state_at TEXT, panics INTEGER NOT NULL DEFAULT 0);
    `);
    const at = new Date().toISOString();
    client.prepare("INSERT INTO agents (id, agent_key_hash, hostname, created_at) VALUES (?, 'h', ?, ?)").run("agt_a", "host-a", at);
    client.prepare("INSERT INTO agents (id, agent_key_hash, hostname, created_at) VALUES (?, 'h', ?, ?)").run("agt_b", "host-b", at);
    const row = client.prepare(
      "INSERT INTO agent_sensors (id, agent_id, kind, config, created_at, state, state_at, panics) VALUES (?, ?, ?, ?, ?, 'running', ?, 3)",
    );
    row.run("sns_a1", "agt_a", "ssh", JSON.stringify({ port: "2200", token_id: "t1" }), at, at);
    row.run("sns_a2", "agt_a", "rdp", JSON.stringify({ port: "3390x" }), at, at);
    row.run("sns_a3", "agt_a", "http_login", JSON.stringify({ port: "8090" }), at, at);
    row.run("sns_b1", "agt_b", "smb", JSON.stringify({ port: 445 }), at, at);
    row.run("sns_b2", "agt_b", "ssh", "not json", at, at);

    migrate(db);
    const config = (id: string) => db.select().from(agentSensors).where(eq(agentSensors.id, id)).get()!;
    expect(config("sns_a1")).toMatchObject({ config: { port: 2200, token_id: "t1" }, state: null, stateAt: null, panics: 3 });
    expect(config("sns_a1").changedAt).toEqual(expect.any(String));
    expect(config("sns_a3")).toMatchObject({ config: { port: 8090 }, state: null });
    expect(config("sns_a2")).toMatchObject({ config: { port: "3390x" }, state: "running", changedAt: null });
    expect(config("sns_b1")).toMatchObject({ config: { port: 445 }, state: "running" });
    const version = (id: string) => db.select({ v: agents.sensorsVersion }).from(agents).where(eq(agents.id, id)).get()!.v;
    expect([version("agt_a"), version("agt_b")]).toEqual([1, 0]);

    migrate(db);
    expect(config("sns_a1").config).toEqual({ port: 2200, token_id: "t1" });
    expect([version("agt_a"), version("agt_b")]).toEqual([1, 0]);
  });
});

describe("bumpSensorsVersion", () => {
  it("adds one from the version named, and changes nothing from a stale one", () => {
    const db = createDb(":memory:");
    migrate(db);
    db.insert(agents).values({ id: "agt_a", agentKeyHash: "h", hostname: "host-a", createdAt: new Date().toISOString() }).run();
    expect(bumpSensorsVersion(db, "agt_a", 0)).toBe(1);
    expect(bumpSensorsVersion(db, "agt_a", 0)).toBeNull();
    expect(db.select({ v: agents.sensorsVersion }).from(agents).get()?.v).toBe(1);
    expect(bumpSensorsVersion(db, "agt_a", null)).toBe(2);
    expect(bumpSensorsVersion(db, "agt_none", null)).toBeNull();
  });
});

describe("planOwnRows", () => {
  const stored = [
    { id: "sns_aaaaaaaaaaaa", kind: "ssh", enabled: true, config: { port: 2201, token_id: "t1" } },
    { id: "sns_bbbbbbbbbbbb", kind: "ssh", enabled: true, config: { token_id: "t2", port: 2202 } },
    { id: "sns_cccccccccccc", kind: "rdp", enabled: true, config: {} },
  ];

  it("matches by id first, then an identical row (keys in any order), and lists the rest", () => {
    const sent = [
      { kind: "ssh" as const, enabled: true, config: { port: 2202, token_id: "t2" } },
      { id: "sns_aaaaaaaaaaaa", kind: "ssh" as const, enabled: false, config: { port: 2201, token_id: "t1" } },
      { kind: "smb" as const, enabled: true, config: {} },
      { id: "sns_dddddddddddd", kind: "ssh" as const, enabled: true, config: {} },
    ];
    const plan = planOwnRows(stored, sent);
    expect(plan.keep).toEqual([
      { id: "sns_bbbbbbbbbbbb", input: sent[0], changed: false },
      { id: "sns_aaaaaaaaaaaa", input: sent[1], changed: true },
    ]);
    expect(plan.insert).toEqual([sent[2]]);
    expect(plan.remove).toEqual(["sns_cccccccccccc"]);
    expect(plan.foreignIds).toEqual(["sns_dddddddddddd"]);
  });

  it("gives an identical row's id to one sent row only", () => {
    const sent = [
      { kind: "rdp" as const, enabled: true, config: {} },
      { kind: "rdp" as const, enabled: true, config: {} },
    ];
    const plan = planOwnRows(stored, sent);
    expect(plan.keep).toEqual([{ id: "sns_cccccccccccc", input: sent[0], changed: false }]);
    expect(plan.insert).toEqual([sent[1]]);
  });
});

describe("sensorRuleErrors", () => {
  it("names a clash, the cap and a file_watch path the platform cannot take", () => {
    const rows = [
      { kind: "ssh", enabled: true, config: {} },
      { kind: "ssh", enabled: true, config: { port: 2222 } },
      { kind: "file_watch", enabled: true, config: { path: "/etc/passwd" } },
    ];
    expect(sensorRuleErrors({ platform: "windows/amd64" }, rows, 62)).toEqual([
      { error: "port_clash", message: "sensors.0 and sensors.1 both listen on port 2222" },
      { error: "too_many_sensors", message: "3 sensors and 62 breadcrumbs are over the 64 an agent runs; retire breadcrumbs or remove sensors" },
      { error: "path_platform", message: "sensors.2.config.path: not an absolute path on a windows host, which a file_watch sensor watches" },
    ]);
    expect(sensorRuleErrors({ platform: "linux/amd64" }, rows.slice(1), 0)).toEqual([]);
    expect(sensorRuleErrors({ platform: "plan9/amd64" }, rows.slice(2), 0)).toEqual([
      {
        error: "platform_unknown",
        message:
          'this agent reports its platform as "plan9/amd64", which the host path rules do not cover: a file_watch path cannot be checked for it',
      },
    ]);
    // A disabled file_watch watches nothing.
    expect(sensorRuleErrors({ platform: "plan9/amd64" }, [{ ...rows[2]!, enabled: false }], 0)).toEqual([]);
  });
});
