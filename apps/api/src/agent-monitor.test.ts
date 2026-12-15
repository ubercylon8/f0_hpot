/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { eq } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { AGENT_SILENT_MS } from "./alerts/agent-monitor.js";
import { SYSTEM_ALERT_INTERVAL_MS } from "./alerts/health.js";
import { agents, agentSensors, alerts, pipelineState } from "./db/schema.js";
import { buildServer } from "./server.js";
import { sqliteOf } from "./shutdown.js";
import { agentEvent, agentFixture, bearer, putSensors, type AgentFixture } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const INTERNAL = "i".repeat(24);
const ENROLL = "e".repeat(24);
const T0 = Date.parse("2026-12-10T12:00:00.000Z");
const HOUR = SYSTEM_ALERT_INTERVAL_MS;
const MIN = 60_000;

const open: FastifyInstance[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

interface SystemPayload {
  severity: string;
  system: { code: string; subject: string; message: string };
}

interface ListedSensor {
  id: string;
  kind: string;
  state: string;
  stateError: string | null;
  stateAt: string | null;
  panics: number;
}

type Agent = AgentFixture & { hostname: string; sensorId: string };

async function setup(opts: { channel?: boolean } = {}) {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = INTERNAL;
  process.env.F0_ENROLLMENT_TOKEN = ENROLL;
  delete process.env.F0_OPEN_MODE;
  const clock = { t: T0 };
  const built = buildServer({ dbPath: ":memory:", now: () => clock.t });
  open.push(built.app);
  await built.app.ready();
  const { app, db, agentMonitor: monitor } = built;
  const admin = bearer(ADMIN);

  const addChannel = async () => {
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/alert-channels",
      headers: admin,
      payload: { kind: "webhook", label: "A", config: { url: "https://a.example.invalid/h" } },
    });
    expect(res.statusCode).toBe(201);
  };
  if (opts.channel !== false) await addChannel();

  /** System alerts with `code`, oldest first. */
  const systemAlerts = (code: string): SystemPayload[] =>
    db
      .select()
      .from(alerts)
      .where(eq(alerts.kind, "system"))
      .all()
      .map((a) => a.payload as unknown as SystemPayload)
      .filter((p) => p.system.code === code);

  const listed = async (agentId: string): Promise<{ lastSeenAt: string | null; sensors: ListedSensor[] }> => {
    const res = await app.inject({ method: "GET", url: "/api/v1/agents", headers: admin });
    expect(res.statusCode).toBe(200);
    const found = (res.json() as { id: string; lastSeenAt: string | null; sensors: ListedSensor[] }[]).find(
      (a) => a.id === agentId,
    );
    if (!found) throw new Error(`agent ${agentId} is not listed`);
    return found;
  };

  /**
   * The agent's sensors as already given to it, by a heartbeat since they
   * were saved: its next report describes them and is stored (the clock is
   * still, so no heartbeat comes after a save here). changed_at is cleared,
   * as on a row from before it.
   */
  const delivered = (agentId: string) =>
    db.update(agentSensors).set({ changedAt: null }).where(eq(agentSensors.agentId, agentId)).run();

  /** An enrolled agent with one enabled ssh sensor (unless `sensor` is false), given to it. */
  const agent = async (hostname: string, sensor = true): Promise<Agent> => {
    const a = await agentFixture(app, { admin, hostname });
    if (!sensor) return { ...a, hostname, sensorId: "" };
    await a.sensorToken();
    delivered(a.agentId);
    const sensorId = (await listed(a.agentId)).sensors[0]?.id;
    if (!sensorId) throw new Error("no sensor");
    return { ...a, hostname, sensorId };
  };

  const beat = (a: Agent, sensors?: unknown, extra: Record<string, unknown> = {}): Promise<LightMyRequestResponse> =>
    app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: a.headers,
      payload: { agent_id: a.agentId, ...(sensors !== undefined ? { sensors } : {}), ...extra },
    });

  const silentKey = (agentId: string) =>
    db.select().from(pipelineState).where(eq(pipelineState.key, `agent:silent:${agentId}`)).get();

  const sensorRow = (id: string) => db.select().from(agentSensors).where(eq(agentSensors.id, id)).get();

  return { app, db, monitor, clock, admin, systemAlerts, listed, agent, beat, silentKey, sensorRow, addChannel, delivered };
}

describe("agent silence", () => {
  it("raises agent_silent after 5 minutes without a heartbeat", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    expect((await s.beat(a)).statusCode).toBe(200);
    const t0 = s.clock.t;
    s.monitor.check(t0 + AGENT_SILENT_MS - 1);
    expect(s.systemAlerts("agent_silent")).toHaveLength(0);
    s.monitor.check(t0 + AGENT_SILENT_MS + 1);
    expect(s.systemAlerts("agent_silent")).toHaveLength(1);
    expect(s.systemAlerts("agent_silent")[0]).toMatchObject({ severity: "high", system: { subject: "host-a" } });
    s.monitor.check(t0 + AGENT_SILENT_MS + 60_000);
    expect(s.systemAlerts("agent_silent")).toHaveLength(1); // announced once
  });

  it("measures silence from API start for an agent last heard before it", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    // Last heard an hour before this API process started (at T0).
    s.db.update(agents).set({ lastSeenAt: new Date(T0 - HOUR).toISOString() }).where(eq(agents.id, a.agentId)).run();
    s.monitor.check(T0 + 1);
    s.monitor.check(T0 + AGENT_SILENT_MS);
    expect(s.systemAlerts("agent_silent")).toHaveLength(0);
    s.monitor.check(T0 + AGENT_SILENT_MS + 1);
    expect(s.systemAlerts("agent_silent")).toHaveLength(1);
  });

  it("ignores an agent with no enabled sensor", async () => {
    const s = await setup();
    await s.agent("host-none", false);
    const disabled = await s.agent("host-off", false);
    const put = await putSensors(s.app, s.admin, disabled.agentId, [{ kind: "ssh", enabled: false, config: {} }]);
    expect(put.statusCode).toBe(200);
    s.monitor.check(T0 + HOUR);
    expect(s.systemAlerts("agent_silent")).toHaveLength(0);
  });

  it("raises agent_recovered when the agent is heard again", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    s.monitor.check(T0 + AGENT_SILENT_MS + 1);
    expect(s.systemAlerts("agent_silent")).toHaveLength(1);
    expect(s.silentKey(a.agentId)).toBeDefined();

    s.clock.t = T0 + 2 * HOUR;
    expect((await s.beat(a)).statusCode).toBe(200);
    s.monitor.check(s.clock.t);
    expect(s.systemAlerts("agent_recovered")).toHaveLength(1);
    expect(s.systemAlerts("agent_recovered")[0]).toMatchObject({ severity: "low", system: { subject: "host-a" } });
    expect(s.silentKey(a.agentId)).toBeUndefined();
    s.monitor.check(s.clock.t + 1_000);
    expect(s.systemAlerts("agent_recovered")).toHaveLength(1);

    // A later silence is announced again.
    s.monitor.check(s.clock.t + AGENT_SILENT_MS + 1);
    expect(s.systemAlerts("agent_silent")).toHaveLength(2);
  });

  it("raises agent_recovered only for an agent that was announced silent", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    s.clock.t = T0 + 2 * MIN;
    expect((await s.beat(a)).statusCode).toBe(200);
    s.monitor.check(s.clock.t);
    expect(s.systemAlerts("agent_recovered")).toHaveLength(0);
  });

  it("a deferred alert is retried, not lost", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const first = T0 + AGENT_SILENT_MS + 1;
    s.monitor.check(first);
    expect(s.systemAlerts("agent_silent")).toHaveLength(1);
    s.clock.t = first + 5 * MIN;
    await s.beat(a);
    s.monitor.check(s.clock.t);
    expect(s.systemAlerts("agent_recovered")).toHaveLength(1);

    // Silent again inside the hour: held back by the hourly limit, not marked.
    s.monitor.check(s.clock.t + AGENT_SILENT_MS + 1);
    expect(s.systemAlerts("agent_silent")).toHaveLength(1);
    expect(s.silentKey(a.agentId)).toBeUndefined();
    s.monitor.check(first + HOUR - 1);
    expect(s.systemAlerts("agent_silent")).toHaveLength(1);
    // After the hour it is raised.
    s.monitor.check(first + HOUR + 1);
    expect(s.systemAlerts("agent_silent")).toHaveLength(2);
    expect(s.silentKey(a.agentId)).toBeDefined();
  });

  it("an agent_silent with no channel to tell is raised once there is one", async () => {
    const s = await setup({ channel: false });
    const a = await s.agent("host-a");
    s.monitor.check(T0 + AGENT_SILENT_MS + 1);
    expect(s.silentKey(a.agentId)).toBeUndefined();
    await s.addChannel();
    s.monitor.check(T0 + AGENT_SILENT_MS + 2);
    expect(s.systemAlerts("agent_silent")).toHaveLength(1);
    expect(s.silentKey(a.agentId)).toBeDefined();
  });

  it("a revoked agent stops being watched and its state key is removed", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    s.monitor.check(T0 + AGENT_SILENT_MS + 1);
    expect(s.silentKey(a.agentId)).toBeDefined();
    const del = await s.app.inject({ method: "DELETE", url: `/api/v1/agents/${a.agentId}`, headers: s.admin });
    expect(del.statusCode).toBe(200);
    expect(s.silentKey(a.agentId)).toBeUndefined();
    s.monitor.check(T0 + 3 * HOUR);
    expect(s.systemAlerts("agent_silent")).toHaveLength(1);
    expect(s.systemAlerts("agent_recovered")).toHaveLength(0);
  });

  it("deletes the state key of an agent that no longer exists", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    s.monitor.check(T0 + AGENT_SILENT_MS + 1);
    expect(s.silentKey(a.agentId)).toBeDefined();
    // Gone some other way than the revoke route.
    s.db.delete(agents).where(eq(agents.id, a.agentId)).run();
    s.monitor.check(T0 + AGENT_SILENT_MS + 2);
    expect(s.silentKey(a.agentId)).toBeUndefined();
  });

  it("shows control characters in a stored hostname as visible escapes in the subject and message", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    // A name stored before enrollment refused such characters.
    s.db.update(agents).set({ hostname: " host-a\r\nforged: 1\u0000\\" }).where(eq(agents.id, a.agentId)).run();
    s.monitor.check(T0 + AGENT_SILENT_MS + 1);
    const [alert] = s.systemAlerts("agent_silent");
    const label = " host-a\\u{000D}\\u{000A}forged: 1\\u{0000}\\u{005C}";
    expect(alert?.system.subject).toBe(label);
    expect(alert?.system.message).toContain(`Agent ${label} has sent`);
    expect(alert?.system.message).not.toMatch(/[\u0000-\u001f]/);
  });

  it("a lookalike hostname gets its own subjects and its own hourly limit", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const b = await s.agent("host-b");
    const tokenB = await b.sensorToken();
    const tokenA = await a.sensorToken();
    s.delivered(a.agentId);
    s.delivered(b.agentId);
    const sensorOf = async (x: Agent) => (await s.listed(x.agentId)).sensors[0]?.id ?? "";
    const [sensorA, sensorB] = [await sensorOf(a), await sensorOf(b)];
    // Stored directly: enrollment refuses this name now.
    s.db.update(agents).set({ hostname: "host-a\u200e" }).where(eq(agents.id, b.agentId)).run();
    const lookalike = "host-a\\u{200E}";

    expect((await b.report({ tokenId: tokenA, event: agentEvent(tokenA) })).statusCode).toBe(422);
    s.clock.t = T0 + MIN;
    expect((await a.report({ tokenId: tokenB, event: agentEvent(tokenB) })).statusCode).toBe(422);
    expect(s.systemAlerts("agent_report_refused").map((p) => p.system.subject)).toEqual([lookalike, "host-a"]);

    await s.beat(b, [{ id: sensorB, kind: "ssh", state: "failed", error: "spoofed by attacker", panics: 0 }]);
    s.clock.t = T0 + 2 * MIN;
    await s.beat(a, [{ id: sensorA, kind: "ssh", state: "failed", error: "real failure", panics: 0 }]);
    const failed = s.systemAlerts("sensor_failed");
    expect(failed.map((p) => p.system.subject)).toEqual([`${lookalike}/ssh`, "host-a/ssh"]);
    expect(failed[1]?.system.message).toContain("real failure");
  });
});

describe("sensor state from heartbeats", () => {
  it("stores sensor state from a heartbeat and shows it", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const quiet = await s.agent("host-b");
    s.clock.t = T0 + 30_000;
    const res = await s.beat(a, [{ id: a.sensorId, kind: "ssh", state: "running", panics: 0 }]);
    expect(res.statusCode).toBe(200);
    expect((await s.listed(a.agentId)).sensors[0]).toMatchObject({
      id: a.sensorId,
      state: "running",
      stateError: null,
      stateAt: new Date(s.clock.t).toISOString(),
      panics: 0,
    });
    // An agent that sends no list.
    expect((await s.beat(quiet)).statusCode).toBe(200);
    expect((await s.listed(quiet.agentId)).sensors[0]).toMatchObject({
      state: "unknown",
      stateError: null,
      stateAt: null,
      panics: 0,
    });
    // An absent list leaves stored state alone.
    s.clock.t += 30_000;
    expect((await s.beat(a)).statusCode).toBe(200);
    expect((await s.listed(a.agentId)).sensors[0]).toMatchObject({
      state: "running",
      stateAt: new Date(T0 + 30_000).toISOString(),
    });
  });

  it("raises sensor_failed for a failed sensor and for a rise in panics", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const id = a.sensorId;
    const error = "listen tcp :22: bind: address already in use";
    await s.beat(a, [{ id, kind: "ssh", state: "failed", error, panics: 0 }]);
    expect(s.systemAlerts("sensor_failed")).toHaveLength(1);
    expect(s.systemAlerts("sensor_failed")[0]).toMatchObject({
      severity: "high",
      system: { subject: "host-a/ssh" },
    });
    const message = s.systemAlerts("sensor_failed")[0]?.system.message ?? "";
    expect(message).toContain("host-a");
    expect(message).toContain("ssh");
    expect(message).toContain(error);
    expect((await s.listed(a.agentId)).sensors[0]).toMatchObject({ state: "failed", stateError: error });

    // Next hour: running again, but it panicked twice.
    s.clock.t = T0 + HOUR + 1;
    await s.beat(a, [{ id, kind: "ssh", state: "running", panics: 2 }]);
    expect(s.systemAlerts("sensor_failed")).toHaveLength(2);
    // The same count again: nothing new.
    s.clock.t = T0 + 3 * HOUR;
    await s.beat(a, [{ id, kind: "ssh", state: "running", panics: 2 }]);
    expect(s.systemAlerts("sensor_failed")).toHaveLength(2);
    // A lower count (the agent restarted) is stored without an alert.
    s.clock.t = T0 + 5 * HOUR;
    await s.beat(a, [{ id, kind: "ssh", state: "running", panics: 0 }]);
    expect(s.systemAlerts("sensor_failed")).toHaveLength(2);
    expect(s.sensorRow(id)?.panics).toBe(0);
    expect((await s.listed(a.agentId)).sensors[0]).toMatchObject({ state: "running", stateError: null, panics: 0 });
  });

  it("panics counted after the sensors restart are raised even when the new count is below the stored one", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const id = a.sensorId;
    await s.beat(a, [{ id, kind: "ssh", state: "running", panics: 5 }]);
    expect(s.systemAlerts("sensor_failed")).toHaveLength(1);
    // The agent restarted (or a configuration change restarted its sensors)
    // and the sensor panicked twice before the next heartbeat.
    s.clock.t = T0 + HOUR + 1;
    await s.beat(a, [{ id, kind: "ssh", state: "running", panics: 2 }]);
    expect(s.systemAlerts("sensor_failed")).toHaveLength(2);
    expect(s.systemAlerts("sensor_failed")[1]?.system.message).toBe(
      "Sensor ssh on host-a panicked. 2 panic(s) since the agent's sensors last started.",
    );
    expect(s.sensorRow(id)?.panics).toBe(2);
    // From there the count rises from the new one, as before.
    s.clock.t = T0 + 3 * HOUR;
    await s.beat(a, [{ id, kind: "ssh", state: "running", panics: 2 }]);
    expect(s.systemAlerts("sensor_failed")).toHaveLength(2);
    s.clock.t = T0 + 5 * HOUR;
    await s.beat(a, [{ id, kind: "ssh", state: "running", panics: 3 }]);
    expect(s.systemAlerts("sensor_failed")[2]?.system.message).toBe(
      "Sensor ssh on host-a panicked. 3 panic(s) since the agent's sensors last started, 2 at the previous report.",
    );
  });

  it("a panic rise held back by the hourly limit is raised after it", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const id = a.sensorId;
    await s.beat(a, [{ id, kind: "ssh", state: "failed", error: "boom", panics: 0 }]);
    expect(s.systemAlerts("sensor_failed")).toHaveLength(1);
    s.clock.t = T0 + 10 * MIN;
    await s.beat(a, [{ id, kind: "ssh", state: "running", panics: 1 }]);
    expect(s.systemAlerts("sensor_failed")).toHaveLength(1);
    expect(s.sensorRow(id)?.panics).toBe(1); // the console shows the count at once
    s.clock.t = T0 + HOUR + 1;
    await s.beat(a, [{ id, kind: "ssh", state: "running", panics: 1 }]);
    expect(s.systemAlerts("sensor_failed")).toHaveLength(2);
    expect(s.systemAlerts("sensor_failed")[1]?.system.message).toMatch(/panic/);
    s.clock.t = T0 + 3 * HOUR;
    await s.beat(a, [{ id, kind: "ssh", state: "running", panics: 1 }]);
    expect(s.systemAlerts("sensor_failed")).toHaveLength(2);
  });

  it("a sensor that stays failed with the same error raises one alert; a new error raises another", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const failed = (error: string) => [{ id: a.sensorId, kind: "ssh", state: "failed", error, panics: 0 }];
    for (const t of [T0, T0 + HOUR + 1, T0 + 2 * HOUR + 2, T0 + 3 * HOUR + 3]) {
      s.clock.t = t;
      await s.beat(a, failed("bind: address already in use"));
    }
    expect(s.systemAlerts("sensor_failed")).toHaveLength(1);
    s.clock.t = T0 + 3 * HOUR + 4;
    await s.beat(a, failed("permission denied"));
    expect(s.systemAlerts("sensor_failed")).toHaveLength(2);
    expect(s.systemAlerts("sensor_failed")[1]?.system.message).toContain("permission denied");
  });

  it("a held failure is not rewritten on every heartbeat", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const failed = (error: string) => [{ id: a.sensorId, kind: "ssh", state: "failed", error, panics: 0 }];
    await s.beat(a, failed("first"));
    s.clock.t = T0 + 10 * MIN;
    await s.beat(a, failed("second")); // held: the hour is not over
    const held = () =>
      s.db.select().from(pipelineState).where(eq(pipelineState.key, `sensor:owed:${a.agentId}:${a.sensorId}`)).get();
    const written = held()?.updatedAt;
    expect(written).toBe(new Date(T0 + 10 * MIN).toISOString());
    s.clock.t = T0 + 20 * MIN;
    await s.beat(a, failed("second"));
    expect(held()?.updatedAt).toBe(written);
    s.clock.t = T0 + HOUR + 1;
    await s.beat(a, failed("second"));
    expect(s.systemAlerts("sensor_failed")).toHaveLength(2);
    expect(s.systemAlerts("sensor_failed")[1]?.system.message).toContain("second");
    expect(held()).toBeUndefined();
  });

  it("sensors of one kind failing together raise one alert; a later one is held and goes out alone", async () => {
    const s = await setup();
    const a = await s.agent("host-a", false);
    // Each on a port of its own: two on one port are refused (port_clash).
    const put = await putSensors(
      s.app,
      s.admin,
      a.agentId,
      Array.from({ length: 11 }, (_, i) => ({ kind: "ssh", enabled: true, config: { port: 20000 + i } })),
    );
    expect(put.statusCode).toBe(200);
    s.delivered(a.agentId);
    const ids = (await s.listed(a.agentId)).sensors.map((x) => x.id);
    expect(ids).toHaveLength(11);
    const report = (failing: number) =>
      ids.map((id, i) =>
        i < failing
          ? { id, kind: "ssh", state: "failed", error: `error ${i}`, panics: 0 }
          : { id, kind: "ssh", state: "running", panics: 0 },
      );
    const heldKeys = () =>
      s.db
        .select()
        .from(pipelineState)
        .all()
        .filter((r) => r.key.startsWith(`sensor:owed:${a.agentId}:`));

    // Ten fail in one heartbeat with the hour free: one alert for all ten.
    await s.beat(a, report(10));
    const first = s.systemAlerts("sensor_failed");
    expect(first).toHaveLength(1);
    expect(first[0]?.system.subject).toBe("host-a/ssh");
    expect(first[0]?.system.message).toMatch(/^10 ssh sensors on host-a reported failures\./);
    expect(first[0]?.system.message.match(/error \d/g)).toHaveLength(5);
    expect(first[0]?.system.message).toContain("And 5 more.");
    expect(heldKeys()).toHaveLength(0);

    // An eleventh ten minutes later: held, the hour is not over.
    s.clock.t = T0 + 10 * MIN;
    await s.beat(a, report(11));
    expect(s.systemAlerts("sensor_failed")).toHaveLength(1);
    expect(heldKeys()).toHaveLength(1);
    s.clock.t = T0 + 30 * MIN;
    await s.beat(a, report(11));
    expect(s.systemAlerts("sensor_failed")).toHaveLength(1);

    // Once the hour is over it goes out alone.
    s.clock.t = T0 + HOUR + 1;
    await s.beat(a, report(11));
    const raised = s.systemAlerts("sensor_failed");
    expect(raised).toHaveLength(2);
    expect(raised[1]?.system.message).toBe("Sensor ssh on host-a failed: error 10.");
    expect(heldKeys()).toHaveLength(0);
  });

  it("cuts the error text to 200 characters and strips control characters from it", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const error = `bind failed\r\n<13>1 forged line\u0000${"x".repeat(400)}`;
    await s.beat(a, [{ id: a.sensorId, kind: "ssh", state: "failed", error, panics: 0 }]);
    const message = s.systemAlerts("sensor_failed")[0]?.system.message ?? "";
    expect(message).not.toMatch(/[\u0000-\u001f\u007f]/);
    expect(message).toContain("bind failed");
    expect(message).not.toContain("x".repeat(200));
    expect(message).toContain("x".repeat(100));
  });

  it("never writes another agent's sensor rows", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const b = await s.agent("host-b");
    const before = s.sensorRow(b.sensorId);
    const res = await s.beat(a, [{ id: b.sensorId, kind: "ssh", state: "failed", error: "spoofed", panics: 9 }]);
    expect(res.statusCode).toBe(200);
    expect(s.sensorRow(b.sensorId)).toEqual(before);
    expect((await s.listed(b.agentId)).sensors[0]).toMatchObject({ state: "unknown", panics: 0 });
    expect(s.systemAlerts("sensor_failed")).toHaveLength(0);
  });

  it("uses the first of two entries for one id", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const res = await s.beat(a, [
      { id: a.sensorId, kind: "ssh", state: "running", panics: 0 },
      { id: a.sensorId, kind: "ssh", state: "failed", error: "second", panics: 3 },
    ]);
    expect(res.statusCode).toBe(200);
    expect((await s.listed(a.agentId)).sensors[0]).toMatchObject({ state: "running", stateError: null, panics: 0 });
    expect(s.systemAlerts("sensor_failed")).toHaveLength(0);
  });

  it("refuses a sensor list over 64 entries or with an unknown state", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    await s.beat(a, [{ id: a.sensorId, kind: "ssh", state: "running", panics: 0 }]);
    const stored = s.sensorRow(a.sensorId);
    const seen = (await s.listed(a.agentId)).lastSeenAt;
    s.clock.t = T0 + MIN;
    const many = Array.from({ length: 65 }, (_, i) => ({
      id: i === 0 ? a.sensorId : `sns_${i}`,
      kind: "ssh",
      state: "failed",
      panics: 1,
    }));
    const tooMany = await s.beat(a, many);
    expect(tooMany.statusCode).toBe(400);
    const unknownState = await s.beat(a, [{ id: a.sensorId, kind: "ssh", state: "stopped", panics: 0 }]);
    expect(unknownState.statusCode).toBe(400);
    expect(s.sensorRow(a.sensorId)).toEqual(stored);
    // The rest of a refused heartbeat is not applied either.
    expect((await s.listed(a.agentId)).lastSeenAt).toBe(seen);
    expect(s.systemAlerts("sensor_failed")).toHaveLength(0);
  });

  it("a bad sensor list from a caller with no valid key is still 401", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const res = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: { ...bearer("k".repeat(40)), "x-agent-id": a.agentId },
      payload: { agent_id: a.agentId, sensors: [{ id: "x", kind: "ssh", state: "stopped", panics: 0 }] },
    });
    expect(res.statusCode).toBe(401);
  });

  it("the heartbeat response carries each sensor's id", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const res = await s.beat(a);
    expect(res.statusCode).toBe(200);
    const body = res.json() as { sensors: { id: string; kind: string }[] };
    expect(body.sensors).toHaveLength(1);
    expect(body.sensors[0]).toMatchObject({ id: a.sensorId, kind: "ssh" });
  });

  it("one heartbeat with many sensors is one write transaction", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const spy = vi.spyOn(s.db, "transaction");
    await s.beat(a, [
      { id: a.sensorId, kind: "ssh", state: "failed", error: "e", panics: 1 },
      { id: "sns_other", kind: "ssh", state: "running", panics: 0 },
    ]);
    expect(spy).toHaveBeenCalledTimes(1);
    expect(s.systemAlerts("sensor_failed")).toHaveLength(1);
  });
});

describe("refusal alerts", () => {
  it("a refused report raises agent_report_refused", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const b = await s.agent("host-b");
    const tokenB = await b.sensorToken();
    const res = await a.report({ tokenId: tokenB, severity: "high", event: agentEvent(tokenB) });
    expect(res.statusCode).toBe(422);
    const raised = s.systemAlerts("agent_report_refused");
    expect(raised).toHaveLength(1);
    expect(raised[0]).toMatchObject({ severity: "high", system: { subject: "host-a" } });
    expect(raised[0]?.system.message).not.toContain(a.agentKey);
  });

  it("a flood of refused reports raises one alert and opens one transaction", async () => {
    const s = await setup();
    const spy = vi.spyOn(s.db, "transaction");
    for (let i = 0; i < 600; i++) {
      s.monitor.reportRefused({ id: "agt_flood", hostname: "host-f" }, `tok${i}`, T0 + i * 100);
    }
    expect(s.systemAlerts("agent_report_refused")).toHaveLength(1);
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it("refusals with no channel to tell try the database at most once a minute", async () => {
    const s = await setup({ channel: false });
    const spy = vi.spyOn(s.db, "transaction");
    for (let i = 0; i < 600; i++) {
      s.monitor.reportRefused({ id: "agt_flood", hostname: "host-f" }, `tok${i}`, T0 + i * 100);
    }
    expect(spy).toHaveBeenCalledTimes(1);
    await s.addChannel();
    s.monitor.reportRefused({ id: "agt_flood", hostname: "host-f" }, "tok", T0 + MIN + 1);
    expect(s.systemAlerts("agent_report_refused")).toHaveLength(1);
  });

  it("a refused enrollment raises agent_enroll_refused", async () => {
    const s = await setup();
    const enroll = (hostname: string) =>
      s.app.inject({
        method: "POST",
        url: "/api/v1/agent/enroll",
        remoteAddress: "192.0.2.10",
        payload: { enrollment_token: ENROLL, hostname, platform: "linux/amd64" },
      });
    expect((await enroll("host-a")).statusCode).toBe(201);
    expect((await enroll("host-a")).statusCode).toBe(409);
    const raised = s.systemAlerts("agent_enroll_refused");
    expect(raised).toHaveLength(1);
    expect(raised[0]).toMatchObject({ severity: "medium", system: { subject: "host-a" } });
    expect(raised[0]?.system.message).toContain("192.0.2.10");
    expect(raised[0]?.system.message).not.toContain(ENROLL);
  });

  it("cuts a refused enrollment's hostname to 64 characters in the subject, ending in a digest", async () => {
    const s = await setup();
    const long = `h${"a".repeat(99)}`;
    const enroll = () =>
      s.app.inject({
        method: "POST",
        url: "/api/v1/agent/enroll",
        payload: { enrollment_token: ENROLL, hostname: long, platform: "linux/amd64" },
      });
    expect((await enroll()).statusCode).toBe(201);
    expect((await enroll()).statusCode).toBe(409);
    const [raised] = s.systemAlerts("agent_enroll_refused");
    expect(raised?.system.subject).toHaveLength(64);
    expect(raised?.system.subject).toMatch(new RegExp(`^${long.slice(0, 50)}\\\\~[0-9a-f]{12}$`));
  });

  it("two long hostnames that differ only at the end get different subjects", async () => {
    const s = await setup();
    const stem = "h".repeat(99);
    s.monitor.enrollRefused(`${stem}1`, "192.0.2.10", T0);
    s.monitor.enrollRefused(`${stem}2`, "192.0.2.10", T0);
    const subjects = s.systemAlerts("agent_enroll_refused").map((p) => p.system.subject);
    expect(subjects).toHaveLength(2);
    expect(subjects[0]).not.toBe(subjects[1]);
    expect(subjects.every((x) => x.length === 64)).toBe(true);
  });
});

describe("the agent check reads by index", () => {
  it("finds the pending agents and the quiet ones without scanning agents", async () => {
    const s = await setup();
    await s.agent("host-quiet");
    const pending = await s.agent("host-pending", false);
    s.db.update(agents).set({ approval: "pending" }).where(eq(agents.id, pending.agentId)).run();
    const client = sqliteOf(s.db);
    const prepare = vi.spyOn(client, "prepare");
    s.monitor.check(T0 + AGENT_SILENT_MS + 1);
    const statements = prepare.mock.calls.map(([q]) => String(q));
    prepare.mockRestore();
    expect(s.systemAlerts("agent_silent")).toHaveLength(1);
    const planOf = (q: string | undefined) => {
      expect(q).toBeDefined();
      const params = Array.from({ length: (q ?? "").split("?").length - 1 }, () => "x");
      return (client.prepare(`EXPLAIN QUERY PLAN ${q ?? ""}`).all(...params) as { detail: string }[])
        .map((p) => p.detail)
        .join("\n");
    };
    const fromAgents = statements.filter((q) => q.startsWith("select") && /from "agents"/.test(q));
    const pendingPlan = planOf(fromAgents.find((q) => q.includes("'pending'") && !q.includes("last_seen_at")));
    // The partial index holds the pending agents alone: walking it reads no other.
    expect(pendingPlan).toMatch(/^(SCAN|SEARCH) agents USING INDEX agents_pending_idx/m);
    expect(pendingPlan).not.toMatch(/^SCAN agents$/m);
    const quietPlan = planOf(fromAgents.find((q) => q.includes('"agents"."last_seen_at" <')));
    expect(quietPlan).toMatch(/SEARCH agents USING INDEX agents_last_seen_idx/);
    expect(quietPlan).not.toMatch(/SCAN agents\b/);
  });
});
