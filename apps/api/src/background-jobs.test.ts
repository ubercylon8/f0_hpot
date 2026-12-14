/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The API's background jobs on their own cadence (scheduler.ts), driven
 * through the delivery worker's ticks with an injected clock, as the worker
 * loop drives them: every 200 ms while it delivers, every 2 s idle.
 *
 * Before the jobs had cadences every tick ran every job, so a system alert
 * went out on the first tick after its threshold (AGENT_SILENT_MS,
 * GATEWAY_SILENT_MS, a throttle window's close, the refusal gate's retry):
 * at most one idle tick, 2 s, late. Each test here checks that it now goes
 * out no later than that plus the job's cadence, and never before its
 * threshold, which is unchanged.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Writable } from "node:stream";
import { eq, isNull, sql } from "drizzle-orm";
import type { LightMyRequestResponse } from "fastify";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AGENT_SILENT_MS } from "./alerts/agent-monitor.js";
import { GATEWAY_SILENT_MS } from "./alerts/gateway-monitor.js";
import { enqueueAlert } from "./alerts/outbox.js";
import { SendError, type AlertSender } from "./alerts/types.js";
import { agentSensors, alerts, alertThrottle, incidents } from "./db/schema.js";
import { REVIEW_CHECK_INTERVAL_MS } from "./review-due.js";
import { JOB_CADENCE_MS } from "./scheduler.js";
import { buildServer } from "./server.js";
import { agentFixture, bearer, statementsOfAsync } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const INTERNAL = "i".repeat(24);
const ENROLL = "e".repeat(24);
const T0 = Date.parse("2026-12-13T12:00:00.000Z");
const SECOND = 1_000;
const MINUTE = 60_000;
/** The worker's tick intervals (alerts/worker.ts). */
const BUSY_TICK = 200;
const IDLE_TICK = 2_000;
const URL_A = "https://a.example.invalid/hook";
const URL_B = "https://b.example.invalid/hook";

const closers: (() => Promise<void> | void)[] = [];
afterEach(async () => {
  for (const c of closers.splice(0).reverse()) await c();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const quiet = () => new Writable({ write: (_chunk, _enc, done) => done() });

interface SystemPayload {
  kind: string;
  system?: { code: string; subject: string };
}

/** A server on `dbPath` (in memory unless given) with an injected clock; a send to a URL in `down` fails. */
async function setup(opts: { channel?: boolean; dbPath?: string; at?: number } = {}) {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = INTERNAL;
  process.env.F0_ENROLLMENT_TOKEN = ENROLL;
  delete process.env.F0_OPEN_MODE;
  const clock = { t: opts.at ?? T0 };
  const down = new Set<string>();
  const sender: AlertSender = {
    async send(config) {
      if (typeof config["url"] === "string" && down.has(config["url"])) throw new SendError("receiver down");
    },
  };
  const built = buildServer({
    dbPath: opts.dbPath ?? ":memory:",
    senders: { webhook: sender },
    now: () => clock.t,
    logStream: quiet(),
  });
  closers.push(() => built.app.close());
  await built.app.ready();
  const { app, db, worker } = built;
  const admin = bearer(ADMIN);
  const call = (method: "GET" | "POST" | "PATCH", url: string, payload?: unknown, headers = admin): Promise<LightMyRequestResponse> =>
    app.inject({ method, url, headers, ...(payload !== undefined ? { payload: payload as Record<string, unknown> } : {}) });

  const addChannel = async (url = URL_A, label = "A") => {
    const res = await call("POST", "/api/v1/alert-channels", { kind: "webhook", label, config: { url } });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  if (opts.channel !== false) await addChannel();

  const payloads = () => db.select({ payload: alerts.payload }).from(alerts).all().map((r) => r.payload as unknown as SystemPayload);
  const systemAlerts = (code: string) => payloads().filter((p) => p.system?.code === code);
  const digests = () => payloads().filter((p) => p.kind === "digest");

  /**
   * Ticks every `step` ms from the clock's time to `until` (inclusive), and
   * returns the clock's time at the first tick after which `done` holds, or
   * null when it never does.
   */
  const tickUntil = async (done: () => boolean, until: number, step: number): Promise<number | null> => {
    for (; clock.t <= until; clock.t += step) {
      await worker.tick();
      if (done()) return clock.t;
    }
    return null;
  };

  const webBug = async (): Promise<string> => {
    const res = await call("POST", "/api/v1/tokens", { type: "web_bug" });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const event = (tokenId: string, sourceIp: string) => ({
    kind: "http",
    tokenHint: tokenId,
    timestamp: new Date(clock.t).toISOString(),
    sourceIp,
    http: { method: "GET", host: `${tokenId}.tokens.example.test`, path: `/${tokenId}/pixel.gif` },
  });
  let events = 0;
  const eventId = () => `ev${String(++events).padStart(18, "0")}`;
  /** One gateway hit through POST /api/v1/incidents; the incident's id. */
  const hit = async (tokenId: string, sourceIp: string): Promise<string> => {
    const res = await call("POST", "/api/v1/incidents", { tokenId, eventId: eventId(), event: event(tokenId, sourceIp) }, bearer(INTERNAL));
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  /** `n` gateway hits in one POST /api/v1/incidents/batch. */
  const batch = async (tokenId: string, sourceIp: string, n: number): Promise<void> => {
    const list = Array.from({ length: n }, () => ({ tokenId, eventId: eventId(), event: event(tokenId, sourceIp) }));
    const res = await call("POST", "/api/v1/incidents/batch", { events: list }, bearer(INTERNAL));
    expect(res.statusCode, res.body).toBe(200);
  };

  return { ...built, app, db, worker, clock, down, call, addChannel, systemAlerts, digests, tickUntil, webBug, hit, batch };
}

describe("each background job runs on its own cadence, not on every tick", () => {
  it("a busy worker (a tick every 200 ms) runs the agent, gateway and health checks once per 15 s, the group repair once per 5 s, the hourly and ten-minute jobs once", async () => {
    const s = await setup();
    const run = vi.spyOn(s.scheduler, "run");
    for (s.clock.t = T0; s.clock.t <= T0 + MINUTE; s.clock.t += BUSY_TICK) await s.worker.tick();
    const ranAt = new Map<string, number[]>();
    for (const [i, call] of run.mock.calls.entries()) {
      const result = run.mock.results[i];
      if (result?.type !== "return") throw new Error("a scheduler run threw");
      for (const name of result.value) ranAt.set(name, [...(ranAt.get(name) ?? []), call[0] - T0]);
    }
    expect(run).toHaveBeenCalledTimes(MINUTE / BUSY_TICK + 1);
    const fifteen = [0, 15, 30, 45, 60].map((x) => x * SECOND);
    expect(ranAt.get("agent silence check")).toEqual(fifteen);
    expect(ranAt.get("gateway silence check")).toEqual(fifteen);
    expect(ranAt.get("channel health check")).toEqual(fifteen);
    expect(ranAt.get("incident group repair")).toEqual(Array.from({ length: 13 }, (_, i) => i * 5 * SECOND));
    expect(ranAt.get("retention sweep")).toEqual([0]);
    expect(ranAt.get("token review-due check")).toEqual([0]);
    // Nothing stored before the vault: done on the first tick, then never asked again.
    expect(ranAt.get("vault backfill")).toEqual([0]);
    // No sensor names a decoy file: the warm-up is done on the first tick.
    expect(ranAt.get("decoy hash warm-up")).toEqual([0]);
    // No throttle window is open: no sweep at all.
    expect(ranAt.get("pipeline sweep")).toBeUndefined();
  });

  it("a tick with nothing due opens no transaction and reads nothing for the jobs", async () => {
    const s = await setup();
    await s.worker.tick();
    s.clock.t += SECOND;
    const { sql: statements } = await statementsOfAsync(s.db, () => s.worker.tick());
    expect(statements.filter((q) => q.startsWith("BEGIN"))).toEqual([]);
    // The delivery pass alone: the expired deliveries, the enabled channels, the channel's next delivery.
    expect(statements).toHaveLength(4);
  });
});

describe("system alerts go out within one cadence of when they did on every tick", () => {
  it("agent offline: agent_silent after AGENT_SILENT_MS, at most one agent-check cadence late", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: bearer(ADMIN), hostname: "host-quiet" });
    await a.sensorToken();
    expect(s.db.select().from(agentSensors).where(eq(agentSensors.agentId, a.agentId)).all()).toHaveLength(1);
    const beat = await s.app.inject({ method: "POST", url: "/api/v1/agent/heartbeat", headers: a.headers, payload: { agent_id: a.agentId } });
    expect(beat.statusCode, beat.body).toBe(200);
    const silentAt = T0 + AGENT_SILENT_MS;
    const at = await s.tickUntil(() => s.systemAlerts("agent_silent").length > 0, silentAt + 2 * MINUTE, IDLE_TICK);
    expect(at).not.toBeNull();
    expect(at).toBeGreaterThan(silentAt);
    expect(at).toBeLessThanOrEqual(silentAt + JOB_CADENCE_MS.agentMonitor + IDLE_TICK);
  });

  it("agent_pending_approval held back for want of a channel: raised at the gate's retry, at most one agent-check cadence late", async () => {
    const s = await setup({ channel: false });
    const token = await s.call("POST", "/api/v1/enrollment-tokens", { label: "rack 4" });
    expect(token.statusCode, token.body).toBe(201);
    const enrolled = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/enroll",
      payload: { enrollment_token: (token.json() as { token: string }).token, hostname: "ws-pending", platform: "linux/amd64" },
    });
    expect(enrolled.statusCode, enrolled.body).toBe(201);
    expect((enrolled.json() as { approval: string }).approval).toBe("pending");
    expect(s.systemAlerts("agent_pending_approval")).toHaveLength(0);
    s.clock.t += SECOND;
    await s.addChannel();
    // The gate tries again a minute after the attempt no channel took (agent-monitor.ts, REFUSAL_RETRY_MS).
    const retryAt = T0 + MINUTE;
    const at = await s.tickUntil(() => s.systemAlerts("agent_pending_approval").length > 0, retryAt + 2 * MINUTE, IDLE_TICK);
    expect(at).not.toBeNull();
    expect(at).toBeGreaterThanOrEqual(retryAt);
    expect(at).toBeLessThanOrEqual(retryAt + JOB_CADENCE_MS.agentMonitor + IDLE_TICK);
  });

  it("gateway down: gateway_silent after GATEWAY_SILENT_MS, at most one gateway-check cadence late", async () => {
    const s = await setup();
    s.gatewayMonitor.report({ queued: 0, oldestAgeSec: 0, dropped: 0, startedAt: new Date(T0 - MINUTE).toISOString(), version: "0.1.0" });
    const silentAt = T0 + GATEWAY_SILENT_MS;
    const at = await s.tickUntil(() => s.systemAlerts("gateway_silent").length > 0, silentAt + 2 * MINUTE, IDLE_TICK);
    expect(at).not.toBeNull();
    expect(at).toBeGreaterThan(silentAt);
    expect(at).toBeLessThanOrEqual(silentAt + JOB_CADENCE_MS.gatewayMonitor + IDLE_TICK);
  });

  it("channel health: a channel_failing nobody could hear is raised at most one health-check cadence after a channel can", async () => {
    const s = await setup({ channel: false });
    const chA = await s.addChannel(URL_A, "A");
    const chB = await s.addChannel(URL_B, "B");
    expect((await s.call("PATCH", `/api/v1/alert-channels/${chB}`, { enabled: false })).statusCode).toBe(200);
    // Three failed sends: A is failing, and no other channel takes the alert.
    s.down.add(URL_A);
    const iso = new Date(s.clock.t).toISOString();
    enqueueAlert(
      s.db,
      {
        kind: "incident",
        incidentId: "inc_1",
        tokenId: "tok1",
        severity: "medium",
        payload: {
          kind: "incident",
          incidentId: "inc_1",
          tokenId: "tok1",
          tokenType: "web_bug",
          severity: "medium",
          seenAt: iso,
          receivedAt: iso,
          event: { kind: "http", tokenHint: "tok1", timestamp: iso, sourceIp: "203.0.113.9", http: { method: "GET", host: "h.example.invalid", path: "/p" } },
        },
      },
      [chA],
      new Date(s.clock.t),
      24,
    );
    for (let i = 0; i < 3; i++) {
      await s.worker.tick();
      s.clock.t += 3 * MINUTE;
    }
    expect(s.systemAlerts("channel_failing")).toHaveLength(0);
    expect((await s.call("PATCH", `/api/v1/alert-channels/${chB}`, { enabled: true })).statusCode).toBe(200);
    const enabledAt = s.clock.t;
    const at = await s.tickUntil(() => s.systemAlerts("channel_failing").length > 0, enabledAt + MINUTE, IDLE_TICK);
    expect(at).not.toBeNull();
    expect(at).toBeLessThanOrEqual(enabledAt + JOB_CADENCE_MS.channelHealth + IDLE_TICK);
  });

  it("token review-due: still checked every 10 minutes, as before", async () => {
    const s = await setup();
    await s.worker.tick();
    const id = await s.webBug();
    const reviewAt = T0 + MINUTE;
    const res = await s.call("PATCH", `/api/v1/tokens/${id}`, { reviewAt: new Date(reviewAt).toISOString() });
    expect(res.statusCode, res.body).toBe(200);
    s.clock.t += IDLE_TICK;
    const at = await s.tickUntil(() => s.systemAlerts("token_review_due").length > 0, T0 + 30 * MINUTE, IDLE_TICK);
    expect(at).not.toBeNull();
    expect(at).toBeGreaterThan(reviewAt);
    expect(at).toBeLessThanOrEqual(T0 + REVIEW_CHECK_INTERVAL_MS + IDLE_TICK);
  });
});

describe("throttle digests go out when their window closes", () => {
  /** A web bug hit twice from one source at T0: the second is suppressed; its window closes at T0 + 60 s. */
  const windowCloses = T0 + MINUTE;

  it("a window opened by POST /incidents: the digest at its close, read from memory until then", async () => {
    const s = await setup();
    const token = await s.webBug();
    // The sweep knows no window is open before the first hit.
    await s.worker.tick();
    await s.hit(token, "203.0.113.5");
    await s.hit(token, "203.0.113.5");
    expect(s.db.select().from(alertThrottle).all().some((r) => r.suppressed === 1)).toBe(true);
    s.clock.t += IDLE_TICK;
    const at = await s.tickUntil(() => s.digests().length > 0, windowCloses + MINUTE, IDLE_TICK);
    expect(at).not.toBeNull();
    expect(at).toBeGreaterThanOrEqual(windowCloses);
    expect(at).toBeLessThanOrEqual(windowCloses + IDLE_TICK);
  });

  it("a window opened by POST /incidents/batch: the digest at its close", async () => {
    const s = await setup();
    const token = await s.webBug();
    await s.worker.tick();
    await s.batch(token, "203.0.113.6", 3);
    s.clock.t += IDLE_TICK;
    const at = await s.tickUntil(() => s.digests().length > 0, windowCloses + MINUTE, IDLE_TICK);
    expect(at).not.toBeNull();
    expect(at).toBeGreaterThanOrEqual(windowCloses);
    expect(at).toBeLessThanOrEqual(windowCloses + IDLE_TICK);
  });

  it("a window opened before a restart: the new process reads when it closes", async () => {
    const dir = mkdtempSync(join(tmpdir(), "f0-jobs-"));
    closers.push(() => rmSync(dir, { recursive: true, force: true }));
    const dbPath = join(dir, "api.db");
    const first = await setup({ dbPath });
    const token = await first.webBug();
    await first.worker.tick();
    await first.hit(token, "203.0.113.7");
    await first.hit(token, "203.0.113.7");
    await first.app.close();
    const second = await setup({ dbPath, channel: false, at: T0 + 10 * SECOND });
    await second.worker.tick();
    expect(second.digests()).toHaveLength(0);
    const at = await second.tickUntil(() => second.digests().length > 0, windowCloses + MINUTE, IDLE_TICK);
    expect(at).not.toBeNull();
    expect(at).toBeGreaterThanOrEqual(windowCloses);
    expect(at).toBeLessThanOrEqual(windowCloses + IDLE_TICK);
  });
});

describe("incident group repair", () => {
  const ungrouped = (db: ReturnType<typeof buildServer>["db"]) =>
    db.select({ id: incidents.id }).from(incidents).where(isNull(incidents.groupId)).all();

  it("places an ungrouped incident within one repair cadence", async () => {
    const s = await setup();
    const token = await s.webBug();
    await s.worker.tick();
    const id = await s.hit(token, "203.0.113.8");
    // Left without a group some other way than a failed join (nothing asks for a repair).
    s.db.update(incidents).set({ groupId: null }).where(eq(incidents.id, id)).run();
    const leftAt = s.clock.t;
    const at = await s.tickUntil(() => ungrouped(s.db).length === 0, leftAt + MINUTE, BUSY_TICK);
    expect(at).not.toBeNull();
    expect(at).toBeLessThanOrEqual(leftAt + JOB_CADENCE_MS.groupRepair + BUSY_TICK);
  });

  it("a join that fails at ingest asks for a repair at the next tick", async () => {
    const s = await setup();
    const token = await s.webBug();
    await s.worker.tick();
    s.clock.t += SECOND;
    // The join fails and is rolled back alone (its savepoint); the incident is recorded ungrouped.
    s.db.run(sql`CREATE TRIGGER groups_refused BEFORE INSERT ON incident_groups BEGIN SELECT RAISE(ABORT, 'refused'); END`);
    const nudge = vi.spyOn(s.worker, "nudge");
    await s.hit(token, "203.0.113.9");
    expect(nudge).toHaveBeenCalled();
    s.db.run(sql`DROP TRIGGER groups_refused`);
    expect(ungrouped(s.db)).toHaveLength(1);
    // The same second: the repair's 5 s have not passed since the first tick, yet it runs.
    await s.worker.tick();
    expect(ungrouped(s.db)).toEqual([]);
  });
});
