/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { afterEach, describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import { serverStatusSchema, pipelineStatusSchema, channelHealthSchema } from "@f0/deception-shared";
import { buildServer } from "./server.js";
import { alertChannels, alertDeliveries, incidents, tokens } from "./db/schema.js";
import { enqueueAlert } from "./alerts/outbox.js";
import { SendError, type AlertPayload, type AlertSender } from "./alerts/types.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ALERT_MAX_AGE_HOURS"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

const T0 = Date.parse("2026-12-10T12:00:00.000Z");
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const STEP = 3 * MINUTE;
const URL_A = "https://a.example.invalid/hook";

async function setup(adminToken?: string) {
  for (const v of ENV) delete process.env[v];
  if (adminToken) process.env.F0_ADMIN_TOKEN = adminToken;
  const clock = { t: T0 };
  let down = false;
  const sent: AlertPayload[] = [];
  const sender: AlertSender = {
    async send(_config, payload) {
      if (down) throw new SendError("receiver down");
      sent.push(payload);
    },
  };
  const built = buildServer({ dbPath: ":memory:", senders: { webhook: sender }, now: () => clock.t });
  const { app, db, worker } = built;
  await app.ready();
  const res = await app.inject({
    method: "POST",
    url: "/api/v1/alert-channels",
    payload: { kind: "webhook", label: "A", config: { url: URL_A, secret: "hunter2" } },
    ...(adminToken ? { headers: { authorization: `Bearer ${adminToken}` } } : {}),
  });
  const ch = (res.json() as { id: string }).id;

  db.insert(tokens)
    .values({ id: "tok1", type: "web_bug", name: "t", config: {}, createdAt: new Date(T0).toISOString() } as never)
    .run();

  const enqueue = (opts: { incidentId?: string; kind?: "incident" | "digest" } = {}): string => {
    const iso = new Date(clock.t).toISOString();
    const kind = opts.kind ?? "incident";
    const incidentId = opts.incidentId ?? "inc_1";
    const id = enqueueAlert(
      db,
      {
        kind,
        incidentId,
        tokenId: "tok1",
        severity: "high",
        payload: {
          kind,
          incidentId,
          tokenId: "tok1",
          tokenType: "web_bug",
          severity: "high",
          seenAt: iso,
          receivedAt: iso,
          event: { kind: "http", tokenHint: "tok1", timestamp: iso, sourceIp: "203.0.113.9" },
        } as never,
      },
      [ch],
      new Date(clock.t),
      24,
    );
    if (!id) throw new Error("nothing enqueued");
    clock.t += 1;
    return id;
  };
  const tickAfter = async (ms: number) => {
    clock.t += ms;
    await worker.tick();
  };
  const channels = async () =>
    (await app.inject({ method: "GET", url: "/api/v1/alert-channels" })).json() as Array<
      Record<string, unknown> & { health: Record<string, unknown> }
    >;
  return { app, db, clock, ch, enqueue, tickAfter, channels, sent, setDown: (v: boolean) => (down = v) };
}

let current: Awaited<ReturnType<typeof setup>> | undefined;
afterEach(async () => {
  await current?.app.close();
  current = undefined;
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

describe("alert delivery surface", () => {
  it("a healthy channel reports healthy with nothing queued", async () => {
    const s = (current = await setup());
    const [c] = await s.channels();
    expect(c?.legacyBreakerDisabled).toBe(false);
    expect(c?.health).toEqual({
      state: "healthy",
      failingSince: null,
      lastSuccessAt: null,
      lastError: null,
      lastErrorClass: null,
      queued: 0,
      nextAttemptAt: null,
    });
    expect(channelHealthSchema.safeParse(c?.health).success).toBe(true);
  });

  it("a failing channel reports its error, queue and next attempt", async () => {
    const s = (current = await setup());
    s.setDown(true);
    s.enqueue();
    await s.tickAfter(0);
    await s.tickAfter(STEP);
    await s.tickAfter(STEP);
    s.enqueue({ incidentId: "inc_2" });
    const [c] = await s.channels();
    expect(c?.health.state).toBe("failing");
    expect(c?.health.failingSince).toEqual(expect.any(String));
    expect(c?.health.lastError).toContain("receiver down");
    // The class the API chose, shown beside the receiver's own words.
    expect(c?.health.lastErrorClass).toBe("other");
    expect(c?.health.queued).toBe(2);
    const next = s.db.select().from(alertDeliveries).all().map((d) => d.nextAttemptAt).sort()[0];
    expect(c?.health.nextAttemptAt).toBe(next);
    expect(channelHealthSchema.safeParse(c?.health).success).toBe(true);
  });

  it("reads a stored reason class only in the API's own words: anything else is other", async () => {
    const s = (current = await setup());
    const read = async (stored: string | null) => {
      s.db.update(alertChannels).set({ lastErrorClass: stored }).run();
      const [c] = await s.channels();
      expect(channelHealthSchema.safeParse(c?.health).success).toBe(true);
      return c?.health.lastErrorClass;
    };
    expect(await read("HTTP 503")).toBe("HTTP 503");
    expect(await read("connection refused")).toBe("connection refused");
    expect(await read("TLS error")).toBe("TLS error");
    expect(await read(null)).toBe(null);
    expect(await read("the receiver said <b>hi</b>")).toBe("other");
    expect(await read("HTTP 5033")).toBe("other");
  });

    it("lists deliveries newest first and caps limit at 200", async () => {
    const s = (current = await setup());
    const first = s.enqueue();
    const second = s.enqueue({ incidentId: "inc_2" });
    const res = await s.app.inject({ method: "GET", url: `/api/v1/alert-channels/${s.ch}/deliveries` });
    expect(res.statusCode).toBe(200);
    const rows = res.json() as Array<Record<string, unknown>>;
    expect(rows.map((r) => r.alertId)).toEqual([second, first]);
    expect(Object.keys(rows[0]!).sort()).toEqual(
      ["alertId", "attempts", "createdAt", "id", "incidentId", "kind", "lastError", "nextAttemptAt", "sentAt", "severity", "status"],
    );
    expect(JSON.stringify(rows)).not.toContain("203.0.113.9");
    const one = await s.app.inject({ method: "GET", url: `/api/v1/alert-channels/${s.ch}/deliveries?limit=1` });
    expect((one.json() as unknown[]).length).toBe(1);
    for (const bad of ["500", "0", "abc"]) {
      const r = await s.app.inject({ method: "GET", url: `/api/v1/alert-channels/${s.ch}/deliveries?limit=${bad}` });
      expect(r.statusCode).toBe(400);
    }
    const missing = await s.app.inject({ method: "GET", url: "/api/v1/alert-channels/nope/deliveries" });
    expect(missing.statusCode).toBe(404);
  });

  it("retry revives a dead delivery for one hour", async () => {
    const s = (current = await setup());
    s.enqueue();
    const d = s.db.select().from(alertDeliveries).get()!;
    // A delivery dies by expiring, so its expiry is behind it.
    s.db
      .update(alertDeliveries)
      .set({ status: "dead", blocking: 1, summaryDeliveryId: "dlv_x", expiresAt: new Date(T0).toISOString() })
      .where(eq(alertDeliveries.id, d.id))
      .run();
    s.clock.t += 5 * MINUTE;
    const res = await s.app.inject({ method: "POST", url: `/api/v1/alert-deliveries/${d.id}/retry` });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ ok: true });
    const row = s.db.select().from(alertDeliveries).where(eq(alertDeliveries.id, d.id)).get()!;
    expect(row.status).toBe("pending");
    expect(row.blocking).toBe(0);
    expect(row.summaryDeliveryId).toBeNull();
    expect(Date.parse(row.expiresAt)).toBe(s.clock.t + HOUR);
    expect(Date.parse(row.nextAttemptAt)).toBe(s.clock.t);
    await s.tickAfter(0);
    expect(s.sent).toHaveLength(1);
    expect(s.db.select().from(alertDeliveries).get()?.status).toBe("sent");
  });

  it("retry makes a pending delivery due now and never shortens its expiry", async () => {
    const s = (current = await setup());
    s.setDown(true);
    s.enqueue();
    await s.tickAfter(0); // fails: blocking head, retried in 5 s
    const d = s.db.select().from(alertDeliveries).get()!;
    expect(d).toMatchObject({ status: "pending", blocking: 1 });
    const created = Date.parse(d.createdAt);
    expect(Date.parse(d.expiresAt)).toBe(created + 24 * HOUR);

    // Thirty minutes into the outage the operator presses "retry now".
    s.clock.t += 30 * MINUTE;
    const res = await s.app.inject({ method: "POST", url: `/api/v1/alert-deliveries/${d.id}/retry` });
    expect(res.statusCode).toBe(200);
    const row = s.db.select().from(alertDeliveries).where(eq(alertDeliveries.id, d.id)).get()!;
    expect(row.status).toBe("pending");
    expect(Date.parse(row.nextAttemptAt)).toBe(s.clock.t);
    expect(Date.parse(row.expiresAt)).toBe(created + 24 * HOUR);

    // Near the end of its life a retry still grants a full hour.
    s.clock.t = created + 23 * HOUR + 30 * MINUTE;
    const late = await s.app.inject({ method: "POST", url: `/api/v1/alert-deliveries/${d.id}/retry` });
    expect(late.statusCode).toBe(200);
    const after = s.db.select().from(alertDeliveries).where(eq(alertDeliveries.id, d.id)).get()!;
    expect(Date.parse(after.expiresAt)).toBe(s.clock.t + HOUR);
  });

  it("retry refuses a sent delivery", async () => {
    const s = (current = await setup());
    s.enqueue();
    await s.tickAfter(0);
    const d = s.db.select().from(alertDeliveries).get()!;
    expect(d.status).toBe("sent");
    const res = await s.app.inject({ method: "POST", url: `/api/v1/alert-deliveries/${d.id}/retry` });
    expect(res.statusCode).toBe(409);
    const missing = await s.app.inject({ method: "POST", url: "/api/v1/alert-deliveries/nope/retry" });
    expect(missing.statusCode).toBe(404);
  });

  it("retry refuses a delivery whose channel is disabled", async () => {
    const s = (current = await setup());
    s.enqueue();
    const d = s.db.select().from(alertDeliveries).get()!;
    s.db.update(alertDeliveries).set({ status: "dead" }).where(eq(alertDeliveries.id, d.id)).run();
    s.db.update(alertChannels).set({ enabled: false }).where(eq(alertChannels.id, s.ch)).run();
    const res = await s.app.inject({ method: "POST", url: `/api/v1/alert-deliveries/${d.id}/retry` });
    expect(res.statusCode).toBe(409);
  });

  it("incident detail lists its deliveries and the throttled flag", async () => {
    const s = (current = await setup());
    const iso = new Date(T0).toISOString();
    s.db
      .insert(incidents)
      .values({ id: "inc_1", tokenId: "tok1", severity: "high", event: {}, seenAt: iso, receivedAt: iso, throttled: true })
      .run();
    s.enqueue();
    s.enqueue({ kind: "digest" });
    await s.tickAfter(0);
    const res = await s.app.inject({ method: "GET", url: "/api/v1/incidents/inc_1" });
    expect(res.statusCode).toBe(200);
    const body = res.json() as { throttled: boolean; alerts: Array<Record<string, unknown>> };
    expect(body.throttled).toBe(true);
    expect(body.alerts.map((a) => a.kind)).toEqual(["incident", "digest"]);
    expect(body.alerts[0]).toMatchObject({ channelId: s.ch, channelLabel: "A", channelKind: "webhook", status: "sent", attempts: 1 });
    expect(Object.keys(body.alerts[0]!).sort()).toEqual(
      ["attempts", "channelId", "channelKind", "channelLabel", "kind", "lastError", "nextAttemptAt", "sentAt", "status"],
    );
  });

  it("status reports the outbox", async () => {
    const s = (current = await setup());
    s.enqueue();
    s.enqueue({ incidentId: "inc_2" });
    s.enqueue({ incidentId: "inc_3" });
    const ids = s.db.select().from(alertDeliveries).all();
    s.db.update(alertDeliveries).set({ status: "dead", updatedAt: new Date(s.clock.t).toISOString() }).where(eq(alertDeliveries.id, ids[2]!.id)).run();
    s.clock.t = T0 + 30_000;
    const res = await s.app.inject({ method: "GET", url: "/api/v1/status" });
    const body = res.json() as { pipeline: unknown };
    const parsed = pipelineStatusSchema.parse(body.pipeline);
    expect(parsed.outbox).toEqual({ pending: 2, oldestPendingAgeSec: 30, dead24h: 1 });
    expect(parsed.gateway).toEqual({ state: "unknown", lastSeenAt: null, queued: 0, dropped: 0 });
  });

  it("answers 401 for deliveries and retry without a key when auth is on", async () => {
    const s = (current = await setup("test-admin-token"));
    const list = await s.app.inject({ method: "GET", url: `/api/v1/alert-channels/${s.ch}/deliveries` });
    expect(list.statusCode).toBe(401);
    const retry = await s.app.inject({ method: "POST", url: "/api/v1/alert-deliveries/x/retry" });
    expect(retry.statusCode).toBe(401);
  });
});

it("reports the effective throttle for invalid configuration", async () => {
  const name = "F0_MAX_ALERTS_PER_MINUTE";
  const before = process.env[name];
  try {
    process.env[name] = "abc";
    current = await setup();
    const res = await current.app.inject({ url: "/api/v1/status" });
    expect(res.statusCode).toBe(200);
    expect(serverStatusSchema.parse(res.json()).alertThrottlePerMinute).toBe(1);
  } finally {
    if (before === undefined) delete process.env[name];
    else process.env[name] = before;
  }
});
