/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { afterEach, describe, expect, it } from "vitest";
import { alertPayloadSchema, type IncidentSeverity } from "@f0/deception-shared";
import { and, eq } from "drizzle-orm";
import { JOB_CADENCE_MS } from "./scheduler.js";
import { buildServer } from "./server.js";
import { createDb, migrate } from "./db/index.js";
import { alertChannels, alertDeliveries, alerts, pipelineState } from "./db/schema.js";
import { markLegacyBreakerDisabled } from "./alerts/health.js";
import { enqueueAlert } from "./alerts/outbox.js";
import { SendError, type AlertPayload, type AlertSender } from "./alerts/types.js";

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_MAX_ALERTS_PER_MINUTE",
  "F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE",
  "F0_ALERT_MAX_AGE_HOURS",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

const T0 = Date.parse("2026-12-10T12:00:00.000Z");
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
/** Longer than any retry delay up to the third attempt (2 min + 20 %). */
const STEP = 3 * MINUTE;

const URL_A = "https://a.example.invalid/hook";
const URL_B = "https://b.example.invalid/hook";

interface Call {
  url: unknown;
  payload: AlertPayload;
}

/**
 * A server with webhook channels A and B and an injected clock. A send to a
 * URL in `down` throws; every send is recorded.
 */
async function setup() {
  for (const v of ENV) delete process.env[v];
  const clock = { t: T0 };
  const down = new Set<string>();
  const calls: Call[] = [];
  const sender: AlertSender = {
    async send(config, payload) {
      calls.push({ url: config["url"], payload });
      if (typeof config["url"] === "string" && down.has(config["url"])) {
        throw new SendError("receiver down");
      }
    },
  };
  const built = buildServer({ dbPath: ":memory:", senders: { webhook: sender }, now: () => clock.t });
  const { app, db, worker } = built;
  await app.ready();

  const mkChannel = async (url: string, label: string) => {
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/alert-channels",
      payload: { kind: "webhook", label, config: { url } },
    });
    expect(res.statusCode).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const chA = await mkChannel(URL_A, "A");
  const chB = await mkChannel(URL_B, "B");

  /**
   * Enqueues one alert (an incident unless `opts.kind` says digest) for
   * `channelIds`, then moves the clock 1 ms so order is stable.
   */
  const enqueue = (
    channelIds: string[],
    severity: IncidentSeverity = "medium",
    opts: { tokenId?: string; kind?: "incident" | "digest" } = {},
  ): string => {
    const iso = new Date(clock.t).toISOString();
    const tokenId = opts.tokenId ?? "tok1";
    const kind = opts.kind ?? "incident";
    const id = enqueueAlert(
      db,
      {
        kind,
        incidentId: "inc_1",
        tokenId,
        severity,
        payload: {
          kind,
          incidentId: "inc_1",
          tokenId,
          tokenType: "web_bug",
          severity,
          seenAt: iso,
          receivedAt: iso,
          event: {
            kind: "http",
            tokenHint: tokenId,
            timestamp: iso,
            sourceIp: "203.0.113.9",
            http: {
              method: "GET",
              host: `${tokenId}.t.example.invalid`,
              path: `/${tokenId}/pixel.gif`,
            },
          },
          ...(kind === "digest" ? { digest: { suppressedCount: 3, firstAt: iso, lastAt: iso } } : {}),
        },
      },
      channelIds,
      new Date(clock.t),
      24,
    );
    if (!id) throw new Error("enqueue wrote nothing");
    clock.t += 1;
    return id;
  };

  /** Advances the clock, then runs one worker pass. */
  const tickAfter = async (ms: number) => {
    clock.t += ms;
    await worker.tick();
  };

  /** Queues one alert on A and fails it three times: A is then failing. */
  const makeAFailing = async () => {
    down.add(URL_A);
    enqueue([chA]);
    await tickAfter(0);
    await tickAfter(STEP);
    await tickAfter(STEP);
  };

  /** A's endpoint comes back; the next pass delivers A's due head. */
  const recoverA = async () => {
    down.delete(URL_A);
    await tickAfter(STEP);
  };

  const channel = (id: string) => {
    const c = db.select().from(alertChannels).where(eq(alertChannels.id, id)).get();
    if (!c) throw new Error(`no channel ${id}`);
    return c;
  };

  /** System alerts queued for a channel, oldest first. */
  const systemFor = (channelId: string) =>
    db
      .select({ payload: alerts.payload, severity: alerts.severity, deliveryId: alertDeliveries.id })
      .from(alertDeliveries)
      .innerJoin(alerts, eq(alerts.id, alertDeliveries.alertId))
      .where(and(eq(alertDeliveries.channelId, channelId), eq(alerts.kind, "system")))
      .orderBy(alertDeliveries.createdAt)
      .all()
      .map((r) => ({ ...r, payload: r.payload as AlertPayload }));

  const codesFor = (channelId: string) => systemFor(channelId).map((r) => r.payload.system?.code);

  const deliveriesOf = (alertIds: string[]) =>
    db
      .select()
      .from(alertDeliveries)
      .all()
      .filter((d) => alertIds.includes(d.alertId));

  const sentTo = (url: string) => calls.filter((c) => c.url === url);

  return {
    ...built,
    clock,
    down,
    calls,
    chA,
    chB,
    enqueue,
    tickAfter,
    makeAFailing,
    recoverA,
    channel,
    systemFor,
    codesFor,
    deliveriesOf,
    sentTo,
  };
}

type Setup = Awaited<ReturnType<typeof setup>>;

async function withServer(fn: (s: Setup) => Promise<void>): Promise<void> {
  const s = await setup();
  try {
    await fn(s);
  } finally {
    await s.app.close();
  }
}

describe("channel health", () => {
  afterEach(() => {
    for (const v of ENV) {
      if (saved[v] === undefined) delete process.env[v];
      else process.env[v] = saved[v];
    }
  });

  it("three failures mark the channel failing and tell the other channel", () =>
    withServer(async (s) => {
      s.down.add(URL_A);
      s.enqueue([s.chA]);
      await s.tickAfter(0);
      await s.tickAfter(STEP);
      expect(s.channel(s.chA)).toMatchObject({ failureCount: 2, failingSince: null });
      expect(s.codesFor(s.chB)).toEqual([]);

      await s.tickAfter(STEP);

      const a = s.channel(s.chA);
      expect(a).toMatchObject({
        failureCount: 3,
        enabled: true,
        failingSince: new Date(s.clock.t).toISOString(),
        lastError: "receiver down",
      });
      const toB = s.systemFor(s.chB);
      expect(toB).toHaveLength(1);
      expect(toB[0]?.severity).toBe("high");
      expect(toB[0]?.payload.system).toEqual({
        code: "channel_failing",
        subject: s.chA,
        message: 'Alert channel "A" is failing: other. 1 alert(s) queued.',
      });
      expect(s.systemFor(s.chA)).toHaveLength(0);

      // B is told on its next pass; the payload is a valid alert for any sender.
      await s.tickAfter(0);
      const told = s.sentTo(URL_B).filter((c) => c.payload.kind === "system");
      expect(told).toHaveLength(1);
      const p = told[0]?.payload;
      expect(alertPayloadSchema.safeParse(p).success).toBe(true);
      expect(p).toMatchObject({ tokenId: "system", tokenType: "system", severity: "high" });
      expect(p?.incidentId).toBe(p?.alertId);
    }));

  it("a channel_failing held back by the hourly limit is raised once the hour has passed", () =>
    withServer(async (s) => {
      await s.makeAFailing();
      await s.recoverA();
      expect(s.channel(s.chA).failingSince).toBeNull();

      // Fails again inside the hour: the limit holds the alert back.
      await s.makeAFailing();
      expect(s.channel(s.chA).failingSince).not.toBeNull();
      expect(s.codesFor(s.chB)).toEqual(["channel_failing", "channel_recovered"]);

      // Deferred, not dropped: once the hour has passed it goes out while A still fails.
      s.clock.t += HOUR;
      await s.tickAfter(0);
      expect(s.codesFor(s.chB)).toEqual(["channel_failing", "channel_recovered", "channel_failing"]);
      const last = s.systemFor(s.chB).at(-1);
      expect(last?.payload.system?.message).toBe(
        'Alert channel "A" is failing: other. 1 alert(s) queued.',
      );

      // Announced once: later failures and ticks add nothing.
      await s.tickAfter(STEP);
      await s.tickAfter(HOUR);
      expect(s.codesFor(s.chB).filter((c) => c === "channel_failing")).toHaveLength(2);

      // That failure was announced, so its recovery is too. (The head now
      // retries hourly: give it longer than one step to come round.)
      s.down.delete(URL_A);
      await s.tickAfter(2 * HOUR);
      expect(s.channel(s.chA).failingSince).toBeNull();
      expect(s.codesFor(s.chB).filter((c) => c === "channel_recovered")).toHaveLength(2);
    }));

  it("a channel_failing with nobody to tell is raised once a channel can hear it", () =>
    withServer(async (s) => {
      const patchB = (enabled: boolean) =>
        s.app.inject({ method: "PATCH", url: `/api/v1/alert-channels/${s.chB}`, payload: { enabled } });
      expect((await patchB(false)).statusCode).toBe(200);
      await s.makeAFailing();
      expect(s.channel(s.chA).failingSince).not.toBeNull();
      expect(s.codesFor(s.chB)).toEqual([]);

      expect((await patchB(true)).statusCode).toBe(200);
      // The health check runs every JOB_CADENCE_MS.channelHealth, not on every tick.
      await s.tickAfter(0);
      expect(s.codesFor(s.chB)).toEqual([]);
      await s.tickAfter(JOB_CADENCE_MS.channelHealth);
      expect(s.codesFor(s.chB)).toEqual(["channel_failing"]);
    }));

  it("channel_recovered follows only a failure that was announced", () =>
    withServer(async (s) => {
      // An earlier channel_failing for A went out a moment ago.
      const iso = new Date(s.clock.t).toISOString();
      s.db
        .insert(pipelineState)
        .values({ key: `system:channel_failing:${s.chA}`, value: iso, updatedAt: iso })
        .run();
      await s.makeAFailing();
      expect(s.codesFor(s.chB)).toEqual([]);
      await s.recoverA();
      expect(s.channel(s.chA).failingSince).toBeNull();
      expect(s.codesFor(s.chB)).toEqual([]);
      // Recovered before it was ever announced: nothing is owed later either.
      await s.tickAfter(2 * HOUR);
      expect(s.codesFor(s.chB)).toEqual([]);
    }));

  it("a channel_recovered held back by the hourly limit is raised later", () =>
    withServer(async (s) => {
      await s.makeAFailing();
      const failingSince = s.channel(s.chA).failingSince;
      // An earlier channel_recovered for A went out a moment ago.
      const iso = new Date(s.clock.t).toISOString();
      s.db
        .insert(pipelineState)
        .values({ key: `system:channel_recovered:${s.chA}`, value: iso, updatedAt: iso })
        .run();
      await s.recoverA();
      expect(s.codesFor(s.chB)).toEqual(["channel_failing"]);

      s.clock.t += HOUR;
      await s.tickAfter(0);
      expect(s.codesFor(s.chB)).toEqual(["channel_failing", "channel_recovered"]);
      expect(s.systemFor(s.chB).at(-1)?.payload.system?.message).toBe(
        `Alert channel "A" is delivering again after failing since ${failingSince}.`,
      );
      await s.tickAfter(2 * HOUR);
      expect(s.codesFor(s.chB)).toEqual(["channel_failing", "channel_recovered"]);
    }));

  it("a success clears failing and sends channel_recovered", () =>
    withServer(async (s) => {
      await s.makeAFailing();
      await s.recoverA();

      expect(s.channel(s.chA)).toMatchObject({
        failureCount: 0,
        failingSince: null,
        lastSuccessAt: new Date(s.clock.t).toISOString(),
        lastError: "receiver down",
      });
      const recovered = s.systemFor(s.chB).filter((r) => r.payload.system?.code === "channel_recovered");
      expect(recovered).toHaveLength(1);
      expect(recovered[0]?.severity).toBe("low");
      expect(recovered[0]?.payload.system?.subject).toBe(s.chA);
      expect(s.systemFor(s.chA)).toHaveLength(0);
    }));

  it("more than 20 queued alerts collapse into one summary", () =>
    withServer(async (s) => {
      await s.makeAFailing();
      // 12 on tok_a, 8 on tok_c, 5 on tok_b; one high among them.
      const tokenOf = (i: number) => (i < 12 ? "tok_a" : i < 20 ? "tok_c" : "tok_b");
      const backlog = Array.from({ length: 25 }, (_, i) =>
        s.enqueue([s.chA], i === 7 ? "high" : "low", { tokenId: tokenOf(i) }),
      );
      await s.recoverA();
      const before = s.sentTo(URL_A).length;

      await s.tickAfter(0);

      const next = s.sentTo(URL_A).slice(before);
      expect(next).toHaveLength(1);
      expect(next[0]?.payload.system?.code).toBe("backlog_summary");
      expect(next[0]?.payload.severity).toBe("high");
      const message = next[0]?.payload.system?.message ?? "";
      expect(message).toMatch(/^25 alert\(s\) /);
      expect(message).toContain("(high 1, low 24)");
      expect(message).toContain(
        `raised ${new Date(s.clock.t - STEP - 25).toISOString()} to ${new Date(s.clock.t - STEP - 1).toISOString()}.`,
      );
      expect(message).toMatch(
        / Tokens: tok_a ×12, tok_c ×8, tok_b ×5\. See Alert deliveries in the console\.$/,
      );
      expect(message).not.toContain("\n");
      expect(s.deliveriesOf(backlog).map((d) => d.status)).toEqual(Array(25).fill("summarized"));

      for (let i = 0; i < 5; i++) await s.tickAfter(STEP);
      expect(s.sentTo(URL_A).length).toBe(before + 1);
    }));

  it("a backlog with a critical alert is summarized as critical, critical counted first", () =>
    withServer(async (s) => {
      await s.makeAFailing();
      Array.from({ length: 25 }, (_, i) =>
        s.enqueue([s.chA], i === 3 ? "critical" : i < 6 ? "high" : "medium", { tokenId: "tok_a" }),
      );
      await s.recoverA();
      const before = s.sentTo(URL_A).length;
      await s.tickAfter(0);
      const next = s.sentTo(URL_A).slice(before);
      expect(next).toHaveLength(1);
      expect(next[0]?.payload.system?.code).toBe("backlog_summary");
      expect(next[0]?.payload.severity).toBe("critical");
      expect(next[0]?.payload.system?.message ?? "").toContain("(critical 1, high 5, medium 19)");
    }));

  it("a summary names the top five tokens, counts digests once, and counts the rest", () =>
    withServer(async (s) => {
      await s.makeAFailing();
      // tok_a and tok_b tie at 4 (id order breaks it); tok_e and tok_d tie at 2.
      const plan: Array<[string, number]> = [
        ["tok_g", 6],
        ["tok_b", 4],
        ["tok_a", 4],
        ["tok_c", 3],
        ["tok_e", 2],
        ["tok_d", 2],
        ["tok_f", 1],
      ];
      for (const [tokenId, n] of plan) {
        for (let i = 0; i < n; i++) {
          // One of tok_g's six is a digest: it counts once under its token.
          const kind = tokenId === "tok_g" && i === 0 ? "digest" : "incident";
          s.enqueue([s.chA], "medium", { tokenId, kind });
        }
      }
      await s.recoverA();

      const summary = s.systemFor(s.chA).find((r) => r.payload.system?.code === "backlog_summary");
      const message = summary?.payload.system?.message ?? "";
      expect(message).toMatch(/^22 alert\(s\) /);
      expect(message).toMatch(
        / Tokens: tok_g ×6, tok_a ×4, tok_b ×4, tok_c ×3, tok_d ×2 and 2 more token\(s\)\. See Alert deliveries in the console\.$/,
      );
    }));

  it("20 queued alerts drain one by one", () =>
    withServer(async (s) => {
      await s.makeAFailing();
      const backlog = Array.from({ length: 20 }, () => s.enqueue([s.chA]));
      await s.recoverA();
      const before = s.sentTo(URL_A).length;

      for (let i = 0; i < 25; i++) await s.tickAfter(0);

      const after = s.sentTo(URL_A).slice(before);
      expect(after.map((c) => c.payload.kind)).toEqual(Array(20).fill("incident"));
      expect(s.codesFor(s.chA)).not.toContain("backlog_summary");
      expect(s.deliveriesOf(backlog).every((d) => d.status === "sent")).toBe(true);
    }));

  it("an every-incident channel never receives a backlog summary", () =>
    withServer(async (s) => {
      const patched = await s.app.inject({
        method: "PATCH",
        url: `/api/v1/alert-channels/${s.chA}`,
        payload: { throttle: false },
      });
      expect(patched.statusCode).toBe(200);
      await s.makeAFailing();
      const backlog = Array.from({ length: 25 }, () => s.enqueue([s.chA]));
      await s.recoverA();
      const before = s.sentTo(URL_A).length;

      for (let i = 0; i < 40; i++) await s.tickAfter(0);

      const after = s.sentTo(URL_A).slice(before);
      expect(after.map((c) => c.payload.kind)).toEqual(Array(25).fill("incident"));
      expect(s.codesFor(s.chA)).not.toContain("backlog_summary");
      expect(s.deliveriesOf(backlog).every((d) => d.status === "sent")).toBe(true);
    }));

  it("a summary that dies releases its backlog", () =>
    withServer(async (s) => {
      await s.makeAFailing();
      const backlog = Array.from({ length: 25 }, () => s.enqueue([s.chA]));
      await s.recoverA();
      const summary = s.systemFor(s.chA).find((r) => r.payload.system?.code === "backlog_summary");
      if (!summary) throw new Error("no summary");
      expect(s.deliveriesOf(backlog).every((d) => d.summaryDeliveryId === summary.deliveryId)).toBe(
        true,
      );

      // The summary expires before it is sent.
      s.db
        .update(alertDeliveries)
        .set({ expiresAt: new Date(s.clock.t + 1_000).toISOString() })
        .where(eq(alertDeliveries.id, summary.deliveryId))
        .run();
      const before = s.sentTo(URL_A).length;
      await s.tickAfter(2_000);

      const summaryRow = s.db
        .select()
        .from(alertDeliveries)
        .where(eq(alertDeliveries.id, summary.deliveryId))
        .get();
      expect(summaryRow?.status).toBe("dead");
      const rows = s.deliveriesOf(backlog);
      expect(rows.every((d) => d.summaryDeliveryId === null)).toBe(true);
      expect(rows.some((d) => d.status === "summarized")).toBe(false);
      // A dead summary is not reported as an expired alert.
      expect(s.codesFor(s.chB)).not.toContain("alerts_expired");

      // Released rows are due now and drain like any backlog.
      for (let i = 0; i < 30; i++) await s.tickAfter(0);
      const after = s.sentTo(URL_A).slice(before);
      expect(after.map((c) => c.payload.kind)).toEqual(Array(25).fill("incident"));
      expect(s.deliveriesOf(backlog).every((d) => d.status === "sent")).toBe(true);
    }));

  it("expired deliveries raise alerts_expired", () =>
    withServer(async (s) => {
      await s.makeAFailing();
      s.enqueue([s.chA]);
      await s.tickAfter(0); // B delivers channel_failing
      await s.tickAfter(25 * HOUR);

      const expired = s.systemFor(s.chB).filter((r) => r.payload.system?.code === "alerts_expired");
      expect(expired).toHaveLength(1);
      expect(expired[0]?.severity).toBe("high");
      expect(expired[0]?.payload.system).toEqual({
        code: "alerts_expired",
        subject: "outbox",
        message: "2 alert(s) expired undelivered.",
      });
    }));

  it("expired alerts held back by the hourly limit are counted in a later alerts_expired", () =>
    withServer(async (s) => {
      s.down.add(URL_A);
      s.enqueue([s.chA]);
      await s.tickAfter(0);
      s.clock.t = T0 + 30 * MINUTE;
      s.enqueue([s.chA]);

      const expiredMessages = () =>
        s
          .systemFor(s.chB)
          .filter((r) => r.payload.system?.code === "alerts_expired")
          .map((r) => r.payload.system?.message);
      s.clock.t = T0 + 24 * HOUR + MINUTE;
      await s.worker.tick(); // the first dies: raised
      expect(expiredMessages()).toEqual(["1 alert(s) expired undelivered."]);
      s.clock.t = T0 + 24 * HOUR + 31 * MINUTE;
      await s.worker.tick(); // the second dies inside the hour: held back
      expect(expiredMessages()).toHaveLength(1);

      s.clock.t = T0 + 25 * HOUR + 2 * MINUTE;
      await s.worker.tick();
      expect(expiredMessages()).toEqual(["1 alert(s) expired undelivered.", "1 alert(s) expired undelivered."]);
      await s.tickAfter(2 * HOUR);
      expect(expiredMessages()).toHaveLength(2);
    }));

  it("alerts_expired does not count a disabled channel's deliveries", () =>
    withServer(async (s) => {
      s.enqueue([s.chA]);
      s.enqueue([s.chA]);
      // Disabled behind the route's back, so its rows stay pending until they expire.
      s.db.update(alertChannels).set({ enabled: false }).where(eq(alertChannels.id, s.chA)).run();
      await s.tickAfter(25 * HOUR);

      const rowsA = s.db.select().from(alertDeliveries).where(eq(alertDeliveries.channelId, s.chA)).all();
      expect(rowsA.map((d) => d.status)).toEqual(["dead", "dead"]);
      expect(s.codesFor(s.chB)).not.toContain("alerts_expired");
    }));

  it("backlog_summary ignores the hourly limit", () =>
    withServer(async (s) => {
      for (let round = 0; round < 2; round++) {
        await s.makeAFailing();
        for (let i = 0; i < 25; i++) s.enqueue([s.chA]);
        await s.recoverA();
        await s.tickAfter(0);
      }
      expect(s.clock.t - T0).toBeLessThan(HOUR);
      const summaries = s
        .sentTo(URL_A)
        .filter((c) => c.payload.system?.code === "backlog_summary");
      expect(summaries).toHaveLength(2);
      // The other system alerts stay limited.
      expect(s.codesFor(s.chB).filter((c) => c === "channel_recovered")).toHaveLength(1);
    }));

  it("re-enabling an already enabled, failing channel leaves its health alone", () =>
    withServer(async (s) => {
      await s.makeAFailing();
      const before = s.channel(s.chA);
      expect(before.failingSince).not.toBeNull();
      const res = await s.app.inject({
        method: "PATCH",
        url: `/api/v1/alert-channels/${s.chA}`,
        payload: { enabled: true },
      });
      expect(res.statusCode).toBe(200);
      expect(s.channel(s.chA)).toMatchObject({
        failingSince: before.failingSince,
        failureCount: before.failureCount,
        lastError: before.lastError,
      });
      // So the recovery still runs: the other channel hears of it.
      s.down.delete(URL_A);
      await s.tickAfter(2 * HOUR);
      expect(s.codesFor(s.chB)).toEqual(["channel_failing", "channel_recovered"]);
    }));

  it("turning a failing channel off and on starts it clean, with no recovery owed", () =>
    withServer(async (s) => {
      await s.makeAFailing();
      const patchA = (enabled: boolean) =>
        s.app.inject({ method: "PATCH", url: `/api/v1/alert-channels/${s.chA}`, payload: { enabled } });
      expect((await patchA(false)).statusCode).toBe(200);
      expect((await patchA(true)).statusCode).toBe(200);
      expect(s.channel(s.chA)).toMatchObject({ failingSince: null, failureCount: 0, lastError: null });
      await s.tickAfter(2 * HOUR);
      // Turning it off is announced (channel_changed); no recovery follows.
      expect(s.codesFor(s.chB)).toEqual(["channel_failing", "channel_changed"]);
    }));

  it("deleting a channel deletes its system-alert state", () =>
    withServer(async (s) => {
      await s.makeAFailing();
      await s.recoverA();
      s.clock.t += HOUR;
      await s.makeAFailing(); // announced again: an hour has passed
      // B fails too, so it has state of its own that must survive.
      s.down.add(URL_B);
      s.enqueue([s.chB]);
      for (let i = 0; i < 3; i++) await s.tickAfter(STEP);
      const keys = () => s.db.select({ key: pipelineState.key }).from(pipelineState).all().map((r) => r.key);
      const ofA = () => keys().filter((k) => k.endsWith(`:${s.chA}`));
      expect(ofA().sort()).toEqual(
        [`announced:channel_failing:${s.chA}`, `system:channel_failing:${s.chA}`, `system:channel_recovered:${s.chA}`].sort(),
      );
      const ofB = keys().filter((k) => k.endsWith(`:${s.chB}`));
      expect(ofB.length).toBeGreaterThan(0);

      const res = await s.app.inject({ method: "DELETE", url: `/api/v1/alert-channels/${s.chA}` });
      expect(res.statusCode).toBe(200);
      expect(ofA()).toEqual([]);
      expect(keys().filter((k) => k.endsWith(`:${s.chB}`))).toEqual(ofB);
    }));

  it("marks only breaker-disabled rows", () => {
    const db = createDb(":memory:");
    migrate(db);
    const client = (db as unknown as { $client: Database.Database }).$client;
    const insert = client.prepare(
      "INSERT INTO alert_channels (id, kind, config, enabled, failure_count, created_at) VALUES (?, 'webhook', '{}', ?, ?, ?)",
    );
    insert.run("chan_breaker", 0, 5, new Date(T0).toISOString());
    insert.run("chan_off", 0, 0, new Date(T0).toISOString());
    insert.run("chan_on", 1, 5, new Date(T0).toISOString());

    markLegacyBreakerDisabled(client);

    const marked = client
      .prepare("SELECT id FROM alert_channels WHERE legacy_breaker_disabled = 1")
      .all() as { id: string }[];
    expect(marked.map((r) => r.id)).toEqual(["chan_breaker"]);
    client.close();
  });

  it("migrate marks breaker-disabled channels only in the run that adds the column", () => {
    const dir = mkdtempSync(join(tmpdir(), "f0-health-"));
    const path = join(dir, "api.db");
    try {
      // The table as a pre-outbox release created it.
      const old = new Database(path);
      old.exec(`
        CREATE TABLE alert_channels (
          id TEXT PRIMARY KEY,
          kind TEXT NOT NULL,
          config TEXT NOT NULL DEFAULT '{}',
          enabled INTEGER NOT NULL DEFAULT 1,
          failure_count INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL
        );
        INSERT INTO alert_channels VALUES ('chan_breaker', 'webhook', '{}', 0, 5, '2026-01-01T00:00:00.000Z');
      `);
      old.close();

      const db = createDb(path);
      const client = (db as unknown as { $client: Database.Database }).$client;
      const mark = () =>
        (
          client
            .prepare("SELECT legacy_breaker_disabled AS m FROM alert_channels WHERE id = 'chan_breaker'")
            .get() as { m: number }
        ).m;
      migrate(db);
      expect(mark()).toBe(1);

      // The next start does not override what the operator did since.
      client.exec("UPDATE alert_channels SET legacy_breaker_disabled = 0");
      migrate(db);
      expect(mark()).toBe(0);
      client.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("migrate adds the legacy column and its mark together or not at all", () => {
    const dir = mkdtempSync(join(tmpdir(), "f0-health-"));
    const path = join(dir, "api.db");
    try {
      const old = new Database(path);
      old.exec(`
        CREATE TABLE alert_channels (
          id TEXT PRIMARY KEY,
          kind TEXT NOT NULL,
          config TEXT NOT NULL DEFAULT '{}',
          enabled INTEGER NOT NULL DEFAULT 1,
          failure_count INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL
        );
        INSERT INTO alert_channels VALUES ('chan_breaker', 'webhook', '{}', 0, 5, '2026-01-01T00:00:00.000Z');
        -- Stands in for a crash between adding the column and marking the rows.
        CREATE TRIGGER crash_on_mark BEFORE UPDATE ON alert_channels
        BEGIN SELECT RAISE(ABORT, 'crashed before the mark'); END;
      `);
      old.close();

      const db = createDb(path);
      const client = (db as unknown as { $client: Database.Database }).$client;
      expect(() => migrate(db)).toThrow("crashed before the mark");
      const columns = () =>
        (client.prepare("PRAGMA table_info(alert_channels)").all() as { name: string }[]).map((c) => c.name);
      expect(columns()).not.toContain("legacy_breaker_disabled");

      // The next start runs the upgrade again, whole.
      client.exec("DROP TRIGGER crash_on_mark");
      migrate(db);
      const mark = client
        .prepare("SELECT legacy_breaker_disabled AS m FROM alert_channels WHERE id = 'chan_breaker'")
        .get() as { m: number };
      expect(mark.m).toBe(1);
      client.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("enabling a channel clears the legacy mark", () =>
    withServer(async (s) => {
      s.db
        .update(alertChannels)
        .set({
          enabled: false,
          failureCount: 5,
          legacyBreakerDisabled: true,
          failingSince: new Date(T0).toISOString(),
          lastError: "receiver down",
        })
        .where(eq(alertChannels.id, s.chA))
        .run();

      const res = await s.app.inject({
        method: "PATCH",
        url: `/api/v1/alert-channels/${s.chA}`,
        payload: { enabled: true },
      });
      expect(res.statusCode).toBe(200);

      expect(s.channel(s.chA)).toMatchObject({
        enabled: true,
        failureCount: 0,
        legacyBreakerDisabled: false,
        failingSince: null,
        lastError: null,
      });
      // The list carries routing (label, filter, throttle) and health.
      const list = await s.app.inject({ method: "GET", url: "/api/v1/alert-channels" });
      const listed = (list.json() as Record<string, unknown>[]).find((c) => c["id"] === s.chA);
      expect(Object.keys(listed ?? {}).sort()).toEqual(
        ["config", "createdAt", "enabled", "failureCount", "filter", "health", "id", "kind", "label", "legacyBreakerDisabled", "throttle"].sort(),
      );
    }));
});
