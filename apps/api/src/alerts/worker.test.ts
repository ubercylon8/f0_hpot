/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type Database from "better-sqlite3";
import { createDb, migrate, type Db } from "../db/index.js";
import { initSealing, type Sealer } from "../sealing.js";
import type { AlertPayload, AlertSender } from "./types.js";
import { RenderError, SendError } from "./types.js";
import { blocksQueue, retryDelayMs } from "./backoff.js";
import { enqueueAlert, sweepRetention } from "./outbox.js";
import { DeliveryWorker, SEND_TIMEOUT_MS, type WorkerOpts } from "./worker.js";

const T0 = Date.parse("2026-12-10T12:00:00.000Z");
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

let db: Db;
let client: Database.Database;
let clock: number;
let sealer: Sealer;

interface DeliveryRow {
  id: string;
  alert_id: string;
  channel_id: string;
  status: string;
  attempts: number;
  blocking: number;
  next_attempt_at: string;
  expires_at: string;
  last_error: string | null;
  sent_at: string | null;
}

function row(id: string): DeliveryRow {
  const r = client.prepare("SELECT * FROM alert_deliveries WHERE id = ?").get(id) as
    | DeliveryRow
    | undefined;
  if (!r) throw new Error(`no delivery ${id}`);
  return r;
}

function status(id: string): string {
  return row(id).status;
}

function addChannel(id: string, kind: string, enabled = true): void {
  client
    .prepare(
      "INSERT INTO alert_channels (id, kind, config, enabled, failure_count, created_at) VALUES (?, ?, '{}', ?, 0, ?)",
    )
    .run(id, kind, enabled ? 1 : 0, new Date(T0).toISOString());
}

function failureCount(channelId: string): number {
  const r = client.prepare("SELECT failure_count FROM alert_channels WHERE id = ?").get(channelId) as
    | { failure_count: number }
    | undefined;
  return r?.failure_count ?? -1;
}

function payload(): Omit<AlertPayload, "alertId"> {
  const iso = new Date(clock).toISOString();
  return {
    kind: "incident",
    tokenId: "tok1",
    tokenType: "web_bug",
    severity: "medium",
    incidentId: "inc_1",
    seenAt: iso,
    receivedAt: iso,
    event: {
      kind: "http",
      tokenHint: "tok1",
      timestamp: iso,
      sourceIp: "1.2.3.4",
      http: { method: "GET", host: "tok1.t.example.com", path: "/tok1/pixel.gif" },
    },
  };
}

/** Enqueues one alert for `channelId`, returns its delivery id, then ticks the clock 1 ms so order is stable. */
function enqueue(channelId: string, maxAgeHours = 24): string {
  const alertId = enqueueAlert(
    db,
    { kind: "incident", incidentId: "inc_1", tokenId: "tok1", severity: "medium", payload: payload() },
    [channelId],
    new Date(clock),
    maxAgeHours,
  );
  if (!alertId) throw new Error("enqueue wrote nothing");
  const r = client
    .prepare("SELECT id FROM alert_deliveries WHERE alert_id = ? AND channel_id = ?")
    .get(alertId, channelId) as { id: string } | undefined;
  if (!r) throw new Error("no delivery row");
  clock += 1;
  return r.id;
}

function recorder(): AlertSender & { calls: AlertPayload[] } {
  const calls: AlertPayload[] = [];
  return {
    calls,
    async send(_config, alert) {
      calls.push(alert);
    },
  };
}

function failing(statusCode?: number): AlertSender & { calls: number } {
  const s = {
    calls: 0,
    async send() {
      s.calls += 1;
      throw new SendError("x", statusCode);
    },
  };
  return s;
}

function makeWorker(senders: Record<string, AlertSender>, extra: Partial<WorkerOpts> = {}): DeliveryWorker {
  return new DeliveryWorker(db, { senders, sealer, now: () => clock, rand: () => 0.5, ...extra });
}

beforeEach(() => {
  db = createDb(":memory:");
  migrate(db);
  client = (db as unknown as { $client: Database.Database }).$client;
  clock = T0;
  // No master key: channel configs are stored and sent as they are.
  sealer = initSealing(db, {}, new Date(T0));
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  client.close();
});

describe("backoff", () => {
  it("walks the retry table", () =>
    expect([1, 2, 3, 4, 5, 6, 7].map((n) => retryDelayMs(n, () => 0.5))).toEqual([
      5_000, 30_000, 120_000, 600_000, 1_800_000, 3_600_000, 3_600_000,
    ]));

  it("jitters within ±20 %", () => {
    expect(retryDelayMs(1, () => 0)).toBe(4_000);
    expect(retryDelayMs(1, () => 1)).toBe(6_000);
  });

  it("classifies failures", () => {
    for (const s of [500, 503, 408, 429]) expect(blocksQueue(new SendError("x", s))).toBe(true);
    for (const s of [400, 401, 404, 422]) expect(blocksQueue(new SendError("x", s))).toBe(false);
    expect(blocksQueue(new TypeError("fetch failed"))).toBe(true);
  });
});

describe("DeliveryWorker", () => {
  it("delivers a pending delivery and marks it sent", async () => {
    addChannel("chan_a", "rec");
    const rec = recorder();
    const d = enqueue("chan_a");
    const worker = makeWorker({ rec });

    expect(await worker.tick()).toBe(true);

    expect(rec.calls).toHaveLength(1);
    expect(rec.calls[0]?.alertId).toBe(row(d).alert_id);
    expect(rec.calls[0]?.kind).toBe("incident");
    const r = row(d);
    expect(r.status).toBe("sent");
    expect(r.attempts).toBe(1);
    expect(r.sent_at).toBe(new Date(clock).toISOString());
    expect(failureCount("chan_a")).toBe(0);
  });

  it("schedules the first retry 5 s out", async () => {
    addChannel("chan_a", "bad");
    const d = enqueue("chan_a");
    const worker = makeWorker({ bad: failing(503) });

    await worker.tick();

    const r = row(d);
    expect(r.status).toBe("pending");
    expect(r.attempts).toBe(1);
    expect(r.next_attempt_at).toBe(new Date(clock + 5_000).toISOString());
    expect(r.last_error).toBe("x");
    expect(failureCount("chan_a")).toBe(1);
  });

  it("an endpoint-down failure holds back later deliveries on that channel", async () => {
    addChannel("chan_a", "bad");
    const bad = failing(503);
    const d1 = enqueue("chan_a");
    const d2 = enqueue("chan_a");
    const worker = makeWorker({ bad });

    await worker.tick();
    expect(await worker.tick()).toBe(false);

    expect(bad.calls).toBe(1);
    expect(row(d1)).toMatchObject({ status: "pending", attempts: 1, blocking: 1 });
    expect(row(d2)).toMatchObject({ status: "pending", attempts: 0 });

    // Once the head is due again it is retried — still ahead of d2.
    clock += 6_000;
    await worker.tick();
    expect(bad.calls).toBe(2);
    expect(row(d1).attempts).toBe(2);
    expect(row(d2).attempts).toBe(0);
  });

  it("a 4xx failure does not hold back later deliveries", async () => {
    addChannel("chan_a", "flaky");
    const delivered: string[] = [];
    let first = true;
    const flaky: AlertSender = {
      async send(_c, alert) {
        if (first) {
          first = false;
          throw new SendError("x", 400);
        }
        delivered.push(alert.alertId);
      },
    };
    const d1 = enqueue("chan_a");
    const d2 = enqueue("chan_a");
    const worker = makeWorker({ flaky });

    await worker.tick();
    await worker.tick();

    expect(row(d1)).toMatchObject({ status: "pending", attempts: 1, blocking: 0 });
    expect(row(d2)).toMatchObject({ status: "sent", attempts: 1 });
    expect(delivered).toEqual([row(d2).alert_id]);
  });

  it("a payload the sender cannot render does not hold back later deliveries", async () => {
    addChannel("chan_a", "picky");
    const delivered: string[] = [];
    let first = true;
    const picky: AlertSender = {
      async send(_c, alert) {
        if (first) {
          first = false;
          throw new RenderError("could not render alert: s.replace is not a function");
        }
        delivered.push(alert.alertId);
      },
    };
    const d1 = enqueue("chan_a");
    const d2 = enqueue("chan_a");
    const worker = makeWorker({ picky });

    await worker.tick();
    await worker.tick();

    expect(row(d1)).toMatchObject({ status: "pending", attempts: 1, blocking: 0 });
    expect(row(d1).last_error).toContain("could not render alert");
    expect(row(d2)).toMatchObject({ status: "sent", attempts: 1 });
    expect(delivered).toEqual([row(d2).alert_id]);
  });

  it("one failing channel does not delay another", async () => {
    addChannel("chan_a", "bad");
    addChannel("chan_b", "rec");
    const rec = recorder();
    const da = enqueue("chan_a");
    const db2 = enqueue("chan_b");
    const worker = makeWorker({ bad: failing(503), rec });

    await worker.tick();

    expect(status(db2)).toBe("sent");
    expect(row(da)).toMatchObject({ status: "pending", attempts: 1, blocking: 1 });
    expect(rec.calls).toHaveLength(1);
  });

  it("a receiver that never answers does not stall other channels", async () => {
    addChannel("chan_a", "hang");
    addChannel("chan_b", "rec");
    const deliveryA = enqueue("chan_a");
    const deliveryB = enqueue("chan_b");
    const hang: AlertSender = { send: () => new Promise<void>(() => {}) };
    const worker = makeWorker({ hang, rec: recorder() });

    vi.useFakeTimers();
    const done = worker.tick();
    await vi.advanceTimersByTimeAsync(SEND_TIMEOUT_MS + 1);
    await done;

    expect(status(deliveryB)).toBe("sent");
    expect(row(deliveryA)).toMatchObject({ status: "pending", attempts: 1, blocking: 1 });
    expect(row(deliveryA).last_error).toMatch(/timed out/);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("clears the send timer once the send settles", async () => {
    addChannel("chan_a", "rec");
    const d = enqueue("chan_a");
    const worker = makeWorker({ rec: recorder() });

    vi.useFakeTimers();
    await worker.tick();

    expect(status(d)).toBe("sent");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("a timed-out send that rejects late is not an unhandled rejection", async () => {
    addChannel("chan_a", "late");
    const d = enqueue("chan_a");
    let rejectLate: (e: Error) => void = () => {};
    const late: AlertSender = {
      send: () =>
        new Promise<void>((_, reject) => {
          rejectLate = reject;
        }),
    };
    const unhandled = vi.fn();
    process.on("unhandledRejection", unhandled);
    try {
      const worker = makeWorker({ late });
      vi.useFakeTimers();
      const done = worker.tick();
      await vi.advanceTimersByTimeAsync(SEND_TIMEOUT_MS + 1);
      await done;
      vi.useRealTimers();
      rejectLate(new Error("too late"));
      await new Promise((r) => setTimeout(r, 10));
      expect(unhandled).not.toHaveBeenCalled();
      expect(row(d)).toMatchObject({ status: "pending", attempts: 1, blocking: 1 });
    } finally {
      process.off("unhandledRejection", unhandled);
    }
  });

  it("recover() returns interrupted sends to pending", async () => {
    addChannel("chan_a", "rec");
    const rec = recorder();
    const d = enqueue("chan_a");
    client.prepare("UPDATE alert_deliveries SET status = 'sending' WHERE id = ?").run(d);
    const worker = makeWorker({ rec });

    expect(await worker.tick()).toBe(false);
    expect(status(d)).toBe("sending");

    worker.recover();
    expect(status(d)).toBe("pending");
    await worker.tick();
    expect(status(d)).toBe("sent");
  });

  it("a delivery past expires_at dies without a send", async () => {
    addChannel("chan_a", "rec");
    const rec = recorder();
    const d = enqueue("chan_a", 24);
    const onDead = vi.fn();
    const worker = makeWorker({ rec }, { onDead });

    clock += 25 * HOUR;
    await worker.tick();

    expect(status(d)).toBe("dead");
    expect(rec.calls).toHaveLength(0);
    expect(onDead).toHaveBeenCalledWith([d]);
  });

  it("does not pick a delivery parked behind a backlog summary, even once it is due", async () => {
    addChannel("chan_a", "rec");
    const rec = recorder();
    const d = enqueue("chan_a");
    client
      .prepare("UPDATE alert_deliveries SET summary_delivery_id = 'dlv_summary', next_attempt_at = expires_at WHERE id = ?")
      .run(d);
    clock = Date.parse(row(d).expires_at);
    const worker = makeWorker({ rec });
    expect(await worker.tick()).toBe(false);
    expect(rec.calls).toHaveLength(0);
    expect(status(d)).toBe("pending");
  });

  it("skips a disabled channel's deliveries", async () => {
    addChannel("chan_a", "rec", false);
    const rec = recorder();
    const d = enqueue("chan_a");
    const worker = makeWorker({ rec });

    expect(await worker.tick()).toBe(false);

    expect(rec.calls).toHaveLength(0);
    expect(row(d)).toMatchObject({ status: "pending", attempts: 0 });
  });

  it("a send that fails after its channel was disabled cancels the delivery", async () => {
    addChannel("chan_a", "slow");
    const d = enqueue("chan_a");
    let fail: (e: Error) => void = () => {};
    const slow: AlertSender = {
      send: () => new Promise<void>((_, reject) => (fail = reject)),
    };
    const results: boolean[] = [];
    const worker = makeWorker({ slow }, { onResult: (_c, ok) => results.push(ok) });

    const pass = worker.tick();
    expect(status(d)).toBe("sending");
    // What PATCH { enabled: false } does: the in-flight row is not pending, so it is not cancelled there.
    client.prepare("UPDATE alert_channels SET enabled = 0, failure_count = 0 WHERE id = 'chan_a'").run();
    fail(new SendError("x", 503));
    await pass;

    expect(row(d)).toMatchObject({ status: "cancelled", attempts: 1 });
    expect(failureCount("chan_a")).toBe(0);
    expect(results).toEqual([]);
  });

  it("a channel kind with no sender is a non-blocking failure", async () => {
    addChannel("chan_a", "carrier_pigeon");
    const d1 = enqueue("chan_a");
    const d2 = enqueue("chan_a");
    const worker = makeWorker({});

    await worker.tick();
    await worker.tick();

    expect(row(d1)).toMatchObject({ status: "pending", attempts: 1, blocking: 0 });
    expect(row(d1).last_error).toMatch(/carrier_pigeon/);
    expect(row(d2)).toMatchObject({ status: "pending", attempts: 1, blocking: 0 });
  });

  it("a throwing hook neither stops the tick nor loses the result", async () => {
    addChannel("chan_a", "rec");
    const d = enqueue("chan_a");
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    const seen: number[] = [];
    const worker = makeWorker(
      { rec: recorder() },
      {
        onTick: () => {
          throw new Error("tick hook");
        },
        onResult: (channelId) => {
          seen.push(failureCount(channelId));
          throw new Error("result hook");
        },
        onDelivered: () => {
          throw new Error("delivered hook");
        },
      },
    );

    expect(await worker.tick()).toBe(true);

    expect(row(d)).toMatchObject({ status: "sent", attempts: 1 });
    expect(seen).toEqual([0]);
    expect(err).toHaveBeenCalled();
  });

  it("onResult fires after failure_count is written", async () => {
    addChannel("chan_a", "bad");
    enqueue("chan_a");
    const seen: Array<[string, boolean, string | undefined, number]> = [];
    const worker = makeWorker({ bad: failing(500) });
    worker.setHooks({
      onResult: (channelId, ok, error) => seen.push([channelId, ok, error, failureCount(channelId)]),
    });

    await worker.tick();

    expect(seen).toEqual([["chan_a", false, "x", 1]]);
  });

  it("never runs tick() concurrently with itself", async () => {
    addChannel("chan_a", "slow");
    enqueue("chan_a");
    enqueue("chan_a");
    let release: () => void = () => {};
    let calls = 0;
    const slow: AlertSender = {
      send: () => {
        calls += 1;
        return new Promise<void>((r) => {
          release = r;
        });
      },
    };
    const worker = makeWorker({ slow });

    const a = worker.tick();
    const b = worker.tick();
    await vi.waitFor(() => expect(calls).toBe(1));
    release();
    await Promise.all([a, b]);

    expect(calls).toBe(1);
  });

  it("start() recovers, delivers, and stop() waits for the loop", async () => {
    addChannel("chan_a", "rec");
    const rec = recorder();
    const d1 = enqueue("chan_a");
    client.prepare("UPDATE alert_deliveries SET status = 'sending' WHERE id = ?").run(d1);
    const worker = makeWorker({ rec });

    worker.start();
    await vi.waitFor(() => expect(status(d1)).toBe("sent"));
    const d2 = enqueue("chan_a");
    worker.nudge();
    await vi.waitFor(() => expect(status(d2)).toBe("sent"));
    await worker.stop();

    expect(rec.calls).toHaveLength(2);
  });

  it("finds a channel's next delivery and the expired ones through indexes", async () => {
    addChannel("chan_a", "ok");
    enqueue("chan_a");
    const prepare = vi.spyOn(client, "prepare");
    await makeWorker({ ok: recorder() }).tick();
    const statements = prepare.mock.calls.map(([s]) => s);
    prepare.mockRestore();
    const planOf = (sql: string | undefined) => {
      expect(sql).toBeDefined();
      const params = Array.from({ length: (sql ?? "").split("?").length - 1 }, () => "x");
      return (client.prepare(`EXPLAIN QUERY PLAN ${sql ?? ""}`).all(...params) as { detail: string }[])
        .map((p) => p.detail)
        .join("\n");
    };
    const head = statements.find(
      (s) => s.startsWith("select") && s.includes('"alert_deliveries"."blocking" = ?') && s.includes("order by"),
    );
    const headPlan = planOf(head);
    // Only this channel's pending rows are read, in order: no walk over its sent history.
    expect(headPlan).toContain("alert_deliveries_queue_idx (channel_id=? AND status=?)");
    expect(headPlan).not.toContain("TEMP B-TREE");
    const expired = statements.find(
      (s) => s.startsWith("select") && s.includes('"alert_deliveries"."expires_at" < ?'),
    );
    const expiredPlan = planOf(expired);
    expect(expiredPlan).toContain("alert_deliveries_expiry_idx (status=? AND expires_at<?)");
  });

  it("sweeps retention at most once a day", async () => {
    addChannel("chan_a", "rec");
    const worker = makeWorker({ rec: recorder() });
    const sweepLast = () =>
      (client.prepare("SELECT value FROM pipeline_state WHERE key = 'sweep:last'").get() as
        | { value: string }
        | undefined)?.value;

    await worker.tick();
    const first = sweepLast();
    expect(first).toBe(JSON.stringify(new Date(clock).toISOString()));

    clock += HOUR;
    await worker.tick();
    expect(sweepLast()).toBe(first);

    clock += DAY;
    await worker.tick();
    expect(sweepLast()).toBe(JSON.stringify(new Date(clock).toISOString()));
  });
});

describe("outbox", () => {
  it("enqueueAlert writes nothing when no channel is given", () => {
    const id = enqueueAlert(
      db,
      { kind: "incident", severity: "medium", payload: payload() },
      [],
      new Date(clock),
      24,
    );
    expect(id).toBeNull();
    expect(client.prepare("SELECT COUNT(*) AS n FROM alerts").get()).toEqual({ n: 0 });
    expect(client.prepare("SELECT COUNT(*) AS n FROM alert_deliveries").get()).toEqual({ n: 0 });
  });

  it("enqueueAlert stores the payload with its alert id and a delivery per channel", () => {
    addChannel("chan_a", "rec");
    addChannel("chan_b", "rec");
    const id = enqueueAlert(
      db,
      { kind: "incident", incidentId: "inc_1", tokenId: "tok1", severity: "medium", payload: payload() },
      ["chan_a", "chan_b"],
      new Date(clock),
      24,
    );
    expect(id).toMatch(/^alr_/);
    const a = client.prepare("SELECT * FROM alerts WHERE id = ?").get(id) as { payload: string };
    expect(JSON.parse(a.payload)).toMatchObject({ alertId: id, kind: "incident" });
    const rows = client
      .prepare("SELECT * FROM alert_deliveries WHERE alert_id = ? ORDER BY channel_id")
      .all(id) as DeliveryRow[];
    expect(rows.map((r) => r.channel_id)).toEqual(["chan_a", "chan_b"]);
    for (const r of rows) {
      expect(r.id).toMatch(/^dlv_/);
      expect(r).toMatchObject({
        status: "pending",
        attempts: 0,
        blocking: 0,
        next_attempt_at: new Date(clock).toISOString(),
        expires_at: new Date(clock + 24 * HOUR).toISOString(),
      });
    }
  });

  it("sweepRetention keeps a 6-day-old sent row and removes an 8-day-old one", () => {
    addChannel("chan_a", "rec");
    const young = enqueue("chan_a");
    const old = enqueue("chan_a");
    const mark = (id: string, ageMs: number) => {
      const at = new Date(clock - ageMs).toISOString();
      client
        .prepare("UPDATE alert_deliveries SET status = 'sent', sent_at = ?, updated_at = ? WHERE id = ?")
        .run(at, at, id);
    };
    mark(young, 6 * DAY);
    mark(old, 8 * DAY);

    sweepRetention(db, new Date(clock));

    expect(status(young)).toBe("sent");
    expect(() => row(old)).toThrow();
  });

  it("sweepRetention keeps other terminal states for 30 days", () => {
    addChannel("chan_a", "rec");
    const d20 = enqueue("chan_a");
    const d31 = enqueue("chan_a");
    const pendingOld = enqueue("chan_a");
    const mark = (id: string, st: string, ageMs: number) => {
      const at = new Date(clock - ageMs).toISOString();
      client
        .prepare("UPDATE alert_deliveries SET status = ?, updated_at = ?, created_at = ? WHERE id = ?")
        .run(st, at, at, id);
    };
    mark(d20, "dead", 20 * DAY);
    mark(d31, "dead", 31 * DAY);
    mark(pendingOld, "pending", 40 * DAY);

    sweepRetention(db, new Date(clock));

    expect(status(d20)).toBe("dead");
    expect(() => row(d31)).toThrow();
    expect(status(pendingOld)).toBe("pending");
  });

  it("sweepRetention removes an alert left with no deliveries", () => {
    addChannel("chan_a", "rec");
    const gone = enqueue("chan_a");
    const kept = enqueue("chan_a");
    const goneAlert = row(gone).alert_id;
    const keptAlert = row(kept).alert_id;
    const at = new Date(clock - 8 * DAY).toISOString();
    client
      .prepare("UPDATE alert_deliveries SET status = 'sent', sent_at = ?, updated_at = ? WHERE id = ?")
      .run(at, at, gone);

    sweepRetention(db, new Date(clock));

    const ids = (client.prepare("SELECT id FROM alerts").all() as { id: string }[]).map((r) => r.id);
    expect(ids).toEqual([keptAlert]);
    expect(ids).not.toContain(goneAlert);
  });

  it("deleting a channel deletes its deliveries", () => {
    addChannel("chan_a", "rec");
    const d = enqueue("chan_a");
    client.prepare("DELETE FROM alert_channels WHERE id = 'chan_a'").run();
    expect(() => row(d)).toThrow();
  });
});
