/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { afterEach, describe, expect, it, vi } from "vitest";
import { alertPayloadSchema } from "@f0/deception-shared";
import { eq } from "drizzle-orm";
import { buildServer } from "./server.js";
import type { Db } from "./db/index.js";
import {
  agents,
  alertChannels,
  alertDeliveries,
  alerts,
  alertThrottle,
  incidents,
  tokens,
} from "./db/schema.js";
import { SendError, type AlertPayload, type AlertSender } from "./alerts/types.js";
import { agentFixture } from "./test-helpers.js";

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_MAX_ALERTS_PER_MINUTE",
  "F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE",
  "F0_ALERT_MAX_AGE_HOURS",
  "F0_ENROLLMENT_TOKEN",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

const URL_A = "https://a.example.invalid/hook";
const URL_B = "https://b.example.invalid/hook";

interface Call {
  url: unknown;
  payload: AlertPayload;
}

/** A webhook sender that records each send instead of making it. */
function recorder(opts: { fail?: boolean; gate?: { url: string; wait: Promise<void> } } = {}) {
  const calls: Call[] = [];
  const sender: AlertSender = {
    async send(config, payload) {
      calls.push({ url: config["url"], payload });
      if (opts.gate && config["url"] === opts.gate.url) await opts.gate.wait;
      if (opts.fail) throw new SendError("receiver refused");
    },
  };
  return { sender, calls };
}

/** An agent-reported detection, sent below by an enrolled agent the token is assigned to. */
const agentEvent = (tokenId: string, ip = "203.0.113.9") => ({
  kind: "agent",
  tokenHint: tokenId,
  timestamp: new Date().toISOString(),
  sourceIp: ip,
  detail: { sensor: "ssh", source_ip: ip },
});

async function setup(
  opts: { dbPath?: string; sender?: AlertSender; clock?: { t: number } } = {},
) {
  delete process.env["F0_ADMIN_TOKEN"];
  delete process.env["F0_INTERNAL_SECRET"];
  delete process.env["F0_MAX_ALERTS_PER_MINUTE"];
  delete process.env["F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE"];
  delete process.env["F0_ALERT_MAX_AGE_HOURS"];
  const clock = opts.clock ?? { t: Date.now() };
  const rec = recorder();
  const sender = opts.sender ?? rec.sender;
  const built = buildServer({
    dbPath: opts.dbPath ?? ":memory:",
    senders: { webhook: sender },
    now: () => clock.t,
  });
  const { app, db } = built;
  await app.ready();

  const mkToken = async () => {
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/tokens",
      payload: { type: "web_bug", memo: "t", config: {} },
    });
    expect(res.statusCode).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const mkChannel = async (url: string, extra: Record<string, unknown> = {}) => {
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/alert-channels",
      payload: { kind: "webhook", label: url, config: { url }, ...extra },
    });
    expect(res.statusCode).toBe(201);
    return (res.json() as { id: string }).id;
  };
  // Agent reports are accepted only for a token the agent was given.
  const agent = await agentFixture(app);
  const post = async (body: { tokenId: string; severity?: string; eventId?: string; event: unknown }) => {
    await agent.assign(body.tokenId);
    return agent.report(body);
  };
  const hit = async (tokenId: string, ip = "203.0.113.9", extra: Record<string, unknown> = {}) => {
    const res = await post({ tokenId, severity: "high", event: agentEvent(tokenId, ip), ...extra });
    expect(res.statusCode).toBe(201);
    return (res.json() as { id: string }).id;
  };
  return { ...built, clock, calls: rec.calls, agent, mkToken, mkChannel, post, hit };
}

const alertRows = (db: Db) => db.select().from(alerts).all();
const deliveryRows = (db: Db) => db.select().from(alertDeliveries).all();
const incidentRow = (db: Db, id: string) =>
  db.select().from(incidents).where(eq(incidents.id, id)).get();

describe("alert pipeline", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    for (const v of ENV) {
      if (saved[v] === undefined) delete process.env[v];
      else process.env[v] = saved[v];
    }
  });

  it("an incident creates one delivery per enabled channel and the worker sends them", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken();
      const chA = await s.mkChannel(URL_A);
      const chB = await s.mkChannel(URL_B);
      const incidentId = await s.hit(tokenId);

      const rows = alertRows(s.db);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.kind).toBe("incident");
      expect(rows[0]?.incidentId).toBe(incidentId);
      const deliveries = deliveryRows(s.db);
      expect(deliveries.map((d) => d.channelId).sort()).toEqual([chA, chB].sort());
      expect(deliveries.every((d) => d.status === "pending")).toBe(true);
      expect(s.calls).toHaveLength(0); // nothing is sent during the request
      expect(incidentRow(s.db, incidentId)?.throttled).toBe(false);

      await s.worker.tick();
      expect(s.calls.map((c) => c.url).sort()).toEqual([URL_A, URL_B].sort());
      for (const { payload } of s.calls) {
        expect(payload.kind).toBe("incident");
        expect(payload.alertId).toBe(rows[0]?.id);
        expect(payload.receivedAt).toBe(new Date(s.clock.t).toISOString());
        expect(payload.incidentId).toBe(incidentId);
        expect(payload.tokenId).toBe(tokenId);
        expect(payload.tokenType).toBe("web_bug");
        expect(payload.severity).toBe("high");
        expect(payload.event.sourceIp).toBe("203.0.113.9");
        // The token type's techniques and the reporting sensor's, found when it was queued.
        expect(payload.attack?.techniques.map((t) => t.id)).toEqual(["T1005", "T1021.004", "T1110"]);
        expect(alertPayloadSchema.safeParse(payload).success).toBe(true);
      }
      expect(deliveryRows(s.db).every((d) => d.status === "sent")).toBe(true);
    } finally {
      await s.app.close();
    }
  });

  it("an agent's incident alert names the reporting agent; a gateway hit's does not", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken();
      await s.mkChannel(URL_A);
      await s.hit(tokenId);
      const hostname = s.db.select().from(agents).where(eq(agents.id, s.agent.agentId)).get()?.hostname;
      expect(hostname).toBeTruthy();
      const [byAgent] = alertRows(s.db);
      expect(byAgent?.payload).toMatchObject({ agent: { id: s.agent.agentId, hostname } });

      // A pixel hit as the gateway forwards it (open mode: no credential), from another address.
      const res = await s.app.inject({
        method: "POST",
        url: "/api/v1/incidents",
        payload: {
          tokenId,
          event: {
            kind: "http",
            tokenHint: tokenId,
            timestamp: new Date(s.clock.t).toISOString(),
            sourceIp: "198.51.100.7",
            http: { method: "GET", host: `${tokenId}.tokens.example.com`, path: `/${tokenId}/pixel.gif` },
          },
        },
      });
      expect(res.statusCode).toBe(201);
      const fromGateway = alertRows(s.db).find((r) => r.id !== byAgent?.id);
      expect(fromGateway).toBeDefined();
      expect(fromGateway?.payload).not.toHaveProperty("agent");

      // The two alerts share a creation time, so their order is not fixed.
      for (let i = 0; i < 5 && s.calls.length < 2; i++) await s.worker.tick();
      expect(s.calls).toHaveLength(2);
      const sent = s.calls.find((c) => c.payload.agent !== undefined);
      expect(sent?.payload.agent).toEqual({ id: s.agent.agentId, hostname });
      for (const { payload } of s.calls) expect(alertPayloadSchema.safeParse(payload).success).toBe(true);
    } finally {
      await s.app.close();
    }
  });

  it("a throttled hit creates no alert and marks the incident", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken();
      await s.mkChannel(URL_A);
      const first = await s.hit(tokenId);
      const second = await s.hit(tokenId);
      expect(alertRows(s.db)).toHaveLength(1);
      expect(deliveryRows(s.db)).toHaveLength(1);
      expect(incidentRow(s.db, first)?.throttled).toBe(false);
      expect(incidentRow(s.db, second)?.throttled).toBe(true);
    } finally {
      await s.app.close();
    }
  });

  it("a suppressed hit is reported by a digest", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken();
      await s.mkChannel(URL_A);
      await s.hit(tokenId);
      const suppressed = await s.hit(tokenId);
      await s.worker.tick();
      expect(s.calls).toHaveLength(1);

      s.clock.t += 61_000;
      await s.worker.tick();
      expect(s.calls).toHaveLength(2);
      const digest = s.calls[1]?.payload;
      expect(digest?.kind).toBe("digest");
      expect(digest?.digest?.suppressedCount).toBe(1);
      expect(digest?.incidentId).toBe(suppressed);
      expect(digest?.tokenId).toBe(tokenId);
      expect(digest?.tokenType).toBe("web_bug");
      expect(digest?.severity).toBe("high");
      expect(digest?.event.sourceIp).toBe("203.0.113.9");
      expect(digest?.event.kind).toBe("agent");
      // Its token's techniques, with the latest suppressed hit's sensor.
      expect(digest?.attack?.techniques.map((t) => t.id)).toEqual(["T1005", "T1021.004", "T1110"]);
      expect(digest?.seenAt).toBe(incidentRow(s.db, suppressed)?.seenAt);
      expect(alertPayloadSchema.safeParse(digest).success).toBe(true);
      const digestRow = alertRows(s.db).find((a) => a.kind === "digest");
      expect(digestRow?.incidentId).toBe(suppressed);
      expect(digestRow?.tokenId).toBe(tokenId);
    } finally {
      await s.app.close();
    }
  });

  it("survives a crash between commit and send", async () => {
    const dir = mkdtempSync(join(tmpdir(), "f0-pipeline-"));
    const dbPath = join(dir, "api.db");
    try {
      const before = recorder();
      const s1 = await setup({ dbPath, sender: before.sender });
      const tokenId = await s1.mkToken();
      await s1.mkChannel(URL_A);
      const incidentId = await s1.hit(tokenId);
      await s1.app.close(); // no tick: the alert is only in the outbox

      const after = recorder();
      const s2 = await setup({ dbPath, sender: after.sender });
      try {
        s2.worker.recover();
        await s2.worker.tick();
        expect(before.calls).toHaveLength(0);
        expect(after.calls).toHaveLength(1);
        expect(after.calls[0]?.payload.incidentId).toBe(incidentId);
        await s2.worker.tick();
        expect(after.calls).toHaveLength(1);
      } finally {
        await s2.app.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("with no channel records the incident and no alert", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken();
      const first = await s.hit(tokenId);
      expect(incidentRow(s.db, first)?.throttled).toBe(false);
      expect(alertRows(s.db)).toHaveLength(0);
      expect(deliveryRows(s.db)).toHaveLength(0);
      // The throttle still counts the hit, so the next one is suppressed.
      expect(
        s.db.select().from(alertThrottle).where(eq(alertThrottle.tokenId, tokenId)).all().length,
      ).toBeGreaterThan(0);
      const second = await s.hit(tokenId);
      expect(incidentRow(s.db, second)?.throttled).toBe(true);
      await s.worker.tick();
      expect(s.calls).toHaveLength(0);
    } finally {
      await s.app.close();
    }
  });

  it("a duplicate eventId creates no second alert", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken();
      await s.mkChannel(URL_A);
      const body = { tokenId, severity: "high", eventId: "b".repeat(32), event: agentEvent(tokenId) };
      const first = await s.post(body);
      expect(first.statusCode).toBe(201);
      const again = await s.post(body);
      expect(again.statusCode).toBe(200);
      expect(again.json()).toEqual({ id: (first.json() as { id: string }).id, duplicate: true });
      expect(alertRows(s.db)).toHaveLength(1);
      expect(deliveryRows(s.db)).toHaveLength(1);
    } finally {
      await s.app.close();
    }
  });

  it("a duplicate that races past the lookup rolls back its alert and throttle change", async () => {
    const dir = mkdtempSync(join(tmpdir(), "f0-pipeline-"));
    const dbPath = join(dir, "api.db");
    const s = await setup({ dbPath });
    const other = new Database(dbPath);
    try {
      const tokenId = await s.mkToken();
      await s.mkChannel(URL_A);
      const eventId = "c".repeat(32);
      // Another request commits the same event between the duplicate lookup
      // and the ingest transaction's insert.
      const record = s.pipeline.recordIncident.bind(s.pipeline);
      vi.spyOn(s.pipeline, "recordIncident").mockImplementation((tx, inc) => {
        other
          .prepare(
            "INSERT INTO incidents (id, token_id, severity, event, seen_at, event_id) VALUES (?, ?, 'high', '{}', ?, ?)",
          )
          .run("inc_racer", tokenId, new Date().toISOString(), eventId);
        return record(tx, inc);
      });
      const res = await s.post({ tokenId, severity: "high", eventId, event: agentEvent(tokenId) });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ id: "inc_racer", duplicate: true });
      expect(alertRows(s.db)).toHaveLength(0);
      expect(deliveryRows(s.db)).toHaveLength(0);
      expect(s.db.select().from(alertThrottle).all()).toHaveLength(0);
      expect(s.db.select().from(incidents).all().map((i) => i.id)).toEqual(["inc_racer"]);
    } finally {
      other.close();
      await s.app.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("an alert outlives a hard-deleted token", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken();
      await s.mkChannel(URL_A);
      const incidentId = await s.hit(tokenId);
      const del = await s.app.inject({ method: "DELETE", url: `/api/v1/tokens/${tokenId}?hard=true` });
      expect(del.statusCode).toBe(200);
      expect(incidentRow(s.db, incidentId)).toBeUndefined();
      expect(
        s.db.select().from(alertThrottle).where(eq(alertThrottle.tokenId, tokenId)).all(),
      ).toHaveLength(0);

      await s.worker.tick();
      expect(s.calls).toHaveLength(1);
      expect(s.calls[0]?.payload.incidentId).toBe(incidentId);
      expect(s.calls[0]?.payload.tokenType).toBe("web_bug");
    } finally {
      await s.app.close();
    }
  });

  it("drops a digest whose token no longer exists", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken();
      await s.mkChannel(URL_A);
      await s.hit(tokenId);
      await s.hit(tokenId); // suppressed
      // Gone without hardDeleteToken, so its throttle rows are left behind.
      s.db.delete(tokens).where(eq(tokens.id, tokenId)).run();
      s.clock.t += 61_000;
      s.pipeline.sweep(s.clock.t);
      expect(alertRows(s.db).map((a) => a.kind)).toEqual(["incident"]);
    } finally {
      await s.app.close();
    }
  });

  it("a window that expired before the next hit does not suppress it", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken();
      await s.mkChannel(URL_A);
      await s.hit(tokenId);
      s.clock.t += 61_000; // no worker tick in between
      const next = await s.hit(tokenId);
      expect(incidentRow(s.db, next)?.throttled).toBe(false);
      expect(alertRows(s.db).map((a) => a.kind)).toEqual(["incident", "incident"]);
    } finally {
      await s.app.close();
    }
  });

  it("a hit closes a due window and enqueues its digest in the same transaction", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken();
      await s.mkChannel(URL_A);
      await s.hit(tokenId);
      const suppressed = await s.hit(tokenId);
      s.clock.t += 61_000;
      const next = await s.hit(tokenId);
      // The digest reports the suppressed hit; the next window suppresses every hit.
      const rows = alertRows(s.db);
      expect(rows.map((a) => a.kind)).toEqual(["incident", "digest"]);
      expect(rows[1]?.incidentId).toBe(suppressed);
      expect(incidentRow(s.db, next)?.throttled).toBe(true);
    } finally {
      await s.app.close();
    }
  });

  it("a digest that fell due while the API was down is enqueued at startup", async () => {
    const dir = mkdtempSync(join(tmpdir(), "f0-pipeline-"));
    const dbPath = join(dir, "api.db");
    try {
      const clock = { t: Date.now() };
      const s1 = await setup({ dbPath, clock });
      const tokenId = await s1.mkToken();
      await s1.mkChannel(URL_A);
      await s1.hit(tokenId);
      await s1.hit(tokenId); // suppressed
      await s1.app.close();

      clock.t += 61_000;
      const s2 = await setup({ dbPath, clock });
      try {
        expect(alertRows(s2.db).map((a) => a.kind)).toEqual(["incident", "digest"]);
      } finally {
        await s2.app.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("deleting a channel mid-queue leaves the worker healthy", async () => {
    let release = () => {};
    const wait = new Promise<void>((r) => (release = r));
    const rec = recorder({ gate: { url: URL_A, wait } });
    const s = await setup({ sender: rec.sender });
    try {
      const tokenId = await s.mkToken();
      const chA = await s.mkChannel(URL_A);
      await s.mkChannel(URL_B);
      await s.hit(tokenId, "203.0.113.1");
      await s.hit(tokenId, "203.0.113.2");
      expect(deliveryRows(s.db).filter((d) => d.channelId === chA)).toHaveLength(2);

      const tick = s.worker.tick(); // A's first send is now in flight
      expect(rec.calls.filter((c) => c.url === URL_A)).toHaveLength(1);
      const del = await s.app.inject({ method: "DELETE", url: `/api/v1/alert-channels/${chA}` });
      expect(del.statusCode).toBe(200);
      release();
      await expect(tick).resolves.toBe(true);

      expect(deliveryRows(s.db).filter((d) => d.channelId === chA)).toHaveLength(0);
      await expect(s.worker.tick()).resolves.toBe(true);
      expect(rec.calls.filter((c) => c.url === URL_A)).toHaveLength(1);
      expect(rec.calls.filter((c) => c.url === URL_B)).toHaveLength(2);
    } finally {
      await s.app.close();
    }
  });

  it("disabling a channel cancels its pending deliveries", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken();
      const chA = await s.mkChannel(URL_A);
      const chB = await s.mkChannel(URL_B);
      await s.hit(tokenId, "203.0.113.1");
      await s.hit(tokenId, "203.0.113.2");

      const res = await s.app.inject({
        method: "PATCH",
        url: `/api/v1/alert-channels/${chA}`,
        payload: { enabled: false },
      });
      expect(res.statusCode).toBe(200);
      const byChannel = (id: string) =>
        deliveryRows(s.db)
          .filter((d) => d.channelId === id)
          .map((d) => d.status);
      expect(byChannel(chA)).toEqual(["cancelled", "cancelled"]);
      // B's two incidents, and the announcement that A was turned off (channel_changed).
      expect(byChannel(chB)).toEqual(["pending", "pending", "pending"]);

      await s.worker.tick();
      await s.worker.tick();
      await s.worker.tick();
      expect(s.calls.map((c) => c.url)).toEqual([URL_B, URL_B, URL_B]);
    } finally {
      await s.app.close();
    }
  });

  it("the channel test button still sends synchronously and writes no delivery", async () => {
    const s = await setup();
    try {
      const chA = await s.mkChannel(URL_A);
      const res = await s.app.inject({ method: "POST", url: `/api/v1/alert-channels/${chA}/test` });
      expect(res.statusCode).toBe(200);
      expect(s.calls).toHaveLength(1);
      expect(s.calls[0]?.url).toBe(URL_A);
      expect(alertPayloadSchema.safeParse(s.calls[0]?.payload).success).toBe(true);
      expect(alertRows(s.db)).toHaveLength(0);
      expect(deliveryRows(s.db)).toHaveLength(0);
    } finally {
      await s.app.close();
    }

    const failing = recorder({ fail: true });
    const f = await setup({ sender: failing.sender });
    try {
      const ch = await f.mkChannel(URL_A);
      const res = await f.app.inject({ method: "POST", url: `/api/v1/alert-channels/${ch}/test` });
      expect(res.statusCode).toBe(400);
      expect((res.json() as { message: string }).message).toBe(
        "test delivery failed: receiver refused",
      );
      expect(failing.calls).toHaveLength(1);
      const channel = f.db.select().from(alertChannels).where(eq(alertChannels.id, ch)).get();
      expect(channel?.failureCount).toBe(0);
      expect(channel?.enabled).toBe(true);
      expect(deliveryRows(f.db)).toHaveLength(0);
    } finally {
      await f.app.close();
    }
  });
});
