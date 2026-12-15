/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { Writable } from "node:stream";
import Database from "better-sqlite3";
import { afterEach, describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/better-sqlite3";
import { buildServer } from "./server.js";
import { migrate } from "./db/index.js";
import { alertDeliveries, alerts, incidents } from "./db/schema.js";
import type { AlertPayload, AlertSender } from "./alerts/types.js";
import { agentEvent, agentFixture } from "./test-helpers.js";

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

const quiet = () => new Writable({ write: (_chunk, _enc, done) => done() });
const URL_A = "https://a.example.invalid/hook";
const URL_B = "https://b.example.invalid/hook";

async function setup() {
  for (const v of ENV) delete process.env[v];
  const clock = { t: Date.now() };
  const calls: { url: unknown; payload: AlertPayload }[] = [];
  const sender: AlertSender = {
    async send(config, payload) {
      calls.push({ url: config["url"], payload });
    },
  };
  const built = buildServer({
    dbPath: ":memory:",
    senders: { webhook: sender },
    now: () => clock.t,
    logStream: quiet(),
  });
  await built.app.ready();
  const { app } = built;
  const channel = (body: Record<string, unknown>) =>
    app.inject({ method: "POST", url: "/api/v1/alert-channels", payload: body });
  const mkChannel = async (url: string, extra: Record<string, unknown> = {}) => {
    const res = await channel({ kind: "webhook", label: url, config: { url }, ...extra });
    expect(res.statusCode).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const mkToken = async (meta: { tags?: string[] } = {}) => {
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/tokens",
      payload: { type: "web_bug", memo: "t", config: {}, ...meta },
    });
    return (res.json() as { id: string }).id;
  };
  const retag = async (tokenId: string, tags: string[]) => {
    const res = await app.inject({ method: "PATCH", url: `/api/v1/tokens/${tokenId}`, payload: { tags } });
    expect(res.statusCode).toBe(200);
  };
  // An agent's report carries its own severity; the token must be assigned to it.
  const agent = await agentFixture(app);
  const hit = async (tokenId: string, ip: string, severity: string) => {
    await agent.assign(tokenId);
    const res = await agent.report({ tokenId, severity, event: agentEvent(tokenId, {}, new Date().toISOString(), ip) });
    expect(res.statusCode).toBe(201);
  };
  const deliveriesTo = (channelId: string, kind?: string) =>
    built.db
      .select({ kind: alerts.kind })
      .from(alertDeliveries)
      .innerJoin(alerts, eq(alerts.id, alertDeliveries.alertId))
      .where(eq(alertDeliveries.channelId, channelId))
      .all()
      .filter((d) => kind === undefined || d.kind === kind).length;
  return { ...built, clock, calls, channel, mkChannel, mkToken, retag, hit, deliveriesTo };
}

describe("alert routing", () => {
  afterEach(() => {
    for (const v of ENV) {
      if (saved[v] === undefined) delete process.env[v];
      else process.env[v] = saved[v];
    }
  });

  it("routes by severity and delivery mode", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken();
      const a = await s.mkChannel(URL_A, { filter: { minSeverity: "high" }, throttle: true });
      const b = await s.mkChannel(URL_B, { throttle: false });

      await s.hit(tokenId, "203.0.113.1", "medium");
      expect(s.deliveriesTo(a)).toBe(0);
      expect(s.deliveriesTo(b)).toBe(1);

      for (let i = 0; i < 3; i++) await s.hit(tokenId, "203.0.113.2", "high");
      expect(s.deliveriesTo(a, "incident")).toBe(1);
      expect(s.deliveriesTo(b, "incident")).toBe(4);

      s.clock.t += 61_000;
      while (await s.worker.tick());
      expect(s.deliveriesTo(a, "digest")).toBe(1);
      expect(s.deliveriesTo(b, "digest")).toBe(0);
      expect(s.calls.filter((c) => c.url === URL_B && c.payload.kind === "digest")).toHaveLength(0);
      expect(s.calls.filter((c) => c.url === URL_A && c.payload.kind === "digest")).toHaveLength(1);
    } finally {
      await s.app.close();
    }
  });

  it("an incident the throttle suppresses is still recorded as throttled when only an every-incident channel got it", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken();
      await s.mkChannel(URL_A);
      const b = await s.mkChannel(URL_B, { throttle: false });
      await s.hit(tokenId, "203.0.113.2", "high");
      await s.hit(tokenId, "203.0.113.2", "high");
      expect(s.deliveriesTo(b)).toBe(2);
      const rows = s.db.select({ throttled: incidents.throttled }).from(incidents).all();
      expect(rows.map((r) => r.throttled).sort()).toEqual([false, true]);
    } finally {
      await s.app.close();
    }
  });

  it("system alerts follow filter.system and nothing else", async () => {
    const s = await setup();
    try {
      const quiet = await s.mkChannel(URL_A, { filter: { system: false } });
      const pager = await s.mkChannel(URL_B, { filter: { minSeverity: "high", tokenTypes: ["dns"] } });
      const { raiseSystemAlert } = await import("./alerts/health.js");
      s.db.transaction((tx) =>
        raiseSystemAlert(
          tx,
          { code: "alerts_expired", subject: "outbox", severity: "low", message: "m" },
          new Date(s.clock.t),
          24,
        ),
      );
      expect(s.deliveriesTo(quiet)).toBe(0);
      expect(s.deliveriesTo(pager)).toBe(1);
    } finally {
      await s.app.close();
    }
  });

  it("a tags filter routes by the token's tags at the time of the hit", async () => {
    const s = await setup();
    try {
      const finance = await s.mkToken({ tags: ["finance", "db"] });
      const plain = await s.mkToken();
      const tagged = await s.mkChannel(URL_A, { filter: { tags: ["finance"] }, throttle: false });
      const all = await s.mkChannel(URL_B, { throttle: false });

      await s.hit(finance, "203.0.113.1", "medium");
      expect([s.deliveriesTo(tagged, "incident"), s.deliveriesTo(all, "incident")]).toEqual([1, 1]);
      await s.hit(plain, "203.0.113.1", "medium");
      expect([s.deliveriesTo(tagged, "incident"), s.deliveriesTo(all, "incident")]).toEqual([1, 2]);

      // Re-tagging changes where the next hit goes, both ways.
      await s.retag(plain, ["finance"]);
      await s.hit(plain, "203.0.113.2", "medium");
      expect([s.deliveriesTo(tagged, "incident"), s.deliveriesTo(all, "incident")]).toEqual([2, 3]);
      await s.retag(finance, ["db"]);
      await s.hit(finance, "203.0.113.2", "medium");
      expect([s.deliveriesTo(tagged, "incident"), s.deliveriesTo(all, "incident")]).toEqual([2, 4]);

      // Each retag moved a tag a channel routes by: announced to both channels (token_tags_changed).
      expect([s.deliveriesTo(tagged, "system"), s.deliveriesTo(all, "system")]).toEqual([2, 2]);

      // The incident payload says nothing of tags.
      while (await s.worker.tick());
      const incidentCalls = s.calls.filter((c) => c.payload.kind === "incident");
      expect(incidentCalls.length).toBe(6);
      for (const c of incidentCalls) {
        expect(c.payload).not.toHaveProperty("tokenTags");
        expect(c.payload).not.toHaveProperty("tags");
        expect(JSON.stringify(c.payload)).not.toContain("finance");
      }
    } finally {
      await s.app.close();
    }
  });

  it("a digest of a tagged token reaches the throttled channel filtered on its tag", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken({ tags: ["finance"] });
      const tagged = await s.mkChannel(URL_A, { filter: { tags: ["finance"] } });
      const other = await s.mkChannel(URL_B, { filter: { tags: ["hr"] } });

      for (let i = 0; i < 3; i++) await s.hit(tokenId, "203.0.113.2", "high");
      expect(s.deliveriesTo(tagged, "incident")).toBe(1);
      expect(s.deliveriesTo(other)).toBe(0);

      s.clock.t += 61_000;
      while (await s.worker.tick());
      expect(s.deliveriesTo(tagged, "digest")).toBe(1);
      expect(s.deliveriesTo(other)).toBe(0);
      const digest = s.calls.find((c) => c.payload.kind === "digest");
      expect(digest?.url).toBe(URL_A);
      expect(JSON.stringify(digest?.payload)).not.toContain("finance");
    } finally {
      await s.app.close();
    }
  });

  it("a token re-tagged between its first hit and the digest: the digest reaches the first alert's channel too", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken({ tags: ["finance"] });
      const finance = await s.mkChannel(URL_A, { filter: { tags: ["finance"] } });
      const hr = await s.mkChannel(URL_B, { filter: { tags: ["hr"] } });

      for (let i = 0; i < 3; i++) await s.hit(tokenId, "203.0.113.2", "high");
      expect(s.deliveriesTo(finance, "incident")).toBe(1);
      expect(s.deliveriesTo(hr)).toBe(0);
      await s.retag(tokenId, ["hr"]);

      s.clock.t += 61_000;
      while (await s.worker.tick());
      // The first-hit tags and the tags at the close, together.
      expect(s.deliveriesTo(finance, "digest")).toBe(1);
      expect(s.deliveriesTo(hr, "digest")).toBe(1);
    } finally {
      await s.app.close();
    }
  });

  it("a digest whose current tags no channel selects still reaches the first alert's channel", async () => {
    const s = await setup();
    try {
      const tokenId = await s.mkToken({ tags: ["finance"] });
      const finance = await s.mkChannel(URL_A, { filter: { tags: ["finance"] } });

      for (let i = 0; i < 3; i++) await s.hit(tokenId, "203.0.113.2", "high");
      expect(s.deliveriesTo(finance, "incident")).toBe(1);
      await s.retag(tokenId, ["ops"]);

      s.clock.t += 61_000;
      while (await s.worker.tick());
      expect(s.deliveriesTo(finance, "digest")).toBe(1);
      const digest = s.calls.find((c) => c.payload.kind === "digest");
      expect(digest?.url).toBe(URL_A);
      expect(digest?.payload.digest?.suppressedCount).toBe(2);
    } finally {
      await s.app.close();
    }
  });

  it("POST without a label is 400; an unknown filter key is 400", async () => {
    const s = await setup();
    try {
      const config = { url: URL_A };
      expect((await s.channel({ kind: "webhook", config })).statusCode).toBe(400);
      expect((await s.channel({ kind: "webhook", label: "   ", config })).statusCode).toBe(400);
      expect((await s.channel({ kind: "webhook", label: "x".repeat(81), config })).statusCode).toBe(400);
      expect(
        (await s.channel({ kind: "webhook", label: "ok", config, filter: { bogus: 1 } })).statusCode,
      ).toBe(400);
      expect(
        (await s.channel({ kind: "webhook", label: "ok", config, filter: { minSeverity: "urgent" } }))
          .statusCode,
      ).toBe(400);
      const id = await s.mkChannel(URL_A);
      const patch = (payload: Record<string, unknown>) =>
        s.app.inject({ method: "PATCH", url: `/api/v1/alert-channels/${id}`, payload });
      expect((await patch({ filter: { bogus: 1 } })).statusCode).toBe(400);
      expect((await patch({ label: "" })).statusCode).toBe(400);
    } finally {
      await s.app.close();
    }
  });

  it("stores, returns, edits and clears label, filter and throttle", async () => {
    const s = await setup();
    try {
      const created = await s.channel({
        kind: "webhook",
        label: "  Pager  ",
        config: { url: URL_A },
        filter: { minSeverity: "high", tokenTypes: [] },
      });
      expect(created.statusCode).toBe(201);
      const { id } = created.json() as { id: string };
      const get = async () =>
        ((await s.app.inject({ method: "GET", url: "/api/v1/alert-channels" })).json() as {
          id: string;
          label: string;
          filter: unknown;
          throttle: boolean;
        }[]).find((c) => c.id === id);
      expect(await get()).toMatchObject({
        label: "Pager",
        filter: { minSeverity: "high", tokenTypes: [] },
        throttle: true,
      });

      const patch = (payload: Record<string, unknown>) =>
        s.app.inject({ method: "PATCH", url: `/api/v1/alert-channels/${id}`, payload });
      expect((await patch({ label: " Renamed ", throttle: false, filter: { system: false } })).statusCode).toBe(200);
      expect(await get()).toMatchObject({ label: "Renamed", filter: { system: false }, throttle: false });
      expect((await patch({ filter: null })).statusCode).toBe(200);
      expect((await get())?.filter).toBeNull();
    } finally {
      await s.app.close();
    }
  });

  it("an upgrade labels the channels an older database has", () => {
    const client = new Database(":memory:");
    client.exec(
      `CREATE TABLE alert_channels (id TEXT PRIMARY KEY, kind TEXT NOT NULL, config TEXT NOT NULL DEFAULT '{}',
        enabled INTEGER NOT NULL DEFAULT 1, failure_count INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)`,
    );
    const ins = client.prepare("INSERT INTO alert_channels (id, kind, created_at) VALUES (?, ?, ?)");
    ins.run("c1", "webhook", "2026-01-01T00:00:00.000Z");
    ins.run("c2", "webhook", "2026-01-02T00:00:00.000Z");
    ins.run("c3", "email", "2026-01-03T00:00:00.000Z");
    migrate(drizzle(client));
    const rows = client.prepare("SELECT id, label, filter, throttle FROM alert_channels ORDER BY id").all();
    expect(rows).toEqual([
      { id: "c1", label: "webhook 1", filter: null, throttle: 1 },
      { id: "c2", label: "webhook 2", filter: null, throttle: 1 },
      { id: "c3", label: "email 1", filter: null, throttle: 1 },
    ]);
    // A second run leaves a label the operator chose alone.
    client.prepare("UPDATE alert_channels SET label = 'mine' WHERE id = 'c1'").run();
    migrate(drizzle(client));
    expect((client.prepare("SELECT label FROM alert_channels WHERE id = 'c1'").get() as { label: string }).label).toBe("mine");
  });
});
