/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect, afterEach, vi } from "vitest";
import { buildServer } from "./server.js";
import { alertThrottle, incidents } from "./db/schema.js";
import { agentFixture } from "./test-helpers.js";
import {
  resolveEventTime,
  MAX_EVENT_AGE_MS,
  MAX_EVENT_SKEW_MS,
} from "./ingest/event-time.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

/** An agent-reported detection, sent below by an enrolled agent the token is assigned to. */
const agentEvent = (
  tokenId: string,
  timestamp = new Date().toISOString(),
  ip = "203.0.113.9",
) => ({
  kind: "agent",
  tokenHint: tokenId,
  timestamp,
  sourceIp: ip,
  detail: { sensor: "ssh", source_ip: ip },
});

describe("incident ingest identity and event time", () => {
  afterEach(() => {
    for (const v of ENV) {
      if (saved[v] === undefined) delete process.env[v];
      else process.env[v] = saved[v];
    }
  });

  async function setup() {
    delete process.env["F0_ADMIN_TOKEN"];
    delete process.env["F0_INTERNAL_SECRET"];
    const { app } = buildServer({ dbPath: ":memory:" });
    await app.ready();
    const agent = await agentFixture(app);
    const mk = async () => {
      const res = await app.inject({
        method: "POST",
        url: "/api/v1/tokens",
        payload: { type: "web_bug", memo: "t", config: {} },
      });
      expect(res.statusCode).toBe(201);
      return (res.json() as { id: string }).id;
    };
    // Agent reports are accepted only for a token the agent was given.
    const post = async (body: { tokenId: string; severity?: string; eventId?: string; event: unknown }) => {
      await agent.assign(body.tokenId);
      return agent.report(body);
    };
    const list = async () =>
      (await app.inject({ method: "GET", url: "/api/v1/incidents" })).json() as Array<
        Record<string, unknown>
      >;
    const get = (id: string) =>
      app.inject({ method: "GET", url: `/api/v1/incidents/${id}` });
    return { app, mk, post, list, get };
  }

  it("a repeated eventId returns the first incident and records nothing new", async () => {
    const { app, mk, post, list } = await setup();
    try {
      const tokenId = await mk();
      const body = { tokenId, severity: "high", eventId: "a".repeat(32), event: agentEvent(tokenId) };
      const first = await post(body);
      expect(first.statusCode).toBe(201);
      const again = await post(body);
      expect(again.statusCode).toBe(200);
      expect(again.json()).toEqual({ id: (first.json() as { id: string }).id, duplicate: true });
      expect((await list()).length).toBe(1);
    } finally {
      await app.close();
    }
  });

  it("the same eventId on two tokens records two incidents", async () => {
    const { app, mk, post, list } = await setup();
    try {
      const t1 = await mk();
      const t2 = await mk();
      const eventId = "b".repeat(32);
      const a = await post({ tokenId: t1, severity: "high", eventId, event: agentEvent(t1) });
      const b = await post({ tokenId: t2, severity: "high", eventId, event: agentEvent(t2) });
      expect(a.statusCode).toBe(201);
      expect(b.statusCode).toBe(201);
      expect((await list()).length).toBe(2);
    } finally {
      await app.close();
    }
  });

  it("rejects a malformed eventId", async () => {
    const { app, mk, post, list } = await setup();
    try {
      const tokenId = await mk();
      const res = await post({ tokenId, severity: "high", eventId: "ABC", event: agentEvent(tokenId) });
      expect(res.statusCode).toBe(400);
      expect((await list()).length).toBe(0);
    } finally {
      await app.close();
    }
  });

  it("without an eventId two identical posts record two incidents", async () => {
    const { app, mk, post, list } = await setup();
    try {
      const tokenId = await mk();
      const body = { tokenId, severity: "high", event: agentEvent(tokenId) };
      expect((await post(body)).statusCode).toBe(201);
      expect((await post(body)).statusCode).toBe(201);
      expect((await list()).length).toBe(2);
    } finally {
      await app.close();
    }
  });

  it("dates the incident at the event time and keeps the ingest time", async () => {
    const { app, mk, post, get } = await setup();
    try {
      const tokenId = await mk();
      const twoHoursAgo = new Date(Date.now() - 7_200_000).toISOString();
      const { id } = (
        await post({ tokenId, severity: "high", event: agentEvent(tokenId, twoHoursAgo) })
      ).json() as { id: string };
      const row = (await get(id)).json() as { seenAt: string; receivedAt: string };
      expect(row.seenAt).toBe(twoHoursAgo);
      expect(Date.now() - Date.parse(row.receivedAt)).toBeLessThan(5_000);
    } finally {
      await app.close();
    }
  });

  it("an event stamped an hour ahead is recorded, dated at ingest", async () => {
    const { app, mk, post, get } = await setup();
    try {
      const tokenId = await mk();
      const ahead = new Date(Date.now() + 3_600_000).toISOString();
      const res = await post({ tokenId, severity: "high", event: agentEvent(tokenId, ahead) });
      expect(res.statusCode).toBe(201);
      const row = (await get((res.json() as { id: string }).id)).json() as { seenAt: string };
      expect(Math.abs(Date.now() - Date.parse(row.seenAt))).toBeLessThan(5_000);
    } finally {
      await app.close();
    }
  });

  it("an event stamped eight days ago is recorded, dated at ingest", async () => {
    const { app, mk, post, get } = await setup();
    try {
      const tokenId = await mk();
      const old = new Date(Date.now() - 8 * 86_400_000).toISOString();
      const res = await post({ tokenId, severity: "high", event: agentEvent(tokenId, old) });
      expect(res.statusCode).toBe(201);
      const row = (await get((res.json() as { id: string }).id)).json() as { seenAt: string };
      expect(Math.abs(Date.now() - Date.parse(row.seenAt))).toBeLessThan(5_000);
    } finally {
      await app.close();
    }
  });
});

describe("incident ingest event shape", () => {
  afterEach(() => {
    for (const v of ENV) {
      if (saved[v] === undefined) delete process.env[v];
      else process.env[v] = saved[v];
    }
  });

  async function setup() {
    delete process.env["F0_ADMIN_TOKEN"];
    delete process.env["F0_INTERNAL_SECRET"];
    const { app, db } = buildServer({ dbPath: ":memory:" });
    await app.ready();
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/tokens",
      payload: { type: "web_bug", memo: "t", config: {} },
    });
    expect(res.statusCode).toBe(201);
    const tokenId = (res.json() as { id: string }).id;
    const agent = await agentFixture(app);
    await agent.assign(tokenId);
    const post = (event: unknown) => agent.report({ tokenId, severity: "high", event });
    const count = () => db.select().from(incidents).all().length;
    return { app, db, tokenId, post, count };
  }

  it("refuses an agent event whose sourceIp is not a string of at most 64 characters", async () => {
    const { app, tokenId, post, count } = await setup();
    try {
      for (const ip of [12345, {}, ["x"], true, "x".repeat(65)]) {
        const res = await post({ ...agentEvent(tokenId), sourceIp: ip });
        expect(res.statusCode, JSON.stringify(ip).slice(0, 20)).toBe(400);
      }
      expect(count()).toBe(0);
    } finally {
      await app.close();
    }
  });

  it("refuses an agent event whose http, dns or smtp part is not an object", async () => {
    const { app, tokenId, post, count } = await setup();
    try {
      for (const part of ["http", "dns", "smtp"]) {
        const res = await post({ ...agentEvent(tokenId), [part]: "x" });
        expect(res.statusCode, part).toBe(400);
      }
      expect(count()).toBe(0);
    } finally {
      await app.close();
    }
  });

  it("accepts every source address a real sensor sends", async () => {
    const { app, tokenId, post, count } = await setup();
    try {
      // A file sensor has no peer (empty string); network sensors send the peer address.
      for (const ip of ["", "203.0.113.9", "2001:db8::1", "fe80::1%enp0s31f6"]) {
        const res = await post(agentEvent(tokenId, new Date().toISOString(), ip));
        expect(res.statusCode, ip).toBe(201);
      }
      expect(count()).toBe(4);
    } finally {
      await app.close();
    }
  });

  it("never takes an over-long detail address as the incident's source", async () => {
    const { app, db, tokenId, post } = await setup();
    try {
      const long = "y".repeat(10_000);
      const res = await post({ ...agentEvent(tokenId, new Date().toISOString(), ""), detail: { sensor: "ssh", source_ip: long } });
      expect(res.statusCode).toBe(201);
      const rows = db.select().from(incidents).all();
      expect(rows.map((r) => r.sourceIp)).toEqual([null]);
      expect(db.select().from(alertThrottle).all().every((r) => r.sourceIp.length <= 64)).toBe(true);
    } finally {
      await app.close();
    }
  });
});

describe("an agent cannot report critical", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    for (const v of ENV) {
      if (saved[v] === undefined) delete process.env[v];
      else process.env[v] = saved[v];
    }
  });

  const pixelEvent = (tokenId: string) => ({
    kind: "http",
    tokenHint: tokenId,
    timestamp: new Date().toISOString(),
    sourceIp: "198.51.100.7",
    http: { method: "GET", host: `${tokenId}.t.example.com`, path: `/${tokenId}/pixel.gif` },
  });

  it("records an agent's critical as high, logged once per agent", async () => {
    delete process.env["F0_ADMIN_TOKEN"];
    delete process.env["F0_INTERNAL_SECRET"];
    const { app, db } = buildServer({ dbPath: ":memory:" });
    await app.ready();
    const warn = vi.spyOn(app.log, "warn");
    try {
      const a = await agentFixture(app, { hostname: "ws01" });
      const b = await agentFixture(app, { hostname: "srv02" });
      const ta = await a.sensorToken();
      const tb = await b.sensorToken();
      const ids: string[] = [];
      for (const [agent, tokenId] of [[a, ta], [a, ta], [b, tb]] as const) {
        const res = await agent.report({ tokenId, severity: "critical", event: agentEvent(tokenId) });
        expect(res.statusCode).toBe(201);
        ids.push((res.json() as { id: string }).id);
      }
      const rows = db.select({ id: incidents.id, severity: incidents.severity }).from(incidents).all();
      expect(rows.map((r) => r.severity)).toEqual(["high", "high", "high"]);
      expect(rows.map((r) => r.id).sort()).toEqual([...ids].sort());
      const said = warn.mock.calls.map((c) => c.map(String).join(" ")).filter((m) => m.includes("reported severity critical"));
      expect(said).toEqual([
        `agent ${a.agentId} reported severity critical; recorded as high`,
        `agent ${b.agentId} reported severity critical; recorded as high`,
      ]);
      // An agent's own lower levels stand, as before.
      for (const severity of ["low", "medium", "high"]) {
        const res = await a.report({ tokenId: ta, severity, event: agentEvent(ta) });
        const id = (res.json() as { id: string }).id;
        expect(db.select().from(incidents).all().find((r) => r.id === id)?.severity).toBe(severity);
      }
    } finally {
      await app.close();
    }
  });

  it("a console caller's critical is not taken: the token's rule decides", async () => {
    delete process.env["F0_ADMIN_TOKEN"];
    delete process.env["F0_INTERNAL_SECRET"];
    const { app, db } = buildServer({ dbPath: ":memory:" });
    await app.ready();
    try {
      const made = await app.inject({ method: "POST", url: "/api/v1/tokens", payload: { type: "web_bug", memo: "t", config: {} } });
      const tokenId = (made.json() as { id: string }).id;
      const res = await app.inject({
        method: "POST",
        url: "/api/v1/incidents",
        payload: { tokenId, severity: "critical", event: pixelEvent(tokenId) },
      });
      expect(res.statusCode).toBe(201);
      expect(db.select().from(incidents).all().map((r) => r.severity)).toEqual(["medium"]);
    } finally {
      await app.close();
    }
  });
});

describe("resolveEventTime", () => {
  const now = new Date("2026-12-10T12:00:00.000Z");
  it("falls back for junk", () => {
    expect(resolveEventTime("nope", now)).toBe(now.toISOString());
    expect(resolveEventTime(undefined, now)).toBe(now.toISOString());
    expect(resolveEventTime(12345, now)).toBe(now.toISOString());
  });
  it("accepts the 7-day and 5-minute edges", () => {
    const oldest = new Date(now.getTime() - MAX_EVENT_AGE_MS).toISOString();
    const newest = new Date(now.getTime() + MAX_EVENT_SKEW_MS).toISOString();
    expect(resolveEventTime(oldest, now)).toBe(oldest);
    expect(resolveEventTime(newest, now)).toBe(newest);
    const tooOld = new Date(now.getTime() - MAX_EVENT_AGE_MS - 1).toISOString();
    const tooNew = new Date(now.getTime() + MAX_EVENT_SKEW_MS + 1).toISOString();
    expect(resolveEventTime(tooOld, now)).toBe(now.toISOString());
    expect(resolveEventTime(tooNew, now)).toBe(now.toISOString());
  });
});
