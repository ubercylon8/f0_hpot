/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect, afterEach } from "vitest";
import { buildServer } from "./server.js";
import {
  resolveEventTime,
  MAX_EVENT_AGE_MS,
  MAX_EVENT_SKEW_MS,
} from "./ingest/event-time.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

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
    const mk = async () => {
      const res = await app.inject({
        method: "POST",
        url: "/api/v1/tokens",
        payload: { type: "web_bug", memo: "t", config: {} },
      });
      expect(res.statusCode).toBe(201);
      return (res.json() as { id: string }).id;
    };
    const post = (body: unknown) =>
      app.inject({ method: "POST", url: "/api/v1/incidents", payload: body as object });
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
