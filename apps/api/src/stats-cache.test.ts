/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * GET /api/v1/stats is computed at most once per STATS_CACHE_MS for all its
 * viewers (Phase 5, Task 5): served from memory within 5 s, computed again
 * after; a `critical` ingest clears it (cloud-ingest.test.ts, the two
 * ingest routes), and so does an acknowledge of any kind once committed,
 * so the dashboard is right at once after a console action. A suppression
 * shows within the 5 s.
 */
import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { dashboardStatsSchema } from "@f0/deception-shared";
import { buildServer } from "./server.js";
import { STATS_CACHE_MS, StatsCache } from "./stats-cache.js";
import { quietLog, statementsOfAsync } from "./test-helpers.js";

describe("StatsCache", () => {
  it("answers from memory for STATS_CACHE_MS, then computes again", () => {
    let t = 1_000_000;
    let computed = 0;
    const cache = new StatsCache<number>(() => t);
    const compute = () => ++computed;
    expect(STATS_CACHE_MS).toBe(5_000);
    expect(cache.get("", compute)).toBe(1);
    t += STATS_CACHE_MS - 1;
    expect(cache.get("", compute)).toBe(1);
    t += 1;
    expect(cache.get("", compute)).toBe(2);
    expect(computed).toBe(2);
  });

  it("clear() makes the next read compute, and a clock gone back does not keep a value", () => {
    let t = 1_000_000;
    let computed = 0;
    const cache = new StatsCache<number>(() => t);
    const compute = () => ++computed;
    cache.get("", compute);
    cache.clear();
    expect(cache.get("", compute)).toBe(2);
    t -= 1;
    expect(cache.get("", compute)).toBe(3);
  });

  it("keeps one value per key, and a bounded number of keys", () => {
    const t = 1_000_000;
    const cache = new StatsCache<string>(() => t, STATS_CACHE_MS, 2);
    expect(cache.get("a", () => "a1")).toBe("a1");
    expect(cache.get("b", () => "b1")).toBe("b1");
    expect(cache.get("a", () => "a2")).toBe("a1");
    // A third key past the bound: the map starts over rather than grow.
    expect(cache.get("c", () => "c1")).toBe("c1");
    expect(cache.size).toBeLessThanOrEqual(2);
  });
});

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];
const servers: FastifyInstance[] = [];

beforeEach(() => {
  delete process.env.F0_ADMIN_TOKEN;
  delete process.env.F0_INTERNAL_SECRET;
  process.env.F0_OPEN_MODE = "1";
});

afterEach(async () => {
  while (servers.length > 0) await servers.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

describe("GET /api/v1/stats, cached", () => {
  async function setup() {
    const clock = { t: Date.now() };
    const built = buildServer({ dbPath: ":memory:", now: () => clock.t, logStream: quietLog() });
    servers.push(built.app);
    await built.app.ready();
    const { app } = built;
    const res = await app.inject({ method: "POST", url: "/api/v1/tokens", payload: { type: "web_bug", memo: "stats" } });
    expect(res.statusCode, res.body).toBe(201);
    const tokenId = (res.json() as { id: string }).id;
    const hit = async (): Promise<string> => {
      const r = await app.inject({
        method: "POST",
        url: "/api/v1/incidents",
        payload: {
          tokenId,
          event: {
            kind: "http",
            tokenHint: tokenId,
            timestamp: new Date(clock.t).toISOString(),
            sourceIp: "203.0.113.7",
            http: { method: "GET", host: `${tokenId}.tokens.example.com`, path: `/${tokenId}/pixel.gif`, userAgent: "stats" },
          },
        },
      });
      expect(r.statusCode, r.body).toBe(201);
      return (r.json() as { id: string }).id;
    };
    const stats = async () => {
      const r = await app.inject({ method: "GET", url: "/api/v1/stats" });
      expect(r.statusCode, r.body).toBe(200);
      return dashboardStatsSchema.parse(r.json());
    };
    return { built, app, clock, hit, stats };
  }

  it("a second viewer within 5 s gets the figures computed for the first, reading no incident", async () => {
    const s = await setup();
    await s.hit();
    expect((await s.stats()).incidents.total).toBe(1);
    await s.hit();
    const { sql } = await statementsOfAsync(s.built.db, async () => {
      expect((await s.stats()).incidents.total).toBe(1);
    });
    expect(sql.filter((q) => /incidents/i.test(q))).toEqual([]);
    s.clock.t += STATS_CACHE_MS - 1;
    expect((await s.stats()).incidents.total).toBe(1);
    s.clock.t += 1;
    expect((await s.stats()).incidents.total).toBe(2);
  });

  it("an acknowledge, a bulk acknowledge and a group acknowledge clear it, once committed", async () => {
    const s = await setup();
    const ids = [await s.hit(), await s.hit(), await s.hit()];
    expect((await s.stats()).incidents.unacked).toBe(3);
    expect((await s.app.inject({ method: "PATCH", url: `/api/v1/incidents/${ids[0]}/ack` })).statusCode).toBe(200);
    expect((await s.stats()).incidents.unacked).toBe(2);
    const bulk = await s.app.inject({ method: "POST", url: "/api/v1/incidents/bulk-ack", payload: { ids: [ids[1]] } });
    expect(bulk.statusCode, bulk.body).toBe(200);
    expect((await s.stats()).incidents.unacked).toBe(1);
    const groups = await s.app.inject({ method: "GET", url: "/api/v1/incident-groups" });
    const groupId = (groups.json() as { groups: { id: string }[] }).groups[0]!.id;
    const group = await s.app.inject({ method: "POST", url: `/api/v1/incident-groups/${groupId}/ack`, payload: {} });
    expect(group.statusCode, group.body).toBe(200);
    expect((await s.stats()).incidents.unacked).toBe(0);
    // And a group bulk acknowledge: a later hit, then the group's again.
    await s.hit();
    expect((await s.stats()).incidents.unacked).toBe(0); // cached: a non-critical ingest does not clear it
    s.clock.t += STATS_CACHE_MS;
    expect((await s.stats()).incidents.unacked).toBe(1);
    const gbulk = await s.app.inject({ method: "POST", url: "/api/v1/incident-groups/bulk-ack", payload: { ids: [groupId] } });
    expect(gbulk.statusCode, gbulk.body).toBe(200);
    expect((await s.stats()).incidents.unacked).toBe(0);
  });

  it("an acknowledge that finds nothing does not clear it", async () => {
    const s = await setup();
    await s.stats();
    await s.hit();
    expect((await s.app.inject({ method: "PATCH", url: "/api/v1/incidents/nosuchincident/ack" })).statusCode).toBe(404);
    expect((await s.stats()).incidents.total).toBe(0);
  });

  it("a non-critical ingest does not clear it", async () => {
    const s = await setup();
    await s.stats();
    await s.hit();
    expect((await s.stats()).incidents.total).toBe(0);
  });
});
