/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Performance guards (spec §5.1, docs/PERFORMANCE.md): the SQL statements a
 * hot read route runs per request, an ingested event runs, and an idle worker
 * tick runs, on a small estate and on one ten times its size, both built by
 * the benchmark's own estate builder (scripts/bench/lib/estate.mjs). A count
 * that grows with the estate is a cost that grows with it. CI enforces these
 * counts and never a time: the wall-clock budgets are the harness's
 * (scripts/bench/run.mjs), run locally.
 *
 * A count is not a time: a statement that scans a whole table runs once
 * on both estates. So each hot read's statements are also checked against
 * the plan SQLite gives them (EXPLAIN QUERY PLAN): none reads a table that
 * grows with the incidents without an index, or walks a whole index of one
 * unless ALLOWED_WALKS gives that route's statement that walk and its reason.
 */
import { writeFileSync } from "node:fs";
import { Writable } from "node:stream";
import { and, asc, eq } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { buildEstate, estateChecksum, type EstateApi, type EstateResult } from "../../../scripts/bench/lib/estate.mjs";
import { incidentTechniques } from "./attack.js";
import { hashAgentKey } from "./auth.js";
import { armCloudDecoy, ensureCloudDecoy } from "./cloud/store.js";
import { enqueueAlert } from "./alerts/outbox.js";
import type { Db } from "./db/index.js";
import * as schema from "./db/schema.js";
import { tokens } from "./db/schema.js";
import { initSealing } from "./sealing.js";
import { buildServer } from "./server.js";
import { backfillIncidentGroups } from "./triage/groups.js";
import { backfillVault, splitCaptured, storeSecrets } from "./vault.js";
import { getTokenType } from "@f0/deception-tokens-core";
import { bearer, plansOf, statementsOfAsync } from "./test-helpers.js";

const API: EstateApi = {
  schema,
  initSealing,
  backfillVault,
  splitCaptured,
  storeSecrets,
  ensureCloudDecoy,
  armCloudDecoy,
  enqueueAlert,
  incidentTechniques,
  hashAgentKey,
  backfillIncidentGroups,
  getTokenType,
  eq,
};

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "p".repeat(24);
const GATEWAY = "g".repeat(32);
/**
 * The estates' "now", and the clock's for the whole file: the clock is frozen
 * at it (only `Date`; timers run), so routes that read the clock (GET /stats,
 * an agent's online state) and the worker see the estate as seeded, however
 * long the file takes.
 */
const START = Date.parse("2026-12-13T12:00:00.000Z");
/**
 * The guards' small estate: 1/500 of the budgets' (26 tokens: 10 honeypot
 * tokens and at least 16 of the other types; 2 agents, 2,000 incidents); the
 * large one is 1/50 (200 tokens, 20 agents, 20,000 incidents): about 7.7 times
 * the tokens, ten times the rest.
 */
const SMALL = 1 / 500;
const SEED = 7;

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_ENROLLMENT_TOKEN"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

const quiet = () => new Writable({ write: (_chunk, _enc, done) => done() });

interface Stack {
  app: FastifyInstance;
  db: Db;
  tick: () => Promise<boolean>;
  /** Forget the cached GET /stats figures (stats-cache.ts), so the next one computes them. */
  clearStats: () => void;
  estate: EstateResult;
}

const open: FastifyInstance[] = [];

/** An API on an in-memory database holding the estate at `scale` of the budgets', anchored at START. */
async function stackAt(scale: number | "small"): Promise<Stack> {
  const built = buildServer({
    dbPath: ":memory:",
    logStream: quiet(),
    now: () => Date.now(),
    // No delivery leaves the test.
    senders: { webhook: { send: async () => {} } },
  });
  open.push(built.app);
  await built.app.ready();
  const estate = buildEstate(built.db, API, { size: scale === "small" ? "small" : { scale }, seed: SEED, anchor: START });
  return { app: built.app, db: built.db, tick: () => built.worker.tick(), clearStats: () => built.statsCache.clear(), estate };
}

/** The hot read routes (spec §4): the console's pages and polls. */
const READS: Record<string, string> = {
  "GET /tokens (a page)": "/api/v1/tokens?limit=100",
  "GET /tokens (legacy, unpaged)": "/api/v1/tokens",
  "GET /incidents": "/api/v1/incidents",
  "GET /incident-groups": "/api/v1/incident-groups",
  "GET /agents?view=summary": "/api/v1/agents?view=summary",
  "GET /agents (full)": "/api/v1/agents",
  "GET /stats": "/api/v1/stats",
  "GET /coverage": "/api/v1/coverage",
  "GET /known-networks (sources)": "/api/v1/known-networks",
  "GET /suppressions (sources)": "/api/v1/suppressions",
  "GET /status": "/api/v1/status",
};

/**
 * More of the hot reads, for their plans: the incident list's filters the
 * console and MCP send, and its next page. (Not counted: the list's count
 * is the same whatever its filter.)
 */
const PLANNED: Record<string, string> = {
  "GET /incidents?severity=high": "/api/v1/incidents?severity=high",
  "GET /incidents?acknowledged=false": "/api/v1/incidents?acknowledged=false",
  "GET /incidents?suppressed=only": "/api/v1/incidents?suppressed=only",
  "GET /incidents?suppressed=exclude": "/api/v1/incidents?suppressed=exclude",
};

/** Tables that grow with the incidents: a hot read never scans one without an index. */
const GROWING = new Set(["incidents", "incident_groups", "incident_secrets", "alerts", "alert_deliveries", "alert_throttle", "audit_log", "cloud_event_keys"]);

/** The incident list's columns, as the route selects them (none decides which index it walks). */
const LIST = String.raw`select "incidents"\."id", .* from "incidents" inner join "tokens" on "incidents"\."token_id" = "tokens"\."id" left join "suppressions" on "suppressions"\."id" = "incidents"\."suppressed_by" `;
const NEWEST_FIRST = String.raw`order by "incidents"\."seen_at" desc, "incidents"\."id" desc limit \?$`;

/**
 * The walks through a whole index of a growing table that are allowed: one
 * route, one statement (matched whole, so a LIMIT must be the statement's
 * own, at its end, not a subquery's), one step of its plan, and the reason.
 * Another statement of the same route making the same walk is flagged.
 */
const ALLOWED_WALKS: { route: string; statement: string; sql: RegExp; step: string; why: string }[] = [
  {
    route: "GET /incidents",
    statement: "the newest page",
    sql: new RegExp(`^${LIST}${NEWEST_FIRST}`),
    step: "SCAN incidents USING INDEX incidents_seen_idx",
    why: "stopped by its LIMIT",
  },
  {
    route: "GET /incidents?suppressed=exclude",
    statement: "the newest page of the unsuppressed",
    sql: new RegExp(String.raw`^${LIST}where "incidents"\."suppressed_by" is null ${NEWEST_FIRST}`),
    step: "SCAN incidents USING INDEX incidents_seen_idx",
    why: "stopped by its LIMIT; most incidents are not suppressed",
  },
  {
    route: "GET /incidents?suppressed=only",
    statement: "the newest page of the suppressed",
    sql: new RegExp(String.raw`^${LIST}where "incidents"\."suppressed_by" is not null ${NEWEST_FIRST}`),
    step: "SCAN incidents USING INDEX incidents_suppressed_idx",
    why: "a partial index holding the suppressed incidents alone, stopped by its LIMIT",
  },
  {
    route: "GET /incident-groups",
    statement: "the most recent page of groups",
    sql: /^select "incident_groups"\."id", .* from "incident_groups" inner join "tokens" on "tokens"\."id" = "incident_groups"\."token_id" order by "incident_groups"\."last_received_at" desc, "incident_groups"\."id" desc limit \?$/,
    step: "SCAN incident_groups USING INDEX incident_groups_recent_idx",
    why: "stopped by its LIMIT",
  },
  {
    route: "GET /stats",
    statement: "incidents by severity",
    sql: /^select "severity", count\(\*\) from "incidents" group by "incidents"\."severity"$/,
    step: "SCAN incidents USING COVERING INDEX incidents_severity_idx",
    why: "an aggregate over every incident, from a covering index",
  },
  {
    route: "GET /stats",
    statement: "incidents by token",
    sql: /^SELECT t\.id AS id, t\.type AS type, c\.n AS hits FROM \(SELECT token_id, count\(\*\) AS n FROM incidents GROUP BY token_id\) AS c JOIN tokens AS t ON t\.id = c\.token_id$/,
    step: "SCAN incidents USING COVERING INDEX incidents_token_idx",
    why: "an aggregate over every incident, from a covering index",
  },
  {
    route: "GET /stats",
    statement: "the incidents' total",
    sql: /^select count\(\*\) from "incidents"$/,
    step: "SCAN incidents USING COVERING INDEX incidents_source_ip_idx",
    why: "an aggregate over every incident, from the smallest covering index",
  },
];

/**
 * The steps of `plans` (route `route`'s) that read a growing table whole:
 * with no index at all ("SCAN incidents"), or through a whole index ("SCAN
 * incidents USING [COVERING] INDEX x", no range) unless ALLOWED_WALKS lets
 * that route's statement make that walk. A range of an index is a SEARCH,
 * never listed. A plan names a table by its alias when it has one, so the
 * statements on these tables are written without one.
 */
function unindexedScans(route: string, plans: { sql: string; plan: string[] }[]): string[] {
  const found: string[] = [];
  for (const { sql, plan } of plans) {
    for (const step of plan) {
      const m = /^SCAN (\w+)(?: AS \w+)?(?: USING (?:COVERING )?INDEX \w+)?$/.exec(step);
      if (m?.[1] === undefined || !GROWING.has(m[1])) continue;
      const allowed = ALLOWED_WALKS.some((w) => w.route === route && w.step === step && w.sql.test(sql));
      if (!allowed) found.push(`${step} :: ${sql}`);
    }
  }
  return found;
}

interface Counts {
  reads: Record<string, number>;
  /** Each hot read's statements and their plans. */
  plans: Record<string, { sql: string; plan: string[] }[]>;
  /** One gateway event from a source new to its token (alerted), then one more from it (throttled). */
  ingestFirst: number;
  ingestThrottled: number;
  /** The first worker tick after a start (hourly and ten-minute jobs due), then an idle one. */
  tickFirst: number;
  tickIdle: number;
  tickIdleSql: string[];
}

async function measure(s: Stack): Promise<Counts> {
  const admin = bearer(ADMIN);
  const reads: Record<string, number> = {};
  const plans: Counts["plans"] = {};
  // The incident list's second page, from its first.
  const first = await s.app.inject({ method: "GET", url: "/api/v1/incidents?paged=true&limit=50", headers: admin });
  const cursor = (first.json() as { nextCursor?: string }).nextCursor;
  if (cursor === undefined) throw new Error("the estate's incident list has one page");
  const planned = { ...PLANNED, "GET /incidents (the page after a cursor)": `/api/v1/incidents?limit=50&cursor=${encodeURIComponent(cursor)}` };
  for (const [name, url] of [...Object.entries(READS), ...Object.entries(planned)]) {
    // The second request: what a poll costs once the first has run. GET
    // /stats is counted as computed, not as served from the 5 s cache.
    const warm = await s.app.inject({ method: "GET", url, headers: admin });
    expect(warm.statusCode, `${name}: ${warm.body.slice(0, 200)}`).toBe(200);
    s.clearStats();
    const ran = await statementsOfAsync(s.db, async () => {
      const res = await s.app.inject({ method: "GET", url, headers: admin });
      expect(res.statusCode, name).toBe(200);
    });
    if (name in READS) reads[name] = ran.count;
    plans[name] = plansOf(s.db, ran);
  }

  // The first tick runs the hourly and ten-minute jobs; what it raised (a
  // token due for review) is delivered on the ticks after it. Then a tick
  // with nothing to do.
  const firstTick = await statementsOfAsync(s.db, () => s.tick());
  for (let i = 0; i < 20 && (await s.tick()); i++);
  const idle = await statementsOfAsync(s.db, async () => expect(await s.tick()).toBe(false));

  // An active web bug, the first by id; a gateway event for it as the gateway forwards one.
  const bug = s.db
    .select({ id: tokens.id })
    .from(tokens)
    .where(and(eq(tokens.type, "web_bug"), eq(tokens.status, "active")))
    .orderBy(asc(tokens.id))
    .limit(1)
    .get();
  if (bug === undefined) throw new Error("the estate has no active web bug");
  const event = (n: number) => ({
    tokenId: bug.id,
    eventId: `${"e".repeat(30)}${n}${n}`,
    event: {
      kind: "http",
      tokenHint: "",
      timestamp: new Date(START).toISOString(),
      sourceIp: "203.0.113.77",
      http: { method: "GET", host: "tokens.example.com", path: `/${bug.id}/pixel.gif`, userAgent: "guard", headers: { host: "tokens.example.com" } },
    },
  });
  const ingest = async (n: number) =>
    (
      await statementsOfAsync(s.db, async () => {
        const res = await s.app.inject({ method: "POST", url: "/api/v1/incidents", headers: bearer(GATEWAY), payload: event(n) });
        expect(res.statusCode, res.body).toBe(201);
      })
    ).count;
  const ingestFirst = await ingest(1);
  const ingestThrottled = await ingest(2);
  return { reads, plans, ingestFirst, ingestThrottled, tickFirst: firstTick.count, tickIdle: idle.count, tickIdleSql: idle.sql };
}

let small: Counts;
let large: Counts;

beforeAll(async () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(START);
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = GATEWAY;
  delete process.env.F0_OPEN_MODE;
  small = await measure(await stackAt(SMALL));
  large = await measure(await stackAt(SMALL * 10));
  // The counts, for the record (docs/PERFORMANCE.md): BENCH_PERF_GUARDS_OUT=<file>.
  const out = process.env.BENCH_PERF_GUARDS_OUT;
  if (out) writeFileSync(out, `${JSON.stringify({ small, large }, null, 2)}\n`);
}, 30_000); // Fixture setup on busy runners. SQL count and plan assertions are unchanged.

afterAll(async () => {
  vi.useRealTimers();
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

// Measured on 2026-12-13 (docs/PERFORMANCE.md, "Statement counts"): every
// hot read runs the same statements on both estates; so do an ingested event
// and an idle tick. What the counts cannot see is a statement whose own cost
// grows with the table: /stats' counts by severity, token and source walk
// every incident's entry of a covering index (no table scan is left, the
// plans below say so, but the walk is linear); the harness's wall-clock run
// on the full estate measures those.
describe("statements per request do not grow with the estate", () => {
  for (const name of Object.keys(READS)) {
    it(name, () => {
      expect(large.reads[name]).toBe(small.reads[name]);
    });
  }
});

// What a count cannot see (Phase 5, Task 5): each hot read's statements, on
// both estates, read the tables that grow with the incidents through an
// index. GET /stats still counts over every incident (by severity, by
// token, by source address), but from covering indexes, not the table.
describe("hot reads use an index on every table that grows with the incidents", () => {
  it("the check flags a table read whole, and a walk through a whole index that no entry allows that statement", () => {
    const seenWalk = "SCAN incidents USING INDEX incidents_seen_idx";
    const page =
      'select "incidents"."id", "incidents"."seen_at" from "incidents" inner join "tokens" on "incidents"."token_id" = "tokens"."id" left join "suppressions" on "suppressions"."id" = "incidents"."suppressed_by" order by "incidents"."seen_at" desc, "incidents"."id" desc limit ?';
    expect(unindexedScans("GET /incidents", [{ sql: page, plan: ["SCAN incidents"] }])).toHaveLength(1);
    expect(unindexedScans("GET /incidents", [{ sql: page, plan: [seenWalk] }])).toEqual([]);
    // Another route, or the same walk with no LIMIT to stop it, is flagged.
    expect(unindexedScans("GET /incidents?type=dns", [{ sql: page, plan: [seenWalk] }])).toHaveLength(1);
    expect(unindexedScans("GET /incidents", [{ sql: page.replace(/ limit \?$/, ""), plan: [seenWalk] }])).toHaveLength(1);
    // A LIMIT inside a subquery does not stop the outer walk.
    expect(unindexedScans("GET /incidents", [{ sql: `select * from (${page}) order by "incidents"."seen_at" desc`, plan: [seenWalk] }])).toHaveLength(1);
    expect(unindexedScans("GET /incidents", [{ sql: page, plan: ["SCAN incidents USING COVERING INDEX incidents_token_idx"] }])).toHaveLength(1);
    // The walk an entry allows, made by another statement of the same route, is flagged.
    const severity = "SCAN incidents USING COVERING INDEX incidents_severity_idx";
    expect(unindexedScans("GET /stats", [{ sql: 'select "severity", count(*) from "incidents" group by "incidents"."severity"', plan: [severity] }])).toEqual([]);
    expect(unindexedScans("GET /stats", [{ sql: 'select "severity", "token_id" from "incidents" where "acknowledged" = ?', plan: [severity] }])).toHaveLength(1);
    // A range is a SEARCH, and a table that does not grow is not looked at.
    expect(unindexedScans("GET /incidents", [{ sql: page, plan: ["SEARCH incidents USING INDEX incidents_seen_idx (seen_at<?)", "SCAN tokens"] }])).toEqual([]);
  });

  for (const name of [...Object.keys(READS), ...Object.keys(PLANNED), "GET /incidents (the page after a cursor)"]) {
    it(name, () => {
      expect(small.plans[name], name).toBeDefined();
      expect(unindexedScans(name, small.plans[name] ?? [])).toEqual([]);
      expect(unindexedScans(name, large.plans[name] ?? [])).toEqual([]);
    });
  }

  it("the incident list pages on (seen_at, id) by an index, and GET /stats reads no incident row for its counts", () => {
    const listPlan = (name: string) =>
      (large.plans[name] ?? []).find((p) => /from "incidents"/i.test(p.sql) && /order by/i.test(p.sql))?.plan.join(" | ");
    expect(listPlan("GET /incidents (the page after a cursor)")).toMatch(/^SEARCH incidents USING INDEX incidents_seen_idx \(seen_at<\?\)/);
    expect(listPlan("GET /incidents?severity=high")).toMatch(/^SEARCH incidents USING INDEX incidents_severity_idx \(severity=\?\)/);
    expect(listPlan("GET /incidents?acknowledged=false")).toMatch(/^SEARCH incidents USING INDEX incidents_ack_seen_idx \(acknowledged=\?\)/);
    // Not incidents_seen_idx: that would walk every incident when few are suppressed.
    expect(listPlan("GET /incidents?suppressed=only")).toMatch(/^SCAN incidents USING INDEX incidents_suppressed_idx/);
    const stats = large.plans["GET /stats"] ?? [];
    // Every statement of /stats on incidents: a covering index, or a range of one.
    const onIncidents = stats.filter((p) => p.plan.some((step) => /\bincidents\b/.test(step)));
    expect(onIncidents.length).toBeGreaterThan(5);
    for (const p of onIncidents) {
      const steps = p.plan.filter((step) => /^(SCAN|SEARCH) incidents\b/.test(step));
      // The map points read the located incidents' geo (a partial index: none without F0_GEOIP_DB).
      const allowed = /incidents_country_idx/;
      expect(steps.every((step) => /USING COVERING INDEX/.test(step) || allowed.test(step)), `${steps.join(" | ")} :: ${p.sql}`).toBe(true);
    }
  });

  it("a GET /stats within 5 s of the last reads nothing", async () => {
    const s = await stackAt(SMALL);
    const admin = bearer(ADMIN);
    expect((await s.app.inject({ method: "GET", url: "/api/v1/stats", headers: admin })).statusCode).toBe(200);
    const { sql } = await statementsOfAsync(s.db, async () => {
      expect((await s.app.inject({ method: "GET", url: "/api/v1/stats", headers: admin })).statusCode).toBe(200);
    });
    expect(sql.filter((q) => /incidents|tokens|agents/i.test(q))).toEqual([]);
  });
});

describe("ingest", () => {
  it("one gateway event costs the same statements on a ten times larger estate, and no more than today", () => {
    expect(large.ingestFirst).toBe(small.ingestFirst);
    expect(large.ingestThrottled).toBe(small.ingestThrottled);
    // Today: 17 for an event that alerts (3 enabled channels), 15 for one the
    // throttle holds back (18 and 16 before Task 4: the throttle windows were
    // read for closing on every event).
    expect(small.ingestFirst).toBeLessThanOrEqual(17);
    expect(small.ingestThrottled).toBeLessThanOrEqual(15);
  });

  // POST /api/v1/incidents/batch (Task 2): one transaction for the batch,
  // a savepoint per event (incidents-batch.test.ts compares what each event
  // gets with the single route's, and the statements an event costs).
  it("a batch of ten gateway events commits once", async () => {
    const s = await stackAt(SMALL);
    const bug = s.db
      .select({ id: tokens.id })
      .from(tokens)
      .where(and(eq(tokens.type, "web_bug"), eq(tokens.status, "active")))
      .orderBy(asc(tokens.id))
      .limit(1)
      .get();
    if (bug === undefined) throw new Error("the estate has no active web bug");
    const events = Array.from({ length: 10 }, (_, i) => ({
      tokenId: bug.id,
      eventId: `${"b".repeat(30)}${i}${i}`,
      event: {
        kind: "http",
        tokenHint: "",
        timestamp: new Date(START).toISOString(),
        sourceIp: `203.0.113.${100 + i}`,
        http: { method: "GET", host: "tokens.example.com", path: `/${bug.id}/pixel.gif`, headers: { host: "tokens.example.com" } },
      },
    }));
    const { sql } = await statementsOfAsync(s.db, async () => {
      const res = await s.app.inject({ method: "POST", url: "/api/v1/incidents/batch", headers: bearer(GATEWAY), payload: { events } });
      expect(res.statusCode, res.body).toBe(200);
    });
    expect(sql.filter((q) => q.startsWith("BEGIN"))).toHaveLength(1);
  });
});

describe("the worker", () => {
  it("an idle tick costs the same statements on a ten times larger estate, and no more than today", () => {
    // 8 on both (24 before Task 4, which put the background jobs on their
    // own cadence): the expired deliveries, the enabled channels, and each
    // enabled channel's next delivery (two statements a channel).
    expect(large.tickIdle).toBe(small.tickIdle);
    expect(small.tickIdle).toBeLessThanOrEqual(8);
  });

  // Since Task 4 a tick runs only the background jobs that are due
  // (scheduler.ts); the throttle sweep waits for the earliest window's close
  // and the group repair opens no transaction with nothing to place.
  it("an idle tick opens no transaction", () => {
    expect(small.tickIdleSql.filter((q) => q.startsWith("BEGIN"))).toEqual([]);
  });
});

describe("the bench estate", () => {
  it("is the same estate for the same seed", async () => {
    const a = await stackAt(SMALL);
    const b = await stackAt(SMALL);
    const ca = estateChecksum((a.db as unknown as { $client: unknown }).$client);
    expect(estateChecksum((b.db as unknown as { $client: unknown }).$client)).toEqual(ca);
    expect(ca.counts.incidents).toBe(a.estate.incidents);
  });

  // The seeder writes rows of its own making through the API's schema; the
  // API's routes must read every one of them as the API's own (vitest checks
  // each answer against its documented schema, openapi/answer-check.ts).
  it("the small estate (seed.mjs --size small) is read by the hot routes, every seeded row counted", async () => {
    const s = await stackAt("small");
    const e = s.estate;
    expect(e).toMatchObject({ tokens: 1_000, agents: 100, sensors: 500, incidents: 100_000, networks: 100, channels: 10, enabledChannels: 3 });
    const get = async (url: string) => {
      const res = await s.app.inject({ method: "GET", url, headers: bearer(ADMIN) });
      expect(res.statusCode, `${url}: ${res.body.slice(0, 300)}`).toBe(200);
      return res;
    };
    const legacy = await get("/api/v1/tokens");
    expect(legacy.headers["x-total-count"]).toBe(String(e.tokens));
    expect((legacy.json() as unknown[]).length).toBe(e.tokens);
    const page = (await get("/api/v1/tokens?limit=500")).json() as { tokens: unknown[]; total: number; nextCursor: string | null };
    expect(page.total).toBe(e.tokens);
    expect(page.tokens).toHaveLength(500);
    expect((await get("/api/v1/incidents?limit=500")).json()).toHaveLength(500);
    const stats = (await get("/api/v1/stats")).json() as { incidents: { total: number }; tokens: { total: number }; agents: { total: number; online: number } };
    expect(stats.incidents.total).toBe(e.incidents);
    expect(stats.tokens.total).toBe(e.tokens);
    expect(stats.agents.total).toBe(e.agents);
    let groups = 0;
    let groupedIncidents = 0;
    for (let cursor: string | null = null, n = 0; n < 1_000; n++) {
      const pageOf = (await get(`/api/v1/incident-groups?limit=200${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`)).json() as {
        groups: { count: number }[];
        nextCursor: string | null;
      };
      groups += pageOf.groups.length;
      groupedIncidents += pageOf.groups.reduce((sum, g) => sum + g.count, 0);
      cursor = pageOf.nextCursor;
      if (cursor === null) break;
    }
    expect(groups).toBe(e.groups);
    expect(groupedIncidents).toBe(e.incidents);
    const summary = (await get("/api/v1/agents?view=summary")).json() as { status: string; sensorCounts: { total: number } }[];
    expect(summary).toHaveLength(e.agents);
    expect(summary.every((a) => a.status === "online" && a.sensorCounts.total === 5)).toBe(true);
    expect((await get("/api/v1/agents")).json()).toHaveLength(e.agents);
    const coverage = (await get("/api/v1/coverage")).json() as { hosts: { total: number }; networks: unknown[] };
    expect(coverage.hosts.total).toBe(e.agents);
    expect(coverage.networks).toHaveLength(e.networks);
    expect((await get("/api/v1/known-networks")).json()).toHaveLength(e.networks);
    expect((await get("/api/v1/suppressions")).json()).toHaveLength(e.suppressions);
    expect((await get("/api/v1/alert-channels")).json()).toHaveLength(e.channels);
    await get("/api/v1/status");
  });
});
