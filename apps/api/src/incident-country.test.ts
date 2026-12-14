/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * incidents.country (Phase 5, Task 5): the source's country from the geo
 * lookup, stored at ingest beside `geo` so GET /stats counts countries from
 * an index instead of parsing every event's geo; incidents stored before
 * the column are filled by a backfill on its own timer, a batch a pass.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type Database from "better-sqlite3";
import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { dashboardStatsSchema } from "@f0/deception-shared";
import { createDb, migrate, type Db } from "./db/index.js";
import type { GeoLookup } from "./geoip.js";
import {
  COUNTRY_BACKFILL_BATCH,
  COUNTRY_BACKFILL_EVERY_MS,
  COUNTRY_BACKFILL_KEY,
  COUNTRY_BACKFILL_MAX_BACKOFF_MS,
  CountryBackfillRunner,
  backfillCountries,
} from "./incident-country.js";
import { buildServer, startServer } from "./server.js";
import { quietLog } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];
const servers: FastifyInstance[] = [];
const dirs: string[] = [];

beforeEach(() => {
  delete process.env.F0_ADMIN_TOKEN;
  delete process.env.F0_INTERNAL_SECRET;
  process.env.F0_OPEN_MODE = "1";
});

afterEach(async () => {
  while (servers.length > 0) await servers.pop()?.close();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const clientOf = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

/** A lookup that places 203.0.113.0/24 in NL with coordinates, 198.51.100.0/24 with coordinates and no country. */
const GEO: GeoLookup = {
  enabled: true,
  lookup: (ip) =>
    ip.startsWith("203.0.113.")
      ? { country: "NL", countryName: "Netherlands", lat: 52.37, lon: 4.89 }
      : ip.startsWith("198.51.100.")
        ? { lat: 1.5, lon: 2.5 }
        : null,
};

describe("incidents.country at ingest", () => {
  it("is the geo lookup's country, null without one; /stats counts countries from it", async () => {
    const built = buildServer({ dbPath: ":memory:", geo: GEO, logStream: quietLog() });
    servers.push(built.app);
    await built.app.ready();
    const { app, db } = built;
    const created = await app.inject({ method: "POST", url: "/api/v1/tokens", payload: { type: "web_bug", memo: "geo" } });
    const tokenId = (created.json() as { id: string }).id;
    const hit = async (sourceIp: string) => {
      const res = await app.inject({
        method: "POST",
        url: "/api/v1/incidents",
        payload: {
          tokenId,
          event: {
            kind: "http",
            tokenHint: tokenId,
            timestamp: new Date().toISOString(),
            sourceIp,
            http: { method: "GET", host: `${tokenId}.tokens.example.com`, path: `/${tokenId}/pixel.gif`, userAgent: "geo" },
          },
        },
      });
      expect(res.statusCode, res.body).toBe(201);
      return (res.json() as { id: string }).id;
    };
    const nl = await hit("203.0.113.9");
    await hit("203.0.113.10");
    const noCountry = await hit("198.51.100.4");
    const none = await hit("192.0.2.1");
    const countryOf = (id: string) =>
      (clientOf(db).prepare("SELECT country FROM incidents WHERE id = ?").get(id) as { country: string | null }).country;
    expect(countryOf(nl)).toBe("NL");
    expect(countryOf(noCountry)).toBeNull();
    expect(countryOf(none)).toBeNull();
    const stats = dashboardStatsSchema.parse((await app.inject({ method: "GET", url: "/api/v1/stats" })).json());
    expect(stats.byCountry).toEqual([{ country: "NL", count: 2 }]);
    // Map points keep every located incident, a country or not, as before.
    expect(stats.geoPoints).toEqual(
      expect.arrayContaining([
        { lat: 52.37, lon: 4.89, country: "NL", count: 2 },
        { lat: 1.5, lon: 2.5, country: null, count: 1 },
      ]),
    );
    expect(stats.geoPoints).toHaveLength(2);
  });
});

/**
 * A database file as a build before the column left it: the schema of
 * today without `country` (and its index), holding incidents with `geo`.
 */
function olderDatabase(rows: { id: string; geo: string | null }[]): string {
  const dir = mkdtempSync(join(tmpdir(), "f0-country-"));
  dirs.push(dir);
  const path = join(dir, "f0.db");
  const db = createDb(path);
  migrate(db);
  const c = clientOf(db);
  c.exec("DROP INDEX incidents_country_idx; ALTER TABLE incidents DROP COLUMN country; DELETE FROM pipeline_state;");
  const at = new Date().toISOString();
  c.prepare("INSERT INTO tokens (id, type, created_at) VALUES ('tkcountry222', 'web_bug', ?)").run(at);
  const insert = c.prepare("INSERT INTO incidents (id, token_id, event, seen_at, received_at, geo) VALUES (?, 'tkcountry222', '{}', ?, ?, ?)");
  for (const r of rows) insert.run(r.id, at, at, r.geo);
  c.close();
  return path;
}

const countries = (db: Db) =>
  Object.fromEntries(
    (clientOf(db).prepare("SELECT id, country FROM incidents ORDER BY id").all() as { id: string; country: string | null }[]).map((r) => [r.id, r.country]),
  );

describe("the country backfill", () => {
  const rows = [
    { id: "inc_a1", geo: JSON.stringify({ country: "NL", lat: 1, lon: 2 }) },
    { id: "inc_a2", geo: JSON.stringify({ country: "DE" }) },
    { id: "inc_a3", geo: null },
    { id: "inc_a4", geo: JSON.stringify({ lat: 3, lon: 4 }) },
    { id: "inc_a5", geo: JSON.stringify({ country: "FR" }) },
    { id: "inc_a6", geo: JSON.stringify({ country: 7 }) },
  ];

  it("fills the incidents stored before the column, a bounded batch a pass, and is then done for good", () => {
    const db = createDb(olderDatabase(rows));
    migrate(db);
    expect(Object.values(countries(db)).every((c) => c === null)).toBe(true);
    // Two located rows a pass (`updated`: those given a country): the 5
    // with geo take three passes, the last one short.
    expect(backfillCountries(db, 2)).toEqual({ updated: 2, done: false });
    expect(countries(db)).toMatchObject({ inc_a1: "NL", inc_a2: "DE", inc_a5: null });
    expect(backfillCountries(db, 2)).toEqual({ updated: 1, done: false });
    expect(backfillCountries(db, 2)).toEqual({ updated: 0, done: true });
    expect(countries(db)).toEqual({ inc_a1: "NL", inc_a2: "DE", inc_a3: null, inc_a4: null, inc_a5: "FR", inc_a6: null });
    // Done: no read of incidents, and a later start does not start it again.
    expect(backfillCountries(db, 2)).toEqual({ updated: 0, done: true });
    migrate(db);
    expect(backfillCountries(db, 2)).toEqual({ updated: 0, done: true });
    clientOf(db).close();
  });

  it("is done at once on a database with no located incident (a new one, or one never given F0_GEOIP_DB)", () => {
    const empty = createDb(":memory:");
    migrate(empty);
    const state = clientOf(empty).prepare("SELECT value FROM pipeline_state WHERE key = ?").get(COUNTRY_BACKFILL_KEY) as { value: string };
    expect(JSON.parse(state.value)).toMatchObject({ done: true });
    const unlocated = createDb(olderDatabase([{ id: "inc_b1", geo: null }]));
    migrate(unlocated);
    expect(backfillCountries(unlocated)).toEqual({ updated: 0, done: true });
    clientOf(unlocated).close();
  });

  /** `n` located incidents, each with a country to fill. */
  const located = (n: number) =>
    Array.from({ length: n }, (_, i) => ({ id: `inc_m${String(i).padStart(5, "0")}`, geo: JSON.stringify({ country: "NL" }) }));
  const filledIn = (db: Db) => Object.values(countries(db)).filter((c) => c !== null).length;

  it("runs on its own timer once the server has started, not on the worker's ticks, without holding up the start", async () => {
    const built = buildServer({ dbPath: olderDatabase(rows), logStream: quietLog() });
    servers.push(built.app);
    await built.app.ready();
    // The start added the column and left the rows to the backfill.
    expect(Object.values(countries(built.db)).every((c) => c === null)).toBe(true);
    // A worker tick no longer runs it.
    await built.worker.tick();
    expect(Object.values(countries(built.db)).every((c) => c === null)).toBe(true);
    await startServer(built, { port: 0, host: "127.0.0.1" });
    await vi.waitFor(() => expect(countries(built.db)).toMatchObject({ inc_a1: "NL", inc_a2: "DE", inc_a5: "FR" }));
    // The start's warm-up computed the figures before the pass: kept up to
    // 5 s (stats-cache.ts), so dropped here rather than waited out.
    built.statsCache.clear();
    const stats = dashboardStatsSchema.parse((await built.app.inject({ method: "GET", url: "/api/v1/stats" })).json());
    expect(stats.byCountry).toEqual([
      { country: "DE", count: 1 },
      { country: "FR", count: 1 },
      { country: "NL", count: 1 },
    ]);
  });

  it("paces itself while the worker is idle: a pass every COUNTRY_BACKFILL_EVERY_MS, not every idle tick (2 s)", async () => {
    const many = located(COUNTRY_BACKFILL_BATCH * 2 + 1);
    const built = buildServer({ dbPath: olderDatabase(many), logStream: quietLog() });
    servers.push(built.app);
    const started = Date.now();
    await startServer(built, { port: 0, host: "127.0.0.1" });
    // Three passes, 250 ms apart: done well before the worker's second idle tick.
    await vi.waitFor(() => expect(filledIn(built.db)).toBe(many.length), { timeout: 1_500, interval: 20 });
    expect(Date.now() - started).toBeLessThan(2_000);
    await vi.waitFor(() => expect(built.countryBackfill.active).toBe(false));
  });

  it("finishes N rows in ceil(N / 500) passes, one every COUNTRY_BACKFILL_EVERY_MS, and then never runs again (fake clock)", () => {
    const n = COUNTRY_BACKFILL_BATCH * 2 + 1;
    const db = createDb(olderDatabase(located(n)));
    migrate(db);
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      let passes = 0;
      const runner = new CountryBackfillRunner(
        () => {
          passes++;
          return backfillCountries(db);
        },
        { error: () => {} },
      );
      runner.start();
      // The first pass at once, as the start's first worker tick ran it.
      expect(passes).toBe(1);
      expect(filledIn(db)).toBe(COUNTRY_BACKFILL_BATCH);
      vi.advanceTimersByTime(COUNTRY_BACKFILL_EVERY_MS - 1);
      expect(passes).toBe(1);
      vi.advanceTimersByTime(1);
      expect(passes).toBe(2);
      expect(filledIn(db)).toBe(COUNTRY_BACKFILL_BATCH * 2);
      vi.advanceTimersByTime(COUNTRY_BACKFILL_EVERY_MS);
      expect(passes).toBe(Math.ceil(n / COUNTRY_BACKFILL_BATCH));
      expect(filledIn(db)).toBe(n);
      // Done: no timer left, and never again in this process.
      expect(runner.active).toBe(false);
      expect(vi.getTimerCount()).toBe(0);
      vi.advanceTimersByTime(60_000);
      runner.start();
      vi.advanceTimersByTime(60_000);
      expect(passes).toBe(3);
    } finally {
      vi.useRealTimers();
      clientOf(db).close();
    }
  });

  it("logs a failed pass as the scheduler did and tries again after twice the cadence; one pass at a time; stop clears its timer", () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const errors: string[] = [];
      let passes = 0;
      let inPass = false;
      const runner = new CountryBackfillRunner(
        () => {
          // A start while a pass runs (none can: one thread) starts no other.
          expect(inPass).toBe(false);
          inPass = true;
          passes++;
          runner.start();
          inPass = false;
          if (passes === 1) throw new Error("disk I/O error");
          return { done: false };
        },
        { error: (_obj, message) => errors.push(message) },
      );
      runner.start();
      runner.start();
      expect(passes).toBe(1);
      expect(errors).toEqual(["incident country backfill failed"]);
      expect(vi.getTimerCount()).toBe(1);
      vi.advanceTimersByTime(2 * COUNTRY_BACKFILL_EVERY_MS - 1);
      expect(passes).toBe(1);
      vi.advanceTimersByTime(1);
      expect(passes).toBe(2);
      expect(vi.getTimerCount()).toBe(1);
      runner.stop();
      expect(runner.active).toBe(false);
      expect(vi.getTimerCount()).toBe(0);
      vi.advanceTimersByTime(10 * COUNTRY_BACKFILL_EVERY_MS);
      expect(passes).toBe(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("backs off on failures in a row (doubling from 250 ms, capped at 30 s, reset by a pass that returns) and logs a failure at most once a minute, with the count it held back (fake clock)", () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
    try {
      const logged: { obj: Record<string, unknown>; message: string }[] = [];
      const passAt: number[] = [];
      let failing = true;
      const t0 = Date.now();
      const runner = new CountryBackfillRunner(
        () => {
          passAt.push(Date.now() - t0);
          if (failing) throw new Error("disk I/O error");
          return { done: false };
        },
        { error: (obj, message) => logged.push({ obj: obj as Record<string, unknown>, message }) },
      );
      runner.start();
      // Passes at 0, then 500 ms, 1 s, 2 s, 4 s, 8 s, 16 s after each, then 30 s apart.
      vi.advanceTimersByTime(500 + 1_000 + 2_000 + 4_000 + 8_000 + 16_000 + 30_000 + 30_000);
      const gaps = passAt.slice(1).map((at, i) => at - (passAt[i] ?? 0));
      expect(gaps).toEqual([500, 1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000]);
      expect(COUNTRY_BACKFILL_MAX_BACKOFF_MS).toBe(30_000);
      // Failures at 0, 0.5, 1.5, 3.5, 7.5, 15.5, 31.5, 61.5 and 91.5 s: the
      // first logged, the six within its minute held back, the one at 61.5 s
      // logged with their count, the last held back again.
      expect(logged.map((l) => l.message)).toEqual(["incident country backfill failed", "incident country backfill failed"]);
      expect(logged[0]?.obj).not.toHaveProperty("suppressed");
      expect(logged[1]?.obj).toMatchObject({ suppressed: 6 });
      expect(logged[1]?.obj["err"]).toBeInstanceOf(Error);
      // A pass that returns resets the wait to the cadence.
      failing = false;
      const before = passAt.length;
      vi.advanceTimersByTime(30_000);
      expect(passAt.length).toBe(before + 1);
      vi.advanceTimersByTime(COUNTRY_BACKFILL_EVERY_MS);
      expect(passAt.length).toBe(before + 2);
      // A new failure starts over at twice the cadence.
      failing = true;
      vi.advanceTimersByTime(COUNTRY_BACKFILL_EVERY_MS);
      expect(passAt.length).toBe(before + 3);
      vi.advanceTimersByTime(2 * COUNTRY_BACKFILL_EVERY_MS - 1);
      expect(passAt.length).toBe(before + 3);
      vi.advanceTimersByTime(1);
      expect(passAt.length).toBe(before + 4);
      runner.stop();
    } finally {
      vi.useRealTimers();
    }
  });

  it("is stopped when the server closes, its timer unref'd so it never holds the process open", async () => {
    const many = located(COUNTRY_BACKFILL_BATCH * 4 + 1);
    const built = buildServer({ dbPath: olderDatabase(many), logStream: quietLog() });
    servers.push(built.app);
    const armed: { hasRef(): boolean }[] = [];
    const realSetTimeout = globalThis.setTimeout;
    const spy = vi.spyOn(globalThis, "setTimeout").mockImplementation(((fn: () => void, ms?: number) => {
      const t = realSetTimeout(fn, ms);
      if (ms === COUNTRY_BACKFILL_EVERY_MS) armed.push(t);
      return t;
    }) as typeof setTimeout);
    try {
      await startServer(built, { port: 0, host: "127.0.0.1" });
    } finally {
      spy.mockRestore();
    }
    expect(filledIn(built.db)).toBe(COUNTRY_BACKFILL_BATCH);
    expect(built.countryBackfill.active).toBe(true);
    expect(armed.length).toBeGreaterThan(0);
    expect(armed.every((t) => !t.hasRef())).toBe(true);
    await built.app.close();
    expect(built.countryBackfill.active).toBe(false);
    await new Promise((resolve) => setTimeout(resolve, 3 * COUNTRY_BACKFILL_EVERY_MS));
    expect(filledIn(built.db)).toBe(COUNTRY_BACKFILL_BATCH);
  });
});
