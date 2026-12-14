/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * incidents.country (Phase 5, Task 5): the source's country from the geo
 * lookup, stored at ingest beside `geo` so GET /stats counts countries from
 * an index instead of parsing every event's geo; incidents stored before
 * the column are filled by a backfill a batch a worker tick.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type Database from "better-sqlite3";
import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { dashboardStatsSchema } from "@f0/deception-shared";
import { createDb, migrate, type Db } from "./db/index.js";
import type { GeoLookup } from "./geoip.js";
import { COUNTRY_BACKFILL_BATCH, COUNTRY_BACKFILL_EVERY_MS, COUNTRY_BACKFILL_KEY, backfillCountries } from "./incident-country.js";
import { buildServer } from "./server.js";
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

  it("runs on the worker's ticks after a start, without holding up the start", async () => {
    const path = olderDatabase(rows);
    const built = buildServer({ dbPath: path, logStream: quietLog() });
    servers.push(built.app);
    await built.app.ready();
    // The start added the column and left the rows to the backfill.
    expect(Object.values(countries(built.db)).every((c) => c === null)).toBe(true);
    for (let i = 0; i < 5; i++) await built.worker.tick();
    expect(countries(built.db)).toMatchObject({ inc_a1: "NL", inc_a2: "DE", inc_a5: "FR" });
    const stats = dashboardStatsSchema.parse((await built.app.inject({ method: "GET", url: "/api/v1/stats" })).json());
    expect(stats.byCountry).toEqual([
      { country: "DE", count: 1 },
      { country: "FR", count: 1 },
      { country: "NL", count: 1 },
    ]);
  });

  it("runs a pass at most every COUNTRY_BACKFILL_EVERY_MS, however often the worker ticks", async () => {
    const many = Array.from({ length: COUNTRY_BACKFILL_BATCH * 2 + 1 }, (_, i) => ({
      id: `inc_m${String(i).padStart(5, "0")}`,
      geo: JSON.stringify({ country: "NL" }),
    }));
    let clock = Date.parse("2026-12-13T12:00:00.000Z");
    const built = buildServer({ dbPath: olderDatabase(many), now: () => clock, logStream: quietLog() });
    servers.push(built.app);
    await built.app.ready();
    const filled = () => Object.values(countries(built.db)).filter((c) => c !== null).length;
    await built.worker.tick();
    expect(filled()).toBe(COUNTRY_BACKFILL_BATCH);
    // Ticks one after another (as ingest's nudges make them): no second pass yet.
    await built.worker.tick();
    clock += COUNTRY_BACKFILL_EVERY_MS - 1;
    await built.worker.tick();
    expect(filled()).toBe(COUNTRY_BACKFILL_BATCH);
    clock += 1;
    await built.worker.tick();
    expect(filled()).toBe(COUNTRY_BACKFILL_BATCH * 2);
    clock += COUNTRY_BACKFILL_EVERY_MS;
    await built.worker.tick();
    expect(filled()).toBe(many.length);
  });
});
