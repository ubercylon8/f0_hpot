/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The map's points (Phase 5, Task 5b): `incident_geo_points`, kept by
 * triggers on incidents, is what a GROUP BY over every located incident
 * would give, after ingest, a token's deletion, retention, an update of
 * geo, and the start-up count of a database from before it.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type Database from "better-sqlite3";
import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { dashboardStatsSchema } from "@f0/deception-shared";
import { createDb, migrate, type Db } from "./db/index.js";
import { backfillGeoPoints, createGeoPoints, ensureGeoPoints, GEO_POINTS_BACKFILL_KEY, readGeoPoints } from "./geo-points.js";
import type { GeoLookup } from "./geoip.js";
import { RetentionSweep } from "./retention.js";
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

/** What the map showed before the table: a GROUP BY over every located incident. */
const fresh = (db: Db) =>
  clientOf(db)
    .prepare(
      `SELECT json_extract(geo, '$.lat') AS lat, json_extract(geo, '$.lon') AS lon, json_extract(geo, '$.country') AS country, count(*) AS count
         FROM incidents WHERE geo IS NOT NULL AND json_valid(geo) AND json_extract(geo, '$.lat') IS NOT NULL
        GROUP BY 1, 2, 3 ORDER BY 1, 2, 3`,
    )
    .all();

/** 203.0.113.x at one point in NL, 198.51.100.x at one with no country, 192.0.2.x nowhere. */
const GEO: GeoLookup = {
  enabled: true,
  lookup: (ip) =>
    ip.startsWith("203.0.113.")
      ? { country: "NL", countryName: "Netherlands", lat: 52.37, lon: 4.89 }
      : ip.startsWith("198.51.100.")
        ? { lat: 1.5, lon: 2.5 }
        : null,
};

async function stack() {
  const built = buildServer({ dbPath: ":memory:", geo: GEO, logStream: quietLog() });
  servers.push(built.app);
  await built.app.ready();
  const { app } = built;
  const token = async () => ((await app.inject({ method: "POST", url: "/api/v1/tokens", payload: { type: "web_bug", memo: "geo" } })).json() as { id: string }).id;
  const hit = async (tokenId: string, sourceIp: string) => {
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
  return { ...built, token, hit };
}

describe("incident_geo_points", () => {
  it("is what a GROUP BY over the located incidents gives, after ingest; GET /stats reads it", async () => {
    const s = await stack();
    const a = await s.token();
    for (const ip of ["203.0.113.1", "203.0.113.2", "198.51.100.1", "192.0.2.1", "203.0.113.3"]) await s.hit(a, ip);
    expect(readGeoPoints(s.db)).toEqual(fresh(s.db));
    expect(readGeoPoints(s.db)).toEqual([
      { lat: 1.5, lon: 2.5, country: null, count: 1 },
      { lat: 52.37, lon: 4.89, country: "NL", count: 3 },
    ]);
    const stats = dashboardStatsSchema.parse((await s.app.inject({ method: "GET", url: "/api/v1/stats" })).json());
    expect(stats.geoPoints).toEqual(fresh(s.db));
  });

  it("counts what the map's GROUP BY counted before it: a geo with a lat, with or without a lon", async () => {
    // The aggregate it replaces (routes/stats.ts before the rollup) took
    // every incident whose geo has a lat; the triggers take the same.
    const s = await stack();
    const a = await s.token();
    const ids = [await s.hit(a, "192.0.2.1"), await s.hit(a, "192.0.2.2"), await s.hit(a, "192.0.2.3")];
    const setGeo = clientOf(s.db).prepare("UPDATE incidents SET geo = ? WHERE id = ?");
    setGeo.run(JSON.stringify({ lat: 3 }), ids[0]);
    setGeo.run(JSON.stringify({ lon: 4 }), ids[1]);
    setGeo.run(JSON.stringify({ lat: 5, lon: 6 }), ids[2]);
    expect(readGeoPoints(s.db)).toEqual(fresh(s.db));
    expect(readGeoPoints(s.db)).toEqual([
      { lat: 3, lon: null, country: null, count: 1 },
      { lat: 5, lon: 6, country: null, count: 1 },
    ]);
  });

  it("follows a token's deletion (its incidents go), and drops a point no incident is left at", async () => {
    const s = await stack();
    const [a, b] = [await s.token(), await s.token()];
    await s.hit(a, "203.0.113.1");
    await s.hit(a, "198.51.100.1");
    await s.hit(b, "203.0.113.2");
    const res = await s.app.inject({ method: "DELETE", url: `/api/v1/tokens/${a}?hard=true` });
    expect(res.statusCode, res.body).toBeLessThan(300);
    expect(readGeoPoints(s.db)).toEqual(fresh(s.db));
    expect(readGeoPoints(s.db)).toEqual([{ lat: 52.37, lon: 4.89, country: "NL", count: 1 }]);
    expect(clientOf(s.db).prepare("SELECT count(*) AS n FROM incident_geo_points").get()).toEqual({ n: 1 });
  });

  it("follows retention's deletions", async () => {
    const s = await stack();
    const a = await s.token();
    const old = [await s.hit(a, "203.0.113.1"), await s.hit(a, "198.51.100.1")];
    await s.hit(a, "203.0.113.2");
    const longAgo = new Date(Date.now() - 400 * 86_400_000).toISOString();
    const age = clientOf(s.db).prepare("UPDATE incidents SET received_at = ?, seen_at = ? WHERE id = ?");
    for (const id of old) age.run(longAgo, longAgo, id);
    const swept = new RetentionSweep(s.db, { credentialDays: 0, incidentDays: 30, auditDays: 0 }, { info: () => {}, error: () => {} }).run(Date.now());
    expect(swept.incidents).toBe(2);
    expect(readGeoPoints(s.db)).toEqual(fresh(s.db));
    expect(readGeoPoints(s.db)).toEqual([{ lat: 52.37, lon: 4.89, country: "NL", count: 1 }]);
  });

  it("follows an update of geo, and a geo that is not JSON is no point and fails no write", async () => {
    const db = createDb(":memory:");
    migrate(db);
    const c = clientOf(db);
    const at = new Date().toISOString();
    c.prepare("INSERT INTO tokens (id, type, created_at) VALUES ('tkgeopoints2', 'web_bug', ?)").run(at);
    const insert = c.prepare("INSERT INTO incidents (id, token_id, event, seen_at, received_at, geo) VALUES (?, 'tkgeopoints2', '{}', ?, ?, ?)");
    insert.run("inc_u1", at, at, JSON.stringify({ country: "DE", lat: 1, lon: 2 }));
    insert.run("inc_u2", at, at, "not json {");
    insert.run("inc_u3", at, at, JSON.stringify({ country: 7, lat: 3, lon: 4 }));
    c.prepare("UPDATE incidents SET geo = ? WHERE id = 'inc_u1'").run(JSON.stringify({ country: "FR", lat: 5, lon: 6 }));
    c.prepare("UPDATE incidents SET geo = ? WHERE id = 'inc_u2'").run(JSON.stringify({ lat: 3, lon: 4, country: 7 }));
    expect(readGeoPoints(db)).toEqual(fresh(db));
    expect(readGeoPoints(db)).toEqual([
      { lat: 3, lon: 4, country: 7, count: 2 },
      { lat: 5, lon: 6, country: "FR", count: 1 },
    ]);
    c.close();
  });
});

describe("the start-up count", () => {
  /** A database file as a build before the table left it, holding `rows`. */
  function olderDatabase(rows: { id: string; geo: string | null }[]): string {
    const dir = mkdtempSync(join(tmpdir(), "f0-geopoints-"));
    dirs.push(dir);
    const path = join(dir, "f0.db");
    const db = createDb(path);
    migrate(db);
    const c = clientOf(db);
    c.exec(`
      DROP TRIGGER incidents_geo_points_insert; DROP TRIGGER incidents_geo_points_delete;
      DROP TRIGGER incidents_geo_points_update_old; DROP TRIGGER incidents_geo_points_update_new;
      DROP TABLE incident_geo_points;
    `);
    c.prepare("DELETE FROM pipeline_state WHERE key = ?").run(GEO_POINTS_BACKFILL_KEY);
    const at = new Date().toISOString();
    c.prepare("INSERT INTO tokens (id, type, created_at) VALUES ('tkgeopoints2', 'web_bug', ?)").run(at);
    const insert = c.prepare("INSERT INTO incidents (id, token_id, event, seen_at, received_at, geo) VALUES (?, 'tkgeopoints2', '{}', ?, ?, ?)");
    for (const r of rows) insert.run(r.id, at, at, r.geo);
    c.close();
    return path;
  }
  const rows = [
    { id: "inc_b1", geo: JSON.stringify({ country: "NL", lat: 52.37, lon: 4.89 }) },
    { id: "inc_b2", geo: null },
    { id: "inc_b3", geo: JSON.stringify({ lat: 1.5, lon: 2.5 }) },
    { id: "inc_b4", geo: JSON.stringify({ country: "NL", lat: 52.37, lon: 4.89 }) },
    { id: "inc_b5", geo: JSON.stringify({ country: "DE" }) },
    { id: "inc_b6", geo: JSON.stringify({ country: "NL", lat: 52.37, lon: 4.89 }) },
  ];
  const expected = [
    { lat: 1.5, lon: 2.5, country: null, count: 1 },
    { lat: 52.37, lon: 4.89, country: "NL", count: 3 },
  ];

  it("counts the incidents stored before the table, a chunk a transaction, and is then done for good", () => {
    const db = createDb(olderDatabase(rows));
    const c = clientOf(db);
    // The table and its mark, without the count (migrate counts at once).
    expect(createGeoPoints(c)).toBe(true);
    expect(readGeoPoints(db)).toEqual([]);
    expect(backfillGeoPoints(c, 2)).toBe(false);
    expect(readGeoPoints(db)).toEqual([{ lat: 52.37, lon: 4.89, country: "NL", count: 1 }]);
    expect(backfillGeoPoints(c, 2)).toBe(false);
    expect(backfillGeoPoints(c, 2)).toBe(false);
    expect(backfillGeoPoints(c, 2)).toBe(true);
    expect(readGeoPoints(db)).toEqual(expected);
    expect(readGeoPoints(db)).toEqual(fresh(db));
    // Done: a later start counts nothing again.
    migrate(db);
    expect(readGeoPoints(db)).toEqual(expected);
    c.close();
  });

  it("is run whole by migrate, before the API serves; the triggers count what comes after", () => {
    const db = createDb(olderDatabase(rows));
    migrate(db);
    expect(readGeoPoints(db)).toEqual(expected);
    const c = clientOf(db);
    c.prepare("INSERT INTO incidents (id, token_id, event, seen_at, received_at, geo) VALUES ('inc_b7', 'tkgeopoints2', '{}', ?, ?, ?)").run(
      new Date().toISOString(),
      new Date().toISOString(),
      JSON.stringify({ lat: 1.5, lon: 2.5 }),
    );
    expect(readGeoPoints(db)).toEqual(fresh(db));
    expect(JSON.parse((c.prepare("SELECT value FROM pipeline_state WHERE key = ?").get(GEO_POINTS_BACKFILL_KEY) as { value: string }).value)).toMatchObject({ done: true });
    c.close();
  });

  it("logs the start-up count when there is one to make, and nothing once it is done", () => {
    const db = createDb(olderDatabase(rows));
    const lines: string[] = [];
    migrate(db, { info: (m) => lines.push(m) });
    const counting = lines.filter((m) => /map points/i.test(m));
    expect(counting).toHaveLength(2);
    expect(counting[0]).toMatch(/^Counting the incidents' map points once/);
    expect(counting[1]).toMatch(/^The incidents' map points are counted/);
    lines.length = 0;
    migrate(db, { info: (m) => lines.push(m) });
    expect(lines.filter((m) => /map points/i.test(m))).toEqual([]);
    clientOf(db).close();
  });

  it("starts over from nothing when its mark is unreadable", () => {
    const db = createDb(olderDatabase(rows));
    migrate(db);
    const c = clientOf(db);
    c.prepare("UPDATE pipeline_state SET value = 'garbage' WHERE key = ?").run(GEO_POINTS_BACKFILL_KEY);
    ensureGeoPoints(c);
    expect(readGeoPoints(db)).toEqual(expected);
    c.close();
  });
});
