/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type Database from "better-sqlite3";
import { z } from "zod";
import type { Db } from "./db/index.js";

/*
 * The dashboard's map points: how many incidents were located at each
 * point (the geo lookup's lat, lon and country, geoip.ts), kept in
 * `incident_geo_points` by SQLite triggers on `incidents`, so GET /stats
 * reads one row a point instead of every located incident's geo (2.1 s at
 * a million). An incident's geo is written with it and never changed (an
 * acknowledge, a suppression, a note or the vault leave it), so an insert
 * and a delete are what move a count; the triggers see every one, the
 * ingest routes', a token's deletion and retention's alike. An update of
 * `geo` (none today) moves its count too. A geo that is not valid JSON, or
 * has no `lat`, is no point, and never makes the incident's write fail.
 *
 * A database from before the table is counted once, at the start, before
 * the API serves: in chunks of GEO_POINTS_BACKFILL_CHUNK incidents, each
 * chunk a transaction that also records how far it went (`pipeline_state`),
 * so a start that stops part way goes on from there. Nothing else writes
 * incidents while it runs, so no incident is counted twice or missed.
 */

/** Incidents the start-up count reads in one transaction. */
export const GEO_POINTS_BACKFILL_CHUNK = 50_000;
/** `pipeline_state` key holding the start-up count's progress. */
export const GEO_POINTS_BACKFILL_KEY = "incidents:geo-points-backfill";

const stateSchema = z.object({ after: z.string(), done: z.boolean() });

/** `side`'s geo point (lat, lon, country), or nulls for a geo that is no point. */
function point(side: "NEW" | "OLD"): { lat: string; lon: string; country: string; located: string } {
  const field = (name: string) => `json_extract(${side}.geo, '$.${name}')`;
  return {
    lat: field("lat"),
    lon: field("lon"),
    country: field("country"),
    // json_valid first: json_extract raises on text that is not JSON.
    located: `${side}.geo IS NOT NULL AND json_valid(${side}.geo) AND json_extract(${side}.geo, '$.lat') IS NOT NULL`,
  };
}

/** The statements that add one incident at `side`'s point. */
function add(side: "NEW" | "OLD"): string {
  const p = point(side);
  const same = `lat IS ${p.lat} AND lon IS ${p.lon} AND country IS ${p.country}`;
  return `
    INSERT INTO incident_geo_points (lat, lon, country, count)
      SELECT ${p.lat}, ${p.lon}, ${p.country}, 0
      WHERE NOT EXISTS (SELECT 1 FROM incident_geo_points WHERE ${same});
    UPDATE incident_geo_points SET count = count + 1 WHERE ${same};`;
}

/** The statements that take one incident from `side`'s point. */
function take(side: "NEW" | "OLD"): string {
  const p = point(side);
  const same = `lat IS ${p.lat} AND lon IS ${p.lon} AND country IS ${p.country}`;
  return `
    UPDATE incident_geo_points SET count = count - 1 WHERE ${same};
    DELETE FROM incident_geo_points WHERE ${same} AND count <= 0;`;
}

/**
 * The table, its index and its triggers. The columns have no declared type,
 * so a value is kept as the geo held it (a number stays a number), as the
 * GROUP BY it replaces kept it.
 */
const DDL = `
  CREATE TABLE incident_geo_points (lat, lon, country, count INTEGER NOT NULL);
  CREATE INDEX incident_geo_points_idx ON incident_geo_points (lat, lon, country);
  CREATE TRIGGER incidents_geo_points_insert AFTER INSERT ON incidents
    WHEN ${point("NEW").located}
    BEGIN ${add("NEW")}
    END;
  CREATE TRIGGER incidents_geo_points_delete AFTER DELETE ON incidents
    WHEN ${point("OLD").located}
    BEGIN ${take("OLD")}
    END;
  CREATE TRIGGER incidents_geo_points_update_old AFTER UPDATE OF geo ON incidents
    WHEN OLD.geo IS NOT NEW.geo AND ${point("OLD").located}
    BEGIN ${take("OLD")}
    END;
  CREATE TRIGGER incidents_geo_points_update_new AFTER UPDATE OF geo ON incidents
    WHEN OLD.geo IS NOT NEW.geo AND ${point("NEW").located}
    BEGIN ${add("NEW")}
    END;
`;

/**
 * Creates the table and its triggers when missing (in one transaction with
 * the start-up count's mark), then counts the incidents stored before them,
 * a chunk a transaction. For migrate, before the API serves.
 */
export function ensureGeoPoints(
  client: Database.Database,
  chunk: number = GEO_POINTS_BACKFILL_CHUNK,
  log: { info(message: string): void } = { info: () => {} },
): void {
  createGeoPoints(client);
  if (geoPointsCounted(client)) return;
  log.info(
    "Counting the incidents' map points once (incident_geo_points): this reads every incident and can take a while on a large database; the API answers when it is done.",
  );
  const started = performance.now();
  let passes = 0;
  while (!backfillGeoPoints(client, chunk)) {
    // Each pass committed its own chunk.
    passes++;
  }
  log.info(`The incidents' map points are counted (${passes + 1} passes, ${Math.round(performance.now() - started)} ms).`);
}

/** Whether the start-up count is done (or was never due): false while it has incidents left, or its mark is unreadable. */
function geoPointsCounted(client: Database.Database): boolean {
  const row = client.prepare("SELECT value FROM pipeline_state WHERE key = ?").get(GEO_POINTS_BACKFILL_KEY) as { value: string } | undefined;
  if (row === undefined) return true;
  const parsed = stateSchema.safeParse((() => {
    try {
      return JSON.parse(row.value) as unknown;
    } catch {
      return undefined;
    }
  })());
  return parsed.success && parsed.data.done;
}

/** The table, its index and triggers, and the count's mark, when missing; true when it made them. */
export function createGeoPoints(client: Database.Database): boolean {
  return client.transaction(() => {
    const exists = client.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'incident_geo_points'").get();
    if (exists !== undefined) return false;
    client.exec(DDL);
    // No incident yet (a new database): nothing to count, nor to say.
    const none = client.prepare("SELECT 1 FROM incidents LIMIT 1").get() === undefined;
    writeState(client, { after: "", done: none });
    return true;
  })();
}

/** One chunk of the start-up count; true once every incident is counted. */
export function backfillGeoPoints(client: Database.Database, chunk: number = GEO_POINTS_BACKFILL_CHUNK): boolean {
  if (!Number.isInteger(chunk) || chunk < 1) throw new Error(`a chunk of ${chunk} incidents counts nothing`);
  const row = client.prepare("SELECT value FROM pipeline_state WHERE key = ?").get(GEO_POINTS_BACKFILL_KEY) as { value: string } | undefined;
  // No mark: a table created with its triggers by this code always has one,
  // so a database without is one whose count was never started (done).
  if (row === undefined) return true;
  let state: z.infer<typeof stateSchema>;
  try {
    state = stateSchema.parse(JSON.parse(row.value));
  } catch {
    // Unreadable: nothing tells how far it went; the count cannot start
    // over without counting twice, so it is rebuilt whole.
    client.transaction(() => {
      client.exec("DELETE FROM incident_geo_points");
      writeState(client, { after: "", done: false });
    })();
    return false;
  }
  if (state.done) return true;
  // Resuming assumes no incident was written since the count stopped: the
  // triggers count those too, so a build started meanwhile (a downgrade in
  // the middle of an upgrade) would have them counted twice.
  return client.transaction(() => {
    const ids = client
      .prepare("SELECT id FROM incidents WHERE id > ? ORDER BY id LIMIT ?")
      .pluck()
      .all(state.after, chunk) as string[];
    const last = ids.at(-1);
    if (last !== undefined) {
      const counted = client
        .prepare(
          `SELECT json_extract(geo, '$.lat') AS lat, json_extract(geo, '$.lon') AS lon, json_extract(geo, '$.country') AS country, count(*) AS n
             FROM incidents
            WHERE id > ? AND id <= ? AND geo IS NOT NULL AND json_valid(geo) AND json_extract(geo, '$.lat') IS NOT NULL
            GROUP BY 1, 2, 3`,
        )
        .all(state.after, last) as { lat: unknown; lon: unknown; country: unknown; n: number }[];
      const insert = client.prepare(
        `INSERT INTO incident_geo_points (lat, lon, country, count)
           SELECT ?, ?, ?, 0 WHERE NOT EXISTS (SELECT 1 FROM incident_geo_points WHERE lat IS ? AND lon IS ? AND country IS ?)`,
      );
      const bump = client.prepare("UPDATE incident_geo_points SET count = count + ? WHERE lat IS ? AND lon IS ? AND country IS ?");
      for (const c of counted) {
        insert.run(c.lat, c.lon, c.country, c.lat, c.lon, c.country);
        bump.run(c.n, c.lat, c.lon, c.country);
      }
    }
    const done = ids.length < chunk;
    writeState(client, { after: last ?? state.after, done });
    return done;
  })();
}

function writeState(client: Database.Database, state: z.infer<typeof stateSchema>): void {
  client
    .prepare(
      "INSERT INTO pipeline_state (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .run(GEO_POINTS_BACKFILL_KEY, JSON.stringify(state), new Date().toISOString());
}

export interface GeoPoint {
  lat: number;
  lon: number;
  country: string | null;
  count: number;
}

/** The map's points, one row a point (GET /stats). */
export function readGeoPoints(db: Db): GeoPoint[] {
  const client = (db as unknown as { $client: Database.Database }).$client;
  return client.prepare("SELECT lat, lon, country, count FROM incident_geo_points WHERE count > 0 ORDER BY lat, lon, country").all() as GeoPoint[];
}
