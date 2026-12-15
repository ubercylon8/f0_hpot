/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type Database from "better-sqlite3";
import { and, asc, eq, gt, isNotNull, isNull, lte, sql } from "drizzle-orm";
import { z } from "zod";
import type { Db } from "./db/index.js";
import { incidents, pipelineState } from "./db/schema.js";

/*
 * incidents.country: the source's country code from the geo lookup
 * (geoip.ts), stored at ingest beside `geo` so GET /stats counts countries
 * from incidents_country_idx instead of parsing every incident's geo. The
 * incidents stored before the column are filled by backfillCountries, a
 * batch a pass on its own timer (CountryBackfillRunner, started with the
 * delivery worker once the server listens: server.ts), never at start-up:
 * on a large database the start does not wait for it, and until it is done
 * /stats counts only the countries already filled.
 */

/**
 * Incidents the backfill fills in one pass (one transaction), on the API's
 * one thread: 2,000 took 120 ms a pass (p95 600 ms) on a million located
 * incidents, 500 keeps a tick short, like the vault backfill's.
 */
export const COUNTRY_BACKFILL_BATCH = 500;
/**
 * The time between two passes, from the end of one to the start of the
 * next, busy or idle: passes run back to back stalled for seconds at a time
 * on a million located incidents (the writeback of the pages they scatter),
 * passes 200 ms apart never did (docs/PERFORMANCE.md).
 */
export const COUNTRY_BACKFILL_EVERY_MS = 250;
/** `pipeline_state` key holding the backfill's progress. */
export const COUNTRY_BACKFILL_KEY = "incidents:country-backfill";

const stateSchema = z.object({ after: z.string(), done: z.boolean() });
type State = z.infer<typeof stateSchema>;

/**
 * The country the stored geo names: its `country` when that is text, else
 * null. The SQL twin of what ingest stores (`geo.country ?? null`).
 */
const COUNTRY_OF_GEO = sql`CASE WHEN json_valid(${incidents.geo}) AND json_type(${incidents.geo}, '$.country') = 'text' THEN json_extract(${incidents.geo}, '$.country') END`;

/**
 * Called by migrate in the transaction that adds the column: the backfill
 * is due when a stored incident has a geo (looked up on
 * incidents_country_idx, which holds only those), done at once otherwise (a
 * new database, or one that never had F0_GEOIP_DB).
 */
export function markCountryBackfill(client: Database.Database, at: string): void {
  const located = client.prepare("SELECT 1 FROM incidents WHERE geo IS NOT NULL LIMIT 1").get() !== undefined;
  const state: State = { after: "", done: !located };
  client
    .prepare(
      "INSERT INTO pipeline_state (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .run(COUNTRY_BACKFILL_KEY, JSON.stringify(state), at);
}

function stateOf(db: Pick<Db, "select">): State {
  const row = db.select({ value: pipelineState.value }).from(pipelineState).where(eq(pipelineState.key, COUNTRY_BACKFILL_KEY)).get();
  // No progress (a database migrated before the key existed has the column
  // and its mark together, so this is one written by hand): nothing to do.
  if (row === undefined) return { after: "", done: true };
  const parsed = stateSchema.safeParse(row.value);
  // Unreadable progress starts over: filling a row twice changes nothing.
  return parsed.success ? parsed.data : { after: "", done: false };
}

/**
 * One pass of the backfill: the next `batch` located incidents with no
 * country yet, by id after the cursor kept in `pipeline_state` (never by
 * rowid, which VACUUM may renumber), read on incidents_country_idx; each
 * gets its geo's country, or stays null when its geo names none (the cursor
 * passes it). The pass that reads fewer than `batch` is the last. An
 * incident recorded meanwhile got its country at ingest. Once done, each
 * call returns at once (one read of the progress).
 */
export function backfillCountries(db: Db, batch: number = COUNTRY_BACKFILL_BATCH): { updated: number; done: boolean } {
  if (stateOf(db).done) return { updated: 0, done: true };
  return db.transaction((tx) => {
    const state = stateOf(tx);
    if (state.done) return { updated: 0, done: true };
    const pending = and(isNotNull(incidents.geo), isNull(incidents.country), gt(incidents.id, state.after));
    const ids = tx.select({ id: incidents.id }).from(incidents).where(pending).orderBy(asc(incidents.id)).limit(batch).all();
    const last = ids.at(-1)?.id;
    let updated = 0;
    if (last !== undefined) {
      const filled = tx
        .update(incidents)
        .set({ country: COUNTRY_OF_GEO })
        .where(and(pending, lte(incidents.id, last)))
        .returning({ country: incidents.country })
        .all();
      // The rows given a country (those whose geo names none stay null).
      updated = filled.filter((r) => r.country !== null).length;
    }
    const next: State = { after: last ?? state.after, done: ids.length < batch };
    tx.insert(pipelineState)
      .values({ key: COUNTRY_BACKFILL_KEY, value: next, updatedAt: new Date().toISOString() })
      .onConflictDoUpdate({ target: pipelineState.key, set: { value: next, updatedAt: new Date().toISOString() } })
      .run();
    return { updated, done: next.done };
  });
}

/** The longest wait after a run of failed passes. */
export const COUNTRY_BACKFILL_MAX_BACKOFF_MS = 30_000;
/** A failed pass is logged at most once in this long; the others are counted. */
export const COUNTRY_BACKFILL_LOG_INTERVAL_MS = 60_000;

/** Where a failed pass is reported. */
export interface CountryBackfillLog {
  error(obj: object, message: string): void;
}

/**
 * The backfill's own cadence, apart from the delivery worker's ticks (every
 * 2 s while idle): `start` runs a pass at once, then one every `everyMs`
 * after the last ended, while rows remain, and none once a pass says it is
 * done, in this process (a done backfill stays done). One timer at a time,
 * re-armed only after a pass returns, so passes never overlap; it is
 * unref'd (it never holds the process open) and cleared by `stop` (the
 * server's close). A pass that throws is logged as the scheduler logged it,
 * at most once a minute (the next line says how many were not), and the
 * wait doubles with each failure in a row (500 ms, 1 s, 2 s, ... up to
 * COUNTRY_BACKFILL_MAX_BACKOFF_MS), back to `everyMs` after a pass that
 * returns.
 */
export class CountryBackfillRunner {
  private timer: ReturnType<typeof setTimeout> | null = null;
  private running = false;
  private inPass = false;
  private done = false;
  /** Passes in a row that threw. */
  private failures = 0;
  /** When a failure was last logged, and how many since were not. */
  private loggedAt: number | null = null;
  private suppressed = 0;
  private readonly everyMs: number;
  private readonly now: () => number;

  constructor(
    private readonly pass: () => { done: boolean },
    private readonly log: CountryBackfillLog,
    opts: { everyMs?: number; now?: () => number } = {},
  ) {
    this.everyMs = opts.everyMs ?? COUNTRY_BACKFILL_EVERY_MS;
    this.now = opts.now ?? (() => Date.now());
  }

  /** Whether a pass is still to come: started, not stopped and not done. */
  get active(): boolean {
    return this.running && !this.done;
  }

  /** Runs a pass now, then on the cadence until done. Does nothing when started already, or done. */
  start(): void {
    if (this.running || this.done) return;
    this.running = true;
    this.runPass();
  }

  /** No pass after this one (if one is running): its timer is cleared. */
  stop(): void {
    this.running = false;
    if (this.timer !== null) clearTimeout(this.timer);
    this.timer = null;
  }

  private runPass(): void {
    this.timer = null;
    if (!this.running || this.done || this.inPass) return;
    this.inPass = true;
    try {
      this.done = this.pass().done;
      this.failures = 0;
    } catch (err) {
      this.failures += 1;
      this.failed(err);
    } finally {
      this.inPass = false;
    }
    if (!this.running || this.done) return;
    const wait =
      this.failures === 0 ? this.everyMs : Math.min(this.everyMs * 2 ** Math.min(this.failures, 30), COUNTRY_BACKFILL_MAX_BACKOFF_MS);
    this.timer = setTimeout(() => this.runPass(), wait);
    this.timer.unref();
  }

  private failed(err: unknown): void {
    const at = this.now();
    if (this.loggedAt !== null && at >= this.loggedAt && at - this.loggedAt < COUNTRY_BACKFILL_LOG_INTERVAL_MS) {
      this.suppressed += 1;
      return;
    }
    this.loggedAt = at;
    this.log.error(this.suppressed > 0 ? { err, suppressed: this.suppressed } : { err }, "incident country backfill failed");
    this.suppressed = 0;
  }
}
