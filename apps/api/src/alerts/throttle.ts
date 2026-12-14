/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { SEVERITY_RANK, type IncidentSeverity } from "@f0/deception-shared";
import { and, eq, lte, or, sql } from "drizzle-orm";
import { alertThrottle } from "../db/schema.js";
import type { DbOrTx } from "./outbox.js";

/**
 * Persistent alert throttle (spec §4.4). Each (token, source) key alerts on its
 * first hits, then suppresses; a window that closes with suppressed hits yields
 * a digest and reopens at the next, longer length. A token-level row ("*") caps
 * alerts for one token across all sources. All state lives in `alert_throttle`
 * and is written through the handle the caller passes, so it commits or rolls
 * back with the caller's transaction.
 */

/** Window lengths in seconds; the last one repeats. */
export const WINDOW_STEPS_S = [60, 300, 900, 3600] as const;
/** A window holding suppressed hits closes once its key has been quiet this long. */
export const QUIET_CLOSE_S = 300;
/** Distinct sources counted exactly on a token-level row; beyond it `distinct` is a lower bound. */
export const MAX_TRACKED_SOURCES = 200;

const FIRST_WINDOW_S = WINDOW_STEPS_S[0];
/**
 * No window that a hit at `now` opens or changes is due before
 * `now + HIT_DUE_AFTER_MS`: a new row's window, or one `closeDue` reopens,
 * is at least the first window long, a quiet close comes QUIET_CLOSE_S
 * after the hit, and a hit on an open window moves neither of its ends earlier.
 */
export const HIT_DUE_AFTER_MS = Math.min(FIRST_WINDOW_S, QUIET_CLOSE_S) * 1000;
const LAST_WINDOW_S = WINDOW_STEPS_S[WINDOW_STEPS_S.length - 1] ?? FIRST_WINDOW_S;
const TOP_SOURCES = 5;
/** `source_ip` of the token-level row. */
const TOKEN_ROW = "*";
/** `source_ip` (and `sources` key) of a hit with no source address. */
const ABSENT = "-";

export interface Hit {
  tokenId: string;
  sourceIp: string | null;
  severity: IncidentSeverity;
  incidentId: string;
  /** Epoch milliseconds. */
  now: number;
  /** The token's tags at this hit; absent: none. */
  tokenTags?: readonly string[];
  /**
   * Alert whatever the rows hold (counted as an alert on both): the first
   * proof of a breadcrumb's password on this token, and the first key_used
   * per token and source, up to a ceiling a token, each in the hour
   * (alerts/pipeline.ts).
   */
  force?: boolean;
}

export interface DigestSpec {
  tokenId: string;
  /** `null` for an absent source, and for a token-level digest (which sets `sources`). */
  sourceIp: string | null;
  suppressedCount: number;
  firstAt: string;
  lastAt: string;
  lastIncidentId: string;
  /** The most severe suppressed hit in the window. */
  severity: IncidentSeverity;
  sources?: { distinct: number; top: { ip: string; count: number }[] };
  /** The token's tags at the window's first hit (none on a row from before they were kept). */
  firstHitTags: string[];
}

type Row = typeof alertThrottle.$inferSelect;

function moreSevere(a: IncidentSeverity, than: IncidentSeverity | null): boolean {
  return than === null || SEVERITY_RANK[a] > SEVERITY_RANK[than];
}

function maxSeverity(a: IncidentSeverity | null, b: IncidentSeverity): IncidentSeverity {
  return moreSevere(b, a) ? b : (a ?? b);
}

/** Row key for a hit's source. "*" is reserved for the token-level row, so it counts as absent. */
function sourceKey(sourceIp: string | null): string {
  return sourceIp === null || sourceIp === "" || sourceIp === TOKEN_ROW ? ABSENT : sourceIp;
}

function nextWindow(lenS: number): number {
  return WINDOW_STEPS_S.find((s) => s > lenS) ?? LAST_WINDOW_S;
}

function rowKey(tokenId: string, source: string) {
  return and(eq(alertThrottle.tokenId, tokenId), eq(alertThrottle.sourceIp, source));
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** A source's rank by its most severe suppressed hit; -1 when none is recorded (a row from before). */
function sourceRank(severity: Record<string, IncidentSeverity> | null, ip: string): number {
  const s = severity?.[ip];
  return s === undefined ? -1 : SEVERITY_RANK[s];
}

/**
 * The token-level digest's sources: how many, and the top TOP_SOURCES by
 * their most severe suppressed hit, then by count, then by address. One
 * suppressed key_used is named before hundreds of probes from a few loud
 * sources.
 */
function summariseSources(
  sources: Record<string, number> | null,
  severity: Record<string, IncidentSeverity> | null,
): NonNullable<DigestSpec["sources"]> {
  const entries = Object.entries(sources ?? {}).map(([ip, count]) => ({ ip, count, rank: sourceRank(severity, ip) }));
  entries.sort((x, y) => y.rank - x.rank || y.count - x.count || compare(x.ip, y.ip));
  return { distinct: entries.length, top: entries.slice(0, TOP_SOURCES).map(({ ip, count }) => ({ ip, count })) };
}

/** The hit's tags, when it is the first of the row's window (nothing counted in it yet). */
function firstHitOf(row: Row, hit: Hit): { firstHitTags?: string[] } {
  return row.alerted === 0 && row.suppressed === 0 ? { firstHitTags: [...(hit.tokenTags ?? [])] } : {};
}

export class ThrottleStore {
  constructor(private readonly opts: { maxPerMinute: number; maxPerTokenPerMinute: number }) {}

  /** Decides whether `hit` alerts, recording it on the source row or the token row. */
  decide(tx: DbOrTx, hit: Hit): { alert: boolean } {
    const source = sourceKey(hit.sourceIp);
    const sourceRow = this.load(tx, hit.tokenId, source);
    if (sourceRow && !hit.force && !this.allows(sourceRow, this.opts.maxPerMinute, hit.severity)) {
      this.suppress(tx, sourceRow, hit, null);
      return { alert: false };
    }
    const tokenRow = this.load(tx, hit.tokenId, TOKEN_ROW);
    if (tokenRow && !hit.force && !this.allows(tokenRow, this.opts.maxPerTokenPerMinute, hit.severity)) {
      // Above the ceiling: no per-source row, so the table stays bounded.
      this.suppress(tx, tokenRow, hit, source);
      return { alert: false };
    }
    this.recordAlert(tx, tokenRow, TOKEN_ROW, hit);
    this.recordAlert(tx, sourceRow, source, hit);
    return { alert: true };
  }

  /**
   * Closes every window that is due at `now` (epoch ms), in token then source
   * order. A window with suppressed hits yields a digest and reopens at `now`
   * with the next length; one without is deleted.
   */
  closeDue(tx: DbOrTx, now: number): DigestSpec[] {
    // Both terms are spelled to match the indexes on alert_throttle. No ORDER
    // BY: it makes SQLite scan the primary key instead; due rows are sorted below.
    const due = tx
      .select()
      .from(alertThrottle)
      .where(
        or(
          sql`${alertThrottle.windowStart} + ${alertThrottle.windowLenS} * 1000 <= ${now}`,
          and(
            sql`${alertThrottle.suppressed} > 0`,
            lte(alertThrottle.lastHitAt, now - QUIET_CLOSE_S * 1000),
          ),
        ),
      )
      .all();
    due.sort((a, b) => compare(a.tokenId, b.tokenId) || compare(a.sourceIp, b.sourceIp));

    const digests: DigestSpec[] = [];
    for (const row of due) {
      const key = rowKey(row.tokenId, row.sourceIp);
      if (row.suppressed === 0) {
        tx.delete(alertThrottle).where(key).run();
        continue;
      }
      const tokenLevel = row.sourceIp === TOKEN_ROW;
      digests.push({
        tokenId: row.tokenId,
        sourceIp: tokenLevel || row.sourceIp === ABSENT ? null : row.sourceIp,
        suppressedCount: row.suppressed,
        firstAt: row.firstSuppressedAt ?? new Date(row.lastHitAt).toISOString(),
        lastAt: row.lastSuppressedAt ?? new Date(row.lastHitAt).toISOString(),
        lastIncidentId: row.lastIncidentId,
        severity: row.maxSeveritySuppressed ?? row.maxSeverityAlerted,
        ...(tokenLevel ? { sources: summariseSources(row.sources, row.sourceSeverity) } : {}),
        firstHitTags: row.firstHitTags,
      });
      // max_severity_alerted is kept: escalation is judged over the whole run.
      tx.update(alertThrottle)
        .set({
          windowStart: now,
          windowLenS: nextWindow(row.windowLenS),
          alerted: 0,
          suppressed: 0,
          maxSeveritySuppressed: null,
          firstSuppressedAt: null,
          lastSuppressedAt: null,
          sources: null,
          sourceSeverity: null,
          // The reopened window has had no hit yet.
          firstHitTags: [],
        })
        .where(key)
        .run();
    }
    return digests;
  }

  /**
   * The epoch ms the earliest window closes at (what `closeDue` would close
   * first), Infinity when there is none: two reads of one index each
   * (alert_throttle_window_end_idx, alert_throttle_quiet_idx).
   */
  earliestDue(tx: Pick<DbOrTx, "select">): number {
    const end = tx
      .select({ at: sql<number | null>`min(${alertThrottle.windowStart} + ${alertThrottle.windowLenS} * 1000)` })
      .from(alertThrottle)
      .get()?.at;
    const quiet = tx
      .select({ at: sql<number | null>`min(${alertThrottle.lastHitAt})` })
      .from(alertThrottle)
      .where(sql`${alertThrottle.suppressed} > 0`)
      .get()?.at;
    return Math.min(end ?? Infinity, quiet === null || quiet === undefined ? Infinity : quiet + QUIET_CLOSE_S * 1000);
  }

  private load(tx: DbOrTx, tokenId: string, source: string): Row | undefined {
    return tx.select().from(alertThrottle).where(rowKey(tokenId, source)).get();
  }

  /** First window: up to `limit` alerts. Any window: a hit more severe than any alerted. */
  private allows(row: Row, limit: number, severity: IncidentSeverity): boolean {
    return (
      (row.windowLenS === FIRST_WINDOW_S && row.alerted < limit) ||
      moreSevere(severity, row.maxSeverityAlerted)
    );
  }

  /**
   * Counts a suppressed hit; on the token-level row also counts it against
   * `source`, with the most severe hit of each source. At
   * MAX_TRACKED_SOURCES a new source is not tracked, unless its hit is more
   * severe than the least severe tracked one: then that one (fewest hits,
   * then the last address) gives up its place, so a key_used is never lost
   * among probes from many addresses.
   */
  private suppress(tx: DbOrTx, row: Row, hit: Hit, source: string | null): void {
    let sources = row.sources;
    let sourceSeverity = row.sourceSeverity;
    if (source !== null) {
      const counts = new Map(Object.entries(sources ?? {}));
      const severity = new Map(Object.entries(sourceSeverity ?? {}));
      const seen = counts.get(source);
      let track = seen !== undefined || counts.size < MAX_TRACKED_SOURCES;
      if (!track) {
        let least: { ip: string; rank: number; count: number } | null = null;
        for (const [ip, count] of counts) {
          const rank = sourceRank(sourceSeverity, ip);
          if (least === null || rank < least.rank || (rank === least.rank && (count < least.count || (count === least.count && ip > least.ip)))) {
            least = { ip, rank, count };
          }
        }
        if (least !== null && SEVERITY_RANK[hit.severity] > least.rank) {
          counts.delete(least.ip);
          severity.delete(least.ip);
          track = true;
        }
      }
      if (track) {
        counts.set(source, (seen ?? 0) + 1);
        severity.set(source, maxSeverity(severity.get(source) ?? null, hit.severity));
      }
      sources = Object.fromEntries(counts);
      sourceSeverity = Object.fromEntries(severity);
    }
    tx.update(alertThrottle)
      .set({
        suppressed: row.suppressed + 1,
        maxSeveritySuppressed: maxSeverity(row.maxSeveritySuppressed, hit.severity),
        firstSuppressedAt: row.firstSuppressedAt ?? new Date(hit.now).toISOString(),
        lastSuppressedAt: new Date(hit.now).toISOString(),
        lastHitAt: hit.now,
        lastIncidentId: hit.incidentId,
        sources,
        sourceSeverity,
        ...firstHitOf(row, hit),
      })
      .where(rowKey(row.tokenId, row.sourceIp))
      .run();
  }

  /**
   * Counts an alert on `row`, or opens a first window for `source` when there
   * is none. The hit postpones a quiet close (`lastHitAt`) but is not one the
   * digest reports: `lastIncidentId` keeps naming the last suppressed hit.
   */
  private recordAlert(tx: DbOrTx, row: Row | undefined, source: string, hit: Hit): void {
    if (!row) {
      tx.insert(alertThrottle)
        .values({
          tokenId: hit.tokenId,
          sourceIp: source,
          windowStart: hit.now,
          windowLenS: FIRST_WINDOW_S,
          alerted: 1,
          suppressed: 0,
          maxSeverityAlerted: hit.severity,
          lastHitAt: hit.now,
          lastIncidentId: hit.incidentId,
          firstHitTags: [...(hit.tokenTags ?? [])],
        })
        .run();
      return;
    }
    tx.update(alertThrottle)
      .set({
        alerted: row.alerted + 1,
        maxSeverityAlerted: maxSeverity(row.maxSeverityAlerted, hit.severity),
        lastHitAt: hit.now,
        ...firstHitOf(row, hit),
      })
      .where(rowKey(row.tokenId, row.sourceIp))
      .run();
  }
}
