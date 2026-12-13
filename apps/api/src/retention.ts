/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, eq, inArray, lt, notExists, sql } from "drizzle-orm";
import type { DbOrTx } from "./alerts/outbox.js";
import { recordAudit, SYSTEM_ACTOR } from "./audit.js";
import { StartupError } from "./auth.js";
import { truncateWal, type Db } from "./db/index.js";
import { alertDeliveries, alerts, auditLog, incidents, incidentSecrets, pipelineState, sessions } from "./db/schema.js";
import { recountGroups } from "./triage/groups.js";

/**
 * The retention sweep (spec §4.5): how long sensitive data lives. Captured
 * credential values go after F0_CREDENTIAL_RETENTION_DAYS (their incident
 * keeps a `captured` entry marked `expired`), incidents after
 * F0_INCIDENT_RETENTION_DAYS, audit rows after F0_AUDIT_RETENTION_DAYS, and
 * expired console sessions always. `0` keeps.
 *
 * Every time compared here is ISO-8601 text written by toISOString()
 * (`incident_secrets.created_at`, `incidents.received_at` and `seen_at`,
 * `audit_log.at`, `sessions.expires_at`): fixed width, UTC, so text order is
 * time order, and the cutoff is compared in that form. A row exactly at the
 * cutoff is kept.
 */

/** The sweep runs at most once in this long. */
export const RETENTION_INTERVAL_MS = 3_600_000;
/** Rows one transaction deletes, at most. */
export const RETENTION_BATCH = 1000;
/** `pipeline_state` key holding the time of the last run (ISO text). */
export const RETENTION_LAST_KEY = "retention:last";

const DAY_MS = 86_400_000;

export interface RetentionConfig {
  credentialDays: number;
  incidentDays: number;
  auditDays: number;
}

export interface RetentionResult {
  secrets: number;
  incidents: number;
  audit: number;
  sessions: number;
}

export interface RetentionLog {
  info(message: string): void;
  error(message: string): void;
}

/** A whole number of days ≥ 0 from `name`; unset or empty is `fallback`. */
function days(env: NodeJS.ProcessEnv, name: string, fallback: number): number {
  const raw = env[name]?.trim();
  if (raw === undefined || raw === "") return fallback;
  const n = /^\d+$/.test(raw) ? Number(raw) : NaN;
  if (!Number.isSafeInteger(n)) {
    throw new StartupError(`${name} must be a whole number of days, 0 or more (0 keeps everything).`);
  }
  return n;
}

/** The retention in effect. Throws StartupError naming the variable whose value is not a whole number ≥ 0. */
export function retentionConfig(env: NodeJS.ProcessEnv): RetentionConfig {
  return {
    credentialDays: days(env, "F0_CREDENTIAL_RETENTION_DAYS", 30),
    incidentDays: days(env, "F0_INCIDENT_RETENTION_DAYS", 0),
    auditDays: days(env, "F0_AUDIT_RETENTION_DAYS", 365),
  };
}

/** The cutoff for keeping `keepDays` days at `now`, or null when nothing is to go (0 keeps). */
function cutoff(now: number, keepDays: number): string | null {
  if (keepDays === 0) return null;
  const ms = now - keepDays * DAY_MS;
  // Earlier than any stored row (and than the range of a Date).
  if (!(ms >= 0)) return null;
  return new Date(ms).toISOString();
}

const errorClass = (err: unknown) => (err instanceof Error ? err.name : typeof err);

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * Deletes what has outlived its retention. `run` takes the time as a
 * parameter and never reads the clock.
 */
export class RetentionSweep {
  /** The first runIfDue after a start runs, so a changed retention applies at once. */
  private ranSinceStart = false;
  /** A truncating checkpoint was blocked; the next run tries again. */
  private checkpointOwed = false;

  constructor(
    private readonly db: Db,
    private readonly config: RetentionConfig,
    private readonly log: RetentionLog = console,
  ) {}

  /**
   * Runs the sweep when it is due: on the first call after a start, and
   * then once RETENTION_INTERVAL_MS has passed since the last run recorded
   * in `pipeline_state` (RETENTION_LAST_KEY). A recorded time in the future
   * (the clock went back) is due at once. The run's time is recorded before
   * it runs, so a run that fails is not retried before the next interval.
   * Returns null when it is not due.
   */
  runIfDue(now: number): RetentionResult | null {
    if (this.ranSinceStart && !this.due(now)) return null;
    this.ranSinceStart = true;
    const nowIso = new Date(now).toISOString();
    this.db
      .insert(pipelineState)
      .values({ key: RETENTION_LAST_KEY, value: nowIso, updatedAt: nowIso })
      .onConflictDoUpdate({ target: pipelineState.key, set: { value: nowIso, updatedAt: nowIso } })
      .run();
    return this.run(now);
  }

  private due(now: number): boolean {
    const row = this.db
      .select({ value: pipelineState.value })
      .from(pipelineState)
      .where(eq(pipelineState.key, RETENTION_LAST_KEY))
      .get();
    const last = typeof row?.value === "string" ? Date.parse(row.value) : NaN;
    if (!Number.isFinite(last) || last > now) return true;
    return now - last >= RETENTION_INTERVAL_MS;
  }

  /**
   * One sweep. Each kind is deleted in transactions of at most
   * RETENTION_BATCH rows, repeated until one deletes fewer; a kind that
   * fails is logged once (kind and error class) and the others still run,
   * its count holding the batches committed before the failure.
   *
   * - Secrets by `created_at`; in the same transaction the `captured` entry
   *   of each deleted value is marked `expired: true` in its incident's event.
   * - Incidents by `received_at` (`seen_at` for rows from before that
   *   column), skipping any with an alert still `pending` or `sending` to a
   *   channel; an incident's alerts (its own and digests naming it) are
   *   deleted with it, their deliveries and its secrets by cascade; the
   *   groups they were in are counted again from what is left, and a group
   *   left empty is deleted.
   * - Audit rows by `at`.
   * - Sessions whose `expires_at` has passed.
   *
   * A run that deleted a row writes one `system.retention` audit row after
   * its deletions (so an audit pass cannot take it). A run that deleted a
   * credential value or an incident then empties the WAL (a truncating
   * checkpoint, outside any transaction), so the deleted rows' old pages do
   * not stay in it; secure_delete has already zeroed them in the file.
   */
  run(now: number): RetentionResult {
    const result: RetentionResult = { secrets: 0, incidents: 0, audit: 0, sessions: 0 };
    const failed: (keyof RetentionResult)[] = [];
    const pass = (kind: keyof RetentionResult, before: string | null, batch: (tx: DbOrTx, before: string) => number) => {
      if (before === null) return;
      try {
        for (;;) {
          const n = this.db.transaction((tx) => batch(tx, before));
          result[kind] += n;
          if (n < RETENTION_BATCH) return;
        }
      } catch (err) {
        failed.push(kind);
        this.log.error(`Retention sweep: the ${kind} pass failed (${errorClass(err)}); the other kinds still ran.`);
      }
    };

    pass("secrets", cutoff(now, this.config.credentialDays), (tx, before) => this.secretsBatch(tx, before));
    pass("incidents", cutoff(now, this.config.incidentDays), (tx, before) => incidentsBatch(tx, before));
    pass("audit", cutoff(now, this.config.auditDays), auditBatch);
    pass("sessions", new Date(now).toISOString(), sessionsBatch);

    const deleted = result.secrets + result.incidents + result.audit + result.sessions;
    if (deleted > 0) {
      this.log.info(
        `Retention sweep deleted ${result.secrets} credential value(s), ${result.incidents} incident(s), ` +
          `${result.audit} audit row(s) and ${result.sessions} expired session(s).`,
      );
      try {
        recordAudit(
          this.db,
          {
            actor: SYSTEM_ACTOR,
            action: "system.retention",
            outcome: failed.length > 0 ? "error" : "ok",
            detail: {
              ...result,
              credentialDays: this.config.credentialDays,
              incidentDays: this.config.incidentDays,
              auditDays: this.config.auditDays,
            },
          },
          new Date(now),
        );
      } catch (err) {
        this.log.error(`Retention sweep: its audit row could not be written (${errorClass(err)}).`);
      }
    }
    if (result.secrets + result.incidents > 0) this.checkpointOwed = true;
    if (this.checkpointOwed) this.checkpoint();
    return result;
  }

  private checkpoint(): void {
    try {
      this.checkpointOwed = !truncateWal(this.db);
      if (this.checkpointOwed) {
        this.log.info("Retention sweep: the WAL checkpoint was blocked by a reader; the next run tries again.");
      }
    } catch (err) {
      this.log.error(`Retention sweep: the WAL checkpoint failed (${errorClass(err)}); the next run tries again.`);
    }
  }

  /** One batch of credential values, oldest first, and the marks on their entries. */
  private secretsBatch(tx: DbOrTx, before: string): number {
    const rows = tx
      .select({ id: incidentSecrets.id, incidentId: incidentSecrets.incidentId, name: incidentSecrets.name })
      .from(incidentSecrets)
      .where(lt(incidentSecrets.createdAt, before))
      .orderBy(asc(incidentSecrets.createdAt), asc(incidentSecrets.id))
      .limit(RETENTION_BATCH)
      .all();
    if (rows.length === 0) return 0;
    tx.delete(incidentSecrets)
      .where(inArray(incidentSecrets.id, rows.map((r) => r.id)))
      .run();
    const names = new Map<string, Set<string>>();
    for (const r of rows) names.set(r.incidentId, (names.get(r.incidentId) ?? new Set()).add(r.name));
    for (const [incidentId, expired] of names) this.markExpired(tx, incidentId, expired);
    return rows.length;
  }

  /**
   * Marks the `captured` entries named in `expired` with `expired: true`.
   * The event is read as text: an event the API cannot parse keeps its
   * entries unmarked (its value is deleted all the same) and is logged by id.
   */
  private markExpired(tx: DbOrTx, incidentId: string, expired: Set<string>): void {
    const row = tx.get<{ event: string } | undefined>(sql`SELECT event FROM incidents WHERE id = ${incidentId}`);
    if (!row) return;
    let event: unknown;
    try {
      event = JSON.parse(row.event);
    } catch {
      this.log.error(`Retention sweep: incident ${incidentId}'s event is not JSON; its captured entries are left unmarked.`);
      return;
    }
    if (!isPlainObject(event) || !Array.isArray(event["captured"])) return;
    let changed = false;
    const captured = event["captured"].map((entry: unknown) => {
      if (!isPlainObject(entry) || typeof entry["name"] !== "string" || !expired.has(entry["name"])) return entry;
      changed = true;
      return { ...entry, expired: true };
    });
    if (changed) tx.update(incidents).set({ event: { ...event, captured } }).where(eq(incidents.id, incidentId)).run();
  }
}

/** One batch of incidents received before `before` with no alert still being delivered. */
function incidentsBatch(tx: DbOrTx, before: string): number {
  // Driven from the incident: its alerts by alerts_incident_idx, their
  // deliveries by alert_deliveries_alert_idx. The unary + keeps the planner
  // off the status indexes, which would walk every pending or sending
  // delivery for each candidate incident.
  const inDelivery = tx
    .select({ one: sql`1` })
    .from(alerts)
    .innerJoin(alertDeliveries, eq(alertDeliveries.alertId, alerts.id))
    .where(
      and(eq(alerts.incidentId, incidents.id), inArray(sql`+${alertDeliveries.status}`, ["pending", "sending"])),
    );
  const ids = tx
    .select({ id: incidents.id })
    .from(incidents)
    .where(and(lt(sql`coalesce(${incidents.receivedAt}, ${incidents.seenAt})`, before), notExists(inDelivery)))
    .orderBy(asc(incidents.id))
    .limit(RETENTION_BATCH)
    .all()
    .map((r) => r.id);
  if (ids.length === 0) return 0;
  const groupIds = tx
    .selectDistinct({ groupId: incidents.groupId })
    .from(incidents)
    .where(inArray(incidents.id, ids))
    .all()
    .flatMap((r) => (r.groupId === null ? [] : [r.groupId]));
  // Deliveries go with their alert, secrets with their incident (ON DELETE CASCADE).
  tx.delete(alerts).where(inArray(alerts.incidentId, ids)).run();
  tx.delete(incidents).where(inArray(incidents.id, ids)).run();
  recountGroups(tx, groupIds);
  return ids.length;
}

function auditBatch(tx: DbOrTx, before: string): number {
  // Oldest first, in the order of audit_log_at_idx, so the batch is read
  // from that index instead of a scan of the whole table.
  const batch = tx
    .select({ id: auditLog.id })
    .from(auditLog)
    .where(lt(auditLog.at, before))
    .orderBy(asc(auditLog.at), asc(auditLog.id))
    .limit(RETENTION_BATCH);
  return tx.delete(auditLog).where(inArray(auditLog.id, batch)).run().changes;
}

function sessionsBatch(tx: DbOrTx, now: string): number {
  const batch = tx
    .select({ idHash: sessions.idHash })
    .from(sessions)
    .where(lt(sessions.expiresAt, now))
    .limit(RETENTION_BATCH);
  return tx.delete(sessions).where(inArray(sessions.idHash, batch)).run().changes;
}
