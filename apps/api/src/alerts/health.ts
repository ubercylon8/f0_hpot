/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type Database from "better-sqlite3";
import {
  incidentSeveritySchema,
  SEVERITY_RANK,
  systemAlertCodeSchema,
  type IncidentSeverity,
  type SystemAlertCode,
  type TriggerEvent,
} from "@f0/deception-shared";
import { and, count, eq, exists, inArray, isNull, max, min, sql } from "drizzle-orm";
import type { Db } from "../db/index.js";
import { alertChannels, alertDeliveries, alerts, pipelineState } from "../db/schema.js";
import { newId } from "../ids.js";
import { enqueueAlert, type DbOrTx } from "./outbox.js";
import { channelsFor } from "./routing.js";

/** Consecutive failed attempts that make a channel `failing`. */
export const FAILING_THRESHOLD = 3;
/** Each `(code, subject)` system alert is raised at most once in this long. */
export const SYSTEM_ALERT_INTERVAL_MS = 3_600_000;
/** A recovering channel with more queued alerts than this gets one summary instead. */
export const BACKLOG_SUMMARY_THRESHOLD = 20;

/** Alert kinds a backlog summary may stand in for; system alerts are always sent. */
const SUMMARIZABLE = ["incident", "digest"] as const;
/** Tokens named in a backlog summary, most collapsed alerts first; the rest are counted. */
const SUMMARY_TOP_TOKENS = 5;

export interface SystemAlert {
  code: SystemAlertCode;
  subject: string;
  message: string;
  severity: IncidentSeverity;
  /** The channel the alert is about, which is not told. */
  excludeChannelId?: string;
  /** Sends to this channel alone, exempt from the hourly limit (`backlog_summary`). */
  onlyChannelId?: string;
  /**
   * Exempt from the hourly limit, which it neither reads nor writes: an
   * announcement of one change an operator made, each of which is told.
   */
  exempt?: true;
}

/** The `pipeline_state` key of the hourly limit on one `(code, subject)`. */
export function systemAlertLimitKey(code: SystemAlertCode, subject: string): string {
  return `system:${code}:${subject}`;
}

/**
 * The `pipeline_state` key that marks a channel's current failure as
 * announced (a `channel_failing` went out and no `channel_recovered` since).
 * Its value is the `failing_since` that was announced.
 */
export function announcedFailureKey(channelId: string): string {
  return `announced:channel_failing:${channelId}`;
}

/** Every `pipeline_state` key kept about one channel, for deleting it with the channel. */
export function channelStateKeys(channelId: string): string[] {
  return [
    ...systemAlertCodeSchema.options.map((code) => systemAlertLimitKey(code, channelId)),
    announcedFailureKey(channelId),
  ];
}

/** Expired alerts not yet counted in a raised `alerts_expired`. */
const UNREPORTED_EXPIRED_KEY = "unreported:alerts_expired";

/** Whether the hourly limit lets `(code, subject)` be raised at `now`. */
export function systemAlertDue(
  tx: Pick<Db, "select">,
  code: SystemAlertCode,
  subject: string,
  now: number,
): boolean {
  const last = tx
    .select({ value: pipelineState.value })
    .from(pipelineState)
    .where(eq(pipelineState.key, systemAlertLimitKey(code, subject)))
    .get();
  const lastAt = typeof last?.value === "string" ? Date.parse(last.value) : NaN;
  return !(Number.isFinite(lastAt) && now - lastAt < SYSTEM_ALERT_INTERVAL_MS);
}

/**
 * Enqueues a `system` alert to every enabled channel but `excludeChannelId`,
 * or to `onlyChannelId` alone. Returns the alert id, or `null` when the
 * `(code, subject)` was raised within the hour or no channel qualifies. The
 * hour is only counted from an alert that was enqueued.
 *
 * A `null` is a deferral, not a verdict: every caller keeps what it could
 * not say (spec §4.5) and calls again on a later attempt, report or tick
 * until the alert is actually raised.
 */
export function raiseSystemAlert(
  tx: DbOrTx,
  a: SystemAlert,
  now: Date,
  maxAgeHours: number,
): string | null {
  const nowIso = now.toISOString();
  const limitKey = systemAlertLimitKey(a.code, a.subject);
  const limited = a.onlyChannelId === undefined && a.exempt !== true;
  if (limited && !systemAlertDue(tx, a.code, a.subject, now.getTime())) return null;

  // The channel a backlog summary is about hears it whatever its filter says.
  const channelIds =
    a.onlyChannelId !== undefined
      ? tx
          .select({ id: alertChannels.id })
          .from(alertChannels)
          .where(and(eq(alertChannels.id, a.onlyChannelId), eq(alertChannels.enabled, true)))
          .all()
          .map((c) => c.id)
      : channelsFor(
          tx,
          { kind: "system", severity: a.severity },
          { throttleAllowed: true, ...(a.excludeChannelId ? { excludeChannelId: a.excludeChannelId } : {}) },
        );

  const id = newId("alr");
  const alertId = enqueueAlert(
    tx,
    {
      id,
      kind: "system",
      severity: a.severity,
      payload: {
        kind: "system",
        tokenId: "system",
        tokenType: "system",
        severity: a.severity,
        incidentId: id,
        seenAt: nowIso,
        receivedAt: nowIso,
        event: systemEvent(nowIso),
        system: { code: a.code, subject: a.subject, message: a.message },
      },
    },
    channelIds,
    now,
    maxAgeHours,
  );
  if (alertId && limited) {
    tx.insert(pipelineState)
      .values({ key: limitKey, value: nowIso, updatedAt: nowIso })
      .onConflictDoUpdate({ target: pipelineState.key, set: { value: nowIso, updatedAt: nowIso } })
      .run();
  }
  return alertId;
}

/**
 * Tracks channel health from the delivery worker's hooks (spec §4.5) and
 * collapses a recovering channel's backlog (§4.3). A channel is marked
 * `failing`, never disabled: `enabled` is the operator's alone. Each hook's
 * writes, including the system alerts it raises, commit together.
 *
 * System alerts are deferred, not dropped. What the other channels were
 * last told about a channel (its announced-failure marker) is brought in
 * line with its state on every attempt and on every check: a failure is
 * announced once it can be, and a recovery only after an announced
 * failure. Expired alerts not yet reported are kept as a count.
 */
export class ChannelHealth {
  private readonly now: () => number;

  constructor(
    private readonly db: Db,
    private readonly opts: { maxAgeHours: number; now?: () => number },
  ) {
    this.now = opts.now ?? Date.now;
  }

  /**
   * After each attempt; the worker has already written `failure_count`.
   * `error` is kept for the console (`last_error`); `reasonClass` is what
   * the system alerts say, so a receiver's own words never reach them.
   */
  onResult(channelId: string, ok: boolean, error?: string, reasonClass?: string): void {
    const now = new Date(this.now());
    const nowIso = now.toISOString();
    this.db.transaction((tx) => {
      const ch = tx.select().from(alertChannels).where(eq(alertChannels.id, channelId)).get();
      if (!ch) return;
      if (ok) {
        tx.update(alertChannels)
          .set({ lastSuccessAt: nowIso, failingSince: null })
          .where(eq(alertChannels.id, ch.id))
          .run();
        if (ch.failingSince !== null && ch.enabled) this.recover(tx, ch, now);
        if (ch.enabled) this.announce(tx, { ...ch, failingSince: null }, now);
        return;
      }
      const reason = error ?? "unknown error";
      const lastErrorClass = reasonClass ?? "other";
      const turnsFailing =
        ch.enabled && ch.failingSince === null && ch.failureCount >= FAILING_THRESHOLD;
      tx.update(alertChannels)
        .set({ lastError: reason, lastErrorClass, ...(turnsFailing ? { failingSince: nowIso } : {}) })
        .where(eq(alertChannels.id, ch.id))
        .run();
      if (ch.enabled) {
        this.announce(
          tx,
          { ...ch, lastError: reason, lastErrorClass, failingSince: turnsFailing ? nowIso : ch.failingSince },
          now,
        );
      }
    });
  }

  /**
   * Called every 15 s (JOB_CADENCE_MS.channelHealth, scheduler.ts): raises
   * what earlier attempts had to hold back (hourly limit, or no channel to
   * tell). The state is read first, so a check with nothing owed, or
   * nothing due yet, opens no transaction.
   */
  check(nowMs: number): void {
    const now = new Date(nowMs);
    const channels = this.db
      .select({ id: alertChannels.id, failingSince: alertChannels.failingSince })
      .from(alertChannels)
      .where(eq(alertChannels.enabled, true))
      .all();
    const announced = new Set(
      channels.length === 0
        ? []
        : this.db
            .select({ key: pipelineState.key })
            .from(pipelineState)
            .where(inArray(pipelineState.key, channels.map((c) => announcedFailureKey(c.id))))
            .all()
            .map((r) => r.key),
    );
    const owed = channels.filter((c) => {
      const told = announced.has(announcedFailureKey(c.id));
      if (c.failingSince !== null && !told) return systemAlertDue(this.db, "channel_failing", c.id, nowMs);
      if (c.failingSince === null && told) return systemAlertDue(this.db, "channel_recovered", c.id, nowMs);
      return false;
    });
    const expired = this.unreportedExpired(this.db);
    const expiredDue = expired > 0 && systemAlertDue(this.db, "alerts_expired", "outbox", nowMs);
    if (owed.length === 0 && !expiredDue) return;
    this.db.transaction((tx) => {
      for (const { id } of owed) {
        const ch = tx.select().from(alertChannels).where(eq(alertChannels.id, id)).get();
        if (ch?.enabled) this.announce(tx, ch, now);
      }
      if (expiredDue) this.reportExpired(tx, 0, now);
    });
  }

  /**
   * Brings what the other channels were told about `ch` in line with its
   * state: an unannounced failure raises `channel_failing`, an announced one
   * that has ended raises `channel_recovered`. Either is retried later when
   * held back.
   */
  private announce(tx: DbOrTx, ch: typeof alertChannels.$inferSelect, now: Date): void {
    const key = announcedFailureKey(ch.id);
    const marker = tx.select({ value: pipelineState.value }).from(pipelineState).where(eq(pipelineState.key, key)).get();
    const nowIso = now.toISOString();
    if (ch.failingSince !== null && !marker) {
      const queued =
        tx
          .select({ n: count() })
          .from(alertDeliveries)
          .where(
            and(
              eq(alertDeliveries.channelId, ch.id),
              inArray(alertDeliveries.status, ["pending", "sending"]),
            ),
          )
          .get()?.n ?? 0;
      const raised = raiseSystemAlert(
        tx,
        {
          code: "channel_failing",
          subject: ch.id,
          severity: "high",
          excludeChannelId: ch.id,
          // The class, never last_error: that can quote the receiver's reply.
          message: `Alert channel "${ch.label ?? ch.kind}" is failing: ${ch.lastErrorClass ?? "other"}. ${queued} alert(s) queued.`,
        },
        now,
        this.opts.maxAgeHours,
      );
      if (raised !== null) {
        tx.insert(pipelineState).values({ key, value: ch.failingSince, updatedAt: nowIso }).run();
      }
    } else if (ch.failingSince === null && marker) {
      const since = typeof marker.value === "string" ? marker.value : "an earlier failure";
      const raised = raiseSystemAlert(
        tx,
        {
          code: "channel_recovered",
          subject: ch.id,
          severity: "low",
          excludeChannelId: ch.id,
          message: `Alert channel "${ch.label ?? ch.kind}" is delivering again after failing since ${since}.`,
        },
        now,
        this.opts.maxAgeHours,
      );
      if (raised !== null) tx.delete(pipelineState).where(eq(pipelineState.key, key)).run();
    }
  }

  private unreportedExpired(tx: Pick<Db, "select">): number {
    const row = tx
      .select({ value: pipelineState.value })
      .from(pipelineState)
      .where(eq(pipelineState.key, UNREPORTED_EXPIRED_KEY))
      .get();
    return typeof row?.value === "number" && row.value > 0 ? row.value : 0;
  }

  /**
   * Adds `more` expired alerts to the unreported count and raises one
   * `alerts_expired` for the total; the count is kept when it is held back.
   */
  private reportExpired(tx: DbOrTx, more: number, now: Date): void {
    const total = this.unreportedExpired(tx) + more;
    if (total === 0) return;
    const raised = raiseSystemAlert(
      tx,
      {
        code: "alerts_expired",
        subject: "outbox",
        severity: "high",
        message: `${total} alert(s) expired undelivered.`,
      },
      now,
      this.opts.maxAgeHours,
    );
    const nowIso = now.toISOString();
    if (raised !== null) {
      tx.delete(pipelineState).where(eq(pipelineState.key, UNREPORTED_EXPIRED_KEY)).run();
    } else if (more > 0) {
      tx.insert(pipelineState)
        .values({ key: UNREPORTED_EXPIRED_KEY, value: total, updatedAt: nowIso })
        .onConflictDoUpdate({ target: pipelineState.key, set: { value: total, updatedAt: nowIso } })
        .run();
    }
  }

  /** A delivered backlog summary marks the backlog it stands for `summarized`. */
  onDelivered(deliveryId: string): void {
    const d = this.db
      .select({ kind: alerts.kind })
      .from(alertDeliveries)
      .innerJoin(alerts, eq(alerts.id, alertDeliveries.alertId))
      .where(eq(alertDeliveries.id, deliveryId))
      .get();
    if (d?.kind !== "system") return;
    this.db
      .update(alertDeliveries)
      .set({ status: "summarized", updatedAt: new Date(this.now()).toISOString() })
      .where(
        and(
          eq(alertDeliveries.summaryDeliveryId, deliveryId),
          eq(alertDeliveries.status, "pending"),
        ),
      )
      .run();
  }

  /**
   * Deliveries that expired: a dead summary hands its backlog back to the
   * queue, due now; expired alerts on enabled channels raise one
   * `alerts_expired`, or are counted towards the next one when it is held
   * back. Dead system alerts are not counted, so an undelivered
   * `alerts_expired` cannot raise another.
   */
  onDead(deliveryIds: string[]): void {
    if (deliveryIds.length === 0) return;
    const now = new Date(this.now());
    const nowIso = now.toISOString();
    this.db.transaction((tx) => {
      const rows = tx
        .select({ id: alertDeliveries.id, kind: alerts.kind, enabled: alertChannels.enabled })
        .from(alertDeliveries)
        .innerJoin(alerts, eq(alerts.id, alertDeliveries.alertId))
        .innerJoin(alertChannels, eq(alertChannels.id, alertDeliveries.channelId))
        .where(and(inArray(alertDeliveries.id, deliveryIds), eq(alertDeliveries.status, "dead")))
        .all();

      const systemIds = rows.filter((r) => r.kind === "system").map((r) => r.id);
      if (systemIds.length > 0) {
        tx.update(alertDeliveries)
          .set({ summaryDeliveryId: null, nextAttemptAt: nowIso, updatedAt: nowIso })
          .where(
            and(
              inArray(alertDeliveries.summaryDeliveryId, systemIds),
              eq(alertDeliveries.status, "pending"),
            ),
          )
          .run();
      }

      const expired = rows.filter((r) => r.kind !== "system" && r.enabled).length;
      if (expired === 0) return;
      this.reportExpired(tx, expired, now);
    });
  }

  /**
   * A failing channel delivered again. A backlog above the threshold is
   * parked behind one `backlog_summary` addressed to the channel itself (due
   * now, so it is sent next); the parked rows stay `pending`, not due before
   * they expire, until the summary is delivered or dies. The other channels
   * are told by `announce`, if they were told of the failure.
   */
  private recover(tx: DbOrTx, ch: typeof alertChannels.$inferSelect, now: Date): void {
    const nowIso = now.toISOString();
    const queuedHere = and(
      eq(alertDeliveries.channelId, ch.id),
      eq(alertDeliveries.status, "pending"),
      isNull(alertDeliveries.summaryDeliveryId),
    );
    const groups = tx
      .select({
        severity: alerts.severity,
        n: count(),
        first: min(alerts.createdAt),
        last: max(alerts.createdAt),
      })
      .from(alertDeliveries)
      .innerJoin(alerts, eq(alerts.id, alertDeliveries.alertId))
      .where(and(queuedHere, inArray(alerts.kind, [...SUMMARIZABLE])))
      .groupBy(alerts.severity)
      .all();
    const total = groups.reduce((sum, g) => sum + g.n, 0);

    // An every-incident channel drains its backlog one by one, whatever its length.
    if (ch.throttle && total > BACKLOG_SUMMARY_THRESHOLD) {
      const bySeverity = groups
        .map((g) => ({ ...g, severity: asSeverity(g.severity) }))
        .sort((x, y) => SEVERITY_RANK[y.severity] - SEVERITY_RANK[x.severity]);
      const top = bySeverity[0]?.severity ?? "low";
      const first = groups.map((g) => g.first ?? nowIso).sort()[0] ?? nowIso;
      const last = groups.map((g) => g.last ?? nowIso).sort().at(-1) ?? nowIso;
      const counts = bySeverity.map((g) => `${g.severity} ${g.n}`).join(", ");
      const byToken = tx
        .select({ tokenId: alerts.tokenId, n: count() })
        .from(alertDeliveries)
        .innerJoin(alerts, eq(alerts.id, alertDeliveries.alertId))
        .where(and(queuedHere, inArray(alerts.kind, [...SUMMARIZABLE])))
        .groupBy(alerts.tokenId)
        .all()
        .map((t) => ({ tokenId: t.tokenId ?? "-", n: t.n }))
        // Most collapsed alerts first; ties by token id.
        .sort((x, y) => y.n - x.n || (x.tokenId < y.tokenId ? -1 : x.tokenId > y.tokenId ? 1 : 0));
      const tokens =
        byToken
          .slice(0, SUMMARY_TOP_TOKENS)
          .map((t) => `${t.tokenId} ×${t.n}`)
          .join(", ") +
        (byToken.length > SUMMARY_TOP_TOKENS
          ? ` and ${byToken.length - SUMMARY_TOP_TOKENS} more token(s)`
          : "");
      const summaryAlertId = raiseSystemAlert(
        tx,
        {
          code: "backlog_summary",
          subject: ch.id,
          severity: top,
          onlyChannelId: ch.id,
          message:
            `${total} alert(s) queued while this channel was failing are summarized here ` +
            `instead of sent one by one (${counts}), raised ${first} to ${last}. ` +
            `Tokens: ${tokens}. See Alert deliveries in the console.`,
        },
        now,
        this.opts.maxAgeHours,
      );
      const summary =
        summaryAlertId === null
          ? undefined
          : tx
              .select({ id: alertDeliveries.id })
              .from(alertDeliveries)
              .where(eq(alertDeliveries.alertId, summaryAlertId))
              .get();
      if (summary) {
        tx.update(alertDeliveries)
          .set({
            summaryDeliveryId: summary.id,
            nextAttemptAt: sql`${alertDeliveries.expiresAt}`,
            // A parked row must not hold the summary back as a blocking head.
            blocking: 0,
            updatedAt: nowIso,
          })
          .where(
            and(
              queuedHere,
              exists(
                tx
                  .select({ one: sql`1` })
                  .from(alerts)
                  .where(
                    and(
                      eq(alerts.id, alertDeliveries.alertId),
                      inArray(alerts.kind, [...SUMMARIZABLE]),
                    ),
                  ),
              ),
            ),
          )
          .run();
      }
    }

  }
}

/**
 * Marks channels the pre-outbox circuit breaker turned off (disabled with
 * five or more failures). `migrate` runs it once, in the run that adds the
 * column; after that the mark is cleared only by enabling the channel.
 */
export function markLegacyBreakerDisabled(client: Database.Database): void {
  client
    .prepare(
      "UPDATE alert_channels SET legacy_breaker_disabled = 1 WHERE enabled = 0 AND failure_count >= 5",
    )
    .run();
}

/**
 * The event a system alert carries for senders that read legacy fields: the
 * synthetic shape the channel test button sends.
 */
function systemEvent(nowIso: string): TriggerEvent {
  return {
    kind: "http",
    tokenHint: "system",
    timestamp: nowIso,
    sourceIp: "127.0.0.1",
    http: { method: "GET", host: "system.tokens.invalid", path: "/system" },
  };
}

/** A stored alert's severity; a string no release wrote counts as `low`. */
function asSeverity(s: string): IncidentSeverity {
  const parsed = incidentSeveritySchema.safeParse(s);
  return parsed.success ? parsed.data : "low";
}
