/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type Database from "better-sqlite3";
import type { IncidentSeverity, SystemAlertCode, TriggerEvent } from "@f0/deception-shared";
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
const SEVERITY_RANK: Record<IncidentSeverity, number> = { low: 0, medium: 1, high: 2 };

export interface SystemAlert {
  code: SystemAlertCode;
  subject: string;
  message: string;
  severity: IncidentSeverity;
  /** The channel the alert is about, which is not told. */
  excludeChannelId?: string;
  /** Sends to this channel alone, exempt from the hourly limit (`backlog_summary`). */
  onlyChannelId?: string;
}

/**
 * Enqueues a `system` alert to every enabled channel but `excludeChannelId`,
 * or to `onlyChannelId` alone. Returns the alert id, or `null` when the
 * `(code, subject)` was raised within the hour or no channel qualifies. The
 * hour is only counted from an alert that was enqueued, so one raised while
 * there was nobody to tell is raised again once there is.
 */
export function raiseSystemAlert(
  tx: DbOrTx,
  a: SystemAlert,
  now: Date,
  maxAgeHours: number,
): string | null {
  const nowIso = now.toISOString();
  const limitKey = `system:${a.code}:${a.subject}`;
  const limited = a.onlyChannelId === undefined;
  if (limited) {
    const last = tx
      .select({ value: pipelineState.value })
      .from(pipelineState)
      .where(eq(pipelineState.key, limitKey))
      .get();
    const lastAt = typeof last?.value === "string" ? Date.parse(last.value) : NaN;
    if (Number.isFinite(lastAt) && now.getTime() - lastAt < SYSTEM_ALERT_INTERVAL_MS) return null;
  }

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
 */
export class ChannelHealth {
  private readonly now: () => number;

  constructor(
    private readonly db: Db,
    private readonly opts: { maxAgeHours: number; now?: () => number },
  ) {
    this.now = opts.now ?? Date.now;
  }

  /** After each attempt; the worker has already written `failure_count`. */
  onResult(channelId: string, ok: boolean, error?: string): void {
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
        return;
      }
      const reason = error ?? "unknown error";
      const turnsFailing =
        ch.enabled && ch.failingSince === null && ch.failureCount >= FAILING_THRESHOLD;
      tx.update(alertChannels)
        .set(turnsFailing ? { lastError: reason, failingSince: nowIso } : { lastError: reason })
        .where(eq(alertChannels.id, ch.id))
        .run();
      if (!turnsFailing) return;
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
      raiseSystemAlert(
        tx,
        {
          code: "channel_failing",
          subject: ch.id,
          severity: "high",
          excludeChannelId: ch.id,
          message: `Alert channel "${ch.label ?? ch.kind}" is failing: ${reason}. ${queued} alert(s) queued.`,
        },
        now,
        this.opts.maxAgeHours,
      );
    });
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
   * `alerts_expired`. Dead system alerts are not counted, so an undelivered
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
      raiseSystemAlert(
        tx,
        {
          code: "alerts_expired",
          subject: "outbox",
          severity: "high",
          message: `${expired} alert(s) expired undelivered.`,
        },
        now,
        this.opts.maxAgeHours,
      );
    });
  }

  /**
   * A failing channel delivered again. A backlog above the threshold is
   * parked behind one `backlog_summary` addressed to the channel itself (due
   * now, so it is sent next); the parked rows stay `pending`, not due before
   * they expire, until the summary is delivered or dies. Then the other
   * channels are told.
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

    raiseSystemAlert(
      tx,
      {
        code: "channel_recovered",
        subject: ch.id,
        severity: "low",
        excludeChannelId: ch.id,
        message: `Alert channel "${ch.label ?? ch.kind}" is delivering again after failing since ${ch.failingSince}.`,
      },
      now,
      this.opts.maxAgeHours,
    );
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

function asSeverity(s: string): IncidentSeverity {
  return s === "high" || s === "medium" ? s : "low";
}
