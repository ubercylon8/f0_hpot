/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { IncidentBreadcrumb, IncidentSeverity, TriggerEvent } from "@f0/deception-shared";
import { and, eq, gte } from "drizzle-orm";
import type { Db } from "../db/index.js";
import { alertChannels, incidents, tokens } from "../db/schema.js";
import { openChannelConfig, SECRET_UNAVAILABLE } from "../sealed-columns.js";
import { SealError, type Sealer } from "../sealing.js";
import { redactEvent, redactStored } from "../vault.js";
import { enqueueAlert, type DbOrTx } from "./outbox.js";
import { channelsFor } from "./routing.js";
import { senders as defaultSenders } from "./senders.js";
import type { DigestSpec, ThrottleStore } from "./throttle.js";
import { SendError, stackFrames, unexpectedFailure, type AlertSender } from "./types.js";
import type { DeliveryWorker } from "./worker.js";

/** What ingest knows about an incident when it records it. */
export interface IncidentAlert {
  incidentId: string;
  tokenId: string;
  tokenType: string;
  severity: IncidentSeverity;
  sourceIp: string | null;
  seenAt: string;
  receivedAt: string;
  event: Record<string, unknown>;
  /** The agent that reported the incident, when it came through the agent path. */
  agent?: { id: string; hostname: string };
  /** The breadcrumb its captured credential came from (breadcrumbs/attribute.ts). */
  breadcrumb?: IncidentBreadcrumb;
}

/**
 * How long a breadcrumb, once alerted on a token, is left to the throttle
 * there: an hour, the throttle's longest window (WINDOW_STEPS_S).
 */
export const BREADCRUMB_ALERT_WINDOW_MS = 3_600_000;

/**
 * Turns incidents into alerts in the outbox (spec §4.3–4.4). Ingest calls
 * `recordIncident` inside its transaction, so the incident, the throttle
 * decision and the alert commit together; the delivery worker sends them.
 */
export class AlertPipeline {
  private readonly now: () => number;
  private readonly senders: Record<string, AlertSender>;

  constructor(
    private readonly db: Db,
    private readonly worker: DeliveryWorker,
    private readonly throttle: ThrottleStore,
    private readonly opts: {
      maxAgeHours: number;
      now?: () => number;
      senders?: Record<string, AlertSender>;
      /** Opens the channel's secret fields for a test send. */
      sealer: Sealer;
    },
  ) {
    this.now = opts.now ?? Date.now;
    this.senders = opts.senders ?? defaultSenders;
  }

  /**
   * Takes the throttle decision for an incident and, when it alerts, enqueues
   * an `incident` alert to the channels routing picks (§4.6): every matching
   * every-incident channel always, throttled ones only on an "alert" verdict.
   * Due windows are closed first, so one that expired between worker ticks
   * cannot suppress this hit. Everything is written through `tx`.
   */
  recordIncident(tx: DbOrTx, inc: IncidentAlert): { throttled: boolean } {
    const now = this.now();
    this.closeDueWindows(tx, now);
    const { alert } = this.throttle.decide(tx, {
      tokenId: inc.tokenId,
      sourceIp: inc.sourceIp,
      severity: inc.severity,
      incidentId: inc.incidentId,
      now,
      force: inc.breadcrumb !== undefined && this.breadcrumbIsNew(tx, inc.tokenId, inc.breadcrumb.id, now),
    });
    const channelIds = channelsFor(
      tx,
      { kind: "incident", severity: inc.severity, tokenType: inc.tokenType, tokenId: inc.tokenId },
      { throttleAllowed: alert },
    );
    if (channelIds.length > 0) {
      enqueueAlert(
        tx,
        {
          kind: "incident",
          incidentId: inc.incidentId,
          tokenId: inc.tokenId,
          severity: inc.severity,
          payload: {
            kind: "incident",
            incidentId: inc.incidentId,
            tokenId: inc.tokenId,
            tokenType: inc.tokenType,
            severity: inc.severity,
            seenAt: inc.seenAt,
            receivedAt: inc.receivedAt,
            event: inc.event as TriggerEvent,
            ...(inc.agent ? { agent: inc.agent } : {}),
            ...(inc.breadcrumb ? { breadcrumb: inc.breadcrumb } : {}),
          },
        },
        channelIds,
        new Date(now),
        this.opts.maxAgeHours,
      );
    }
    return { throttled: !alert };
  }

  /**
   * Whether no incident naming breadcrumb `breadcrumbId` has alerted on
   * `tokenId` within BREADCRUMB_ALERT_WINDOW_MS: then this one alerts
   * whatever the throttle holds (ThrottleStore.decide, `force`), so a burst
   * already throttled on the token or its source does not hide the first
   * use of a breadcrumb's credential. One indexed lookup. The alerts this
   * adds are bounded by the breadcrumbs an operator planted, not by what a
   * client sends: at most one per breadcrumb, per token, per hour (a
   * password match is also `critical`, which the throttle lets through
   * once per window anyway).
   */
  private breadcrumbIsNew(tx: DbOrTx, tokenId: string, breadcrumbId: string, now: number): boolean {
    const since = new Date(now - BREADCRUMB_ALERT_WINDOW_MS).toISOString();
    const earlier = tx
      .select({ id: incidents.id })
      .from(incidents)
      .where(
        and(
          eq(incidents.breadcrumbId, breadcrumbId),
          eq(incidents.tokenId, tokenId),
          eq(incidents.throttled, false),
          gte(incidents.receivedAt, since),
        ),
      )
      .limit(1)
      .get();
    return earlier === undefined;
  }

  /** Closes the throttle windows due at `now` and enqueues their digests. */
  sweep(now: number): void {
    this.db.transaction((tx) => this.closeDueWindows(tx, now));
  }

  /** Call once the ingest transaction has committed. */
  afterCommit(): void {
    this.worker.nudge();
  }

  /**
   * Sends a sample alert to one channel now, outside the outbox: nothing is
   * recorded and the channel's health is untouched. Throws what the sender
   * throws, or an Error saying the stored secret could not be opened.
   */
  async testChannel(channelId: string): Promise<void> {
    const channel = this.db
      .select()
      .from(alertChannels)
      .where(eq(alertChannels.id, channelId))
      .get();
    if (!channel) throw new Error("channel not found");
    const sender = this.senders[channel.kind];
    if (!sender) throw new Error(`unknown channel kind: ${channel.kind}`);
    let config: Record<string, unknown>;
    try {
      config = openChannelConfig(this.opts.sealer, channel.id, channel.config as Record<string, unknown>);
    } catch (err) {
      if (err instanceof SealError) {
        // The SealError names table, column and row id, never a value.
        console.warn(`channel test of ${channel.id} failed: ${err.message}`);
        throw new Error(SECRET_UNAVAILABLE);
      }
      throw err;
    }
    const nowIso = new Date(this.now()).toISOString();
    const event: TriggerEvent = {
      kind: "http",
      tokenHint: "test00000000",
      timestamp: nowIso,
      sourceIp: "127.0.0.1",
      http: { method: "GET", host: "test.tokens.invalid", path: "/test" },
    };
    const alert = {
      alertId: "test",
      kind: "incident",
      receivedAt: nowIso,
      tokenId: "test00000000",
      tokenType: "test",
      severity: "low",
      incidentId: "test",
      seenAt: nowIso,
      // A sample event, sent as every alert is: through the vault's redaction.
      event: redactEvent(event) as TriggerEvent,
    } as const;
    try {
      await sender.send(config, alert);
    } catch (err) {
      if (err instanceof SendError) throw err;
      // As in the worker: an unexpected exception's message is not returned or logged.
      console.error(`channel test of ${channel.id} failed unexpectedly: ${unexpectedFailure(channel.kind, err)}\n${stackFrames(err)}`);
      throw new Error(unexpectedFailure(channel.kind, err));
    }
  }

  private closeDueWindows(tx: DbOrTx, now: number): void {
    const due = this.throttle.closeDue(tx, now);
    if (due.length === 0) return;
    for (const spec of due) this.enqueueDigest(tx, spec, now);
  }

  /**
   * One `digest` alert. Its legacy fields describe the latest suppressed
   * incident; a token that no longer exists gets no digest.
   */
  private enqueueDigest(tx: DbOrTx, spec: DigestSpec, now: number): void {
    const token = tx
      .select({ type: tokens.type })
      .from(tokens)
      .where(eq(tokens.id, spec.tokenId))
      .get();
    if (!token) return;
    const channelIds = channelsFor(
      tx,
      { kind: "digest", severity: spec.severity, tokenType: token.type, tokenId: spec.tokenId },
      { throttleAllowed: true },
    );
    if (channelIds.length === 0) return;
    const last = tx
      .select({ event: incidents.event, seenAt: incidents.seenAt, receivedAt: incidents.receivedAt })
      .from(incidents)
      .where(eq(incidents.id, spec.lastIncidentId))
      .get();
    enqueueAlert(
      tx,
      {
        kind: "digest",
        incidentId: spec.lastIncidentId,
        tokenId: spec.tokenId,
        severity: spec.severity,
        payload: {
          kind: "digest",
          incidentId: spec.lastIncidentId,
          tokenId: spec.tokenId,
          tokenType: token.type,
          severity: spec.severity,
          seenAt: last?.seenAt ?? spec.lastAt,
          receivedAt: last?.receivedAt ?? spec.lastAt,
          // The incident may predate the vault: its stored event can still
          // hold a captured credential, which a digest must not carry.
          event: (last ? redactStored(last.event) : {}) as TriggerEvent,
          digest: {
            suppressedCount: spec.suppressedCount,
            firstAt: spec.firstAt,
            lastAt: spec.lastAt,
            ...(spec.sources ? { sources: spec.sources } : {}),
          },
        },
      },
      channelIds,
      new Date(now),
      this.opts.maxAgeHours,
    );
  }
}
