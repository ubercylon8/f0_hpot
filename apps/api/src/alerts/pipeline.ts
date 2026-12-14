/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { normalizeTags, type IncidentBreadcrumb, type IncidentSeverity, type TriggerEvent } from "@f0/deception-shared";
import { isIP } from "node:net";
import { and, eq, gte, sql } from "drizzle-orm";
import type { Db } from "../db/index.js";
import { alertChannels, incidents, tokens } from "../db/schema.js";
import { openChannelConfig, SECRET_UNAVAILABLE } from "../sealed-columns.js";
import { SealError, type Sealer } from "../sealing.js";
import { redactEvent, redactStored } from "../vault.js";
import { incidentTechniques } from "../attack.js";
import { raiseSystemAlert, type SystemAlert } from "./health.js";
import { enqueueAlert, type DbOrTx } from "./outbox.js";
import { channelsFor } from "./routing.js";
import { senders as defaultSenders } from "./senders.js";
import { HIT_DUE_AFTER_MS, type DigestSpec, type ThrottleStore } from "./throttle.js";
import { SendError, stackFrames, unexpectedFailure, type AlertSender } from "./types.js";
import type { DeliveryWorker } from "./worker.js";

/** What ingest knows about an incident when it records it. */
export interface IncidentAlert {
  incidentId: string;
  tokenId: string;
  tokenType: string;
  /** The token's config, for the incident's ATT&CK techniques only (attack.ts); the payload carries none. */
  tokenConfig: unknown;
  /** The token's tags, for routing only (`filter.tags`); the payload carries none. */
  tokenTags: readonly string[];
  severity: IncidentSeverity;
  sourceIp: string | null;
  seenAt: string;
  receivedAt: string;
  event: Record<string, unknown>;
  /** The agent that reported the incident, when it came through the agent path. */
  agent?: { id: string; hostname: string };
  /** The breadcrumb its captured credential, or its used cloud key, came from (breadcrumbs/attribute.ts). */
  breadcrumb?: IncidentBreadcrumb;
  /**
   * A cloud token's `key_used`: its cloud's own event, posted by the
   * gateway with the token's ingest secret (routes/tokens.ts). Nothing else
   * sets it.
   */
  keyUsed?: boolean;
}

/**
 * How long a breadcrumb's proved password, once alerted on a token, is left
 * to the throttle there: an hour, the throttle's longest window (WINDOW_STEPS_S).
 */
export const BREADCRUMB_ALERT_WINDOW_MS = 3_600_000;

/**
 * The incidents that alerted on `tokenId` within BREADCRUMB_ALERT_WINDOW_MS
 * of `now` with breadcrumb `breadcrumbId`'s password proved (at most one
 * read). The first three terms and the range on received_at are those of
 * incidents_breadcrumb_alerted_idx; the match is checked on the rows the
 * index reaches, which are alerted ones only, so as many as the throttle
 * let through in that hour however many hits were suppressed.
 */
export function breadcrumbAlertedQuery(tx: DbOrTx, tokenId: string, breadcrumbId: string, now: number) {
  const since = new Date(now - BREADCRUMB_ALERT_WINDOW_MS).toISOString();
  return tx
    .select({ id: incidents.id })
    .from(incidents)
    .where(
      and(
        eq(incidents.breadcrumbId, breadcrumbId),
        eq(incidents.tokenId, tokenId),
        eq(incidents.throttled, false),
        gte(incidents.receivedAt, since),
        sql`json_extract(${incidents.breadcrumb}, '$.match') = 'password'`,
      ),
    )
    .limit(1);
}

/**
 * Whether breadcrumb `breadcrumbId`'s password, proved on `tokenId`, has
 * alerted there within BREADCRUMB_ALERT_WINDOW_MS. When it has not, a new
 * proof alerts whatever the throttle holds (ThrottleStore.decide, `force`),
 * so a burst already throttled on the token or its source does not hide the
 * first use of a breadcrumb's password. Only a proof: a user name match
 * (`likely`) is the throttle's like any other hit, since a blind spray of
 * common names would otherwise page, naming the planting host. The alerts
 * this adds are bounded by the breadcrumbs an operator planted, not by what
 * a client sends: at most one per breadcrumb, per token, per hour.
 */
export function breadcrumbAlertedRecently(tx: DbOrTx, tokenId: string, breadcrumbId: string, now: number): boolean {
  return breadcrumbAlertedQuery(tx, tokenId, breadcrumbId, now).get() !== undefined;
}

/**
 * The most `key_used` incidents on one token that are forced past the
 * throttle in BREADCRUMB_ALERT_WINDOW_MS (an hour): 10. Past it, a use is
 * the throttle's like any other hit, and the token's digest counts it with
 * the number of sources. Anyone who holds the ingest secret can state any
 * address, and a rotating IPv6 prefix gives a new one each time: without a
 * ceiling every use would page, and write a throttle row of its own.
 */
export const KEY_USED_FORCED_PER_HOUR = 10;

/** An IPv6 literal's eight groups, or null (an IPv4 tail is two groups). */
function ipv6Groups(text: string): number[] | null {
  let s = text.toLowerCase();
  const extra: number[] = [];
  const tail = /(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (tail) {
    const [a, b, c, d] = tail.slice(1).map(Number) as [number, number, number, number];
    extra.push((a << 8) | b, (c << 8) | d);
    s = s.slice(0, s.length - tail[0].length);
    if (s.endsWith(":") && !s.endsWith("::")) s = s.slice(0, -1);
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const part = (h: string) => (h === "" ? [] : h.split(":").map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN)));
  const head = part(halves[0] ?? "");
  const rest = [...(halves.length === 2 ? part(halves[1] ?? "") : []), ...extra];
  const fill = 8 - head.length - rest.length;
  if (halves.length === 1 ? fill !== 0 : fill < 1) return null;
  const groups = [...head, ...Array<number>(Math.max(0, fill)).fill(0), ...rest];
  return groups.length === 8 && groups.every((g) => Number.isInteger(g)) ? groups : null;
}

/**
 * The source a `key_used` from `ip` counts as for the once-per-source rule:
 * an IPv6 address's /64 (one host or network gets many addresses in one),
 * an IPv4 address written as IPv6 (`::ffff:a.b.c.d`) its IPv4 address, any
 * other text itself; null (no address stated) is one source, unknown.
 */
export function addressSource(ip: string | null): string | null {
  if (ip === null || isIP(ip) !== 6) return ip;
  const g = ipv6Groups(ip);
  if (g === null) return ip;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    const [hi = 0, lo = 0] = g.slice(6);
    return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  }
  return `${g
    .slice(0, 4)
    .map((x) => x.toString(16).padStart(4, "0"))
    .join(":")}::/64`;
}

/**
 * The `key_used` incidents that alerted on `tokenId` within
 * BREADCRUMB_ALERT_WINDOW_MS of `now`, by received time (an event's own
 * time can be days back): their source addresses, at most
 * KEY_USED_FORCED_PER_HOUR. The severity and alerted terms are the literal
 * ones of incidents_key_used_window_idx (a key_used is always critical), and
 * token and the range on received_at its columns, so the index reaches only
 * the critical incidents that alerted on this token in the hour, however
 * many probes were recorded. The outcome is checked on those rows; text
 * SQLite cannot read as JSON is none, never an error.
 */
export function keyUsedAlertedQuery(tx: DbOrTx, tokenId: string, now: number) {
  const since = new Date(now - BREADCRUMB_ALERT_WINDOW_MS).toISOString();
  return tx
    .select({ sourceIp: incidents.sourceIp })
    .from(incidents)
    .where(
      and(
        eq(incidents.tokenId, tokenId),
        gte(incidents.receivedAt, since),
        sql`${incidents.severity} = 'critical'`,
        sql`${incidents.throttled} = 0`,
        sql`(CASE WHEN json_valid(${incidents.event}) THEN json_extract(${incidents.event}, '$.detail.event') END) = 'key_used'`,
      ),
    )
    .limit(KEY_USED_FORCED_PER_HOUR);
}

/**
 * Whether a `key_used` on `tokenId` from `sourceIp` is forced past the
 * throttle (ThrottleStore.decide, `force`): while fewer than
 * KEY_USED_FORCED_PER_HOUR key_used have alerted on the token in the hour,
 * the first from each source (addressSource: an IPv6 /64, or unknown).
 * Probes from the internet, which need no secret, can fill a token's alert
 * ceiling; a second real use from a new address must still page, not
 * become a digest line. A repeated use from one source in the hour, and any
 * use past the ceiling, is the throttle's like any other hit (and, as there,
 * makes no throttle row of its own above the token's ceiling). A
 * breadcrumb-linked `key_used` follows this rule too (one cloud token, one
 * breadcrumb: per token is per breadcrumb).
 */
export function keyUsedForced(tx: DbOrTx, tokenId: string, sourceIp: string | null, now: number): boolean {
  const alerted = keyUsedAlertedQuery(tx, tokenId, now).all();
  if (alerted.length >= KEY_USED_FORCED_PER_HOUR) return false;
  const mine = addressSource(sourceIp);
  return !alerted.some((r) => addressSource(r.sourceIp) === mine);
}

/**
 * Turns incidents into alerts in the outbox (spec §4.3–4.4). Ingest calls
 * `recordIncident` inside its transaction, so the incident, the throttle
 * decision and the alert commit together; the delivery worker sends them.
 */
export class AlertPipeline {
  private readonly now: () => number;
  private readonly senders: Record<string, AlertSender>;
  /**
   * No throttle window closes before this (epoch ms; Infinity: none is
   * open), or null when it is not known. It is never later than the
   * earliest window's close: read from the table outside any transaction,
   * lowered by every throttle decision (one at `now` makes nothing due
   * before `now + HIT_DUE_AFTER_MS`, committed or not), and forgotten
   * whenever windows are closed. A new process starts with null.
   */
  private sweepDueAt: number | null = null;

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
   * cannot suppress this hit (when none can be due, nothing is read for
   * them). Everything is written through `tx`.
   */
  recordIncident(tx: DbOrTx, inc: IncidentAlert): { throttled: boolean } {
    const now = this.now();
    if (this.sweepDueAt === null || now >= this.sweepDueAt) {
      this.closeDueWindows(tx, now);
      // Read again outside the transaction (sweep), which may yet roll back.
      this.sweepDueAt = null;
    }
    const { alert } = this.throttle.decide(tx, {
      tokenId: inc.tokenId,
      sourceIp: inc.sourceIp,
      severity: inc.severity,
      incidentId: inc.incidentId,
      now,
      tokenTags: inc.tokenTags,
      force:
        (inc.breadcrumb?.match === "password" && !breadcrumbAlertedRecently(tx, inc.tokenId, inc.breadcrumb.id, now)) ||
        (inc.keyUsed === true && keyUsedForced(tx, inc.tokenId, inc.sourceIp, now)),
    });
    const channelIds = channelsFor(
      tx,
      {
        kind: "incident",
        severity: inc.severity,
        tokenType: inc.tokenType,
        tokenId: inc.tokenId,
        tokenTags: inc.tokenTags,
      },
      { throttleAllowed: alert },
    );
    if (this.sweepDueAt !== null) this.sweepDueAt = Math.min(this.sweepDueAt, now + HIT_DUE_AFTER_MS);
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
            // Found now and kept: what was sent is what is stored.
            attack: {
              techniques: incidentTechniques({ tokenType: inc.tokenType, tokenConfig: inc.tokenConfig, event: inc.event }),
            },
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
   * Closes the throttle windows due at `now` and enqueues their digests.
   * Before any window can be due it reads nothing; once one may be, it reads
   * when the earliest is (two index reads), and opens a transaction only
   * when that is at or before `now`. Call it outside any transaction.
   */
  sweep(now: number): void {
    if (this.sweepDueAt !== null && now < this.sweepDueAt) return;
    const due = this.throttle.earliestDue(this.db);
    if (now < due) {
      this.sweepDueAt = due;
      return;
    }
    this.sweepDueAt = null;
    this.db.transaction((tx) => this.closeDueWindows(tx, now));
  }

  /**
   * When `sweep` has something to do: no window closes before this (epoch
   * ms; Infinity: none is open). Read from memory; -Infinity until `sweep`
   * has read the table (at a start, after windows were closed).
   */
  nextSweepAt(): number {
    return this.sweepDueAt ?? -Infinity;
  }

  /** Call once the ingest transaction has committed. */
  afterCommit(): void {
    this.worker.nudge();
  }

  /**
   * Announces one change an operator made (a channel narrowed, routing tags
   * moved): a system alert through `tx`, exempt from the hourly limit, to
   * every enabled channel that takes system alerts as `tx` reads them now,
   * but `excludeChannelId`. Returns whether one was enqueued (false: no
   * channel takes it). Call `afterCommit` once `tx` has committed.
   */
  announce(tx: DbOrTx, a: Pick<SystemAlert, "code" | "subject" | "message" | "severity" | "excludeChannelId">): boolean {
    return raiseSystemAlert(tx, { ...a, exempt: true }, new Date(this.now()), this.opts.maxAgeHours) !== null;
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
   * incident; a token that no longer exists gets no digest. It is routed by
   * the token's tags at the window's first hit together with its tags when
   * the window closes, so a re-tag in between neither keeps it from the
   * channels the run's first alert reached nor drops it.
   */
  private enqueueDigest(tx: DbOrTx, spec: DigestSpec, now: number): void {
    const token = tx
      .select({ type: tokens.type, tags: tokens.tags, config: tokens.config })
      .from(tokens)
      .where(eq(tokens.id, spec.tokenId))
      .get();
    if (!token) return;
    const channelIds = channelsFor(
      tx,
      {
        kind: "digest",
        severity: spec.severity,
        tokenType: token.type,
        tokenId: spec.tokenId,
        tokenTags: normalizeTags([...token.tags, ...spec.firstHitTags]),
      },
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
          // Its token's techniques, with the sensor of the latest suppressed hit as an incident alert's.
          attack: {
            techniques: incidentTechniques({ tokenType: token.type, tokenConfig: token.config, event: last?.event ?? null }),
          },
        },
      },
      channelIds,
      new Date(now),
      this.opts.maxAgeHours,
    );
  }
}
