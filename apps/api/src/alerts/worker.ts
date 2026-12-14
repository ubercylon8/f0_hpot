/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, eq, inArray, isNull, lt, lte, sql } from "drizzle-orm";
import type { Db } from "../db/index.js";
import { alertChannels, alertDeliveries, alerts, pipelineState } from "../db/schema.js";
import { openChannelConfig, SECRET_UNAVAILABLE } from "../sealed-columns.js";
import { SealError, type Sealer } from "../sealing.js";
import { redactStored } from "../vault.js";
import { blocksQueue, retryDelayMs } from "./backoff.js";
import { sweepRetention } from "./outbox.js";
import {
  failureClass,
  SendError,
  stackFrames,
  unexpectedFailure,
  type AlertPayload,
  type AlertSender,
} from "./types.js";

/** A send still unsettled after this long counts as a blocking failure. */
export const SEND_TIMEOUT_MS = 15_000;

const BUSY_INTERVAL_MS = 200;
const IDLE_INTERVAL_MS = 2_000;
const SWEEP_INTERVAL_MS = 24 * 3_600_000;
const SWEEP_KEY = "sweep:last";
const MAX_ERROR_LENGTH = 500;

export interface WorkerOpts {
  senders: Record<string, AlertSender>;
  /** Opens the channel's secret fields for each send. */
  sealer: Sealer;
  now?: () => number;
  rand?: () => number;
  /**
   * After each attempt. On a failure, `error` is the failure's text (it may
   * quote the receiver; shown in the console only) and `reasonClass` is
   * `failureClass` of it (what channel health and system alerts say).
   */
  onResult?: (channelId: string, ok: boolean, error?: string, reasonClass?: string) => void;
  onTick?: (now: number) => void;
  onDelivered?: (deliveryId: string) => void;
  onDead?: (deliveryIds: string[]) => void;
}

type Hooks = Pick<WorkerOpts, "onResult" | "onTick" | "onDelivered" | "onDead">;
type Channel = typeof alertChannels.$inferSelect;
type Delivery = typeof alertDeliveries.$inferSelect;

/**
 * Delivers the alert outbox. Per channel one delivery is in flight at a time,
 * oldest first; channels run concurrently. A failure that means the endpoint
 * is down (see `blocksQueue`) holds the channel's later deliveries back until
 * it succeeds or expires.
 */
export class DeliveryWorker {
  private readonly now: () => number;
  private readonly rand: () => number;
  private hooks: Hooks;
  private inFlight: Promise<boolean> | null = null;
  private loop: Promise<void> | null = null;
  private stopped = true;
  private nudged = false;
  private wake: (() => void) | null = null;
  /** When the outbox retention last ran (epoch ms; NaN: never); null until read. */
  private sweptAt: number | null = null;

  constructor(
    private readonly db: Db,
    private readonly opts: WorkerOpts,
  ) {
    this.now = opts.now ?? Date.now;
    this.rand = opts.rand ?? Math.random;
    this.hooks = {
      onResult: opts.onResult,
      onTick: opts.onTick,
      onDelivered: opts.onDelivered,
      onDead: opts.onDead,
    };
  }

  /** Replaces the given hooks; the objects they call are built after the worker. */
  setHooks(h: Partial<Hooks>): void {
    this.hooks = { ...this.hooks, ...h };
  }

  /** Returns sends interrupted by a shutdown or crash to `pending`. */
  recover(): void {
    this.db
      .update(alertDeliveries)
      .set({ status: "pending", updatedAt: new Date(this.now()).toISOString() })
      .where(eq(alertDeliveries.status, "sending"))
      .run();
  }

  /**
   * One pass: expire, sweep when due, then at most one attempt per enabled
   * channel. Resolves to whether anything was attempted. A call made while a
   * pass is running joins that pass instead of starting another.
   */
  tick(): Promise<boolean> {
    if (this.inFlight) return this.inFlight;
    const pass = this.runTick().finally(() => {
      this.inFlight = null;
    });
    this.inFlight = pass;
    return pass;
  }

  /** Runs `recover()`, then ticks until `stop()`. */
  start(): void {
    if (this.loop) return;
    this.recover();
    this.stopped = false;
    this.loop = this.run();
  }

  /** Wakes the loop now (new work was enqueued). */
  nudge(): void {
    this.nudged = true;
    this.wake?.();
  }

  /** Stops the loop and waits for the tick in flight. */
  async stop(): Promise<void> {
    this.stopped = true;
    this.wake?.();
    await this.loop;
    this.loop = null;
    await this.inFlight;
  }

  private async run(): Promise<void> {
    while (!this.stopped) {
      let attempted = false;
      try {
        attempted = await this.tick();
      } catch (err) {
        console.error("alert delivery tick failed:", errorMessage(err));
      }
      if (this.stopped) break;
      await this.sleep(attempted ? BUSY_INTERVAL_MS : IDLE_INTERVAL_MS);
    }
  }

  private sleep(ms: number): Promise<void> {
    if (this.nudged) {
      this.nudged = false;
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      const done = () => {
        clearTimeout(timer);
        this.wake = null;
        this.nudged = false;
        resolve();
      };
      const timer = setTimeout(done, ms);
      timer.unref?.();
      this.wake = done;
    });
  }

  private async runTick(): Promise<boolean> {
    const now = this.now();
    this.callHook("onTick", () => this.hooks.onTick?.(now));
    this.expire(now);
    this.sweepIfDue(now);

    const channels = this.db
      .select()
      .from(alertChannels)
      .where(eq(alertChannels.enabled, true))
      .all();
    const results = await Promise.allSettled(channels.map((c) => this.attemptChannel(c, now)));
    let attempted = false;
    for (const r of results) {
      if (r.status === "fulfilled") attempted ||= r.value;
      else console.error("alert delivery failed unexpectedly:", errorMessage(r.reason));
    }
    return attempted;
  }

  /** Pending deliveries past `expires_at` become `dead` without a send. */
  private expire(now: number): void {
    const nowIso = new Date(now).toISOString();
    const expired = this.db
      .select({ id: alertDeliveries.id })
      .from(alertDeliveries)
      .where(and(eq(alertDeliveries.status, "pending"), lt(alertDeliveries.expiresAt, nowIso)))
      .all()
      .map((r) => r.id);
    if (expired.length === 0) return;
    this.db
      .update(alertDeliveries)
      .set({ status: "dead", updatedAt: nowIso })
      .where(and(inArray(alertDeliveries.id, expired), eq(alertDeliveries.status, "pending")))
      .run();
    this.callHook("onDead", () => this.hooks.onDead?.(expired));
  }

  /**
   * The outbox's retention, once a day. When it last ran is read from
   * `pipeline_state` once a process and then kept in memory (this process
   * is its only writer), so a tick that is not due reads nothing.
   */
  private sweepIfDue(now: number): void {
    try {
      if (this.sweptAt === null) {
        const last = this.db
          .select({ value: pipelineState.value })
          .from(pipelineState)
          .where(eq(pipelineState.key, SWEEP_KEY))
          .get();
        this.sweptAt = typeof last?.value === "string" ? Date.parse(last.value) : NaN;
      }
      if (Number.isFinite(this.sweptAt) && now - this.sweptAt < SWEEP_INTERVAL_MS) return;
      const nowIso = new Date(now).toISOString();
      sweepRetention(this.db, new Date(now));
      this.db
        .insert(pipelineState)
        .values({ key: SWEEP_KEY, value: nowIso, updatedAt: nowIso })
        .onConflictDoUpdate({ target: pipelineState.key, set: { value: nowIso, updatedAt: nowIso } })
        .run();
      this.sweptAt = now;
    } catch (err) {
      console.error("alert retention sweep failed:", errorMessage(err));
    }
  }

  /**
   * The channel's next delivery: a blocking head when one exists (only once
   * it is due), otherwise the oldest due pending delivery.
   */
  private nextDelivery(channelId: string, nowIso: string): Delivery | undefined {
    const order = [asc(alertDeliveries.createdAt), asc(alertDeliveries.id)];
    const pendingHere = and(
      eq(alertDeliveries.channelId, channelId),
      eq(alertDeliveries.status, "pending"),
      // A row parked behind a backlog summary is due at its expiry, which is
      // too late to send; the summary's delivery or death releases it.
      isNull(alertDeliveries.summaryDeliveryId),
    );
    const head = this.db
      .select()
      .from(alertDeliveries)
      .where(and(pendingHere, eq(alertDeliveries.blocking, 1)))
      .orderBy(...order)
      .limit(1)
      .get();
    if (head) return head.nextAttemptAt <= nowIso ? head : undefined;
    return this.db
      .select()
      .from(alertDeliveries)
      .where(and(pendingHere, lte(alertDeliveries.nextAttemptAt, nowIso)))
      .orderBy(...order)
      .limit(1)
      .get();
  }

  private async attemptChannel(channel: Channel, now: number): Promise<boolean> {
    const delivery = this.nextDelivery(channel.id, new Date(now).toISOString());
    if (!delivery) return false;

    const alert = this.db
      .select({ payload: alerts.payload })
      .from(alerts)
      .where(eq(alerts.id, delivery.alertId))
      .get();
    this.db
      .update(alertDeliveries)
      .set({ status: "sending", updatedAt: new Date(now).toISOString() })
      .where(eq(alertDeliveries.id, delivery.id))
      .run();

    const sender = this.opts.senders[channel.kind];
    if (!sender) {
      this.recordFailure(channel, delivery, `no sender for channel kind "${channel.kind}"`, "other", false);
      return true;
    }
    if (!alert) {
      // Unreachable while the foreign key holds; never leave the row `sending`.
      this.recordFailure(channel, delivery, `alert ${delivery.alertId} not found`, "other", false);
      return true;
    }

    let config: Record<string, unknown>;
    try {
      config = openChannelConfig(this.opts.sealer, channel.id, channel.config as Record<string, unknown>);
    } catch (err) {
      if (!(err instanceof SealError)) throw err;
      // The SealError names table, column and row id, never a value.
      console.warn(`alert delivery to ${channel.id} failed: ${err.message}`);
      // This channel's attempt fails; the other channels in the tick go on.
      // Not blocking: the endpoint is not down, and a retry will not help either.
      this.recordFailure(channel, delivery, SECRET_UNAVAILABLE, "other", false);
      return true;
    }

    // An alert queued before the vault still holds its event as captured:
    // it leaves without the credential.
    const payload = alert.payload as AlertPayload;
    try {
      await sendWithTimeout(sender, config, { ...payload, event: redactStored(payload.event) as AlertPayload["event"] });
    } catch (err) {
      if (err instanceof SendError) {
        this.recordFailure(channel, delivery, err.message, failureClass(err), blocksQueue(err));
        return true;
      }
      // Not a failure the sender expected: its message may hold anything
      // (the channel URL included), so it is neither stored nor logged; the
      // log gets the error's name and stack frames.
      console.error(
        `alert delivery to ${channel.id} failed unexpectedly: ${unexpectedFailure(channel.kind, err)}\n${stackFrames(err)}`,
      );
      this.recordFailure(channel, delivery, unexpectedFailure(channel.kind, err), "other", blocksQueue(err));
      return true;
    }
    this.recordSuccess(channel, delivery);
    return true;
  }

  private recordSuccess(channel: Channel, delivery: Delivery): void {
    const nowIso = new Date(this.now()).toISOString();
    const updated = this.db.transaction((tx) => {
      const res = tx
        .update(alertDeliveries)
        .set({
          status: "sent",
          attempts: delivery.attempts + 1,
          sentAt: nowIso,
          updatedAt: nowIso,
        })
        .where(and(eq(alertDeliveries.id, delivery.id), eq(alertDeliveries.status, "sending")))
        .run();
      tx.update(alertChannels).set({ failureCount: 0 }).where(eq(alertChannels.id, channel.id)).run();
      return res.changes > 0;
    });
    this.callHook("onResult", () => this.hooks.onResult?.(channel.id, true));
    // A row deleted or cancelled while the send ran was not delivered by the outbox's reckoning.
    if (updated) this.callHook("onDelivered", () => this.hooks.onDelivered?.(delivery.id));
  }

  private recordFailure(
    channel: Channel,
    delivery: Delivery,
    message: string,
    reasonClass: string,
    blocking: boolean,
  ): void {
    const now = this.now();
    const attempts = delivery.attempts + 1;
    const error = message.slice(0, MAX_ERROR_LENGTH);
    const recorded = this.db.transaction((tx) => {
      const current = tx
        .select({ enabled: alertChannels.enabled })
        .from(alertChannels)
        .where(eq(alertChannels.id, channel.id))
        .get();
      if (current && !current.enabled) {
        // Disabled while this send ran: disabling cancels the channel's
        // queue, and this row was `sending` then, so it is cancelled here
        // rather than retried. The failure says nothing about health the
        // operator still wants to know.
        tx.update(alertDeliveries)
          .set({
            status: "cancelled",
            attempts,
            lastError: error,
            updatedAt: new Date(now).toISOString(),
          })
          .where(and(eq(alertDeliveries.id, delivery.id), eq(alertDeliveries.status, "sending")))
          .run();
        return false;
      }
      tx.update(alertDeliveries)
        .set({
          status: "pending",
          attempts,
          lastError: error,
          blocking: blocking ? 1 : 0,
          nextAttemptAt: new Date(now + retryDelayMs(attempts, this.rand)).toISOString(),
          updatedAt: new Date(now).toISOString(),
        })
        .where(and(eq(alertDeliveries.id, delivery.id), eq(alertDeliveries.status, "sending")))
        .run();
      tx.update(alertChannels)
        .set({ failureCount: sql`${alertChannels.failureCount} + 1` })
        .where(eq(alertChannels.id, channel.id))
        .run();
      return true;
    });
    if (recorded) this.callHook("onResult", () => this.hooks.onResult?.(channel.id, false, error, reasonClass));
  }

  private callHook(name: string, fn: () => void): void {
    try {
      fn();
    } catch (err) {
      console.error(`alert worker ${name} hook failed:`, errorMessage(err));
    }
  }
}

/**
 * Runs one send, failing it after SEND_TIMEOUT_MS. The timer is cleared once
 * the race settles. `Promise.race` keeps a handler on the send, so one that
 * rejects after its timeout is not an unhandled rejection.
 */
async function sendWithTimeout(
  sender: AlertSender,
  config: Record<string, unknown>,
  alert: AlertPayload,
): Promise<void> {
  // async wrapper: a sender that throws synchronously still yields a rejection.
  const send = (async () => sender.send(config, alert))();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const err = new SendError(`send timed out after ${SEND_TIMEOUT_MS} ms`);
      // failureClass reads the name: the class is `timeout`.
      err.name = "TimeoutError";
      reject(err);
    }, SEND_TIMEOUT_MS);
  });
  try {
    await Promise.race([send, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
