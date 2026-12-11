/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Bounded, retrying, in-memory queue between the gateway and the API
 * (spec §4.7). Entries are attacker-triggered, so every structure here is
 * bounded: entry count, total bytes, entries per token id, entry age, posts
 * in flight, and the set of confirmed token ids. On overflow the NEW event is
 * dropped and counted — an attacker must not be able to evict a first
 * contact that is already queued. Nothing is written to disk.
 */
import { randomBytes } from "node:crypto";
import type { TriggerEvent } from "@f0/deception-shared";

export interface ForwardEntry {
  eventId: string;
  tokenId: string;
  severity: string;
  event: TriggerEvent;
}

export interface QueueOpts {
  post: (e: ForwardEntry) => Promise<{ status: number; retryAfterSec?: number }>;
  maxEntries?: number;
  maxBytes?: number;
  perTokenMax?: number;
  maxAgeMs?: number;
  concurrency?: number;
  confirmedMax?: number;
  now?: () => number;
}

export const DEFAULT_QUEUE_MAX = 10_000;
const DEFAULT_MAX_BYTES = 16 * 1024 * 1024;
const DEFAULT_PER_TOKEN_MAX = 200;
const DEFAULT_MAX_AGE_MS = 3_600_000;
const DEFAULT_CONCURRENCY = 8;
const DEFAULT_CONFIRMED_MAX = 10_000;

const BACKOFF_MIN_MS = 1_000;
const BACKOFF_MAX_MS = 30_000;
/** Ceiling on an upstream Retry-After, so a hostile or broken API cannot park the queue. */
const RETRY_AFTER_MAX_SEC = 300;
const DROP_LOG_INTERVAL_MS = 10_000;

/** 128 random bits, lowercase hex: matches the API's `^[a-z0-9]{16,64}$`. */
export function newEventId(): string {
  return randomBytes(16).toString("hex");
}

/** Outcome table (spec §4.8): retrying cannot help a 4xx, except auth, timeout and rate limit. */
export function classify(status: number): "done" | "retry" {
  if (status >= 200 && status < 300) return "done";
  if (status >= 400 && status < 500 && ![401, 403, 408, 429].includes(status)) return "done";
  return "retry";
}

/** `F0_GATEWAY_QUEUE_MAX`: a positive integer, anything else means the default. */
export function parseQueueMax(raw: string | undefined): number {
  if (raw === undefined || !/^\d{1,9}$/.test(raw.trim())) return DEFAULT_QUEUE_MAX;
  const n = Number(raw.trim());
  return n > 0 ? n : DEFAULT_QUEUE_MAX;
}

interface Item {
  entry: ForwardEntry;
  /** Enqueue order; restores FIFO when retried entries go back to the head. */
  seq: number;
  bytes: number;
  enqueuedAt: number;
  /** Counted against the unconfirmed half of the queue, in entries and bytes. */
  unconfirmed: boolean;
}

export class ForwardQueue {
  private readonly post: QueueOpts["post"];
  private readonly maxEntries: number;
  private readonly maxBytes: number;
  private readonly perTokenMax: number;
  private readonly maxAgeMs: number;
  private readonly concurrency: number;
  private readonly confirmedMax: number;
  private readonly now: () => number;

  /** Waiting entries, in `seq` order. */
  private readonly waiting: Item[] = [];
  private readonly inFlight = new Set<Item>();
  /** Queued entries per token id (waiting + in flight); a key exists only while > 0. */
  private readonly perToken = new Map<string, number>();
  /** Token ids the API accepted; Map order is recency, oldest first. */
  private readonly confirmed = new Map<string, true>();
  /**
   * Entries (and their bytes) counted against the unconfirmed half. Both
   * halves are reserved — by count and by bytes — so traffic for random ids
   * cannot crowd out real tokens' events through either cap.
   */
  private unconfirmedCount = 0;
  private unconfirmedBytes = 0;
  private bytes = 0;
  private nextSeq = 0;

  private backoffMs = BACKOFF_MIN_MS;
  private pauseTimer: ReturnType<typeof setTimeout> | null = null;
  private resumeAt = 0;

  private dropped = 0;
  private droppedSinceLog = 0;
  private lastDropLogAt = -Infinity;
  private dropLogTimer: ReturnType<typeof setTimeout> | null = null;

  private readonly flushWaiters = new Set<() => void>();
  private stopped = false;

  constructor(opts: QueueOpts) {
    this.post = opts.post;
    this.maxEntries = opts.maxEntries ?? DEFAULT_QUEUE_MAX;
    this.maxBytes = opts.maxBytes ?? DEFAULT_MAX_BYTES;
    this.perTokenMax = opts.perTokenMax ?? DEFAULT_PER_TOKEN_MAX;
    this.maxAgeMs = opts.maxAgeMs ?? DEFAULT_MAX_AGE_MS;
    this.concurrency = opts.concurrency ?? DEFAULT_CONCURRENCY;
    this.confirmedMax = opts.confirmedMax ?? DEFAULT_CONFIRMED_MAX;
    this.now = opts.now ?? Date.now;
  }

  /** Never throws: `false` (counted as a drop) is the whole failure path. */
  enqueue(entry: ForwardEntry): boolean {
    if (this.stopped) return false;
    let bytes: number;
    try {
      bytes = Buffer.byteLength(JSON.stringify(entry), "utf8");
    } catch {
      this.drop();
      return false;
    }
    const unconfirmed = !this.confirmed.has(entry.tokenId);
    if (
      this.size() >= this.maxEntries ||
      this.bytes + bytes > this.maxBytes ||
      (this.perToken.get(entry.tokenId) ?? 0) >= this.perTokenMax ||
      (unconfirmed &&
        (this.unconfirmedCount >= this.maxEntries / 2 ||
          this.unconfirmedBytes + bytes > this.maxBytes / 2))
    ) {
      this.drop();
      return false;
    }
    this.waiting.push({ entry, seq: this.nextSeq++, bytes, enqueuedAt: this.now(), unconfirmed });
    this.bytes += bytes;
    this.perToken.set(entry.tokenId, (this.perToken.get(entry.tokenId) ?? 0) + 1);
    if (unconfirmed) {
      this.unconfirmedCount += 1;
      this.unconfirmedBytes += bytes;
    }
    this.pump();
    return true;
  }

  stats(): { queued: number; oldestAgeSec: number; dropped: number } {
    let oldest = this.waiting[0]?.enqueuedAt ?? Infinity;
    for (const item of this.inFlight) oldest = Math.min(oldest, item.enqueuedAt);
    const oldestAgeSec =
      oldest === Infinity ? 0 : Math.max(0, Math.floor((this.now() - oldest) / 1000));
    return { queued: this.size(), oldestAgeSec, dropped: this.dropped };
  }

  /** Resolves when nothing is waiting or in flight, or after `timeoutMs`. */
  flush(timeoutMs: number): Promise<void> {
    if (this.stopped || this.size() === 0) return Promise.resolve();
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer);
        this.flushWaiters.delete(done);
        resolve();
      };
      const timer = setTimeout(done, timeoutMs);
      this.flushWaiters.add(done);
    });
  }

  /** Clears every timer and refuses new entries. Posts in flight are abandoned. */
  stop(): void {
    this.stopped = true;
    if (this.pauseTimer) clearTimeout(this.pauseTimer);
    this.pauseTimer = null;
    if (this.dropLogTimer) clearTimeout(this.dropLogTimer);
    this.dropLogTimer = null;
    for (const done of [...this.flushWaiters]) done();
  }

  private size(): number {
    return this.waiting.length + this.inFlight.size;
  }

  private pump(): void {
    while (!this.stopped && !this.pauseTimer && this.inFlight.size < this.concurrency) {
      const item = this.waiting.shift();
      if (!item) break;
      if (this.now() - item.enqueuedAt > this.maxAgeMs) {
        this.release(item);
        this.drop();
        continue;
      }
      this.inFlight.add(item);
      void this.send(item);
    }
    this.notifyIfIdle();
  }

  private async send(item: Item): Promise<void> {
    let result: { status: number; retryAfterSec?: number } | null = null;
    try {
      result = await this.post(item.entry);
    } catch {
      result = null; // network error, timeout, or a throwing post: retry
    }
    this.inFlight.delete(item);
    if (this.stopped) return;
    if (result && classify(result.status) === "done") {
      this.backoffMs = BACKOFF_MIN_MS;
      if (result.status >= 200 && result.status < 300) this.confirm(item.entry.tokenId);
      this.release(item);
    } else {
      this.putBack(item);
      this.pause(result?.retryAfterSec);
    }
    this.pump();
  }

  /** Back to the head, ahead of every entry enqueued after it. */
  private putBack(item: Item): void {
    let i = 0;
    while (i < this.waiting.length && this.waiting[i]!.seq < item.seq) i++;
    this.waiting.splice(i, 0, item);
  }

  private pause(retryAfterSec: number | undefined): void {
    const hinted =
      retryAfterSec !== undefined && Number.isFinite(retryAfterSec) && retryAfterSec > 0;
    let delayMs: number;
    if (hinted) {
      delayMs = Math.min(retryAfterSec, RETRY_AFTER_MAX_SEC) * 1000;
    } else if (this.pauseTimer) {
      // Already paused by a sibling failure: one pause per round, so eight
      // concurrent failures do not advance the backoff eight steps.
      return;
    } else {
      delayMs = this.backoffMs;
      this.backoffMs = Math.min(this.backoffMs * 2, BACKOFF_MAX_MS);
    }
    const resumeAt = this.now() + delayMs;
    if (this.pauseTimer) {
      if (resumeAt <= this.resumeAt) return;
      clearTimeout(this.pauseTimer);
    }
    this.resumeAt = resumeAt;
    this.pauseTimer = setTimeout(() => {
      this.pauseTimer = null;
      this.pump();
    }, delayMs);
    this.pauseTimer.unref?.();
  }

  private confirm(tokenId: string): void {
    this.confirmed.delete(tokenId);
    this.confirmed.set(tokenId, true);
    while (this.confirmed.size > this.confirmedMax) {
      const oldest = this.confirmed.keys().next();
      if (oldest.done) break;
      this.confirmed.delete(oldest.value);
    }
  }

  /** Returns an entry's share of every bound. */
  private release(item: Item): void {
    this.bytes -= item.bytes;
    if (item.unconfirmed) {
      this.unconfirmedCount -= 1;
      this.unconfirmedBytes -= item.bytes;
    }
    const n = (this.perToken.get(item.entry.tokenId) ?? 1) - 1;
    if (n > 0) this.perToken.set(item.entry.tokenId, n);
    else this.perToken.delete(item.entry.tokenId);
  }

  private drop(): void {
    this.dropped += 1;
    this.droppedSinceLog += 1;
    if (this.dropLogTimer || this.stopped) return;
    const wait = this.lastDropLogAt + DROP_LOG_INTERVAL_MS - this.now();
    if (wait <= 0) {
      this.logDrops();
      return;
    }
    this.dropLogTimer = setTimeout(() => {
      this.dropLogTimer = null;
      this.logDrops();
    }, wait);
    this.dropLogTimer.unref?.();
  }

  private logDrops(): void {
    if (this.droppedSinceLog === 0) return;
    console.error(
      `incident forward queue dropped ${this.droppedSinceLog} event(s) ` +
        `(${this.dropped} since start, ${this.size()} queued)`,
    );
    this.droppedSinceLog = 0;
    this.lastDropLogAt = this.now();
  }

  private notifyIfIdle(): void {
    if (this.size() !== 0) return;
    for (const done of [...this.flushWaiters]) done();
  }
}
