/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Bounded, retrying, in-memory queue between the gateway and the API
 * (spec §4.7). Entries are attacker-triggered, so every structure here is
 * bounded: entry count, total bytes, entries per token id, entry age, posts
 * in flight, and the set of confirmed token ids. On overflow the NEW event is
 * dropped and counted — an attacker must not be able to evict a first
 * contact that is already queued. Nothing is written to disk. Waiting
 * entries are served round-robin across tokens, alone or in batches
 * (ForwardQueue, judgeBatch).
 */
import { randomBytes } from "node:crypto";
import {
  INCIDENT_BATCH_BODY_LIMIT,
  INCIDENT_BATCH_MAX,
  incidentBatchAnswerSchema,
  type TriggerEvent,
} from "@f0/deception-shared";
import { Deque } from "./deque.js";

export interface ForwardEntry {
  eventId: string;
  tokenId: string;
  severity: string;
  event: TriggerEvent;
}

/** What the single route answered. */
export interface PostAnswer {
  status: number;
  retryAfterSec?: number;
}

/** What the batch route answered: its JSON body, parsed, when it had one (bounded by the poster). */
export interface BatchPostAnswer extends PostAnswer {
  body?: unknown;
}

export interface QueueOpts {
  /** POST /api/v1/incidents, one entry. */
  post: (e: ForwardEntry) => Promise<PostAnswer>;
  /**
   * POST /api/v1/incidents/batch, `{ events: entries }` serialised with
   * `JSON.stringify` (the queue measures that size as it builds a batch).
   * Absent (open mode: the gateway has no internal secret, and the batch
   * route is the gateway's alone), every entry goes on the single route.
   */
  postBatch?: (entries: ForwardEntry[]) => Promise<BatchPostAnswer>;
  maxEntries?: number;
  maxBytes?: number;
  perTokenMax?: number;
  maxAgeMs?: number;
  concurrency?: number;
  confirmedMax?: number;
  maxBatchEvents?: number;
  maxBatchBytes?: number;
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
/** How long an API without the batch route (or refusing it) is sent single posts before batches are tried again. */
const BATCH_OFF_MS = 10 * 60_000;
/** Whole-batch failures (5xx, 400, an answer that does not fit) an entry may be in before it goes on the single route. */
const BATCH_FAILURES_MAX = 2;
/** `{"events":[` and `]}`: what a batch body holds besides its entries and the commas between them. */
const BATCH_ENVELOPE_BYTES = Buffer.byteLength(JSON.stringify({ events: [] }), "utf8");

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

/**
 * A batch's answer, for its `count` entries:
 * - 2xx with one result per entry, in order: each as its result says.
 *   `recorded`, `duplicate`: done, and the token confirmed (as a 2xx on the
 *   single route); `rejected`: done (as a 4xx there), except `internal`,
 *   which recorded nothing and is retried like a 5xx.
 * - 2xx with anything else, 5xx (the API recorded nothing of a batch it
 *   failed whole), 400 (the envelope): the whole batch again, after the
 *   backoff, and counted against each entry (BATCH_FAILURES_MAX).
 * - no answer (network error, timeout), 1xx/3xx, 401, 408, 429, a 403 other
 *   than `gateway_only`: the whole batch again, after the backoff or the
 *   Retry-After, not counted (nothing says the entries are at fault).
 * - 404 (an API older than the batch route), 403 `gateway_only` (an API
 *   that does not take this gateway's batches): the single route for
 *   BATCH_OFF_MS.
 * - any other 4xx (413, 422...): the batch is refused as such; its entries
 *   go on the single route, each to its own answer.
 * Retrying an entry the API recorded is safe: it dedupes on (tokenId,
 * eventId), and answers it `duplicate`.
 */
export function judgeBatch(answer: BatchPostAnswer | null, count: number): BatchVerdict {
  if (!answer) return { kind: "retry", ownDoing: false };
  const { status, retryAfterSec, body } = answer;
  const retryAfter = retryAfterSec === undefined ? {} : { retryAfterSec };
  if (status >= 200 && status < 300) {
    const parsed = incidentBatchAnswerSchema.safeParse(body);
    if (!parsed.success || parsed.data.results.length !== count) return { kind: "retry", ownDoing: true };
    return {
      kind: "results",
      outcomes: parsed.data.results.map((r) =>
        r.status !== "rejected" ? "confirmed" : r.code === "internal" ? "retry" : "done",
      ),
    };
  }
  if (status === 404) return { kind: "unavailable" };
  if (status === 403 && errorCodeOf(body) === "gateway_only") return { kind: "unavailable" };
  if (status === 400 || status >= 500) return { kind: "retry", ownDoing: true, ...retryAfter };
  if (status >= 400 && status < 500 && ![401, 403, 408, 429].includes(status)) return { kind: "singly" };
  return { kind: "retry", ownDoing: false, ...retryAfter };
}

/** The `error` of an API error answer (`{ error, message }`), if there is one. */
function errorCodeOf(body: unknown): string | undefined {
  if (typeof body !== "object" || body === null) return undefined;
  const error = (body as { error?: unknown }).error;
  return typeof error === "string" ? error : undefined;
}

interface Item {
  entry: ForwardEntry;
  /** Enqueue order; restores FIFO when retried entries go back to the head. */
  seq: number;
  bytes: number;
  enqueuedAt: number;
  /** Counted against the unconfirmed half of the queue, in entries and bytes. */
  unconfirmed: boolean;
  /** Whole-batch failures it was in that may be its own doing (a 5xx, a 400, an answer that does not fit). */
  batchFailures: number;
  /** Goes on the single route from now on: its batches failed BATCH_FAILURES_MAX times, or one was refused with a 4xx. */
  single: boolean;
  /** Finished: out of every bound; the age line drops it when it reaches it. */
  released: boolean;
}

/** How a batch's answer is taken (see `judgeBatch`). */
type BatchVerdict =
  | { kind: "results"; outcomes: ("confirmed" | "done" | "retry")[] }
  | { kind: "retry"; ownDoing: boolean; retryAfterSec?: number }
  | { kind: "unavailable" }
  | { kind: "singly" };

/**
 * Waiting entries sit in one FIFO per token id, and the tokens with waiting
 * entries in a ring: an entry is taken from the token at the head of the
 * ring, which then goes to its tail. So one token's flood cannot hold
 * another token's event back by more than one round, on the single route
 * as in a batch (round-robin across tokens, FIFO within one). When more
 * than one entry waits and the API takes batches, a post carries up to
 * INCIDENT_BATCH_MAX entries and INCIDENT_BATCH_BODY_LIMIT bytes, taken
 * round-robin; when one waits, it goes alone (lowest latency). Every bound
 * counts an entry from enqueue until it is done, in flight or not.
 */
export class ForwardQueue {
  private readonly post: QueueOpts["post"];
  private readonly postBatch: QueueOpts["postBatch"];
  private readonly maxEntries: number;
  private readonly maxBytes: number;
  private readonly perTokenMax: number;
  private readonly maxAgeMs: number;
  private readonly concurrency: number;
  private readonly confirmedMax: number;
  private readonly maxBatchEvents: number;
  private readonly maxBatchBytes: number;
  private readonly now: () => number;

  /** Waiting entries per token id, each in `seq` order; a key exists only while its FIFO is not empty. */
  private readonly fifos = new Map<string, Deque<Item>>();
  /** The token ids of `fifos`, each once, in the order they are served. */
  private readonly ring = new Deque<string>();
  /** Waiting entries for the single route alone, in `seq` order; served before the ring. */
  private readonly singles = new Deque<Item>();
  private waitingCount = 0;
  private inFlightCount = 0;
  private postsInFlight = 0;
  /**
   * Every entry in enqueue order, finished ones dropped lazily from the head
   * (and in a sweep when they are most of it): its first live entry is the
   * oldest, so stats() need not look at every entry.
   */
  private readonly ageLine = new Deque<Item>();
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
  /** Until then the API is sent single posts only: it had no batch route, or refused it as not ours. */
  private batchOffUntil = -Infinity;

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
    this.postBatch = opts.postBatch;
    this.maxEntries = opts.maxEntries ?? DEFAULT_QUEUE_MAX;
    this.maxBytes = opts.maxBytes ?? DEFAULT_MAX_BYTES;
    this.perTokenMax = opts.perTokenMax ?? DEFAULT_PER_TOKEN_MAX;
    this.maxAgeMs = opts.maxAgeMs ?? DEFAULT_MAX_AGE_MS;
    this.concurrency = opts.concurrency ?? DEFAULT_CONCURRENCY;
    this.confirmedMax = opts.confirmedMax ?? DEFAULT_CONFIRMED_MAX;
    this.maxBatchEvents = Math.min(opts.maxBatchEvents ?? INCIDENT_BATCH_MAX, INCIDENT_BATCH_MAX);
    this.maxBatchBytes = Math.min(opts.maxBatchBytes ?? INCIDENT_BATCH_BODY_LIMIT, INCIDENT_BATCH_BODY_LIMIT);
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
    const item: Item = {
      entry,
      seq: this.nextSeq++,
      bytes,
      enqueuedAt: this.now(),
      unconfirmed,
      batchFailures: 0,
      single: false,
      released: false,
    };
    let fifo = this.fifos.get(entry.tokenId);
    if (!fifo) {
      fifo = new Deque<Item>();
      this.fifos.set(entry.tokenId, fifo);
      this.ring.push(entry.tokenId);
    }
    fifo.push(item);
    this.waitingCount += 1;
    this.ageLine.push(item);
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
    this.trimAgeLine();
    const oldest = this.ageLine.at(0)?.enqueuedAt;
    const oldestAgeSec =
      oldest === undefined ? 0 : Math.max(0, Math.floor((this.now() - oldest) / 1000));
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
    return this.waitingCount + this.inFlightCount;
  }

  private batching(): boolean {
    return this.postBatch !== undefined && this.now() >= this.batchOffUntil;
  }

  private pump(): void {
    while (!this.stopped && !this.pauseTimer && this.postsInFlight < this.concurrency) {
      const lone = this.takeSingle();
      if (lone) {
        this.startSingle(lone);
        continue;
      }
      if (this.waitingCount === 0) break;
      if (this.batching() && this.waitingCount > 1) {
        const waitingBefore = this.waitingCount;
        const batch = this.takeBatch();
        if (batch.length > 1) this.startBatch(batch);
        else if (batch[0]) this.startSingle(batch[0]);
        else if (this.waitingCount === waitingBefore) break; // nothing taken: unreachable, but never spin
        continue;
      }
      const next = this.takeNext();
      if (!next) break;
      this.startSingle(next);
    }
    this.notifyIfIdle();
  }

  private expired(item: Item): boolean {
    return this.now() - item.enqueuedAt > this.maxAgeMs;
  }

  /** The head of the single-route lane, past expired entries (dropped). */
  private takeSingle(): Item | undefined {
    for (;;) {
      const item = this.singles.shift();
      if (!item) return undefined;
      this.waitingCount -= 1;
      if (!this.expired(item)) return item;
      this.release(item);
      this.drop();
    }
  }

  /** Takes the head entry of the ring's head token, which goes to the ring's tail if it has more. */
  private takeFromRing(): Item | undefined {
    const tokenId = this.ring.shift();
    if (tokenId === undefined) return undefined;
    const fifo = this.fifos.get(tokenId);
    const item = fifo?.shift();
    if (!fifo || !item) return undefined; // unreachable: a ring id always has a non-empty FIFO
    if (fifo.length > 0) this.ring.push(tokenId);
    else this.fifos.delete(tokenId);
    this.waitingCount -= 1;
    return item;
  }

  /** The next entry round-robin across tokens, past expired entries (dropped). */
  private takeNext(): Item | undefined {
    for (;;) {
      const item = this.takeFromRing();
      if (!item) return undefined;
      if (!this.expired(item)) return item;
      this.release(item);
      this.drop();
    }
  }

  /**
   * Up to maxBatchEvents entries, round-robin across tokens, whose batch
   * body stays within maxBatchBytes, measured entry by entry as they are
   * taken. The entry that would not fit stays where it is, its token at the
   * ring's head: it leads the next batch. One that fits no batch at all is
   * answered alone (a batch of one goes on the single route).
   */
  private takeBatch(): Item[] {
    const batch: Item[] = [];
    let bodyBytes = BATCH_ENVELOPE_BYTES;
    while (batch.length < this.maxBatchEvents) {
      const tokenId = this.ring.at(0);
      if (tokenId === undefined) break;
      const head = this.fifos.get(tokenId)?.at(0);
      if (head && !this.expired(head)) {
        const extra = head.bytes + (batch.length > 0 ? 1 : 0);
        if (bodyBytes + extra > this.maxBatchBytes) {
          if (batch.length > 0) break;
          const alone = this.takeFromRing();
          return alone ? [alone] : [];
        }
      }
      const item = this.takeFromRing();
      if (!item) break;
      if (this.expired(item)) {
        this.release(item);
        this.drop();
        continue;
      }
      bodyBytes += item.bytes + (batch.length > 0 ? 1 : 0);
      batch.push(item);
    }
    return batch;
  }

  private startSingle(item: Item): void {
    this.postsInFlight += 1;
    this.inFlightCount += 1;
    void this.sendSingle(item);
  }

  private startBatch(items: Item[]): void {
    this.postsInFlight += 1;
    this.inFlightCount += items.length;
    void this.sendBatch(items);
  }

  private async sendSingle(item: Item): Promise<void> {
    let result: PostAnswer | null = null;
    try {
      result = await this.post(item.entry);
    } catch {
      result = null; // network error, timeout, or a throwing post: retry
    }
    this.postsInFlight -= 1;
    this.inFlightCount -= 1;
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

  private async sendBatch(items: Item[]): Promise<void> {
    let answer: BatchPostAnswer | null = null;
    try {
      // `postBatch` is set: startBatch is reached only while batching().
      answer = await this.postBatch!(items.map((i) => i.entry));
    } catch {
      answer = null; // network error, timeout, or a throwing post: retry
    }
    this.postsInFlight -= 1;
    this.inFlightCount -= items.length;
    if (this.stopped) return;
    const verdict = judgeBatch(answer, items.length);
    // Back in reverse: each entry then goes to the head of its FIFO (or of
    // the single lane) in one step, ahead of what was taken after it.
    switch (verdict.kind) {
      case "results": {
        let retried = false;
        for (let k = items.length - 1; k >= 0; k--) {
          const item = items[k]!;
          const outcome = verdict.outcomes[k];
          if (outcome === "retry") {
            this.putBack(item);
            retried = true;
            continue;
          }
          if (outcome === "confirmed") this.confirm(item.entry.tokenId);
          this.release(item);
        }
        if (retried) this.pause(undefined);
        else this.backoffMs = BACKOFF_MIN_MS;
        break;
      }
      case "retry":
        for (let k = items.length - 1; k >= 0; k--) {
          const item = items[k]!;
          if (verdict.ownDoing) {
            item.batchFailures += 1;
            if (item.batchFailures >= BATCH_FAILURES_MAX) item.single = true;
          }
          this.putBack(item);
        }
        this.pause(verdict.retryAfterSec);
        break;
      case "unavailable":
        if (this.now() >= this.batchOffUntil) {
          console.error(
            "incident forward: the API takes no batch from this gateway; " +
              `posting events one by one for ${BATCH_OFF_MS / 60_000} minutes`,
          );
        }
        this.batchOffUntil = this.now() + BATCH_OFF_MS;
        for (let k = items.length - 1; k >= 0; k--) this.putBack(items[k]!);
        break;
      case "singly":
        for (let k = items.length - 1; k >= 0; k--) {
          const item = items[k]!;
          item.single = true;
          this.putBack(item);
        }
        break;
    }
    this.pump();
  }

  /**
   * Back in its place: at the head of its FIFO (or of the single lane),
   * after any entry put back before it that was enqueued before it. The
   * walk passes only such entries, which were in flight with it: the cost
   * does not grow with the queue.
   */
  private putBack(item: Item): void {
    let lane: Deque<Item>;
    if (item.single) {
      lane = this.singles;
    } else {
      const existing = this.fifos.get(item.entry.tokenId);
      if (existing) {
        lane = existing;
      } else {
        lane = new Deque<Item>();
        this.fifos.set(item.entry.tokenId, lane);
        this.ring.unshift(item.entry.tokenId);
      }
    }
    let i = 0;
    while (i < lane.length && lane.at(i)!.seq < item.seq) i++;
    if (i === 0) lane.unshift(item);
    else lane.insertAt(i, item);
    this.waitingCount += 1;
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
    item.released = true;
    this.bytes -= item.bytes;
    if (item.unconfirmed) {
      this.unconfirmedCount -= 1;
      this.unconfirmedBytes -= item.bytes;
    }
    const n = (this.perToken.get(item.entry.tokenId) ?? 1) - 1;
    if (n > 0) this.perToken.set(item.entry.tokenId, n);
    else this.perToken.delete(item.entry.tokenId);
    this.trimAgeLine();
    // An entry stuck at the head (in flight, or paused) keeps finished ones
    // behind it: sweep them once they are most of the line (amortised O(1)).
    if (this.ageLine.length > 2 * this.size() + 1024) this.ageLine.retain((i) => !i.released);
  }

  private trimAgeLine(): void {
    while (this.ageLine.at(0)?.released) this.ageLine.shift();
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
