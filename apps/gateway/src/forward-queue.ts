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
  /** Extra entries shared by bursts on confirmed tokens. Disabled by default. */
  burstMax?: number;
  maxAgeMs?: number;
  concurrency?: number;
  /** Batch posts in flight at most (DEFAULT_MAX_BATCHES_IN_FLIGHT); single posts count against `concurrency` alone. */
  maxBatchesInFlight?: number;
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
/**
 * Batch posts in flight at most. The API ingests them one at a time on its
 * one thread, so more in flight only lengthen the queue a console read
 * waits in. Under a 2,000/s flood (2.5x what it commits) 2 gave reads a
 * p95 of 466-525 ms and 4 gave 693-835 ms, but 2 held sustained ingest to
 * 500-600/s where 4 sustained 800/s: detection throughput is worth more
 * than ~250 ms of console latency under overload (docs/PERFORMANCE.md).
 * Singles keep DEFAULT_CONCURRENCY: they carry a lone event, nothing waits
 * behind them.
 */
export const DEFAULT_MAX_BATCHES_IN_FLIGHT = 4;
const DEFAULT_CONFIRMED_MAX = 10_000;

const BACKOFF_MIN_MS = 1_000;
const BACKOFF_MAX_MS = 30_000;
/** Ceiling on an upstream Retry-After, so a hostile or broken API cannot park the queue. */
const RETRY_AFTER_MAX_SEC = 300;
const DROP_LOG_INTERVAL_MS = 10_000;
/** How long an API without the batch route (or refusing it) is sent single posts before batches are tried again. */
const BATCH_OFF_MS = 10 * 60_000;
/** Whole-batch failures that may be the entries' doing (a 500, a 400) an entry may be in before it goes on the single route. */
const BATCH_FAILURES_MAX = 2;
/** `{"events":[` and `]}`: what a batch body holds besides its entries and the commas between them. */
const BATCH_ENVELOPE_BYTES = Buffer.byteLength(JSON.stringify({ events: [] }), "utf8");
/** The 4xx answers retrying can help: auth, timeout and rate limit. Every other 4xx is final. */
const RETRYABLE_4XX: readonly number[] = [401, 403, 408, 429];

/** 128 random bits, lowercase hex: matches the API's `^[a-z0-9]{16,64}$`. */
export function newEventId(): string {
  return randomBytes(16).toString("hex");
}

/** Outcome table (spec §4.8): retrying cannot help a 4xx, except auth, timeout and rate limit. */
export function classify(status: number): "done" | "retry" {
  if (status >= 200 && status < 300) return "done";
  if (status >= 400 && status < 500 && !RETRYABLE_4XX.includes(status)) return "done";
  return "retry";
}

/** `F0_GATEWAY_QUEUE_MAX`: a positive integer, anything else means the default. */
export function parseQueueMax(raw: string | undefined): number {
  if (raw === undefined || !/^\d{1,9}$/.test(raw.trim())) return DEFAULT_QUEUE_MAX;
  const n = Number(raw.trim());
  return n > 0 ? n : DEFAULT_QUEUE_MAX;
}

const BURST_LIMIT = 100_000;
const BURST_BYTES = 64 * 1024 * 1024;

/** Invalid settings never enable the additional memory allocation. */
export function parseBurstMax(raw: string | undefined): number {
  const n = raw && /^\d{1,6}$/.test(raw.trim()) ? Number(raw) : 0;
  return n <= BURST_LIMIT ? n : 0;
}

/** One entry's outcome in a batch answer. */
type EntryOutcome = "confirmed" | "done" | "retry";

/** How a batch's answer is taken (see `judgeBatch`). */
type BatchVerdict =
  | { kind: "results"; outcomes: EntryOutcome[] }
  | { kind: "faulted" }
  | { kind: "requeue"; retryAfterSec?: number }
  | { kind: "unavailable" }
  | { kind: "singly" };

/**
 * A batch's answer, for its `count` entries:
 * - 2xx whose `results` is an array of one result per entry, in order:
 *   each entry as its own result says (`resultOutcome`).
 * - 500 (an error that ended the batch's transaction: nothing of it was
 *   recorded), 400 (the envelope) and a 2xx that is not one result per entry
 *   (no telling which result is whose): `faulted`. Each entry waits out its
 *   own backoff, and the failure counts against it: at BATCH_FAILURES_MAX it
 *   goes on the single route, so one bad entry cannot keep failing the
 *   batches it is in.
 * - no answer (network error, timeout), 1xx, 3xx, 502, 503, 504 and any
 *   other 5xx but 500 (a proxy, an API restarting), 401, 408, 429, a 403
 *   other than `gateway_only`: `requeue`.
 *   The whole batch goes back in its place and the whole queue backs off
 *   (or waits the Retry-After); nothing says the entries are at fault.
 * - 404 (an API older than the batch route), 403 `gateway_only` (an API
 *   that does not take this gateway's batches): `unavailable`, the single
 *   route for BATCH_OFF_MS.
 * - any other 4xx (413, 422...): `singly`, the batch is refused as such; its
 *   entries go on the single route, each to its own answer.
 * Retrying an entry the API recorded is safe: it dedupes on (tokenId,
 * eventId), and answers it `duplicate`.
 */
export function judgeBatch(answer: BatchPostAnswer | null, count: number): BatchVerdict {
  if (!answer) return { kind: "requeue" };
  const { status, retryAfterSec, body } = answer;
  const retryAfter = retryAfterSec === undefined ? {} : { retryAfterSec };
  if (status >= 200 && status < 300) {
    const results = typeof body === "object" && body !== null ? (body as { results?: unknown }).results : undefined;
    if (!Array.isArray(results) || results.length !== count) return { kind: "faulted" };
    return { kind: "results", outcomes: results.map(resultOutcome) };
  }
  if (status === 404) return { kind: "unavailable" };
  if (status === 403 && errorCodeOf(body) === "gateway_only") return { kind: "unavailable" };
  if (status === 500 || status === 400) return { kind: "faulted" };
  if (status >= 400 && status < 500 && !RETRYABLE_4XX.includes(status)) return { kind: "singly" };
  return { kind: "requeue", ...retryAfter };
}

/**
 * One result, read element by element so that a newer API's additions do
 * not fail the rest: `recorded` and `duplicate` are done and confirm the
 * token (a 2xx on the single route); `rejected` is final whatever its code,
 * a code this gateway does not know included (as an unknown 4xx is), except
 * `internal`, which recorded nothing and is retried on the entry's own
 * backoff. A result it cannot read is retried the same way: if it was
 * recorded, the retry is answered `duplicate`.
 */
function resultOutcome(result: unknown): EntryOutcome {
  if (typeof result !== "object" || result === null) return "retry";
  const { status, code } = result as { status?: unknown; code?: unknown };
  if (status === "recorded" || status === "duplicate") return "confirmed";
  if (status === "rejected" && typeof code === "string") return code === "internal" ? "retry" : "done";
  return "retry";
}

/** The `error` of an API error answer (`{ error, message }`), if there is one. */
function errorCodeOf(body: unknown): string | undefined {
  if (typeof body !== "object" || body === null) return undefined;
  const error = (body as { error?: unknown }).error;
  return typeof error === "string" ? error : undefined;
}

/**
 * An entry's place in the age line: its enqueue time and whether it is
 * finished, never its payload, so that what the line keeps of finished
 * entries is bounded by its length, not by what their senders sent.
 */
interface AgeMark {
  enqueuedAt: number;
  /** Finished: out of every bound; the age line drops it when it reaches it. */
  released: boolean;
}

interface Item {
  entry: ForwardEntry;
  /** Enqueue order; restores FIFO when retried entries go back to the head. */
  seq: number;
  bytes: number;
  age: AgeMark;
  burst: boolean;
  /** Counted against the unconfirmed half of the queue, in entries and bytes. */
  unconfirmed: boolean;
  /** Whole-batch failures it was in that may be its own doing (a 500, a 400, an answer that does not fit). */
  batchFailures: number;
  /** Goes on the single route from now on, alone in its token's turn: its batches were `faulted` BATCH_FAILURES_MAX times, or one was refused with a 4xx. */
  single: boolean;
  /** While it waits out its own backoff: when it goes back to its token's FIFO. */
  notBefore: number;
  /** Its next own backoff, 1 s doubling to 30 s. */
  retryDelayMs: number;
}

/** One token's waiting entries, in `seq` order; in the ring while it has any. */
interface Lane {
  tokenId: string;
  fifo: Deque<Item>;
}

/** Entries waiting out their own backoff: a binary heap, soonest first, ties in enqueue order. */
class RetryHeap {
  private readonly items: Item[] = [];

  get length(): number {
    return this.items.length;
  }

  peek(): Item | undefined {
    return this.items[0];
  }

  push(item: Item): void {
    const a = this.items;
    a.push(item);
    let i = a.length - 1;
    while (i > 0) {
      const parent = (i - 1) >> 1;
      if (!sooner(a[i]!, a[parent]!)) break;
      [a[i], a[parent]] = [a[parent]!, a[i]!];
      i = parent;
    }
  }

  pop(): Item | undefined {
    const a = this.items;
    const top = a[0];
    const last = a.pop();
    if (top === undefined || last === undefined || a.length === 0) return top;
    a[0] = last;
    let i = 0;
    for (;;) {
      const l = 2 * i + 1;
      const r = l + 1;
      let m = i;
      if (l < a.length && sooner(a[l]!, a[m]!)) m = l;
      if (r < a.length && sooner(a[r]!, a[m]!)) m = r;
      if (m === i) break;
      [a[i], a[m]] = [a[m]!, a[i]!];
      i = m;
    }
    return top;
  }
}

function sooner(a: Item, b: Item): boolean {
  return a.notBefore < b.notBefore || (a.notBefore === b.notBefore && a.seq < b.seq);
}

/**
 * Waiting entries sit in one FIFO per token id, and the tokens with waiting
 * entries in a ring: an entry is taken from the token at the head of the
 * ring, which then goes to its tail. So one token's flood cannot hold
 * another token's event back by more than one round, on the single route
 * as in a batch (round-robin across tokens, FIFO within one). When more
 * than one entry can go and the API takes batches, a post carries up to
 * INCIDENT_BATCH_MAX entries and INCIDENT_BATCH_BODY_LIMIT bytes, taken
 * round-robin; when one can, it goes alone (lowest latency). An entry
 * marked `single` goes alone in its token's turn. An entry the API failed
 * (an `internal` result, a 500 on the single route, a `faulted` batch)
 * leaves its token's FIFO to wait out its own backoff, then goes back to
 * the head of that FIFO: it never holds its token, whose later events keep
 * flowing (order within a token is not kept after a failure: the API
 * dedupes on eventId, and an incident's time is its event's own). Only a
 * failure that is not the entries' doing (no answer, 1xx, 3xx, a 5xx but
 * 500, auth, rate limit) pauses the whole queue. Every bound counts an
 * entry from enqueue until it is done, waiting, backing off or in flight.
 */
export class ForwardQueue {
  private readonly post: QueueOpts["post"];
  private readonly postBatch: QueueOpts["postBatch"];
  private readonly maxEntries: number;
  private readonly maxBytes: number;
  private readonly perTokenMax: number;
  private readonly burstMax: number;
  private burstCount = 0;
  private burstBytes = 0;
  private readonly maxAgeMs: number;
  private readonly concurrency: number;
  private readonly maxBatchesInFlight: number;
  private readonly confirmedMax: number;
  private readonly maxBatchEvents: number;
  private readonly maxBatchBytes: number;
  private readonly now: () => number;

  /** Entries ready to go, per token id; a key exists only while its FIFO is not empty, and its lane is then in the ring. */
  private readonly lanes = new Map<string, Lane>();
  /** Every lane, once, in the order they are served. */
  private readonly ring = new Deque<Lane>();
  /** Entries waiting out their own backoff, out of their token's FIFO. */
  private readonly retrying = new RetryHeap();
  private wakeTimer: ReturnType<typeof setTimeout> | null = null;
  private wakeAt = Infinity;
  /** Entries in the lanes: ready to go now. */
  private readyCount = 0;
  private inFlightCount = 0;
  private postsInFlight = 0;
  private batchesInFlight = 0;
  /**
   * Every entry's age mark in enqueue order, finished ones dropped lazily
   * from the head (and in a sweep when they are most of it): its first live
   * mark is the oldest entry's, so stats() need not look at every entry.
   */
  private readonly ageLine = new Deque<AgeMark>();
  /** Ordinary entries per token id (waiting + in flight); a key exists only while > 0. */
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
    this.burstMax = parseBurstMax(String(opts.burstMax ?? 0));
    this.perTokenMax = opts.perTokenMax ?? DEFAULT_PER_TOKEN_MAX;
    this.maxAgeMs = opts.maxAgeMs ?? DEFAULT_MAX_AGE_MS;
    this.concurrency = opts.concurrency ?? DEFAULT_CONCURRENCY;
    this.maxBatchesInFlight = Math.max(1, Math.min(opts.maxBatchesInFlight ?? DEFAULT_MAX_BATCHES_IN_FLIGHT, this.concurrency));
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
    // Only expand a full per-token lane. Never spend ordinary capacity
    // on overflow, even while a burst is in flight or backing off.
    const burst = (this.perToken.get(entry.tokenId) ?? 0) >= this.perTokenMax;
    const full = burst
      ? unconfirmed || this.burstCount >= this.burstMax || this.burstBytes + bytes > BURST_BYTES
      : this.size() - this.burstCount >= this.maxEntries ||
        this.bytes + bytes > this.maxBytes ||
        (unconfirmed &&
          (this.unconfirmedCount >= this.maxEntries / 2 ||
            this.unconfirmedBytes + bytes > this.maxBytes / 2));
    if (full) {
      this.drop();
      return false;
    }
    const item: Item = {
      entry,
      seq: this.nextSeq++,
      bytes,
      burst,
      age: { enqueuedAt: this.now(), released: false },
      unconfirmed,
      batchFailures: 0,
      single: false,
      notBefore: 0,
      retryDelayMs: BACKOFF_MIN_MS,
    };
    this.laneOf(entry.tokenId, "tail").fifo.push(item);
    this.readyCount += 1;
    this.ageLine.push(item.age);
    if (burst) {
      this.burstCount++;
      this.burstBytes += bytes;
    } else {
      this.bytes += bytes;
      this.perToken.set(entry.tokenId, (this.perToken.get(entry.tokenId) ?? 0) + 1);
    }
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
    if (this.wakeTimer) clearTimeout(this.wakeTimer);
    this.wakeTimer = null;
    for (const done of [...this.flushWaiters]) done();
  }

  private size(): number {
    return this.readyCount + this.retrying.length + this.inFlightCount;
  }

  /** A token's lane; a new one joins the ring at its tail, or its head (put back: taken before any waiting entry). */
  private laneOf(tokenId: string, joinAt: "head" | "tail"): Lane {
    let lane = this.lanes.get(tokenId);
    if (!lane) {
      lane = { tokenId, fifo: new Deque<Item>() };
      this.lanes.set(tokenId, lane);
      if (joinAt === "head") this.ring.unshift(lane);
      else this.ring.push(lane);
    }
    return lane;
  }

  private batching(): boolean {
    return this.postBatch !== undefined && this.now() >= this.batchOffUntil;
  }

  private pump(): void {
    while (!this.stopped && !this.pauseTimer && this.postsInFlight < this.concurrency) {
      if (this.batching()) {
        // Batches at their cap: a lone ready event may still go alone (one
        // backing off is not ready); more wait for a batch to end.
        if (this.batchesInFlight >= this.maxBatchesInFlight && this.readyCount !== 1) break;
        const batch = this.takeBatch();
        if (batch.length > 1) this.startBatch(batch);
        else if (batch[0]) this.startSingle(batch[0]);
        else break; // nothing ready
        continue;
      }
      const next = this.takeNext();
      if (!next) break;
      this.startSingle(next);
    }
    this.notifyIfIdle();
  }

  private expired(item: Item): boolean {
    return this.now() - item.age.enqueuedAt > this.maxAgeMs;
  }

  /** Takes the head entry of the ring's head lane, which goes to the ring's tail if it has more. */
  private takeHead(lane: Lane): Item | undefined {
    this.ring.shift();
    const item = lane.fifo.shift();
    if (lane.fifo.length > 0) this.ring.push(lane);
    else this.lanes.delete(lane.tokenId);
    if (item) this.readyCount -= 1;
    return item;
  }

  /** The next entry round-robin across tokens, past expired entries (dropped). */
  private takeNext(): Item | undefined {
    for (;;) {
      const lane = this.ring.at(0);
      if (!lane) return undefined;
      const item = this.takeHead(lane);
      if (!item) continue; // unreachable: a lane in the ring has entries
      if (!this.expired(item)) return item;
      this.release(item);
      this.drop();
    }
  }

  /**
   * Up to maxBatchEvents entries, round-robin across tokens, whose batch
   * body stays within maxBatchBytes, measured entry by entry as they are
   * taken. The entry that would not fit stays where it is, its token at the
   * ring's head: it leads the next batch. One that fits no batch at all, or
   * is marked `single`, goes alone in its token's turn: taken first, it is
   * the whole of what this returns (sent on the single route); met later,
   * it ends the batch and goes next.
   */
  private takeBatch(): Item[] {
    const batch: Item[] = [];
    let bodyBytes = BATCH_ENVELOPE_BYTES;
    while (batch.length < this.maxBatchEvents) {
      const lane = this.ring.at(0);
      if (!lane) break;
      const head = lane.fifo.at(0);
      if (head && !this.expired(head)) {
        const extra = head.bytes + (batch.length > 0 ? 1 : 0);
        if (head.single || bodyBytes + extra > this.maxBatchBytes) {
          if (batch.length > 0) break;
          const alone = this.takeHead(lane);
          return alone ? [alone] : [];
        }
      }
      const item = this.takeHead(lane);
      if (!item) continue; // unreachable: a lane in the ring has entries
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
    this.batchesInFlight += 1;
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
    } else if (result?.status === 500) {
      // The API failed this event by itself: it alone waits.
      this.retryLater(item, result.retryAfterSec);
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
    this.batchesInFlight -= 1;
    this.inFlightCount -= items.length;
    if (this.stopped) return;
    const verdict = judgeBatch(answer, items.length);
    // An entry the API failed waits out its own backoff in the retry heap
    // (retryLater), and its token's later entries go on meanwhile. Entries
    // sent back as they were (putBack) go to the head of their tokens'
    // FIFOs; walked newest first, each lands ahead of what was taken after
    // it and the in-order walk stays short.
    switch (verdict.kind) {
      case "results":
        this.backoffMs = BACKOFF_MIN_MS;
        for (const [k, item] of items.entries()) {
          const outcome = verdict.outcomes[k];
          if (outcome === "retry") {
            this.retryLater(item);
            continue;
          }
          if (outcome === "confirmed") this.confirm(item.entry.tokenId);
          this.release(item);
        }
        break;
      case "faulted":
        for (const item of items) {
          item.batchFailures += 1;
          if (item.batchFailures >= BATCH_FAILURES_MAX) item.single = true;
          this.retryLater(item);
        }
        break;
      case "requeue":
        for (let k = items.length - 1; k >= 0; k--) this.putBack(items[k]!);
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
   * The API failed this entry: it leaves its token's FIFO to wait out its
   * own backoff (1 s doubling to 30 s), or the Retry-After when the API gave
   * one, then goes back to that FIFO (`wake`). Its token's later entries
   * keep their turns meanwhile.
   */
  private retryLater(item: Item, retryAfterSec?: number): void {
    let delayMs: number;
    if (retryAfterSec !== undefined && Number.isFinite(retryAfterSec) && retryAfterSec > 0) {
      delayMs = Math.min(retryAfterSec, RETRY_AFTER_MAX_SEC) * 1000;
    } else {
      delayMs = item.retryDelayMs;
      item.retryDelayMs = Math.min(item.retryDelayMs * 2, BACKOFF_MAX_MS);
    }
    item.notBefore = this.now() + delayMs;
    this.retrying.push(item);
    this.wakeBy(item.notBefore);
  }

  /** The wake timer goes off by `at` at the latest. */
  private wakeBy(at: number): void {
    if (at >= this.wakeAt || this.stopped) return;
    if (this.wakeTimer) clearTimeout(this.wakeTimer);
    this.wakeAt = at;
    this.wakeTimer = setTimeout(() => this.wake(), Math.max(0, at - this.now()));
    this.wakeTimer.unref?.();
  }

  /**
   * Entries whose backoff is over go back to their tokens' FIFOs, soonest
   * first; a token that had none joins the ring at its tail.
   */
  private wake(): void {
    this.wakeTimer = null;
    this.wakeAt = Infinity;
    if (this.stopped) return;
    const now = this.now();
    for (let next = this.retrying.peek(); next && next.notBefore <= now; next = this.retrying.peek()) {
      this.retrying.pop();
      this.insertInOrder(this.laneOf(next.entry.tokenId, "tail"), next);
    }
    const next = this.retrying.peek();
    if (next) this.wakeBy(next.notBefore);
    this.pump();
  }

  /**
   * Back in its place: at the head of its token's FIFO, after any entry put
   * back before it that was enqueued before it. The walk passes only such
   * entries, which were in flight with it: the cost does not grow with the
   * queue. A token that had no FIFO is back at the ring's head: its entries
   * were taken before any waiting one.
   */
  private putBack(item: Item): void {
    this.insertInOrder(this.laneOf(item.entry.tokenId, "head"), item);
  }

  private insertInOrder(lane: Lane, item: Item): void {
    const fifo = lane.fifo;
    let i = 0;
    while (i < fifo.length && fifo.at(i)!.seq < item.seq) i++;
    if (i === 0) fifo.unshift(item);
    else fifo.insertAt(i, item);
    this.readyCount += 1;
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
    item.age.released = true;
    if (item.burst) {
      this.burstCount--;
      this.burstBytes -= item.bytes;
    } else {
      this.bytes -= item.bytes;
      const n = (this.perToken.get(item.entry.tokenId) ?? 1) - 1;
      if (n > 0) this.perToken.set(item.entry.tokenId, n);
      else this.perToken.delete(item.entry.tokenId);
    }
    if (item.unconfirmed) {
      this.unconfirmedCount -= 1;
      this.unconfirmedBytes -= item.bytes;
    }
    this.trimAgeLine();
    // An entry stuck at the head (in flight, backing off, or paused) keeps
    // finished marks behind it: sweep them once they are most of the line
    // (amortised O(1)). A mark holds no payload: the line's memory is
    // bounded by its length, at most 2 * size() + 1024 marks.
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
