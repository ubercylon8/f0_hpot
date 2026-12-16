/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { INCIDENT_BATCH_BODY_LIMIT, type TriggerEvent } from "@f0/deception-shared";
import { Deque } from "./deque.js";
import {
  DEFAULT_MAX_BATCHES_IN_FLIGHT,
  ForwardQueue,
  classify,
  newEventId,
  parseQueueMax,
  parseBurstMax,
  type ForwardEntry,
  type QueueOpts,
} from "./forward-queue.js";

type PostResult = { status: number; retryAfterSec?: number };

const event: TriggerEvent = {
  kind: "http",
  tokenHint: "abcdefghjkmn",
  timestamp: "2026-12-10T00:00:00.000Z",
  sourceIp: "198.51.100.7",
  http: { method: "GET", host: "abcdefghjkmn.tokens.example.com", path: "/pixel.gif" },
};

let seq = 0;
function entry(tokenId = "abcdefghjkmn", ev: TriggerEvent = event): ForwardEntry {
  seq += 1;
  return { eventId: `e${String(seq).padStart(16, "0")}`, tokenId, severity: "medium", event: ev };
}

/** A post stub whose every call stays pending until the test settles it. */
function controllablePost() {
  const calls: { entry: ForwardEntry; resolve: (r: PostResult) => void; reject: (e: unknown) => void }[] = [];
  const post = vi.fn(
    (e: ForwardEntry) =>
      new Promise<PostResult>((resolve, reject) => {
        calls.push({ entry: e, resolve, reject });
      }),
  );
  return { post, calls };
}

const queues: ForwardQueue[] = [];
function makeQueue(opts: QueueOpts): ForwardQueue {
  const q = new ForwardQueue(opts);
  queues.push(q);
  return q;
}

/** Let resolved post promises run their continuations without moving the clock. */
const settle = () => vi.advanceTimersByTimeAsync(0);

let errSpy: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
  vi.useFakeTimers();
  errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  for (const q of queues.splice(0)) q.stop();
  vi.useRealTimers();
  errSpy.mockRestore();
});

describe("classify", () => {
  it("classifies statuses", () => {
    for (const s of [200, 201, 400, 404, 405, 409, 413, 422]) expect(classify(s)).toBe("done");
    for (const s of [301, 401, 403, 408, 429, 500, 503]) expect(classify(s)).toBe("retry");
  });
});

describe("newEventId", () => {
  it("mints ids the API accepts", () => expect(newEventId()).toMatch(/^[a-z0-9]{32}$/));
  it("mints a different id each time", () => expect(newEventId()).not.toBe(newEventId()));
});

describe("parseQueueMax", () => {
  it("accepts a positive integer and falls back to 10 000 otherwise", () => {
    expect(parseQueueMax("500")).toBe(500);
    for (const raw of [undefined, "", "0", "-5", "1.5", "abc", "10k", "99999999999999999999"]) {
      expect(parseQueueMax(raw)).toBe(10_000);
    }
  });
});

describe("ForwardQueue", () => {
  it("posts an entry once on 201", async () => {
    const post = vi.fn(async (): Promise<PostResult> => ({ status: 201 }));
    const q = makeQueue({ post });
    const e = entry();
    expect(q.enqueue(e)).toBe(true);
    await settle();
    await vi.advanceTimersByTimeAsync(60_000);
    expect(post).toHaveBeenCalledTimes(1);
    expect(post).toHaveBeenCalledWith(e);
    expect(q.stats()).toEqual({ queued: 0, oldestAgeSec: 0, dropped: 0 });
  });

  it("does not retry a 404", async () => {
    const post = vi.fn(async (): Promise<PostResult> => ({ status: 404 }));
    const q = makeQueue({ post });
    q.enqueue(entry());
    await vi.advanceTimersByTimeAsync(120_000);
    expect(post).toHaveBeenCalledTimes(1);
    expect(q.stats().queued).toBe(0);
    expect(q.stats().dropped).toBe(0);
  });

  it("retries a 503 after 1 s, then 2 s, capped at 30 s", async () => {
    const post = vi.fn(async (): Promise<PostResult> => ({ status: 503 }));
    const q = makeQueue({ post });
    q.enqueue(entry());
    await settle();
    expect(post).toHaveBeenCalledTimes(1);
    // Expected gaps: 1, 2, 4, 8, 16, 30, 30 s.
    const gaps = [1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000];
    for (const [i, gap] of gaps.entries()) {
      await vi.advanceTimersByTimeAsync(gap - 1);
      expect(post).toHaveBeenCalledTimes(i + 1);
      await vi.advanceTimersByTimeAsync(1);
      expect(post).toHaveBeenCalledTimes(i + 2);
    }
    expect(q.stats().queued).toBe(1);
  });

  it("resets the backoff after a done", async () => {
    const results: PostResult[] = [{ status: 503 }, { status: 503 }, { status: 201 }, { status: 503 }];
    const post = vi.fn(async (): Promise<PostResult> => results.shift() ?? { status: 201 });
    const q = makeQueue({ post });
    q.enqueue(entry());
    await settle(); // 503 → 1 s
    await vi.advanceTimersByTimeAsync(1_000); // 503 → 2 s
    await vi.advanceTimersByTimeAsync(2_000); // 201
    expect(post).toHaveBeenCalledTimes(3);
    q.enqueue(entry());
    await settle(); // 503 → back to 1 s, not 4 s
    expect(post).toHaveBeenCalledTimes(4);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(post).toHaveBeenCalledTimes(5);
  });

  it("honours retry-after", async () => {
    const results: PostResult[] = [{ status: 429, retryAfterSec: 7 }];
    const post = vi.fn(async (): Promise<PostResult> => results.shift() ?? { status: 201 });
    const q = makeQueue({ post });
    q.enqueue(entry());
    await settle();
    expect(post).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(6_999);
    expect(post).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(post).toHaveBeenCalledTimes(2);
    expect(q.stats().queued).toBe(0);
  });

  it("caps retry-after at 300 s", async () => {
    const results: PostResult[] = [{ status: 503, retryAfterSec: 86_400 }];
    const post = vi.fn(async (): Promise<PostResult> => results.shift() ?? { status: 201 });
    const q = makeQueue({ post });
    q.enqueue(entry());
    await settle();
    await vi.advanceTimersByTimeAsync(299_999);
    expect(post).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(post).toHaveBeenCalledTimes(2);
  });

  it("retries when post rejects", async () => {
    let n = 0;
    const post = vi.fn(async (): Promise<PostResult> => {
      n += 1;
      if (n === 1) throw new Error("ECONNREFUSED");
      return { status: 201 };
    });
    const q = makeQueue({ post });
    const e = entry();
    q.enqueue(e);
    await settle();
    expect(post).toHaveBeenCalledTimes(1);
    expect(q.stats().queued).toBe(1);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(post).toHaveBeenCalledTimes(2);
    expect(post).toHaveBeenLastCalledWith(e);
    expect(q.stats().queued).toBe(0);
  });

  it("treats a post that throws synchronously as a retry", async () => {
    let n = 0;
    const post = vi.fn((): Promise<PostResult> => {
      n += 1;
      if (n === 1) throw new Error("sync boom");
      return Promise.resolve({ status: 201 });
    });
    const q = makeQueue({ post });
    expect(() => q.enqueue(entry())).not.toThrow();
    await settle();
    await vi.advanceTimersByTimeAsync(1_000);
    expect(post).toHaveBeenCalledTimes(2);
    expect(q.stats().queued).toBe(0);
  });

  it("keeps at most 8 posts in flight", async () => {
    const { post, calls } = controllablePost();
    const q = makeQueue({ post });
    const entries = Array.from({ length: 20 }, () => entry());
    for (const e of entries) expect(q.enqueue(e)).toBe(true);
    await settle();
    await vi.advanceTimersByTimeAsync(60_000);
    expect(post).toHaveBeenCalledTimes(8);
    expect(q.stats().queued).toBe(20);
    // Finishing one frees one slot, and the next entry in order starts.
    calls[0]!.resolve({ status: 201 });
    await settle();
    expect(post).toHaveBeenCalledTimes(9);
    expect(calls.map((c) => c.entry)).toEqual(entries.slice(0, 9));
  });

  it("keeps order across a retry", async () => {
    const { post, calls } = controllablePost();
    const q = makeQueue({ post, concurrency: 1 });
    const a = entry();
    const b = entry();
    const c = entry();
    q.enqueue(a);
    q.enqueue(b);
    await settle();
    expect(calls.map((x) => x.entry)).toEqual([a]);
    calls[0]!.resolve({ status: 503 });
    await settle();
    q.enqueue(c); // enqueued after a's failure, during the pause
    await vi.advanceTimersByTimeAsync(1_000);
    expect(calls.map((x) => x.entry)).toEqual([a, a]);
    calls[1]!.resolve({ status: 201 });
    await settle();
    calls[2]!.resolve({ status: 201 });
    await settle();
    expect(calls.map((x) => x.entry)).toEqual([a, a, b, c]);
  });

  it("puts concurrent retries back in their original order", async () => {
    const { post, calls } = controllablePost();
    const q = makeQueue({ post, concurrency: 2 });
    const a = entry();
    const b = entry();
    const c = entry();
    q.enqueue(a);
    q.enqueue(b);
    q.enqueue(c);
    await settle();
    // b fails first, then a: both go back ahead of c, a before b.
    calls[1]!.resolve({ status: 503 });
    calls[0]!.resolve({ status: 503 });
    await settle();
    await vi.advanceTimersByTimeAsync(1_000);
    expect(calls.slice(2).map((x) => x.entry)).toEqual([a, b]);
  });

  it("drops the new entry when full and counts it", async () => {
    const { post, calls } = controllablePost();
    const q = makeQueue({ post, maxEntries: 3 });
    // Confirm the token first so the unconfirmed reserve does not apply.
    q.enqueue(entry("good"));
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    const kept = [entry("good"), entry("good"), entry("good")];
    for (const e of kept) expect(q.enqueue(e)).toBe(true);
    const late = entry("good");
    expect(q.enqueue(late)).toBe(false);
    expect(q.stats()).toMatchObject({ queued: 3, dropped: 1 });
    await settle();
    // The queued entries are the old ones: the new one was the one dropped.
    expect(calls.slice(1).map((x) => x.entry)).toEqual(kept);
  });

  it("reserves half the queue for confirmed tokens", async () => {
    const { post, calls } = controllablePost();
    const q = makeQueue({ post, maxEntries: 4 });
    q.enqueue(entry("good"));
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    // From here on post never settles.
    expect(q.enqueue(entry("a"))).toBe(true);
    expect(q.enqueue(entry("b"))).toBe(true);
    expect(q.enqueue(entry("c"))).toBe(false);
    expect(q.stats().dropped).toBe(1);
    expect(q.enqueue(entry("good"))).toBe(true);
    expect(q.enqueue(entry("good"))).toBe(true);
    expect(q.stats()).toMatchObject({ queued: 4, dropped: 1 });
  });

  // Large-header HTTP events, the shape that fills the byte cap first.
  const bigEvent: TriggerEvent = {
    ...event,
    http: { ...event.http!, userAgent: "u".repeat(8_000), headers: { "user-agent": "u".repeat(8_000) } },
  };
  const bigSize = (tokenId: string) => Buffer.byteLength(JSON.stringify(entry(tokenId, bigEvent)), "utf8");

  it("reserves half the bytes for confirmed tokens", async () => {
    const { post, calls } = controllablePost();
    const one = bigSize("rnd1");
    const q = makeQueue({ post, maxBytes: one * 4 + 10 });
    q.enqueue(entry("good"));
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    // From here on post never settles. Unconfirmed entries may hold half the bytes.
    expect(q.enqueue(entry("rnd1", bigEvent))).toBe(true);
    expect(q.enqueue(entry("rnd2", bigEvent))).toBe(true);
    expect(q.enqueue(entry("rnd3", bigEvent))).toBe(false);
    expect(q.stats()).toMatchObject({ queued: 2, dropped: 1 });
    // The other half stays free for a token the API has accepted before.
    expect(q.enqueue(entry("good", bigEvent))).toBe(true);
    expect(q.enqueue(entry("good", bigEvent))).toBe(true);
    expect(q.stats()).toMatchObject({ queued: 4, dropped: 1 });
  });

  it("releases unconfirmed bytes when an unconfirmed entry finishes", async () => {
    const { post, calls } = controllablePost();
    const one = bigSize("rnd1");
    const q = makeQueue({ post, maxBytes: one * 4 + 10 });
    expect(q.enqueue(entry("rnd1", bigEvent))).toBe(true);
    expect(q.enqueue(entry("rnd2", bigEvent))).toBe(true);
    expect(q.enqueue(entry("rnd3", bigEvent))).toBe(false);
    await settle();
    calls[0]!.resolve({ status: 404 }); // done, and does not confirm rnd1
    await settle();
    expect(q.enqueue(entry("rnd4", bigEvent))).toBe(true);
    expect(q.enqueue(entry("rnd5", bigEvent))).toBe(false);
    expect(q.stats()).toMatchObject({ queued: 2, dropped: 2 });
  });

  it("does not confirm a token on 404", async () => {
    const { post, calls } = controllablePost();
    const q = makeQueue({ post, maxEntries: 2 });
    q.enqueue(entry("gone"));
    await settle();
    calls[0]!.resolve({ status: 404 });
    await settle();
    expect(q.enqueue(entry("gone"))).toBe(true);
    expect(q.enqueue(entry("gone"))).toBe(false);
  });

  it("confirms a token on a duplicate 200", async () => {
    const { post, calls } = controllablePost();
    const q = makeQueue({ post, maxEntries: 2 });
    q.enqueue(entry("dup"));
    await settle();
    calls[0]!.resolve({ status: 200 });
    await settle();
    expect(q.enqueue(entry("dup"))).toBe(true);
    expect(q.enqueue(entry("dup"))).toBe(true);
  });

  it("forgets the least recently confirmed token beyond confirmedMax", async () => {
    const { post, calls } = controllablePost();
    const q = makeQueue({ post, maxEntries: 2, confirmedMax: 2 });
    for (const t of ["t1", "t2", "t3"]) {
      q.enqueue(entry(t));
      await settle();
      calls.at(-1)!.resolve({ status: 201 });
      await settle();
    }
    // Post never settles from here. t1 was evicted: it counts as unconfirmed (limit 1).
    expect(q.enqueue(entry("t1"))).toBe(true);
    expect(q.enqueue(entry("t1"))).toBe(false);
    // t3 is still confirmed.
    expect(q.enqueue(entry("t3"))).toBe(true);
  });

  it("makes burst memory opt-in and refuses invalid or excessive sizes", () => {
    for (const raw of [undefined, "", "-1", "3.5", "1e5", "100001"]) expect(parseBurstMax(raw)).toBe(0);
    expect(parseBurstMax("100000")).toBe(100_000);
  });

  it("reserves ordinary slots for other tokens and releases overflow only on completion", async () => {
    const { post, calls } = controllablePost();
    const q = makeQueue({ post, maxEntries: 4, perTokenMax: 1, burstMax: 2, concurrency: 8 });
    expect(q.enqueue(entry("hot"))).toBe(true);
    expect(q.enqueue(entry("hot"))).toBe(false);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    for (let i = 0; i < 3; i++) expect(q.enqueue(entry("hot"))).toBe(true);
    expect(q.enqueue(entry("hot"))).toBe(false);
    expect(q.enqueue(entry("other"))).toBe(true);
    expect(q.enqueue(entry("other"))).toBe(false);
    await settle();
    calls[2]!.resolve({ status: 201 });
    await settle();
    expect(q.enqueue(entry("hot"))).toBe(true);
    expect(q.enqueue(entry("hot"))).toBe(false);
    expect(q.stats()).toMatchObject({ queued: 4, dropped: 4 });
  });

  it("caps the shared burst by serialized bytes and keeps unrelated capacity", async () => {
    const { post, calls } = controllablePost();
    const q = makeQueue({ post, perTokenMax: 1, burstMax: 100_000, concurrency: 1 });
    q.enqueue(entry("hot"));
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    expect(q.enqueue(entry("hot"))).toBe(true);
    // Use a shared test payload and fixed-width event ids.
    const count = Math.floor(64 * 1024 * 1024 / bigSize("hot"));
    let accepted = 0;
    for (let i = 0; i <= count; i++) {
      if (q.enqueue(entry("hot", bigEvent))) accepted++;
    }
    expect(accepted).toBe(count);
    expect(q.enqueue(entry("other", bigEvent))).toBe(true);
    expect(q.stats().dropped).toBe(1);
  });

  it("keeps burst charges across retries and returns them after a successful drain", async () => {
    const { post, calls } = controllablePost();
    const q = makeQueue({ post, perTokenMax: 1, burstMax: 1, concurrency: 1 });
    q.enqueue(entry("hot"));
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    const ordinary = entry("hot");
    const extra = entry("hot");
    q.enqueue(ordinary);
    q.enqueue(extra);
    await settle();
    calls[1]!.resolve({ status: 503 });
    await settle();
    expect(q.enqueue(entry("hot"))).toBe(false);
    await vi.advanceTimersByTimeAsync(1000);
    expect(calls[2]!.entry.eventId).toBe(ordinary.eventId);
    calls[2]!.resolve({ status: 201 });
    await settle();
    expect(calls[3]!.entry.eventId).toBe(extra.eventId);
    calls[3]!.resolve({ status: 201 });
    await settle();
    expect(q.stats().queued).toBe(0);
    expect(q.enqueue(entry("hot"))).toBe(true);
    expect(q.enqueue(entry("hot"))).toBe(true);
  });

  it("caps one token at perTokenMax", async () => {
    const { post } = controllablePost();
    const q = makeQueue({ post, perTokenMax: 3 });
    for (let i = 0; i < 3; i++) expect(q.enqueue(entry("tok"))).toBe(true);
    expect(q.enqueue(entry("tok"))).toBe(false);
    expect(q.enqueue(entry("other"))).toBe(true);
    expect(q.stats()).toMatchObject({ queued: 4, dropped: 1 });
  });

  it("frees a token's slot when its entry finishes", async () => {
    const { post, calls } = controllablePost();
    const q = makeQueue({ post, perTokenMax: 1 });
    expect(q.enqueue(entry("tok"))).toBe(true);
    expect(q.enqueue(entry("tok"))).toBe(false);
    await settle();
    calls[0]!.resolve({ status: 404 });
    await settle();
    expect(q.enqueue(entry("tok"))).toBe(true);
  });

  it("caps total bytes", async () => {
    const { post, calls } = controllablePost();
    const one = Buffer.byteLength(JSON.stringify(entry("x")), "utf8");
    const q = makeQueue({ post, maxBytes: one * 2 + 10 });
    // Confirm "x" first so the unconfirmed half-reserve does not apply.
    q.enqueue(entry("x"));
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    expect(q.enqueue(entry("x"))).toBe(true);
    expect(q.enqueue(entry("x"))).toBe(true);
    expect(q.enqueue(entry("x"))).toBe(false);
    // Bytes are released when an entry finishes: one + 10 bytes are free.
    calls[1]!.resolve({ status: 201 });
    await settle();
    // Multi-byte characters count by their UTF-8 length: this entry is
    // one + 6 characters long but one + 21 bytes, so it does not fit.
    const accented: TriggerEvent = { ...event, http: { ...event.http!, path: "/" + "é".repeat(15) } };
    const e = entry("x", accented);
    expect(JSON.stringify(e).length).toBeLessThanOrEqual(one + 10);
    expect(q.enqueue(e)).toBe(false);
    expect(q.enqueue(entry("x"))).toBe(true);
    expect(q.stats()).toMatchObject({ queued: 2, dropped: 2 });
  });

  it("drops an entry older than an hour", async () => {
    const results: PostResult[] = [{ status: 503, retryAfterSec: 300 }];
    const post = vi.fn(async (): Promise<PostResult> => results.shift() ?? { status: 503, retryAfterSec: 300 });
    const q = makeQueue({ post });
    q.enqueue(entry());
    await settle();
    expect(q.stats().oldestAgeSec).toBe(0);
    await vi.advanceTimersByTimeAsync(3_300_000);
    expect(q.stats()).toMatchObject({ queued: 1, oldestAgeSec: 3_300 });
    const calls = post.mock.calls.length;
    await vi.advanceTimersByTimeAsync(300_000); // reaches the head at exactly 1 h: still posted
    expect(post.mock.calls.length).toBe(calls + 1);
    await vi.advanceTimersByTimeAsync(300_000); // at 1 h 5 min: dropped, not posted
    expect(post.mock.calls.length).toBe(calls + 1);
    expect(q.stats()).toEqual({ queued: 0, oldestAgeSec: 0, dropped: 1 });
  });

  it("logs drops at most once per 10 s with the count", async () => {
    const { post } = controllablePost();
    const q = makeQueue({ post, perTokenMax: 1 });
    q.enqueue(entry("tok"));
    for (let i = 0; i < 50; i++) q.enqueue(entry("tok"));
    expect(errSpy).toHaveBeenCalledTimes(1);
    expect(String(errSpy.mock.calls[0]![0])).toMatch(/dropped 1 event/);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(errSpy).toHaveBeenCalledTimes(2);
    expect(String(errSpy.mock.calls[1]![0])).toMatch(/dropped 49 event/);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(errSpy).toHaveBeenCalledTimes(2);
    expect(q.stats().dropped).toBe(50);
  });

  it("flush resolves when the queue empties, or at the timeout", async () => {
    // Empties: two entries posted after a 1 s retry.
    const results: PostResult[] = [{ status: 503 }];
    const post = vi.fn(async (): Promise<PostResult> => results.shift() ?? { status: 201 });
    const q = makeQueue({ post });
    q.enqueue(entry());
    q.enqueue(entry());
    let flushed = false;
    void q.flush(5_000).then(() => (flushed = true));
    await settle();
    expect(flushed).toBe(false);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(flushed).toBe(true);
    expect(q.stats().queued).toBe(0);

    // An idle queue flushes at once.
    let idle = false;
    void q.flush(5_000).then(() => (idle = true));
    await settle();
    expect(idle).toBe(true);

    // Timeout: the upstream parks the queue for 300 s; flush gives up at 5 s.
    const slow = vi.fn(async (): Promise<PostResult> => ({ status: 503, retryAfterSec: 300 }));
    const q2 = makeQueue({ post: slow });
    q2.enqueue(entry());
    let timedOut = false;
    void q2.flush(5_000).then(() => (timedOut = true));
    await vi.advanceTimersByTimeAsync(4_999);
    expect(timedOut).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(timedOut).toBe(true);
    expect(q2.stats().queued).toBe(1);
  });

  it("stop clears every timer and refuses new entries", async () => {
    const post = vi.fn(async (): Promise<PostResult> => ({ status: 503 }));
    const q = makeQueue({ post, perTokenMax: 1 });
    q.enqueue(entry());
    q.enqueue(entry()); // dropped: schedules nothing yet (first drop logs at once)
    q.enqueue(entry()); // second drop within 10 s: schedules the next log line
    await settle();
    let flushed = false;
    void q.flush(60_000).then(() => (flushed = true));
    q.stop();
    await settle();
    expect(flushed).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
    expect(q.enqueue(entry("other"))).toBe(false);
    await vi.advanceTimersByTimeAsync(120_000);
    expect(post).toHaveBeenCalledTimes(1);
  });
});

// ---- batches ----------------------------------------------------------------

type BatchAnswer = { status: number; retryAfterSec?: number; body?: unknown };
type BatchResult =
  | { status: "recorded"; incidentId: string; severity: "medium" }
  | { status: "duplicate"; incidentId: string }
  | { status: "rejected"; code: string };

const recorded = (): BatchResult => ({ status: "recorded", incidentId: "inc", severity: "medium" });
const answered = (results: BatchResult[]): BatchAnswer => ({ status: 200, body: { results } });
const allRecorded = (entries: ForwardEntry[]): BatchAnswer => answered(entries.map(() => recorded()));

/** A batch-post stub whose every call stays pending until the test settles it. */
function controllableBatch() {
  const calls: { entries: ForwardEntry[]; resolve: (r: BatchAnswer) => void; reject: (e: unknown) => void }[] = [];
  const postBatch = vi.fn(
    (entries: ForwardEntry[]) =>
      new Promise<BatchAnswer>((resolve, reject) => {
        calls.push({ entries, resolve, reject });
      }),
  );
  return { postBatch, calls };
}

/**
 * An API as the batch route behaves: it dedupes on (tokenId, eventId) and
 * answers at once; `failBatch(n)` answers the n-th batch call (1-based) with
 * that status instead, recording nothing of it.
 */
function fakeApi(failBatch: (n: number) => number | null = () => null) {
  const recordedKeys = new Map<string, number>();
  const sentAfterRecorded: string[] = [];
  const sends = new Map<string, number>();
  let batchCalls = 0;
  const keyOf = (e: ForwardEntry) => `${e.tokenId}|${e.eventId}`;
  const ingest = (e: ForwardEntry): BatchResult => {
    const k = keyOf(e);
    sends.set(k, (sends.get(k) ?? 0) + 1);
    if (recordedKeys.has(k)) {
      sentAfterRecorded.push(k);
      return { status: "duplicate", incidentId: "inc" };
    }
    recordedKeys.set(k, 1);
    return recorded();
  };
  const post = vi.fn(async (e: ForwardEntry): Promise<PostResult> => {
    const r = ingest(e);
    return { status: r.status === "recorded" ? 201 : 200 };
  });
  const postBatch = vi.fn(async (entries: ForwardEntry[]): Promise<BatchAnswer> => {
    batchCalls += 1;
    const fail = failBatch(batchCalls);
    if (fail !== null) {
      for (const e of entries) sends.set(keyOf(e), (sends.get(keyOf(e)) ?? 0) + 1);
      return { status: fail };
    }
    return answered(entries.map(ingest));
  });
  return { post, postBatch, recordedKeys, sentAfterRecorded, sends, keyOf };
}

describe("ForwardQueue batches", () => {
  it("allows 4 batches in flight by default", () => {
    expect(DEFAULT_MAX_BATCHES_IN_FLIGHT).toBe(4);
  });

  it(`keeps at most ${DEFAULT_MAX_BATCHES_IN_FLIGHT} batches in flight; the other posts wait for one to end`, async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, perTokenMax: 5_000 });
    // Eight singles take every slot (one event waited each time); then a flood waits.
    for (let i = 0; i < 8; i++) q.enqueue(entry(`lone${i}`));
    await settle();
    expect(calls).toHaveLength(8);
    for (let i = 0; i < 1_000; i++) q.enqueue(entry(`tok${i % 20}`));
    // Every single answered: slots free up, but only the cap's batches go.
    for (const c of calls) c.resolve({ status: 201 });
    await settle();
    expect(batches.calls).toHaveLength(DEFAULT_MAX_BATCHES_IN_FLIGHT);
    expect(calls).toHaveLength(8);
    // One batch answered: one more goes.
    batches.calls[0]!.resolve(allRecorded(batches.calls[0]!.entries));
    await settle();
    expect(batches.calls).toHaveLength(DEFAULT_MAX_BATCHES_IN_FLIGHT + 1);
  });

  it("with its batches at the cap, a lone waiting event still goes alone", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, maxBatchesInFlight: 1, concurrency: 3 });
    for (let i = 0; i < 3; i++) q.enqueue(entry(`lone${i}`));
    await settle();
    for (let i = 0; i < 5; i++) q.enqueue(entry(`tok${i}`));
    calls[0]!.resolve({ status: 201 });
    await settle();
    expect(batches.calls).toHaveLength(1);
    // Two waiting, the one batch allowed in flight: they wait.
    q.enqueue(entry("w1"));
    q.enqueue(entry("w2"));
    calls[1]!.resolve({ status: 201 });
    await settle();
    expect(calls).toHaveLength(3);
    expect(batches.calls).toHaveLength(1);
    // The batch ends: the two go as a batch; then a lone event goes alone, though a batch is in flight.
    batches.calls[0]!.resolve(allRecorded(batches.calls[0]!.entries));
    await settle();
    expect(batches.calls).toHaveLength(2);
    const lone = entry("alone");
    q.enqueue(lone);
    await settle();
    expect(calls.at(-1)?.entry).toBe(lone);
  });

  it("posts a lone event to the single route", async () => {
    const post = vi.fn(async (): Promise<PostResult> => ({ status: 201 }));
    const postBatch = vi.fn(async (entries: ForwardEntry[]) => allRecorded(entries));
    const q = makeQueue({ post, postBatch });
    q.enqueue(entry());
    await vi.advanceTimersByTimeAsync(60_000);
    expect(post).toHaveBeenCalledTimes(1);
    expect(postBatch).not.toHaveBeenCalled();
  });

  it("batches only when more than one event waits", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1 });
    const a = entry();
    const b = entry("other");
    const c = entry();
    q.enqueue(a);
    q.enqueue(b);
    q.enqueue(c);
    await settle();
    expect(calls.map((x) => x.entry)).toEqual([a]);
    calls[0]!.resolve({ status: 201 });
    await settle();
    // Two waited when the slot freed: one batch, round-robin in the order
    // the tokens came to wait (a's token left the round when a was taken).
    expect(batches.calls.map((x) => x.entries)).toEqual([[b, c]]);
    batches.calls[0]!.resolve(allRecorded([b, c]));
    await settle();
    expect(q.stats().queued).toBe(0);
    // One waiting again: the single route.
    const d = entry();
    q.enqueue(d);
    await settle();
    expect(calls.map((x) => x.entry)).toEqual([a, d]);
    expect(batches.postBatch).toHaveBeenCalledTimes(1);
  });

  it("takes at most 100 events a batch", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1, perTokenMax: 1_000 });
    for (let i = 0; i < 251; i++) q.enqueue(entry());
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    expect(batches.calls[0]!.entries).toHaveLength(100);
    batches.calls[0]!.resolve(allRecorded(batches.calls[0]!.entries));
    await settle();
    expect(batches.calls[1]!.entries).toHaveLength(100);
    batches.calls[1]!.resolve(allRecorded(batches.calls[1]!.entries));
    await settle();
    expect(batches.calls[2]!.entries).toHaveLength(50);
  });

  it("puts another token's event in the first batch after a 1,000-event flood on one token", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1, perTokenMax: 2_000 });
    const flood = Array.from({ length: 1_000 }, () => entry("flood"));
    for (const e of flood) expect(q.enqueue(e)).toBe(true);
    const other = entry("other");
    expect(q.enqueue(other)).toBe(true);
    await settle();
    expect(calls.map((x) => x.entry)).toEqual([flood[0]]);
    calls[0]!.resolve({ status: 201 });
    await settle();
    const first = batches.calls[0]!.entries;
    expect(first).toHaveLength(100);
    expect(first).toContain(other);
    // Round-robin across tokens, FIFO within one.
    expect(first[0]).toBe(flood[1]);
    expect(first[1]).toBe(other);
    expect(first.slice(2)).toEqual(flood.slice(2, 100));
  });

  it("never puts a later token's event behind more than one batch of a flood", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, perTokenMax: 5_000 });
    for (let i = 0; i < 3_000; i++) q.enqueue(entry("flood"));
    await settle();
    // Eight slots busy (the first eight went singly, one waiting each time).
    expect(calls).toHaveLength(8);
    const critical = entry("cloud");
    q.enqueue(critical);
    calls[0]!.resolve({ status: 201 });
    await settle();
    expect(batches.calls).toHaveLength(1);
    expect(batches.calls[0]!.entries).toContain(critical);

    // After a failed batch: its events go back in their place, the pause
    // passes, and the next batch still carries a token that arrived meanwhile.
    const second = entry("cloud2");
    calls[1]!.resolve({ status: 201 });
    await settle();
    expect(batches.calls).toHaveLength(2);
    batches.calls[1]!.resolve({ status: 503 });
    await settle();
    q.enqueue(second);
    await settle();
    expect(batches.calls).toHaveLength(2); // paused
    await vi.advanceTimersByTimeAsync(1_000);
    expect(batches.calls).toHaveLength(3);
    expect(batches.calls[2]!.entries).toContain(second);
    expect(batches.calls[2]!.entries.slice(0, 1)).toEqual(batches.calls[1]!.entries.slice(0, 1));
  });

  it("retries every event of a batch answered 500 mid-flood, and records none twice", async () => {
    const api = fakeApi((n) => (n === 3 ? 500 : null));
    const q = makeQueue({ post: api.post, postBatch: api.postBatch, perTokenMax: 1_000, concurrency: 2 });
    const all: ForwardEntry[] = [];
    for (let i = 0; i < 600; i++) all.push(entry("flood"));
    for (let i = 0; i < 20; i++) all.push(entry(`tok${i % 5}`));
    for (const e of all) expect(q.enqueue(e)).toBe(true);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(q.stats()).toMatchObject({ queued: 0, dropped: 0 });
    expect(new Set(all.map((e) => e.eventId)).size).toBe(all.length);
    for (const e of all) expect(api.recordedKeys.has(api.keyOf(e))).toBe(true);
    expect(api.recordedKeys.size).toBe(all.length);
    // The failed batch's events were sent again; nothing recorded was.
    expect(api.sentAfterRecorded).toEqual([]);
    const failed = api.postBatch.mock.calls[2]![0];
    expect(failed.length).toBeGreaterThan(1);
    for (const e of failed) expect(api.sends.get(api.keyOf(e))).toBe(2);
  });

  it("retries only the events a 200 answered internal", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1 });
    const [lead, a, b, c] = [entry("t1"), entry("t1"), entry("t2"), entry("t3")];
    for (const e of [lead, a, b, c]) q.enqueue(e);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    expect(batches.calls[0]!.entries).toEqual([a, b, c]);
    batches.calls[0]!.resolve(
      answered([recorded(), { status: "rejected", code: "internal" }, { status: "rejected", code: "no_match" }]),
    );
    await settle();
    expect(q.stats().queued).toBe(1);
    // Retried like a 5xx: after the backoff, alone, so on the single route.
    await vi.advanceTimersByTimeAsync(999);
    expect(calls).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(calls.map((x) => x.entry)).toEqual([lead, b]);
    expect(batches.postBatch).toHaveBeenCalledTimes(1);
  });

  it("retries the whole batch when the answer does not fit it", async () => {
    for (const bad of [answered([recorded(), recorded()]), { status: 200 }, { status: 200, body: { results: "no" } }]) {
      const { post, calls } = controllablePost();
      const batches = controllableBatch();
      const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1 });
      const [lead, a, b, c] = [entry(), entry(), entry(), entry()];
      for (const e of [lead, a, b, c]) q.enqueue(e);
      await settle();
      calls[0]!.resolve({ status: 201 });
      await settle();
      batches.calls[0]!.resolve(bad);
      await settle();
      expect(q.stats().queued).toBe(3);
      await vi.advanceTimersByTimeAsync(1_000);
      expect(batches.calls[1]!.entries).toEqual([a, b, c]);
      q.stop();
    }
  });

  it("falls back to single posts for 10 minutes when the API has no batch route", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1 });
    const [lead, a, b] = [entry(), entry(), entry()];
    for (const e of [lead, a, b]) q.enqueue(e);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    batches.calls[0]!.resolve({ status: 404 });
    await settle();
    // At once, no pause, one by one and in order.
    expect(calls.map((x) => x.entry)).toEqual([lead, a]);
    calls[1]!.resolve({ status: 201 });
    await settle();
    expect(calls.map((x) => x.entry)).toEqual([lead, a, b]);
    // Remembered: events waiting together still go singly.
    const [c, d, e] = [entry(), entry(), entry()];
    for (const x of [c, d, e]) q.enqueue(x);
    calls[2]!.resolve({ status: 201 });
    await settle();
    expect(calls.map((x) => x.entry)).toEqual([lead, a, b, c]);
    expect(batches.postBatch).toHaveBeenCalledTimes(1);
    calls[3]!.resolve({ status: 201 });
    await settle();
    calls[4]!.resolve({ status: 201 });
    await settle();
    calls[5]!.resolve({ status: 201 });
    await settle();
    // Ten minutes on, the batch route is tried again.
    await vi.advanceTimersByTimeAsync(10 * 60_000);
    const [f, g, h] = [entry(), entry(), entry()];
    for (const x of [f, g, h]) q.enqueue(x);
    await settle();
    expect(calls.at(-1)!.entry).toBe(f);
    calls.at(-1)!.resolve({ status: 201 });
    await settle();
    expect(batches.calls.at(-1)!.entries).toEqual([g, h]);
  });

  it("treats 403 gateway_only like a missing batch route, and another 403 as a retry", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1 });
    const [lead, a, b] = [entry(), entry(), entry()];
    for (const e of [lead, a, b]) q.enqueue(e);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    batches.calls[0]!.resolve({ status: 403, body: { error: "forbidden" } });
    await settle();
    expect(calls).toHaveLength(1); // paused, nothing singly
    await vi.advanceTimersByTimeAsync(1_000);
    expect(batches.calls[1]!.entries).toEqual([a, b]);
    batches.calls[1]!.resolve({ status: 403, body: { error: "gateway_only", message: "post events one by one" } });
    await settle();
    expect(calls.map((x) => x.entry)).toEqual([lead, a]);
  });

  it("posts every event singly without a batch poster (open mode)", async () => {
    const { post, calls } = controllablePost();
    const q = makeQueue({ post, concurrency: 1 });
    const es = [entry(), entry("other"), entry()];
    for (const e of es) q.enqueue(e);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    calls[1]!.resolve({ status: 201 });
    await settle();
    expect(calls.map((x) => x.entry)).toEqual([es[0], es[1], es[2]]);
  });

  it("sends a batch's events singly once it failed twice with a 500 or a 400", async () => {
    for (const status of [500, 400]) {
      const { post, calls } = controllablePost();
      const batches = controllableBatch();
      const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1 });
      const [lead, a, b] = [entry(), entry("other"), entry()];
      for (const e of [lead, a, b]) q.enqueue(e);
      await settle();
      calls[0]!.resolve({ status: 201 });
      await settle();
      batches.calls[0]!.resolve({ status });
      expect(batches.calls[0]!.entries).toEqual([a, b]);
      await vi.advanceTimersByTimeAsync(1_000);
      expect(batches.calls[1]!.entries).toEqual([a, b]);
      batches.calls[1]!.resolve({ status });
      await vi.advanceTimersByTimeAsync(2_000);
      // Its events go one by one now, in order; a later pair is batched again.
      expect(calls.map((x) => x.entry)).toEqual([lead, a]);
      const [c, d] = [entry(), entry()];
      q.enqueue(c);
      q.enqueue(d);
      calls[1]!.resolve({ status: 201 });
      await settle();
      expect(calls.map((x) => x.entry)).toEqual([lead, a, b]);
      calls[2]!.resolve({ status: 201 });
      await settle();
      expect(batches.calls[2]!.entries).toEqual([c, d]);
      expect(batches.postBatch).toHaveBeenCalledTimes(3);
      q.stop();
    }
  });

  it("does not count a network error, 401, 408 or 429 towards sending singly", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1 });
    const [lead, a, b] = [entry(), entry(), entry()];
    for (const e of [lead, a, b]) q.enqueue(e);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    batches.calls[0]!.reject(new Error("ECONNRESET"));
    await vi.advanceTimersByTimeAsync(1_000);
    batches.calls[1]!.resolve({ status: 401 });
    await vi.advanceTimersByTimeAsync(2_000);
    batches.calls[2]!.resolve({ status: 408 });
    await vi.advanceTimersByTimeAsync(4_000);
    batches.calls[3]!.resolve({ status: 429, retryAfterSec: 7 });
    await vi.advanceTimersByTimeAsync(6_999);
    expect(batches.calls).toHaveLength(4);
    await vi.advanceTimersByTimeAsync(1);
    expect(batches.calls).toHaveLength(5);
    expect(batches.calls[4]!.entries).toEqual([a, b]);
    expect(calls).toHaveLength(1);
  });

  it("sends a batch's events singly when it is refused with another 4xx", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1 });
    const [lead, a, b] = [entry(), entry(), entry()];
    for (const e of [lead, a, b]) q.enqueue(e);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    batches.calls[0]!.resolve({ status: 413 });
    await settle();
    expect(calls.map((x) => x.entry)).toEqual([lead, a]);
    calls[1]!.resolve({ status: 201 });
    await settle();
    expect(calls.map((x) => x.entry)).toEqual([lead, a, b]);
  });

  it("builds batches under the batch body limit, measured as it goes", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1, perTokenMax: 1_000 });
    const big = (tokenId: string): ForwardEntry =>
      entry(tokenId, { ...event, http: { ...event.http!, userAgent: "u".repeat(90_000) } });
    const es = [big("lead"), ...Array.from({ length: 30 }, (_, i) => big(`t${i}`))];
    for (const e of es) expect(q.enqueue(e)).toBe(true);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    const bytes = (xs: ForwardEntry[]) => Buffer.byteLength(JSON.stringify({ events: xs }), "utf8");
    const first = batches.calls[0]!.entries;
    expect(bytes(first)).toBeLessThanOrEqual(INCIDENT_BATCH_BODY_LIMIT);
    // Filled: the next event would not have fitted.
    expect(bytes([...first, es[first.length + 1]!])).toBeGreaterThan(INCIDENT_BATCH_BODY_LIMIT);
    expect(first).toEqual(es.slice(1, first.length + 1));
    batches.calls[0]!.resolve(allRecorded(first));
    await settle();
    // The event that did not fit leads the next batch.
    expect(batches.calls[1]!.entries[0]).toBe(es[first.length + 1]);
  });

  it("sends an event larger than a batch may be on the single route", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1, maxBatchBytes: 2_000 });
    const huge = entry("huge", { ...event, http: { ...event.http!, userAgent: "u".repeat(3_000) } });
    const [lead, small] = [entry(), entry()];
    for (const e of [lead, huge, small]) q.enqueue(e);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    // huge fits no batch: it goes alone, then small, alone too.
    expect(calls.map((x) => x.entry)).toEqual([lead, huge]);
    calls[1]!.resolve({ status: 201 });
    await settle();
    expect(calls.map((x) => x.entry)).toEqual([lead, huge, small]);
    expect(batches.postBatch).not.toHaveBeenCalled();
  });

  it("confirms the tokens a batch recorded, not those it rejected", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1, maxEntries: 6 });
    const [lead, a, b] = [entry("lead"), entry("good"), entry("gone")];
    for (const e of [lead, a, b]) expect(q.enqueue(e)).toBe(true);
    await settle();
    calls[0]!.resolve({ status: 404 });
    await settle();
    expect(batches.calls[0]!.entries).toEqual([a, b]);
    batches.calls[0]!.resolve(answered([{ status: "duplicate", incidentId: "inc" }, { status: "rejected", code: "unknown_token" }]));
    await settle();
    expect(q.stats()).toMatchObject({ queued: 0, dropped: 0 });
    // From here nothing settles: "good" may use the confirmed half, "gone" only the other.
    for (let i = 0; i < 3; i++) expect(q.enqueue(entry("gone"))).toBe(true);
    expect(q.enqueue(entry("gone"))).toBe(false);
    for (let i = 0; i < 3; i++) expect(q.enqueue(entry("good"))).toBe(true);
    expect(q.stats()).toMatchObject({ queued: 6, dropped: 1 });
  });

  it("drops an entry older than an hour when it is taken for a batch, and counts it", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1 });
    const [lead, old1, old2] = [entry(), entry("a"), entry("b")];
    for (const e of [lead, old1, old2]) q.enqueue(e);
    await settle();
    await vi.advanceTimersByTimeAsync(3_600_001);
    const fresh = [entry("c"), entry("d")];
    for (const e of fresh) q.enqueue(e);
    calls[0]!.resolve({ status: 201 });
    await settle();
    expect(batches.calls[0]!.entries).toEqual(fresh);
    expect(q.stats()).toMatchObject({ queued: 2, dropped: 2, oldestAgeSec: 0 });
  });
});

describe("ForwardQueue fairness after failures", () => {
  /** The flood queued behind a first post, then its first batch in flight: answers the stubs. */
  async function floodInFlight(floodSize: number) {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1, perTokenMax: 1_000 });
    for (let i = 0; i < floodSize; i++) q.enqueue(entry("flood"));
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    expect(batches.calls[0]!.entries).toHaveLength(100);
    return { q, calls, batches };
  }

  it("sends a token's entries refused into single posts in its turns, not ahead of other tokens", async () => {
    const { q, calls, batches } = await floodInFlight(301);
    batches.calls[0]!.resolve({ status: 413 }); // the 100 go singly
    await settle();
    expect(calls).toHaveLength(2);
    const other = entry("other");
    q.enqueue(other);
    calls[1]!.resolve({ status: 201 });
    await settle();
    calls.at(-1)!.resolve({ status: 201 });
    await settle();
    // Within one round: at most one of the flood's singles before it.
    const after = [...calls.slice(2).map((c) => c.entry), ...batches.calls.slice(1).flatMap((b) => b.entries)];
    expect(after.slice(0, 2)).toContain(other);
  });

  it("sends another token's event within one round after a flood's batch failed twice with 500", async () => {
    // The failed batch is the whole flood: its entries wait out their backoff, nothing passes them.
    const { q, calls, batches } = await floodInFlight(101);
    batches.calls[0]!.resolve({ status: 500 });
    await vi.advanceTimersByTimeAsync(1_000);
    expect(batches.calls[1]!.entries).toEqual(batches.calls[0]!.entries);
    batches.calls[1]!.resolve({ status: 500 }); // the 100 go singly now
    await vi.advanceTimersByTimeAsync(2_000);
    const sent = calls.length;
    expect(sent).toBeGreaterThan(1);
    const other = entry("other");
    q.enqueue(other);
    calls.at(-1)!.resolve({ status: 201 });
    await settle();
    calls.at(-1)!.resolve({ status: 201 });
    await settle();
    const after = calls.slice(sent).map((c) => c.entry);
    expect(after.slice(0, 2)).toContain(other);
  });

  it("does not count 502, 503 or 504 towards sending singly", async () => {
    for (const status of [502, 503, 504]) {
      const { q, calls, batches } = await floodInFlight(150);
      let gap = 1_000;
      for (let k = 0; k < 3; k++) {
        batches.calls[k]!.resolve({ status });
        await vi.advanceTimersByTimeAsync(gap);
        gap *= 2;
        expect(batches.calls[k + 1]!.entries).toEqual(batches.calls[0]!.entries);
      }
      expect(calls).toHaveLength(1);
      q.stop();
    }
  });

  it("delays an event the API keeps failing alone, and only it: every token flows, its own included", async () => {
    const sentAt = new Map<string, number[]>();
    const note = (e: ForwardEntry) => sentAt.set(e.eventId, [...(sentAt.get(e.eventId) ?? []), Date.now()]);
    let poisonId = "";
    const post = vi.fn(async (e: ForwardEntry): Promise<PostResult> => {
      note(e);
      return { status: e.eventId === poisonId ? 500 : 201 };
    });
    const postBatch = vi.fn(async (entries: ForwardEntry[]) => {
      entries.forEach(note);
      return answered(entries.map((e) => (e.eventId === poisonId ? { status: "rejected", code: "internal" } : recorded())));
    });
    const q = makeQueue({ post, postBatch, maxAgeMs: 20_000 });
    const poison = entry("bad");
    poisonId = poison.eventId;
    q.enqueue(poison);
    q.enqueue(entry("t0")); // so it also meets a batch
    const enqueuedAt = new Map<string, number>();
    for (let i = 0; i < 150; i++) {
      const e = entry(`t${i % 20}`);
      enqueuedAt.set(e.eventId, Date.now());
      q.enqueue(e);
      if (i % 10 === 5) {
        // The poisoned event's own token: its later events pass it.
        const behind = entry("bad");
        enqueuedAt.set(behind.eventId, Date.now());
        q.enqueue(behind);
      }
      await vi.advanceTimersByTimeAsync(100);
    }
    // Every event but the poisoned one went at once, whatever it did.
    for (const [id, at] of enqueuedAt) expect(sentAt.get(id)).toEqual([at]);
    // The poisoned event on its own backoff: 0, 1, 3, 7 s (and 15 s).
    const tries = sentAt.get(poison.eventId)!;
    expect(tries.slice(0, 4).map((t) => t - tries[0]!)).toEqual([0, 1_000, 3_000, 7_000]);
    // At the maximum age it is dropped and counted.
    await vi.advanceTimersByTimeAsync(30_000);
    expect(q.stats()).toMatchObject({ queued: 0, dropped: 1 });
  });

  it("sends a critical on a poisoned event's token in the next round, not after the poisoned one's backoff", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1 });
    const [lead, poison, other] = [entry("t0"), entry("tA"), entry("tB")];
    for (const e of [lead, poison, other]) q.enqueue(e);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    expect(batches.calls[0]!.entries).toEqual([poison, other]);
    batches.calls[0]!.resolve(answered([{ status: "rejected", code: "internal" }, recorded()]));
    await settle();
    const critical = entry("tA");
    q.enqueue(critical);
    await settle();
    expect(calls.map((c) => c.entry)).toEqual([lead, critical]);
    // The poisoned one goes again after its own 1 s.
    calls[1]!.resolve({ status: 201 });
    await vi.advanceTimersByTimeAsync(1_000);
    expect(calls.map((c) => c.entry)).toEqual([lead, critical, poison]);
  });

  it("does not chain the backoffs of several poisoned events on one token", async () => {
    const sentAt = new Map<string, number[]>();
    const poisoned = new Set<string>();
    const post = vi.fn(async (e: ForwardEntry): Promise<PostResult> => {
      sentAt.set(e.eventId, [...(sentAt.get(e.eventId) ?? []), Date.now()]);
      return { status: poisoned.has(e.eventId) ? 500 : 201 };
    });
    const q = makeQueue({ post, concurrency: 1 });
    const ps = [entry("tA"), entry("tA"), entry("tA")];
    for (const p of ps) poisoned.add(p.eventId);
    const good = entry("tA");
    const t0 = Date.now();
    for (const e of [...ps, good]) q.enqueue(e);
    await settle();
    // Each poisoned one tried once, then the good one, at once.
    expect([...ps, good].map((e) => sentAt.get(e.eventId))).toEqual([[t0], [t0], [t0], [t0]]);
    // Each retried after its own 1 s, all three together: not 1, 2, 3 s.
    await vi.advanceTimersByTimeAsync(1_000);
    for (const p of ps) expect(sentAt.get(p.eventId)!.map((t) => t - sentAt.get(p.eventId)![0]!)).toEqual([0, 1_000]);
    expect(sentAt.get(good.eventId)).toHaveLength(1);
  });

  it("has two entries of one token that failed alone in flight together, each sent until done once", async () => {
    const { post, calls } = controllablePost();
    const q = makeQueue({ post, concurrency: 4 });
    const [a, b] = [entry("tA"), entry("tA")];
    q.enqueue(a);
    q.enqueue(b);
    await settle();
    calls[0]!.resolve({ status: 500 });
    calls[1]!.resolve({ status: 500 });
    await vi.advanceTimersByTimeAsync(1_000);
    // Both back at once, both in flight together.
    expect(calls.slice(2).map((c) => c.entry)).toEqual([a, b]);
    calls[3]!.resolve({ status: 201 });
    calls[2]!.resolve({ status: 201 });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(calls).toHaveLength(4);
    expect(q.stats()).toMatchObject({ queued: 0, dropped: 0 });
  });

  it("drops at its maximum age an entry waiting out a long Retry-After, and counts it", async () => {
    const post = vi.fn(async (): Promise<PostResult> => ({ status: 500, retryAfterSec: 300 }));
    const q = makeQueue({ post, maxAgeMs: 60_000 });
    q.enqueue(entry("tA"));
    await settle();
    expect(post).toHaveBeenCalledTimes(1);
    expect(q.stats()).toMatchObject({ queued: 1, dropped: 0 });
    await vi.advanceTimersByTimeAsync(300_000);
    // Taken at the end of its wait, it is older than its maximum age: dropped, not sent.
    expect(post).toHaveBeenCalledTimes(1);
    expect(q.stats()).toMatchObject({ queued: 0, dropped: 1 });
  });

  it("stop clears the timer of an entry waiting out its own backoff", async () => {
    const post = vi.fn(async (): Promise<PostResult> => ({ status: 500 }));
    const q = makeQueue({ post });
    q.enqueue(entry("tA"));
    await settle();
    q.stop();
    expect(vi.getTimerCount()).toBe(0);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(post).toHaveBeenCalledTimes(1);
  });

  it("at the batch cap sends a lone ready event alone, though another entry waits out its backoff", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 2, maxBatchesInFlight: 1 });
    const [s1, s2, p, y] = [entry("t1"), entry("t2"), entry("tP"), entry("tY")];
    for (const e of [s1, s2, p, y]) q.enqueue(e);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    expect(batches.calls[0]!.entries).toEqual([p, y]);
    batches.calls[0]!.resolve(answered([{ status: "rejected", code: "internal" }, recorded()]));
    await settle(); // p waits out 1 s
    const a = entry("tQ");
    q.enqueue(a); // a slot is free: alone
    await settle();
    const [b, c] = [entry("tR"), entry("tS")];
    q.enqueue(b);
    q.enqueue(c);
    calls[1]!.resolve({ status: 201 });
    await settle();
    expect(batches.calls[1]!.entries).toEqual([b, c]); // the one batch allowed
    calls[2]!.resolve({ status: 201 });
    await settle();
    const critical = entry("tC");
    q.enqueue(critical);
    await settle();
    expect(calls.at(-1)!.entry).toBe(critical);
  });

  it("counts a 2xx whose results do not fit the batch towards sending its events singly", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1 });
    const [lead, a, b] = [entry(), entry("other"), entry()];
    for (const e of [lead, a, b]) q.enqueue(e);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    batches.calls[0]!.resolve(answered([recorded()]));
    await vi.advanceTimersByTimeAsync(1_000);
    expect(batches.calls[1]!.entries).toEqual([a, b]);
    batches.calls[1]!.resolve({ status: 200 });
    await vi.advanceTimersByTimeAsync(2_000);
    expect(calls.map((x) => x.entry)).toEqual([lead, a]);
    expect(batches.calls).toHaveLength(2);
  });

  it("keeps no finished entry's payload while an older entry is stuck at the head", async () => {
    const big = { ...event, http: { ...event.http!, userAgent: "u".repeat(30_000) } };
    const stuck = entry("stuck");
    const post = vi.fn(async (e: ForwardEntry): Promise<PostResult> => ({ status: e === stuck ? 500 : 201 }));
    const q = makeQueue({ post, perTokenMax: 10_000 });
    q.enqueue(stuck);
    for (let i = 0; i < 6_000; i++) {
      q.enqueue(entry(`t${i % 50}`, big));
      if (i % 100 === 0) await settle();
    }
    await settle();
    expect(q.stats().queued).toBe(1);
    // What the age line still reaches of finished entries' payloads.
    const line = (q as unknown as { ageLine: Deque<object> }).ageLine;
    let payloadBytes = 0;
    for (let i = 0; i < line.length; i++) {
      const held = (line.at(i) as { entry?: ForwardEntry }).entry;
      if (held && held !== stuck) payloadBytes += Buffer.byteLength(JSON.stringify(held), "utf8");
    }
    expect(payloadBytes).toBe(0);
    expect(line.length).toBeLessThanOrEqual(2 * 1 + 1024);
  });

  it("does not count an internal result towards sending singly", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1 });
    const [lead, a, b] = [entry("t1"), entry("t1"), entry("t2")];
    for (const e of [lead, a, b]) q.enqueue(e);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    const internal = { status: "rejected", code: "internal" } as const;
    const answerFor = (entries: ForwardEntry[]) => answered(entries.map((e) => (e === a ? internal : recorded())));
    batches.calls[0]!.resolve(answerFor(batches.calls[0]!.entries));
    await settle();
    // a waits 1 s (t3 goes meanwhile); then it is batched with t4, and again after 2 s with t6.
    q.enqueue(entry("t3"));
    q.enqueue(entry("t4"));
    await vi.advanceTimersByTimeAsync(1_000);
    expect(calls).toHaveLength(2);
    calls[1]!.resolve({ status: 201 });
    await settle();
    expect(batches.calls[1]!.entries).toHaveLength(2);
    expect(batches.calls[1]!.entries).toContain(a);
    batches.calls[1]!.resolve(answerFor(batches.calls[1]!.entries));
    await settle();
    q.enqueue(entry("t5"));
    q.enqueue(entry("t6"));
    await vi.advanceTimersByTimeAsync(2_000);
    calls.at(-1)!.resolve({ status: 201 });
    await settle();
    expect(batches.calls).toHaveLength(3);
    expect(batches.calls[2]!.entries).toContain(a);
  });

  it("puts a failed batch's tokens back at the head of the round, ahead of a token that came meanwhile", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1 });
    const [lead, a, b] = [entry("tA"), entry("tB"), entry("tC")];
    for (const e of [lead, a, b]) q.enqueue(e);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    expect(batches.calls[0]!.entries).toEqual([a, b]);
    const c = entry("tD");
    const a2 = entry("tB"); // a's token has a FIFO again, at the ring's tail
    q.enqueue(c);
    q.enqueue(a2);
    batches.calls[0]!.resolve({ status: 503 });
    await vi.advanceTimersByTimeAsync(1_000);
    // b's token left the round when b was taken: it is back at its head. a's
    // token kept its place (at the tail, behind c's), with a back before a2.
    expect(batches.calls[1]!.entries).toEqual([b, c, a, a2]);
  });

  it("lets a token's later entries pass one waiting out its own backoff", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1, maxBatchEvents: 2 });
    const [lead, a1, b, a2] = [entry("t0"), entry("tA"), entry("tB"), entry("tA")];
    for (const e of [lead, a1, b, a2]) q.enqueue(e);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    expect(batches.calls[0]!.entries).toEqual([a1, b]);
    // a1 failed alone: it waits out its 1 s; a2, behind it, goes at once.
    batches.calls[0]!.resolve(answered([{ status: "rejected", code: "internal" }, recorded()]));
    await settle();
    expect(calls.map((c) => c.entry)).toEqual([lead, a2]);
    calls[1]!.resolve({ status: 201 });
    await vi.advanceTimersByTimeAsync(999);
    expect(calls).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(1);
    expect(calls.map((c) => c.entry)).toEqual([lead, a2, a1]);
  });

  it("takes a rejection code it does not know as final, and retries alone a result it cannot read", async () => {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1 });
    const [lead, a, b, c] = [entry("t1"), entry("t1"), entry("t2"), entry("t3")];
    for (const e of [lead, a, b, c]) q.enqueue(e);
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    batches.calls[0]!.resolve({
      status: 200,
      body: { results: [recorded(), { status: "rejected", code: "brand_new_reason" }, { status: "queued" }] },
    });
    await settle();
    expect(q.stats().queued).toBe(1);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(calls.map((x) => x.entry)).toEqual([lead, c]);
  });
});

describe("ForwardQueue under a failing API", () => {
  /** A seeded generator (LCG): the same seed, the same run. */
  function rng(seed: number): () => number {
    let x = seed >>> 0;
    return () => {
      x = (Math.imul(x, 1_664_525) + 1_013_904_223) >>> 0;
      return x / 2 ** 32;
    };
  }

  it("drains to zero after a failing spell, every event recorded once, nothing left backing off", async () => {
    for (const seed of [1, 2, 3, 4, 5, 6]) {
      const rand = rng(seed);
      let failing = true;
      const recordedKeys = new Set<string>();
      const poison = new Set<string>();
      const ingest = (e: ForwardEntry): BatchResult => {
        if (failing && poison.has(e.eventId)) return { status: "rejected", code: "internal" };
        const k = `${e.tokenId}|${e.eventId}`;
        if (recordedKeys.has(k)) return { status: "duplicate", incidentId: "inc" };
        recordedKeys.add(k);
        return recorded();
      };
      const post = vi.fn(async (e: ForwardEntry): Promise<PostResult> => {
        if (failing) {
          const r = rand();
          if (r < 0.1) throw new Error("ECONNRESET");
          if (r < 0.2) return { status: 503 };
          if (poison.has(e.eventId)) return { status: 500 };
        }
        return { status: ingest(e).status === "recorded" ? 201 : 200 };
      });
      const postBatch = vi.fn(async (entries: ForwardEntry[]): Promise<BatchAnswer> => {
        if (failing) {
          const r = rand();
          if (r < 0.1) throw new Error("ECONNRESET");
          if (r < 0.2) return { status: 500 };
          if (r < 0.25) return { status: 413 };
          if (r < 0.3) return answered([recorded()]);
          if (r < 0.35) return { status: 503, retryAfterSec: 2 };
        }
        return answered(entries.map(ingest));
      });
      const q = makeQueue({ post, postBatch, perTokenMax: 1_000 });
      const all: ForwardEntry[] = [];
      for (let i = 0; i < 2_000; i++) {
        const e = entry(`t${Math.floor(rand() * 40)}`);
        if (rand() < 0.02) poison.add(e.eventId);
        all.push(e);
        expect(q.enqueue(e)).toBe(true);
        if (i % 50 === 0) await vi.advanceTimersByTimeAsync(Math.floor(rand() * 500));
      }
      await vi.advanceTimersByTimeAsync(60_000);
      failing = false;
      await vi.advanceTimersByTimeAsync(10 * 60_000);
      expect({ seed, ...q.stats() }).toMatchObject({ seed, queued: 0, dropped: 0 });
      expect(recordedKeys.size).toBe(all.length);
      expect(vi.getTimerCount()).toBe(0);
      q.stop();
    }
  });
});

describe("ForwardQueue costs", () => {
  /** Deque operations run while `fn` runs. */
  async function dequeOps(fn: () => Promise<void> | void): Promise<number> {
    const names = ["push", "unshift", "shift", "at", "insertAt", "retain"] as const;
    const spies = names.map((n) => vi.spyOn(Deque.prototype, n));
    try {
      await fn();
      return spies.reduce((sum, s) => sum + s.mock.calls.length, 0);
    } finally {
      for (const s of spies) s.mockRestore();
    }
  }

  /** A queue `depth` deep on one token, a batch of 100 in flight: its put-back and a stats() call, counted. */
  async function costsAt(depth: number): Promise<{ putBack: number; stats: number }> {
    const { post, calls } = controllablePost();
    const batches = controllableBatch();
    const q = makeQueue({ post, postBatch: batches.postBatch, concurrency: 1, perTokenMax: depth, maxEntries: 2 * depth });
    for (let i = 0; i < depth; i++) q.enqueue(entry());
    await settle();
    calls[0]!.resolve({ status: 201 });
    await settle();
    expect(batches.calls[0]!.entries).toHaveLength(100);
    const putBack = await dequeOps(async () => {
      batches.calls[0]!.resolve({ status: 503 });
      await settle();
    });
    expect(q.stats().queued).toBe(depth - 1);
    const stats = await dequeOps(() => {
      q.stats();
    });
    q.stop();
    return { putBack, stats };
  }

  it("puts a batch back, and answers stats(), at the same cost at any depth", async () => {
    const shallow = await costsAt(1_000);
    const deep = await costsAt(10_000);
    expect(deep).toEqual(shallow);
    // A constant number of steps per event put back.
    expect(shallow.putBack).toBeLessThanOrEqual(100 * 4);
    expect(shallow.stats).toBeLessThanOrEqual(4);
  });
});

/** The queue's per-key and per-entry structures, read past `private` (compile-time only) for these checks. */
function keyedState(q: ForwardQueue) {
  const s = q as unknown as {
    lanes: Map<string, unknown>;
    ring: Deque<unknown>;
    perToken: Map<string, number>;
    confirmed: Map<string, true>;
    retrying: { length: number };
    ageLine: Deque<unknown>;
    flushWaiters: Set<unknown>;
  };
  return {
    lanes: s.lanes.size,
    ring: s.ring.length,
    perToken: s.perToken.size,
    confirmed: s.confirmed.size,
    retrying: s.retrying.length,
    ageLine: s.ageLine.length,
    flushWaiters: s.flushWaiters.size,
  };
}

/** 12 characters of the token id alphabet, distinct for each `i`. */
function idOf(i: number): string {
  const alphabet = "23456789abcdefghjkmnpqrstuvwxyz";
  let out = "";
  for (let n = i, k = 0; k < 12; k++, n = Math.floor(n / alphabet.length)) out += alphabet[n % alphabet.length];
  return out;
}

describe("ForwardQueue memory: a scanner's ids leave nothing behind", () => {
  /** The API as the scanner suite meets it: ids under `real` exist, every other one is unknown. */
  function scannerApi(real: Set<string>) {
    const post = vi.fn(async (e: ForwardEntry): Promise<PostResult> => ({ status: real.has(e.tokenId) ? 201 : 404 }));
    const postBatch = vi.fn(async (entries: ForwardEntry[]) => ({
      status: 200,
      body: { results: entries.map((e) => (real.has(e.tokenId) ? { status: "recorded" } : { status: "rejected", code: "unknown_token" })) },
    }));
    return { post, postBatch };
  }

  async function drain(q: ForwardQueue) {
    for (let i = 0; i < 10_000 && q.stats().queued > 0; i++) await settle();
  }

  it("keeps no lane, ring slot, count or age mark for any id once the queue drains", async () => {
    const real = new Set(Array.from({ length: 1_000 }, (_, i) => idOf(1_000_000 + i)));
    const { post, postBatch } = scannerApi(real);
    const q = makeQueue({ post, postBatch });
    // A sweep as the bench's scanner: 4,000 unknown ids and 1,000 real ones, interleaved, three rounds.
    for (let round = 0; round < 3; round++) {
      for (let i = 0; i < 5_000; i++) {
        const id = i % 5 === 0 ? idOf(1_000_000 + i / 5) : idOf(i);
        expect(q.enqueue(entry(id))).toBe(true);
      }
      await drain(q);
      expect(q.stats()).toEqual({ queued: 0, oldestAgeSec: 0, dropped: 0 });
      // Unknown ids are never confirmed: the 1,000 confirmed are the real ids the API recorded.
      expect(keyedState(q)).toEqual({ lanes: 0, ring: 0, perToken: 0, confirmed: 1_000, retrying: 0, ageLine: 0, flushWaiters: 0 });
    }
  });

  it("keeps at most confirmedMax confirmed ids however many real ids it has seen", async () => {
    const real = new Set(Array.from({ length: 3_000 }, (_, i) => idOf(2_000_000 + i)));
    const { post, postBatch } = scannerApi(real);
    const q = makeQueue({ post, postBatch, confirmedMax: 500 });
    for (const id of real) q.enqueue(entry(id));
    await drain(q);
    expect(keyedState(q)).toEqual({ lanes: 0, ring: 0, perToken: 0, confirmed: 500, retrying: 0, ageLine: 0, flushWaiters: 0 });
  });

  it("empties after entries the API answered internal went back and finished", async () => {
    const real = new Set<string>();
    let failNext = 50;
    const post = vi.fn(async (): Promise<PostResult> => ({ status: 404 }));
    const postBatch = vi.fn(async (entries: ForwardEntry[]) => ({
      status: 200,
      body: { results: entries.map((e) => (failNext-- > 0 || real.has(e.tokenId) ? { status: "rejected", code: "internal" } : { status: "rejected", code: "unknown_token" })) },
    }));
    const q = makeQueue({ post, postBatch, maxAgeMs: 120_000 });
    for (let i = 0; i < 2_000; i++) q.enqueue(entry(idOf(3_000_000 + i)));
    await settle();
    // Entries answered `internal` wait out their own backoff; let them go back and finish.
    await vi.advanceTimersByTimeAsync(60_000);
    await drain(q);
    expect(q.stats().queued).toBe(0);
    expect(keyedState(q)).toEqual({ lanes: 0, ring: 0, perToken: 0, confirmed: 0, retrying: 0, ageLine: 0, flushWaiters: 0 });
  });
});
