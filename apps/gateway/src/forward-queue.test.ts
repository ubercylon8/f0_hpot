/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { TriggerEvent } from "@f0/deception-shared";
import {
  ForwardQueue,
  classify,
  newEventId,
  parseQueueMax,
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
