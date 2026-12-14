/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { TriggerEvent } from "@f0/deception-shared";
import { makeForwarder, parseRetryAfter } from "./forward-post.js";
import { ForwardQueue, type ForwardEntry } from "./forward-queue.js";

const event: TriggerEvent = {
  kind: "http",
  tokenHint: "abcdefghjkmn",
  timestamp: "2026-12-10T00:00:00.000Z",
  sourceIp: "198.51.100.7",
  http: { method: "GET", host: "abcdefghjkmn.tokens.example.com", path: "/pixel.gif" },
};
let seq = 0;
function entry(tokenId = "abcdefghjkmn"): ForwardEntry {
  seq += 1;
  return { eventId: `e${String(seq).padStart(16, "0")}`, tokenId, severity: "medium", event };
}

type Call = { url: string; init: RequestInit };
/** A fetch stub: `answer` makes each call's Response. */
function fakeFetch(answer: (call: Call, n: number) => Response | Promise<Response>) {
  const calls: Call[] = [];
  const fn = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
    const call = { url: String(url), init: init ?? {} };
    calls.push(call);
    return answer(call, calls.length);
  });
  return { fetch: fn as unknown as typeof fetch, calls };
}
const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

const API = "http://127.0.0.1:8443";
const logs: string[] = [];
const log = (_key: string, message: string) => void logs.push(message);
beforeEach(() => {
  logs.length = 0;
});

describe("parseRetryAfter", () => {
  it("takes integer seconds only", () => {
    expect(parseRetryAfter("7")).toBe(7);
    expect(parseRetryAfter(" 12 ")).toBe(12);
    for (const raw of [null, "", "1.5", "Wed, 21 Oct 2026 07:28:00 GMT", "9999999"]) {
      expect(parseRetryAfter(raw)).toBeUndefined();
    }
  });
});

describe("makeForwarder", () => {
  it("posts a batch with the gateway's key, the body the queue measured, and reads its answer", async () => {
    const results = [{ status: "recorded", incidentId: "i1", severity: "medium" }];
    const f = fakeFetch(() => json(200, { results }));
    const fw = makeForwarder({ apiBaseUrl: API, internalSecret: "s3cret-value", fetch: f.fetch, log });
    const es = [entry(), entry("other")];
    const answer = await fw.postIncidentBatch!(es);
    expect(answer).toEqual({ status: 200, body: { results } });
    expect(f.calls[0]!.url).toBe(`${API}/api/v1/incidents/batch`);
    expect(f.calls[0]!.init.method).toBe("POST");
    expect(f.calls[0]!.init.body).toBe(JSON.stringify({ events: es }));
    expect(f.calls[0]!.init.headers).toMatchObject({ authorization: "Bearer s3cret-value", "content-type": "application/json" });
    expect(logs).toEqual([]);
  });

  it("logs a batch's final refusals at most once a minute per code, with the token and event ids; not the benign ones", async () => {
    const keyed: { key: string; message: string }[] = [];
    const results = [
      { status: "recorded", incidentId: "i1", severity: "medium" },
      { status: "rejected", code: "invalid" },
      { status: "rejected", code: "too_large" },
      { status: "rejected", code: "unknown_token" },
      { status: "rejected", code: "no_match" },
      { status: "rejected", code: "brand_new_reason" },
      { status: "rejected", code: "internal" },
      { status: "rejected", code: "<script>\u0000" },
      { status: "rejected", code: 42 },
      { status: "rejected" },
    ];
    const f = fakeFetch(() => json(200, { results }));
    const fw = makeForwarder({ apiBaseUrl: API, internalSecret: "s3cret-value", fetch: f.fetch, log: (key, message) => void keyed.push({ key, message }) });
    const es = Array.from({ length: results.length }, (_, i) => entry(`tok${i}`));
    await fw.postIncidentBatch!(es);
    expect(keyed).toEqual([
      { key: "batch-rejected:invalid", message: `incident forward refused: the API answered invalid (not retried), token tok1, event ${es[1]!.eventId}` },
      { key: "batch-rejected:too_large", message: `incident forward refused: the API answered too_large (not retried), token tok2, event ${es[2]!.eventId}` },
      { key: "batch-rejected:other", message: `incident forward refused: the API answered brand_new_reason (not retried), token tok5, event ${es[5]!.eventId}` },
      { key: "batch-rejected:internal", message: `incident forward failed: the API answered internal (will retry), token tok6, event ${es[6]!.eventId}` },
      { key: "batch-rejected:other", message: `incident forward refused: the API answered an unreadable code (not retried), token tok7, event ${es[7]!.eventId}` },
      // No code (or not a string): the queue retries it, and the log says so.
      { key: "batch-rejected:other", message: `incident forward failed: the API answered rejected with no code (will retry), token tok8, event ${es[8]!.eventId}` },
      { key: "batch-rejected:other", message: `incident forward failed: the API answered rejected with no code (will retry), token tok9, event ${es[9]!.eventId}` },
    ]);
  });

  it("answers an error's status, its code and its Retry-After, and logs it", async () => {
    const f = fakeFetch(() => json(403, { error: "gateway_only", message: "post events one by one" }, { "retry-after": "5" }));
    const fw = makeForwarder({ apiBaseUrl: API, internalSecret: "s3cret-value", fetch: f.fetch, log });
    const answer = await fw.postIncidentBatch!([entry(), entry()]);
    expect(answer).toEqual({ status: 403, retryAfterSec: 5, body: { error: "gateway_only", message: "post events one by one" } });
    expect(logs).toHaveLength(1);
    expect(logs[0]).toMatch(/answered 403 for 2 events/);
  });

  it("answers no body for one that is not JSON, or too long to read", async () => {
    const f = fakeFetch((_call, n) =>
      n === 1 ? new Response("<html>bad gateway</html>", { status: 502 }) : new Response("x".repeat(70 * 1024), { status: 200 }),
    );
    const fw = makeForwarder({ apiBaseUrl: API, internalSecret: "s3cret-value", fetch: f.fetch, log });
    expect(await fw.postIncidentBatch!([entry(), entry()])).toEqual({ status: 502 });
    expect(await fw.postIncidentBatch!([entry(), entry()])).toEqual({ status: 200 });
  });

  it("throws, and logs, when the API cannot be reached", async () => {
    const f = fakeFetch(() => {
      throw new TypeError("fetch failed", { cause: { code: "ECONNREFUSED" } });
    });
    const fw = makeForwarder({ apiBaseUrl: API, internalSecret: "s3cret-value", fetch: f.fetch, log });
    await expect(fw.postIncidentBatch!([entry(), entry()])).rejects.toThrow("fetch failed");
    await expect(fw.postIncident(entry())).rejects.toThrow("fetch failed");
    expect(logs[0]).toBe("incident forward error (will retry): fetch failed (ECONNREFUSED)");
  });

  it("has no batch poster without the internal secret (open mode), and sends no key", async () => {
    const f = fakeFetch(() => json(201, { id: "i1" }));
    for (const internalSecret of [undefined, ""]) {
      const fw = makeForwarder({ apiBaseUrl: API, internalSecret, fetch: f.fetch, log });
      expect(fw.postIncidentBatch).toBeUndefined();
      expect(await fw.postIncident(entry())).toEqual({ status: 201 });
    }
    for (const call of f.calls) {
      expect(call.url).toBe(`${API}/api/v1/incidents`);
      expect(call.init.headers).not.toHaveProperty("authorization");
    }
  });

  it("posts one event as before: logs a failure but not a 404", async () => {
    const statuses = [404, 422, 503];
    const f = fakeFetch((_call, n) => json(statuses[n - 1]!, { error: "x" }, n === 3 ? { "retry-after": "9" } : {}));
    const fw = makeForwarder({ apiBaseUrl: API, internalSecret: "s3cret-value", fetch: f.fetch, log });
    const e = entry();
    expect(await fw.postIncident(e)).toEqual({ status: 404 });
    expect(await fw.postIncident(e)).toEqual({ status: 422 });
    expect(await fw.postIncident(e)).toEqual({ status: 503, retryAfterSec: 9 });
    expect(f.calls[0]!.init.body).toBe(JSON.stringify(e));
    expect(logs).toEqual([
      `incident forward failed: API answered 422 (not retried), event ${e.eventId}`,
      `incident forward failed: API answered 503 (will retry), event ${e.eventId}`,
    ]);
  });
});

describe("the queue over the forwarder", () => {
  afterEach(() => vi.useRealTimers());

  it("falls back to single posts when an older API answers 404 to the batch route", async () => {
    vi.useFakeTimers();
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    // An API without the batch route: Fastify's 404 for it, 201 on the single route.
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    const f = fakeFetch(async (call, n) => {
      if (n === 1) await gate; // hold the first single so the rest wait together
      return call.url.endsWith("/batch")
        ? json(404, { message: "Route POST:/api/v1/incidents/batch not found", error: "Not Found", statusCode: 404 })
        : json(201, { id: `i${n}` });
    });
    const fw = makeForwarder({ apiBaseUrl: API, internalSecret: "s3cret-value", fetch: f.fetch, log });
    const q = new ForwardQueue({ post: fw.postIncident, postBatch: fw.postIncidentBatch!, concurrency: 1 });
    try {
      for (let i = 0; i < 4; i++) q.enqueue(entry());
      release();
      await vi.advanceTimersByTimeAsync(0);
      await vi.advanceTimersByTimeAsync(0);
      expect(q.stats().queued).toBe(0);
      expect(f.calls.map((c) => c.url.replace(API, ""))).toEqual([
        "/api/v1/incidents",
        "/api/v1/incidents/batch",
        "/api/v1/incidents",
        "/api/v1/incidents",
        "/api/v1/incidents",
      ]);
      expect(errSpy).toHaveBeenCalledWith(expect.stringMatching(/one by one for 10 minutes/));
    } finally {
      q.stop();
      errSpy.mockRestore();
    }
  });
});
