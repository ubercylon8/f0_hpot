/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The forward queue's posts to the API: one event to POST /api/v1/incidents,
 * a batch to POST /api/v1/incidents/batch. What an answer means is the
 * queue's to decide (forward-queue.ts); these only send, read a bounded
 * answer, and log at most once a minute per kind of failure.
 */
import { classify, type BatchPostAnswer, type ForwardEntry, type PostAnswer } from "./forward-queue.js";

/** The most of an answer read: a batch of 100 results is about 10 KB. */
const ANSWER_MAX_BYTES = 64 * 1024;
const POST_TIMEOUT_MS = 10_000;

export interface ForwarderOpts {
  apiBaseUrl: string;
  /** F0_INTERNAL_SECRET; absent in open mode, where the API takes no batch from anyone. */
  internalSecret: string | undefined;
  fetch?: typeof fetch;
  /** A log line, at most one per `key` a minute. */
  log: (key: string, message: string) => void;
}

/** Integer seconds only; the HTTP-date form is ignored (the queue's own backoff applies). */
export function parseRetryAfter(raw: string | null): number | undefined {
  if (raw === null || !/^\d{1,6}$/.test(raw.trim())) return undefined;
  return Number(raw.trim());
}

/**
 * Read an answer's body (a small JSON document) so the keep-alive socket
 * goes back to the pool; past `max` bytes, cancel instead of reading on and
 * answer `null`. A body cut short by a timeout or a reset is `null` too.
 */
export async function readBody(res: Response, max = ANSWER_MAX_BYTES): Promise<Uint8Array | null> {
  const reader = res.body?.getReader();
  if (!reader) return new Uint8Array(0);
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > max) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } catch {
    return null;
  }
  return Buffer.concat(chunks);
}

/** The body as JSON, or `undefined` when there was none, it was too long, or it is not JSON. */
async function readJson(res: Response): Promise<unknown> {
  const bytes = await readBody(res);
  if (bytes === null || bytes.byteLength === 0) return undefined;
  try {
    return JSON.parse(Buffer.from(bytes).toString("utf8")) as unknown;
  } catch {
    return undefined;
  }
}

function describeFetchError(err: unknown): string {
  if (!(err instanceof Error)) return String(err);
  const code = (err.cause as { code?: unknown } | undefined)?.code;
  return typeof code === "string" ? `${err.message} (${code})` : err.message;
}

export function makeForwarder(opts: ForwarderOpts): {
  postIncident: (entry: ForwardEntry) => Promise<PostAnswer>;
  postIncidentBatch: ((entries: ForwardEntry[]) => Promise<BatchPostAnswer>) | undefined;
} {
  const doFetch = opts.fetch ?? fetch;
  const headers = {
    "content-type": "application/json",
    ...(opts.internalSecret ? { authorization: `Bearer ${opts.internalSecret}` } : {}),
  };

  async function send(path: string, body: string): Promise<Response> {
    try {
      return await doFetch(`${opts.apiBaseUrl}${path}`, {
        method: "POST",
        headers,
        body,
        signal: AbortSignal.timeout(POST_TIMEOUT_MS),
      });
    } catch (err) {
      opts.log("error", `incident forward error (will retry): ${describeFetchError(err)}`);
      throw err;
    }
  }

  function withRetryAfter<T extends PostAnswer>(answer: T, res: Response): T {
    const retryAfterSec = parseRetryAfter(res.headers.get("retry-after"));
    return retryAfterSec === undefined ? answer : { ...answer, retryAfterSec };
  }

  async function postIncident(entry: ForwardEntry): Promise<PostAnswer> {
    const res = await send("/api/v1/incidents", JSON.stringify(entry));
    await readBody(res);
    const status = res.status;
    // 404 = forwarded candidate isn't a live token id: expected, benign.
    if (status !== 404 && (status < 200 || status >= 300)) {
      const outcome = classify(status) === "done" ? "not retried" : "will retry";
      opts.log(
        `status:${status}`,
        `incident forward failed: API answered ${status} (${outcome}), event ${entry.eventId}`,
      );
    }
    return withRetryAfter({ status }, res);
  }

  async function postIncidentBatch(entries: ForwardEntry[]): Promise<BatchPostAnswer> {
    // Exactly the body the queue measured: JSON.stringify of { events }.
    const res = await send("/api/v1/incidents/batch", JSON.stringify({ events: entries }));
    const body = await readJson(res);
    const status = res.status;
    if (status < 200 || status >= 300) {
      opts.log(
        `batch-status:${status}`,
        `incident batch forward: API answered ${status} for ${entries.length} events (the queue retries them, or posts them one by one)`,
      );
    } else {
      logRefusals(entries, body);
    }
    return withRetryAfter(body === undefined ? { status } : { status, body }, res);
  }

  /**
   * A batch's per-event refusals, logged as the single route logs a 400,
   * 413 or 500: at most once a minute per code, naming the token and event
   * ids, nothing of the event. `unknown_token` and `no_match` are the
   * batch's 404s (benign: the noise floor), and are not logged. What it
   * says of a retry matches the queue (`resultOutcome`): `internal`, or a
   * refusal with no code (none, or not a string), is retried; any other
   * code is final.
   */
  function logRefusals(entries: ForwardEntry[], body: unknown): void {
    const results = typeof body === "object" && body !== null ? (body as { results?: unknown }).results : undefined;
    if (!Array.isArray(results) || results.length !== entries.length) return;
    results.forEach((result: unknown, k) => {
      if (typeof result !== "object" || result === null) return;
      const { status, code } = result as { status?: unknown; code?: unknown };
      if (status !== "rejected" || code === "unknown_token" || code === "no_match") return;
      const e = entries[k]!;
      const readable = typeof code === "string" && /^[a-z0-9_]{1,64}$/.test(code);
      const named = readable ? code : "an unreadable code";
      const key = code === "invalid" || code === "too_large" || code === "internal" ? code : "other";
      const ids = `token ${e.tokenId}, event ${e.eventId}`;
      opts.log(
        `batch-rejected:${key}`,
        typeof code !== "string"
          ? `incident forward failed: the API answered rejected with no code (will retry), ${ids}`
          : code === "internal"
            ? `incident forward failed: the API answered internal (will retry), ${ids}`
            : `incident forward refused: the API answered ${named} (not retried), ${ids}`,
      );
    });
  }

  // The batch route is the gateway's alone: without the internal secret the
  // API would answer 403 gateway_only, so every event goes on the single route.
  return { postIncident, postIncidentBatch: opts.internalSecret ? postIncidentBatch : undefined };
}
