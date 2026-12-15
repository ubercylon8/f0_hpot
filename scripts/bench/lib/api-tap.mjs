/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A recording pass-through between the gateway and the API, for the suites
 * that must say what happened to every event (growth). The gateway's
 * F0_API_BASE_URL points here; every request goes on to the API unchanged
 * and its answer comes back unchanged. For the two ingest routes it keeps,
 * per eventId, what the gateway sent (token, the bench tag) and every answer
 * the API gave it: a single post's status, a batch's per-event result, or no
 * answer at all (the API unreachable: the gateway is answered 502 and
 * retries, as it would a proxy's 502).
 *
 * `classify` then puts each event the generator sent in one class, from the
 * generator's answer, the tap's record and the database poller's row:
 *   recorded        a row, and the API said recorded/duplicate (or 201/200)
 *   lost            the API said recorded/duplicate and there is no row
 *   rowWithoutAnswer a row the tap never saw answered (should not happen)
 *   refusedByApi    a final refusal (a 4xx, a `rejected` result but `internal`)
 *   unresolved      forwarded, only retryable answers (5xx, `internal`, none)
 *   notForwarded    the gateway answered the client but never posted it
 *   notAccepted     the gateway did not answer the client (status, error)
 */
import http from "node:http";

const INGEST = "/api/v1/incidents";
const BATCH = "/api/v1/incidents/batch";

/** The bench tag an event carries: its user agent `f0-bench/<run>/<tag>`, or a DNS name's first label `b0<tag>`. */
export function tagOf(event, run) {
  const ua = event?.http?.userAgent;
  const prefix = `f0-bench/${run}/`;
  if (typeof ua === "string" && ua.startsWith(prefix)) return ua.slice(prefix.length);
  const qn = event?.dns?.queryName;
  if (typeof qn === "string" && qn.startsWith("b0")) return qn.slice(2, qn.indexOf("."));
  return null;
}

/** One answer as a class: "recorded", "duplicate", "rejected:<code>" (final), or "retry:<why>". */
export function answerOf(via, status, result) {
  if (via === "batch") {
    if (result?.status === "recorded" || result?.status === "duplicate") return result.status;
    if (result?.status === "rejected") return result.code === "internal" ? "retry:internal" : `rejected:${result.code}`;
    return `retry:batch-${status}`;
  }
  if (status === 201) return "recorded";
  if (status === 200) return "duplicate";
  // The gateway's single route: 404 (no live token) and other 4xx but 408/429 and a
  // 401/403 are final for that event; 5xx, 408, 429 are retried.
  if (status >= 400 && status < 500 && ![401, 403, 408, 429].includes(status)) return `rejected:status-${status}`;
  return `retry:status-${status}`;
}

const isFinalOk = (a) => a === "recorded" || a === "duplicate";

export async function startApiTap(apiUrl, run) {
  const target = new URL(apiUrl);
  const agent = new http.Agent({ keepAlive: true, maxSockets: 32 });
  /** eventId -> { tokenId, tag, answers: [{ at, via, answer }] } */
  const byEventId = new Map();
  /** tag -> Set of eventIds the gateway sent for it */
  const byTag = new Map();
  const note = (entry, via, answer) => {
    const eventId = typeof entry?.eventId === "string" ? entry.eventId : null;
    if (!eventId) return;
    let rec = byEventId.get(eventId);
    if (!rec) {
      rec = { tokenId: entry.tokenId ?? null, tag: tagOf(entry.event, run), answers: [] };
      byEventId.set(eventId, rec);
      if (rec.tag !== null) {
        if (!byTag.has(rec.tag)) byTag.set(rec.tag, new Set());
        byTag.get(rec.tag).add(eventId);
      }
    }
    rec.answers.push({ at: Date.now(), via, answer });
  };
  const record = (path, reqBody, status, resBody) => {
    let sent;
    try {
      sent = JSON.parse(reqBody.toString("utf8"));
    } catch {
      return;
    }
    if (path === INGEST) {
      note(sent, "single", status === 0 ? "retry:no-answer" : answerOf("single", status));
      return;
    }
    const events = Array.isArray(sent?.events) ? sent.events : [];
    let results = null;
    if (status === 200) {
      try {
        const parsed = JSON.parse(resBody.toString("utf8"));
        if (Array.isArray(parsed?.results) && parsed.results.length === events.length) results = parsed.results;
      } catch {
        // unreadable: every event of it is retried by the gateway
      }
    }
    events.forEach((e, i) => note(e, "batch", status === 0 ? "retry:no-answer" : answerOf("batch", status, results?.[i])));
  };

  const server = http.createServer((req, res) => {
    const parts = [];
    req.on("data", (c) => parts.push(c));
    req.on("end", () => {
      const body = Buffer.concat(parts);
      const path = (req.url ?? "").split("?")[0];
      const watched = req.method === "POST" && (path === INGEST || path === BATCH);
      const up = http.request(
        { host: target.hostname, port: target.port, path: req.url, method: req.method, headers: req.headers, agent },
        (r) => {
          const out = [];
          r.on("data", (c) => out.push(c));
          r.on("end", () => {
            const resBody = Buffer.concat(out);
            if (watched) record(path, body, r.statusCode ?? 0, resBody);
            res.writeHead(r.statusCode ?? 502, r.headers);
            res.end(resBody);
          });
          r.on("error", () => res.destroy());
        },
      );
      up.on("error", () => {
        if (watched) record(path, body, 0, Buffer.alloc(0));
        if (!res.headersSent) res.writeHead(502, { "content-type": "application/json" });
        res.end('{"error":"tap: the API did not answer"}');
      });
      up.end(body);
    });
  });
  await new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    byEventId,
    byTag,
    async close() {
      agent.destroy();
      await new Promise((r) => server.close(r));
    },
  };
}

/**
 * Each generator event of `events` (the Load's records) in one class (see
 * the header), from the tap's `byTag`/`byEventId`. Answers the counts, the
 * refusals by reason, and the lost and unresolved events in full.
 */
export function classify(events, tap) {
  const counts = { sent: 0, recorded: 0, lost: 0, rowWithoutAnswer: 0, refusedByApi: 0, unresolved: 0, notForwarded: 0, notAccepted: 0 };
  const refusals = {};
  const lost = [];
  const unresolved = [];
  const notAccepted = [];
  const bump = (k) => (refusals[k] = (refusals[k] ?? 0) + 1);
  for (const [tag, e] of events) {
    counts.sent++;
    const ids = [...(tap.byTag.get(tag) ?? [])];
    const answers = ids.flatMap((id) => (tap.byEventId.get(id)?.answers ?? []).map((a) => ({ eventId: id, ...a })));
    const finalOk = answers.some((a) => isFinalOk(a.answer));
    const finalRefusal = answers.find((a) => a.answer.startsWith("rejected:"));
    const row = e.visibleAt !== undefined;
    if (row && finalOk) counts.recorded++;
    else if (!row && finalOk) {
      counts.lost++;
      lost.push({ tag, tokenId: e.tokenId, kind: e.kind, sentAt: e.sentAt, gatewayStatus: e.status, answers });
    } else if (row) {
      counts.rowWithoutAnswer++;
      unresolved.push({ tag, tokenId: e.tokenId, kind: e.kind, row: true, answers });
    } else if (e.status !== 200) {
      // Not answered to the client; `answers` says whether the gateway forwarded it anyway.
      counts.notAccepted++;
      bump(`gateway:${e.error ?? `status-${e.status}`}`);
      notAccepted.push({ tag, tokenId: e.tokenId, kind: e.kind, sentAt: e.sentAt, error: e.error ?? null, status: e.status, forwarded: answers.length > 0, answers });
    } else if (answers.length === 0) {
      counts.notForwarded++;
      bump("gateway:not-forwarded");
    } else if (finalRefusal) {
      counts.refusedByApi++;
      bump(`api:${finalRefusal.answer.slice("rejected:".length)}`);
    } else {
      counts.unresolved++;
      unresolved.push({ tag, tokenId: e.tokenId, kind: e.kind, row: false, answers });
    }
  }
  return { counts, refusals, lost, unresolved, notAccepted };
}

/**
 * After the drain, the events the gateway took (answered 200) that neither
 * reached the API (`notForwarded`) nor got a final answer from it
 * (`unresolved`), beyond those the gateway counted as dropped (its status
 * report's `dropped` grew by `droppedByGateway` during the run; null when it
 * could not be read, and then none is set against them). More than zero:
 * an event the gateway took was lost uncounted, and the suite fails.
 */
export function unaccountedAfterDrain(counts, droppedByGateway) {
  return Math.max(0, counts.notForwarded + counts.unresolved - (droppedByGateway ?? 0));
}
