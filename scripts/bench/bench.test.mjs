/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The harness's own checks: the budget gate never passes a missing
 * measurement, a load whose database poller died says so, and the growth
 * suite's accounting tells a loss from a refusal.
 *   node --test 'scripts/bench/*.test.mjs'
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import http from "node:http";
import { test } from "node:test";
import { answerOf, classify, startApiTap, tagOf, unaccountedAfterDrain } from "./lib/api-tap.mjs";
import { compare } from "./lib/budgets.mjs";
import { Load } from "./lib/load.mjs";
import { summary } from "./lib/stats.mjs";

const BUDGETS = JSON.parse(readFileSync(new URL("./budgets.json", import.meta.url), "utf8")).budgets;
const ALL = ["ingest", "reads", "workers", "growth", "heartbeat"];

/** Results that hold every budget of budgets.json. */
function passing() {
  return {
    ingest: {
      ramp: { maxSustainedPerSecond: 600 },
      unrecorded: 0,
      integrity: { duplicateRecords: 0 },
      steady: { latencyMs: { p95: 10 } },
      flood: { otherTokensMs: { max: 500 }, criticalMs: 400, unaccounted: 0, readsMs: { p95: 50 }, readFailures: 0 },
    },
    reads: { worstHotP95Ms: 20, hotFailures: 0 },
    workers: { idle: { apiCpuPercent: 0.5 } },
    heartbeat: { apiCpuPercent: 3, failures: 0 },
    growth: { bytesPerIncidentAfterRetention: 1000 },
  };
}

test("every budget run.mjs measures holds on passing results", () => {
  const { rows, missed } = compare(BUDGETS, passing(), ALL);
  assert.equal(missed, 0, JSON.stringify(rows.filter((r) => r.verdict !== "held")));
  assert.equal(rows.length, BUDGETS.filter((b) => b.metric).length);
});

test("a missing measurement is a miss, not a pass", () => {
  const cases = [
    ["a critical never recorded", (r) => (r.ingest.flood.criticalMs = null), "flood.critical"],
    ["the gateway's counters not read", (r) => (r.ingest.flood.unaccounted = null), "flood.accounted"],
    ["a hot route that never answered 200", (r) => (r.reads.worstHotP95Ms = null), "reads.p95"],
    ["a suite that failed", (r) => (r.reads = { error: "boom" }), "reads.p95"],
  ];
  for (const [name, change, id] of cases) {
    const results = passing();
    change(results);
    const { rows, missed } = compare(BUDGETS, results, ALL);
    assert.ok(missed >= 1, name);
    assert.equal(rows.find((r) => r.id === id)?.verdict, "MISSED (not measured)", name);
  }
});

test("an unrecorded event's infinite latency, refused reads, duplicates and lost flood events miss", () => {
  const cases = [
    [(r) => (r.ingest.steady.latencyMs.p95 = Infinity), "ingest.p95"],
    [(r) => (r.ingest.flood.otherTokensMs.max = Infinity), "flood.otherToken"],
    [(r) => (r.reads.hotFailures = 3), "reads.failures"],
    [(r) => (r.ingest.flood.readFailures = 1), "flood.readFailures"],
    [(r) => (r.ingest.integrity.duplicateRecords = 1), "ingest.recordedOnce"],
    [(r) => (r.ingest.flood.unaccounted = 5), "flood.accounted"],
    [(r) => (r.ingest.flood.unaccounted = -5), "flood.accounted"],
    [(r) => (r.heartbeat.failures = 2), "heartbeat.failures"],
  ];
  for (const [change, id] of cases) {
    const results = passing();
    change(results);
    assert.equal(compare(BUDGETS, results, ALL).rows.find((r) => r.id === id)?.verdict, "MISSED", id);
  }
});

test("only the chosen suites' budgets are compared", () => {
  const { rows } = compare(BUDGETS, { reads: passing().reads }, ["reads"]);
  assert.deepEqual(new Set(rows.map((r) => r.id)), new Set(["reads.p95", "reads.failures"]));
});

test("an event never recorded is an infinite latency", () => {
  const load = Object.create(Load.prototype);
  load.events = new Map([
    ["a", { group: "g", status: 200, sentAt: 0, visibleAt: 5 }],
    ["b", { group: "g", status: 200, sentAt: 0 }],
    ["c", { group: "g", status: 0, sentAt: 0 }],
  ]);
  const lat = load.latencies("g");
  assert.deepEqual(lat, [5, Infinity, Infinity]);
  assert.equal(summary(lat).max, Infinity);
});

test("a poller that dies fails the load's checks", async () => {
  const load = new Load({ gateway: { httpPort: 9, dnsPort: 9 }, run: "t", dbPath: "/nonexistent/f0-bench.db", fromRowid: 0 });
  try {
    const deadline = Date.now() + 5_000;
    while (load.pollError === null && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
    assert.notEqual(load.pollError, null);
    assert.throws(() => load.assertPolling(), /poller failed/);
  } finally {
    await load.close();
  }
});

test("the tap's classes: recorded, lost, refused by the API or the gateway, unresolved", () => {
  const tap = { byTag: new Map(), byEventId: new Map() };
  const sent = (tag, eventId, ...answers) => {
    tap.byTag.set(tag, new Set([eventId]));
    tap.byEventId.set(eventId, { tokenId: "tok", tag, answers: answers.map((answer, i) => ({ at: i, via: "batch", answer })) });
  };
  sent("ok", "e1", "retry:internal", "recorded");
  sent("gone", "e2", "recorded");
  sent("dup", "e3", "duplicate");
  sent("nomatch", "e4", "rejected:no_match");
  sent("stuck", "e5", "retry:status-500", "retry:no-answer");
  const events = [
    ["ok", { status: 200, visibleAt: 1 }],
    ["gone", { status: 200 }],
    ["dup", { status: 200, visibleAt: 1 }],
    ["nomatch", { status: 200 }],
    ["stuck", { status: 200 }],
    ["quiet", { status: 200 }],
    ["timeout", { status: 0, error: "no answer" }],
    ["orphan", { status: 200, visibleAt: 1 }],
  ];
  const { counts, refusals, lost, unresolved } = classify(events, tap);
  assert.deepEqual(counts, { sent: 8, recorded: 2, lost: 1, rowWithoutAnswer: 1, refusedByApi: 1, unresolved: 1, notForwarded: 1, notAccepted: 1 });
  assert.deepEqual(refusals, { "api:no_match": 1, "gateway:not-forwarded": 1, "gateway:no answer": 1 });
  assert.equal(lost[0].tag, "gone");
  assert.deepEqual(unresolved.map((u) => u.tag).sort(), ["orphan", "stuck"]);
});

test("the tap reads answers as the gateway's queue does", () => {
  assert.equal(answerOf("single", 201), "recorded");
  assert.equal(answerOf("single", 200), "duplicate");
  assert.equal(answerOf("single", 404), "rejected:status-404");
  assert.equal(answerOf("single", 429), "retry:status-429");
  assert.equal(answerOf("single", 503), "retry:status-503");
  assert.equal(answerOf("batch", 200, { status: "recorded" }), "recorded");
  assert.equal(answerOf("batch", 200, { status: "rejected", code: "internal" }), "retry:internal");
  assert.equal(answerOf("batch", 200, { status: "rejected", code: "unknown_token" }), "rejected:unknown_token");
  assert.equal(answerOf("batch", 500, undefined), "retry:batch-500");
  assert.equal(tagOf({ http: { userAgent: "f0-bench/r1/7f" } }, "r1"), "7f");
  assert.equal(tagOf({ dns: { queryName: "b07f.abc.tokens.example.com" } }, "r1"), "7f");
});

test("the tap passes requests through and keeps each batch event's answer", async () => {
  const api = http.createServer((req, res) => {
    const parts = [];
    req.on("data", (c) => parts.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(parts).toString("utf8"));
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ results: body.events.map((_, i) => (i === 0 ? { status: "recorded", incidentId: "i", severity: "low" } : { status: "rejected", code: "no_match" })) }));
    });
  });
  await new Promise((r) => api.listen(0, "127.0.0.1", r));
  const tap = await startApiTap(`http://127.0.0.1:${api.address().port}`, "r1");
  try {
    const events = [
      { eventId: "a".repeat(16), tokenId: "t", event: { http: { userAgent: "f0-bench/r1/1" } } },
      { eventId: "b".repeat(16), tokenId: "t", event: { dns: { queryName: "b02.t.tokens.example.com" } } },
    ];
    const res = await fetch(`${tap.url}/api/v1/incidents/batch`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ events }) });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).results.length, 2);
    assert.deepEqual(tap.byEventId.get("a".repeat(16)).answers.map((a) => a.answer), ["recorded"]);
    assert.deepEqual(tap.byEventId.get("b".repeat(16)).answers.map((a) => a.answer), ["rejected:no_match"]);
    assert.deepEqual([...tap.byTag.get("2")], ["b".repeat(16)]);
  } finally {
    await tap.close();
    await new Promise((r) => api.close(r));
  }
});

test("after the drain, an event the gateway took and nobody accounts for fails the growth suite", () => {
  // Not forwarded or unresolved, beyond what the gateway counted as dropped.
  assert.equal(unaccountedAfterDrain({ notForwarded: 0, unresolved: 0 }, 0), 0);
  assert.equal(unaccountedAfterDrain({ notForwarded: 3, unresolved: 1 }, 4), 0);
  assert.equal(unaccountedAfterDrain({ notForwarded: 3, unresolved: 2 }, 4), 1);
  assert.equal(unaccountedAfterDrain({ notForwarded: 0, unresolved: 2 }, 0), 2);
  // No gateway figure to set against them: every one is unaccounted.
  assert.equal(unaccountedAfterDrain({ notForwarded: 1, unresolved: 1 }, null), 2);
});
