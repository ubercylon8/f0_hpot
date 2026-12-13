/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The harness's own checks: the budget gate never passes a missing
 * measurement, and a load whose database poller died says so.
 *   node --test 'scripts/bench/*.test.mjs'
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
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
