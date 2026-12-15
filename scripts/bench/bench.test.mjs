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
import { mock, test } from "node:test";
import { answerOf, classify, startApiTap, tagOf, unaccountedAfterDrain } from "./lib/api-tap.mjs";
import { compare } from "./lib/budgets.mjs";
import { prng } from "./lib/estate.mjs";
import { Load } from "./lib/load.mjs";
import { readsByRoute, readsEvery } from "./lib/reads.mjs";
import { FLOOD, SCANNER, scannerPlan, unknownOutcome } from "./lib/scenarios.mjs";
import { rssSampler, summary } from "./lib/stats.mjs";
import { PROBE_SCRIPT, probeArgs, probeLines } from "./lib/memory-probe.mjs";
import { spawn } from "node:child_process";

const BUDGETS = JSON.parse(readFileSync(new URL("./budgets.json", import.meta.url), "utf8")).budgets;
const ALL = ["ingest", "scanner", "reads", "workers", "growth", "heartbeat"];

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
    scanner: {
      scan: { otherTokensMs: { max: 300 }, criticalMs: 200, readsMs: { p95: 40 }, readFailures: 0, unrecorded: 0, integrity: { duplicateRecords: 0 } },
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
    ["the scanner's critical never recorded", (r) => (r.scanner.scan.criticalMs = null), "scanner.critical"],
    ["a scanner suite that failed", (r) => (r.scanner = { error: "boom" }), "scanner.allRecorded"],
    ["a scanner suite that failed", (r) => (r.scanner = { error: "boom" }), "scanner.reads"],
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
    [(r) => (r.scanner.scan.otherTokensMs.max = Infinity), "scanner.otherToken"],
    [(r) => (r.scanner.scan.criticalMs = 2_001), "scanner.critical"],
    [(r) => (r.scanner.scan.readsMs.p95 = 201), "scanner.reads"],
    [(r) => (r.scanner.scan.readFailures = 1), "scanner.readFailures"],
    [(r) => (r.scanner.scan.unrecorded = 1), "scanner.allRecorded"],
    [(r) => (r.scanner.scan.integrity.duplicateRecords = 1), "scanner.recordedOnce"],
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

/** Ids of the token id shape (12 of the id alphabet), as the estate mints them. */
const fakeIds = (r, n) => Array.from({ length: n }, () => r.chars("23456789abcdefghjkmnpqrstuvwxyz", 12));

test("the scanner's targets: 1,000 real ids beyond the flood's, 4,000 the estate does not hold, swept in a shuffled order", () => {
  const r = prng(3);
  const pools = { pixel: fakeIds(r, 2_000), dns: fakeIds(r, 900) };
  const revoked = fakeIds(r, 50);
  const known = new Set([...pools.pixel, ...pools.dns, ...revoked]);
  const reserve = { pixel: 11, dns: 10 };
  const plan = scannerPlan({ pools, known, r: prng(5), reserve, real: 1_000, unknown: 4_000, dnsShare: 0.3 });
  assert.equal(plan.length, 5_000);
  assert.equal(new Set(plan.map((t) => t.id)).size, 5_000);
  const real = plan.filter((t) => t.real);
  const unknown = plan.filter((t) => !t.real);
  assert.equal(real.length, 1_000);
  assert.equal(unknown.length, 4_000);
  // Real ids: pixel tokens hit by HTTP, DNS tokens by DNS (each type's own trigger), none the flood's or its trickle's.
  const reserved = new Set([...pools.pixel.slice(0, reserve.pixel), ...pools.dns.slice(0, reserve.dns)]);
  for (const t of real) {
    assert.ok(!reserved.has(t.id), t.id);
    assert.ok((t.kind === "http" ? pools.pixel : pools.dns).includes(t.id), t.id);
  }
  assert.equal(real.filter((t) => t.kind === "dns").length, 300);
  // Unknown ids: the id shape (so the gateway forwards them), none of the estate's, revoked ones included.
  for (const t of unknown) {
    assert.match(t.id, /^[2-9a-hjkmnp-z]{12}$/);
    assert.ok(!known.has(t.id), t.id);
  }
  assert.equal(unknown.filter((t) => t.kind === "dns").length, 1_200);
  // Shuffled: real and unknown ids alternate through the sweep, not in two blocks.
  const firstHundred = plan.slice(0, 100);
  assert.ok(firstHundred.some((t) => t.real) && firstHundred.some((t) => !t.real));
  // The same seed, the same plan.
  assert.deepEqual(scannerPlan({ pools, known, r: prng(5), reserve, real: 1_000, unknown: 4_000, dnsShare: 0.3 }), plan);
});

test("a scanner plan refuses an estate without enough tokens beyond the reserved ones", () => {
  const r = prng(4);
  const pools = { pixel: fakeIds(r, 100), dns: fakeIds(r, 40) };
  const known = new Set([...pools.pixel, ...pools.dns]);
  assert.throws(() => scannerPlan({ pools, known, r: prng(5), reserve: { pixel: 11, dns: 10 }, real: 1_000, unknown: 10, dnsShare: 0.3 }), /fewer than/);
});

test("the flood and the scanner each sample at least 200 console reads a run", () => {
  for (const s of [FLOOD, SCANNER]) assert.ok((s.seconds * 1000) / s.readEveryMs >= 200, JSON.stringify(s));
  // 300 requests a minute per address is the API's limit for a key: the reads stay under it.
  for (const s of [FLOOD, SCANNER]) assert.ok(60_000 / s.readEveryMs < 300, JSON.stringify(s));
  assert.deepEqual([SCANNER.realIds, SCANNER.unknownIds, SCANNER.rate, SCANNER.seconds], [1_000, 4_000, 1_000, 60]);
});

test("console reads start on their schedule, not after the one before answers", async (t) => {
  // Mocked timers: the count below is the schedule's, whatever the machine's load.
  mock.timers.enable({ apis: ["setInterval", "setTimeout"] });
  t.after(() => mock.timers.reset());
  const settle = () => new Promise((r) => setImmediate(r));
  let inFlight = 0;
  let maxInFlight = 0;
  let n = 0;
  const call = async (path) => {
    inFlight++;
    maxInFlight = Math.max(maxInFlight, inFlight);
    const i = n++;
    await new Promise((r) => setTimeout(r, 60));
    inFlight--;
    if (i === 2) throw new Error("timeout");
    return { status: path === "/b" ? 500 : 200, ms: 60 };
  };
  const routes = [
    { name: "a", path: "/a" },
    { name: "b", path: "/b" },
  ];
  const sampler = readsEvery({ call, routes, everyMs: 10 });
  await settle();
  for (let ms = 0; ms < 200; ms += 10) {
    mock.timers.tick(10);
    await settle();
  }
  const stopped = sampler.stop();
  await settle();
  assert.ok(inFlight > 0, "reads still in flight when stop() is called");
  mock.timers.tick(60);
  const reads = await stopped;
  assert.equal(inFlight, 0, "stop() waits for every read started");
  assert.equal(reads.length, 21, "one at the start and one every 10 ms for 200 ms");
  // The reads started at 0 to 50 ms are all in flight at 50 ms.
  assert.ok(maxInFlight >= 6, `a 60 ms read does not hold back the next five (${maxInFlight} at most in flight)`);
  assert.deepEqual(reads.slice(0, 2).map((x) => x.name), ["a", "b"]);
  assert.equal(reads[1].status, 500);
  // A read that failed (no answer) counts, as status 0.
  assert.equal(reads[2].status, 0);
});

test("the RSS sampler reads VmRSS and keeps its maximum; a process gone gives none", async () => {
  const sampler = rssSampler(process.pid, 10);
  await new Promise((r) => setTimeout(r, 60));
  const m = sampler.stop();
  assert.ok(m.samples >= 2, JSON.stringify(m));
  assert.ok(m.firstMiB > 0 && m.maxMiB >= m.firstMiB && m.maxMiB >= m.lastMiB, JSON.stringify(m));
  const gone = rssSampler(2 ** 22 + 12_345, 10);
  await new Promise((r) => setTimeout(r, 30));
  assert.deepEqual(gone.stop(), { samples: 0, firstMiB: null, maxMiB: null, lastMiB: null });
});

test("the unknown ids' events: answered unknown by the API, not forwarded, unresolved, or (wrongly) recorded", () => {
  const tap = { byTag: new Map(), byEventId: new Map() };
  const sent = (tag, eventId, ...answers) => {
    tap.byTag.set(tag, new Set([eventId]));
    tap.byEventId.set(eventId, { tokenId: "tok", tag, answers: answers.map((answer, i) => ({ at: i, via: "batch", answer })) });
  };
  sent("u1", "e1", "rejected:unknown_token");
  sent("u2", "e2", "retry:internal", "rejected:unknown_token");
  sent("u3", "e3", "rejected:status-404");
  sent("u4", "e4", "retry:no-answer");
  sent("u5", "e5", "recorded");
  const events = [
    ["u1", { status: 200 }],
    ["u2", { status: 200 }],
    ["u3", { status: 200 }],
    ["u4", { status: 200 }],
    ["u5", { status: 200, visibleAt: 1 }],
    ["u6", { status: 200 }],
    ["u7", { status: 0, error: "no answer" }],
  ];
  assert.deepEqual(unknownOutcome(events, tap), {
    sent: 7,
    answeredUnknown: 3,
    otherRefusals: {},
    notForwarded: 1,
    unresolved: 1,
    notAccepted: 1,
    recorded: 1,
  });
});

test("the gateway runs with the memory probe only when asked (run.mjs --memory-probe)", () => {
  assert.deepEqual(probeArgs(false), [], "a budget run's gateway starts with no flag of the bench's");
  assert.deepEqual(probeArgs(true), ["--expose-gc", "--import", PROBE_SCRIPT]);
});

test("the memory probe answers SIGUSR2 with the heap before and after a forced collection", async () => {
  const child = spawn(process.execPath, ["--expose-gc", "--import", PROBE_SCRIPT, "-e", "globalThis.keep = Array.from({ length: 2e5 }, (_, i) => ({ i })); setInterval(() => {}, 1000)"], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  let out = "";
  child.stdout.on("data", (c) => (out += c));
  try {
    const until = async (pred) => {
      const deadline = Date.now() + 10_000;
      while (!pred() && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
      assert.ok(pred(), out);
    };
    await until(() => out.includes("f0-bench-probe ready"));
    child.kill("SIGUSR2");
    await until(() => probeLines(out).length === 1);
    const [m] = probeLines(out);
    for (const k of ["rss", "heapTotal", "heapUsed", "external", "arrayBuffers"]) {
      assert.equal(typeof m.before[k], "number", k);
      assert.equal(typeof m.after[k], "number", k);
    }
    assert.equal(m.gc, true, "collected (the process has --expose-gc)");
    assert.ok(m.after.heapUsed > 0 && m.after.heapUsed <= m.before.heapUsed + 1, JSON.stringify(m));
  } finally {
    child.kill("SIGKILL");
  }
  // Lines that are not the probe's, and a broken one, are skipped.
  assert.deepEqual(probeLines('gateway up\nf0-bench-memory {"gc":false,"before":{},"after":{}}\nf0-bench-memory {broken\n'), [{ gc: false, before: {}, after: {} }]);
});

test("overload reads separate routes and exclude failed requests from latency", () => {
  const result = readsByRoute([
    { name: "stats", status: 200, ms: 42 },
    { name: "stats", status: 503, ms: 1000 },
    { name: "tokens", status: 0, ms: 8000 },
  ]);
  assert.deepEqual(result.stats, { ...summary([42]), failures: 1 });
  assert.deepEqual(result.tokens, { ...summary([]), failures: 1 });
});
