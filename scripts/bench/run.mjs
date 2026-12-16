/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The benchmark runner: starts the API and the gateway from their builds on
 * a copy of a seeded estate (seed.mjs), drives them as clients would, and
 * compares what it measured with budgets.json.
 *
 *   pnpm build
 *   node scripts/bench/seed.mjs --size full
 *   node scripts/bench/run.mjs --db .bench/full.db --suite ingest|scanner|reads|workers|growth|heartbeat|all \
 *     [--json .bench/bench-results.json] [--budgets <file>] [--report-only] [--quick] [--memory-probe] [--reader]
 *
 * It runs inside a private network namespace (scripts/e2e/netns.mjs: it
 * starts itself again under `unshare -rnmu`, with only `lo`), and refuses to
 * run when it cannot make one: everything it starts listens on loopback in
 * that namespace and nothing outside can reach it. Each suite starts from a
 * fresh copy of the estate (a reflink on btrfs and XFS), so the estate stays
 * as seeded; the copy, the processes, the logs and the temp directory are
 * removed however the run ends.
 *
 * Suites (README.md says what each measures and how):
 *   ingest     steady 100/s for 60 s; a ramp to the highest rate whose events
 *              are all recorded; a flood of 2,000/s on one token for 60 s
 *              beside 1/s on 20 others and one `critical`, with a console
 *              read started every 250 ms during it
 *   scanner    the 4,000 unknown ids alone at 1,000/s for 15 s; then hits on
 *              5,000 token ids (4,000 unknown, 1,000 real) at 1,000/s for
 *              60 s beside the flood's trickle, `critical` and reads
 *   reads      the hot read routes, sequentially, paced under the API's
 *              300-a-minute limit per address
 *   workers    the API's CPU while idle (60 s), and at 100 events/s
 *   growth     database bytes per incident ingested through the gateway
 *   heartbeat  the estate's agents beating every 60 s for two minutes
 *
 * --quick shortens every phase (a smoke run of the harness itself; its
 * numbers are not a baseline). --memory-probe starts the scanner's gateway
 * with `--expose-gc` and the memory probe (lib/memory-probe-preload.mjs),
 * and forces collections at its start, after the unknown ids alone and
 * after the scan, to report its heap (`gatewayHeapMiB`); off by default,
 * because the collections change the gateway's RSS curve: a budget run and
 * the results in docs/PERFORMANCE.md are without it. Exit: 0 when every budget measured held (or
 * --report-only), 1 on a miss, 2 when it cannot run.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { cpus, totalmem } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { enterPrivateNetns } from "../e2e/netns.mjs";
import { agentKeyFor, prng } from "./lib/estate.mjs";
import { BENCH_DIR, Database, estateFileOf, fsTypeOf, loadApi, parseArgs, requireBuilt, warnIfTmpfs } from "./lib/api-modules.mjs";
import { classify, unaccountedAfterDrain } from "./lib/api-tap.mjs";
import { startBench } from "./lib/bench-stack.mjs";
import { compare, limitText } from "./lib/budgets.mjs";
import { BASE_DOMAIN, Load, sourceAddress } from "./lib/load.mjs";
import { readsByRoute, readsEvery } from "./lib/reads.mjs";
import { FLOOD, SCANNER, scannerPlan, unknownOutcome } from "./lib/scenarios.mjs";
import { cpuMeter, cpuSeconds, rssMiB, rssSampler, sleep, summary } from "./lib/stats.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const SUITES = ["ingest", "scanner", "reads", "workers", "growth", "heartbeat"];
const argv = process.argv.slice(2);
let args;
try {
  args = parseArgs(argv, { db: "value", suite: "value", json: "value", budgets: "value", "report-only": "flag", quick: "flag", reader: "flag", "memory-probe": "flag" });
} catch (err) {
  console.error(err.message);
  process.exit(2);
}
if (!args.db || !args.suite || !(args.suite === "all" || SUITES.includes(args.suite))) {
  console.error(`usage: run.mjs --db <file> --suite ${SUITES.join("|")}|all [--json out.json] [--budgets file] [--report-only] [--quick] [--memory-probe] [--reader]`);
  process.exit(2);
}
const dbPath = resolve(args.db);
let estate;
try {
  estate = JSON.parse(readFileSync(estateFileOf(dbPath), "utf8"));
} catch {
  console.error(`${estateFileOf(dbPath)} not found: seed the estate with scripts/bench/seed.mjs first`);
  process.exit(2);
}
requireBuilt();

// Everything below runs in the namespace (this process again, under unshare).
await enterPrivateNetns({ script: fileURLToPath(import.meta.url), args: argv, hostName: "f0-bench", allowHostNet: false });

const QUICK = Boolean(args.quick);
const MEMORY_PROBE = Boolean(args["memory-probe"]);
const T = (full, quick) => (QUICK ? quick : full);
const RUN = `r${Date.now().toString(36)}`;
const log = (m) => console.log(`[${new Date().toISOString().slice(11, 19)}] ${m}`);
warnIfTmpfs(dbPath);

// --budgets <file>: another budgets file (a tighter one, to check the gate itself).
const budgets = JSON.parse(readFileSync(args.budgets ? resolve(args.budgets) : join(HERE, "budgets.json"), "utf8")).budgets;
const results = {
  run: RUN,
  at: new Date().toISOString(),
  quick: QUICK,
  reader: Boolean(args.reader),
  gatewayBurstMax: process.env.F0_BENCH_BURST_MAX ?? "0",
  memoryProbe: MEMORY_PROBE,
  machine: {
    cpu: cpus()[0]?.model ?? "unknown",
    logicalCores: cpus().length,
    memoryGiB: Math.round(totalmem() / 2 ** 30),
    dbFileSystem: fsTypeOf(dbPath),
    node: process.version,
  },
  estate: { size: estate.size, seed: estate.seed, anchor: estate.anchor, counts: estate.counts, bytes: estate.bytes },
  suites: {},
};

/** The gateway tokens the load uses: pixel URLs and DNS names of active tokens (no API lookup on either path). */
function loadTokens(path) {
  const db = new Database(path, { readonly: true });
  try {
    const of = (types) =>
      db
        .prepare(`SELECT id FROM tokens WHERE status = 'active' AND type IN (${types.map(() => "?").join(",")}) ORDER BY id`)
        .all(...types)
        .map((r) => r.id);
    return { pixel: of(["web_bug", "word_doc", "excel_doc", "pdf_doc"]), dns: of(["dns", "windows_folder"]) };
  } finally {
    db.close();
  }
}

/** A mixed event: 70 % a pixel fetch, 30 % a DNS query, on a token drawn from the pools, from one of `sources` sources. */
function mixedSender(load, pools, r, group, sources = 64, sourceBase = 0) {
  return () => {
    const source = sourceAddress(sourceBase + r.int(sources));
    if (r.chance(0.7) || pools.dns.length === 0) return load.http(r.pick(pools.pixel), source, group);
    return load.dns(r.pick(pools.dns), source, group);
  };
}

/** Latencies of the recorded events only: for the ramp's and the flood token's informative figures. */
const recordedLatencies = (list) => list.filter((e) => e.visibleAt !== undefined).map((e) => e.visibleAt - e.sentAt);

async function withStack(name, fn, opts = {}) {
  log(`${name}: starting the API${opts.gateway === false ? "" : " and the gateway"} on a copy of ${dbPath}`);
  const stack = await startBench(dbPath, { ...opts, reader: Boolean(args.reader), log });
  log(`${name}: up (the API took ${stack.apiStartMs} ms to answer)`);
  try {
    return await fn(stack);
  } finally {
    await stack.stop();
  }
}

// ---------------------------------------------------------------- ingest

async function suiteIngest() {
  return withStack("ingest", async (stack) => {
    const pools = loadTokens(stack.runDb);
    const load = new Load({ gateway: stack.gateway, run: RUN, dbPath: stack.runDb, fromRowid: stack.maxRowid() });
    const r = prng(42);
    const out = { pollMs: load.pollMs, tokens: { pixel: pools.pixel.length, dns: pools.dns.length } };
    try {
      // Steady: latency at 100/s.
      await sleep(5_000);
      const steadySeconds = T(60, 15);
      log(`ingest: steady 100/s for ${steadySeconds} s`);
      const cpu = cpuMeter(stack.apiPid);
      const steadyRate = await load.atRate({ rate: 100, seconds: steadySeconds, send: mixedSender(load, pools, r, "steady") });
      const missing = await load.drain("steady", 30_000);
      load.assertPolling();
      // Budgeted: an event refused or never recorded counts as an infinite latency.
      out.steady = { ...steadyRate, apiCpuPercent: cpu.read(), ...load.tally("steady"), stillMissingAfterDrain: missing, latencyMs: summary(load.latencies("steady")) };
      log(`ingest: steady p95 ${out.steady.latencyMs.p95} ms, recorded ${out.steady.recorded}/${out.steady.accepted}`);

      // Ramp: the highest offered rate whose events are all recorded by the step's end + 5 s.
      const steps = [100, 200, 300, 400, 500, 600, 800, 1000, 1250, 1500, 2000, 2500, 3000];
      const stepSeconds = T(15, 5);
      out.ramp = { stepSeconds, steps: [], maxSustainedPerSecond: 0 };
      for (const rate of steps) {
        const group = `ramp-${rate}`;
        log(`ingest: ramp step ${rate}/s for ${stepSeconds} s`);
        const cpuStep = cpuMeter(stack.apiPid);
        const sent = await load.atRate({ rate, seconds: stepSeconds, send: mixedSender(load, pools, r, group, 256, 1_000) });
        const left = await load.drain(group, 5_000);
        const t = load.tally(group);
        const list = load.of(group).filter((e) => e.visibleAt !== undefined);
        const first = list.reduce((m, e) => Math.min(m, e.sentAt), Infinity);
        const last = list.reduce((m, e) => Math.max(m, e.visibleAt), -Infinity);
        const step = {
          offered: rate,
          ...sent,
          ...t,
          leftAfter5s: left,
          committedPerSecond: list.length > 0 ? Math.round(list.length / ((last - first) / 1000)) : 0,
          apiCpuPercent: cpuStep.read(),
          latencyMs: summary(recordedLatencies(load.of(group))),
        };
        // Sustained: the generator kept the rate, the API committed at it (from the first send to the
        // last commit), and nothing was left 5 s after the step.
        const sustained =
          left === 0 && t.notAccepted === 0 && sent.skipped === 0 && sent.achievedPerSecond >= rate * 0.95 && step.committedPerSecond >= rate * 0.95;
        step.sustained = sustained;
        out.ramp.steps.push(step);
        log(`ingest: ramp ${rate}/s: achieved ${sent.achievedPerSecond}/s, committed ${step.committedPerSecond}/s, left after 5 s ${left}, p95 ${step.latencyMs.p95} ms${sustained ? "" : " (not sustained)"}`);
        if (!sustained) break;
        out.ramp.maxSustainedPerSecond = rate;
      }
      // Every event the gateway took during the ramp must end up recorded (it retries for up to its backoff).
      log("ingest: waiting up to 90 s for the ramp's backlog to drain");
      for (const s of out.ramp.steps) await load.drain(`ramp-${s.offered}`, 90_000);
      load.assertPolling();
      const all = out.ramp.steps.map((s) => load.tally(`ramp-${s.offered}`));
      out.ramp.sent = all.reduce((n, t) => n + t.sent, 0);
      out.ramp.notAccepted = all.reduce((n, t) => n + t.notAccepted, 0);
      out.ramp.accepted = all.reduce((n, t) => n + t.accepted, 0);
      out.ramp.recorded = all.reduce((n, t) => n + t.recorded, 0);
      out.ramp.shortfall = out.ramp.accepted - out.ramp.recorded;
      out.ramp.distinctEventIds = all.reduce((n, t) => n + t.distinctEventIds, 0);
      // The gateway's own counters, from a report it sent after the backlog drained: the flood's
      // refusals are counted from here.
      const beforeFlood = await freshGatewayStatus(stack);
      out.ramp.gateway = beforeFlood;
      log(`ingest: ramp max sustained ${out.ramp.maxSustainedPerSecond}/s; ${out.ramp.recorded} of ${out.ramp.accepted} accepted events recorded`);
      await sleep(5_000);

      // Flood: 2,000/s on one token, 1/s on 20 others, one critical, console reads.
      const floodSeconds = T(FLOOD.seconds, FLOOD.quickSeconds);
      const floodToken = pools.pixel[0];
      const others = otherTokens(pools);
      log(`ingest: flood ${FLOOD.rate}/s on one token for ${floodSeconds} s, 1/s on ${others.length} others, one critical, a read every ${FLOOD.readEveryMs} ms`);
      const readSampler = readsEvery({ call: stack.call, routes: OVERLOAD_READS, everyMs: FLOOD.readEveryMs, localAddress: "127.3.0.1" });
      const floodSource = sourceAddress(30_000);
      const trickles = trickle(load, pools, others, floodSeconds, "flood-other");
      const critical = (async () => {
        await sleep((floodSeconds * 1000) / 3);
        return stack.armedAws ? sendCritical(load, stack, "flood-critical") : null;
      })();
      const flood = await load.atRate({ rate: FLOOD.rate, seconds: floodSeconds, send: () => load.http(floodToken, floodSource, "flood"), maxInFlight: 4_000 });
      await Promise.all(trickles);
      const criticalEvent = await critical;
      const reads = await readSampler.stop();
      await load.drain("flood-other", 30_000);
      await load.drain("flood-critical", 30_000);
      await load.drain("flood", 60_000);
      // Preserve the original 60-second measurement when testing a longer backlog.
      if (Number(results.gatewayBurstMax) > 0) {
        out.atFloodDrainDeadline = load.tally("flood");
      }
      load.assertPolling();
      // The gateway's counters from a report it sent after the flood, with its queue empty.
      const afterFlood = await freshGatewayStatus(stack);
      // Budgeted: an other-token event refused or never recorded counts as an infinite latency.
      const otherLat = load.latencies("flood-other");
      const floodGroups = ["flood", "flood-other", "flood-critical"].map((g) => load.tally(g));
      const unrecorded = floodGroups.reduce((n, t) => n + t.shortfall, 0);
      const droppedByGateway = beforeFlood && afterFlood ? afterFlood.dropped - beforeFlood.dropped : null;
      // The `critical` counts only when it was recorded, as critical.
      const criticalOk = criticalEvent?.visibleAt !== undefined && criticalEvent.severity === "critical";
      out.flood = {
        seconds: floodSeconds,
        flood: { ...flood, ...load.tally("flood"), latencyMs: summary(recordedLatencies(load.of("flood"))) },
        otherTokens: { ...load.tally("flood-other"), latencyMs: summary(otherLat) },
        otherTokensMs: { max: otherLat.length > 0 ? Math.round(Math.max(...otherLat)) : null },
        critical: criticalEvent
          ? { status: criticalEvent.status, severity: criticalEvent.severity ?? null, recorded: criticalEvent.visibleAt !== undefined }
          : { skipped: "the estate has no armed AWS key decoy" },
        criticalMs: criticalOk ? Math.round(criticalEvent.visibleAt - criticalEvent.sentAt) : null,
        readEveryMs: FLOOD.readEveryMs,
        readsMs: summary(reads.filter((x) => x.status === 200).map((x) => x.ms)),
        readsByRoute: readsByRoute(reads),
        readStatuses: countBy(reads.map((x) => x.status)),
        readFailures: reads.filter((x) => x.status !== 200).length,
        gateway: afterFlood,
        unrecorded,
        droppedByGateway,
        // Every event the gateway answered and the API did not record must be one the gateway counted
        // as refused: anything else was lost. Null (a miss) when the gateway's counters were not read.
        unaccounted: droppedByGateway === null ? null : unrecorded - droppedByGateway,
      };
      log(
        `ingest: flood recorded ${out.flood.flood.recorded}/${out.flood.flood.accepted} (the gateway dropped ${out.flood.droppedByGateway}, unaccounted ${out.flood.unaccounted}); others max ${out.flood.otherTokensMs.max} ms; ` +
          `critical ${out.flood.criticalMs} ms (${out.flood.critical.severity ?? "?"}); reads p95 ${out.flood.readsMs.p95} ms`,
      );
      out.apiRssMiB = rssMiB(stack.apiPid);
      out.gatewayRssMiB = rssMiB(stack.gatewayPid);
      out.sinkReceived = stack.sink.received;
      // Recorded once: no event's row twice, and one eventId a recorded event (across every phase).
      const recordedEvents = [...load.events.values()].filter((e) => e.visibleAt !== undefined);
      const duplicates = [...load.events.values()].reduce((n, e) => n + (e.duplicates ?? 0), 0);
      const distinctIds = new Set(recordedEvents.map((e) => e.eventId)).size;
      out.integrity = {
        recorded: recordedEvents.length,
        distinctEventIds: distinctIds,
        duplicateRows: duplicates,
        duplicateRecords: duplicates + (recordedEvents.length - distinctIds),
      };
      // Steady and ramp: every event the generator sent must be answered and recorded.
      out.unrecorded = out.steady.notAccepted + out.steady.shortfall + out.ramp.notAccepted + out.ramp.shortfall;
      log(`ingest: ${out.integrity.recorded} events recorded, ${out.integrity.duplicateRecords} recorded twice; steady and ramp unrecorded ${out.unrecorded}`);
      load.assertPolling();
      return out;
    } finally {
      await load.close();
    }
  });
}

/** The 20 tokens of the trickle beside an overload: 10 pixel tokens after the flood's own, and 10 DNS tokens. */
const otherTokens = (pools) => [...pools.pixel.slice(1, 11), ...pools.dns.slice(0, 10)];
/** What the overload scenarios reserve of the pools (the flood token and the trickle): the scanner's real ids come after. */
const RESERVED = { pixel: 11, dns: 10 };

/** 1/s on each of `others` for `seconds`, each from a source of its own, as `group`: answers the senders' promises. */
function trickle(load, pools, others, seconds, group) {
  return others.map((tokenId, i) =>
    load.atRate({
      rate: 1,
      seconds,
      send: () => (pools.dns.includes(tokenId) ? load.dns(tokenId, sourceAddress(31_000 + i), group) : load.http(tokenId, sourceAddress(31_000 + i), group)),
    }),
  );
}

/** A CloudTrail call with the armed key, posted to the gateway with the ingest secret: the API's `critical` key_used. */
async function sendCritical(load, stack, group) {
  const http = await import("node:http");
  const fixture = JSON.parse(readFileSync(join(HERE, "../../packages/shared/test-vectors/cloud-events/aws-cloudtrail-api-call.json"), "utf8"));
  const now = new Date().toISOString().replace(/\.\d+Z$/, "Z");
  fixture.time = now;
  fixture.detail.eventTime = now;
  fixture.detail.eventID = `f0bench-${RUN}-${group}`;
  fixture.detail.sourceIPAddress = "203.0.113.10";
  fixture.detail.userIdentity.accessKeyId = stack.armedAws.keyId;
  const body = Buffer.from(JSON.stringify(fixture));
  const tag = load.newTag();
  const e = { kind: "cloud", tokenId: stack.armedAws.tokenId, group, sentAt: performance.timeOrigin + performance.now() };
  load.events.set(tag, e);
  await new Promise((done) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port: stack.gateway.httpPort,
        method: "POST",
        path: `/${stack.armedAws.tokenId}/aws`,
        agent: false,
        localAddress: sourceAddress(32_000),
        headers: {
          host: BASE_DOMAIN,
          "content-type": "application/json",
          "content-length": String(body.length),
          "user-agent": `f0-bench/${RUN}/${tag}`,
          "x-api-key": stack.armedAws.ingestSecret,
        },
      },
      (res) => {
        res.resume();
        res.on("end", () => {
          e.status = res.statusCode;
          done();
        });
      },
    );
    req.on("error", () => {
      e.status = 0;
      done();
    });
    req.end(body);
  });
  // The gateway answers a cloud post with 200 or 204; either is "taken".
  if (e.status >= 200 && e.status < 300) e.status = 200;
  return e;
}

/**
 * The gateway's own counters (queued, dropped: its forward queue's refusals), from the status report
 * it sends the API every 30 s: waits for a report sent after this call with an empty queue, up to
 * 100 s; null when none came (the comparisons that need it then miss).
 */
async function freshGatewayStatus(stack) {
  const since = Date.now();
  const deadline = since + 100_000;
  while (Date.now() < deadline) {
    const res = await stack.call("/api/v1/status");
    try {
      const gw = JSON.parse(res.text).pipeline?.gateway ?? null;
      if (gw?.lastSeenAt && Date.parse(gw.lastSeenAt) > since && gw.queued === 0) return gw;
    } catch {
      // not JSON: try again
    }
    await sleep(1_000);
  }
  log("no status report from the gateway with an empty queue within 100 s");
  return null;
}

const countBy = (xs) => xs.reduce((m, x) => ((m[x] = (m[x] ?? 0) + 1), m), {});

// ---------------------------------------------------------------- scanner

/** Every token id of the estate, whatever its status: the scanner's unknown ids are none of them. */
function allTokenIds(path) {
  const db = new Database(path, { readonly: true });
  try {
    return new Set(db.prepare("SELECT id FROM tokens").all().map((r) => r.id));
  } finally {
    db.close();
  }
}

/** The Load's [tag, event] pairs of `groups`, for the tap's accounting. */
const eventsOf = (load, ...groups) => [...load.events].filter(([, e]) => groups.includes(e.group));

/**
 * Waits until every event of `group` the gateway answered has either a row
 * or a final answer from the API in the tap (`unknownOutcome`'s
 * notForwarded + unresolved is 0), or that count has not moved for 3 s (what
 * the gateway dropped is never forwarded), or `ms` passes. Answers the ms
 * it waited and the count left.
 */
async function untilAnswered(load, stack, group, ms) {
  const started = performance.now();
  let last = -1;
  let since = started;
  for (;;) {
    const o = unknownOutcome(eventsOf(load, group), stack.tap);
    const left = o.notForwarded + o.unresolved;
    const now = performance.now();
    if (left !== last) {
      last = left;
      since = now;
    }
    if (left === 0 || now - since >= 3_000 || now - started >= ms) return { waitedMs: Math.round(now - started), left };
    await sleep(100);
  }
}

async function suiteScanner() {
  return withStack(
    "scanner",
    async (stack) => {
      const pools = loadTokens(stack.runDb);
      const plan = scannerPlan({
        pools,
        known: allTokenIds(stack.runDb),
        r: prng(17),
        reserve: RESERVED,
        real: T(SCANNER.realIds, SCANNER.quickRealIds),
        unknown: T(SCANNER.unknownIds, SCANNER.quickUnknownIds),
        dnsShare: SCANNER.dnsShare,
      });
      const unknownTargets = plan.filter((t) => !t.real);
      const load = new Load({ gateway: stack.gateway, run: RUN, dbPath: stack.runDb, fromRowid: stack.maxRowid() });
      // The gateway's and the API's resident memory, sampled every second through both phases.
      const gatewayRss = rssSampler(stack.gatewayPid);
      const apiRss = rssSampler(stack.apiPid);
      const out = {
        pollMs: load.pollMs,
        ids: { real: plan.length - unknownTargets.length, unknown: unknownTargets.length },
        sources: SCANNER.sources,
        gatewayRssAtStartMiB: rssMiB(stack.gatewayPid),
      };
      // --memory-probe: the gateway's heap before and after a forced collection
      // (lib/memory-probe-preload.mjs), at its start, after the unknown ids alone, and after the
      // scan has drained. Without it nothing is collected and the gateway runs as it would anyway.
      const heapAt = async (when) => {
        if (!MEMORY_PROBE) return;
        out.gatewayHeapMiB ??= {};
        out.gatewayHeapMiB[when] = await stack.gatewayMemory();
      };
      // A scanner's hit from one of its sources: a DNS query or a pixel fetch, as the id's kind says.
      const hit = (t, i, group) => {
        const source = sourceAddress(40_000 + (i % SCANNER.sources));
        return t.kind === "dns" ? load.dns(t.id, source, group) : load.http(t.id, source, group);
      };
      try {
        await sleep(5_000);
        await heapAt("atStart");

        // The unknown ids alone: what the gateway forwards and the API answers unknown costs.
        const onlySeconds = T(SCANNER.unknownOnlySeconds, SCANNER.quickUnknownOnlySeconds);
        log(`scanner: the ${unknownTargets.length} unknown ids alone, ${SCANNER.rate}/s for ${onlySeconds} s`);
        const api0 = cpuSeconds(stack.apiPid);
        const gw0 = cpuSeconds(stack.gatewayPid);
        const t0 = performance.now();
        const sentOnly = await load.atRate({ rate: SCANNER.rate, seconds: onlySeconds, send: (i) => hit(unknownTargets[i % unknownTargets.length], i, "scan-unknown-only"), maxInFlight: 4_000 });
        const settledOnly = await untilAnswered(load, stack, "scan-unknown-only", 30_000);
        const elapsedOnly = (performance.now() - t0) / 1000;
        const apiCpu = api0 === null ? null : cpuSeconds(stack.apiPid) - api0;
        const gwCpu = gw0 === null ? null : cpuSeconds(stack.gatewayPid) - gw0;
        const only = unknownOutcome(eventsOf(load, "scan-unknown-only"), stack.tap);
        out.unknownOnly = {
          ...sentOnly,
          ...only,
          settled: settledOnly,
          windowSeconds: Math.round(elapsedOnly * 10) / 10,
          apiCpuPercent: apiCpu === null ? null : Math.round((apiCpu / elapsedOnly) * 1000) / 10,
          gatewayCpuPercent: gwCpu === null ? null : Math.round((gwCpu / elapsedOnly) * 1000) / 10,
          // The API's CPU over the phase (its send and its drain) for each event it answered unknown.
          apiCpuMsPerAnswer: apiCpu === null || only.answeredUnknown === 0 ? null : Math.round((apiCpu * 1000 * 1000) / only.answeredUnknown) / 1000,
        };
        log(
          `scanner: unknown alone: ${only.answeredUnknown} of ${only.sent} answered unknown by the API (not forwarded ${only.notForwarded}, unresolved ${only.unresolved}); ` +
            `API ${out.unknownOnly.apiCpuPercent} % of a core, ${out.unknownOnly.apiCpuMsPerAnswer} ms an answer`,
        );
        await heapAt("afterUnknownOnly");
        await sleep(5_000);

        // The scan: every id in turn, 1,000/s, beside the trickle, a critical and console reads.
        const scanSeconds = T(SCANNER.seconds, SCANNER.quickSeconds);
        const others = otherTokens(pools);
        log(
          `scanner: ${SCANNER.rate}/s over ${plan.length} ids (${out.ids.unknown} unknown) from ${SCANNER.sources} sources for ${scanSeconds} s, ` +
            `1/s on ${others.length} others, one critical, a read every ${SCANNER.readEveryMs} ms`,
        );
        const cpu = cpuMeter(stack.apiPid);
        const gwMeter = cpuMeter(stack.gatewayPid);
        const readSampler = readsEvery({ call: stack.call, routes: OVERLOAD_READS, everyMs: SCANNER.readEveryMs, localAddress: "127.3.0.1" });
        const trickles = trickle(load, pools, others, scanSeconds, "scan-other");
        const critical = (async () => {
          await sleep((scanSeconds * 1000) / 3);
          return stack.armedAws ? sendCritical(load, stack, "scan-critical") : null;
        })();
        const scan = await load.atRate({
          rate: SCANNER.rate,
          seconds: scanSeconds,
          send: (i) => {
            const t = plan[i % plan.length];
            return hit(t, i, t.real ? "scan-real" : "scan-unknown");
          },
          maxInFlight: 4_000,
        });
        await Promise.all(trickles);
        const criticalEvent = await critical;
        const reads = await readSampler.stop();
        const scanCpu = { api: cpu.read(), gateway: gwMeter.read() };
        await load.drain("scan-other", 30_000);
        await load.drain("scan-critical", 30_000);
        await load.drain("scan-real", 60_000);
        const settled = await untilAnswered(load, stack, "scan-unknown", 60_000);
        load.assertPolling();
        // The gateway's counters from a report sent after the scan with its queue empty (a gateway of
        // this suite's own: its `dropped` covers both phases).
        const gateway = await freshGatewayStatus(stack);

        const realGroups = ["scan-real", "scan-other", "scan-critical"];
        const tallies = realGroups.map((g) => load.tally(g));
        const otherLat = load.latencies("scan-other");
        const criticalOk = criticalEvent?.visibleAt !== undefined && criticalEvent.severity === "critical";
        const recordedEvents = [...load.events.values()].filter((e) => e.visibleAt !== undefined);
        const duplicates = [...load.events.values()].reduce((n, e) => n + (e.duplicates ?? 0), 0);
        const distinctIds = new Set(recordedEvents.map((e) => e.eventId)).size;
        const accounting = classify(eventsOf(load, ...realGroups), stack.tap);
        out.scan = {
          seconds: scanSeconds,
          offered: SCANNER.rate,
          ...scan,
          apiCpuPercent: scanCpu.api,
          gatewayCpuPercent: scanCpu.gateway,
          real: { ...load.tally("scan-real"), latencyMs: summary(recordedLatencies(load.of("scan-real"))) },
          unknown: { ...unknownOutcome(eventsOf(load, "scan-unknown"), stack.tap), settled },
          otherTokens: { ...load.tally("scan-other"), latencyMs: summary(otherLat) },
          otherTokensMs: { max: otherLat.length > 0 ? Math.round(Math.max(...otherLat)) : null },
          critical: criticalEvent
            ? { status: criticalEvent.status, severity: criticalEvent.severity ?? null, recorded: criticalEvent.visibleAt !== undefined }
            : { skipped: "the estate has no armed AWS key decoy" },
          criticalMs: criticalOk ? Math.round(criticalEvent.visibleAt - criticalEvent.sentAt) : null,
          readEveryMs: SCANNER.readEveryMs,
          readsMs: summary(reads.filter((x) => x.status === 200).map((x) => x.ms)),
          readsByRoute: readsByRoute(reads),
          readStatuses: countBy(reads.map((x) => x.status)),
          readFailures: reads.filter((x) => x.status !== 200).length,
          // The real tokens' events (the scan's, the trickle's, the critical) by fate (lib/api-tap.mjs).
          accounting: { ...accounting.counts, refusals: accounting.refusals },
          gateway,
          droppedByGateway: gateway ? gateway.dropped : null,
          // Every real token's event must be answered and recorded: a refusal the gateway counted included.
          unrecorded: tallies.reduce((n, t) => n + t.notAccepted + t.shortfall, 0),
          integrity: {
            recorded: recordedEvents.length,
            distinctEventIds: distinctIds,
            duplicateRows: duplicates,
            duplicateRecords: duplicates + (recordedEvents.length - distinctIds),
          },
        };
        out.gatewayRssMiB = gatewayRss.stop();
        out.apiRssMiB = apiRss.stop();
        await heapAt("afterScan");
        const heap = out.gatewayHeapMiB?.afterScan;
        if (heap) log(`scanner: gateway after the scan: heap used ${heap.before.heapUsed} -> ${heap.after.heapUsed} MiB after a forced collection, RSS ${heap.before.rss} -> ${heap.after.rss} MiB`);
        log(
          `scanner: real ${out.scan.real.recorded}/${out.scan.real.sent} recorded (unrecorded with the trickle and critical ${out.scan.unrecorded}, recorded twice ${out.scan.integrity.duplicateRecords}); ` +
            `unknown ${out.scan.unknown.answeredUnknown}/${out.scan.unknown.sent} answered unknown, the gateway dropped ${out.scan.droppedByGateway}; ` +
            `others max ${out.scan.otherTokensMs.max} ms; critical ${out.scan.criticalMs} ms; reads p95 ${out.scan.readsMs.p95} ms (${reads.length}); ` +
            `gateway RSS max ${out.gatewayRssMiB.maxMiB} MiB`,
        );
        return out;
      } finally {
        gatewayRss.stop();
        apiRss.stop();
        await load.close();
      }
    },
    { tap: RUN, gatewayProbe: MEMORY_PROBE },
  );
}

// ---------------------------------------------------------------- reads

/**
 * The hot read routes (spec §4), and some informative ones. `hot`: under the p95 budget.
 * GET /stats answers from a 5 s cache (apps/api/src/stats-cache.ts): at 250 ms most of its
 * samples are served from memory, so it is also sampled more than 5 s apart (`paceMs`), each
 * then computed, and that figure is under the budget too. The flood's reads skip that entry
 * (`flood: false`): it is the same request.
 */
const HOT_READS = [
  { name: "GET /tokens (a page of 100)", path: "/api/v1/tokens?limit=100", hot: true },
  { name: "GET /incidents (a page of 200)", path: "/api/v1/incidents", hot: true },
  { name: "GET /incident-groups", path: "/api/v1/incident-groups", hot: true },
  { name: "GET /agents?view=summary", path: "/api/v1/agents?view=summary", hot: true },
  { name: "GET /stats", path: "/api/v1/stats", hot: true },
  { name: "GET /stats (computed: 5.1 s apart)", path: "/api/v1/stats", hot: true, paceMs: 5_100, samples: [12, 3], flood: false },
  { name: "GET /coverage", path: "/api/v1/coverage", hot: true },
  { name: "GET /known-networks (sources)", path: "/api/v1/known-networks", hot: true },
  { name: "GET /suppressions (sources)", path: "/api/v1/suppressions", hot: true },
  { name: "GET /status", path: "/api/v1/status", hot: false },
  { name: "GET /tokens (legacy, unpaged)", path: "/api/v1/tokens", hot: false },
  { name: "GET /agents (full)", path: "/api/v1/agents", hot: false },
  { name: "GET /incidents?severity=high", path: "/api/v1/incidents?severity=high", hot: false },
  { name: "GET /incidents?q=… (search)", path: "/api/v1/incidents?q=nothing-matches-this", hot: false },
];
/** The reads during the flood and the scanner: the hot routes, in turn. */
const OVERLOAD_READS = HOT_READS.filter((x) => x.hot && x.flood !== false);

async function suiteReads() {
  return withStack(
    "reads",
    async (stack) => {
      await sleep(5_000);
      const samples = T(30, 6);
      // 300 a minute per address is the API's limit for a key: 4 a second stays under it.
      const pace = 250;
      const out = { samples, paceMs: pace, routes: {} };
      for (const route of HOT_READS) {
        const times = [];
        let first = null;
        let bytes = 0;
        const statuses = {};
        const routePace = route.paceMs ?? pace;
        const n = route.samples ? T(...route.samples) : samples;
        for (let i = 0; i < n; i++) {
          const started = performance.now();
          const res = await stack.call(route.path);
          statuses[res.status] = (statuses[res.status] ?? 0) + 1;
          if (res.status === 200) {
            if (first === null) first = Math.round(res.ms * 10) / 10;
            else times.push(res.ms);
            bytes = res.text.length;
          }
          const wait = routePace - (performance.now() - started);
          if (wait > 0) await sleep(wait);
        }
        out.routes[route.name] = { hot: route.hot, firstMs: first, ...summary(times), answerBytes: bytes, statuses, samples: n, paceMs: routePace };
        log(`reads: ${route.name}: first ${first} ms, p50 ${out.routes[route.name].p50} ms, p95 ${out.routes[route.name].p95} ms, ${bytes} bytes`);
      }
      // A hot route that answered anything but 200 fails the read budget (and has no p95 if it never did).
      const hot = Object.values(out.routes).filter((x) => x.hot);
      out.hotFailures = hot.reduce((n, x) => n + Object.entries(x.statuses).reduce((m, [code, k]) => m + (code === "200" ? 0 : k), 0), 0);
      out.worstHotP95Ms = hot.some((x) => x.p95 === null) ? null : Math.max(...hot.map((x) => x.p95));
      out.apiRssMiB = rssMiB(stack.apiPid);
      return out;
    },
    { gateway: false },
  );
}

// ---------------------------------------------------------------- workers

async function suiteWorkers() {
  return withStack("workers", async (stack) => {
    // The first ticks after a start run the hourly and ten-minute jobs; idle is after them.
    await sleep(15_000);
    const idleSeconds = T(60, 15);
    log(`workers: idle for ${idleSeconds} s`);
    const api = cpuMeter(stack.apiPid);
    const gw = cpuMeter(stack.gatewayPid);
    await sleep(idleSeconds * 1000);
    const out = { idle: { seconds: idleSeconds, apiCpuPercent: api.read(), gatewayCpuPercent: gw.read(), apiRssMiB: rssMiB(stack.apiPid) } };
    log(`workers: idle API ${out.idle.apiCpuPercent} % of a core, gateway ${out.idle.gatewayCpuPercent} %`);
    const pools = loadTokens(stack.runDb);
    const load = new Load({ gateway: stack.gateway, run: RUN, dbPath: stack.runDb, fromRowid: stack.maxRowid() });
    try {
      const loadSeconds = T(60, 15);
      log(`workers: 100 events/s for ${loadSeconds} s`);
      const apiLoaded = cpuMeter(stack.apiPid);
      const gwLoaded = cpuMeter(stack.gatewayPid);
      await load.atRate({ rate: 100, seconds: loadSeconds, send: mixedSender(load, pools, prng(7), "workers") });
      out.loaded = { seconds: loadSeconds, eventsPerSecond: 100, apiCpuPercent: apiLoaded.read(), gatewayCpuPercent: gwLoaded.read(), apiRssMiB: rssMiB(stack.apiPid) };
      await load.drain("workers", 30_000);
      load.assertPolling();
      out.loaded.recorded = load.tally("workers");
      log(`workers: at 100/s API ${out.loaded.apiCpuPercent} % of a core, gateway ${out.loaded.gatewayCpuPercent} %`);
    } finally {
      await load.close();
    }
    return out;
  });
}

// ---------------------------------------------------------------- growth

/** Bytes per table (indexes counted with their table) from SQLite's dbstat. */
function tableBytes(path) {
  const db = new Database(path, { readonly: true });
  try {
    const owner = new Map(db.prepare("SELECT name, tbl_name FROM sqlite_schema WHERE type IN ('table','index')").all().map((r) => [r.name, r.tbl_name]));
    const out = {};
    for (const row of db.prepare("SELECT name, sum(pgsize) AS bytes FROM dbstat GROUP BY name").all()) {
      const table = owner.get(row.name) ?? row.name;
      out[table] = (out[table] ?? 0) + row.bytes;
    }
    const pages = db.pragma("page_count", { simple: true });
    const free = db.pragma("freelist_count", { simple: true });
    const size = db.pragma("page_size", { simple: true });
    const incidents = db.prepare("SELECT count(*) AS n FROM incidents").get().n;
    return { tables: out, usedBytes: (pages - free) * size, incidents };
  } finally {
    db.close();
  }
}

async function suiteGrowth() {
  return withStack("growth", async (stack) => {
    await sleep(5_000);
    const before = tableBytes(stack.runDb);
    const n = T(20_000, 3_000);
    const rate = 250;
    const pools = loadTokens(stack.runDb);
    const load = new Load({ gateway: stack.gateway, run: RUN, dbPath: stack.runDb, fromRowid: stack.maxRowid() });
    let t;
    let integrity;
    try {
      log(`growth: ${n} events through the gateway at ${rate}/s`);
      const gatewayBefore = await freshGatewayStatus(stack);
      await load.atRate({ rate, seconds: n / rate, send: mixedSender(load, pools, prng(11), "growth", 512, 5_000) });
      await load.drain("growth", 60_000);
      load.assertPolling();
      t = load.tally("growth");
      // Every event's fate, from every answer the API gave the gateway (the tap) and the rows.
      const gatewayAfter = await freshGatewayStatus(stack);
      integrity = growthIntegrity(load, stack, t, gatewayBefore, gatewayAfter);
    } finally {
      await load.close();
    }
    // Let the worker deliver what the events raised, then read the sizes.
    await sleep(10_000);
    const after = tableBytes(stack.runDb);
    const delta = (names) => names.reduce((sum, name) => sum + ((after.tables[name] ?? 0) - (before.tables[name] ?? 0)), 0);
    const recorded = after.incidents - before.incidents;
    const kept = delta(["incidents", "incident_groups", "incident_secrets"]);
    const alertRows = delta(["alerts", "alert_deliveries"]);
    const out = {
      eventsSent: t.sent,
      integrity,
      recorded,
      byTable: Object.fromEntries(Object.keys(after.tables).map((k) => [k, (after.tables[k] ?? 0) - (before.tables[k] ?? 0)]).filter(([, v]) => v !== 0)),
      bytesPerIncidentAfterRetention: recorded > 0 ? Math.round(kept / recorded) : null,
      alertBytesPerIncidentUntilRetention: recorded > 0 ? Math.round(alertRows / recorded) : null,
      usedBytesPerIncident: recorded > 0 ? Math.round((after.usedBytes - before.usedBytes) / recorded) : null,
      estate: {
        incidents: before.incidents,
        incidentTableBytesPerIncident: Math.round(((before.tables.incidents ?? 0) + (before.tables.incident_groups ?? 0)) / before.incidents),
        usedBytes: before.usedBytes,
      },
    };
    log(`growth: ${out.bytesPerIncidentAfterRetention} bytes per incident kept, ${out.alertBytesPerIncidentUntilRetention} more in alert rows until their retention`);
    return out;
  }, { tap: RUN });
}

/**
 * What became of every event the growth suite sent (lib/api-tap.mjs
 * classify), counted by eventId as in the ingest suite. A row missing for an
 * event the API answered recorded or duplicate is a loss, and a row twice or
 * a row the API never answered for breaks the accounting: each fails the
 * suite, with the event's answers and the API's log lines around them in
 * the error. Refusals (the gateway's, the API's) are reported by reason.
 */
function growthIntegrity(load, stack, t, gatewayBefore, gatewayAfter) {
  const events = [...load.events].filter(([, e]) => e.group === "growth");
  const c = classify(events, stack.tap);
  const recordedEvents = events.map(([, e]) => e).filter((e) => e.visibleAt !== undefined);
  const distinctEventIds = new Set(recordedEvents.map((e) => e.eventId)).size;
  const integrity = {
    ...c.counts,
    refusals: c.refusals,
    accepted: t.accepted,
    shortfall: t.shortfall,
    distinctEventIds,
    duplicateRecords: t.duplicates + (recordedEvents.length - distinctEventIds),
    droppedByGateway: gatewayBefore && gatewayAfter ? gatewayAfter.dropped - gatewayBefore.dropped : null,
    unresolved: c.unresolved,
    unaccounted: unaccountedAfterDrain(c.counts, gatewayBefore && gatewayAfter ? gatewayAfter.dropped - gatewayBefore.dropped : null),
    // The client's own failures (a reset, a DNS answer that never came), each with whether the
    // gateway forwarded it anyway and what the API answered: at most 100 listed.
    notAcceptedEvents: c.notAccepted.slice(0, 100),
  };
  log(
    `growth: ${c.counts.recorded} of ${c.counts.sent} recorded; lost ${c.counts.lost}; refused ${JSON.stringify(c.refusals)}; ` +
      `unresolved ${c.counts.unresolved}; recorded twice ${integrity.duplicateRecords}; the gateway dropped ${integrity.droppedByGateway}; ` +
      `unaccounted ${integrity.unaccounted}`,
  );
  if (c.counts.lost > 0 || c.counts.rowWithoutAnswer > 0 || integrity.duplicateRecords > 0 || integrity.unaccounted > 0) {
    const apiLines = stack.readLog("api").split("\n");
    const around = (at) =>
      apiLines.filter((line) => {
        try {
          const time = JSON.parse(line).time;
          return typeof time === "number" && Math.abs(time - at) <= 2_000;
        } catch {
          return false;
        }
      });
    const lost = c.lost.map((x) => ({ ...x, apiLog: [...new Set(x.answers.flatMap((a) => around(a.at)))].slice(0, 200) }));
    const err = new Error(
      `growth: ${c.counts.lost} event(s) the API answered recorded have no row, ${c.counts.rowWithoutAnswer} row(s) with no answer, ` +
        `${integrity.duplicateRecords} recorded twice, ${integrity.unaccounted} taken by the gateway and not accounted for ` +
        `(not forwarded or unresolved, beyond its dropped count): ${JSON.stringify({ lost, unresolved: c.unresolved.slice(0, 20) }).slice(0, 4_000)}`,
    );
    err.details = { integrity: { ...integrity, lost, gatewayLog: stack.readLog("gateway").split("\n").slice(-100) } };
    throw err;
  }
  return integrity;
}

// ---------------------------------------------------------------- heartbeat

async function suiteHeartbeat() {
  return withStack(
    "heartbeat",
    async (stack) => {
      const api = await loadApi();
      // The estate's agents and sensors; each agent's key from the estate's seed (estate.mjs agentKeyFor).
      const db = new Database(stack.runDb, { readonly: true });
      const rows = db.prepare("SELECT id, agent_key_hash AS h FROM agents WHERE approval = 'approved' ORDER BY id").all();
      const sensors = db.prepare("SELECT agent_id AS a, id, kind FROM agent_sensors ORDER BY agent_id, id").all();
      db.close();
      const byHash = new Map(rows.map((x) => [x.h, x.id]));
      const keyOf = new Map();
      for (let i = 0; i < rows.length * 2 && keyOf.size < rows.length; i++) {
        const key = agentKeyFor(estate.seed, i);
        const id = byHash.get(api.hashAgentKey(key));
        if (id) keyOf.set(id, key);
      }
      const sensorsOf = new Map();
      for (const s of sensors) {
        if (!sensorsOf.has(s.a)) sensorsOf.set(s.a, []);
        sensorsOf.get(s.a).push({ id: s.id, kind: s.kind, state: "running", panics: 0 });
      }
      const agents = rows.filter((x) => keyOf.has(x.id));
      await sleep(5_000);
      const interval = 60_000;
      const windowMs = T(120_000, 60_000);
      log(`heartbeat: ${agents.length} agents every ${interval / 1000} s for ${windowMs / 1000} s`);
      const results = [];
      const cpu = cpuMeter(stack.apiPid);
      const started = performance.now();
      await Promise.all(
        agents.map(async (agent, i) => {
          // Spread over the interval; 50 agents an address, as hosts behind their own addresses.
          await sleep((i / agents.length) * interval);
          const localAddress = `127.2.${Math.floor(i / 50 / 250)}.${(Math.floor(i / 50) % 250) + 1}`;
          while (performance.now() - started < windowMs) {
            const t0 = performance.now();
            const res = await stack.call("/api/v1/agent/heartbeat", {
              method: "POST",
              headers: { authorization: `Bearer ${keyOf.get(agent.id)}` },
              localAddress,
              body: { agent_id: agent.id, version: "1.4.2", sensors: sensorsOf.get(agent.id) ?? [], decoy_have: [], host_writes: { state: "ok", entries: 3 } },
            });
            results.push({ ms: res.ms, status: res.status, bytes: res.text.length });
            const wait = interval - (performance.now() - t0);
            if (performance.now() - started + wait >= windowMs) break;
            await sleep(wait);
          }
        }),
      );
      const ok = results.filter((x) => x.status === 200);
      const out = {
        agents: agents.length,
        intervalSeconds: interval / 1000,
        windowSeconds: Math.round((performance.now() - started) / 1000),
        beats: results.length,
        statuses: countBy(results.map((x) => x.status)),
        failures: results.filter((x) => x.status !== 200).length,
        apiCpuPercent: cpu.read(),
        latencyMs: summary(ok.map((x) => x.ms)),
        answerBytes: ok.length > 0 ? Math.round(ok.reduce((n, x) => n + x.bytes, 0) / ok.length) : null,
        apiRssMiB: rssMiB(stack.apiPid),
      };
      log(`heartbeat: API ${out.apiCpuPercent} % of a core; p95 ${out.latencyMs.p95} ms; statuses ${JSON.stringify(out.statuses)}`);
      return out;
    },
    { gateway: false },
  );
}

// ---------------------------------------------------------------- run, compare, report

const RUNNERS = { ingest: suiteIngest, scanner: suiteScanner, reads: suiteReads, workers: suiteWorkers, growth: suiteGrowth, heartbeat: suiteHeartbeat };
const chosen = args.suite === "all" ? SUITES : [args.suite];
for (const suite of chosen) {
  const started = performance.now();
  try {
    results.suites[suite] = await RUNNERS[suite]();
  } catch (err) {
    // A suite that failed measured nothing: its budgets miss below.
    const message = err instanceof Error ? err.message : String(err);
    log(`${suite}: FAILED: ${message}`);
    // A suite that says why (growth's accounting) keeps its details, never its metrics.
    results.suites[suite] = { error: message, ...(err && typeof err === "object" && "details" in err ? err.details : {}) };
  }
  results.suites[suite].suiteSeconds = Math.round((performance.now() - started) / 1000);
}

// A missing measurement is a miss (lib/budgets.mjs).
const { rows, missed } = compare(budgets, results.suites, chosen);
results.budgets = rows;
console.log("\nbudget                     measured       limit      verdict");
for (const row of rows) {
  console.log(`${row.id.padEnd(26)} ${String(row.value ?? "-").padEnd(14)} ${limitText(row.limit).padEnd(10)} ${row.verdict}`);
}
const jsonPath = resolve(args.json ?? join(BENCH_DIR, "bench-results.json"));
// Infinity (an unrecorded event's latency) would serialize as null.
writeFileSync(jsonPath, `${JSON.stringify(results, (_, v) => (v === Infinity ? "Infinity" : v), 2)}\n`);
console.log(`\nresults: ${jsonPath}${QUICK ? " (--quick: not a baseline)" : ""}`);
if (missed > 0 && !args["report-only"]) {
  console.log(`${missed} budget(s) missed`);
  process.exit(1);
}
process.exit(0);
