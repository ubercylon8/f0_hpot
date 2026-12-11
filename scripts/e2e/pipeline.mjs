/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * f0_hpot e2e: the alert pipeline under outages, a crash and a burst.
 *
 * Self-contained: it starts its own API, gateway and agent from the built
 * outputs on free ports, with a temp directory for the database and for the
 * agent's HOME, kills the API mid-flight where a check needs it, and kills
 * every child and removes the temp directory on exit (also on failure and
 * on Ctrl-C). No F0_E2E_KEY and no running stack are needed.
 *
 * Network exposure: the spawned API, gateway (HTTP, DNS, SMTP) and the agent's
 * http_login sensor listen on all interfaces (0.0.0.0, or :port for the
 * sensor), on random free ports, for as long as the script runs. The script's
 * own traffic, and the webhook sinks it opens, use 127.0.0.1 / localhost
 * only. Run it on a host whose firewall you trust, or in a container.
 *
 *   pnpm build && make -C agent build && node scripts/e2e/pipeline.mjs
 *   node scripts/e2e/pipeline.mjs 2 3     # only some checks (1-5; anything else exits 2)
 *
 * Checks (spec §6 of the durable-alert-delivery design):
 *   1 console outage   2 channel outage   3 crash   4 burst   5 recovery storm
 */
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createSocket } from "node:dgram";
import { createWriteStream, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const API_JS = join(ROOT, "apps/api/dist/server.js");
const GATEWAY_JS = join(ROOT, "apps/gateway/dist/server.js");
// `make -C agent build` writes bin/f0-deception-agent; `make release` the per-platform names.
const AGENT_BIN = [
  join(ROOT, "agent/bin/f0-deception-agent"),
  join(ROOT, `agent/bin/f0-deception-agent-${process.platform}-${process.arch === "x64" ? "amd64" : process.arch}`),
].find((p) => existsSync(p));

const CHECK_NUMBERS = [1, 2, 3, 4, 5];
const selected = new Set(process.argv.slice(2).map(Number));
const unknown = process.argv.slice(2).filter((a) => !CHECK_NUMBERS.includes(Number(a)));
if (unknown.length > 0) {
  // A typo must not pass by running nothing.
  console.error(`unknown check(s): ${unknown.join(" ")}; choose from ${CHECK_NUMBERS.join(" ")}`);
  process.exit(2);
}
const wants = (n) => selected.size === 0 || selected.has(n);

for (const [what, path] of [["API", API_JS], ["gateway", GATEWAY_JS], ["agent", AGENT_BIN]]) {
  if (!path || !existsSync(path)) {
    console.error(`${what} build not found (${path ?? "agent/bin/"}): run pnpm build && make -C agent build`);
    process.exit(2);
  }
}

// ---------------------------------------------------------------- lifecycle

const TMP = mkdtempSync(join(tmpdir(), "f0-pipeline-"));
const children = new Set();
const logs = new Map();

function cleanup() {
  for (const child of children) {
    try {
      child.kill("SIGKILL");
    } catch {
      // already gone
    }
  }
  children.clear();
  rmSync(TMP, { recursive: true, force: true });
}
process.on("exit", cleanup);
process.on("SIGINT", () => process.exit(130));
process.on("SIGTERM", () => process.exit(143));
process.on("uncaughtException", (err) => {
  console.error(err);
  process.exit(1);
});

/** Starts a child whose output goes to `<TMP>/<name>.log` (appended across restarts). */
function startChild(name, cmd, args, env) {
  const path = join(TMP, `${name}.log`);
  logs.set(name, path);
  const out = createWriteStream(path, { flags: "a" });
  const child = spawn(cmd, args, { cwd: ROOT, env, stdio: ["ignore", "pipe", "pipe"] });
  child.stdout.pipe(out, { end: false });
  child.stderr.pipe(out, { end: false });
  children.add(child);
  child.on("exit", () => children.delete(child));
  return child;
}

function stopChild(child, signal = "SIGKILL") {
  return new Promise((done) => {
    if (child.exitCode !== null || child.signalCode !== null) return done();
    child.once("exit", () => done());
    child.kill(signal);
  });
}

const readLog = (name) => (logs.has(name) ? readFileSync(logs.get(name), "utf8") : "");

function freeTcpPort() {
  return new Promise((done, fail) => {
    const srv = net.createServer();
    srv.on("error", fail);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => done(port));
    });
  });
}

function freeUdpPort() {
  return new Promise((done, fail) => {
    const sock = createSocket("udp4");
    sock.on("error", fail);
    sock.bind(0, "127.0.0.1", () => {
      const { port } = sock.address();
      sock.close(() => done(port));
    });
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Polls `probe` until it returns a truthy value; throws with the last detail after `ms`. */
async function waitUntil(what, ms, probe, every = 500) {
  const deadline = Date.now() + ms;
  let last = "";
  for (;;) {
    try {
      const v = await probe();
      if (v) return v;
    } catch (err) {
      last = err instanceof Error ? err.message : String(err);
    }
    if (Date.now() > deadline) throw new Error(`${what}: not within ${ms / 1000} s${last ? ` (${last})` : ""}`);
    await sleep(every);
  }
}

// ---------------------------------------------------------------- the stack

const [API_PORT, GW_PORT, SMTP_PORT, DNS_PORT, SENSOR_PORT] = await Promise.all([
  freeTcpPort(),
  freeTcpPort(),
  freeTcpPort(),
  freeUdpPort(),
  freeTcpPort(),
]);
const API = `http://127.0.0.1:${API_PORT}`;
const ADMIN = randomBytes(24).toString("hex");
const INTERNAL = randomBytes(24).toString("hex");
const ENROLL = randomBytes(12).toString("hex");
const AGENT_HOME = join(TMP, "agent-home");
mkdirSync(AGENT_HOME);

// A clean environment: nothing from the caller's shell (F0_* or otherwise) leaks in.
const baseEnv = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: TMP, LANG: "C.UTF-8" };
const apiEnv = {
  ...baseEnv,
  F0_DB_PATH: join(TMP, "f0.db"),
  F0_API_PORT: String(API_PORT),
  F0_ADMIN_TOKEN: ADMIN,
  F0_INTERNAL_SECRET: INTERNAL,
  F0_ENROLLMENT_TOKEN: ENROLL,
  F0_TRUSTED_PROXIES: "127.0.0.1",
  // Sensor config reaches the agent on its next heartbeat.
  F0_AGENT_POLL_INTERVAL: "2",
  F0_TOKEN_DOMAINS: "localhost",
  F0_GATEWAY_ORIGIN: `http://localhost:${GW_PORT}`,
};
const gatewayEnv = {
  ...baseEnv,
  F0_API_BASE_URL: API,
  F0_INTERNAL_SECRET: INTERNAL,
  F0_TRUSTED_PROXIES: "127.0.0.1",
  F0_HTTP_PORT: String(GW_PORT),
  F0_DNS_PORT: String(DNS_PORT),
  F0_SMTP_PORT: String(SMTP_PORT),
  F0_TOKEN_DOMAINS: "localhost",
  F0_GATEWAY_ORIGIN: `http://localhost:${GW_PORT}`,
};

// lib.mjs reads its API location and key when it loads, so it is imported once they are known.
process.env.F0_E2E_API = API;
process.env.F0_E2E_KEY = ADMIN;
const { makeReporter, driveChannelToFailing } = await import("./lib.mjs");

async function api(path, { method = "GET", body } = {}) {
  const res = await fetch(`${API}${path}`, {
    method,
    headers: {
      ...(body === undefined ? {} : { "content-type": "application/json" }),
      authorization: `Bearer ${ADMIN}`,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${text.slice(0, 200)}`);
  return text ? JSON.parse(text) : null;
}

let apiProc = null;

/** Starts the API on the stack's database and waits until it answers. */
async function startApi() {
  apiProc = startChild("api", process.execPath, [API_JS], apiEnv);
  await waitUntil("API up", 20_000, () => api("/api/v1/status"), 200);
}

async function killApi() {
  if (apiProc) await stopChild(apiProc, "SIGKILL");
  apiProc = null;
}

const gwAgent = new http.Agent({ keepAlive: true, maxSockets: 16 });

/** One request to the gateway's HTTP catch-all; resolves to the status code. */
function gwHit(path, headers = {}) {
  return new Promise((done, fail) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port: GW_PORT,
        path,
        agent: gwAgent,
        headers: { host: "localhost", ...headers },
      },
      (res) => {
        res.resume();
        res.on("end", () => done(res.statusCode));
      },
    );
    req.setTimeout(10_000, () => req.destroy(new Error(`gateway ${path}: timeout`)));
    req.on("error", fail);
    req.end();
  });
}

/** Runs `fn(0…count-1)` with at most `width` in flight. */
async function inParallel(width, count, fn) {
  let next = 0;
  await Promise.all(
    Array.from({ length: width }, async () => {
      while (next < count) await fn(next++);
    }),
  );
}

/**
 * A webhook receiver. `mode` is "answer" (200 and record the payload) or
 * "hold" (record the request, never answer). `close()` frees the port and
 * drops open connections; `open()` listens again on the same port.
 */
function makeSink() {
  const sink = { port: 0, mode: "answer", received: [], held: [], server: null, sockets: new Set() };
  sink.open = () =>
    new Promise((done, fail) => {
      const srv = http.createServer((req, res) => {
        let body = "";
        req.setEncoding("utf8");
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          let payload = null;
          try {
            payload = JSON.parse(body);
          } catch {
            payload = { unparsed: body };
          }
          if (sink.mode === "hold") {
            sink.held.push(payload);
            return;
          }
          sink.received.push(payload);
          res.writeHead(200, { "content-type": "application/json" });
          res.end("{}");
        });
      });
      srv.on("connection", (s) => {
        sink.sockets.add(s);
        s.on("close", () => sink.sockets.delete(s));
      });
      srv.on("error", fail);
      srv.listen(sink.port, "127.0.0.1", () => {
        sink.port = srv.address().port;
        sink.server = srv;
        done();
      });
    });
  sink.close = () =>
    new Promise((done) => {
      const srv = sink.server;
      sink.server = null;
      if (!srv) return done();
      for (const s of sink.sockets) s.destroy();
      srv.close(() => done());
    });
  return sink;
}

const webBug = (memo) => api("/api/v1/tokens", { method: "POST", body: { type: "web_bug", memo } });
const webhook = (label, sink) =>
  api("/api/v1/alert-channels", {
    method: "POST",
    body: { kind: "webhook", label, config: { url: `http://127.0.0.1:${sink.port}/hook` } },
  });
const channel = async (id) => (await api("/api/v1/alert-channels")).find((c) => c.id === id);
const deliveries = (channelId) => api(`/api/v1/alert-channels/${channelId}/deliveries?limit=200`);
const incidentsOf = (tokenId) => api(`/api/v1/incidents?token_id=${tokenId}&limit=500`);
const hitCount = async (tokenId) => (await api(`/api/v1/tokens/${tokenId}`)).hitCount;

/** Each check removes what it made, so a later digest cannot reach a later check's channels. */
async function removeAll({ tokens = [], channels = [] }) {
  for (const id of channels) await api(`/api/v1/alert-channels/${id}`, { method: "DELETE" }).catch(() => {});
  for (const id of tokens) await api(`/api/v1/tokens/${id}?hard=true`, { method: "DELETE" }).catch(() => {});
}

function assert(cond, message) {
  if (!cond) throw new Error(message);
}

/** The tag of each check-1 incident: the sensor's username or the web bug's user agent. */
const tagOf = (inc) => inc.event?.detail?.username ?? inc.event?.http?.userAgent;

// ---------------------------------------------------------------- checks

/**
 * 1. Console outage: the agent spools, the gateway queues, nothing is lost or
 * doubled, and each incident is dated when it happened, not when it arrived.
 */
async function consoleOutage() {
  const sensorToken = (await api("/api/v1/tokens")).find((t) => t.type === "honeypot");
  assert(sensorToken, "no honeypot token for the http_login sensor");
  const bug = await webBug("pipeline: console outage");
  const sentAt = new Map();

  await killApi();
  for (let i = 0; i < 50; i++) {
    const tag = `user${i}`;
    sentAt.set(tag, Date.now());
    // The honeypot answers 503 by design; only the attempt matters.
    const res = await fetch(`http://127.0.0.1:${SENSOR_PORT}/login`, {
      method: "POST",
      body: new URLSearchParams({ username: tag, password: "hunter2" }),
    });
    await res.arrayBuffer();
  }
  for (let i = 0; i < 50; i++) {
    const tag = `e2e-${i}`;
    sentAt.set(tag, Date.now());
    await gwHit(`/${bug.id}/pixel.gif`, { "user-agent": tag });
  }
  // Let both senders' backoff grow before the console comes back.
  await sleep(10_000);
  const restartedAt = Date.now();
  await startApi();

  const read = async () => [...(await incidentsOf(sensorToken.id)), ...(await incidentsOf(bug.id))];
  await waitUntil("100 incidents after restart", 60_000 - (Date.now() - restartedAt), async () => {
    const n = (await read()).length;
    if (n < 100) throw new Error(`${n}/100 incidents`);
    return true;
  });
  const reachedAfter = (Date.now() - restartedAt) / 1000;
  // A late duplicate would arrive after the last original: look once more.
  await sleep(3_000);
  const all = await read();
  assert(all.length === 100, `expected exactly 100 incidents, got ${all.length}`);
  const seen = new Map();
  let worst = 0;
  for (const inc of all) {
    const tag = tagOf(inc);
    assert(sentAt.has(tag), `incident ${inc.id} has an unknown tag ${tag}`);
    assert(!seen.has(tag), `tag ${tag} recorded twice`);
    seen.set(tag, inc);
    const drift = Math.abs(Date.parse(inc.seenAt) - sentAt.get(tag));
    worst = Math.max(worst, drift);
    assert(drift <= 2_000, `${tag}: seenAt ${inc.seenAt} is ${drift} ms from its send time`);
    assert(
      inc.receivedAt && Date.parse(inc.receivedAt) > Date.parse(inc.seenAt),
      `${tag}: receivedAt ${inc.receivedAt} is not after seenAt ${inc.seenAt}`,
    );
    assert(Date.parse(inc.receivedAt) >= restartedAt, `${tag}: received before the API restarted`);
  }
  assert(seen.size === 100, `${seen.size} distinct tags`);
  await removeAll({ tokens: [bug.id, sensorToken.id] });
  return `100 incidents ${reachedAfter.toFixed(1)} s after restart, none doubled; seenAt within ${worst} ms of send`;
}

/** 2. Channel outage: A is marked failing (not disabled), B is told, and both learn of the recovery. */
async function channelOutage() {
  const sinkA = makeSink();
  const sinkB = makeSink();
  await sinkA.open();
  await sinkB.open();
  const a = await webhook("pipeline A", sinkA);
  const b = await webhook("pipeline B", sinkB);
  const bug = await webBug("pipeline: channel outage");
  try {
    await sinkA.close();
    await gwHit(`/${bug.id}/pixel.gif`, { "user-agent": "channel-outage" });
    const inc = await waitUntil("incident recorded", 15_000, async () => (await incidentsOf(bug.id))[0]);

    await driveChannelToFailing(a.id);
    const failingA = await channel(a.id);
    assert(failingA.enabled === true, "channel A was disabled");
    const toldB = await waitUntil("B told channel_failing", 15_000, () =>
      sinkB.received.find((p) => p.system?.code === "channel_failing" && p.system.subject === a.id),
    );
    assert(toldB.kind === "system", `channel_failing arrived as kind ${toldB.kind}`);

    await sinkA.open();
    for (const d of (await deliveries(a.id)).filter((r) => r.status === "pending")) {
      await api(`/api/v1/alert-deliveries/${d.id}/retry`, { method: "POST" });
    }
    await waitUntil("A receives the incident", 15_000, () =>
      sinkA.received.find((p) => p.kind === "incident" && p.incidentId === inc.id),
    );
    await waitUntil("B told channel_recovered", 15_000, () =>
      sinkB.received.find((p) => p.system?.code === "channel_recovered" && p.system.subject === a.id),
    );
    const after = await channel(a.id);
    assert(after.enabled && after.health.state === "healthy", `A after recovery: ${JSON.stringify(after.health)}`);
    return "A failing and still enabled; B got channel_failing, then A got the incident and B channel_recovered";
  } finally {
    await sinkA.close();
    await sinkB.close();
    await removeAll({ tokens: [bug.id], channels: [a.id, b.id] });
  }
}

/** 3. Crash: the API dies while a delivery is in flight; the restarted API sends it. */
async function crash() {
  const sink = makeSink();
  sink.mode = "hold";
  await sink.open();
  const ch = await webhook("pipeline crash", sink);
  const bug = await webBug("pipeline: crash");
  try {
    await gwHit(`/${bug.id}/pixel.gif`, { "user-agent": "crash" });
    const held = await waitUntil("sink holds the send", 15_000, () => sink.held[0], 100);
    const inFlight = (await deliveries(ch.id)).find((d) => d.alertId === held.alertId);
    assert(inFlight?.status === "sending", `delivery is ${inFlight?.status}, not sending`);
    await killApi();

    sink.mode = "answer";
    await startApi();
    const got = await waitUntil("sink receives the alert after restart", 30_000, () =>
      sink.received.find((p) => p.alertId === held.alertId),
    );
    assert(got.kind === "incident" && got.incidentId === held.incidentId, "a different alert arrived");
    const row = await waitUntil("delivery sent", 10_000, async () =>
      (await deliveries(ch.id)).find((d) => d.alertId === held.alertId && d.status === "sent"),
    );
    return `killed while sending; after restart the sink got alert ${held.alertId} (attempts ${row.attempts})`;
  } finally {
    await sink.close();
    await removeAll({ tokens: [bug.id], channels: [ch.id] });
  }
}

/**
 * 4. Burst: 1 000 gateway events in under a minute are all recorded, none
 * refused with 429. They are spread evenly over 20 s (50/s, three times the
 * spec's 1 000 a minute). Fired all at once, one token's events outrun the
 * API's ingest and the gateway queue's 200-per-token bound drops the excess,
 * by design.
 */
async function burst() {
  const bug = await webBug("pipeline: burst");
  const logBefore = readLog("gateway").length;
  const started = Date.now();
  const spacingMs = 20;
  await inParallel(8, 1000, async (i) => {
    const wait = started + i * spacingMs - Date.now();
    if (wait > 0) await sleep(wait);
    await gwHit(`/${bug.id}/pixel.gif`, { "user-agent": `burst-${i}` });
  });
  const sendSec = (Date.now() - started) / 1000;
  assert(sendSec < 60, `sending took ${sendSec} s`);
  await waitUntil("1000 incidents", 60_000, async () => {
    const n = await hitCount(bug.id);
    if (n < 1000) throw new Error(`${n}/1000`);
    return true;
  });
  await sleep(2_000);
  const n = await hitCount(bug.id);
  assert(n === 1000, `expected 1000 incidents, got ${n}`);
  const gatewayLog = readLog("gateway").slice(logBefore);
  assert(!/\b429\b/.test(gatewayLog), `gateway log shows a 429:\n${gatewayLog}`);
  await removeAll({ tokens: [bug.id] });
  return `1000 sent in ${sendSec.toFixed(1)} s, 1000 incidents, no 429 in the gateway log`;
}

/**
 * 5. Recovery storm: a throttled channel that comes back with 50 queued
 * alerts receives one backlog_summary, not 50 incidents. The ceiling is ten
 * immediate alerts per token a minute, so the 50 sources are spread over
 * five tokens. A probe incident queued first makes the channel fail; it is
 * the delivery that shows the channel is back.
 */
async function recoveryStorm() {
  const sink = makeSink();
  await sink.open();
  const ch = await webhook("pipeline storm", sink);
  const probe = await webBug("pipeline: storm probe");
  const tokens = [];
  for (let t = 0; t < 5; t++) tokens.push((await webBug(`pipeline: storm ${t}`)).id);
  try {
    await sink.close();
    await gwHit(`/${probe.id}/pixel.gif`, { "user-agent": "storm-probe" });
    await waitUntil("probe queued", 15_000, async () => (await deliveries(ch.id)).length === 1);
    await driveChannelToFailing(ch.id);

    for (let i = 0; i < 50; i++) {
      await gwHit(`/${tokens[i % 5]}/pixel.gif`, {
        "user-agent": `storm-${i}`,
        "x-forwarded-for": `198.51.100.${i + 1}`,
      });
    }
    const queued = await waitUntil("50 alerts queued behind the probe", 30_000, async () => {
      const rows = (await deliveries(ch.id)).filter((d) => d.kind === "incident" && d.status === "pending");
      if (rows.length < 51) throw new Error(`${rows.length - 1}/50 queued`);
      return rows;
    });
    const probeDelivery = queued.find((d) => d.attempts > 0);
    assert(probeDelivery, "no failed probe delivery at the head");

    await sink.open();
    await api(`/api/v1/alert-deliveries/${probeDelivery.id}/retry`, { method: "POST" });
    const summary = await waitUntil("backlog_summary", 20_000, () =>
      sink.received.find((p) => p.system?.code === "backlog_summary"),
    );
    // A drain at 5/s would have sent most of the backlog by now.
    await sleep(5_000);
    const incidents = sink.received.filter((p) => p.kind === "incident");
    const summaries = sink.received.filter((p) => p.system?.code === "backlog_summary");
    assert(summaries.length === 1, `${summaries.length} backlog summaries`);
    assert(
      incidents.length === 1 && incidents[0].alertId === probeDelivery.alertId,
      `${incidents.length} incident payloads arrived (only the probe should)`,
    );
    assert(/^50 alert\(s\) /.test(summary.system.message), `summary: ${summary.system.message}`);
    const rows = (await deliveries(ch.id)).filter((d) => d.kind === "incident" && d.alertId !== probeDelivery.alertId);
    const summarized = rows.filter((d) => d.status === "summarized").length;
    assert(summarized === 50, `${summarized}/50 queued deliveries summarized`);
    return "probe delivered, then one backlog_summary for 50 queued alerts and no incident payloads";
  } finally {
    await sink.close();
    await removeAll({ tokens: [probe.id, ...tokens], channels: [ch.id] });
  }
}

// ---------------------------------------------------------------- run

const { report, summarize } = makeReporter();
const checks = [
  [1, "console outage", consoleOutage],
  [2, "channel outage", channelOutage],
  [3, "crash", crash],
  [4, "burst", burst],
  [5, "recovery storm", recoveryStorm],
];

let setupError = null;
try {
  await startApi();
  startChild("gateway", process.execPath, [GATEWAY_JS], gatewayEnv);
  await waitUntil("gateway up", 15_000, async () => (await gwHit("/")) === 404, 200);
  startChild("agent", AGENT_BIN, ["--server", API, "--enroll", ENROLL], { ...baseEnv, HOME: AGENT_HOME });
  const agent = await waitUntil("agent enrolled", 20_000, async () => (await api("/api/v1/agents"))[0]);
  await api(`/api/v1/agents/${agent.id}/sensors`, {
    method: "PUT",
    body: { sensors: [{ kind: "http_login", enabled: true, config: { port: SENSOR_PORT } }] },
  });
  await waitUntil("http_login sensor listening", 20_000, () =>
    new Promise((done) => {
      const s = net.connect(SENSOR_PORT, "127.0.0.1", () => {
        s.destroy();
        done(true);
      });
      s.on("error", () => done(false));
    }),
  );
  console.log(`stack up: API :${API_PORT}, gateway :${GW_PORT}, agent ${agent.id} (http_login :${SENSOR_PORT})`);
} catch (err) {
  setupError = err instanceof Error ? err.message : String(err);
}

for (const [n, name, fn] of checks) {
  if (!wants(n)) continue;
  const label = `${n} ${name}`;
  if (setupError) {
    report(label, false, `setup failed: ${setupError}`);
    continue;
  }
  try {
    report(label, true, await fn());
  } catch (err) {
    report(label, false, err instanceof Error ? err.message : String(err));
    // A check that left the API down would fail every later one for that reason alone.
    if (!apiProc) await startApi().catch(() => {});
  }
}

const failed = summarize("pipeline checks");
if (failed > 0) {
  for (const name of logs.keys()) {
    const tail = readLog(name).trimEnd().split("\n").slice(-15).join("\n");
    console.error(`\n--- last lines of ${name} log ---\n${tail}`);
  }
}
process.exit(failed > 0 ? 1 : 0);
