/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * f0_hpot e2e: the release's security claims, proved against a running stack.
 *
 * Self-contained, like pipeline.mjs: it starts its own API (with a run-time
 * F0_MASTER_KEY), an MCP server over HTTP, a real agent built from agent/
 * with ssh and rdp sensors, and a local HTTP receiver that a webhook channel
 * (HMAC) and an Elasticsearch channel send to. No gateway: no check needs one
 * (check 15 posts a batch with the gateway's key, as the gateway would).
 * The database, the agent's HOME (its key, spool and sensor keys) and every log live in
 * one temp directory. However it ends (success, failure, an uncaught error,
 * SIGINT, SIGTERM, SIGHUP, or SIGKILL of the script) every child it started
 * is killed, by PID or process group, and that directory removed: see
 * stack.mjs for how, and what is not covered. It never prints a secret it
 * generated; where a diagnostic needs one it prints its length.
 *
 * Network exposure while it runs, all on random free ports:
 *   - the API listens on all interfaces (0.0.0.0; the API has no bind setting);
 *   - the agent's ssh and rdp sensors listen on all interfaces (:port);
 *   - the MCP server, the receiver and check 12's console preview listen on
 *     127.0.0.1 only;
 *   - the script's own traffic, the ssh client's and the browser's go to
 *     127.0.0.1 only.
 * Run it on a host whose firewall you trust, or in a container.
 * Local exposure: the agent takes its enrollment token only on its command
 * line (`--enroll <token>`), so local users who can list processes can read
 * this run's token while the agent runs; it is random, made for this run and
 * dies with the stack's temp database.
 *
 *   pnpm build && make -C agent build && node scripts/e2e/security.mjs
 *   node scripts/e2e/security.mjs 3 9     # only some checks (1-15; anything else exits 2)
 *
 * Checks 1 and 13 need the system ssh client (OpenSSH 8.4 or later, for
 * SSH_ASKPASS_REQUIRE); checks 12 and 13 need Chromium (lib.mjs launchBrowser)
 * and a current build of the console (apps/web/dist).
 *
 * Checks (spec §6 of the security-review-readiness design; the number in
 * brackets is the spec section each proves):
 *   1 ssh password captured, not stored [6]   2 alert bodies and signature [6]
 *   3 MCP [6]   4 reveal and its audit [6]   5 agent token binding [7]
 *   6 enrollment takeover [8]   7 attacker bytes vs the agent [9]
 *   8 cross-site write [4]   9 secrets at rest [5]   10 no start without the key [5]
 *   11 SIGTERM [14]   12 the built console under its CSP [4.9]
 *   13 a captured password never written to the agent's disk (fleet policy)
 *   14 the OpenAPI document needs a key (GET /api/v1/openapi.json)
 *   15 the batch ingest route takes the gateway's key alone (performance design)
 * Each prints `PASS n …`, `FAIL n …` or `SKIP n … (depends on m)`; the exit
 * code is 1 unless every check run passed.
 */
import { spawn } from "node:child_process";
import { createHmac, createPublicKey, generateKeyPairSync, randomBytes, timingSafeEqual, verify } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { join } from "node:path";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import {
  ROOT,
  configure,
  createStack,
  exited,
  freeTcpPort,
  guard,
  sleep,
  stopChild,
  waitExit,
  waitUntil,
} from "./stack.mjs";

const STARTED = Date.now();
const API_JS = join(ROOT, "apps/api/dist/server.js");
const MCP_JS = join(ROOT, "apps/mcp/dist/server.js");
// `make -C agent build` writes bin/f0-deception-agent; `make release` the per-platform names.
const AGENT_BIN = [
  join(ROOT, "agent/bin/f0-deception-agent"),
  join(ROOT, `agent/bin/f0-deception-agent-${process.platform}-${process.arch === "x64" ? "amd64" : process.arch}`),
].find((p) => existsSync(p));

const CHECKS = [
  [1, "ssh password captured, not stored", sshPasswordCaptured],
  [2, "alert bodies hold no password; webhook signature verifies", alertBodies],
  [3, "MCP incident list holds no password; no bearer is 401", mcpListing],
  [4, "reveal: analyst gets it, operator 403, both audited", revealGated],
  [5, "an agent cannot report another agent's token", reportRefused],
  [6, "enrollment cannot take over a host", enrollmentTakeover],
  [7, "attacker bytes do not stop the agent", attackerBytes],
  [8, "cross-site write with the session cookie is refused", crossSiteWrite],
  [9, "no secret readable in the database files", secretsAtRest],
  [10, "no start without F0_MASTER_KEY", noStartWithoutKey],
  [11, "SIGTERM: exit 0 within 10 s, starts again", sigterm],
  [12, "built console under its CSP: no violation", consoleUnderCsp],
  [13, "captured password never written to the agent's disk", capturedOffDisk],
  [14, "OpenAPI document: no key or a wrong key 401, a viewer reads it", openApiDocument],
  [15, "batch ingest: the gateway's key alone", batchGatewayOnly],
];
/** A check is skipped when one it builds on ran in this run and did not pass. */
const DEPENDS = { 2: [1], 3: [1], 4: [1], 7: [6], 9: [1] };

const CHECK_NUMBERS = CHECKS.map(([n]) => n);
const args = process.argv.slice(2);
const unknown = args.filter((a) => !CHECK_NUMBERS.includes(Number(a)));
if (unknown.length > 0) {
  // A typo must not pass by running nothing.
  console.error(`unknown check(s): ${unknown.join(" ")}; choose from ${CHECK_NUMBERS.join(" ")}`);
  process.exit(2);
}
const selected = new Set(args.map(Number));
const wants = (n) => selected.size === 0 || selected.has(n);

for (const [what, path] of [["API", API_JS], ["MCP", MCP_JS], ["agent", AGENT_BIN]]) {
  if (!path || !existsSync(path)) {
    console.error(`${what} build not found (${path ?? "agent/bin/"}): run pnpm build && make -C agent build`);
    process.exit(2);
  }
}

// Both after the build check, so a missing build gets its instruction, not a module error.
// What the API writes in front of a sealed value, from its own build (check 9).
const { SEALED_PREFIX } = await import(pathToFileURL(join(ROOT, "apps/api/dist/sealing.js")).href);
// The SQLite module the API itself runs on (check 9 reads the stopped database with it): no
// dependency of its own, and it loads on every Node the API supports.
const Database = createRequire(join(ROOT, "apps/api/package.json"))("better-sqlite3");

// ---------------------------------------------------------------- secrets and output

/** Letters and digits only: nothing a shell or a URL would treat specially. */
function alnum(length) {
  let out = "";
  while (out.length < length) out += randomBytes(length).toString("base64").replace(/[^A-Za-z0-9]/g, "");
  return out.slice(0, length);
}

const ADMIN = randomBytes(24).toString("hex");
const ENROLL = randomBytes(12).toString("hex");
// The gateway's key (F0_INTERNAL_SECRET): check 15 posts a batch with it, as the gateway does.
const INTERNAL = randomBytes(24).toString("hex");
const MASTER_KEY = randomBytes(32).toString("base64");
const PASSWORD = alnum(24);
const WEBHOOK_SECRET = alnum(32);
const ES_PASSWORD = alnum(24);
const CODESIGN_PASSPHRASE = alnum(24);
const RUN = randomBytes(4).toString("hex");
const SSH_USER = `sec${RUN}`;
const MARKER = `security-marker-${RUN}`;

/**
 * Every value this run generated or was handed that must not appear in its
 * output. Access keys and agent keys join as they are created. Each is
 * replaced by `<redacted, n chars>` in every line printed.
 */
const SECRETS = new Set([ADMIN, ENROLL, INTERNAL, MASTER_KEY, PASSWORD, WEBHOOK_SECRET, ES_PASSWORD, CODESIGN_PASSPHRASE]);
/**
 * `s` as text, as hex, and as base64 at each of the three byte alignments it
 * can have inside a longer base64 text: for an offset of k bytes, the
 * characters that encode bits of `s` alone (a value base64-encoded with
 * other bytes before it appears only so).
 */
function base64Forms(s) {
  const bytes = Buffer.from(s);
  return [0, 1, 2].map((k) => {
    const encoded = Buffer.concat([Buffer.alloc(k), bytes]).toString("base64");
    return encoded.slice(Math.ceil((8 * k) / 6), Math.floor((8 * (k + bytes.length)) / 6));
  });
}
const forms = (s) => [s, ...base64Forms(s), Buffer.from(s).toString("hex")];

function redact(text) {
  let out = String(text);
  for (const secret of SECRETS) {
    for (const form of forms(secret)) out = out.split(form).join(`<redacted, ${secret.length} chars>`);
  }
  return out;
}
/** At most `n` characters of `text` for a message, redacted before it is cut (a cut secret would escape redact). */
const clip = (text, n = 200) => redact(text).slice(0, n);
const say = (line) => console.log(redact(line));
const sayErr = (line) => console.error(redact(line));

// ---------------------------------------------------------------- lifecycle

configure({ printError: (err) => sayErr(err instanceof Error ? (err.stack ?? err.message) : String(err)) });
const { dir: TMP, logs, startChild, readLog } = createStack("f0-security-");
const DB_PATH = join(TMP, "f0.db");
const AGENT_HOME = join(TMP, "agent-home");
mkdirSync(AGENT_HOME);
const RELEASE_DIR = join(TMP, "release");
mkdirSync(RELEASE_DIR);
// A stand-in binary: enough for the API to sign a manifest over it (check 9).
writeFileSync(join(RELEASE_DIR, "f0-deception-agent-linux-amd64"), randomBytes(4096));

function assert(cond, message) {
  if (!cond) throw new Error(message);
}

// ---------------------------------------------------------------- the stack

const [API_PORT, MCP_PORT, SSH_PORT, RDP_PORT] = await Promise.all([
  freeTcpPort(),
  freeTcpPort(),
  freeTcpPort(),
  freeTcpPort(),
]);
const API = `http://127.0.0.1:${API_PORT}`;
const MCP_URL = `http://127.0.0.1:${MCP_PORT}/`;

// A clean environment: nothing from the caller's shell (F0_* or otherwise) leaks in.
const baseEnv = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: TMP, LANG: "C.UTF-8" };
const apiEnv = {
  ...baseEnv,
  F0_DB_PATH: DB_PATH,
  F0_API_PORT: String(API_PORT),
  F0_ADMIN_TOKEN: ADMIN,
  F0_INTERNAL_SECRET: INTERNAL,
  F0_ENROLLMENT_TOKEN: ENROLL,
  F0_MASTER_KEY: MASTER_KEY,
  F0_AGENT_RELEASE_DIR: RELEASE_DIR,
  // Sensor config reaches the agent on its next heartbeat.
  F0_AGENT_POLL_INTERVAL: "2",
};

// lib.mjs reads its locations when it loads. The console's sign-in cookie
// is per host, not per port, so the API's own origin serves as CONSOLE.
process.env.F0_E2E_API = API;
process.env.F0_E2E_CONSOLE = API;
const lib = await import("./lib.mjs");

/**
 * One API request. `key` is the bearer (the admin token by default; null
 * for none). Answers `{ status, body, text, headers }`; `body` is the parsed
 * JSON or null. Never throws on a status: callers assert what they expect.
 */
async function call(path, { method = "GET", body, key = ADMIN, headers = {} } = {}) {
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(`${API}${path}`, {
      method,
      headers: {
        ...(body === undefined ? {} : { "content-type": "application/json" }),
        ...(key ? { authorization: `Bearer ${key}` } : {}),
        ...headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    if (res.status === 429 && attempt < 3) {
      await sleep((Number(res.headers.get("retry-after")) || 5) * 1000 + 250);
      continue;
    }
    let parsed = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      // not JSON
    }
    return { status: res.status, body: parsed, text, headers: res.headers };
  }
}

/** `call`, and the parsed body, or throws naming the status (bodies are redacted when printed). */
async function api(path, init = {}) {
  const res = await call(path, init);
  if (res.status < 200 || res.status >= 300) {
    throw new Error(`${init.method ?? "GET"} ${path}: ${res.status} ${clip(res.text)}`);
  }
  return res.body;
}

let apiProc = null;

async function startApi() {
  apiProc = startChild("api", process.execPath, [API_JS], apiEnv);
  const proc = apiProc;
  await waitUntil("API up", 30_000, async () => {
    if (exited(proc)) throw new Error(`the API exited (${proc.exitCode ?? proc.signalCode})`);
    return (await call("/api/v1/status")).status === 200;
  }, 200);
}

async function ensureApiRunning() {
  if (!apiProc || exited(apiProc)) await startApi();
}

async function ensureApiStopped() {
  if (apiProc) await stopChild(apiProc, "SIGTERM");
  apiProc = null;
}

/**
 * The receiver: records every request (path, headers, the raw body bytes)
 * and answers 200, or 201 to an Elasticsearch `_doc` write.
 */
const received = [];
const receiver = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const raw = Buffer.concat(chunks);
    let json = null;
    try {
      json = JSON.parse(raw.toString("utf8"));
    } catch {
      // kept raw
    }
    received.push({ path: req.url ?? "", headers: req.headers, raw, json, at: Date.now() });
    const es = (req.url ?? "").endsWith("/_doc");
    res.writeHead(es ? 201 : 200, { "content-type": "application/json" });
    res.end(es ? '{"result":"created"}' : "{}");
  });
});
await new Promise((done, fail) => {
  receiver.once("error", fail);
  receiver.listen(0, "127.0.0.1", done);
});
const RECEIVER = `http://127.0.0.1:${receiver.address().port}`;
const webhookRequests = () => received.filter((r) => r.path === "/hook");
const esRequests = () => received.filter((r) => r.path.startsWith("/es/"));

/** True once something accepts a TCP connection on `port` (127.0.0.1). */
function tcpOpen(port) {
  return new Promise((done) => {
    const s = net.connect(port, "127.0.0.1", () => {
      s.destroy();
      done(true);
    });
    s.on("error", () => done(false));
  });
}

/** The first line the server at `port` sends (an SSH banner), or throws. */
function bannerOf(port, ms = 5_000) {
  return new Promise((done, fail) => {
    const s = net.connect(port, "127.0.0.1");
    let got = "";
    const timer = setTimeout(() => {
      s.destroy();
      fail(new Error(`no banner from :${port} within ${ms / 1000} s`));
    }, ms);
    s.on("data", (d) => {
      got += d.toString("latin1");
      if (got.includes("\n")) {
        clearTimeout(timer);
        s.destroy();
        done(got.split(/\r?\n/)[0]);
      }
    });
    s.on("error", (err) => {
      clearTimeout(timer);
      fail(err);
    });
  });
}

const state = {
  keys: {}, // role -> { id, key }
  agent: null, // { id, hostname, sshToken, rdpToken }
  agentProc: null,
  markerToken: null,
  codesignError: null,
  releaseKey: null, // { id, publicKey } (raw Ed25519, base64)
  codesignId: null,
  webhookChannel: null,
  esChannel: null,
};

function startAgent(withEnroll) {
  const argv = withEnroll ? ["--server", API, "--enroll", ENROLL] : [];
  state.agentProc = startChild("agent", AGENT_BIN, argv, { ...baseEnv, HOME: AGENT_HOME });
  return state.agentProc;
}

const agentRow = async () => (await api("/api/v1/agents")).find((a) => a.id === state.agent.id);

/** Waits until the agent's lastSeenAt is later than `after` (ms). */
async function heartbeatAfter(after, ms = 20_000) {
  return waitUntil("a heartbeat", ms, async () => {
    const row = await agentRow();
    return row && Date.parse(row.lastSeenAt) > after ? row : null;
  });
}

async function setUp() {
  await startApi();
  for (const role of ["viewer", "analyst", "operator", "admin"]) {
    const k = await api("/api/v1/auth/keys", { method: "POST", body: { label: `security ${role} ${RUN}`, role } });
    SECRETS.add(k.key);
    state.keys[role] = { id: k.id, key: k.key };
  }
  // Throttling off: every incident is sent at once, not folded into a digest.
  state.webhookChannel = await api("/api/v1/alert-channels", {
    method: "POST",
    body: {
      kind: "webhook",
      label: "security webhook",
      throttle: false,
      config: { url: `${RECEIVER}/hook`, secret: WEBHOOK_SECRET, signing: "hmac" },
    },
  });
  state.esChannel = await api("/api/v1/alert-channels", {
    method: "POST",
    body: {
      kind: "elasticsearch",
      label: "security elasticsearch",
      throttle: false,
      config: { url: `${RECEIVER}/es`, index: "f0-security", username: "elastic", password: ES_PASSWORD },
    },
  });
  // A release signing key and a code-signing certificate, so their secrets are in the database.
  state.releaseKey = await api("/api/v1/release-keys", { method: "POST", body: { label: `security ${RUN}` } });
  const cert = await call("/api/v1/codesign-certs", {
    method: "POST",
    body: { label: `security ${RUN}`, generate: true, commonName: "f0 security check", passphrase: CODESIGN_PASSPHRASE },
  });
  if (cert.status !== 201) state.codesignError = `${cert.status} ${clip(cert.text)}`;
  else state.codesignId = cert.body.id;
  state.markerToken = (await api("/api/v1/tokens", { method: "POST", body: { type: "web_bug", memo: MARKER } })).id;

  const mcp = startChild("mcp", process.execPath, [MCP_JS], {
    ...baseEnv,
    F0_MCP_HTTP: "1",
    F0_MCP_HOST: "127.0.0.1",
    F0_MCP_PORT: String(MCP_PORT),
    F0_API_BASE_URL: API,
  });
  await waitUntil("MCP up", 15_000, async () => {
    if (exited(mcp)) throw new Error("the MCP server exited");
    return tcpOpen(MCP_PORT);
  }, 200);

  const agentProc = startAgent(true);
  const listed = await waitUntil("agent enrolled", 20_000, async () => {
    if (exited(agentProc)) throw new Error("the agent exited");
    return (await api("/api/v1/agents"))[0];
  });
  // A save names the version it was made from (the fleet summary has it).
  const { sensorsVersion } = (await api("/api/v1/agents?view=summary")).find((a) => a.id === listed.id);
  await api(`/api/v1/agents/${listed.id}/sensors`, {
    method: "PUT",
    body: {
      sensors: [
        { kind: "ssh", enabled: true, config: { port: SSH_PORT } },
        { kind: "rdp", enabled: true, config: { port: RDP_PORT } },
      ],
      sensorsVersion,
    },
  });
  const row = (await api("/api/v1/agents")).find((a) => a.id === listed.id);
  const tokenOf = (kind) => row.sensors.find((s) => s.kind === kind)?.config.token_id;
  state.agent = { id: listed.id, hostname: listed.hostname, sshToken: tokenOf("ssh"), rdpToken: tokenOf("rdp") };
  assert(state.agent.sshToken && state.agent.rdpToken, "the sensors were saved without tokens");
  await waitUntil("ssh sensor answering", 30_000, async () => (await bannerOf(SSH_PORT, 2_000)).startsWith("SSH-"));
  await waitUntil("rdp sensor listening", 30_000, () => tcpOpen(RDP_PORT));
}

// ---------------------------------------------------------------- the ssh login (checks 1-4, 9)

/**
 * Runs the system ssh client once against the sensor as `user`, typing
 * `password` (from SSH_ASKPASS); by default the run's user and password.
 */
function sshLogin({ user = SSH_USER, password = PASSWORD } = {}) {
  const askpass = join(TMP, "askpass.sh");
  const used = join(TMP, "askpass.used");
  // The script hands the password to ssh through the environment, never a
  // file (the agent's spool, inside the temp directory, holds it until sent).
  writeFileSync(askpass, `#!/bin/sh\n: > '${used}'\nprintf '%s\\n' "$F0_SECURITY_SSH_PASSWORD"\n`);
  chmodSync(askpass, 0o700);
  return new Promise((done, fail) => {
    const child = guard(
      spawn(
        "ssh",
        [
          "-F", "/dev/null",
          "-o", "StrictHostKeyChecking=no",
          "-o", "UserKnownHostsFile=/dev/null",
          "-o", "GlobalKnownHostsFile=/dev/null",
          "-o", "PubkeyAuthentication=no",
          "-o", "PreferredAuthentications=password",
          "-o", "NumberOfPasswordPrompts=1",
          "-o", "ConnectTimeout=10",
          "-o", "LogLevel=ERROR",
          "-p", String(SSH_PORT),
          `${user}@127.0.0.1`,
          "exit",
        ],
        {
          env: {
            ...baseEnv,
            SSH_ASKPASS: askpass,
            SSH_ASKPASS_REQUIRE: "force",
            F0_SECURITY_SSH_PASSWORD: password,
          },
          stdio: ["ignore", "ignore", "pipe"],
        },
      ),
    );
    let stderr = "";
    child.stderr.on("data", (d) => (stderr += d));
    const timer = setTimeout(() => child.kill("SIGKILL"), 30_000);
    child.on("error", (err) => {
      clearTimeout(timer);
      fail(
        new Error(
          err.code === "ENOENT"
            ? "the system ssh client is not installed (no ssh on PATH); this check needs it"
            : `ssh could not be started: ${err.message}`,
        ),
      );
    });
    child.on("exit", (code, signal) => {
      clearTimeout(timer);
      done({ code, signal, stderr: stderr.trim(), askpassRan: existsSync(used) });
    });
  });
}

let sshIncidentPromise = null;

/** The credential incident the ssh login produced (memoized: one login a run). */
function sshIncident() {
  sshIncidentPromise ??= (async () => {
    const login = await sshLogin();
    const matches = (i) => i.event?.detail?.user === SSH_USER && i.event?.detail?.event === "credential_attempt";
    try {
      const found = await waitUntil("the ssh credential incident", 20_000, async () =>
        (await api(`/api/v1/incidents?token_id=${state.agent.sshToken}&limit=100`)).find(matches),
      );
      return { incident: found, login };
    } catch (err) {
      if (!login.askpassRan) {
        throw new Error(
          `ssh never ran SSH_ASKPASS (exit ${login.code ?? login.signal}: ${clip(login.stderr) || "no message"}); ` +
            "this ssh may not support SSH_ASKPASS_REQUIRE=force (OpenSSH 8.4 or later)",
        );
      }
      throw new Error(`${err.message}; ssh exit ${login.code ?? login.signal}: ${clip(login.stderr)}`);
    }
  })();
  return sshIncidentPromise;
}

/** Throws when `text` holds the password in any of its plain, base64 or hex forms. */
function assertNoPassword(text, where) {
  for (const form of forms(PASSWORD)) assert(!text.includes(form), `${where} holds the password`);
}

// ---------------------------------------------------------------- checks

/** 1. An SSH login's password reaches the vault, not the incident. */
async function sshPasswordCaptured() {
  const { incident, login } = await sshIncident();
  assert(!("password" in incident.event.detail), "the event's detail has a password field");
  const captured = Array.isArray(incident.event.captured) ? incident.event.captured : [];
  const entry = captured.find((c) => c.name === "password");
  assert(entry, `the event has no captured password entry (captured: ${JSON.stringify(incident.event.captured)})`);
  assert(entry.length === PASSWORD.length, `captured length ${entry.length}, the password has ${PASSWORD.length}`);
  assert(login.askpassRan, "ssh did not run SSH_ASKPASS: the password was never typed");
  const one = await call(`/api/v1/incidents/${incident.id}`);
  assert(one.status === 200, `GET the incident: ${one.status}`);
  assertNoPassword(one.text, "the incident read");
  const list = await call(`/api/v1/incidents?q=${SSH_USER}`);
  assert(list.status === 200, `GET the incident list (?q=): ${list.status}`);
  assert(
    Array.isArray(list.body) && list.body.some((i) => i.id === incident.id),
    `the ?q= list does not hold incident ${incident.id}: its absence of the password proves nothing`,
  );
  assertNoPassword(list.text, "the incident list");
  // A banner a real server would send: one protocol prefix, then the version.
  const banner = await bannerOf(SSH_PORT);
  const version = banner.startsWith("SSH-2.0-") ? banner.slice("SSH-2.0-".length) : null;
  assert(
    version && !version.startsWith("SSH-"),
    `the sensor's banner is ${JSON.stringify(banner)}, not "SSH-2.0-" and a version: a scanner can tell it from a real server`,
  );
  return (
    `ssh (askpass used, exit ${login.code ?? login.signal}) → incident ${incident.id}: ` +
    `captured [password, ${entry.length} chars]; no password in the event, its read or the ?q= list ` +
    `(${list.body.length} incident(s), this one among them); banner ${JSON.stringify(banner)}`
  );
}

/** Verifies `x-f0-signature-256` over the raw body, independently of the product's code. */
function signatureVerifies(req) {
  const header = req.headers["x-f0-signature-256"];
  const m = typeof header === "string" ? /^t=(\d+),v1=([0-9a-f]{64})$/.exec(header) : null;
  if (!m) return { ok: false, why: `header ${header === undefined ? "missing" : "malformed"}` };
  const t = Number(m[1]);
  const expected = createHmac("sha256", WEBHOOK_SECRET).update(`${t}.`).update(req.raw).digest();
  const given = Buffer.from(m[2], "hex");
  if (!timingSafeEqual(expected, given)) return { ok: false, why: "MAC mismatch" };
  if (Math.abs(Math.floor(req.at / 1000) - t) > 300) return { ok: false, why: `t is ${t}, received at ${req.at}` };
  return { ok: true };
}

/** 2. What the channels sent holds no password, and the webhook's HMAC verifies. */
async function alertBodies() {
  const { incident } = await sshIncident();
  const hook = await waitUntil("the webhook alert for the incident", 20_000, () =>
    webhookRequests().find((r) => r.json?.kind === "incident" && r.json?.incidentId === incident.id),
  );
  await waitUntil("the Elasticsearch document for the incident", 20_000, () =>
    esRequests().find((r) => r.json?.incident_id === incident.id),
  );
  // Every request the receiver got, whole: path, every header, the raw body.
  for (const r of received) {
    for (const form of forms(PASSWORD)) {
      assert(!r.raw.includes(Buffer.from(form)), `a ${r.path} body holds the password`);
      // The whole path: say() redacts the password's full forms, which a truncated copy would not match.
      assert(!r.path.includes(form), `a request path (${r.path}) holds the password`);
      for (const [name, value] of Object.entries(r.headers)) {
        const values = Array.isArray(value) ? value : [String(value)];
        assert(!values.some((v) => v.includes(form)), `the ${name} header of a ${r.path} request holds the password`);
      }
    }
  }
  const capturedEntry = (hook.json.event?.captured ?? []).find((c) => c?.name === "password");
  assert(capturedEntry, `the webhook body has no captured password entry: not the split event (${JSON.stringify(hook.json.event?.captured)})`);
  assert(
    capturedEntry.length === PASSWORD.length,
    `the webhook's captured password length is ${capturedEntry.length}, the password has ${PASSWORD.length}`,
  );
  // The agent's ssh hit carries its ATT&CK techniques: the ssh sensor's, from the shared table.
  const techniques = (hook.json.attack?.techniques ?? []).map((t) => `${t?.id} ${t?.name}`);
  const wantTechniques = ["T1021.004 Remote Services: SSH", "T1110 Brute Force"];
  assert(
    JSON.stringify(techniques) === JSON.stringify(wantTechniques),
    `the webhook's attack.techniques are ${JSON.stringify(techniques)}, not ${JSON.stringify(wantTechniques)}`,
  );
  const hooks = webhookRequests();
  for (const r of hooks) {
    const v = signatureVerifies(r);
    assert(v.ok, `a webhook signature does not verify: ${v.why}`);
  }
  return (
    `${received.length} requests (${hooks.length} webhook, ${esRequests().length} Elasticsearch): no password in a path, ` +
    `header or body; the webhook's captured entry is [password, ${capturedEntry.length} chars] and its ` +
    `attack.techniques ${techniques.map((t) => t.split(" ")[0]).join(", ")}; ` +
    `${hooks.length} of ${hooks.length} x-f0-signature-256 verify (HMAC-SHA256 over "<t>." + raw body)`
  );
}

/** One MCP JSON-RPC call over HTTP; answers `{ status, text }` with the tool's text. */
async function mcpCall(key, name, argsObj) {
  const res = await fetch(MCP_URL, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      ...(key ? { authorization: `Bearer ${key}` } : {}),
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: argsObj } }),
  });
  const raw = await res.text();
  if (res.status !== 200) return { status: res.status, text: raw };
  const data = raw.split("\n").find((l) => l.startsWith("data:"))?.slice(5) ?? raw;
  const result = JSON.parse(data).result;
  return { status: res.status, isError: result?.isError, text: (result?.content ?? []).map((c) => c.text).join("") };
}

/** 3. MCP: an analyst's incident list holds no password; no bearer is refused. */
async function mcpListing() {
  const { incident } = await sshIncident();
  const seen = [];
  for (const role of ["analyst", "viewer"]) {
    const r = await mcpCall(state.keys[role].key, "list_incidents", { limit: 50 });
    assert(r.status === 200 && !r.isError, `list_incidents as ${role}: ${r.status} ${clip(r.text)}`);
    assert(r.text.includes(incident.id), `the ${role}'s list does not hold incident ${incident.id}`);
    assertNoPassword(r.text, `the ${role}'s MCP list`);
    seen.push(role);
  }
  const anonymous = await mcpCall(null, "list_incidents", { limit: 50 });
  assert(anonymous.status === 401, `without a bearer: ${anonymous.status}, not 401`);
  return `list_incidents as ${seen.join(" and ")} holds ${incident.id} and no password; without a bearer 401`;
}

/** 4. Reveal is for the analyst, not the operator, and both attempts are audited. */
async function revealGated() {
  const { incident } = await sshIncident();
  const { analyst, operator } = state.keys;
  const ok = await call(`/api/v1/incidents/${incident.id}/reveal`, { method: "POST", key: analyst.key });
  assert(ok.status === 200, `analyst reveal: ${ok.status} ${clip(ok.text)}`);
  assert(ok.body?.secrets?.password === PASSWORD, "the analyst's reveal did not return the password typed");
  assert(ok.headers.get("cache-control") === "no-store", `reveal cache-control: ${ok.headers.get("cache-control")}`);
  const denied = await call(`/api/v1/incidents/${incident.id}/reveal`, { method: "POST", key: operator.key });
  assert(denied.status === 403, `operator reveal: ${denied.status}, not 403`);
  assertNoPassword(denied.text, "the operator's answer");
  assert(
    denied.body?.error === "forbidden" && denied.body?.permission === "credentials:reveal",
    `operator reveal body: ${clip(denied.text)}`,
  );
  const audit = await call("/api/v1/audit?action=credential.reveal");
  assert(audit.status === 200, `GET /audit: ${audit.status}`);
  assertNoPassword(audit.text, "the audit log");
  const rows = audit.body.entries;
  const okRows = rows.filter((r) => r.outcome === "ok");
  const deniedRows = rows.filter((r) => r.outcome === "denied");
  assert(okRows.length === 1 && deniedRows.length === 1, `${okRows.length} ok and ${deniedRows.length} denied rows`);
  assert(okRows[0].actorId === analyst.id, `the ok row's actor is ${okRows[0].actorId}, not the analyst key`);
  assert(deniedRows[0].actorId === operator.id, `the denied row's actor is ${deniedRows[0].actorId}, not the operator key`);
  assert(rows.every((r) => r.targetId === incident.id), "a reveal row names another incident");
  return `analyst 200 with the password (no-store), operator 403 forbidden; audit: 1 ok (analyst), 1 denied (operator)`;
}

/** Enrolls an agent named `hostname` through the API; answers the raw response. */
function enroll(hostname) {
  return call("/api/v1/agent/enroll", {
    method: "POST",
    key: null,
    body: { enrollment_token: ENROLL, hostname, platform: "linux/amd64", version: "1.0.0" },
  });
}

/** 5. A second agent reporting the first agent's token is refused, records nothing and raises an alert. */
async function reportRefused() {
  const hostname = `sec-second-${RUN}.test`;
  const enrolled = await enroll(hostname);
  assert(enrolled.status === 201, `enrolling the second agent: ${enrolled.status} ${clip(enrolled.text)}`);
  SECRETS.add(enrolled.body.agent_key);
  const second = { id: enrolled.body.agent_id, key: enrolled.body.agent_key };
  const total = async () => (await api("/api/v1/incidents?limit=500")).length;
  const before = await total();
  const res = await fetch(`${API}/api/v1/incidents`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${second.key}`, "x-agent-id": second.id },
    body: JSON.stringify({
      tokenId: state.agent.sshToken,
      severity: "high",
      event: {
        kind: "agent",
        timestamp: new Date().toISOString(),
        sourceIp: "203.0.113.7",
        detail: { sensor: "ssh", event: "credential_attempt", user: `impostor-${RUN}` },
      },
    }),
  });
  const body = await res.json().catch(() => null);
  assert(res.status === 422, `the second agent's report: ${res.status}, not 422`);
  assert(body?.error === "token_not_assigned", `refusal body: ${JSON.stringify(body)}`);
  await sleep(1_000);
  const after = await total();
  assert(after === before, `incidents went from ${before} to ${after}`);
  const alert = await waitUntil("agent_report_refused at the receiver", 20_000, () =>
    webhookRequests().find((r) => r.json?.kind === "system" && r.json?.system?.code === "agent_report_refused"),
  );
  // The alert must say who reported and against what, or an operator cannot act on it.
  const message = String(alert.json.system?.message ?? "");
  assert(
    message.includes(second.id) && message.includes(hostname),
    `the alert does not name the second agent (${second.id}, ${hostname}): ${clip(JSON.stringify(alert.json.system), 300)}`,
  );
  assert(message.includes(state.agent.sshToken), `the alert does not name the token ${state.agent.sshToken}: ${clip(message, 300)}`);
  return (
    `422 token_not_assigned; incidents ${before} → ${after}; agent_report_refused (${alert.json.severity}) ` +
    `reached the receiver naming the second agent (${hostname}, ${second.id}) and the token`
  );
}

/** 6. An enrolled hostname cannot be enrolled again until an operator opens its window, and then only once. */
async function enrollmentTakeover() {
  const { id, hostname } = state.agent;
  const first = await enroll(hostname);
  assert(first.status === 409 && first.body?.error === "hostname_enrolled", `enrolling it again: ${first.status} ${clip(first.text)}`);
  const opened = await call(`/api/v1/agents/${id}/reenroll`, { method: "POST", key: state.keys.operator.key });
  assert(opened.status === 200, `opening the window: ${opened.status}`);
  // The host is reinstalled: the agent enrolls itself with the enrollment token again.
  await stopChild(state.agentProc, "SIGTERM");
  const logFrom = readLog("agent").length;
  const agentProc = startAgent(true);
  const seen = await waitUntil("the reinstalled agent enrolls", 20_000, () => {
    const text = readLog("agent").slice(logFrom);
    const enrolled = /enrolled as (\S+);/.exec(text);
    if (enrolled) return { id: enrolled[1] };
    // A refusal ends the agent: report it at once rather than wait out the deadline.
    if (exited(agentProc)) return { failed: text.trim().split("\n").pop() ?? `exit ${agentProc.exitCode}` };
    return null;
  });
  assert(!seen.failed, `the reinstalled agent did not enroll: ${seen.failed}`);
  assert(seen.id === id, `the agent enrolled as ${seen.id}, not as ${id} (a new agent, not a re-enrollment)`);
  const again = await enroll(hostname);
  assert(again.status === 409 && again.body?.error === "hostname_enrolled", `after the re-enrollment: ${again.status}`);
  const agents = await api("/api/v1/agents");
  assert(agents.filter((a) => a.hostname === hostname).length === 1, "the hostname is enrolled more than once");
  const enrollRows = (await api("/api/v1/audit?action=agent.enroll")).entries.filter(
    (r) => r.targetId === id && r.detail?.reenrolled === true,
  );
  assert(enrollRows.length === 1, `${enrollRows.length} re-enrollment audit rows for the agent`);
  // Back in service before check 7 relies on it.
  await heartbeatAfter(Date.now());
  await waitUntil("ssh sensor answering again", 30_000, async () => (await bannerOf(SSH_PORT, 2_000)).startsWith("SSH-"));
  return "409 hostname_enrolled; window opened; the reinstalled agent re-enrolled as the same id (audited once); then 409 again";
}

/** 7. Four bytes of a truncated RDP header do not stop the agent. */
async function attackerBytes() {
  assert(state.agentProc && !exited(state.agentProc), "the agent is not running before the bytes are sent");
  const sentAt = Date.now();
  await new Promise((done, fail) => {
    const s = net.connect(RDP_PORT, "127.0.0.1", () => {
      s.end(Buffer.from([0x03, 0x00, 0x00, 0x0b]));
    });
    const timer = setTimeout(() => {
      s.destroy();
      done();
    }, 5_000);
    s.on("close", () => {
      clearTimeout(timer);
      done();
    });
    s.on("error", (err) => {
      clearTimeout(timer);
      fail(new Error(`the rdp port: ${err.message}`));
    });
  });
  const row = await heartbeatAfter(sentAt);
  assert(!exited(state.agentProc), `the agent exited (${state.agentProc.exitCode ?? state.agentProc.signalCode})`);
  process.kill(state.agentProc.pid, 0); // throws when the process is gone
  const banner = await bannerOf(SSH_PORT);
  assert(banner.startsWith("SSH-2.0-"), `the ssh port answered ${JSON.stringify(banner)}`);
  // The header announces 11 bytes and 4 arrive: the handler's read of the
  // rest ends at EOF and it closes the connection. No panic is expected,
  // so none may be counted, and the sensor must still be serving.
  const rdp = row.sensors.find((s) => s.kind === "rdp");
  assert(rdp, "the heartbeat reports no rdp sensor");
  assert(rdp.state === "running", `the rdp sensor's state is ${JSON.stringify(rdp.state)}, not "running"`);
  assert(rdp.panics === 0, `the rdp sensor counted ${JSON.stringify(rdp.panics)} panic(s); a short read is a clean close`);
  assert(await tcpOpen(RDP_PORT), "the rdp port no longer accepts a connection");
  return (
    `sent 03 00 00 0b and closed; agent pid ${state.agentProc.pid} running, heartbeat ` +
    `${((Date.parse(row.lastSeenAt) - sentAt) / 1000).toFixed(1)} s later, ssh answers ${JSON.stringify(banner)}; ` +
    `rdp sensor running, 0 panics (a clean close), its port still accepts`
  );
}

/** 8. A cookie-authenticated write from another site is refused; from the console's own origin it is not. */
async function crossSiteWrite() {
  const login = await fetch(`${API}/api/v1/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ key: state.keys.operator.key }),
  });
  assert(login.status === 204, `sign-in: ${login.status}`);
  const cookie = login.headers
    .getSetCookie()
    .map((c) => c.split(";")[0])
    .find((c) => c.startsWith("f0_session="));
  assert(cookie, "sign-in set no f0_session cookie");
  SECRETS.add(cookie.slice("f0_session=".length));
  const memo = `security cross-site ${RUN}`;
  const write = (site) =>
    call("/api/v1/tokens", {
      method: "POST",
      key: null,
      headers: { cookie, "sec-fetch-site": site },
      body: { type: "web_bug", memo },
    });
  const made = async () => (await api("/api/v1/tokens")).filter((t) => t.memo === memo).length;
  try {
    const cross = await write("cross-site");
    assert(cross.status === 403 && cross.body?.error === "cross_site", `cross-site: ${cross.status} ${clip(cross.text)}`);
    assert((await made()) === 0, "the cross-site write created a token");
    const same = await write("same-origin");
    assert(same.status === 201, `same-origin: ${same.status} ${clip(same.text)}`);
    assert((await made()) === 1, "the same-origin write created no token");
    return "cross-site: 403 cross_site and nothing created; same-origin: 201 and the token exists";
  } finally {
    await call("/api/v1/auth/logout", { method: "POST", key: null, headers: { cookie } });
  }
}

/** The 16-byte DER header every PKCS#8 Ed25519 private key starts with. */
const ED25519_PKCS8_HEADER = Buffer.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);
{
  const der = generateKeyPairSync("ed25519").privateKey.export({ format: "der", type: "pkcs8" });
  assert(der.subarray(0, 16).equals(ED25519_PKCS8_HEADER), "node's PKCS#8 Ed25519 header is not the expected one");
}
/** Its first 15 bytes in base64 (20 characters, no padding): how every unsealed stored release key begins. */
const RELEASE_KEY_PREFIX = ED25519_PKCS8_HEADER.subarray(0, 15).toString("base64");

/** The database file and its WAL and shared-memory files that exist, with their bytes. */
function databaseFiles() {
  return [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`]
    .filter((p) => existsSync(p))
    .map((p) => ({ name: p.slice(TMP.length + 1), bytes: readFileSync(p) }));
}

/** Searches the database files for every secret; answers what was found, by name and form. */
function scanDatabase() {
  const needles = [];
  const add = (what, value) => {
    needles.push([`${what} (UTF-8)`, Buffer.from(value, "utf8")]);
    needles.push([`${what} (UTF-16LE)`, Buffer.from(value, "utf16le")]);
  };
  add("the SSH password", PASSWORD);
  add("the SSH password in base64", Buffer.from(PASSWORD).toString("base64").replace(/=+$/, ""));
  add("the SSH password in hex", Buffer.from(PASSWORD).toString("hex"));
  add("the webhook secret", WEBHOOK_SECRET);
  add("the Elasticsearch password", ES_PASSWORD);
  add("the code-signing passphrase", CODESIGN_PASSPHRASE);
  add("an unsealed release key", RELEASE_KEY_PREFIX);
  const files = databaseFiles();
  const found = [];
  for (const f of files) for (const [what, n] of needles) if (f.bytes.includes(n)) found.push(`${what} in ${f.name}`);
  const marker = files.some((f) => f.bytes.includes(Buffer.from(MARKER)));
  return { files, found, marker, needles: needles.length };
}

const kib = (n) => `${(n / 1024).toFixed(0)} KiB`;

/**
 * Each stored secret, read from the stopped database (read-only): answers
 * `[what, problem]` for every one that is missing or not sealed. The field
 * of each is named, not the row: a sealed URL beside a plaintext secret in
 * the same channel config must fail.
 */
function unsealedSecrets(incidentId) {
  const db = new Database(DB_PATH, { readonly: true, fileMustExist: true });
  try {
    const problems = [];
    const expect = (what, value) => {
      if (typeof value !== "string" || value === "") problems.push(`${what} is not stored`);
      else if (!value.startsWith(SEALED_PREFIX)) problems.push(`${what} is not sealed`);
    };
    const channelField = (channel, label, field) => {
      const row = db.prepare("SELECT config FROM alert_channels WHERE id = ?").get(channel.id);
      const config = row ? JSON.parse(row.config) : {};
      expect(`the ${label} channel's config.${field}`, config[field]);
    };
    channelField(state.webhookChannel, "webhook", "secret");
    channelField(state.esChannel, "Elasticsearch", "password");
    const key = db.prepare("SELECT private_key FROM release_keys WHERE id = ?").get(state.releaseKey.id);
    expect("release_keys.private_key", key?.private_key);
    const cert = db.prepare("SELECT pfx, passphrase FROM code_signing_certs WHERE id = ?").get(state.codesignId);
    expect("code_signing_certs.pfx", cert?.pfx);
    expect("code_signing_certs.passphrase", cert?.passphrase);
    const vault = db
      .prepare("SELECT value, sealed FROM incident_secrets WHERE incident_id = ? AND name = 'password'")
      .get(incidentId);
    expect("incident_secrets.value (the ssh password)", vault?.value);
    if (vault && vault.sealed !== 1) problems.push("incident_secrets.sealed is not set for the ssh password");
    return problems;
  } finally {
    db.close();
  }
}

/**
 * Each plaintext, back through the product, so "sealed" is not "lost":
 * the webhook secret signs the webhooks, the ssh password comes back from
 * reveal, the Elasticsearch password is in the sender's Basic auth, the
 * release key signs a manifest that verifies with its public key. The
 * code-signing certificate has no round trip here (signing needs
 * osslsigncode); its two columns are checked sealed only.
 */
async function roundTrips(incident) {
  const hooks = webhookRequests();
  assert(hooks.length > 0, "no webhook arrived: the webhook secret is not shown to be in use");
  for (const r of hooks) {
    const v = signatureVerifies(r);
    assert(v.ok, `a webhook signature does not verify with the configured secret: ${v.why}`);
  }
  const revealed = await call(`/api/v1/incidents/${incident.id}/reveal`, { method: "POST" });
  assert(revealed.status === 200 && revealed.body?.secrets?.password === PASSWORD, `reveal (admin): ${revealed.status}, not the password typed`);
  const es = esRequests();
  assert(es.length > 0, "no Elasticsearch request arrived: its password is not shown to be in use");
  const expected = `elastic:${ES_PASSWORD}`;
  for (const r of es) {
    const auth = String(r.headers.authorization ?? "");
    const decoded = auth.startsWith("Basic ") ? Buffer.from(auth.slice(6), "base64").toString("utf8") : null;
    assert(decoded === expected, `an Elasticsearch request's authorization is not Basic for the configured user and password`);
  }
  const signed = await call("/api/v1/agent-releases/sign", { method: "POST", body: { keyId: state.releaseKey.id, version: `security-${RUN}` } });
  assert(signed.status === 200, `signing a release with the stored key: ${signed.status} ${clip(signed.text)}`);
  const manifest = JSON.parse(readFileSync(join(RELEASE_DIR, "release-manifest.json"), "utf8"));
  // The bytes the agent verifies (apps/api/src/release-signing.ts), rebuilt here: plain names need no escaping.
  const inner = Object.keys(manifest.files)
    .sort()
    .map((n) => `${JSON.stringify(n)}:{"sha256":${JSON.stringify(manifest.files[n].sha256)},"size":${manifest.files[n].size}}`)
    .join(",");
  const canonical = `{"version":${JSON.stringify(manifest.version)},"files":{${inner}},"signature":""}`;
  const publicKey = createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(state.releaseKey.publicKey, "base64").toString("base64url") },
    format: "jwk",
  });
  assert(
    verify(null, Buffer.from(canonical), publicKey, Buffer.from(manifest.signature, "base64")),
    "the manifest signed with the stored release key does not verify with its public key",
  );
  return `${hooks.length} webhook HMAC(s) verify, reveal returns the password, ${es.length} Elasticsearch Basic auth(s) decode to the configured pair, a manifest signed with the stored key verifies`;
}

/** 9. No secret is readable in the database files, while the API runs and after it stops; each is stored sealed and still works. */
async function secretsAtRest() {
  assert(!state.codesignError, `the code-signing certificate could not be stored (${state.codesignError}): its passphrase is not in the database to look for`);
  await ensureApiRunning();
  const { incident } = await sshIncident();
  // Both channels have sent this incident before their secrets are said to work.
  await waitUntil("the webhook alert for the incident", 20_000, () => webhookRequests().some((r) => r.json?.incidentId === incident.id));
  await waitUntil("the Elasticsearch document for the incident", 20_000, () => esRequests().some((r) => r.json?.incident_id === incident.id));
  // A failed round trip is reported with the sealed checks below, so a missing secret is named by both.
  const problems = [];
  let usable = "";
  try {
    usable = await roundTrips(incident);
  } catch (err) {
    problems.push(`in use: ${err instanceof Error ? err.message : String(err)}`);
  }
  // Every secret above has been written; give a checkpoint the chance to run.
  await sleep(2_000);
  const live = scanDatabase();
  await ensureApiStopped();
  const stopped = scanDatabase();
  for (const [phase, scan] of [["while running", live], ["after stopping", stopped]]) {
    assert(scan.found.length === 0, `${phase}: ${scan.found.join("; ")}`);
    assert(scan.marker, `the control marker is not in the files ${phase}: the search reads the wrong files`);
  }
  // The positive control, per secret: a plaintext not found must be a sealed one, not one never stored.
  problems.unshift(...unsealedSecrets(incident.id).map((p) => `at rest: ${p}`));
  assert(problems.length === 0, problems.join("; "));
  const sizes = (scan) => scan.files.map((f) => `${f.name} ${kib(f.bytes.length)}`).join(", ");
  return (
    `${live.needles} forms of 5 secrets, none found; running: ${sizes(live)}; stopped: ${sizes(stopped)}; control marker found; ` +
    `sealed ("${SEALED_PREFIX}"): webhook config.secret, Elasticsearch config.password, release_keys.private_key, ` +
    `code_signing_certs.pfx and .passphrase, the incident's vault value; in use: ${usable}`
  );
}

/** 10. The API refuses to start without the master key once secrets are sealed. */
async function noStartWithoutKey() {
  await ensureApiStopped();
  const { F0_MASTER_KEY: _omitted, ...withoutKey } = apiEnv;
  const port = await freeTcpPort();
  const startedAt = Date.now();
  const child = startChild("api-without-key", process.execPath, [API_JS], { ...withoutKey, F0_API_PORT: String(port) });
  const result = await waitExit(child, 20_000);
  if (!result) {
    await stopChild(child, "SIGKILL");
    throw new Error("the API was still running 20 s after starting without F0_MASTER_KEY");
  }
  const output = readLog("api-without-key");
  // The start-up rule's own refusal (apps/api/src/sealing.ts), not any line naming the variable.
  const line = output.split("\n").find((l) => l.includes("This database holds encrypted secrets but F0_MASTER_KEY is not set"));
  assert(result.code !== 0 && result.code !== null, `the API exited with ${result.code ?? result.signal}`);
  assert(line, `the API did not give the master-key refusal: ${clip(output.trim(), 300)}`);
  return `exit ${result.code} after ${((Date.now() - startedAt) / 1000).toFixed(1)} s: "${clip(line.trim(), 120)}"`;
}

/** 11. SIGTERM ends the API cleanly within 10 seconds, and it starts again on the same database. */
async function sigterm() {
  await ensureApiRunning();
  const proc = apiProc;
  const sentAt = Date.now();
  proc.kill("SIGTERM");
  const result = await waitExit(proc, 15_000);
  const took = Date.now() - sentAt;
  apiProc = null;
  if (!result) {
    proc.kill("SIGKILL");
    await waitExit(proc, 5_000);
    throw new Error("the API had not exited 15 s after SIGTERM");
  }
  assert(result.code === 0, `exit ${result.code ?? result.signal}`);
  assert(took < 10_000, `took ${(took / 1000).toFixed(1)} s`);
  const wal = `${DB_PATH}-wal`;
  const walLeft = existsSync(wal) ? statSync(wal).size : 0;
  await startApi();
  const markerBack = (await api("/api/v1/tokens")).some((t) => t.memo === MARKER);
  assert(markerBack, "the restarted API does not have the run's tokens: not the same database");
  return `exit 0 in ${took} ms (WAL left: ${walLeft} bytes); started again on the same database`;
}

/** 12. The built console, under the deployment's CSP, raises no violation on any page. */
async function consoleUnderCsp() {
  await ensureApiRunning();
  // An incident to open: the ssh one when this run has it, else one made here.
  const fromSsh = (await sshIncidentPromise?.catch(() => null))?.incident.id;
  let incidentId = fromSsh;
  if (!incidentId) {
    incidentId = (
      await api("/api/v1/incidents", {
        method: "POST",
        body: {
          tokenId: state.markerToken,
          event: lib.httpEvent(state.markerToken, "203.0.113.9", `security-${RUN}`),
        },
      })
    ).id;
  }
  const browser = await lib.launchBrowser();
  let csp = null;
  try {
    const ctx = await browser.newContext();
    csp = await lib.builtConsoleUnderCsp(ctx);
    const page = await ctx.newPage();
    page.setDefaultTimeout(15_000);
    await page.goto(`${csp.origin}/`);
    await lib.signInThroughForm(page, state.keys.admin.key);
    const pages = [
      ["/", "Security Dashboard"],
      ["/tokens", "Tokens"],
      ["/incidents", "Incidents"],
      ["/agents", "Agents"],
      ["/channels", "Alert Channels"],
      ["/sources", "Sources"],
      ["/coverage", "Coverage"],
      ["/settings", "Settings"],
      ["/audit", "Audit log"],
    ];
    for (const [path, heading] of pages) {
      await page.goto(`${csp.origin}${path}`);
      await page.getByRole("heading", { name: heading, exact: true }).waitFor();
      await page.waitForLoadState("networkidle");
    }
    await page.getByTestId("audit-row").first().waitFor();
    // The Coverage page with its technique table drawn.
    await page.goto(`${csp.origin}/coverage`);
    await page.getByTestId("coverage-technique").first().waitFor();
    // A token's detail.
    await page.goto(`${csp.origin}/tokens`);
    await page.getByText(MARKER, { exact: true }).first().click();
    await page.getByRole("dialog").getByText(state.markerToken).first().waitFor();
    await page.keyboard.press("Escape");
    await lib.settle(page);
    // An incident's detail.
    await page.goto(`${csp.origin}/incidents?expanded=${incidentId}`);
    await page.getByPlaceholder("triage notes…").waitFor();
    if (fromSsh) await page.getByText("Reported by agent").waitFor();
    // A dialog and a toast: create a token.
    await page.goto(`${csp.origin}/tokens`);
    await page.getByRole("button", { name: "New token" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.waitFor();
    await dialog.getByPlaceholder("a short note").fill(`security console ${RUN}`);
    await dialog.getByRole("button", { name: "Create token" }).click();
    await page.getByText(/^Token \S+ created$/).waitFor();
    await page.waitForTimeout(1_000);
    if (csp.violations.length > 0) throw new Error(csp.violations.slice(0, 5).join(" | "));
    return (
      `${pages.length} pages, a token's detail, an incident's detail, the New token dialog and its toast: ` +
      "0 violations (the controls saw img-src and inline-script violations as events, and on the console, first)"
    );
  } finally {
    await browser.close().catch(() => {});
    if (csp) csp.stop();
  }
}

/** Every regular file under `dir` (no symbolic link followed): [path, bytes]. */
function filesUnder(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...filesUnder(p));
    else if (entry.isFile()) out.push([p, readFileSync(p)]);
  }
  return out;
}

/** The files under the agent's home (its state directory: keys, spool) that hold `text`, as text, UTF-16LE, base64 or hex. */
function agentFilesHolding(text) {
  const needles = [...forms(text), Buffer.from(text, "utf16le").toString("latin1")].map((f) => Buffer.from(f, "latin1"));
  return filesUnder(AGENT_HOME)
    .filter(([, bytes]) => needles.some((n) => bytes.includes(n)))
    .map(([p]) => p.slice(AGENT_HOME.length + 1));
}

/** The agent's spool files whose event's user is `user`: [path, record]. */
function spooledFor(user) {
  const dir = join(AGENT_HOME, ".f0-deception", "spool");
  if (!existsSync(dir)) return [];
  const found = [];
  for (const name of readdirSync(dir).filter((n) => n.endsWith(".json") && n !== "overflow.json")) {
    try {
      const rec = JSON.parse(readFileSync(join(dir, name), "utf8"));
      if (rec?.event?.detail?.user === user) found.push([name, rec]);
    } catch {
      // a file being written or renamed: read again on the next pass
    }
  }
  return found;
}

/** The ssh sensor's credential incident of `user`, once the API has it. */
function credentialIncidentOf(user, ms) {
  return waitUntil(`the credential incident of ${user}`, ms, async () =>
    (await api(`/api/v1/incidents?token_id=${state.agent.sshToken}&limit=100`)).find(
      (i) => i.event?.detail?.user === user && i.event?.detail?.event === "credential_attempt",
    ),
  );
}

/**
 * 13. A password the ssh sensor captures while the API is down waits in the
 * spool as its name and length only: the value is held in the agent's
 * memory and sent with the event once the API is back, where the analyst's
 * reveal shows it. An agent restarted before then sends the event with the
 * entry marked lost: no value anywhere, and the console says it was not
 * received and offers no Reveal.
 */
async function capturedOffDisk() {
  await ensureApiRunning();
  const heldUser = `held${RUN}`;
  const lostUser = `lost${RUN}`;
  const heldPassword = `pw-e2e-${RUN}`;
  const lostPassword = `pw-e2e-${RUN}-restarted`;
  SECRETS.add(heldPassword);
  SECRETS.add(lostPassword);

  // The API stopped: the login's event goes to the spool.
  await ensureApiStopped();
  const first = await sshLogin({ user: heldUser, password: heldPassword });
  assert(first.askpassRan, `ssh did not type the password (exit ${first.code ?? first.signal}: ${clip(first.stderr)})`);
  const [[heldFile, heldRec]] = await waitUntil("the held login's event in the spool", 30_000, () => {
    const f = spooledFor(heldUser);
    return f.length > 0 ? f : null;
  });
  const heldEntry = heldRec.event?.captured?.find((c) => c.name === "password");
  assert(
    heldEntry?.length === heldPassword.length && !heldEntry.lost && !("password" in heldRec.event.detail),
    `the spooled event's captured is ${JSON.stringify(heldRec.event?.captured)}, detail keys ${Object.keys(heldRec.event?.detail ?? {})}`,
  );
  let onDisk = agentFilesHolding(heldPassword);
  assert(onDisk.length === 0, `the agent's disk holds the password while the event waits: ${onDisk.join(", ")}`);

  // The API back: the event arrives with its value; the analyst's reveal shows it.
  await startApi();
  const held = await credentialIncidentOf(heldUser, 120_000);
  const heldStored = held.event.captured?.find((c) => c.name === "password");
  assert(heldStored?.length === heldPassword.length && !heldStored.lost, `the incident's captured is ${JSON.stringify(held.event.captured)}`);
  const revealed = await call(`/api/v1/incidents/${held.id}/reveal`, { method: "POST", key: state.keys.analyst.key });
  assert(revealed.status === 200 && revealed.body?.secrets?.password === heldPassword, `the analyst's reveal: ${revealed.status}, not the password typed`);
  onDisk = agentFilesHolding(heldPassword);
  assert(onDisk.length === 0, `the agent's disk holds the password after the send: ${onDisk.join(", ")}`);

  // Again, the agent restarted before the API is back: the value is lost.
  await ensureApiStopped();
  const second = await sshLogin({ user: lostUser, password: lostPassword });
  assert(second.askpassRan, `ssh did not type the second password (exit ${second.code ?? second.signal}: ${clip(second.stderr)})`);
  const [[lostFile]] = await waitUntil("the second login's event in the spool", 30_000, () => {
    const f = spooledFor(lostUser);
    return f.length > 0 ? f : null;
  });
  await stopChild(state.agentProc, "SIGTERM");
  const logFrom = readLog("agent").length;
  const restarted = startAgent(false);
  // The restarted agent has opened its spool and found the event (its
  // sensors start only at its first heartbeat, once the API is back).
  await waitUntil("the restarted agent reading its spool", 30_000, () => {
    if (exited(restarted)) throw new Error(`the restarted agent exited (${restarted.exitCode ?? restarted.signalCode})`);
    return /spool: \d+ trigger\(s\) waiting from a previous run/.test(readLog("agent").slice(logFrom));
  });
  assert(!exited(restarted), `the restarted agent exited (${restarted.exitCode ?? restarted.signalCode})`);
  await startApi();
  // Its ssh sensor answering: the agent took its first heartbeat.
  await waitUntil("ssh sensor answering after the restart", 60_000, async () => (await bannerOf(SSH_PORT, 2_000)).startsWith("SSH-"));
  const lost = await credentialIncidentOf(lostUser, 120_000);
  const lostEntry = lost.event.captured?.find((c) => c.name === "password");
  assert(
    lostEntry?.lost === true && lostEntry.length === lostPassword.length,
    `the restarted agent's incident has captured ${JSON.stringify(lost.event.captured)}, not a lost entry of ${lostPassword.length}`,
  );
  const none = await call(`/api/v1/incidents/${lost.id}/reveal`, { method: "POST", key: state.keys.analyst.key });
  assert(none.status === 404 && none.body?.error === "nothing_captured", `the lost entry's reveal: ${none.status} ${clip(none.text)}`);
  // No value anywhere: the agent's disk, the database, the logs, the alerts, the incident.
  onDisk = agentFilesHolding(lostPassword);
  assert(onDisk.length === 0, `the agent's disk holds the lost password: ${onDisk.join(", ")}`);
  for (const form of forms(lostPassword)) {
    const needle = Buffer.from(form);
    for (const file of databaseFiles()) assert(!file.bytes.includes(needle), `${file.name} holds the lost password`);
    for (const name of logs.keys()) assert(!readLog(name).includes(form), `the ${name} log holds the lost password`);
    assert(!received.some((r) => r.raw.includes(needle)), "an alert holds the lost password");
  }
  assert(!(await call(`/api/v1/incidents/${lost.id}`)).text.includes(lostPassword), "the lost incident holds its password");

  // The console: the lost entry says it was not received and offers no Reveal; the held one offers it.
  const browser = await lib.launchBrowser();
  let csp = null;
  let words = "";
  try {
    const ctx = await browser.newContext();
    csp = await lib.builtConsoleUnderCsp(ctx);
    const page = await ctx.newPage();
    page.setDefaultTimeout(15_000);
    await page.goto(`${csp.origin}/`);
    await lib.signInThroughForm(page, state.keys.analyst.key);
    await page.goto(`${csp.origin}/incidents?expanded=${lost.id}`);
    const block = page.getByTestId("incident-captured");
    await block.getByText("not received (the agent restarted or could not hold it)", { exact: false }).waitFor();
    words = ((await block.textContent()) ?? "").replace(/\s+/g, " ").trim();
    assert(words.includes("password: not received (the agent restarted or could not hold it)"), `the captured block reads "${clip(words)}"`);
    assert((await block.getByRole("button", { name: "Reveal" }).count()) === 0, "the lost entry offers Reveal");
    await page.goto(`${csp.origin}/incidents?expanded=${held.id}`);
    await page.getByTestId("incident-captured").getByRole("button", { name: "Reveal" }).waitFor();
    assert(!(await page.content()).includes(lostPassword), "the console page holds the lost password");
  } finally {
    await browser.close().catch(() => {});
    if (csp) csp.stop();
  }
  return (
    `API stopped: ${heldUser}'s event spooled (${heldFile}) as captured [password, ${heldEntry.length}], no value on the agent's disk; ` +
    `API back: incident ${held.id}, the analyst's reveal gives the password typed; agent restarted with ${lostUser}'s event ` +
    `spooled (${lostFile}): incident ${lost.id} captured [password, ${lostEntry.length}, lost], reveal 404 nothing_captured, ` +
    `the value in no agent file, database file, log, alert or incident; the console: "${clip(words, 120)}", no Reveal (the held one has it)`
  );
}

/**
 * 14. GET /api/v1/openapi.json needs `read`, like every console read: no
 * key and a wrong key are 401 and get no document; a viewer gets it, with
 * the coverage route in it.
 */
async function openApiDocument() {
  await ensureApiRunning();
  const path = "/api/v1/openapi.json";
  const none = await call(path, { key: null });
  assert(none.status === 401, `without a key: ${none.status}, not 401`);
  assert(!none.text.includes('"openapi"'), "the refusal without a key holds the document");
  const wrong = await call(path, { key: `f0k_${alnum(40)}` });
  assert(wrong.status === 401, `with a wrong key: ${wrong.status}, not 401`);
  assert(!wrong.text.includes('"openapi"'), "the refusal of a wrong key holds the document");
  const read = await call(path, { key: state.keys.viewer.key });
  assert(read.status === 200, `as a viewer: ${read.status}, not 200`);
  assert(/^3\.1\./.test(read.body?.openapi ?? ""), `the document's openapi is ${JSON.stringify(read.body?.openapi)}`);
  assert(read.body?.paths?.["/api/v1/coverage"]?.get, "the document has no GET /api/v1/coverage");
  return (
    `without a key 401, with a wrong key 401 (no document in either); a viewer gets OpenAPI ${read.body.openapi}, ` +
    `${Object.keys(read.body.paths).length} paths, GET /api/v1/coverage among them`
  );
}

/**
 * 15. POST /api/v1/incidents/batch is the gateway's alone: an agent's key is
 * 401 (a service key outside its scope), an admin's console key 403, no key
 * 401, and none of them records anything; the gateway's key (the internal
 * secret) gets one result per event, recorded.
 */
async function batchGatewayOnly() {
  await ensureApiRunning();
  const token = await api("/api/v1/tokens", { method: "POST", body: { type: "web_bug", memo: `security batch ${RUN}` } });
  const event = (ua) => ({
    tokenId: token.id,
    event: {
      kind: "http",
      tokenHint: "",
      timestamp: new Date().toISOString(),
      sourceIp: "198.51.100.15",
      http: { method: "GET", host: "tokens.example.com", path: `/${token.id}/pixel.gif`, userAgent: ua, headers: {} },
    },
  });
  const enrolled = await enroll(`sec-batch-${RUN}.test`);
  assert(enrolled.status === 201, `enrolling an agent: ${enrolled.status} ${clip(enrolled.text)}`);
  SECRETS.add(enrolled.body.agent_key);
  const hits = async () => (await api(`/api/v1/tokens/${token.id}`)).hitCount;
  const refused = [
    ["an agent's key", enrolled.body.agent_key, { "x-agent-id": enrolled.body.agent_id }, 401],
    ["an admin key", state.keys.admin.key, {}, 403],
    ["no key", null, {}, 401],
  ];
  const seen = [];
  for (const [who, key, headers, want] of refused) {
    const res = await call("/api/v1/incidents/batch", { method: "POST", key, headers, body: { events: [event(`batch-${who}`)] } });
    assert(res.status === want, `${who}: ${res.status} ${clip(res.text)}, not ${want}`);
    seen.push(`${who} ${res.status}`);
  }
  assert((await hits()) === 0, "a refused batch recorded an incident");
  const ok = await call("/api/v1/incidents/batch", {
    method: "POST",
    key: INTERNAL,
    body: { events: [event("batch-gateway-1"), event("batch-gateway-2")] },
  });
  assert(ok.status === 200, `the gateway's key: ${ok.status} ${clip(ok.text)}, not 200`);
  const statuses = (ok.body?.results ?? []).map((r) => r.status);
  assert(statuses.length === 2 && statuses.every((s) => s === "recorded"), `the gateway's batch answered ${JSON.stringify(statuses)}`);
  assert((await hits()) === 2, `after the gateway's batch the token has ${await hits()} hits, not 2`);
  await api(`/api/v1/tokens/${token.id}?hard=true`, { method: "DELETE" }).catch(() => {});
  return `${seen.join(", ")}, nothing recorded; the gateway's key 200 with 2 results, both recorded`;
}

// ---------------------------------------------------------------- run

say(
  `security checks: API :${API_PORT} (all interfaces), MCP 127.0.0.1:${MCP_PORT}, receiver ${RECEIVER}, ` +
    `agent ssh :${SSH_PORT} rdp :${RDP_PORT} (all interfaces); temp directory ${TMP}`,
);

let setupError = null;
try {
  await setUp();
  say(`stack up: agent ${state.agent.id} with ssh and rdp sensors, keys for viewer, analyst, operator and admin`);
} catch (err) {
  setupError = err instanceof Error ? err.message : String(err);
}

const outcome = new Map();
for (const [n, name, fn] of CHECKS) {
  if (!wants(n)) continue;
  if (setupError) {
    say(`FAIL ${n} ${name} — setup failed: ${setupError}`);
    outcome.set(n, "fail");
    continue;
  }
  const blocker = (DEPENDS[n] ?? []).find((d) => outcome.has(d) && outcome.get(d) !== "pass");
  if (blocker !== undefined) {
    say(`SKIP ${n} ${name} (depends on ${blocker})`);
    outcome.set(n, "skip");
    continue;
  }
  try {
    const evidence = await fn();
    say(`PASS ${n} ${name} — ${evidence}`);
    outcome.set(n, "pass");
  } catch (err) {
    say(`FAIL ${n} ${name} — ${err instanceof Error ? err.message : String(err)}`);
    outcome.set(n, "fail");
  }
}

const passed = [...outcome.values()].filter((o) => o === "pass").length;
say(`\n${passed}/${outcome.size} security checks passed in ${((Date.now() - STARTED) / 1000).toFixed(0)} s`);
if (passed < outcome.size) {
  for (const name of logs.keys()) {
    const tail = readLog(name).trimEnd().split("\n").slice(-15).join("\n");
    sayErr(`\n--- last lines of ${name} log ---\n${tail}`);
  }
}
receiver.close();
process.exit(passed === outcome.size ? 0 : 1);
