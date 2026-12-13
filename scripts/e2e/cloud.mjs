/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * f0_hpot e2e: cloud decoys end to end. A planted AWS profile's key used is
 * a critical key_used linked to its breadcrumb; anything else on the same
 * URL is a low probe; the gateway's body limits hold; Azure the same; a
 * cloud token's key is planted in one place; a burst of uses pages at most
 * ten times; and no secret is anywhere it should not be.
 *
 * Self-contained, like breadcrumbs.mjs: it starts the built API (an admin
 * token, an enrollment token, a master key and F0_INTERNAL_SECRET made for
 * the run, F0_AGENT_POLL_INTERVAL=2, F0_GATEWAY_ORIGIN
 * https://tokens.example.test and F0_TOKEN_DOMAINS tokens.example.test, which
 * must agree, F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE=2), the built gateway (base domain
 * tokens.example.test, HTTP, DNS and SMTP on free high ports), a webhook
 * receiver on 127.0.0.1 with a throttled webhook channel sending to it, and
 * one built agent A (host ws01, the namespace's own name; HOME <tmp>/a-home)
 * that reaches the API through a recording proxy on 127.0.0.1, so that every
 * answer the agent received is searched too. The provider events are the
 * fixtures in packages/shared/test-vectors/cloud-events, edited at run time
 * (the armed key id, the time, an event id) and posted to the gateway from
 * loopback as the provider's pipeline would (lib.mjs postCloudEvent). Keys
 * are made at run time (lib.mjs madeCloudKey) and join the redaction set
 * before anything is printed. No heartbeat is made up: the agent is real.
 * However it ends, every child it started is killed by process id or group
 * and the temp directory removed (stack.mjs, watchdog.mjs).
 *
 *   pnpm build && make -C agent build && node scripts/e2e/cloud.mjs
 *   node scripts/e2e/cloud.mjs 1 3     # only some checks (1-7; anything else exits 2)
 *
 * Checks (the last line is "<passed> of <run> passed, 0 skipped"; the exit
 * code is 1 when a check failed, a sweep found something or no check ran):
 *   1 AWS: an aws_keys token, its module (x-api-key and the URL in it), armed
 *     with a made key; an aws_profile at ~/.aws/config or ~/.aws/cli/alias
 *     is refused (400 path_refused, nothing written) and profile `default`
 *     is refused (400 invalid_request); one planted at ~/.aws/credentials,
 *     0600, read with a small INI reader (the key and a region line);
 *     the fixture posted without the header first (a probe), then with it: a
 *     critical key_used from 203.0.113.10, linked to the breadcrumb planted
 *     on ws01, the webhook alert carrying the same link; the same verified
 *     event again records nothing (CloudTrail eventID); a call whose
 *     sourceIPAddress is a service name has no source, and its alert says
 *     no "undefined"
 *   2 the same body without the header: a low probe from 127.0.0.1, no link;
 *     with a wrong secret of the right length: a low probe, secret wrong
 *   3 the gateway's limits: a body one byte over CLOUD_BODY_LIMIT (256 KiB)
 *     is 413 and its probe says too_large; a 200 KiB body with the secret is
 *     read whole, a key_used from its stated address (padding strips no
 *     fact); four stalled bodies from one source and the fifth is 503
 *     (incomplete), and once they go a body is read again; a path below the
 *     Azure secret (`/<id>/azure/<secret>/x`) is answered as before and its
 *     event's path is cut to /<id>/azure, the secret nowhere in it
 *   4 Azure: an azure_config token, armed, an azure_profile at
 *     ~/.azure/sp.json (JSON, parsed); the fixture with a wrong path secret
 *     first (a probe), then posted to /<id>/azure/<secret>: a critical
 *     key_used from 198.51.100.7, linked; the same sign-in again records
 *     nothing
 *   5 one key, one place: deleting the AWS token while its breadcrumb is
 *     planted is 409 cloud_token_planted; both breadcrumbs retired, their
 *     files removed; a new aws_profile on the AWS token is refused
 *     cloud_token_in_use (its file was written), and so is a share serving
 *     it as a decoy file; a key a share serves is not planted either
 *     (cloud_token_in_use); a breadcrumb the agent refused before writing
 *     (exists_not_ours, the file there left as it was), once ended, frees
 *     its token: the same token is planted again; a cloud token whose
 *     breadcrumb is retired is hard deleted, its breadcrumb showing the
 *     token missing (the sweep reads that its stored file is gone)
 *   7 the throttle: thirteen verified uses on one token (twelve sources, the
 *     first one twice) page ten times: the first use from each of the first
 *     ten sources; the repeat and the eleventh and twelfth sources are
 *     throttled (KEY_USED_FORCED_PER_HOUR, apps/api/src/alerts/pipeline.ts);
 *     the ordinary throttle alone would page twice (the run's per-token
 *     ceiling), so the ten come from the key_used rule
 *   6 the sweep (run last; it stops the stack): each ingest secret is posted
 *     in a header, as a path segment and percent-encoded; then no ingest
 *     secret and no key secret (clear, UTF-16LE, hex, base64 at 3
 *     alignments; an ingest secret also percent-encoded) is in an API answer
 *     (incidents, each incident, the audit log, the routes the MCP server
 *     reads), a webhook request, the API's, gateway's or agent's log, the
 *     agent's state directory, the agent's requests, this output, or the
 *     SQLite database, WAL and shared-memory files read once the API has
 *     stopped. A key secret is expected in exactly two places: its planted
 *     file and the `sensors[n].config.content` of its breadcrumb's
 *     planted_credential sensor in the agent's heartbeat answers (and a
 *     decoy file a share serves for its token, check 5); a control finds it
 *     there, and every other part of those answers is searched. A's state
 *     directory must hold keys/host-writes.json (else the search looks at
 *     nothing); no webhook request says "undefined"; the hard-deleted
 *     token's breadcrumb has no stored content in the database (node:sqlite,
 *     read-only), a kept one has (the control)
 * Every line printed has this machine's host and login names masked, and a
 * name check fails the run when one is in the output, the logs, the agent's
 * state directory or the incidents.
 *
 * Not exercised: no AWS or Azure account is contacted, the provider events
 * are fixtures posted from loopback, and no Terraform is run (the last lines
 * say so).
 *
 * Isolation: as breadcrumbs.mjs (netns.mjs): a private user, network, mount
 * and UTS namespace, /run covered, names resolved from files only. Where no
 * namespace can be made it exits 2, F0_E2E_ALLOW_HOST_NET=1 or not.
 */
import { randomBytes, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, utimesSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { CLOUD_BODY_LIMIT } from "../../packages/shared/dist/cloud.js";
import { madeCloudKey, postCloudEvent } from "./lib.mjs";
import { MIN_NAME, enterPrivateNetns, foldAscii, nameForms, namesToSearch, verdict } from "./netns.mjs";
import { ROOT, configure, createStack, exited, freeTcpPort, freeUdpPort, sleep, stopChild, waitUntil } from "./stack.mjs";

const STARTED = Date.now();
const API_JS = join(ROOT, "apps/api/dist/server.js");
const GATEWAY_JS = join(ROOT, "apps/gateway/dist/server.js");
const AGENT_BIN = [
  join(ROOT, "agent/bin/f0-deception-agent"),
  join(ROOT, `agent/bin/f0-deception-agent-${process.platform}-${process.arch === "x64" ? "amd64" : process.arch}`),
].find((p) => existsSync(p));
const FIXTURES = join(ROOT, "packages/shared/test-vectors/cloud-events");

/** Agent A's host name: the namespace's. */
const NS_HOST = "ws01";
/** The gateway's base domain, and the https origin the modules name. */
const BASE_DOMAIN = "tokens.example.test";
const ORIGIN = `https://${BASE_DOMAIN}`;
/** The API's ordinary per-token alert ceiling for the run (F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE), below the key_used rule's 10. */
const ORDINARY_TOKEN_CEILING = 2;
/** The key_used rule's ceiling (KEY_USED_FORCED_PER_HOUR, apps/api/src/alerts/pipeline.ts). */
const KEY_USED_FORCED_PER_HOUR = 10;

// The order they run in: the sweep last, since it stops the stack.
const CHECKS = [
  [1, "AWS: a planted profile's key used, linked, alerted, recorded once", awsCheck],
  [2, "the same body without the secret, or with a wrong one: a probe", probeCheck],
  [3, "the gateway's limits: one byte over 256 KiB, 200 KiB read, five stalled bodies, a path below the secret", limitsCheck],
  [4, "Azure: a planted profile's key used, linked, recorded once", azureCheck],
  [5, "one key, one place: delete refused, retire, in use, a refused plant frees its token", onePlaceCheck],
  [7, "thirteen uses from twelve sources page ten times", throttleCheck],
  [6, "the sweep: no secret where it should not be", sweepCheck],
];

const CHECK_NUMBERS = CHECKS.map(([n]) => n);
const args = process.argv.slice(2);
const unknown = args.filter((a) => !CHECK_NUMBERS.includes(Number(a)));
if (unknown.length > 0) {
  console.error(`unknown check(s): ${unknown.join(" ")}; choose from ${[...CHECK_NUMBERS].sort().join(" ")}`);
  process.exit(2);
}
const selected = new Set(args.map(Number));
const wants = (n) => selected.size === 0 || selected.has(n);

for (const [what, path] of [["API", API_JS], ["gateway", GATEWAY_JS], ["agent", AGENT_BIN]]) {
  if (!path || !existsSync(path)) {
    console.error(`${what} build not found (${path ?? "agent/bin/"}): run pnpm build && make -C agent build`);
    process.exit(2);
  }
}

// ---------------------------------------------------------------- the namespace

const { outerNames } = await enterPrivateNetns({ script: fileURLToPath(import.meta.url), args, hostName: NS_HOST, allowHostNet: false });
const { NAMES, SHORT_NAMES } = namesToSearch(outerNames, [NS_HOST]);

// ---------------------------------------------------------------- secrets and output

const ADMIN = randomBytes(24).toString("hex");
const ENROLL = randomBytes(12).toString("hex");
const MASTER_KEY = randomBytes(32).toString("base64");
const INTERNAL = randomBytes(24).toString("hex");
const WEBHOOK_SECRET = randomBytes(24).toString("hex");
const RUN = randomBytes(4).toString("hex");
/** Every secret of the run: redacted from everything printed. */
const SECRETS = new Set([ADMIN, ENROLL, MASTER_KEY, INTERNAL, WEBHOOK_SECRET]);
/** The tokens' ingest secrets (from their modules) and their keys' secrets: what the sweep looks for. */
const INGEST = new Set();
const KEY_SECRETS = new Set();

/**
 * The byte forms a secret is looked for in: UTF-8, UTF-16LE, hex, and
 * base64 at each of the three byte alignments a longer encoded text can put
 * it at; an ingest secret also percent-encoded byte by byte (upper and
 * lower case), as it would be in a path.
 */
function secretForms(secret, { percent = false } = {}) {
  const forms = [];
  for (const raw of [Buffer.from(secret, "utf8"), Buffer.from(secret, "utf16le")]) {
    forms.push(raw, Buffer.from(raw.toString("hex")));
    for (const pad of [0, 1, 2]) {
      const b64 = Buffer.concat([Buffer.alloc(pad), raw]).toString("base64").replace(/=+$/, "");
      const start = [0, 2, 3][pad];
      const end = (pad + raw.length) % 3 === 0 ? b64.length : b64.length - 1;
      forms.push(Buffer.from(b64.slice(start, end)));
    }
  }
  if (percent) {
    const upper = percentAll(secret);
    forms.push(Buffer.from(upper), Buffer.from(upper.toLowerCase()));
  }
  return forms;
}
/** Every byte of `text` as %XX. */
const percentAll = (text) => [...Buffer.from(text, "utf8")].map((b) => `%${b.toString(16).toUpperCase().padStart(2, "0")}`).join("");

/** `text` without the run's secrets (as text, base64, hex, percent-encoded), the checkout's path as <repo>, this machine's names masked. */
function redact(text) {
  let out = String(text).split(ROOT).join("<repo>");
  for (const secret of [...SECRETS].sort((a, b) => b.length - a.length)) {
    const forms = [secret, Buffer.from(secret).toString("base64").replace(/=+$/, ""), Buffer.from(secret).toString("hex"), percentAll(secret)];
    for (const form of forms) out = out.split(form).join(`<redacted, ${secret.length} chars>`);
  }
  for (const name of NAMES) out = out.replace(new RegExp(name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), "<local name>");
  return out;
}
/** What was given to be printed, before redaction (the sweep searches it). */
const unredacted = [];
/** Everything printed, for the sweeps. */
const printed = [];
function emit(line, write) {
  const raw = String(line);
  unredacted.push(raw);
  const text = redact(raw);
  printed.push(text);
  write(text);
}
const say = (line) => emit(line, (t) => console.log(t));
const sayErr = (line) => emit(line, (t) => console.error(t));
/** At most `n` characters of `text` for a message, redacted before it is cut (a cut secret would escape redact). */
const clip = (text, n = 300) => redact(text).slice(0, n);

function assert(cond, message) {
  if (!cond) throw new Error(message);
}

// ---------------------------------------------------------------- the stack

configure({ printError: (err) => sayErr(err instanceof Error ? (err.stack ?? err.message) : String(err)) });
const RUN_DEADLINE_MS = 10 * 60_000;
setTimeout(() => {
  sayErr(`FAIL the run did not finish within ${RUN_DEADLINE_MS / 60_000} minutes`);
  process.exit(1);
}, RUN_DEADLINE_MS).unref();
const { dir: TMP, logs, startChild, readLog } = createStack("f0-cloud-");
const DB_PATH = join(TMP, "f0.db");
const A_HOME = join(TMP, "a-home");
mkdirSync(A_HOME);
const A_STATE = join(A_HOME, ".f0-deception");

const [API_PORT, HTTP_PORT, SMTP_PORT, SHARE_PORT, DNS_PORT] = await Promise.all([freeTcpPort(), freeTcpPort(), freeTcpPort(), freeTcpPort(), freeUdpPort()]);
const API = `http://127.0.0.1:${API_PORT}`;
const GATEWAY = `http://127.0.0.1:${HTTP_PORT}`;
const baseEnv = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: TMP, LANG: "C.UTF-8" };

const API_TIMEOUT_MS = 15_000;
/** Every API answer read (module downloads aside), for the sweep. */
const apiReads = [];

/** One API request as the admin; `{ status, body, text }`, never throws on a status; a 429 is waited out (three times). */
async function call(path, { method = "GET", body, record = true } = {}) {
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(`${API}${path}`, {
      method,
      headers: { authorization: `Bearer ${ADMIN}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(API_TIMEOUT_MS),
    });
    const text = await res.text();
    if (res.status === 429 && attempt < 3) {
      await sleep((Number(res.headers.get("retry-after")) || 5) * 1000 + 250);
      continue;
    }
    if (record) apiReads.push(text);
    let parsed = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      // not JSON
    }
    return { status: res.status, body: parsed, text };
  }
}

/** `call`, and the parsed body, or throws naming the status. */
async function api(path, init = {}) {
  const res = await call(path, init);
  if (res.status < 200 || res.status >= 300) throw new Error(`${init.method ?? "GET"} ${path}: ${res.status} ${clip(res.text)}`);
  return res.body;
}

/** The webhook receiver: every request (path, headers, raw body, JSON). */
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
    received.push({ path: req.url ?? "", headers: req.headers, raw, json });
    res.writeHead(200, { "content-type": "application/json" });
    res.end("{}");
  });
});

/**
 * The agent's way to the API: every request it makes is passed on as it is
 * and the answer passed back, both recorded (`agentTraffic`), so the sweep
 * sees exactly what the agent sent and received.
 */
const agentTraffic = [];
const proxy = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const sent = Buffer.concat(chunks);
    const headers = { ...req.headers, host: `127.0.0.1:${API_PORT}` };
    delete headers["accept-encoding"];
    const up = http.request({ host: "127.0.0.1", port: API_PORT, method: req.method, path: req.url, headers, agent: false }, (answer) => {
      const got = [];
      answer.on("data", (c) => got.push(c));
      answer.on("end", () => {
        const body = Buffer.concat(got);
        agentTraffic.push({ method: req.method ?? "", path: req.url ?? "", status: answer.statusCode ?? 0, sent, body });
        const out = { ...answer.headers, "content-length": String(body.length) };
        delete out["transfer-encoding"];
        res.writeHead(answer.statusCode ?? 502, out);
        res.end(body);
      });
    });
    up.on("error", () => {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    up.end(sent);
  });
});
for (const server of [receiver, proxy]) {
  await new Promise((done, fail) => {
    server.once("error", fail);
    server.listen(0, "127.0.0.1", done);
  });
  server.unref();
}
const RECEIVER = `http://127.0.0.1:${receiver.address().port}`;
const PROXY = `http://127.0.0.1:${proxy.address().port}`;

const state = {
  apiProc: null,
  gatewayProc: null,
  a: null, // { id, proc }
  channel: null,
  /** Every cloud breadcrumb planted: id -> { row, keySecret }. */
  crumbs: new Map(),
  /** Every cloud token made: id -> { provider, ingest, key, module }. */
  decoys: new Map(),
};

const agentRow = async (id) => (await api("/api/v1/agents")).find((a) => a.id === id);

async function setUp() {
  state.apiProc = startChild("api", process.execPath, [API_JS], {
    ...baseEnv,
    F0_DB_PATH: DB_PATH,
    F0_API_PORT: String(API_PORT),
    F0_ADMIN_TOKEN: ADMIN,
    F0_ENROLLMENT_TOKEN: ENROLL,
    F0_MASTER_KEY: MASTER_KEY,
    F0_INTERNAL_SECRET: INTERNAL,
    F0_TOKEN_DOMAINS: BASE_DOMAIN,
    F0_GATEWAY_ORIGIN: ORIGIN,
    // Breadcrumbs reach the agent on its next heartbeat.
    F0_AGENT_POLL_INTERVAL: "2",
    // The ordinary throttle alone pages twice a token a minute: check 7's ten
    // alerts come only from the key_used rule (alerts/pipeline.ts keyUsedForced).
    F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE: String(ORDINARY_TOKEN_CEILING),
  });
  await waitUntil("API up", 30_000, async () => {
    if (exited(state.apiProc)) throw new Error(`the API exited (${state.apiProc.exitCode ?? state.apiProc.signalCode})`);
    const res = await fetch(`${API}/api/v1/status`, { headers: { authorization: `Bearer ${ADMIN}` }, signal: AbortSignal.timeout(5_000) });
    return res.status === 200;
  }, 200);
  state.gatewayProc = startChild("gateway", process.execPath, [GATEWAY_JS], {
    ...baseEnv,
    F0_API_BASE_URL: API,
    F0_INTERNAL_SECRET: INTERNAL,
    F0_TOKEN_DOMAINS: BASE_DOMAIN,
    F0_GATEWAY_ORIGIN: ORIGIN,
    F0_GATEWAY_IP: "127.0.0.1",
    F0_HTTP_PORT: String(HTTP_PORT),
    F0_DNS_PORT: String(DNS_PORT),
    F0_SMTP_PORT: String(SMTP_PORT),
  });
  await waitUntil("gateway up", 30_000, async () => {
    if (exited(state.gatewayProc)) throw new Error(`the gateway exited (${state.gatewayProc.exitCode ?? state.gatewayProc.signalCode})`);
    // Any answer will do (an address that is not a base domain is 421).
    return (await fetch(`${GATEWAY}/`, { signal: AbortSignal.timeout(5_000) })).status > 0;
  }, 200);
  // Throttled, as a channel is by default: key_used is forced past it once per token and source.
  state.channel = await api("/api/v1/alert-channels", {
    method: "POST",
    body: { kind: "webhook", label: "cloud webhook", throttle: true, config: { url: `${RECEIVER}/hook`, secret: WEBHOOK_SECRET, signing: "hmac" } },
  });
  const aProc = startChild("agent-a", AGENT_BIN, ["--server", PROXY, "--enroll", ENROLL], { ...baseEnv, HOME: A_HOME });
  const a = await waitUntil("agent A enrolled", 20_000, async () => {
    if (exited(aProc)) throw new Error("agent A exited");
    return (await api("/api/v1/agents")).find((r) => r.hostname === NS_HOST);
  });
  state.a = { id: a.id, proc: aProc };
  // A plants nothing until its host writer has reported itself usable.
  await waitUntil("A's host writer ok", 30_000, async () => {
    if (exited(aProc)) throw new Error("agent A exited");
    return (await agentRow(a.id))?.hostWrites?.state === "ok";
  });
}

// ---------------------------------------------------------------- cloud decoys

/** Memoized steps several checks share. */
const memo = new Map();
const once = (key, fn) => {
  if (!memo.has(key)) memo.set(key, fn());
  return memo.get(key);
};

/**
 * A cloud token of `provider`, its module fetched (the ingest secret read
 * out of it) and armed with a key made now. Answers `{ id, provider,
 * ingest, key, module }`.
 */
async function makeDecoy(provider, label) {
  const type = provider === "aws" ? "aws_keys" : "azure_config";
  const token = await api("/api/v1/tokens", { method: "POST", body: { type, memo: `cloud ${label} ${RUN}` } });
  const mod = await call(`/api/v1/tokens/${token.id}/cloud/module`, { record: false });
  assert(mod.status === 200, `the ${type} module: ${mod.status} ${clip(mod.text)}`);
  const text = mod.text;
  let ingest;
  if (provider === "aws") {
    assert(text.includes(`"${ORIGIN}/${token.id}/aws"`), `the AWS module does not name ${ORIGIN}/${token.id}/aws`);
    ingest = /key\s*=\s*"x-api-key"\s*\r?\n\s*value\s*=\s*"([A-Za-z0-9._~-]{16,256})"/.exec(text)?.[1];
    assert(ingest, "the AWS module sets no x-api-key header value");
  } else {
    const prefix = `${ORIGIN}/${token.id}/azure/`.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
    ingest = new RegExp(`service_uri\\s*=\\s*"${prefix}([A-Za-z0-9._~-]{16,256})"`).exec(text)?.[1];
    assert(ingest, `the Azure module names no ${ORIGIN}/${token.id}/azure/<secret> webhook`);
  }
  SECRETS.add(ingest);
  INGEST.add(ingest);
  const key = madeCloudKey(provider);
  SECRETS.add(key.pasted);
  KEY_SECRETS.add(key.pasted);
  const armed = await api(`/api/v1/tokens/${token.id}/cloud/arm`, { method: "POST", body: key.body });
  assert(armed.state === "armed" && armed.keyId === key.keyId, `arming answered ${clip(JSON.stringify(armed))}`);
  const decoy = { id: token.id, provider, ingest, key, module: text };
  state.decoys.set(token.id, decoy);
  return decoy;
}
const awsDecoy = () => once("aws", () => makeDecoy("aws", "aws"));
const azureDecoy = () => once("azure", () => makeDecoy("azure", "azure"));

/** A breadcrumb as listed now. */
async function crumbNow(id) {
  const row = (await api(`/api/v1/breadcrumbs?agent=${state.a.id}`)).find((c) => c.id === id);
  assert(row, `breadcrumb ${id} is not listed`);
  return row;
}

/** Waits until breadcrumb `id` is in one of `states`; answers its row. */
async function crumbIn(id, states, ms = 45_000) {
  let last = null;
  try {
    return await waitUntil(`breadcrumb ${id} ${states.join(" or ")}`, ms, async () => {
      last = await crumbNow(id);
      return states.includes(last.state) ? last : null;
    });
  } catch (err) {
    throw new Error(`${err.message}; it is ${last?.state ?? "unknown"}${last?.stateError ? ` (${clip(last.stateError, 200)})` : ""}`);
  }
}

/** The plant request: `{ status, body, text }`. */
const plantCall = (kind, path, decoy, profile) =>
  call(`/api/v1/agents/${state.a.id}/breadcrumbs`, {
    method: "POST",
    body: { kind, path, cloudTokenId: decoy.id, ...(profile === undefined ? {} : { profile }) },
  });

/** Plants a cloud breadcrumb of `decoy`'s key on A at `path`; answers the API's row. */
async function plant(kind, path, decoy) {
  const res = await plantCall(kind, path, decoy);
  assert(res.status === 201, `the plant at ${rel(path)}: ${res.status} ${clip(res.text)}`);
  const row = res.body;
  assert(row.state === "pending" && row.path === path && row.kind === kind && row.cloud?.tokenId === decoy.id, `the plant answered ${clip(JSON.stringify(row))}`);
  state.crumbs.set(row.id, { row, keySecret: decoy.key.pasted });
  return row;
}

/** Plants and waits until the agent has written it; answers the row. */
async function plantAndWait(kind, path, decoy) {
  const row = await plant(kind, path, decoy);
  return crumbIn(row.id, ["planted"]);
}

const awsCrumb = () => once("aws-crumb", async () => plantAndWait("aws_profile", join(A_HOME, ".aws", "credentials"), await awsDecoy()));
const azureCrumb = () => once("azure-crumb", async () => plantAndWait("azure_profile", join(A_HOME, ".azure", "sp.json"), await azureDecoy()));

// ---------------------------------------------------------------- events and incidents

const AWS_FIXTURE = JSON.parse(readFileSync(join(FIXTURES, "aws-cloudtrail-api-call.json"), "utf8"));
const AZURE_FIXTURE = JSON.parse(readFileSync(join(FIXTURES, "azure-log-alert-v2.json"), "utf8"));
/** CloudTrail's time form: seconds, Z. */
const cloudTime = (ms = Date.now()) => new Date(ms).toISOString().replace(/\.\d+Z$/, "Z");

/** The AWS fixture as the armed key's call: its key id, now, `eventId` (the fixture's own by default), `sourceIp`. */
function awsEvent(decoy, { eventId = AWS_FIXTURE.detail.eventID, sourceIp = AWS_FIXTURE.detail.sourceIPAddress } = {}) {
  const body = structuredClone(AWS_FIXTURE);
  const now = cloudTime();
  body.time = now;
  body.detail.eventTime = now;
  body.detail.eventID = eventId;
  body.detail.sourceIPAddress = sourceIp;
  body.detail.userIdentity.accessKeyId = decoy.key.keyId;
  return body;
}

/** The Azure fixture as the armed service principal's sign-in at `at`. */
function azureEvent(decoy, at) {
  const body = structuredClone(AZURE_FIXTURE);
  body.data.essentials.firedDateTime = new Date().toISOString();
  for (const condition of body.data.alertContext.condition.allOf) {
    for (const d of condition.dimensions) {
      if (d.name === "AppId") d.value = decoy.key.keyId;
      if (d.name === "CreatedDateTime") d.value = at;
    }
  }
  return body;
}

let uaCount = 0;
/** A user agent no other post of the run has: each incident is found by the post that made it. */
const nextUa = () => `cloud-e2e/${RUN}/${++uaCount}`;

/** POSTs `body` to the gateway at `path` with a new user agent; answers `{ status, text, ua }`. */
async function post(path, body, headers = {}) {
  const ua = nextUa();
  const res = await postCloudEvent(path, body, { "user-agent": ua, ...headers }, { gateway: GATEWAY, host: BASE_DOMAIN });
  return { ...res, ua };
}

/** The incidents of `tokenId`, newest first. */
const incidentsOf = async (tokenId) => api(`/api/v1/incidents?token_id=${tokenId}&limit=500`);
const uaOf = (i) => i.event?.http?.userAgent;

/** Waits for the incident the post with user agent `ua` made on `tokenId`. */
function incidentOf(tokenId, ua, what, ms = 30_000) {
  return waitUntil(what, ms, async () => (await incidentsOf(tokenId)).find((i) => uaOf(i) === ua));
}

/**
 * Waits until the gateway has forwarded what was posted before: a probe
 * posted now is recorded, and a second more has passed (the gateway
 * forwards a few events at once, so order is not promised).
 */
async function settled(decoy) {
  const marker = await post(`/${decoy.id}/${decoy.provider}`, { marker: true });
  await incidentOf(decoy.id, marker.ua, "the marker probe");
  await sleep(1_500);
}

const detailOf = (i) => i.event?.detail ?? {};

/** Asserts a key_used incident: critical, matched, from `source`, the key matching, forwarded by 127.0.0.1, the path cut. */
function assertKeyUsed(incident, decoy, source, what) {
  const d = detailOf(incident);
  assert(incident.severity === "critical", `${what}: the incident is ${incident.severity}, not critical`);
  assert(d.event === "key_used" && d.secret === "matched", `${what}: detail.event ${d.event}, detail.secret ${d.secret}`);
  assert(incident.sourceIp === source && incident.event.sourceIp === source, `${what}: source ${incident.sourceIp} (event ${incident.event.sourceIp}), not ${source}`);
  assert(d.cloud?.keyMatches === true, `${what}: keyMatches ${d.cloud?.keyMatches}`);
  assert(d.cloud?.forwarder === "127.0.0.1", `${what}: forwarder ${d.cloud?.forwarder}`);
  assert(d.cloud?.body === "read", `${what}: body ${d.cloud?.body}`);
  assert(incident.event.http?.path === `/${decoy.id}/${decoy.provider}`, `${what}: the stored path is ${clip(incident.event.http?.path ?? "")}`);
  assert(!("cloud_secret" in d), `${what}: the stored detail holds cloud_secret`);
}

/** Asserts a probe: low, the verdict `secret`, from 127.0.0.1, no link. */
function assertProbe(incident, secret, what) {
  const d = detailOf(incident);
  assert(incident.severity === "low", `${what}: the probe is ${incident.severity}, not low`);
  assert(d.event === "probe" && d.secret === secret, `${what}: detail.event ${d.event}, detail.secret ${d.secret}, want probe and ${secret}`);
  assert(incident.sourceIp === "127.0.0.1", `${what}: source ${incident.sourceIp}, not the sender's 127.0.0.1`);
  assert(incident.breadcrumb === null || incident.breadcrumb === undefined, `${what}: a probe is linked: ${clip(JSON.stringify(incident.breadcrumb))}`);
  assert(!("cloud_secret" in d), `${what}: the stored detail holds cloud_secret`);
}

/** Asserts the incident's link to cloud breadcrumb `crumb`. */
function assertKeyLink(incident, crumb, what) {
  const b = incident.breadcrumb;
  assert(b, `${what}: the incident has no breadcrumb`);
  const want = { id: crumb.id, kind: crumb.kind, match: "key", proof: "cloud_key", confidence: "confirmed", ambiguous: false, onTarget: true, state: "planted" };
  for (const [k, v] of Object.entries(want)) assert(b[k] === v, `${what}: breadcrumb.${k} is ${JSON.stringify(b[k])}, want ${JSON.stringify(v)}`);
  assert(b.plantedOn?.agentId === state.a.id && b.plantedOn?.hostname === NS_HOST, `${what}: plantedOn ${JSON.stringify(b.plantedOn)}`);
}

/** The webhook alert for `incidentId`, once it has come. */
const alertFor = (incidentId, what) =>
  waitUntil(what, 20_000, () => received.find((r) => r.path === "/hook" && r.json?.kind === "incident" && r.json?.incidentId === incidentId));

// ---------------------------------------------------------------- files

const mode = (path) => statSync(path).mode & 0o777;
const rel = (path) => (path.startsWith(`${TMP}/`) ? path.slice(TMP.length + 1) : path);
const snapshot = (path) => ({ bytes: readFileSync(path), mtimeNs: statSync(path, { bigint: true }).mtimeNs });

/** Asserts a planted file: there, mode 0600; answers its text. */
function plantedText(path) {
  assert(existsSync(path), `${rel(path)} is not on A's disk`);
  const m = mode(path);
  assert(m === 0o600, `${rel(path)} has mode ${m.toString(8)}, not 600`);
  return readFileSync(path, "utf8");
}

/** An INI file as the AWS CLI reads one: section name -> { key: value }. */
function readIni(text) {
  const out = new Map();
  let section = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue;
    const head = /^\[\s*([^\]]+?)\s*\]$/.exec(line);
    if (head) {
      section = head[1];
      out.set(section, {});
      continue;
    }
    const kv = /^([^=]+?)\s*=\s*(.*)$/.exec(line);
    if (kv && section !== null) out.get(section)[kv[1].trim()] = kv[2].trim();
  }
  return out;
}

/** Asserts `path` is an AWS credentials file with `profile`'s section holding `decoy`'s key. */
function assertAwsFile(path, profile, decoy) {
  const ini = readIni(plantedText(path));
  const section = ini.get(profile);
  assert(section, `${rel(path)} has no [${profile}] section (it has ${[...ini.keys()].map((s) => `[${s}]`).join(", ")})`);
  assert(section.aws_access_key_id === decoy.key.keyId, `[${profile}] names key id ${clip(section.aws_access_key_id ?? "none")}, not the armed one`);
  assert(section.aws_secret_access_key === decoy.key.pasted, `[${profile}]'s aws_secret_access_key is not the armed key's secret`);
  // Every planted profile names its region: one without would stand out.
  assert(/^[a-z]{2}(-[a-z]+)+-\d+$/.test(section.region ?? ""), `[${profile}] has region ${JSON.stringify(section.region ?? null)}`);
  return ini;
}

// ---------------------------------------------------------------- checks

/** 1. AWS: refusals, the plant, a probe then the verified use, linked and alerted, then the same event once more. */
async function awsCheck() {
  const decoy = await awsDecoy();
  assert(decoy.module.includes('"x-api-key"'), "the AWS module does not name the x-api-key header");
  const listed = async () => (await api(`/api/v1/breadcrumbs?agent=${state.a.id}`)).length;
  const before = await listed();

  // ~/.aws/config: the AWS CLI's own configuration; the console never writes it.
  const configPath = join(A_HOME, ".aws", "config");
  const config = await plantCall("aws_profile", configPath, decoy);
  assert(config.status === 400 && config.body?.error === "path_refused", `a plant at .aws/config: ${config.status} ${clip(config.text)}`);
  // Nor anything in ~/.aws/cli (its aliases run commands).
  const aliasPath = join(A_HOME, ".aws", "cli", "alias");
  const alias = await plantCall("aws_profile", aliasPath, decoy);
  assert(alias.status === 400 && alias.body?.error === "path_refused", `a plant at .aws/cli/alias: ${alias.status} ${clip(alias.text)}`);
  // A decoy profile is never `default`.
  const bakPath = join(A_HOME, ".aws", "credentials.bak");
  const named = await plantCall("aws_profile", bakPath, decoy, "default");
  assert(
    named.status === 400 && named.body?.error === "invalid_request" && /default/.test(named.body?.message ?? ""),
    `profile default: ${named.status} ${clip(named.text)}`,
  );
  assert((await listed()) === before, "a refused plant was listed");

  const crumb = await awsCrumb();
  assert(crumb.hostname === NS_HOST && crumb.cloud?.provider === "aws" && crumb.cloud?.keyId === decoy.key.keyId, `the breadcrumb: ${clip(JSON.stringify(crumb))}`);
  assertAwsFile(crumb.path, crumb.username, decoy);
  assert(![configPath, aliasPath, bakPath].some((p) => existsSync(p)), "a file was written at a refused plant's path");

  // A probe with the event's id first: it must not keep the verified event out.
  const path = `/${decoy.id}/aws`;
  const body = awsEvent(decoy);
  const probe = await post(path, body);
  assert(probe.status === 200, `the probe was answered ${probe.status}`);
  assertProbe(await incidentOf(decoy.id, probe.ua, "the probe"), "absent", "the probe");

  const used = await post(path, body, { "x-api-key": decoy.ingest });
  assert(used.status === 200, `the verified event was answered ${used.status}`);
  const incident = await incidentOf(decoy.id, used.ua, "the key_used incident");
  assertKeyUsed(incident, decoy, "203.0.113.10", "key_used");
  assert(detailOf(incident).cloud?.aws?.eventId === body.detail.eventID, "the key_used names another event id");
  assert(Math.abs(Date.parse(incident.seenAt) - Date.parse(body.detail.eventTime)) < 1_000, `seenAt ${incident.seenAt} is not the event's time ${body.detail.eventTime}`);
  assertKeyLink(incident, crumb, "key_used");
  const one = await api(`/api/v1/incidents/${incident.id}`);
  assert(JSON.stringify(one.breadcrumb) === JSON.stringify(incident.breadcrumb) && one.throttled === false, `the incident's own read: ${clip(JSON.stringify({ b: one.breadcrumb, t: one.throttled }))}`);

  const hook = await alertFor(incident.id, "the webhook alert for the key_used");
  assert(hook.json.severity === "critical", `the alert's severity is ${hook.json.severity}`);
  assert(
    JSON.stringify(hook.json.breadcrumb) === JSON.stringify(incident.breadcrumb),
    `the alert's breadcrumb ${clip(JSON.stringify(hook.json.breadcrumb))} is not the incident's`,
  );

  // The same CloudTrail event again (EventBridge retries): nothing more is recorded.
  const again = await post(path, body, { "x-api-key": decoy.ingest });
  assert(again.status === 200, `the repeated event was answered ${again.status}`);
  await settled(decoy);
  const rows = await incidentsOf(decoy.id);
  assert(!rows.some((i) => uaOf(i) === again.ua), "the repeated verified event made a second incident");
  const sameId = rows.filter((i) => detailOf(i).event === "key_used" && detailOf(i).cloud?.aws?.eventId === body.detail.eventID);
  assert(sameId.length === 1, `${sameId.length} key_used incidents carry the event's id`);

  // A call the event names no address for (a service's): the source is not stated, never the text.
  const internal = await post(path, awsEvent(decoy, { eventId: randomUUID(), sourceIp: "AWS Internal" }), { "x-api-key": decoy.ingest });
  const unstated = await incidentOf(decoy.id, internal.ua, "the key_used with no stated address");
  assert(detailOf(unstated).event === "key_used" && unstated.severity === "critical", `the call with no address: ${detailOf(unstated).event} ${unstated.severity}`);
  assert(unstated.sourceIp === null && unstated.event.sourceIp === undefined, `its source is ${JSON.stringify(unstated.sourceIp)} (event ${JSON.stringify(unstated.event.sourceIp)})`);
  const unstatedHook = await alertFor(unstated.id, "the webhook alert for the key_used with no address");
  assert(!unstatedHook.raw.toString("utf8").includes("undefined"), "the alert of a call with no stated address says undefined");
  // The event's own text stays in its detail as a fact; the alert's address field is left out, never that text.
  assert(unstatedHook.json.sourceIp === undefined || unstatedHook.json.sourceIp === null, `the alert's sourceIp is ${JSON.stringify(unstatedHook.json.sourceIp)}`);
  return (
    `.aws/config and .aws/cli/alias: 400 path_refused; profile default: 400 invalid_request; ${rel(crumb.path)} mode 600, ` +
    `[${crumb.username}] holds the armed key and a region; ` +
    `probe first: low; with x-api-key: incident ${incident.id} critical key_used from 203.0.113.10, keyMatches, linked to ` +
    `${crumb.id} (aws_profile, key, cloud_key, planted on ${NS_HOST}); the alert carries the same link; the same eventID again: no new incident; ` +
    `sourceIPAddress "AWS Internal": key_used with no source, its alert without "undefined"`
  );
}

/** 2. Without the secret, and with a wrong one of the right length: low probes from the sender. */
async function probeCheck() {
  const decoy = await awsDecoy();
  const body = awsEvent(decoy, { eventId: randomUUID() });
  const none = await post(`/${decoy.id}/aws`, body);
  const noSecret = await incidentOf(decoy.id, none.ua, "the probe without x-api-key");
  assertProbe(noSecret, "absent", "no x-api-key");
  assert(detailOf(noSecret).cloud?.body === "read" && detailOf(noSecret).cloud?.keyMatches === undefined, `the probe's cloud: ${clip(JSON.stringify(detailOf(noSecret).cloud))}`);
  let wrongSecret = randomBytes(decoy.ingest.length).toString("base64url").slice(0, decoy.ingest.length);
  if (wrongSecret === decoy.ingest) wrongSecret = `${decoy.ingest.slice(0, -1)}${decoy.ingest.endsWith("A") ? "B" : "A"}`;
  SECRETS.add(wrongSecret);
  const wrong = await post(`/${decoy.id}/aws`, body, { "x-api-key": wrongSecret });
  const wrongIncident = await incidentOf(decoy.id, wrong.ua, "the probe with a wrong x-api-key");
  assertProbe(wrongIncident, "wrong", "a wrong x-api-key");
  return `no x-api-key: incident ${noSecret.id} low probe, secret absent, from 127.0.0.1, no link; a wrong one of ${decoy.ingest.length} chars: ${wrongIncident.id} low probe, secret wrong`;
}

/** Opens a POST to `path` that declares `length` bytes and sends a few: the gateway waits for the rest. */
function stalledPost(path, ua, length = 2_000) {
  return new Promise((done, fail) => {
    const socket = net.connect(HTTP_PORT, "127.0.0.1", () => {
      socket.write(
        `POST ${path} HTTP/1.1\r\nHost: ${BASE_DOMAIN}\r\nContent-Type: application/json\r\nUser-Agent: ${ua}\r\nContent-Length: ${length}\r\n\r\n{"detail":`,
      );
      done(socket);
    });
    socket.on("error", (err) => fail(err));
  });
}

/** 3. One byte over the cap: 413, too_large; 200 KiB is read; four stalled bodies and the fifth is 503; a path below the Azure secret is cut. */
async function limitsCheck() {
  const decoy = await awsDecoy();
  const path = `/${decoy.id}/aws`;
  const big = await post(path, Buffer.alloc(CLOUD_BODY_LIMIT + 1, 0x20));
  assert(big.status === 413, `a body of ${CLOUD_BODY_LIMIT} + 1 bytes was answered ${big.status}`);
  const tooLarge = await incidentOf(decoy.id, big.ua, "the over-cap body's probe");
  assertProbe(tooLarge, "absent", "over the cap");
  assert(detailOf(tooLarge).cloud?.body === "too_large", `the over-cap body's event says body ${detailOf(tooLarge).cloud?.body}`);

  // A thief who pads the event of their own call cannot strip its facts: 200 KiB is read whole.
  const padded = awsEvent(decoy, { eventId: randomUUID(), sourceIp: "203.0.113.77" });
  const size = Buffer.byteLength(JSON.stringify(padded));
  padded.detail.requestParameters = { filler: "x".repeat(200 * 1024 - size - 40) };
  const paddedBytes = Buffer.byteLength(JSON.stringify(padded));
  assert(paddedBytes > 199 * 1024 && paddedBytes <= 200 * 1024, `the padded body is ${paddedBytes} bytes`);
  const heavy = await post(path, padded, { "x-api-key": decoy.ingest });
  assert(heavy.status === 200, `a 200 KiB body was answered ${heavy.status}`);
  const heavyIncident = await incidentOf(decoy.id, heavy.ua, "the 200 KiB body's key_used");
  assertKeyUsed(heavyIncident, decoy, "203.0.113.77", "200 KiB");
  assert(JSON.stringify(heavyIncident).length < 16 * 1024, "the padding was kept in the incident");

  // Four bodies held open from one source take its slots: the fifth is turned away unread.
  // Until the four are held a fifth is read (and answered 200): tried again until 503 or the deadline.
  const sockets = [];
  let fifth;
  let tries = 0;
  try {
    for (let i = 0; i < 4; i++) sockets.push(await stalledPost(path, nextUa()));
    const deadline = Date.now() + 10_000;
    for (;;) {
      tries++;
      fifth = await post(path, awsEvent(decoy, { eventId: randomUUID() }));
      if (fifth.status === 503 || Date.now() > deadline) break;
      await sleep(200);
    }
  } finally {
    for (const s of sockets) s.destroy();
  }
  assert(fifth.status === 503, `the fifth body from one source was answered ${fifth.status}, not 503, after ${tries} tries`);
  const turnedAway = await incidentOf(decoy.id, fifth.ua, "the fifth body's probe");
  assert(detailOf(turnedAway).cloud?.body === "incomplete", `the fifth body's event says body ${detailOf(turnedAway).cloud?.body}`);
  await sleep(500);
  const after = await post(path, awsEvent(decoy, { eventId: randomUUID() }));
  assert(after.status === 200, `once the stalled bodies went, a body was answered ${after.status}`);
  const readAgain = await incidentOf(decoy.id, after.ua, "the body after the stalled ones");
  assert(detailOf(readAgain).cloud?.body === "read", `the body after the stalled ones says ${detailOf(readAgain).cloud?.body}`);

  // A segment after the Azure secret: not a cloud path, answered as before, the path cut at the provider.
  const azure = await azureDecoy();
  const below = await post(`/${azure.id}/azure/${azure.ingest}/x`, azureEvent(azure, new Date().toISOString()));
  assert(below.status === 200, `a path below the secret was answered ${below.status}`);
  const cut = await incidentOf(azure.id, below.ua, "the event of a path below the secret");
  assertProbe(cut, "absent", "a path below the secret");
  assert(cut.event.http?.path === `/${azure.id}/azure`, `its stored path is ${clip(cut.event.http?.path ?? "")}`);
  assert(!JSON.stringify(cut).includes(azure.ingest), "the event of a path below the secret holds the secret");
  return (
    `${CLOUD_BODY_LIMIT} + 1 bytes: 413, incident ${tooLarge.id} probe, body too_large; ${paddedBytes} bytes with the secret: ` +
    `key_used from 203.0.113.77, the padding not kept; four stalled bodies held, the fifth 503 (try ${tries}, body incomplete), ` +
    `a body after them 200 and read; /<id>/azure/<secret>/x: 200, a probe whose path is /<id>/azure, the secret nowhere in it`
  );
}

/** 4. Azure: the planted JSON file; a probe with a wrong path secret, the verified sign-in, linked; the same sign-in again. */
async function azureCheck() {
  const decoy = await azureDecoy();
  const crumb = await azureCrumb();
  const file = JSON.parse(plantedText(crumb.path));
  assert(file.appId === decoy.key.keyId && file.password === decoy.key.pasted && file.tenant === decoy.key.body.tenantId, `${rel(crumb.path)} does not hold the armed service principal`);
  assert(crumb.cloud?.provider === "azure" && crumb.hostname === NS_HOST, `the breadcrumb: ${clip(JSON.stringify(crumb))}`);

  const signIn = new Date(Date.now() - 60_000).toISOString();
  const body = azureEvent(decoy, signIn);
  let wrong = randomBytes(48).toString("base64url").slice(0, decoy.ingest.length);
  if (wrong === decoy.ingest) wrong = `${wrong.slice(0, -1)}x`;
  SECRETS.add(wrong);
  const probe = await post(`/${decoy.id}/azure/${wrong}`, body);
  assertProbe(await incidentOf(decoy.id, probe.ua, "the probe with a wrong path secret"), "wrong", "a wrong path secret");

  const used = await post(`/${decoy.id}/azure/${decoy.ingest}`, body);
  assert(used.status === 200, `the verified sign-in was answered ${used.status}`);
  const incident = await incidentOf(decoy.id, used.ua, "the key_used incident");
  assertKeyUsed(incident, decoy, "198.51.100.7", "key_used");
  assert(detailOf(incident).cloud?.azure?.appId === decoy.key.keyId, "the key_used names another app id");
  assert(Math.abs(Date.parse(incident.seenAt) - Date.parse(signIn)) < 1_000, `seenAt ${incident.seenAt} is not the sign-in's ${signIn}`);
  assertKeyLink(incident, crumb, "Azure key_used");
  const hook = await alertFor(incident.id, "the webhook alert for the Azure key_used");
  assert(JSON.stringify(hook.json.breadcrumb) === JSON.stringify(incident.breadcrumb), "the Azure alert's breadcrumb is not the incident's");

  // Azure posts each sign-in twice by design: the second records nothing.
  const again = await post(`/${decoy.id}/azure/${decoy.ingest}`, azureEvent(decoy, signIn));
  assert(again.status === 200, `the repeated sign-in was answered ${again.status}`);
  await settled(decoy);
  const rows = await incidentsOf(decoy.id);
  assert(!rows.some((i) => uaOf(i) === again.ua), "the repeated sign-in made a second incident");
  assert(rows.filter((i) => detailOf(i).event === "key_used").length === 1, "more than one key_used for one sign-in");
  return (
    `${rel(crumb.path)} mode 600, JSON with the armed appId, tenant and secret; a wrong path secret: low probe, secret wrong; ` +
    `/<id>/azure/<secret>: incident ${incident.id} critical key_used from 198.51.100.7, keyMatches, linked to ${crumb.id} ` +
    `(azure_profile, planted on ${NS_HOST}), the alert carries it; the same sign-in again: no new incident`
  );
}

/** Saves agent A's sensors as one disabled smb share serving `decoy`'s credentials file: the API's answer. */
async function saveShare(decoy) {
  return call(`/api/v1/agents/${state.a.id}/sensors`, {
    method: "PUT",
    body: {
      sensors: [{ kind: "smb", enabled: false, config: { port: SHARE_PORT, share: "Finance", files: [{ name: "aws-keys.csv", token_id: decoy.id }] } }],
      sensorsVersion: await sensorsVersionOfA(),
    },
  });
}

/** Agent A's sensorsVersion (the fleet summary): a sensor save names the version it was made from. */
async function sensorsVersionOfA() {
  return (await api("/api/v1/agents?view=summary")).find((r) => r.id === state.a.id).sensorsVersion;
}

/** 5. Delete refused while planted; retire; a written file holds its token; a share and a breadcrumb never share a key; a refused one frees it; a delete clears. */
async function onePlaceCheck() {
  const aws = await awsDecoy();
  const awsBc = await awsCrumb();
  const azBc = await azureCrumb();
  const del = await call(`/api/v1/tokens/${aws.id}?hard=true`, { method: "DELETE" });
  assert(del.status === 409 && del.body?.error === "cloud_token_planted", `deleting the planted AWS token: ${del.status} ${clip(del.text)}`);
  assert((await call(`/api/v1/tokens/${aws.id}`)).status === 200, "the AWS token is gone after a refused delete");

  for (const crumb of [awsBc, azBc]) {
    const asked = await api(`/api/v1/breadcrumbs/${crumb.id}/retire`, { method: "POST" });
    assert(asked.state === "retiring", `the retire of ${crumb.kind} answered ${asked.state}`);
  }
  for (const crumb of [awsBc, azBc]) {
    const done = await crumbIn(crumb.id, ["retired", "retire_refused"]);
    assert(done.state === "retired", `${crumb.kind} is ${done.state}: ${clip(done.stateError ?? "")}`);
    assert(!existsSync(crumb.path), `${rel(crumb.path)} is still on A's disk`);
  }
  // Its file was written: the key may have been copied, so the token stays held.
  const held = await plantCall("aws_profile", join(A_HOME, ".aws", "credentials.bak"), aws);
  assert(held.status === 409 && held.body?.error === "cloud_token_in_use", `a second plant of the retired key: ${held.status} ${clip(held.text)}`);
  // Nor served as a share's decoy file.
  const shared = await saveShare(aws);
  assert(shared.status === 409 && shared.body?.error === "cloud_token_in_use", `a share serving the held key: ${shared.status} ${clip(shared.text)}`);
  // A key a share serves is not planted.
  const served = await makeDecoy("aws", "served");
  const serving = await saveShare(served);
  assert(serving.status === 200, `a share serving a new key: ${serving.status} ${clip(serving.text)}`);
  const plantServed = await plantCall("aws_profile", join(A_HOME, ".aws", "credentials.backup"), served);
  assert(plantServed.status === 409 && plantServed.body?.error === "cloud_token_in_use", `a plant of a served key: ${plantServed.status} ${clip(plantServed.text)}`);
  await api(`/api/v1/agents/${state.a.id}/sensors`, { method: "PUT", body: { sensors: [], sensorsVersion: await sensorsVersionOfA() } });

  // Refused before it was written: once ended, its token is free.
  const fresh = await makeDecoy("aws", "refused first");
  const theirs = join(A_HOME, ".aws", "credentials.old");
  writeFileSync(theirs, `[work]\nregion = us-east-1\n# theirs ${RUN}\n`, { mode: 0o644 });
  const old = new Date(Date.now() - 5 * 86_400_000);
  utimesSync(theirs, old, old);
  const theirsBefore = snapshot(theirs);
  const refused = await plant("aws_profile", theirs, fresh);
  const seen = await crumbIn(refused.id, ["refused", "planted"]);
  assert(seen.state === "refused" && String(seen.stateError).includes("exists_not_ours"), `over their file: ${seen.state} ${clip(seen.stateError ?? "")}`);
  await api(`/api/v1/breadcrumbs/${refused.id}/retire`, { method: "POST" });
  let ended = await crumbIn(refused.id, ["retired", "retire_refused"]);
  if (ended.state === "retire_refused") {
    const abandoned = await api(`/api/v1/breadcrumbs/${refused.id}/abandon`, { method: "POST" });
    ended = abandoned.breadcrumb;
  }
  assert(["retired", "abandoned"].includes(ended?.state), `the refused breadcrumb ended ${ended?.state}`);
  const theirsAfter = snapshot(theirs);
  assert(theirsAfter.bytes.equals(theirsBefore.bytes) && theirsAfter.mtimeNs === theirsBefore.mtimeNs && mode(theirs) === 0o644, "their file changed");
  const again = await plantAndWait("aws_profile", join(A_HOME, ".aws", "credentials.prev"), fresh);
  assertAwsFile(again.path, again.username, fresh);

  // A cloud token whose breadcrumbs are all final may be deleted; its key leaves their stored files (read in the sweep).
  const gone = await makeDecoy("aws", "deleted");
  const goneCrumb = await plantAndWait("aws_profile", join(A_HOME, ".aws", "credentials.save"), gone);
  await api(`/api/v1/breadcrumbs/${goneCrumb.id}/retire`, { method: "POST" });
  assert((await crumbIn(goneCrumb.id, ["retired", "retire_refused"])).state === "retired", "the breadcrumb of the token to delete was not retired");
  const deleted = await api(`/api/v1/tokens/${gone.id}?hard=true`, { method: "DELETE" });
  assert(deleted.deleted === "hard", `the hard delete answered ${clip(JSON.stringify(deleted))}`);
  assert((await call(`/api/v1/tokens/${gone.id}`)).status === 404, "the deleted token is still there");
  const orphan = await crumbNow(goneCrumb.id);
  assert(orphan.cloud?.status === "missing", `the breadcrumb of the deleted token shows its token ${orphan.cloud?.status}`);
  state.deletedToken = gone.id;
  state.contentCleared = goneCrumb.id;
  state.contentKept = awsBc.id;
  return (
    `hard delete of the planted AWS token: 409 cloud_token_planted, the token kept; both retired, their files gone; ` +
    `the retired key planted again: 409 cloud_token_in_use, served by a share: 409 cloud_token_in_use; a key a share serves ` +
    `planted: 409 cloud_token_in_use; a new key over their file: refused exists_not_ours, ` +
    `then ${ended.state}, their file unchanged; the same key at ${rel(again.path)}: planted, it holds the key; ` +
    `a token whose breadcrumb is retired: hard deleted, its breadcrumb's cloud token missing`
  );
}

/**
 * 7. Thirteen verified uses, twelve sources: ten alerts, one per source, up
 * to the key_used rule's ceiling. The ordinary throttle alone would let
 * ORDINARY_TOKEN_CEILING through (the API runs with it).
 */
async function throttleCheck() {
  const decoy = await makeDecoy("aws", "throttle");
  const sources = Array.from({ length: 12 }, (_, i) => `203.0.113.${101 + i}`);
  // The first source twice, then each other once; each recorded before the next is sent, so the order is known.
  const plan = [sources[0], sources[0], ...sources.slice(1)];
  const made = [];
  for (const [n, source] of plan.entries()) {
    const sent = await post(`/${decoy.id}/aws`, awsEvent(decoy, { eventId: randomUUID(), sourceIp: source }), { "x-api-key": decoy.ingest });
    assert(sent.status === 200, `use ${n + 1} was answered ${sent.status}`);
    const incident = await waitUntil(`use ${n + 1}'s incident`, 30_000, async () => (await incidentsOf(decoy.id)).find((i) => uaOf(i) === sent.ua), 200);
    assertKeyUsed(incident, decoy, source, `use ${n + 1}`);
    made.push(await api(`/api/v1/incidents/${incident.id}`));
  }
  const throttled = made.map((i) => i.throttled);
  // Use 1 (first source) alerts; use 2 (the same source) does not; uses 3 to 11 (sources 2 to 10) alert; 12 and 13 do not.
  const want = plan.map((_, n) => n !== 1 && n < 11);
  for (const [n, alerted] of want.entries()) {
    assert(throttled[n] === !alerted, `use ${n + 1} (from ${plan[n]}) is ${throttled[n] ? "" : "not "}throttled`);
  }
  const alertedIds = new Set(made.filter((i) => !i.throttled).map((i) => i.id));
  const alerts = () => received.filter((r) => r.json?.kind === "incident" && r.json?.tokenId === decoy.id);
  await waitUntil("ten webhook alerts", 20_000, () => alerts().length >= KEY_USED_FORCED_PER_HOUR);
  await sleep(3_000);
  const got = alerts();
  assert(got.length === KEY_USED_FORCED_PER_HOUR, `${got.length} webhook alerts for the token, not ${KEY_USED_FORCED_PER_HOUR}`);
  assert(got.every((r) => alertedIds.has(r.json.incidentId)), "an alert names an incident marked throttled");
  return (
    `13 key_used (sources .101-.112, .101 twice): ${alertedIds.size} alerted, one per source, with the ordinary ceiling at ` +
    `${ORDINARY_TOKEN_CEILING} a token a minute; the repeat and the 11th and 12th sources throttled; ${got.length} webhook alerts`
  );
}

// ---------------------------------------------------------------- the sweep

/** Every regular file under `dir` (no symbolic link followed): [path, bytes], at most 16 MiB each. */
function filesUnder(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...filesUnder(p));
    else if (entry.isFile()) out.push([p, readFileSync(p).subarray(0, 16 << 20)]);
  }
  return out;
}

/** The run's secrets the sweep looks for, each with its forms. */
const sweepSecrets = () => [
  ...[...INGEST].map((s) => ({ what: "an ingest secret", secret: s, forms: secretForms(s, { percent: true }) })),
  ...[...KEY_SECRETS].map((s) => ({ what: "a key secret", secret: s, forms: secretForms(s) })),
];
const holds = (source, forms) => {
  const raw = Buffer.isBuffer(source) ? source : Buffer.from(String(source), "utf8");
  return forms.some((f) => raw.includes(f));
};

/**
 * An agent answer with the places a cloud key is expected taken out: each
 * cloud breadcrumb's planted_credential content (`contents: [{ crumbId,
 * content }]`) and each decoy file a sensor serves for a cloud token of the
 * run (`served: [{ tokenId, content }]`, check 5's share); `rest` is the
 * answer's text without them (the raw text when it is not JSON).
 */
function splitExpected(body) {
  let json;
  try {
    json = JSON.parse(body.toString("utf8"));
  } catch {
    return { rest: body, contents: [] };
  }
  const contents = [];
  const served = [];
  if (json && Array.isArray(json.sensors)) {
    for (const s of json.sensors) {
      const id = s?.config?.breadcrumb_id;
      if (s?.kind === "planted_credential" && typeof id === "string" && state.crumbs.has(id) && typeof s.config.content === "string") {
        contents.push({ crumbId: id, content: s.config.content });
        s.config.content = "<expected>";
      }
      for (const f of Array.isArray(s?.config?.files) ? s.config.files : []) {
        if (typeof f?.artifact_of !== "string" || !state.decoys.has(f.artifact_of)) continue;
        served.push({ tokenId: f.artifact_of, content: Buffer.concat([Buffer.from(f.text ?? ""), Buffer.from(f.data ?? "", "base64")]) });
        f.text = f.data = "<expected>";
      }
    }
  }
  return { rest: Buffer.from(JSON.stringify(json)), contents, served };
}

/** 6. Each ingest secret in its three forms; then every place is searched, the database once the API has stopped. */
async function sweepCheck() {
  const aws = await awsDecoy();
  const azure = await azureDecoy();
  // The three forms an ingest secret is presented in: a header, a path segment, percent-encoded.
  const forms = [
    [aws, `/${aws.id}/aws`, { "x-api-key": aws.ingest }, awsEvent(aws, { eventId: randomUUID(), sourceIp: "203.0.113.10" })],
    [aws, `/${aws.id}/aws/${aws.ingest}`, {}, awsEvent(aws, { eventId: randomUUID() })],
    [aws, `/${aws.id}/aws`, { "x-api-key": percentAll(aws.ingest) }, awsEvent(aws, { eventId: randomUUID() })],
    [azure, `/${azure.id}/azure/${azure.ingest}`, {}, azureEvent(azure, new Date().toISOString())],
    [azure, `/${azure.id}/azure/${percentAll(azure.ingest)}`, {}, azureEvent(azure, new Date().toISOString())],
  ];
  for (const [decoy, path, headers, body] of forms) {
    const sent = await post(path, body, headers);
    assert(sent.status === 200, `${clip(path, 30)}…: ${sent.status}`);
    await incidentOf(decoy.id, sent.ua, "a secret form's incident");
  }

  // The reads an operator and the MCP server make, whole.
  for (const path of ["/api/v1/incidents?limit=500", "/api/v1/incidents?limit=50", "/api/v1/breadcrumbs", "/api/v1/agents", "/api/v1/tokens", "/api/v1/alert-channels"]) {
    await api(path);
  }
  for (const id of state.decoys.keys()) if (id !== state.deletedToken) await api(`/api/v1/tokens/${id}`);
  const all = await api("/api/v1/incidents?limit=500");
  for (const i of all) await api(`/api/v1/incidents/${i.id}`);
  let audits = 0;
  for (let before = null, pages = 0; pages < 50; pages++) {
    const page = await api(`/api/v1/audit?limit=200${before ? `&before=${before}` : ""}`);
    audits += page.entries.length;
    if (!page.nextBefore) break;
    before = page.nextBefore;
  }
  // For the name check, which runs after the stack has stopped.
  state.nameIncidents = JSON.stringify(all);

  // The stack stops; the database is read once the API has closed it.
  for (const proc of [state.a.proc, state.gatewayProc, state.apiProc]) await stopChild(proc);
  const dbFiles = [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`].filter((p) => existsSync(p));

  const failures = [];
  const secrets = sweepSecrets();
  // Controls: each secret is found where it is known to be.
  const plantedNow = [...state.crumbs.values()].map(({ row }) => row.path).filter((p) => existsSync(p));
  const plantedBytes = Buffer.concat(plantedNow.map((p) => readFileSync(p)));
  const keysInFiles = [...KEY_SECRETS].filter((s) => holds(plantedBytes, secretForms(s))).length;
  if (plantedNow.length > 0 && keysInFiles === 0) failures.push(`the search found no key secret in the ${plantedNow.length} planted files, which hold them`);
  for (const decoy of state.decoys.values()) {
    if (!holds(decoy.module, secretForms(decoy.ingest))) failures.push(`the search did not find token ${decoy.id}'s ingest secret in its module`);
  }

  // The agent's answers: a key secret only in its own breadcrumb's content.
  const answersRest = [];
  let carried = 0;
  let servedFiles = 0;
  for (const t of agentTraffic) {
    const { rest, contents, served } = splitExpected(t.body);
    answersRest.push(rest);
    for (const { tokenId, content } of served) {
      servedFiles++;
      const own = state.decoys.get(tokenId).key.pasted;
      for (const s of secrets) {
        if (s.secret !== own && holds(content, s.forms)) failures.push(`a decoy file of token ${tokenId} holds ${s.what} not its own`);
      }
    }
    for (const { crumbId, content } of contents) {
      const own = state.crumbs.get(crumbId).keySecret;
      if (holds(content, secretForms(own))) carried++;
      else failures.push(`breadcrumb ${crumbId}'s delivered content does not hold its key`);
      for (const s of secrets) {
        if (s.secret !== own && holds(content, s.forms)) failures.push(`breadcrumb ${crumbId}'s delivered content holds ${s.what} not its own`);
      }
    }
  }
  if (state.crumbs.size > 0 && carried === 0) failures.push("no heartbeat answer carried a cloud breadcrumb's content: the control found nothing");

  const sources = [
    ["the API answers", apiReads.join("\n")],
    ["the webhook requests", Buffer.concat(received.flatMap((r) => [Buffer.from(`${r.path}\n${JSON.stringify(r.headers)}\n`), r.raw]))],
    ["the agent's requests", Buffer.concat(agentTraffic.map((t) => Buffer.concat([Buffer.from(`${t.method} ${t.path}\n`), t.sent])))],
    ["the agent's answers (its breadcrumbs' contents aside)", Buffer.concat(answersRest)],
    ["the printed output", printed.join("\n")],
    ["the text given to be printed, before redaction", unredacted.join("\n")],
  ];
  for (const logName of logs.keys()) sources.push([`the ${logName} log`, readLog(logName)]);
  const stateFiles = existsSync(A_STATE) ? filesUnder(A_STATE) : [];
  // A wrong path would make this part of the search pass on nothing.
  if (!stateFiles.some(([p]) => p.endsWith(join("keys", "host-writes.json")))) {
    failures.push(`A's state directory ${rel(A_STATE)} holds ${stateFiles.length} files and no keys/host-writes.json: the search is not looking at it`);
  }
  for (const [p, bytes] of stateFiles) sources.push([`agent A's ${p.slice(A_HOME.length + 1)}`, bytes]);
  for (const p of dbFiles) sources.push([`the database file ${p.slice(TMP.length + 1)}`, readFileSync(p)]);
  for (const [where, source] of sources) {
    for (const s of secrets) if (holds(source, s.forms)) failures.push(`${s.what} in ${where}`);
  }
  const undefinedHooks = received.filter((r) => r.raw.toString("utf8").includes("undefined")).length;
  if (undefinedHooks > 0) failures.push(`${undefinedHooks} webhook request(s) say "undefined"`);

  // A hard-deleted cloud token's breadcrumbs keep no file (check 5); another retired one still does (the control).
  let contentNote = "no cloud token was hard deleted (check 5 did not run)";
  if (state.contentCleared) {
    const db = new DatabaseSync(DB_PATH, { readOnly: true });
    try {
      const contentOf = (id) => db.prepare("SELECT content FROM breadcrumbs WHERE id = ?").get(id)?.content;
      const cleared = contentOf(state.contentCleared);
      const kept = contentOf(state.contentKept);
      if (cleared !== null) failures.push(`the deleted token's breadcrumb ${state.contentCleared} still has stored content`);
      if (typeof kept !== "string" || kept.length === 0) failures.push(`the control breadcrumb ${state.contentKept} has no stored content: the read proves nothing`);
      contentNote = `the deleted token's breadcrumb has no stored content (null), a retired one of a kept token still has its sealed file`;
    } finally {
      db.close();
    }
  }
  assert(failures.length === 0, [...new Set(failures)].join("; "));
  return (
    `${INGEST.size} ingest secrets (each also posted in a header, a path segment and percent-encoded) and ${KEY_SECRETS.size} key secrets ` +
    `are in none of ${apiReads.length} API answers (${all.length} incidents read one by one, ${audits} audit rows, the MCP reads), ` +
    `${received.length} webhook requests, the logs of ${[...logs.keys()].join(", ")}, the ${stateFiles.length} files of A's state directory, ` +
    `${agentTraffic.length} agent requests, this output, or ${dbFiles.map((p) => p.slice(TMP.length + 1)).join(", ")} read after the API stopped; ` +
    `each key secret is where it is expected and nowhere else: its planted file (${plantedNow.length} still on A hold ${keysInFiles}) and ` +
    `sensors[n].config.content of its breadcrumb in the agent's heartbeat answers (${carried} times), or a decoy file a share serves for ` +
    `its token (${servedFiles} delivered); each ingest secret is found in its module; no webhook says "undefined"; ${contentNote}`
  );
}

// ---------------------------------------------------------------- run

say(
  `cloud checks: namespace (host ${NS_HOST}, loopback only, /run covered, names from files); API :${API_PORT}, gateway HTTP :${HTTP_PORT} ` +
    `(${BASE_DOMAIN}), agent A through a proxy; temp directory ${TMP}`,
);

let setupError = null;
const toRun = CHECKS.filter(([n]) => wants(n));
try {
  if (toRun.length > 0) {
    await setUp();
    say(`stack up: agent A ${state.a.id} (${NS_HOST}), webhook channel ${state.channel.id} (throttled)`);
  }
} catch (err) {
  setupError = err instanceof Error ? err.message : String(err);
}

let passed = 0;
let ran = 0;
for (const [n, name, fn] of toRun) {
  ran++;
  if (setupError) {
    say(`FAIL ${n} ${name} — setup failed: ${setupError}`);
    continue;
  }
  const t0 = Date.now();
  try {
    say(`PASS ${n} ${name} — ${await fn()} (${((Date.now() - t0) / 1000).toFixed(0)} s)`);
    passed++;
  } catch (err) {
    say(`FAIL ${n} ${name} — ${err instanceof Error ? err.message : String(err)}`);
  }
}

const lastLines = (text, k = 15) => text.trimEnd().split("\n").slice(-k).join("\n");
if (passed < ran) {
  for (const logName of logs.keys()) sayErr(`\n--- last lines of ${logName} log ---\n${lastLines(readLog(logName))}`);
}

// The name check: incidents, logs, the agent's state directory and everything printed.
const leaks = [];
if (NAMES.length > 0) {
  const nameSources = [["the printed output", printed.join("\n")]];
  for (const logName of logs.keys()) nameSources.push([`the ${logName} log`, readLog(logName).split(ROOT).join("<repo>")]);
  if (existsSync(A_STATE)) for (const [p, bytes] of filesUnder(A_STATE)) nameSources.push([`agent A's ${p.slice(A_HOME.length + 1)}`, bytes]);
  if (state.nameIncidents) nameSources.push(["the incidents", state.nameIncidents]);
  else if (!setupError && state.apiProc && !exited(state.apiProc)) {
    try {
      nameSources.push(["the incidents", JSON.stringify(await api("/api/v1/incidents?limit=500"))]);
    } catch {
      leaks.push("the incidents (unread)");
    }
  }
  const forms = NAMES.map((name) => [name.length, nameForms(name)]);
  for (const [where, source] of nameSources) {
    const raw = Buffer.isBuffer(source) ? source : Buffer.from(source, "utf8");
    const folded = foldAscii(raw);
    for (const [length, list] of forms) {
      if (list.some(([needle, fold]) => (fold ? folded : raw).includes(needle))) leaks.push(`${where} (a name of ${length} chars)`);
    }
  }
}
const shortNote = SHORT_NAMES > 0 ? `; ${SHORT_NAMES} name(s) under ${MIN_NAME} chars not searched for` : "";
say(
  leaks.length > 0
    ? `FAIL names — this machine's host or login name is in ${leaks.join("; ")}${shortNote}`
    : `names: none of this machine's ${NAMES.length} host and login names in the incidents, the logs, A's state directory or this output${shortNote}`,
);
say(
  "not exercised: no AWS or Azure account was contacted; the provider events are documented fixtures posted from loopback " +
    "with the headers and paths the providers would use; no Terraform was run (the modules were read as text)",
);
say(`(${((Date.now() - STARTED) / 1000).toFixed(0)} s)`);
const { line: lastLine, code } = verdict({ passed, ran, skipped: 0, clean: leaks.length === 0 });
say(lastLine);
process.exit(code);
