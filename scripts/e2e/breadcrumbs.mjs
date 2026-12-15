/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * f0_hpot e2e: a breadcrumb planted by one agent names itself when its
 * credential is used against another agent's honeypot.
 *
 * Self-contained, like honeypots.mjs: it starts the built API (an admin
 * token, an enrollment token and a master key made for the run,
 * F0_AGENT_POLL_INTERVAL=2), a local webhook receiver on 127.0.0.1 with a
 * webhook channel sending to it, and two built agents:
 *   A, the workstation (host ws01, the namespace's own name), HOME
 *     <tmp>/a-home: the breadcrumbs are planted on it;
 *   B, the honeypot host (host srv02, in a second UTS namespace made with
 *     `unshare -u`, since enrollment refuses a second agent of one host
 *     name), HOME <tmp>/b-home: it runs an ssh, an smb (share Finance) and
 *     an rdp sensor, the breadcrumbs' targets.
 * The breadcrumbs name 127.0.0.1 as their target host (`targetHost`), so
 * the clients run here reach B's sensors on the namespace's loopback.
 * However it ends, every child it started is killed by process id or group
 * and the temp directory removed (stack.mjs, watchdog.mjs); the run inside
 * the namespace also stops when the process that started it is gone. An API
 * request that takes over 15 s fails, and so does a run that takes over 10
 * minutes. It never prints a secret it generated or was given (a revealed
 * password joins the redaction set before anything is printed), nor this
 * machine's host or login name.
 *
 *   pnpm build && make -C agent build && node scripts/e2e/breadcrumbs.mjs
 *   node scripts/e2e/breadcrumbs.mjs 1 4     # only some checks (1-11; anything else exits 2)
 *
 * Checks (a check whose client is not on PATH prints SKIP and does not fail
 * the run, unless F0_E2E_REQUIRE_CLIENTS=1 makes it a FAIL; the last line is
 * "<passed> of <run> passed, <skipped> skipped" and the exit code is 1 when
 * a check that ran failed, a sweep found something, or no check ran):
 *   1 ssh_config: planted 0600 with the user and the password; real
 *     `ssh -F <the file> <its Host alias>`: B's credential_attempt is
 *     critical, linked to the breadcrumb (password proof, planted on ws01);
 *     the webhook alert carries the same link
 *   2 credentials_note read by hand (a small parser), then smbclient with
 *     what it says: B's ntlm_credentials is critical, an ntlm proof
 *   3 deployments are create-only: over a file the agent did not write,
 *     failed exists_not_ours and the file unchanged; over identical bytes,
 *     done already_present; /etc is 400 path_refused; the manifest
 *   4 retire: check 1's file removed (retiring, then retired); a changed
 *     file is left (retire_refused, changed), then abandoned, still left
 *   5 the retired ssh_config's credential used again: still critical, the
 *     link says retired
 *   6 rdp: the .rdp file opened with xfreerdp3 (it carries no password) is
 *     a likely link by user name, not critical; a note's password over
 *     xfreerdp3 is an ntlm proof, critical
 *   7 a script, run as planted under bash with the real clients on PATH:
 *     its smbclient is an ntlm proof, critical
 *   8 a wrong password with a planted user name is likely, not critical; a
 *     stranger's name and password are linked to nothing
 *   9 cat of a planted file is one bait read on its own token; a line
 *     appended is one modification naming changed_since_written, the
 *     breadcrumb refused, the change left as it is; the planted bytes put
 *     back, it is planted again with no new incident
 *  10 a file already at the path: the agent refuses (exists_not_ours), its
 *     bytes and mtime unchanged
 *  11 a viewer key lists breadcrumbs but cannot plant, retire, abandon or
 *     reveal; the admin's reveal gives the password the file holds and is
 *     audited without it
 * After the checks, two sweeps fail the run when they find anything:
 *   - passwords: every breadcrumb password of the run (revealed at the end
 *     for any not revealed yet) and every password typed in a check, in
 *     clear, UTF-16LE, hex and base64 (at each of the three byte
 *     alignments), in every API answer read (reveals aside), the API's and
 *     both agents' logs, every file of both agents' state directories
 *     (keys, manifest, spool), every request the receiver got, this output
 *     and every text given to be printed before its redaction (a password
 *     field's value is redacted from all output, as is every secret known);
 *     a control first finds them in the planted files, which hold them;
 *   - names: this machine's host and login names (as seen before entering
 *     the namespace) as honeypots.mjs searches for them, in the incidents
 *     of the run, the logs, both agents' state directories, the clients'
 *     output and this output. Every line printed has them masked as well.
 *
 * Isolation: as honeypots.mjs (netns.mjs): a private user, network, mount
 * and UTS namespace, /run covered, names resolved from files only.
 * Everything listens on the namespace's loopback, which nothing outside can
 * reach. Where no namespace can be made it exits 2, F0_E2E_ALLOW_HOST_NET=1
 * or not: agent B needs a UTS namespace of its own, and the runner would
 * have to be named as agent A.
 */
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  appendFileSync,
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  statSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import net from "node:net";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MIN_NAME, SBIN, enterPrivateNetns, foldAscii, missingClients, nameForms, namesToSearch, onPath, verdict } from "./netns.mjs";
import { ROOT, configure, createStack, exited, freeTcpPort, guard, killTree, sleep, waitUntil } from "./stack.mjs";

const STARTED = Date.now();
const API_JS = join(ROOT, "apps/api/dist/server.js");
// `make -C agent build` writes bin/f0-deception-agent; `make release` the per-platform names.
const AGENT_BIN = [
  join(ROOT, "agent/bin/f0-deception-agent"),
  join(ROOT, `agent/bin/f0-deception-agent-${process.platform}-${process.arch === "x64" ? "amd64" : process.arch}`),
].find((p) => existsSync(p));

/** Agent A's host name: the namespace's. */
const NS_HOST = "ws01";
/** Agent B's host name, in a UTS namespace of its own. */
const B_HOST = "srv02";

const CHECKS = [
  [1, "ssh_config used with ssh -F against B's ssh sensor", ["ssh"], sshConfigCheck],
  [2, "credentials_note read by hand, used with smbclient against B's share", ["smbclient"], noteSmbCheck],
  [3, "deployments are create-only", [], deployCheck],
  [4, "retire: an unchanged file removed, a changed one left and abandoned", [], retireCheck],
  [5, "a retired breadcrumb's credential still names it", ["ssh"], retiredUseCheck],
  [6, "rdp: the .rdp file with xfreerdp3 (likely), a note's password (ntlm)", ["xfreerdp3"], rdpCheck],
  [7, "a planted script run under bash", ["bash", "smbclient"], scriptCheck],
  [8, "a wrong password, and a stranger, over ssh", ["ssh"], wrongPasswordCheck],
  [9, "cat of a planted file, then a change to it", ["cat"], baitCheck],
  [10, "a file already at the path is never written over", [], existingFileCheck],
  [11, "a viewer key; the admin's reveal and its audit row", [], accessCheck],
];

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

for (const [what, path] of [["API", API_JS], ["agent", AGENT_BIN]]) {
  if (!path || !existsSync(path)) {
    console.error(`${what} build not found (${path ?? "agent/bin/"}): run pnpm build && make -C agent build`);
    process.exit(2);
  }
}

// ---------------------------------------------------------------- the namespace

// Agent B needs a UTS namespace of its own and the runner would have to be
// named as agent A: this script never runs on the host's network.
const { outerNames } = await enterPrivateNetns({
  script: fileURLToPath(import.meta.url),
  args,
  hostName: NS_HOST,
  otherHostNames: [B_HOST],
  allowHostNet: false,
});
const { NAMES, SHORT_NAMES } = namesToSearch(outerNames, [NS_HOST, B_HOST]);

// ---------------------------------------------------------------- secrets and output

/** Letters and digits only: nothing a shell or a URL would treat specially. */
function alnum(length) {
  let out = "";
  while (out.length < length) out += randomBytes(length).toString("base64").replace(/[^A-Za-z0-9]/g, "");
  return out.slice(0, length);
}

const ADMIN = randomBytes(24).toString("hex");
const ENROLL = randomBytes(12).toString("hex");
const MASTER_KEY = randomBytes(32).toString("base64");
const WEBHOOK_SECRET = alnum(32);
const RUN = randomBytes(4).toString("hex");
/** Every secret of the run: redacted from everything printed. Access keys and revealed passwords join as they appear. */
const SECRETS = new Set([ADMIN, ENROLL, MASTER_KEY, WEBHOOK_SECRET]);
/** Every password of the run (breadcrumbs' and typed ones): the password sweep looks for each. */
const PASSWORDS = new Set();
const addPassword = (p) => {
  SECRETS.add(p);
  PASSWORDS.add(p);
  return p;
};

/**
 * `text` without the run's secrets (as text, base64 and hex; a password
 * also in every form the sweep looks for, passwordForms), without the value
 * of any "password" field, with the checkout's own path as <repo> and this
 * machine's names masked.
 */
function redact(text) {
  let out = String(text).split(ROOT).join("<repo>");
  // A password field's value, whoever's it is (an answer that should not have held one, say).
  out = out.replace(/("password"\s*:\s*)"(?:[^"\\]|\\.)*"/gi, '$1"<redacted>"');
  // Longest first, so a secret that holds another is replaced whole.
  for (const secret of [...SECRETS].sort((a, b) => b.length - a.length)) {
    const forms = [secret, Buffer.from(secret).toString("base64").replace(/=+$/, ""), Buffer.from(secret).toString("hex")];
    if (PASSWORDS.has(secret)) forms.push(...passwordForms(secret).map((f) => f.toString("latin1")));
    for (const form of forms) out = out.split(form).join(`<redacted, ${secret.length} chars>`);
  }
  for (const name of NAMES) out = out.replace(new RegExp(name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), "<local name>");
  return out;
}
/**
 * What was given to be printed, before redaction: every line say() and
 * sayErr() print, and the text each clip() in them was cut from. The
 * password sweep searches it, so a password that redaction hid from the
 * output (an unrevealed one in a password field, say) still fails the run.
 */
const unredacted = [];
/** clip()'s cuts not yet printed: cut -> the text it was cut from (a message is built whether or not it is printed). */
const cutFrom = new Map();
/** At most `n` characters of `text` for a message, redacted before it is cut (a cut secret would escape redact). */
const clip = (text, n = 300) => {
  const cut = redact(text).slice(0, n);
  if (cut.length >= 8 && cutFrom.size < 10_000) cutFrom.set(cut, String(text));
  return cut;
};
/** Everything printed, for the sweeps. */
const printed = [];
function emit(line, write) {
  const raw = String(line);
  unredacted.push(raw);
  for (const [cut, source] of cutFrom) {
    if (raw.includes(cut)) {
      unredacted.push(source);
      cutFrom.delete(cut);
    }
  }
  const text = redact(raw);
  printed.push(text);
  write(text);
}
const say = (line) => emit(line, (t) => console.log(t));
const sayErr = (line) => emit(line, (t) => console.error(t));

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
const { dir: TMP, logs, startChild, readLog } = createStack("f0-breadcrumbs-");
const DB_PATH = join(TMP, "f0.db");
const A_HOME = join(TMP, "a-home");
const B_HOME = join(TMP, "b-home");
const WORK = join(TMP, "work"); // the clients' working directory
const CLIENT_HOME = join(TMP, "client-home");
for (const d of [A_HOME, B_HOME, WORK, CLIENT_HOME]) mkdirSync(d);
const A_KEYS = join(A_HOME, ".f0-deception", "keys");

const [API_PORT, SSH_PORT, SMB_PORT, RDP_PORT] = await Promise.all([freeTcpPort(), freeTcpPort(), freeTcpPort(), freeTcpPort()]);
const API = `http://127.0.0.1:${API_PORT}`;

// A clean environment: nothing from the caller's shell (F0_* or otherwise) leaks in.
const baseEnv = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: TMP, LANG: "C.UTF-8" };

/** How long one API request may take, its body included. */
const API_TIMEOUT_MS = 15_000;
/** Every API answer read (reveals aside), for the password sweep. */
const apiReads = [];

/**
 * One API request. `key` is the bearer (the admin token by default).
 * Answers `{ status, body, text }`; never throws on a status. A 429 is
 * waited out and tried again (three times).
 */
async function call(path, { method = "GET", body, key = ADMIN, record = true } = {}) {
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(`${API}${path}`, {
      method,
      headers: { authorization: `Bearer ${key}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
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
await new Promise((done, fail) => {
  receiver.once("error", fail);
  receiver.listen(0, "127.0.0.1", done);
});
receiver.unref();
const RECEIVER = `http://127.0.0.1:${receiver.address().port}`;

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
function bannerOf(port, ms = 2_000) {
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
  a: null, // { id, proc }
  b: null, // { id, proc, tokens: { ssh, smb, rdp } }
  viewer: null, // { id, key }
  channel: null,
  /** Every breadcrumb planted: id -> row as planted. */
  crumbs: new Map(),
  /** The breadcrumbs the agent reported planted (their files hold their passwords). */
  planted: new Set(),
  /** Breadcrumb id -> its revealed password. */
  revealed: new Map(),
};

/** Agent A: started directly, with the namespace's host name. */
function startAgentA() {
  return startChild("agent-a", AGENT_BIN, ["--server", API, "--enroll", ENROLL], { ...baseEnv, HOME: A_HOME });
}

/**
 * Agent B: in a UTS namespace of its own named srv02 (`unshare -u`, inside
 * the run's user namespace).
 * unshare and sh exec in place, so the process started is the agent.
 */
function startAgentB() {
  const unshare = onPath("unshare", SBIN);
  const sh = onPath("sh", SBIN);
  const hostnameBin = onPath("hostname", SBIN);
  if (!unshare || !sh || !hostnameBin) throw new Error("agent B needs unshare, sh and hostname");
  return startChild(
    "agent-b",
    unshare,
    ["-u", sh, "-c", `"$0" ${B_HOST} && exec "$@"`, hostnameBin, AGENT_BIN, "--server", API, "--enroll", ENROLL],
    { ...baseEnv, HOME: B_HOME },
  );
}

const agentRow = async (id) => (await api("/api/v1/agents")).find((a) => a.id === id);

async function setUp() {
  const apiProc = startChild("api", process.execPath, [API_JS], {
    ...baseEnv,
    F0_DB_PATH: DB_PATH,
    F0_API_PORT: String(API_PORT),
    F0_ADMIN_TOKEN: ADMIN,
    F0_ENROLLMENT_TOKEN: ENROLL,
    F0_MASTER_KEY: MASTER_KEY,
    // Sensors and breadcrumbs reach the agents on their next heartbeat.
    F0_AGENT_POLL_INTERVAL: "2",
  });
  await waitUntil("API up", 30_000, async () => {
    if (exited(apiProc)) throw new Error(`the API exited (${apiProc.exitCode ?? apiProc.signalCode})`);
    const res = await fetch(`${API}/api/v1/status`, { headers: { authorization: `Bearer ${ADMIN}` }, signal: AbortSignal.timeout(5_000) });
    return res.status === 200;
  }, 200);
  const viewer = await api("/api/v1/auth/keys", { method: "POST", body: { label: `breadcrumbs viewer ${RUN}`, role: "viewer" } });
  SECRETS.add(viewer.key);
  state.viewer = { id: viewer.id, key: viewer.key };
  // Throttling off: every incident is sent at once, not folded into a digest.
  state.channel = await api("/api/v1/alert-channels", {
    method: "POST",
    body: { kind: "webhook", label: "breadcrumbs webhook", throttle: false, config: { url: `${RECEIVER}/hook`, secret: WEBHOOK_SECRET, signing: "hmac" } },
  });

  // One at a time: each enrolls under its own host name.
  const aProc = startAgentA();
  const a = await waitUntil("agent A enrolled", 20_000, async () => {
    if (exited(aProc)) throw new Error("agent A exited");
    return (await api("/api/v1/agents")).find((r) => r.hostname === NS_HOST);
  });
  state.a = { id: a.id, proc: aProc };
  const bProc = startAgentB();
  const b = await waitUntil("agent B enrolled", 20_000, async () => {
    if (exited(bProc)) throw new Error(`agent B exited (${bProc.exitCode ?? bProc.signalCode})`);
    return (await api("/api/v1/agents")).find((r) => r.hostname === B_HOST);
  });
  state.b = { id: b.id, proc: bProc, tokens: {} };

  // A save names the version it was made from (the fleet summary has it).
  const { sensorsVersion } = (await api("/api/v1/agents?view=summary")).find((r) => r.id === b.id);
  await api(`/api/v1/agents/${b.id}/sensors`, {
    method: "PUT",
    body: {
      sensorsVersion,
      sensors: [
        { kind: "ssh", enabled: true, config: { port: SSH_PORT } },
        { kind: "smb", enabled: true, config: { port: SMB_PORT, share: "Finance", files: [{ name: "budget.txt", text: `budget ${RUN}\n` }] } },
        { kind: "rdp", enabled: true, config: { port: RDP_PORT } },
      ],
    },
  });
  const row = await agentRow(b.id);
  for (const kind of ["ssh", "smb", "rdp"]) {
    state.b.tokens[kind] = row.sensors.find((s) => s.kind === kind)?.config.token_id;
    assert(state.b.tokens[kind], `B's ${kind} sensor was saved without a token`);
  }
  await waitUntil("B's sensors listening", 60_000, async () => {
    if (exited(bProc)) throw new Error("agent B exited");
    return (await tcpOpen(RDP_PORT)) && (await tcpOpen(SMB_PORT)) && (await bannerOf(SSH_PORT)).startsWith("SSH-");
  });
  // A plants nothing until its host writer has reported itself usable.
  await waitUntil("A's host writer ok", 30_000, async () => {
    if (exited(aProc)) throw new Error("agent A exited");
    return (await agentRow(a.id))?.hostWrites?.state === "ok";
  });
  writeFileSync(ASKPASS, `#!/bin/sh\nprintf '%s\\n' "$F0_BREADCRUMBS_SSH_PASSWORD"\n`);
  chmodSync(ASKPASS, 0o700);
}

// ---------------------------------------------------------------- breadcrumbs and incidents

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

/**
 * Plants a breadcrumb of `kind` on A at `path`, for B's `target` sensor,
 * naming 127.0.0.1 as its host; answers the API's row.
 */
async function plant(kind, path, target) {
  const row = await api(`/api/v1/agents/${state.a.id}/breadcrumbs`, {
    method: "POST",
    body: { kind, path, target: { agentId: state.b.id, tokenId: state.b.tokens[target] }, targetHost: "127.0.0.1" },
  });
  assert(row.state === "pending" && row.path === path && row.kind === kind, `the plant answered ${clip(JSON.stringify(row))}`);
  state.crumbs.set(row.id, row);
  return row;
}

/** Plants and waits until the agent runs it; answers the row. */
async function plantAndWait(kind, path, target) {
  const row = await plant(kind, path, target);
  const planted = await crumbIn(row.id, ["planted"]);
  state.planted.add(row.id);
  return planted;
}

/** The breadcrumb's password, by the admin's reveal (it joins the redaction set first). */
async function reveal(id) {
  if (state.revealed.has(id)) return state.revealed.get(id);
  const res = await call(`/api/v1/breadcrumbs/${id}/reveal`, { method: "POST", record: false });
  assert(res.status === 200 && typeof res.body?.password === "string", `reveal ${id}: ${res.status} ${clip(res.text)}`);
  addPassword(res.body.password);
  state.revealed.set(id, res.body.password);
  return res.body.password;
}

/** Memoized plants several checks share. */
const memo = new Map();
const once = (key, fn) => {
  if (!memo.has(key)) memo.set(key, fn());
  return memo.get(key);
};
const sshConfigCrumb = () => once("ssh_config", () => plantAndWait("ssh_config", join(A_HOME, ".ssh", "config.old"), "ssh"));
const smbNoteCrumb = () => once("note-smb", () => plantAndWait("credentials_note", join(A_HOME, "notes", "logins.txt"), "smb"));
/** Retires the ssh_config breadcrumb (check 4, check 5); answers the rows seen: as answered, and once retired. */
const retireSshConfig = () =>
  once("retire-ssh_config", async () => {
    const crumb = await sshConfigCrumb();
    const answered = await api(`/api/v1/breadcrumbs/${crumb.id}/retire`, { method: "POST" });
    const retired = await crumbIn(crumb.id, ["retired", "retire_refused"]);
    return { crumb, answered, retired };
  });

/** The incidents of `tokenId`, oldest first. */
async function incidentsOf(tokenId) {
  return (await api(`/api/v1/incidents?token_id=${tokenId}&limit=500`)).reverse();
}
const eventOf = (i) => i.event?.detail?.event;
const ids = async (tokenId) => new Set((await incidentsOf(tokenId)).map((i) => i.id));

/** Waits for a new incident (not in `before`) of `tokenId` that `pred` accepts. */
function newIncident(what, tokenId, before, pred, ms = 30_000) {
  return waitUntil(what, ms, async () => (await incidentsOf(tokenId)).find((i) => !before.has(i.id) && pred(i)));
}

/** Asserts the incident's link: every field of `want`, and the planting host. */
function assertLink(incident, want, what) {
  const b = incident.breadcrumb;
  assert(b, `${what}: the incident has no breadcrumb (severity ${incident.severity})`);
  for (const [k, v] of Object.entries(want)) {
    assert(JSON.stringify(b[k]) === JSON.stringify(v), `${what}: breadcrumb.${k} is ${JSON.stringify(b[k])}, want ${JSON.stringify(v)}`);
  }
  assert(b.plantedOn?.agentId === state.a.id && b.plantedOn?.hostname === NS_HOST, `${what}: plantedOn ${JSON.stringify(b.plantedOn)}`);
}

// ---------------------------------------------------------------- clients and files

const ASKPASS = join(TMP, "askpass.sh");
/** What the clients have printed, for the name check. */
const clientOutput = [];

/** Runs a client (in a process group of its own, killed after `ms`): `{ code, signal, stdout, stderr }`; stdin is closed. */
function runClient(bin, argv, env, ms = 60_000) {
  return new Promise((done, fail) => {
    const child = guard(spawn(bin, argv, { env, cwd: WORK, stdio: ["ignore", "pipe", "pipe"], detached: true }), { group: true });
    let stdout = "";
    let stderr = "";
    const cap = 1 << 20;
    child.stdout.on("data", (d) => (stdout = (stdout + d).slice(0, cap)));
    child.stderr.on("data", (d) => (stderr = (stderr + d).slice(0, cap)));
    const timer = setTimeout(() => killTree(child, "SIGKILL"), ms);
    child.on("error", (err) => {
      clearTimeout(timer);
      fail(new Error(`${basename(bin)} could not be started: ${err.message}`));
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      clientOutput.push(stdout, stderr);
      done({ code, signal, stdout, stderr });
    });
  });
}

/**
 * A client's environment: no display, a home of its own, and a Kerberos
 * configuration that names no realm and looks nothing up (xfreerdp3).
 */
function clientEnv() {
  const krb5 = join(CLIENT_HOME, "krb5.conf");
  if (!existsSync(krb5)) writeFileSync(krb5, "[libdefaults]\n\tdns_lookup_kdc = false\n\tdns_lookup_realm = false\n", { mode: 0o600 });
  return { PATH: baseEnv.PATH, HOME: CLIENT_HOME, USER: "alice", LOGNAME: "alice", LANG: "C", TERM: "dumb", KRB5_CONFIG: krb5 };
}

/** ssh, its password given by the askpass of security.mjs (through the environment, never a file). */
const runSsh = (bin, argv, password) =>
  runClient(bin, argv, { ...clientEnv(), SSH_ASKPASS: ASKPASS, SSH_ASKPASS_REQUIRE: "force", F0_BREADCRUMBS_SSH_PASSWORD: password });

/** ssh to B's sensor as `user` with `password`, no configuration file. */
const sshLogin = (bin, user, password) =>
  runSsh(
    bin,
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
    password,
  );

const mode = (path) => statSync(path).mode & 0o777;
const lastLines = (text, n = 12) => text.trimEnd().split("\n").slice(-n).join("\n");
const rel = (path) => path.slice(TMP.length + 1);
const why = (run, n = 12) => `exit ${run.code ?? run.signal}:\n${clip(lastLines(`${run.stdout}${run.stderr}`, n), 1500)}`;

/** Asserts a planted file: there, mode 0600; answers its text. */
function plantedText(path) {
  assert(existsSync(path), `${rel(path)} is not on A's disk`);
  const m = mode(path);
  assert(m === 0o600, `${rel(path)} has mode ${m.toString(8)}, not 600`);
  return readFileSync(path, "utf8");
}

/** `path`'s bytes and its mtime in nanoseconds. */
const snapshot = (path) => ({ bytes: readFileSync(path), mtimeNs: statSync(path, { bigint: true }).mtimeNs });

/**
 * Host, port, share, user and password out of a credentials note, the way
 * a person reads one: the first line is a heading; a `user`/`login`/`pass`/
 * `pw`… line says what it is; the first line after the heading that names
 * an address says where (a port after a colon, after `-p`, or on a `port`
 * line); without key lines, the line after it (and its port line) is
 * "user, separator, password".
 */
function readNote(text) {
  const USER = new Set(["user", "login", "username", "u", "account", "as"]);
  const PASS = new Set(["pass", "pw", "password", "pwd", "p"]);
  const lines = text.split(/\r?\n/).map((l) => l.trim());
  const out = {};
  let whereAt = -1;
  for (const [i, line] of lines.entries()) {
    const words = line.split(/\s+/).filter((w) => w !== "" && w !== "=");
    const key = (words[0] ?? "").replace(/:$/, "").toLowerCase();
    if (words.length === 2 && USER.has(key)) out.user ??= words[1];
    else if (words.length === 2 && PASS.has(key)) out.password ??= words[1];
    else if (words.length === 2 && key === "port" && /^\d+$/.test(words[1])) out.port ??= Number(words[1]);
    // The first line is the note's heading, which may name the host too.
    const addr = /(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?/.exec(line);
    if (addr && whereAt === -1 && i > 0) {
      whereAt = i;
      out.host = addr[1];
      if (addr[2]) out.port = Number(addr[2]);
      const p = /\s-p\s+(\d+)/.exec(line);
      if (p) out.port = Number(p[1]);
      const share = /[/\\]\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?[/\\]([A-Za-z0-9$_-]+)/.exec(line);
      if (share) out.share = share[1];
    }
  }
  if ((out.user === undefined || out.password === undefined) && whereAt >= 0) {
    let i = whereAt + 1;
    if (/^port:?\s+\d+$/i.test(lines[i] ?? "")) i++;
    const words = (lines[i] ?? "").split(/\s+/).filter((w) => w !== "" && !["/", "|", "--"].includes(w));
    if (words.length === 2) [out.user, out.password] = words;
  }
  return out;
}

/** Asserts a note read by readNote names B's sensor and the breadcrumb's credential. */
function assertNote(note, crumb, password, port, what) {
  assert(note.host === "127.0.0.1", `${what}: the note names host ${JSON.stringify(note.host)}`);
  assert(note.port === port, `${what}: the note gives port ${note.port}, the sensor listens on ${port}`);
  assert(note.user === crumb.username, `${what}: the note gives user ${JSON.stringify(note.user)}, the breadcrumb's is ${crumb.username}`);
  assert(note.password === password, `${what}: the password read from the note is not the revealed one`);
}

// ---------------------------------------------------------------- checks

/** 1. ssh_config, planted; real ssh -F; a critical, linked credential attempt; the alert. */
async function sshConfigCheck(bin) {
  const crumb = await sshConfigCrumb();
  const password = await reveal(crumb.id);
  const text = plantedText(crumb.path);
  assert(text.includes(crumb.username), `the ssh_config does not hold the user ${crumb.username}`);
  assert(text.includes(password), "the ssh_config does not hold the revealed password");
  const alias = text
    .split("\n")
    .map((l) => /^Host\s+(\S+)\s*$/.exec(l)?.[1])
    .find((h) => h !== undefined && h !== "*");
  assert(alias, `the ssh_config names no Host alias:\n${clip(text, 600)}`);

  const before = await ids(state.b.tokens.ssh);
  const known = join(TMP, "kh");
  const run = await runSsh(bin, ["-F", crumb.path, "-o", `UserKnownHostsFile=${known}`, "-o", "StrictHostKeyChecking=accept-new", alias, "exit"], password);
  const incident = await newIncident(
    "the ssh credential attempt",
    state.b.tokens.ssh,
    before,
    (i) => eventOf(i) === "credential_attempt" && i.event.detail.user === crumb.username,
  ).catch((err) => {
    throw new Error(`${err.message}; ssh ${why(run)}`);
  });
  assert(incident.severity === "critical", `the credential attempt is ${incident.severity}, not critical`);
  assertLink(incident, { id: crumb.id, kind: "ssh_config", match: "password", proof: "password", confidence: "confirmed", onTarget: true, ambiguous: false, state: "planted" }, "ssh -F");
  assert(existsSync(known) && readFileSync(known, "utf8").trim() !== "", "ssh saved no host key: it did not reach the sensor");
  const one = await api(`/api/v1/incidents/${incident.id}`);
  assert(
    one.severity === "critical" && JSON.stringify(one.breadcrumb) === JSON.stringify(incident.breadcrumb),
    `the incident's own read says ${one.severity}, breadcrumb ${clip(JSON.stringify(one.breadcrumb))}`,
  );

  const hook = await waitUntil("the webhook alert for the incident", 20_000, () =>
    received.find((r) => r.path === "/hook" && r.json?.kind === "incident" && r.json?.incidentId === incident.id),
  );
  assert(hook.json.severity === "critical", `the alert's severity is ${hook.json.severity}`);
  assert(
    JSON.stringify(hook.json.breadcrumb) === JSON.stringify(incident.breadcrumb),
    `the alert's breadcrumb ${clip(JSON.stringify(hook.json.breadcrumb))} is not the incident's ${clip(JSON.stringify(incident.breadcrumb))}`,
  );
  assert(hook.json.agent?.hostname === B_HOST, `the alert's reporting agent is ${JSON.stringify(hook.json.agent)}`);
  for (const form of passwordForms(password)) assert(!hook.raw.includes(form), "the alert's body holds the password");
  return (
    `${rel(crumb.path)} mode 600 holds ${crumb.username} and the password; ssh -F … ${alias} exit ${run.code ?? run.signal}; ` +
    `incident ${incident.id} critical, breadcrumb ${crumb.id} ssh_config, plantedOn ${NS_HOST}, match password, proof password, onTarget; ` +
    `webhook alert: same breadcrumb, critical, reported by ${B_HOST}, no password in its ${hook.raw.length} bytes`
  );
}

/** 2. A note read by hand; smbclient with what it says; an ntlm proof, critical. */
async function noteSmbCheck(bin) {
  const crumb = await smbNoteCrumb();
  const password = await reveal(crumb.id);
  const note = readNote(plantedText(crumb.path));
  assertNote(note, crumb, password, SMB_PORT, "the smb note");
  assert(note.share === "Finance", `the note names share ${JSON.stringify(note.share)}`);
  const before = await ids(state.b.tokens.smb);
  const run = await runClient(
    bin,
    [`//${note.host}/${note.share}`, "-p", String(note.port), "-U", `${note.user}%${note.password}`, "-s", "/dev/null", "-c", "ls"],
    clientEnv(),
  );
  const incident = await newIncident(
    "the smb ntlm_credentials",
    state.b.tokens.smb,
    before,
    (i) => eventOf(i) === "ntlm_credentials" && i.event.detail.username === crumb.username,
  ).catch((err) => {
    throw new Error(`${err.message}; smbclient ${why(run)}`);
  });
  assert(incident.severity === "critical", `ntlm_credentials is ${incident.severity}, not critical`);
  assertLink(incident, { id: crumb.id, kind: "credentials_note", match: "password", proof: "ntlm", confidence: "confirmed", onTarget: true }, "smbclient");
  assert(/budget\.txt/.test(run.stdout), `smbclient did not list the share; ${why(run)}`);
  return (
    `${rel(crumb.path)} read by hand: host 127.0.0.1, port ${note.port}, share Finance, user ${crumb.username}, the revealed password; ` +
    `smbclient listed the share; incident ${incident.id} ntlm_credentials critical, match password, proof ntlm, plantedOn ${NS_HOST}`
  );
}

/** 3. Deployments: create-only, refused over a file not the agent's, present over identical bytes, /etc refused. */
async function deployCheck() {
  const token = await api("/api/v1/tokens", { method: "POST", body: { type: "word_doc", memo: `breadcrumbs ${RUN}` } });
  const dirs = { first: join(A_HOME, "Documents", "first"), second: join(A_HOME, "Documents", "second"), third: join(A_HOME, "Documents", "third") };
  const deploy = (dir) => api(`/api/v1/agents/${state.a.id}/deploy`, { method: "POST", body: { token_id: token.id, target_dir: dir } });
  const settled = (dep) =>
    waitUntil(`deployment ${dep.id} settled`, 45_000, async () => {
      const row = (await api(`/api/v1/agents/${state.a.id}/deployments`)).find((d) => d.id === dep.id);
      return row && row.status !== "pending" ? row : null;
    });

  const first = await deploy(dirs.first);
  const firstDone = await settled(first);
  assert(firstDone.status === "done", `the first deployment is ${firstDone.status}: ${clip(firstDone.error ?? "")}`);
  const filename = first.filename;
  const firstPath = join(dirs.first, filename);
  assert(existsSync(firstPath) && mode(firstPath) === 0o600, `${rel(firstPath)} is not there with mode 600`);

  mkdirSync(dirs.second, { recursive: true });
  const theirs = join(dirs.second, filename);
  writeFileSync(theirs, `theirs ${RUN}`);
  const old = new Date(Date.now() - 3 * 86_400_000);
  utimesSync(theirs, old, old);
  const theirsBefore = snapshot(theirs);
  const secondDone = await settled(await deploy(dirs.second));
  assert(secondDone.status === "failed", `the deployment over their file is ${secondDone.status}`);
  assert(String(secondDone.error).includes("exists_not_ours"), `its error does not say exists_not_ours: ${clip(secondDone.error ?? "")}`);
  const theirsAfter = snapshot(theirs);
  assert(theirsAfter.bytes.equals(theirsBefore.bytes), "their file's bytes changed");
  assert(theirsAfter.mtimeNs === theirsBefore.mtimeNs, "their file's mtime changed");

  mkdirSync(dirs.third, { recursive: true });
  const same = join(dirs.third, filename);
  copyFileSync(firstPath, same);
  utimesSync(same, old, old);
  const sameBefore = snapshot(same);
  const thirdDone = await settled(await deploy(dirs.third));
  assert(thirdDone.status === "done", `the deployment over identical bytes is ${thirdDone.status}: ${clip(thirdDone.error ?? "")}`);
  assert(String(thirdDone.note ?? "").startsWith("already_present"), `its note is ${JSON.stringify(thirdDone.note)}, not already_present…`);
  assert(snapshot(same).mtimeNs === sameBefore.mtimeNs, "the identical file's mtime changed");

  const queued = (await api(`/api/v1/agents/${state.a.id}/deployments`)).length;
  const etc = await call(`/api/v1/agents/${state.a.id}/deploy`, { method: "POST", body: { token_id: token.id, target_dir: "/etc" } });
  assert(etc.status === 400 && etc.body?.error === "path_refused", `deploy to /etc: ${etc.status} ${clip(etc.text)}`);
  assert((await api(`/api/v1/agents/${state.a.id}/deployments`)).length === queued, "the refused /etc deployment was queued");

  const manifest = join(A_KEYS, "host-writes.json");
  assert(existsSync(manifest) && mode(manifest) === 0o600, `${rel(manifest)} is not there with mode 600`);
  const entries = JSON.parse(readFileSync(manifest, "utf8")).entries ?? [];
  const entry = entries.find((e) => e.path === firstPath);
  assert(entry?.kind === "created", `the manifest does not list ${rel(firstPath)} as created: ${clip(JSON.stringify(entries.map((e) => [rel(e.path), e.kind])))}`);
  const sameEntry = entries.find((e) => e.path === same);
  return (
    `first done (${filename}, mode 600); over "theirs ${RUN}": failed exists_not_ours, bytes and mtime unchanged; ` +
    `over identical bytes: done, note ${JSON.stringify(String(thirdDone.note).split(":")[0])}, mtime unchanged` +
    `${sameEntry ? ` (manifest kind ${sameEntry.kind})` : ""}; /etc: 400 path_refused, nothing queued; ` +
    `host-writes.json mode 600 lists the first as created (${entries.length} entries)`
  );
}

/** 4. Retire: an unchanged file removed; a changed one left, retire_refused, then abandoned and still left. */
async function retireCheck() {
  const { crumb, answered, retired } = await retireSshConfig();
  assert(answered.state === "retiring", `the retire answered ${answered.state}, not retiring`);
  assert(retired.state === "retired", `the ssh_config breadcrumb is ${retired.state}: ${clip(retired.stateError ?? "")}`);
  assert(retired.retiredAt, "a retired breadcrumb without retiredAt");
  assert(!existsSync(crumb.path), `${rel(crumb.path)} is still on A's disk`);

  const second = await plantAndWait("credentials_note", join(A_HOME, "notes", "handover.txt"), "smb");
  await reveal(second.id);
  plantedText(second.path);
  const line = `moved to the vault ${RUN}\n`;
  appendFileSync(second.path, line);
  const changed = readFileSync(second.path);
  const asked = await api(`/api/v1/breadcrumbs/${second.id}/retire`, { method: "POST" });
  assert(asked.state === "retiring", `the second retire answered ${asked.state}`);
  const refused = await crumbIn(second.id, ["retire_refused", "retired"]);
  assert(refused.state === "retire_refused", `the changed note is ${refused.state}, not retire_refused`);
  assert(String(refused.stateError).startsWith("changed"), `its error is ${JSON.stringify(clip(refused.stateError ?? "", 200))}, not changed…`);
  assert(existsSync(second.path) && readFileSync(second.path).equals(changed), "the changed note is not on disk as it was changed");
  assert(readFileSync(second.path, "utf8").endsWith(line), "the appended line is gone");

  const abandoned = await api(`/api/v1/breadcrumbs/${second.id}/abandon`, { method: "POST" });
  assert(abandoned.breadcrumb?.state === "abandoned", `abandon answered ${clip(JSON.stringify(abandoned))}`);
  assert(/left on the host/.test(abandoned.note) && abandoned.note.includes(second.path), `the abandon note does not say the file was left: ${clip(abandoned.note)}`);
  // Two heartbeats later the file is still there, as changed.
  await sleep(5_000);
  assert(existsSync(second.path) && readFileSync(second.path).equals(changed), "the abandoned note changed or went after the abandon");
  return (
    `ssh_config: retire answered retiring, then retired; ${rel(crumb.path)} gone; ` +
    `a note with a line appended: retire_refused ${JSON.stringify(String(refused.stateError).split(":")[0])}, the file left with the line; ` +
    `abandoned, the note says ${JSON.stringify(clip(abandoned.note, 90))}…, the file still there 5 s later`
  );
}

/** 5. The retired ssh_config's credential, used again: critical, linked, state retired. */
async function retiredUseCheck(bin) {
  const { crumb, retired } = await retireSshConfig();
  assert(retired.state === "retired", `the ssh_config breadcrumb is ${retired.state}, not retired`);
  const password = await reveal(crumb.id);
  const before = await ids(state.b.tokens.ssh);
  const run = await sshLogin(bin, crumb.username, password);
  const incident = await newIncident(
    "the credential attempt after retirement",
    state.b.tokens.ssh,
    before,
    (i) => eventOf(i) === "credential_attempt" && i.event.detail.user === crumb.username,
  ).catch((err) => {
    throw new Error(`${err.message}; ssh ${why(run)}`);
  });
  assert(incident.severity === "critical", `the attempt is ${incident.severity}, not critical`);
  assertLink(incident, { id: crumb.id, match: "password", proof: "password", state: "retired", onTarget: true }, "after retirement");
  return `ssh ${crumb.username}@127.0.0.1 with the retired breadcrumb's password: incident ${incident.id} critical, breadcrumb ${crumb.id} state retired, match password`;
}

/** 6. rdp: the .rdp file opened with xfreerdp3 (likely, by name); a note's password (ntlm, critical). */
async function rdpCheck(bin) {
  const rdp = await plantAndWait("rdp_file", join(A_HOME, "Documents", "jump.rdp"), "rdp");
  const rdpPassword = await reveal(rdp.id);
  const text = plantedText(rdp.path);
  assert(text.includes(`full address:s:127.0.0.1:${RDP_PORT}\r\n`), `the .rdp file names no full address 127.0.0.1:${RDP_PORT}:\n${clip(text, 600)}`);
  assert(text.includes(`username:s:${rdp.username}\r\n`), "the .rdp file does not name the breadcrumb's user");
  assert(!text.includes(rdpPassword) && !/password/i.test(text), "the .rdp file holds a password");
  // Whoever opens it does not know the password: they try one of their own.
  const guess = addPassword(alnum(14));
  let before = await ids(state.b.tokens.rdp);
  const opened = await runClient(bin, [rdp.path, "/cert:ignore", "+auth-only", `/p:${guess}`], clientEnv());
  const likely = await newIncident(
    "the credssp_credentials of the .rdp file",
    state.b.tokens.rdp,
    before,
    (i) => eventOf(i) === "credssp_credentials" && i.event.detail.username === rdp.username,
  ).catch((err) => {
    throw new Error(`${err.message}; xfreerdp3 ${why(opened)}`);
  });
  assert(likely.severity !== "critical", "a user name alone made the incident critical");
  assertLink(likely, { id: rdp.id, kind: "rdp_file", match: "username", proof: "username", confidence: "likely", onTarget: true, passwordCheck: "no_match" }, ".rdp");

  const note = await plantAndWait("credentials_note", join(A_HOME, "notes", "servers.txt"), "rdp");
  const password = await reveal(note.id);
  const read = readNote(plantedText(note.path));
  assertNote(read, note, password, RDP_PORT, "the rdp note");
  before = await ids(state.b.tokens.rdp);
  const run = await runClient(bin, [`/v:${read.host}:${read.port}`, `/u:${read.user}`, `/p:${read.password}`, "/cert:ignore", "+auth-only"], clientEnv());
  const confirmed = await newIncident(
    "the credssp_credentials of the note",
    state.b.tokens.rdp,
    before,
    (i) => eventOf(i) === "credssp_credentials" && i.event.detail.username === note.username,
  ).catch((err) => {
    throw new Error(`${err.message}; xfreerdp3 ${why(run)}`);
  });
  assert(confirmed.severity === "critical", `the note's credssp_credentials is ${confirmed.severity}, not critical`);
  assertLink(confirmed, { id: note.id, kind: "credentials_note", match: "password", proof: "ntlm", confidence: "confirmed", onTarget: true }, "rdp note");
  return (
    `${rel(rdp.path)} mode 600, full address and user, no password; xfreerdp3 <it> with a guessed password: incident ` +
    `${likely.id} ${likely.severity}, match username, proof username, likely, passwordCheck no_match; ${rel(note.path)} read by hand, xfreerdp3 ` +
    `/u /p: incident ${confirmed.id} critical, match password, proof ntlm, plantedOn ${NS_HOST}`
  );
}

/** 7. A script, run as planted under bash: its smbclient is an ntlm proof, critical. */
async function scriptCheck(bash) {
  const crumb = await plantAndWait("script", join(A_HOME, "scripts", "check.sh"), "smb");
  const password = await reveal(crumb.id);
  const text = plantedText(crumb.path);
  assert(text.includes(password) && text.includes(crumb.username), "the script does not hold the user and the password");
  assert(/^#!/.test(text) && /smbclient /.test(text), `the script does not run smbclient:\n${clip(text, 600)}`);
  const before = await ids(state.b.tokens.smb);
  const run = await runClient(bash, [crumb.path], clientEnv());
  const incident = await newIncident(
    "the script's ntlm_credentials",
    state.b.tokens.smb,
    before,
    (i) => eventOf(i) === "ntlm_credentials" && i.event.detail.username === crumb.username,
  ).catch((err) => {
    throw new Error(`${err.message}; bash ${why(run)}`);
  });
  assert(incident.severity === "critical", `the script's ntlm_credentials is ${incident.severity}, not critical`);
  assertLink(incident, { id: crumb.id, kind: "script", match: "password", proof: "ntlm", confidence: "confirmed", onTarget: true }, "script");
  assert(run.code === 0 && /budget\.txt/.test(run.stdout), `the script did not list the share; bash ${why(run)}`);
  return `bash ${rel(crumb.path)} (mode 600, as planted): exit 0, the share listed; incident ${incident.id} critical, match password, proof ntlm`;
}

/** 8. A wrong password with a planted user name: likely, not critical; a stranger: no link. */
async function wrongPasswordCheck(bin) {
  const crumb = await plantAndWait("credentials_note", join(A_HOME, "notes", "accounts.txt"), "ssh");
  await reveal(crumb.id);
  const wrong = addPassword(alnum(18));
  let before = await ids(state.b.tokens.ssh);
  let run = await sshLogin(bin, crumb.username, wrong);
  const likely = await newIncident(
    "the attempt with a wrong password",
    state.b.tokens.ssh,
    before,
    (i) => eventOf(i) === "credential_attempt" && i.event.detail.user === crumb.username,
  ).catch((err) => {
    throw new Error(`${err.message}; ssh ${why(run)}`);
  });
  assert(likely.severity !== "critical", "a wrong password with the planted name is critical");
  assertLink(likely, { id: crumb.id, match: "username", proof: "username", confidence: "likely", onTarget: true, passwordCheck: "no_match" }, "wrong password");

  const stranger = `ops${RUN}`;
  const theirs = addPassword(alnum(18));
  before = await ids(state.b.tokens.ssh);
  run = await sshLogin(bin, stranger, theirs);
  const none = await newIncident(
    "the stranger's attempt",
    state.b.tokens.ssh,
    before,
    (i) => eventOf(i) === "credential_attempt" && i.event.detail.user === stranger,
  ).catch((err) => {
    throw new Error(`${err.message}; ssh ${why(run)}`);
  });
  assert(none.breadcrumb === null || none.breadcrumb === undefined, `the stranger's attempt is linked: ${clip(JSON.stringify(none.breadcrumb))}`);
  assert(none.severity !== "critical", "the stranger's attempt is critical");
  return (
    `${crumb.username} with a wrong password: incident ${likely.id} ${likely.severity}, match username, likely, passwordCheck no_match; ` +
    `${stranger} with a password of theirs: incident ${none.id} ${none.severity}, breadcrumb ${JSON.stringify(none.breadcrumb ?? null)}`
  );
}

/**
 * 9. cat of a planted file: one bait read on its own token. A line
 * appended: one modification naming changed_since_written, the breadcrumb
 * refused, the change left. The planted bytes put back: planted again, and
 * no new incident.
 */
async function baitCheck(cat) {
  const crumb = await plantAndWait("credentials_note", join(A_HOME, "notes", "todo.txt"), "smb");
  await reveal(crumb.id);
  // Not read before cat (a read by this script would be one too): stat only.
  assert(mode(crumb.path) === 0o600, `${rel(crumb.path)} is not mode 600`);
  // Armed: the sensor puts the access time behind the modification time, so
  // that the next read moves it (relatime). Seen twice a second apart, so
  // its start-up probe (arm, read, arm again) is over.
  const armed = () => {
    const st = statSync(crumb.path, { bigint: true });
    return st.atimeNs < st.mtimeNs;
  };
  await waitUntil("the planted file armed", 30_000, async () => {
    if (!armed()) return false;
    await sleep(1_000);
    return armed();
  });
  const touches = async (since) =>
    (await incidentsOf(crumb.tokenId)).filter((i) => !since.has(i.id) && eventOf(i) === "bait_file_touched");
  const beforeCat = await ids(crumb.tokenId);
  const run = await runClient(cat, [crumb.path], clientEnv());
  assert(run.code === 0 && run.stdout.includes(crumb.username), `cat ${why(run)}`);
  const original = Buffer.from(run.stdout, "utf8");
  const read = await newIncident("the bait read", crumb.tokenId, beforeCat, (i) => eventOf(i) === "bait_file_touched");
  assert(read.event.detail.access === "bait_file_read", `the cat was reported as ${read.event.detail.access}`);
  assert(read.event.detail.path === crumb.path, `the bait read names ${clip(read.event.detail.path)}`);
  assert((await crumbNow(crumb.id)).lastAccessAt !== null, "the breadcrumb shows no last access after the read");
  // One interval more: still the one read.
  await sleep(6_000);
  const reads = await touches(beforeCat);
  assert(reads.length === 1, `the cat gave ${reads.length} incidents: ${reads.map((i) => i.event.detail.access).join(", ")}`);

  const beforeAppend = await ids(crumb.tokenId);
  const changed = Buffer.concat([original, Buffer.from(`old, ask ${RUN}\n`)]);
  appendFileSync(crumb.path, changed.subarray(original.length));
  const refused = await crumbIn(crumb.id, ["refused"], 30_000);
  assert(String(refused.stateError).includes("changed_since_written"), `refused with ${JSON.stringify(clip(refused.stateError ?? "", 200))}`);
  // One interval more: still one incident for the change.
  await sleep(6_000);
  const changes = await touches(beforeAppend);
  assert(
    changes.length === 1 && changes[0].event.detail.access === "bait_file_modified" && changes[0].event.detail.refusal === "changed_since_written",
    `the append gave ${changes.length} incident(s): ${clip(JSON.stringify(changes.map((i) => [i.event.detail.access, i.event.detail.refusal ?? null])))}`,
  );
  assert(readFileSync(crumb.path).equals(changed), "the changed file was written over");
  assert((await crumbNow(crumb.id)).state === "refused", "the breadcrumb left refused while the file was changed");

  // The planted bytes back: the sensor watches again, and says nothing of it.
  const beforeRestore = await ids(crumb.tokenId);
  writeFileSync(crumb.path, original);
  await crumbIn(crumb.id, ["planted"], 30_000);
  await sleep(6_000);
  const after = await touches(beforeRestore);
  assert(after.length === 0, `putting the bytes back gave ${after.length} incident(s): ${clip(JSON.stringify(after.map((i) => i.event.detail.access)))}`);
  assert((await crumbNow(crumb.id)).state === "planted", "the breadcrumb did not stay planted once the bytes were back");
  return (
    `armed (atime behind mtime), cat: one incident ${read.id} bait_file_read on the breadcrumb's token, lastAccessAt set; ` +
    `a line appended: one incident ${changes[0].id} bait_file_modified, refusal changed_since_written; breadcrumb refused ` +
    `(${clip(refused.stateError ?? "", 60)}…), the file left as changed; the planted bytes put back: planted again, no new incident`
  );
}

/** 10. A file already at the path: refused exists_not_ours by the agent; bytes and mtime unchanged. */
async function existingFileCheck() {
  const path = join(A_HOME, "notes", "pw.txt");
  mkdirSync(join(A_HOME, "notes"), { recursive: true });
  writeFileSync(path, `mine ${RUN}\nnothing to see\n`, { mode: 0o644 });
  const old = new Date(Date.now() - 7 * 86_400_000);
  utimesSync(path, old, old);
  const before = snapshot(path);
  const crumb = await plant("credentials_note", path, "smb");
  const refused = await crumbIn(crumb.id, ["refused", "planted"]);
  assert(refused.state === "refused", `the breadcrumb over an existing file is ${refused.state}`);
  assert(String(refused.stateError).includes("exists_not_ours"), `its error is ${JSON.stringify(clip(refused.stateError ?? "", 200))}`);
  // Two heartbeats more: the agent keeps refusing and writes nothing.
  await sleep(5_000);
  const after = snapshot(path);
  assert(after.bytes.equals(before.bytes), "the existing file's bytes changed");
  assert(after.mtimeNs === before.mtimeNs, "the existing file's mtime changed");
  assert(mode(path) === 0o644, "the existing file's mode changed");
  // Retiring it: the agent will not remove a file not its own; abandoned, the file stays.
  await api(`/api/v1/breadcrumbs/${crumb.id}/retire`, { method: "POST" });
  const left = await crumbIn(crumb.id, ["retire_refused", "retired"]);
  assert(left.state === "retire_refused" && String(left.stateError).startsWith("not_ours"), `its retirement is ${left.state} ${clip(left.stateError ?? "")}`);
  const abandoned = await api(`/api/v1/breadcrumbs/${crumb.id}/abandon`, { method: "POST" });
  assert(abandoned.breadcrumb?.state === "abandoned" && /left on the host/.test(abandoned.note), `abandon: ${clip(JSON.stringify(abandoned))}`);
  const last = snapshot(path);
  assert(last.bytes.equals(before.bytes) && last.mtimeNs === before.mtimeNs, "the existing file changed during the retirement");
  return (
    `refused (${clip(refused.stateError ?? "", 90)}); bytes, mtime and mode 644 unchanged 5 s later; ` +
    `retire: retire_refused not_ours; abandoned, the file left as it was`
  );
}

/** Field names a breadcrumb row must never have. */
const SECRET_FIELD = /^(password|passwordhmac|hmac|content|file|seed|key|keyid|sealed|secret)$/i;

/** Every breadcrumb row (an object with id, kind, username and target) in every API answer the run read. */
function breadcrumbRows() {
  const out = [];
  const walk = (v) => {
    if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === "object") {
      if (typeof v.id === "string" && v.id.startsWith("brc_") && "username" in v && "target" in v) out.push(v);
      Object.values(v).forEach(walk);
    }
  };
  for (const text of apiReads) {
    try {
      walk(JSON.parse(text));
    } catch {
      // not JSON
    }
  }
  return out;
}

/** 11. A viewer lists but cannot plant, retire, abandon or reveal; the admin's reveal equals the file and is audited without it. */
async function accessCheck() {
  const crumb = await smbNoteCrumb();
  const viewer = state.viewer.key;
  const list = await call(`/api/v1/agents/${state.a.id}/breadcrumbs`, { key: viewer });
  assert(list.status === 200 && Array.isArray(list.body) && list.body.some((c) => c.id === crumb.id), `the viewer's list: ${list.status}`);
  const all = await call("/api/v1/breadcrumbs", { key: viewer });
  assert(all.status === 200 && Array.isArray(all.body), `the viewer's /breadcrumbs: ${all.status}`);
  // Every breadcrumb row any answer of the run has held (lists, plants, retires, abandons; the viewer's and the admin's).
  await api("/api/v1/breadcrumbs");
  await api(`/api/v1/agents/${state.a.id}/breadcrumbs`);
  const crumbRows = breadcrumbRows();
  assert(crumbRows.length > 0, "no breadcrumb row was read");
  for (const row of crumbRows) {
    const bad = Object.keys(row).filter((k) => SECRET_FIELD.test(k));
    assert(bad.length === 0, `a breadcrumb row (${row.id}) has the field(s) ${bad.join(", ")}`);
  }
  const refusals = [];
  const tries = [
    ["plant", `/api/v1/agents/${state.a.id}/breadcrumbs`, { kind: "credentials_note", path: join(A_HOME, "notes", "viewer.txt"), target: { agentId: state.b.id, tokenId: state.b.tokens.smb } }],
    ["retire", `/api/v1/breadcrumbs/${crumb.id}/retire`, undefined],
    ["abandon", `/api/v1/breadcrumbs/${crumb.id}/abandon`, undefined],
    ["reveal", `/api/v1/breadcrumbs/${crumb.id}/reveal`, undefined],
  ];
  for (const [what, path, body] of tries) {
    const res = await call(path, { method: "POST", body, key: viewer });
    assert(res.status === 403, `the viewer's ${what}: ${res.status} ${clip(res.text)}`);
    refusals.push(what);
  }
  assert((await crumbNow(crumb.id)).state === "planted", "the breadcrumb changed state after the viewer's tries");

  const audited = async () => (await api("/api/v1/audit?action=breadcrumb.reveal")).entries.filter((e) => e.targetId === crumb.id);
  const rowsBefore = (await audited()).length;
  const res = await call(`/api/v1/breadcrumbs/${crumb.id}/reveal`, { method: "POST", record: false });
  assert(res.status === 200 && typeof res.body?.password === "string", `the admin's reveal: ${res.status}`);
  const password = addPassword(res.body.password);
  if (state.revealed.has(crumb.id)) assert(state.revealed.get(crumb.id) === password, "two reveals gave two passwords");
  state.revealed.set(crumb.id, password);
  const note = readNote(plantedText(crumb.path));
  assert(note.password === password, "the revealed password is not the one the file holds");
  const rows = await waitUntil("the reveal's audit row", 10_000, async () => {
    const r = await audited();
    return r.length > rowsBefore ? r : null;
  });
  const text = JSON.stringify(rows);
  for (const form of passwordForms(password)) assert(!text.includes(form), "an audit row holds the password");
  return (
    `viewer: lists (${list.body.length} on A); none of the ${crumbRows.length} breadcrumb rows the run read has a secret field; ` +
    `the viewer's plant, retire, abandon and reveal 403; ` +
    `admin reveal equals the password in ${rel(crumb.path)}; ${rows.length - rowsBefore} new breadcrumb.reveal audit row, without it`
  );
}

// ---------------------------------------------------------------- sweeps

/**
 * The byte forms a password is looked for in: UTF-8, UTF-16LE, hex, and
 * base64 at each of the three byte alignments a longer encoded text can
 * put it at (the characters that hold no bit of it cut off).
 */
function passwordForms(password) {
  const forms = [];
  for (const raw of [Buffer.from(password, "utf8"), Buffer.from(password, "utf16le")]) {
    forms.push(raw, Buffer.from(raw.toString("hex")));
    for (const pad of [0, 1, 2]) {
      const b64 = Buffer.concat([Buffer.alloc(pad), raw]).toString("base64").replace(/=+$/, "");
      const start = [0, 2, 3][pad];
      const end = (pad + raw.length) % 3 === 0 ? b64.length : b64.length - 1;
      forms.push(Buffer.from(b64.slice(start, end)));
    }
  }
  return forms;
}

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

// ---------------------------------------------------------------- run

say(
  `breadcrumb checks: namespace (host ${NS_HOST}, loopback only, /run covered, names from files); ` +
    `API :${API_PORT}, B (${B_HOST}) ssh :${SSH_PORT} smb :${SMB_PORT} rdp :${RDP_PORT}; temp directory ${TMP}`,
);

let setupError = null;
const toRun = CHECKS.filter(([n]) => wants(n));
const clientBins = new Map(toRun.map(([n, , clients]) => [n, clients.map((c) => [c, onPath(c)])]));
const runnable = (n) => clientBins.get(n).every(([, bin]) => bin);
try {
  if (toRun.some(([n]) => runnable(n))) {
    await setUp();
    say(`stack up: agent A ${state.a.id} (${NS_HOST}), agent B ${state.b.id} (${B_HOST}) with ssh, smb (share Finance) and rdp sensors`);
  }
} catch (err) {
  setupError = err instanceof Error ? err.message : String(err);
}

let passed = 0;
let ran = 0;
let skipped = 0;
for (const [n, name, , fn] of toRun) {
  const missing = clientBins.get(n).filter(([, bin]) => !bin).map(([c]) => c);
  if (missing.length > 0) {
    const verdictOf = missingClients(n, name, missing);
    say(verdictOf.line);
    if (verdictOf.fail) ran++;
    else skipped++;
    continue;
  }
  ran++;
  if (setupError) {
    say(`FAIL ${n} ${name} — setup failed: ${setupError}`);
    continue;
  }
  const t0 = Date.now();
  try {
    const bin = clientBins.get(n)[0]?.[1];
    say(`PASS ${n} ${name} — ${await fn(bin)} (${((Date.now() - t0) / 1000).toFixed(0)} s)`);
    passed++;
  } catch (err) {
    say(`FAIL ${n} ${name} — ${err instanceof Error ? err.message : String(err)}`);
  }
}

// The password sweep: every breadcrumb's password (revealed now if no check did).
const sweepFailures = [];
if (!setupError && state.a) {
  for (const id of state.crumbs.keys()) {
    try {
      await reveal(id);
    } catch (err) {
      sweepFailures.push(`breadcrumb ${id}'s password could not be revealed for the sweep (${clip(err instanceof Error ? err.message : String(err))})`);
    }
  }
  try {
    // The reads an operator makes, once more, whole.
    for (const path of ["/api/v1/incidents?limit=500", "/api/v1/breadcrumbs", "/api/v1/agents", "/api/v1/audit", `/api/v1/agents/${state.a.id}/deployments`]) {
      await api(path);
    }
    for (const i of await api("/api/v1/incidents?limit=500")) await api(`/api/v1/incidents/${i.id}`);
  } catch (err) {
    sweepFailures.push(`the final reads failed (${clip(err instanceof Error ? err.message : String(err))})`);
  }
}
/** How many of the run's passwords `source` holds, in any form passwordForms knows. */
const passwordsIn = (source) => {
  const raw = Buffer.isBuffer(source) ? source : Buffer.from(source, "utf8");
  return [...PASSWORDS].filter((p) => passwordForms(p).some((f) => raw.includes(f))).length;
};
// A control: the search finds the passwords where they are known to be, in
// the files the agent planted (breadcrumbs that reached `planted`; a refused
// one's path holds someone else's file).
const plantedFiles = [...state.planted].map((id) => state.crumbs.get(id)?.path).filter((p) => p && existsSync(p));
if (plantedFiles.length > 0 && PASSWORDS.size > 0) {
  const found = passwordsIn(Buffer.concat(plantedFiles.map((p) => readFileSync(p))));
  if (found === 0) sweepFailures.push(`the search found no password in the ${plantedFiles.length} planted breadcrumb files on A, which hold them`);
  else say(`passwords: the search finds ${found} of them in the ${plantedFiles.length} planted breadcrumb files still on A (they hold them by design)`);
} else {
  say("passwords: no planted breadcrumb file is left on A: the search's control (finding them where they are) was not run");
}
const sources = [
  ["the API answers", apiReads.join("\n")],
  ["the webhook requests", Buffer.concat(received.flatMap((r) => [Buffer.from(`${r.path}\n${JSON.stringify(r.headers)}\n`), r.raw]))],
  ["the printed output", printed.join("\n")],
  ["the text given to be printed, before redaction", unredacted.join("\n")],
];
for (const logName of logs.keys()) sources.push([`the ${logName} log`, readLog(logName)]);
// Both agents' state directories (keys, manifest, spool), file by file.
const stateFiles = [];
for (const [who, home] of [["A", A_HOME], ["B", B_HOME]]) {
  try {
    for (const [p, bytes] of filesUnder(join(home, ".f0-deception"))) stateFiles.push([`agent ${who}'s ${p.slice(home.length + 1)}`, bytes]);
  } catch (err) {
    if (err?.code !== "ENOENT") sweepFailures.push(`agent ${who}'s state directory could not be read (${err?.code ?? err})`);
  }
}
sources.push(...stateFiles);
say(`state directories at the end: ${stateFiles.map(([where, bytes]) => `${where} (${bytes.length} B)`).join(", ") || "none"}`);
for (const [where, source] of sources) {
  const n = passwordsIn(source);
  if (n > 0) sweepFailures.push(`${n} password(s) in ${where}`);
}
say(
  sweepFailures.length > 0
    ? `FAIL passwords — ${sweepFailures.join("; ")}`
    : `passwords: none of the run's ${PASSWORDS.size} passwords (clear, UTF-16LE, hex, base64 at 3 alignments) in ` +
        `${apiReads.length} API answers, ${received.length} webhook requests, the logs of ${[...logs.keys()].join(", ")}, ` +
        `the ${stateFiles.length} files of both agents' state directories, or this output`,
);

if (passed < ran) {
  for (const logName of logs.keys()) sayErr(`\n--- last lines of ${logName} log ---\n${lastLines(readLog(logName), 15)}`);
}

// The name check: incidents, logs, both agents' state directories, the clients' output and everything printed.
const leaks = [];
if (NAMES.length > 0) {
  const nameSources = [["the printed output", printed.join("\n")], ["the clients' output", clientOutput.join("\n")]];
  // A log is searched as printed: the checkout's path in it is not this run's to report.
  for (const logName of logs.keys()) nameSources.push([`the ${logName} log`, readLog(logName).split(ROOT).join("<repo>")]);
  for (const [who, home] of [["A", A_HOME], ["B", B_HOME]]) {
    try {
      for (const [p, bytes] of filesUnder(join(home, ".f0-deception"))) nameSources.push([`agent ${who}'s ${p.slice(home.length + 1)}`, bytes]);
    } catch (err) {
      if (err?.code !== "ENOENT") leaks.push(`agent ${who}'s state directory (unread)`);
    }
  }
  if (!setupError && state.a) {
    try {
      nameSources.push(["the incidents", JSON.stringify(await api("/api/v1/incidents?limit=500"))]);
    } catch {
      leaks.push("the incidents (unread)");
    }
  }
  const forms = NAMES.map((n) => [n.length, nameForms(n)]);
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
    : `names: none of this machine's ${NAMES.length} host and login names (as text, UTF-16LE, hex or base64) in the incidents, ` +
        `the logs, both agents' state directories, client output and this output${shortNote}`,
);
say(`(${((Date.now() - STARTED) / 1000).toFixed(0)} s)`);
const { line: lastLine, code } = verdict({ passed, ran, skipped, clean: leaks.length === 0 && sweepFailures.length === 0 });
say(lastLine);
process.exit(code);
