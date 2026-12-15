/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * f0_hpot e2e: three real clients against the agent's honeypots.
 *
 * Self-contained, like security.mjs: it starts the built API (with an admin
 * token, an enrollment token and a master key made for the run) and the
 * built agent, with its HOME in the run's temp directory, and gives the
 * agent an rdp, an smb and an ssh sensor. No gateway, no MCP, no browser.
 * However it ends, every child it started is killed and the temp directory
 * removed (stack.mjs); the run inside the namespace also stops when the
 * process that started it is gone. An API request that takes over 15 s
 * fails, and so does a run that takes over 10 minutes. It never prints a
 * secret it generated.
 *
 *   pnpm build && make -C agent build && node scripts/e2e/honeypots.mjs
 *   node scripts/e2e/honeypots.mjs 2 3    # only some checks (1-4; anything else exits 2)
 *
 * Checks (a check whose client is not on PATH prints SKIP and does not fail
 * the run, unless F0_E2E_REQUIRE_CLIENTS=1 makes it a FAIL; the last line is
 * "<passed> of <run> passed, <skipped> skipped" and the exit code is 1 when
 * a check that ran failed, or when no check ran):
 *   1 xfreerdp3 +auth-only: the Connection Request's cookie and the CredSSP
 *     credentials are reported, the NTLM response only in the vault; the
 *     certificate's key is stored 0600
 *   2 smbclient: ls, get and a refused put on the share
 *   3 OpenSSH: an exec of five commands, the agent restarted, the same host
 *     key trusted again; nothing written on this host
 *   4 OpenSSH and xfreerdp3: an ssh session stays open while the rdp sensor
 *     moves to another port through the API; after two heartbeats it still
 *     answers, and xfreerdp3 reaches the rdp sensor on its new port (a check
 *     with two clients needs both)
 *   5 (only when named: `node scripts/e2e/honeypots.mjs 5`; no client) the
 *     agent's resident memory (VmRSS, VmHWM from /proc/<pid>/status) with
 *     the three sensors above: idle across 30 heartbeats with their usual
 *     answer, then three heartbeats that each deliver the largest decoy
 *     answer (16 files of 256 KiB, 4 MiB: an agent's whole allowance), the
 *     peak reset before each (clear_refs 5), then 30 heartbeats more while
 *     it holds those files. It fails when the idle figure
 *     is over 40 MiB or the usual heartbeat adds over 8 MiB (spec §4); the
 *     largest answer's figures are reported, not judged here
 *     (docs/PERFORMANCE.md, "Agent memory"). Run it alone: checks 3 and 4
 *     restart the agent and move a sensor.
 *
 * Network isolation (netns.mjs). Everything runs inside a private network namespace:
 * the script starts itself again under `unshare -rnmu` (a user, network,
 * mount and UTS namespace, with /run covered and names resolved from files
 * only), brings `lo` up and names the namespace's host `ws01`,
 * because xfreerdp3 and smbclient write the system's host name into their
 * NTLM messages. The API and the sensors listen on all interfaces of that
 * namespace, which has only its own loopback: nothing outside it can reach
 * them, and they reach nothing outside it. It needs util-linux `unshare`
 * and `mount`, iproute2 `ip`, `hostname` and unprivileged user namespaces. Where those
 * are not available it refuses (exit 2) unless F0_E2E_ALLOW_HOST_NET=1 is
 * set (for a disposable CI runner): it then runs on the host's network, the
 * API and the sensors listening on all of its interfaces on random ports,
 * and the clients send the runner's real host name (name the runner `ws01`,
 * or the name check below fails check 1).
 *
 * Names. The incidents of the run's tokens, the logs of the API and the
 * agent, the clients' output and every line this script prints are searched
 * for this machine's host name and login name (as seen before entering the
 * namespace), as do the files of the agent's state directory (keys, spool):
 * as text, in UTF-16LE, in hex and in base64. Any one found fails the run; a
 * name under 4 characters is not searched for, and the run says how many
 * were left out. The name itself is never printed.
 * The checkout's own path, which holds the login name of whoever cloned it,
 * is printed as <repo> (an API log's stack traces name it) and is not
 * searched for in the logs; the incidents are searched as the API answers.
 */
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import net from "node:net";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MIN_NAME, enterPrivateNetns, foldAscii, missingClients, nameForms, namesToSearch, onPath, verdict } from "./netns.mjs";
import { ROOT, configure, createStack, exited, freeTcpPort, guard, killTree, sleep, stopChild, waitUntil } from "./stack.mjs";

const STARTED = Date.now();
const API_JS = join(ROOT, "apps/api/dist/server.js");
// `make -C agent build` writes bin/f0-deception-agent; `make release` the per-platform names.
const AGENT_BIN = [
  join(ROOT, "agent/bin/f0-deception-agent"),
  join(ROOT, `agent/bin/f0-deception-agent-${process.platform}-${process.arch === "x64" ? "amd64" : process.arch}`),
].find((p) => existsSync(p));

/** The host name the namespace is given (as the Go real-client tests record under). */
const NS_HOST = "ws01";

const CHECKS = [
  [1, "xfreerdp3 against the rdp sensor", "xfreerdp3", rdpCheck],
  [2, "smbclient against the smb sensor", "smbclient", smbCheck],
  [3, "OpenSSH against the ssh sensor, across an agent restart", "ssh", sshCheck],
  [4, "an open session outlives a change to another sensor", ["ssh", "xfreerdp3"], sessionOutlivesCheck],
  [5, "the agent's resident memory, idle and across heartbeats", [], agentMemoryCheck],
];
/** Checks that run only when named on the command line (a measurement, not a claim about the clients). */
const OPT_IN = new Set([5]);

const CHECK_NUMBERS = CHECKS.map(([n]) => n);
const args = process.argv.slice(2);
const unknown = args.filter((a) => !CHECK_NUMBERS.includes(Number(a)));
if (unknown.length > 0) {
  // A typo must not pass by running nothing.
  console.error(`unknown check(s): ${unknown.join(" ")}; choose from ${CHECK_NUMBERS.join(" ")}`);
  process.exit(2);
}
const selected = new Set(args.map(Number));
const wants = (n) => (selected.size === 0 ? !OPT_IN.has(n) : selected.has(n));

for (const [what, path] of [["API", API_JS], ["agent", AGENT_BIN]]) {
  if (!path || !existsSync(path)) {
    console.error(`${what} build not found (${path ?? "agent/bin/"}): run pnpm build && make -C agent build`);
    process.exit(2);
  }
}

// ---------------------------------------------------------------- the namespace

const { inside: INSIDE, outerNames } = await enterPrivateNetns({ script: fileURLToPath(import.meta.url), args, hostName: NS_HOST });

/**
 * The names the run's output must not hold, as given (base64 and hex
 * depend on case): at least MIN_NAME characters, not "root" or NS_HOST.
 * SHORT_NAMES counts those left out for their length.
 */
const { NAMES, SHORT_NAMES } = namesToSearch(outerNames, [NS_HOST]);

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
const SSH_PASSWORD = alnum(24);
const RUN = randomBytes(4).toString("hex");
const SECRETS = new Set([ADMIN, ENROLL, MASTER_KEY, SSH_PASSWORD]);

/**
 * `text` without the run's secrets, and with the checkout's own path (in
 * a stack trace, say) shown as <repo>: where the repository lives is not
 * the product's to report, and it holds the login name of whoever cloned it.
 */
function redact(text) {
  let out = String(text).split(ROOT).join("<repo>");
  for (const secret of SECRETS) out = out.split(secret).join(`<redacted, ${secret.length} chars>`);
  return out;
}
const clip = (text, n = 300) => redact(text).slice(0, n);
/** Everything printed, for the name check. */
const printed = [];
const say = (line) => {
  const text = redact(line);
  printed.push(text);
  console.log(text);
};
const sayErr = (line) => {
  const text = redact(line);
  printed.push(text);
  console.error(text);
};

function assert(cond, message) {
  if (!cond) throw new Error(message);
}

// ---------------------------------------------------------------- the stack

configure({ printError: (err) => sayErr(err instanceof Error ? (err.stack ?? err.message) : String(err)) });
/**
 * The whole run's deadline (the clients' own timeouts and every wait fit in
 * it many times over): past it the run fails, and the exit hook stops the
 * stack.
 */
const RUN_DEADLINE_MS = 10 * 60_000;
setTimeout(() => {
  sayErr(`FAIL the run did not finish within ${RUN_DEADLINE_MS / 60_000} minutes`);
  process.exit(1);
}, RUN_DEADLINE_MS).unref();
// The security script's prefix: temp-paths.mjs allows only the listed prefixes, and
// a prefix of this script's own is a change there.
const { dir: TMP, logs, startChild, readLog } = createStack("f0-security-");
const DB_PATH = join(TMP, "f0.db");
const AGENT_HOME = join(TMP, "agent-home");
const KEYS = join(AGENT_HOME, ".f0-deception", "keys");
const WORK = join(TMP, "work"); // the clients' files: what they fetch, put and must not create
const CLIENT_HOME = join(TMP, "client-home");
for (const d of [AGENT_HOME, WORK, CLIENT_HOME]) mkdirSync(d);

const [API_PORT, RDP_PORT, SMB_PORT, SSH_PORT] = await Promise.all([freeTcpPort(), freeTcpPort(), freeTcpPort(), freeTcpPort()]);
const API = `http://127.0.0.1:${API_PORT}`;

// A clean environment: nothing from the caller's shell (F0_* or otherwise) leaks in.
const baseEnv = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: TMP, LANG: "C.UTF-8" };

/** How long one API request may take, its body included. */
const API_TIMEOUT_MS = 15_000;

/** One API request with the admin token; answers the parsed body or throws naming the status. */
async function api(path, { method = "GET", body } = {}) {
  const res = await fetch(`${API}${path}`, {
    method,
    headers: { authorization: `Bearer ${ADMIN}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(API_TIMEOUT_MS),
  });
  const text = await res.text();
  if (res.status < 200 || res.status >= 300) throw new Error(`${method} ${path}: ${res.status} ${clip(text)}`);
  return text ? JSON.parse(text) : null;
}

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

const state = { agentProc: null, agentId: null, word: null, tokens: {} };

function startAgent(withEnroll) {
  const argv = withEnroll ? ["--server", API, "--enroll", ENROLL] : [];
  state.agentProc = startChild("agent", AGENT_BIN, argv, { ...baseEnv, HOME: AGENT_HOME });
  return state.agentProc;
}

const NOTES_TEXT = `quarterly close checklist ${RUN}\nreconcile the ledger before the 5th\n`;

async function setUp() {
  const apiProc = startChild("api", process.execPath, [API_JS], {
    ...baseEnv,
    F0_DB_PATH: DB_PATH,
    F0_API_PORT: String(API_PORT),
    F0_ADMIN_TOKEN: ADMIN,
    F0_ENROLLMENT_TOKEN: ENROLL,
    F0_MASTER_KEY: MASTER_KEY,
    // Sensor configuration reaches the agent on its next heartbeat.
    F0_AGENT_POLL_INTERVAL: "2",
  });
  await waitUntil("API up", 30_000, async () => {
    if (exited(apiProc)) throw new Error(`the API exited (${apiProc.exitCode ?? apiProc.signalCode})`);
    const res = await fetch(`${API}/api/v1/status`, { headers: { authorization: `Bearer ${ADMIN}` }, signal: AbortSignal.timeout(5_000) });
    return res.status === 200;
  }, 200);
  state.word = (await api("/api/v1/tokens", { method: "POST", body: { type: "word_doc", memo: `honeypots ${RUN}` } })).id;

  const agentProc = startAgent(true);
  const listed = await waitUntil("agent enrolled", 20_000, async () => {
    if (exited(agentProc)) throw new Error("the agent exited");
    return (await api("/api/v1/agents"))[0];
  });
  state.agentId = listed.id;
  const notes = { name: "notes.txt", text: NOTES_TEXT };
  // A save names the version it was made from (the fleet summary has it).
  const { sensorsVersion } = (await api("/api/v1/agents?view=summary")).find((a) => a.id === listed.id);
  await api(`/api/v1/agents/${listed.id}/sensors`, {
    method: "PUT",
    body: {
      sensorsVersion,
      sensors: [
        { kind: "rdp", enabled: true, config: { port: RDP_PORT } },
        {
          kind: "smb",
          enabled: true,
          config: { port: SMB_PORT, share: "Finance", files: [notes, { name: "Q3-forecast.docx", token_id: state.word }] },
        },
        { kind: "ssh", enabled: true, config: { port: SSH_PORT, files: [notes] } },
      ],
    },
  });
  const row = (await api("/api/v1/agents")).find((a) => a.id === listed.id);
  for (const kind of ["rdp", "smb", "ssh"]) {
    state.tokens[kind] = row.sensors.find((s) => s.kind === kind)?.config.token_id;
    assert(state.tokens[kind], `the ${kind} sensor was saved without a token`);
  }
  await waitUntil("the sensors listening", 60_000, async () => {
    if (exited(state.agentProc)) throw new Error("the agent exited");
    return (await tcpOpen(RDP_PORT)) && (await tcpOpen(SMB_PORT)) && (await bannerOf(SSH_PORT)).startsWith("SSH-");
  });
}

/** The incidents of `kind`'s sensor token, oldest first. */
async function incidentsOf(kind) {
  return (await api(`/api/v1/incidents?token_id=${state.tokens[kind]}&limit=500`)).reverse();
}
const eventOf = (i) => i.event?.detail?.event;

// ---------------------------------------------------------------- clients

/** What the clients have printed, for the name check. */
const clientOutput = [];

/**
 * Runs a client (in a process group of its own, killed after `ms`) and
 * answers `{ code, signal, stdout, stderr }`; stdin is closed.
 */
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
 * A client's environment: no display (no window, whatever the options), a
 * home of its own, and a Kerberos configuration that names no realm and
 * looks nothing up, so xfreerdp3's Kerberos attempt fails at once.
 */
function clientEnv() {
  const krb5 = join(CLIENT_HOME, "krb5.conf");
  if (!existsSync(krb5)) writeFileSync(krb5, "[libdefaults]\n\tdns_lookup_kdc = false\n\tdns_lookup_realm = false\n", { mode: 0o600 });
  return { PATH: baseEnv.PATH, HOME: CLIENT_HOME, USER: "alice", LOGNAME: "alice", LANG: "C", TERM: "dumb", KRB5_CONFIG: krb5 };
}

const mode = (path) => statSync(path).mode & 0o777;
const lastLines = (text, n = 12) => text.trimEnd().split("\n").slice(-n).join("\n");

/** Asserts `path` exists with mode 0600. */
function assertKeyFile(path) {
  assert(existsSync(path), `${path.slice(TMP.length + 1)} does not exist`);
  const m = mode(path);
  assert(m === 0o600, `${path.slice(TMP.length + 1)} has mode ${m.toString(8)}, not 600`);
}

// ---------------------------------------------------------------- checks

/** 1. xfreerdp3 +auth-only: its cookie and its CredSSP credentials are reported; the NTLM response goes to the vault. */
async function rdpCheck(bin) {
  const run = await runClient(bin, [`/v:127.0.0.1:${RDP_PORT}`, "/u:alice", "/p:x", "/cert:ignore", "+auth-only"], clientEnv());
  const out = `${run.stdout}${run.stderr}`;
  // The logon is refused: the exit status says nothing.
  const found = await waitUntil("the rdp incidents", 30_000, async () => {
    const all = await incidentsOf("rdp");
    const request = all.find((i) => eventOf(i) === "connection_request" && i.event.detail.cookie_user === "alice");
    const creds = all.find((i) => eventOf(i) === "credssp_credentials" && i.event.detail.username === "alice");
    return request && creds ? { request, creds } : null;
  }).catch((err) => {
    throw new Error(`${err.message}; xfreerdp3 exit ${run.code ?? run.signal}:\n${clip(lastLines(out), 1500)}`);
  });
  const { detail, captured = [] } = found.creds.event;
  assert(
    captured.some((c) => c.name === "hashcat" && c.length > 0),
    `credssp_credentials' captured is ${JSON.stringify(captured)}, not one listing hashcat`,
  );
  assert(!("hashcat" in detail) && !("password" in detail), "the credssp_credentials detail holds the NTLM response");
  assert(!JSON.stringify(found.creds).includes("alice::"), "the credssp_credentials incident holds a hashcat line");
  const pem = join(KEYS, `rdp-${RDP_PORT}.pem`);
  assertKeyFile(pem);
  return (
    `connection_request cookie_user "alice" (selected ${JSON.stringify(found.request.event.detail.selected)}); ` +
    `credssp_credentials username "alice", host ${JSON.stringify(detail.host)}, captured ` +
    `${captured.map((c) => `[${c.name}, ${c.length} chars]`).join(" ")}; rdp-${RDP_PORT}.pem mode 600`
  );
}

/** 2. smbclient: lists the share, fetches notes.txt, is refused a put. */
async function smbCheck(bin) {
  const fetched = join(WORK, "notes.txt");
  const up = join(WORK, "up.txt");
  writeFileSync(up, `upload ${RUN}\n`);
  // smbclient's options as the Go real-client test runs them (smb_realclient_test.go).
  const run = await runClient(
    bin,
    ["//127.0.0.1/Finance", "-p", String(SMB_PORT), "-U", "alice%x", "-s", "/dev/null", "-c", `ls; get notes.txt ${fetched}; put ${up} up.txt`],
    clientEnv(),
  );
  const out = `${run.stdout}${run.stderr}`;
  const why = () => `smbclient exit ${run.code ?? run.signal}:\n${clip(lastLines(out, 20), 2000)}`;
  const listedNames = new Set(
    Array.from(run.stdout.matchAll(/^[ \t]+(\S+)[ \t]+\S+[ \t]+\d+[ \t]/gm), (match) => match[1]),
  );
  for (const name of ["notes.txt", "Q3-forecast.docx"]) {
    assert(listedNames.has(name), `the listing does not show ${name}; ${why()}`);
  }
  assert(existsSync(fetched) && readFileSync(fetched, "utf8") === NOTES_TEXT, `the fetched notes.txt is not the configured text; ${why()}`);
  assert(out.includes("NT_STATUS_ACCESS_DENIED"), `the put was not refused with NT_STATUS_ACCESS_DENIED; ${why()}`);
  const found = await waitUntil("the smb incidents", 30_000, async () => {
    const all = await incidentsOf("smb");
    const first = (ev) => all.find((i) => eventOf(i) === ev)?.event.detail;
    const got = {
      tree: first("tree_connect"),
      listed: first("share_listed"),
      read: first("file_read"),
      refused: first("write_refused"),
    };
    return Object.values(got).every(Boolean) ? got : null;
  });
  assert(found.tree.share === "Finance", `tree_connect ${JSON.stringify(found.tree)}`);
  const names = Array.isArray(found.listed.files) ? found.listed.files : [];
  assert(names.includes("notes.txt") && names.includes("Q3-forecast.docx"), `share_listed files ${JSON.stringify(found.listed.files)}`);
  assert(found.read.file === "notes.txt", `file_read ${JSON.stringify(found.read)}`);
  assert(found.refused.operation === "create" && found.refused.file === "up.txt", `write_refused ${JSON.stringify(found.refused)}`);
  return (
    `listing shows notes.txt and Q3-forecast.docx; notes.txt fetched equal to its text (${NOTES_TEXT.length} bytes); ` +
    `put refused NT_STATUS_ACCESS_DENIED; incidents tree_connect Finance, share_listed ${JSON.stringify(names)}, ` +
    `file_read notes.txt (size ${found.read.size}), write_refused create up.txt`
  );
}

/** Every path under `dir` whose last component is `name`. */
function findNamed(dir, name) {
  const hits = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, entry.name);
    if (entry.name === name) hits.push(p);
    if (entry.isDirectory() && !entry.isSymbolicLink()) hits.push(...findNamed(p, name));
  }
  return hits;
}

/** The SSH_ASKPASS script the ssh checks use: the password reaches ssh through the environment, never a file. */
function writeAskpass() {
  const askpass = join(TMP, "askpass.sh");
  writeFileSync(askpass, `#!/bin/sh\nprintf '%s\\n' "$F0_HONEYPOTS_SSH_PASSWORD"\n`);
  chmodSync(askpass, 0o700);
  return askpass;
}

/** 3. OpenSSH: an exec of five commands, twice, the agent restarted between; the same host key. */
async function sshCheck(bin) {
  const marker = join(WORK, "marker");
  const commands = ["whoami", "ls", "cat notes.txt", "sudo -l", `touch ${marker}`];
  const known = join(TMP, "known_hosts");
  const askpass = writeAskpass();
  const login = (strict) =>
    runClient(
      bin,
      [
        "-F", "/dev/null",
        "-o", `StrictHostKeyChecking=${strict}`,
        "-o", `UserKnownHostsFile=${known}`,
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "PubkeyAuthentication=no",
        "-o", "PreferredAuthentications=password",
        "-o", "NumberOfPasswordPrompts=1",
        "-o", "ConnectTimeout=10",
        "-o", "LogLevel=ERROR",
        "-p", String(SSH_PORT),
        "alice@127.0.0.1",
        commands.join("; "),
      ],
      { ...clientEnv(), SSH_ASKPASS: askpass, SSH_ASKPASS_REQUIRE: "force", F0_HONEYPOTS_SSH_PASSWORD: SSH_PASSWORD },
      60_000,
    );
  /** The reported commands of each session, by seq. */
  const commandsBySession = async () => {
    const bySession = new Map();
    for (const i of await incidentsOf("ssh")) {
      if (eventOf(i) !== "command") continue;
      const d = i.event.detail;
      if (!bySession.has(d.session)) bySession.set(d.session, []);
      bySession.get(d.session).push(d);
    }
    return [...bySession.values()].map((cmds) => cmds.sort((a, b) => a.seq - b.seq).map((d) => d.command));
  };
  /** commandsBySession, once `count` sessions have reported at least five commands each. */
  const sessions = (count) =>
    waitUntil(`${count} ssh session(s) reported`, 30_000, async () => {
      const list = await commandsBySession();
      return list.length === count && list.every((l) => l.length >= commands.length) ? list : null;
    });
  // The path is not in the shell's tree: touch fails as on a host without that directory.
  const touchRefusal = `touch: cannot touch '${marker}': No such file or directory`;
  const checkRun = (run, which) => {
    const why = `${which} run: ssh exit ${run.code ?? run.signal}\nstdout:\n${clip(lastLines(run.stdout), 1500)}\nstderr:\n${clip(lastLines(run.stderr), 1500)}`;
    // The remote status is the line's last command's: touch's 1 (255 would be ssh's own failure).
    assert(run.code === 1, `${which} run exited ${run.code ?? run.signal}, not 1 (touch's status); ${why}`);
    for (const want of ["alice", "notes.txt", NOTES_TEXT.trim()]) assert(run.stdout.includes(want), `${which} run printed no ${JSON.stringify(want)}; ${why}`);
    // sudo has no terminal to ask on in an exec without one: it says so and asks nothing, as sudo does.
    assert(run.stderr.includes("sudo: a terminal is required to read the password"), `${which} run: sudo -l did not refuse for want of a terminal; ${why}`);
    assert(run.stderr.split("\n").includes(touchRefusal), `${which} run: touch did not say ${JSON.stringify(touchRefusal)}; ${why}`);
    return touchRefusal;
  };

  const first = await login("accept-new");
  const touchSaid = checkRun(first, "first");
  assert(existsSync(known) && readFileSync(known, "utf8").trim() !== "", "the first run saved no host key");
  const savedKey = readFileSync(known, "utf8");
  await sessions(1);

  // The agent stops and starts again; the sensor comes back on the same port with the stored keys.
  await stopChild(state.agentProc, "SIGTERM");
  const stoppedWith = state.agentProc.exitCode ?? state.agentProc.signalCode;
  startAgent(false);
  await waitUntil("the ssh sensor answering after the restart", 60_000, async () => {
    if (exited(state.agentProc)) throw new Error("the restarted agent exited");
    return (await bannerOf(SSH_PORT)).startsWith("SSH-");
  });
  const second = await login("yes");
  checkRun(second, "second (StrictHostKeyChecking=yes)");
  assert(readFileSync(known, "utf8") === savedKey, "known_hosts changed on the second run");

  const exactly = (list, when) => {
    assert(list.length === 2, `${when}: ${list.length} sessions reported commands, want 2`);
    for (const [n, cmds] of list.entries()) {
      assert(JSON.stringify(cmds) === JSON.stringify(commands), `${when}: session ${n + 1} reported ${JSON.stringify(cmds)}, want ${JSON.stringify(commands)}`);
    }
  };
  exactly(await sessions(2), "at first");
  // A late extra event must fail too: read them all again a second later.
  await sleep(1_000);
  exactly(await commandsBySession(), "a second later");
  const all = await incidentsOf("ssh");
  assert(!all.some((i) => eventOf(i) === "sudo_password"), "a sudo_password was reported though sudo asked for none");
  assert(!JSON.stringify(all).includes(SSH_PASSWORD), "an ssh incident holds the login password");
  const attempts = all.filter((i) => eventOf(i) === "credential_attempt");
  assert(
    attempts.length === 2 && attempts.every((i) => i.event.captured?.some((c) => c.name === "password" && c.length === SSH_PASSWORD.length)),
    `credential attempts: ${clip(JSON.stringify(attempts.map((i) => i.event.captured)))}`,
  );
  assert(!existsSync(marker), `${marker} exists: the shell wrote on this host`);
  const strays = findNamed(AGENT_HOME, "marker");
  assert(strays.length === 0, `a file named marker under the agent's home: ${strays.join(", ")}`);
  for (const suffix of ["", "-rsa", "-ecdsa"]) assertKeyFile(join(KEYS, `ssh-${SSH_PORT}${suffix}.key`));
  return (
    `run 1 (accept-new) and run 2 (yes, after the agent stopped with ${stoppedWith} and started again) both printed ` +
    `alice, notes.txt and its text, exit ${first.code} and ${second.code}; known_hosts unchanged; two sessions each ` +
    `reported ${JSON.stringify(commands)} in order; sudo -l: "a terminal is required", no password asked; ` +
    `${JSON.stringify(touchSaid)}; no marker on this host or under the agent's home; ` +
    `2 credential attempts with captured [password, ${SSH_PASSWORD.length} chars]; ssh-${SSH_PORT}.key, -rsa.key, -ecdsa.key mode 600`
  );
}

/**
 * 4. An ssh session open on the agent stays open while the rdp sensor is
 * moved to another port through the API: the agent restarts only the sensor
 * that changed. Two heartbeats later the session still answers, and
 * xfreerdp3 reaches the rdp sensor on its new port.
 */
async function sessionOutlivesCheck(sshBin, rdpBin) {
  const askpass = writeAskpass();
  const marker = `outlived-${RUN}`;
  const newPort = await freeTcpPort();
  // A shell on piped standard input (no terminal): one command now, one after the change.
  const child = guard(
    spawn(
      sshBin,
      [
        "-F", "/dev/null",
        "-T",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "PubkeyAuthentication=no",
        "-o", "PreferredAuthentications=password",
        "-o", "NumberOfPasswordPrompts=1",
        "-o", "ConnectTimeout=10",
        "-o", "LogLevel=ERROR",
        "-p", String(SSH_PORT),
        "alice@127.0.0.1",
      ],
      {
        env: { ...clientEnv(), SSH_ASKPASS: askpass, SSH_ASKPASS_REQUIRE: "force", F0_HONEYPOTS_SSH_PASSWORD: SSH_PASSWORD },
        cwd: WORK,
        stdio: ["pipe", "pipe", "pipe"],
        detached: true,
      },
    ),
    { group: true },
  );
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (d) => (stdout = (stdout + d).slice(0, 1 << 20)));
  child.stderr.on("data", (d) => (stderr = (stderr + d).slice(0, 1 << 20)));
  child.stdin.on("error", () => {}); // a session that ended: said by the waits below
  const closed = new Promise((done) => child.on("close", (code, signal) => done({ code, signal })));
  const why = () => `ssh stdout:\n${clip(lastLines(stdout), 1500)}\nstderr:\n${clip(lastLines(stderr), 1500)}`;
  let ended = null;
  try {
    child.stdin.write("whoami\n");
    await waitUntil("the session's first answer", 20_000, () => {
      if (child.exitCode !== null || child.signalCode !== null) throw new Error("the session ended");
      return stdout.includes("alice");
    }).catch((err) => {
      throw new Error(`${err.message}; ${why()}`);
    });

    // The rdp sensor moves; every other sensor is sent as it is, with its id.
    const before = (await api("/api/v1/agents")).find((a) => a.id === state.agentId);
    const sshBefore = before.sensors.find((s) => s.kind === "ssh");
    const sensors = before.sensors.map((s) => ({
      id: s.id,
      kind: s.kind,
      enabled: s.enabled,
      config: s.kind === "rdp" ? { ...s.config, port: newPort } : s.config,
    }));
    await api(`/api/v1/agents/${state.agentId}/sensors`, { method: "PUT", body: { sensors, sensorsVersion: before.sensorsVersion } });
    const savedAt = Date.now();
    // Two heartbeats after the save: the first takes the change, the second reports it running.
    let beats = 0;
    let lastBeat = savedAt;
    await waitUntil("two heartbeats after the save", 30_000, async () => {
      const seen = Date.parse((await api("/api/v1/agents")).find((a) => a.id === state.agentId).lastSeenAt);
      if (seen > lastBeat) {
        beats++;
        lastBeat = seen;
      }
      return beats >= 2;
    }, 250);
    await waitUntil("the rdp sensor on its new port", 20_000, () => tcpOpen(newPort));
    assert(!(await tcpOpen(RDP_PORT)), `the rdp sensor still listens on its old port ${RDP_PORT}`);

    // The session opened before the change still answers.
    assert(child.exitCode === null && child.signalCode === null, `the session ended with the change; ${why()}`);
    child.stdin.write(`echo ${marker}\n`);
    await waitUntil("the session's answer after the change", 20_000, () => {
      if (child.exitCode !== null || child.signalCode !== null) throw new Error("the session ended");
      return stdout.includes(marker);
    }).catch((err) => {
      throw new Error(`${err.message}; ${why()}`);
    });
    child.stdin.end("exit\n");
    ended = await Promise.race([closed, sleep(15_000).then(() => null)]);
    assert(ended !== null, `the session did not end after exit; ${why()}`);
    assert(ended.code === 0, `the session ended with ${ended.code ?? ended.signal}; ${why()}`);

    // One session reported both commands, in order: the same session, not a new one.
    const session = await waitUntil("the session's commands reported", 30_000, async () => {
      const bySession = new Map();
      for (const i of await incidentsOf("ssh")) {
        if (eventOf(i) !== "command") continue;
        const d = i.event.detail;
        if (!bySession.has(d.session)) bySession.set(d.session, []);
        bySession.get(d.session).push(d);
      }
      for (const cmds of bySession.values()) {
        const list = cmds.sort((a, b) => a.seq - b.seq).map((d) => d.command);
        if (list.includes(`echo ${marker}`)) return list;
      }
      return null;
    });
    assert(
      JSON.stringify(session) === JSON.stringify(["whoami", `echo ${marker}`, "exit"]),
      `the session reported ${JSON.stringify(session)}`,
    );
    const after = (await api("/api/v1/agents")).find((a) => a.id === state.agentId);
    const sshAfter = after.sensors.find((s) => s.kind === "ssh");
    assert(sshAfter.id === sshBefore.id, `the ssh sensor's id changed: ${sshBefore.id} → ${sshAfter.id}`);
    assert(sshAfter.state === "running", `the ssh sensor reports ${sshAfter.state}`);

    // xfreerdp3 reaches the rdp sensor where it listens now.
    const run = await runClient(rdpBin, [`/v:127.0.0.1:${newPort}`, "/u:carol", "/p:x", "/cert:ignore", "+auth-only"], clientEnv());
    const request = await waitUntil("the rdp connection request on the new port", 30_000, async () =>
      (await incidentsOf("rdp")).find((i) => eventOf(i) === "connection_request" && i.event.detail.cookie_user === "carol"),
    ).catch((err) => {
      throw new Error(`${err.message}; xfreerdp3 exit ${run.code ?? run.signal}:\n${clip(lastLines(`${run.stdout}${run.stderr}`), 1500)}`);
    });
    return (
      `ssh session open across the rdp sensor's move ${RDP_PORT} → ${newPort} and ${beats} heartbeats: it answered ` +
      `whoami before and "echo ${marker}" after, one session reported ${JSON.stringify(session)}, exit 0; ` +
      `the ssh sensor kept its id and runs; the old port closed; xfreerdp3 on :${newPort}: connection_request ` +
      `cookie_user "carol" (incident ${request.id})`
    );
  } finally {
    clientOutput.push(stdout, stderr);
    if (ended === null && child.exitCode === null && child.signalCode === null) killTree(child, "SIGKILL");
  }
}

/** The agent's VmRSS and VmHWM in KiB, from /proc/<pid>/status. */
function memoryOf(pid) {
  const text = readFileSync(`/proc/${pid}/status`, "utf8");
  const kib = (field) => {
    const m = new RegExp(`^${field}:\\s+(\\d+) kB$`, "m").exec(text);
    if (!m) throw new Error(`/proc/${pid}/status has no ${field}`);
    return Number(m[1]);
  };
  return { rss: kib("VmRSS"), hwm: kib("VmHWM") };
}

/** Sets the agent's VmHWM back to its VmRSS (clear_refs 5, Linux 4.0 and later). */
function resetPeak(pid) {
  writeFileSync(`/proc/${pid}/clear_refs`, "5");
}

/**
 * VmRSS every `every` ms for `ms` ms: the samples in KiB, VmHWM at the end,
 * and the peak, the larger of VmHWM and the highest sample. VmHWM alone can
 * miss a peak: the kernel records it when pages are unmapped, and the Go
 * runtime hands memory back with madvise, so a sample can be over it.
 */
async function sampleMemory(pid, ms, every = 100) {
  const rss = [];
  const until = Date.now() + ms;
  while (Date.now() < until) {
    rss.push(memoryOf(pid).rss);
    await sleep(every);
  }
  const hwm = memoryOf(pid).hwm;
  return { rss, hwm, peak: Math.max(hwm, ...rss) };
}

const MIB = 1024; // KiB
const mib = (kib) => (kib / MIB).toFixed(1);
const median = (xs) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];

/** The agent's resident memory limits (spec §4; scripts/bench/budgets.json, agent.memory). */
const AGENT_IDLE_MAX_KIB = 40 * MIB;
const AGENT_HEARTBEAT_ADDS_MAX_KIB = 8 * MIB;
/** The agent's heartbeat interval in this run (F0_AGENT_POLL_INTERVAL). */
const POLL_S = 2;

/**
 * 5. The agent's VmRSS and VmHWM with the rdp, smb and ssh sensors: idle
 * across 30 heartbeats with their usual answer, then three heartbeats that
 * each deliver 16 new decoy files of 256 KiB (custom_image tokens, random
 * bytes: incompressible), then 30 heartbeats while it holds them. The API
 * answers with its length declared (no Caddy, no gzip here). Answers a
 * summary line; the figures, in KiB, also go to the printed output as one
 * JSON line.
 */
async function agentMemoryCheck() {
  const pid = state.agentProc.pid;
  assert(existsSync(`/proc/${pid}/status`), "no /proc/<pid>/status: the measurement needs Linux");
  // Settled: the sensors listen and the first answers (the word_doc's file among them) are applied.
  await sleep(10 * POLL_S * 1000);
  const settled = memoryOf(pid);

  // Idle: the usual answer (three sensors' configuration; the decoy bytes already held go without data).
  resetPeak(pid);
  const idle = await sampleMemory(pid, 30 * POLL_S * 1000, 250);
  const idleStart = idle.rss[0];
  const idleMax = Math.max(...idle.rss);
  const idleAdds = idle.peak - median(idle.rss);

  // The largest decoy answer, three times: 16 new files each time, so every one is sent again.
  const ART = 262_144;
  const largest = [];
  for (let round = 1; round <= 3; round++) {
    const files = [];
    for (let i = 1; i <= 16; i++) {
      const { id } = await api("/api/v1/tokens", { method: "POST", body: { type: "custom_image", memo: `memory ${RUN} ${round}.${i}` } });
      await api(`/api/v1/tokens/${id}/image`, {
        method: "POST",
        body: { data: randomBytes(ART).toString("base64"), contentType: "image/png", filename: `scan-${round}-${i}.png` },
      });
      files.push({ name: `scan-${String(i).padStart(2, "0")}.png`, token_id: id });
    }
    const before = await sampleMemory(pid, 2_000, 100);
    const rssBefore = median(before.rss);
    resetPeak(pid);
    // The smb share's files become the 16; every other sensor is sent as it is, with its id.
    const row = (await api("/api/v1/agents")).find((a) => a.id === state.agentId);
    const sensors = row.sensors.map((s) => ({
      id: s.id,
      kind: s.kind,
      enabled: s.enabled,
      config: s.kind === "smb" ? { ...s.config, files } : s.config,
    }));
    await api(`/api/v1/agents/${state.agentId}/sensors`, { method: "PUT", body: { sensors, sensorsVersion: row.sensorsVersion } });
    const during = await sampleMemory(pid, 10 * POLL_S * 1000, 100);
    const after = await sampleMemory(pid, 2_000, 100);
    largest.push({
      round,
      rssBeforeKiB: rssBefore,
      hwmKiB: during.hwm,
      peakKiB: during.peak,
      peakAddsKiB: during.peak - rssBefore,
      rssAfterKiB: median(after.rss),
    });
  }
  // Idle again, now holding the 16 files: each answer names them without their
  // bytes, and the agent puts the held bytes back into the configuration it
  // hands its sensors (decoycache.go, resolve), so every heartbeat handles them.
  resetPeak(pid);
  const held = await sampleMemory(pid, 30 * POLL_S * 1000, 250);
  const heldAdds = held.peak - median(held.rss);
  const finalMem = memoryOf(pid);
  const answerBytes = 16 * Math.ceil(ART / 3) * 4;
  const figures = {
    pollSeconds: POLL_S,
    settledKiB: settled,
    idle: { samples: idle.rss.length, rssMinKiB: Math.min(...idle.rss), rssMedianKiB: median(idle.rss), rssMaxKiB: idleMax, hwmKiB: idle.hwm, peakKiB: idle.peak, peakAboveMedianKiB: idleAdds, rssStartKiB: idleStart },
    largest: { decoyBase64Bytes: answerBytes, rounds: largest },
    heldIdle: { samples: held.rss.length, rssMinKiB: Math.min(...held.rss), rssMedianKiB: median(held.rss), rssMaxKiB: Math.max(...held.rss), hwmKiB: held.hwm, peakKiB: held.peak, peakAboveMedianKiB: heldAdds },
    endKiB: finalMem,
  };
  say(`agent memory: ${JSON.stringify(figures)}`);
  const idleOk = idle.peak <= AGENT_IDLE_MAX_KIB;
  const beatOk = idleAdds <= AGENT_HEARTBEAT_ADDS_MAX_KIB;
  const summary =
    `idle with rdp, smb and ssh: VmRSS ${mib(Math.min(...idle.rss))}–${mib(idleMax)} MiB (median ${mib(median(idle.rss))}), ` +
    `peak ${mib(idle.peak)} MiB over 30 heartbeats, ${mib(idleAdds)} MiB above the median; ` +
    `the largest decoy answer (${(answerBytes / 1e6).toFixed(2)} MB of base64): ` +
    largest.map((r) => `peak ${mib(r.peakKiB)} MiB, +${mib(r.peakAddsKiB)} MiB over before, ${mib(r.rssAfterKiB)} MiB after`).join("; ") +
    `; then idle holding those 16 files: VmRSS ${mib(Math.min(...held.rss))}–${mib(Math.max(...held.rss))} MiB, ` +
    `peak ${mib(held.peak)} MiB over 30 heartbeats, ${mib(heldAdds)} MiB above the median`;
  assert(idleOk, `the idle agent reached ${mib(idle.peak)} MiB, over ${mib(AGENT_IDLE_MAX_KIB)} MiB; ${summary}`);
  assert(beatOk, `a usual heartbeat added ${mib(idleAdds)} MiB, over ${mib(AGENT_HEARTBEAT_ADDS_MAX_KIB)} MiB; ${summary}`);
  return summary;
}

// ---------------------------------------------------------------- run

say(
  `honeypot checks: ${INSIDE ? `namespace (host ${NS_HOST}, loopback only)` : "HOST NETWORK (F0_E2E_ALLOW_HOST_NET=1)"}; ` +
    `API :${API_PORT}, agent rdp :${RDP_PORT} smb :${SMB_PORT} ssh :${SSH_PORT}; temp directory ${TMP}`,
);

let setupError = null;
const toRun = CHECKS.filter(([n]) => wants(n));
// Each check's clients (one, or a list), each with its path on PATH or null.
const clientBin = new Map(toRun.map(([n, , client]) => [n, [client].flat().map((c) => [c, onPath(c)])]));
const missingFor = (n) => clientBin.get(n).filter(([, p]) => !p).map(([c]) => c);
try {
  if (toRun.some(([n]) => missingFor(n).length === 0)) {
    await setUp();
    say(`stack up: agent ${state.agentId} with rdp, smb (share Finance) and ssh sensors; word_doc token ${state.word}`);
  }
} catch (err) {
  setupError = err instanceof Error ? err.message : String(err);
}

let passed = 0;
let ran = 0;
let skipped = 0;
for (const [n, name, , fn] of toRun) {
  const absent = missingFor(n);
  if (absent.length > 0) {
    const missing = missingClients(n, name, absent);
    say(missing.line);
    if (missing.fail) ran++;
    else skipped++;
    continue;
  }
  ran++;
  if (setupError) {
    say(`FAIL ${n} ${name} — setup failed: ${setupError}`);
    continue;
  }
  try {
    say(`PASS ${n} ${name} — ${await fn(...clientBin.get(n).map(([, p]) => p))}`);
    passed++;
  } catch (err) {
    say(`FAIL ${n} ${name} — ${err instanceof Error ? err.message : String(err)}`);
  }
}

if (passed < ran) {
  for (const logName of logs.keys()) sayErr(`\n--- last lines of ${logName} log ---\n${lastLines(readLog(logName), 15)}`);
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

// The name check: the run's incidents, its logs, the agent's state directory
// (keys, spool), the clients' output and everything printed.
const leaks = [];
if (NAMES.length > 0) {
  const sources = [["the printed output", printed.join("\n")], ["the clients' output", clientOutput.join("\n")]];
  // A log is printed through redact(): the checkout's path in it is not this run's to report.
  for (const logName of logs.keys()) sources.push([`the ${logName} log`, redact(readLog(logName))]);
  try {
    for (const [p, bytes] of filesUnder(AGENT_HOME)) sources.push([`the agent's ${p.slice(AGENT_HOME.length + 1)}`, bytes]);
  } catch (err) {
    sayErr(`the agent's home could not be read for the name check: ${err instanceof Error ? err.message : String(err)}`);
    leaks.push("the agent's home (unread)");
  }
  if (!setupError && state.agentId) {
    for (const kind of ["rdp", "smb", "ssh"]) {
      try {
        sources.push([`the ${kind} incidents`, JSON.stringify(await incidentsOf(kind))]);
      } catch (err) {
        sayErr(`the ${kind} incidents could not be read for the name check: ${err instanceof Error ? err.message : String(err)}`);
        leaks.push(`the ${kind} incidents (unread)`);
      }
    }
  }
  const forms = NAMES.map((n) => [n.length, nameForms(n)]);
  for (const [where, source] of sources) {
    const raw = Buffer.isBuffer(source) ? source : Buffer.from(source, "utf8");
    const folded = foldAscii(raw);
    for (const [length, list] of forms) {
      if (list.some(([needle, fold]) => (fold ? folded : raw).includes(needle))) leaks.push(`${where} (a name of ${length} chars)`);
    }
  }
}
const scanned = "the incidents, logs, the agent's state directory, client output and this output";
const shortNote = SHORT_NAMES > 0 ? `; ${SHORT_NAMES} name(s) under ${MIN_NAME} chars not searched for` : "";
say(
  leaks.length > 0
    ? `FAIL names — this machine's host or login name is in ${leaks.join("; ")}${shortNote}`
    : `names: none of this machine's ${NAMES.length} host and login names (as text, UTF-16LE, hex or base64) in ${scanned}${shortNote}`,
);
say(`(${((Date.now() - STARTED) / 1000).toFixed(0)} s)`);
const { line, code } = verdict({ passed, ran, skipped, clean: leaks.length === 0 });
say(line);
process.exit(code);
