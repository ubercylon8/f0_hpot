#!/usr/bin/env node
/**
 * f0_hpot — production installer (zero-dependency TUI).
 *
 * Node ≥ 20, no npm packages: raw ANSI spinners, progress bars, boxed
 * sections. Guides an internet deployment end to end: preflight →
 * questions → secrets → DNS records (verified) → binaries/GeoIP →
 * docker compose up → health checks → first-run card.
 *
 * Flags:
 *   --dry-run       stop before `docker compose up` (writes .env + Caddyfile)
 */
import { execFileSync, execFile, spawnSync } from "node:child_process";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
  constants,
  createWriteStream,
  mkdtempSync,
  readdirSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { createInterface } from "node:readline";
import { randomBytes } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  guardEnv, tokenTlsModeIn, plainOutput, waitForDns, dnsRecords, missingDnsRecords, versionOf,
  buildEnv, composeEnvValue,
  downloadFirst,
  ensureReadableByAll,
  geoipUrls,
  initPermsPlaceArgs,
  placeFile,
  placeOverride,
  placeTlsFiles,
  renderCaddyfile,
  writeEnvFile,
} from "./install-lib.mjs";

import { ANSWER_FIELDS, parseArgs, validateAnswers, validateOidc, oidcDefaults } from "./answers-lib.mjs";

import { runUpgrade } from "./upgrade-lib.mjs";
import { runChecks, report } from "./doctor-lib.mjs";
import { command, coldArchive, healthProbes, doctorIo, failedDnsDomains, startupLines, retryUntil, runLogged, secretsOf } from "./operations-lib.mjs";

const DEPLOY_DIR = fileURLToPath(new URL(".", import.meta.url));
const REPO_ROOT = path.resolve(DEPLOY_DIR, "..");
const ENV_PATH = path.join(DEPLOY_DIR, ".env");
const LOG_PATH = path.join(DEPLOY_DIR, "install.log");
let options;
try { options = parseArgs(process.argv.slice(2)); }
catch (error) { console.error(error.message); process.exit(2); }
const DRY_RUN = options.dryRun;
const unattended = !!options.answersPath;
const plain = plainOutput(options.answersPath, process.stdout.isTTY && process.stdin.isTTY) || options.command !== "install";
const interactive = !plain && process.stdin.isTTY;

// ---------------------------------------------------------------- TUI kit
const ESC = "";
const C = {
  reset: `${ESC}[0m`,
  bold: `${ESC}[1m`,
  dim: `${ESC}[2m`,
  green: `${ESC}[38;5;82m`,
  amber: `${ESC}[38;5;214m`,
  red: `${ESC}[38;5;196m`,
  cyan: `${ESC}[38;5;45m`,
  gray: `${ESC}[38;5;245m`,
};
if (plain) for (const key of Object.keys(C)) C[key] = "";
const ok = (s) => `${C.green}✓${C.reset} ${s}`;
const bad = (s) => `${C.red}✗${C.reset} ${s}`;
const info = (s) => process.stdout.write(`${C.dim}${s}${C.reset}\n`);

function hideCursor() {
  if (plain) return;
  process.stdout.write(`${ESC}[?25l`);
}
function showCursor() {
  if (plain) return;
  process.stdout.write(`${ESC}[?25h`);
}
process.on("exit", showCursor);

function banner() {
  if (plain) return;
  const rows = [
    "",
    `${C.green}  ███████╗ ██████╗         ${C.reset}${C.bold}f0_hpot${C.reset} ${C.dim}— deception platform installer${C.reset}`,
    `${C.green}  ██╔════╝██╔═████╗        ${C.reset}${C.dim}production · single host · docker compose${C.reset}`,
    `${C.green}  █████╗  ██║██╔██║${C.reset}`,
    `${C.green}  ██╔══╝  ████╔╝██║${C.reset}`,
    `${C.green}  ██║     ╚██████╔╝${C.reset}`,
    `${C.green}  ╚═╝      ╚═════╝ ${C.reset}`,
    "",
  ];
  process.stdout.write(rows.join("\n") + "\n");
}

function box(title, lines, color = C.green) {
  if (plain) return console.log([title, ...lines].join("\n"));
  const width = Math.min(
    Math.max(...[title, ...lines].map((l) => stripAnsi(l).length)) + 4,
    100,
  );
  // Wrap lines that would overflow the border.
  const wrapped = [];
  for (const l of lines) {
    let rest = l;
    while (stripAnsi(rest).length > width - 4) {
      const cut = width - 4;
      wrapped.push(rest.slice(0, cut));
      rest = `  ${rest.slice(cut)}`;
    }
    wrapped.push(rest);
  }
  const bar = "─".repeat(width - 2);
  process.stdout.write(`\n${color}╭${bar}╮${C.reset}\n`);
  if (title) {
    process.stdout.write(
      `${color}│${C.reset} ${C.bold}${title}${C.reset}${" ".repeat(Math.max(0, width - 3 - stripAnsi(title).length))}${color}│${C.reset}\n`,
    );
  }
  for (const l of wrapped) {
    process.stdout.write(
      `${color}│${C.reset} ${l}${" ".repeat(Math.max(0, width - 3 - stripAnsi(l).length))}${color}│${C.reset}\n`,
    );
  }
  process.stdout.write(`${color}╰${bar}╯${C.reset}\n`);
}

function stripAnsi(s) {
  return s.replace(/\x1b\[[0-9;]*m/g, "");
}

let activePhase;
function finishPhase(state = "done") {
  if (plain && activePhase) console.log(state, activePhase);
  activePhase = null;
}
function phase(n, title) {
  if (plain) {
    finishPhase();
    activePhase = title;
    return console.log("start", title);
  }
  process.stdout.write(`\n${C.cyan}${C.bold}[${n}/7] ${title}${C.reset}\n${C.dim}${"─".repeat(48)}${C.reset}\n`);
}

function spinner(text) {
  if (plain) {
    console.log("start", text);
    return { succeed: t => console.log("done", t), fail: t => console.log("failed", t) };
  }
  const frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
  const start = Date.now();
  let i = 0;
  let tail = "";
  hideCursor();
  const timer = setInterval(() => {
    const s = Math.floor((Date.now() - start) / 1000);
    process.stdout.write(
      `\r${C.cyan}${frames[i++ % frames.length]}${C.reset} ${text} ${C.dim}${s}s${C.reset}\n` +
        (tail ? `${C.dim}  ${tail}${C.reset}\x1b[1A` : "\x1b[1A"),
    );
  }, 80);
  timer.unref();
  return {
    setTail(t) {
      tail = t.slice(0, 90);
    },
    _stop() {
      clearInterval(timer);
      showCursor();
      // clear the spinner line + tail line
      process.stdout.write(`\r\x1b[K\n\x1b[K\x1b[1A`);
    },
    succeed(msg = text) {
      this._stop();
      process.stdout.write(`${ok(msg)}${" ".repeat(20)}\n`);
    },
    fail(msg = text) {
      this._stop();
      process.stdout.write(`${bad(msg)}${" ".repeat(20)}\n`);
    },
  };
}

function progress(label, fraction, extra = "") {
  if (plain) return;
  const width = 30;
  const filled = Math.round(width * Math.min(1, fraction));
  const bar = `${C.green}${"█".repeat(filled)}${C.gray}${"░".repeat(width - filled)}${C.reset}`;
  process.stdout.write(
    `\r${bar} ${String(Math.round(fraction * 100)).padStart(3)}% ${label} ${C.dim}${extra}${C.reset}    `,
  );
  if (fraction >= 1) process.stdout.write("\n");
}

const rl = interactive ? createInterface({ input: process.stdin, output: process.stdout }) : null;

// Line queue is authoritative for ALL input modes: readline (in any
// mode) only buffers while a question is pending, so paste-ahead or
// scripted lines must be captured continuously. rl.question is used
// for interactive typing only (proper line editing) when the queue is
// empty; its answer's duplicate line is then dropped from the queue.
const lineQueue = [];
let rlClosed = false;
let lineWaiter = null;
rl?.on("line", (l) => {
  lineQueue.push(l);
  lineWaiter?.();
});
rl?.on("close", () => {
  rlClosed = true;
  lineWaiter?.();
});

function nextLine() {
  return new Promise((resolve, reject) => {
    const tryTake = () => {
      if (lineQueue.length > 0) {
        // Clear the waiter BEFORE resolving, or it keeps consuming
        // (and discarding) lines meant for the next prompt.
        lineWaiter = null;
        return resolve(lineQueue.shift());
      }
      if (rlClosed) {
        lineWaiter = null;
        return reject(new Error("stdin closed before all answers were given"));
      }
      lineWaiter = tryTake;
    };
    tryTake();
  });
}

function prompt(question, { def = "", validate = () => true, hint = "" } = {}) {
  const ask = async () => {
    const suffix = def ? ` ${C.dim}(${def})${C.reset}` : "";
    let value;
    if (lineQueue.length > 0) {
      // paste-ahead / scripted input already buffered
      value = lineQueue.shift().trim() || def;
      process.stdout.write(`${C.amber}?${C.reset} ${question}${suffix}: ${value}\n`);
    } else if (rlClosed) {
      throw new Error("stdin closed before all answers were given");
    } else {
      // interactive typing: readline-managed edit line (backspace-safe)
      value = await new Promise((resolve) => {
        rl.question(`${C.amber}?${C.reset} ${question}${suffix}: `, resolve);
      });
      value = value.trim() || def;
      // the answered line may also have landed in the queue — drop it
      // only if it's the duplicate (keep genuine paste-ahead lines)
      if (lineQueue.length > 0 && lineQueue[0].trim() === value) {
        lineQueue.shift();
      }
    }
    const err = validate(value);
    if (err === true) return value;
    process.stdout.write(`${C.red}  ${err || "invalid value"}${C.reset}\n`);
    return ask();
  };
  if (hint) process.stdout.write(`${C.dim}  ${hint}${C.reset}\n`);
  return ask();
}

async function confirm(question, defYes = true) {
  const a = await prompt(`${question} ${C.dim}${defYes ? "[Y/n]" : "[y/N]"}${C.reset}`, {
    def: defYes ? "y" : "n",
  });
  return a.toLowerCase().startsWith("y");
}

async function select(question, options, prior) {
  process.stdout.write(`${C.amber}?${C.reset} ${question}\n`);
  options.forEach((o, i) => {
    process.stdout.write(
      `  ${C.green}${i + 1}${C.reset}) ${o.label}${o.hint ? ` ${C.dim}— ${o.hint}${C.reset}` : ""}\n`,
    );
  });
  const n = await prompt("choose", {
    def: String(Math.max(0, options.findIndex(o => o.value === prior)) + 1),
    validate: (v) =>
      Number.isInteger(Number(v)) && Number(v) >= 1 && Number(v) <= options.length ? true : `pick 1-${options.length}`,
  });
  return options[Number(n) - 1].value;
}

// ---------------------------------------------------------------- helpers
function run(cmd, args, opts = {}) {
  try {
    return execFileSync(cmd, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], ...opts }).trim();
  } catch (err) {
    if (opts.ignoreError) return "";
    throw err;
  }
}

function which(cmd) {
  return !!run("which", [cmd], { ignoreError: true });
}

function detectPkgManager() {
  if (existsSync("/etc/os-release")) {
    const osr = readFileSync("/etc/os-release", "utf8");
    if (/\b(ubuntu|debian)\b/i.test(osr)) return "apt";
    if (/\b(fedora|rhel|centos|rocky|alma)\b/i.test(osr)) return "dnf";
    if (/\b(arch|manjaro)\b/i.test(osr)) return "pacman";
  }
  return null;
}

function sudoPrefix() {
  if (typeof process.getuid === "function" && process.getuid() === 0) return "";
  if (which("sudo")) return "sudo ";
  throw new Error("not root and sudo not found — install dependencies as root");
}

/**
 * Set during preflight when the invoking user can't reach the docker socket
 * directly (not root, not in the docker group) but sudo can. Group membership
 * granted mid-run doesn't apply until re-login, so this run goes through sudo.
 */
let dockerSudo = false;

function dockerInfoOk(viaSudo) {
  const args = ["docker", "info", "--format", "{{.ServerVersion}}"];
  return viaSudo
    ? !!run("sudo", args, { ignoreError: true })
    : !!run(args[0], args.slice(1), { ignoreError: true });
}

async function runTask(label, cmd, args, opts = {}) {
  const sp = spinner(label);
  try {
    const secrets = secretsOf(readDeploy(".env") ?? "");
    await runLogged(opts.cwd ?? DEPLOY_DIR, cmd, args, { label, logPath: LOG_PATH, secrets });
    sp.succeed(label);
  } catch (error) {
    const message = error.message.match(/failed \(exit [0-9]+\)$/)?.[0] ?? "failed";
    sp.fail(label + " " + message + " — see deploy/install.log");
    throw new Error(label + " " + message + " — see deploy/install.log");
  }
}

function runPrivileged(label, sudo, program, args) {
  return sudo ? runTask(label, "sudo", [program, ...args]) : runTask(label, program, args);
}

async function aptInstall(pkgs, label) {
  try {
    const sudo = sudoPrefix();
    await runPrivileged("updating package lists", sudo, "apt-get", ["update", "-qq"]);
    await runPrivileged(label, sudo, "apt-get", ["install", "-y", "-qq", ...pkgs]);
    return true;
  } catch {
    process.stdout.write(
      `${C.red}  apt failed — install manually: ${pkgs.join(" ")}${C.reset}\n`,
    );
    return false;
  }
}

function log(line) {
  // Best-effort: a broken log file (wrong owner, full disk) must never
  // take down the install itself.
  try {
    // Appended, created 0600, never through a link.
    writeFileSync(LOG_PATH, `${new Date().toISOString()} ${line}\n`, {
      flag: constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0),
      mode: 0o600,
    });
  } catch {
    /* ignore */
  }
}

const validator = name => value => ANSWER_FIELDS.find(f => f.name === name).validate(value, answers);

function detectPublicIp() {
  const out = run("ip", ["route", "get", "1.1.1.1"], { ignoreError: true });
  const src = out.match(/src (\d{1,3}(?:\.\d{1,3}){3})/);
  const dev = out.match(/dev (\S+)/);
  return { ip: src?.[1] ?? "", iface: dev?.[1] ?? "" };
}

const runSync = run;
function dig(query, type, run = runSync) {
  return run("dig", ["+short", query, type, "@8.8.8.8"], { ignoreError: true });
}

/** Query a specific server, returning only the given sections (e.g. +answer). */
function digAt(server, query, type, sections = ["+answer"], run = runSync) {
  return run("dig", [query, type, `@${server}`, "+noall", ...sections], { ignoreError: true });
}

function downloadWithProgress(url, dest, label) {
  return new Promise((resolve, reject) => {
    let lastPrint = 0;
    fetch(url).then(async (res) => {
      if (!res.ok) return reject(new Error(`${url}: HTTP ${res.status}`));
      const total = Number(res.headers.get("content-length") ?? 0);
      const out = createWriteStream(dest);
      let got = 0;
      for await (const chunk of res.body) {
        got += chunk.length;
        out.write(chunk);
        // Print at most every 120ms (plus the final 100% line).
        const fraction = total > 0 ? got / total : 0;
        if (Date.now() - lastPrint > 120 || fraction >= 1) {
          lastPrint = Date.now();
          const extra = total > 0
            ? `${(got / 1e6).toFixed(1)}/${(total / 1e6).toFixed(1)} MB`
            : `${(got / 1e6).toFixed(1)} MB`;
          progress(label, fraction, extra);
        }
      }
      out.end();
      out.on("finish", () => {
        progress(label, 1, `${(got / 1e6).toFixed(1)} MB`);
        resolve();
      });
    }, reject);
  });
}

// ---------------------------------------------------------------- phases
const answers = {};

async function phasePreflight() {
  phase(1, "Preflight checks");
  if (Number(process.versions.node.split(".")[0]) < 20) {
    throw new Error(`Node.js ≥ 20 required (you have ${process.version})`);
  }
  process.stdout.write(`${ok(`Node.js ${process.version}`)}\n`);

  // Required runtime deps with their apt package names (Ubuntu/Debian).
  const REQUIRED = [
    { label: "docker engine", ok: () => which("docker"), pkg: "docker.io" },
    {
      label: "docker compose plugin",
      ok: () => !!run("docker", ["compose", "version"], { ignoreError: true }),
      pkg: "docker-compose-v2",
    },
    { label: "git", ok: () => which("git"), pkg: "git" },
    { label: "openssl", ok: () => which("openssl"), pkg: "openssl" },
    { label: "curl", ok: () => which("curl"), pkg: "curl" },
    { label: "dig (dnsutils)", ok: () => which("dig"), pkg: "dnsutils" },
  ];
  // Optional build deps (needed only to compile agent binaries).
  const BUILD = [
    { label: "go toolchain (builds agent binaries)", ok: () => which("go"), pkg: "golang-go" },
    { label: "make (builds agent binaries)", ok: () => which("make"), pkg: "make" },
  ];

  function report(list, optional) {
    const missing = [];
    for (const dep of list) {
      if (dep.ok()) process.stdout.write(`${ok(dep.label)}\n`);
      else {
        process.stdout.write(`${bad(dep.label)}${optional ? " (optional)" : ""}\n`);
        missing.push(dep);
      }
    }
    return missing;
  }

  let missing = report(REQUIRED, false);
  const missingBuild = report(BUILD, true);

  if (!interactive) {
    if (answers.buildBinaries) missing.push(...missingBuild);
    if (missing.length) throw new Error("Missing prerequisites. On Debian or Ubuntu run apt-get update && apt-get install -y " +
      missing.map(d => d.pkg).join(" "));
    if (!dockerInfoOk(false)) throw new Error("Check Docker access with docker info and start it with systemctl start docker.");
    return;
  }
  if (missing.length > 0) {
    const pm = detectPkgManager();
    if (pm === "apt") {
      const pkgs = missing.map((d) => d.pkg);
      process.stdout.write(
        `${C.amber}  missing required dependencies. The installer can run:${C.reset}\n` +
          `${C.bold}    apt-get update && apt-get install -y ${pkgs.join(" ")}${C.reset}\n`,
      );
      if (await confirm("install them now?", true)) {
        if (!(await aptInstall(pkgs, `installing ${pkgs.length} package(s) via apt`))) {
          throw new Error("dependency install failed");
        }
        // Re-verify after install.
        missing = report(REQUIRED, false);
      }
    } else {
      process.stdout.write(
        `${C.red}  install these packages manually (${pm ?? "unknown distro"}): ${missing.map((d) => d.pkg).join(" ")}${C.reset}\n`,
      );
    }
  }
  if (missing.length > 0) throw new Error("preflight failed: required dependencies missing");

  // Daemon *access*, not just binary presence: a non-root user outside the
  // docker group passes the checks above and only fails much later, at
  // compose up, with a socket permission error. Catch it here instead.
  if (dockerInfoOk(false)) {
    process.stdout.write(`${ok("docker daemon access")}\n`);
  } else {
    process.stdout.write(`${bad("docker daemon access")}\n`);
    const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
    const canSudo = !isRoot && which("sudo");
    const probeSudo = () => {
      info("checking whether sudo reaches the daemon (may prompt for your password)…");
      return dockerInfoOk(true);
    };
    let sudoReaches = canSudo && probeSudo();

    if (!sudoReaches) {
      // Neither we nor root reach the socket: the daemon itself isn't running —
      // typical right after `apt-get install docker.io` on a minimal image.
      const sudo = sudoPrefix();
      process.stdout.write(`${C.amber}  the docker daemon isn't responding — the service may not be running.${C.reset}\n`);
      if (await confirm(`run ${sudo}systemctl enable --now docker?`, true)) {
        await runPrivileged("starting docker daemon", sudo, "systemctl", ["enable", "--now", "docker"]);
      }
      // Re-probe: direct first; a non-root user may now hit the permission wall.
      if (!dockerInfoOk(false)) sudoReaches = canSudo && dockerInfoOk(true);
      if (!dockerInfoOk(false) && !sudoReaches) {
        throw new Error(`preflight failed: docker daemon unreachable — see ${sudo}journalctl -u docker`);
      }
    }

    if (dockerInfoOk(false)) {
      process.stdout.write(`${ok("docker daemon access")}\n`);
    } else {
      // The daemon is fine — this user just isn't allowed at the socket.
      const user = run("id", ["-un"], { ignoreError: true }) || process.env.USER || "";
      process.stdout.write(
        `${C.amber}  the docker daemon is running, but your user can't reach its socket.${C.reset}\n` +
          `${C.amber}  group membership takes effect at next login, so this run uses sudo either way.${C.reset}\n`,
      );
      const fix = await select("docker socket access", [
        {
          label: `add ${user} to the docker group (recommended)`,
          value: "usermod",
          hint: `sudo usermod -aG docker ${user}; future logins won't need sudo`,
        },
        { label: "use sudo for docker in this run only", value: "sudo-only", hint: "changes nothing on the host" },
        { label: "abort", value: "abort", hint: "fix access yourself, then re-run" },
      ]);
      if (fix === "abort") throw new Error("preflight failed: no docker daemon access");
      if (fix === "usermod") {
        await runTask(`adding ${user} to the docker group`, "sudo", ["usermod", "-aG", "docker", user]);
        info("group change applies at your next login; continuing this run via sudo.");
      }
      dockerSudo = true;
      process.stdout.write(`${ok("docker daemon access (via sudo this run)")}\n`);
    }
  }

  if (missingBuild.length > 0) {
    if (detectPkgManager() === "apt") {
      const pkgs = missingBuild.map((d) => d.pkg);
      if (await confirm(`also install binary-build dependencies (${pkgs.join(" ")})?`, false)) {
        await aptInstall(pkgs, `installing ${pkgs.join(" ")}`);
      } else {
        info("skipping build deps — agent binaries won't be compiled on this host.");
      }
    } else {
      info("build deps missing — agent binaries won't be compiled on this host.");
    }
  }

  // port conflicts (informational: systemd-resolved / MTA)
  const listeners = run("ss", ["-tlnup"], { ignoreError: true });
  if (/127\.0\.0\.53:53/.test(listeners)) {
    info("note: systemd-resolved listens on 127.0.0.53:53 — harmless: the gateway binds the PUBLIC ip, not loopback.");
  }
  if (/:25\b/.test(listeners)) {
    info("note: something already listens on :25 (host MTA?) — choose a custom SMTP port below or stop it.");
  }
}

async function phaseQuestions() {
  phase(2, "Deployment questions");
  const detected = detectPublicIp();
  answers.ip = await prompt("Public IP address the gateway + console listen on", {
    def: detected.ip,
    hint: `detected on interface ${detected.iface || "?"}`,
    validate: validator("ip"),
  });
  answers.iface = detected.iface;

  answers.tokenDomain = await prompt("Token base domain (attacker-facing, e.g. canary.example.com)", {
    validate: validator("tokenDomain"),
  });

  answers.consoleMode = await select("Console exposure", [
    { label: "private (recommended)", value: "private", hint: "loopback only; reach via ssh -L tunnel" },
    { label: "public", value: "public", hint: "internet-reachable with ACME TLS" },
  ]);
  if (answers.consoleMode === "public") {
    answers.consoleDomain = await prompt("Console FQDN (e.g. soc.example.com)", {
      validate: validator("consoleDomain"),
    });
    answers.acmeEmail = await prompt("ACME contact email", {
      validate: validator("acmeEmail"),
    });
  } else {
    answers.consoleDomain = "localhost";
    answers.acmeEmail = "";
  }

  answers.mailDomain = await prompt("Email-token domain (MX target)", {
    def: answers.tokenDomain,
    validate: validator("mailDomain"),
  });

  answers.tlsMode = await select("Token-surface TLS mode", [
    { label: "http", value: "http", hint: "reach-back content isn't secret; simplest" },
    { label: "import wildcard cert", value: "import", hint: "you provide cert+key for *.<token domain>" },
    { label: "acme", value: "acme", hint: "automatic HTTPS for the exact token domain via public TCP 443" },
  ], tokenTlsModeIn(readDeploy(".env") ?? ""));
  if (answers.tlsMode === "acme" && answers.consoleMode === "private") {
    answers.acmeEmail = await prompt("ACME contact email for the token certificate", {
      validate: validator("acmeEmail"),
    });
  }
  if (answers.tlsMode === "import") {
    answers.certPath = await prompt("wildcard certificate file (full chain)", {
      validate: validator("certPath"),
    });
    answers.keyPath = await prompt("wildcard private key file", {
      validate: validator("keyPath"),
    });
  }

  answers.smtpPort = await prompt("SMTP ingest port for email tokens", {
    def: "2525",
    hint: "use 25 only if no other MTA binds it",
    validate: v => validator("smtpPort")(Number(v)),
  });

  answers.geoip = await confirm("Download the DB-IP city GeoLite database (~62MB) for GeoIP?", true);
  answers.buildBinaries = which("go")
    ? await confirm("Build agent release binaries for all 5 platforms with Go?", true)
    : false;
  if (await confirm("Sign people in through an OIDC provider?", false)) {
    const raw = {};
    for (const name of ["issuer", "clientId", "clientSecretFile", "roleMap", ...Object.keys(oidcDefaults)]) {
      raw[name] = await prompt("OIDC " + name, { def: oidcDefaults[name] ?? "" });
    }
    const result = validateOidc(raw);
    if (result.problems.length) throw new Error(result.problems.join("\n"));
    answers.oidc = result.oidc;
  }
  answers.achillesUrl = await prompt("ProjectAchilles console URL (empty to skip)", {
    validate: value => !value || validator("achillesUrl")(value),
  });
}

function phaseSecrets() {
  phase(3, "Secrets & configuration");
  const sp = spinner("generating configuration");
  // An existing .env is always read: its secrets and master key are kept,
  // never regenerated (a replaced key makes the database unreadable), and its
  // other lines are kept as they are. To rotate a token, delete its line.
  const existingText = existsSync(ENV_PATH) ? readFileSync(ENV_PATH, "utf8") : null;
  const { text, notes } = buildEnv(existingText, answers, (n) => randomBytes(n).toString("base64"));
  if (composeEnvValue(text, "F0_OIDC_ISSUER"))
    answers.redirect = composeEnvValue(text, "F0_CONSOLE_URL") + "/api/v1/auth/oidc/callback";
  writeEnvFile(DEPLOY_DIR, text);
  sp.succeed(`.env written (${ENV_PATH}, mode 600)`);
  for (const note of notes) info(note);

  writeCaddyfile();
}

function writeCaddyfile() {
  const sp = spinner("rendering Caddyfile");
  let notes = [];
  if (answers.tlsMode === "import") {
    mkdirSync(path.join(DEPLOY_DIR, "certs"), { recursive: true });
    // Key 0600 and certificate 0644, whatever the source files' modes; on a
    // re-run deploy/certs belongs to uid 1000 and the write goes through it.
    notes = placeTlsFiles(path.join(DEPLOY_DIR, "certs"), answers.certPath, answers.keyPath, {
      fallback: placeThroughInitPerms,
    });
  }

  const template = readFileSync(path.join(DEPLOY_DIR, "Caddyfile.template"), "utf8");
  // 0644 whatever the umask: Caddy reads it as uid 1000.
  placeFile(path.join(DEPLOY_DIR, "Caddyfile"), renderCaddyfile(template, answers), 0o644);
  sp.succeed(`Caddyfile rendered (console: ${answers.consoleMode}, tokens: ${answers.tlsMode})`);
  for (const note of notes) info(note);
}

async function phaseDns() {
  phase(4, "DNS records");
  const records = dnsRecords(answers);
  const purpose = { A: "console (ACME + access)", NS: "delegates the token zone to the gateway", MX: "email tokens (priority 10)" };
  box(
    "Create these DNS records at your provider",
    [
      ...records.map(([t, name, value], i) => `${C.bold}${t.padEnd(4)}${C.reset}${name} ${C.dim}→${C.reset} ${value} ${C.dim}# ${i === 0 ? "glue: gateway nameserver address" : purpose[t]}${C.reset}`),
      "",
      `${C.dim}No wildcard A needed — the gateway DNS answers every name under${C.reset}`,
      `${C.dim}the delegated zone. NS values must be hostnames, not IPs.${C.reset}`,
    ],
    C.cyan,
  );
  const check = () => missingDnsRecords(answers, { dig, digAt });
  if (unattended) return waitForDns(answers.dnsWaitSeconds, {
    now: Date.now, sleep: ms => new Promise(resolve => setTimeout(resolve, ms)), check,
  });
  await prompt("press ENTER when the records are in place");
  for (;;) {
    const missing = await check();
    if (!missing.length) return [];
    for (const record of missing) console.log(bad(record));
    const action = await select("some records are not visible yet", [
      { label: "re-check", value: "retry" },
      { label: "skip verification (not recommended)", value: "skip" },
      { label: "abort install", value: "abort" },
    ]);
    if (action === "skip") return missing;
    if (action === "abort") throw new Error("aborted at DNS verification");
  }
}

async function phaseBuild() {
  phase(5, "Binaries & GeoIP");
  const releaseDir = path.join(DEPLOY_DIR, "release-bin");
  mkdirSync(releaseDir, { recursive: true });
  mkdirSync(path.join(DEPLOY_DIR, "data"), { recursive: true });
  ensureReadableByAll(path.join(DEPLOY_DIR, "data")); // mounted read-only for the API (uid 1000)

  if (answers.buildBinaries) {
    // Built in a directory of our own, then placed: after the first start
    // deploy/release-bin belongs to uid 1000, and the write goes through it.
    const out = mkdtempSync(path.join(tmpdir(), "f0-release-"));
    try {
      let built = false;
      try {
        await runTask("cross-compiling 5 agent platforms (go build)", "make", [
          "release", `OUT=${out}`,
        ], { cwd: path.join(REPO_ROOT, "agent") });
        built = true;
      } catch {
        info(`binary build failed (make -C agent release, see ${LOG_PATH}); place binaries into ${releaseDir} yourself (make -C agent release OUT=<dir>, then copy them there).`);
      }
      if (built) {
        const sp = spinner(`placing agent binaries in ${releaseDir}`);
        try {
          const names = readdirSync(out).filter((n) => n.startsWith("f0-deception-agent-"));
          for (const name of names) {
            placeFile(path.join(releaseDir, name), readFileSync(path.join(out, name)), 0o755, {
              fallback: placeThroughInitPerms,
            });
          }
          sp.succeed(`${names.length} agent binaries placed in ${releaseDir}`);
        } catch (err) {
          sp.fail(`the agent binaries were built but could not be placed in ${releaseDir}`);
          info(err.message.startsWith("cannot write") ? err.message : `placing them failed: ${err.code ? `${err.code}: ` : ""}${err.message}`);
        }
      }
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  } else {
    info("skipping binary build — place release binaries into deploy/release-bin yourself (make -C agent release).");
  }

  if (answers.geoip && !existsSync(path.join(DEPLOY_DIR, "data", "dbip-city-lite.mmdb"))) {
    // Downloaded and unpacked in a private directory, then placed 0644 (the
    // API reads it as uid 1000).
    const dl = mkdtempSync(path.join(DEPLOY_DIR, "data", ".download-"));
    try {
      await downloadFirst(
        geoipUrls(),
        (url) => downloadWithProgress(url, path.join(dl, "dbip-city-lite.mmdb.gz"), "geoip db"),
        "Place a MaxMind-format city database at deploy/data/dbip-city-lite.mmdb and run the installer again, or install without GeoIP.",
      );
      const sp = spinner("decompressing geoip db");
      run("gunzip", ["-f", path.join(dl, "dbip-city-lite.mmdb.gz")]);
      placeFile(path.join(DEPLOY_DIR, "data", "dbip-city-lite.mmdb"), readFileSync(path.join(dl, "dbip-city-lite.mmdb")), 0o644);
      sp.succeed("geoip database ready (DB-IP city-lite)");
    } finally {
      rmSync(dl, { recursive: true, force: true });
    }
  } else if (answers.geoip) {
    ensureReadableByAll(path.join(DEPLOY_DIR, "data", "dbip-city-lite.mmdb"));
    info("geoip database already present, keeping it.");
  }
}

function composeArgs(args) {
  return ["compose", "-f", path.join(DEPLOY_DIR, "docker-compose.yml"), "--env-file", ENV_PATH, ...args];
}

function compose(args, label) {
  return dockerSudo
    ? runTask(label, "sudo", ["docker", ...composeArgs(args)])
    : runTask(label, "docker", composeArgs(args));
}

/** The docker command as this run invokes it, for messages. */
const dockerCommand = () => `${dockerSudo ? "sudo " : ""}docker`;

/**
 * Fallback of placeFile for deploy/certs and deploy/release-bin once they
 * belong to uid 1000: the init-perms image, run as uid 1000 with every
 * capability dropped and none added, and only the target directory mounted
 * (an override written to a private temporary directory), writes the file
 * from stdin. Works for anyone who can run docker (this run's way, with or
 * without sudo); the data never appears on a command line.
 */
function placeThroughInitPerms(file, data, mode) {
  const size = typeof data === "string" ? Buffer.byteLength(data) : data.length;
  const { dir, args } = initPermsPlaceArgs(DEPLOY_DIR, file, mode, size);
  const own = mkdtempSync(path.join(tmpdir(), "f0-place-"));
  try {
    const override = path.join(own, "place.yml");
    placeFile(override, placeOverride(dir), 0o600);
    const full = ["compose", "-f", path.join(DEPLOY_DIR, "docker-compose.yml"), "-f", override, "--env-file", ENV_PATH, ...args];
    log(`writing ${file} (mode ${mode.toString(8)}) through init-perms as uid 1000, ${dir} only`);
    const r = dockerSudo
      ? spawnSync("sudo", ["docker", ...full], { input: data, stdio: ["pipe", "pipe", "pipe"] })
      : spawnSync("docker", full, { input: data, stdio: ["pipe", "pipe", "pipe"] });

    if (r.status !== 0) {
      throw new Error(
        `cannot write ${file}: ${path.dirname(file)} belongs to uid 1000, and writing it through the init-perms ` +
          `container failed (${dockerCommand()} compose … run init-perms, ${r.error ? r.error.message : `exit ${r.status}`}` +
          `). Check that ${dockerCommand()} compose works for this account, and see ${LOG_PATH}.`,
      );
    }
  } finally {
    rmSync(own, { recursive: true, force: true });
  }
}

async function phaseDeploy(missing) {
  phase(6, "Launch & health checks");
  if (DRY_RUN) {
    info("--dry-run: skipping docker compose up. .env and Caddyfile are ready.");
    return;
  }
  // init-perms runs first and exits 0 by design; the api and console start
  // only once it has. If it fails, `up` fails and its log says why.
  try {
    await compose(["up", "-d", "--build"], "docker compose up -d --build");
  } catch (err) {
    info(`if init-perms failed, \`${dockerCommand()} compose -f deploy/docker-compose.yml logs init-perms\` says what it could not hand over.`);
    throw err;
  }

  const missingConsole = answers.consoleMode === "public" &&
    missing.includes("A " + answers.consoleDomain + " " + answers.ip);
  await checkLaunch(answers, missingConsole);
}

async function checkLaunch(config, missingConsole = false) {
  const token = composeEnvValue(readFileSync(ENV_PATH, "utf8"), "F0_ADMIN_TOKEN");
  const probes = healthProbes(config, token);
  probes["gateway.dns"] = async signal => {
    const failed = await failedDnsDomains(config, domain => healthProbes(domain, token)["gateway.dns"](signal));
    return failed.length === 0;
  };
  if (missingConsole) {
    const io = doctorIo(DEPLOY_DIR, undefined, dockerSudo);
    probes["api.status"] = async signal => (await io.services(signal, true)).healthy;
  }
  for (const [id, probe] of Object.entries(probes)) {
    const sp = spinner("health " + id);
    const ok = await retryUntil(probe, { deadlineMs: id === "api.status" || id === "gateway.https" ? 180_000 : 30_000 });
    if (ok) sp.succeed("healthy " + id);
    else {
      sp.fail("failed " + id);
      if (id === "api.status") {
        const args = composeArgs(["logs", "--no-color", "--no-log-prefix", "--tail", "30", "api"]);
        const logs = dockerSudo ? run("sudo", ["docker", ...args], { ignoreError: true }) : run("docker", args, { ignoreError: true });
        for (const line of startupLines(logs)) info(line);
      }
      throw new Error("health check failed " + id);
    }
  }
}

function readDeploy(name) {
  const file = path.join(DEPLOY_DIR, name);
  if (!existsSync(file)) return null;
  // Never copy a symlink target into the world-readable Caddyfile backup.
  if (name === "Caddyfile" && !lstatSync(file).isFile()) throw new Error("expected a regular Caddyfile");
  return readFileSync(file, "utf8");
}

async function upgrade() {
  let ownedArchive;
  const result = await runUpgrade({
    onInterrupt(handler) {
      const signals = ["SIGINT", "SIGTERM", "SIGHUP"];
      for (const signal of signals) process.on(signal, handler);
      return () => { for (const signal of signals) process.off(signal, handler); };
    },
    removeArchive(name) {
      // Never unlink a pre-existing archive on an exclusive-create failure.
      if (name === ownedArchive) rmSync(path.join(DEPLOY_DIR, "backups", name), { force: true });
    },
    print: console.log,
    exit: code => process.exit(code),
    read: readDeploy, now: Date.now,
    run: (...args) => args[0] === "compose" && ["build", "up"].includes(args[1])
      ? runTask("docker " + args.join(" "), "docker", args)
      : command(DEPLOY_DIR, "docker", args),
    write: (name, data, mode) => placeFile(path.join(DEPLOY_DIR, name), data, mode),
    archive: (id, image, name, signal) => coldArchive(DEPLOY_DIR, id, image, name, signal, () => { ownedArchive = name; }),
    health: checkLaunch,
    version: () => run("git", ["rev-parse", "HEAD"], { cwd: REPO_ROOT, ignoreError: true }),
  });
  for (const { state, id, detail } of result.steps) console.log(state, id, detail);
  console.log("Version", result.from, "→", result.to);
  if (result.summary) console.log(result.summary);
  if (result.restore) console.log(result.restore);
  process.exitCode = result.ok ? 0 : 1;
}

function phaseFinish() {
  phase(7, "Done");
  const consoleUrl =
    answers.consoleMode === "public" ? `https://${answers.consoleDomain}` : "http://127.0.0.1:8080";
  const tunnelHint =
    answers.consoleMode === "public"
      ? ""
      : `${C.dim}reach it via: ssh -L 8080:127.0.0.1:8080 <user>@${answers.ip}${C.reset}`;
  const agentUrl =
    answers.tlsMode === "http" ? `http://${answers.tokenDomain}` : `https://${answers.tokenDomain}`;
  box(
    "f0_hpot is live",
    [
      `${C.bold}console${C.reset}      ${consoleUrl}`,
      ...(answers.redirect ? ["Register redirect URI " + answers.redirect] : []),
      ...(tunnelHint ? [tunnelHint] : []),
      "Read F0_ADMIN_TOKEN and F0_ENROLLMENT_TOKEN securely from deploy/.env.",
      "Manage additional access keys in Settings.",
      `${C.bold}token surface${C.reset}   ${agentUrl} (${answers.tlsMode}) — plant tokens from the console`,
      "backups        docker compose -f deploy/docker-compose.yml exec api f0-backup --keep 7",
      "doctor         node deploy/install.mjs doctor",
      `${C.bold}logs${C.reset}           ${dockerSudo ? "sudo " : ""}docker compose -f deploy/docker-compose.yml logs -f · install log: ${LOG_PATH}`,
    ],
    C.green,
  );
}

// ---------------------------------------------------------------- main
async function main() {
  if (unattended) {
    let result;
    try { result = validateAnswers(JSON.parse(readFileSync(options.answersPath, "utf8"))); }
    catch { result = { problems: ["Cannot read answers as JSON."] }; }
    if (result.problems.length) {
      for (const problem of result.problems) console.error(problem);
      process.exitCode = 2;
      return;
    }
    Object.assign(answers, result.answers);
  }
  banner();
  try {
    guardEnv(existsSync(ENV_PATH) ? readFileSync(ENV_PATH, "utf8") : null);
    if (!interactive && !unattended) throw new Error("Provide --answers <file> without a terminal.");
    const prior = readDeploy(".installed-version");
    if (prior !== null) {
      const old = versionOf(prior.trim());
      const next = versionOf(run("git", ["rev-parse", "HEAD"], { cwd: REPO_ROOT, ignoreError: true }));
      if (old !== next) info(`This install is at ${old}. To move it to ${next} behind a backup, run: node deploy/install.mjs upgrade`);
    }
    await phasePreflight();
    if (interactive) await phaseQuestions();
    phaseSecrets();
    if (DRY_RUN) {
      if (answers.redirect) info("Register redirect URI " + answers.redirect);
      info("--dry-run: .env and Caddyfile ready. DNS and launch skipped.");
      return;
    }
    const missing = await phaseDns();
    await phaseBuild();
    await phaseDeploy(missing);
    const version = versionOf(run("git", ["rev-parse", "HEAD"], { cwd: REPO_ROOT, ignoreError: true }));
    placeFile(path.join(DEPLOY_DIR, ".installed-version"), version + "\n", 0o644);
    phaseFinish();
    if (missing.length) {
      for (const record of missing) console.log("DNS still missing", record);
      process.exitCode = 3;
    }
  } catch (err) {
    finishPhase("failed");
    box("installation failed", [err.message], C.red);
    process.exitCode = 1;
  } finally {
    finishPhase();
    rl?.close();
  }
}

if (options.command === "doctor") {
  const result = report(await runChecks(doctorIo(DEPLOY_DIR, signal => {
    const lookup = (program, args) => command(DEPLOY_DIR, program, args, signal);
    return {
      dig: (name, type) => dig(name, type, lookup),
      digAt: (server, name, type, sections) => digAt(server, name, type, sections, lookup),
    };
  })));
  if (options.json) console.log(JSON.stringify(result));
  else {
    for (const { state, id, detail } of result.checks) console.log(state, id, detail);
    console.log(["pass", "warn", "fail"].map(state => result.checks.filter(c => c.state === state).length + " " + state).join(", "));
  }
  process.exitCode = result.ok ? 0 : 1;
} else if (options.command === "upgrade") await upgrade();
else await main();
