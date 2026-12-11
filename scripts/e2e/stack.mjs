/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Process lifecycle for the e2e scripts: children, temp directories, logs,
 * ports, waiting. No Playwright here (lib.mjs loads it at import), so the
 * self-contained scripts and lib.mjs's own helpers can all use it.
 *
 * What is guaranteed, for every child started through `startChild` or
 * passed to `guard`, and every directory from `createStack` or path passed
 * to `guardPath`:
 *   - normal exit, `process.exit`, an uncaught exception, an unhandled
 *     rejection, SIGINT, SIGTERM and SIGHUP: the `exit` hook SIGKILLs each
 *     child still running (its whole process group when it was started in
 *     one) and removes the paths. The signals exit with 128 + their number.
 *   - the script killed with SIGKILL (or dying any other way no hook sees):
 *     a watchdog process (watchdog.mjs, in a session of its own) holds the
 *     list and does the same when the pipe from this process closes.
 * Children started through `startChild` run in a process group of their
 * own, so what they spawn themselves goes with them while they run.
 *
 * Never signalled: a child that has exited. Every signal this module sends
 * goes through `signalChild`, which sends nothing once the child's
 * `exitCode` or `signalCode` is set. Node sets them in the same callback
 * that reaps the child, and until it is reaped the child (running or a
 * zombie) still holds its number, so a number signalled is always this
 * script's own child and never a reused one.
 *
 * Not guaranteed: SIGKILL of the watchdog itself together with the script;
 * a child that leaves its process group (setsid) before it is killed;
 * processes left in a child's group after the child itself has exited
 * (signalling the group then would name an exited child's number); a PID
 * reused by an unrelated process in the instant between a child's exit and
 * the watchdog hearing of it (it is told `unpid` in the callback that
 * reaps the child, and `done` after a clean-up of the script's own).
 * Paths are refused unless temp-paths.mjs allows them: one mkdtemp
 * directory directly under the temp root, not a symbolic link (checked at
 * registration and again at removal). The watchdog is told everything as
 * one JSON object per line (see watchdog.mjs).
 */
import { spawn } from "node:child_process";
import { createSocket } from "node:dgram";
import { createWriteStream, mkdtempSync, readFileSync, rmdirSync } from "node:fs";
import net from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { TEMP_PREFIXES, removeTempPath, tempPathProblem, tempRoot } from "./temp-paths.mjs";

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const WATCHDOG = fileURLToPath(new URL("./watchdog.mjs", import.meta.url));

/** The children still running: child -> whether it leads a process group of its own. */
const guarded = new Map();
/** Every guarded child's group flag, kept after it exits (for `killTree`). */
const groupOf = new WeakMap();
const dirs = new Set();
let watchdog = null;
let hooksInstalled = false;
let printError = (err) => console.error(err instanceof Error ? (err.stack ?? err.message) : String(err));
let onSignal = (_signal, code) => process.exit(code);

/** One message to the watchdog: JSON.stringify escapes any newline in a value, so it stays one line. */
function tell(message) {
  if (watchdog?.stdin.writable) watchdog.stdin.write(`${JSON.stringify(message)}\n`);
}

export const exited = (child) => child.exitCode !== null || child.signalCode !== null;

/**
 * The only place this module signals a number. Sends nothing to a child
 * that never started or has exited (see the header for why a number that
 * passes is this script's own child); answers whether it sent.
 */
function signalChild(child, group, signal) {
  if (child.pid === undefined || exited(child)) return false;
  try {
    process.kill(group ? -child.pid : child.pid, signal);
    return true;
  } catch {
    return false; // a group whose members are all gone, or a permission error
  }
}

/**
 * Kills every guarded child still running and removes every path;
 * synchronous, for the `exit` hook. The watchdog is told `done` as soon as
 * the kills are sent, before anything that can throw, so it never kills
 * those numbers again; each removal is on its own and cannot stop the rest.
 */
function cleanUp() {
  for (const [child, group] of guarded) signalChild(child, group, "SIGKILL");
  guarded.clear();
  tell({ op: "done" });
  for (const dir of dirs) {
    try {
      const problem = removeTempPath(dir);
      if (problem) console.error(`left ${JSON.stringify(dir)}: ${problem}`);
      else tell({ op: "undir", path: dir });
    } catch (err) {
      console.error(`left ${JSON.stringify(dir)}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  dirs.clear();
}

const SIGNAL_CODES = { SIGHUP: 129, SIGINT: 130, SIGTERM: 143 };

function installHooks() {
  if (hooksInstalled) return;
  hooksInstalled = true;
  // Its stderr is this script's: it reports there what it refused to act on.
  watchdog = spawn(process.execPath, [WATCHDOG], { detached: true, stdio: ["pipe", "ignore", "inherit"] });
  watchdog.stdin.on("error", () => {});
  // Neither the watchdog nor its pipe may keep this process alive.
  watchdog.unref();
  watchdog.stdin.unref?.();
  process.on("exit", cleanUp);
  for (const [signal, code] of Object.entries(SIGNAL_CODES)) process.on(signal, () => onSignal(signal, code));
  process.on("uncaughtException", (err) => {
    printError(err);
    process.exit(1);
  });
  process.on("unhandledRejection", (err) => {
    printError(err);
    process.exit(1);
  });
}

/**
 * How an uncaught error is printed (a script that redacts its output passes
 * its own printer), and what SIGHUP, SIGINT and SIGTERM do (default: exit
 * with 128 + the signal number, which runs the clean-up). Call before the
 * first child or directory.
 */
export function configure({ printError: printer, onSignal: handler } = {}) {
  if (printer) printError = printer;
  if (handler) onSignal = handler;
}

/**
 * Kill `child` on any exit of this process, and through the watchdog if
 * this process dies without running its hooks. `group`: it leads a process
 * group of its own (spawned with `detached: true`); while it runs, the
 * whole group is killed.
 */
export function guard(child, { group = false } = {}) {
  installHooks();
  const pid = child.pid;
  if (pid === undefined) return child; // never started: its 'error' event says why
  groupOf.set(child, group);
  if (exited(child)) return child;
  guarded.set(child, group);
  tell({ op: group ? "group" : "pid", n: pid });
  // In the callback that reaps it (exitCode is already set): forget it here and in the watchdog.
  child.once("exit", () => {
    guarded.delete(child);
    tell({ op: "unpid", n: pid });
  });
  return child;
}

/**
 * Removes `path` (a file or a directory, recursively) on any exit of this
 * process, as for a child. Throws unless temp-paths.mjs allows the path, so
 * a mistake shows at once rather than as a path the watchdog ignores.
 */
export function guardPath(path) {
  const problem = tempPathProblem(path);
  if (problem) throw new Error(`guardPath(${JSON.stringify(path)}): ${problem}`);
  installHooks();
  dirs.add(path);
  tell({ op: "dir", path });
  return path;
}

/**
 * A new `<temp root>/<prefix>XXXXXX` directory (mkdtemp), removed on any
 * exit of this process (`guardPath`). `prefix` must be one of
 * temp-paths.mjs TEMP_PREFIXES. Throws, naming the problem, before anything
 * is created when the temp root is unusable; if the new directory is then
 * refused, it is removed again.
 */
export function makeTempDir(prefix) {
  if (!TEMP_PREFIXES.includes(prefix)) throw new Error(`${prefix} is not one of temp-paths.mjs TEMP_PREFIXES`);
  const dir = mkdtempSync(join(tempRoot(), prefix));
  try {
    return guardPath(dir);
  } catch (err) {
    rmdirSync(dir); // ours, made an instant ago and still empty
    throw err;
  }
}

/** Stops `child` now, if it is still running: `signal` to it (to its group when guarded as one). */
export function killTree(child, signal = "SIGKILL") {
  signalChild(child, groupOf.get(child) ?? false, signal);
}

/** Resolves with `{ code, signal }` once `child` has exited, or null after `ms`. */
export function waitExit(child, ms) {
  return new Promise((done) => {
    if (exited(child)) return done({ code: child.exitCode, signal: child.signalCode });
    const timer = setTimeout(() => done(null), ms);
    child.once("exit", (code, signal) => {
      clearTimeout(timer);
      done({ code, signal });
    });
  });
}

/** Sends `signal` to `child` alone, then SIGKILL to its group if it has not exited after `graceMs`. */
export async function stopChild(child, signal = "SIGTERM", graceMs = 15_000) {
  if (!signalChild(child, false, signal)) return;
  if (!(await waitExit(child, graceMs))) {
    killTree(child, "SIGKILL");
    await waitExit(child, 5_000);
  }
}

/**
 * A temp directory named `<prefix>XXXXXX` and a way to start children whose
 * output goes to `<dir>/<name>.log` (appended across restarts). Both are
 * cleaned up as the header says.
 */
export function createStack(prefix) {
  const dir = makeTempDir(prefix);
  const logs = new Map();
  return {
    dir,
    logs,
    startChild(name, cmd, args, env, { cwd = ROOT } = {}) {
      const path = join(dir, `${name}.log`);
      logs.set(name, path);
      const out = createWriteStream(path, { flags: "a" });
      const child = spawn(cmd, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"], detached: true });
      child.stdout?.pipe(out, { end: false });
      child.stderr?.pipe(out, { end: false });
      child.on("error", () => {}); // reported through the caller's own wait
      return guard(child, { group: true });
    },
    readLog: (name) => (logs.has(name) ? readFileSync(logs.get(name), "utf8") : ""),
  };
}

export function freeTcpPort() {
  return new Promise((done, fail) => {
    const srv = net.createServer();
    srv.on("error", fail);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => done(port));
    });
  });
}

export function freeUdpPort() {
  return new Promise((done, fail) => {
    const sock = createSocket("udp4");
    sock.on("error", fail);
    sock.bind(0, "127.0.0.1", () => {
      const { port } = sock.address();
      sock.close(() => done(port));
    });
  });
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Polls `probe` until it returns a truthy value; throws with the last detail after `ms`. */
export async function waitUntil(what, ms, probe, every = 500) {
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
