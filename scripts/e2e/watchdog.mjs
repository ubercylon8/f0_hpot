/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The e2e scripts' watchdog: it outlives its parent to clean up after it.
 *
 * stack.mjs starts it in a session of its own with a pipe on its stdin and
 * tells it, one line at a time, what the parent started:
 *   pid <n>      a child to kill (SIGKILL) if the parent dies
 *   group <n>    a child whose whole process group to kill
 *   unpid <n>    that child has exited: forget it
 *   dir <path>   a temporary directory (or file) to remove
 *   done         the parent cleaned up itself: kill nothing
 * When the pipe closes, which the kernel does however the parent ends
 * (normal exit, a signal, SIGKILL), it kills what is still listed unless it
 * was told `done`, removes every listed path, and exits. It ignores SIGINT,
 * SIGTERM and SIGHUP: a Ctrl-C or a closed terminal reaches the parent,
 * whose death is this process's cue.
 *
 * It trusts nothing it reads: a number must be decimal digits only and
 * greater than 1; a path must pass temp-paths.mjs (absolute, normal form,
 * strictly inside the system temp directory, carrying one of the scripts'
 * prefixes). Anything else is ignored and reported on stderr.
 */
import { rmSync } from "node:fs";
import { tempPathProblem } from "./temp-paths.mjs";

for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(signal, () => {});
// The parent's stderr may be gone by the time this reports: that must not stop the clean-up.
process.stderr.on("error", () => {});

const pids = new Map(); // pid -> "pid" | "group"
const dirs = new Set();
let done = false;
let pending = "";

const refuse = (line, why) => {
  try {
    process.stderr.write(`watchdog: ignored ${JSON.stringify(line.slice(0, 200))}: ${why}\n`);
  } catch {
    // nowhere to report it
  }
};

/** A process or group id as the parent sends it: decimal digits, greater than 1. */
function processNumber(text) {
  if (!/^\d+$/.test(text)) return null;
  const n = Number(text);
  return Number.isSafeInteger(n) && n > 1 ? n : null;
}

function apply(line) {
  const space = line.indexOf(" ");
  const verb = space === -1 ? line : line.slice(0, space);
  const arg = space === -1 ? "" : line.slice(space + 1);
  if (verb === "pid" || verb === "group" || verb === "unpid") {
    const n = processNumber(arg);
    if (n === null) return refuse(line, "not a process number (decimal digits, greater than 1)");
    if (verb === "unpid") pids.delete(n);
    else pids.set(n, verb);
  } else if (verb === "dir") {
    const problem = tempPathProblem(arg);
    if (problem) return refuse(line, problem);
    dirs.add(arg);
  } else if (verb === "done" && arg === "") {
    done = true;
  } else {
    refuse(line, "unknown instruction");
  }
}

process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  pending += chunk;
  let nl;
  while ((nl = pending.indexOf("\n")) !== -1) {
    apply(pending.slice(0, nl));
    pending = pending.slice(nl + 1);
  }
});
process.stdin.on("end", () => {
  if (!done) {
    for (const [pid, kind] of pids) {
      try {
        process.kill(kind === "group" ? -pid : pid, "SIGKILL");
      } catch {
        // gone already (or, for a group, every member is gone)
      }
    }
  }
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
  process.exit(0);
});
