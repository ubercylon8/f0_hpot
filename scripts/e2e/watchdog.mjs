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
 * was told `done`, removes every listed directory, and exits. It ignores
 * SIGINT, SIGTERM and SIGHUP: a Ctrl-C or a closed terminal reaches the
 * parent, whose death is this process's cue.
 */
import { rmSync } from "node:fs";

for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(signal, () => {});

const pids = new Map(); // pid -> "pid" | "group"
const dirs = new Set();
let done = false;
let pending = "";

function apply(line) {
  const space = line.indexOf(" ");
  const verb = space === -1 ? line : line.slice(0, space);
  const arg = space === -1 ? "" : line.slice(space + 1);
  if (verb === "pid" || verb === "group") pids.set(Number(arg), verb);
  else if (verb === "unpid") pids.delete(Number(arg));
  else if (verb === "dir" && arg) dirs.add(arg);
  else if (verb === "done") done = true;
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
      if (!Number.isInteger(pid) || pid <= 1) continue;
      try {
        process.kill(kind === "group" ? -pid : pid, "SIGKILL");
      } catch {
        // gone already (or, for a group, its leader's group is gone)
      }
    }
  }
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
  process.exit(0);
});
