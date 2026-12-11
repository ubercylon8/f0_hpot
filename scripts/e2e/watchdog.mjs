/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The e2e scripts' watchdog: it outlives its parent to clean up after it.
 *
 * stack.mjs starts it in a session of its own with a pipe on its stdin and
 * tells it what the parent started, one JSON object per line (written with
 * JSON.stringify, which escapes every newline inside a value, so no field
 * can make a second message):
 *   {"op":"pid","n":N}       a child to kill (SIGKILL) if the parent dies
 *   {"op":"group","n":N}     a child whose whole process group to kill
 *   {"op":"unpid","n":N}     that child has exited: forget it
 *   {"op":"dir","path":P}    a temp directory (or file) to remove
 *   {"op":"undir","path":P}  the parent removed it: forget it
 *   {"op":"done"}            the parent cleaned up itself: kill nothing
 * When the pipe closes, which the kernel does however the parent ends
 * (normal exit, a signal, SIGKILL), it kills what is still listed unless it
 * was told `done`, then removes every listed path, each on its own, and
 * exits. It ignores SIGINT, SIGTERM and SIGHUP: a Ctrl-C or a closed
 * terminal reaches the parent, whose death is this process's cue.
 *
 * It trusts nothing it reads. A message must be an object of exactly one of
 * the shapes above; N a JSON number that is a safe integer greater than 1;
 * P a path temp-paths.mjs accepts (exactly one prefixed segment under the
 * temp root, no control character, a real directory or file, not a
 * symbolic link: checked when it is told and again before removal).
 * Anything else is ignored and reported on stderr.
 */
import { removeTempPath, tempPathProblem } from "./temp-paths.mjs";

for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(signal, () => {});
// The parent's stderr may be gone by the time this reports: that must not stop the clean-up.
process.stderr.on("error", () => {});

const pids = new Map(); // n -> "pid" | "group"
const paths = new Set();
let done = false;
let pending = "";

function report(text) {
  try {
    process.stderr.write(`watchdog: ${text}\n`);
  } catch {
    // nowhere to report it
  }
}
const refuse = (line, why) => report(`ignored ${JSON.stringify(line.slice(0, 300))}: ${why}`);

// Looked up with Object.hasOwn only: `constructor`, `__proto__` and
// `toString` are names every object answers to, and are not messages.
const SHAPES = {
  pid: ["n"],
  group: ["n"],
  unpid: ["n"],
  dir: ["path"],
  undir: ["path"],
  done: [],
};

/** The message on `line`, or the reason it is refused. */
function parse(line) {
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return { why: "not JSON" };
  }
  if (typeof msg !== "object" || msg === null || Array.isArray(msg)) return { why: "not an object" };
  if (typeof msg.op !== "string" || !Object.hasOwn(SHAPES, msg.op)) return { why: "unknown op" };
  const fields = SHAPES[msg.op];
  const keys = Object.keys(msg).sort();
  const expected = ["op", ...fields].sort();
  if (keys.length !== expected.length || keys.some((k, i) => k !== expected[i])) {
    return { why: `fields must be exactly ${expected.join(", ")}` };
  }
  if (fields.includes("n") && !(typeof msg.n === "number" && Number.isSafeInteger(msg.n) && msg.n > 1)) {
    return { why: "n must be a safe integer greater than 1" };
  }
  if (fields.includes("path") && typeof msg.path !== "string") return { why: "path must be a string" };
  return { msg };
}

function apply(line) {
  const { msg, why } = parse(line);
  if (!msg) return refuse(line, why);
  switch (msg.op) {
    case "pid":
    case "group":
      pids.set(msg.n, msg.op);
      break;
    case "unpid":
      pids.delete(msg.n);
      break;
    case "dir": {
      const problem = tempPathProblem(msg.path);
      if (problem) return refuse(line, problem);
      paths.add(msg.path);
      break;
    }
    case "undir":
      paths.delete(msg.path);
      break;
    case "done":
      done = true;
      break;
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
  if (pending !== "") refuse(pending, "no newline before the pipe closed");
  if (!done) {
    for (const [n, kind] of pids) {
      try {
        process.kill(kind === "group" ? -n : n, "SIGKILL");
      } catch {
        // gone already (or, for a group, every member is gone)
      }
    }
  }
  // Each path on its own: one that cannot be removed does not stop the rest.
  for (const path of paths) {
    try {
      const problem = removeTempPath(path);
      if (problem) report(`left ${JSON.stringify(path)}: ${problem}`);
    } catch (err) {
      report(`left ${JSON.stringify(path)}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  process.exit(0);
});
