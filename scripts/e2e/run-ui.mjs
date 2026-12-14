/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Runs the enabled Playwright UI suites (`pnpm e2e:ui`): each `scripts/e2e/*-ui.mjs`,
 * found at run time and run in name order, each to its end even when an
 * earlier one failed; then prints one line per suite and exits 1 if any
 * failed. No suite depends on another having run first (each sets up what
 * it needs and restores the seeded channels: AGENTS.md), so there is no
 * order list to keep in step with the files. Needs what the suites need:
 * the demo stack running and seeded, F0_E2E_KEY set (see AGENTS.md).
 * The opt-in OIDC suite starts its own stack and needs no demo key.
 *
 *   node scripts/e2e/run-ui.mjs                 # all suites
 *   node scripts/e2e/run-ui.mjs tokens agents   # some (names without -ui.mjs)
 *   F0_E2E_OIDC=1 node scripts/e2e/run-ui.mjs oidc  # isolated API and fake provider
 *
 * SIGINT, SIGTERM and SIGHUP are passed on to the running suite, which
 * cleans up its own children; the runner then stops, with 128 + the signal
 * number, running no further suite. The suite runs in a process group of
 * its own, guarded by stack.mjs: killed on any exit of the runner, also
 * SIGKILL of it (each suite protects its own children the same way).
 */
import { spawn } from "node:child_process";
import { readdirSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { configure, guard, killTree, waitExit } from "./stack.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const SUITES = readdirSync(HERE)
  .filter((f) => f.endsWith("-ui.mjs") && f !== basename(fileURLToPath(import.meta.url)))
  .map((f) => f.slice(0, -"-ui.mjs".length))
  .filter((name) => name !== "oidc" || process.env.F0_E2E_OIDC === "1")
  .sort();

const asked = process.argv.slice(2);
const unknown = asked.filter((a) => !SUITES.includes(a));
if (unknown.length > 0) {
  console.error(`unknown suite(s): ${unknown.join(" ")}; choose from ${SUITES.join(" ")}`);
  process.exit(2);
}
const run = asked.length > 0 ? SUITES.filter((s) => asked.includes(s)) : SUITES;

let current = null;
let stopping = false;
/** 128 + the number of a signal received: the runner's exit code, whatever the suites did. */
let signalExit = null;
configure({
  onSignal: (signal, code) => {
    if (stopping) return;
    stopping = true;
    signalExit = code;
    if (!current) process.exit(code);
    const suite = current;
    console.error(`\n${signal}: passing it on to the running suite`);
    suite.kill(signal);
    // The suite gets 15 s to clean up; then its whole group goes.
    waitExit(suite, 15_000).then((done) => {
      if (!done) killTree(suite, "SIGKILL");
      process.exit(code);
    });
  },
});

/** Runs one suite, its output passed through; answers its exit and its own "n/m … passed" line. */
function runSuite(name) {
  return new Promise((done) => {
    const started = Date.now();
    const child = guard(
      spawn(process.execPath, [join(HERE, `${name}-ui.mjs`)], {
        stdio: ["ignore", "pipe", "inherit"],
        detached: true,
      }),
      { group: true },
    );
    current = child;
    let tally = null;
    let pending = "";
    child.stdout.on("data", (chunk) => {
      process.stdout.write(chunk);
      pending += chunk.toString("utf8");
      const lines = pending.split("\n");
      pending = lines.pop() ?? "";
      for (const line of lines) {
        const m = /^(\d+)\/(\d+) .*passed/.exec(line);
        if (m) tally = `${m[1]}/${m[2]}`;
      }
    });
    child.on("error", (err) => done({ code: null, signal: null, error: err.message, tally, ms: Date.now() - started }));
    child.on("exit", (code, signal) => {
      current = null;
      done({ code, signal, tally, ms: Date.now() - started });
    });
  });
}

const results = [];
for (const name of run) {
  if (stopping) break;
  console.log(`\n=== ${name}-ui.mjs`);
  results.push([name, await runSuite(name)]);
}

console.log("\nUI suites:");
for (const [name, r] of results) {
  const ok = r.code === 0;
  const how = r.error ? `did not start: ${r.error}` : r.signal ? `killed by ${r.signal}` : `exit ${r.code}`;
  console.log(
    `${ok ? "PASS" : "FAIL"} ${`${name}-ui.mjs`.padEnd(18)} ${(r.tally ?? "no tally").padEnd(8)} ${how}, ${(r.ms / 1000).toFixed(0)} s`,
  );
}
const failed = results.filter(([, r]) => r.code !== 0).length;
console.log(`${results.length - failed}/${results.length} UI suites passed`);
process.exit(signalExit ?? (failed > 0 ? 1 : 0));
