/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const WATCHDOG = path.join(path.dirname(fileURLToPath(import.meta.url)), "watchdog.mjs");
const run = (input) => spawnSync(process.execPath, [WATCHDOG], { input, encoding: "utf8", timeout: 20_000 });

test("an op named like an Object.prototype member is ignored and reported, like any unknown op", () => {
  const ops = ["constructor", "__proto__", "toString", "hasOwnProperty", "valueOf", "nonsense"];
  const r = run(ops.map((op) => JSON.stringify({ op })).join("\n") + '\n{"op":"done"}\n');
  assert.equal(r.status, 0, r.stderr);
  for (const op of ops) {
    assert.match(r.stderr, new RegExp(`watchdog: ignored .*${op}.*: unknown op`), op);
  }
  assert.equal(r.stderr.trim().split("\n").length, ops.length, "one line per refused message, nothing else");
});

test("after such a message it still does its work: the listed child is killed when the pipe closes", async () => {
  const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
  try {
    const exited = new Promise((resolve) => child.once("exit", (code, signal) => resolve(signal)));
    const r = run(`{"op":"constructor"}\n{"op":"__proto__","n":${child.pid}}\n${JSON.stringify({ op: "pid", n: child.pid })}\n`);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(await exited, "SIGKILL");
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
  }
});

test("a message with fields it does not take is refused, and `done` leaves the child alone", async () => {
  const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
  try {
    const r = run(`${JSON.stringify({ op: "pid", n: child.pid })}\n{"op":"done","n":7}\n{"op":"done"}\n`);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stderr, /fields must be exactly op/);
    // Long enough for a kill to have been delivered and seen.
    await new Promise((resolve) => setTimeout(resolve, 300));
    assert.equal(child.exitCode, null);
    assert.equal(child.signalCode, null);
  } finally {
    child.kill("SIGKILL");
  }
});
