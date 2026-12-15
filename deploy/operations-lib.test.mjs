// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import * as ops from "./operations-lib.mjs";

for (const ready of [0, 90_000, Infinity, "throws"]) {
  test("retryUntil readiness " + ready, async () => {
    let time = 0;
    const signals = new Set();
    const ok = await ops.retryUntil(signal => {
      assert.ok(signal instanceof AbortSignal && !signals.has(signal));
      signals.add(signal);
      if (ready === "throws" && !time) throw new Error();
      return ready === "throws" || time >= ready;
    }, { deadlineMs: 180_000, now: () => time, sleep: ms => { time += ms; } });
    assert.equal(ok, ready !== Infinity);
    assert.equal(time, ready === "throws" ? 3000 : Math.min(ready, 180_000));
  });
}

test("redacts all occurrences of credential settings only", () => {
  const secrets = ops.secretsOf('F0_ADMIN_TOKEN=example.one\nF0_OIDC_CLIENT_SECRET="example.two"\nSHORT_KEY=tiny\nF0_TOKEN_DOMAINS=example.com\nTOKEN_TLS_MODE=plaintext\nF0_MASTER_KEY_FILE=/keys/example\nOLD_KEY_OLD=example.three');
  assert.equal(secrets.size, 4);
  assert.equal(ops.redactLine("example.one example.two example.one tiny", secrets),
    "[redacted:F0_ADMIN_TOKEN] [redacted:F0_OIDC_CLIENT_SECRET] [redacted:F0_ADMIN_TOKEN] tiny");
});

test("streams large output, protects both streams and reports only the exit code", async t => {
  const dir = mkdtempSync(path.join(tmpdir(), "log-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const logPath = path.join(dir, "install.log");
  const opts = { label: "docker compose build", logPath, secrets: new Map([["EXAMPLE_SECRET", "test.value"]]) };
  const run = script => ops.runLogged(dir, process.execPath, ["-e", script], opts);
  await run('process.stdout.write("a".repeat(3*1024*1024)+"test.");console.log("value");console.error("test.value")');
  await assert.rejects(run("process.exit(7)"), { message: "docker compose build failed (exit 7)" });
  const log = readFileSync(logPath, "utf8");
  assert.equal(statSync(logPath).mode & 0o777, 0o600);
  assert.ok(log.length > 3*1024*1024 && !log.includes("test.value"));
  assert.equal(log.split("[redacted:EXAMPLE_SECRET]").length, 3);
});

test("startup diagnostics show names, the exact conflict and a hidden count", () => {
  const conflict = "Set only one of F0_OIDC_CLIENT_SECRET and F0_OIDC_CLIENT_SECRET_FILE";
  assert.deepEqual(ops.startupLines(["F0_EXAMPLE2 private", conflict, conflict + " extra", "other", ""].join("\n")),
    ["F0_EXAMPLE2 configuration rejected", conflict, "2 other log lines hidden"]);
});
