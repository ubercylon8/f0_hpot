// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { validateAnswers, answersFromEnv, parseArgs } from "./answers-lib.mjs";
import { buildEnv, parseEnv } from "./install-lib.mjs";

const base = { ip: "203.0.113.10", tokenDomain: "tokens.example.com", consoleMode: "private", tlsMode: "http" };
test("example and defaults", () => {
  const example = JSON.parse(readFileSync(new URL("answers.example.json", import.meta.url)));
  assert.deepEqual(validateAnswers(example).problems, []);
  const { answers } = validateAnswers(base);
  assert.deepEqual(answers, { ...base, consoleDomain: "localhost", acmeEmail: "", mailDomain: base.tokenDomain,
    smtpPort: 2525, geoip: true, buildBinaries: false, dnsWaitSeconds: 0 });
  assert.deepEqual(answersFromEnv(parseEnv(buildEnv(null, answers, () => "fixture").text)), answers);
  assert.equal(answersFromEnv({}), null);
});
test("reports missing, unknown, type and certificate problems together without values", () => {
  const { problems } = validateAnswers({ ...base, ip: undefined, unknown: "hidden", tlsMode: "import",
    geoip: "hidden", certPath: "hidden", keyPath: "key" }, { exists: p => p === "key" });
  assert.equal(problems.length, 4);
  for (const field of ["ip", "unknown", "geoip", "certPath"]) assert.ok(problems.some(p => p.includes(field)));
  assert.ok(!problems.join().includes("hidden"));
});
test("commands and flags", () => {
  assert.deepEqual(parseArgs([]), { command: "install", dryRun: false, json: false, answersPath: null });
  assert.deepEqual(parseArgs(["install","--answers","file","--dry-run"]),
    { command: "install", answersPath: "file", dryRun: true, json: false });
  assert.equal(parseArgs(["upgrade"]).command, "upgrade");
  assert.equal(parseArgs(["doctor","--json"]).json, true);
  for (const args of [["--answers"], ["--answers","--json"], ["--bad"], ["install","doctor"], ["upgrade","--dry-run"]])
    assert.throws(() => parseArgs(args), /Usage/);
});
