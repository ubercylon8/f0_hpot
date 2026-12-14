// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import test from "node:test";
import assert from "node:assert/strict";
import { runUpgrade } from "./upgrade-lib.mjs";
import { buildEnv } from "./install-lib.mjs";
const text = buildEnv(null, { ip: "203.0.113.10", tokenDomain: "tokens.example.com", consoleMode: "private",
  consoleDomain: "localhost", mailDomain: "tokens.example.com", tlsMode: "http", smtpPort: 2525 }, () => "hidden").text;

async function fixture({ online = true, running = true, fail, env = text } = {}) {
  const calls = [];
  const result = await runUpgrade({
    read: name => name === ".env" ? env : "a".repeat(40),
    now: () => Date.UTC(2026, 11, 14),
    run: async (...args) => {
      const command = args.join(" ");
      calls.push(command);
      if (command === fail) throw new Error("hidden");
      if (command.includes("inspect")) return JSON.stringify({ Image: "image", State: { Running: running } });
      if (command.includes("command -v")) return online ? "yes" : "no";
      return "container";
    },
    archive: async () => { calls.push("archive"); if (fail === "archive") throw new Error("hidden"); },
    write: name => calls.push(name), health: () => calls.push("health"),
  });
  assert.doesNotMatch(JSON.stringify([calls, result]), /hidden/);
  return { calls, result };
}
test("verified online backup before config, build, start and record", async () => {
  const { calls, result } = await fixture();
  assert.ok(result.ok);
  assert.deepEqual(result.steps.map(s => s.id), ["env","host","backup","config","build","start","health","record"]);
  assert.ok(calls.includes("compose exec -T api f0-backup --out pre-upgrade-20261214T000000Z.db"));
  assert.deepEqual(calls.slice(-4), ["compose build", "compose up -d", "health", ".installed-version"]);
});
test("old API stops just for the cold copy, a stopped API stays stopped until up", async () => {
  for (const running of [true, false]) {
    const { calls, result } = await fixture({ online: false, running });
    assert.ok(result.ok);
    assert.deepEqual(calls.filter(c => /^(compose (stop|start|build)|archive)/.test(c)),
      running ? ["compose stop api","archive","compose start api","compose build"] : ["archive","compose build"]);
  }
});
test("backup failure restarts only what we stopped and prevents build", async () => {
  const { calls, result } = await fixture({ online: false, fail: "archive" });
  assert.equal(result.ok, false);
  assert.equal(calls.at(-1), "compose start api");
  assert.ok(!calls.includes("compose build"));
});
test("failed build never replaces existing containers", async () => {
  const { calls, result } = await fixture({ fail: "compose build" });
  assert.equal(result.ok, false);
  assert.equal(calls.at(-1), "compose build");
});
test("missing and unsafe configuration stop before docker", async () => {
  for (const env of [null, text + "export F0_MASTER_KEY=hidden"]) {
    const { calls, result } = await fixture({ env });
    assert.deepEqual(calls, []);
    assert.equal(result.steps[0].detail, "nothing to upgrade here; run the installer");
  }
});
