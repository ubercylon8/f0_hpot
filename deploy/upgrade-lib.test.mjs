// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import test from "node:test";
import assert from "node:assert/strict";
import { runUpgrade } from "./upgrade-lib.mjs";
import { buildEnv } from "./install-lib.mjs";
const text = buildEnv(null, { ip: "203.0.113.10", tokenDomain: "tokens.example.com", consoleMode: "private",
  consoleDomain: "localhost", mailDomain: "tokens.example.com", tlsMode: "http", smtpPort: 2525 }, () => "hidden").text;

async function fixture({ online = true, running = true, fail, env = text, interrupt, absent, caddy = "previous" } = {}) {
  const calls = [];
  let handler;
  const result = await runUpgrade({
    read: name => name === ".env" ? env : name === "Caddyfile" ? caddy : "a".repeat(40),
    now: () => Date.UTC(2026, 11, 14),
    run: async (...args) => {
      const command = args.join(" ");
      calls.push(command);
      if (absent && command === "compose ps -aq api") return "";
      if (command === fail) throw new Error("hidden");
      if (command.includes("inspect")) return JSON.stringify({ Image: "image", State: { Running: running } });
      if (command.includes("command -v")) return online ? "yes" : "no";
      return "container";
    },
    onInterrupt: fn => { handler = fn; return () => { handler = null; }; },
    removeArchive: name => calls.push("remove " + name),
    exit: code => calls.push("exit " + code),
    print: message => calls.push(message),
    archive: async () => { calls.push("archive"); if (interrupt) handler(); if (fail === "archive") throw new Error("hidden"); },
    write: (name, data, mode) => {
      if (name === "Caddyfile.before-upgrade") assert.deepEqual([data, mode], [caddy, 0o644]);
      if (fail === name) throw new Error("hidden");
      calls.push(name);
    },
    health: () => { calls.push("health"); if (fail === "health") throw new Error("hidden"); },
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

test("interrupt restarts the API, removes the partial copy and exits 130", async () => {
  const { calls } = await fixture({ online: false, interrupt: true });
  assert.deepEqual(calls.slice(-4), ["compose start api", "remove pre-upgrade-20261214T000000Z.tar.gz",
    "interrupted: the API was started again and the partial backup was removed", "exit 130"]);
  assert.ok(!calls.includes("compose build"));
});

test("a stop error still attempts to start the API", async () => {
  const { calls } = await fixture({ online: false, fail: "compose stop api" });
  assert.equal(calls.at(-1), "compose start api");
});

for (const [args, step, summary] of [
  [{ fail: "info" }, "host", "Nothing was changed."],
  [{ fail: "archive", online: false }, "backup", "Nothing was changed. The API was started again."],
  [{ absent: true }, "backup", "No API container exists. Start the installed version first: docker compose up -d"],
  [{ fail: "compose build" }, "build", "The running containers are still the previous version. Backup: /data/backups/pre-upgrade-20261214T000000Z.db"],
  ...["compose up -d", "health"].map(fail => [{ fail }, fail === "health" ? "health" : "start",
    "The new containers are running but the API did not answer within 180 s. Check: docker compose logs api"]),
]) {
  test("safe summary for " + step + " " + args.fail, async () => {
    const { result } = await fixture(args);
    assert.equal(result.failed, step);
    assert.equal(result.summary, summary);
    assert.equal(!!result.restore, ["start", "health"].includes(step));
    if (result.restore) assert.match(result.restore, /docs\/OPERATIONS.md under Restore/);
  });
}

test("warns if restarting a previously running API fails", async () => {
  const { result } = await fixture({ online: false, fail: "compose start api" });
  assert.equal(result.failed, "backup");
  assert.match(result.summary, /could not restart/);
});

test("configuration failure preserves the running version and names the backup", async () => {
  const { result } = await fixture({ fail: "Caddyfile" });
  assert.equal(result.failed, "config");
  assert.equal(result.summary, "The running containers are still the previous version. Backup: " + result.backup);
});

test("upgrade preserves quoted configuration, saving only a changed Caddyfile first", async () => {
  const env = text.replace("CONSOLE_PUBLISH_IP=127.0.0.1", 'CONSOLE_PUBLISH_IP="127.0.0.1" # loopback')
    .replace("F0_TOKEN_DOMAINS=tokens.example.com", "F0_TOKEN_DOMAINS=tokens.example.com, other.example.com");
  const same = await fixture({ env, caddy: "a".repeat(40) });
  assert.ok(same.result.ok);
  assert.ok(!same.calls.includes(".env") && !same.calls.includes("Caddyfile"));
  const changed = await fixture({ env });
  assert.deepEqual(changed.calls.filter(c => c.startsWith("Caddyfile")), ["Caddyfile.before-upgrade", "Caddyfile"]);
  assert.match(changed.result.steps.find(s => s.id === "config").detail, /Caddyfile.before-upgrade/);
  const invalid = await fixture({ env: env + "\nCONSOLE_DOMAIN=$X" });
  assert.deepEqual(invalid.calls, []);
  assert.equal(invalid.result.steps[0].detail, "cannot read CONSOLE_DOMAIN in .env: write it as a plain value");
});

test("ACME upgrades reject ambiguous token sites before Docker and preserve a valid site", async () => {
  const env = buildEnv(null, { ip: "203.0.113.10", tokenDomain: "tokens.example.com", consoleMode: "public",
    consoleDomain: "console.example.com", mailDomain: "tokens.example.com", tlsMode: "acme",
    acmeEmail: "ops@example.com", smtpPort: 2525 }, () => "hidden").text;
  for (const line of [
    "F0_TOKEN_DOMAINS=tokens.example.com,other.example.com",
    "F0_TOKEN_DOMAINS=*.example.com",
    "CONSOLE_DOMAIN=TOKENS.EXAMPLE.COM",
    "ACME_EMAIL=",
    "F0_GATEWAY_ORIGIN=http://tokens.example.com",
  ]) {
    const { calls, result } = await fixture({ env: env + "\n" + line });
    assert.equal(result.failed, "env", line);
    assert.deepEqual(calls, []);
  }
  const { calls, result } = await fixture({ env });
  assert.equal(result.ok, true);
  assert.ok(!calls.includes(".env"));
});
