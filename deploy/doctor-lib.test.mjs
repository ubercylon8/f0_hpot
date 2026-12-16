// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import test from "node:test";
import assert from "node:assert/strict";
import { runChecks, report } from "./doctor-lib.mjs";

const text = "F0_TOKEN_DOMAINS=tokens.example.com\nF0_GATEWAY_IP=203.0.113.10\nF0_ADMIN_TOKEN=hidden\nF0_MASTER_KEY=hidden\nF0_OIDC_ISSUER=https://id.example.com";
const good = {
  read: () => text, mode: () => 0o600, disk: () => 2 ** 31, docker: () => true,
  services: () => ({ running: true, healthy: true }), probe: () => true,
  delegation: () => true, discover: () => ({ issuer: "https://id.example.com" }), recent: () => true,
};
const ids = ["host.docker","host.disk","env.present","env.mode","env.placeholders","env.master_key",
  "containers.running","api.health","api.status","gateway.http","gateway.dns","dns.delegation","oidc.discovery","backup.recent"];
test("ordered passing checks and JSON", async () => {
  const checks = await runChecks(good);
  assert.deepEqual(checks.map(c => c.id), ids);
  assert.ok(checks.every(c => c.state === "pass"));
  assert.deepEqual(report(checks), { ok: true, checks });
});
test("stopped stack, invalid settings and unreachable provider", async () => {
  const fail = () => { throw new Error("hidden\nstack"); };
  const checks = await runChecks({ read: () => text.replace("F0_MASTER_KEY=hidden", "F0_INTERNAL_SECRET=change-me"),
    mode: () => 0o644, disk: () => 1, docker: fail, services: fail, probe: fail, delegation: fail, discover: fail, recent: fail });
  assert.deepEqual(checks.map(c => c.state), ["fail","warn","pass","warn","fail","warn","fail","fail","fail","fail","fail","fail","fail","warn"]);
  assert.doesNotMatch(JSON.stringify(checks), /hidden|stack|example.com|203\.0/);
  assert.equal(report(checks).ok, false);
});
test("missing config fails dependent checks, optional issuer is skipped safely", async () => {
  for (const value of [null, text + "\nexport F0_MASTER_KEY=hidden"]) {
    const checks = await runChecks({ ...good, read: () => value });
    assert.equal(checks[2].state, "fail");
    assert.ok(checks.slice(3).every(c => c.state === "fail" && c.detail === "no configuration"));
  }
  const checks = await runChecks({ ...good, read: () => text.split("F0_OIDC")[0], discover: () => assert.fail() });
  assert.equal(checks[12].detail, "not configured");
});
test("hung check times out after ten seconds and the rest finish", async () => {
  let ms;
  const checks = await runChecks({ ...good, docker: () => new Promise(() => {}),
    timer: (fn, delay) => { ms = delay; return setImmediate(fn); }, cancel: clearImmediate });
  assert.equal(ms, 10000);
  assert.equal(checks[0].state, "fail");
  assert.equal(checks.at(-1).state, "pass");
});

test("checks every DNS domain and names the one that failed", async () => {
  const seen = [];
  const checks = await runChecks({ ...good, read: () => text.replace("tokens.example.com", "tokens.example.com, second.example.com"),
    probe(id, answers) {
      if (id === "gateway.dns") seen.push(answers.tokenDomain);
      return answers.tokenDomain !== "second.example.com";
    } });
  assert.deepEqual(seen, ["tokens.example.com", "second.example.com"]);
  assert.equal(checks[10].state, "fail");
  assert.match(checks[10].detail, /second\.example\.com/);
  assert.equal(checks[9].state, "pass");
});

test("unreadable settings stop doctor before any probe", async () => {
  let calls = 0;
  const checks = await runChecks({ ...good, read: () => text + "\nCONSOLE_DOMAIN=$X", docker: () => ++calls, disk: () => ++calls });
  assert.equal(calls, 0);
  assert.equal(checks.find(c => c.id === "env.present").detail, "cannot read CONSOLE_DOMAIN in .env: write it as a plain value");
});

test("ACME doctor reports a failing token certificate independently of HTTP", async () => {
  const checks = await runChecks({ ...good, read: () => text + "\nTOKEN_TLS_MODE=acme\nACME_EMAIL=ops@example.com",
    probe: id => id !== "gateway.https" });
  assert.deepEqual(checks.filter(c => c.state === "fail").map(c => c.id), ["gateway.https"]);
});
