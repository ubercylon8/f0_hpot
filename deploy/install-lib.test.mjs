/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  CONSOLE_CSP,
  consoleBlock,
  parseEnv,
  resolveSecrets,
} from "./install-lib.mjs";

const DEPLOY = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(DEPLOY, "..");
const random = (n) => randomBytes(n).toString("base64");
const dockerOk = spawnSync("docker", ["info"], { stdio: "ignore" }).status === 0;

test("a new install gets a 32-byte master key", () => {
  const r = resolveSecrets(null, random);
  assert.equal(Buffer.from(r.values.F0_MASTER_KEY, "base64").length, 32);
  assert.ok(r.generated.includes("F0_MASTER_KEY"));
  assert.deepEqual(r.notes, []);
});

test("an existing master key is never replaced", () => {
  const k = random(32);
  const r = resolveSecrets({ F0_MASTER_KEY: k }, random);
  assert.equal(r.values.F0_MASTER_KEY, k);
  assert.ok(!r.generated.includes("F0_MASTER_KEY"));
  assert.deepEqual(r.notes, []);
});

test("a key file and an old key of an existing install are carried over", () => {
  const r = resolveSecrets({ F0_MASTER_KEY_FILE: "/run/k", F0_MASTER_KEY_OLD: random(32) }, random);
  assert.equal(r.values.F0_MASTER_KEY_FILE, "/run/k");
  assert.ok(r.values.F0_MASTER_KEY_OLD);
  assert.equal(r.values.F0_MASTER_KEY, undefined);
  assert.deepEqual(r.notes, []);
});

test("an existing install without a key is left without, with a note", () => {
  for (const existing of [{}, { F0_MASTER_KEY: "" }]) {
    const r = resolveSecrets(parseEnv(Object.entries(existing).map(([k, v]) => `${k}=${v}`).join("\n")), random);
    assert.equal(r.values.F0_MASTER_KEY, undefined);
    assert.ok(!r.generated.includes("F0_MASTER_KEY"));
    assert.deepEqual(r.notes, [
      'No F0_MASTER_KEY in .env: stored secrets stay unencrypted. See "Encrypting secrets at rest" in CHANGELOG.md to add one.',
    ]);
  }
});

test("existing tokens are kept, missing ones generated", () => {
  const r = resolveSecrets(
    { F0_ADMIN_TOKEN: "a-fake", F0_INTERNAL_SECRET: "b-fake" },
    random,
  );
  assert.equal(r.values.F0_ADMIN_TOKEN, "a-fake");
  assert.equal(r.values.F0_INTERNAL_SECRET, "b-fake");
  assert.deepEqual(r.generated, ["F0_ENROLLMENT_TOKEN"]);
});

test("both console blocks carry the headers; HSTS only with TLS", () => {
  for (const mode of ["public", "private"]) {
    const b = consoleBlock(mode);
    for (const h of ["Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy"]) {
      assert.match(b, new RegExp(h));
    }
    assert.ok(b.includes(CONSOLE_CSP));
    assert.match(b, /X-Content-Type-Options "nosniff"/);
    assert.match(b, /X-Frame-Options "DENY"/);
    assert.match(b, /Referrer-Policy "no-referrer"/);
  }
  assert.match(consoleBlock("public"), /Strict-Transport-Security "max-age=31536000"/);
  assert.doesNotMatch(consoleBlock("private"), /Strict-Transport-Security/);
});

test("the policy allows same-origin only and no inline script", () => {
  assert.doesNotMatch(CONSOLE_CSP, /unsafe-eval|data:|blob:|\*/);
  const script = CONSOLE_CSP.split("; ").find((d) => d.startsWith("script-src"));
  assert.equal(script, "script-src 'self'");
});

test("Caddy accepts the rendered file", { skip: !dockerOk && "docker not available" }, () => {
  const template = readFileSync(path.join(DEPLOY, "Caddyfile.template"), "utf8");
  const dir = mkdtempSync(path.join(tmpdir(), "caddy-"));
  for (const mode of ["public", "private"]) {
    const file = path.join(dir, `Caddyfile.${mode}`);
    writeFileSync(
      file,
      template.replaceAll("{{CONSOLE_BLOCK}}", consoleBlock(mode)).replaceAll("{{TOKEN_BLOCK}}", ""),
    );
    const r = spawnSync("docker", [
      "run", "--rm", "-v", `${file}:/etc/caddy/Caddyfile:ro`,
      "-e", "CONSOLE_DOMAIN=console.example.com", "-e", "ACME_EMAIL=ops@example.com",
      "-e", "API_ORIGIN=api:8443", "caddy:2-alpine",
      "caddy", "validate", "--config", "/etc/caddy/Caddyfile",
    ], { encoding: "utf8" });
    assert.equal(r.status, 0, `${mode}: ${r.stderr}`);
  }
});

test("the master key reaches the api service and not the gateway", { skip: !dockerOk && "docker not available" }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), "compose-"));
  const envFile = path.join(dir, ".env");
  const key = random(32);
  writeFileSync(
    envFile,
    [
      "F0_TOKEN_DOMAINS=tokens.example.com", "F0_INTERNAL_SECRET=x-fake", "F0_ADMIN_TOKEN=y-fake",
      "CONSOLE_DOMAIN=console.example.com", `F0_MASTER_KEY=${key}`, "",
    ].join("\n"),
  );
  const r = spawnSync("docker", [
    "compose", "-f", path.join(DEPLOY, "docker-compose.yml"), "--env-file", envFile, "config", "--format", "json",
  ], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const { services } = JSON.parse(r.stdout);
  assert.equal(services.api.environment.F0_MASTER_KEY, key);
  for (const name of ["F0_MASTER_KEY", "F0_MASTER_KEY_FILE", "F0_MASTER_KEY_OLD"]) {
    assert.ok(name in services.api.environment);
    assert.ok(!(name in (services.gateway.environment ?? {})));
    assert.ok(!(name in (services.console.environment ?? {})));
  }
});

test("every variable of spec 4.12 is in AGENTS.md and deploy/.env.example", () => {
  const vars = [
    "F0_OPEN_MODE", "F0_MASTER_KEY", "F0_MASTER_KEY_FILE", "F0_MASTER_KEY_OLD",
    "F0_CREDENTIAL_RETENTION_DAYS", "F0_INCIDENT_RETENTION_DAYS", "F0_AUDIT_RETENTION_DAYS",
    "F0_CLONE_ALLOW_PRIVATE", "F0_MCP_HOST",
  ];
  const agents = readFileSync(path.join(ROOT, "AGENTS.md"), "utf8");
  const example = readFileSync(path.join(DEPLOY, ".env.example"), "utf8");
  for (const v of vars) {
    assert.ok(agents.includes(`\`${v}\``), `${v} missing from AGENTS.md`);
    assert.ok(example.includes(v), `${v} missing from deploy/.env.example`);
  }
});
