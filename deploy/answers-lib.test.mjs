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
  assert.deepEqual(answersFromEnv(buildEnv(null, answers, () => "fixture").text), { answers: {
    ...answers, tokenDomains: [answers.tokenDomain], mailDomains: [answers.mailDomain],
  } });
  assert.ok(answersFromEnv("").problems.length);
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

const oidc = { issuer: "https://id.example.com", clientId: "console", clientSecretFile: "file", roleMap: "admin=manage" };
const vars = ["F0_CONSOLE_URL", "F0_CONSOLE_KEY_SIGN_IN", "F0_ACHILLES_URL",
  ...["ISSUER","CLIENT_ID","CLIENT_SECRET","TOKEN_AUTH_METHOD","SCOPES","ROLE_CLAIM","ROLE_MAP","PROVIDER_NAME"].map(k => "F0_OIDC_" + k)];
test("OIDC settings survive reruns and do not disclose the trimmed file", () => {
  const raw = { ...base, oidc, achillesUrl: "https://achilles.example.com" };
  const { answers, problems } = validateAnswers(raw, { read: () => "  hidden$fixture\n" });
  assert.deepEqual(problems, []);
  const first = buildEnv(null, answers, () => "fixture");
  const env = parseEnv(first.text);
  for (const name of vars) assert.ok(env[name], name);
  assert.equal(env.F0_CONSOLE_URL, "http://127.0.0.1:8080");
  assert.equal(env.F0_CONSOLE_KEY_SIGN_IN, "off");
  assert.equal(env.F0_OIDC_CLIENT_SECRET, "'hidden$fixture'");
  assert.doesNotMatch(JSON.stringify(first.notes), /hidden/);
  assert.equal(buildEnv(first.text, validateAnswers(base).answers, () => assert.fail()).text, first.text);
  const second = validateAnswers(raw, { read: () => "replacement" });
  assert.equal(buildEnv(first.text, second.answers, () => assert.fail()).text, first.text);
});
test("rejects malformed sign-in options together", () => {
  const result = validateAnswers({ ...base, oidc: { ...oidc, clientId: "", issuer: "bad", roleMap: "x" },
    achillesUrl: "bad" }, { read: () => "" });
  assert.equal(result.problems.length, 5);
});
test("Compose supplies the API with all eleven variables", () => {
  const api = readFileSync(new URL("docker-compose.yml", import.meta.url), "utf8").split("\n  api:\n")[1].split("\n  gateway:")[0];
  for (const name of vars) assert.ok(api.includes(name + ": ${" + name + ":-}"), name);
});

test("invalid IP octets and certificate inputs are refused before launch", () => {
  const result = validateAnswers({ ...base, ip: base.ip.replace(/10$/, "999"), tlsMode: "import", certPath: "", keyPath: "" });
  assert.equal(result.problems.length, 3);
});

test("private answers round-trip even with null defaults disallowed", () => {
  const { answers } = validateAnswers(base);
  assert.deepEqual(validateAnswers(answers).problems, []);
  assert.ok(validateAnswers({ ...base, smtpPort: null }).problems.length);
});

import { composeEnvValue } from "./install-lib.mjs";
test("Compose literals round-trip quotes, dollar expressions and trailing backslashes", () => {
  for (const value of ["Example's SSO", "ends\\", "a\\'b", '"quoted" $name', "${NAME} # value", "two$$dollars", "a\\nb"]) {
    const { answers, problems } = validateAnswers({ ...base, oidc: {
      ...oidc, roleMap: "admin=" + value, providerName: value,
    } }, { read: () => value });
    assert.deepEqual(problems, []);
    const { text } = buildEnv(null, answers, () => "fixture");
    for (const key of ["F0_OIDC_PROVIDER_NAME", "F0_OIDC_CLIENT_SECRET", "F0_OIDC_ROLE_MAP"]) {
      assert.equal(composeEnvValue(text, key), key === "F0_OIDC_ROLE_MAP" ? "admin=" + value : value);
    }
    assert.equal(composeEnvValue(text, "F0_ADMIN_TOKEN"), "fixture");
  }
});

test("reads quoted private bindings, normalized lists and only literal console domains", () => {
  const text = 'CONSOLE_PUBLISH_IP="127.0.0.1" # loopback\nF0_GATEWAY_IP=203.0.113.10\nF0_TOKEN_DOMAINS=One.example.com, Two.example.com\nF0_MAIL_DOMAINS="mail.example.com, Mail2.example.com"';
  const { answers } = answersFromEnv(text);
  assert.equal(answers.consoleMode, "private");
  assert.equal(answers.tokenDomain, "one.example.com");
  assert.deepEqual(answers.tokenDomains, ["one.example.com", "two.example.com"]);
  assert.equal(answers.mailDomain, "mail.example.com");
  assert.deepEqual(answers.mailDomains, ["mail.example.com", "mail2.example.com"]);
  assert.deepEqual(answersFromEnv(text + "\nCONSOLE_DOMAIN=$X"), {
    problems: ["cannot read CONSOLE_DOMAIN in .env: write it as a plain value"],
  });
});

test("every role pair must parse and a value maps to only one role", () => {
  const validate = roleMap => validateAnswers({ ...base, oidc: { ...oidc, roleMap } }, { read: () => "fixture" }).problems;
  for (const suffix of ["unknown=x", "viewer=", "viewer=manage", "viewer=" + "a".repeat(257), "", "bad"])
    assert.ok(validate("admin=manage," + suffix).length);
  assert.deepEqual(validate("admin=manage,admin=manage, viewer = a=b"), []);
});

test("ACME token HTTPS round trips with either console exposure", () => {
  for (const consoleMode of ["private", "public"]) {
    const raw = { ...base, consoleMode, tlsMode: "acme", consoleDomain: "console.example.com" };
    for (const acmeEmail of [undefined, "", "invalid"]) {
      assert.ok(validateAnswers({ ...raw, acmeEmail }).problems.some(p => p.startsWith("acmeEmail")));
    }
    const { answers, problems } = validateAnswers({ ...raw, acmeEmail: "ops@example.com" });
    assert.deepEqual(problems, []);
    const { text } = buildEnv(null, answers, () => "fixture");
    const env = parseEnv(text);
    assert.equal(env.F0_GATEWAY_ORIGIN, "https://tokens.example.com");
    assert.equal(env.CONSOLE_PUBLISH_IP, consoleMode === "public" ? base.ip : "127.0.0.1");
    assert.equal(env.ACME_EMAIL, "ops@example.com");
    assert.equal(env.TOKEN_TLS_MODE, "acme");
    assert.equal(answersFromEnv(text).answers.tlsMode, "acme");
  }
});

test("a public console cannot share the token certificate's hostname", () => {
  const { problems } = validateAnswers({ ...base, consoleMode: "public", tlsMode: "acme",
    consoleDomain: base.tokenDomain.toUpperCase(), acmeEmail: "ops@example.com" });
  assert.deepEqual(problems, ["consoleDomain: must differ from tokenDomain"]);
});
