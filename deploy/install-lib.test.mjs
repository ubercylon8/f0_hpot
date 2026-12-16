/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, readlinkSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  CONSOLE_CSP,
  buildEnv,
  renderEnv,
  writeEnvFile,
  OWNED_ENV_VARS,
  consoleBlock,
  guardEnv,
  parseEnv,
  resolveSecrets,
  INIT_PERMS_DIRS,
  PLACE_SCRIPT,
  ensureReadableByAll,
  initPermsPlaceArgs,
  placeFile,
  placeOverride,
  placeTlsFiles,
  readSourceFile,
  realIo,
  renderCaddyfile,
  assertEnvTokenTlsMode,
  TOKEN_TLS_MODES,
  downloadFirst,
  geoipUrls,
} from "./install-lib.mjs";

const DEPLOY = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(DEPLOY, "..");
const random = (n) => randomBytes(n).toString("base64");
const dockerOk = spawnSync("docker", ["info"], { stdio: "ignore" }).status === 0;
// Without Docker these tests skip locally and fail in CI, where a skip would pass for a check.
const needDocker = process.env.CI ? false : !dockerOk && "docker not available";
if (process.env.CI && !dockerOk) {
  test("docker is available in CI", () => assert.fail("the Caddy and compose checks need docker"));
}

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

// The Caddy image the console service is built from (Dockerfile, `web` stage).
const CADDY_IMAGE = /^FROM (caddy:\S+) AS web$/m.exec(readFileSync(path.join(ROOT, "Dockerfile"), "utf8"))?.[1];

const ANSWERS = { ip: "203.0.113.10", tokenDomain: "tokens.example.com", mailDomain: "tokens.example.com", smtpPort: "2525", consoleMode: "private", consoleDomain: "localhost", acmeEmail: "" };
const REMOVED_MODE = /TOKEN_TLS_MODE=on_demand was removed, because the bundled Caddy refuses to start with on-demand TLS .*Set TOKEN_TLS_MODE to http, acme for the exact token domain, or import with a wildcard certificate for the token domain \(the installer places it in deploy\/certs\/\).*Nothing was written\./;

test("the installer offers the http, import and acme token TLS modes", () => {
  assert.deepEqual(TOKEN_TLS_MODES, ["http", "import", "acme"]);
  const installer = readFileSync(path.join(DEPLOY, "install.mjs"), "utf8");
  assert.doesNotMatch(installer, /on_demand|on-demand/);
});

test("an .env holding the removed on_demand mode is refused, whatever its quoting", () => {
  // Every form Docker Compose (v5.8) reads as TOKEN_TLS_MODE=on_demand, checked with `docker compose config`.
  for (const line of [
    "TOKEN_TLS_MODE=on_demand", 'TOKEN_TLS_MODE="on_demand"', "TOKEN_TLS_MODE='on_demand'", "TOKEN_TLS_MODE=on_demand # old",
    "export TOKEN_TLS_MODE=on_demand", "export\tTOKEN_TLS_MODE=on_demand", "  TOKEN_TLS_MODE=on_demand", "TOKEN_TLS_MODE = on_demand",
    "TOKEN_TLS_MODE=http\nexport TOKEN_TLS_MODE=on_demand",
  ]) {
    const text = `F0_TOKEN_DOMAINS=tokens.example.com\n${line}\n`;
    assert.throws(() => assertEnvTokenTlsMode(text), (e) => e.message.startsWith("deploy/.env: ") && REMOVED_MODE.test(e.message), line);
    assert.throws(() => buildEnv(text, { ...ANSWERS, tlsMode: "http" }, random), REMOVED_MODE, line);
  }
  assert.throws(() => assertEnvTokenTlsMode("TOKEN_TLS_MODE=letsencrypt\n"), /not a mode the installer can set up.*Nothing was written/);
  for (const ok of [
    null, "", "TOKEN_TLS_MODE=\n", "TOKEN_TLS_MODE=http\n", "TOKEN_TLS_MODE=import\n", "# TOKEN_TLS_MODE=on_demand\n",
    "export TOKEN_TLS_MODE=on_demand\nTOKEN_TLS_MODE=import\n", "exportTOKEN_TLS_MODE=on_demand\n", "MY_TOKEN_TLS_MODE=on_demand\n",
  ]) {
    assert.doesNotThrow(() => assertEnvTokenTlsMode(ok), String(ok));
  }
});

test("an on_demand answer is refused, never replaced by another mode", () => {
  assert.throws(() => buildEnv(null, { ...ANSWERS, tlsMode: "on_demand" }, random), REMOVED_MODE);
  assert.throws(() => renderCaddyfile("{{CONSOLE_BLOCK}}\n{{TOKEN_BLOCK}}\n", { consoleMode: "private", tlsMode: "on_demand" }), REMOVED_MODE);
});

test("the installer stops on an on_demand .env before it writes anything", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "installer-"));
  for (const f of ["install.mjs", "install-lib.mjs", "answers-lib.mjs", "upgrade-lib.mjs", "operations-lib.mjs", "doctor-lib.mjs"]) writeFileSync(path.join(dir, f), readFileSync(path.join(DEPLOY, f)));
  const env = "F0_TOKEN_DOMAINS=tokens.example.com\nTOKEN_TLS_MODE=on_demand\n";
  writeFileSync(path.join(dir, ".env"), env);
  try {
    const before = readdirSync(dir).sort();
    const r = spawnSync(process.execPath, [path.join(dir, "install.mjs")], { cwd: dir, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 30_000 });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stdout, /TOKEN_TLS_MODE=on_demand was removed/);
    assert.deepEqual(readdirSync(dir).sort(), before);
    assert.equal(readFileSync(path.join(dir, ".env"), "utf8"), env);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("no Caddyfile the installer writes asks for on-demand TLS", () => {
  const template = readFileSync(path.join(DEPLOY, "Caddyfile.template"), "utf8");
  for (const consoleMode of ["private", "public"]) {
    for (const tlsMode of TOKEN_TLS_MODES) {
      const text = renderCaddyfile(template, { consoleMode, tlsMode, acmeEmail: consoleMode === "public" || tlsMode === "acme" ? "ops@example.com" : "" });
      assert.equal(text.split("disable_http_challenge").length - 1,
        Number(consoleMode === "public") + Number(tlsMode === "acme"));
      if (tlsMode === "acme") {
        assert.match(text, /^\{\$TOKEN_DOMAIN\} \{\n\s*tls \{/m);
        assert.doesNotMatch(text, /\*\./);
        assert.match(text, /reverse_proxy \{\$GATEWAY_ORIGIN\}/);
      }
      assert.doesNotMatch(text, /on_demand/, `${consoleMode}-${tlsMode}`);
      assert.equal(text.includes("tls /certs/wildcard.crt /certs/wildcard.key"), tlsMode === "import", `${consoleMode}-${tlsMode}`);
    }
  }
});

test("Caddy accepts every Caddyfile the installer can write", { skip: needDocker }, () => {
  assert.ok(CADDY_IMAGE, "the Dockerfile's web stage names a caddy image");
  const template = readFileSync(path.join(DEPLOY, "Caddyfile.template"), "utf8");
  const dir = mkdtempSync(path.join(tmpdir(), "caddy-modes-"));
  // The directory holds a throwaway private key: removed whatever the outcome.
  try {
    // A throwaway certificate where the import mode's Caddyfile looks for one.
    const certs = path.join(dir, "certs");
    mkdirSync(certs);
    const gen = spawnSync("openssl", [
      "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
      "-subj", "/CN=*.tokens.example.com", "-keyout", path.join(certs, "wildcard.key"), "-out", path.join(certs, "wildcard.crt"),
    ], { encoding: "utf8" });
    assert.equal(gen.status, 0, gen.stderr);
    chmodSync(path.join(certs, "wildcard.key"), 0o644);
    const failures = [];
    for (const consoleMode of ["private", "public"]) {
      for (const tlsMode of TOKEN_TLS_MODES) {
        const name = `${consoleMode}-${tlsMode}`;
        const file = path.join(dir, `Caddyfile.${name}`);
        const text = renderCaddyfile(template, {
          consoleMode,
          tlsMode,
          acmeEmail: consoleMode === "public" || tlsMode === "acme" ? "ops@example.com" : "",
        });
        writeFileSync(file, text);
        const r = spawnSync("docker", [
          "run", "--rm", "--network", "none", "--name", `f0sec-caddy-${name}-${process.pid}`,
          "-v", `${file}:/etc/caddy/Caddyfile:ro`, "-v", `${certs}:/certs:ro`,
          "-e", "CONSOLE_DOMAIN=console.example.com", "-e", "ACME_EMAIL=ops@example.com",
          "-e", "API_ORIGIN=http://api:8443", "-e", "GATEWAY_ORIGIN=http://gateway:80",
          "-e", "TOKEN_DOMAIN=tokens.example.com",
          CADDY_IMAGE, "caddy", "validate", "--config", "/etc/caddy/Caddyfile",
        ], { encoding: "utf8" });
        if (r.status !== 0) failures.push(`${name}: ${(r.stderr || r.stdout).trim().split("\n").pop()}`);
      }
    }
    assert.deepEqual(failures, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the master key reaches the api service and not the gateway", { skip: needDocker }, () => {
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

test("every service drops all capabilities and forbids new privileges; only init-perms adds any", { skip: needDocker }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), "compose-"));
  const envFile = path.join(dir, ".env");
  writeFileSync(
    envFile,
    ["F0_TOKEN_DOMAINS=tokens.example.com", "F0_INTERNAL_SECRET=x-fake", "F0_ADMIN_TOKEN=y-fake", "CONSOLE_DOMAIN=console.example.com", ""].join("\n"),
  );
  const r = spawnSync("docker", [
    "compose", "-f", path.join(DEPLOY, "docker-compose.yml"), "--env-file", envFile, "config", "--format", "json",
  ], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const { services } = JSON.parse(r.stdout);
  assert.deepEqual(Object.keys(services).sort(), ["api", "console", "gateway", "init-perms"]);
  for (const [name, s] of Object.entries(services)) {
    assert.deepEqual(s.cap_drop, ["ALL"], name);
    assert.ok((s.security_opt ?? []).includes("no-new-privileges:true"), name);
  }
  for (const name of ["api", "gateway", "console"]) {
    const s = services[name];
    assert.equal(s.cap_add, undefined, name);
    assert.equal(s.user, "1000:1000", name);
  }
  // Longer than the API's own 10 s shutdown limit (apps/api/src/shutdown.ts),
  // so Docker does not kill it while it closes the database.
  assert.equal(services.api.stop_grace_period, "15s");
  // Low ports without NET_BIND_SERVICE: the services that bind them lower the threshold in their own namespace.
  for (const name of ["gateway", "console"]) {
    assert.equal(services[name].sysctls?.["net.ipv4.ip_unprivileged_port_start"], "0", name);
  }
  const init = services["init-perms"];
  assert.deepEqual([...init.cap_add].sort(), ["CHOWN", "DAC_READ_SEARCH"]);
  assert.equal(init.user, "0:0");
  assert.equal(init.network_mode, "none");
  assert.equal(init.read_only, true);
  assert.equal(init.restart, "no");
  for (const name of ["api", "console"]) {
    assert.equal(services[name].depends_on?.["init-perms"]?.condition, "service_completed_successfully", name);
  }
  // Exactly these mounts, so a Docker socket, the .env or all of deploy/ cannot be added unnoticed.
  assert.deepEqual(
    init.volumes.map((v) => [v.type, v.source, v.target, v.read_only ?? false]),
    [
      ["volume", "api-data", "/own/api-data", false],
      ["bind", path.join(DEPLOY, "release-bin"), "/own/release-bin", false],
      ["bind", path.join(DEPLOY, "certs"), "/own/certs", false],
      ["volume", "caddy-data", "/own/caddy-data", false],
      ["volume", "caddy-config", "/own/caddy-config", false],
    ],
  );
  // Every mount is handed over and nothing else is named.
  assert.deepEqual([...init.command].sort(), init.volumes.map((v) => v.target).sort());
  // The installer's fallback writes into the same host directories at the same places.
  for (const [dir, target] of Object.entries(INIT_PERMS_DIRS)) {
    assert.ok(init.volumes.some((v) => v.source === path.join(DEPLOY, dir) && v.target === target), dir);
  }
  // Every writable mount of a service is handed over by init-perms first.
  const handed = new Set(init.volumes.map((v) => v.source));
  for (const name of ["api", "console"]) {
    for (const v of services[name].volumes) {
      if (!v.read_only && v.type !== "tmpfs") assert.ok(handed.has(v.source), `${name}: ${v.source}`);
    }
  }
});

test("the API's healthcheck asks /api/v1/status on its own port and is healthy on any answer below 500", { skip: needDocker }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "compose-"));
  const envFile = path.join(dir, ".env");
  writeFileSync(
    envFile,
    ["F0_TOKEN_DOMAINS=tokens.example.com", "F0_INTERNAL_SECRET=x-fake", "F0_ADMIN_TOKEN=y-fake", "CONSOLE_DOMAIN=console.example.com", ""].join("\n"),
  );
  const r = spawnSync("docker", [
    "compose", "-f", path.join(DEPLOY, "docker-compose.yml"), "--env-file", envFile, "config", "--format", "json",
  ], { encoding: "utf8" });
  rmSync(dir, { recursive: true, force: true });
  assert.equal(r.status, 0, r.stderr);
  const { services } = JSON.parse(r.stdout);
  const check = services.api.healthcheck;
  assert.deepEqual(
    { interval: check.interval, timeout: check.timeout, retries: check.retries, start_period: check.start_period },
    { interval: "30s", timeout: "5s", retries: 3, start_period: "2m0s" },
  );
  assert.deepEqual(check.test.slice(0, 3), ["CMD", "node", "-e"]);
  const script = check.test[3];
  assert.match(script, /process\.env\.F0_API_PORT/);
  assert.ok(services.api.environment.F0_API_PORT, "the API's port is in its environment");
  // No service is held back by the API's health (see the comment in the compose file).
  for (const name of ["gateway", "console"]) assert.equal(services[name].depends_on?.api, undefined, name);

  // The check itself, against a loopback stand-in for the API.
  const run = (port) =>
    new Promise((resolve) => {
      const child = spawn(process.execPath, ["-e", script], {
        env: { ...process.env, F0_API_PORT: String(port) },
        stdio: "ignore",
      });
      child.once("exit", (code) => resolve(code));
    });
  let status = 401;
  const paths = [];
  const server = createServer((req, res) => {
    paths.push([req.method, req.url, req.headers.authorization]);
    res.writeHead(status).end();
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    for (const [answer, healthy] of [[401, true], [200, true], [404, true], [500, false], [503, false]]) {
      status = answer;
      assert.equal(await run(port), healthy ? 0 : 1, String(answer));
    }
    assert.deepEqual(paths[0], ["GET", "/api/v1/status", undefined]);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
  // Nothing listening: unhealthy.
  assert.equal(await run(port), 1);
});

// ------------------------------------------- files the containers read
const withUmask = (mask, fn) => {
  const old = process.umask(mask);
  try {
    return fn();
  } finally {
    process.umask(old);
  }
};
const modeOf = (p) => statSync(p).mode & 0o777;
const ioError = (code) => Object.assign(new Error(code), { code });

test("files the containers read get their exact mode under umask 077", () => {
  withUmask(0o077, () => {
    const dir = mkdtempSync(path.join(tmpdir(), "place-"));
    assert.equal(placeFile(path.join(dir, "Caddyfile"), "x", 0o644), "direct");
    placeFile(path.join(dir, "f0-deception-agent-linux-amd64"), "bin", 0o755);
    placeFile(path.join(dir, "wildcard.key"), "k", 0o600);
    assert.equal(modeOf(path.join(dir, "Caddyfile")), 0o644);
    assert.equal(modeOf(path.join(dir, "f0-deception-agent-linux-amd64")), 0o755);
    assert.equal(modeOf(path.join(dir, "wildcard.key")), 0o600);
    placeFile(path.join(dir, "Caddyfile"), "y", 0o644); // replaces
    assert.equal(readFileSync(path.join(dir, "Caddyfile"), "utf8"), "y");
    assert.deepEqual(readdirSync(dir).sort(), ["Caddyfile", "f0-deception-agent-linux-amd64", "wildcard.key"]);

    const data = path.join(dir, "data");
    mkdirSync(data); // 0700 under this umask
    writeFileSync(path.join(data, "db.mmdb"), "m"); // 0600
    assert.equal(ensureReadableByAll(data), true);
    assert.equal(ensureReadableByAll(path.join(data, "db.mmdb")), true);
    assert.equal(modeOf(data), 0o755);
    assert.equal(modeOf(path.join(data, "db.mmdb")), 0o644);
    assert.equal(ensureReadableByAll(data), false); // already readable: left alone
  });
});

test("the imported key is 0600 and the certificate 0644, whatever the source modes", () => {
  withUmask(0o077, () => {
    const src = mkdtempSync(path.join(tmpdir(), "src-"));
    const certs = mkdtempSync(path.join(tmpdir(), "certs-"));
    const keyText = `not a key ${random(8)}`;
    writeFileSync(path.join(src, "k.pem"), keyText);
    chmodSync(path.join(src, "k.pem"), 0o644);
    writeFileSync(path.join(src, "c.pem"), "certificate");
    chmodSync(path.join(src, "c.pem"), 0o600);
    placeTlsFiles(certs, path.join(src, "c.pem"), path.join(src, "k.pem"));
    assert.equal(modeOf(path.join(certs, "wildcard.key")), 0o600);
    assert.equal(modeOf(path.join(certs, "wildcard.crt")), 0o644);
    assert.equal(readFileSync(path.join(certs, "wildcard.key"), "utf8"), keyText);
  });
});

// The real I/O with one step replaced: the seam through which a test plays
// the process that shares the directory.
const ioWith = (over) => ({ ...realIo, ...over });
const victimIn = (dir, text = "only root reads this") => {
  const victim = path.join(dir, "victim");
  writeFileSync(victim, text);
  chmodSync(victim, 0o600);
  return victim;
};

test("a swapped temporary name redirects nothing: the victim keeps its mode, the destination is the file written", () => {
  // The reviewer's reproduction: between creating the file and setting its
  // mode, a process that can write the directory renames the temporary file
  // away and puts a link to a victim at its name.
  const dir = mkdtempSync(path.join(tmpdir(), "swap-"));
  const victim = victimIn(dir);
  let swaps = 0;
  const io = ioWith({
    openSync: (p, flags, mode) => {
      const fd = realIo.openSync(p, flags, mode);
      if (swaps++ === 0) {
        renameSync(p, `${p}.moved`);
        symlinkSync(victim, p);
      }
      return fd;
    },
  });
  assert.equal(placeFile(path.join(dir, "wildcard.crt"), "CERT", 0o644, { io }), "direct");
  assert.equal(modeOf(victim), 0o600);
  assert.equal(readFileSync(victim, "utf8"), "only root reads this");
  const st = lstatSync(path.join(dir, "wildcard.crt"));
  assert.ok(st.isFile());
  assert.equal(st.mode & 0o777, 0o644);
  assert.equal(readFileSync(path.join(dir, "wildcard.crt"), "utf8"), "CERT");
  // The swapped link at the temporary name was removed; the moved-away copy is the other process's.
  assert.deepEqual(readdirSync(dir).filter((n) => !n.endsWith(".moved")).sort(), ["victim", "wildcard.crt"]);
});

test("a swap right before the rename is caught at the destination and written again", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "swap2-"));
  const victim = victimIn(dir);
  let swaps = 0;
  const io = ioWith({
    renameSync: (from, to) => {
      if (swaps++ === 0) {
        renameSync(from, `${from}.moved`);
        symlinkSync(victim, from);
      }
      return realIo.renameSync(from, to);
    },
  });
  placeFile(path.join(dir, "f0-deception-agent-linux-amd64"), "BIN", 0o755, { io });
  const st = lstatSync(path.join(dir, "f0-deception-agent-linux-amd64"));
  assert.ok(st.isFile());
  assert.equal(st.mode & 0o777, 0o755);
  assert.equal(readFileSync(path.join(dir, "f0-deception-agent-linux-amd64"), "utf8"), "BIN");
  assert.equal(modeOf(victim), 0o600);
});

test("a directory that keeps swapping the name gets an error, not a write through a link", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "swap3-"));
  const victim = victimIn(dir);
  const io = ioWith({
    openSync: (p, flags, mode) => {
      const fd = realIo.openSync(p, flags, mode);
      renameSync(p, `${p}.moved`);
      symlinkSync(victim, p);
      return fd;
    },
  });
  assert.throws(() => placeFile(path.join(dir, "wildcard.key"), "KEY", 0o600, { io }), /replaced each time it was written \(3 attempts\)/);
  assert.equal(modeOf(victim), 0o600);
  assert.equal(readFileSync(victim, "utf8"), "only root reads this");
  assert.equal(readdirSync(dir).includes("wildcard.key"), false);
});

test("a link already at the destination is replaced, never written through", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "dest-"));
  const victim = victimIn(dir);
  symlinkSync(victim, path.join(dir, "wildcard.key"));
  placeFile(path.join(dir, "wildcard.key"), "KEY", 0o600);
  assert.ok(lstatSync(path.join(dir, "wildcard.key")).isFile());
  assert.equal(readFileSync(path.join(dir, "wildcard.key"), "utf8"), "KEY");
  assert.equal(readFileSync(victim, "utf8"), "only root reads this");
  assert.equal(modeOf(victim), 0o600);
});

test("a link planted at a guessed temporary name is neither followed nor removed", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "guess-"));
  const victim = victimIn(dir);
  const guessed = Buffer.alloc(9, 7);
  const planted = path.join(dir, `.wildcard.crt.${guessed.toString("hex")}.tmp`);
  symlinkSync(victim, planted);
  let n = 0;
  const io = ioWith({ randomBytes: (k) => (n++ === 0 ? guessed : realIo.randomBytes(k)) });
  placeFile(path.join(dir, "wildcard.crt"), "CERT", 0o644, { io });
  assert.equal(readlinkSync(planted), victim);
  assert.equal(readFileSync(victim, "utf8"), "only root reads this");
  assert.equal(modeOf(victim), 0o600);
  assert.equal(readFileSync(path.join(dir, "wildcard.crt"), "utf8"), "CERT");
  assert.equal(modeOf(path.join(dir, "wildcard.crt")), 0o644);
});

test("as root the owner is set on the descriptor, to the directory's owner", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "owner-"));
  const chowned = [];
  const io = ioWith({ geteuid: () => 0, fchownSync: (fd, uid, gid) => chowned.push([typeof fd, uid, gid]) });
  placeFile(path.join(dir, "wildcard.key"), "KEY", 0o600, { io });
  const d = statSync(dir);
  assert.deepEqual(chowned, [["number", d.uid, d.gid]]);
});

test("a refused write goes to the fallback (EACCES and EPERM, at any step)", () => {
  for (const [code, step] of [["EACCES", "openSync"], ["EPERM", "openSync"], ["EPERM", "fchmodSync"], ["EACCES", "renameSync"]]) {
    const dir = mkdtempSync(path.join(tmpdir(), "refuse-"));
    const calls = [];
    const io = ioWith({ [step]: () => { throw ioError(code); } });
    const r = placeFile(path.join(dir, "wildcard.key"), "k", 0o600, { io, fallback: (...a) => calls.push(a) });
    assert.equal(r, "fallback", `${code} ${step}`);
    assert.deepEqual(calls, [[path.join(dir, "wildcard.key"), "k", 0o600]]);
    assert.deepEqual(readdirSync(dir), [], `${code} ${step}`); // the temporary file is never left behind
  }
});

test("with no fallback a refused write names the file and says what is true for it", () => {
  const io = ioWith({ openSync: () => { throw ioError("EACCES"); } });
  assert.throws(
    () => placeFile("/srv/deploy/release-bin/f0-deception-agent-linux-amd64", "b", 0o755, { io }),
    (e) => e.message.includes("/srv/deploy/release-bin/f0-deception-agent-linux-amd64") && e.message.includes("uid 1000") && /sudo/.test(e.message),
  );
  // deploy/ itself is never given to uid 1000: no such claim, and no chown of all of it.
  assert.throws(
    () => placeFile("/srv/deploy/Caddyfile", "c", 0o644, { io }),
    (e) => e.message.includes("/srv/deploy/Caddyfile") && !e.message.includes("uid 1000") && !/chown/.test(e.message) && e.message.includes("ls -ld /srv/deploy"),
  );
});

test("a real directory that refuses the write uses the fallback", { skip: process.getuid?.() === 0 && "root writes anywhere" }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), "ro-"));
  chmodSync(dir, 0o500);
  const calls = [];
  try {
    assert.equal(placeFile(path.join(dir, "wildcard.key"), "k", 0o600, { fallback: (f) => calls.push(f) }), "fallback");
    assert.deepEqual(calls, [path.join(dir, "wildcard.key")]);
    assert.throws(() => placeFile(path.join(dir, "wildcard.key"), "k", 0o600), /cannot write .*wildcard\.key \(EACCES\)/);
  } finally {
    chmodSync(dir, 0o700);
  }
});

test("other write errors are not mistaken for ownership", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "nospc-"));
  const io = ioWith({ writeSync: () => { throw ioError("ENOSPC"); } });
  let called = false;
  assert.throws(() => placeFile(path.join(dir, "a"), "a", 0o644, { io, fallback: () => { called = true; } }), /ENOSPC/);
  assert.equal(called, false);
  assert.deepEqual(readdirSync(dir), []);
});

test("a key given as its own destination is kept, unread; other unreadable sources are named with the reason", { skip: process.getuid?.() === 0 && "root reads anything" }, () => {
  const certs = mkdtempSync(path.join(tmpdir(), "certs-"));
  writeFileSync(path.join(certs, "wildcard.key"), "OLD KEY");
  chmodSync(path.join(certs, "wildcard.key"), 0o000); // as when it belongs to uid 1000 and this account is not
  const src = mkdtempSync(path.join(tmpdir(), "src-"));
  writeFileSync(path.join(src, "c.pem"), "CERT");
  try {
    const notes = placeTlsFiles(certs, path.join(src, "c.pem"), path.join(certs, "wildcard.key"));
    assert.equal(notes.length, 1);
    assert.match(notes[0], /keeping the existing .*wildcard\.key/);
    assert.equal(readFileSync(path.join(certs, "wildcard.crt"), "utf8"), "CERT");
    writeFileSync(path.join(src, "k.pem"), "KEY");
    chmodSync(path.join(src, "k.pem"), 0o000);
    assert.throws(
      () => placeTlsFiles(certs, path.join(src, "c.pem"), path.join(src, "k.pem")),
      (e) => e.message.includes(path.join(src, "k.pem")) && /cannot read it/.test(e.message),
    );
    assert.throws(() => placeTlsFiles(certs, path.join(src, "missing.pem"), path.join(src, "k.pem")), /missing\.pem: it does not exist/);
  } finally {
    chmodSync(path.join(certs, "wildcard.key"), 0o600);
  }
});

test("as root, a source in a directory uid 1000 can change is refused; the operator's own links are followed", () => {
  const deploy = mkdtempSync(path.join(tmpdir(), "deploy-"));
  const certs = path.join(deploy, "certs");
  mkdirSync(certs);
  mkdirSync(path.join(deploy, "release-bin"));
  const victim = victimIn(deploy, "root's secret");
  symlinkSync(victim, path.join(deploy, "release-bin", "k.pem")); // planted by a uid-1000 process
  writeFileSync(path.join(certs, "c.pem"), "CERT");
  assert.throws(
    () => placeTlsFiles(certs, path.join(certs, "c.pem"), path.join(deploy, "release-bin", "k.pem"), { euid: 0, io: ioWith({ geteuid: () => 0, fchownSync() {} }) }),
    /refusing to read the certificate .*c\.pem as root/,
  );
  assert.throws(
    () => readSourceFile(path.join(deploy, "release-bin", "k.pem"), "key", { euid: 0, uidDirs: [certs, path.join(deploy, "release-bin")] }),
    /refusing to read the key/,
  );
  assert.equal(readdirSync(certs).includes("wildcard.key"), false);
  // Not root, or outside those directories: a link the operator made (Let's Encrypt live/) is followed.
  const live = mkdtempSync(path.join(tmpdir(), "live-"));
  writeFileSync(path.join(live, "privkey1.pem"), "KEY");
  symlinkSync(path.join(live, "privkey1.pem"), path.join(live, "privkey.pem"));
  assert.equal(readSourceFile(path.join(live, "privkey.pem"), "key", { euid: 0, uidDirs: [certs] }).toString(), "KEY");
  assert.throws(() => readSourceFile(live, "key"), /not a regular file/);
});

test("ensureReadableByAll never changes a mode through a link", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "link-"));
  const victim = victimIn(dir);
  symlinkSync(victim, path.join(dir, "dbip-city-lite.mmdb"));
  assert.throws(() => ensureReadableByAll(path.join(dir, "dbip-city-lite.mmdb")), /symbolic link/);
  assert.equal(modeOf(victim), 0o600);
});

test("the fallback runs init-perms as uid 1000 with one directory mounted and the data on stdin only", () => {
  const { dir, args } = initPermsPlaceArgs("/srv/deploy", "/srv/deploy/certs/wildcard.key", 0o600, 1234);
  assert.equal(dir, "certs");
  assert.deepEqual(args.slice(0, 10), ["run", "--rm", "--no-deps", "-T", "--user", "1000:1000", "--cap-drop", "ALL", "--entrypoint", "/bin/sh"]);
  assert.deepEqual(args.slice(-5), ["place", "/own/certs", "wildcard.key", "600", "1234"]);
  assert.throws(() => initPermsPlaceArgs("/srv/deploy", "/srv/deploy/.env", 0o600, 1), /not in a directory that init-perms mounts/);
  assert.throws(() => initPermsPlaceArgs("/srv/deploy", "/srv/deploy/certs/wildcard.key", 0o600, "1; rm"), /whole number/);
  // The override mounts that one directory and adds no capability.
  for (const [name, target] of Object.entries(INIT_PERMS_DIRS)) {
    const text = placeOverride(name);
    assert.match(text, /^ {4}cap_add: !reset \[\]$/m);
    assert.match(text, /^ {4}volumes: !override$/m);
    assert.deepEqual(text.match(/^ {6}- .*$/gm), [`      - ./${name}:${target}`]);
  }
  assert.throws(() => placeOverride("data"), /not a directory that init-perms mounts/);
  // The script itself, run by this host's sh: content from stdin, exact mode, nothing else left.
  withUmask(0o022, () => {
    const dir2 = mkdtempSync(path.join(tmpdir(), "script-"));
    const body = `not a key ${random(8)}`;
    const victim = victimIn(dir2);
    // The names the old script used ($$ is 1 as the container's first process) and the destination as links.
    symlinkSync(victim, path.join(dir2, ".wildcard.key.1.tmp"));
    symlinkSync(victim, path.join(dir2, "wildcard.key"));
    const r = spawnSync("sh", ["-c", PLACE_SCRIPT, "place", dir2, "wildcard.key", "600", String(Buffer.byteLength(body))], { input: body });
    assert.equal(r.status, 0, `${r.stderr}`);
    assert.ok(lstatSync(path.join(dir2, "wildcard.key")).isFile());
    assert.equal(readFileSync(path.join(dir2, "wildcard.key"), "utf8"), body);
    assert.equal(modeOf(path.join(dir2, "wildcard.key")), 0o600);
    assert.equal(readFileSync(victim, "utf8"), "only root reads this");
    assert.deepEqual(readdirSync(dir2).sort(), [".wildcard.key.1.tmp", "victim", "wildcard.key"]);
  });
});

test("the fallback script refuses a directory at the destination, an empty or short stream, and a bad count", () => {
  const place = (dir, name, input, count) => spawnSync("sh", ["-c", PLACE_SCRIPT, "place", dir, name, "600", count], { input, encoding: "utf8" });
  const dir = mkdtempSync(path.join(tmpdir(), "script2-"));
  mkdirSync(path.join(dir, "wildcard.key"));
  let r = place(dir, "wildcard.key", "KEY", "3");
  assert.notEqual(r.status, 0);
  assert.deepEqual(readdirSync(path.join(dir, "wildcard.key")), []); // not moved into it
  r = place(dir, "wildcard.crt", "", "1200");
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, new RegExp(`${dir}/wildcard\\.crt: received 0 bytes, expected 1200; not placed`));
  r = place(dir, "wildcard.crt", "CERT-CUT", "1200");
  assert.match(r.stderr, /received 8 bytes, expected 1200/);
  r = place(dir, "wildcard.crt", "CERT", "4; touch x");
  assert.match(r.stderr, /bad byte count/);
  assert.deepEqual(readdirSync(dir), ["wildcard.key"]); // no temporary file, nothing placed
  r = place(dir, "wildcard.crt", "CERT", "4");
  assert.equal(r.status, 0, r.stderr);
  assert.equal(readFileSync(path.join(dir, "wildcard.crt"), "utf8"), "CERT");
});

test("a link at the destination is replaced by a copy even when it points at the source", () => {
  const certs = mkdtempSync(path.join(tmpdir(), "certs-"));
  const src = mkdtempSync(path.join(tmpdir(), "src-"));
  writeFileSync(path.join(src, "c.pem"), "CERT");
  writeFileSync(path.join(src, "k.pem"), "KEY");
  symlinkSync(path.join(src, "c.pem"), path.join(certs, "wildcard.crt"));
  symlinkSync(path.join(src, "k.pem"), path.join(certs, "wildcard.key"));
  const notes = placeTlsFiles(certs, path.join(src, "c.pem"), path.join(src, "k.pem"));
  assert.deepEqual(notes, []);
  for (const [name, text, mode] of [["wildcard.crt", "CERT", 0o644], ["wildcard.key", "KEY", 0o600]]) {
    const st = lstatSync(path.join(certs, name));
    assert.ok(st.isFile(), name);
    assert.equal(st.mode & 0o777, mode, name);
    assert.equal(readFileSync(path.join(certs, name), "utf8"), text);
  }
});

test("a name starting with .. inside a uid-1000 directory is inside it", () => {
  const deploy = mkdtempSync(path.join(tmpdir(), "deploy-"));
  const certs = path.join(deploy, "certs");
  mkdirSync(path.join(certs, "..x"), { recursive: true });
  writeFileSync(path.join(certs, "..x", "k.pem"), "KEY");
  assert.throws(() => readSourceFile(path.join(certs, "..x", "k.pem"), "key", { euid: 0, uidDirs: [certs] }), /refusing to read the key/);
  writeFileSync(path.join(deploy, "k.pem"), "KEY"); // the real parent is not inside
  assert.equal(readSourceFile(path.join(deploy, "k.pem"), "key", { euid: 0, uidDirs: [certs] }).toString(), "KEY");
});

test("the image installs exactly what the lockfile pins", () => {
  const build = readFileSync(path.join(ROOT, "Dockerfile"), "utf8").split(/^FROM /m).find((st) => /^\S+ AS build\s*$/m.test(st.split("\n")[0]));
  assert.ok(build, "build stage");
  const lines = build.split("\n");
  const install = lines.findIndex((l) => /^RUN\b.*\bpnpm install\b/.test(l));
  assert.ok(install > 0, "pnpm install in the build stage");
  assert.match(lines[install], /--frozen-lockfile/);
  assert.doesNotMatch(lines[install], /\|\||;|&&|\\$/, "no fallback after the frozen install");
  const lock = lines.findIndex((l) => /^COPY\s+(?!--from).*\bpnpm-lock\.yaml\b/.test(l));
  assert.ok(lock >= 0 && lock < install, "pnpm-lock.yaml is copied before the install");
});

test("the final stage of every service image runs as a non-root user", () => {
  const stages = readFileSync(path.join(ROOT, "Dockerfile"), "utf8").split(/^FROM /m).slice(1);
  for (const target of ["api", "gateway", "web"]) {
    const stage = stages.find((s) => new RegExp(`^\\S+ AS ${target}\\s*$`, "m").test(s.split("\n")[0]));
    assert.ok(stage, target);
    const users = [...stage.matchAll(/^USER\s+(\S+)/gm)].map((m) => m[1]);
    assert.equal(users.at(-1), "1000:1000", target);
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

// ------------------------------------------------------- .env rendering
const answers = {
  tokenDomain: "tokens.example.com", ip: "203.0.113.10", mailDomain: "mail.example.com",
  smtpPort: 2525, consoleDomain: "console.example.com", consoleMode: "private",
  tlsMode: "http", acmeEmail: "", geoip: false,
};
const build = (text) => buildEnv(text, answers, random);
const KEY = "ab+/c=" + "x".repeat(30) + "=";

test("a first install writes a header, the installer's variables and a 32-byte key", () => {
  const r = build(null);
  assert.match(r.text, /^# f0_hpot production configuration/);
  const env = parseEnv(r.text);
  assert.equal(Buffer.from(env.F0_MASTER_KEY, "base64").length, 32);
  assert.equal(env.F0_TOKEN_DOMAINS, "tokens.example.com");
  assert.equal(env.CONSOLE_PUBLISH_IP, "127.0.0.1");
  assert.equal(env.F0_MAX_ALERTS_PER_MINUTE, "1");
  assert.deepEqual(r.notes, []);
});

test("an existing key round-trips byte for byte, whatever its shape", () => {
  for (const line of [
    `F0_MASTER_KEY=${KEY}`,
    `F0_MASTER_KEY="${KEY}"`,
    `F0_MASTER_KEY='${KEY}'`,
    `F0_MASTER_KEY=${KEY} # keep safe`,
    `F0_MASTER_KEY_FILE=/run/secrets/k`,
    `F0_MASTER_KEY_OLD=${KEY}`,
  ]) {
    const text = `F0_ADMIN_TOKEN=a-fake\n${line}\nF0_TOKEN_DOMAINS=old.example.com\n`;
    const r = build(text);
    assert.ok(r.text.split("\n").includes(line), line);
    assert.ok(!r.text.includes("F0_MASTER_KEY=") || line.startsWith("F0_MASTER_KEY="), "no second key added");
    assert.ok(!r.generated.includes("F0_MASTER_KEY"));
  }
});

test("an existing file without a key gets none, and the note", () => {
  const r = build("F0_ADMIN_TOKEN=a-fake\n");
  assert.ok(!/F0_MASTER_KEY/.test(r.text));
  assert.equal(r.notes.length, 1);
  assert.match(r.notes[0], /^No F0_MASTER_KEY in \.env/);
});

test("an empty existing file is an existing install: no key, the note", () => {
  const r = build("");
  assert.ok(!/F0_MASTER_KEY/.test(r.text));
  assert.equal(r.notes.length, 1);
  assert.equal(parseEnv(r.text).F0_TOKEN_DOMAINS, "tokens.example.com");
});

test("unknown variables, comments and blank lines stay where they are", () => {
  const text = "# mine\n\nF0_CREDENTIAL_RETENTION_DAYS=0\nF0_AUDIT_RETENTION_DAYS=0\n  export ODD = 1\nF0_TOKEN_DOMAINS=old.example.com\nF0_OPEN_MODE=1\n";
  const out = build(text).text;
  const lines = out.split("\n");
  assert.deepEqual(lines.slice(0, 5), ["# mine", "", "F0_CREDENTIAL_RETENTION_DAYS=0", "F0_AUDIT_RETENTION_DAYS=0", "  export ODD = 1"]);
  assert.equal(lines[5], "F0_TOKEN_DOMAINS=tokens.example.com"); // replaced in place
  assert.equal(lines[6], "F0_OPEN_MODE=1");
});

test("existing tokens and the throttle setting are untouched", () => {
  const text = "F0_ADMIN_TOKEN=a-fake\nF0_MAX_ALERTS_PER_MINUTE=5 # mine\n";
  const out = build(text).text;
  assert.ok(out.startsWith("F0_ADMIN_TOKEN=a-fake\nF0_MAX_ALERTS_PER_MINUTE=5 # mine\n"));
});

test("CRLF endings are preserved, appended lines use them too", () => {
  const out = build("# c\r\nF0_ADMIN_TOKEN=a-fake\r\nF0_MASTER_KEY=" + KEY + "\r\n").text;
  assert.ok(!/[^\r]\n/.test(out), "every line ends CRLF");
  assert.ok(out.startsWith("# c\r\nF0_ADMIN_TOKEN=a-fake\r\nF0_MASTER_KEY=" + KEY + "\r\n"));
});

test("a missing final newline is supplied before appending", () => {
  const out = renderEnv("A=1", { F0_TOKEN_DOMAINS: "t.example.com" });
  assert.equal(out, "A=1\nF0_TOKEN_DOMAINS=t.example.com\n");
});

test("with duplicate assignments the last one wins, as in Compose, and all lines stay consistent", () => {
  const first = random(32), second = random(32);
  const text = `F0_MASTER_KEY=${first}\nF0_MASTER_KEY=${second}\nF0_ADMIN_TOKEN=one-fake\nF0_ADMIN_TOKEN=two-fake\n`;
  const r = build(text);
  assert.equal(r.secrets.F0_MASTER_KEY, second);
  assert.equal(r.secrets.F0_ADMIN_TOKEN, "two-fake");
  const lines = r.text.split("\n");
  assert.equal(lines[0], `F0_MASTER_KEY=${first}`); // key lines are never rewritten
  assert.equal(lines[1], `F0_MASTER_KEY=${second}`);
  assert.equal(lines[2], "F0_ADMIN_TOKEN=two-fake");
  assert.equal(lines[3], "F0_ADMIN_TOKEN=two-fake");
  assert.equal(parseEnv(r.text).F0_MASTER_KEY, second);
});

test("a key written in a form the installer cannot parse stops the install", () => {
  for (const line of [
    `  F0_MASTER_KEY=${KEY}`,
    `export F0_MASTER_KEY=${KEY}`,
    `F0_MASTER_KEY = ${KEY}`,
    `export F0_MASTER_KEY_FILE=/k`,
  ]) {
    assert.throws(
      () => build(`A=1\n${line}\n`),
      (e) => {
        const name = line.match(/F0_MASTER_KEY(_FILE|_OLD)?/)[0];
        return e.message.includes("line 2") && e.message.includes(name) && !e.message.includes(KEY) && /NAME|=value/.test(e.message);
      },
      line,
    );
  }
});

test("a refused .env is left untouched and no temporary file remains", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "env-"));
  const before = `  export F0_MASTER_KEY=${KEY}\n`;
  writeFileSync(path.join(dir, ".env"), before);
  assert.throws(() => writeEnvFile(dir, build(before).text));
  assert.equal(readFileSync(path.join(dir, ".env"), "utf8"), before);
  assert.deepEqual(readdirSync(dir), [".env"]);
});

test("the owned variables are the ones buildEnv sets", () => {
  const set = Object.keys(parseEnv(build(null).text));
  for (const v of set) assert.ok(OWNED_ENV_VARS.includes(v), v);
});

test("install write path: mode 600, a second run keeps every secret and the operator's lines", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "env-"));
  const file = path.join(dir, ".env");
  const run = (existing) => {
    const r = buildEnv(existing, answers, random);
    writeEnvFile(dir, r.text);
    return r;
  };
  run(null);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  const first = readFileSync(file, "utf8");
  writeFileSync(file, first + "F0_AUDIT_RETENTION_DAYS=0\n");
  chmodSync(file, 0o644); // a looser mode must not survive the rewrite
  const second = run(readFileSync(file, "utf8"));
  const a = parseEnv(first), b = parseEnv(readFileSync(file, "utf8"));
  for (const k of ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN", "F0_MASTER_KEY"]) assert.equal(b[k], a[k], k);
  assert.equal(b.F0_AUDIT_RETENTION_DAYS, "0");
  assert.deepEqual(second.generated, []);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(dir), [".env"]);
  // rotating a token: delete its line, the master key stays
  writeFileSync(file, readFileSync(file, "utf8").replace(/^F0_ADMIN_TOKEN=.*\n/m, ""));
  const third = run(readFileSync(file, "utf8"));
  assert.deepEqual(third.generated, ["F0_ADMIN_TOKEN"]);
  assert.equal(parseEnv(readFileSync(file, "utf8")).F0_MASTER_KEY, a.F0_MASTER_KEY);
});

test("a placeholder token counts as unset: a real one is generated, with a note", () => {
  const r = resolveSecrets(
    { F0_ADMIN_TOKEN: "change-me-admin-token", F0_INTERNAL_SECRET: "change-me", F0_ENROLLMENT_TOKEN: "e-fake" },
    random,
  );
  assert.deepEqual(r.generated, ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET"]);
  assert.equal(r.values.F0_ENROLLMENT_TOKEN, "e-fake");
  for (const name of ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET"]) {
    assert.equal(Buffer.from(r.values[name], "base64").length, 24, name);
    assert.ok(r.notes.some((n) => n.includes(name) && /placeholder/.test(n)), name);
  }
  assert.ok(!r.notes.some((n) => n.includes("F0_ENROLLMENT_TOKEN")));
});

test("an .env copied from an example that shipped placeholder credentials gets real ones", () => {
  const text =
    "F0_ADMIN_TOKEN=change-me-admin-token\n# mine\nF0_INTERNAL_SECRET=change-me-internal-secret\n" +
    "F0_ENROLLMENT_TOKEN=change-me-enrollment-token\n";
  const r = build(text);
  assert.deepEqual(r.generated, ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN"]);
  assert.ok(!r.text.includes("change-me"));
  const env = parseEnv(r.text);
  const lines = r.text.split("\n");
  // Replaced in place, each once.
  assert.equal(lines[0], `F0_ADMIN_TOKEN=${env.F0_ADMIN_TOKEN}`);
  assert.equal(lines[1], "# mine");
  for (const name of r.generated) {
    assert.equal(Buffer.from(env[name], "base64").length, 24, name);
    assert.equal(lines.filter((l) => l.includes(`${name}=`)).length, 1, name);
  }
});

test("the shipped deploy/.env.example holds no credential: the installer generates all three", () => {
  const text = readFileSync(path.join(DEPLOY, ".env.example"), "utf8");
  assert.ok(!/^\s*[^#\s].*change-me/m.test(text), "no assignment holds a placeholder");
  for (const name of ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN"]) {
    assert.match(text, new RegExp(`^${name}=$`, "m"), `${name} is blank`);
  }
  const r = build(text);
  for (const name of ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN"]) {
    assert.ok(r.generated.includes(name), name);
    assert.equal(r.text.split("\n").filter((l) => l.startsWith(`${name}=`)).length, 1, name);
  }
  // Compose refuses the example as it ships: the two it needs are empty.
  const compose = readFileSync(path.join(DEPLOY, "docker-compose.yml"), "utf8");
  assert.match(compose, /F0_ADMIN_TOKEN: \$\{F0_ADMIN_TOKEN:\?/);
  assert.match(compose, /F0_INTERNAL_SECRET: \$\{F0_INTERNAL_SECRET:\?/);
});

test("a token line in any form Compose reads is understood and kept as it is", () => {
  for (const name of ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN"]) {
    for (const line of [
      `  ${name}=tok-fake`,
      `export ${name}=tok-fake`,
      `${name} = tok-fake`,
      `\texport  ${name} =tok-fake`,
      `${name}="tok-fake"`,
      `${name}='tok-fake'`,
      `${name}=tok-fake # mine`,
    ]) {
      const text = `A=1\n${line}\nB=2\n`;
      const r = build(text);
      assert.equal(r.secrets[name], "tok-fake", line);
      assert.ok(!r.generated.includes(name), line);
      assert.ok(r.text.startsWith(text), `kept byte for byte: ${line}`);
      assert.equal(r.text.split("\n").filter((l) => l.includes(name)).length, 1, `no second line: ${line}`);
    }
  }
});

test("of two token lines the last wins, whatever their form, and an empty or placeholder one is replaced in place", () => {
  let r = build("F0_ADMIN_TOKEN=one-fake\nexport F0_ADMIN_TOKEN=two-fake\n");
  assert.equal(r.secrets.F0_ADMIN_TOKEN, "two-fake");
  assert.deepEqual(r.text.split("\n").slice(0, 2), ["F0_ADMIN_TOKEN=two-fake", "export F0_ADMIN_TOKEN=two-fake"]);
  for (const line of ["export F0_ADMIN_TOKEN=", "  F0_ADMIN_TOKEN = change-me-admin-token", 'export F0_ADMIN_TOKEN=""']) {
    r = build(`A=1\n${line}\n`);
    assert.ok(r.generated.includes("F0_ADMIN_TOKEN"), line);
    const lines = r.text.split("\n");
    assert.equal(lines[1], `F0_ADMIN_TOKEN=${r.secrets.F0_ADMIN_TOKEN}`, line);
    assert.equal(lines.filter((l) => l.includes("F0_ADMIN_TOKEN")).length, 1, line);
  }
});

test("a token line the installer cannot read stops the install, naming the line and not the value", () => {
  for (const [line, name] of [
    ["F0_ADMIN_TOKEN: tok-fake", "F0_ADMIN_TOKEN"],
    ["set F0_INTERNAL_SECRET tok-fake", "F0_INTERNAL_SECRET"],
    ["F0_ENROLLMENT_TOKEN tok-fake", "F0_ENROLLMENT_TOKEN"],
  ]) {
    assert.throws(
      () => build(`A=1\n${line}\n`),
      (e) => e.message.includes("line 2") && e.message.includes(name) && !e.message.includes("tok-fake") && /Nothing was written/.test(e.message),
      line,
    );
  }
  // A comment, or another variable whose value names one, is not such a line.
  const text = "# F0_ADMIN_TOKEN: see the vault\nNOTE=rotate F0_ADMIN_TOKEN yearly\n";
  assert.ok(build(text).text.startsWith(text));
});

test("commented master key lines are comments: kept verbatim, no abort", () => {
  const text = `#F0_MASTER_KEY=${KEY}\n  # F0_MASTER_KEY_FILE=/k\n# F0_MASTER_KEY_OLD=${KEY}\nA=1\n`;
  const r = build(text);
  assert.ok(r.text.startsWith(text));
  assert.equal(r.notes.length, 1);
});

test("the shipped deploy/.env.example is accepted as an existing install", () => {
  const text = readFileSync(path.join(DEPLOY, ".env.example"), "utf8");
  parseEnv(text);
  const r = build(text);
  assert.equal(renderEnv(text, {}), text);
  assert.ok(!r.generated.includes("F0_MASTER_KEY"));
  assert.equal(r.secrets.F0_MASTER_KEY, undefined);
  assert.equal(r.notes.length, 1);
  assert.match(r.notes[0], /^No F0_MASTER_KEY in \.env/);
  const out = r.text.split("\n");
  for (const line of text.split("\n").filter((l) => l.startsWith("#"))) assert.ok(out.includes(line), line);
});

// ------------------------------------------------------------ .dockerignore
// Docker's rules (moby/patternmatcher): patterns are relative to the context,
// `*` and `?` stay within one path element, `**` spans any number of them,
// a pattern that matches a parent directory matches everything below it, and
// the last matching line wins (`!` takes a path back in).
function dockerIgnore(text) {
  const rules = text
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"))
    .map((l) => {
      const exclusion = l.startsWith("!");
      const pattern = path.posix.normalize(exclusion ? l.slice(1).trim() : l).replace(/^\/+/, "");
      let re = "";
      for (let i = 0; i < pattern.length; i++) {
        const c = pattern[i];
        if (c === "*" && pattern[i + 1] === "*") {
          i++;
          if (pattern[i + 1] === "/") {
            i++;
            re += "(?:.*/)?";
          } else re += ".*";
        } else if (c === "*") re += "[^/]*";
        else if (c === "?") re += "[^/]";
        else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
      }
      return { exclusion, re: new RegExp(`^${re}$`) };
    });
  return (file) => {
    const parts = file.split("/");
    const candidates = parts.map((_, i) => parts.slice(0, i + 1).join("/"));
    let excluded = false;
    for (const { exclusion, re } of rules) {
      if (candidates.some((c) => re.test(c))) excluded = !exclusion;
    }
    return excluded;
  };
}

test("the .dockerignore matcher follows Docker's rules", () => {
  const ig = dockerIgnore("*.db\n**/*.key\nsecrets\n!secrets/keep\n");
  assert.equal(ig("a.db"), true);
  assert.equal(ig("apps/a.db"), false); // a plain * stays at the top
  assert.equal(ig("apps/x/tls.key"), true);
  assert.equal(ig("secrets/one"), true);
  assert.equal(ig("secrets/keep"), false);
});

// Each line of .dockerignore with a path that only it keeps out: removing
// any one line fails the test.
const IGNORE_LINES = [
  ["**/.git", "apps/api/.git/config"],
  [".worktrees", ".worktrees/edge-track/README.md"],
  [".superpowers", ".superpowers/sdd/report.md"],
  [".remember", ".remember/now.md"],
  ["docs/internal", "docs/internal/notes.md"],
  ["**/node_modules", "apps/api/node_modules/fastify/package.json"],
  ["**/dist", "apps/web/dist/index.html"],
  ["**/build", "apps/web/build/out.js"],
  ["**/.turbo", ".turbo/cache/x"],
  ["**/*.tsbuildinfo", "apps/api/tsconfig.tsbuildinfo"],
  ["agent/bin", "agent/bin/f0-deception-agent-linux-amd64"],
  ["agent/f0-deception-agent", "agent/f0-deception-agent"],
  ["**/coverage", "apps/api/coverage/index.html"],
  ["**/test-results", "test-results/x.json"],
  ["**/playwright-report", "playwright-report/index.html"],
  ["**/*.log", "deploy/install.log"],
  ["**/*.swp", "apps/api/src/.server.ts.swp"],
  ["**/*~", "apps/api/src/server.ts~"],
  ["deploy/certs", "deploy/certs/wildcard.crt"],
  ["deploy/data", "deploy/data/README"],
  ["deploy/release-bin", "deploy/release-bin/f0-deception-agent-linux-amd64"],
  ["deploy/.env*", "deploy/.envbackup"],
  ["**/*.env", "apps/api/local.env"],
  ["**/.env.*", "packages/shared/.env.local"],
  ["**/.envrc", "apps/api/.envrc"],
  ["**/.npmrc", "apps/api/.npmrc"],
  ["**/*.db", "apps/api/leak.db"],
  ["**/*.db-wal", "apps/api/data/f0.db-wal"],
  ["**/*.db-shm", "apps/api/data/f0.db-shm"],
  ["**/*.db-journal", "apps/api/data/f0.db-journal"],
  ["**/*.sqlite", "apps/api/data/f0.sqlite"],
  ["**/*.sqlite3", "apps/api/data/f0.sqlite3"],
  ["**/*.mmdb", "apps/api/dbip-city-lite.mmdb"],
  ["**/*.pem", "apps/api/tls.pem"],
  ["**/*.key", "apps/gateway/server.key"],
  ["**/*.pfx", "packages/shared/id.pfx"],
  ["**/*.p12", "packages/shared/id.p12"],
  ["**/id_rsa", "apps/api/id_rsa"],
  ["**/id_ecdsa", "apps/api/id_ecdsa"],
  ["**/id_ed25519", "apps/api/id_ed25519"],
];

test(".dockerignore keeps secrets, local state and build output out of the images", () => {
  const text = readFileSync(path.join(ROOT, ".dockerignore"), "utf8");
  const lines = text.split("\n").map((l) => l.trim());
  const ignored = dockerIgnore(text);
  for (const [line, sample] of IGNORE_LINES) {
    assert.ok(lines.includes(line), `.dockerignore has ${line}`);
    assert.equal(ignored(sample), true, `${sample} must not reach the build context`);
    // Without this one line the sample gets in: no line is only a shadow of another.
    const without = dockerIgnore(lines.filter((l) => l !== line).join("\n"));
    assert.equal(without(sample), false, `${line} is the line that keeps ${sample} out`);
  }
  for (const p of [".git", ".git/config", "deploy/.env", "deploy/.env.bak", ".env", "apps/api/.env", "deploy/certs/planted.key"]) {
    assert.equal(ignored(p), true, p);
  }
  // Everything the Dockerfile copies from the context stays in, the lockfile included.
  const copies = [...readFileSync(path.join(ROOT, "Dockerfile"), "utf8").matchAll(/^COPY\s+(?!.*--from)(.*)$/gm)]
    .map((m) => m[1].split(/\s+/).filter((t) => !t.startsWith("--")).slice(0, -1))
    .flat();
  assert.ok(copies.includes("pnpm-lock.yaml"), copies.join(" "));
  for (const declaration of ["scripts/bench/lib/estate.d.mts", "scripts/lib/fake-oidc-provider.d.mts"]) {
    assert.ok(copies.includes(declaration), "API test compilation needs " + declaration);
  }
  for (const src of copies) {
    assert.equal(ignored(src.replace(/\/$/, "")), false, `COPY ${src} needs it`);
  }
  // And their sources: every file under a copied tree's src/ and every manifest.
  const walk = (d) => readdirSync(path.join(ROOT, d), { withFileTypes: true }).flatMap((e) => {
    const rel = path.posix.join(d, e.name);
    if (e.isDirectory()) return ["node_modules", "dist"].includes(e.name) ? [] : walk(rel);
    return [rel];
  });
  const trees = copies.filter((c) => c.endsWith("/")).map((c) => c.replace(/\/$/, ""));
  for (const tree of trees) {
    for (const f of walk(tree).filter((f) => f.includes("/src/") || /(^|\/)(package\.json|tsconfig[^/]*\.json)$/.test(f))) {
      assert.equal(ignored(f), false, f);
    }
  }
  assert.equal(ignored("deploy/.env.example"), false);
});

import { plainOutput, waitForDns } from "./install-lib.mjs";
test("unattended and redirected runs are plain", () => {
  assert.equal(plainOutput("answers", true), true);
  assert.equal(plainOutput(null, false), true);
  assert.equal(plainOutput(null, true), false);
});
test("DNS checks now, at 30s intervals and returns only remaining records", async () => {
  for (const visible of [0, 60000, Infinity]) {
    let now = 0;
    const calls = [];
    const missing = await waitForDns(60, {
      now: () => now, sleep: async ms => { now += ms; },
      check: () => { calls.push(now); return now >= visible ? [] : ["NS"]; },
    });
    assert.deepEqual(calls, visible === 0 ? [0] : [0, 30000, 60000]);
    assert.deepEqual(missing, visible === Infinity ? ["NS"] : []);
  }
});
test("unattended re-run is byte-identical", () => {
  const answers = { ...ANSWERS, tlsMode: "http", geoip: true };
  const first = buildEnv(null, answers, random).text;
  assert.equal(buildEnv(first, answers, () => assert.fail()).text, first);
});

import * as settings from "./install-lib.mjs";
test("Compose settings accept literal assignments and reject expansion and escapes", () => {
  for (const [raw, value] of [
    ["plain", "plain"], ['"a b"  # note', "a b"], ["'quoted # value'", "quoted # value"],
    ["value # note", "value"], ["a#b", "a#b"], ["", undefined], ['""', undefined],
  ]) assert.deepEqual(settings.envSetting("NAME=old\n export NAME = " + raw, "NAME"), { value });
  for (const raw of ["$X", "a\\b", "a\\n", "'open", 'open"', '"$X"'])
    assert.deepEqual(settings.envSetting("NAME=" + raw, "NAME"), { unreadable: true });
});

test("checks both glue and the referral at the parent", async () => {
  const answers = { ip: "203.0.113.10", tokenDomain: "tokens.example.com", mailDomain: "tokens.example.com" };
  const ns = "tokens.example.com. 300 IN NS ns1.tokens.example.com.";
  const glue = "ns1.tokens.example.com. 300 IN A 203.0.113.10";
  const check = reply => settings.missingDnsRecords(answers, {
    dig: (name, type) => name === "example.com" && type === "NS" ? "parent.example.com." : "soa",
    digAt: (server, name, type, sections) => {
      assert.deepEqual([server, name, type, sections], ["parent.example.com", answers.tokenDomain, "NS", ["+authority", "+additional"]]);
      return reply;
    },
  });
  assert.deepEqual(await check(ns + "\n" + glue), []);
  assert.deepEqual(await check(ns), ["A ns1.tokens.example.com 203.0.113.10"]);
  assert.deepEqual(await check(ns.replace("ns1", "elsewhere") + "\n" + glue), ["NS tokens.example.com ns1.tokens.example.com"]);
});

test("missing console DNS uses container health, records version and exits 3", t => {
  const dir = mkdtempSync(path.join(tmpdir(), "install-dns-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const file of ["Caddyfile.template", "install.mjs", ...readdirSync(DEPLOY).filter(n => n.endsWith("-lib.mjs"))])
    writeFileSync(path.join(dir, file), readFileSync(path.join(DEPLOY, file)));
  const old = "b".repeat(40), version = "a".repeat(40);
  writeFileSync(path.join(dir, ".installed-version"), old);
  writeFileSync(path.join(dir, "answers.json"), JSON.stringify({
    ip: "203.0.113.10", tokenDomain: "tokens.example.com", consoleMode: "public",
    consoleDomain: "console.example.com", acmeEmail: "ops@example.com", tlsMode: "http", geoip: false,
  }));
  const scripts = {
    docker: 'case "$*" in *"ps "*) echo \'{"Service":"api","Health":"healthy"}\';; *) echo ok;; esac',
    git: "echo " + version, openssl: "exit 0", curl: "echo 200",
    dig: 'case "$*" in *+norecurse*) echo "flags: qr aa;"; echo "probe.tokens.example.com. 60 IN A 203.0.113.10";; esac',
    which: 'test -x "$1" && echo "$1"',
  };
  for (const [name, script] of Object.entries(scripts))
    writeFileSync(path.join(dir, name), "#!/bin/sh\n" + script, { mode: 0o700 });
  writeFileSync(path.join(dir, "offline.mjs"), "globalThis.fetch = () => process.exit(90);");
  const r = spawnSync(process.execPath, ["--import", "./offline.mjs", "install.mjs", "--answers", "answers.json"],
    { cwd: dir, encoding: "utf8", env: { PATH: dir }, timeout: 8000 });
  assert.equal(r.status, 3);
  assert.equal(readFileSync(path.join(dir, ".installed-version"), "utf8").trim(), version);
  assert.ok(r.stdout.includes("This install is at " + old + ". To move it to " + version + " behind a backup, run: node deploy/install.mjs upgrade"));
  assert.match(r.stdout, /f0_hpot is live/);
});

test("logged installer tasks invoke programs directly without a command shell", () => {
  const installer = readFileSync(path.join(DEPLOY, "install.mjs"), "utf8");
  assert.equal(/["'](?:bash|sh)["']\s*,\s*\[\s*["']-c["']/.test(installer), false);
});

const GEOIP = (month) => `https://download.db-ip.com/free/dbip-city-lite-${month}.mmdb.gz`;

test("the GeoIP database is asked for by this month, then the two before", () => {
  assert.deepEqual(geoipUrls(new Date("2026-12-15T06:00:00Z")), [GEOIP("2026-12"), GEOIP("2026-11"), GEOIP("2026-10")]);
  // Across a year's start, and from a day the earlier months do not have.
  assert.deepEqual(geoipUrls(new Date("2027-01-01T00:00:00Z")), [GEOIP("2027-01"), GEOIP("2026-12"), GEOIP("2026-11")]);
  assert.deepEqual(geoipUrls(new Date("2027-03-31T23:59:59Z")), [GEOIP("2027-03"), GEOIP("2027-02"), GEOIP("2027-01")]);
});

test("the installer no longer names one month's GeoIP file", () => {
  const installer = readFileSync(path.join(DEPLOY, "install.mjs"), "utf8");
  assert.equal(/dbip-city-lite-\d{4}-\d{2}/.test(installer), false);
});

test("a download falls back to the next address and stops at the first that works", async () => {
  const asked = [];
  const got = await downloadFirst(["https://a.test/1", "https://a.test/2", "https://a.test/3"], async (url) => {
    asked.push(url);
    if (url.endsWith("/1")) throw new Error(url + ": HTTP 404");
  });
  assert.equal(got, "https://a.test/2");
  assert.deepEqual(asked, ["https://a.test/1", "https://a.test/2"]);
});

test("a download that works nowhere names every address, its failure and the advice", async () => {
  await assert.rejects(
    downloadFirst(["https://a.test/1", "https://a.test/2"], async (url) => {
      throw new Error(url.endsWith("/1") ? url + ": HTTP 404" : "fetch failed");
    }, "Place the file yourself."),
    (err) => {
      assert.equal(err.message, "no address could be downloaded:\n  https://a.test/1: HTTP 404\n  https://a.test/2: fetch failed\nPlace the file yourself.");
      return true;
    },
  );
});

test("the optional reader port is a distinct TCP port", () => {
  for (const port of ["", "8444", "65535"]) guardEnv("F0_READER_PORT=" + port);
  for (const port of ["0", "8443", "65536", "1.5", "8444/path", "abc"]) {
    assert.throws(() => guardEnv("F0_READER_PORT=" + port), /F0_READER_PORT/);
  }
});
