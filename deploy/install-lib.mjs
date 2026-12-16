/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Helpers of deploy/install.mjs. Everything is pure (so it can be tested)
 * except the writers at the end of the file, which touch the disk.
 */

import {
  chmodSync,
  closeSync,
  constants,
  fchmodSync,
  fchownSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import path from "node:path";

// Styles only: the toast and dialog libraries insert <style> elements at run
// time and a static file server cannot issue nonces. Scripts stay 'self'.
export const CONSOLE_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

export const PERMISSIONS_POLICY =
  "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()";

/** Token-surface TLS modes the installer can set up. */
export const TOKEN_TLS_MODES = ["http", "import", "acme"];

/**
 * Throw unless mode is one of TOKEN_TLS_MODES. `where` says where the value
 * came from, for the message. Never falls back to another mode.
 */
export function assertTokenTlsMode(mode, where) {
  if (TOKEN_TLS_MODES.includes(mode)) return;
  const choices =
    "Set TOKEN_TLS_MODE to http, acme for the exact token domain, or import with a wildcard certificate for the token domain " +
    "(the installer places it in deploy/certs/), and run the installer again. Nothing was written.";
  if (mode === "on_demand") {
    throw new Error(
      `${where}: TOKEN_TLS_MODE=on_demand was removed, because the bundled Caddy refuses to start with ` +
        `on-demand TLS when no permission check limits the hostnames it requests certificates for. ${choices}`,
    );
  }
  throw new Error(`${where}: TOKEN_TLS_MODE is not a mode the installer can set up. ${choices}`);
}

/**
 * The text after `=` of an .env line as Compose reads it: surrounding
 * quotes removed, or, unquoted, a trailing ` # comment` dropped.
 */
function composeValue(raw) {
  const text = raw.trim();
  const quoted = text.match(/^(['"])(.*)\1$/);
  return (quoted ? quoted[2] : text.replace(/\s+#.*$/, "")).trim();
}

/** A line assigning `names` in any form Compose reads: indented, `export `, spaces around `=`. */
const composeAssignment = (names) => new RegExp(`^\\s*(?:export\\s+)?(${names.join("|")})\\s*=(.*)$`);

/**
 * The value of `name` in an .env as Compose reads it; undefined when unset
 * or empty. Compose also takes a line that is indented, starts with
 * `export ` or has spaces around `=` (parseEnv skips those), and the last
 * assignment wins.
 */
export function composeEnvValue(text, name) {
  const assignment = composeAssignment([name]);
  let raw;
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(assignment);
    if (m) raw = m[2] ?? "";
  }
  if (raw === undefined) return undefined;
  // Only installer-owned OIDC and product settings use composeLiteral.
  // Leave legacy token and master key parsing untouched.
  if ((name.startsWith("F0_OIDC_") || name === "F0_ACHILLES_URL") && raw.trim().startsWith('"')) {
    try {
      const decoded = JSON.parse(raw);
      if (typeof decoded === "string") return decoded.replaceAll("$$", "$") || undefined;
    } catch { /* operator-supplied syntax, such as a trailing comment */ }
  }
  const value = composeValue(raw);
  return value === "" ? undefined : value;
}

/** Literal non-secret settings only. Never attempt Compose interpolation. */
export function envSetting(text, name) {
  const assignment = composeAssignment([name]);
  let raw;
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(assignment);
    if (match) raw = match[2];
  }
  if (raw === undefined) return { value: undefined };
  let value = raw.trim();
  if (/^['"]/.test(value)) {
    const quoted = value.match(/^(['"])(.*?)\1(?:\s+#.*)?$/);
    if (!quoted || quoted[2].includes(quoted[1])) return { unreadable: true };
    value = quoted[2];
  } else {
    value = raw.replace(/\s+#.*$/, "").trim();
    if (/['"]/.test(value)) return { unreadable: true };
  }
  if (/[$\\\r\n]/.test(value)) return { unreadable: true };
  return { value: value || undefined };
}

export function tokenTlsModeIn(text) {
  const setting = envSetting(text, "TOKEN_TLS_MODE");
  if (setting.unreadable) throw new Error("cannot read TOKEN_TLS_MODE in .env: write it as a plain value");
  return setting.value;
}

/**
 * Refuse an existing .env whose TOKEN_TLS_MODE the installer cannot set up.
 * Called before the installer writes anything.
 */
export function assertEnvTokenTlsMode(existingText) {
  if (existingText === null) return;
  const mode = tokenTlsModeIn(existingText);
  if (mode !== undefined) assertTokenTlsMode(mode, "deploy/.env");
}


/**
 * Where to fetch the DB-IP city-lite database, newest first. DB-IP names the
 * file by month and keeps only recent ones, and a month's file can appear a
 * few days into it: this month's, then the two before.
 */
export function geoipUrls(now = new Date()) {
  const urls = [];
  for (let back = 0; back < 3; back += 1) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - back, 1));
    const month = String(d.getUTCMonth() + 1).padStart(2, "0");
    urls.push(`https://download.db-ip.com/free/dbip-city-lite-${d.getUTCFullYear()}-${month}.mmdb.gz`);
  }
  return urls;
}

/**
 * Try each address in turn and answer the first that `download` fetched.
 * When none works the error names every address with its failure, then
 * `advice`.
 */
export async function downloadFirst(urls, download, advice = "") {
  const failures = [];
  for (const url of urls) {
    try {
      await download(url);
      return url;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      failures.push(message.startsWith(url) ? message : `${url}: ${message}`);
    }
  }
  throw new Error(["no address could be downloaded:", ...failures.map(f => "  " + f), ...(advice ? [advice] : [])].join("\n"));
}

// The gateway owns port 80. Use TLS-ALPN-01 on port 443 for both sites.
const acmeTls = `\ttls {\n\t\tissuer acme {\n\t\t\temail {$ACME_EMAIL}\n\t\t\tdisable_http_challenge\n\t\t}\n\t}`;

/** The Caddy site block for the token surface over HTTPS ("" for plain HTTP). */
export function tokenBlock(tlsMode) {
  assertTokenTlsMode(tlsMode, "installer answers");
  if (tlsMode === "acme") {
    return `{$TOKEN_DOMAIN} {\n${acmeTls}\n\treverse_proxy {$GATEWAY_ORIGIN}\n}`;
  }
  if (tlsMode === "import") {
    return `{$TOKEN_DOMAIN}, *.{$TOKEN_DOMAIN} {\n\ttls /certs/wildcard.crt /certs/wildcard.key\n\treverse_proxy {$GATEWAY_ORIGIN}\n}`;
  }
  return "";
}

/** The whole Caddyfile the installer writes, from Caddyfile.template. */
export function renderCaddyfile(template, { consoleMode, tlsMode, acmeEmail }) {
  const globalOpts = acmeEmail ? `{\n\temail {$ACME_EMAIL}\n}\n\n` : "";
  return (
    globalOpts +
    template.replaceAll("{{CONSOLE_BLOCK}}", consoleBlock(consoleMode)).replaceAll("{{TOKEN_BLOCK}}", tokenBlock(tlsMode))
  );
}

/** The Caddy site block that serves the console and proxies /api/*. */
export function consoleBlock(mode) {
  const headers = [
    `\t\tContent-Security-Policy "${CONSOLE_CSP}"`,
    `\t\tX-Content-Type-Options "nosniff"`,
    `\t\tX-Frame-Options "DENY"`,
    `\t\tReferrer-Policy "no-referrer"`,
    `\t\tPermissions-Policy "${PERMISSIONS_POLICY}"`,
    // HTTPS site only: the private site is plain HTTP on :8080.
    ...(mode === "public" ? [`\t\tStrict-Transport-Security "max-age=31536000"`] : []),
  ].join("\n");
  // Keep writes and full agent configurations on the primary API.
  const proxy = [
    "\t\t@lists {",
    "\t\t\tmethod GET",
    "\t\t\tpath /api/v1/tokens /api/v1/incidents /api/v1/incident-groups /api/v1/stats /api/v1/coverage /api/v1/known-networks /api/v1/suppressions",
    "\t\t}",
    "\t\t@summaries {",
    "\t\t\tmethod GET",
    "\t\t\tpath /api/v1/agents",
    "\t\t\tquery view=summary",
    "\t\t}",
    "\t\treverse_proxy @lists {$READER_ORIGIN:http://api:8443}",
    "\t\treverse_proxy @summaries {$READER_ORIGIN:http://api:8443}",
    "\t\treverse_proxy {$API_ORIGIN}",
  ].join("\n");
  // Public console: the gateway owns host :80 (token reach-backs need raw
  // source IPs), so HTTP-01 can never be answered: use TLS-ALPN-01 on :443.
  const body = `\theader {\n${headers}\n\t}\n\tencode gzip\n\thandle /api/* {\n${proxy}\n\t}\n\thandle {\n\t\troot * /srv/www\n\t\ttry_files {path} /index.html\n\t\tfile_server\n\t}\n}`;
  return mode === "public"
    ? `{$CONSOLE_DOMAIN} {\n${acmeTls}\n${body}`
    : `:8080 {\n${body}`;
}

const ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/;

/**
 * Plain NAME=value lines of an .env file; empty values count as unset. Values
 * are raw text (quotes and trailing comments included). The last assignment
 * of a name wins, as in Compose.
 */
export function parseEnv(text) {
  const out = {};
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(ASSIGNMENT);
    if (m && m[2].trim() !== "") out[m[1]] = m[2].trim();
  }
  return out;
}

const TOKENS = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN"];
const TOKEN_ASSIGNMENT = composeAssignment(TOKENS);
// Key settings of an existing install, carried over untouched.
const KEPT_KEY_SETTINGS = ["F0_MASTER_KEY_FILE", "F0_MASTER_KEY_OLD"];

/**
 * What the published example once held for the three tokens. A value that
 * begins so is known to everyone: it counts as unset here, and the API
 * refuses to start with one.
 */
export const PLACEHOLDER_PREFIX = "change-me";

/**
 * Keep what an existing .env holds, generate what is missing. A token that
 * is still a placeholder is missing: a real one is generated and a note
 * says so. A master key is generated only for a new install (existing ===
 * null): a database sealed under a key that is then replaced cannot be read.
 */
export function resolveSecrets(existing, random) {
  const values = {};
  const generated = [];
  const notes = [];
  for (const key of TOKENS) {
    const kept = existing?.[key];
    if (kept && !kept.startsWith(PLACEHOLDER_PREFIX)) values[key] = kept;
    else {
      values[key] = random(24);
      generated.push(key);
      if (kept) {
        notes.push(
          `${key} in .env was a placeholder (${PLACEHOLDER_PREFIX}...), which is no secret: a new value was generated.`,
        );
      }
    }
  }
  if (existing === null) {
    values.F0_MASTER_KEY = random(32);
    generated.push("F0_MASTER_KEY");
  } else {
    for (const key of ["F0_MASTER_KEY", ...KEPT_KEY_SETTINGS]) {
      const kept = existing?.[key];
      if (kept) values[key] = kept;
    }
    if (!values.F0_MASTER_KEY && !values.F0_MASTER_KEY_FILE) {
      notes.push(
        'No F0_MASTER_KEY in .env: stored secrets stay unencrypted. See "Encrypting secrets at rest" in CHANGELOG.md to add one.',
      );
    }
  }
  return { values, generated, notes };
}

// ------------------------------------------------------------------ .env

/** Settings of the master key: never rewritten once present. */
export const MASTER_KEY_VARS = ["F0_MASTER_KEY_FILE", "F0_MASTER_KEY_OLD", "F0_MASTER_KEY"];

/** Variables the installer owns; every other line of an .env is the operator's. */
export const OWNED_ENV_VARS = [
  "F0_CONSOLE_URL",
  "F0_CONSOLE_KEY_SIGN_IN",
  "F0_ACHILLES_URL",
  "F0_OIDC_ISSUER",
  "F0_OIDC_CLIENT_ID",
  "F0_OIDC_CLIENT_SECRET",
  "F0_OIDC_TOKEN_AUTH_METHOD",
  "F0_OIDC_SCOPES",
  "F0_OIDC_ROLE_CLAIM",
  "F0_OIDC_ROLE_MAP",
  "F0_OIDC_PROVIDER_NAME",

  "F0_TOKEN_DOMAINS",
  "F0_GATEWAY_ORIGIN",
  "F0_GATEWAY_IP",
  "GATEWAY_PUBLISH_IP",
  "F0_MAIL_DOMAINS",
  "F0_SMTP_PORT",
  "CONSOLE_DOMAIN",
  "CONSOLE_PUBLISH_IP",
  "TOKEN_TLS_MODE",
  "ACME_EMAIL",
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_ENROLLMENT_TOKEN",
  ...MASTER_KEY_VARS,
  "F0_MAX_ALERTS_PER_MINUTE",
  "F0_GEOIP_DB",
];

const ENV_HEADER = [
  "# f0_hpot production configuration — generated by install.mjs",
  "# keep this file private (chmod 600)",
];

/** Lines of text with their terminators kept apart: [{ body, eol }]. */
function splitLines(text) {
  return (text.match(/[^\n]*\n|[^\n]+$/g) ?? []).map((raw) => {
    const m = raw.match(/\r?\n$/);
    return m ? { body: raw.slice(0, -m[0].length), eol: m[0] } : { body: raw, eol: "" };
  });
}

/**
 * Refuse an .env in which a master key variable is written in a form this
 * installer does not parse but Compose may still read (indented, `export`,
 * spaces around `=`; a comment is fine): rewriting would silently drop the key.
 * The message names the line and the variable, never the value.
 */
export function assertMasterKeyLinesPlain(text) {
  splitLines(text).forEach(({ body }, i) => {
    if (body.trimStart().startsWith("#")) return; // a comment, kept as it is
    const name = MASTER_KEY_VARS.find((n) => body.includes(n));
    if (name && !ASSIGNMENT.test(body)) {
      throw new Error(
        `.env line ${i + 1} mentions ${name} in a form the installer cannot keep safe. ` +
          `Rewrite it as ${name}=value and run the installer again. Nothing was written.`,
      );
    }
  });
}

/**
 * Refuse an .env in which a line names one of the three tokens without
 * assigning anything in a form Compose reads (`NAME: value`, `set NAME
 * value`; a comment is fine). Such a line cannot be read here, so the
 * installer would generate a new token beside it. Lines Compose does read
 * (indented, `export`, spaces around `=`) are understood, not refused. The
 * message names the line and the variable, never the value.
 */
export function assertTokenLinesReadable(text) {
  const anyAssignment = /^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=/;
  splitLines(text).forEach(({ body }, i) => {
    if (body.trimStart().startsWith("#")) return; // a comment, kept as it is
    const name = TOKENS.find((n) => body.includes(n));
    if (name && !anyAssignment.test(body)) {
      throw new Error(
        `.env line ${i + 1} mentions ${name} in a form the installer cannot read. ` +
          `Rewrite it as ${name}=value and run the installer again. Nothing was written.`,
      );
    }
  });
}

/**
 * The new text of an .env. A line that assigns an owned variable is replaced
 * in place when its value changes (master key variables are never replaced);
 * every other line is kept byte for byte; owned variables with a value and no
 * line are appended. An owned variable with no value is left as it is. A
 * token line is recognised in every form Compose reads and kept byte for byte
 * while its value, as Compose reads it, is the one wanted.
 * Throws, before producing anything, on a master key line it cannot parse or
 * a token line it cannot read.
 */
export function renderEnv(existingText, values) {
  for (const [name, value] of Object.entries(values)) {
    if (/[\r\n]/.test(value)) throw new Error(`${name} must not contain a line break`);
  }
  const fresh = existingText === null;
  if (!fresh) {
    assertMasterKeyLinesPlain(existingText);
    assertTokenLinesReadable(existingText);
  }
  const eolStyle = !fresh && existingText.includes("\r\n") ? "\r\n" : "\n";
  const lines = fresh ? ENV_HEADER.map((body) => ({ body, eol: eolStyle })).concat([{ body: "", eol: eolStyle }]) : splitLines(existingText);
  const present = new Set();
  const out = lines.map((line) => {
    const plain = line.body.match(ASSIGNMENT);
    const m = plain && OWNED_ENV_VARS.includes(plain[1]) ? plain : line.body.match(TOKEN_ASSIGNMENT);
    const name = m?.[1];
    if (!m || !name || !OWNED_ENV_VARS.includes(name)) return line;
    present.add(name);
    const next = values[name];
    const current = m[2] ?? "";
    if (next === undefined || MASTER_KEY_VARS.includes(name) || current.trim() === next) return line;
    if (TOKENS.includes(name) && composeValue(current) === next) return line;
    return { body: `${name}=${next}`, eol: line.eol };
  });
  const last = out[out.length - 1];
  if (last && last.eol === "") last.eol = eolStyle;
  for (const name of OWNED_ENV_VARS) {
    const value = values[name];
    if (value !== undefined && !present.has(name)) out.push({ body: `${name}=${value}`, eol: eolStyle });
  }
  return out.map((l) => l.body + l.eol).join("");
}

// Single quotes prevent interpolation but a trailing backslash can
// escape the closing quote. Use double quotes for either ambiguous
// character, escaping both backslashes and Compose dollar expressions.
function composeLiteral(value) {
  if (/^[a-zA-Z0-9_./:=,@+-]+$/.test(value)) return value;
  if (!/['\\]/.test(value)) return "'" + value + "'";
  return JSON.stringify(value.replaceAll("$", () => "$$"));
}

/**
 * Everything phase 3 of the installer does with the .env, without the disk:
 * the new text, the secrets (for the final card) and notes for the operator.
 */
export function buildEnv(existingText, answers, random) {
  assertEnvTokenTlsMode(existingText);
  assertTokenTlsMode(answers.tlsMode, "installer answers");
  if (existingText !== null) {
    assertMasterKeyLinesPlain(existingText);
    assertTokenLinesReadable(existingText);
  }
  const existing = existingText === null ? null : parseEnv(existingText);
  if (existing !== null) {
    // The three tokens are read as Compose reads them, so a line it takes
    // (and the API therefore runs on) is never answered with a second token.
    for (const name of TOKENS) {
      const value = composeEnvValue(existingText, name);
      if (value === undefined) delete existing[name];
      else existing[name] = value;
    }
  }
  const { values: secrets, generated, notes } = resolveSecrets(existing, random);
  const o = answers.oidc;
  const values = {
    F0_CONSOLE_URL: answers.consoleMode === "public" ? "https://" + answers.consoleDomain : "http://127.0.0.1:8080",
    ...(answers.achillesUrl ? { F0_ACHILLES_URL: composeLiteral(answers.achillesUrl) } : {}),
    ...(o ? {
      F0_OIDC_ISSUER: composeLiteral(o.issuer),
      F0_OIDC_CLIENT_ID: composeLiteral(o.clientId),
      F0_OIDC_TOKEN_AUTH_METHOD: composeLiteral(o.tokenAuthMethod),
      F0_OIDC_SCOPES: composeLiteral(o.scopes),
      F0_OIDC_ROLE_CLAIM: composeLiteral(o.roleClaim),
      F0_OIDC_ROLE_MAP: composeLiteral(o.roleMap),
      F0_OIDC_PROVIDER_NAME: composeLiteral(o.providerName),
      ...(!composeEnvValue(existingText ?? "", "F0_OIDC_CLIENT_SECRET") ? { F0_OIDC_CLIENT_SECRET: composeLiteral(o.secret) } : {}),
      F0_CONSOLE_KEY_SIGN_IN: existing?.F0_CONSOLE_KEY_SIGN_IN || "off",
    } : {}),
    F0_TOKEN_DOMAINS: answers.tokenDomain,
    F0_GATEWAY_ORIGIN: `${answers.tlsMode === "http" ? "http" : "https"}://${answers.tokenDomain}`,
    F0_GATEWAY_IP: answers.ip,
    GATEWAY_PUBLISH_IP: answers.ip,
    F0_MAIL_DOMAINS: answers.mailDomain,
    F0_SMTP_PORT: String(answers.smtpPort),
    CONSOLE_DOMAIN: answers.consoleDomain,
    CONSOLE_PUBLISH_IP: answers.consoleMode === "public" ? answers.ip : "127.0.0.1",
    TOKEN_TLS_MODE: answers.tlsMode,
    ...(answers.acmeEmail ? { ACME_EMAIL: answers.acmeEmail } : {}),
    ...secrets,
    F0_MAX_ALERTS_PER_MINUTE: existing?.F0_MAX_ALERTS_PER_MINUTE ?? "1",
    ...(answers.geoip ? { F0_GEOIP_DB: "/geoip/dbip-city-lite.mmdb" } : {}),
  };
  return { text: renderEnv(existingText, values), secrets, generated, notes };
}

/**
 * Write dir/.env (0600) through placeFile: new secrets never sit in a file
 * with looser permissions and a crash leaves no half-written .env.
 */
export function writeEnvFile(dir, text, options = {}) {
  return placeFile(path.join(dir, ".env"), text, 0o600, options);
}

// ------------------------------------------------- files the installer writes
// Every file the installer writes under deploy/ goes through placeFile. The
// containers run as uid 1000 and read some of them, so each gets an exact
// mode (the mode given to open() is masked by the umask, 077 on a hardened
// host). deploy/certs and deploy/release-bin belong to uid 1000 after the
// first start, and the installer may run as root: placeFile therefore never
// acts on a path it did not just create itself.

/** Host directories (under deploy/) that init-perms gives to uid 1000, and where it mounts them. */
export const INIT_PERMS_DIRS = { "release-bin": "/own/release-bin", certs: "/own/certs" };

// Exclusive creation that does not follow a link (O_EXCL already refuses one
// at the name; O_NOFOLLOW where the platform has it, as a second guard).
const CREATE_FLAGS = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0);

export const realIo = {
  openSync, fstatSync, fchmodSync, fchownSync, writeSync, fsyncSync, closeSync,
  renameSync, unlinkSync, lstatSync, randomBytes,
  geteuid: () => (typeof process.geteuid === "function" ? process.geteuid() : -1),
};

export function notWritableMessage(file, code) {
  const dir = path.dirname(file);
  if (Object.hasOwn(INIT_PERMS_DIRS, path.basename(dir))) {
    return (
      `cannot write ${file} (${code}): after the first start ${dir} belongs to uid 1000, the services' user. ` +
      `Run the installer as your own account: it writes these two directories through docker (with sudo when ` +
      `your account needs it). Or give the directory back to your account first (sudo chown -R "$(id -u)" ${dir}); ` +
      `the next start hands it to uid 1000 again.`
    );
  }
  return (
    `cannot write ${file} (${code}): this account cannot create files in ${dir}. ` +
    `Check its owner and mode (ls -ld ${dir}): the installer needs to write there as the account that owns the checkout.`
  );
}

const ATTEMPTS = 3;
const sameFile = (a, b) => a.ino === b.ino && a.dev === b.dev;

/**
 * Write file with exactly `mode`. A temporary file with an unpredictable name
 * is created in the same directory, exclusively and without following a link;
 * its owner (when running as root: the directory's owner) and mode are set on
 * the open descriptor, the data is written and synced through it, and it is
 * renamed over the destination (a link there is replaced, never written
 * through). Nothing is ever done through a path the helper did not just
 * create: a process that can write the directory and swaps the temporary
 * name, or what lands at the destination, makes this attempt start again
 * with a new name (three attempts, then an error). On any failure the
 * temporary file is removed by the name created.
 * When the directory refuses the write (EACCES or EPERM: deploy/certs and
 * deploy/release-bin belong to uid 1000 after the first start) the write goes
 * to `fallback(file, data, mode)`; with none, the error names the file and
 * says what to do. Returns "direct" or "fallback".
 */
export function placeFile(file, data, mode, { fallback = null, io = realIo } = {}) {
  const buf = typeof data === "string" ? Buffer.from(data) : data;
  try {
    for (let attempt = 1; attempt <= ATTEMPTS; attempt++) {
      if (placeOnce(file, buf, mode, io)) return "direct";
    }
    throw Object.assign(
      new Error(`${file} was replaced each time it was written (${ATTEMPTS} attempts): something else is writing ${path.dirname(file)}`),
      { code: "ERACED" },
    );
  } catch (err) {
    if (err?.code !== "EACCES" && err?.code !== "EPERM") throw err;
    if (!fallback) throw new Error(notWritableMessage(file, err.code));
    fallback(file, data, mode);
    return "fallback";
  }
}

/** One attempt: true when the destination is the file written; false to try again. */
function placeOnce(file, buf, mode, io) {
  const dir = path.dirname(file);
  const tmp = path.join(dir, `.${path.basename(file)}.${io.randomBytes(9).toString("hex")}.tmp`);
  let fd = null;
  let created = false;
  try {
    try {
      fd = io.openSync(tmp, CREATE_FLAGS, 0o600);
    } catch (err) {
      if (err?.code === "EEXIST") return false; // something sits at that name: not ours, left alone
      throw err;
    }
    created = true;
    if (io.geteuid() === 0) {
      const owner = io.lstatSync(dir);
      io.fchownSync(fd, owner.uid, owner.gid);
    }
    io.fchmodSync(fd, mode);
    for (let off = 0; off < buf.length; ) off += io.writeSync(fd, buf, off, buf.length - off);
    io.fsyncSync(fd);
    const mine = io.fstatSync(fd);
    if (!sameFile(io.lstatSync(tmp), mine)) return false; // the name was swapped: not moved into place
    io.renameSync(tmp, file);
    created = false; // the name is the destination's now
    // A swap between that check and the rename lands something else at the
    // destination; the next attempt's rename replaces it.
    return sameFile(io.lstatSync(file), mine);
  } catch (err) {
    if (err?.code === "ENOENT" && fd !== null) return false; // a name was taken away while it ran
    throw err;
  } finally {
    if (fd !== null) {
      try {
        io.closeSync(fd);
      } catch {
        // nothing to do
      }
    }
    if (created) {
      try {
        io.unlinkSync(tmp);
      } catch {
        // already gone
      }
    }
  }
}

function within(p, dir) {
  // By path segment: a name that merely starts with ".." (certs/..x) is inside.
  const rel = path.relative(dir, p);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

function realOrResolved(p) {
  try {
    return realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

/**
 * Follow `p` the way open() would, one link at a time, and return the real
 * path of the file and the real directory of every name on the way.
 */
function linkChain(p, io) {
  const dirs = [];
  let cur = path.resolve(p);
  for (let hops = 0; hops < 40; hops++) {
    const dir = io.realpathSync(path.dirname(cur));
    dirs.push(dir);
    const full = path.join(dir, path.basename(cur));
    if (!io.lstatSync(full).isSymbolicLink()) return { real: full, dirs };
    cur = path.resolve(dir, io.readlinkSync(full));
  }
  throw Object.assign(new Error("too many symbolic links"), { code: "ELOOP" });
}

/**
 * Read a file the operator named (the certificate or key to import). Links
 * the operator set up are followed (a Let's Encrypt live/ path is one); the
 * file itself is then opened without following a link and must be a regular
 * file. Running as root, a file named in, or reached through a link in, a
 * directory that uid 1000 can change (deploy/certs, deploy/release-bin) is
 * refused: a process of that uid could have made it a link to a file only
 * root may read.
 */
export function readSourceFile(
  p,
  what,
  { uidDirs = [], io = { realpathSync, lstatSync, readlinkSync, openSync, fstatSync, readFileSync, closeSync }, euid = realIo.geteuid() } = {},
) {
  const why = (err) => {
    switch (err.code) {
      case "ENOENT": return "it does not exist";
      case "EACCES": return `this account (uid ${euid}) cannot read it; copy it somewhere this account can read and give that path`;
      case "ELOOP": return "it is, or was replaced by, a symbolic link that cannot be followed";
      case "EISDIR": return "it is a directory";
      default: return err.code ?? err.message;
    }
  };
  let chain;
  try {
    chain = linkChain(p, io);
  } catch (err) {
    throw new Error(`cannot read the ${what} ${p}: ${why(err)}`);
  }
  if (euid === 0) {
    const reals = uidDirs.map((d) => [d, realOrResolved(d)]);
    const hit = reals.find(([, real]) => chain.dirs.some((d) => within(d, real)));
    if (hit) {
      throw new Error(
        `refusing to read the ${what} ${p} as root: it is in, or reached through, ${hit[0]}, which uid 1000 can change. ` +
          `Copy it somewhere only you can write and give that path.`,
      );
    }
  }
  let fd;
  try {
    fd = io.openSync(chain.real, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  } catch (err) {
    throw new Error(`cannot read the ${what} ${p}: ${why(err)}`);
  }
  try {
    if (!io.fstatSync(fd).isFile()) throw new Error(`cannot read the ${what} ${p}: it is not a regular file`);
    return io.readFileSync(fd);
  } finally {
    io.closeSync(fd);
  }
}

/**
 * The imported wildcard certificate (0644) and key (0600, whatever the mode
 * of the file it was read from) in deploy/certs. Copied, never linked. A
 * source that is already the destination (a re-run given deploy/certs/
 * wildcard.key) is kept as it is. Returns the notes to show.
 */
export function placeTlsFiles(certsDir, certPath, keyPath, options = {}) {
  const notes = [];
  const uidDirs = [certsDir, path.join(path.dirname(certsDir), "release-bin")];
  for (const [src, name, mode, what] of [
    [certPath, "wildcard.crt", 0o644, "certificate"],
    [keyPath, "wildcard.key", 0o600, "key"],
  ]) {
    const dest = path.join(certsDir, name);
    // Only a regular file at the destination can be the source itself; a
    // link there (even to the source) is replaced by a copy, since Caddy
    // cannot follow a host path from inside its container.
    let destIsFile = false;
    try {
      destIsFile = lstatSync(dest).isFile();
    } catch {
      // nothing there yet
    }
    if (destIsFile && (path.resolve(src) === dest || realOrResolved(src) === realOrResolved(dest))) {
      notes.push(`keeping the existing ${dest} (the ${what} given is that file)`);
      continue;
    }
    placeFile(dest, readSourceFile(src, what, { uidDirs, euid: options.euid ?? realIo.geteuid() }), mode, options);
  }
  return notes;
}

/**
 * Make a file 0644 or a directory 0755 unless all can already read (and
 * search) it. A symbolic link is never changed through: its target must
 * already be readable by all.
 */
export function ensureReadableByAll(p, io = { lstatSync, statSync, chmodSync }) {
  const link = io.lstatSync(p);
  const st = link.isSymbolicLink() ? io.statSync(p) : link;
  const wanted = st.isDirectory() ? 0o555 : 0o444;
  if ((st.mode & wanted) === wanted) return false;
  if (link.isSymbolicLink()) {
    throw new Error(`${p} is a symbolic link to a file the services (uid 1000) cannot read; run \`chmod a+rX\` on its target yourself`);
  }
  try {
    io.chmodSync(p, st.isDirectory() ? 0o755 : 0o644);
  } catch (err) {
    throw new Error(`cannot make ${p} readable by the services (uid 1000): ${err.code ?? err.message}; run \`sudo chmod a+rX ${p}\``);
  }
  return true;
}

// Run as uid 1000 in a container that mounts only the target directory: the
// data arrives on stdin and never on a command line. mktemp creates the
// temporary file exclusively (mode 0600, an unpredictable name); unless it
// holds exactly the expected number of bytes ($4: an empty or cut-short
// stream) it is removed and the run fails; otherwise it is set to its mode
// and renamed onto the destination name (mv -T: a directory there is an
// error, never a place to move into).
export const PLACE_SCRIPT = [
  "set -eu; umask 077",
  'case "$4" in ""|*[!0-9]*) echo "place: $1/$2: bad byte count" >&2; exit 1;; esac',
  "t=; trap '[ -z \"$t\" ] || rm -f \"$t\"' EXIT",
  't=$(mktemp "$1/.$2.XXXXXXXXXX")',
  'cat >"$t"',
  'n=$(wc -c <"$t" | tr -d " ")',
  'if [ "$n" != "$4" ]; then echo "place: $1/$2: received $n bytes, expected $4; not placed" >&2; exit 1; fi',
  'chmod "$3" "$t"',
  'mv -fT "$t" "$1/$2"',
  "t=",
].join("; ");

/**
 * Compose override for one fallback write: init-perms with only the one
 * directory mounted and no capability added. Fixed text, nothing from the
 * operator; relative paths resolve against deploy/, like the main file's.
 */
export function placeOverride(dirName) {
  const target = INIT_PERMS_DIRS[dirName];
  if (!target) throw new Error(`${dirName} is not a directory that init-perms mounts`);
  return [
    "# Written by deploy/install.mjs for one write; not a deployment file.",
    "services:",
    "  init-perms:",
    "    cap_add: !reset []",
    "    volumes: !override",
    `      - ./${dirName}:${target}`,
    "",
  ].join("\n");
}

/**
 * Where `file` (under deploy/) is written by the fallback, `size` bytes, and the `docker
 * compose` arguments that follow `-f <main> -f <placeOverride(dir)>`.
 */
export function initPermsPlaceArgs(deployDir, file, mode, size) {
  if (!Number.isSafeInteger(size) || size < 0) throw new Error(`byte count for ${file} must be a whole number`);
  const dir = path.relative(deployDir, path.dirname(file));
  const target = INIT_PERMS_DIRS[dir];
  if (!target) throw new Error(`${file} is not in a directory that init-perms mounts`);
  return {
    dir,
    args: [
      "run", "--rm", "--no-deps", "-T", "--user", "1000:1000", "--cap-drop", "ALL",
      "--entrypoint", "/bin/sh", "init-perms", "-c", PLACE_SCRIPT, "place", target, path.basename(file), mode.toString(8), String(size),
    ],
  };
}

export const plainOutput = (answersPath, tty) => !!answersPath || !tty;

export function guardEnv(text) {
  assertEnvTokenTlsMode(text);
  if (text !== null) {
    const port = envSetting(text, "F0_READER_PORT");
    if (port.unreadable || (port.value && (!/^[1-9]\d{0,4}$/.test(port.value) || Number(port.value) > 65535 || port.value === "8443"))) {
      throw new Error("F0_READER_PORT must be blank or a TCP port from 1 to 65535 other than 8443.");
    }
    assertMasterKeyLinesPlain(text);
    assertTokenLinesReadable(text);
  }
}

export async function waitForDns(seconds, io) {
  const deadline = io.now() + seconds * 1000;
  for (;;) {
    const missing = await io.check();
    const left = deadline - io.now();
    if (!missing.length || left <= 0) return missing;
    await io.sleep(Math.min(left, 30000));
  }
}

export function dnsRecords(a) {
  const ns = "ns1." + a.tokenDomain;
  const records = [["A", ns, a.ip], ["NS", a.tokenDomain, ns]];
  if (a.mailDomain !== a.tokenDomain && !a.mailDomain.endsWith("." + a.tokenDomain))
    records.push(["MX", a.mailDomain, ns]);
  if (a.consoleMode === "public") records.push(["A", a.consoleDomain, a.ip]);
  return records;
}

export function versionOf(value) {
  return /^[a-f0-9]{40,64}$/.test(value) ? value : "unknown";
}

/**
 * Find the authoritative zone hosting `domain` plus one of its nameservers
 * by walking up suffixes until an SOA resolves. Verification goes directly
 * against the parent: a recursive lookup would follow the delegation to the
 * gateway — which isn't running yet at this phase — and fail spuriously.
 */
async function parentZoneNS(domain, dig) {
  const labels = domain.split(".");
  for (let i = 0; i < labels.length - 1; i++) {
    const suffix = labels.slice(i).join(".");
    if (!await dig(suffix, "SOA")) continue;
    const ns = (await dig(suffix, "NS")).split("\n").find(Boolean)?.replace(/\.$/, "");
    if (ns) return { zone: suffix, ns };
  }
  return null;
}

export async function missingDnsRecords(answers, { dig, digAt }) {
  const records = dnsRecords(answers);
  const parent = await parentZoneNS(answers.tokenDomain.split(".").slice(1).join("."), dig);
  const referral = parent ? await digAt(parent.ns, answers.tokenDomain, "NS", ["+authority", "+additional"]) : "";
  const missing = [];
  for (const [i, record] of records.entries()) {
    const [type, name, value] = record;
    const zone = i < 2 ? parent : await parentZoneNS(name, dig);
    const text = i < 2 ? referral : zone ? await digAt(zone.ns, name, type) : "";
    const found = text.split("\n").some(line => {
      const fields = line.toLowerCase().trim().split(/\s+/);
      return fields[0] === name.toLowerCase() + "." && fields[3] === type.toLowerCase() &&
        fields.at(-1)?.replace(/\.$/, "") === value.toLowerCase();
    });
    if (!found) missing.push(record.join(" "));
  }
  return missing;
}
