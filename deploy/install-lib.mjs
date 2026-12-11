/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure helpers of deploy/install.mjs (no I/O, so they can be tested).
 */

// Styles only: the toast and dialog libraries insert <style> elements at run
// time and a static file server cannot issue nonces. Scripts stay 'self'.
export const CONSOLE_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

export const PERMISSIONS_POLICY =
  "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()";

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
  // Public console: the gateway owns host :80 (token reach-backs need raw
  // source IPs), so HTTP-01 can never be answered: use TLS-ALPN-01 on :443.
  const body = `\theader {\n${headers}\n\t}\n\tencode gzip\n\thandle /api/* {\n\t\treverse_proxy {$API_ORIGIN}\n\t}\n\thandle {\n\t\troot * /srv/www\n\t\ttry_files {path} /index.html\n\t\tfile_server\n\t}\n}`;
  return mode === "public"
    ? `{$CONSOLE_DOMAIN} {\n\ttls {\n\t\tissuer acme {\n\t\t\temail {$ACME_EMAIL}\n\t\t\tdisable_http_challenge\n\t\t}\n\t}\n${body}`
    : `:8080 {\n${body}`;
}

/** KEY=value lines of an .env file; empty values count as unset. */
export function parseEnv(text) {
  const out = {};
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
    if (m && m[2].trim() !== "") out[m[1]] = m[2].trim();
  }
  return out;
}

const TOKENS = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN"];
// Key settings of an existing install, carried over untouched.
const KEPT_KEY_SETTINGS = ["F0_MASTER_KEY_FILE", "F0_MASTER_KEY_OLD"];

/**
 * Keep what an existing .env holds, generate what is missing. A master key is
 * generated only for a new install (existing === null): a database sealed
 * under a key that is then replaced cannot be read.
 */
export function resolveSecrets(existing, random) {
  const values = {};
  const generated = [];
  const notes = [];
  for (const key of TOKENS) {
    const kept = existing?.[key];
    if (kept) values[key] = kept;
    else {
      values[key] = random(24);
      generated.push(key);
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
