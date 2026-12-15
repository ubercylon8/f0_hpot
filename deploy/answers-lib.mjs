// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { isIPv4 } from "node:net";
import { TOKEN_TLS_MODES, envSetting, readSourceFile } from "./install-lib.mjs";

const uidDirs = ["certs", "release-bin"].map(name => fileURLToPath(new URL(name, import.meta.url)));
const realIo = {
  read(p) {
    if (!statSync(p).isFile()) throw new Error("expected a regular file");
    return readSourceFile(p, "client secret", { uidDirs }).toString("utf8");
  },
  exists: p => statSync(p, { throwIfNoEntry: false })?.isFile(),
};
const domain = v => /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(v) || "expected a valid domain";
const pub = a => a.consoleMode === "public";
const email = v => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v);
const needsAcme = a => pub(a) || a.tlsMode === "acme";
const imported = a => a.tlsMode === "import";
const file = (v, a, io) => io.exists(v) || "file not found";
const field = (name, rule, required = () => true, kind = "string", choices) => ({
  name, kind, choices, required,
  validate(value, answers, io = realIo) {
    if (typeof value !== kind && !(kind === "choice" && typeof value === "string")) return "wrong type";
    if (typeof value === "string" && /[\r\n\0]/.test(value)) return "expected one line";
    try { return rule(value, answers, io); } catch { return "cannot read file"; }
  },
});
const choice = (name, choices) => field(name, v => choices.includes(v) || "unsupported choice", undefined, "choice", choices);
const validUrl = value => {
  try {
    const url = new URL(value);
    return ["https:", "http:"].includes(url.protocol) && !url.username && !url.password || "expected a web URL";
  } catch { return "expected a web URL"; }
};
export const oidcDefaults = {
  roleClaim: "roles", providerName: "your organization", scopes: "openid profile email", tokenAuthMethod: "basic",
};
export function validateOidc(raw, io = realIo) {
  const problems = [];
  const oidc = { ...oidcDefaults, ...raw };
  const fields = ["issuer", "clientId", "clientSecretFile", "roleMap", ...Object.keys(oidcDefaults)];
  for (const key of Object.keys(raw)) if (!fields.includes(key)) problems.push("unknown oidc field");
  for (const key of fields) {
    const v = oidc[key];
    if (typeof v !== "string" || !v.trim() || /[\r\n\0]/.test(v)) problems.push("oidc." + key + " must be a nonempty string");
  }
  if (oidc.issuer && validUrl(oidc.issuer) !== true) problems.push("oidc.issuer must be a URL");
  if (typeof oidc.roleMap === "string") {
    // Match parseRoleMap in apps/api/src/oidc/config.ts.
    const mapped = new Map();
    for (const pair of oidc.roleMap.split(",")) {
      const split = pair.indexOf("=");
      const role = pair.slice(0, split).trim();
      const value = pair.slice(split + 1).trim();
      if (split < 1 || !["admin", "operator", "analyst", "viewer"].includes(role) ||
          !value || value.length > 256 || (mapped.has(value) && mapped.get(value) !== role)) {
        problems.push("oidc.roleMap requires valid role=value pairs (1 to 256 characters per value, one role per value)");
        break;
      }
      mapped.set(value, role);
    }
  }
  if (typeof oidc.clientSecretFile === "string" && oidc.clientSecretFile) {
    try {
      const secret = io.read(oidc.clientSecretFile).trim();
      if (!secret || /[\r\n\0]/.test(secret)) throw new Error();
      Object.defineProperty(oidc, "secret", { value: secret });
    } catch { problems.push("oidc.clientSecretFile must hold a readable, nonempty single line"); }
  }
  return { oidc, problems };
}

export const ANSWER_FIELDS = [
  field("ip", v => isIPv4(v) || "expected an IPv4 address"),
  field("tokenDomain", domain),
  choice("consoleMode", ["private", "public"]),
  field("consoleDomain", (v, a) => !pub(a) && v === "localhost" ||
    (pub(a) && v.toLowerCase() === String(a.tokenDomain).toLowerCase() ? "must differ from tokenDomain" : domain(v)), pub),
  field("acmeEmail", (v, a) => !needsAcme(a) && v === "" || email(v) || "expected an email address", needsAcme),
  field("mailDomain", domain, () => false),
  choice("tlsMode", TOKEN_TLS_MODES),
  field("certPath", file, imported),
  field("keyPath", file, imported),
  field("smtpPort", v => Number.isInteger(v) && v > 0 && v < 65536 || "expected a port number", () => false, "number"),
  field("geoip", () => true, () => false, "boolean"),
  field("buildBinaries", () => true, () => false, "boolean"),
  field("dnsWaitSeconds", v => Number.isInteger(v) && v >= 0 && v <= 3600 || "expected 0 to 3600 seconds", () => false, "number"),
  field("oidc", v => !!v && !Array.isArray(v) || "expected an object", () => false, "object"),
  field("achillesUrl", v => validUrl(v) === true && new URL(v).protocol === "https:" || "expected an HTTPS URL", () => false),
];

export function validateAnswers(raw, io = realIo) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { answers: {}, problems: ["expected one JSON object"] };
  const problems = [];
  const answers = { mailDomain: raw.tokenDomain, smtpPort: 2525, geoip: true, buildBinaries: false, dnsWaitSeconds: 0, ...raw };
  for (const key of Object.keys(raw)) {
    if (!ANSWER_FIELDS.some(f => f.name === key)) problems.push("unknown field " + key.replace(/[^a-zA-Z0-9_]/g, "?"));
  }
  for (const f of ANSWER_FIELDS) {
    const value = answers[f.name];
    if (value === undefined) {
      if (f.required(answers)) problems.push(f.name + " is required");
      continue;
    }
    const result = f.validate(value, answers, io);
    if (result !== true) problems.push(f.name + ": " + result);
  }
  if (answers.oidc && typeof answers.oidc === "object" && !Array.isArray(answers.oidc)) {
    const result = validateOidc(answers.oidc, io);
    problems.push(...result.problems);
    answers.oidc = result.oidc;
  }
  if (!pub(answers)) answers.consoleDomain = "localhost";
  if (!needsAcme(answers)) answers.acmeEmail = "";
  return { answers, problems };
}

export function answersFromEnv(text) {
  const env = {};
  const problems = [];
  for (const name of ["F0_GATEWAY_IP", "F0_TOKEN_DOMAINS", "F0_MAIL_DOMAINS", "CONSOLE_PUBLISH_IP",
    "CONSOLE_DOMAIN", "ACME_EMAIL", "TOKEN_TLS_MODE", "F0_SMTP_PORT", "F0_GEOIP_DB"]) {
    const setting = envSetting(text, name);
    if (setting.unreadable) problems.push("cannot read " + name + " in .env: write it as a plain value");
    env[name] = setting.value;
  }
  if (problems.length) return { problems };
  const domains = value => (value ?? "").split(",").map(d => d.trim().toLowerCase()).filter(Boolean);
  const tokenDomains = domains(env.F0_TOKEN_DOMAINS);
  const mailDomains = domains(env.F0_MAIL_DOMAINS || env.F0_TOKEN_DOMAINS);
  if (!env.F0_GATEWAY_IP || !tokenDomains.length || !mailDomains.length)
    return { problems: ["missing or unsafe configuration"] };
  const consoleMode = (env.CONSOLE_PUBLISH_IP || "127.0.0.1") === "127.0.0.1" ? "private" : "public";
  if (env.TOKEN_TLS_MODE === "acme") {
    // Compose substitutes the entire value into a single Caddy site address.
    if (domain(env.F0_TOKEN_DOMAINS) !== true)
      problems.push("ACME requires exactly one DNS name in F0_TOKEN_DOMAINS");
    if (!email(env.ACME_EMAIL)) problems.push("ACME requires a valid ACME_EMAIL");
    if (consoleMode === "public" && env.CONSOLE_DOMAIN?.toLowerCase() === tokenDomains[0])
      problems.push("CONSOLE_DOMAIN must differ from the ACME token domain");
    const origin = envSetting(text, "F0_GATEWAY_ORIGIN");
    if (origin.unreadable || (origin.value && origin.value.toLowerCase() !== "https://" + tokenDomains[0]))
      problems.push("F0_GATEWAY_ORIGIN must be the HTTPS origin of the ACME token domain");
    if (problems.length) return { problems };
  }
  return { answers: {
    ip: env.F0_GATEWAY_IP, tokenDomains, mailDomains,
    tokenDomain: tokenDomains[0], mailDomain: mailDomains[0],
    consoleMode,
    consoleDomain: env.CONSOLE_DOMAIN || "localhost", acmeEmail: env.ACME_EMAIL || "",
    tlsMode: env.TOKEN_TLS_MODE || "http", smtpPort: Number(env.F0_SMTP_PORT || 2525),
    geoip: !!env.F0_GEOIP_DB, buildBinaries: false, dnsWaitSeconds: 0,
  } };
}

export function parseArgs(argv) {
  const usage = new Error("Usage: node deploy/install.mjs [install [--answers <file>] [--dry-run] | upgrade | doctor [--json]]");
  const args = [...argv];
  const command = args[0] && !args[0].startsWith("-") ? args.shift() : "install";
  if (!["install", "upgrade", "doctor"].includes(command)) throw usage;
  const result = { command, answersPath: null, dryRun: false, json: false };
  while (args.length) {
    const arg = args.shift();
    if (command === "doctor" && arg === "--json" && !result.json) result.json = true;
    else if (command === "install" && arg === "--dry-run" && !result.dryRun) result.dryRun = true;
    else if (command === "install" && arg === "--answers" && !result.answersPath && args[0] && !args[0].startsWith("-"))
      result.answersPath = args.shift();
    else throw usage;
  }
  return result;
}
