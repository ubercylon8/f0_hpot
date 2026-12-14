// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { statSync } from "node:fs";
import { TOKEN_TLS_MODES } from "./install-lib.mjs";

const realIo = { exists: p => statSync(p, { throwIfNoEntry: false })?.isFile() };
const domain = v => /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(v) || "expected a valid domain";
const pub = a => a.consoleMode === "public";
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
export const ANSWER_FIELDS = [
  field("ip", v => /^(\d{1,3}\.){3}\d{1,3}$/.test(v) || "expected an IPv4 address"),
  field("tokenDomain", domain),
  choice("consoleMode", ["private", "public"]),
  field("consoleDomain", domain, pub),
  field("acmeEmail", v => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v) || "expected an email address", pub),
  field("mailDomain", domain, () => false),
  choice("tlsMode", TOKEN_TLS_MODES),
  field("certPath", file, imported),
  field("keyPath", file, imported),
  field("smtpPort", v => Number.isInteger(v) && v > 0 && v < 65536 || "expected a port number", () => false, "number"),
  field("geoip", () => true, () => false, "boolean"),
  field("buildBinaries", () => true, () => false, "boolean"),
  field("dnsWaitSeconds", v => Number.isInteger(v) && v >= 0 && v <= 3600 || "expected 0 to 3600 seconds", () => false, "number"),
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
  if (!pub(answers)) Object.assign(answers, { consoleDomain: "localhost", acmeEmail: "" });
  return { answers, problems };
}

export function answersFromEnv(env) {
  if (!env?.F0_TOKEN_DOMAINS || !env.F0_GATEWAY_IP) return null;
  return {
    ip: env.F0_GATEWAY_IP, tokenDomain: env.F0_TOKEN_DOMAINS, mailDomain: env.F0_MAIL_DOMAINS || env.F0_TOKEN_DOMAINS,
    consoleMode: (env.CONSOLE_PUBLISH_IP || "127.0.0.1") === "127.0.0.1" ? "private" : "public",
    consoleDomain: env.CONSOLE_DOMAIN || "localhost", acmeEmail: env.ACME_EMAIL || "",
    tlsMode: env.TOKEN_TLS_MODE || "http", smtpPort: Number(env.F0_SMTP_PORT || 2525),
    geoip: !!env.F0_GEOIP_DB, buildBinaries: false, dnsWaitSeconds: 0,
  };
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
