/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { watchLabel, developerEventLabel, capturedEntrySchema, sensorKindSchema, type SensorKind, type TokenType, tokenTypeSchema } from "@f0/deception-shared";
import { validConsoleOrigin } from "../oidc/config.js";
import { alertAttack, breadcrumbLine, cloudLine, oneLine, reportingAgent, sourceText } from "./render.js";
import type { AlertPayload } from "./types.js";

const tokens: Record<TokenType, string> = {
  kubeconfig: "Kubeconfig", audit_watch: "Audit watch",
  mcp_config: "MCP configuration", api_bearer: "API bearer",
  web_bug: "Tracking pixel", custom_image: "Custom image", dns: "DNS token", email: "Email token",
  qr_code: "QR code", word_doc: "Word document", excel_doc: "Excel workbook link", pdf_doc: "PDF document",
  windows_folder: "Windows folder", sensitive_cmd: "Decoy command output", cloned_website: "Decoy website",
  sql_injection: "SQL injection token", fast_redirect: "Redirect", aws_keys: "AWS key",
  azure_config: "Azure configuration", ad_account: "Directory account", honeypot: "Honeypot",
};
const sensors: Record<SensorKind, string> = {
  ssh: "SSH", http_login: "HTTP login", smb: "SMB", rdp: "RDP", file_watch: "File monitor",
  winlog: "Windows event log", planted_credential: "Planted credential",
};

export function testMessage(a: AlertPayload) {
  return a.kind === "incident" && a.alertId === "test" && a.tokenType === "test";
}

function sensor(a: AlertPayload) {
  const parsed = sensorKindSchema.safeParse(a.event.detail?.sensor);
  return parsed.success ? sensors[parsed.data] : undefined;
}

function title(a: AlertPayload) {
  if (testMessage(a)) return "Email delivery test";
  if (a.kind === "system") return oneLine(a.system?.code ?? "System update").replaceAll("_", " ");
  const type = tokenTypeSchema.safeParse(a.tokenType);
  const label = type.success ? tokens[type.data] : "Decoy";
  const service = sensor(a);
  const target = service && a.tokenType === "honeypot" ? `${service} honeypot` : label;
  if (a.kind === "digest" && a.digest) {
    const n = a.digest.suppressedCount;
    return `${n} more ${n === 1 ? "hit" : "hits"} on ${target}`;
  }
  if (a.tokenType === "audit_watch" && a.event.kind === "audit") return watchLabel(a.event.detail?.source) + " (imported)";
  const stage = a.event.kind === "http" ? developerEventLabel(a.tokenType, a.event.detail?.event) : null;
  return stage ?? `${target} triggered`;
}

export function emailSubject(a: AlertPayload, prefix: string) {
  const id = a.kind === "system" || testMessage(a) ? "" : ` (${a.tokenId})`;
  return oneLine(`${prefix} [${a.severity.toUpperCase()}] ${title(a)}${id}`).slice(0, 200);
}

// Only the configured console can be a link destination. Never link the triggering URL.
export function incidentLink(a: AlertPayload) {
  const origin = validConsoleOrigin(process.env.F0_CONSOLE_URL ?? "");
  if (!origin?.startsWith("https://") || a.kind === "system" || testMessage(a) || !a.incidentId) return null;
  return origin + "/incidents?" + new URLSearchParams({ expanded: a.incidentId });
}

function escape(value: unknown) {
  return oneLine(value).replaceAll("&", "&amp;").replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function utc(iso: string) {
  return iso.replace("T", " ").replace(/\.000Z$/, "Z").replace(/Z$/, " UTC");
}

function row(label: string, value: unknown) {
  return `<tr><th scope="row" align="left" valign="top" style="width:32%;padding:6px 8px 6px 0;color:#565663;font-weight:400">${escape(label)}</th>
    <td style="padding:6px 0;overflow-wrap:anywhere;word-break:break-word">${escape(value)}</td></tr>`;
}

function section(label: string, content: string) {
  return `<h2 style="font-size:13px;letter-spacing:1px;text-transform:uppercase;margin:24px 0 8px;border-bottom:1px solid #dedee4;padding-bottom:6px">${label}</h2>${content}`;
}

function facts(rows: string[]) {
  return `<table width="100%" cellspacing="0" cellpadding="0" style="table-layout:fixed;font:15px/1.45 Arial,sans-serif;color:#202027">${rows.join("")}</table>`;
}

export function renderHtml(a: AlertPayload): string {
  const digest = a.kind === "digest" ? a.digest : undefined;
  const system = a.kind === "system";
  const test = testMessage(a);
  const color = a.severity === "critical" ? "#991b1b" : a.severity === "high" ? "#a13a06" :
    a.severity === "medium" ? "#805600" : "#245a82";
  const kind = test ? "Channel test" : system ? "System alert" : digest ? "Activity digest" : "Incident";
  const rows: string[] = [];
  let details = "";
  let guidance = "";
  if (test) {
    guidance = "The email channel delivered a test message. No incident was created.";
  } else if (system) {
    details = `<p>${escape(a.system?.message ?? "Review the system status in the console.")}</p>`;
    rows.push(row("Reported", utc(a.seenAt)));
  } else {
    if (digest) {
      rows.push(row("First additional hit", utc(digest.firstAt)), row("Last additional hit", utc(digest.lastAt)));
    } else {
      rows.push(row("Seen", utc(a.seenAt)), row("Received", utc(a.receivedAt)));
    }
    const ip = sourceText(a);
    if (digest?.sources) {
      rows.push(row("Distinct sources", digest.sources.distinct));
      for (const s of digest.sources.top) rows.push(row("Source", `${s.ip} × ${s.count}`));
    } else {
      rows.push(row("Source IP", ip ?? "Unknown"));
    }
    const agent = reportingAgent(a);
    if (agent) rows.push(row("Reporting agent", `${agent.hostname} (${agent.id})`));
    const service = sensor(a);
    if (service) rows.push(row(digest ? "Latest sensor" : "Sensor", service));
    const captured = (a.event as { captured?: unknown }).captured;
    if (!digest && Array.isArray(captured) && captured.some(entry => capturedEntrySchema.safeParse(entry).success)) {
      rows.push(row("Credentials", "Captured values omitted. Review access is audited."));
    }
    if (!digest && !service) {
      if (a.event.http) rows.push(row("HTTP method", oneLine(a.event.http.method).slice(0, 32)));
      if (a.event.dns) rows.push(row("DNS record type", oneLine(a.event.dns.queryType).slice(0, 32)));
    }
    rows.push(row("Token", `${a.tokenType} · ${a.tokenId}`));
    if (a.incidentId) rows.push(row(digest ? "Latest incident" : "Incident", a.incidentId));
    const evidence = digest ? [] : [cloudLine(a), breadcrumbLine(a)].filter(Boolean);
    if (evidence.length) details += section("Evidence", evidence.map(s => `<p>${escape(s)}</p>`).join(""));
    const techniques = alertAttack(a)?.techniques ?? [];
    if (techniques.length) {
      details += section("MITRE ATT&amp;CK", techniques.map(t =>
        `<p style="margin:6px 0"><strong style="font-family:monospace">${escape(t.id)}</strong> &nbsp;${escape(t.name)}</p>`).join(""));
    }
    guidance = !digest?.sources && (ip === "127.0.0.1" || ip === "::1")
      ? "The recorded source is loopback. Check local processes and any tunnel or proxy logs to identify the original client."
      : "Compare the source and time with scheduled tests and approved activity. Review the incident evidence before escalating.";
  }
  const link = incidentLink(a);
  return `<!doctype html><html lang="en"><body style="margin:0;background:#f3f3f5;color:#202027;font:16px/1.5 Arial,sans-serif">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:20px 8px">
<!--[if mso]><table role="presentation" width="640"><tr><td><![endif]-->
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:640px;background:white;table-layout:fixed">
<tr><td style="background:#19191e;color:white;padding:18px 24px;font-size:18px"><strong>f0_hpot</strong> &nbsp; | &nbsp; ${kind}</td></tr>
<tr><td align="left" style="padding:24px;overflow-wrap:anywhere;word-break:break-word">
<strong style="font-size:13px;letter-spacing:1px;color:${color}">${escape(a.severity.toUpperCase())} SEVERITY</strong>
<h1 style="font-size:24px;line-height:1.25;margin:8px 0 16px">${escape(title(a))}</h1>
${rows.length ? facts(rows) : ""}${details}
${guidance ? `<p style="padding:14px;background:#f6f6f8;border-left:4px solid ${color};font-size:15px">${guidance}</p>` : ""}
${link ? `<p style="margin:24px 0 16px"><a href="${escape(link)}" style="color:#194cb3;font-weight:bold">${digest ? "Review latest incident" : "Review incident"} in f0_hpot &#8594;</a></p>` : ""}
<div style="border-top:1px solid #dedee4;padding-top:12px;font-size:13px;color:#565663">Alert reference &nbsp; ${escape(a.alertId)}</div>
</td></tr></table><!--[if mso]></td></tr></table><![endif]-->
</td></tr></table></body></html>`;
}
