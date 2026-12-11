import { capturedEntrySchema } from "@f0/deception-shared";
import type { CapturedEntry, Incident } from "../api.js";

/**
 * What the incident's event says was captured (`event.captured`), entry by
 * entry; an entry that is not well formed is left out. The values are
 * never in a read: POST /incidents/:id/reveal returns them.
 */
export function capturedEntries(i: Incident): CapturedEntry[] {
  const list = i.event.captured;
  if (!Array.isArray(list)) return [];
  const out: CapturedEntry[] = [];
  for (const item of list) {
    const entry = capturedEntrySchema.safeParse(item);
    if (entry.success) out.push(entry.data);
  }
  return out;
}

/** "password captured (12 characters)": the entry's name and length, never its value. */
export function capturedLine(e: CapturedEntry): string {
  return `${e.name} captured (${e.length} character${e.length === 1 ? "" : "s"})`;
}

export interface IncidentSummary {
  label: string;
  detail: string;
  sourceIp: string;
}

/** Human one-liner for an incident, shared by the incidents and tokens pages. */
export function incidentSummary(i: Incident): IncidentSummary {
  const d = (i.event.detail ?? {}) as Record<string, unknown>;
  const str = (k: string) => (typeof d[k] === "string" ? (d[k] as string) : undefined);
  const sourceIp = i.sourceIp ?? i.event.sourceIp ?? str("source_ip") ?? "unknown";
  const captured = capturedEntries(i);
  const capturedAs = (name: string) => captured.find((e) => e.name === name);

  if (i.event.kind === "agent") {
    const sensor = str("sensor") ?? "agent";
    const event = str("event");
    let label: string;
    let extra = "";
    if (event === "sudo_password") {
      const pw = capturedAs("password");
      label = `${sensor}: sudo credential attempt user="${str("user") ?? "?"}"` + (pw ? ` · ${capturedLine(pw)}` : "");
      const cmd = str("command");
      if (cmd) extra = `command: ${cmd}`;
    } else if (event === "file_read") {
      label = `${sensor}: file read "${str("file") ?? "?"}" on ${str("share") ?? "?"}`;
    } else if (event === "share_listed") {
      const files = d["files"];
      const n = Array.isArray(files) ? files.length : undefined;
      label = `${sensor}: share ${str("share") ?? "?"} listed` + (n === undefined ? "" : ` (${n} file${n === 1 ? "" : "s"})`);
    } else if (event === "write_refused") {
      const file = str("file");
      label = `${sensor}: ${str("operation") ?? "write"} refused` + (file ? ` · "${file}"` : "");
    } else if (event === "tree_connect") {
      label = `${sensor}: share ${str("share") ?? "?"} ${d["granted"] === true ? "connected" : "refused"}`;
    } else if (event === "forward_refused") {
      const target = str("target");
      label = `${sensor}: ${str("kind") ?? "forward"} refused` + (target ? ` · "${target}"` : "");
    } else if (event === "publickey_attempt") {
      label = `${sensor}: public key offered by "${str("user") ?? "?"}"`;
      extra = [str("algorithm"), str("fingerprint")].filter(Boolean).join(" ");
    } else if (event === "connection_request") {
      const cookieUser = str("cookie_user");
      label = `${sensor}: ${event}` + (cookieUser ? ` · cookie user "${cookieUser}"` : "");
    } else if (event === "ntlm_credentials" || event === "credssp_credentials") {
      label = `${sensor}: CAPTURED credentials ${str("domain") ?? ""}\\${str("username") ?? "?"}`;
      const hash = capturedAs("hashcat");
      extra = hash ? capturedLine(hash) : "";
    } else if (event === "credential_attempt" || capturedAs("password") !== undefined) {
      const pw = capturedAs("password");
      label = `${sensor}: credential attempt user="${str("user") ?? str("username") ?? "?"}"` +
        (pw ? ` · ${capturedLine(pw)}` : "");
      const cv = str("client_version");
      if (cv) extra = `client: ${cv}`;
    } else if (event === "command_execution" || d["command"] !== undefined) {
      const cmd = d["command"];
      label = `${sensor}: command executed by "${str("user") ?? "?"}": ` +
        (Array.isArray(cmd) ? cmd.join(" ") : String(cmd ?? ""));
    } else if (event === "bait_file_touched" || event === "watched_file_accessed") {
      label = `${sensor}: ${str("label") ?? str("path") ?? event} accessed`;
    } else if (event) {
      label = `${sensor}: ${event}`;
    } else {
      label = sensor;
    }
    return { label, detail: extra, sourceIp };
  }
  if (i.event.kind === "dns" && i.event.dns) {
    return { label: `DNS ${i.event.dns.queryName} (${i.event.dns.queryType})`, detail: "", sourceIp };
  }
  if (i.event.http) {
    const ua = i.event.http.userAgent ? ` · ${i.event.http.userAgent}` : "";
    return {
      label: `${i.event.http.method} ${i.event.http.host}${i.event.http.path}`,
      detail: ua,
      sourceIp,
    };
  }
  return { label: i.event.kind, detail: "", sourceIp };
}

/** Compact geo label for an incident row: "DE · Berlin" / "Germany" / "" */
export function geoLabel(i: Incident): string {
  const g = i.geo;
  if (!g) return "";
  const place = [g.country, g.city].filter(Boolean).join(" · ");
  return place || g.countryName || (g.org ? g.org : "");
}

/** Full geo tooltip: country, city, ASN, org. */
export function geoTitle(i: Incident): string {
  const g = i.geo;
  if (!g) return i.sourceIp ?? "";
  return [
    g.countryName ?? g.country,
    g.city,
    g.asn ? `AS${g.asn}` : undefined,
    g.org,
  ]
    .filter(Boolean)
    .join(" · ");
}
