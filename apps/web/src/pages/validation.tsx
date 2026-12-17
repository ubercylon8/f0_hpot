// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { useState } from "react";
import {
  projectWatch, watchConfigSchema, watchSources, watchSourceSchema, watchLabel,
  type WatchConfig, type WatchEvent, type TokenCheck,
} from "@f0/deception-shared";
import { api, errorText, type Incident, type TokenDetail } from "../api.js";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Can } from "@/lib/session";
import { InertText } from "@/lib/inert-text";
import { TOKEN_TYPES } from "@/lib/token-types";
import { localDateTime } from "@/lib/time";

const selectStyle = "w-full rounded-md border border-border bg-background p-2 text-sm";
const preparations: Record<string, string> = {
  mcp_config: "Use an isolated HTTP workspace and an authenticated gateway. Compare startup and discovery before requesting the simulated tool.",
  api_bearer: "Set both client fields from the JSON file. A 401 is expected. Only the supplied URL observes the marker.",
  kubeconfig: "Use the standalone file with a trusted HTTPS gateway. Never merge into a production context. Expect a 401 and check for a marker match.",
  aws_keys: "Requires an operator-owned AWS account, Terraform, IAM and event delivery permissions. Check provider charges. Arm after provisioning, verify delivery and destroy test resources when retired.",
  azure_config: "Requires a test tenant, subscription, Terraform and directory and monitoring permissions. Check provider charges. Arm after provisioning, verify delivery and remove the app and monitoring resources when retired.",
  excel_doc: "Open the file, then follow the link separately. Record the client version and check for preview traffic.",
  pdf_doc: "Compare opening the document and following its link. Keep viewer protections enabled.",
  word_doc: "External image loading depends on client policy. Record a blocked image separately from a missed detection.",
  qr_code: "Scanning alone may do nothing. The encoded tracking URL must be requested. This token has no configurable redirect.",
  web_bug: "For a retrieval test, download the Markdown fixture. Compare indexing, retrieval without a fetch and following the link.",
  audit_watch: "Use a dedicated decoy in an authorized tenant. Enable the relevant audit export and check licensing, retention and delivery costs.",
};
export function Readiness({ type }: { type: string }) {
  return preparations[type] ? <p className="text-xs text-muted">{preparations[type]}</p> : null;
}

const templates = [
  ["AI workspace", "mcp_config"], ["AI API client", "api_bearer"], ["Retrieval corpus", "web_bug"],
  ["Kubernetes", "kubeconfig"], ["S3 bucket", "audit_watch", "s3"], ["Mapped drive", "audit_watch", "mapping"],
  ["SMB share", "audit_watch", "smb"], ["Entra user", "audit_watch", "entra"], ["SAML app", "audit_watch", "saml"],
  ["Microsoft 365", "audit_watch", "m365"], ["Google Workspace", "audit_watch", "drive"], ["Slack", "audit_watch", "slack"],
] as const;
export function Catalog({ choose }: { choose: (type: string, source?: WatchConfig["source"]) => void }) {
  const [search, setSearch] = useState("");
  const query = search.trim().toLowerCase();
  const matches = TOKEN_TYPES.filter(t => [t.label, t.id, t.group, t.hint].join(" ").toLowerCase().includes(query));
  const presets = templates.filter(([label]) => label.toLowerCase().includes(query));
  return <div className="space-y-2">
    <Input type="search" aria-label="Search token catalog" placeholder="Search by type, category or use case" value={search} onChange={e => setSearch(e.target.value)} />
    <div className="flex flex-wrap gap-1">
      {presets.map(([label, type, source]) => <Button key={label} size="sm" variant="outline" onClick={() => choose(type, source)}>{label}</Button>)}
    </div>
    {query && <div className="max-h-44 overflow-y-auto">
      {matches.map(t => <button type="button" key={t.id} className="block w-full rounded p-2 text-left text-sm hover:bg-raised" onClick={() => choose(t.id)}>
        {t.label} <span className="text-xs text-muted">{t.group}</span>
      </button>)}
      {!matches.length && !presets.length && <p role="status">No matching templates or tokens.</p>}
    </div>}
  </div>;
}

export function WatchFields({ config, change }: { config: WatchConfig; change: (next: WatchConfig) => void }) {
  const [, resource, scope] = watchSources[config.source];
  return <div className="space-y-2">
    <label className="text-xs">Audit source
      <select className={selectStyle} value={config.source}
        onChange={e => change({ source: watchSourceSchema.parse(e.target.value), scope: "", resource: "" })}>
        {watchSourceSchema.options.map(key => <option key={key} value={key}>{watchLabel(key)}</option>)}
      </select>
    </label>
    <label className="block text-xs">{scope}<Input maxLength={128} value={config.scope} onChange={e => change({ ...config, scope: e.target.value })} /></label>
    <label className="block text-xs">{resource}<Input maxLength={512} value={config.resource} onChange={e => change({ ...config, resource: e.target.value })} /></label>
    <p className="text-xs text-muted">Use public identifiers only. Never enter keys, secrets or signed links.</p>
  </div>;
}

export function AuditImport({ token, reload }: { token: TokenDetail; reload: () => void }) {
  const parsed = watchConfigSchema.safeParse(token.config);
  const [pending, setPending] = useState<WatchEvent | null>(null);
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  if (!parsed.success) return <p>Invalid watch configuration.</p>;
  const config = parsed.data;
  async function read(file?: File) {
    setPending(null);
    setStatus("");
    if (!file) return;
    if (file.size > 262144) return setStatus("Select one JSON record under 256 KiB.");
    setBusy(true);
    try {
      const event = projectWatch(token.id, config, JSON.parse(await file.text()));
      if (event) setPending(event);
      else setStatus("No matching event. Check the operation, scope, resource and timestamp.");
    } catch { setStatus("Could not read this JSON record."); }
    finally { setBusy(false); }
  }
  async function submit(event: WatchEvent) {
    setBusy(true);
    try {
      const result = await api.importWatch(event);
      setStatus(result.duplicate ? "Already recorded." : "Incident recorded.");
      setPending(null);
      reload();
    } catch { setStatus("Import failed. Check the token status and permissions."); }
    finally { setBusy(false); }
  }
  return <div className="space-y-2 rounded border border-border p-3 text-sm">
    <strong>{watchLabel(config.source)}</strong>
    <p className="wrap-anywhere"><InertText value={config.scope + " · " + config.resource} /></p>
    <Can permission="tokens:write">
      <p>Preview one JSON audit record locally. Importing a match creates an incident and can send alerts.</p>
      <Input type="file" aria-label="Audit record" accept=".json" disabled={busy || token.status !== "active"} onChange={e => void read(e.target.files?.[0])} />
      {pending && <><p>{localDateTime(pending.timestamp)} · {pending.sourceIp ?? "Address unavailable"}</p>
        <Button size="sm" disabled={busy} onClick={() => void submit(pending)}>Import matching event</Button></>}
      {status && <p role="status">{status}</p>}
    </Can>
  </div>;
}

export function ValidationHistory({ token, hits, reload }: { token: TokenDetail; hits: Incident[]; reload: () => void }) {
  const [client, setClient] = useState("");
  const [outcome, setOutcome] = useState<TokenCheck["outcome"]>("fixture");
  const [incident, setIncident] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const evidence = outcome === "observed" || outcome === "fixture";
  async function save() {
    setBusy(true);
    try {
      await api.checkToken(token.id, { outcome, client, incidentId: evidence ? incident : null });
      setMessage("Check recorded.");
      setIncident("");
      reload();
    } catch (err) { setMessage("Check not saved. " + errorText(err)); }
    finally { setBusy(false); }
  }
  return <details className="rounded border border-border p-3 text-sm">
    <summary className="cursor-pointer">Validation history · {token.checks?.[0]?.outcome ?? "Unchecked"}</summary>
    <div className="mt-3 space-y-2">
      <Readiness type={token.type} />
      <Can permission="tokens:write">
        <Input aria-label="Test client and version" placeholder="Client, version and test action" maxLength={100} value={client} onChange={e => setClient(e.target.value)} />
        <select aria-label="Validation result" className={selectStyle} value={outcome} onChange={e => setOutcome(e.target.value as TokenCheck["outcome"])}>
          <option value="fixture">Fixture matched</option><option value="observed">Observed in client</option>
          <option value="blocked">Blocked by policy</option><option value="missed">Expected event missing</option>
        </select>
        {evidence && <select className={selectStyle} aria-label="Evidence incident" value={incident} onChange={e => setIncident(e.target.value)}>
          <option value="">Select a hit received within 24 hours</option>
          {hits.map(i => <option key={i.id} value={i.id}>{localDateTime(i.receivedAt)} · {i.id}</option>)}
        </select>}
        <Button size="sm" disabled={busy || !client.trim() || token.status !== "active" || (evidence && !incident)} onClick={() => void save()}>Record check</Button>
        <p role="status"><InertText value={message} /></p>
      </Can>
      {token.checks?.map((c, index) => <p key={index} className="wrap-anywhere text-xs">
        {localDateTime(c.checkedAt)} · {c.outcome} · <InertText value={c.client} /> {c.incidentId}
      </p>)}
    </div>
  </details>;
}

export function McpActivity({ hits }: { hits: Incident[] }) {
  const bySource = new Map<string, { discovery: number; calls: number; probes: number }>();
  for (const hit of hits) {
    if (hit.event.kind !== "http") continue;
    const ip = hit.sourceIp ?? hit.event.sourceIp ?? "Unknown";
    const counts = bySource.get(ip) ?? { discovery: 0, calls: 0, probes: 0 };
    const stage = hit.event.detail?.event;
    if (stage === "tool_call") counts.calls++;
    else if (stage === "initialize" || stage === "tools_list") counts.discovery++;
    else counts.probes++;
    bySource.set(ip, counts);
  }
  if (!bySource.size) return null;
  return <div className="space-y-2 rounded border border-border p-3 text-xs">
    <strong>MCP activity by source</strong>
    <p className="text-muted">Latest {hits.length} hits on this placement. Discovery can be automatic. Clients may share an address.</p>
    <div className="max-h-40 overflow-auto">
      {[...bySource].sort((a,b) => b[1].calls - a[1].calls).map(([ip,c]) =>
        <p className="wrap-anywhere py-1" key={ip}><InertText value={ip} /> · {c.discovery} discovery · <strong>{c.calls} calls</strong> · {c.probes} probes</p>)}
    </div>
  </div>;
}
