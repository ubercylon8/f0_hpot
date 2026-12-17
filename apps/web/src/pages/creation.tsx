// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { useState } from "react";
import { configUrlSchema, SENSOR_DEFAULT_PORTS, type HostSensor } from "@f0/deception-shared";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { InertText } from "@/lib/inert-text";
import { clashIssues, portFieldIssue } from "@/lib/fleet";
import { TOKEN_TYPES, tokenFields } from "@/lib/token-types";

const outputs: Record<(typeof TOKEN_TYPES)[number]["id"], string> = {
  web_bug: "Pixel URL for a document or page",
  mcp_config: "Remote MCP configuration with one simulated inventory tool. Clients can connect automatically.",
  kubeconfig: "An isolated Kubernetes client file for a simulated endpoint. No production context or permissions.",
  audit_watch: "An audit rule for an existing decoy resource. Import records or connect an operator-managed feed.",
  api_bearer: "JSON client settings for a decoy API. The synthetic key grants no access.",
  custom_image: "Image URL. Upload the image after creation.",
  dns: "Unique hostname for a DNS lookup",
  email: "Unique email address. Check MX routing before use.",
  qr_code: "QR image for a link",
  word_doc: "Word file with a linked image",
  excel_doc: "An .xlsx file with a tracked link. A link request triggers the alert. Opening the workbook alone is insufficient.",
  pdf_doc: "PDF with an open action and a link",
  windows_folder: "Folder configuration and setup instructions",
  cloned_website: "Creation fetches the target URL and hosts a copy. Requests for the hosted copy or its tracking pixel trigger alerts.",
  sql_injection: "Decoy endpoint configuration",
  sensitive_cmd: "A page showing simulated command output. A page request triggers the alert. This token cannot detect command execution.",
  fast_redirect: "Link that redirects to the target",
  aws_keys: "AWS setup files. Arm the decoy separately.",
  azure_config: "Azure setup files. Arm the decoy separately.",
  ad_account: "Directory setup script. Creating this token leaves the directory unchanged.",
  honeypot: "Reference token only. Configure a listener under Agents.",
};

export function tokenIssue(type: string, url: string, filename: string) {
  const fields = tokenFields(type);
  if (fields.includes("filename") && filename.trim().length > 120) return "Use 120 characters or fewer for the filename.";
  if (fields.includes("target_url")) {
    const result = configUrlSchema.safeParse(url);
    if (!result.success || !["https:", "http:"].includes(new URL(result.data).protocol)) return "Enter a valid HTTP or HTTPS URL.";
    const parsed = new URL(result.data);
    if (parsed.username || parsed.password) return "Remove credentials from the URL.";
  }
  return null;
}

export function TokenPreview({ type, fields }: { type: (typeof TOKEN_TYPES)[number]["id"]; fields: [string, string][] }) {
  return <div className="space-y-3 text-sm wrap-anywhere">
    <p className="rounded-md border border-border bg-raised p-3">{outputs[type]}</p>
    <dl className="divide-y divide-border">
      {fields.map(([name, value]) => value && <div key={name} className="grid grid-cols-[35%_1fr] gap-2 py-2">
        <dt className="text-muted">{name}</dt><dd><InertText value={value} /></dd>
      </div>)}
    </dl>
    <p className="text-xs text-muted">The console generates identifiers and artifacts after you choose Create token.</p>
  </div>;
}

type Listener = keyof typeof SENSOR_DEFAULT_PORTS;
const protocols: Record<Listener, string> = {
  http_login: "HTTP login page", ssh: "SSH service", smb: "SMB file share", rdp: "Remote Desktop",
};

export function ListenerGuide({ kinds, own, inherited, add }: {
  kinds: readonly string[];
  own: HostSensor[];
  inherited: (HostSensor & { group: string })[];
  add: (kind: Listener, port: string) => void;
}) {
  const [kind, setKind] = useState<Listener>();
  const [port, setPort] = useState("");
  const [review, setReview] = useState(false);
  const [open, setOpen] = useState(false);
  const options = (Object.keys(protocols) as Listener[]).filter(k => kinds.includes(k));
  if (!options.length) return null;
  function reset() {
    setOpen(false);
    setKind(undefined);
    setPort("");
    setReview(false);
  }
  if (!open) return <Button variant="outline" onClick={() => setOpen(true)}>Guide me through a honeypot</Button>;
  const effective = kind ? Number(port.trim() || SENSOR_DEFAULT_PORTS[kind]) : 0;
  const issue = kind && (portFieldIssue(kind, port) ??
    clashIssues([...own, { kind, enabled: true, config: { port: effective } }], inherited)[own.length]);
  return <section className="space-y-3 rounded-md border border-border bg-surface p-3 text-sm" aria-label="Honeypot setup">
    <h4 className="font-semibold" aria-live="polite">{!kind ? "1 of 3 · Choose a service" : review ? "3 of 3 · Review listener" : "2 of 3 · Configure port"}</h4>
    {!kind ? <div className="grid gap-2 sm:grid-cols-2">{options.map(k =>
      <Button className="min-h-11" key={k} variant="outline" onClick={() => setKind(k)}>{protocols[k]}</Button>)}</div>
      : review ? <p>{protocols[kind]} · TCP {effective}. This adds one enabled listener to the draft. Saving the configuration creates its token and requests deployment.</p>
      : <label className="block">{protocols[kind]} · TCP port
        <Input inputMode="numeric" value={port} placeholder={String(SENSOR_DEFAULT_PORTS[kind])}
          aria-invalid={!!issue} onChange={e => setPort(e.target.value)} />
        <span className="text-xs text-muted">Leave blank for {SENSOR_DEFAULT_PORTS[kind]}. Check that the host has this port available.</span>
      </label>}
    {issue && <p role="alert" className="text-warning wrap-anywhere"><InertText value={issue} /></p>}
    <div className="flex flex-wrap gap-2">
      <Button variant="ghost" onClick={reset}>Cancel guide</Button>
      {kind && <>
        <Button variant="outline" onClick={() => {
          if (review) setReview(false);
          else { setKind(undefined); setPort(""); }
        }}>Back</Button>
        <Button disabled={!!issue} onClick={() => {
          if (!review) setReview(true);
          else { add(kind, String(effective)); reset(); }
        }}>{review ? "Add to draft" : "Review listener"}</Button>
      </>}
    </div>
  </section>;
}

export { inventoryReference } from "@f0/deception-shared";
