// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ArrowUpRight, Copy, Download, Play, Search } from "lucide-react";
import { toast } from "sonner";
import { api, errorText } from "../../api.js";
import { PageHeader } from "@/components/layout/PageHeader";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { InertText } from "@/lib/inert-text";
import { Can, useSession } from "@/lib/session";
import { usePoll } from "@/lib/use-poll";
import { AccessKeysCard } from "../settings.js";
import { collection, example, languages, operations, search, type Operation } from "./contract.js";

const tabs = ["Explorer", "Access keys", "Webhooks", "Reports", "Compatibility"];
const panel = "min-w-0 rounded-lg border border-border bg-surface p-4 sm:p-5";
const code = "max-h-96 overflow-auto rounded-md border border-border bg-background p-3 font-mono text-xs leading-5 text-foreground";
const select = "h-10 min-w-0 rounded-md border border-border bg-raised px-2 text-sm text-foreground";
const link = "inline-flex min-h-10 items-center gap-2 font-medium text-accent hover:underline";
const methods: Record<string, string> = { GET: "text-accent", POST: "text-info", PATCH: "text-warning", DELETE: "text-danger", PUT: "text-warning" };

function download(name: string, data: unknown) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// Only fixed, aggregate reads can run from the explorer. No request URL,
// header or body is taken from the search box or from the spec.
const reads = new Map<string, () => Promise<unknown>>([
  ["/api/v1/stats", api.getStats], ["/api/v1/coverage", api.getCoverage],
  ["/api/v1/reports/executive", api.executiveReport],
]);

function Detail({ op }: { op: Operation }) {
  const { can } = useSession();
  const [language, setLanguage] = useState<typeof languages[number]>("cURL");
  const [result, setResult] = useState("");
  const [running, setRunning] = useState(false);
  const snippet = example(op, language);
  const read = op.method === "GET" && reads.get(op.path);
  async function run() {
    if (!read) return;
    setRunning(true);
    try {
      const value = JSON.stringify(await read(), null, 2);
      setResult(value.length > 16000 ? value.slice(0, 16000) + "\n… preview truncated" : value);
    } catch (err) { setResult(errorText(err)); }
    finally { setRunning(false); }
  }
  return <section className={panel + " space-y-4"} aria-label="Operation details">
    <div className="flex flex-wrap items-baseline gap-2 font-mono text-sm">
      <strong className={methods[op.method]}>{op.method}</strong><span className="wrap-anywhere">{op.path}</span>
    </div>
    <h2 className="text-lg font-semibold text-foreground">{op.summary}</h2>
    <div className="flex flex-wrap gap-2 text-xs">
      {op.permission && <span className="rounded bg-raised px-2 py-1 font-mono">{op.permission}</span>}
      {op.permission && <span className="py-1">{can(op.permission) ? "Available to your role" : "Requires another role"}</span>}
      {op.scopes.length > 0 && <span className="py-1">Scope · {op.scopes.join(", ")}</span>}
    </div>
    {op.description && <p className="wrap-anywhere">{op.description}</p>}
    {op.parameters?.length ? <p className="wrap-anywhere">Parameters · {op.parameters.map(p => p.name + " (" + p.in + ")").join(", ")}</p> : null}
    {snippet ? <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <select aria-label="Example language" className={select} value={language}
          onChange={e => setLanguage(e.target.value as typeof language)}>
          {languages.map(l => <option key={l}>{l}</option>)}
        </select>
        <Button variant="outline" onClick={() => void Promise.resolve().then(() => navigator.clipboard.writeText(snippet))
          .then(() => toast.success("Example copied")).catch(() => toast.error("Select the example to copy it"))}><Copy />Copy</Button>
      </div>
      <pre className={code} tabIndex={0}><code>{snippet}</code></pre>
      <p className="text-xs leading-5">Set <code>F0_BASE_URL</code> to <code className="wrap-anywhere">{location.origin}</code> and supply a dedicated <code>F0_API_KEY</code> from your environment.
        {op.path.includes("{") && " Replace braces with URL-encoded values."}
        {Boolean(op.requestBody) && " Prepare request.json using the request schema."}
        {language === "JavaScript" && " Run as a Node.js module."}</p>
    </> : <p>This route uses a dedicated service or authentication flow. See its schema for caller requirements.</p>}
    <div className="flex flex-wrap items-center justify-between gap-3">
      {read && <Button disabled={running} onClick={() => void run()}><Play />{running ? "Running…" : "Run GET"}</Button>}
      <a className={link} target="_blank" rel="noopener" href={`/developers/reference#/${op.area}/${op.operationId}`}>Swagger UI<ArrowUpRight size={15} /></a>
    </div>
    {result && <><p role="status">Response preview</p><pre className={code} tabIndex={0}><InertText value={result} /></pre></>}
  </section>;
}

function Explorer() {
  const [data, setData] = useState<{ doc: unknown; ops: Operation[] }>();
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [area, setArea] = useState("");
  const [selected, setSelected] = useState("getReportsExecutive");
  useEffect(() => {
    let live = true;
    api.contract().then(doc => { if (live) setData({ doc, ops: operations(doc) }); })
      .catch(err => { if (live) setError(errorText(err)); });
    return () => { live = false; };
  }, []);
  if (error) return <p role="alert">{error}</p>;
  if (!data) return <p role="status">Loading operations…</p>;
  const filtered = search(data.ops, query).filter(op => !area || area === op.area);
  const chosen = filtered.find(op => op.operationId === selected) ?? filtered[0];
  return <div className="space-y-4">
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
      <span className="w-full text-foreground sm:mr-auto sm:w-auto">API v1 · {data.ops.length} operations</span>
      <Button variant="outline" onClick={() => download("f0-openapi.json", data.doc)}><Download />OpenAPI</Button>
      <Button variant="outline" onClick={() => download("f0.postman_collection.json", collection(data.ops, location.origin))}><Download />Postman</Button>
    </div>
    <div className="flex flex-wrap gap-2">
      <div className="relative min-w-0 flex-[1_1_18rem]">
        <Search className="absolute left-3 top-3 size-4" aria-hidden />
        <Input className="h-10 pl-9" type="search" aria-label="Search API operations" placeholder="Search paths, methods or permissions" value={query} onChange={e => setQuery(e.target.value)} />
      </div>
      <select className={select + " flex-auto sm:max-w-52"} aria-label="API area" value={area} onChange={e => setArea(e.target.value)}>
        <option value="">All areas</option>
        {[...new Set(data.ops.map(o => o.area))].sort().map(a => <option key={a}>{a}</option>)}
      </select>
    </div>
    {chosen ? <div className="grid min-w-0 items-start gap-4 md:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
      <div className="min-w-0 overflow-hidden rounded-lg border border-border">
        <p className="border-b border-border bg-surface px-3 py-2 text-xs" aria-live="polite">{filtered.length} matching operations</p>
        <div className="max-h-44 overflow-y-auto md:max-h-[62vh]">
          {filtered.map(op => <button key={op.operationId} type="button" aria-pressed={op === chosen}
            onClick={() => setSelected(op.operationId)}
            className="flex min-h-12 w-full cursor-pointer items-baseline gap-2 border-b border-border px-3 py-3 text-left font-mono text-xs last:border-0 hover:bg-raised aria-pressed:bg-accent-dim aria-pressed:text-foreground">
            <span className={"w-12 shrink-0 font-semibold " + methods[op.method]}>{op.method}</span>
            <span className="wrap-anywhere">{op.path.slice(7)}</span>
          </button>)}
        </div>
      </div>
      <Detail key={chosen.operationId} op={chosen} />
    </div> : <p role="status">No matching operations. Try another term or choose All areas.</p>}
    <p>Run GET uses your session for stats, coverage and the executive summary. Postman includes access-key operations. Set <code>apiKey</code> privately and review each request before sending.</p>
  </div>;
}

function Webhooks() {
  const { data, error, reload } = usePoll(api.listChannels);
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const hooks = data?.filter(c => c.kind === "webhook");
  async function send(id: string) {
    setBusy(true);
    try { await api.testChannel(id); toast.success("Webhook test sent"); void reload(); }
    catch (err) { toast.error(errorText(err)); }
    finally { setBusy(false); setConfirm(""); }
  }
  return <section className={panel + " space-y-4"}>
    <h2 className="font-semibold text-foreground">Webhook receivers</h2>
    <p>Each configured webhook receives a JSON POST. A test sends a real sample to the selected destination.</p>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p>Loading destinations…</p>}
    {hooks?.length === 0 && <p>No webhooks configured.</p>}
    {hooks?.map(h => <div key={h.id} className="flex flex-wrap items-center gap-3 border-t border-border py-3">
      <span className="mr-auto wrap-anywhere text-foreground"><InertText value={h.label} /></span>
      <span>{h.enabled ? "Enabled" : "Disabled"} · {h.failureCount} failures</span>
      <Can permission="channels:write">
        {confirm === h.id ? <>
          <Button disabled={busy} onClick={() => void send(h.id)}>Confirm send</Button>
          <Button disabled={busy} variant="outline" onClick={() => setConfirm("")}>Cancel</Button>
        </> : <Button variant="outline" disabled={busy || !h.enabled} onClick={() => setConfirm(h.id)}>Test webhook</Button>}
      </Can>
    </div>)}
    <Link className={link} to="/channels">Manage alert channels →</Link>
    <h3 className="font-semibold text-foreground">Verify signed requests</h3>
    <p>For HMAC signing, read <code>x-f0-signature-256</code>. Require a timestamp within five minutes of your clock. Verify the lowercase hexadecimal signature in constant time before parsing the original bytes.</p>
    <pre className={code} tabIndex={0}>{'t=<unix seconds>,v1=<hex digest>\nHMAC-SHA256(secret, ASCII(t + ".") + rawBody)'}</pre>
    <p>Retries have fresh signatures. Deduplicate by alert ID. Check older channels for legacy signing before relying on this header.</p>
  </section>;
}

export function DevelopersPage() {
  const [params, setParams] = useSearchParams();
  const tab = tabs.find(t => t === params.get("tab")) ?? tabs[0];
  return <>
    <PageHeader title="Developer & Integrations" description="Explore the installed API, connect tools and automate reporting." />
    <nav className="mb-5 flex flex-wrap gap-1 border-b border-border" aria-label="Developer sections">
      {tabs.map(t => <button key={t} type="button" aria-current={tab === t ? "page" : undefined}
        className="min-h-11 cursor-pointer border-b-2 border-transparent px-3 text-sm text-muted hover:text-foreground aria-[current]:border-accent aria-[current]:text-accent"
        onClick={() => setParams({ tab: t })}>{t}</button>)}
    </nav>
    <div className="space-y-4 text-sm leading-6 text-muted">
      {tab === "Explorer" && <Explorer />}
      {tab === "Access keys" && <>
        <p>Bearer uses count successful key authentications since the counter was installed, including requests later refused by permissions. Last used also covers console sessions. Reader updates can arrive slightly later.</p>
        <AccessKeysCard />
      </>}
      {tab === "Webhooks" && <Webhooks />}
      {tab === "Reports" && <section className={panel + " space-y-3"}>
        <h2 className="font-semibold text-foreground">Executive report</h2>
        <p>Download current coverage, open incidents and four complete weeks of activity in UTC. Both endpoints require read access. Reports exclude hostnames, incident evidence and notes.</p>
        <div className="flex flex-wrap gap-5">
          <a className={link} href="/api/v1/reports/executive.pdf" download><Download size={16}/>PDF</a>
          <a className={link} href="/api/v1/reports/executive" download="f0-executive.json"><Download size={16}/>JSON</a>
          <Link className={link} to="/report">Print preview →</Link>
        </div>
        <pre className={code} tabIndex={0}>{'curl --fail -H "Authorization: Bearer $F0_API_KEY" \\\n  "$F0_BASE_URL/api/v1/reports/executive.pdf" -o executive.pdf'}</pre>
      </section>}
      {tab === "Compatibility" && <section className={panel + " space-y-3"}>
        <h2 className="font-semibold text-foreground">API v1 compatibility</h2>
        <p>The URL prefix <code>/api/v1</code> identifies the contract. The installed OpenAPI document describes this release. Allow additional response fields and handle unknown enum values.</p>
        <p>Breaking contract changes require a new API major version. We document deprecations in release notes before removal. Urgent security corrections may restrict behavior immediately.</p>
        <p>Use an expiring key with the narrowest role that supports the integration. Send it as a bearer header over HTTPS. Browser, gateway and agent flows have separate requirements.</p>
        <a href="/api/v1/openapi.json" className={link} download="f0-openapi.json">Download installed contract</a>
      </section>}
    </div>
  </>;
}
