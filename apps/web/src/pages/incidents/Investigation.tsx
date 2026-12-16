// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useState, type ReactNode } from "react";
import { ArrowUpRight, Clock3, Network } from "lucide-react";
import { api, type Incident } from "../../api.js";
import { incidentSummary } from "@/lib/incident";
import { InertText } from "@/lib/inert-text";
import { sourceLabelText } from "@/lib/triage";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Button } from "@/components/ui/button";

export function timeline(i: Incident) {
  const events = [
    { at: i.seenAt, label: "Activity observed" },
    { at: i.receivedAt, label: "Received by console" },
  ];
  for (const alert of i.alerts ?? []) {
    if (alert.status === "sent" && alert.sentAt) {
      events.push({ at: alert.sentAt, label: "Sent via " + alert.channelLabel });
    }
  }
  return events.sort((a,b) => Date.parse(a.at) - Date.parse(b.at));
}

type Match = "source_ip" | "token_id";
export function related(rows: Incident[], current: Incident, match: Match) {
  const field = match === "source_ip" ? "sourceIp" : "tokenId";
  return rows.filter(row => row.id !== current.id && current[field] && row[field] === current[field]).slice(0, 5);
}

function Related({ incident, match }: { incident: Incident; match: Match }) {
  const [rows, setRows] = useState<Incident[]>();
  const [failed, setFailed] = useState(false);
  const [retry, setRetry] = useState(0);
  const value = match === "source_ip" ? incident.sourceIp : incident.tokenId;
  useEffect(() => {
    if (!value) return;
    let live = true;
    setFailed(false);
    setRows(undefined);
    void api.listIncidents({ [match]: value, limit: "6" }).then(
      data => { if (live) setRows(data); },
      () => { if (live) setFailed(true); },
    );
    return () => { live = false; };
  }, [match, value, retry]);
  const items = rows && related(rows, incident, match);
  if (failed) return <p role="alert">Could not load activity. <Button variant="outline" onClick={() => setRetry(n => n + 1)}>Retry</Button></p>;
  if (!items) return <p role="status">Loading activity…</p>;
  if (!items.length) return <p>No other matching incidents.</p>;
  return <>
    <p className="text-faint">Up to five recent matches. Open an incident in a new tab.</p>
    <ul className="divide-y divide-border">
      {items.map(row => <li key={row.id}>
        <a className="flex min-h-12 items-center gap-2 py-2 hover:text-accent" target="_blank" rel="noopener noreferrer"
          href={"/incidents?view=incidents&expanded=" + encodeURIComponent(row.id)}>
          <SeverityBadge severity={row.severity} />
          <span className="min-w-0 flex-1">
            <span className="block font-mono"><InertText value={match === "source_ip" ? row.tokenId : row.sourceIp ?? "Source unavailable"} /></span>
            <span className="block truncate text-muted"><InertText value={incidentSummary(row).label} /></span>
            <time className="text-faint" dateTime={row.seenAt}>{new Date(row.seenAt).toLocaleString()}</time>
          </span>
          <ArrowUpRight size={16} aria-hidden />
        </a>
      </li>)}
    </ul>
  </>;
}

export function Investigation({ incident: i, children }: { incident: Incident; children: ReactNode }) {
  const [match, setMatch] = useState<Match>(i.sourceIp ? "source_ip" : "token_id");
  const g = i.geo;
  const source = incidentSummary(i).sourceIp;
  const client = i.event.detail?.["client_version"];
  const fields = [
    ["Source IP", source === "unknown" ? "Unavailable" : source],
    ["Location", [g?.city, g?.countryName || g?.country].filter(Boolean).join(", ")],
    ["Network", [g?.asn && "AS" + g.asn, g?.org].filter(Boolean).join(" · ")],
    ["Known source", sourceLabelText(i.sourceLabels)],
    ["Reported client", i.event.http?.userAgent || (typeof client === "string" ? client : undefined)],
    ["Decoy", [i.tokenType, i.tokenId].filter(Boolean).join(" · ")],
  ] as const;
  return <section aria-label="Investigation" className="space-y-4 text-sm wrap-anywhere">
    <div className="flex flex-wrap items-center gap-2">
      <SeverityBadge severity={i.severity} />
      <span className="text-xs font-medium text-muted">{i.acknowledged ? "Acknowledged" : "Awaiting review"}</span>
    </div>
    <h3 className="text-base font-semibold"><InertText value={incidentSummary(i).label} /></h3>
    <div className="grid min-w-0 gap-5 lg:grid-cols-2">
      <div className="min-w-0">
        <h4 className="mb-2 flex items-center gap-2 font-medium"><Network size={16} className="text-accent" aria-hidden />Source and decoy</h4>
        <dl className="divide-y divide-border text-[13px]">
          {fields.map(([name, value]) => value && <div className="grid grid-cols-[32%_1fr] gap-2 py-2" key={name}>
            <dt className="text-muted">{name}</dt><dd className="min-w-0"><InertText value={value} /></dd>
          </div>)}
        </dl>
        {children}
        <details className="mt-2 text-xs">
          <summary className="min-h-11 cursor-pointer py-3 text-muted">Raw event JSON</summary>
          <pre className="max-h-80 overflow-auto rounded-md border border-border bg-background p-3" tabIndex={0} aria-label="Raw event">
            <InertText value={JSON.stringify(i.event, null, 2)} />
          </pre>
        </details>
      </div>
      <div className="min-w-0">
        <h4 className="flex items-center gap-2 font-medium"><Clock3 size={16} className="text-accent" aria-hidden />Timeline <span className="text-xs font-normal text-muted">UTC</span></h4>
        <ol className="my-3 ml-2 border-l border-border pl-4 text-[13px]">
          {timeline(i).map(({ at, label }, n) => <li key={n} className="relative pb-3 last:pb-0">
            <span className="absolute top-1.5 -left-[21px] size-2 rounded-full bg-accent" />
            <details><summary className="min-h-11 cursor-pointer"><InertText value={label} />
              <time dateTime={at} className="block font-mono text-xs text-muted">{new Date(at).toISOString().slice(0,23).replace("T"," ")}</time>
            </summary><span className="text-xs text-muted">Local time {new Date(at).toLocaleString()}</span></details>
          </li>)}
        </ol>
        <h4 className="mt-5 font-medium">Related incidents</h4>
        <div className="my-2 flex flex-wrap gap-1" role="group" aria-label="Match incidents by">
          {(["source_ip", "token_id"] as const).map(m => <Button key={m} variant={match === m ? "outline" : "ghost"}
            className="min-h-11" disabled={m === "source_ip" && !i.sourceIp} aria-pressed={match === m}
            onClick={() => setMatch(m)}>{m === "source_ip" ? "Same IP" : "Same decoy"}</Button>)}
        </div>
        <div className="text-xs"><Related key={match} match={match} incident={i} /></div>
      </div>
    </div>
  </section>;
}
