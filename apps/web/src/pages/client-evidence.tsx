// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { useState } from "react";
import { Link } from "react-router-dom";
import { developerEventLabel, type CampaignRow, type TokenCheckRecord } from "@f0/deception-shared";
import { api, type Incident } from "../api.js";
import { Button } from "@/components/ui/button";
import { localDateTime } from "@/lib/time";

function classify(type: string, hit: Incident) {
  if (hit.agentId || hit.event.kind !== "http") return "Other activity";
  if (type === "web_bug" && hit.event.http?.path.startsWith("/"+hit.tokenId+"/pixel.gif")) return "Document link requested";
  const stage = hit.event.detail?.["event"];
  if ((stage === "marker_matched" || stage === "tool_call") && hit.severity !== "high") return "Other activity";
  return developerEventLabel(type, stage) ?? "Other activity";
}

export function clientEvidence(row: Pick<CampaignRow,"type"|"token">, hits: Incident[], checks: TokenCheckRecord[]) {
  const events = hits.filter(h => h.tokenId === row.token).map(h => ({
    id: h.id, receivedAt: h.receivedAt, action: classify(row.type,h), severity: h.severity,
    checks: checks.filter(c => c.incidentId === h.id).map(c => c.outcome),
  })).sort((a,b) => b.receivedAt.localeCompare(a.receivedAt));
  const counts = new Map<string,number>();
  for (const e of events) counts.set(e.action, 1+(counts.get(e.action) ?? 0));
  return { events, counts: Array.from(counts), unlinked: checks.filter(c => !c.incidentId)
    .map(c => ({ outcome:c.outcome, checkedAt:c.checkedAt })) };
}

export function ClientEvidence({row}: {row: CampaignRow}) {
  const [report,setReport] = useState<ReturnType<typeof clientEvidence>>();
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState(false);
  async function load() {
    setBusy(true);
    setError(false);
    setReport(undefined);
    try {
      const [hits,token] = await Promise.all([api.tokenIncidents(row.token),api.getToken(row.token)]);
      setReport(clientEvidence(row,hits,token.checks ?? []));
    } catch { setError(true); }
    finally { setBusy(false); }
  }
  return <div className="space-y-2 md:col-span-3">
    <Button variant="outline" disabled={busy} onClick={()=>void load()}>
      {busy ? "Loading evidence…" : report ? "Refresh evidence" : "Review client evidence"}
    </Button>
    {error && <p role="alert">Could not load evidence. Check token availability and retry.</p>}
    {report && <div className="space-y-2 rounded border border-border p-3">
      <p>Snapshot of up to 200 incidents. Discovery can run automatically. A link request cannot prove reading or model use.</p>
      {!report.events.length && <p>No recorded requests in this snapshot.</p>}
      <ul>{report.counts.map(([action,count])=><li key={action}>{action} · {count}</li>)}</ul>
      {report.unlinked.map((c,i)=><p key={i}>Check without incident · {c.outcome} · {localDateTime(c.checkedAt)}</p>)}
      <ol className="max-h-60 overflow-auto">{report.events.map(e=><li key={e.id}>
        <Link className="underline" to={"/incidents?expanded="+e.id}>{localDateTime(e.receivedAt)}</Link>
        {" · "}{e.action} · {e.severity} · {e.checks.join(", ") || "Unverified"}
      </li>)}</ol>
      <Button variant="outline" onClick={()=>setReport(undefined)}>Close evidence</Button>
    </div>}
  </div>;
}
