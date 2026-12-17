// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { aiPacks } from "@f0/deception-shared";
import { api } from "../api.js";
import { timeline } from "./investigate.js";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Can } from "@/lib/session";
import { InertText } from "@/lib/inert-text";

export function Packs({reload}:{reload:()=>void}) {
  const [pack,setPack] = useState<typeof aiPacks[number]>(aiPacks[0]);
  const [owner,setOwner] = useState("");
  const [place,setPlace] = useState("");
  const [tag,setTag] = useState("");
  const [busy,setBusy] = useState(false);
  const [message,setMessage] = useState("");
  const [report,setReport] = useState<ReturnType<typeof timeline>>();
  async function create() {
    setBusy(true);
    setReport(undefined);
    const key = "ai-"+Array.from(crypto.getRandomValues(new Uint8Array(10)),n=>n.toString(16).padStart(2,"0")).join("");
    setTag(key);
    let done = 0;
    try {
      for (const type of pack.types) {
        await api.createToken(type,pack.name,type==="mcp_config"?{discovery:"low"}:{},
          {tags:[key],owner:owner.trim(),placement:place.trim()});
        done++;
      }
      setMessage("Pack created. Filter tokens by this tag to download each artifact.");
    } catch {
      setMessage("Creation stopped after "+done+" confirmed writes. Inspect the tag before retrying.");
    } finally { reload(); setBusy(false); }
  }
  async function investigate() {
    setBusy(true);
    setReport(undefined);
    try {
      const page = await api.listTokensPage({tag,limit:"20"});
      const groups = [];
      for (const token of page.tokens) groups.push({token,hits:await api.tokenIncidents(token.id)});
      setReport(timeline(groups,tag));
      setMessage(groups.length+" placements inspected"+(page.nextCursor?" (first 20 only)":"")+". Up to 200 incidents per token.");
    } catch { setMessage("Could not load the full selection."); }
    finally { setBusy(false); }
  }
  function download() {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));
    a.download = "investigation.json";
    a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  }
  return <details className="rounded-lg border border-border p-4 text-sm">
    <summary className="cursor-pointer font-medium">AI packs and investigations</summary>
    <fieldset disabled={busy} className="mt-4 grid gap-3">
      <Can permission="tokens:write">
        <select aria-label="AI pack" className="rounded border border-border bg-background p-2" value={pack.name}
          onChange={e=>setPack(aiPacks.find(p=>p.name===e.target.value) ?? aiPacks[0])}>
          {aiPacks.map(p=><option key={p.name}>{p.name}</option>)}
        </select>
        <p>{pack.guide} Download to an authorized test location. Remove files and pause each token after testing.</p>
        <p>Creates active tokens only · {pack.types.join(" · ")}</p>
        <div className="flex flex-wrap gap-2">
          <Input aria-label="Pack owner" placeholder="Pack owner" value={owner} maxLength={120} onChange={e=>setOwner(e.target.value)}/>
          <Input aria-label="Pack placement" placeholder="Workspace or document" value={place} maxLength={500} onChange={e=>setPlace(e.target.value)}/>
          <Button disabled={!owner.trim() || !place.trim()} onClick={()=>void create()}>Create pack</Button>
        </div>
      </Can>
      <Input aria-label="Investigation tag" placeholder="Exact tag" maxLength={32} value={tag} onChange={e=>{setTag(e.target.value);setReport(undefined);setMessage("");}}/>
      <Button variant="outline" disabled={!/^[a-z0-9][a-z0-9._-]{0,31}$/.test(tag)} onClick={()=>void investigate()}>Investigate tag</Button>
      <p role="status">{message}</p>
      {report && <>
        <p>{report.overlap?"Related activity across tokens at the same placement within 15 minutes.":"No cross-token overlap detected."} {report.assessment} Source addresses and client claims cannot establish identity.</p>
        <Button variant="outline" onClick={download}>Export evidence</Button>
        <ol className="max-h-96 overflow-auto">{report.rows.map(r=><li key={r.incident} className="border-t border-border py-2 wrap-anywhere">
          <InertText value={[r.time,r.type,r.stage,r.severity,r.token,r.placement,r.source,r.client,r.incident].filter(Boolean).join(" · ")}/>
        </li>)}</ol>
      </>}
    </fieldset>
  </details>;
}
