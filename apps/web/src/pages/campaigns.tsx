// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { ClientEvidence } from "./client-evidence.js";
import { Link } from "react-router-dom";
import {
  aiPacks, campaignPlanSchema, tokenTagSchema, hostPlatformOf, checkHostPath, joinHostPath,
  HOST_WRITE_MAX_ENTRIES, type CampaignRow, type AgentSummary,
} from "@f0/deception-shared";
import { api } from "../api.js";
import { usePoll } from "@/lib/use-poll";
import { Can } from "@/lib/session";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { InertText } from "@/lib/inert-text";
import { localDateTime } from "@/lib/time";

function refusal(a: AgentSummary, dir: string, files: number) {
  if (a.approval !== "approved" || a.status !== "online") return "Needs approval or heartbeat";
  if (a.hostWrites?.state !== "ok" || a.hostWrites.entries + files > HOST_WRITE_MAX_ENTRIES) return "Host writer unavailable or full";
  const os = hostPlatformOf(a.platform);
  if (!os || !dir || !checkHostPath(os, joinHostPath(os, dir, "cmp_preview-inventory.md")).ok) return "Check directory";
  return "";
}

export function CampaignsPage() {
  const {data, reload, error} = usePoll(async () => {
    const [agents, groups, channels, rows] = await Promise.all([
      api.listAgentSummaries(), api.listAgentGroups(), api.listChannels(), api.campaigns(),
    ]);
    return {agents, groups, channels, rows};
  }, 10000);
  const [selection,setSelection] = useState<Record<string,string>>({});
  const [index,setIndex] = useState(2);
  const [owner,setOwner] = useState("");
  const [expiry,setExpiry] = useState("");
  const [routing,setRouting] = useState("");
  const [preview,setPreview] = useState("");
  const [busy,setBusy] = useState(false);
  const [message,setMessage] = useState("");
  const [retire,setRetire] = useState("");
  const pack = aiPacks[index] ?? aiPacks[2];
  const types = pack.types.filter(t => t !== "aws_keys");
  const selected = (data?.agents ?? []).filter(a => a.id in selection);
  const paths = selected.map(a => ({agent:a.id, directory:selection[a.id]?.trim() ?? ""}));
  const time = Date.parse(expiry);
  const expires = Number.isFinite(time) ? new Date(time).toISOString() : "";
  const tag = routing.trim().toLowerCase();
  const valid = !!data && !error && !busy && selected.length === Object.keys(selection).length &&
    time > Date.now() && (!tag || (tokenTagSchema.safeParse(tag).success && !tag.startsWith("campaign-"))) &&
    campaignPlanSchema.safeParse({tag:"campaign-preview",pack:pack.name,owner,expires,hosts:paths}).success &&
    selected.every(a => !refusal(a,selection[a.id]?.trim() ?? "",types.length));
  const fingerprint = JSON.stringify([pack.name,owner,expires,paths,tag,selected.map(a=>[a.hostname,a.platform])]);
  const approved = valid && preview === fingerprint;
  const grouped = new Map<string,CampaignRow[]>();
  for (const row of data?.rows ?? []) {
    const rows = grouped.get(row.tag) ?? [];
    rows.push(row);
    grouped.set(row.tag,rows);
  }

  async function deploy() {
    if (!approved) return;
    setBusy(true);
    setPreview("");
    const key = "campaign-"+Array.from(crypto.getRandomValues(new Uint8Array(8)),b=>b.toString(16).padStart(2,"0")).join("");
    let done = 0;
    try {
      for (const {agent,directory} of paths) for (const type of types) {
        const campaign = {tag:key,agent,directory,expires,pack:pack.name};
        const token = await api.createToken(type, pack.name, type === "mcp_config" ? {discovery:"low"} : {},
          {campaign, owner:owner.trim(), placement:agent, tags:tag?[key,tag]:[key], reviewAt:expires});
        await api.queueCampaign(agent,token.id,directory);
        done++;
        setMessage(key+" · "+done+" queued");
      }
      setSelection({});
      setMessage(key+" · Waiting for agent confirmation");
    } catch {
      setMessage(key+" · Stopped after "+done+" confirmed requests. Review partial results before retrying or retire this campaign.");
    } finally { await reload(); setBusy(false); }
  }

  async function stop(key: string) {
    setBusy(true);
    try {
      await api.retireCampaign(key);
      setRetire("");
      setMessage("Retirement requested. Check each agent’s removal result.");
    } catch { setMessage("Retirement failed. Refresh and check the campaign."); }
    finally { await reload(); setBusy(false); }
  }

  return <section className="space-y-5 text-sm">
    <h1 className="text-2xl font-semibold">Campaigns</h1>
    {error && <p role="alert">Campaign refresh failed. Showing the last available results.</p>}
    <Can permission="agents:write"><fieldset disabled={busy} className="space-y-4 rounded-xl border border-border p-5">
      <legend className="px-2 font-semibold">Deploy a pack</legend>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <label>Pack<select className="block w-full rounded border border-border bg-background p-2" value={index}
          onChange={e=>setIndex(Number(e.target.value))}>
          {aiPacks.map((p,i)=><option value={i} key={p.name}>{p.name}</option>)}</select></label>
        <label>Owner<Input value={owner} maxLength={120} onChange={e=>setOwner(e.target.value)}/></label>
        <label>Expires (local time)<Input type="datetime-local" value={expiry} onChange={e=>setExpiry(e.target.value)}/></label>
        <label>Alert tag (optional)<Input maxLength={32} value={routing} onChange={e=>setRouting(e.target.value)}/></label>
      </div>
      <p>{pack.guide} Files are placed separately. Client settings stay unchanged.</p>
      {pack.types.some(t=>t==="aws_keys") && <p>AWS requires manual provisioning and retirement outside this campaign.</p>}
      <div className="flex flex-wrap gap-2">{data?.groups.map(g=><Button key={g.id} variant="outline" onClick={()=>{
        const next = {...selection};
        for (const a of data.agents) if (a.groupId===g.id) next[a.id] ??= "";
        setSelection(next);
      }}>Add group <InertText value={g.name}/></Button>)}</div>
      {!data?.agents.length && <Link to="/agents" className="underline">Enroll an agent to start</Link>}
      {data?.agents.map(a=><div key={a.id} className="grid items-center gap-2 sm:grid-cols-3">
        <label><input type="checkbox" checked={a.id in selection} onChange={e=>{
          const next={...selection};
          if (e.target.checked) next[a.id]=""; else delete next[a.id];
          setSelection(next);
        }}/> <InertText value={a.hostname}/> · {a.platform}</label>
        {a.id in selection && <>
          <Input aria-label={"Directory "+a.id} value={selection[a.id]} maxLength={400} placeholder="Absolute target directory"
            onChange={e=>setSelection({...selection,[a.id]:e.target.value})}/>
          <span>{refusal(a,selection[a.id]?.trim() ?? "",types.length) || "Ready for preview"}</span>
        </>}
      </div>)}
      <Button disabled={!valid} onClick={()=>setPreview(fingerprint)}>Preview deployment</Button>
      {approved && <div className="space-y-3 rounded border border-border p-4">
        <strong>{paths.length*types.length} files on {paths.length} agents · {types.join(", ")}</strong>
        <p>Pause and request removal after {localDateTime(expires)}. Only unchanged files created by the agent can be removed.</p>
        {data?.channels.filter(c=>c.enabled).map(c=><p key={c.id}><InertText value={c.label}/> · {
          c.filter?.tags?.length && !c.filter.tags.includes(tag) ? "Tag mismatch" :
          c.filter?.tokenIds?.length ? "Restricted to existing tokens" : "Check severity, type and suppression rules"
        }</p>)}
        {!data?.channels.some(c=>c.enabled) && <p>No enabled alert channel</p>}
        <Button onClick={()=>void deploy()}>Approve and deploy</Button>
      </div>}
    </fieldset></Can>
    <p role="status">{message}</p>
    <h2 className="text-lg font-semibold">Deployment history</h2>
    {data && !grouped.size && <p>No console campaigns yet.</p>}
    {data?.rows.length === 1000 && <p>Showing up to 1,000 placements, active first.</p>}
    {Array.from(grouped,([key,rows])=>{
      const first=rows[0]!;
      return <article key={key} className="space-y-3 rounded-xl border border-border p-4 wrap-anywhere">
        <h3 className="font-semibold">{first.pack} · <InertText value={first.owner}/></h3>
        <p>{key} · expires {localDateTime(first.expires)}</p>
        {rows.map(r=><div key={r.token} className="grid gap-2 border-t border-border pt-2 md:grid-cols-3">
          <div><InertText value={data?.agents.find(a=>a.id===r.agent)?.hostname ?? r.agent}/><br/><InertText value={r.directory}/></div>
          <div><Link className="underline" to={"/tokens?id="+r.token}>{r.type} · {r.token}</Link><br/>{r.status} · {r.state}
            {r.error && <p className="text-danger"><InertText value={r.error}/></p>}</div>
          <div>{r.incident ? <><Link className="underline" to={"/incidents?expanded="+r.incident}>Latest incident</Link>
            <p>{r.checked?"Check recorded":"Awaiting verification"} · {r.delivered?"Delivery sent":"Delivery unconfirmed"}</p></> : "No incident yet"}</div>
          {r.status !== "deleted" && <ClientEvidence row={r}/>}
        </div>)}
        {rows.some(r=>!r.ended) && <Can permission="agents:write">
          {retire===key ? <div className="flex flex-wrap gap-2"><Button disabled={busy} onClick={()=>void stop(key)}>Pause all and request removal</Button>
            <Button variant="outline" onClick={()=>setRetire("")}>Cancel</Button></div> :
            <Button variant="outline" disabled={busy} onClick={()=>setRetire(key)}>Retire campaign</Button>}
        </Can>}
      </article>;
    })}
  </section>;
}
