// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";
import { readFile, writeFile, rename, open, unlink } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import {
  aiPacks, campaignPlanSchema, agentInfoSchema, hostPlatformOf, checkHostPath, joinHostPath,
  HOST_WRITE_MAX_ENTRIES, tokenIdSchema, retireDeploymentSchema,
} from "../../packages/shared/dist/index.js";
import { consoleClient } from "./api.mjs";

const digest = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");
export async function preview(api, input, origin) {
  const plan = campaignPlanSchema.parse(input);
  if (Date.parse(plan.expires) <= Date.now()) throw Error("expired");
  const pack = aiPacks.find(p => p.name === plan.pack);
  const existing = await api("tokens?tag="+plan.tag+"&limit=1");
  if (existing.tokens.length) throw Error("tag in use");
  const rows = [];
  for (const {agent,directory} of plan.hosts) {
    const host = agentInfoSchema.parse(await api("agents/"+agent));
    const platform = hostPlatformOf(host.platform);
    const eligible = host.id === agent && host.approval === "approved" && host.status === "online" &&
      host.hostWrites?.state === "ok" && host.hostWrites.entries + pack.types.length <= HOST_WRITE_MAX_ENTRIES &&
      platform && checkHostPath(platform,joinHostPath(platform,directory,"cmp_preview-inventory.md")).ok;
    for (const type of pack.types) {
      rows.push({agent, directory, hostname:host.hostname, platform:host.platform, type,
        status: !eligible ? "ineligible" : type === "aws_keys" ? "manual-cloud" : "ready"});
    }
  }
  const state = {origin,plan,rows};
  return {...state,approval:digest(state)};
}

export async function apply(api,state,approval,save) {
  if (approval !== state.approval || digest({origin:state.origin,plan:state.plan,rows:state.rows}) !== approval ||
    Date.parse(state.plan.expires) <= Date.now()) throw Error("approval mismatch");
  await save(state,true);
  for (const row of state.rows) {
    if (row.status !== "ready") continue;
    row.status = "creating";
    await save(state);
    try {
      if (Date.parse(state.plan.expires) <= Date.now()) throw Error("expired");
      const t = await api("tokens",{type:row.type,owner:state.plan.owner,placement:row.agent,
        tags:[state.plan.tag],reviewAt:state.plan.expires,memo:state.plan.pack,
        config:row.type === "mcp_config" ? {discovery:"low"} : {}});
      row.token = tokenIdSchema.parse(t.id);
    } catch {
      row.status = "inspect-create";
      await save(state);
      continue;
    }
    row.status = "queueing";
    await save(state);
    try {
      const response = await api("agents/"+row.agent+"/deploy",{campaign:true,token_id:row.token,target_dir:row.directory});
      row.deployment = retireDeploymentSchema.parse({deploymentId:response.id}).deploymentId;
      row.status = "pending";
    } catch { row.status = "inspect-queue"; }
    await save(state);
  }
}

export async function refresh(api,state,retire) {
  const byAgent = new Map();
  for (const row of state.rows) {
    if (!state.plan.hosts.some(h=>h.agent===row.agent)) throw Error("unknown agent");
    if (!row.token) continue;
    const path = "tokens/"+tokenIdSchema.parse(row.token);
    try {
      const token = await api(path);
      if (token.placement !== row.agent || !token.tags?.includes(state.plan.tag) || token.type !== row.type) {
        row.status = "inspect-binding";
        continue;
      }
      row.check = token.checks?.[0]?.outcome ?? "unchecked";
      row.hits = token.hitCount;
      row.tokenStatus = token.status;
      if (retire && token.status === "active") {
        await api(path+"/status",{status:"paused"},"PATCH");
        row.tokenStatus = "paused";
      }
      if (!row.deployment) continue;
      const deployments = "agents/"+row.agent+"/deployments";
      if (!byAgent.has(row.agent)) byAgent.set(row.agent,await api(deployments));
      const d = byAgent.get(row.agent).find(d=>d.id===row.deployment && d.tokenId===row.token && d.targetDir===row.directory);
      if (!d) { row.status = "inspect-history"; continue; }
      row.status = d.status;
      if (d.status === "done" && d.note) row.status = "preserved";
      if (retire && row.status === "done") {
        await api(deployments+"/retire",retireDeploymentSchema.parse({deploymentId:d.id}));
        row.status = "retiring";
      }
    } catch { row.status = "inspect-request"; }
  }
  return state;
}

export function csv(rows) {
  const fields = ["agent","type","token","deployment","status","tokenStatus","hits","check"];
  return [fields.join(","),...rows.map(row=>fields.map(k=>{
    const text = String(row[k] ?? "");
    return /^[a-zA-Z0-9_][a-zA-Z0-9_-]*$/.test(text) ? text : "";
  }).join(","))].join("\n");
}

async function main() {
  const [action,file,approval] = process.argv.slice(2);
  const api = consoleClient();
  const origin = new URL(process.env.F0_API_BASE_URL).origin;
  const input = campaignPlanSchema.parse(JSON.parse(await readFile(file,"utf8")));
  const journal = file+".state";
  async function save(state,first=false) {
    if (first) return writeFile(journal,JSON.stringify(state),{mode:0o600,flag:"wx"});
    await writeFile(journal+".new",JSON.stringify(state),{mode:0o600,flag:"wx"});
    await rename(journal+".new",journal);
  }
  const lock = await open(journal+".lock","wx",0o600);
  try {
    let state;
    if (action === "preview" || action === "apply") {
      state = await preview(api,input,origin);
      if (action === "apply") await apply(api,state,approval,save);
    } else {
      state = JSON.parse(await readFile(journal,"utf8"));
      if (digest(input)!==digest(state.plan) || origin !== state.origin) throw Error("plan changed");
      if (!["report","csv","expire","retire"].includes(action)) throw Error("action");
      if (action==="retire" && approval!==state.approval) throw Error("approval");
      if (action==="expire" && Date.now()<Date.parse(input.expires)) return;
      await refresh(api,state,action==="expire" || action==="retire");
      await save(state);
    }
    console.log(action==="csv"?csv(state.rows):JSON.stringify(state,null,2));
    if (state.rows.some(r=>/^(inspect|failed|retire_refused|ineligible)/.test(r.status))) process.exitCode=1;
  } finally { await lock.close(); await unlink(journal+".lock"); }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(()=>{ console.error("Campaign stopped. Check plan, approval, private journal and permissions. Inspect partial writes before retrying."); process.exitCode=2; });
}
