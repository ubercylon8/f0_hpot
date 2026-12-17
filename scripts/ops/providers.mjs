// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { setTimeout as sleep } from "node:timers/promises";

export async function requestPage(url, bearer, send = fetch, pause = sleep) {
  for (let attempt = 0; ; attempt++) {
    const response = await send(url, {redirect:"error", signal:AbortSignal.timeout(20000),
      headers:{authorization:"Bearer "+bearer, accept:"application/json"}});
    if (response.ok) {
      const chunks = [];
      let total = 0;
      for await (const chunk of response.body) {
        total += chunk.length;
        if (total > 8388608) throw Error("page size");
        chunks.push(chunk);
      }
      return {data:JSON.parse(Buffer.concat(chunks).toString("utf8")),next:response.headers.get("NextPageUri")};
    }
    await response.body?.cancel();
    if (attempt >= 3 || (response.status !== 429 && response.status < 500)) throw Error("provider refused");
    const retry = response.headers.get("retry-after");
    const ms = !retry ? 0 : /^\d+$/.test(retry) ? Number(retry)*1000 : Date.parse(retry)-Date.now();
    if (!Number.isFinite(ms) || ms > 60000) throw Error("retry later");
    await pause(Math.max(ms,1000*2**attempt));
  }
}

export async function* records(config, start, end, get) {
  const {source,scope} = config;
  const graph = source === "entra" || source === "saml";
  const office = source === "m365";
  const drive = source === "drive";
  if (!graph && !office && !drive && source !== "slack") throw Error("unsupported");
  if (office && !/^[\da-f-]{36}$/i.test(scope)) throw Error("organization");
  const base = new URL(graph ? "https://graph.microsoft.com/"+(source === "entra"?"v1.0":"beta")+"/auditLogs/signIns" :
    office ? "https://manage.office.com/api/v1/"+scope+"/activity/feed/subscriptions/content" :
    drive ? "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/drive" :
    "https://api.slack.com/audit/v1/logs");
  const from = new Date(start).toISOString(), to = new Date(end).toISOString();
  base.search = new URLSearchParams(graph ? {$filter:"createdDateTime ge "+from+" and createdDateTime le "+to,$top:"100"} :
    office ? {contentType:"Audit.SharePoint",startTime:from,endTime:to} :
    drive ? {startTime:from,endTime:to,maxResults:"100"} :
    {oldest:String(Math.floor(start/1000)),latest:String(Math.ceil(end/1000)),limit:"100"});
  let requests = 0;
  async function load(link, blob = false) {
    const url = new URL(link);
    if (++requests > 200 || url.origin !== base.origin || url.username || url.password || url.hash ||
      (blob ? !["v1","v1.0"].some(v=>url.pathname.startsWith("/api/"+v+"/"+scope+"/activity/feed/audit/")) : url.pathname !== base.pathname))
      throw Error("unexpected provider link or page budget");
    return get(url);
  }
  let link = base.href;
  do {
    const {data,next} = await load(link);
    if (data.error || data.ok === false) throw Error("provider error");
    const rows = graph ? data.value : office ? data : drive ? data.items ?? (data.kind === "admin#reports#activities" ? [] : null) : data.entries;
    if (!Array.isArray(rows)) throw Error("provider shape");
    for (const row of rows) {
      if (graph) yield {directoryId:scope,signIn:row};
      else if (office) {
        const content = await load(row.contentUri,true);
        if (!Array.isArray(content.data)) throw Error("content shape");
        for (const item of content.data) {
          if (typeof item.CreationTime === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?$/.test(item.CreationTime)) item.CreationTime += "Z";
          yield item;
        }
      } else yield row;
    }
    if (graph || office) link = graph ? data["@odata.nextLink"] : next;
    else {
      const cursor = drive ? data.nextPageToken : data.response_metadata?.next_cursor;
      if (!cursor) break;
      base.searchParams.set(drive ? "pageToken":"cursor", cursor);
      link = base.href;
    }
  } while (link);
}
