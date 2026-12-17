// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import type { Incident, TokenRow } from "../api.js";

const stages = new Set(["probe","initialize","tools_list","tool_call","marker_matched","key_used"]);
export function timeline(groups: {token:TokenRow; hits:Incident[]}[], tag:string) {
  const rows = groups.flatMap(({token,hits}) => {
    if (!token.tags?.includes(tag)) return [];
    return hits.filter(h => h.tokenId === token.id).map(hit => {
      const raw = hit.event.detail?.["event"];
      const stage = typeof raw === "string" && stages.has(raw) ? raw : hit.event.kind;
      return {incident:hit.id, token:token.id, placement:token.placement, type:token.type,
        time:hit.receivedAt, stage, severity:hit.severity, source:hit.event.sourceIp,
        client:hit.event.http?.userAgent?.slice(0,120)};
    });
  }).sort((a,b) => a.time.localeCompare(b.time) || a.incident.localeCompare(b.incident));
  const active = rows.some(r => ["tool_call","marker_matched","key_used"].includes(r.stage));
  const samePlacement = new Map<string, Map<string, number>>();
  let overlap = false;
  for (const row of rows) {
    if (!row.placement) continue;
    const times = samePlacement.get(row.placement) ?? new Map<string,number>();
    const time = Date.parse(row.time);
    if ([...times].some(([id,t]) => id !== row.token && time-t <= 900000)) overlap = true;
    times.set(row.token,time);
    samePlacement.set(row.placement,times);
  }
  return {tag, rows, overlap, assessment: active
    ? "Explicit activity recorded. Check the owner’s validation window and review related endpoint logs."
    : "No explicit call or marker evidence. Compare with scheduled discovery and preview traffic."};
}
