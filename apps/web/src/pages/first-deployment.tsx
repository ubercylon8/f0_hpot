// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { Link } from "react-router-dom";
import { api, type AgentSummary, type AlertChannel } from "../api.js";
import { usePoll } from "@/lib/use-poll";

export function FirstDeployment({agents, channels, gateway}: {
  agents: AgentSummary[]; channels: AlertChannel[]; gateway: string | undefined;
}) {
  const {data, error} = usePoll(() => api.campaigns(), 30000);
  const live = data?.filter(r => !r.ended && r.status === "active" && r.state === "done") ?? [];
  const steps: [string, boolean, string][] = [
    ["Check gateway", gateway === "ok", "/coverage"],
    ["Enable alerts", channels.some(c => c.enabled && c.health.state === "healthy"), "/channels"],
    ["Enroll an agent", agents.some(a => a.approval === "approved" && a.status === "online" && a.hostWrites?.state === "ok"), "/agents"],
    ["Deploy a pack", live.length > 0, "/campaigns"],
    ["Verify incident and delivery", live.some(r => r.delivered && r.checked), "/campaigns"],
  ];
  const count = steps.filter(s => s[1]).length;
  return <details className="mb-4 rounded-lg border border-border p-4 text-sm" open={count < steps.length}>
    <summary className="cursor-pointer font-semibold">First campaign · {count} of {steps.length} ready</summary>
    {error && <p role="alert">Campaign evidence unavailable</p>}
    <ol className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
      {steps.map(([label,done,to],i)=><li key={label}>
        <Link to={to} className="dash-link">{done ? "✓" : i+1+". "} {label}</Link>
      </li>)}
    </ol>
    <p className="mt-3 text-xs text-muted">Start with one authorized workspace. Open the deployed document, follow its reference and record the matching incident in the token’s verification history. Sent means the channel accepted the alert.</p>
  </details>;
}
