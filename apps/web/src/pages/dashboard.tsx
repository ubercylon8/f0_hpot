import { FirstDeployment } from "./first-deployment.js";
// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { useState } from "react";
import { Link } from "react-router-dom";
import { Area, Bar, CartesianGrid, ComposedChart, Line, ResponsiveContainer, Tooltip as ChartTooltip, XAxis, YAxis } from "recharts";
import { Activity, FileText, ChevronRight, Crosshair, Globe2, Inbox, Layers, RadioTower, Server, ShieldAlert } from "lucide-react";
import "./dashboard.css";
import { api, type AgentSummary, type AlertChannel, type DashboardStats, type Incident, type ServerStatus } from "../api.js";
import { usePoll } from "@/lib/use-poll";
import { useServerStatus } from "@/lib/server-status";
import { incidentSummary } from "@/lib/incident";
import { InertText } from "@/lib/inert-text";
import { SEVERITIES_HIGHEST_FIRST } from "@/lib/severity";
import { timeAgo } from "@/lib/time";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

function AttentionCard({
  status,
  channels,
  agents,
  stats,
}: {
  status: ServerStatus;
  channels: AlertChannel[];
  agents: AgentSummary[];
  stats: DashboardStats;
}) {
  const items: { text: string; to: string; tone: "danger" | "warn" }[] = [];
  // An agent enrolled under a token that holds it runs nothing until someone approves it.
  const waiting = agents.filter((a) => a.approval === "pending");
  if (waiting.length > 0) {
    items.push({ text: `${waiting.length} ${waiting.length === 1 ? "agent" : "agents"} waiting for approval`, to: "/agents", tone: "warn" });
  }
  const failing = channels.filter((c) => c.enabled && c.health.state === "failing");
  if (failing.length > 0) {
    items.push({ text: `${failing.length} ${failing.length === 1 ? "alert channel" : "alert channels"} failing`, to: "/channels", tone: "warn" });
  }
  const { outbox, gateway } = status.pipeline;
  if (gateway.state === "unknown") {
    items.push({ text: "Awaiting gateway status", to: "/settings", tone: "warn" });
  }
  if (!channels.some(c => c.enabled)) {
    items.push({ text: "No enabled alert channels", to: "/channels", tone: "warn" });
  }
  if ((outbox.oldestPendingAgeSec ?? 0) > 300) {
    items.push({
      text: `${outbox.pending} queued · oldest waiting ${Math.floor((outbox.oldestPendingAgeSec ?? 0) / 60)} min`,
      to: "/channels",
      tone: "warn",
    });
  }
  if (outbox.dead24h > 0) {
    items.push({
      text: `${outbox.dead24h} ${outbox.dead24h === 1 ? "alert" : "alerts"} expired in the last 24 hours`,
      to: "/channels",
      tone: "warn",
    });
  }
  const legacy = channels.filter((c) => c.legacyBreakerDisabled && !c.enabled);
  if (legacy.length > 0) {
    items.push({
      text: `${legacy.length} ${legacy.length === 1 ? "channel" : "channels"} disabled by the old circuit breaker — re-enable`,
      to: "/channels",
      tone: "warn",
    });
  }
  const offline = agents.filter((a) => a.status !== "online" && a.approval !== "pending");
  if (offline.length > 0) {
    items.push({ text: `${offline.length} ${offline.length === 1 ? "agent" : "agents"} offline`, to: "/agents", tone: "warn" });
  }
  if (stats.deployments.pending > 0) {
    items.push({
      text: `${stats.deployments.pending} ${stats.deployments.pending === 1 ? "token deployment" : "token deployments"} pending`,
      to: "/agents",
      tone: "warn",
    });
  }
  if (items.length === 0) {
    return (
      <Card className="dash-health flex items-center">
        <CardContent className="flex items-center gap-2 p-3 text-sm text-accent">
          <RadioTower className="h-4 w-4 shrink-0" />
          <Link to="/agents">{stats.agents.online} agents online</Link>
          <span>·</span>
          <Link to="/channels">{outbox.pending} alerts queued</Link>
        </CardContent>
      </Card>
    );
  }
  return (
    <Card className="dash-health">
      <CardContent className="grid gap-1 p-4">
        <span className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-warning">
          <ShieldAlert className="h-4 w-4" /> needs attention
        </span>
        {items.map((it) => (
          <Link
            key={it.text}
            to={it.to}
            className={cn(
              "flex min-h-11 items-center justify-between gap-2 border-t text-sm underline-offset-4 hover:underline",
              it.tone === "danger" ? "text-danger" : "text-warning",
            )}
          >
            {it.text} <ChevronRight size={16} className="shrink-0" />
          </Link>
        ))}
      </CardContent>
    </Card>
  );
}

function BarList({
  title,
  description,
  rows,
  mono,
}: {
  title: string;
  description: string;
  rows: { label: string; count: number; href?: string }[];
  mono?: boolean;
}) {
  const max = Math.max(1, ...rows.map((r) => r.count));
  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
        <CardDescription>{description}</CardDescription>
      </CardHeader>
      <CardContent>
        {rows.length === 0 ? (
          <Empty text="Nothing recorded yet." />
        ) : (
          <div className="space-y-2">
            {rows.map((r) => (
              <div key={r.label} className="space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className={cn("truncate", mono && "font-mono")}>
                    {r.href ? (
                      <Link className="block truncate py-2 hover:text-accent hover:underline" to={r.href}>
                        <InertText value={r.label} />
                      </Link>
                    ) : (
                      <InertText value={r.label} />
                    )}
                  </span>
                  <span className="font-mono text-muted">{r.count}</span>
                </div>
                <div className="h-1.5 overflow-hidden rounded-full bg-raised">
                  <div
                    className="h-full rounded-full bg-accent/70"
                    style={{ width: `${(r.count / max) * 100}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function Empty({ text }: { text: string }) {
  return (
    <div className="flex h-32 items-center justify-center text-sm text-faint">{text}</div>
  );
}

const VIEW_KEY = "f0.dashboard.layout";
type View = "triage" | "overview";

function loadView(): View {
  try {
    return localStorage.getItem(VIEW_KEY) === "overview" ? "overview" : "triage";
  } catch {
    return "triage";
  }
}

// A quiet but old critical incident can be far beyond the most recent page.
// Request only the severity buckets needed to fill five places.
export async function priorityIncidents(counts: DashboardStats["unackedBySeverity"]) {
  let remaining = 5;
  const requests: Promise<Incident[]>[] = [];
  for (const severity of SEVERITIES_HIGHEST_FIRST) {
    if (!remaining || !counts[severity]) continue;
    requests.push(api.listIncidents({ severity, acknowledged: "false", limit: String(remaining) }));
    remaining = Math.max(0, remaining - counts[severity]);
  }
  return (await Promise.all(requests)).flat().slice(0, 5);
}

function IncidentRows({ incidents }: { incidents: Incident[] }) {
  return <div className="dash-rows">{incidents.map(i => {
    const { label, sourceIp } = incidentSummary(i);
    return (
      <Link key={i.id} to={`/incidents?expanded=${encodeURIComponent(i.id)}`} data-level={i.severity}>
        <span className="dash-glyph">{i.severity === "critical" ? <ShieldAlert size={18} /> : <Activity size={18} />}</span>
        <span className="min-w-0 flex-1">
          <span className="block truncate font-semibold"><InertText value={label === "file_watch" ? "File monitor activity" : label} /></span>
          <span className="block truncate text-xs text-muted"><InertText value={sourceIp} /> · {i.tokenId}</span>
        </span>
        <span className="shrink-0 text-right text-xs">
          <span className="block font-semibold capitalize text-(--level)">{i.severity}</span>
          <time className="text-muted" dateTime={i.seenAt}>{timeAgo(i.seenAt)}</time>
        </span>
      </Link>
    );
  })}</div>;
}

function Review({ stats, incidents, failed }: { stats: DashboardStats; incidents: Incident[]; failed: boolean }) {
  return (
    <Card className="dash-review">
      <div className="dash-pair">
        <div><h2>Needs review</h2><p className="text-xs text-muted">Unacknowledged incidents</p></div>
        <strong className="text-3xl tracking-tight">{stats.incidents.unacked}</strong>
      </div>
      <div className="dash-filter">
        {SEVERITIES_HIGHEST_FIRST.map(severity => (
          <Link key={severity} data-level={severity}
            to={`/incidents?severity=${severity}&acknowledged=false&view=incidents`}>
            <strong>{stats.unackedBySeverity[severity]}</strong>
            <span className="capitalize">{severity}</span>
          </Link>
        ))}
      </div>
      <div className="dash-pair">
        <span className="text-xs font-semibold text-muted">Highest priority</span>
        <Link className="dash-link" to="/incidents?acknowledged=false&view=incidents">View all <ChevronRight size={15} /></Link>
      </div>
      {failed ? <p role="alert" className="text-danger">Could not load the priority list.</p> :
        incidents.length ? <IncidentRows incidents={incidents} /> :
          <p className="py-5 text-sm text-muted">{stats.incidents.unacked ? "Activity changed. Check the full list." : "No incidents waiting for review."}</p>}
    </Card>
  );
}

function ActivityChart({ stats, view }: { stats: DashboardStats; view: View }) {
  const [days, setDays] = useState<7 | 30>(7);
  const compare = view === "overview" && days === 7 && stats.timeline.length >= 14;
  const dates = stats.timeline.slice(-days).map((d, i) => ({
    ...d, prior: compare ? stats.timeline.at(i - 14)?.count : undefined,
  }));
  const total = dates.reduce((sum, d) => sum + d.count, 0);
  return <Card className="dash-activity">
    <div className="dash-pair">
      <h2>Incident trend</h2>
      <Link to="/report" className="dash-link min-h-11 text-sm"><FileText size={16} /> Executive report</Link>
      <div className="dash-switch" role="group" aria-label="Chart period">
        {([7, 30] as const).map(n => <button key={n} aria-pressed={days === n} onClick={() => setDays(n)}>{n}D</button>)}
      </div>
    </div>
    {view === "triage" && <div className="my-2 grid grid-cols-3 gap-2 text-xs text-muted">
      {[[stats.incidents.last24h, "Last 24h"], [stats.incidents.last7d, "Last 7 days"], [stats.incidents.total, "All time"]].map(([n, label]) =>
        <div key={label}><b className="block text-xl text-foreground wrap-anywhere">{n}</b>{label}</div>)}
    </div>}
    <div className="mt-2 flex flex-wrap items-baseline gap-x-2">
      <strong className={view === "triage" ? "text-xs text-muted" : "text-3xl tracking-tight"}>{total}</strong>
      <span className="text-xs text-muted">incidents over {days} UTC days · today so far</span>
    </div>
    <div className="my-3 h-44 min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        <ComposedChart data={dates} margin={{ top: 6, right: 16, left: -20, bottom: 0 }}>
          <CartesianGrid vertical={false} stroke="var(--color-border)" strokeDasharray="3 4" />
          <XAxis dataKey="day" tickFormatter={(s: string) => s.slice(5)} minTickGap={14} tick={{ fontSize: 11, fill: "var(--color-muted)" }} tickLine={false} axisLine={false} />
          <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "var(--color-muted)" }} tickLine={false} axisLine={false} />
          <ChartTooltip cursor={{ fill: "var(--color-raised)" }} contentStyle={{ background: "var(--color-surface)", borderColor: "var(--color-border)" }} />
          {view === "triage" ?
            <Bar dataKey="count" name="Incidents" fill="var(--color-accent)" radius={[3,3,0,0]} maxBarSize={32} isAnimationActive={false} /> :
            <Area dataKey="count" name="Incidents" fill="var(--color-accent)" stroke="var(--color-accent)" fillOpacity={0.12} strokeWidth={3} dot={days === 7} isAnimationActive={false} />}
          {compare && <Line dataKey="prior" name="Prior week" stroke="var(--color-muted)" strokeDasharray="5 5" dot={false} isAnimationActive={false} />}
        </ComposedChart>
      </ResponsiveContainer>
    </div>
    {compare && <p className="text-xs text-muted">Dashed line · previous week</p>}
    <details className="text-xs">
      <summary className="cursor-pointer py-3 font-semibold text-accent">Daily totals</summary>
      <table className="w-full text-left">
        <thead><tr><th>Date (UTC)</th><th>Incidents</th>{compare && <th>Prior week</th>}</tr></thead>
        <tbody>{dates.slice().reverse().map(d => <tr key={d.day} className="border-t"><td className="py-2">{d.day}</td><td>{d.count}</td>{compare && <td>{d.prior}</td>}</tr>)}</tbody>
      </table>
    </details>
  </Card>;
}

function Metrics({ stats }: { stats: DashboardStats }) {
  const rows = [
    { name: "Needs review", value: stats.incidents.unacked, sub: `${stats.unackedBySeverity.critical} critical · ${stats.unackedBySeverity.high} high`, Icon: Inbox, to: "/incidents?acknowledged=false&view=incidents" },
    { name: "Last 24 hours", value: stats.incidents.last24h, sub: `${stats.incidents.last7d} in 7 days`, Icon: Activity, to: "/incidents" },
    { name: "Active tokens", value: stats.tokens.active, sub: `${stats.tokens.total} total`, Icon: Crosshair, to: "/tokens" },
    { name: "Online agents", value: `${stats.agents.online}/${stats.agents.total}`, sub: `${stats.agents.total - stats.agents.online} offline`, Icon: Server, to: "/agents" },
  ];
  return <Card className="dash-metrics">
    {rows.map(({ name, value, sub, Icon, to }) => <Link key={name} to={to}>
      <span className="dash-pair">{name}<Icon size={16} className="text-accent" /></span>
      <strong>{value}</strong><span>{sub}</span>
    </Link>)}
  </Card>;
}

function Inventory({ stats, channels }: { stats: DashboardStats; channels: AlertChannel[] }) {
  const enabled = channels.filter(c => c.enabled);
  const rows = [
    { label: "Active tokens", n: stats.tokens.active, total: stats.tokens.total, to: "/tokens" },
    { label: "Online agents", n: stats.agents.online, total: stats.agents.total, to: "/agents" },
    { label: "Enabled channels", n: enabled.length, total: channels.length, to: "/channels" },
  ];
  return <Card className="dash-inventory">
    {rows.map(({ label, n, total, to }) => <Link key={label} to={to}>
      <span className="dash-pair">{label}<b>{n} / {total}</b></span>
      <span className="mt-2 block h-1.5 overflow-hidden rounded bg-border"><span className="block h-full rounded bg-accent" style={{width: total ? `${100*n/total}%` : "0%"}} /></span>
    </Link>)}
    <Link to="/agents" className="dash-pair"><span>Pending deploys<br /><span className="text-xs text-muted">{stats.deployments.failed} failed all time</span></span><b>{stats.deployments.pending}</b></Link>
  </Card>;
}

function Fleet({ agents, stats }: { agents: AgentSummary[]; stats: DashboardStats }) {
  const { online, total } = stats.agents;
  const percent = total ? 100 * online / total : 0;
  const offline = agents.filter(a => a.status !== "online" && a.approval !== "pending").slice(0, 3);
  return <Card className="dash-fleet">
    <div className="dash-pair"><h2>Agent availability</h2><Link to="/agents" className="dash-link">Agents <ChevronRight size={15} /></Link></div>
    <div className="my-4 flex items-center justify-evenly gap-2">
      <div className="relative w-28 shrink-0">
        <svg viewBox="0 0 120 120" className="-rotate-90" aria-hidden="true">
          <circle cx="60" cy="60" r="52" fill="none" stroke="var(--color-border)" strokeWidth={10} />
          <circle cx="60" cy="60" r="52" fill="none" stroke="var(--color-accent)" strokeWidth={10} pathLength="100" strokeDasharray={`${percent} 100`} />
        </svg>
        <strong className="absolute inset-0 grid place-items-center text-xl">{total ? Math.round(percent) + "%" : "—"}</strong>
      </div>
      <div><b>{online} of {total} online</b><p className="text-sm text-muted">{total ? `${total - online} offline` : "No agents enrolled"}</p></div>
    </div>
    {offline.map(a => <Link key={a.id} to="/agents" className="dash-pair min-h-11 border-t text-sm">
      <span className="truncate"><InertText value={a.hostname} /></span><span className="text-warning">Offline</span>
    </Link>)}
  </Card>;
}

export function DashboardPage() {
  const [view, setView] = useState<View>(loadView);
  const { status, error: statusError } = useServerStatus();
  const { data, error, loading } = usePoll(async () => {
    const [stats, incidents, channels, agents] = await Promise.all([
      api.getStats(), api.listIncidents({ limit: "6" }), api.listChannels(), api.listAgentSummaries(),
    ]);
    const priority = await priorityIncidents(stats.unackedBySeverity).catch(() => null);
    return { stats, incidents, channels, agents, priority, updated: new Date() };
  });
  const stats = data?.stats;
  const leaderboard = (stats?.topTokens ?? []).filter(t => t.hitCount > 0)
    .map(t => ({ label: `${t.id} · ${t.type}`, count: t.hitCount, href: `/tokens?id=${encodeURIComponent(t.id)}` }));
  function choose(next: View) {
    setView(next);
    try { localStorage.setItem(VIEW_KEY, next); } catch { /* Storage is optional. */ }
  }

  return <section className="dashboard" data-view={view}>
    <header className="dash-heading">
      <div>
        <h1>Security Dashboard</h1>
        <p className="text-xs text-muted">
          {data && <>Updated <time dateTime={data.updated.toISOString()}>{data.updated.toLocaleTimeString()}</time></>}
          {status?.geoipEnabled && <Link to="/sources?view=map" className="dash-link ml-3"><Globe2 size={14} /> World map</Link>}
        </p>
      </div>
      <Link to="/report" className="dash-link min-h-11 text-sm"><FileText size={16} /> Executive report</Link>
      <div className="dash-switch" role="group" aria-label="Dashboard layout">
        {(["triage", "overview"] as const).map(v =>
          <button key={v} aria-pressed={view === v} onClick={() => choose(v)} className="capitalize">{v === "triage" ? "Triage" : "Overview"}</button>)}
      </div>
    </header>
    {(error || statusError) && <p role="alert" className="mb-4 text-sm text-danger">Refresh failed. Data may be stale. {error ?? statusError}</p>}
    {loading && <Skeleton className="h-72" />}
    {stats && data && <>
      <FirstDeployment agents={data.agents} channels={data.channels} gateway={status?.pipeline.gateway.state} />
      {status && (status.authOpenMode || status.pipeline.gateway.state === "silent" || status.pipeline.gateway.dropped > 0) &&
        <Link to="/settings" className="mb-4 flex min-h-11 items-center gap-2 rounded-lg bg-danger-dim p-3 text-sm text-danger">
          <ShieldAlert className="shrink-0" size={18} />
          {[status.authOpenMode && "Authentication disabled", status.pipeline.gateway.state === "silent" && "Gateway silent",
            status.pipeline.gateway.dropped > 0 && `${status.pipeline.gateway.dropped} gateway drops`].filter(Boolean).join(" · ")}
        </Link>}
      <div className="dash-layout">
        {view === "overview" && <Metrics stats={stats} />}
        <Review stats={stats} incidents={data.priority ?? []} failed={!data.priority} />
        {status && <AttentionCard status={status} channels={data.channels} agents={data.agents} stats={stats} />}
        {view === "overview" && <Fleet stats={stats} agents={data.agents} />}
        <ActivityChart stats={stats} view={view} />
        <Inventory stats={stats} channels={data.channels} />
      </div>
      <div className="dash-ranks">
        <BarList title="Top source IPs" description="Incidents · all time"
          rows={stats.topSourceIps.slice(0, 7).map(s => ({label: s.ip, count: s.count, href: `/incidents?source_ip=${encodeURIComponent(s.ip)}`}))} mono />
        <BarList title="Incidents by token type" description="All time"
          rows={stats.byType.slice(0, 7).map(t => ({label: t.type, count: t.count, href: `/incidents?type=${encodeURIComponent(t.type)}`}))} mono />
        <BarList title="Token leaderboard" description="Most-hit tokens · all time" rows={leaderboard} mono />
        <Card className="dash-latest p-4"><h2>Recent incidents</h2>
          {data.incidents.length ? <IncidentRows incidents={data.incidents} /> : <Empty text="No incidents yet." />}
        </Card>
        <BarList title="Severity" description="All incidents · all time"
          rows={SEVERITIES_HIGHEST_FIRST.map(s => ({ label: s, count: stats.bySeverity[s], href: `/incidents?severity=${s}` }))} />
      </div>
    </>}
    <nav className="dash-nav" aria-label="Dashboard shortcuts">
      <Link to="/incidents"><Inbox />Incidents</Link>
      <Link to="/tokens"><Layers />Tokens</Link>
      <Link to="/sources?view=map"><Globe2 />Sources</Link>
      <Link to="/agents"><Server />Agents</Link>
      <Link to="/channels"><RadioTower />Delivery</Link>
    </nav>
  </section>;
}
