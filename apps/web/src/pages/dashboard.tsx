import { Link } from "react-router-dom";
import { ComposableMap, Geographies, Geography, Marker } from "react-simple-maps";
import { numericToAlpha2 } from "i18n-iso-countries";
import geoData from "world-atlas/countries-110m.json";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip as ChartTooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Activity, Crosshair, DownloadCloud, Server, ShieldAlert, ShieldCheck, Siren } from "lucide-react";
import type { IncidentSeverity } from "@f0/deception-shared";
import { api, type AgentSummary, type AlertChannel, type DashboardStats, type Incident, type ServerStatus } from "../api.js";
import { usePoll } from "@/lib/use-poll";
import { useServerStatus } from "@/lib/server-status";
import { incidentSummary } from "@/lib/incident";
import { InertText } from "@/lib/inert-text";
import { SEVERITIES_HIGHEST_FIRST } from "@/lib/severity";
import { timeAgo } from "@/lib/time";
import { PageHeader } from "@/components/layout/PageHeader";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

const ACCENT = "var(--color-accent)";
const MUTED = "var(--color-faint)";
/**
 * Each severity's chart colour; a record, so a new level must be given one.
 * Critical and high share the danger tone (no new token): critical's slice
 * and dot are ringed in the foreground colour to tell them apart.
 */
const SEVERITY_FILL: Record<IncidentSeverity, string> = {
  critical: "var(--color-danger)",
  high: "var(--color-danger)",
  medium: "var(--color-warning)",
  low: "var(--color-info)",
};
const RINGED: ReadonlySet<IncidentSeverity> = new Set(["critical"]);

function Kpi({
  label,
  value,
  sub,
  icon: Icon,
  alert,
  to,
}: {
  label: string;
  value: string | number;
  sub?: string;
  icon: React.ComponentType<{ className?: string }>;
  alert?: boolean;
  to?: string;
}) {
  const card = (
    <Card className="flex h-full flex-col p-3 sm:p-4">
      <div className="flex items-center justify-between gap-2">
        <span
          className="wrap-anywhere text-[11px] font-medium uppercase tracking-wide text-faint"
          title={label}
        >
          {label}
        </span>
        <Icon className={cn("h-4 w-4 shrink-0", alert ? "text-danger" : "text-accent")} />
      </div>
      <div className={cn("mt-2 text-2xl font-semibold tracking-tight", alert && "text-danger")}>
        {value}
      </div>
      {/* Sub is always one line so every card has identical rhythm. */}
      <div className="mt-auto truncate pt-0.5 text-xs text-muted" title={sub}>
        {sub ?? "—"}
      </div>
    </Card>
  );
  if (!to) return card;
  return (
    <Link to={to} className="block h-full min-w-0 transition-transform hover:-translate-y-0.5">
      {card}
    </Link>
  );
}

/** "Act now" strip: unacked critical first, then open auth, failing
 *  channels, offline agents, pending deployments, high-severity unacked.
 *  All-clear when quiet. */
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
  if (stats.unackedBySeverity.critical > 0) {
    items.push({
      text: `${stats.unackedBySeverity.critical} critical incident(s) unacknowledged`,
      to: "/incidents?severity=critical",
      tone: "danger",
    });
  }
  if (status.authOpenMode) {
    items.push({ text: "API is in open mode — no authentication", to: "/settings", tone: "danger" });
  }
  // An agent enrolled under a token that holds it runs nothing until someone approves it.
  const waiting = agents.filter((a) => a.approval === "pending");
  if (waiting.length > 0) {
    items.push({ text: `${waiting.length} agent(s) waiting for approval`, to: "/agents", tone: "warn" });
  }
  const failing = channels.filter((c) => c.enabled && c.health.state === "failing");
  if (failing.length > 0) {
    items.push({ text: `${failing.length} alert channel(s) failing`, to: "/channels", tone: "warn" });
  }
  const { outbox, gateway } = status.pipeline;
  if ((outbox.oldestPendingAgeSec ?? 0) > 300) {
    items.push({
      text: `${outbox.pending} alert(s) queued for more than 5 minutes`,
      to: "/channels",
      tone: "warn",
    });
  }
  if (outbox.dead24h > 0) {
    items.push({
      text: `${outbox.dead24h} alert(s) expired in the last 24 hours`,
      to: "/channels",
      tone: "warn",
    });
  }
  if (gateway.state === "silent") {
    items.push({
      text: `gateway silent since ${gateway.lastSeenAt ? new Date(gateway.lastSeenAt).toLocaleTimeString() : "unknown"}`,
      to: "/settings",
      tone: "danger",
    });
  }
  if (gateway.dropped > 0) {
    items.push({
      text: `gateway dropped ${gateway.dropped} event(s)`,
      to: "/settings",
      tone: "danger",
    });
  }
  const legacy = channels.filter((c) => c.legacyBreakerDisabled && !c.enabled);
  if (legacy.length > 0) {
    items.push({
      text: `${legacy.length} channel(s) disabled by the old circuit breaker — re-enable`,
      to: "/channels",
      tone: "warn",
    });
  }
  const offline = agents.filter((a) => a.status !== "online");
  if (offline.length > 0) {
    items.push({ text: `${offline.length} agent(s) offline`, to: "/agents", tone: "warn" });
  }
  if (stats.deployments.pending > 0) {
    items.push({
      text: `${stats.deployments.pending} token deployment(s) pending`,
      to: "/agents",
      tone: "warn",
    });
  }
  if (stats.unackedBySeverity.high > 0) {
    items.push({
      text: `${stats.unackedBySeverity.high} high-severity incident(s) unacknowledged`,
      to: "/incidents?severity=high",
      tone: "danger",
    });
  }

  if (items.length === 0) {
    return (
      <Card className="border-accent/30 bg-accent-dim">
        <CardContent className="flex items-center gap-2 p-3 text-sm text-accent">
          <ShieldCheck className="h-4 w-4" />
          all clear — nothing needs attention
        </CardContent>
      </Card>
    );
  }
  return (
    <Card className="border-warning/40 bg-warning-dim">
      <CardContent className="flex flex-wrap items-center gap-x-5 gap-y-1.5 p-3">
        <span className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-warning">
          <ShieldAlert className="h-4 w-4" /> needs attention
        </span>
        {items.map((it) => (
          <Link
            key={it.text}
            to={it.to}
            className={cn(
              "text-sm underline-offset-4 hover:underline",
              it.tone === "danger" ? "text-danger" : "text-warning",
            )}
          >
            {it.text} →
          </Link>
        ))}
      </CardContent>
    </Card>
  );
}

function Timeline({ data }: { data: DashboardStats["timeline"] }) {
  const total = data.reduce((n, d) => n + d.count, 0);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Incidents — last 30 days</CardTitle>
        <CardDescription>{total} trigger events in the window</CardDescription>
      </CardHeader>
      <CardContent>
        {total === 0 ? (
          <Empty text="No incidents in the last 30 days." />
        ) : (
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data} margin={{ top: 4, right: 8, bottom: 0, left: -18 }}>
                <defs>
                  <linearGradient id="incidentFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={ACCENT} stopOpacity={0.35} />
                    <stop offset="100%" stopColor={ACCENT} stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="var(--color-border)" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="day"
                  tickFormatter={(d: string) => d.slice(5)}
                  tick={{ fill: MUTED, fontSize: 10 }}
                  tickLine={false}
                  axisLine={false}
                  interval={6}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: MUTED, fontSize: 10 }}
                  tickLine={false}
                  axisLine={false}
                />
                <ChartTooltip
                  contentStyle={{
                    background: "var(--color-overlay)",
                    border: "1px solid var(--color-border)",
                    borderRadius: 6,
                    fontSize: 12,
                  }}
                  labelStyle={{ color: "var(--color-muted)" }}
                  itemStyle={{ color: ACCENT }}
                />
                <Area
                  type="monotone"
                  dataKey="count"
                  stroke={ACCENT}
                  strokeWidth={1.5}
                  fill="url(#incidentFill)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function SeverityDonut({ bySeverity }: { bySeverity: DashboardStats["bySeverity"] }) {
  const rows = SEVERITIES_HIGHEST_FIRST
    .map((name) => ({ name, value: bySeverity[name] }))
    .filter((r) => r.value > 0);
  const total = rows.reduce((n, r) => n + r.value, 0);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Severity</CardTitle>
        <CardDescription>All-time incident mix</CardDescription>
      </CardHeader>
      <CardContent>
        {total === 0 ? (
          <Empty text="No incidents yet." />
        ) : (
          <div className="relative mx-auto h-44 w-44">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={rows}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={56}
                  outerRadius={78}
                  strokeWidth={0}
                >
                  {rows.map((r) => (
                    <Cell
                      key={r.name}
                      fill={SEVERITY_FILL[r.name]}
                      {...(RINGED.has(r.name) ? { stroke: "var(--color-foreground)", strokeWidth: 1.5 } : {})}
                    />
                  ))}
                </Pie>
                <ChartTooltip
                  contentStyle={{
                    background: "var(--color-overlay)",
                    border: "1px solid var(--color-border)",
                    borderRadius: 6,
                    fontSize: 12,
                  }}
                  itemStyle={{ color: "var(--color-foreground)" }}
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-2xl font-semibold">{total}</span>
              <span className="text-[10px] uppercase tracking-wider text-faint">total</span>
            </div>
          </div>
        )}
        {total > 0 && (
          <div className="mt-3 flex flex-wrap justify-center gap-x-4 gap-y-1">
            {SEVERITIES_HIGHEST_FIRST.map((s) => (
              <Link
                key={s}
                to={`/incidents?severity=${s}`}
                className="flex items-center gap-1.5 text-xs text-muted hover:text-accent"
              >
                <span
                  className={cn("h-2 w-2 rounded-full", RINGED.has(s) && "ring-1 ring-foreground")}
                  style={{ background: SEVERITY_FILL[s] }}
                />
                {s} {bySeverity[s]}
              </Link>
            ))}
          </div>
        )}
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
                      <Link className="hover:text-accent hover:underline" to={r.href}>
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

/** World map of incident origins, from GeoIP lat/lon enrichment.
 *  Auto-fits the frame to the current data extent (falls back to a
 *  full-world frame when there's little data); countries with hits are
 *  tinted; Antarctica is dropped to reclaim vertical space. */
const ANTARCTICA_ID = "010";

interface MapFrame {
  center: [number, number];
  scale: number;
}

const WORLD_FRAME: MapFrame = { center: [10, 45], scale: 140 };

function computeFrame(points: DashboardStats["geoPoints"]): MapFrame {
  if (points.length === 0) return WORLD_FRAME;
  const total = points.reduce((n, p) => n + p.count, 0);
  const cLat = points.reduce((n, p) => n + p.lat * p.count, 0) / total;
  const cLon = points.reduce((n, p) => n + p.lon * p.count, 0) / total;
  let deltaLon = 0;
  let deltaLat = 0;
  for (const p of points) {
    deltaLon = Math.max(deltaLon, Math.abs(p.lon - cLon));
    deltaLat = Math.max(deltaLat, Math.abs(p.lat - cLat));
  }
  // Full spans (clamped so tiny clusters don't over-zoom).
  deltaLon = Math.max(deltaLon * 2, 24);
  deltaLat = Math.max(deltaLat * 2, 18);
  // geoMercator: the world spans 2π·scale px wide, π·scale px tall.
  const scaleX = (800 * 360) / (2 * Math.PI * deltaLon);
  const scaleY = (450 * 180) / (Math.PI * deltaLat);
  const scale = Math.min(800, Math.max(WORLD_FRAME.scale, Math.min(scaleX, scaleY) * 0.85));
  return { center: [cLon, Math.max(-60, Math.min(70, cLat))], scale };
}

function GeoMapPanel({
  points,
  countries,
  geoipEnabled,
}: {
  points: DashboardStats["geoPoints"];
  countries: DashboardStats["byCountry"];
  geoipEnabled: boolean;
}) {
  const max = Math.max(1, ...points.map((p) => p.count));
  const hitCountries = new Set(points.map((p) => p.country).filter(Boolean));
  const frame = computeFrame(points);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Incident origins</CardTitle>
        <CardDescription>
          {geoipEnabled
            ? "source-IP geolocation"
            : "source-IP geolocation — set F0_GEOIP_DB on the API to enable"}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-2">
        <ComposableMap
          projection="geoMercator"
          projectionConfig={{ scale: frame.scale, center: frame.center }}
          className="h-52 w-full"
        >
          <Geographies geography={geoData}>
            {({ geographies }) =>
              geographies
                .filter((geo) => geo.id !== ANTARCTICA_ID)
                .map((geo) => {
                  const hit = hitCountries.has(numericToAlpha2(String(geo.id)) ?? "");
                  return (
                    <Geography
                      key={geo.rsmKey}
                      geography={geo}
                      fill={hit ? "var(--color-accent-dim)" : "var(--color-border-strong)"}
                      stroke={hit ? "var(--color-accent)" : "var(--color-border)"}
                      strokeOpacity={hit ? 0.5 : 1}
                      strokeWidth={hit ? 0.7 : 0.4}
                      style={{
                        default: { outline: "none" },
                        hover: { outline: "none", fill: "var(--color-muted)" },
                        pressed: { outline: "none" },
                      }}
                    />
                  );
                })
            }
          </Geographies>
          {points.map((p, i) => (
            <Marker key={i} coordinates={[p.lon, p.lat]}>
              <circle
                r={2.5 + (p.count / max) * 6}
                fill="var(--color-accent)"
                fillOpacity={0.85}
                stroke="var(--color-accent)"
                strokeOpacity={0.25}
                strokeWidth={5}
              >
                <title>{`${p.country ?? "unknown"}: ${p.count} incident(s)`}</title>
              </circle>
            </Marker>
          ))}
        </ComposableMap>
        {countries.length > 0 ? (
          <div className="flex flex-wrap gap-x-4 gap-y-1 pt-1">
            {countries.slice(0, 5).map((c) => (
              <span key={c.country} className="font-mono text-xs text-muted">
                <InertText value={c.country} /> <span className="text-accent">{c.count}</span>
              </span>
            ))}
          </div>
        ) : (
          <p className="text-xs text-faint">
            No geolocated incidents yet — markers appear here as enriched
            incidents arrive.
          </p>
        )}
      </CardContent>
    </Card>
  );
}

function RecentIncidents({ incidents }: { incidents: Incident[] }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Recent incidents</CardTitle>
        <CardDescription>Latest trigger events (15s refresh)</CardDescription>
      </CardHeader>
      <CardContent>
        {incidents.length === 0 ? (
          <Empty text="No incidents yet — plant some tokens." />
        ) : (
          <div className="space-y-2.5">
            {incidents.slice(0, 6).map((i) => {
              const { label, sourceIp } = incidentSummary(i);
              return (
                <Link
                  key={i.id}
                  to={`/incidents?expanded=${i.id}`}
                  className="flex items-center gap-3 text-xs transition-colors hover:text-accent"
                >
                  <SeverityBadge severity={i.severity} />
                  <span className="min-w-0 flex-1 truncate">
                    <InertText value={label} />
                  </span>
                  <span className="hidden font-mono text-muted sm:inline">
                    <InertText value={sourceIp} />
                  </span>
                  <span className="shrink-0 text-faint">{timeAgo(i.seenAt)}</span>
                </Link>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function DashboardPage() {
  const { data, error, loading } = usePoll(async () => {
    // The fleet as counts only (no sensor, no configuration), and the hit
    // leaderboard from the stats: no token list is read here. The server
    // status is the shell's (one GET /status for the console, every 30 s).
    const [stats, incidents, channels, agents] = await Promise.all([
      api.getStats(),
      api.listIncidents(),
      api.listChannels(),
      api.listAgentSummaries(),
    ]);
    return { stats, incidents, channels, agents };
  });
  const { status, error: statusError } = useServerStatus();

  if ((loading && !data) || (status === null && statusError === null)) {
    return (
      <section className="space-y-4">
        <PageHeader title="Security Dashboard" description="Posture across tokens, incidents, and fleet" />
        <div className="grid grid-cols-2 gap-4 md:grid-cols-6">
          {Array.from({ length: 6 }).map((_, i) => (
            <Skeleton key={i} className="h-24" />
          ))}
        </div>
        <Skeleton className="h-72" />
      </section>
    );
  }

  const stats = data?.stats;
  const incidents: Incident[] = data?.incidents ?? [];
  // The most-hit tokens, as the API counts them (GET /stats topTokens, at most 6); none from an older API.
  const leaderboard = (stats?.topTokens ?? [])
    .filter((t) => t.hitCount > 0)
    .map((t) => ({ label: `${t.id} · ${t.type}`, count: t.hitCount, href: `/tokens?id=${encodeURIComponent(t.id)}` }));

  return (
    <section className="space-y-4">
      <PageHeader title="Security Dashboard" description="Posture across tokens, incidents, and fleet" />
      {error && <p className="text-sm text-danger">{error}</p>}
      {statusError && status === null && <p className="text-sm text-danger">{statusError}</p>}
      {stats && data && status && (
        <>
          <AttentionCard
            status={status}
            channels={data.channels}
            agents={data.agents}
            stats={stats}
          />
          <div className="grid auto-rows-fr grid-cols-2 gap-3 sm:gap-4 md:grid-cols-3 2xl:grid-cols-6">
            <Kpi
              label="Unacknowledged"
              value={stats.incidents.unacked}
              sub={
                stats.unackedBySeverity.critical > 0
                  ? `${stats.unackedBySeverity.critical} critical`
                  : stats.unackedBySeverity.high > 0
                    ? `${stats.unackedBySeverity.high} high severity`
                    : "needs triage"
              }
              icon={ShieldAlert}
              alert={stats.incidents.unacked > 0}
              to="/incidents?acknowledged=false"
            />
            <Kpi
              label="Incidents 24h"
              value={stats.incidents.last24h}
              sub="last 24 hours"
              icon={Siren}
              to="/incidents"
            />
            <Kpi
              label="Incidents 7d"
              value={stats.incidents.last7d}
              sub="last 7 days"
              icon={Activity}
              to="/incidents"
            />
            <Kpi
              label="Pending deploys"
              value={stats.deployments.pending}
              sub={stats.deployments.failed > 0 ? `${stats.deployments.failed} failed` : "token deployments"}
              icon={DownloadCloud}
              alert={stats.deployments.failed > 0}
              to="/agents"
            />
            <Kpi
              label="Active tokens"
              value={stats.tokens.active}
              sub={`${stats.tokens.total} total`}
              icon={Crosshair}
              to="/tokens"
            />
            <Kpi
              label="Agents online"
              value={`${stats.agents.online}/${stats.agents.total}`}
              sub="honeypot fleet"
              icon={Server}
              to="/agents"
            />
          </div>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <div className="lg:col-span-2">
              <Timeline data={stats.timeline} />
            </div>
            <SeverityDonut bySeverity={stats.bySeverity} />
          </div>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <div className="lg:col-span-2">
              <GeoMapPanel points={stats.geoPoints} countries={stats.byCountry} geoipEnabled={status.geoipEnabled} />
            </div>
            <BarList
              title="Top source IPs"
              description="Most active origins"
              rows={stats.topSourceIps.slice(0, 7).map((s) => ({
                label: s.ip,
                count: s.count,
                // An agent reports its own source address: it is text, not a URL part.
                href: `/incidents?source_ip=${encodeURIComponent(s.ip)}`,
              }))}
              mono
            />
          </div>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <BarList
              title="Incidents by token type"
              description="All-time"
              rows={stats.byType.slice(0, 7).map((t) => ({
                label: t.type,
                count: t.count,
                href: `/incidents?type=${encodeURIComponent(t.type)}`,
              }))}
              mono
            />
            <BarList
              title="Token leaderboard"
              description="Most-hit tokens"
              rows={leaderboard}
              mono
            />
            <RecentIncidents incidents={incidents} />
          </div>
        </>
      )}
    </section>
  );
}
