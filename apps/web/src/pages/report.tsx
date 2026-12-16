// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowLeft, Printer, RefreshCw } from "lucide-react";
import { dashboardStatsSchema, type Coverage, type DashboardStats } from "@f0/deception-shared";
import { api } from "../api.js";
import { isCovered } from "@/lib/coverage";
import "./report.css";

const format = (value: number) => value.toLocaleString("en-US");
const dayLabel = (day: string) => new Date(day).toLocaleDateString("en-GB", {
  day: "numeric", month: "short", timeZone: "UTC",
});

// The statistics query starts partway through the first day. Today is also partial.
export function fullWeeks(timeline: DashboardStats["timeline"], generatedAt: string) {
  const midnight = Date.parse(generatedAt.slice(0, 10));
  if (timeline.length !== 30 || timeline.some(({day, count}, n) =>
    day !== new Date(midnight + (n - 29) * 86400000).toISOString().slice(0, 10) ||
    !Number.isSafeInteger(count) || count < 0)) return null;
  const days = timeline.slice(1, -1);
  const weeks = [0, 7, 14, 21].map(start => {
    const rows = days.slice(start, start + 7);
    return {
      first: rows[0]!.day, last: rows[6]!.day,
      total: rows.reduce((sum, row) => sum + row.count, 0),
    };
  });
  return { days, weeks, change: weeks[3]!.total - weeks[2]!.total };
}

// Copy aggregate values only. Never pass sampled hosts, tokens or geography to the document.
export function snapshot(stats: DashboardStats, coverage: Coverage) {
  const trend = fullWeeks(stats.timeline, coverage.generatedAt);
  if (!trend) throw new Error("Incomplete daily series");
  return {
    date: new Date(coverage.generatedAt).toISOString().slice(0, 16).replace("T", " "),
    trend, critical: stats.unackedBySeverity.critical, high: stats.unackedBySeverity.high,
    open: stats.incidents.unacked, active: stats.tokens.active,
    online: stats.agents.online, enrolled: stats.agents.total,
    covered: coverage.techniques.filter(isCovered).length, catalog: coverage.techniques.length,
    hosts: coverage.hosts.total, hostsWithDecoy: coverage.hosts.withDecoy,
    missing: coverage.hosts.withoutTotal, stale: coverage.staleAgents,
    pending: coverage.pendingAgents, due: coverage.reviewDue.total,
  };
}

type Report = ReturnType<typeof snapshot>;

function Sheet({ data: r }: { data: Report }) {
  const { days, weeks, change } = r.trend;
  const peak = Math.max(...days.map(d => d.count));
  const urgent = r.critical + r.high;
  const measures = [
    ["Agents online", r.online, r.enrolled],
    ["Approved hosts with a decoy", r.hostsWithDecoy, r.hosts],
    ["Supported ATT&CK techniques covered", r.covered, r.catalog],
  ] as const;
  return <article className="brief-sheet" aria-label="Executive report">
    <header><strong>f0_hpot</strong><span>Executive report</span></header>
    <h1>Deception coverage and activity</h1>
    <p>Snapshot taken {r.date} UTC</p>
    <section>
      <h2>Awaiting review</h2>
      <div className="brief-totals">
        {([["Critical", r.critical], ["High", r.high], ["All severities", r.open]] as const).map(([label, count]) =>
          <div key={label}><strong>{format(count)}</strong>{label}</div>)}
      </div>
      <p>{urgent ? "Review critical and high incidents first." : "No critical or high incidents await review."} Counts include all retained, unacknowledged incidents.</p>
    </section>
    <section>
      <h2>Incident volume</h2>
      <p>{days[0]!.day} to {days[27]!.day} · 28 complete UTC days</p>
      <h3>{format(weeks[3]!.total)} in 7 days · {change === 0 ? "same as prior week" : format(Math.abs(change)) + (change > 0 ? " more" : " fewer") + " than prior week"}</h3>
      <svg viewBox="0 0 560 72" role="img" aria-label={ "Daily incident counts. Peak " + format(peak) + " in a day." }>
        {days.map(({ count, day }, i) => {
          const height = peak ? 68 * count / peak : 0;
          return <rect key={day} x={i * 20 + 3} y={70 - height} width="14" height={height}
            fill={i < 21 ? "#8094aa" : "#00695e"}><title>{day} · {format(count)}</title></rect>;
        })}
        <path d="M0 71H560" stroke="#718499" />
      </svg>
      <div className="brief-weeks">
        {weeks.map(w => <div key={w.first}><span>{dayLabel(w.first)} – {dayLabel(w.last)}</span><strong>{format(w.total)}</strong></div>)}
      </div>
      <p>{peak ? <>Daily counts peaked at {format(peak)} on {dayLabel(days.find(d => d.count === peak)!.day)}. Each total covers one week.</> : "No incidents recorded in this period."}</p>
    </section>
    <section>
      <h2>Current coverage</h2>
      {measures.map(([label, numerator, denominator]) =>
        <div className="brief-measure" key={label}>
          <span>{label}</span><strong>{denominator ? format(numerator) + " of " + format(denominator) : "No data"}</strong>
          <svg preserveAspectRatio="none" viewBox="0 0 100 4" aria-hidden>
            <rect width="100" height="4" fill="#dce4ec" />
            <rect width={denominator ? 100 * numerator / denominator : 0} height="4" fill="#00695e" />
          </svg>
        </div>)}
      <p>{format(r.active)} active tokens. Coverage counts techniques mapped to active decoys in the supported catalog. Agent availability uses recent heartbeats.</p>
    </section>
    <section>
      <h2>Operational follow-up</h2>
      <dl className="brief-follow">
        {([["Hosts without coverage", r.missing], ["Agents unseen for 24h", r.stale],
          ["Pending approvals", r.pending], ["Tokens due for review", r.due]] as const).map(([label, count]) =>
          <div key={label}><dt>{label}</dt><dd>{format(count)}</dd></div>)}
      </dl>
      {r.stale > 0 && <p>Hosts without coverage include agents unseen for 24 hours.</p>}
    </section>
    <footer>Based on retained console records. Collection gaps and retention can reduce observed counts.</footer>
  </article>;
}

export function ReportPage() {
  const [version, setVersion] = useState(0);
  const [report, setReport] = useState<Report | null>();
  useEffect(() => {
    let live = true;
    Promise.all([api.getStats(), api.getCoverage()])
      .then(([stats, coverage]) => snapshot(dashboardStatsSchema.parse(stats), coverage))
      .then(data => { if (live) setReport(data); })
      .catch(() => { if (live) setReport(null); });
    return () => { live = false; };
  }, [version]);
  return <main className="brief">
    <nav aria-label="Report actions">
      <Link to="/"><ArrowLeft size={16} />Dashboard</Link>
      <button disabled={report === undefined} onClick={() => { setReport(undefined); setVersion(n => n + 1); }}><RefreshCw size={16} />Refresh</button>
      <button disabled={!report} onClick={() => window.print()}><Printer size={16} />Print / Save PDF</button>
    </nav>
    {report ? <Sheet data={report} /> : report === undefined
      ? <p role="status">Preparing report…</p>
      : <p role="alert">Could not load a complete snapshot. Refresh to try again.</p>}
    <aside>Choose Save as PDF in the print dialog. Turn off browser headers and footers to omit the console URL.</aside>
  </main>;
}
