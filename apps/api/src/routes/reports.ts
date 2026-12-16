// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import type { FastifyInstance } from "fastify";
import { PDFDocument, StandardFonts, rgb } from "pdf-lib";
import { executiveSnapshot, type DashboardStats, type ExecutiveReport } from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import type { StatsCache } from "../stats-cache.js";
import { buildCoverage } from "../coverage.js";
import { dashboardStats } from "./stats.js";

export function registerReports(app: FastifyInstance, db: Db, cache: StatsCache<DashboardStats>, now: () => number) {
  // Expire both formats with the dashboard cache, including acknowledgement
  // invalidations. Never retain the sampled records in the exported data.
  let last: { stats: DashboardStats; report: ExecutiveReport; pdf?: Promise<Buffer> } | undefined;
  function snapshot() {
    const at = now();
    const stats = dashboardStats(db, cache, () => at);
    if (last?.stats === stats && last.report.date.startsWith(new Date(at).toISOString().slice(0, 10))) return last;
    if (stats.timeline.at(-1)?.day !== new Date(at).toISOString().slice(0, 10)) cache.clear();
    const current = dashboardStats(db, cache, () => at);
    last = { stats: current, report: executiveSnapshot(current, buildCoverage(db, at)) };
    return last;
  }
  app.get("/api/v1/reports/executive", { config: { permission: "read" } }, async (_, reply) => {
    reply.header("Cache-Control", "no-store");
    return snapshot().report;
  });
  app.get("/api/v1/reports/executive.pdf", { config: { permission: "read" } }, async (_, reply) => {
    const entry = snapshot();
    entry.pdf ??= renderPdf(entry.report).catch(err => { delete entry.pdf; throw err; });
    return reply.type("application/pdf").header("Cache-Control", "no-store")
      .header("Content-Disposition", `attachment; filename="f0-executive-${entry.report.date.slice(0, 10)}.pdf"`)
      .send(await entry.pdf);
  });
}

async function renderPdf(r: ExecutiveReport) {
  const doc = await PDFDocument.create();
  doc.setTitle("f0_hpot executive report");
  const page = doc.addPage([595, 842]);
  const font = await doc.embedFont(StandardFonts.Helvetica);
  const bold = await doc.embedFont(StandardFonts.HelveticaBold);
  const ink = rgb(.07, .13, .2), accent = rgb(0, .39, .36), muted = rgb(.28, .34, .4);
  const box = (x: number, y: number, width: number, height: number, color = rgb(.93, .95, .96)) =>
    page.drawRectangle({ x, y, width, height, color });
  const text = (s: string, x: number, y: number, size = 11, strong = false, color = ink) =>
    page.drawText(s, { x, y, size, font: strong ? bold : font, color });
  const num = (n: number) => n.toLocaleString("en-US");
  box(0, 739, 595, 103, ink);
  text("f0_hpot   /   EXECUTIVE REPORT", 40, 802, 10, true, rgb(.48, .91, .83));
  text("Deception coverage and activity", 40, 764, 23, true, rgb(1, 1, 1));
  text(`Snapshot taken ${r.date} UTC`, 40, 714, 10, false, muted);
  text("Awaiting review", 40, 674, 16, true);
  box(40, 590, 515, 68);
  [r.critical, r.high, r.open].forEach((n, i) => {
    text(num(n), 54 + i * 170, 624, 22, true);
    text(["Critical", "High", "All severities"][i]!, 54 + i * 170, 603);
  });
  text("Includes all retained unacknowledged incidents.", 40, 572, 10, false, muted);
  text("Incident volume", 40, 534, 16, true);
  text("Last 28 complete UTC days", 418, 534, 10, false, muted);
  const peak = Math.max(1, ...r.trend.weeks.map(w => w.total));
  r.trend.weeks.forEach((w, i) => {
    const y = 503 - i * 25;
    text(w.first + " to " + w.last, 40, y);
    box(200, y, 242, 9);
    box(200, y, 242 * w.total / peak, 9, accent);
    text(num(w.total), 458, y, 11, true);
  });
  text(`Latest week compared with the previous week    ${r.trend.change > 0 ? "+" : ""}${num(r.trend.change)} incidents`, 40, 399, 11, true, accent);
  text("Current coverage", 40, 355, 16, true);
  const ratio = (n: number, total: number) => total ? num(n) + " of " + num(total) : "No data";
  [
    ["Agents online", ratio(r.online, r.enrolled)],
    ["Approved hosts with a decoy", ratio(r.hostsWithDecoy, r.hosts)],
    ["Supported ATT&CK techniques covered", ratio(r.covered, r.catalog)],
    ["Active tokens", num(r.active)],
  ].forEach(([label, value], i) => {
    text(label!, 40, 326 - i * 24);
    text(value!, 370, 326 - i * 24, 11, true);
  });
  text("Operational follow-up", 40, 213, 16, true);
  [r.missing, r.stale, r.pending, r.due].forEach((n, i) => {
    text(["Hosts without coverage", "Agents unseen for 24 hours", "Pending approvals", "Tokens due for review"][i]!, 40, 185 - i * 23);
    text(num(n), 370, 185 - i * 23, 11, true);
  });
  box(40, 81, 515, 1);
  text("Based on retained records. Collection gaps and retention can reduce observed counts.", 40, 57, 10, false, muted);
  return Buffer.from(await doc.save());
}
