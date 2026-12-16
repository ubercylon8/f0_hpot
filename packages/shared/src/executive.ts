// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";
import type { Coverage } from "./coverage.js";
import type { DashboardStats } from "./stats.js";

const count = z.number().int().nonnegative();
export const executiveReportSchema = z.object({
  date: z.string(),
  trend: z.object({
    days: z.array(z.object({ day: z.string(), count })).length(28),
    weeks: z.array(z.object({ first: z.string(), last: z.string(), total: count })).length(4),
    change: z.number().int(),
  }),
  critical: count, high: count, open: count, active: count, online: count, enrolled: count,
  covered: count, catalog: count, hosts: count, hostsWithDecoy: count, missing: count,
  stale: count, pending: count, due: count,
}).strict();
export type ExecutiveReport = z.infer<typeof executiveReportSchema>;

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
export function executiveSnapshot(stats: DashboardStats, coverage: Coverage): ExecutiveReport {
  const trend = fullWeeks(stats.timeline, coverage.generatedAt);
  if (!trend) throw new Error("Incomplete daily series");
  return {
    date: new Date(coverage.generatedAt).toISOString().slice(0, 16).replace("T", " "),
    trend, critical: stats.unackedBySeverity.critical, high: stats.unackedBySeverity.high,
    open: stats.incidents.unacked, active: stats.tokens.active,
    online: stats.agents.online, enrolled: stats.agents.total,
    covered: coverage.techniques.filter(t => t.tokens + t.sensors > 0).length, catalog: coverage.techniques.length,
    hosts: coverage.hosts.total, hostsWithDecoy: coverage.hosts.withDecoy,
    missing: coverage.hosts.withoutTotal, stale: coverage.staleAgents,
    pending: coverage.pendingAgents, due: coverage.reviewDue.total,
  };
}
