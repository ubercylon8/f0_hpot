import { z } from "zod";
import type { IncidentSeverity } from "./incident.js";

/**
 * A count per severity. `satisfies` over the severity type: a level added to
 * the enum and missing here fails to compile.
 */
const severityCountsSchema = z.object({
  low: z.number(),
  medium: z.number(),
  high: z.number(),
  critical: z.number(),
} satisfies Record<IncidentSeverity, z.ZodNumber>);

/**
 * Dashboard aggregate rollups (GET /api/v1/stats). Server-computed so the
 * console renders KPIs and charts without scanning the full incident feed.
 */
export const dashboardStatsSchema = z.object({
  tokens: z.object({
    total: z.number(),
    active: z.number(),
    paused: z.number(),
    revoked: z.number(),
  }),
  incidents: z.object({
    total: z.number(),
    unacked: z.number(),
    last24h: z.number(),
    last7d: z.number(),
  }),
  agents: z.object({
    total: z.number(),
    /** lastSeenAt within 2x the configured agent poll interval. */
    online: z.number(),
  }),
  /** Daily incident counts, oldest first, zero-filled (30 entries). */
  timeline: z.array(z.object({ day: z.string(), count: z.number() })),
  bySeverity: severityCountsSchema,
  /** Unacknowledged incidents by severity — what triage should hit first. */
  unackedBySeverity: severityCountsSchema,
  /** Remote token deployments by status (failed is all-time). */
  deployments: z.object({
    pending: z.number(),
    failed: z.number(),
  }),
  byType: z.array(z.object({ type: z.string(), count: z.number() })),
  /** The most-hit tokens (at most 6), by incident count, then id; absent from an older API. */
  topTokens: z.array(z.object({ id: z.string(), type: z.string(), hitCount: z.number() })).max(6).optional(),
  topSourceIps: z.array(z.object({ ip: z.string(), count: z.number() })),
  /** Incident origin points for the world map (from GeoIP enrichment). */
  geoPoints: z.array(
    z.object({
      lat: z.number(),
      lon: z.number(),
      country: z.string().nullable(),
      count: z.number(),
    }),
  ),
  /** ISO country codes from GeoIP enrichment (empty when disabled). */
  byCountry: z.array(z.object({ country: z.string(), count: z.number() })),
});
export type DashboardStats = z.infer<typeof dashboardStatsSchema>;
