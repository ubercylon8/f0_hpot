import { and, desc, eq, gte, isNotNull, sql, type SQL } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import type { DashboardStats, IncidentSeverity } from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import { agentDeployments, agents, incidents, tokens } from "../db/schema.js";
import { isOnline } from "../agent-status.js";
import type { StatsCache } from "../stats-cache.js";

const DAY_MS = 86_400_000;
/** The most tokens `topTokens` lists (plan's call, decision 13). */
const TOP_TOKENS = 6;

/**
 * Dashboard rollups (shape lives in @f0/deception-shared). seenAt and
 * lastSeenAt are ISO-8601 strings, so cutoffs compare lexicographically.
 *
 * Computed at most once per STATS_CACHE_MS for every viewer (`cache`,
 * cleared by a critical ingest). Computed, each figure over the incidents
 * reads an index, never the table (perf-guards.test.ts checks the plans):
 * the counts by severity, by token and by source address from covering
 * indexes, the unacknowledged and the last 30 days from a range of one,
 * the countries and map points from the located incidents' partial index.
 * Those three still count every incident's index entry: their cost grows
 * with the table, at about a tenth of a table scan (docs/PERFORMANCE.md).
 */
export function registerStatsRoutes(app: FastifyInstance, db: Db, cache: StatsCache<DashboardStats>, clock: () => number = Date.now): void {
  // The route takes no filter: one normalised filter set, one cache key.
  app.get("/api/v1/stats", { config: { permission: "read" } }, async () => cache.get("", () => computeStats(db, clock())));
}

function computeStats(db: Db, now: number): DashboardStats {
  const cutoff = (ms: number) => new Date(now - ms).toISOString();

  const countWhere = (where?: SQL): number =>
    (where
      ? db
          .select({ count: sql<number>`count(*)` })
          .from(incidents)
          .where(where)
          .get()
      : db.select({ count: sql<number>`count(*)` }).from(incidents).get()
    )?.count ?? 0;

  const tokenRows = db
    .select({ status: tokens.status, count: sql<number>`count(*)` })
    .from(tokens)
    .groupBy(tokens.status)
    .all();
  const tokenCount = (status: string) =>
    tokenRows.find((r) => r.status === status)?.count ?? 0;

  // Fleet health: one shared definition of liveness (see agent-status.ts).
  const agentRows = db
    .select({ lastSeenAt: agents.lastSeenAt })
    .from(agents)
    .all();
  const online = agentRows.filter((a) => isOnline(a.lastSeenAt, now)).length;

  // 30-day incident timeline, zero-filled, oldest first.
  const dayRows = db
    .select({ day: sql<string>`date(seen_at)`, count: sql<number>`count(*)` })
    .from(incidents)
    .where(gte(incidents.seenAt, cutoff(29 * DAY_MS)))
    .groupBy(sql`date(seen_at)`)
    .all();
  const byDay = new Map(dayRows.map((r) => [r.day, r.count]));
  const timeline = Array.from({ length: 30 }, (_, i) => {
    const day = new Date(now - (29 - i) * DAY_MS).toISOString().slice(0, 10);
    return { day, count: byDay.get(day) ?? 0 };
  });

  // One count per severity, as a record over the type: a level added to
  // the enum and not counted here fails to compile.
  const bySeverity = (where?: SQL): Record<IncidentSeverity, number> => {
    const rows = db
      .select({ severity: incidents.severity, count: sql<number>`count(*)` })
      .from(incidents)
      .where(where)
      .groupBy(incidents.severity)
      .all();
    const n = (s: IncidentSeverity) => rows.find((r) => r.severity === s)?.count ?? 0;
    return { low: n("low"), medium: n("medium"), high: n("high"), critical: n("critical") };
  };

  const deploymentRows = db
    .select({ status: agentDeployments.status, count: sql<number>`count(*)` })
    .from(agentDeployments)
    .groupBy(agentDeployments.status)
    .all();
  const depCount = (s: string) =>
    deploymentRows.find((r) => r.status === s)?.count ?? 0;

  // Incidents per token, from one grouped pass over incidents_token_idx
  // (the token joined to each group, not to each incident): the counts
  // by token type and the leaderboard of the most hit tokens (ties by
  // id, so the list is the same at every poll).
  const perToken = db.all<{ id: string; type: string; hits: number }>(
    sql`SELECT t.id AS id, t.type AS type, c.n AS hits FROM (SELECT token_id, count(*) AS n FROM incidents GROUP BY token_id) AS c JOIN tokens AS t ON t.id = c.token_id`,
  );
  const typeCounts = new Map<string, number>();
  for (const r of perToken) typeCounts.set(r.type, (typeCounts.get(r.type) ?? 0) + r.hits);
  const byType = [...typeCounts]
    .map(([type, count]) => ({ type, count }))
    .sort((a, b) => b.count - a.count || (a.type < b.type ? -1 : a.type > b.type ? 1 : 0));
  const topTokens = [...perToken]
    .sort((a, b) => b.hits - a.hits || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    .slice(0, TOP_TOKENS)
    .map((r) => ({ id: r.id, type: r.type, hitCount: r.hits }));

  const topSourceIps = db
    .select({ ip: incidents.sourceIp, count: sql<number>`count(*)` })
    .from(incidents)
    .where(isNotNull(incidents.sourceIp))
    .groupBy(incidents.sourceIp)
    .orderBy(desc(sql`count(*)`))
    .limit(10)
    .all()
    .filter((r): r is { ip: string; count: number } => r.ip !== null);

  // The stored country (incident-country.ts), from the located incidents' index.
  const byCountry = db
    .select({ country: sql<string>`${incidents.country}`, count: sql<number>`count(*)` })
    .from(incidents)
    .where(and(isNotNull(incidents.geo), isNotNull(incidents.country)))
    .groupBy(incidents.country)
    .orderBy(desc(sql`count(*)`), incidents.country)
    .limit(10)
    .all();

  // Map points: incident counts at enriched coordinates, the located
  // incidents read through their partial index (none without GeoIP).
  const country = sql<string | null>`json_extract(geo, '$.country')`;
  const geoPoints = db
    .select({
      lat: sql<number>`json_extract(geo, '$.lat')`,
      lon: sql<number>`json_extract(geo, '$.lon')`,
      country,
      count: sql<number>`count(*)`,
    })
    .from(incidents)
    .where(and(isNotNull(incidents.geo), sql`json_extract(geo, '$.lat') IS NOT NULL`))
    .groupBy(
      sql`json_extract(geo, '$.lat')`,
      sql`json_extract(geo, '$.lon')`,
      country,
    )
    .all();

  const stats: DashboardStats = {
    tokens: {
      total: tokenRows.reduce((n, r) => n + r.count, 0),
      active: tokenCount("active"),
      paused: tokenCount("paused"),
      revoked: tokenCount("revoked"),
    },
    incidents: {
      total: countWhere(),
      unacked: countWhere(eq(incidents.acknowledged, false)),
      last24h: countWhere(gte(incidents.seenAt, cutoff(DAY_MS))),
      last7d: countWhere(gte(incidents.seenAt, cutoff(7 * DAY_MS))),
    },
    agents: { total: agentRows.length, online },
    timeline,
    bySeverity: bySeverity(),
    unackedBySeverity: bySeverity(eq(incidents.acknowledged, false)),
    deployments: { pending: depCount("pending"), failed: depCount("failed") },
    byType,
    topTokens,
    topSourceIps,
    geoPoints: geoPoints.map((p) => ({
      lat: p.lat,
      lon: p.lon,
      country: p.country,
      count: p.count,
    })),
    byCountry,
  };
  return stats;
}
