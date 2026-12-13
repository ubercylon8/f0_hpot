/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, eq, isNotNull, lte, sql } from "drizzle-orm";
import {
  ATTACK_TECHNIQUES,
  cidrContains,
  COVERAGE_AGENTS_MAX,
  COVERAGE_HOST_SAMPLE_MAX,
  COVERAGE_NETWORKS_MAX,
  COVERAGE_REVIEW_DUE_MAX,
  parseAddress,
  parseCidr,
  techniquesFor,
  type Coverage,
  type CoverageHost,
  type ParsedAddress,
  type TokenType,
} from "@f0/deception-shared";
import type { Db } from "./db/index.js";
import { agentDeployments, agents, agentSensors, knownNetworks, tokens } from "./db/schema.js";
import { agentsWithLiveBreadcrumbs } from "./breadcrumbs/store.js";

/*
 * The coverage view (GET /api/v1/coverage, shape coverageSchema): which
 * ATT&CK techniques, hosts and known networks have a decoy. Built from a
 * fixed set of reads (COVERAGE_READS: one per table, and one more for the
 * tokens due for review), in one read transaction so every count is of the
 * same moment; everything else is done in memory. No read is per agent or
 * per token, so the number of statements never grows with the estate.
 *
 * - An agent counts when it is approved: a retired agent's row is gone, and
 *   a pending one is only counted (`pendingAgents`).
 * - A token "bound to an agent sensor" is one a sensor's config names
 *   (`token_id`, or a winlog sensor's `tokens`), enabled or not: it is
 *   counted with its sensor, never on its own.
 * - A sensor's techniques are its kind's and those of each active token it
 *   names; a token's are its type's and, for `ad_account`, its kind's
 *   (techniquesFor).
 * - A deployment counts once delivered (`done`) and while its token is
 *   active: the API drops a paused or revoked token's events.
 * - An agent "has a decoy" with an enabled sensor, such a deployment or a
 *   live breadcrumb (breadcrumbs/store.ts).
 * - An agent is in a known network when the address of its last heartbeat
 *   is inside it (NAT can hide the host's own network).
 */

/** The SQL statements one coverage view runs, whatever the estate's size. */
export const COVERAGE_READS = 7;

interface Tally {
  tokens: number;
  sensors: number;
  hosts: Set<string>;
}

interface EligibleAgent {
  agentId: string;
  hostname: string;
  lastSeenAt: string | null;
  address: ParsedAddress | null;
}

const byHostname = (a: CoverageHost, b: CoverageHost): number =>
  a.hostname < b.hostname ? -1 : a.hostname > b.hostname ? 1 : a.agentId < b.agentId ? -1 : a.agentId > b.agentId ? 1 : 0;

/** The token ids a winlog sensor's stored `tokens` (JSON text) names; nothing for anything else. */
function namedTokens(json: string | null): string[] {
  if (json === null) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    return [];
  }
  return Array.isArray(parsed) ? parsed.filter((t): t is string => typeof t === "string") : [];
}

export function buildCoverage(db: Db, nowMs: number): Coverage {
  const nowIso = new Date(nowMs).toISOString();
  return db.transaction((tx) => {
    // 1. Every token: what maps it, and whether it is due for review.
    const tokenRows = tx
      .select({
        id: tokens.id,
        type: tokens.type,
        status: tokens.status,
        reviewAt: tokens.reviewAt,
        adAccountKind: sql<unknown>`CASE WHEN ${tokens.type} = 'ad_account' AND json_valid(${tokens.config})
          THEN json_extract(${tokens.config}, '$.kind') END`,
      })
      .from(tokens)
      .all();
    // 2. The tokens due for review, oldest first (as GET /tokens?review=due: active, its date passed).
    const dueRows = tx
      .select({ id: tokens.id, type: tokens.type, memo: tokens.memo, owner: tokens.owner, reviewAt: tokens.reviewAt })
      .from(tokens)
      .where(and(eq(tokens.status, "active"), isNotNull(tokens.reviewAt), lte(tokens.reviewAt, nowIso)))
      .orderBy(asc(tokens.reviewAt), asc(tokens.id))
      .limit(COVERAGE_REVIEW_DUE_MAX)
      .all();
    // 3. Every agent.
    const agentRows = tx
      .select({
        id: agents.id,
        hostname: agents.hostname,
        approval: agents.approval,
        lastSeenAt: agents.lastSeenAt,
        lastSourceIp: agents.lastSourceIp,
      })
      .from(agents)
      .all();
    // 4. Every sensor: its kind, whether it runs and the tokens it names; never the rest of its config.
    const sensorRows = tx
      .select({
        agentId: agentSensors.agentId,
        kind: agentSensors.kind,
        enabled: agentSensors.enabled,
        tokenId: sql<string | null>`CASE WHEN json_valid(${agentSensors.config})
          AND json_type(${agentSensors.config}, '$.token_id') = 'text'
          THEN json_extract(${agentSensors.config}, '$.token_id') END`,
        tokens: sql<string | null>`CASE WHEN json_valid(${agentSensors.config})
          AND json_type(${agentSensors.config}, '$.tokens') = 'array'
          THEN json_extract(${agentSensors.config}, '$.tokens') END`,
      })
      .from(agentSensors)
      .all();
    // 5. The delivered deployments, once per agent and token.
    const deployedRows = tx
      .selectDistinct({ agentId: agentDeployments.agentId, tokenId: agentDeployments.tokenId })
      .from(agentDeployments)
      .where(eq(agentDeployments.status, "done"))
      .all();
    // 6. The agents with a live breadcrumb.
    const withBreadcrumb = agentsWithLiveBreadcrumbs(tx);
    // 7. The known networks, in the order GET /known-networks lists them.
    const networkRows = tx
      .select({ id: knownNetworks.id, cidr: knownNetworks.cidr, label: knownNetworks.label })
      .from(knownNetworks)
      .orderBy(sql`${knownNetworks.label} COLLATE NOCASE`, asc(knownNetworks.label), asc(knownNetworks.cidr))
      .limit(COVERAGE_NETWORKS_MAX)
      .all();

    // Each (type, kind, sensor kind)'s technique ids, found once.
    const idsMemo = new Map<string, readonly string[]>();
    const idsFor = (tokenType: string | null, adAccountKind: unknown, sensorKind: string | null): readonly string[] => {
      const kind = typeof adAccountKind === "string" ? adAccountKind : null;
      const key = `${tokenType ?? ""}\n${kind ?? ""}\n${sensorKind ?? ""}`;
      let ids = idsMemo.get(key);
      if (ids === undefined) {
        ids = techniquesFor({ tokenType, adAccountKind: kind, sensorKind }).map((t) => t.id);
        idsMemo.set(key, ids);
      }
      return ids;
    };

    const tallies = new Map<string, Tally>();
    for (const id of Object.keys(ATTACK_TECHNIQUES)) tallies.set(id, { tokens: 0, sensors: 0, hosts: new Set() });
    const tally = (id: string): Tally | undefined => tallies.get(id);

    const tokenById = new Map<string, { type: string; active: boolean; adAccountKind: unknown }>();
    let reviewDueTotal = 0;
    for (const t of tokenRows) {
      const active = t.status === "active";
      tokenById.set(t.id, { type: t.type, active, adAccountKind: t.adAccountKind });
      if (active && t.reviewAt !== null && t.reviewAt <= nowIso) reviewDueTotal++;
    }
    const activeTokenIds = (id: string): readonly string[] => {
      const t = tokenById.get(id);
      return t === undefined || !t.active ? [] : idsFor(t.type, t.adAccountKind, null);
    };

    const eligible = new Map<string, EligibleAgent>();
    let pendingAgents = 0;
    for (const a of agentRows) {
      if (a.approval === "pending") pendingAgents++;
      if (a.approval !== "approved") continue;
      eligible.set(a.id, {
        agentId: a.id,
        hostname: a.hostname,
        lastSeenAt: a.lastSeenAt,
        address: a.lastSourceIp === null ? null : parseAddress(a.lastSourceIp),
      });
    }

    const bound = new Set<string>();
    const withEnabledSensor = new Set<string>();
    for (const s of sensorRows) {
      const named = [...(s.tokenId === null ? [] : [s.tokenId]), ...namedTokens(s.tokens)];
      for (const id of named) bound.add(id);
      if (!s.enabled || !eligible.has(s.agentId)) continue;
      withEnabledSensor.add(s.agentId);
      const ids = new Set(idsFor(null, null, s.kind));
      for (const id of named) for (const technique of activeTokenIds(id)) ids.add(technique);
      for (const technique of ids) {
        const t = tally(technique);
        if (t === undefined) continue;
        t.sensors++;
        t.hosts.add(s.agentId);
      }
    }

    const withDeployment = new Set<string>();
    for (const d of deployedRows) {
      if (!eligible.has(d.agentId) || !tokenById.get(d.tokenId)?.active) continue;
      withDeployment.add(d.agentId);
      for (const technique of activeTokenIds(d.tokenId)) tally(technique)?.hosts.add(d.agentId);
    }

    for (const [id, t] of tokenById) {
      if (!t.active || bound.has(id)) continue;
      for (const technique of idsFor(t.type, t.adAccountKind, null)) {
        const entry = tally(technique);
        if (entry !== undefined) entry.tokens++;
      }
    }

    const host = (agentId: string): CoverageHost => ({ agentId, hostname: eligible.get(agentId)?.hostname ?? "" });
    const techniques = Object.entries(ATTACK_TECHNIQUES).map(([id, technique]) => {
      const t = tallies.get(id) ?? { tokens: 0, sensors: 0, hosts: new Set<string>() };
      return {
        id,
        name: technique.name,
        tactics: [...technique.tactics],
        tokens: t.tokens,
        sensors: t.sensors,
        hosts: t.hosts.size,
        hostSample: [...t.hosts].map(host).sort(byHostname).slice(0, COVERAGE_HOST_SAMPLE_MAX),
      };
    });

    const hasDecoy = (agentId: string) =>
      withEnabledSensor.has(agentId) || withDeployment.has(agentId) || withBreadcrumb.has(agentId);
    const sorted = [...eligible.values()].sort(byHostname);
    const without = sorted.filter((a) => !hasDecoy(a.agentId));
    const noSensor = sorted.filter((a) => !withEnabledSensor.has(a.agentId));

    const networks = networkRows.map((n) => {
      const parsed = parseCidr(n.cidr);
      let inside = 0;
      let insideWithDecoy = 0;
      // A stored cidr that does not parse (only a hand edit makes one) holds no agent.
      if (parsed.ok) {
        for (const a of eligible.values()) {
          if (a.address === null || !cidrContains(parsed.cidr, a.address)) continue;
          inside++;
          if (hasDecoy(a.agentId)) insideWithDecoy++;
        }
      }
      return { id: n.id, cidr: n.cidr, label: n.label, agents: inside, agentsWithDecoy: insideWithDecoy };
    });

    return {
      generatedAt: nowIso,
      techniques,
      hosts: {
        total: eligible.size,
        withDecoy: eligible.size - without.length,
        without: without
          .slice(0, COVERAGE_AGENTS_MAX)
          .map((a) => ({ agentId: a.agentId, hostname: a.hostname, lastSeenAt: a.lastSeenAt })),
        withoutTotal: without.length,
      },
      agentsWithoutEnabledSensor: noSensor.slice(0, COVERAGE_AGENTS_MAX).map((a) => ({ agentId: a.agentId, hostname: a.hostname })),
      agentsWithoutEnabledSensorTotal: noSensor.length,
      pendingAgents,
      networks,
      reviewDue: {
        total: reviewDueTotal,
        tokens: dueRows.map((t) => ({
          id: t.id,
          type: t.type as TokenType,
          memo: t.memo,
          owner: t.owner,
          reviewAt: t.reviewAt ?? "",
        })),
      },
    };
  });
}
