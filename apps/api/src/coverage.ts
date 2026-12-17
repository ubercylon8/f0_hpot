/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, eq, isNotNull, lte, sql } from "drizzle-orm";
import {
  ATTACK_TECHNIQUES,
  COVERAGE_AGENTS_MAX,
  COVERAGE_HOST_SAMPLE_MAX,
  COVERAGE_NETWORKS_MAX,
  COVERAGE_REVIEW_DUE_MAX,
  COVERAGE_STALE_MS,
  parseAddress,
  parseCidr,
  techniquesFor,
  type Coverage,
  type CoverageHost,
  type ParsedAddress,
  type TokenType,
} from "@f0/deception-shared";
import { isCloudTokenType } from "@f0/deception-tokens-core";
import type { Db } from "./db/index.js";
import { agentDeployments, agents, agentSensors, knownNetworks, tokens } from "./db/schema.js";
import { agentsWithPlantedBreadcrumbs } from "./breadcrumbs/store.js";
import { armedCloudTokenIds } from "./cloud/store.js";

/*
 * The coverage view (GET /api/v1/coverage, shape coverageSchema): which
 * ATT&CK techniques, hosts and known networks have a decoy. Built from a
 * fixed set of reads (COVERAGE_READS: one per table, one more for the
 * tokens due for review, the armed cloud keys and three operational aggregates), in one read transaction
 * so every count is of the same moment; everything else is done in memory.
 * No read is per agent or per token, so the number of statements never
 * grows with the estate. It never counts what would not raise an incident:
 *
 * - An agent counts when it is approved: a retired agent's row is gone, and
 *   a pending one is only counted (`pendingAgents`). An approved agent not
 *   seen for more than COVERAGE_STALE_MS (its last heartbeat, or its
 *   enrolment before one) is `stale`: its sensors, deployments and
 *   breadcrumbs cover nothing, as a stopped agent's or a dead host's would.
 * - A token covers while it is active (the API drops a paused or revoked
 *   token's events); an `aws_keys` or `azure_config` token only once its key
 *   is armed (cloud/store.ts): before that no key exists to be used; an
 *   `ad_account` token only through a winlog sensor that names it, since
 *   nothing else reports one (its matchTrigger matches nothing).
 * - A token "bound to an agent sensor" is one a sensor's config names
 *   (`token_id`, or a winlog sensor's `tokens`), enabled or not: it is
 *   counted with its sensor, never on its own.
 * - A sensor's techniques are its kind's and those of each covering token
 *   it names; a token's are its type's and, for `ad_account`, its kind's
 *   (techniquesFor).
 * - A sensor covers while it is enabled, its agent has not reported it
 *   `failed` (one with no state yet, just saved, still counts), its agent is
 *   not stale, and a token it reports against (a winlog sensor's accounts,
 *   any other's `token_id`) is active: ingest drops a paused or revoked
 *   token's events. One that covers nothing is still an enabled sensor
 *   (`agentsWithoutEnabledSensor`).
 * - A deployment counts once delivered (`done`) and while its token covers.
 * - An agent "has a decoy" with a covering sensor, such a deployment or a
 *   planted breadcrumb (breadcrumbs/store.ts): a pending one is not written
 *   yet, a refused one was not written, and the later states are withdrawn.
 * - An agent is in a known network when the address of its last heartbeat
 *   is inside it (NAT can hide the host's own network).
 */

/** The SQL statements one coverage view runs, whatever the estate's size. */
export const COVERAGE_READS = 11;

interface Tally {
  tokens: number;
  sensors: number;
  hosts: Set<string>;
}

interface EligibleAgent {
  agentId: string;
  hostname: string;
  lastSeenAt: string | null;
  /** Not seen within COVERAGE_STALE_MS: whatever it holds covers nothing. */
  stale: boolean;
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

/**
 * `bytes` with every bit past `prefix` cleared, keyed with its family and
 * prefix: an address's key equals that of the network of that prefix
 * holding it.
 */
function maskedKey(family: 4 | 6, bytes: Uint8Array, prefix: number): string {
  const out: number[] = [];
  for (let i = 0; i < bytes.length; i++) {
    const bits = Math.max(0, Math.min(8, prefix - i * 8));
    out.push((bytes[i] ?? 0) & (bits === 0 ? 0 : (0xff << (8 - bits)) & 0xff));
  }
  return `${family}/${prefix}/${out.join(".")}`;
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
        latest: sql<string | null>`(SELECT outcome || ':' || checked_at FROM token_checks
          WHERE token_id = tokens.id ORDER BY token_checks.id DESC LIMIT 1)`,
        variant: sql<unknown>`CASE WHEN json_valid(${tokens.config}) THEN CASE ${tokens.type}
          WHEN 'ad_account' THEN json_extract(${tokens.config}, '$.kind')
          WHEN 'audit_watch' THEN json_extract(${tokens.config}, '$.source') END END`,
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
        createdAt: agents.createdAt,
        lastSourceIp: agents.lastSourceIp,
      })
      .from(agents)
      .all();
    // 4. Every sensor: its kind, whether it runs (enabled, and the state its agent reported) and
    //    the tokens it names; never the rest of its config.
    const sensorRows = tx
      .select({
        agentId: agentSensors.agentId,
        kind: agentSensors.kind,
        enabled: agentSensors.enabled,
        state: agentSensors.state,
        tokenId: sql<string | null>`CASE WHEN json_valid(${agentSensors.config})
          AND json_type(${agentSensors.config}, '$.token_id') = 'text'
          THEN json_extract(${agentSensors.config}, '$.token_id') END`,
        // Only a winlog sensor's schema has `tokens` (its accounts).
        tokens: sql<string | null>`CASE WHEN ${agentSensors.kind} = 'winlog' AND json_valid(${agentSensors.config})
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
    // 6. The agents with a planted breadcrumb.
    const withBreadcrumb = agentsWithPlantedBreadcrumbs(tx);
    // 7. The known networks, in the order GET /known-networks lists them.
    const networkRows = tx
      .select({ id: knownNetworks.id, cidr: knownNetworks.cidr, label: knownNetworks.label })
      .from(knownNetworks)
      .orderBy(sql`${knownNetworks.label} COLLATE NOCASE`, asc(knownNetworks.label), asc(knownNetworks.cidr))
      .limit(COVERAGE_NETWORKS_MAX)
      .all();
    // 8. The cloud tokens with a key armed (cloud/store.ts), no secret.
    const armed = armedCloudTokenIds(tx);

    // Each (type, kind, sensor kind)'s technique ids, found once.
    const idsMemo = new Map<string, readonly string[]>();
    const idsFor = (tokenType: string | null, variant: unknown, sensorKind: string | null): readonly string[] => {
      const kind = typeof variant === "string" ? variant : null;
      const key = `${tokenType ?? ""}\n${kind ?? ""}\n${sensorKind ?? ""}`;
      let ids = idsMemo.get(key);
      if (ids === undefined) {
        ids = techniquesFor({ tokenType, adAccountKind: kind, watchSource: kind, sensorKind }).map((t) => t.id);
        idsMemo.set(key, ids);
      }
      return ids;
    };

    const tallies = new Map<string, Tally>();
    for (const id of Object.keys(ATTACK_TECHNIQUES)) tallies.set(id, { tokens: 0, sensors: 0, hosts: new Set() });
    const tally = (id: string): Tally | undefined => tallies.get(id);

    // `active`: its events are recorded (a sensor reporting against it works); `covers`: it
    // would also raise an incident of its own: a cloud token needs its key armed.
    const tokenById = new Map<string, { type: string; active: boolean; covers: boolean; variant: unknown }>();
    const validation = { active: 0, observed: 0, fixture: 0, blocked: 0, missed: 0, stale: 0, unchecked: 0 };
    let reviewDueTotal = 0;
    for (const t of tokenRows) {
      const active = t.status === "active";
      if (active) {
        validation.active++;
        const result = t.latest?.split(":", 1)[0];
        if (!result || !t.latest) validation.unchecked++;
        else if (Date.parse(t.latest.slice(result.length + 1)) < nowMs - 90 * 86400000) validation.stale++;
        else if (result === "observed" || result === "fixture" || result === "blocked" || result === "missed") validation[result]++;
        else validation.unchecked++;
      }
      // An audit rule alone says nothing about whether a feed reaches it.
      const covers = active && (!isCloudTokenType(t.type) || armed.has(t.id)) &&
        (t.type !== "audit_watch" || (t.latest?.startsWith("observed:") === true &&
          Date.parse(t.latest.slice("observed:".length)) >= nowMs - 90 * 86400000));
      tokenById.set(t.id, { type: t.type, active, covers, variant: t.variant });
      if (active && t.reviewAt !== null && t.reviewAt <= nowIso) reviewDueTotal++;
    }
    /**
     * The techniques of a covering token; an `ad_account` token's only when a winlog sensor
     * names it (`viaWinlog`): nothing else reports one.
     */
    const tokenTechniques = (id: string, viaWinlog: boolean): readonly string[] => {
      const t = tokenById.get(id);
      if (t === undefined || !t.covers || (t.type === "ad_account" && !viaWinlog)) return [];
      return idsFor(t.type, t.variant, null);
    };

    // Seen at or after this moment: not stale (ISO-8601 text compares in time order).
    const freshFrom = new Date(nowMs - COVERAGE_STALE_MS).toISOString();
    const eligible = new Map<string, EligibleAgent>();
    let pendingAgents = 0;
    let staleAgents = 0;
    for (const a of agentRows) {
      if (a.approval === "pending") pendingAgents++;
      if (a.approval !== "approved") continue;
      // Enrolment sets lastSeenAt; a row without one was last seen when it was made.
      const stale = (a.lastSeenAt ?? a.createdAt) < freshFrom;
      if (stale) staleAgents++;
      eligible.set(a.id, {
        agentId: a.id,
        hostname: a.hostname,
        lastSeenAt: a.lastSeenAt,
        stale,
        address: a.lastSourceIp === null ? null : parseAddress(a.lastSourceIp),
      });
    }
    /** Approved and not stale: what it holds can cover. */
    const live = (agentId: string): boolean => eligible.get(agentId)?.stale === false;

    const bound = new Set<string>();
    const withEnabledSensor = new Set<string>();
    const withCoveringSensor = new Set<string>();
    for (const s of sensorRows) {
      const accounts = namedTokens(s.tokens);
      const named = [...(s.tokenId === null ? [] : [s.tokenId]), ...accounts];
      for (const id of named) bound.add(id);
      if (!s.enabled || !eligible.has(s.agentId)) continue;
      withEnabledSensor.add(s.agentId);
      // A sensor its agent reports as failed is not running; a stale agent's sensors may not be.
      if (s.state === "failed" || !live(s.agentId)) continue;
      // The tokens its events are reported against: a winlog sensor's accounts, any other's
      // token_id. Ingest drops an event of a paused or revoked token, so with none active the
      // sensor covers nothing.
      const reporting = s.kind === "winlog" ? accounts : s.tokenId === null ? [] : [s.tokenId];
      if (!reporting.some((id) => tokenById.get(id)?.active === true)) continue;
      withCoveringSensor.add(s.agentId);
      const ids = new Set(idsFor(null, null, s.kind));
      for (const id of named) for (const technique of tokenTechniques(id, s.kind === "winlog")) ids.add(technique);
      for (const technique of ids) {
        const t = tally(technique);
        if (t === undefined) continue;
        t.sensors++;
        t.hosts.add(s.agentId);
      }
    }

    const withDeployment = new Set<string>();
    for (const d of deployedRows) {
      const token = tokenById.get(d.tokenId);
      if (!live(d.agentId) || token === undefined || !token.covers || token.type === "ad_account") continue;
      withDeployment.add(d.agentId);
      for (const technique of tokenTechniques(d.tokenId, false)) tally(technique)?.hosts.add(d.agentId);
    }

    for (const [id, t] of tokenById) {
      if (bound.has(id)) continue;
      for (const technique of tokenTechniques(id, false)) {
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
      withCoveringSensor.has(agentId) || withDeployment.has(agentId) || (withBreadcrumb.has(agentId) && live(agentId));
    const sorted = [...eligible.values()].sort(byHostname);
    const without = sorted.filter((a) => !hasDecoy(a.agentId));
    const noSensor = sorted.filter((a) => !withEnabledSensor.has(a.agentId));

    // Each network parsed once and found by its prefix and masked address; each agent's address
    // is masked once per prefix length in use, so the work grows with agents × prefix lengths,
    // never agents × networks. A stored cidr that does not parse (only a hand edit makes one)
    // holds no agent.
    const networkCounts = new Map<string, { agents: number; withDecoy: number }>();
    const networkByKey = new Map<string, { agents: number; withDecoy: number }>();
    const prefixes: Record<4 | 6, Set<number>> = { 4: new Set(), 6: new Set() };
    for (const n of networkRows) {
      const counts = { agents: 0, withDecoy: 0 };
      networkCounts.set(n.id, counts);
      const parsed = parseCidr(n.cidr);
      if (!parsed.ok) continue;
      prefixes[parsed.cidr.family].add(parsed.cidr.prefix);
      networkByKey.set(maskedKey(parsed.cidr.family, parsed.cidr.bytes, parsed.cidr.prefix), counts);
    }
    for (const a of eligible.values()) {
      if (a.address === null) continue;
      const decoy = hasDecoy(a.agentId);
      for (const prefix of prefixes[a.address.family]) {
        const counts = networkByKey.get(maskedKey(a.address.family, a.address.bytes, prefix));
        if (counts === undefined) continue;
        counts.agents++;
        if (decoy) counts.withDecoy++;
      }
    }
    const networks = networkRows.map((n) => {
      const counts = networkCounts.get(n.id);
      return { id: n.id, cidr: n.cidr, label: n.label, agents: counts?.agents ?? 0, agentsWithDecoy: counts?.withDecoy ?? 0 };
    });

    // Bound work independently of retention. Event clocks are untrusted.
    const activity = tx.get<{incidentSample:number; discovery:number; calls:number; delayMs:number|null}>(sql`
      WITH recent AS MATERIALIZED (
        SELECT token_id, seen_at, received_at, CASE WHEN json_valid(event)
          THEN json_extract(event,'$.detail.event') END AS stage
        FROM incidents WHERE rowid <= (SELECT max(rowid) FROM incidents) ORDER BY rowid DESC LIMIT 500
      )
      SELECT count(*) AS incidentSample,
        count(*) FILTER (WHERE tokens.type='mcp_config' AND stage IN ('initialize','tools_list')) AS discovery,
        count(*) FILTER (WHERE tokens.type='mcp_config' AND stage='tool_call') AS calls,
        cast(round(avg(CASE WHEN julianday(received_at) >= julianday(seen_at)
          THEN (julianday(received_at)-julianday(seen_at))*86400000 END)) AS INTEGER) AS delayMs
      FROM recent LEFT JOIN tokens ON tokens.id=recent.token_id`)!;
    const delivery = tx.get<{deliverySample:number; sent:number; dead:number}>(sql`
      SELECT count(*) AS deliverySample, count(*) FILTER (WHERE status='sent') AS sent,
        count(*) FILTER (WHERE status='dead') AS dead
      FROM (SELECT status FROM alert_deliveries WHERE rowid <= (SELECT max(rowid) FROM alert_deliveries) ORDER BY rowid DESC LIMIT 500)`)!;
    const files = tx.get<{activeFiles:number}>(sql`
      SELECT count(*) AS activeFiles FROM agent_deployments d JOIN tokens t ON t.id=d.token_id
      JOIN agents a ON a.id=d.agent_id WHERE d.status='done' AND t.status='active' AND d.note IS NULL`)!;
    return {
      generatedAt: nowIso,
      operations: { ...activity, ...delivery, ...files },
      validation,
      techniques,
      hosts: {
        total: eligible.size,
        withDecoy: eligible.size - without.length,
        without: without
          .slice(0, COVERAGE_AGENTS_MAX)
          .map((a) => ({ agentId: a.agentId, hostname: a.hostname, lastSeenAt: a.lastSeenAt, stale: a.stale })),
        withoutTotal: without.length,
      },
      agentsWithoutEnabledSensor: noSensor.slice(0, COVERAGE_AGENTS_MAX).map((a) => ({ agentId: a.agentId, hostname: a.hostname })),
      agentsWithoutEnabledSensorTotal: noSensor.length,
      pendingAgents,
      staleAgents,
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
