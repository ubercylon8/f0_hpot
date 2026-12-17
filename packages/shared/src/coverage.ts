/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import { ATTACK_TECHNIQUES, attackTechniqueSchema } from "./attack.js";
import { tokenTypeSchema, tokenIdSchema } from "./token.js";
import { MAX_KNOWN_NETWORKS } from "./triage.js";

/*
 * The coverage view (`GET /api/v1/coverage`): which ATT&CK techniques,
 * hosts and networks have a decoy. Every list is capped and carries a total
 * or a count, so the answer stays one bounded size on any estate.
 */

/** The most hosts one technique names as a sample. */
export const COVERAGE_HOST_SAMPLE_MAX = 20;
/** The most agents a list of agents (without a decoy, without an enabled sensor) names. */
export const COVERAGE_AGENTS_MAX = 200;
/** The most networks: every known network, which are capped already. */
export const COVERAGE_NETWORKS_MAX = MAX_KNOWN_NETWORKS;
/** The most tokens due for review the view names, oldest first. */
export const COVERAGE_REVIEW_DUE_MAX = 50;
/**
 * How long an agent may go unseen and still cover: past it, its sensors,
 * deployments and breadcrumbs count for nothing and it is listed `stale`.
 * A day, so a dead host stops claiming coverage and a short outage does not
 * make coverage flap; a host down for less than a day still shows covered.
 */
export const COVERAGE_STALE_MS = 24 * 60 * 60 * 1000;

const count = z.number().int().min(0);

export const coverageHostSchema = z.object({ agentId: z.string(), hostname: z.string() });
export type CoverageHost = z.infer<typeof coverageHostSchema>;

/*
 * What covers, in every count below:
 * - a token covers while it is active; an `aws_keys` or `azure_config` one
 *   only once its key is armed; an `ad_account` one only through an enabled
 *   `winlog` sensor that names it (nothing else reports it);
 * - a sensor covers while it is enabled, not reported `failed` by its agent
 *   (one with no state yet still counts), a token it reports against is
 *   active, and its agent is approved and seen within COVERAGE_STALE_MS;
 * - a token a sensor names, enabled or not, counts only with that sensor;
 * - an agent seen more than COVERAGE_STALE_MS ago covers nothing.
 */

/** A technique of the table, covered or not, and what covers it. */
export const coverageTechniqueSchema = attackTechniqueSchema.extend({
  /** Covering tokens, not named by an agent sensor, whose type or kind maps to it. */
  tokens: count,
  /** Covering sensors whose kind or covering token maps to it. */
  sensors: count,
  /** Distinct agents, seen within the last day, with such a sensor or a delivered deployment of a covering mapped token. */
  hosts: count,
  hostSample: z.array(coverageHostSchema).max(COVERAGE_HOST_SAMPLE_MAX),
});
export type CoverageTechnique = z.infer<typeof coverageTechniqueSchema>;

/**
 * Approved agents not retired. One "has a decoy" when it was seen within
 * COVERAGE_STALE_MS and has a covering sensor, a delivered deployment of a
 * covering token or a planted breadcrumb.
 */
export const coverageHostsSchema = z.object({
  total: count,
  withDecoy: count,
  /**
   * Agents without a decoy; `lastSeenAt` is null before a first heartbeat;
   * `stale`: not seen within COVERAGE_STALE_MS, so whatever it holds covers nothing.
   */
  without: z
    .array(coverageHostSchema.extend({ lastSeenAt: z.string().nullable(), stale: z.boolean() }))
    .max(COVERAGE_AGENTS_MAX),
  withoutTotal: count,
});
export type CoverageHosts = z.infer<typeof coverageHostsSchema>;

/** A known network, with the agents whose last heartbeat came from inside it. */
export const coverageNetworkSchema = z.object({
  id: z.string(),
  cidr: z.string(),
  label: z.string(),
  agents: count,
  agentsWithDecoy: count,
});
export type CoverageNetwork = z.infer<typeof coverageNetworkSchema>;

export const coverageReviewDueSchema = z.object({
  total: count,
  tokens: z
    .array(
      z.object({
        id: z.string(),
        type: tokenTypeSchema,
        memo: z.string().nullable(),
        owner: z.string().nullable(),
        reviewAt: z.string(),
      }),
    )
    .max(COVERAGE_REVIEW_DUE_MAX),
});
export type CoverageReviewDue = z.infer<typeof coverageReviewDueSchema>;

export const coverageSchema = z.object({
  operations: z.object({
    activeFiles: count, incidentSample: count, discovery: count, calls: count,
    delayMs: count.nullable(), deliverySample: count, sent: count, dead: count,
  }).optional(),
  generatedAt: z.string().datetime(),
  validation: z.object({
    active: count, observed: count, fixture: count, blocked: count, missed: count, stale: count, unchecked: count,
  }).optional(),
  /** Every technique of ATTACK_TECHNIQUES, covered or not. */
  techniques: z.array(coverageTechniqueSchema).max(Object.keys(ATTACK_TECHNIQUES).length),
  hosts: coverageHostsSchema,
  agentsWithoutEnabledSensor: z.array(coverageHostSchema).max(COVERAGE_AGENTS_MAX),
  agentsWithoutEnabledSensorTotal: count,
  /** Agents waiting for approval: a count only. */
  pendingAgents: count,
  /** Approved agents not seen within COVERAGE_STALE_MS: each is one of `hosts.withoutTotal`. */
  staleAgents: count,
  networks: z.array(coverageNetworkSchema).max(COVERAGE_NETWORKS_MAX),
  reviewDue: coverageReviewDueSchema,
});
export type Coverage = z.infer<typeof coverageSchema>;

/** Local collector checkpoint. Ignore private bookkeeping fields on import. */
export const collectorSnapshotSchema = z.object({
  id: tokenIdSchema,
  through: count.max(8640000000000000),
  lastSuccess: count.max(8640000000000000),
  seen: count,
  imported: count,
  duplicates: count,
});
