/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import { ATTACK_TECHNIQUES, attackTechniqueSchema } from "./attack.js";
import { tokenTypeSchema } from "./token.js";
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

const count = z.number().int().min(0);

export const coverageHostSchema = z.object({ agentId: z.string(), hostname: z.string() });
export type CoverageHost = z.infer<typeof coverageHostSchema>;

/** A technique of the table, covered or not, and what covers it. */
export const coverageTechniqueSchema = attackTechniqueSchema.extend({
  /** Active tokens, not bound to an agent sensor, whose type or kind maps to it. */
  tokens: count,
  /** Enabled sensors, on approved agents not retired, whose kind or token maps to it. */
  sensors: count,
  /** Distinct agents with such a sensor, or an active deployment of a mapped token. */
  hosts: count,
  hostSample: z.array(coverageHostSchema).max(COVERAGE_HOST_SAMPLE_MAX),
});
export type CoverageTechnique = z.infer<typeof coverageTechniqueSchema>;

/**
 * Approved agents not retired. One "has a decoy" when it has an enabled
 * sensor, a delivered token deployment or a live breadcrumb.
 */
export const coverageHostsSchema = z.object({
  total: count,
  withDecoy: count,
  /** Agents without a decoy; `lastSeenAt` is null before a first heartbeat. */
  without: z
    .array(coverageHostSchema.extend({ lastSeenAt: z.string().nullable() }))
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
  generatedAt: z.string().datetime(),
  /** Every technique of ATTACK_TECHNIQUES, covered or not. */
  techniques: z.array(coverageTechniqueSchema).max(Object.keys(ATTACK_TECHNIQUES).length),
  hosts: coverageHostsSchema,
  agentsWithoutEnabledSensor: z.array(coverageHostSchema).max(COVERAGE_AGENTS_MAX),
  agentsWithoutEnabledSensorTotal: count,
  /** Agents waiting for approval: a count only. */
  pendingAgents: count,
  networks: z.array(coverageNetworkSchema).max(COVERAGE_NETWORKS_MAX),
  reviewDue: coverageReviewDueSchema,
});
export type Coverage = z.infer<typeof coverageSchema>;
