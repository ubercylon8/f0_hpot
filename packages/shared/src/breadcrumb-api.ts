/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import { sensorKindSchema } from "./agent.js";
import {
  breadcrumbKindSchema,
  breadcrumbUsernameSchema,
  cloudProfileSchema,
  cloudBreadcrumbKindSchema,
  sensorBreadcrumbKindSchema,
} from "./breadcrumb.js";
import { cloudProviderSchema } from "./cloud.js";
import { HOST_PATH_MAX_CHARS } from "./host-path.js";
import { tokenIdSchema } from "./token.js";

/**
 * The breadcrumb routes' request and answer shapes (apps/api
 * routes/breadcrumbs.ts), for the console and MCP.
 *
 * States: `pending` (stored, not yet reported by the agent), `planted` (the
 * agent runs its planted file), `refused` (the agent could not plant or keep
 * it: its error), `retiring` (a removal was sent), `retired` (removed, or
 * nothing was there), `retire_refused` (the agent left the file: its error
 * says why), `orphaned` (the planting agent was removed: the file, if any,
 * stays on its host and no agent can remove it), `abandoned` (an operator
 * gave up a refused retirement: the file was left on the host, and the
 * breadcrumb's path and user name are free again).
 *
 * `retired`, `orphaned` and `abandoned` are final.
 */
export const breadcrumbStateSchema = z.enum([
  "pending",
  "planted",
  "refused",
  "retiring",
  "retired",
  "retire_refused",
  "orphaned",
  "abandoned",
]);
export type BreadcrumbState = z.infer<typeof breadcrumbStateSchema>;

/** The states a breadcrumb is delivered to its agent in; they count toward the agent's 64 sensors. */
export const DELIVERED_BREADCRUMB_STATES = ["pending", "planted", "refused"] as const satisfies readonly BreadcrumbState[];

/** The states an operator may retire a breadcrumb from. */
export const RETIRABLE_BREADCRUMB_STATES = [
  "pending",
  "planted",
  "refused",
  "retire_refused",
] as const satisfies readonly BreadcrumbState[];

/** The states a breadcrumb never leaves; its path and user name are free for another. */
export const FINAL_BREADCRUMB_STATES = ["retired", "orphaned", "abandoned"] as const satisfies readonly BreadcrumbState[];

/**
 * The states an operator may abandon a breadcrumb from: its retirement was
 * refused, or is not confirmed (`retiring`: an agent that never answers, an
 * older release or a host that is gone, would keep it there for ever).
 */
export const ABANDONABLE_BREADCRUMB_STATES = ["retiring", "retire_refused"] as const satisfies readonly BreadcrumbState[];

/**
 * The status of a breadcrumb's own reference token now. Reads of the planted
 * file are reported against it: when it is not `active` (paused or revoked:
 * the API answers the agent's report 404; `missing`, hard-deleted: 422
 * token_not_assigned) they are not recorded, and the breadcrumb is broken
 * as a tripwire, though its credential still leads to the target sensor.
 */
export const breadcrumbTokenStatusSchema = z.enum(["active", "paused", "revoked", "missing"]);
export type BreadcrumbTokenStatus = z.infer<typeof breadcrumbTokenStatusSchema>;

/**
 * A breadcrumb's user name as the API stores it: 3 to 32 of a-z, 0-9, `.`,
 * `_` and `-` (ASCII only, so no case or Unicode variant of a name can be
 * planted twice on one target). The plant request holds a given name to
 * this and to breadcrumbUsernameSchema both.
 */
export const BREADCRUMB_USERNAME_PATTERN = /^[a-z0-9._-]{3,32}$/;

/** A host name or a bracketed IPv6 address, as a breadcrumb names its target. */
export const breadcrumbTargetHostSchema = z
  .string()
  .max(253)
  .regex(/^(?:[A-Za-z0-9-]{1,63}\.)*[A-Za-z0-9-]{1,63}$|^\[[0-9A-Fa-f:.]{2,45}\]$/, "a host name or a bracketed IPv6 address");

const plantPath = z.string().min(1).max(4 * HOST_PATH_MAX_CHARS);

/**
 * A breadcrumb that points at a honeypot (a sensor kind). There is no
 * password field: the API generates it. `target` is a honeypot sensor of an
 * enrolled agent, by its token id. `username` defaults to a generated one;
 * `targetHost` to the target agent's host name.
 */
export const breadcrumbSensorPlantSchema = z.strictObject({
  kind: sensorBreadcrumbKindSchema,
  path: plantPath,
  target: z.strictObject({ agentId: z.string().min(1).max(64), tokenId: tokenIdSchema }),
  username: breadcrumbUsernameSchema
    .refine((u) => BREADCRUMB_USERNAME_PATTERN.test(u), "3 to 32 of a-z, 0-9, '.', '_' and '-'")
    .optional(),
  targetHost: breadcrumbTargetHostSchema.optional(),
});
export type BreadcrumbSensorPlant = z.infer<typeof breadcrumbSensorPlantSchema>;

/**
 * A breadcrumb that carries a cloud decoy's key (`aws_profile`,
 * `azure_profile`): no target, no password field. `cloudTokenId` is an armed
 * `aws_keys` or `azure_config` token that backs no other breadcrumb;
 * `profile`, the profile name in the file (never `default`: cloudProfileSchema),
 * defaults to a generated one.
 */
export const breadcrumbCloudPlantSchema = z.strictObject({
  kind: cloudBreadcrumbKindSchema,
  path: plantPath,
  cloudTokenId: tokenIdSchema,
  profile: cloudProfileSchema.optional(),
});
export type BreadcrumbCloudPlant = z.infer<typeof breadcrumbCloudPlantSchema>;

/** POST /api/v1/agents/:id/breadcrumbs: a sensor breadcrumb or a cloud one, told apart by `kind`. */
export const breadcrumbPlantSchema = z.union([breadcrumbSensorPlantSchema, breadcrumbCloudPlantSchema]);
export type BreadcrumbPlant = z.infer<typeof breadcrumbPlantSchema>;

/**
 * A breadcrumb as the API lists it: never its password, file, HMAC or key.
 * z.object: keys a later API adds are dropped when parsed.
 */
export const breadcrumbSchema = z.object({
  id: z.string(),
  /** The planting agent, and its host name when the breadcrumb was planted. */
  agentId: z.string(),
  hostname: z.string(),
  kind: breadcrumbKindSchema,
  path: z.string(),
  /** The breadcrumb's own reference token: its planted file's detections are incidents on it. */
  tokenId: z.string(),
  /** That token's status now: anything but `active` means reads of the file are not recorded. */
  tokenStatus: breadcrumbTokenStatusSchema,
  /** The user name it carries; for a cloud kind, the profile name in its file. */
  username: z.string(),
  /** The honeypot it points at; null for a cloud kind. */
  target: z
    .object({
      agentId: z.string(),
      /** The target agent's host name now; null when that agent is gone. */
      hostname: z.string().nullable(),
      tokenId: z.string(),
      kind: sensorKindSchema,
      host: z.string(),
      port: z.number().int(),
      /** Whether a sensor of the target agent carries the target token now. */
      present: z.boolean(),
    })
    .nullable(),
  /**
   * The cloud decoy whose key it carries; null for a sensor kind. `status`:
   * that cloud token's status now (`missing` once it is deleted, its secrets
   * with it); `armed` and `keyId`: its decoy now.
   */
  cloud: z
    .object({
      tokenId: z.string(),
      provider: cloudProviderSchema,
      status: breadcrumbTokenStatusSchema,
      armed: z.boolean(),
      keyId: z.string().nullable(),
    })
    .nullable(),
  state: breadcrumbStateSchema,
  /** The agent's error (refused, retire_refused) as it sent it, cleaned of control characters: text, never markup. */
  stateError: z.string().nullable(),
  stateAt: z.string().datetime().nullable(),
  plantedAt: z.string().datetime(),
  retiredAt: z.string().datetime().nullable(),
  /** The newest incident on the breadcrumb's own token (its file was read or touched). */
  lastAccessAt: z.string().datetime().nullable(),
});
export type Breadcrumb = z.infer<typeof breadcrumbSchema>;

export const breadcrumbListSchema = z.array(breadcrumbSchema);

/**
 * GET /api/v1/breadcrumbs/counts (read): how many breadcrumbs each agent
 * planted in the states asked, one row per agent that has any, by agent id:
 * the whole fleet in one answer (the console's warning before agents are
 * retired or rejected).
 */
export const breadcrumbAgentCountsSchema = z.array(
  z.object({ agentId: z.string(), count: z.number().int().positive() }),
);
export type BreadcrumbAgentCounts = z.infer<typeof breadcrumbAgentCountsSchema>;

/**
 * POST /api/v1/breadcrumbs/:id/abandon (agents:write; no body), allowed from
 * ABANDONABLE_BREADCRUMB_STATES only: the breadcrumb becomes `abandoned`,
 * final, and `note` says that its file was left on the host and why (the
 * refused retirement's error), or, from `retiring`, that it may still be
 * there (its removal was never confirmed).
 */
export const breadcrumbAbandonSchema = z.object({ breadcrumb: breadcrumbSchema, note: z.string() });
export type BreadcrumbAbandon = z.infer<typeof breadcrumbAbandonSchema>;

/**
 * POST /api/v1/breadcrumbs/:id/reveal: the password alone. For a cloud kind,
 * `password` is the cloud key's secret (the AWS secret access key, the Azure
 * client secret): the one credential its file carries.
 */
export const breadcrumbRevealSchema = z.strictObject({ password: z.string() });
export type BreadcrumbReveal = z.infer<typeof breadcrumbRevealSchema>;
