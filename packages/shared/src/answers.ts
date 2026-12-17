/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import { agentApprovalSchema, agentInfoSchema, alertChannelKindSchema } from "./agent.js";
import { alertChannelFilterSchema, alertKindSchema, channelHealthSchema, deliveryStatusSchema, pipelineStatusSchema } from "./alert.js";
import { agentGroupSchema, agentSummarySchema, enrollApprovalSchema } from "./fleet.js";
import { incidentSchema, incidentSeveritySchema } from "./incident.js";
import { retentionStatusSchema, roleSchema, secretsAtRestSchema } from "./security.js";
import { tokenTypeSchema } from "./token.js";
import { tokenListPageSchema, tokenListRowSchema } from "./token-meta.js";

/**
 * The answers of the API's routes that no topical file describes: what the
 * handlers send, as the OpenAPI registry (apps/api/src/openapi/registry.ts)
 * documents it and the answer check holds every API test to. Composed from
 * the topical files, like api.ts, and imported by nothing else in this
 * package, so no import cycle can form through it.
 *
 * Every answer is an open `z.object`: a field a later release adds breaks
 * no client and no check. Every field the console or MCP reads is named.
 */

const isoTime = z.string().datetime();

/** `{ ok: true }`: a change made, with nothing more to say. */
export const okAnswerSchema = z.object({ ok: z.literal(true) });

/** A bulk change: `updated` counts the rows this call changed. */
export const okUpdatedAnswerSchema = okAnswerSchema.extend({ updated: z.number().int().min(0) });

// ---- tokens ------------------------------------------------------------------

/**
 * GET /api/v1/tokens: with no query parameter, the bare array of the
 * newest tokens older consoles and MCP read; with any, a page.
 */
export const tokenListAnswerSchema = z.union([z.array(tokenListRowSchema), tokenListPageSchema]);

/** DELETE /api/v1/tokens/:id: `deleted: "hard"` when the token and its history were deleted, absent when it was revoked. */
export const tokenDeleteAnswerSchema = okAnswerSchema.extend({ deleted: z.literal("hard").optional() });

/** POST /api/v1/tokens/:id/image: the picture's size in bytes. */
export const tokenImageAnswerSchema = okAnswerSchema.extend({ size: z.number().int().min(1) });

/** GET /api/v1/tokens/:id/internal-config (the gateway): an active token's type and config. */
export const tokenInternalConfigSchema = z.object({ type: tokenTypeSchema, config: z.record(z.string(), z.unknown()) });

// ---- incidents ------------------------------------------------------------------

/** Where an incident's source address is, from the GeoIP database (F0_GEOIP_DB). */
export const geoInfoSchema = z.object({
  country: z.string().optional(),
  countryName: z.string().optional(),
  city: z.string().optional(),
  asn: z.number().optional(),
  org: z.string().optional(),
  lat: z.number().optional(),
  lon: z.number().optional(),
});
export type GeoInfo = z.infer<typeof geoInfoSchema>;

/** The stored columns every incident row answers beside incidentSchema's. */
const incidentColumns = {
  /** When the API took it in; null on a row from before. */
  receivedAt: z.string().nullable(),
  sourceIp: z.string().nullable(),
  geo: geoInfoSchema.nullable(),
  notes: z.string().nullable(),
};

/** A row of GET /api/v1/incidents. */
export const incidentRowSchema = incidentSchema.extend(incidentColumns);
export type IncidentRow = z.infer<typeof incidentRowSchema>;

/**
 * A page of GET /api/v1/incidents (`paged=true` or a `cursor`): the rows,
 * and `nextCursor` for the page after them, absent on the last page.
 */
export const incidentListPageSchema = z.object({
  incidents: z.array(incidentRowSchema),
  nextCursor: z.string().optional(),
});
export type IncidentListPage = z.infer<typeof incidentListPageSchema>;

/** GET /api/v1/incidents: the bare array older clients read, or a page when one was asked for. */
export const incidentListAnswerSchema = z.union([z.array(incidentRowSchema), incidentListPageSchema]);

/**
 * One delivery of an alert about an incident (its own, or a digest naming
 * it), as GET /api/v1/incidents/:id lists them: never the payload.
 */
export const incidentAlertDeliverySchema = z.object({
  channelId: z.string(),
  channelLabel: z.string(),
  channelKind: z.string(),
  kind: alertKindSchema,
  status: deliveryStatusSchema,
  attempts: z.number().int().min(0),
  sentAt: z.string().nullable(),
  lastError: z.string().nullable(),
  nextAttemptAt: z.string().nullable(),
});

/** GET /api/v1/incidents/:id: the row, whether the throttle held its alert back, and its deliveries. */
export const incidentDetailSchema = incidentRowSchema.extend({
  throttled: z.boolean(),
  alerts: z.array(incidentAlertDeliverySchema),
});
export type IncidentDetail = z.infer<typeof incidentDetailSchema>;

/** A row of GET /api/v1/tokens/:id/incidents: the stored incident, without its token's type or its suppression's reason. */
export const tokenIncidentRowSchema = incidentSchema.omit({ tokenType: true }).extend({
  ...incidentColumns,
  throttled: z.boolean(),
  eventId: z.string().nullable(),
});

/** POST /api/v1/incidents, 201: the incident recorded. */
export const incidentCreatedSchema = z.object({ id: z.string() });

/** POST /api/v1/incidents, 200: the (tokenId, eventId) was seen before; nothing was recorded. */
export const incidentDuplicateSchema = z.object({ id: z.string(), duplicate: z.literal(true) });

/**
 * Why POST /api/v1/incidents/batch took no incident from an event:
 * `invalid`, it does not parse (POST /incidents: 400); `too_large`, it is
 * larger than POST /incidents takes, 128 KiB as JSON (413 there);
 * `unknown_token`, no active token has its id, and `no_match`, the token's
 * rules do not take it (both 404 there); `internal`, ingesting it failed,
 * and nothing of it was written (500 there). All but `internal` are final;
 * an `internal` event may be sent again.
 */
export const incidentBatchRejectionSchema = z.enum(["invalid", "too_large", "unknown_token", "no_match", "internal"]);
export type IncidentBatchRejection = z.infer<typeof incidentBatchRejectionSchema>;

/** One event's outcome in a batch: what POST /api/v1/incidents would have answered for it alone. */
export const incidentBatchResultSchema = z.discriminatedUnion("status", [
  /** Recorded (201 there): the incident and the severity it was recorded with. */
  z.object({ status: z.literal("recorded"), incidentId: z.string(), severity: incidentSeveritySchema }),
  /** Its (tokenId, eventId) was recorded before, maybe earlier in this batch (200 there); nothing was recorded. */
  z.object({ status: z.literal("duplicate"), incidentId: z.string() }),
  z.object({ status: z.literal("rejected"), code: incidentBatchRejectionSchema }),
]);
export type IncidentBatchResult = z.infer<typeof incidentBatchResultSchema>;

/** POST /api/v1/incidents/batch, 200: one result per event, in the order sent. */
export const incidentBatchAnswerSchema = z.object({ results: z.array(incidentBatchResultSchema) });

/** POST /api/v1/incident-groups/:id/ack. */
export const incidentGroupAckAnswerSchema = okAnswerSchema.extend({
  /** The incidents this call acknowledged. */
  acknowledged: z.number().int().min(0),
  /** The group's incidents still unacknowledged after it. */
  unacknowledgedCount: z.number().int().min(0),
});

/** POST /api/v1/incident-groups/bulk-ack: the incidents this call acknowledged. */
export const incidentGroupBulkAckAnswerSchema = okAnswerSchema.extend({ acknowledged: z.number().int().min(0) });

// ---- alert channels and deliveries ------------------------------------------------

/**
 * A row of GET /api/v1/alert-channels. Secrets in `config` are the mask; a
 * `url` is its origin alone to a caller without channels:write; a webhook's
 * config carries `signing`. `storedSecretError` is set when a sealed field
 * did not open (that field is then null).
 */
export const alertChannelRowSchema = z.object({
  id: z.string(),
  kind: alertChannelKindSchema,
  label: z.string(),
  enabled: z.boolean(),
  failureCount: z.number().int().min(0),
  createdAt: z.string(),
  config: z.record(z.string(), z.unknown()),
  // The request's own strict shape, so it alone of the answer's objects is documented closed
  // (additionalProperties: false; build.ts's openObject opens only non-strict objects): a stored
  // filter passed this schema when it was written, so it holds no other key, and a key added
  // later is added here too.
  filter: alertChannelFilterSchema.nullable(),
  throttle: z.boolean(),
  health: channelHealthSchema,
  legacyBreakerDisabled: z.boolean(),
  storedSecretError: z.string().optional(),
});
export type AlertChannelRow = z.infer<typeof alertChannelRowSchema>;

/** POST /api/v1/alert-channels, 201: the new channel's id. */
export const alertChannelCreatedSchema = z.object({ id: z.string() });

/** A row of GET /api/v1/alert-channels/:id/deliveries: never the alert's payload. */
export const alertDeliveryRowSchema = z.object({
  id: z.string(),
  alertId: z.string(),
  incidentId: z.string().nullable(),
  kind: alertKindSchema,
  severity: incidentSeveritySchema,
  status: deliveryStatusSchema,
  attempts: z.number().int().min(0),
  lastError: z.string().nullable(),
  createdAt: z.string(),
  sentAt: z.string().nullable(),
  nextAttemptAt: z.string().nullable(),
});

// ---- agents ------------------------------------------------------------------------

/** POST /api/v1/agent/enroll (201 a new agent, 200 a re-enrolment): its id and key, shown once, and whether it waits for approval. */
export const agentEnrolledSchema = z.object({
  agent_id: z.string(),
  agent_key: z.string(),
  approval: agentApprovalSchema,
});

/**
 * POST /api/v1/agent/heartbeat: what the agent runs, writes and removes. A
 * pending agent is answered empty lists and `approval: "pending"`. Sensor
 * configs carry the decoy files' bytes; a deployment its payload (base64),
 * null for a shortcut.
 */
export const agentHeartbeatAnswerSchema = z.object({
  poll_interval_seconds: z.number().int().min(1),
  sensors: z.array(z.object({ id: z.string(), kind: z.string(), enabled: z.boolean(), config: z.unknown() })),
  deployments: z.array(
    z.object({
      id: z.string(),
      kind: z.enum(["file", "shortcut"]),
      targetDir: z.string(),
      filename: z.string(),
      url: z.string().nullable(),
      payload: z.string().nullable(),
    }),
  ),
  removals: z.array(z.object({ id: z.string(), path: z.string() })),
  approval: agentApprovalSchema,
});

/** POST /api/v1/agents/:id/reenroll: until when an enrollment under its host name may replace its key. */
export const agentReenrollAnswerSchema = z.object({ reenrollUntil: isoTime });

/** POST /api/v1/agents/:id/approve. */
export const agentApproveAnswerSchema = okAnswerSchema.extend({ approval: z.literal("approved") });

/**
 * DELETE /api/v1/agents/:id and POST /api/v1/agents/:id/reject: when the
 * agent had planted breadcrumbs, how many are now orphaned and what to do.
 */
export const agentRetireAnswerSchema = okAnswerSchema.extend({
  breadcrumbsOrphaned: z.number().int().min(1).optional(),
  note: z.string().optional(),
});

/** GET /api/v1/agent-bootstrap: the enrollment token for the add-agent one-liner (null when none is set), and the approval mode. */
export const agentBootstrapSchema = z.object({ enrollmentToken: z.string().nullable(), approval: enrollApprovalSchema });

/**
 * GET /api/v1/agents: `view=full` (the default) answers agentInfoSchema
 * rows, `view=summary` agentSummarySchema rows.
 */
export const agentListAnswerSchema = z.union([z.array(agentInfoSchema), z.array(agentSummarySchema)]);

/** PUT /api/v1/agents/:id/sensors: the agent's sensors version after the save. */
export const agentSensorsSavedSchema = okAnswerSchema.extend({ sensorsVersion: z.number().int().min(0) });

/** A deployment's own fields, as POST /api/v1/agents/:id/deploy answers and GET .../deployments lists them. */
const deploymentFields = {
  id: z.string(),
  kind: z.enum(["file", "shortcut"]),
  filename: z.string(),
  url: z.string().nullable(),
};

/** POST /api/v1/agents/:id/deploy, 201: the deployment queued, with its payload (base64; null for a shortcut). */
export const agentDeployAnswerSchema = z.object({
  ...deploymentFields,
  payload: z.string().nullable(),
  status: z.literal("pending"),
});

/** A row of GET /api/v1/agents/:id/deployments (the newest 50). */
export const agentDeploymentRowSchema = z.object({
  ...deploymentFields,
  tokenId: z.string(),
  targetDir: z.string(),
  status: z.enum(["pending", "done", "failed", "retiring", "retired", "retire_refused"]),
  error: z.string().nullable(),
  note: z.string().nullable(),
  createdAt: z.string(),
  completedAt: z.string().nullable(),
});
export type AgentDeploymentRow = z.infer<typeof agentDeploymentRowSchema>;

// ---- agent groups --------------------------------------------------------------------

/** POST /api/v1/agent-groups, 201. */
export const agentGroupCreatedSchema = z.object({ group: agentGroupSchema });

/** PUT /api/v1/agent-groups/:id: the group, and the members whose sensors changed. */
export const agentGroupSavedSchema = z.object({ group: agentGroupSchema, changedMembers: z.array(z.string()) });

/** POST /api/v1/agent-groups/:id/members: the agents this call added. */
export const agentGroupMembersAddedSchema = okAnswerSchema.extend({ added: z.array(z.string()) });

// ---- releases and code signing --------------------------------------------------------

/** A release binary as the release list names it, with where to download it. */
export const releaseFileSchema = z.object({ filename: z.string(), size: z.number().int().min(0), url: z.string() });

/** GET /api/v1/agent-releases: the binaries, and the signed manifest's text (null when none). */
export const releaseListSchema = z.object({ files: z.array(releaseFileSchema), manifest: z.string().nullable() });

/** POST /api/v1/agent-releases/build. */
export const releaseBuiltSchema = okAnswerSchema.extend({ version: z.string(), files: z.array(releaseFileSchema) });

/** DELETE /api/v1/agent-releases/:file: the file deleted. */
export const releaseDeletedSchema = okAnswerSchema.extend({ deleted: z.string() });

/** POST /api/v1/agent-releases/sign: the manifest's version and the files it names. */
export const releaseSignedSchema = okAnswerSchema.extend({ version: z.string(), files: z.array(z.string()) });

/** POST /api/v1/release-keys, 201: the key's raw Ed25519 public key (base64), to embed in agent builds. */
export const releaseKeyCreatedSchema = z.object({ id: z.string(), label: z.string(), publicKey: z.string() });

/** A row of GET /api/v1/release-keys (public keys only). */
export const releaseKeyRowSchema = releaseKeyCreatedSchema.extend({ createdAt: z.string() });

/** A code-signing certificate as the API shows it: never its bundle or passphrase. */
export const codesignCertSchema = z.object({
  id: z.string(),
  label: z.string(),
  subject: z.string(),
  issuer: z.string(),
  notAfter: z.string(),
  createdAt: z.string(),
});

/** POST /api/v1/agent-releases/codesign: the binaries signed and those skipped. */
export const codesignResultSchema = okAnswerSchema.extend({ signed: z.array(z.string()), skipped: z.array(z.string()) });

// ---- enrollment tokens ---------------------------------------------------------------------

/** POST /api/v1/enrollment-tokens, 201: the token, shown once. */
export const enrollmentTokenCreatedSchema = z.object({
  id: z.string(),
  label: z.string(),
  token: z.string(),
  expiresAt: z.string().nullable(),
  approval: enrollApprovalSchema,
});

/** A row of GET /api/v1/enrollment-tokens: never the token. */
export const enrollmentTokenRowSchema = z.object({
  id: z.string(),
  label: z.string(),
  expiresAt: z.string().nullable(),
  lastUsedAt: z.string().nullable(),
  uses: z.number().int().min(0),
  createdAt: z.string(),
  approval: enrollApprovalSchema,
});
export type EnrollmentTokenRow = z.infer<typeof enrollmentTokenRowSchema>;

/** PATCH /api/v1/enrollment-tokens/:id. */
export const enrollmentTokenPatchedSchema = okAnswerSchema.extend({ approval: enrollApprovalSchema });

// ---- auth, status, the document ------------------------------------------------------------

/** POST /api/v1/auth/keys, 201: the new key, shown once. */
export const accessKeyCreatedSchema = z.object({
  id: z.string(),
  key: z.string(),
  label: z.string(),
  role: roleSchema,
  expiresAt: z.string().nullable(),
});

/** What the API host can do for the console (a missing tool or directory disables an action; `reasons` says why). */
export const serverCapabilitiesSchema = z.object({
  buildReleases: z.boolean(),
  releaseDir: z.boolean(),
  releaseSigning: z.boolean(),
  codeSigning: z.boolean(),
  reasons: z.record(z.string(), z.string()),
});

/**
 * GET /api/v1/status. The four security fields are answered only to a
 * caller that may manage keys.
 */
export const serverStatusSchema = z.object({
  achillesUrl: z.string().nullable().optional(),
  geoipEnabled: z.boolean(),
  enrollmentConfigured: z.boolean(),
  alertThrottlePerMinute: z.number(),
  capabilities: serverCapabilitiesSchema,
  pipeline: pipelineStatusSchema,
  retention: retentionStatusSchema,
  authOpenMode: z.boolean().optional(),
  secretsAtRest: secretsAtRestSchema.optional(),
  envAdminLastUsedAt: z.string().nullable().optional(),
  secretsScrubPending: z.boolean().optional(),
});
export type ServerStatus = z.infer<typeof serverStatusSchema>;

/** GET /api/v1/openapi.json: an OpenAPI 3.1 document (docs/openapi.json). */
export const openApiDocumentSchema = z.object({
  openapi: z.string(),
  info: z.object({ title: z.string(), version: z.string() }),
  paths: z.record(z.string(), z.unknown()),
  components: z.record(z.string(), z.unknown()),
});
