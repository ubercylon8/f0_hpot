/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import {
  campaignRowsSchema, campaignRetireSchema,
  executiveReportSchema,
  authConfigResponseSchema,
  endUserSessionsResponseSchema,
  userListResponseSchema,
  userIdParamsSchema,
  oidcBeginQuerySchema,
  oidcCallbackQuerySchema,
  accessKeyCreatedSchema,
  accessKeyCreateInputSchema,
  accessKeyRowSchema,
  agentApproveAnswerSchema,
  agentBootstrapSchema,
  agentDeployAnswerSchema,
  agentDeploymentRowSchema,
  agentDeploySchema,
  retireDeploymentSchema,
  agentEnrolledSchema,
  agentEnrollSchema,
  agentGroupCreatedSchema,
  agentGroupDetailSchema,
  agentGroupInputSchema,
  agentGroupListSchema,
  agentGroupMembersAddedSchema,
  agentGroupMembersSchema,
  agentGroupSavedSchema,
  agentGroupSaveSchema,
  agentHeartbeatAnswerSchema,
  agentHeartbeatIdentitySchema,
  agentHeartbeatSchema,
  agentIdSchema,
  agentInfoSchema,
  agentListAnswerSchema,
  agentListQuerySchema,
  agentPatchSchema,
  agentReenrollAnswerSchema,
  agentRetireAnswerSchema,
  agentSensorsSavedSchema,
  agentSensorsSaveSchema,
  alertChannelCreatedSchema,
  alertChannelCreateSchema,
  alertChannelPatchSchema,
  alertChannelRowSchema,
  alertDeliveryRowSchema,
  auditPageSchema,
  auditQuerySchema,
  awsArmSchema,
  azureArmSchema,
  breadcrumbAbandonSchema,
  breadcrumbCountsQuerySchema,
  breadcrumbListQuerySchema,
  breadcrumbAgentCountsSchema,
  breadcrumbListSchema,
  breadcrumbPlantSchema,
  breadcrumbRevealSchema,
  breadcrumbSchema,
  cloudDecoyStatusSchema,
  codesignCertCreateSchema,
  codesignCertSchema,
  codesignResultSchema,
  consoleKeyBodySchema,
  coverageSchema,
  credentialRevealSchema,
  dashboardStatsSchema,
  deliveryListQuerySchema,
  enrollmentTokenCreatedSchema,
  enrollmentTokenCreateSchema,
  enrollmentTokenPatchedSchema,
  enrollmentTokenPatchSchema,
  enrollmentTokenRowSchema,
  gatewayStatusReportSchema,
  incidentBatchAnswerSchema,
  incidentBatchSchema,
  incidentBulkAckSchema,
  incidentCreatedSchema,
  incidentDetailSchema,
  incidentDuplicateSchema,
  incidentGroupAckAnswerSchema,
  incidentGroupAckSchema,
  incidentGroupBulkAckAnswerSchema,
  incidentGroupBulkAckSchema,
  incidentGroupIdSchema,
  incidentGroupNotesSchema,
  incidentWorkflowUpdateSchema,
  incidentGroupPageSchema,
  incidentGroupsQuerySchema,
  incidentIdSchema,
  incidentListQuerySchema,
  incidentNotesSchema,
  incidentReportSchema,
  incidentListAnswerSchema,
  knownNetworkInputSchema,
  knownNetworkPatchSchema,
  knownNetworkSchema,
  meResponseSchema,
  okAnswerSchema,
  okUpdatedAnswerSchema,
  openApiDocumentSchema,
  releaseBuildSchema,
  releaseBuiltSchema,
  releaseCodesignSchema,
  releaseDeletedSchema,
  releaseKeyCreatedSchema,
  releaseKeyCreateSchema,
  releaseKeyRowSchema,
  releaseListSchema,
  releaseSignedSchema,
  releaseSignSchema,
  serverStatusSchema,
  suppressionChangeSchema,
  suppressionInputSchema,
  suppressionPatchSchema,
  suppressionSchema,
  tokenBulkSchema,
  tokenBulkTagsSchema,
  tokenCreateBodySchema,
  tokenDeleteAnswerSchema,
  tokenDeleteQuerySchema,
  tokenIdSchema,
  tokenImageAnswerSchema,
  tokenImageUploadSchema,
  tokenIncidentRowSchema,
  tokenInternalConfigSchema,
  tokenListAnswerSchema,
  tokenListQuerySchema,
  tokenPatchSchema,
  tokenResponseSchema,
  tokenCheckSchema,
  tokenStatusPatchSchema,
} from "@f0/deception-shared";

/**
 * Every API route with what it takes and what it answers: the source of the
 * OpenAPI document (build.ts, docs/openapi.json). A route registered with
 * the server and missing here, or listed here and not served, fails the
 * parity test (openapi.test.ts), as the access table in authz.test.ts does
 * for access.
 *
 * `params`, `query` and `body` are the shared schemas the handler parses.
 * A path parameter the handler reads without parsing gets its shared id
 * schema here alone, or a plain string where there is none. `answers` maps
 * each 2xx status to its body's schema, `null` when that answer is no JSON
 * (204, a file). Answers are open objects: a field added later passes. The
 * answer check (answer-check.ts) holds every API test's answers to them. A
 * constraint a schema enforces with a refinement, which the
 * JSON Schema cannot show, is stated in `description`
 * (openapi.test.ts checks it).
 *
 * `tag` is the route file's area; routes only a non-console caller may use
 * are tagged `agent` (an enrolling or enrolled agent) or `internal` (the
 * gateway).
 */

export const ANSWER_STATUSES = [200, 201, 202, 204, 302] as const;
export type AnswerStatus = (typeof ANSWER_STATUSES)[number];

export interface ApiRoute {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  /** The Fastify path (`/api/v1/tokens/:id`). */
  path: string;
  summary: string;
  description?: string;
  tag: string;
  fileType?: "application/pdf";
  params?: z.ZodObject;
  query?: z.ZodType;
  body?: z.ZodType;
  /** Each successful status the route answers with its body's schema; null: no JSON body (204, a file). */
  answers: Partial<Record<AnswerStatus, z.ZodType | null>>;
  /**
   * A scope `open` route only: the credential its handler checks itself
   * (the access hook admits everyone there), documented as its security.
   */
  credential?: "session" | "bearer";
}

/** `:id` read as `schema` (a plain string where no shared id schema exists). */
const byId = (schema: z.ZodType = z.string()) => z.object({ id: schema });

const API = "/api/v1";

/** What a refinement asks of a time the shared utcDatetimeSchema reads. */
const UTC_YEARS = "must fall in the years 0000 to 9999 once made UTC";

/** What refinements ask of a sensor's decoy files and share (shared decoyFilesSchema, agentSensorInputSchema). */
const DECOY_FILE_RULES =
  "Only an smb or ssh sensor takes config.files or config.share. Decoy files: no two names equal when ASCII case is " +
  'ignored; a name holds none of \\ / : * ? " < > |, no leading or trailing space and no trailing dot, and is no ' +
  "Windows device name; inline text is at most 8192 bytes of UTF-8; a `modified` time falls in the years 1980 to 2099 UTC.";

export const API_ROUTES: readonly ApiRoute[] = [
  // ---- auth --------------------------------------------------------------
  { method: "GET", path: `${API}/auth/users`, tag: "auth", summary: "List up to 500 people by latest sign-in", answers: { 200: userListResponseSchema } },
  { method: "POST", path: `${API}/auth/users/:id/disable`, tag: "auth", summary: "Disable another person and end their sessions", params: userIdParamsSchema, answers: { 204: null } },
  { method: "POST", path: `${API}/auth/users/:id/enable`, tag: "auth", summary: "Allow a person to sign in again", params: userIdParamsSchema, answers: { 204: null } },
  { method: "POST", path: `${API}/auth/users/:id/sessions/end`, tag: "auth", summary: "End a person’s sessions", params: userIdParamsSchema, answers: { 200: endUserSessionsResponseSchema } },
  { method: "GET", path: `${API}/auth/config`, tag: "auth", summary: "Public sign-in choices", answers: { 200: authConfigResponseSchema } },
  { method: "GET", path: `${API}/auth/oidc/login`, tag: "auth", summary: "Start provider sign-in", query: oidcBeginQuerySchema, answers: { 302: null } },
  { method: "GET", path: `${API}/auth/oidc/callback`, tag: "auth", summary: "Consume the sign-in transaction", query: oidcCallbackQuerySchema, answers: { 302: null } },
  { method: "GET", path: `${API}/auth/oidc/step-up`, tag: "auth", summary: "Confirm the user session at the provider", credential: "session", query: oidcBeginQuerySchema, answers: { 302: null } },
  {
    method: "POST",
    path: `${API}/auth/login`,
    tag: "auth",
    summary: "Sign in with a console key or the admin token",
    description: "Sets the HttpOnly session cookie. In open mode answers 204 and sets nothing. Limited to 10 requests a minute per address.",
    body: consoleKeyBodySchema,
    answers: { 204: null },
  },
  {
    method: "POST",
    path: `${API}/auth/logout`,
    tag: "auth",
    summary: "Sign out: end the session and clear its cookie",
    answers: { 204: null },
  },
  {
    method: "POST",
    path: `${API}/auth/step-up`,
    tag: "auth",
    summary: "Confirm the session's key again before a reveal",
    description: "Needs the live session's cookie, a same-origin request and, in the body, the key the session was opened with.",
    credential: "session",
    body: consoleKeyBodySchema,
    answers: { 204: null },
  },
  { method: "GET", path: `${API}/auth/me`, tag: "auth", summary: "Describe the caller", answers: { 200: meResponseSchema } },
  {
    method: "POST",
    path: `${API}/auth/keys`,
    tag: "auth",
    summary: "Mint a console key (shown once)",
    body: accessKeyCreateInputSchema,
    answers: { 201: accessKeyCreatedSchema },
  },
  { method: "GET", path: `${API}/auth/keys`, tag: "auth", summary: "List console keys (never their values)", answers: { 200: z.array(accessKeyRowSchema) } },
  {
    method: "DELETE",
    path: `${API}/auth/keys/:id`,
    tag: "auth",
    summary: "Revoke a console key",
    params: byId(),
    answers: { 200: okAnswerSchema },
  },

  // ---- tokens --------------------------------------------------------------
  {
    method: "POST",
    path: `${API}/tokens`,
    tag: "tokens",
    summary: "Create a token",
    description: `\`config\` is checked against the token type's own schema. \`reviewAt\` ${UTC_YEARS}.`,
    body: tokenCreateBodySchema,
    answers: { 201: tokenResponseSchema },
  },
  {
    method: "GET",
    path: `${API}/tokens`,
    tag: "tokens",
    summary: "List tokens",
    description:
      "With no query parameter, a bare array of the newest tokens (x-total-count: every token); with any, a filtered page with a cursor. `type` and `tag` may repeat (a token of any type named, with every tag named); `q` is a case-insensitive substring of the id, memo, owner or placement, or of an ad_account token's account name.",
    query: tokenListQuerySchema,
    answers: { 200: tokenListAnswerSchema },
  },
  { method:"GET", path:`${API}/campaigns`, tag:"tokens", summary:"List campaign placements, active first", answers:{200:campaignRowsSchema} },
  { method:"POST", path:`${API}/campaigns/retire`, tag:"tokens", summary:"Pause campaign tokens and queue removal", body:campaignRetireSchema, answers:{200:okAnswerSchema} },
  { method: "GET", path: `${API}/tokens/:id`, tag: "tokens", summary: "Read a token", params: byId(tokenIdSchema), answers: { 200: tokenResponseSchema } },
  {
    method: "POST",
    path: `${API}/tokens/bulk`,
    tag: "tokens",
    summary: "Revoke or hard-delete up to 1,000 tokens",
    body: tokenBulkSchema,
    answers: { 200: okUpdatedAnswerSchema },
  },
  {
    method: "POST",
    path: `${API}/tokens/bulk-tags`,
    tag: "tokens",
    summary: "Add and remove tags on up to 1,000 tokens",
    description: "At least one tag to add or remove, and no tag both added and removed.",
    body: tokenBulkTagsSchema,
    answers: { 200: okUpdatedAnswerSchema },
  },
  {
    method: "DELETE",
    path: `${API}/tokens/:id`,
    tag: "tokens",
    summary: "Revoke a token, or with hard=true delete it and its history",
    params: byId(tokenIdSchema),
    query: tokenDeleteQuerySchema,
    answers: { 200: tokenDeleteAnswerSchema },
  },
  {
    method: "POST",
    path: `${API}/tokens/:id/checks`,
    tag: "tokens",
    summary: "Record a validation result for an active token",
    description: "Observed and fixture checks require an incident received on this token within 24 hours. For blocked or missed checks incidentId must be null. Only the latest 20 checks are retained.",
    params: byId(tokenIdSchema),
    body: tokenCheckSchema,
    answers: { 200: okAnswerSchema },
  },
  {
    method: "PATCH",
    path: `${API}/tokens/:id/status`,
    tag: "tokens",
    summary: "Set a token's status",
    params: byId(tokenIdSchema),
    body: tokenStatusPatchSchema,
    answers: { 200: okAnswerSchema },
  },
  {
    method: "PATCH",
    path: `${API}/tokens/:id`,
    tag: "tokens",
    summary: "Change a token's memo and metadata",
    description: `At least one field. \`reviewAt\` ${UTC_YEARS}.`,
    params: byId(tokenIdSchema),
    body: tokenPatchSchema,
    answers: { 200: okAnswerSchema },
  },
  {
    method: "POST",
    path: `${API}/tokens/:id/reclone`,
    tag: "tokens",
    summary: "Clone a cloned_website token's page again",
    params: byId(tokenIdSchema),
    answers: { 200: okAnswerSchema },
  },
  {
    method: "GET",
    path: `${API}/tokens/:id/files/:idx`,
    tag: "tokens",
    summary: "Download one of a token's files",
    params: z.object({ id: tokenIdSchema, idx: z.string() }),
    answers: { 200: null },
  },
  {
    method: "POST",
    path: `${API}/tokens/:id/image`,
    tag: "tokens",
    summary: "Upload a custom_image token's picture",
    params: byId(tokenIdSchema),
    body: tokenImageUploadSchema,
    answers: { 200: tokenImageAnswerSchema },
  },
  {
    method: "GET",
    path: `${API}/tokens/:id/incidents`,
    tag: "tokens",
    summary: "A token's newest 200 incidents",
    params: byId(tokenIdSchema),
    answers: { 200: z.array(tokenIncidentRowSchema) },
  },

  // ---- cloud decoys -------------------------------------------------------
  {
    method: "GET",
    path: `${API}/tokens/:id/cloud/module`,
    tag: "cloud",
    summary: "A cloud token's Terraform module (holds its ingest secret)",
    params: byId(tokenIdSchema),
    answers: { 200: null },
  },
  {
    method: "POST",
    path: `${API}/tokens/:id/cloud/arm`,
    tag: "cloud",
    summary: "Arm a cloud token with the key its module made",
    description: "The body is the AWS or the Azure shape, as the token's provider is.",
    params: byId(tokenIdSchema),
    body: z.union([awsArmSchema, azureArmSchema]),
    answers: { 200: cloudDecoyStatusSchema },
  },
  {
    method: "GET",
    path: `${API}/tokens/:id/cloud/credentials`,
    tag: "cloud",
    summary: "The armed key's credentials file",
    params: byId(tokenIdSchema),
    answers: { 200: null },
  },

  // ---- incidents ------------------------------------------------------------
  {
    method: "GET",
    path: `${API}/incidents`,
    tag: "incidents",
    summary: "List incidents, newest first",
    description:
      "Ordered by seenAt, then id, newest first. With `paged=true` or a `cursor`, a page: `nextCursor` (absent on the last page) " +
      "goes on after its last row, the filters unchanged; an incident recorded meanwhile is neither repeated nor makes another skipped. " +
      "Without either, the bare array of the first `limit` rows older clients read. 400 `bad_cursor` for a cursor the API did not give. " +
      "`q` searches every incident's event (not the captured values), at most 50,000 incidents at a time: a page goes on (`nextCursor`) " +
      "from where its read stopped, so it may hold fewer matches than `limit`, or none, and still not be the last; the bare array reads on, " +
      "a step at a time, until it has `limit` rows or the incidents end.",
    query: incidentListQuerySchema,
    answers: { 200: incidentListAnswerSchema },
  },
  { method: "GET", path: `${API}/incidents/:id`, tag: "incidents", summary: "Read an incident", params: byId(incidentIdSchema), answers: { 200: incidentDetailSchema } },
  {
    method: "POST",
    path: `${API}/incidents/:id/reveal`,
    tag: "incidents",
    summary: "Reveal the credentials an incident captured",
    params: byId(incidentIdSchema),
    answers: { 200: credentialRevealSchema },
  },
  {
    method: "PATCH",
    path: `${API}/incidents/:id/notes`,
    tag: "incidents",
    summary: "Replace an incident's triage notes",
    params: byId(incidentIdSchema),
    body: incidentNotesSchema,
    answers: { 200: okAnswerSchema },
  },
  {
    method: "PATCH",
    path: `${API}/incidents/:id/ack`,
    tag: "incidents",
    summary: "Acknowledge an incident",
    params: byId(incidentIdSchema),
    answers: { 200: okAnswerSchema },
  },
  {
    method: "POST",
    path: `${API}/incidents/bulk-ack`,
    tag: "incidents",
    summary: "Acknowledge up to 500 incidents",
    body: incidentBulkAckSchema,
    answers: { 200: okUpdatedAnswerSchema },
  },
  {
    method: "POST",
    path: `${API}/incidents`,
    tag: "incidents",
    summary: "Report an event (the gateway, an agent, or a console key)",
    description:
      "A repeated (tokenId, eventId) answers 200 and records nothing. An HTTP event carries at most 32 headers.",
    body: incidentReportSchema,
    answers: { 200: incidentDuplicateSchema, 201: incidentCreatedSchema },
  },
  {
    method: "POST",
    path: `${API}/incidents/batch`,
    tag: "incidents",
    summary: "Report up to 100 of the gateway's events at once",
    description:
      "The gateway's key alone. Each event is ingested as POST /api/v1/incidents would ingest it alone, in the order sent, " +
      "and answered in that order: `recorded`, `duplicate` (seen before, perhaps earlier in the batch) or `rejected` with a code. " +
      "The body is documented with each event as POST /api/v1/incidents takes it, but the route takes any 1 to 100 elements: " +
      "one that does not parse as such an event is answered `rejected`, `invalid`, one larger than that route's 128 KiB body " +
      "limit `rejected`, `too_large`, and the others are still ingested. " +
      "400 only for an envelope that does not parse (no `events` array, none, more than 100); 413 above 1 MiB; 500 when the " +
      "batch's transaction failed, and then nothing of it was recorded.",
    body: incidentBatchSchema,
    answers: { 200: incidentBatchAnswerSchema },
  },

  // ---- incident groups ----------------------------------------------------------
  {
    method: "GET",
    path: `${API}/incident-groups`,
    tag: "incident-groups",
    summary: "List incident groups",
    description:
      "Newest first by the time of each group's last incident. `q` searches the groups' incidents' events (not the captured values), " +
      "reading whole groups up to about 50,000 incidents a request: a page goes on (`nextCursor`) from the last group it read, so it may " +
      "hold fewer groups than `limit`, or none, and still not be the last.",
    query: incidentGroupsQuerySchema,
    answers: { 200: incidentGroupPageSchema },
  },
  {
    method: "POST",
    path: `${API}/incident-groups/:id/ack`,
    tag: "incident-groups",
    summary: "Acknowledge a group's incidents, up to a time or all",
    description: `With no \`through\`, every incident of the group. \`through\` ${UTC_YEARS}.`,
    params: byId(incidentGroupIdSchema),
    body: incidentGroupAckSchema.optional(),
    answers: { 200: incidentGroupAckAnswerSchema },
  },
  {
    method: "POST",
    path: `${API}/incident-groups/bulk-ack`,
    tag: "incident-groups",
    summary: "Acknowledge up to 200 groups",
    description: `\`through\` ${UTC_YEARS}.`,
    body: incidentGroupBulkAckSchema,
    answers: { 200: incidentGroupBulkAckAnswerSchema },
  },
  {
    method: "PATCH",
    path: `${API}/incident-groups/:id/workflow`,
    tag: "incident-groups",
    summary: "Update an investigation and its notes",
    description: "Supply the current workflow version, group count and latest incident id. A stale edit or new activity before resolution returns 409 workflow_changed.",
    params: byId(incidentGroupIdSchema),
    body: incidentWorkflowUpdateSchema,
    answers: { 200: okAnswerSchema },
  },
  {
    method: "PATCH",
    path: `${API}/incident-groups/:id/notes`,
    tag: "incident-groups",
    summary: "Replace a group's triage notes",
    params: byId(incidentGroupIdSchema),
    body: incidentGroupNotesSchema,
    answers: { 200: okAnswerSchema },
  },

  // ---- gateway (internal) --------------------------------------------------------
  {
    method: "GET",
    path: `${API}/tokens/:id/internal-config`,
    tag: "internal",
    summary: "A token's type, status and config, for the gateway",
    params: byId(tokenIdSchema),
    answers: { 200: tokenInternalConfigSchema },
  },
  {
    method: "GET",
    path: `${API}/tokens/:id/internal-page`,
    tag: "internal",
    summary: "A cloned_website token's page, for the gateway",
    params: byId(tokenIdSchema),
    answers: { 200: null },
  },
  {
    method: "GET",
    path: `${API}/tokens/:id/internal-image`,
    tag: "internal",
    summary: "A custom_image token's picture, for the gateway",
    params: byId(tokenIdSchema),
    answers: { 200: null },
  },
  {
    method: "POST",
    path: `${API}/internal/gateway-status`,
    tag: "internal",
    summary: "The gateway's heartbeat",
    body: gatewayStatusReportSchema,
    answers: { 204: null },
  },

  // ---- alert channels and deliveries ----------------------------------------------
  { method: "GET", path: `${API}/alert-channels`, tag: "alerts", summary: "List alert channels (secrets masked)", answers: { 200: z.array(alertChannelRowSchema) } },
  {
    method: "POST",
    path: `${API}/alert-channels`,
    tag: "alerts",
    summary: "Create an alert channel",
    description: "`config` is checked against the channel kind's own schema.",
    body: alertChannelCreateSchema,
    answers: { 201: alertChannelCreatedSchema },
  },
  { method: "DELETE", path: `${API}/alert-channels/:id`, tag: "alerts", summary: "Delete an alert channel", params: byId(), answers: { 200: okAnswerSchema } },
  {
    method: "PATCH",
    path: `${API}/alert-channels/:id`,
    tag: "alerts",
    summary: "Change an alert channel",
    description: "At least one of enabled, config, label, filter and throttle. `config` is checked against the channel kind's own schema.",
    params: byId(),
    body: alertChannelPatchSchema,
    answers: { 200: okAnswerSchema },
  },
  { method: "POST", path: `${API}/alert-channels/:id/test`, tag: "alerts", summary: "Send a test alert", params: byId(), answers: { 200: okAnswerSchema } },
  {
    method: "GET",
    path: `${API}/alert-channels/:id/deliveries`,
    tag: "alerts",
    summary: "A channel's newest deliveries",
    params: byId(),
    query: deliveryListQuerySchema,
    answers: { 200: z.array(alertDeliveryRowSchema) },
  },
  {
    method: "POST",
    path: `${API}/alert-deliveries/:id/retry`,
    tag: "alerts",
    summary: "Retry a pending or dead delivery",
    params: byId(),
    answers: { 200: okAnswerSchema },
  },

  // ---- known networks and suppressions --------------------------------------------
  { method: "GET", path: `${API}/known-networks`, tag: "sources", summary: "List known networks", answers: { 200: z.array(knownNetworkSchema) } },
  {
    method: "POST",
    path: `${API}/known-networks`,
    tag: "sources",
    summary: "Name a network",
    body: knownNetworkInputSchema,
    answers: { 201: knownNetworkSchema },
  },
  {
    method: "PATCH",
    path: `${API}/known-networks/:id`,
    tag: "sources",
    summary: "Change a known network",
    description: "At least one field.",
    params: byId(),
    body: knownNetworkPatchSchema,
    answers: { 200: knownNetworkSchema },
  },
  { method: "DELETE", path: `${API}/known-networks/:id`, tag: "sources", summary: "Delete a known network", params: byId(), answers: { 200: okAnswerSchema } },
  { method: "GET", path: `${API}/suppressions`, tag: "sources", summary: "List suppressions", answers: { 200: z.array(suppressionSchema) } },
  {
    method: "POST",
    path: `${API}/suppressions`,
    tag: "sources",
    summary: "Create a suppression",
    description: `\`startsAt\` and \`endsAt\` ${UTC_YEARS}.`,
    body: suppressionInputSchema,
    answers: { 201: suppressionChangeSchema },
  },
  {
    method: "PATCH",
    path: `${API}/suppressions/:id`,
    tag: "sources",
    summary: "Change a suppression",
    description: `At least one field. \`startsAt\` and \`endsAt\` ${UTC_YEARS}.`,
    params: byId(),
    body: suppressionPatchSchema,
    answers: { 200: suppressionChangeSchema },
  },
  {
    method: "POST",
    path: `${API}/suppressions/:id/end`,
    tag: "sources",
    summary: "End a suppression now",
    params: byId(),
    answers: { 200: suppressionChangeSchema },
  },

  // ---- agents -------------------------------------------------------------------
  {
    method: "POST",
    path: `${API}/agent/enroll`,
    tag: "agent",
    summary: "Enroll an agent with an enrollment token",
    description:
      "`hostname` must hold no whitespace, control, format, private-use or unassigned character, and must name a host once its surrounding spaces and one trailing dot are dropped. Limited to 10 requests a minute per address.",
    body: agentEnrollSchema,
    answers: { 200: agentEnrolledSchema, 201: agentEnrolledSchema },
  },
  {
    method: "POST",
    path: `${API}/agent/heartbeat`,
    tag: "agent",
    summary: "An agent's heartbeat: report state, receive sensors, deployments and files",
    description: "Authenticated by the agent's key (bearer) and `agent_id`.",
    credential: "bearer",
    body: agentHeartbeatSchema.extend(agentHeartbeatIdentitySchema.shape),
    answers: { 200: agentHeartbeatAnswerSchema },
  },
  {
    method: "POST",
    path: `${API}/agents/:id/reenroll`,
    tag: "agents",
    summary: "Open an agent's one-hour re-enrollment window",
    params: byId(agentIdSchema),
    answers: { 200: agentReenrollAnswerSchema },
  },
  {
    method: "POST",
    path: `${API}/agents/:id/approve`,
    tag: "agents",
    summary: "Approve an agent waiting for approval",
    params: byId(agentIdSchema),
    answers: { 200: agentApproveAnswerSchema },
  },
  {
    method: "POST",
    path: `${API}/agents/:id/reject`,
    tag: "agents",
    summary: "Reject (retire) an agent waiting for approval",
    params: byId(agentIdSchema),
    answers: { 200: agentRetireAnswerSchema },
  },
  {
    method: "GET",
    path: `${API}/agent-bootstrap`,
    tag: "agents",
    summary: "The enrollment token and approval mode for the add-agent one-liner",
    answers: { 200: agentBootstrapSchema },
  },
  {
    method: "GET",
    path: `${API}/agents`,
    tag: "agents",
    summary: "List agents: full (with sensors) or summary (counts only)",
    description:
      "`view=full` (the default) answers each agent with its sensors and their configs; `view=summary` each agent with its sensor counts and no configuration.",
    query: agentListQuerySchema,
    answers: { 200: agentListAnswerSchema },
  },
  {
    method: "GET",
    path: `${API}/agents/:id`,
    tag: "agents",
    summary: "Read one agent, with its sensors, as the full agent list gives it",
    params: byId(agentIdSchema),
    answers: { 200: agentInfoSchema },
  },
  {
    method: "PATCH",
    path: `${API}/agents/:id`,
    tag: "agents",
    summary: "Set an agent's memo",
    params: byId(agentIdSchema),
    body: agentPatchSchema,
    answers: { 200: okAnswerSchema },
  },
  {
    method: "DELETE",
    path: `${API}/agents/:id`,
    tag: "agents",
    summary: "Retire an agent",
    params: byId(agentIdSchema),
    answers: { 200: agentRetireAnswerSchema },
  },
  {
    method: "PUT",
    path: `${API}/agents/:id/sensors`,
    tag: "agents",
    summary: "Replace an agent's own sensors",
    description: `Names the sensorsVersion it was edited from (409 sensors_changed otherwise). ${DECOY_FILE_RULES}`,
    params: byId(agentIdSchema),
    body: agentSensorsSaveSchema,
    answers: { 200: agentSensorsSavedSchema },
  },
  {
    method: "POST",
    path: `${API}/agents/:id/deployments/retire`,
    tag: "agents",
    summary: "Queue removal of one completed campaign deployment",
    params: byId(agentIdSchema),
    body: retireDeploymentSchema,
    answers: { 200: okAnswerSchema },
  },
  {
    method: "POST",
    path: `${API}/agents/:id/deploy`,
    tag: "agents",
    summary: "Queue a token's files for an agent to write",
    params: byId(agentIdSchema),
    body: agentDeploySchema,
    answers: { 201: agentDeployAnswerSchema },
  },
  {
    method: "GET",
    path: `${API}/agents/:id/deployments`,
    tag: "agents",
    summary: "An agent's deployments",
    params: byId(agentIdSchema),
    answers: { 200: z.array(agentDeploymentRowSchema) },
  },

  // ---- agent groups ---------------------------------------------------------------
  { method: "GET", path: `${API}/agent-groups`, tag: "agent-groups", summary: "List agent groups", answers: { 200: agentGroupListSchema } },
  {
    method: "GET",
    path: `${API}/agent-groups/:id`,
    tag: "agent-groups",
    summary: "Read an agent group with its members and sensor profile",
    params: byId(),
    answers: { 200: agentGroupDetailSchema },
  },
  {
    method: "POST",
    path: `${API}/agent-groups`,
    tag: "agent-groups",
    summary: "Create an agent group",
    description: DECOY_FILE_RULES,
    body: agentGroupInputSchema,
    answers: { 201: agentGroupCreatedSchema },
  },
  {
    method: "PUT",
    path: `${API}/agent-groups/:id`,
    tag: "agent-groups",
    summary: "Change an agent group",
    description: DECOY_FILE_RULES,
    params: byId(),
    body: agentGroupSaveSchema,
    answers: { 200: agentGroupSavedSchema },
  },
  { method: "DELETE", path: `${API}/agent-groups/:id`, tag: "agent-groups", summary: "Delete an agent group", params: byId(), answers: { 200: okAnswerSchema } },
  {
    method: "POST",
    path: `${API}/agent-groups/:id/members`,
    tag: "agent-groups",
    summary: "Add agents to a group",
    params: byId(),
    body: agentGroupMembersSchema,
    answers: { 200: agentGroupMembersAddedSchema },
  },
  {
    method: "DELETE",
    path: `${API}/agent-groups/:id/members/:agentId`,
    tag: "agent-groups",
    summary: "Remove an agent from a group",
    params: z.object({ id: z.string(), agentId: agentIdSchema }),
    answers: { 200: okAnswerSchema },
  },

  // ---- breadcrumbs ---------------------------------------------------------------
  {
    method: "POST",
    path: `${API}/agents/:id/breadcrumbs`,
    tag: "breadcrumbs",
    summary: "Plant a breadcrumb through an agent",
    description:
      "A sensor breadcrumb or a cloud one (aws_profile, azure_profile), told apart by `kind`. A `username` is 3 to 32 of " +
      "a-z, 0-9, '.', '_' and '-'; a cloud `profile` is such a name and never `default` in any letter case.",
    params: byId(agentIdSchema),
    body: breadcrumbPlantSchema,
    answers: { 201: breadcrumbSchema },
  },
  {
    method: "GET",
    path: `${API}/agents/:id/breadcrumbs`,
    tag: "breadcrumbs",
    summary: "An agent's breadcrumbs (x-total-count: all of them)",
    params: byId(agentIdSchema),
    answers: { 200: breadcrumbListSchema },
  },
  {
    method: "GET",
    path: `${API}/breadcrumbs`,
    tag: "breadcrumbs",
    summary: "List breadcrumbs (x-total-count: every match)",
    query: breadcrumbListQuerySchema,
    answers: { 200: breadcrumbListSchema },
  },
  {
    method: "GET",
    path: `${API}/breadcrumbs/counts`,
    tag: "breadcrumbs",
    summary: "How many breadcrumbs each agent has in the states asked (the whole fleet, one row per agent with any)",
    query: breadcrumbCountsQuerySchema,
    answers: { 200: breadcrumbAgentCountsSchema },
  },
  {
    method: "POST",
    path: `${API}/breadcrumbs/:id/retire`,
    tag: "breadcrumbs",
    summary: "Retire a breadcrumb: its agent removes the file",
    params: byId(),
    answers: { 200: breadcrumbSchema },
  },
  {
    method: "POST",
    path: `${API}/breadcrumbs/:id/abandon`,
    tag: "breadcrumbs",
    summary: "Give up a refused or unconfirmed retirement",
    params: byId(),
    answers: { 200: breadcrumbAbandonSchema },
  },
  {
    method: "POST",
    path: `${API}/breadcrumbs/:id/reveal`,
    tag: "breadcrumbs",
    summary: "Reveal a breadcrumb's password",
    params: byId(),
    answers: { 200: breadcrumbRevealSchema },
  },

  // ---- releases and code signing -------------------------------------------------------
  {
    method: "POST",
    path: `${API}/agent-releases/build`,
    tag: "releases",
    summary: "Build the agent's release binaries",
    body: releaseBuildSchema,
    answers: { 200: releaseBuiltSchema },
  },
  { method: "GET", path: `${API}/agent-releases`, tag: "releases", summary: "List release files and the signed manifest", answers: { 200: releaseListSchema } },
  {
    method: "GET",
    path: `${API}/agent-releases/:file`,
    tag: "releases",
    summary: "Download a release file",
    params: z.object({ file: z.string() }),
    answers: { 200: null },
  },
  {
    method: "DELETE",
    path: `${API}/agent-releases/:file`,
    tag: "releases",
    summary: "Delete a release file",
    params: z.object({ file: z.string() }),
    answers: { 200: releaseDeletedSchema },
  },
  {
    method: "POST",
    path: `${API}/release-keys`,
    tag: "releases",
    summary: "Generate a release signing key",
    body: releaseKeyCreateSchema,
    answers: { 201: releaseKeyCreatedSchema },
  },
  { method: "GET", path: `${API}/release-keys`, tag: "releases", summary: "List release signing keys (public keys)", answers: { 200: z.array(releaseKeyRowSchema) } },
  { method: "DELETE", path: `${API}/release-keys/:id`, tag: "releases", summary: "Delete a release signing key", params: byId(), answers: { 200: okAnswerSchema } },
  {
    method: "POST",
    path: `${API}/agent-releases/sign`,
    tag: "releases",
    summary: "Sign the release manifest",
    body: releaseSignSchema,
    answers: { 200: releaseSignedSchema },
  },
  {
    method: "POST",
    path: `${API}/codesign-certs`,
    tag: "codesign",
    summary: "Generate or upload a code-signing certificate",
    body: codesignCertCreateSchema,
    answers: { 201: codesignCertSchema },
  },
  { method: "GET", path: `${API}/codesign-certs`, tag: "codesign", summary: "List code-signing certificates", answers: { 200: z.array(codesignCertSchema) } },
  {
    method: "DELETE",
    path: `${API}/codesign-certs/:id`,
    tag: "codesign",
    summary: "Delete a code-signing certificate",
    params: byId(),
    answers: { 200: okAnswerSchema },
  },
  {
    method: "POST",
    path: `${API}/agent-releases/codesign`,
    tag: "codesign",
    summary: "Authenticode-sign the Windows release binaries",
    body: releaseCodesignSchema,
    answers: { 200: codesignResultSchema },
  },

  // ---- enrollment tokens -------------------------------------------------------------
  {
    method: "POST",
    path: `${API}/enrollment-tokens`,
    tag: "enrollment",
    summary: "Create an enrollment token (shown once)",
    body: enrollmentTokenCreateSchema,
    answers: { 201: enrollmentTokenCreatedSchema },
  },
  { method: "GET", path: `${API}/enrollment-tokens`, tag: "enrollment", summary: "List enrollment tokens", answers: { 200: z.array(enrollmentTokenRowSchema) } },
  {
    method: "PATCH",
    path: `${API}/enrollment-tokens/:id`,
    tag: "enrollment",
    summary: "Set whether the agents a token enrolls wait for approval",
    params: byId(),
    body: enrollmentTokenPatchSchema,
    answers: { 200: enrollmentTokenPatchedSchema },
  },
  {
    method: "DELETE",
    path: `${API}/enrollment-tokens/:id`,
    tag: "enrollment",
    summary: "Delete an enrollment token",
    params: byId(),
    answers: { 200: okAnswerSchema },
  },

  // ---- audit, stats, status, this document ----------------------------------------------
  { method: "GET", path: `${API}/audit`, tag: "audit", summary: "Read the audit log", query: auditQuerySchema, answers: { 200: auditPageSchema } },
  { method: "GET", path: `${API}/reports/executive`, tag: "reports", summary: "Executive snapshot with 28 complete UTC days and current coverage", answers: { 200: executiveReportSchema } },
  { method: "GET", path: `${API}/reports/executive.pdf`, tag: "reports", summary: "Download the executive snapshot as a PDF", fileType: "application/pdf", answers: { 200: null } },
  { method: "GET", path: `${API}/stats`, tag: "stats", summary: "The dashboard's figures", answers: { 200: dashboardStatsSchema } },
  {
    method: "GET",
    path: `${API}/coverage`,
    tag: "coverage",
    summary: "Which ATT&CK techniques, hosts and known networks have a decoy",
    description:
      "Every technique of the table, covered or not; approved agents only (pending ones are a count). Lists are capped and carry totals: 20 hosts per technique, 200 agents per agent list, 50 tokens due for review.",
    answers: { 200: coverageSchema },
  },
  { method: "GET", path: `${API}/status`, tag: "status", summary: "Server status for the settings page", answers: { 200: serverStatusSchema } },
  { method: "GET", path: `${API}/openapi.json`, tag: "openapi", summary: "This document", answers: { 200: openApiDocumentSchema } },
];

/** The registry entry for a route as Fastify names it (`GET`, `/api/v1/tokens/:id`), or undefined. */
export function findApiRoute(method: string, fastifyUrl: string): ApiRoute | undefined {
  return API_ROUTES.find((r) => r.method === method && r.path === fastifyUrl);
}
