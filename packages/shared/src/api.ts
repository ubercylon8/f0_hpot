import { placementSchema } from "./packs.js";
/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import {
  alertChannelKindSchema,
  decoyHaveSchema,
  DEPLOY_TARGET_DIR_MAX,
  heartbeatSensorsSchema,
  hostWriteStatusSchema,
  MAX_REMOVALS,
  removalResultSchema,
} from "./agent.js";
import { alertChannelFilterSchema, configUrlSchema, eventIdSchema } from "./alert.js";
import { breadcrumbStateSchema } from "./breadcrumb-api.js";
import { agentListViewSchema, enrollApprovalSchema } from "./fleet.js";
import { incidentSeveritySchema, reportedEventSchema, tokenCreateInputSchema } from "./incident.js";
import { webhookSigningSchema } from "./security.js";
import { TOKEN_ID_MAX_LENGTH, tokenStatusSchema } from "./token.js";
import { tokenMetaInputSchema } from "./token-meta.js";
import { incidentGroupIdSchema } from "./triage.js";

/**
 * The API's request shapes that its route handlers once declared for
 * themselves, and the one shape of its error answers. The handlers parse
 * these; the OpenAPI registry (apps/api/src/openapi/registry.ts) documents
 * them. They live in one file, not in the topical ones, because each is
 * composed from those: nothing else in this package imports this file, so
 * no import cycle can form through it.
 */

/**
 * The body of every error the API answers: `error` names it (a code such as
 * `step_up_required`, or Fastify's HTTP reason phrase), `message` says it in
 * words. Some refusals add keys of their own (`permission`, `requestId`,
 * `statusCode`).
 */
export const apiErrorSchema = z.looseObject({ error: z.string(), message: z.string().optional() });
export type ApiErrorBody = z.infer<typeof apiErrorSchema>;

// ---- auth ----------------------------------------------------------------

/** POST /auth/login and POST /auth/step-up: a console key or the admin token. */
export const consoleKeyBodySchema = z.object({ key: z.string().min(1).max(256) });

// ---- tokens and incidents --------------------------------------------------

/** POST /tokens: the type, its config (checked against the type's own schema) and the token's metadata. */
export const tokenCreateBodySchema = tokenCreateInputSchema.extend({ ...tokenMetaInputSchema.shape, campaign: placementSchema.optional() });

/** POST /tokens/bulk: revoke or hard-delete up to 1,000 tokens. */
export const tokenBulkSchema = z.object({
  ids: z.array(z.string().min(1)).min(1).max(1000),
  action: z.enum(["revoke", "delete"]),
});

/**
 * DELETE /tokens/:id: `hard=true`, exactly and once, deletes the token, its
 * files and its incident history; any other value (`false`, `1`, `TRUE`, a
 * repeated `hard`), or none, revokes it and keeps them. A repeated key
 * reaches the handler as an array, which is taken and means a revoke.
 */
export const tokenDeleteQuerySchema = z.object({ hard: z.union([z.string(), z.array(z.string())]).optional() });

/** PATCH /tokens/:id/status. */
export const tokenStatusPatchSchema = z.object({ status: tokenStatusSchema });

/** POST /tokens/:id/image: a custom_image token's picture, base64. */
export const tokenImageUploadSchema = z.object({
  data: z.string().min(1),
  contentType: z.string().min(3).max(100),
  filename: z.string().min(1).max(200).optional(),
});

/**
 * GET /incidents. Newest first, on (seenAt, id). With `paged=true` or a
 * `cursor` the answer is a page (incidentListPageSchema) whose `nextCursor`
 * goes on from its last row; without either it is the bare array of the
 * first `limit` rows that older clients read. The filters are the same in
 * both and combine with the cursor.
 */
export const incidentListQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(500).default(200),
  paged: z.literal("true").optional(),
  // Opaque: a page's nextCursor, as given (400 bad_cursor otherwise).
  cursor: z.string().min(1).max(200).optional(),
  acknowledged: z.enum(["true", "false"]).optional(),
  source_ip: z.string().max(100).optional(),
  severity: incidentSeveritySchema.optional(),
  type: z.string().max(64).optional(),
  token_id: z.string().max(64).optional(),
  // Substring match against the event JSON (path, UA, DNS name...),
  // never against a captured credential (searchableEvent). A page reads at
  // most 50,000 incidents (SEARCH_SCAN_ROWS): it may hold fewer matches than
  // `limit`, or none, and still name a nextCursor to go on with.
  q: z.string().max(200).optional(),
  group_id: incidentGroupIdSchema.optional(),
  // Incidents a suppression held back the alert of: left out, or only those.
  suppressed: z.enum(["exclude", "only"]).optional(),
});

/** PATCH /incidents/:id/notes: free text, replacing what was there; null clears it. */
export const incidentNotesSchema = z.object({ notes: z.string().max(4000).nullable() });

/** POST /incidents/bulk-ack: up to 500 incidents. */
export const incidentBulkAckSchema = z.object({ ids: z.array(z.string().min(1)).min(1).max(500) });

/** POST /incidents: an event the gateway forwards, an agent reports, or a console key makes by hand. */
export const incidentReportSchema = z.object({
  // Longer is no token id: 400 for every caller, before any lookup.
  tokenId: z.string().min(1).max(TOKEN_ID_MAX_LENGTH),
  severity: incidentSeveritySchema.default("medium"),
  eventId: eventIdSchema.optional(),
  // The fields senders read are checked for every event: a gateway
  // event always passes, an agent-reported one gets no other check.
  event: reportedEventSchema,
});
export type IncidentReport = z.infer<typeof incidentReportSchema>;

/**
 * The most a POST /incidents body may hold, in bytes (128 KiB); a batch
 * applies it to each of its events (`too_large`).
 */
export const INCIDENT_BODY_LIMIT = 131_072;

/** The most events one POST /incidents/batch carries. */
export const INCIDENT_BATCH_MAX = 100;

/** The most a POST /incidents/batch body may hold, in bytes (1 MiB); the gateway builds its batches under it. */
export const INCIDENT_BATCH_BODY_LIMIT = 1_048_576;

/**
 * POST /incidents/batch, the gateway's alone: 1 to 100 events, each the
 * body POST /incidents takes, ingested in order as that route would ingest
 * them one by one. What is documented; the handler checks the envelope
 * (incidentBatchEnvelopeSchema), then each event by itself.
 */
export const incidentBatchSchema = z.object({
  events: z.array(incidentReportSchema).min(1).max(INCIDENT_BATCH_MAX),
});

/**
 * The batch's envelope alone, the only thing that answers 400: an event that
 * does not parse as incidentReportSchema is answered `rejected`, `invalid`,
 * and the others are still ingested.
 */
export const incidentBatchEnvelopeSchema = z.object({
  events: z.array(z.unknown()).min(1).max(INCIDENT_BATCH_MAX),
});

// ---- alert channels --------------------------------------------------------

/** A channel's `config` for each kind, checked once the kind is known. */
export const ALERT_CHANNEL_CONFIG_SCHEMAS: Record<string, z.ZodType> = {
  webhook: z.object({
    url: configUrlSchema,
    secret: z.string().optional(),
    // Not a secret: stored and returned in the clear.
    signing: webhookSigningSchema.optional(),
  }),
  email: z.object({
    smtp_host: z.string().min(1),
    smtp_port: z.number().int().min(1).max(65535).optional(),
    smtp_user: z.string().optional(),
    smtp_pass: z.string().optional(),
    from: z.string().min(3),
    to: z.string().min(3),
    subject_prefix: z.string().optional(),
  }),
  syslog: z.object({
    host: z.string().min(1),
    port: z.number().int().min(1).max(65535).optional(),
    app_name: z.string().optional(),
  }),
  elasticsearch: z.object({
    url: configUrlSchema,
    index: z.string().optional(),
    username: z.string().optional(),
    password: z.string().optional(),
  }),
  loki: z.object({
    url: configUrlSchema,
    labels: z.record(z.string(), z.string()).optional(),
    tenant_id: z.string().optional(),
  }),
};

/** A channel's label: trimmed, then 1 to 80 characters. */
export const alertChannelLabelSchema = z.string().trim().min(1).max(80);

/** POST /alert-channels. */
export const alertChannelCreateSchema = z.object({
  kind: alertChannelKindSchema,
  label: alertChannelLabelSchema,
  filter: alertChannelFilterSchema.nullable().optional(),
  throttle: z.boolean().optional(),
  config: z.record(z.string(), z.unknown()),
});

/** PATCH /alert-channels/:id: at least one field. */
export const alertChannelPatchSchema = z
  .object({
    enabled: z.boolean().optional(),
    config: z.record(z.string(), z.unknown()).optional(),
    label: alertChannelLabelSchema.optional(),
    filter: alertChannelFilterSchema.nullable().optional(),
    throttle: z.boolean().optional(),
  })
  .refine((b) => Object.values(b).some((v) => v !== undefined), {
    message: "nothing to update: provide enabled, config, label, filter and/or throttle",
  });

/** GET /alert-channels/:id/deliveries. */
export const deliveryListQuerySchema = z.object({ limit: z.coerce.number().int().min(1).max(200).default(50) });

// ---- agents ----------------------------------------------------------------

/**
 * Surrounding ASCII spaces, which an enrollment hostname may carry and
 * comparison ignores. A loop over indices, not a regular expression: the
 * value comes from the caller, and a pattern anchored only at the end is
 * quadratic on a long run of spaces inside it.
 */
function trimAsciiSpaces(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value.charCodeAt(start) === 0x20) start++;
  while (end > start && value.charCodeAt(end - 1) === 0x20) end--;
  return value.slice(start, end);
}

/**
 * Code points no hostname may hold (once its surrounding ASCII spaces are
 * trimmed): no host is named so, and such a name could pass for another in
 * the console and in alerts. Every whitespace, space and line separator;
 * controls (Cc); format characters (Cf: zero-width and bidi marks, soft
 * hyphen, tags), which make `host-a` plus a mark read as `host-a`; private
 * use (Co), unassigned (Cn) and lone surrogates (Cs). U+180E and the
 * zero-width characters are Cf; they stay listed for older Unicode data.
 */
const HOSTNAME_FORBIDDEN =
  /[\s\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Cs}\p{Zs}\p{Zl}\p{Zp}\u180E\u200B-\u200D\u2060\uFEFF]/u;

/**
 * The form two enrollment hostnames are compared in: surrounding ASCII
 * spaces trimmed, lowercased (Windows and DNS names are case-insensitive),
 * one trailing dot dropped (`host-a.` is the fully qualified `host-a`).
 * The refusal throttle keys on the same form.
 */
export function hostnameKey(hostname: string): string {
  const name = trimAsciiSpaces(hostname).toLowerCase();
  return name.endsWith(".") ? name.slice(0, -1) : name;
}

/** An enrolling agent's hostname. */
export const enrollHostnameSchema = z
  .string()
  .min(1)
  .max(255)
  .refine((h) => !HOSTNAME_FORBIDDEN.test(trimAsciiSpaces(h)), {
    message: "hostname must not contain whitespace, control, format, private-use or unassigned characters",
  })
  .refine((h) => hostnameKey(h).length > 0, { message: "hostname must name a host" });

/** POST /agent/enroll: the enrollment token travels in the body. */
export const agentEnrollSchema = z.object({
  enrollment_token: z.string().min(1),
  hostname: enrollHostnameSchema,
  platform: z.string().min(1).max(64),
  version: z.string().max(32).default("0.0.0"),
});

/** POST /agent/heartbeat: who is asking, read before the agent's key is checked. */
export const agentHeartbeatIdentitySchema = z.object({ agent_id: z.string().min(1) });

/** The most characters of a deployment's note that are kept. */
export const DEPLOYMENT_NOTE_MAX_CHARS = 200;

/** POST /agent/heartbeat: what the agent reports, read once its key is checked. */
export const agentHeartbeatSchema = z.object({
  version: z.string().max(32).optional(),
  deployment_results: z
    .array(
      z.object({
        id: z.string().min(1),
        ok: z.boolean(),
        error: z.string().max(500).optional(),
        // `already_present: …` from an agent with host-write records.
        note: z.string().max(DEPLOYMENT_NOTE_MAX_CHARS).optional(),
      }),
    )
    .max(100)
    .optional(),
  sensors: heartbeatSensorsSchema.optional(),
  decoy_have: decoyHaveSchema.optional(),
  // Sent by an agent with host-write records on every beat; an older
  // release sends neither.
  host_writes: hostWriteStatusSchema.optional(),
  removal_results: z.array(removalResultSchema).max(MAX_REMOVALS).optional(),
});

/** GET /agents: `full` (the default) with every sensor and its config, `summary` with counts only. */
export const agentListQuerySchema = z.object({ view: agentListViewSchema.default("full") });

/** PATCH /agents/:id: the operator's memo; null clears it. */
export const agentPatchSchema = z.object({ memo: z.string().max(500).nullable() });

/** POST /agents/:id/deploy: a token's files to a directory on the host. */
export const retireDeploymentSchema = z.object({
  deploymentId: z.string().regex(/^cmp_[a-z0-9]{12}$/),
}).strict();

export const agentDeploySchema = z.object({
  campaign: z.boolean().optional(),
  token_id: z.string().min(1),
  target_dir: z.string().min(1).max(DEPLOY_TARGET_DIR_MAX),
});

/** POST /enrollment-tokens. */
export const enrollmentTokenCreateSchema = z.object({
  label: z.string().min(1).max(128),
  expires_in_hours: z.number().int().min(1).max(8760).optional(),
  // Whether an agent it enrolls waits for approval; a new token holds them.
  approval: enrollApprovalSchema.default("required"),
});

/** PATCH /enrollment-tokens/:id. */
export const enrollmentTokenPatchSchema = z.object({ approval: enrollApprovalSchema }).strict();

// ---- breadcrumbs -----------------------------------------------------------

/** One breadcrumb state or several, comma-separated. */
const breadcrumbStatesQuerySchema = z
  .string()
  .max(200)
  .transform((v) => v.split(","))
  .pipe(z.array(breadcrumbStateSchema).min(1).max(breadcrumbStateSchema.options.length));

/** GET /breadcrumbs: an agent, and one state or several, comma-separated. */
export const breadcrumbListQuerySchema = z.object({
  agent: z.string().min(1).max(64).optional(),
  state: breadcrumbStatesQuerySchema.optional(),
});

/** GET /breadcrumbs/counts: one state or several, comma-separated (every state when omitted). */
export const breadcrumbCountsQuerySchema = z.object({
  state: breadcrumbStatesQuerySchema.optional(),
});

// ---- releases and code signing ----------------------------------------------

/** A release version as `make release` takes it. */
export const RELEASE_VERSION_PATTERN = /^v?[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/;

/** POST /agent-releases/build. */
export const releaseBuildSchema = z.object({ version: z.string().regex(RELEASE_VERSION_PATTERN, "invalid version") });

/** POST /release-keys. */
export const releaseKeyCreateSchema = z.object({ label: z.string().min(1).max(200) });

/** POST /agent-releases/sign. */
export const releaseSignSchema = z.object({
  keyId: z.string().min(1).max(64),
  version: z.string().min(1).max(100).optional(),
});

/** POST /codesign-certs: generate a self-signed certificate, or upload a PFX (base64). */
export const codesignCertCreateSchema = z.union([
  z.object({
    label: z.string().min(1).max(128),
    generate: z.literal(true),
    commonName: z
      .string()
      .min(1)
      .max(64)
      .regex(/^[A-Za-z0-9_ .,'()-]+$/, "invalid characters in common name"),
    passphrase: z.string().min(4).max(128),
  }),
  z.object({
    label: z.string().min(1).max(128),
    pfx: z.string().min(100),
    passphrase: z.string().min(1).max(128),
  }),
]);

/** POST /agent-releases/codesign. */
export const releaseCodesignSchema = z.object({ certId: z.string().min(1).max(64) });
