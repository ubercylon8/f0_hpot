/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import { attackSchema } from "./attack.js";
import { cidrSchema, type Cidr } from "./cidr.js";
import { incidentSeveritySchema, sourceLabelsSchema } from "./incident.js";
import { tokenTypeSchema } from "./token.js";
import { tokenTagsSchema, utcDatetimeSchema } from "./token-meta.js";

/*
 * Triage: incident groups, known networks and suppressions.
 */

// ---- Incident groups ------------------------------------------------------

/** A group closes this long after its last hit (by ingest time). */
export const INCIDENT_GROUP_WINDOW_MS = 86_400_000;

/** A group id: `grp_` and 12 characters at ingest (`newId("grp")`), 16 hex from the backfill. */
export const incidentGroupIdSchema = z.string().regex(/^grp_[0-9a-z]{12,16}$/, "not a valid incident group id");

export const investigationStatusSchema = z.enum(["new", "investigating", "resolved"]);
export const resolutionReasonSchema = z.enum(["confirmed", "benign", "false_positive", "test", "duplicate", "other"]);
export const ASSIGNEE_MAX = 80;
const assigneeSchema = z.string().trim().min(1).max(ASSIGNEE_MAX).regex(/^[^\p{Cc}\p{Cf}]+$/u);
export const incidentWorkflowSchema = z.object({
  status: investigationStatusSchema,
  assignee: assigneeSchema.nullable(),
  resolution: resolutionReasonSchema.nullable(),
  version: z.number().int().nonnegative(),
});
export type IncidentWorkflow = z.infer<typeof incidentWorkflowSchema>;

/** One group: the incidents of one token from one source, while hits keep coming within the window. */
export const incidentGroupSchema = z.object({
  id: z.string(),
  tokenId: z.string(),
  tokenType: tokenTypeSchema,
  tokenTags: z.array(z.string()),
  /** The source address, or the agent id and sensor for an agent event without one, or `-`. */
  sourceKey: z.string(),
  sourceIp: z.string().nullable(),
  agentId: z.string().nullable(),
  firstSeenAt: z.string(),
  lastSeenAt: z.string(),
  firstReceivedAt: z.string(),
  lastReceivedAt: z.string(),
  count: z.number().int().min(0),
  maxSeverity: incidentSeveritySchema,
  unacknowledgedCount: z.number().int().min(0),
  suppressedCount: z.number().int().min(0),
  notes: z.string().nullable(),
  workflow: incidentWorkflowSchema.optional(), // absent from older APIs
  /** Whether a new hit would still join it. */
  open: z.boolean(),
  latest: z
    .object({
      id: z.string(),
      severity: incidentSeveritySchema,
      seenAt: z.string(),
      event: z.record(z.string(), z.unknown()),
    })
    .nullable(),
  /** The suppressions that held back alerts of its incidents, at most three. */
  suppressions: z.array(z.object({ id: z.string(), reason: z.string() })).max(3),
  sourceLabels: sourceLabelsSchema.nullable(),
  /** The ATT&CK techniques (attack.ts) of its token and, for an agent's, its sensor, found at read time; absent from an older API. */
  attack: attackSchema.optional(),
});
export type IncidentGroup = z.infer<typeof incidentGroupSchema>;

/**
 * The query of GET /api/v1/incident-groups. `q` (a substring of a group's
 * incidents' events) reads the incidents of about 50,000 a request
 * (SEARCH_SCAN_ROWS, whole groups at a time): a page may hold fewer groups
 * than `limit`, or none, and still name a `nextCursor` to go on with.
 */
export const incidentGroupsQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(50),
  cursor: z.string().min(1).max(200).optional(),
  status: investigationStatusSchema.optional(),
  assignee: assigneeSchema.optional(),
  unassigned: z.literal("true").optional(),
  acknowledged: z.enum(["true", "false"]).optional(),
  source_ip: z.string().max(100).optional(),
  severity: incidentSeveritySchema.optional(),
  type: z.string().max(64).optional(),
  token_id: z.string().max(64).optional(),
  q: z.string().max(200).optional(),
  suppressed: z.enum(["exclude", "only"]).optional(),
});
export type IncidentGroupsQuery = z.infer<typeof incidentGroupsQuerySchema>;

export const incidentGroupPageSchema = z.object({
  groups: z.array(incidentGroupSchema),
  nextCursor: z.string().nullable(),
});
export type IncidentGroupPage = z.infer<typeof incidentGroupPageSchema>;

/**
 * Acknowledge a group: its incidents received up to `through` (the time the
 * console showed, as UTC ISO, compared as text with `received_at`), all when absent.
 */
/** Groups one bulk acknowledgement names, at most. */
export const INCIDENT_GROUP_BULK_ACK_MAX = 200;
/** A group's notes, at most this many characters. */
export const INCIDENT_GROUP_NOTES_MAX = 4000;

export const incidentGroupAckSchema = z.object({ through: utcDatetimeSchema.optional() }).strict();
export const incidentGroupBulkAckSchema = z
  .object({
    ids: z.array(incidentGroupIdSchema).min(1).max(INCIDENT_GROUP_BULK_ACK_MAX),
    through: utcDatetimeSchema.optional(),
  })
  .strict();
export const incidentWorkflowUpdateSchema = incidentWorkflowSchema.extend({
  notes: z.string().max(INCIDENT_GROUP_NOTES_MAX).nullable(),
  lastIncidentId: z.string().min(1).max(100),
  count: z.number().int().positive(),
}).strict().refine((v) => (v.status === "resolved") === (v.resolution !== null), {
  message: "A resolution reason is required only for resolved investigations",
});
export type IncidentWorkflowUpdate = z.infer<typeof incidentWorkflowUpdateSchema>;

export const incidentGroupNotesSchema = z.object({ notes: z.string().max(INCIDENT_GROUP_NOTES_MAX).nullable() }).strict();

// ---- Known networks -------------------------------------------------------

export const MAX_KNOWN_NETWORKS = 1000;
export const KNOWN_NETWORK_LABEL_MAX = 80;
export const KNOWN_NETWORK_NOTE_MAX = 500;

const knownNetworkLabelSchema = z.string().trim().min(1).max(KNOWN_NETWORK_LABEL_MAX);
const knownNetworkNoteSchema = z
  .string()
  .trim()
  .max(KNOWN_NETWORK_NOTE_MAX)
  .transform((v) => (v === "" ? null : v))
  .nullable();

export const knownNetworkInputSchema = z
  .object({
    cidr: cidrSchema,
    label: knownNetworkLabelSchema,
    note: knownNetworkNoteSchema.optional(),
  })
  .strict();

export const knownNetworkPatchSchema = z
  .object({
    cidr: cidrSchema.optional(),
    label: knownNetworkLabelSchema.optional(),
    note: knownNetworkNoteSchema.optional(),
  })
  .strict()
  .refine((p) => Object.values(p).some((v) => v !== undefined), "nothing to change");

export const knownNetworkSchema = z.object({
  id: z.string(),
  cidr: z.string(),
  label: z.string(),
  note: z.string().nullable(),
  createdAt: z.string(),
  updatedAt: z.string(),
});
export type KnownNetwork = z.infer<typeof knownNetworkSchema>;

// ---- Suppressions ---------------------------------------------------------

/** The longest a suppression lasts, from its start. */
export const SUPPRESSION_MAX_MS = 90 * 86_400_000;
/** The broadest network a suppression covers, by family. */
export const SUPPRESSION_MIN_PREFIX = { 4: 16, 6: 48 } as const;
export const MAX_LIVE_SUPPRESSIONS = 100;
export const SUPPRESSION_REASON_MAX = 500;
export const MAX_SUPPRESSION_TYPES = 32;
/**
 * The furthest ahead a suppression may start (create and edit): it is
 * announced when it is made, and a start months away would begin long after
 * anyone remembers it.
 */
export const SUPPRESSION_MAX_LEAD_MS = 30 * 86_400_000;

/**
 * The API's words when it refuses a suppression's network or window (the
 * `message` beside each `error` code); the console says the same before it
 * sends one.
 */
export const SUPPRESSION_REFUSAL_MESSAGES = {
  cidr_too_broad: "a suppression covers at most a /16 (IPv4) or a /48 (IPv6)",
  window_invalid: "the end must be after the start and in the future",
  window_too_long: "a suppression lasts at most 90 days from its start",
  start_too_late: "a suppression starts at most 30 days from now",
} as const;

const suppressionTypesSchema = z
  .array(tokenTypeSchema)
  .max(MAX_SUPPRESSION_TYPES)
  .transform((types) => [...new Set(types)].sort());

const suppressionReasonSchema = z.string().trim().min(1).max(SUPPRESSION_REASON_MAX);

/** A new suppression: a network, optionally narrowed to token tags and types, for a window with a reason. */
export const suppressionInputSchema = z
  .object({
    cidr: cidrSchema,
    tokenTags: tokenTagsSchema.default([]),
    tokenTypes: suppressionTypesSchema.default([]),
    startsAt: utcDatetimeSchema.optional(),
    endsAt: utcDatetimeSchema,
    reason: suppressionReasonSchema,
  })
  .strict();
export type SuppressionInput = z.infer<typeof suppressionInputSchema>;

export const suppressionPatchSchema = z
  .object({
    cidr: cidrSchema.optional(),
    tokenTags: tokenTagsSchema.optional(),
    tokenTypes: suppressionTypesSchema.optional(),
    startsAt: utcDatetimeSchema.optional(),
    endsAt: utcDatetimeSchema.optional(),
    reason: suppressionReasonSchema.optional(),
  })
  .strict()
  .refine((p) => Object.values(p).some((v) => v !== undefined), "nothing to change");
export type SuppressionPatch = z.infer<typeof suppressionPatchSchema>;

export const suppressionStateSchema = z.enum(["scheduled", "active", "expired", "ended"]);
export type SuppressionState = z.infer<typeof suppressionStateSchema>;

/**
 * A suppression's state at `now` (ms): its window is half-open, active from
 * `startsAt` until `endsAt`. A time that does not parse makes it `expired`
 * (fail closed: it never suppresses).
 */
export function suppressionStateOf(
  s: { startsAt: string; endsAt: string; endedAt: string | null },
  now: number,
): SuppressionState {
  if (s.endedAt !== null) return "ended";
  const start = Date.parse(s.startsAt);
  const end = Date.parse(s.endsAt);
  if (!Number.isFinite(start) || !Number.isFinite(end) || !Number.isFinite(now)) return "expired";
  if (now < start) return "scheduled";
  if (now >= end) return "expired";
  return "active";
}

/**
 * Why a window cannot be a suppression's, or null: `window_invalid` when it
 * ends at or before its start or at or before `now`; `window_too_long` when
 * it lasts more than SUPPRESSION_MAX_MS (exactly that is allowed).
 */
export function suppressionWindowError(
  startsAt: string,
  endsAt: string,
  now: number,
): "window_invalid" | "window_too_long" | null {
  const start = Date.parse(startsAt);
  const end = Date.parse(endsAt);
  if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start || end <= now) return "window_invalid";
  if (end - start > SUPPRESSION_MAX_MS) return "window_too_long";
  return null;
}

/** Whether a network is broader than a suppression may cover. */
export function cidrTooBroad(cidr: Cidr): boolean {
  return cidr.prefix < SUPPRESSION_MIN_PREFIX[cidr.family];
}

export const suppressionSchema = z.object({
  id: z.string(),
  cidr: z.string(),
  tokenTags: z.array(z.string()),
  tokenTypes: z.array(tokenTypeSchema),
  startsAt: z.string(),
  endsAt: z.string(),
  reason: z.string(),
  createdAt: z.string(),
  createdBy: z.string(),
  updatedAt: z.string(),
  revision: z.number().int().min(0),
  endedAt: z.string().nullable(),
  endedBy: z.string().nullable(),
  state: suppressionStateSchema,
});
export type Suppression = z.infer<typeof suppressionSchema>;

/**
 * The answer to a suppression change: the row, and whether a system alert
 * announcing it was enqueued. `unchanged` marks an edit whose values were
 * all the stored ones: nothing was written, announced or audited.
 */
export const suppressionChangeSchema = z.object({
  suppression: suppressionSchema,
  announced: z.boolean(),
  unchanged: z.literal(true).optional(),
});
export type SuppressionChange = z.infer<typeof suppressionChangeSchema>;
