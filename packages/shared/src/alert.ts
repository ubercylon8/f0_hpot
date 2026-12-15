/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import { attackSchema } from "./attack.js";
import { incidentBreadcrumbSchema, incidentSeveritySchema } from "./incident.js";
import { tokenTypeSchema } from "./token.js";
import { tokenTagSchema } from "./token-meta.js";

export const eventIdSchema = z.string().regex(/^[a-z0-9]{16,64}$/);
export type EventId = z.infer<typeof eventIdSchema>;

export const alertKindSchema = z.enum(["incident", "digest", "system"]);
export type AlertKind = z.infer<typeof alertKindSchema>;

export const systemAlertCodeSchema = z.enum([
  "channel_failing",
  "channel_recovered",
  "alerts_expired",
  "backlog_summary",
  "gateway_silent",
  "gateway_recovered",
  "gateway_dropped",
  "agent_silent",
  "agent_recovered",
  "sensor_failed",
  "agent_report_refused",
  "agent_enroll_refused",
  "token_review_due",
  "suppression_changed",
  "channel_changed",
  "token_tags_changed",
  "agent_pending_approval",
  "group_sensors_reduced",
]);
export type SystemAlertCode = z.infer<typeof systemAlertCodeSchema>;

export const deliveryStatusSchema = z.enum(["pending", "sending", "sent", "dead", "cancelled", "summarized"]);
export type DeliveryStatus = z.infer<typeof deliveryStatusSchema>;

/**
 * The longest URL an operator may give an alert channel or a website clone.
 * It applies to create and update input only: a longer URL stored before
 * the cap keeps reading and sending.
 */
export const MAX_CONFIG_URL_CHARS = 2048;
/** An operator-given URL (channel `url`, clone `target_url`). */
export const configUrlSchema = z.string().max(MAX_CONFIG_URL_CHARS).url();

/**
 * The `error` of the 400 that PATCH /api/v1/alert-channels/:id answers when
 * an edit would keep a stored secret while changing where the channel sends
 * (or how a webhook presents its secret): the secret must be entered again.
 */
export const CHANNEL_SECRET_REQUIRED = "secret_required";

/** A channel filter's token tags: at most this many (any of them routes the alert). */
export const CHANNEL_FILTER_TAGS_MAX = 32;

export const alertChannelFilterSchema = z
  .object({
    minSeverity: incidentSeveritySchema.optional(),
    tokenTypes: z.array(tokenTypeSchema).max(32).optional(),
    tokenIds: z.array(z.string().max(64)).max(200).optional(),
    /** Any of these token tags; a system alert carries no tags. */
    tags: z.array(tokenTagSchema).max(CHANNEL_FILTER_TAGS_MAX).optional(),
    system: z.boolean().optional(),
  })
  .strict();
export type AlertChannelFilter = z.infer<typeof alertChannelFilterSchema>;

export const alertPayloadSchema = z.object({
  alertId: z.string(),
  kind: alertKindSchema,
  tokenId: z.string(),
  tokenType: z.string(),
  severity: incidentSeveritySchema,
  incidentId: z.string(),
  seenAt: z.string().datetime(),
  receivedAt: z.string().datetime(),
  event: z.record(z.string(), z.unknown()),
  digest: z
    .object({
      suppressedCount: z.number().int(),
      firstAt: z.string().datetime(),
      lastAt: z.string().datetime(),
      sources: z
        .object({
          distinct: z.number().int(),
          top: z.array(z.object({ ip: z.string(), count: z.number().int() })),
        })
        .optional(),
    })
    .optional(),
  system: z
    .object({
      code: systemAlertCodeSchema,
      message: z.string(),
      subject: z.string().optional(),
    })
    .optional(),
  /**
   * The agent that reported the incident, when it came through the agent
   * path. Absent for the gateway's and a console key's events, and in
   * alerts stored before it existed.
   */
  agent: z.object({ id: z.string(), hostname: z.string() }).optional(),
  /**
   * An incident alert's breadcrumb (incidentBreadcrumbSchema): where the
   * credential the honeypot captured was planted, and by which proof.
   * Absent when there is none, and in alerts stored before it existed.
   */
  breadcrumb: incidentBreadcrumbSchema.nullable().optional(),
  /**
   * The incident's ATT&CK techniques (attack.ts), found when the alert is
   * queued. Absent from alerts stored before it existed.
   */
  attack: attackSchema.optional(),
});
export type AlertPayload = z.infer<typeof alertPayloadSchema>;

/**
 * What kind of failure a channel's last attempt was, in the words the API's
 * `failureClass` chooses (apps/api/src/alerts/types.ts): `refused redirect`,
 * `HTTP <status>`, `timeout`, `connection refused`, `TLS error` or `other`.
 * Never the receiver's own words.
 */
export const channelFailureClassSchema = z.union([
  z.enum(["refused redirect", "timeout", "connection refused", "TLS error", "other"]),
  z.string().regex(/^HTTP [1-5]\d\d$/),
]);
export type ChannelFailureClass = z.infer<typeof channelFailureClassSchema>;

export const channelHealthSchema = z.object({
  state: z.enum(["healthy", "failing"]),
  failingSince: z.string().nullable(),
  lastSuccessAt: z.string().nullable(),
  lastError: z.string().nullable(),
  /** The class of the last error (channelFailureClassSchema); null when no failure is recorded. */
  lastErrorClass: channelFailureClassSchema.nullable(),
  queued: z.number().int(),
  nextAttemptAt: z.string().nullable(),
});
export type ChannelHealth = z.infer<typeof channelHealthSchema>;

export const gatewayStatusReportSchema = z.object({
  queued: z.number().int().min(0),
  oldestAgeSec: z.number().int().min(0),
  dropped: z.number().int().min(0),
  startedAt: z.string().datetime(),
  version: z.string().max(64),
});
export type GatewayStatusReport = z.infer<typeof gatewayStatusReportSchema>;

export const pipelineStatusSchema = z.object({
  outbox: z.object({
    pending: z.number().int(),
    oldestPendingAgeSec: z.number().int().nullable(),
    dead24h: z.number().int(),
  }),
  gateway: z.object({
    state: z.enum(["unknown", "ok", "silent"]),
    lastSeenAt: z.string().nullable(),
    queued: z.number().int(),
    dropped: z.number().int(),
  }),
});
export type PipelineStatus = z.infer<typeof pipelineStatusSchema>;
