/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import { CLOUD_AUDIT_ACTIONS } from "./cloud.js";

export const roleSchema = z.enum(["viewer", "analyst", "operator", "admin"]);
export type Role = z.infer<typeof roleSchema>;

export const permissionSchema = z.enum([
  "read",
  "incidents:triage",
  "credentials:reveal",
  "tokens:write",
  "agents:write",
  "channels:write",
  "releases:write",
  "keys:manage",
  "audit:read",
]);
export type Permission = z.infer<typeof permissionSchema>;

export const ROLE_PERMISSIONS: Record<Role, readonly Permission[]> = {
  viewer: ["read"],
  analyst: ["read", "incidents:triage", "credentials:reveal"],
  operator: ["read", "incidents:triage", "tokens:write", "agents:write", "channels:write"],
  admin: [...permissionSchema.options],
};

export function roleHas(role: Role, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role].includes(permission);
}

/** How a route is guarded when it is not a permission. */
export const routeScopeSchema = z.enum(["open", "internal", "agent", "enrollment"]);
export type RouteScope = z.infer<typeof routeScopeSchema>;

export const auditActionSchema = z.enum([
  "auth.login",
  "auth.login_failed",
  "user.list",
  "user.disable",
  "user.enable",
  "user.sessions_end",
  "auth.logout",
  "auth.forbidden",
  "key.create",
  "key.revoke",
  "key.expired_use",
  "token.create",
  "token.update",
  "token.status",
  "token.check",
  "token.delete",
  "token.bulk",
  "token.reclone",
  "token.image_upload",
  "incident.create",
  "incident.ack",
  "incident.bulk_ack",
  "incident.notes",
  "credential.reveal",
  "agent.update",
  "agent.revoke",
  "agent.sensors_set",
  "agent.deploy",
  "agent.deployment.retire",
  "campaign.retire",
  "agent.reenroll_open",
  "agent.enroll",
  "agent.enroll_refused",
  "agent.report_refused",
  "breadcrumb.plant",
  "breadcrumb.retire",
  "breadcrumb.abandon",
  "breadcrumb.reveal",
  "breadcrumb.state",
  "enrollment_token.create",
  "enrollment_token.delete",
  "bootstrap_token.view",
  "channel.create",
  "channel.update",
  "channel.delete",
  "channel.test",
  "delivery.retry",
  "release.build",
  "release.delete",
  "release.sign",
  "release.codesign",
  "release_key.create",
  "release_key.delete",
  "codesign_cert.create",
  "codesign_cert.delete",
  "audit.view",
  "system.open_mode",
  "system.plaintext_mode",
  "system.secrets_sealed",
  "system.master_key_rotated",
  "system.breadcrumb_keys_rekeyed",
  "system.retention",
  ...CLOUD_AUDIT_ACTIONS,
  "token.bulk_tags",
  "incident_group.ack",
  "incident_group.bulk_ack",
  "incident_group.notes",
  "incident_group.workflow",
  "known_network.create",
  "known_network.update",
  "known_network.delete",
  "suppression.create",
  "suppression.update",
  "suppression.end",
  "auth.step_up",
  "auth.step_up_failed",
  "agent.approve",
  "agent.reject",
  "agent_group.create",
  "agent_group.update",
  "agent_group.delete",
  "agent_group.members_add",
  "agent_group.member_remove",
  "enrollment_token.update",
]);
export type AuditAction = z.infer<typeof auditActionSchema>;

/** How long a console session's confirmation with its key allows a secret reveal (step-up). */
export const STEP_UP_WINDOW_MS = 300_000;

export const auditActorKindSchema = z.enum(["key", "env_admin", "user", "agent", "system", "anonymous"]);
export type AuditActorKind = z.infer<typeof auditActorKindSchema>;

export const auditOutcomeSchema = z.enum(["ok", "denied", "error"]);
export type AuditOutcome = z.infer<typeof auditOutcomeSchema>;

export const auditEntrySchema = z.object({
  id: z.number().int(),
  at: z.string().datetime(),
  actorKind: auditActorKindSchema,
  actorId: z.string().nullable(),
  actorLabel: z.string().nullable(),
  role: roleSchema.nullable(),
  action: auditActionSchema,
  targetType: z.string().nullable(),
  targetId: z.string().nullable(),
  sourceIp: z.string().nullable(),
  outcome: auditOutcomeSchema,
  detail: z.record(z.string(), z.unknown()).nullable(),
});
export type AuditEntry = z.infer<typeof auditEntrySchema>;

export const auditPageSchema = z.object({
  entries: z.array(auditEntrySchema),
  nextBefore: z.number().int().nullable(),
});
export type AuditPage = z.infer<typeof auditPageSchema>;

/**
 * The query of GET /api/v1/audit. `before` pages by id (rows older than
 * it); `since` and `until` are inclusive; `actor` equals the actor's id or
 * its label.
 */
export const auditQuerySchema = z.object({
  before: z.coerce.number().int().min(1).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  action: auditActionSchema.optional(),
  actor: z.string().min(1).max(256).optional(),
  outcome: auditOutcomeSchema.optional(),
  since: z.string().datetime({ offset: true }).optional(),
  until: z.string().datetime({ offset: true }).optional(),
});
/** The query as the API reads it, `limit` defaulted. */
export type AuditQuery = z.infer<typeof auditQuerySchema>;

/**
 * The event-detail keys that hold a captured credential: `password` from the
 * SSH sensor, `hashcat` from the SMB, SMB1 and RDP sensors (SMB1 legacy
 * password bytes travel inside that line). `http_login` sends `password_len` only.
 */
export const CAPTURED_CREDENTIAL_FIELDS = ["password", "hashcat"] as const;
export type CapturedCredentialField = (typeof CAPTURED_CREDENTIAL_FIELDS)[number];

export const capturedEntrySchema = z.object({
  name: z.string(),
  length: z.number().int().min(0),
  expired: z.boolean().optional(),
  /**
   * The agent held the value in memory only and lost it (a restart, or its
   * held values full) before the event was sent: only the name and length
   * arrived. Proves nothing.
   */
  lost: z.boolean().optional(),
});
export type CapturedEntry = z.infer<typeof capturedEntrySchema>;

/**
 * 200 of POST /api/v1/incidents/:id/reveal: each captured value by entry
 * name, and the names whose value retention deleted (only when some were).
 */
export const credentialRevealSchema = z.object({
  secrets: z.record(z.string(), z.string()),
  expired: z.array(z.string()).optional(),
});
export type CredentialReveal = z.infer<typeof credentialRevealSchema>;

export const accessKeyCreateInputSchema = z
  .object({
    label: z.string().min(1).max(128),
    role: roleSchema,
    expires_in_days: z.number().int().min(1).max(3650).optional(),
  })
  .strict();
export type AccessKeyCreateInput = z.infer<typeof accessKeyCreateInputSchema>;

export const accessKeyRowSchema = z.object({
  bearerUses: z.number().int().nonnegative().optional(),
  id: z.string(),
  label: z.string(),
  role: roleSchema,
  createdAt: z.string(),
  lastUsedAt: z.string().nullable(),
  expiresAt: z.string().nullable(),
  createdBy: z.string().nullable(),
});
export type AccessKeyRow = z.infer<typeof accessKeyRowSchema>;

export const meResponseSchema = z.object({
  kind: z.enum(["key", "env_admin", "user", "anonymous"]),
  id: z.string(),
  label: z.string(),
  role: roleSchema,
  permissions: z.array(permissionSchema),
  expiresAt: z.string().nullable(),
  sessionExpiresAt: z.string().nullable(),
});
export type MeResponse = z.infer<typeof meResponseSchema>;

export const signInErrorCodeSchema = z.enum([
  "provider_error", "expired", "no_role", "disabled", "step_up_stale", "step_up_mismatch",
]);
export type SignInErrorCode = z.infer<typeof signInErrorCodeSchema>;

/** GET /api/v1/auth/config */
export const authConfigResponseSchema = z.object({
  oidc: z.object({ enabled: z.boolean(), providerName: z.string().max(64).nullable() }),
  keySignIn: z.boolean(),
});

export const userRowSchema = z.object({
  id: z.string(),
  email: z.string().max(256).nullable(),
  name: z.string().max(256).nullable(),
  role: roleSchema,
  disabledAt: z.string().nullable(),
  createdAt: z.string(),
  lastSignInAt: z.string().nullable(),
});
/** GET /api/v1/auth/users: at most 500 rows, latest sign-in first. */
export const userListResponseSchema = z.object({ users: z.array(userRowSchema).max(500) });
export const endUserSessionsResponseSchema = z.object({ ended: z.number().int().nonnegative() });
export const userIdParamsSchema = z.object({ id: z.string().regex(/^usr_[23456789abcdefghjkmnpqrstuvwxyz]{12}$/) });
export type AuthConfigResponse = z.infer<typeof authConfigResponseSchema>;
export type UserRow = z.infer<typeof userRowSchema>;
export type UserListResponse = z.infer<typeof userListResponseSchema>;
export type UserIdParams = z.infer<typeof userIdParamsSchema>;

export const secretsAtRestSchema = z.enum(["encrypted", "plaintext"]);
export type SecretsAtRest = z.infer<typeof secretsAtRestSchema>;

export const webhookSigningSchema = z.enum(["hmac", "legacy"]);
export type WebhookSigning = z.infer<typeof webhookSigningSchema>;

export const retentionStatusSchema = z.object({
  credentialDays: z.number().int(),
  incidentDays: z.number().int(),
  auditDays: z.number().int(),
});
export type RetentionStatus = z.infer<typeof retentionStatusSchema>;

/**
 * What an example configuration once shipped for the admin token, the
 * internal secret and the enrollment token. A value that begins so is known
 * to everyone, so nothing starts with one.
 */
export const PLACEHOLDER_SECRET_PREFIX = "change-me";

/**
 * Why a service must not start with this environment, or null: the first
 * of `names` whose value begins with PLACEHOLDER_SECRET_PREFIX. The message
 * names the variable and says how to make a real value; it never holds the
 * value itself.
 */
export function placeholderSecretRefusal(
  env: Readonly<Record<string, string | undefined>>,
  names: readonly string[],
): string | null {
  const name = names.find((n) => env[n]?.trim().startsWith(PLACEHOLDER_SECRET_PREFIX));
  if (name === undefined) return null;
  return (
    `${name} still holds a placeholder (a value beginning with "${PLACEHOLDER_SECRET_PREFIX}"), which is public. ` +
    `Set it to a secret of your own, for example the output of \`openssl rand -hex 32\`, ` +
    `and give the same value to everything that uses it.`
  );
}

export const oidcBeginQuerySchema = z.object({ returnTo: z.string().optional() });
export const oidcCallbackQuerySchema = z.object({
  code: z.string().optional(),
  state: z.string().optional(),
  error: z.string().optional(),
});
