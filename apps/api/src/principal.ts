/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { readerWrites } from "./reader/protocol.js";
import { eq, sql } from "drizzle-orm";
import type { FastifyRequest } from "fastify";
import {
  ROLE_PERMISSIONS,
  permissionSchema,
  roleSchema,
  type Permission,
  type Role,
} from "@f0/deception-shared";
import { recordAudit } from "./audit.js";
import { findAgentByKey, hashApiKey, isOpenMode, type AuthContext } from "./auth.js";
import type { Db } from "./db/index.js";
import { apiKeys, pipelineState } from "./db/schema.js";
import { findEnrollmentCredential } from "./enrollment.js";
import { hashEquals, secretEquals } from "./secret-compare.js";
import { findUser, userLabel } from "./users/store.js";
import { adminTokenHash, findSession, parseCookies, SESSION_COOKIE } from "./sessions.js";

export type PrincipalKind = "key" | "env_admin" | "user" | "gateway" | "agent" | "enrollment" | "anonymous";

/** Who a request is. Built by resolvePrincipal; what it may do is decided by route-access.ts. */
export interface Principal {
  kind: PrincipalKind;
  /** key id | user id | "env_admin" | "gateway" | agent id | enrollment token id or "bootstrap" | "open-mode" */
  id: string;
  label: string;
  /** null for gateway, agent, enrollment */
  role: Role | null;
  permissions: Permission[];
  via: "bearer" | "session" | "none";
  keyExpiresAt: string | null;
  sessionExpiresAt: string | null;
  /**
   * When the session last confirmed its key (sign-in or step-up); null for
   * a session that never has (opened before step-up) and for anything but
   * a session.
   */
  sessionConfirmedAt: string | null;
}

const KEY_PREFIX = "f0k_";

function bearerValue(request: FastifyRequest): string | undefined {
  const auth = request.headers.authorization;
  if (!auth?.startsWith("Bearer ")) return undefined;
  return auth.slice(7).trim() || undefined;
}

function consolePrincipal(
  kind: "key" | "env_admin" | "user",
  id: string,
  label: string,
  role: Role,
  how: {
    via: "bearer" | "session";
    keyExpiresAt?: string | null;
    sessionExpiresAt?: string | null;
    sessionConfirmedAt?: string | null;
  },
): Principal {
  return {
    kind,
    id,
    label,
    role,
    permissions: [...ROLE_PERMISSIONS[role]],
    via: how.via,
    keyExpiresAt: how.keyExpiresAt ?? null,
    sessionExpiresAt: how.sessionExpiresAt ?? null,
    sessionConfirmedAt: how.via === "session" ? (how.sessionConfirmedAt ?? null) : null,
  };
}

function servicePrincipal(kind: "gateway" | "agent" | "enrollment", id: string, label: string): Principal {
  return {
    kind,
    id,
    label,
    role: null,
    permissions: [],
    via: "bearer",
    keyExpiresAt: null,
    sessionExpiresAt: null,
    sessionConfirmedAt: null,
  };
}

const keyColumns = {
  id: apiKeys.id,
  label: apiKeys.label,
  role: apiKeys.role,
  expiresAt: apiKeys.expiresAt,
};
type KeyRow = { id: string; label: string; role: string; expiresAt: string | null };

const EXPIRED_USE_INTERVAL_MS = 3_600_000;
const EXPIRED_USE_PRUNE_AT = 1024;
/** Per database: key id → when its last key.expired_use row was written. */
const expiredUseNoted = new WeakMap<Db, Map<string, number>>();

/**
 * Write a key.expired_use row for a use of an expired key, at most once an
 * hour per key (in memory: a restart may write one more).
 */
export function noteExpiredUse(
  db: Db,
  key: { id: string; label: string; role: Role; expiresAt: string | null },
  now: number,
  sourceIp: string | null,
): void {
  const post = readerWrites.get(db);
  if (post) return post({ kind: "expired", key, now, sourceIp });
  let noted = expiredUseNoted.get(db);
  if (!noted) {
    noted = new Map();
    expiredUseNoted.set(db, noted);
  }
  const last = noted.get(key.id);
  if (last !== undefined && now - last < EXPIRED_USE_INTERVAL_MS) return;
  recordAudit(
    db,
    {
      actor: { kind: "key", id: key.id, label: key.label, role: key.role },
      action: "key.expired_use",
      outcome: "denied",
      target: { type: "key", id: key.id },
      sourceIp,
      detail: { expiresAt: key.expiresAt },
    },
    new Date(now),
  );
  noted.set(key.id, now);
  if (noted.size > EXPIRED_USE_PRUNE_AT) {
    for (const [id, at] of noted) if (now - at >= EXPIRED_USE_INTERVAL_MS) noted.delete(id);
  }
}

/**
 * The key a row describes, if it may act now: its role is known and its
 * expiry, when it has one, is still ahead. An expiry that does not parse
 * counts as passed; a use of an expired key is audited (noteExpiredUse).
 * Records the use (last_used_at).
 */
function liveKey(
  db: Db,
  row: KeyRow | undefined,
  bearer: boolean,
  now: number,
  sourceIp: string | null,
): { id: string; label: string; role: Role; expiresAt: string | null } | null {
  if (!row) return null;
  const role = roleSchema.safeParse(row.role);
  if (!role.success) return null;
  if (row.expiresAt !== null) {
    const expiresAt = Date.parse(row.expiresAt);
    if (!Number.isFinite(expiresAt) || now >= expiresAt) {
      noteExpiredUse(db, { id: row.id, label: row.label, role: role.data, expiresAt: row.expiresAt }, now, sourceIp);
      return null;
    }
  }
  const post = readerWrites.get(db);
  if (post) post({ kind: "key", id: row.id, now, bearer });
  else db.update(apiKeys).set({
    lastUsedAt: new Date(now).toISOString(),
    ...(bearer ? { bearerUses: sql`${apiKeys.bearerUses} + 1` } : {}),
  }).where(eq(apiKeys.id, row.id)).run();
  return { id: row.id, label: row.label, role: role.data, expiresAt: row.expiresAt };
}

/** A stored console key, presented as a bearer. Null for anything else; an expired key is null like an unknown one. */
function keyPrincipal(db: Db, value: string, now: number, sourceIp: string | null, bearer: boolean): Principal | null {
  if (!value.startsWith(KEY_PREFIX)) return null;
  const row = db.select(keyColumns).from(apiKeys).where(eq(apiKeys.keyHash, hashApiKey(value))).get();
  const key = liveKey(db, row, bearer, now, sourceIp);
  if (!key) return null;
  return consolePrincipal("key", key.id, key.label, key.role, { via: "bearer", keyExpiresAt: key.expiresAt });
}

const ENV_ADMIN_LAST_USED = "env_admin:last_used";
const ENV_ADMIN_USE_RESOLUTION_MS = 60_000;

/**
 * Record a use of the environment admin token in
 * pipeline_state["env_admin:last_used"] (ISO time), at most once a minute.
 */
export function noteEnvAdminUse(db: Db, now: number): void {
  const post = readerWrites.get(db);
  if (post) return post({ kind: "admin", now });
  const stored = db
    .select({ value: pipelineState.value })
    .from(pipelineState)
    .where(eq(pipelineState.key, ENV_ADMIN_LAST_USED))
    .get();
  const last = typeof stored?.value === "string" ? Date.parse(stored.value) : NaN;
  if (Number.isFinite(last) && now - last <= ENV_ADMIN_USE_RESOLUTION_MS) return;
  const nowIso = new Date(now).toISOString();
  db.insert(pipelineState)
    .values({ key: ENV_ADMIN_LAST_USED, value: nowIso, updatedAt: nowIso })
    .onConflictDoUpdate({ target: pipelineState.key, set: { value: nowIso, updatedAt: nowIso } })
    .run();
}

/** When the environment admin token was last used (to the minute), or null if never. */
export function envAdminLastUsedAt(db: Db): string | null {
  const stored = db
    .select({ value: pipelineState.value })
    .from(pipelineState)
    .where(eq(pipelineState.key, ENV_ADMIN_LAST_USED))
    .get();
  return typeof stored?.value === "string" ? stored.value : null;
}

function envAdminPrincipal(
  db: Db,
  now: number,
  how: { via: "bearer" } | { via: "session"; sessionExpiresAt: string; sessionConfirmedAt: string | null },
): Principal {
  noteEnvAdminUse(db, now);
  return consolePrincipal("env_admin", "env_admin", "admin token", "admin", how);
}

/**
 * The principal a session cookie names: the key it was opened with, at that
 * key's current role and only while the key exists and has not expired; or
 * the environment admin, only while F0_ADMIN_TOKEN is the token it was
 * opened with. Null for no cookie, an unknown or expired session, or either
 * of those conditions failing.
 */
export function sessionPrincipal(db: Db, ctx: AuthContext, request: FastifyRequest, now: number): Principal | null {
  const value = parseCookies(request.headers.cookie)[SESSION_COOKIE];
  if (value === undefined) return null;
  const session = findSession(db, value, now);
  if (!session) return null;
  if (session.userId !== null) {
    const user = findUser(db, session.userId);
    if (!user || user.disabledAt !== null) return null;
    return consolePrincipal("user", user.id, userLabel(user), user.role, {
      via: "session", sessionExpiresAt: session.expiresAt, sessionConfirmedAt: session.confirmedAt,
    });
  }
  if (session.keyId !== null) {
    const row = db.select(keyColumns).from(apiKeys).where(eq(apiKeys.id, session.keyId)).get();
    const key = liveKey(db, row, false, now, request.ip);
    if (!key) return null;
    return consolePrincipal("key", key.id, key.label, key.role, {
      via: "session",
      keyExpiresAt: key.expiresAt,
      sessionExpiresAt: session.expiresAt,
      sessionConfirmedAt: session.confirmedAt,
    });
  }
  if (
    session.adminTokenHash !== null &&
    ctx.adminToken &&
    hashEquals(adminTokenHash(ctx.adminToken), session.adminTokenHash)
  ) {
    return envAdminPrincipal(db, now, {
      via: "session",
      sessionExpiresAt: session.expiresAt,
      sessionConfirmedAt: session.confirmedAt,
    });
  }
  return null;
}

/**
 * The principal a bearer value names, first match wins: the admin token,
 * a console key, the internal secret, an agent key (only together with its
 * x-agent-id), an enrollment token. Null when it names none of them.
 * `sourceIp` is recorded if the value is an expired key.
 */
export function principalForBearer(
  db: Db,
  ctx: AuthContext,
  value: string,
  agentId: string | undefined,
  now: number,
  sourceIp: string | null,
  source: "header" | "login" = "header",
): Principal | null {
  if (ctx.adminToken && secretEquals(value, ctx.adminToken)) {
    return envAdminPrincipal(db, now, { via: "bearer" });
  }
  const key = keyPrincipal(db, value, now, sourceIp, source === "header");
  if (key) return key;
  if (ctx.internalSecret && secretEquals(value, ctx.internalSecret)) {
    return servicePrincipal("gateway", "gateway", "gateway");
  }
  if (agentId) {
    const agent = findAgentByKey(db, agentId, value);
    if (agent) return servicePrincipal("agent", agent.id, agent.hostname);
  }
  const enrollment = findEnrollmentCredential(db, value, now);
  if (enrollment) return servicePrincipal("enrollment", enrollment.id, enrollment.label);
  return null;
}

/** The anonymous principal open mode admits; only ever returned while isOpenMode holds. */
function openModePrincipal(): Principal {
  return {
    kind: "anonymous",
    id: "open-mode",
    label: "open mode",
    role: "admin",
    permissions: [...permissionSchema.options],
    via: "none",
    keyExpiresAt: null,
    sessionExpiresAt: null,
    sessionConfirmedAt: null,
  };
}

/**
 * Resolve a request to its principal, or null when it has none. A request
 * with an Authorization header is resolved from it alone: the session
 * cookie is read only when there is no such header, so a bearer always
 * wins and a bad one is never rescued by a cookie. What names no
 * credential falls through to the open-mode check, which fails unless
 * F0_OPEN_MODE=1 and no credential of any kind exists.
 */
export function resolvePrincipal(
  db: Db,
  ctx: AuthContext,
  request: FastifyRequest,
  now: number,
): Principal | null {
  if (request.headers.authorization !== undefined) {
    const value = bearerValue(request);
    if (value !== undefined) {
      const header = request.headers["x-agent-id"];
      const agentId = typeof header === "string" && header.length > 0 ? header : undefined;
      const principal = principalForBearer(db, ctx, value, agentId, now, request.ip);
      if (principal) return principal;
    }
  } else {
    const principal = sessionPrincipal(db, ctx, request, now);
    if (principal) return principal;
  }
  if (isOpenMode(db, ctx)) return openModePrincipal();
  return null;
}
