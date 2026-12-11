/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { eq } from "drizzle-orm";
import type { FastifyRequest } from "fastify";
import {
  ROLE_PERMISSIONS,
  permissionSchema,
  roleSchema,
  type Permission,
  type Role,
} from "@f0/deception-shared";
import { findAgentByKey, hashApiKey, isOpenMode, type AuthContext } from "./auth.js";
import type { Db } from "./db/index.js";
import { apiKeys } from "./db/schema.js";
import { findEnrollmentCredential } from "./enrollment.js";
import { secretEquals } from "./secret-compare.js";

export type PrincipalKind = "key" | "env_admin" | "gateway" | "agent" | "enrollment" | "anonymous";

/** Who a request is. Built by resolvePrincipal; what it may do is decided by route-access.ts. */
export interface Principal {
  kind: PrincipalKind;
  /** key id | "env_admin" | "gateway" | agent id | enrollment token id or "bootstrap" | "open-mode" */
  id: string;
  label: string;
  /** null for gateway, agent, enrollment */
  role: Role | null;
  permissions: Permission[];
  via: "bearer" | "session" | "none";
  keyExpiresAt: string | null;
  sessionExpiresAt: string | null;
}

const KEY_PREFIX = "f0k_";

function bearerValue(request: FastifyRequest): string | undefined {
  const auth = request.headers.authorization;
  if (!auth?.startsWith("Bearer ")) return undefined;
  return auth.slice(7).trim() || undefined;
}

function consolePrincipal(
  kind: "key" | "env_admin",
  id: string,
  label: string,
  role: Role,
): Principal {
  return {
    kind,
    id,
    label,
    role,
    permissions: [...ROLE_PERMISSIONS[role]],
    via: "bearer",
    keyExpiresAt: null,
    sessionExpiresAt: null,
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
  };
}

/** A stored console key, with last_used_at recorded. Null for anything else, including a row whose role is unknown. */
function keyPrincipal(db: Db, value: string, now: number): Principal | null {
  if (!value.startsWith(KEY_PREFIX)) return null;
  const row = db
    .select({ id: apiKeys.id, label: apiKeys.label, role: apiKeys.role })
    .from(apiKeys)
    .where(eq(apiKeys.keyHash, hashApiKey(value)))
    .get();
  if (!row) return null;
  const role = roleSchema.safeParse(row.role);
  if (!role.success) return null;
  db.update(apiKeys)
    .set({ lastUsedAt: new Date(now).toISOString() })
    .where(eq(apiKeys.id, row.id))
    .run();
  return consolePrincipal("key", row.id, row.label, role.data);
}

/**
 * The principal a bearer value names, first match wins: the admin token,
 * a console key, the internal secret, an agent key (only together with its
 * x-agent-id), an enrollment token. Null when it names none of them.
 */
export function principalForBearer(
  db: Db,
  ctx: AuthContext,
  value: string,
  agentId: string | undefined,
  now: number,
): Principal | null {
  if (ctx.adminToken && secretEquals(value, ctx.adminToken)) {
    return consolePrincipal("env_admin", "env_admin", "admin token", "admin");
  }
  const key = keyPrincipal(db, value, now);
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
  };
}

/**
 * Resolve a request to its principal, or null when it has none. A bearer
 * that names no credential falls through to the open-mode check, which
 * fails unless F0_OPEN_MODE=1 and no credential of any kind exists.
 */
export function resolvePrincipal(
  db: Db,
  ctx: AuthContext,
  request: FastifyRequest,
  now: number,
): Principal | null {
  const value = bearerValue(request);
  if (value !== undefined) {
    const header = request.headers["x-agent-id"];
    const agentId = typeof header === "string" && header.length > 0 ? header : undefined;
    const principal = principalForBearer(db, ctx, value, agentId, now);
    if (principal) return principal;
  }
  if (isOpenMode(db, ctx)) return openModePrincipal();
  return null;
}
