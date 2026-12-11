/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { FastifyRequest } from "fastify";
import type { Db } from "./db/index.js";
import { findAgentByKey, type AuthContext } from "./auth.js";
import { routeAccess } from "./route-access.js";
import { secretEquals } from "./secret-compare.js";

/** Per-agent ceiling on POST /api/v1/incidents, per minute. */
export const AGENT_INCIDENT_LIMIT = 600;
/** Default ceiling per client IP. */
export const DEFAULT_LIMIT = 300;
/** Per client IP, on a route that starts a build or a signing (its own bucket per route). */
export const EXPENSIVE_LIMIT = 10;

/** F0_TRUSTED_PROXIES → Fastify `trustProxy` (trimmed entries, or false). */
export function parseTrustedProxies(raw: string | undefined): string[] | false {
  const entries = (raw ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return entries.length > 0 ? entries : false;
}

/**
 * Rate-limit key. On a route that admits the gateway (scope `internal`): "gateway" for the internal
 * secret, and where the route also admits agents (POST /incidents) "agent:<id>" for a *verified*
 * agent credential (never the raw header), otherwise the client IP. Everything else is keyed by IP.
 */
export function incidentPrincipal(
  request: FastifyRequest,
  db: Db,
  ctx: AuthContext,
): string {
  const scopes = routeAccess(request.routeOptions.config)?.scopes ?? [];
  if (!scopes.includes("internal")) return request.ip;

  const auth = request.headers.authorization;
  const key = auth?.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!key) return request.ip;
  if (ctx.internalSecret && secretEquals(key, ctx.internalSecret)) return "gateway";
  const agentId = request.headers["x-agent-id"];
  if (scopes.includes("agent") && typeof agentId === "string" && findAgentByKey(db, agentId, key)) {
    return `agent:${agentId}`;
  }
  return request.ip;
}
