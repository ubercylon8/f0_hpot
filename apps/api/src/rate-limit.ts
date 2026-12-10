/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { FastifyRequest } from "fastify";
import type { Db } from "./db/index.js";
import { isValidAgentCredential, timingSafeMatch, type AuthContext } from "./auth.js";

/** Per-agent ceiling on POST /api/v1/incidents, per minute. */
export const AGENT_INCIDENT_LIMIT = 600;
/** Default ceiling per client IP. */
export const DEFAULT_LIMIT = 300;

/** F0_TRUSTED_PROXIES → Fastify `trustProxy` (trimmed entries, or false). */
export function parseTrustedProxies(raw: string | undefined): string[] | false {
  const entries = (raw ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return entries.length > 0 ? entries : false;
}

/**
 * Rate-limit key. For POST /api/v1/incidents: "gateway" for the internal
 * secret, "agent:<id>" for a *verified* agent credential (never the raw
 * header), otherwise the client IP. Everything else is keyed by IP.
 */
export function incidentPrincipal(
  request: FastifyRequest,
  db: Db,
  ctx: AuthContext,
): string {
  const url = request.url.split("?")[0] ?? request.url;
  if (request.method !== "POST" || url !== "/api/v1/incidents") return request.ip;

  const auth = request.headers.authorization;
  const key = auth?.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!key) return request.ip;
  if (ctx.internalSecret && timingSafeMatch(key, ctx.internalSecret)) return "gateway";
  const agentId = request.headers["x-agent-id"];
  if (typeof agentId === "string" && isValidAgentCredential(db, agentId, key)) {
    return `agent:${agentId}`;
  }
  return request.ip;
}
