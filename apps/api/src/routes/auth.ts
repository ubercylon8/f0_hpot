import { eq } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { accessKeyCreateInputSchema, type MeResponse } from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import { apiKeys } from "../db/schema.js";
import { newId } from "../ids.js";
import { hashApiKey, isOpenMode, newApiKey, type AuthContext } from "../auth.js";
import { principalForBearer, type Principal } from "../principal.js";
import {
  adminTokenHash,
  clearedCookie,
  closeSession,
  openSession,
  parseCookies,
  SESSION_COOKIE,
  sessionCookie,
} from "../sessions.js";

const DAY_MS = 86_400_000;

/**
 * Console auth self-service.
 *
 * POST /auth/login exchanges a console key or the admin token for a session
 * (an HttpOnly cookie, sessions.ts); in open mode it answers 204 and sets
 * nothing. It and POST /auth/logout are scope `open` and authenticate
 * themselves. GET /auth/me describes the caller. Key management needs
 * `keys:manage` — the first key can be created in open mode, after which a
 * key holding it or the admin token is required.
 */
export function registerAuthRoutes(
  app: FastifyInstance,
  db: Db,
  ctx: AuthContext,
  now: () => number = Date.now,
): void {
  app.post(
    "/api/v1/auth/login",
    { config: { scope: "open", rateLimit: { max: 10, timeWindow: "1 minute" } } },
    async (request, reply) => {
      const parsed = z
        .object({ key: z.string().min(1).max(256) })
        .safeParse(request.body);
      if (!parsed.success) return reply.unauthorized("invalid key");
      const t = now();
      // Only a console credential signs in: the gateway secret, an agent
      // key or an enrollment token is not one.
      const principal = principalForBearer(db, ctx, parsed.data.key, undefined, t);
      const owner = principal ? sessionOwner(principal, ctx) : null;
      if (owner) {
        const session = openSession(
          db,
          owner,
          { ip: request.ip, userAgent: request.headers["user-agent"] },
          t,
        );
        // request.protocol believes X-Forwarded-Proto only from F0_TRUSTED_PROXIES.
        reply.header("set-cookie", sessionCookie(session.value, request.protocol === "https"));
        return reply.code(204).send();
      }
      if (isOpenMode(db, ctx)) return reply.code(204).send();
      return reply.unauthorized("invalid key");
    },
  );

  app.post("/api/v1/auth/logout", { config: { scope: "open" } }, async (request, reply) => {
    const value = parseCookies(request.headers.cookie)[SESSION_COOKIE];
    if (value !== undefined) closeSession(db, value);
    reply.header("set-cookie", clearedCookie(request.protocol === "https"));
    return reply.code(204).send();
  });

  app.get("/api/v1/auth/me", { config: { permission: "read" } }, async (request, reply) => {
    const p = request.principal;
    if (!p || p.role === null || (p.kind !== "key" && p.kind !== "env_admin" && p.kind !== "anonymous")) {
      return reply.unauthorized("authentication required");
    }
    const me: MeResponse = {
      kind: p.kind,
      id: p.id,
      label: p.label,
      role: p.role,
      permissions: p.permissions,
      expiresAt: p.keyExpiresAt,
      sessionExpiresAt: p.sessionExpiresAt,
    };
    return me;
  });

  app.post("/api/v1/auth/keys", { config: { permission: "keys:manage", audit: "key.create" } }, async (request, reply) => {
    const parsed = accessKeyCreateInputSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const { label, role, expires_in_days: days } = parsed.data;
    const t = now();
    const id = newId("key");
    const key = newApiKey();
    const expiresAt = days === undefined ? null : new Date(t + days * DAY_MS).toISOString();
    db.insert(apiKeys)
      .values({
        id,
        keyHash: hashApiKey(key),
        label,
        role,
        createdAt: new Date(t).toISOString(),
        expiresAt,
        createdBy: request.principal?.label ?? null,
      })
      .run();
    // The raw key is returned exactly once; only its hash is stored.
    return reply.code(201).send({ id, key, label, role, expiresAt });
  });

  app.get("/api/v1/auth/keys", { config: { permission: "read" } }, async () => {
    return db
      .select({
        id: apiKeys.id,
        label: apiKeys.label,
        role: apiKeys.role,
        createdAt: apiKeys.createdAt,
        lastUsedAt: apiKeys.lastUsedAt,
        expiresAt: apiKeys.expiresAt,
        createdBy: apiKeys.createdBy,
      })
      .from(apiKeys)
      .all();
  });

  app.delete("/api/v1/auth/keys/:id", { config: { permission: "keys:manage", audit: "key.revoke" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const result = db.delete(apiKeys).where(eq(apiKeys.id, id)).run();
    if (result.changes === 0) return reply.notFound("key not found");
    return reply.send({ ok: true });
  });
}

/** Whom a session opened by `principal` belongs to; null for anything but a console key or the admin token. */
function sessionOwner(
  principal: Principal,
  ctx: AuthContext,
): { keyId: string } | { adminTokenHash: string } | null {
  if (principal.kind === "key") return { keyId: principal.id };
  if (principal.kind === "env_admin" && ctx.adminToken) return { adminTokenHash: adminTokenHash(ctx.adminToken) };
  return null;
}
