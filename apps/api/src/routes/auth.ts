import { eq } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { accessKeyCreateInputSchema, consoleKeyBodySchema, type MeResponse } from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import { apiKeys } from "../db/schema.js";
import { newId } from "../ids.js";
import { hashApiKey, isOpenMode, newApiKey, type AuthContext } from "../auth.js";
import { actorOf, ANONYMOUS_ACTOR, recordAudit } from "../audit.js";
import { hashEquals, secretEquals } from "../secret-compare.js";
import { principalForBearer, sessionPrincipal, type Principal } from "../principal.js";
import {
  adminTokenHash,
  clearedCookie,
  closeSession,
  confirmSession,
  crossSiteOk,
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
 * themselves, and write their own audit rows (auth.login, auth.login_failed,
 * auth.logout); a failed sign-in records the address, nothing it was sent.
 * POST /auth/step-up lets a session confirm its key again before a reveal
 * (route-access.ts, stepUp); it too is scope `open` and audits itself
 * (auth.step_up, auth.step_up_failed).
 * GET /auth/me describes the caller. Key management needs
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
      const t = now();
      const failed = () => {
        recordAudit(
          db,
          { actor: ANONYMOUS_ACTOR, action: "auth.login_failed", outcome: "denied", sourceIp: request.ip },
          new Date(t),
        );
        return reply.unauthorized("invalid key");
      };
      const parsed = consoleKeyBodySchema.safeParse(request.body);
      if (!ctx.console.keySignIn && (!parsed.success || !ctx.adminToken || !secretEquals(parsed.data.key, ctx.adminToken))) {
        // The 403 audit hook records this as auth.login_failed.
        return reply.code(403).send({ error: "key_sign_in_disabled" });
      }
      if (!parsed.success) return failed();
      // Only a console credential signs in: the gateway secret, an agent
      // key or an enrollment token is not one.
      const principal = principalForBearer(db, ctx, parsed.data.key, undefined, t, request.ip, "login");
      const owner = principal ? sessionOwner(principal, ctx) : null;
      if (principal && owner) {
        const session = openSession(
          db,
          owner,
          { ip: request.ip, userAgent: request.headers["user-agent"] },
          t,
        );
        // Recorded before the cookie is set: no row, no session handed out.
        recordAudit(
          db,
          { actor: actorOf(principal), action: "auth.login", outcome: "ok", sourceIp: request.ip },
          new Date(t),
        );
        // request.protocol believes X-Forwarded-Proto only from F0_TRUSTED_PROXIES.
        reply.header("set-cookie", sessionCookie(session.value, request.protocol === "https"));
        return reply.code(204).send();
      }
      if (isOpenMode(db, ctx)) return reply.code(204).send();
      return failed();
    },
  );

  app.post("/api/v1/auth/logout", { config: { scope: "open" } }, async (request, reply) => {
    const value = parseCookies(request.headers.cookie)[SESSION_COOKIE];
    if (value !== undefined) {
      const t = now();
      const principal = sessionPrincipal(db, ctx, request, t);
      closeSession(db, value);
      // Only the end of a live session is a sign-out worth recording.
      if (principal) {
        recordAudit(
          db,
          { actor: actorOf(principal), action: "auth.logout", outcome: "ok", sourceIp: request.ip },
          new Date(t),
        );
      }
    }
    reply.header("set-cookie", clearedCookie(request.protocol === "https"));
    return reply.code(204).send();
  });

  // Scope `open`: this route authenticates itself. It needs the live
  // session's cookie, a same-origin request, and in the body the very key
  // (or admin token) the session was opened with; then the session may
  // reveal for STEP_UP_WINDOW_MS. The key is compared and dropped: neither
  // the audit row nor any log line holds it. Limited per address like
  // sign-in, so it is no oracle for guessing keys.
  app.post(
    "/api/v1/auth/step-up",
    { config: { scope: "open", rateLimit: { max: 10, timeWindow: "1 minute" } } },
    async (request, reply) => {
      const t = now();
      const value = parseCookies(request.headers.cookie)[SESSION_COOKIE];
      const owner = value === undefined ? null : sessionPrincipal(db, ctx, request, t);
      if (value === undefined || !owner) return reply.unauthorized("authentication required");
      if (!crossSiteOk(request)) {
        request.refusal = { principal: owner, reason: "cross_site", permission: null };
        return reply.code(403).send({ error: "cross_site" });
      }
      if (owner.kind === "user") return reply.code(400).send({ error: "step_up_via_provider" });
      const parsed = consoleKeyBodySchema.safeParse(request.body);
      if (!parsed.success) return reply.badRequest("key: a string of 1 to 256 characters is required");
      if (!isOwnersKey(db, ctx, owner, parsed.data.key)) {
        recordAudit(
          db,
          { actor: actorOf(owner), action: "auth.step_up_failed", outcome: "denied", sourceIp: request.ip },
          new Date(t),
        );
        return reply.code(401).send({
          error: "step_up_failed",
          message: "That is not the key this session was signed in with.",
        });
      }
      // Recorded before the session is confirmed: no row, no confirmation.
      recordAudit(db, { actor: actorOf(owner), action: "auth.step_up", outcome: "ok", sourceIp: request.ip }, new Date(t));
      if (!confirmSession(db, value, t)) return reply.unauthorized("authentication required");
      return reply.code(204).send();
    },
  );

  app.get("/api/v1/auth/me", { config: { permission: "read" } }, async (request, reply) => {
    const p = request.principal;
    if (!p || p.role === null || (p.kind !== "user" && p.kind !== "key" && p.kind !== "env_admin" && p.kind !== "anonymous")) {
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

  // A new key is a bearer that reveals without being asked: minting one from
  // a session is a reveal by another road, so it asks for step-up too.
  app.post("/api/v1/auth/keys", { config: { permission: "keys:manage", audit: "key.create", stepUp: true } }, async (request, reply) => {
    const parsed = accessKeyCreateInputSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const { label, role, expires_in_days: days } = parsed.data;
    // Only open mode lets an unauthenticated caller here, and its first key
    // ends open mode: unless that key is an admin, nobody (absent the admin
    // token) could create or revoke keys afterwards.
    if (request.principal?.kind === "anonymous" && role !== "admin") {
      return reply.code(400).send({
        error: "first_key_must_be_admin",
        message: "The first access key must have the admin role, or nobody could manage keys afterwards.",
      });
    }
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
        createdBy: request.principal?.kind === "user" ? request.principal.id : request.principal?.label ?? null,
      })
      .run();
    request.audit.target = { type: "key", id };
    request.audit.detail = { label, role, expiresAt };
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
        bearerUses: apiKeys.bearerUses,
        expiresAt: apiKeys.expiresAt,
        createdBy: apiKeys.createdBy,
      })
      .from(apiKeys)
      .all();
  });

  // Revoking a key must not leave the deployment without anyone who can
  // manage keys, nor open it again. While no F0_ADMIN_TOKEN is set, the last
  // usable admin key (not expired) is refused; and where open mode is
  // allowed and no token or secret is set, so is the last key of any kind,
  // because with no key left the API would admit anonymous callers again.
  app.delete("/api/v1/auth/keys/:id", { config: { permission: "keys:manage", audit: "key.revoke" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const t = now();
    const outcome = db.transaction((tx): "deleted" | "not_found" | "last_admin_key" | "last_key" => {
      const keys = tx.select({ id: apiKeys.id, role: apiKeys.role, expiresAt: apiKeys.expiresAt }).from(apiKeys).all();
      if (!keys.some((k) => k.id === id)) return "not_found";
      if (!ctx.adminToken) {
        const usableAdmins = keys.filter((k) => k.role === "admin" && !keyExpired(k.expiresAt, t));
        if (usableAdmins.length === 1 && usableAdmins[0]?.id === id) return "last_admin_key";
        if (ctx.openModeAllowed && !ctx.internalSecret && keys.length === 1) return "last_key";
      }
      tx.delete(apiKeys).where(eq(apiKeys.id, id)).run();
      return "deleted";
    });
    switch (outcome) {
      case "not_found":
        return reply.notFound("key not found");
      case "last_admin_key":
        return reply.code(409).send({
          error: "last_admin_key",
          message:
            "This is the last usable admin key: without it nobody could manage keys. " +
            "Create another admin key first, or set F0_ADMIN_TOKEN, then revoke this one.",
        });
      case "last_key":
        return reply.code(409).send({
          error: "last_admin_key",
          message:
            "This is the last access key, and F0_OPEN_MODE=1 is set: without it the console would be open to " +
            "anyone. Create an admin key first, or set F0_ADMIN_TOKEN, then revoke this one.",
        });
      case "deleted":
        return reply.send({ ok: true });
    }
  });
}

/** Whether a key's expiry has passed at `t`; one that does not parse counts as passed (as liveKey reads it). */
function keyExpired(expiresAt: string | null, t: number): boolean {
  if (expiresAt === null) return false;
  const at = Date.parse(expiresAt);
  return !Number.isFinite(at) || t >= at;
}

/**
 * Whether `value` (the key sent to step-up) is the one the session
 * principal `owner` was opened with: the stored key's hash, or the admin
 * token for an admin-token session. Compared against the owner alone, so
 * another credential that is presented is not looked up, and no use of it
 * is recorded (its last_used_at, the admin token's last use). The owner is
 * live: sessionPrincipal checked its key's expiry and role, or the token.
 */
function isOwnersKey(db: Db, ctx: AuthContext, owner: Principal, value: string): boolean {
  if (owner.kind === "key") {
    const row = db.select({ keyHash: apiKeys.keyHash }).from(apiKeys).where(eq(apiKeys.id, owner.id)).get();
    return row !== undefined && hashEquals(hashApiKey(value), row.keyHash);
  }
  if (owner.kind === "env_admin") return ctx.adminToken !== undefined && secretEquals(value, ctx.adminToken);
  return false;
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
