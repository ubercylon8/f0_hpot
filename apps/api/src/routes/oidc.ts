/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { AuthConfigResponse, SignInErrorCode } from "@f0/deception-shared";
import { ANONYMOUS_ACTOR, recordAudit, type AuditActor } from "../audit.js";
import type { AuthContext } from "../auth.js";
import type { Db } from "../db/index.js";
import { createOidcClient, ProviderError, type ProviderIdentity } from "../oidc/client.js";
import { roleFor } from "../oidc/config.js";
import { clearedTxCookie, OIDC_TX_COOKIE, openTransaction, safeReturnTo, takeTransaction, txCookie } from "../oidc/transactions.js";
import { sessionPrincipal } from "../principal.js";
import { confirmSessionByHash, findSessionByHash, openSession, parseCookies, SESSION_COOKIE, sessionCookie, sessionIdHash } from "../sessions.js";
import { endUserSessions, findUser, identityStatus, recordSignIn, userLabel, type UserRow } from "../users/store.js";

function freshAuthTime(authTime: number | null, nowMs: number): boolean {
  return authTime !== null && nowMs / 1000 - authTime <= 300 && authTime - nowMs / 1000 <= 60;
}

// Convert the provider timestamp to a single decision for both session paths.
function sessionClaims({ authTime, ...claims }: ProviderIdentity, nowMs: number) {
  return { ...claims, confirmed: freshAuthTime(authTime, nowMs) };
}

function actor(user: UserRow): AuditActor {
  return { kind: "user", id: user.id, label: userLabel(user), role: user.role };
}

export function registerOidcRoutes(app: FastifyInstance, db: Db, ctx: AuthContext, now: () => number): void {
  const { oidc, keySignIn } = ctx.console;
  const client = oidc && createOidcClient(oidc, app.log);
  // Open by design. Only the public sign-in choices are returned.
  app.get("/api/v1/auth/config", { config: { scope: "open" } }, async (): Promise<AuthConfigResponse> => ({
    oidc: { enabled: !!oidc, providerName: oidc?.providerName ?? null }, keySignIn,
  }));

  function failed(req: FastifyRequest, reply: FastifyReply, reason: SignInErrorCode, stepUp: boolean,
    who: AuditActor = ANONYMOUS_ACTOR, detail?: { issuer: string; subject: string }) {
    recordAudit(db, {
      actor: who, action: stepUp ? "auth.step_up_failed" : "auth.login_failed",
      outcome: "denied", sourceIp: req.ip, detail: { reason, ...detail },
    }, new Date(now()));
    return reply.redirect(oidc!.consoleUrl + "/?sign_in_error=" + reason, 302);
  }

  // These open routes authenticate via a one-use transaction. Step-up also
  // authenticates the user cookie here, before the cross-site navigation.
  const options = () => ({ config: { scope: "open" as const, rateLimit: { max: 60, timeWindow: "1 minute" } } });
  for (const route of ["login", "step-up"]) {
    app.get("/api/v1/auth/oidc/" + route, options(), async (req, reply) => {
      if (!client || !oidc) return reply.code(404).send({ error: "oidc_disabled" });
      const stepUp = route === "step-up";
      let sessionHash: string | null = null;
      if (stepUp) {
        const value = parseCookies(req.headers.cookie)[SESSION_COOKIE];
        if (!value || sessionPrincipal(db, ctx, req, now())?.kind !== "user") return reply.unauthorized();
        sessionHash = sessionIdHash(value);
      }
      const returnTo = safeReturnTo((req.query as Record<string, unknown>).returnTo);
      try {
        const { url, ...proof } = await client.begin({ stepUp });
        const cookie = openTransaction(db, {
          ...proof, purpose: stepUp ? "step_up" : "sign_in", sessionIdHash: sessionHash, returnTo,
        }, now());
        reply.header("set-cookie", txCookie(cookie, req.protocol === "https"));
        return reply.redirect(url, 302);
      } catch (error) {
        if (!(error instanceof ProviderError)) throw error;
        return failed(req, reply, "provider_error", stepUp);
      }
    });
  }

  // Open callback. The Strict session cookie is absent here. Only the
  // transaction can identify the session being confirmed.
  app.get("/api/v1/auth/oidc/callback", {
    // The app-level onRequest hook enforces this before consuming a transaction.
    config: { scope: "open", rateLimit: { max: 60, timeWindow: "1 minute" } },
    // Also clear on an early refusal by the rate limiter.
    onSend: async (req, reply, payload) => {
      reply.header("set-cookie", clearedTxCookie(req.protocol === "https"));
      return payload;
    },
  }, async (req, reply) => {
    if (!client || !oidc) return reply.code(404).send({ error: "oidc_disabled" });
    const tx = takeTransaction(db, parseCookies(req.headers.cookie)[OIDC_TX_COOKIE] ?? "", now());
    if (!tx) return failed(req, reply, "expired", false);
    const stepUp = tx.purpose === "step_up";
    const callback = new URL(oidc.redirectUri);
    callback.search = new URL(req.url, oidc.consoleUrl).search;
    if (callback.searchParams.get("state") !== tx.state) return failed(req, reply, "expired", stepUp);
    let identity: ProviderIdentity;
    try {
      identity = await client.complete(callback, tx);
    } catch (error) {
      if (!(error instanceof ProviderError)) throw error;
      return failed(req, reply, "provider_error", stepUp);
    }

    const t = now();
    const target = new URL(oidc.consoleUrl + safeReturnTo(tx.returnTo));
    const { issuer, subject, email, name, roleClaim, confirmed } = sessionClaims(identity, t);
    if (stepUp) {
      const hash = tx.sessionIdHash;
      const session = hash && findSessionByHash(db, hash, t);
      const user = session && session.userId ? findUser(db, session.userId) : null;
      if (!hash || !user || user.disabledAt !== null || user.issuer !== issuer || user.subject !== subject) {
        return failed(req, reply, "step_up_mismatch", true);
      }
      if (!confirmed) {
        return failed(req, reply, "step_up_stale", true, actor(user));
      }
      db.transaction(store => {
        recordAudit(store, { actor: actor(user), action: "auth.step_up", outcome: "ok", sourceIp: req.ip }, new Date(t));
        if (!confirmSessionByHash(store, hash, t)) throw new Error("Session ended during confirmation");
      });
      target.searchParams.set("step_up", "ok");
    } else {
      const role = roleFor(roleClaim, oidc.roleMap);
      const existing = identityStatus(db, issuer, subject);
      if (!role) {
        if (existing) endUserSessions(db, existing.id);
        return failed(req, reply, "no_role", false, existing?.user ? actor(existing.user) : ANONYMOUS_ACTOR, {
          issuer: issuer.slice(0, 256), subject: subject.slice(0, 256),
        });
      }
      if (existing?.disabled) {
        return failed(req, reply, "disabled", false, existing.user ? actor(existing.user) : ANONYMOUS_ACTOR);
      }
      const session = db.transaction(store => {
        const user = recordSignIn(store, { issuer, subject, email, name, role }, t);
        const opened = openSession(store, { userId: user.id }, { ip: req.ip, userAgent: req.headers["user-agent"] }, t, confirmed);
        recordAudit(store, { actor: actor(user), action: "auth.login", outcome: "ok", sourceIp: req.ip }, new Date(t));
        return opened;
      });
      reply.header("set-cookie", sessionCookie(session.value, req.protocol === "https"));
    }
    return reply.redirect(target.href, 302);
  });
}
