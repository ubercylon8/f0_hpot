/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import {
  auditActionSchema,
  permissionSchema,
  routeScopeSchema,
  STEP_UP_WINDOW_MS,
  type AuditAction,
  type Permission,
  type RouteScope,
} from "@f0/deception-shared";
import type { AuthContext } from "./auth.js";
import type { Db } from "./db/index.js";
import { resolvePrincipal, type Principal } from "./principal.js";
import { crossSiteOk } from "./sessions.js";

/**
 * Route access. Every route declares in its Fastify `config` what it needs:
 * a `permission` a console principal must hold, a `scope` naming the
 * non-console principal it admits (`open` admits everyone and leaves the
 * handler to authenticate), or both. A route that declares neither — or
 * declares something this file does not recognise — is refused to every
 * caller with 500 route_unclassified: a forgotten declaration fails closed.
 *
 * A route that shows a secret also declares `stepUp: true`: a console
 * session may call it only within STEP_UP_WINDOW_MS of confirming its key
 * (at sign-in, or POST /auth/step-up), else 401 step_up_required. A bearer
 * caller (MCP, a script) presents its key with every request and is never
 * asked.
 */

declare module "fastify" {
  interface FastifyContextConfig {
    permission?: Permission;
    scope?: RouteScope | readonly RouteScope[];
    /** The action audit.ts records for this route. */
    audit?: AuditAction;
    /**
     * The target type of this route's audit rows when the handler has not
     * named one (a refusal before it ran); default: the action's prefix.
     */
    auditTarget?: string;
    /** A session must have confirmed its key within STEP_UP_WINDOW_MS (a route that reveals a secret). */
    stepUp?: boolean;
  }
  interface FastifyRequest {
    /** Set by the auth hook on every admitted request to a non-open route; null otherwise. */
    principal: Principal | null;
    /** Set by the auth hook when it answers 403 or 401 step_up_required, for the audit row; null otherwise. */
    refusal: AuthRefusal | null;
  }
}

/** Who the auth hook refused with 403 (or 401 for a step-up), and why. */
export interface AuthRefusal {
  principal: Principal;
  reason: "permission" | "cross_site" | "step_up";
  permission: Permission | null;
}

export interface RouteInfo {
  method: string;
  url: string;
  permission?: Permission;
  scopes: RouteScope[];
  audit?: AuditAction;
  stepUp?: true;
}

/**
 * The access a route config declares, or null when it declares none. A
 * present but unrecognised permission or scope, an empty scope list, or a
 * stepUp that is not a boolean also yields null: an unreadable declaration
 * is no declaration.
 */
export function routeAccess(
  config: unknown,
): { permission?: Permission; scopes: RouteScope[]; stepUp: boolean } | null {
  if (typeof config !== "object" || config === null) return null;
  const c = config as { permission?: unknown; scope?: unknown; stepUp?: unknown };
  if (c.permission === undefined && c.scope === undefined) return null;
  if (c.stepUp !== undefined && typeof c.stepUp !== "boolean") return null;
  const stepUp = c.stepUp === true;

  let permission: Permission | undefined;
  if (c.permission !== undefined) {
    const parsed = permissionSchema.safeParse(c.permission);
    if (!parsed.success) return null;
    permission = parsed.data;
  }

  const scopes: RouteScope[] = [];
  if (c.scope !== undefined) {
    const raw: unknown[] = Array.isArray(c.scope) ? c.scope : [c.scope];
    for (const s of raw) {
      const parsed = routeScopeSchema.safeParse(s);
      if (!parsed.success) return null;
      if (!scopes.includes(parsed.data)) scopes.push(parsed.data);
    }
  }

  if (permission === undefined && scopes.length === 0) return null;
  return permission === undefined ? { scopes, stepUp } : { permission, scopes, stepUp };
}

/**
 * Records every route as it is registered (an onRoute hook): call before
 * any route is added. The returned array fills in as routes register and is
 * complete once the app is ready.
 */
export function collectRoutes(app: FastifyInstance): RouteInfo[] {
  const routes: RouteInfo[] = [];
  app.addHook("onRoute", (options) => {
    const access = routeAccess(options.config);
    const audit = auditActionSchema.safeParse(options.config?.audit);
    for (const method of [options.method].flat()) {
      routes.push({
        method,
        url: options.url,
        ...(access?.permission !== undefined ? { permission: access.permission } : {}),
        scopes: access?.scopes ?? [],
        ...(audit.success ? { audit: audit.data } : {}),
        ...(access?.stepUp === true ? { stepUp: true as const } : {}),
      });
    }
  });
  return routes;
}

/** The answer of a step-up route to a session that has not confirmed its key recently. */
export const STEP_UP_REQUIRED = Object.freeze({
  error: "step_up_required",
  message: "Confirm your access key to continue: this session last confirmed it more than 5 minutes ago.",
});

/**
 * Whether a session that last confirmed its key at `confirmedAt` may still
 * reveal at `now`: within STEP_UP_WINDOW_MS. Never confirmed, a time
 * that does not parse, or one still ahead (a hand-edited row, a clock set
 * back) is not recent: such a session is asked again.
 */
export function recentlyConfirmed(confirmedAt: string | null, now: number): boolean {
  if (confirmedAt === null) return false;
  const at = Date.parse(confirmedAt);
  return Number.isFinite(at) && at <= now && now - at <= STEP_UP_WINDOW_MS;
}

/** The scope a non-console principal needs on a route to be admitted there. */
const SERVICE_SCOPE: Record<"gateway" | "agent" | "enrollment", RouteScope> = {
  gateway: "internal",
  agent: "agent",
  enrollment: "enrollment",
};

const SAFE_METHODS = new Set(["GET", "HEAD"]);

/**
 * The onRequest hook enforcing route declarations. Order: unknown path →
 * let the 404 handler answer; no declaration → 500; scope `open` → the
 * handler authenticates; no principal → 401; open-mode anonymous → allowed;
 * gateway/agent/enrollment → allowed only where the route names their
 * scope, else 401 (the credential is not valid there); a console principal
 * → allowed when it holds the declared permission, else 403; then a
 * session principal's write → allowed only when crossSiteOk, else
 * 403 cross_site; then a session principal on a `stepUp` route → allowed
 * only when its key was confirmed within STEP_UP_WINDOW_MS, else
 * 401 step_up_required.
 */
export function makeAuthHook(
  db: Db,
  ctx: AuthContext,
  now: () => number,
): (request: FastifyRequest, reply: FastifyReply) => Promise<void> {
  return async function authHook(request, reply): Promise<void> {
    if (request.is404) return;

    const access = routeAccess(request.routeOptions.config);
    if (!access) {
      request.log.error(
        { method: request.method, url: request.routeOptions.url },
        "route declares no permission or scope; refusing",
      );
      return reply.code(500).send({ error: "route_unclassified" });
    }
    if (access.scopes.includes("open")) return;

    const t = now();
    const principal = resolvePrincipal(db, ctx, request, t);
    if (!principal) return reply.unauthorized("authentication required");

    switch (principal.kind) {
      case "anonymous":
        break;
      case "gateway":
      case "agent":
      case "enrollment":
        if (!access.scopes.includes(SERVICE_SCOPE[principal.kind])) {
          return reply.unauthorized("credential not valid for this route");
        }
        break;
      case "key":
      case "env_admin":
      case "user":
        if (access.permission === undefined || !principal.permissions.includes(access.permission)) {
          request.refusal = { principal, reason: "permission", permission: access.permission ?? null };
          return reply.code(403).send({ error: "forbidden", permission: access.permission ?? null });
        }
        // The browser attaches the session cookie to any request it makes,
        // so a cookie-authenticated write must show it came from the
        // console's own origin. Bearer requests carry their credential
        // explicitly and are not subject to this.
        if (principal.via === "session" && !SAFE_METHODS.has(request.method) && !crossSiteOk(request)) {
          request.refusal = { principal, reason: "cross_site", permission: access.permission };
          return reply.code(403).send({ error: "cross_site" });
        }
        // A secret is shown to a session only shortly after it last proved
        // it holds the key: a console left signed in reveals nothing to
        // whoever sits at it. (An older console tab reads this 401 as
        // "sign in again", and signing in confirms the key too.)
        if (access.stepUp && principal.via === "session" && !recentlyConfirmed(principal.sessionConfirmedAt, t)) {
          request.refusal = { principal, reason: "step_up", permission: access.permission };
          return reply.code(401).send(principal.kind === "user" ? {
            error: "step_up_required",
            message: "Confirm with your identity provider to continue: this session last confirmed it more than 5 minutes ago.",
          } : STEP_UP_REQUIRED);
        }
        break;
      default: {
        // A principal kind this hook does not know is refused.
        const unknown: never = principal.kind;
        void unknown;
        return reply.unauthorized("authentication required");
      }
    }
    request.principal = principal;
  };
}
