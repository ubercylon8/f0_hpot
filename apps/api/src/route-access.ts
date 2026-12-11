/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import {
  auditActionSchema,
  permissionSchema,
  routeScopeSchema,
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
 */

declare module "fastify" {
  interface FastifyContextConfig {
    permission?: Permission;
    scope?: RouteScope | readonly RouteScope[];
    /** The action audit.ts records for this route. */
    audit?: AuditAction;
  }
  interface FastifyRequest {
    /** Set by the auth hook on every admitted request to a non-open route; null otherwise. */
    principal: Principal | null;
    /** Set by the auth hook when it answers 403, for the audit row; null otherwise. */
    refusal: AuthRefusal | null;
  }
}

/** Who the auth hook refused with 403, and why. */
export interface AuthRefusal {
  principal: Principal;
  reason: "permission" | "cross_site";
  permission: Permission | null;
}

export interface RouteInfo {
  method: string;
  url: string;
  permission?: Permission;
  scopes: RouteScope[];
  audit?: AuditAction;
}

/**
 * The access a route config declares, or null when it declares none. A
 * present but unrecognised permission or scope, or an empty scope list,
 * also yields null: an unreadable declaration is no declaration.
 */
export function routeAccess(config: unknown): { permission?: Permission; scopes: RouteScope[] } | null {
  if (typeof config !== "object" || config === null) return null;
  const c = config as { permission?: unknown; scope?: unknown };
  if (c.permission === undefined && c.scope === undefined) return null;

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
  return permission === undefined ? { scopes } : { permission, scopes };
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
      });
    }
  });
  return routes;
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
 * 403 cross_site.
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

    const principal = resolvePrincipal(db, ctx, request, now());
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
