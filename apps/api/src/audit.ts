/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { FastifyInstance, FastifyRequest } from "fastify";
import {
  auditActionSchema,
  type AuditAction,
  type AuditActorKind,
  type AuditOutcome,
  type Role,
} from "@f0/deception-shared";
import type { DbOrTx } from "./alerts/outbox.js";
import type { Db } from "./db/index.js";
import { auditLog } from "./db/schema.js";
import type { Principal } from "./principal.js";
import type { AuthRefusal } from "./route-access.js";

/**
 * The audit log: who did what, and with what outcome. The hooks in
 * registerAudit write one row for every request to a route that declares
 * `config.audit` when a console principal made it, and one for every 403.
 * Events that are not such a request — sign-in and sign-out, a failed
 * sign-in, a use of an expired key, start-up events — are written by an
 * explicit recordAudit call.
 *
 * A row never holds a secret: the hook never copies a request body, and a
 * handler that wants detail sets `request.audit.detail` to non-secret
 * fields. A failure to write a row in the hook is logged and never changes
 * the response, so it cannot turn a refusal into an admission. An explicit
 * call that fails throws, failing its request.
 */

export interface AuditActor {
  kind: AuditActorKind;
  id: string | null;
  label: string | null;
  role: Role | null;
}

export const SYSTEM_ACTOR: AuditActor = Object.freeze({ kind: "system", id: null, label: null, role: null });
export const ANONYMOUS_ACTOR: AuditActor = Object.freeze({ kind: "anonymous", id: null, label: null, role: null });

/** What a handler may attach to its request's audit row. */
export interface AuditRequestInfo {
  target?: { type: string; id: string };
  detail?: Record<string, unknown>;
}

declare module "fastify" {
  interface FastifyRequest {
    /** A fresh object per request (registerAudit); the handler fills it in. */
    audit: AuditRequestInfo;
  }
}

/** The actor a principal is recorded as; no principal is anonymous. */
export function actorOf(p: Principal | null): AuditActor {
  if (!p) return ANONYMOUS_ACTOR;
  switch (p.kind) {
    case "key":
    case "env_admin":
    case "agent":
      return { kind: p.kind, id: p.id, label: p.label, role: p.role };
    case "gateway":
      return { kind: "system", id: "gateway", label: p.label, role: null };
    case "enrollment":
    case "anonymous":
      return { kind: "anonymous", id: p.id, label: p.label, role: p.role };
    default: {
      const unknown: never = p.kind;
      void unknown;
      return ANONYMOUS_ACTOR;
    }
  }
}

export interface AuditEvent {
  actor: AuditActor;
  action: AuditAction;
  outcome: AuditOutcome;
  target?: { type: string; id: string };
  sourceIp?: string | null;
  detail?: Record<string, unknown>;
}

/** Write one audit row. Throws when the write fails. */
export function recordAudit(db: DbOrTx, e: AuditEvent, now: Date): void {
  db.insert(auditLog)
    .values({
      at: now.toISOString(),
      actorKind: e.actor.kind,
      actorId: e.actor.id,
      actorLabel: e.actor.label,
      role: e.actor.role,
      action: e.action,
      targetType: e.target?.type ?? null,
      targetId: e.target?.id ?? null,
      sourceIp: e.sourceIp ?? null,
      outcome: e.outcome,
      detail: e.detail ?? null,
    })
    .run();
}

/**
 * Admits each key at most once per interval, so a refusal a caller can
 * repeat at will writes one audit row per interval, not one per request.
 * In memory: a restart may admit a key once more. Entries older than the
 * interval are dropped once more than `pruneAt` are held.
 */
export class AuditThrottle {
  private readonly last = new Map<string, number>();

  constructor(
    private readonly intervalMs: number,
    private readonly pruneAt = 1024,
  ) {}

  admit(key: string, now: number): boolean {
    const last = this.last.get(key);
    if (last !== undefined && now - last < this.intervalMs) return false;
    this.last.set(key, now);
    if (this.last.size > this.pruneAt) {
      for (const [k, at] of this.last) if (now - at >= this.intervalMs) this.last.delete(k);
    }
    return true;
  }
}

/** Principals that act from the console: a key, the admin token, or open mode's anonymous. */
function isConsole(p: Principal): boolean {
  return p.kind === "key" || p.kind === "env_admin" || p.kind === "anonymous";
}

/** The handler's target, or the route's `:id` typed by the action's prefix. */
function targetOf(request: FastifyRequest, action: AuditAction | undefined): { type: string; id: string } | undefined {
  if (request.audit?.target) return request.audit.target;
  if (action === undefined) return undefined;
  const params = request.params as Record<string, unknown> | undefined;
  const id = params?.["id"];
  if (typeof id !== "string" || id.length === 0) return undefined;
  return { type: action.slice(0, action.indexOf(".")), id };
}

/** The row a finished request writes, or null when it writes none. */
function auditEventFor(request: FastifyRequest, status: number): AuditEvent | null {
  const config = request.routeOptions.config;
  const declared = auditActionSchema.safeParse(config?.audit);
  const action = declared.success ? declared.data : undefined;

  if (status === 403) {
    // Every 403 the API sends comes from the auth hook, which says why.
    const refusal: AuthRefusal | null = request.refusal;
    const target = targetOf(request, action);
    return {
      actor: actorOf(refusal?.principal ?? request.principal),
      action: action ?? "auth.forbidden",
      outcome: "denied",
      ...(target ? { target } : {}),
      sourceIp: request.ip,
      detail: {
        method: request.method,
        route: request.routeOptions.url ?? null,
        reason: refusal?.reason ?? "permission",
        permission: refusal?.permission ?? null,
      },
    };
  }

  const p = request.principal;
  if (action === undefined || !p || !isConsole(p)) return null;
  const target = targetOf(request, action);
  const outcome: AuditOutcome = status < 400 ? "ok" : "error";
  const handlerDetail = request.audit?.detail;
  const detail = outcome === "error" ? { ...handlerDetail, status } : handlerDetail;
  return {
    actor: actorOf(p),
    action,
    outcome,
    ...(target ? { target } : {}),
    sourceIp: request.ip,
    ...(detail ? { detail } : {}),
  };
}

/**
 * Give every request a fresh `request.audit` and write its row exactly
 * once. Register before the auth hook so `request.audit` exists even on a
 * request the auth hook refuses.
 *
 * The row is written from onSend: the status is final there, and Fastify
 * runs it for every reply (a handler's, the auth hook's 401/403, the error
 * reply of a handler that throws, a 204 with no body) even when the client
 * has already gone, where onResponse never fires. onResponse writes only
 * for a request onSend did not see. The socket's `close` is no writer: it
 * can fire before the handler has decided the outcome.
 */
export function registerAudit(app: FastifyInstance, db: Db, now: () => number): void {
  const written = new WeakSet<FastifyRequest>();
  const writeOnce = (request: FastifyRequest, status: number): void => {
    if (written.has(request)) return;
    // Marked before the attempt: a failed write is logged, not retried.
    written.add(request);
    let event: AuditEvent | null = null;
    try {
      event = auditEventFor(request, status);
      if (event) recordAudit(db, event, new Date(now()));
    } catch (err) {
      request.log.error(
        {
          err,
          action: event?.action ?? request.routeOptions.config?.audit ?? null,
          route: request.routeOptions.url ?? null,
        },
        "audit log write failed",
      );
    }
  };

  // Fastify refuses a shared object as a decoration's initial value; the
  // onRequest hook below replaces this null before anything reads it.
  app.decorateRequest("audit", null as unknown as AuditRequestInfo);
  app.addHook("onRequest", async (request) => {
    request.audit = {};
  });
  app.addHook("onSend", async (request, reply, payload) => {
    writeOnce(request, reply.statusCode);
    return payload;
  });
  app.addHook("onResponse", async (request, reply) => {
    writeOnce(request, reply.statusCode);
  });
}
