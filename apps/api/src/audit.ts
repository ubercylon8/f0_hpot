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
 * `config.audit` when a console principal made it, one for every 403, and
 * one for every 401 step_up_required.
 * Events that are not such a request — sign-in and sign-out, a failed
 * sign-in, a use of an expired key, start-up events — are written by an
 * explicit recordAudit call.
 *
 * A row never holds a secret: the hook never copies a request body, and a
 * handler that wants detail sets `request.audit.detail` to non-secret
 * fields. A detail is at most AUDIT_DETAIL_MAX_BYTES of JSON (boundedDetail).
 * A failure to write a row in the hook is logged and never changes the
 * response, so it cannot turn a refusal into an admission. An explicit call
 * that fails throws, failing its request. A handler whose answer must never
 * go out unrecorded (the credential reveal) writes its row itself, before
 * it answers, with `request.recordAuditNow`.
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
  /**
   * The handler found nothing to change and wrote nothing: a success then
   * writes no row. A refusal or an error is recorded as ever.
   */
  unchanged?: boolean;
  /**
   * A 403 the handler sends itself that writes no row, named by its one
   * reason: `agent_pending`, an agent's report refused while the agent waits
   * for approval, which its spool sends again (ingest.ts, the only
   * setter, held by a test, counts them in the log instead). The auth hook's
   * 403s are recorded whatever this says.
   */
  unrecordedRefusal?: "agent_pending";
}

declare module "fastify" {
  interface FastifyRequest {
    /** A fresh object per request (registerAudit); the handler fills it in. */
    audit: AuditRequestInfo;
    /**
     * Write this request's audit row now, as the response hook would for a
     * reply with `status`, and return whether a row was written. Unlike the
     * hook it throws when the write fails. For a handler whose answer must
     * not go out unrecorded: it calls this first and answers only on true.
     * The hook then writes no second row.
     */
    recordAuditNow(status: number): boolean;
  }
}

/** The actor a principal is recorded as; no principal is anonymous. */
export function actorOf(p: Principal | null): AuditActor {
  if (!p) return ANONYMOUS_ACTOR;
  switch (p.kind) {
    case "key":
    case "env_admin":
    case "user":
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

/**
 * Who made a change, in the words of a system alert or a stored row: the
 * principal's label, or its kind when it has none.
 */
export function actorLabel(p: Principal | null): string {
  // Alerts and change records can leave the API. Keep provider labels in the audit actor.
  if (p?.kind === "user") return p.id;
  const actor = actorOf(p);
  const label = actor.label?.trim() ?? "";
  return label !== "" ? label : actor.kind;
}

export interface AuditEvent {
  actor: AuditActor;
  action: AuditAction;
  outcome: AuditOutcome;
  target?: { type: string; id: string };
  sourceIp?: string | null;
  detail?: Record<string, unknown>;
}

/** The most bytes a row's detail may take as JSON. */
export const AUDIT_DETAIL_MAX_BYTES = 4096;

/**
 * The detail as it is stored: itself, or, when its JSON is over
 * AUDIT_DETAIL_MAX_BYTES, `{ truncated: true, bytes }` in its place. Every
 * row goes through here, so no caller can grow the log with what it copies
 * into a detail.
 */
function boundedDetail(detail: Record<string, unknown> | undefined): Record<string, unknown> | null {
  if (detail === undefined) return null;
  const bytes = Buffer.byteLength(JSON.stringify(detail), "utf8");
  return bytes > AUDIT_DETAIL_MAX_BYTES ? { truncated: true, bytes } : detail;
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
      detail: boundedDetail(e.detail),
    })
    .run();
}

/** The window of the refusal-audit rules below. */
export const REFUSAL_AUDIT_INTERVAL_MS = 60_000;
/** Refusal rows written a minute per agent (reports) or per source address (enrollments). */
export const REFUSAL_AUDIT_ROWS_PER_MINUTE = 5;
/** The most entries each of RefusalAudit's three stores holds; when one is full its oldest entry goes. */
export const REFUSAL_AUDIT_MAX_KEYS = 4_096;

/** What RefusalAudit decides for one refusal. */
export type RefusalAuditDecision =
  | { write: false }
  /** `suppressed`: the group's refusals since its last written row that got none. */
  | { write: true; suppressed: number };

/**
 * Which refusals a caller can repeat at will get an audit row. A refusal is
 * written at most once a minute per pair (an agent and a token id, or an
 * address and a hostname) and at most REFUSAL_AUDIT_ROWS_PER_MINUTE times a
 * minute per group (the agent, or the address). Every refusal that gets no
 * row is counted, and the group's next row carries the count; a group that
 * goes quiet keeps its count until its next refusal, whenever that is (no
 * timer writes it). The refusal itself is always answered.
 *
 * In memory, per server: a restart may write a pair or a group once more.
 * Callers build keys from fixed-size parts. Each store holds at most
 * REFUSAL_AUDIT_MAX_KEYS entries (the oldest goes first, losing its state);
 * the pair and window stores are kept in time order and drop expired
 * entries on every call, so they are empty after a quiet minute.
 */
export class RefusalAudit {
  /** pair → when its last row was written. */
  private readonly pairs = new Map<string, number>();
  /** group → its current minute: when it began, rows written in it. */
  private readonly windows = new Map<string, { start: number; written: number }>();
  /** group → refusals since its last row that got none. */
  private readonly unwritten = new Map<string, number>();

  constructor(
    private readonly intervalMs = REFUSAL_AUDIT_INTERVAL_MS,
    private readonly rowsPerWindow = REFUSAL_AUDIT_ROWS_PER_MINUTE,
    private readonly maxKeys = REFUSAL_AUDIT_MAX_KEYS,
  ) {}

  admit(group: string, pair: string, now: number): RefusalAuditDecision {
    dropExpired(this.pairs, (at) => now - at >= this.intervalMs);
    dropExpired(this.windows, (w) => now - w.start >= this.intervalMs);

    const lastWritten = this.pairs.get(pair);
    let window = this.windows.get(group);
    if (window === undefined || now - window.start >= this.intervalMs) {
      window = { start: now, written: 0 };
      putNewest(this.windows, group, window, this.maxKeys);
    }
    if ((lastWritten !== undefined && now - lastWritten < this.intervalMs) || window.written >= this.rowsPerWindow) {
      putNewest(this.unwritten, group, (this.unwritten.get(group) ?? 0) + 1, this.maxKeys);
      return { write: false };
    }
    window.written += 1;
    putNewest(this.pairs, pair, now, this.maxKeys);
    const suppressed = this.unwritten.get(group) ?? 0;
    this.unwritten.delete(group);
    return { write: true, suppressed };
  }

  /** How many entries each store holds (tests). */
  sizes(): { pairs: number; windows: number; unwritten: number } {
    return { pairs: this.pairs.size, windows: this.windows.size, unwritten: this.unwritten.size };
  }
}

/** Delete from the oldest end while `expired` holds (the map is in time order). */
function dropExpired<V>(map: Map<string, V>, expired: (value: V) => boolean): void {
  for (const [key, value] of map) {
    if (!expired(value)) return;
    map.delete(key);
  }
}

/** Set `key` as the newest entry, first evicting the oldest when the map is full. */
function putNewest<V>(map: Map<string, V>, key: string, value: V, max: number): void {
  map.delete(key);
  if (map.size >= max) {
    const oldest = map.keys().next();
    if (!oldest.done) map.delete(oldest.value);
  }
  map.set(key, value);
}

/** Principals that act from the console: a key, the admin token, or open mode's anonymous. */
function isConsole(p: Principal): boolean {
  return p.kind === "key" || p.kind === "user" || p.kind === "env_admin" || p.kind === "anonymous";
}

/**
 * The handler's target, or the route's `:id` typed by the route's declared
 * `auditTarget`, else by the action's prefix.
 */
function targetOf(request: FastifyRequest, action: AuditAction | undefined): { type: string; id: string } | undefined {
  if (request.audit?.target) return request.audit.target;
  if (action === undefined) return undefined;
  const params = request.params as Record<string, unknown> | undefined;
  const id = params?.["id"];
  if (typeof id !== "string" || id.length === 0) return undefined;
  const declared = request.routeOptions.config?.auditTarget;
  const type = typeof declared === "string" && declared.length > 0 ? declared : action.slice(0, action.indexOf("."));
  return { type, id };
}

/** The row a finished request writes, or null when it writes none. */
function auditEventFor(request: FastifyRequest, status: number): AuditEvent | null {
  const config = request.routeOptions.config;
  const declared = auditActionSchema.safeParse(config?.audit);
  const action = declared.success ? declared.data : undefined;

  if (status === 403) {
    if (request.routeOptions.url === "/api/v1/auth/login") {
      return { actor: ANONYMOUS_ACTOR, action: "auth.login_failed", outcome: "denied",
        sourceIp: request.ip, detail: { reason: "key_sign_in_disabled" } };
    }
    // Every 403 the API sends comes from the auth hook, which says why, or
    // from a handler that does (request.refusal), but the one it says not to record.
    const refusal: AuthRefusal | null = request.refusal;
    if (refusal === null && request.audit?.unrecordedRefusal === "agent_pending") return null;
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

  if (status === 401 && request.refusal?.reason === "step_up") {
    // A reveal refused until the session confirms its key again.
    const target = targetOf(request, action);
    return {
      actor: actorOf(request.refusal.principal),
      action: action ?? "auth.forbidden",
      outcome: "denied",
      ...(target ? { target } : {}),
      sourceIp: request.ip,
      detail: { reason: "step_up" },
    };
  }

  const p = request.principal;
  if (action === undefined || !p || !isConsole(p)) return null;
  const target = targetOf(request, action);
  const outcome: AuditOutcome = status < 400 ? "ok" : "error";
  if (outcome === "ok" && request.audit?.unchanged === true) return null;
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
export function registerAudit(app: FastifyInstance, db: Db, now: () => number,
  write: (event: AuditEvent, at: number) => void = (event, at) => recordAudit(db, event, new Date(at)),
): void {
  const written = new WeakSet<FastifyRequest>();
  const writeOnce = (request: FastifyRequest, status: number): void => {
    if (written.has(request)) return;
    // Marked before the attempt: a failed write is logged, not retried.
    written.add(request);
    let event: AuditEvent | null = null;
    try {
      event = auditEventFor(request, status);
      if (event) write(event, now());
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

  // The row of a request that is about to answer with `status`, written by
  // its handler. Throws when the write fails (nothing is marked, so the
  // hook still tries to record how the request ended).
  app.decorateRequest("recordAuditNow", function (this: FastifyRequest, status: number): boolean {
    if (written.has(this)) return false;
    const event = auditEventFor(this, status);
    if (!event) return false;
    recordAudit(db, event, new Date(now()));
    written.add(this);
    return true;
  });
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
