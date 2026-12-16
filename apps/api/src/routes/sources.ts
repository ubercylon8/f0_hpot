/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, desc, eq, gt, isNull, ne, sql } from "drizzle-orm";
import type { FastifyInstance, FastifyReply } from "fastify";
import type { z } from "zod";
import {
  cidrTooBroad,
  knownNetworkInputSchema,
  knownNetworkPatchSchema,
  MAX_KNOWN_NETWORKS,
  MAX_LIVE_SUPPRESSIONS,
  parseCidr,
  suppressionInputSchema,
  suppressionPatchSchema,
  suppressionStateOf,
  SUPPRESSION_MAX_LEAD_MS,
  SUPPRESSION_REFUSAL_MESSAGES,
  suppressionWindowError,
  type KnownNetwork,
  type Suppression,
  type SuppressionChange,
} from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import type { DbOrTx } from "../alerts/outbox.js";
import { knownNetworks, suppressions } from "../db/schema.js";
import { newId } from "../ids.js";
import { actorLabel } from "../audit.js";
import {
  announceSuppression,
  scopeReadable,
  suppressionOf,
  suppressionRow,
} from "../triage/suppressions.js";

/*
 * Sources: the known networks an operator names, and suppressions. A name
 * labels the incidents from inside the network when they are read
 * (triage/networks.ts); it never changes a severity or an alert. A
 * suppression holds back the alerts of a network's incidents for a window
 * (triage/suppressions.ts); every create, edit and end is audited and
 * raises a system alert, and a suppression is ended, never deleted.
 */

type Refusal = { status: 404 } | { status: 409; error: string; message: string };

const TOO_MANY_NETWORKS = {
  status: 409,
  error: "too_many_networks",
  message: `at most ${MAX_KNOWN_NETWORKS} known networks; remove one first`,
} as const;

/** Each issue with its field, in the schema's words (they name the network meant). */
function issuesText(error: z.ZodError): string {
  return error.issues.map((i) => (i.path.length > 0 ? `${i.path.join(".")}: ${i.message}` : i.message)).join("; ");
}

/** The refusal when another network already has `cidr`, else null. */
function cidrTaken(tx: DbOrTx, cidr: string, exceptId: string | null): Refusal | null {
  const other = tx
    .select({ label: knownNetworks.label })
    .from(knownNetworks)
    .where(exceptId === null ? eq(knownNetworks.cidr, cidr) : and(eq(knownNetworks.cidr, cidr), ne(knownNetworks.id, exceptId)))
    .get();
  return other ? { status: 409, error: "cidr_exists", message: `${cidr} is already named ${other.label}` } : null;
}

export function registerSourceRoutes(
  app: FastifyInstance,
  db: Db,
  deps: { maxAgeHours: number; onAlert?: () => void },
  now: () => number,
): void {
  registerSourceLists(app, db, now);

  app.post("/api/v1/known-networks", { config: { permission: "channels:write", audit: "known_network.create" } }, async (request, reply) => {
    const parsed = knownNetworkInputSchema.safeParse(request.body);
    if (!parsed.success) return reply.badRequest(issuesText(parsed.error));
    const { cidr, label } = parsed.data;
    const atIso = new Date(now()).toISOString();
    const result = db.transaction((tx): { row: KnownNetwork } | Refusal => {
      const taken = cidrTaken(tx, cidr, null);
      if (taken) return taken;
      const count = tx.select({ n: sql<number>`count(*)` }).from(knownNetworks).get()?.n ?? 0;
      if (count >= MAX_KNOWN_NETWORKS) return TOO_MANY_NETWORKS;
      const row: KnownNetwork = { id: newId("net"), cidr, label, note: parsed.data.note ?? null, createdAt: atIso, updatedAt: atIso };
      tx.insert(knownNetworks).values(row).run();
      return { row };
    });
    if (!("row" in result)) return refuse(reply, result);
    request.audit.target = { type: "known_network", id: result.row.id };
    request.audit.detail = { cidr, label };
    return reply.code(201).send(result.row);
  });

  app.patch("/api/v1/known-networks/:id", { config: { permission: "channels:write", audit: "known_network.update" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const parsed = knownNetworkPatchSchema.safeParse(request.body);
    if (!parsed.success) return reply.badRequest(issuesText(parsed.error));
    const patch = parsed.data;
    const atIso = new Date(now()).toISOString();
    // An edit that changes nothing writes nothing and audits nothing: the row as it is.
    const result = db.transaction((tx): { row: KnownNetwork; fields: string[] } | Refusal => {
      const current = tx.select().from(knownNetworks).where(eq(knownNetworks.id, id)).get();
      if (!current) return { status: 404 };
      if (patch.cidr !== undefined) {
        const taken = cidrTaken(tx, patch.cidr, id);
        if (taken) return taken;
      }
      const next = {
        cidr: patch.cidr ?? current.cidr,
        label: patch.label ?? current.label,
        note: patch.note !== undefined ? patch.note : current.note,
      };
      const fields = (["cidr", "label", "note"] as const).filter((f) => next[f] !== current[f]);
      if (fields.length === 0) return { row: current, fields };
      tx.update(knownNetworks)
        .set({ ...next, updatedAt: atIso })
        .where(eq(knownNetworks.id, id))
        .run();
      return { row: { ...current, ...next, updatedAt: atIso }, fields };
    });
    if (!("row" in result)) return refuse(reply, result);
    if (result.fields.length === 0) {
      request.audit.unchanged = true;
      return reply.send(result.row);
    }
    request.audit.detail = { fields: result.fields, cidr: result.row.cidr, label: result.row.label };
    return reply.send(result.row);
  });

  app.delete("/api/v1/known-networks/:id", { config: { permission: "channels:write", audit: "known_network.delete" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const removed = db.transaction((tx) => {
      const current = tx
        .select({ cidr: knownNetworks.cidr, label: knownNetworks.label })
        .from(knownNetworks)
        .where(eq(knownNetworks.id, id))
        .get();
      if (current) tx.delete(knownNetworks).where(eq(knownNetworks.id, id)).run();
      return current;
    });
    if (!removed) return reply.notFound("known network not found");
    request.audit.detail = { cidr: removed.cidr, label: removed.label };
    return reply.send({ ok: true });
  });

  // ---- Suppressions -------------------------------------------------------

  app.post("/api/v1/suppressions", { config: { permission: "channels:write", audit: "suppression.create" } }, async (request, reply) => {
    const parsed = suppressionInputSchema.safeParse(request.body);
    if (!parsed.success) return reply.badRequest(issuesText(parsed.error));
    const input = parsed.data;
    const at = now();
    const atIso = new Date(at).toISOString();
    const startsAt = input.startsAt ?? atIso;
    const shape = suppressionShapeError(input.cidr, startsAt, input.endsAt, at);
    if (shape) return refuseSuppression(reply, shape);
    const actor = actorLabel(request.principal);
    const result = db.transaction((tx): SuppressionChange | SuppressionRefusal => {
      const live =
        tx
          .select({ n: sql<number>`count(*)` })
          .from(suppressions)
          .where(and(isNull(suppressions.endedAt), gt(suppressions.endsAt, atIso)))
          .get()?.n ?? 0;
      if (live >= MAX_LIVE_SUPPRESSIONS) return SUPPRESSION_REFUSALS.too_many_suppressions;
      const row = {
        id: newId("sup"),
        cidr: input.cidr,
        tokenTags: JSON.stringify(input.tokenTags),
        tokenTypes: JSON.stringify(input.tokenTypes),
        startsAt,
        endsAt: input.endsAt,
        reason: input.reason,
        createdAt: atIso,
        createdBy: actor,
        updatedAt: atIso,
        revision: 1,
        endedAt: null,
        endedBy: null,
      };
      tx.insert(suppressions).values(row).run();
      const suppression = suppressionOf(row, at);
      const announced = announceSuppression(tx, { action: "created", row: suppression, actor }, new Date(at), deps.maxAgeHours);
      return { suppression, announced };
    });
    if (!("suppression" in result)) return refuseSuppression(reply, result);
    if (result.announced) deps.onAlert?.();
    request.audit.target = { type: "suppression", id: result.suppression.id };
    request.audit.detail = {
      cidr: result.suppression.cidr,
      tokenTags: result.suppression.tokenTags,
      tokenTypes: result.suppression.tokenTypes,
      startsAt,
      endsAt: result.suppression.endsAt,
    };
    return reply.code(201).send(result);
  });

  app.patch("/api/v1/suppressions/:id", { config: { permission: "channels:write", audit: "suppression.update" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const parsed = suppressionPatchSchema.safeParse(request.body);
    if (!parsed.success) return reply.badRequest(issuesText(parsed.error));
    const patch = parsed.data;
    const at = now();
    const atIso = new Date(at).toISOString();
    const actor = actorLabel(request.principal);
    // An edit that changes nothing writes, announces and audits nothing: the row as it is.
    const result = db.transaction((tx): (SuppressionChange & { fields: string[] }) | SuppressionRefusal => {
      const current = suppressionRow(tx, id);
      if (!current) return { status: 404 };
      const state = suppressionStateOf(current, at);
      if (state === "ended" || state === "expired") return SUPPRESSION_REFUSALS.suppression_ended;
      // Sending back the start it has is no change to it.
      if (patch.startsAt !== undefined && patch.startsAt !== current.startsAt && state !== "scheduled") {
        return SUPPRESSION_REFUSALS.suppression_started;
      }
      // A stored scope list that does not read back shows as none (any
      // token): written back as such, it would widen a row that suppressed
      // nothing to every token.
      if (!scopeReadable(current)) return SUPPRESSION_REFUSALS.suppression_unreadable;
      const before = suppressionOf(current, at);
      const next = {
        cidr: patch.cidr ?? before.cidr,
        tokenTags: patch.tokenTags ?? before.tokenTags,
        tokenTypes: patch.tokenTypes ?? before.tokenTypes,
        startsAt: patch.startsAt ?? before.startsAt,
        endsAt: patch.endsAt ?? before.endsAt,
        reason: patch.reason ?? before.reason,
      };
      // The merged row meets the rules a new one does, its 90 days counted from its own start.
      const shape = suppressionShapeError(next.cidr, next.startsAt, next.endsAt, at);
      if (shape) return shape;
      const fields = (["cidr", "tokenTags", "tokenTypes", "startsAt", "endsAt", "reason"] as const).filter(
        (f) => JSON.stringify(next[f]) !== JSON.stringify(before[f]),
      );
      if (fields.length === 0) return { suppression: before, announced: false, unchanged: true, fields };
      const updated = {
        ...current,
        ...next,
        tokenTags: JSON.stringify(next.tokenTags),
        tokenTypes: JSON.stringify(next.tokenTypes),
        updatedAt: atIso,
        revision: current.revision + 1,
      };
      tx.update(suppressions)
        .set({
          cidr: updated.cidr,
          tokenTags: updated.tokenTags,
          tokenTypes: updated.tokenTypes,
          startsAt: updated.startsAt,
          endsAt: updated.endsAt,
          reason: updated.reason,
          updatedAt: updated.updatedAt,
          revision: updated.revision,
        })
        .where(eq(suppressions.id, id))
        .run();
      const suppression = suppressionOf(updated, at);
      const announced = announceSuppression(tx, { action: "changed", row: suppression, actor }, new Date(at), deps.maxAgeHours);
      return { suppression, announced, fields };
    });
    if (!("suppression" in result)) return refuseSuppression(reply, result);
    const { fields, ...change } = result;
    if (change.unchanged) {
      request.audit.unchanged = true;
      return reply.send(change);
    }
    if (result.announced) deps.onAlert?.();
    request.audit.detail = { fields, cidr: change.suppression.cidr, endsAt: change.suppression.endsAt };
    return reply.send(change);
  });

  app.post("/api/v1/suppressions/:id/end", { config: { permission: "channels:write", audit: "suppression.end" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const at = now();
    const atIso = new Date(at).toISOString();
    const actor = actorLabel(request.principal);
    const result = db.transaction((tx): SuppressionChange | SuppressionRefusal => {
      const current = suppressionRow(tx, id);
      if (!current) return { status: 404 };
      const state = suppressionStateOf(current, at);
      if (state === "ended" || state === "expired") return SUPPRESSION_REFUSALS.suppression_ended;
      const ended = { ...current, endedAt: atIso, endedBy: actor, updatedAt: atIso, revision: current.revision + 1 };
      tx.update(suppressions)
        .set({ endedAt: ended.endedAt, endedBy: ended.endedBy, updatedAt: ended.updatedAt, revision: ended.revision })
        .where(eq(suppressions.id, id))
        .run();
      const suppression = suppressionOf(ended, at);
      const announced = announceSuppression(tx, { action: "ended", row: suppression, actor }, new Date(at), deps.maxAgeHours);
      return { suppression, announced };
    });
    if (!("suppression" in result)) return refuseSuppression(reply, result);
    if (result.announced) deps.onAlert?.();
    request.audit.detail = { cidr: result.suppression.cidr };
    return reply.send(result);
  });
}

const SUPPRESSION_REFUSALS = {
  cidr_too_broad: { status: 400, error: "cidr_too_broad", message: SUPPRESSION_REFUSAL_MESSAGES.cidr_too_broad },
  window_invalid: { status: 400, error: "window_invalid", message: SUPPRESSION_REFUSAL_MESSAGES.window_invalid },
  window_too_long: { status: 400, error: "window_too_long", message: SUPPRESSION_REFUSAL_MESSAGES.window_too_long },
  too_many_suppressions: {
    status: 409,
    error: "too_many_suppressions",
    message: `at most ${MAX_LIVE_SUPPRESSIONS} suppressions can be live at once; end one first`,
  },
  suppression_ended: { status: 409, error: "suppression_ended", message: "this suppression has ended; create a new one" },
  suppression_started: {
    status: 409,
    error: "suppression_started",
    message: "the start of a suppression that has begun cannot change",
  },
  start_too_late: { status: 400, error: "start_too_late", message: SUPPRESSION_REFUSAL_MESSAGES.start_too_late },
  suppression_unreadable: {
    status: 409,
    error: "suppression_unreadable",
    message: "this suppression's stored token tags or types cannot be read; end it and create a new one",
  },
} as const;
type SuppressionRefusal = (typeof SUPPRESSION_REFUSALS)[keyof typeof SUPPRESSION_REFUSALS] | { status: 404 };

/** Why a suppression's network or window cannot be stored, or null. The network is canonical (cidrSchema). */
function suppressionShapeError(cidr: string, startsAt: string, endsAt: string, at: number): SuppressionRefusal | null {
  const network = parseCidr(cidr);
  if (!network.ok || cidrTooBroad(network.cidr)) return SUPPRESSION_REFUSALS.cidr_too_broad;
  const window = suppressionWindowError(startsAt, endsAt, at);
  if (window !== null) return SUPPRESSION_REFUSALS[window];
  if (Date.parse(startsAt) - at > SUPPRESSION_MAX_LEAD_MS) return SUPPRESSION_REFUSALS.start_too_late;
  return null;
}

function refuseSuppression(reply: FastifyReply, refusal: SuppressionRefusal) {
  if (refusal.status === 404) return reply.notFound("suppression not found");
  return reply.code(refusal.status).send({ error: refusal.error, message: refusal.message });
}

function refuse(reply: FastifyReply, refusal: Refusal) {
  if (refusal.status === 404) return reply.notFound("known network not found");
  return reply.code(409).send({ error: refusal.error, message: refusal.message });
}

export function registerSourceLists(app: FastifyInstance, db: Db, now: () => number): void {
  app.get("/api/v1/known-networks", { config: { permission: "read" } }, async (): Promise<KnownNetwork[]> => {
    return db
      .select()
      .from(knownNetworks)
      .orderBy(sql`${knownNetworks.label} COLLATE NOCASE`, asc(knownNetworks.label), asc(knownNetworks.cidr))
      .all();
  });

  // Every row: the live ones (scheduled or active) first, the soonest to end
  // first; then the others, newest first.
  app.get("/api/v1/suppressions", { config: { permission: "read" } }, async (): Promise<Suppression[]> => {
    const at = now();
    const atIso = new Date(at).toISOString();
    const live = sql`(${suppressions.endedAt} IS NULL AND ${suppressions.endsAt} > ${atIso})`;
    return db
      .select()
      .from(suppressions)
      .orderBy(
        sql`CASE WHEN ${live} THEN 0 ELSE 1 END`,
        sql`CASE WHEN ${live} THEN ${suppressions.endsAt} END`,
        desc(suppressions.createdAt),
        desc(suppressions.id),
      )
      .limit(500)
      .all()
      .map((row) => suppressionOf(row, at));
  });
}
