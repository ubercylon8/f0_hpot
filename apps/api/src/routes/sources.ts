/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, eq, ne, sql } from "drizzle-orm";
import type { FastifyInstance, FastifyReply } from "fastify";
import type { z } from "zod";
import {
  knownNetworkInputSchema,
  knownNetworkPatchSchema,
  MAX_KNOWN_NETWORKS,
  type KnownNetwork,
} from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import type { DbOrTx } from "../alerts/outbox.js";
import { knownNetworks } from "../db/schema.js";
import { newId } from "../ids.js";

/*
 * Sources: the known networks an operator names. A name labels the
 * incidents from inside the network when they are read (triage/networks.ts);
 * it never changes a severity or an alert.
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
  // Used by the suppression routes (Task 6), which join these.
  _deps: { maxAgeHours: number },
  now: () => number,
): void {
  app.get("/api/v1/known-networks", { config: { permission: "read" } }, async (): Promise<KnownNetwork[]> => {
    return db
      .select()
      .from(knownNetworks)
      .orderBy(sql`${knownNetworks.label} COLLATE NOCASE`, asc(knownNetworks.label), asc(knownNetworks.cidr))
      .all();
  });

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
}

function refuse(reply: FastifyReply, refusal: Refusal) {
  if (refusal.status === 404) return reply.notFound("known network not found");
  return reply.code(409).send({ error: refusal.error, message: refusal.message });
}
