/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, desc, eq, gte, lt, lte, or, type SQL } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { auditActionSchema, auditOutcomeSchema, auditPageSchema, type AuditPage } from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import { auditLog } from "../db/schema.js";

const querySchema = z.object({
  before: z.coerce.number().int().min(1).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  action: auditActionSchema.optional(),
  /** Equals the actor's id or its label. */
  actor: z.string().min(1).max(256).optional(),
  outcome: auditOutcomeSchema.optional(),
  since: z.string().datetime({ offset: true }).optional(),
  until: z.string().datetime({ offset: true }).optional(),
});

/**
 * GET /api/v1/audit: the audit log, newest first, paged by id (`before`).
 * `since` and `until` are inclusive. Read-only: no route changes or deletes
 * a row.
 */
export function registerAuditRoutes(app: FastifyInstance, db: Db): void {
  app.get("/api/v1/audit", { config: { permission: "audit:read", audit: "audit.view" } }, async (request, reply) => {
    const parsed = querySchema.safeParse(request.query);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "));
    }
    const q = parsed.data;
    const conditions: SQL[] = [];
    if (q.before !== undefined) conditions.push(lt(auditLog.id, q.before));
    if (q.action !== undefined) conditions.push(eq(auditLog.action, q.action));
    if (q.actor !== undefined) {
      const actor = or(eq(auditLog.actorId, q.actor), eq(auditLog.actorLabel, q.actor));
      if (actor) conditions.push(actor);
    }
    if (q.outcome !== undefined) conditions.push(eq(auditLog.outcome, q.outcome));
    // Rows store toISOString() times, so normalised bounds compare as strings.
    if (q.since !== undefined) conditions.push(gte(auditLog.at, new Date(q.since).toISOString()));
    if (q.until !== undefined) conditions.push(lte(auditLog.at, new Date(q.until).toISOString()));

    const rows = db
      .select()
      .from(auditLog)
      .where(and(...conditions))
      .orderBy(desc(auditLog.id))
      .limit(q.limit + 1)
      .all();
    const entries = rows.slice(0, q.limit);
    const last = entries[entries.length - 1];
    const page: AuditPage = auditPageSchema.parse({
      entries: entries.map((r) => ({ ...r, detail: r.detail ?? null })),
      nextBefore: rows.length > q.limit && last ? last.id : null,
    });
    reply.header("cache-control", "no-store");
    return page;
  });
}
