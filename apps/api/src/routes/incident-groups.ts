/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, desc, eq, gt, inArray, like, lt, sql, type SQL } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import {
  INCIDENT_GROUP_WINDOW_MS,
  incidentGroupAckSchema,
  incidentGroupBulkAckSchema,
  incidentGroupNotesSchema,
  incidentGroupsQuerySchema,
  type IncidentGroup,
  type IncidentGroupPage,
  type IncidentSeverity,
} from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import { incidentGroups, incidents, tokens } from "../db/schema.js";
import { decodeCursor, encodeCursor } from "../paging.js";
import { acknowledgeGroups } from "../triage/groups.js";
import { loadSourceIndex, sourceLabelsFor } from "../triage/networks.js";
import { redactStored, searchableEvent } from "../vault.js";

/*
 * Incident groups (triage/groups.ts): the list the console triages from,
 * acknowledging a group (up to the time its page showed), and its notes.
 */

const BAD_CURSOR = {
  error: "bad_cursor",
  message: "this list position is not one the API gave; start from the first page",
} as const;

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** The address and the agent a source key names (`-`: neither). */
function sourceOf(key: string): { sourceIp: string | null; agentId: string | null } {
  if (key === "-") return { sourceIp: null, agentId: null };
  if (key.startsWith("agent:")) return { sourceIp: null, agentId: key.slice("agent:".length) };
  return { sourceIp: key, agentId: null };
}

export function registerIncidentGroupRoutes(app: FastifyInstance, db: Db, now: () => number): void {
  app.get("/api/v1/incident-groups", { config: { permission: "read" } }, async (request, reply) => {
    const parsed = incidentGroupsQuerySchema.safeParse(request.query ?? {});
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const query = parsed.data;
    const conditions: SQL[] = [];
    if (query.cursor !== undefined) {
      const at = decodeCursor(query.cursor);
      if (at === null) return reply.code(400).send(BAD_CURSOR);
      conditions.push(sql`(${incidentGroups.lastReceivedAt}, ${incidentGroups.id}) < (${at.at}, ${at.id})`);
    }
    if (query.acknowledged === "false") conditions.push(gt(incidentGroups.unacknowledgedCount, 0));
    if (query.acknowledged === "true") conditions.push(eq(incidentGroups.unacknowledgedCount, 0));
    if (query.source_ip !== undefined) conditions.push(eq(incidentGroups.sourceKey, query.source_ip));
    if (query.severity !== undefined) conditions.push(eq(incidentGroups.maxSeverity, query.severity));
    if (query.type !== undefined) conditions.push(eq(tokens.type, query.type));
    if (query.token_id !== undefined) conditions.push(eq(incidentGroups.tokenId, query.token_id));
    if (query.q !== undefined) {
      // As the incident list's `q`: the event JSON, never a captured credential.
      conditions.push(
        sql`EXISTS (SELECT 1 FROM ${incidents} WHERE ${incidents.groupId} = ${incidentGroups.id} AND ${like(searchableEvent(), `%${query.q}%`)})`,
      );
    }
    if (query.suppressed === "exclude") conditions.push(lt(incidentGroups.suppressedCount, incidentGroups.count));
    if (query.suppressed === "only") conditions.push(gt(incidentGroups.suppressedCount, 0));

    const rows = db
      .select({ group: incidentGroups, tokenType: tokens.type, tokenTags: tokens.tags })
      .from(incidentGroups)
      .innerJoin(tokens, eq(tokens.id, incidentGroups.tokenId))
      .where(conditions.length > 0 ? and(...conditions) : undefined)
      .orderBy(desc(incidentGroups.lastReceivedAt), desc(incidentGroups.id))
      .limit(query.limit + 1)
      .all();
    const page = rows.slice(0, query.limit);
    const lastRow = page[page.length - 1];
    const nextCursor =
      rows.length > query.limit && lastRow !== undefined
        ? encodeCursor(lastRow.group.lastReceivedAt, lastRow.group.id)
        : null;

    const latestIds = page.map((r) => r.group.lastIncidentId);
    const latest = new Map(
      (latestIds.length === 0
        ? []
        : db
            .select({ id: incidents.id, severity: incidents.severity, seenAt: incidents.seenAt, event: incidents.event })
            .from(incidents)
            .where(inArray(incidents.id, latestIds))
            .all()
      ).map((r) => [r.id, r]),
    );
    const sources = loadSourceIndex(db, { now: now(), log: request.log });
    const at = now();
    const groups: IncidentGroup[] = page.map(({ group: g, tokenType, tokenTags }) => {
      const { sourceIp, agentId } = sourceOf(g.sourceKey);
      const last = latest.get(g.lastIncidentId);
      const event = last ? redactStored(last.event) : null;
      return {
        id: g.id,
        tokenId: g.tokenId,
        tokenType: tokenType as IncidentGroup["tokenType"],
        tokenTags,
        sourceKey: g.sourceKey,
        sourceIp,
        agentId,
        firstSeenAt: g.firstSeenAt,
        lastSeenAt: g.lastSeenAt,
        firstReceivedAt: g.firstReceivedAt,
        lastReceivedAt: g.lastReceivedAt,
        count: g.count,
        maxSeverity: g.maxSeverity,
        unacknowledgedCount: g.unacknowledgedCount,
        suppressedCount: g.suppressedCount,
        notes: g.notes,
        open: at - Date.parse(g.lastReceivedAt) < INCIDENT_GROUP_WINDOW_MS,
        latest: last
          ? {
              id: last.id,
              severity: last.severity as IncidentSeverity,
              seenAt: last.seenAt,
              event: isPlainObject(event) ? event : {},
            }
          : null,
        // Filled by the suppression work (the suppressions that held back its alerts).
        suppressions: [],
        sourceLabels: sourceLabelsFor(sources, sourceIp),
      };
    });
    const answer: IncidentGroupPage = { groups, nextCursor };
    return answer;
  });

  // Acknowledge a group's incidents: those received up to `through` (the
  // time the console's page showed), or all; a later hit stays unacknowledged.
  app.post(
    "/api/v1/incident-groups/:id/ack",
    { config: { permission: "incidents:triage", audit: "incident_group.ack" } },
    async (request, reply) => {
      const { id } = request.params as { id: string };
      const parsed = incidentGroupAckSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
      }
      const through = parsed.data.through ?? null;
      const result = db.transaction((tx) => {
        if (!tx.select({ id: incidentGroups.id }).from(incidentGroups).where(eq(incidentGroups.id, id)).get()) {
          return null;
        }
        const acknowledged = acknowledgeGroups(tx, [id], through);
        const after = tx
          .select({ n: incidentGroups.unacknowledgedCount })
          .from(incidentGroups)
          .where(eq(incidentGroups.id, id))
          .get();
        return { acknowledged, unacknowledgedCount: after?.n ?? 0 };
      });
      if (result === null) return reply.notFound("incident group not found");
      request.audit.detail = { acknowledged: result.acknowledged, through };
      return reply.send({ ok: true, ...result });
    },
  );

  app.post(
    "/api/v1/incident-groups/bulk-ack",
    { config: { permission: "incidents:triage", audit: "incident_group.bulk_ack" } },
    async (request, reply) => {
      const parsed = incidentGroupBulkAckSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
      }
      const { ids } = parsed.data;
      const through = parsed.data.through ?? null;
      // Ids that name no group are skipped (they have no incidents).
      const acknowledged = db.transaction((tx) => acknowledgeGroups(tx, ids, through));
      request.audit.detail = { count: ids.length, acknowledged, through };
      return reply.send({ ok: true, acknowledged });
    },
  );

  app.patch(
    "/api/v1/incident-groups/:id/notes",
    { config: { permission: "incidents:triage", audit: "incident_group.notes" } },
    async (request, reply) => {
      const { id } = request.params as { id: string };
      const parsed = incidentGroupNotesSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
      }
      const result = db.update(incidentGroups).set({ notes: parsed.data.notes }).where(eq(incidentGroups.id, id)).run();
      if (result.changes === 0) return reply.notFound("incident group not found");
      return reply.send({ ok: true });
    },
  );
}
