/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, desc, eq, gt, inArray, lt, sql, type SQL } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import {
  INCIDENT_GROUP_WINDOW_MS,
  incidentGroupAckSchema,
  incidentGroupBulkAckSchema,
  incidentGroupNotesSchema,
  incidentWorkflowUpdateSchema,
  incidentGroupsQuerySchema,
  type IncidentGroup,
  type IncidentGroupPage,
  type IncidentSeverity,
} from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import { incidentGroups, incidents, suppressions, tokens } from "../db/schema.js";
import { decodeCursor, encodeCursor, SEARCH_SCAN_ROWS } from "../paging.js";
import { acknowledgeGroups } from "../triage/groups.js";
import { loadSourceIndex, sourceLabelsFor } from "../triage/networks.js";
import { redactStored, searchableEvent } from "../vault.js";
import { containsPattern } from "../token-list.js";
import { incidentTechniques } from "../attack.js";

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

/** The most suppressions a group row names. */
const GROUP_SUPPRESSIONS_MAX = 3;

/**
 * Up to GROUP_SUPPRESSIONS_MAX distinct suppressions that held back alerts
 * of each group's incidents, with their reasons, by id. Each is one seek on
 * incidents_group_suppressed_idx past the last found, so a group of many
 * suppressed hits costs no more than one of a few.
 */
function groupSuppressions(db: Db, groupIds: readonly string[]): Map<string, { id: string; reason: string }[]> {
  const found = new Map<string, { id: string; reason: string }[]>();
  for (const groupId of groupIds) {
    const list: { id: string; reason: string }[] = [];
    let after = "";
    while (list.length < GROUP_SUPPRESSIONS_MAX) {
      const next = db
        .select({ id: incidents.suppressedBy })
        .from(incidents)
        .where(and(eq(incidents.groupId, groupId), gt(incidents.suppressedBy, after)))
        .orderBy(incidents.suppressedBy)
        .limit(1)
        .get();
      if (!next?.id) break;
      after = next.id;
      const row = db.select({ reason: suppressions.reason }).from(suppressions).where(eq(suppressions.id, next.id)).get();
      if (row) list.push({ id: next.id, reason: row.reason });
    }
    found.set(groupId, list);
  }
  return found;
}

/** Groups read at a time while a search finds how far its budget goes. */
const SEARCH_GROUP_CHUNK = 500;

/**
 * The last group, after `position` in the list's order, whose incidents a
 * search reads in one request: the groups before it hold fewer than
 * SEARCH_SCAN_ROWS incidents, so a search reads about that many (and
 * always one group whole, however many it holds). Undefined when the
 * groups left hold fewer: the search reaches the end.
 */
function searchEdge(db: Db, position: SQL | undefined): { at: string; id: string } | undefined {
  let read = 0;
  let after = position;
  for (;;) {
    const chunk = db
      .select({ at: incidentGroups.lastReceivedAt, id: incidentGroups.id, count: incidentGroups.count })
      .from(incidentGroups)
      .where(after)
      .orderBy(desc(incidentGroups.lastReceivedAt), desc(incidentGroups.id))
      .limit(SEARCH_GROUP_CHUNK)
      .all();
    for (const g of chunk) {
      read += g.count;
      if (read >= SEARCH_SCAN_ROWS) return { at: g.at, id: g.id };
    }
    const last = chunk.at(-1);
    if (chunk.length < SEARCH_GROUP_CHUNK || last === undefined) return undefined;
    after = sql`(${incidentGroups.lastReceivedAt}, ${incidentGroups.id}) < (${last.at}, ${last.id})`;
  }
}

/**
 * `onAcknowledged`: run once a group acknowledge that changed an incident
 * has committed (GET /stats' cache is cleared by it: stats-cache.ts).
 */
export function registerIncidentGroupRoutes(app: FastifyInstance, db: Db, now: () => number, onAcknowledged: () => void): void {
  registerGroupList(app, db, now);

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
      if (result.acknowledged > 0) onAcknowledged();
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
      if (acknowledged > 0) onAcknowledged();
      request.audit.detail = { count: ids.length, acknowledged, through };
      return reply.send({ ok: true, acknowledged });
    },
  );

  app.patch(
    "/api/v1/incident-groups/:id/workflow",
    { config: { permission: "incidents:triage", audit: "incident_group.workflow" } },
    async (request, reply) => {
      const { id } = request.params as { id: string };
      const parsed = incidentWorkflowUpdateSchema.safeParse(request.body);
      if (!parsed.success) return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
      const { version, count, lastIncidentId, ...changes } = parsed.data;
      const g = incidentGroups;
      // Compare and write together. A busy group can still be assigned, but
      // resolving it must include the latest activity the analyst reviewed.
      const updated = db.update(g).set({ ...changes, workflowVersion: version + 1 }).where(and(
        eq(g.id, id), eq(g.workflowVersion, version),
        ...(changes.status === "resolved" ? [eq(g.count, count), eq(g.lastIncidentId, lastIncidentId)] : []),
      )).run();
      if (!updated.changes) {
        if (!db.select({ id: g.id }).from(g).where(eq(g.id, id)).get()) return reply.notFound("incident group not found");
        return reply.code(409).send({ error: "workflow_changed", message: "Review the latest activity and investigation before saving." });
      }
      return reply.send({ ok: true });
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
      const result = db.update(incidentGroups).set({ notes: parsed.data.notes, workflowVersion: sql`${incidentGroups.workflowVersion} + 1` }).where(eq(incidentGroups.id, id)).run();
      if (result.changes === 0) return reply.notFound("incident group not found");
      return reply.send({ ok: true });
    },
  );
}

export function registerGroupList(app: FastifyInstance, db: Db, now: () => number): void {
  app.get("/api/v1/incident-groups", { config: { permission: "read" } }, async (request, reply) => {
    const parsed = incidentGroupsQuerySchema.safeParse(request.query ?? {});
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const query = parsed.data;
    const conditions: SQL[] = [];
    let position: SQL | undefined;
    if (query.cursor !== undefined) {
      const at = decodeCursor(query.cursor);
      if (at === null) return reply.code(400).send(BAD_CURSOR);
      position = sql`(${incidentGroups.lastReceivedAt}, ${incidentGroups.id}) < (${at.at}, ${at.id})`;
      conditions.push(position);
    }
    return db.transaction(() => {
      if (query.status) conditions.push(eq(incidentGroups.status, query.status));
      if (query.assignee) conditions.push(eq(incidentGroups.assignee, query.assignee));
      if (query.unassigned) conditions.push(sql`${incidentGroups.assignee} IS NULL`);
      if (query.acknowledged === "false") conditions.push(gt(incidentGroups.unacknowledgedCount, 0));
      if (query.acknowledged === "true") conditions.push(eq(incidentGroups.unacknowledgedCount, 0));
      if (query.source_ip !== undefined) conditions.push(eq(incidentGroups.sourceKey, query.source_ip));
      if (query.severity !== undefined) conditions.push(eq(incidentGroups.maxSeverity, query.severity));
      if (query.type !== undefined) conditions.push(eq(tokens.type, query.type));
      if (query.token_id !== undefined) conditions.push(eq(incidentGroups.tokenId, query.token_id));
      // As the incident list's `q`: the event JSON, never a captured credential,
      // and as bounded: one request reads the incidents of the groups up to
      // `edge` (about SEARCH_SCAN_ROWS), and nextCursor goes on from there.
      const edge = query.q !== undefined && query.q !== "" ? searchEdge(db, position) : undefined;
      if (edge !== undefined) conditions.push(sql`(${incidentGroups.lastReceivedAt}, ${incidentGroups.id}) >= (${edge.at}, ${edge.id})`);
      if (query.q !== undefined) {
        conditions.push(
          sql`EXISTS (SELECT 1 FROM ${incidents} WHERE ${incidents.groupId} = ${incidentGroups.id} AND ${searchableEvent()} LIKE ${containsPattern(query.q)} ESCAPE '\\')`,
        );
      }
      if (query.suppressed === "exclude") conditions.push(lt(incidentGroups.suppressedCount, incidentGroups.count));
      if (query.suppressed === "only") conditions.push(gt(incidentGroups.suppressedCount, 0));

      const rows = db
        .select({ group: incidentGroups, tokenType: tokens.type, tokenTags: tokens.tags, tokenConfig: tokens.config })
        .from(incidentGroups)
        .innerJoin(tokens, eq(tokens.id, incidentGroups.tokenId))
        .where(conditions.length > 0 ? and(...conditions) : undefined)
        .orderBy(desc(incidentGroups.lastReceivedAt), desc(incidentGroups.id))
        .limit(query.limit + 1)
        .all();
      const page = rows.slice(0, query.limit);
      const lastRow = page[page.length - 1];
      // A full page goes on after its last group; a search that read its
      // budget goes on after the last group it read, even from an empty page.
      const nextCursor =
        rows.length > query.limit && lastRow !== undefined
          ? encodeCursor(lastRow.group.lastReceivedAt, lastRow.group.id)
          : edge !== undefined
            ? encodeCursor(edge.at, edge.id)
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
      const held = groupSuppressions(
        db,
        page.filter((r) => r.group.suppressedCount > 0).map((r) => r.group.id),
      );
      const sources = loadSourceIndex(db, { now: now(), log: request.log });
      const at = now();
      const groups: IncidentGroup[] = page.map(({ group: g, tokenType, tokenTags, tokenConfig }) => {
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
          workflow: { status: g.status, assignee: g.assignee, resolution: g.resolution, version: g.workflowVersion },
          open: at - Date.parse(g.lastReceivedAt) < INCIDENT_GROUP_WINDOW_MS,
          latest: last
            ? {
                id: last.id,
                severity: last.severity as IncidentSeverity,
                seenAt: last.seenAt,
                event: isPlainObject(event) ? event : {},
              }
            : null,
          suppressions: held.get(g.id) ?? [],
          sourceLabels: sourceLabelsFor(sources, sourceIp),
          // Its token's techniques (type and config), and the sensor of its
          // latest hit when an agent reported it (attack.ts): the joined token
          // and the latest incident read above, no lookup per group.
          attack: { techniques: incidentTechniques({ tokenType, tokenConfig, event: last?.event ?? null }) },
        };
      });
      const answer: IncidentGroupPage = { groups, nextCursor };
      return answer;
    });
  });
}
