/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, desc, eq, inArray, isNull, lte, sql } from "drizzle-orm";
import type Database from "better-sqlite3";
import {
  INCIDENT_GROUP_WINDOW_MS,
  SEVERITY_RANK,
  incidentSeveritySchema,
  parseAddress,
  type IncidentSeverity,
} from "@f0/deception-shared";
import type { DbOrTx } from "../alerts/outbox.js";
import type { Db } from "../db/index.js";
import { incidentGroups, incidents } from "../db/schema.js";
import { newId } from "../ids.js";

/*
 * Incident groups: the incidents of one token from one source, while hits
 * keep coming less than INCIDENT_GROUP_WINDOW_MS after the group's last by
 * ingest time (`received_at`; `seen_at` for a row from before that column).
 * A group is a view over its incidents: the counters are kept with them
 * (ingest, acknowledgement, retention) and can always be recomputed from
 * them. Grouping never decides whether an incident is recorded: a join that
 * fails at ingest leaves the incident ungrouped, and groupUngrouped places
 * it on a later worker tick.
 */

/**
 * The source a group is keyed on: the address as reported, when it is one
 * (parseAddress); else the reporting agent; else `-`. A reported source
 * that is no address (an agent's `agent:<id>` or `-`, a host name, a zone
 * id) is never a key: it could name another agent's group.
 */
export function groupSourceKey(sourceIp: string | null, agentId: string | null): string {
  if (sourceIp !== null && parseAddress(sourceIp) !== null) return sourceIp;
  if (agentId !== null && agentId !== "") return `agent:${agentId}`;
  return "-";
}

/** The SQL function SOURCE_KEY_SQL calls: 1 when parseAddress accepts its text. */
const SOURCE_IS_ADDRESS_FN = "f0_source_is_address";

/** Registers the function SOURCE_KEY_SQL calls on `client`; call before running it. */
export function registerSourceKeyFunction(client: Database.Database): void {
  client.function(SOURCE_IS_ADDRESS_FN, { deterministic: true }, (text: unknown) =>
    typeof text === "string" && parseAddress(text) !== null ? 1 : 0,
  );
}

/**
 * groupSourceKey's rule over the incidents table's columns (the backfill; a
 * test holds the two together). Needs registerSourceKeyFunction.
 */
export const SOURCE_KEY_SQL =
  `CASE WHEN source_ip IS NOT NULL AND ${SOURCE_IS_ADDRESS_FN}(source_ip) THEN source_ip ` +
  "WHEN agent_id IS NOT NULL AND agent_id <> '' THEN 'agent:' || agent_id ELSE '-' END";

/**
 * The incident's token still exists. Only an incident stored while foreign
 * keys were off can lack one; its group could not be stored (the group's
 * foreign key), so it is left ungrouped rather than failing the start or
 * every repair.
 */
const HAS_TOKEN_SQL = "EXISTS (SELECT 1 FROM tokens WHERE tokens.id = incidents.token_id)";

/** An incident's hit time in epoch milliseconds, over the incidents table's columns. */
const HIT_TIME_SQL = "CAST(round(unixepoch(coalesce(received_at, seen_at), 'subsec') * 1000) AS INTEGER)";

/** SEVERITY_RANK over a `severity` column; anything else ranks as `low`. */
function severityRankSql(column: string): string {
  const cases = Object.entries(SEVERITY_RANK)
    .map(([name, rank]) => `WHEN '${name}' THEN ${rank}`)
    .join(" ");
  return `(CASE ${column} ${cases} ELSE 0 END)`;
}

/** The severity of a rank produced by severityRankSql (its max over a group). */
function severityOfRankSql(rankExpr: string): string {
  const cases = Object.entries(SEVERITY_RANK)
    .map(([name, rank]) => `WHEN ${rank} THEN '${name}'`)
    .join(" ");
  return `(CASE ${rankExpr} ${cases} ELSE 'low' END)`;
}

/** A stored severity as one of the four; anything else is `low` (as severityRankSql ranks it). */
function knownSeverity(value: string): IncidentSeverity {
  const parsed = incidentSeveritySchema.safeParse(value);
  return parsed.success ? parsed.data : "low";
}

export interface GroupHit {
  incidentId: string;
  tokenId: string;
  sourceKey: string;
  seenAt: string;
  receivedAt: string;
  severity: IncidentSeverity;
  acknowledged: boolean;
  suppressed: boolean;
}

/**
 * Put one incident in its group: the newest group of its token and source
 * opened at or before the hit was received, when the hit was received less
 * than INCIDENT_GROUP_WINDOW_MS after that group's last (exactly the window
 * later opens a new one), else a new group. Returns the group's id. The
 * caller writes it on the incident.
 *
 * Ingest receives in time order, so the newest group always qualifies. A
 * late repair (groupUngrouped) of an older hit never joins a group opened
 * after it: it joins the group it fell in, or opens its own. So a group's
 * first received time never moves back.
 */
export function joinGroup(tx: DbOrTx, hit: GroupHit): string {
  const at = Date.parse(hit.receivedAt);
  const severity = knownSeverity(hit.severity);
  const newest = tx
    .select()
    .from(incidentGroups)
    .where(
      and(
        eq(incidentGroups.tokenId, hit.tokenId),
        eq(incidentGroups.sourceKey, hit.sourceKey),
        // UTC ISO text on both sides: text order is time order.
        lte(incidentGroups.firstReceivedAt, hit.receivedAt),
      ),
    )
    .orderBy(desc(incidentGroups.lastReceivedAt), desc(incidentGroups.id))
    .limit(1)
    .get();
  const last = newest ? Date.parse(newest.lastReceivedAt) : NaN;
  if (newest && at - last < INCIDENT_GROUP_WINDOW_MS) {
    const newestReceived = at >= last;
    tx.update(incidentGroups)
      .set({
        // A fresh hit reopens a resolved investigation, keeping the owner and notes.
        ...(newest.status === "resolved" ? {
          status: "investigating" as const, resolution: null, workflowVersion: newest.workflowVersion + 1,
        } : {}),
        count: sql`${incidentGroups.count} + 1`,
        ...(hit.acknowledged ? {} : { unacknowledgedCount: sql`${incidentGroups.unacknowledgedCount} + 1` }),
        ...(hit.suppressed ? { suppressedCount: sql`${incidentGroups.suppressedCount} + 1` } : {}),
        maxSeverity:
          SEVERITY_RANK[severity] > SEVERITY_RANK[knownSeverity(newest.maxSeverity)] ? severity : newest.maxSeverity,
        // Seen times as text, as the backfill's min and max read them (ISO, UTC).
        firstSeenAt: hit.seenAt < newest.firstSeenAt ? hit.seenAt : newest.firstSeenAt,
        lastSeenAt: hit.seenAt > newest.lastSeenAt ? hit.seenAt : newest.lastSeenAt,
        ...(newestReceived ? { lastReceivedAt: hit.receivedAt, lastIncidentId: hit.incidentId } : {}),
      })
      .where(eq(incidentGroups.id, newest.id))
      .run();
    return newest.id;
  }
  const id = newId("grp");
  tx.insert(incidentGroups)
    .values({
      id,
      tokenId: hit.tokenId,
      sourceKey: hit.sourceKey,
      firstSeenAt: hit.seenAt,
      lastSeenAt: hit.seenAt,
      firstReceivedAt: hit.receivedAt,
      lastReceivedAt: hit.receivedAt,
      count: 1,
      maxSeverity: severity,
      unacknowledgedCount: hit.acknowledged ? 0 : 1,
      suppressedCount: hit.suppressed ? 1 : 0,
      lastIncidentId: hit.incidentId,
      notes: null,
    })
    .run();
  return id;
}

const idList = (ids: readonly string[]) =>
  sql.join(
    ids.map((id) => sql`${id}`),
    sql`, `,
  );

/** Each group's unacknowledged_count, counted again from its incidents (incidents_group_idx). */
export function recountUnacknowledged(tx: DbOrTx, groupIds: readonly string[]): void {
  const ids = [...new Set(groupIds)];
  if (ids.length === 0) return;
  tx.run(sql`
    UPDATE incident_groups
    SET unacknowledged_count =
      (SELECT count(*) FROM incidents i WHERE i.group_id = incident_groups.id AND i.acknowledged = 0)
    WHERE id IN (${idList(ids)})`);
}

/** The groups of the still-unacknowledged incidents among `ids`. */
function groupsOf(tx: DbOrTx, ids: readonly string[]): string[] {
  if (ids.length === 0) return [];
  return tx
    .selectDistinct({ groupId: incidents.groupId })
    .from(incidents)
    .where(and(inArray(incidents.id, [...ids]), eq(incidents.acknowledged, false)))
    .all()
    .flatMap((r) => (r.groupId === null ? [] : [r.groupId]));
}

/**
 * Acknowledge the incidents named that are not yet, and count their groups
 * again. Returns the rows changed. Run it inside a transaction.
 */
export function acknowledgeIncidents(tx: DbOrTx, ids: readonly string[]): number {
  if (ids.length === 0) return 0;
  const groups = groupsOf(tx, ids);
  const changed = tx
    .update(incidents)
    .set({ acknowledged: true })
    .where(and(inArray(incidents.id, [...ids]), eq(incidents.acknowledged, false)))
    .run().changes;
  recountUnacknowledged(tx, groups);
  return changed;
}

/**
 * Acknowledge the incidents of these groups that are not yet: all of them,
 * or, with `through` (UTC ISO text, as the console showed it), those
 * received at or before it (`seen_at` for a row from before `received_at`),
 * so a hit that arrived after the page was drawn stays unacknowledged. Then
 * count the groups again. Returns the rows changed. Run it inside a transaction.
 */
export function acknowledgeGroups(tx: DbOrTx, groupIds: readonly string[], through: string | null): number {
  const ids = [...new Set(groupIds)];
  if (ids.length === 0) return 0;
  const changed = tx
    .update(incidents)
    .set({ acknowledged: true })
    .where(
      and(
        inArray(incidents.groupId, ids),
        eq(incidents.acknowledged, false),
        through === null ? undefined : sql`coalesce(${incidents.receivedAt}, ${incidents.seenAt}) <= ${through}`,
      ),
    )
    .run().changes;
  recountUnacknowledged(tx, ids);
  return changed;
}

/**
 * Recompute every counter, time, the highest severity and the last incident
 * of each group from the incidents it still has, and delete a group left
 * with none (the retention sweep, after deleting incidents).
 */
export function recountGroups(tx: DbOrTx, groupIds: readonly string[]): void {
  const ids = [...new Set(groupIds)];
  if (ids.length === 0) return;
  const list = idList(ids);
  // First: the updates below would write null into NOT NULL columns of an empty group.
  tx.run(sql`
    DELETE FROM incident_groups
    WHERE id IN (${list}) AND NOT EXISTS (SELECT 1 FROM incidents i WHERE i.group_id = incident_groups.id)`);
  const of = sql.raw("FROM incidents i WHERE i.group_id = incident_groups.id");
  const t = sql.raw(HIT_TIME_SQL.replace(/received_at|seen_at/g, (c) => `i.${c}`));
  const r = sql.raw("coalesce(i.received_at, i.seen_at)");
  tx.run(sql`
    UPDATE incident_groups SET
      count = (SELECT count(*) ${of}),
      unacknowledged_count = (SELECT count(*) ${of} AND i.acknowledged = 0),
      suppressed_count = (SELECT count(*) ${of} AND i.suppressed_by IS NOT NULL),
      first_seen_at = (SELECT min(i.seen_at) ${of}),
      last_seen_at = (SELECT max(i.seen_at) ${of}),
      first_received_at = (SELECT ${r} ${of} ORDER BY ${t} ASC, i.id ASC LIMIT 1),
      last_received_at = (SELECT ${r} ${of} ORDER BY ${t} DESC, i.id DESC LIMIT 1),
      last_incident_id = (SELECT i.id ${of} ORDER BY ${t} DESC, i.id DESC LIMIT 1),
      max_severity = (SELECT ${sql.raw(severityOfRankSql(`max(${severityRankSql("i.severity")})`))} ${of})
    WHERE id IN (${list})`);
}

/** Where groupUngrouped says it skipped incidents it could not place. */
export interface RepairLog {
  warn(obj: object, message: string): void;
}

/** Skipped placements are logged at most once in this long. */
export const GROUP_REPAIR_WARN_INTERVAL_MS = 60_000;

interface RepairState {
  /** Where this pass goes on from: after the last row the previous call read; null: from the start. */
  after: { at: string; id: string } | null;
  /** Rows skipped since the last log line. */
  skipped: number;
  warnedAt: number | null;
}

/** Each database's repair pass (one API process per database). */
const repairStates = new WeakMap<Db, RepairState>();

/** Who runs a database's repair pass when a join fails (server.ts: the background job). */
const repairListeners = new WeakMap<Db, () => void>();

/**
 * Names what `requestGroupRepair` calls for `db`: the API's background job
 * that runs groupUngrouped, asked to run at its next tick. One per database;
 * a later call replaces it.
 */
export function onGroupRepairRequest(db: Db, listener: () => void): void {
  repairListeners.set(db, listener);
}

/**
 * A join failed at ingest and left its incident ungrouped: the repair pass
 * runs at the worker's next tick rather than at its next turn. Called inside
 * the ingest's transaction; the pass runs after it, so it finds the
 * incident once it has committed (and nothing if it rolled back). Never
 * throws: grouping never costs an incident, and the job's own cadence
 * places it all the same.
 */
export function requestGroupRepair(db: Db): void {
  try {
    repairListeners.get(db)?.();
  } catch {
    // The repair runs at its next turn instead.
  }
}

/**
 * Place incidents that have no group yet (a join that failed at ingest),
 * oldest first, at most `limit` a call, each through joinGroup with its own
 * state. One transaction, and a savepoint per incident: one that cannot be
 * placed is rolled back alone and skipped, and the others are placed. Each
 * call goes on after the last incident the previous one read, and starts
 * over once it reaches the end, so an incident that keeps failing is tried
 * once a pass and never holds back the ones after it. Skipped incidents are
 * logged (the error's class and how many) at most once a minute. An error
 * that ended the transaction itself is thrown. Returns how many were
 * placed. Run by a background job every few seconds and after a failed
 * join (requestGroupRepair): with nothing to place it is one read of
 * incidents_ungrouped_idx and no transaction. An incident whose token is
 * gone is left as it is (HAS_TOKEN_SQL).
 */
export function groupUngrouped(db: Db, limit = 500, opts: { now?: number; log?: RepairLog } = {}): number {
  let state = repairStates.get(db);
  if (state === undefined) {
    state = { after: null, skipped: 0, warnedAt: null };
    repairStates.set(db, state);
  }
  const { after } = state;
  const client = (db as unknown as { $client: { inTransaction: boolean } }).$client;
  let failure: unknown = null;
  let skipped = 0;
  // Read before the transaction: with nothing to place, none is opened.
  const read = (tx: Pick<Db, "select">, n: number) =>
    tx
      .select({
        id: incidents.id,
        tokenId: incidents.tokenId,
        sourceIp: incidents.sourceIp,
        agentId: incidents.agentId,
        seenAt: incidents.seenAt,
        receivedAt: incidents.receivedAt,
        severity: incidents.severity,
        acknowledged: incidents.acknowledged,
        suppressedBy: incidents.suppressedBy,
      })
      .from(incidents)
      .where(
        and(
          isNull(incidents.groupId),
          sql.raw(HAS_TOKEN_SQL),
          // The order below puts a null received_at first, as '' would.
          after === null
            ? undefined
            : sql`(coalesce(${incidents.receivedAt}, ''), ${incidents.id}) > (${after.at}, ${after.id})`,
        ),
      )
      .orderBy(asc(incidents.receivedAt), asc(incidents.id))
      .limit(n)
      .all();
  if (read(db, 1).length === 0) {
    state.after = null;
    return 0;
  }
  const result = db.transaction((tx) => {
    const rows = read(tx, limit);
    let placed = 0;
    for (const row of rows) {
      try {
        tx.transaction((sp) => {
          const groupId = joinGroup(sp, {
            incidentId: row.id,
            tokenId: row.tokenId,
            sourceKey: groupSourceKey(row.sourceIp, row.agentId),
            seenAt: row.seenAt,
            receivedAt: row.receivedAt ?? row.seenAt,
            severity: knownSeverity(row.severity),
            acknowledged: row.acknowledged,
            suppressed: row.suppressedBy !== null,
          });
          sp.update(incidents).set({ groupId }).where(eq(incidents.id, row.id)).run();
        });
        placed += 1;
      } catch (err) {
        if (!client.inTransaction) throw err;
        skipped += 1;
        failure = err;
      }
    }
    const tail = rows[rows.length - 1];
    const next = rows.length < limit || tail === undefined ? null : { at: tail.receivedAt ?? "", id: tail.id };
    return { placed, next };
  });
  state.after = result.next;
  if (skipped > 0) {
    state.skipped += skipped;
    const at = opts.now ?? Date.now();
    const quiet = state.warnedAt !== null && at >= state.warnedAt && at - state.warnedAt < GROUP_REPAIR_WARN_INTERVAL_MS;
    if (!quiet && opts.log) {
      opts.log.warn(
        { errorClass: failure instanceof Error ? failure.constructor.name : typeof failure, skipped: state.skipped },
        "incidents could not be placed in a group; they stay ungrouped and are tried again on the next pass",
      );
      state.skipped = 0;
      state.warnedAt = at;
    }
  }
  return result.placed;
}

export interface BackfillResult {
  groups: number;
  incidents: number;
  ms: number;
}

/**
 * Group every incident already stored, as ingest would have (same source
 * keys, same window edge, by `received_at`, else `seen_at` for rows from
 * before it), in SQL, no row held in JavaScript. Called by `migrate` only,
 * inside the transaction that adds `incidents.group_id` and only when that
 * call added it, so it runs once and a crash leaves neither the column nor
 * a group. A group's received times are the incidents' `received_at`, or
 * `seen_at` where that is null. An incident whose token is gone stays
 * ungrouped (HAS_TOKEN_SQL). Logs one line before and one after (none
 * when there is no incident to group).
 */
export function backfillIncidentGroups(client: Database.Database, log: { info(m: string): void }): BackfillResult {
  const started = performance.now();
  registerSourceKeyFunction(client);
  const total = (client.prepare(`SELECT count(*) AS n FROM incidents WHERE ${HAS_TOKEN_SQL}`).get() as { n: number }).n;
  if (total > 0) log.info(`Grouping ${total} existing incidents by token and source (once, at this upgrade)…`);
  client.exec(`
    DROP TABLE IF EXISTS temp.gb;
    DROP TABLE IF EXISTS temp.gm;
    DROP TABLE IF EXISTS temp.gi;
    -- gaps: a new group starts at a token+source's first hit and after any gap of 24 h or more
    CREATE TEMP TABLE gb AS
    WITH h AS (
      SELECT id, token_id, ${SOURCE_KEY_SQL} AS sk, ${HIT_TIME_SQL} AS t,
        coalesce(received_at, seen_at) AS r, seen_at, severity, acknowledged
      FROM incidents WHERE ${HAS_TOKEN_SQL}
    ),
    g AS (
      SELECT *, CASE WHEN lag(t) OVER w IS NULL OR t - lag(t) OVER w >= ${INCIDENT_GROUP_WINDOW_MS} THEN 1 ELSE 0 END AS starts
      FROM h WINDOW w AS (PARTITION BY token_id, sk ORDER BY t, id)
    )
    SELECT *, sum(starts) OVER (PARTITION BY token_id, sk ORDER BY t, id ROWS UNBOUNDED PRECEDING) AS gn FROM g;
    -- one id per group
    CREATE TEMP TABLE gm AS
      SELECT token_id, sk, gn, 'grp_' || lower(hex(randomblob(8))) AS gid FROM gb GROUP BY token_id, sk, gn;
    CREATE UNIQUE INDEX temp.gm_key ON gm (token_id, sk, gn);
    -- each incident with its group, and its place in it from either end
    CREATE TEMP TABLE gi AS
      SELECT gb.*, gm.gid,
        row_number() OVER (PARTITION BY gm.gid ORDER BY gb.t, gb.id) AS rn_first,
        row_number() OVER (PARTITION BY gm.gid ORDER BY gb.t DESC, gb.id DESC) AS rn_last
      FROM gb JOIN gm ON gm.token_id = gb.token_id AND gm.sk = gb.sk AND gm.gn = gb.gn;
    CREATE UNIQUE INDEX temp.gi_id ON gi (id);
    INSERT INTO incident_groups (
      id, token_id, source_key, first_seen_at, last_seen_at, first_received_at, last_received_at,
      count, max_severity, unacknowledged_count, suppressed_count, last_incident_id, notes
    )
      SELECT gid, token_id, sk, min(seen_at), max(seen_at),
        max(CASE WHEN rn_first = 1 THEN r END), max(CASE WHEN rn_last = 1 THEN r END),
        count(*), ${severityOfRankSql(`max(${severityRankSql("severity")})`)},
        sum(CASE WHEN acknowledged = 0 THEN 1 ELSE 0 END), 0,
        max(CASE WHEN rn_last = 1 THEN id END), NULL
      FROM gi GROUP BY gid;
    UPDATE incidents SET group_id = gi.gid FROM gi WHERE gi.id = incidents.id;
  `);
  const groups = (client.prepare("SELECT count(*) AS n FROM temp.gm").get() as { n: number }).n;
  client.exec("DROP TABLE temp.gi; DROP TABLE temp.gm; DROP TABLE temp.gb;");
  const ms = Math.round(performance.now() - started);
  if (total > 0) log.info(`Grouped ${total} incidents into ${groups} groups in ${ms} ms.`);
  return { groups, incidents: total, ms };
}
