/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, eq, gt, sql, type SQL } from "drizzle-orm";
import { z } from "zod";
import { CAPTURED_CREDENTIAL_FIELDS, capturedEntrySchema, type CapturedEntry } from "@f0/deception-shared";
import type { DbOrTx } from "./alerts/outbox.js";
import type { Db } from "./db/index.js";
import { alerts, incidents, incidentSecrets, pipelineState } from "./db/schema.js";
import { newId } from "./ids.js";
import { markScrubPending, scrubIfPending, type SealedValueRef } from "./sealed-columns.js";
import { aadFor, SealError, type Sealer } from "./sealing.js";

/**
 * The credential vault (spec §4.5). Honeypot sensors capture what attackers
 * try (CAPTURED_CREDENTIAL_FIELDS in an agent event's `detail`). At ingest
 * those values leave the event for `incident_secrets`, sealed under the
 * master key when there is one; the event keeps only each value's name and
 * length (`captured`). Everything that stores, sends or returns an event
 * carries the redacted one; the values come back only through
 * revealSecrets (POST /incidents/:id/reveal, its own permission, audited).
 *
 * Events stored before the vault existed are redacted on every read and
 * send, and rewritten by backfillVault from the delivery worker's tick.
 */

/** Requests to POST /incidents/:id/reveal one principal may make a minute. */
export const REVEALS_PER_MINUTE = 30;
/** Rows the backfill reads (and rewrites) in one pass. */
export const VAULT_BACKFILL_BATCH = 500;
/** `pipeline_state` key holding the backfill's progress. */
export const VAULT_BACKFILL_KEY = "vault:backfill";

type Secret = { name: string; value: string };

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const capturedListSchema = z.array(capturedEntrySchema);

/**
 * Split the captured credentials out of an event, working on a copy.
 *
 * When `event.detail` is a plain object, every key in
 * CAPTURED_CREDENTIAL_FIELDS (matched exactly) is removed from it. A
 * non-empty string becomes a secret; a number, boolean, array or object
 * becomes a secret holding its JSON text; an empty string or null leaves
 * no secret. Each gives an entry `{ name, length }` (the secret's length,
 * or 0). `event.captured` is set to the entries, merged by name with valid
 * entries already there, only when there is at least one; a `captured`
 * that is not an array of valid entries is dropped. Nothing else is
 * touched: a listed name elsewhere in the event, in another case, or under
 * a `detail` that is not a plain object stays where it is. An event with no
 * listed field and no `captured` comes back equal to its input, so the
 * function is safe to apply twice.
 */
export function splitCaptured(event: Record<string, unknown>): { event: Record<string, unknown>; secrets: Secret[] } {
  const out: Record<string, unknown> = { ...event };
  const entries = new Map<string, CapturedEntry>();
  if (Object.hasOwn(out, "captured")) {
    const sent = capturedListSchema.safeParse(out["captured"]);
    if (sent.success) for (const entry of sent.data) entries.set(entry.name, entry);
    delete out["captured"];
  }
  const secrets: Secret[] = [];
  const detail = out["detail"];
  if (isPlainObject(detail) && CAPTURED_CREDENTIAL_FIELDS.some((name) => Object.hasOwn(detail, name))) {
    const rest: Record<string, unknown> = { ...detail };
    for (const name of CAPTURED_CREDENTIAL_FIELDS) {
      if (!Object.hasOwn(rest, name)) continue;
      const value = rest[name];
      delete rest[name];
      const text = value === null || value === undefined ? "" : typeof value === "string" ? value : JSON.stringify(value);
      entries.set(name, { name, length: text.length });
      if (text !== "") secrets.push({ name, value: text });
    }
    out["detail"] = rest;
  }
  if (entries.size > 0) out["captured"] = [...entries.values()];
  return { event: out, secrets };
}

/** The event without its captured credentials. */
export const redactEvent = (event: Record<string, unknown>) => splitCaptured(event).event;

/** A stored event (any JSON value) as it may be shown or sent. */
export function redactStored(value: unknown): unknown {
  return isPlainObject(value) ? redactEvent(value) : value;
}

/**
 * Store an incident's secrets, sealed when the sealer has a master key
 * (additional data `incident_secrets.value:<id>`). Call it in the
 * transaction that writes the incident, after the incident row.
 */
export function storeSecrets(
  tx: DbOrTx,
  sealer: Sealer,
  incidentId: string,
  secrets: Secret[],
  createdAt: string,
): void {
  const sealed = sealer.mode === "encrypted";
  for (const { name, value } of secrets) {
    const id = newId("sec");
    tx.insert(incidentSecrets)
      .values({
        id,
        incidentId,
        name,
        value: sealed ? sealer.seal(value, aadFor("incident_secrets", "value", id)) : value,
        sealed,
        createdAt,
      })
      .run();
  }
}

/** A stored secret that does not open. Names where it is, never a value. */
export class UnreadableSecretError extends SealError {
  constructor(readonly ref: SealedValueRef) {
    super(`The stored value at ${ref.table}.${ref.column}:${ref.rowId} does not open.`);
    this.name = "UnreadableSecretError";
  }
}

/**
 * An incident's captured values by name. `not_found`: no such incident;
 * `nothing_captured`: its event names no captured value; `expired`: it
 * does, and no value remains. A value the backfill has not yet moved is
 * taken from the event itself. Whether a stored value is sealed is read
 * from its flag. Throws UnreadableSecretError when a sealed value does not
 * open.
 */
export function revealSecrets(
  db: Db,
  sealer: Sealer,
  incidentId: string,
): { status: "ok"; secrets: Record<string, string> } | { status: "not_found" | "nothing_captured" | "expired" } {
  const row = db.select({ event: incidents.event }).from(incidents).where(eq(incidents.id, incidentId)).get();
  if (!row) return { status: "not_found" };
  if (!isPlainObject(row.event)) return { status: "nothing_captured" };
  const { event, secrets: notYetMoved } = splitCaptured(row.event);
  const entries = event["captured"];
  if (!Array.isArray(entries) || entries.length === 0) return { status: "nothing_captured" };

  const out: Record<string, string> = {};
  for (const { name, value } of notYetMoved) out[name] = value;
  const stored = db
    .select()
    .from(incidentSecrets)
    .where(eq(incidentSecrets.incidentId, incidentId))
    .orderBy(asc(incidentSecrets.name))
    .all();
  for (const s of stored) {
    if (!s.sealed) {
      out[s.name] = s.value;
      continue;
    }
    try {
      out[s.name] = sealer.open(s.value, aadFor("incident_secrets", "value", s.id));
    } catch (err) {
      if (err instanceof SealError) throw new UnreadableSecretError({ table: "incident_secrets", column: "value", rowId: s.id });
      throw err;
    }
  }
  if (Object.keys(out).length === 0) return { status: "expired" };
  return { status: "ok", secrets: out };
}

// ---------------------------------------------------------------------------
// Events stored before the vault

/** SQL: whether the JSON text `json` holds a listed field in the object at `<at>.detail`. */
function holdsCaptured(json: SQL, at: "$" | "$.event"): SQL {
  const present = CAPTURED_CREDENTIAL_FIELDS.map((name) => sql`json_type(${json}, ${`${at}.detail.${name}`}) IS NOT NULL`);
  return sql`(CASE WHEN json_valid(${json}) THEN (json_type(${json}, ${`${at}.detail`}) = 'object' AND (${sql.join(
    present,
    sql` OR `,
  )})) ELSE 0 END)`;
}

const backfillStateSchema = z.object({
  incidentsAfter: z.string(),
  alertsAfter: z.string(),
  done: z.boolean(),
});
type BackfillState = z.infer<typeof backfillStateSchema>;

function backfillState(db: DbOrTx): BackfillState {
  const row = db.select({ value: pipelineState.value }).from(pipelineState).where(eq(pipelineState.key, VAULT_BACKFILL_KEY)).get();
  const parsed = backfillStateSchema.safeParse(row?.value);
  // Unreadable progress starts over: a pass over a redacted row changes nothing.
  return parsed.success ? parsed.data : { incidentsAfter: "", alertsAfter: "", done: false };
}

/** Whether every event stored before the vault has been rewritten. */
export function vaultBackfillDone(db: DbOrTx): boolean {
  return backfillState(db).done;
}

/**
 * SQL: the text `GET /incidents?q=` searches. Until the backfill is done,
 * a stored event may still hold a captured value, so the search reads the
 * event with the listed fields removed, in SQL, before the match and before
 * the limit: a row whose password holds the query is then neither returned
 * nor counted against the limit, and the answer is the one a query that
 * matches nothing in it would get.
 */
export function searchableEvent(db: DbOrTx): SQL {
  if (vaultBackfillDone(db)) return sql`${incidents.event}`;
  const paths = CAPTURED_CREDENTIAL_FIELDS.map((name) => sql`${`$.detail.${name}`}`);
  return sql`(CASE WHEN json_valid(${incidents.event}) THEN json_remove(${incidents.event}, ${sql.join(paths, sql`, `)}) ELSE '' END)`;
}

/**
 * One pass of the backfill: rewrite at most `batch` stored rows whose event
 * still holds a captured value, incidents first, then alert payloads. An
 * incident's values go to the vault with `createdAt` its `received_at`
 * (its `seen_at` when it predates that column). Rows are read in `id` order
 * after a cursor kept in `pipeline_state` (VAULT_BACKFILL_KEY), never by
 * rowid, which VACUUM may renumber; only rows that still need rewriting
 * are read. A row inserted behind the cursor while the backfill runs was
 * redacted at ingest, so nothing is missed. A pass that reads no incident
 * reads alerts; the pass whose alert batch comes back short is the last.
 *
 * A pass that rewrites a row sets the scrub marker in its transaction (the
 * old event may remain in freed pages until a VACUUM). The pass that
 * finishes runs scrubIfPending, outside any transaction; when the scrub
 * fails the marker stays and the next start retries it. Once done, each
 * call returns at once.
 */
export function backfillVault(
  db: Db,
  sealer: Sealer,
  batch: number = VAULT_BACKFILL_BATCH,
  log: { info(message: string): void; error(message: string): void } = console,
): { incidents: number; alerts: number; done: boolean } {
  if (backfillState(db).done) return { incidents: 0, alerts: 0, done: true };
  const now = new Date();
  const result = db.transaction((tx) => {
    const state = backfillState(tx);
    const next: BackfillState = { ...state };
    let rewrittenIncidents = 0;
    let rewrittenAlerts = 0;

    const rows = tx
      .select({ id: incidents.id, event: incidents.event, receivedAt: incidents.receivedAt, seenAt: incidents.seenAt })
      .from(incidents)
      .where(and(gt(incidents.id, state.incidentsAfter), holdsCaptured(sql`${incidents.event}`, "$")))
      .orderBy(asc(incidents.id))
      .limit(batch)
      .all();
    if (rows.length > 0) {
      for (const row of rows) {
        if (!isPlainObject(row.event)) continue;
        const { event, secrets } = splitCaptured(row.event);
        tx.update(incidents).set({ event }).where(eq(incidents.id, row.id)).run();
        storeSecrets(tx, sealer, row.id, secrets, row.receivedAt ?? row.seenAt);
        rewrittenIncidents += 1;
      }
      next.incidentsAfter = rows.at(-1)?.id ?? state.incidentsAfter;
    } else {
      const alertRows = tx
        .select({ id: alerts.id, payload: alerts.payload })
        .from(alerts)
        .where(and(gt(alerts.id, state.alertsAfter), holdsCaptured(sql`${alerts.payload}`, "$.event")))
        .orderBy(asc(alerts.id))
        .limit(batch)
        .all();
      for (const row of alertRows) {
        const payload = row.payload;
        if (!isPlainObject(payload) || !isPlainObject(payload["event"])) continue;
        tx.update(alerts)
          .set({ payload: { ...payload, event: redactEvent(payload["event"]) } })
          .where(eq(alerts.id, row.id))
          .run();
        rewrittenAlerts += 1;
      }
      next.alertsAfter = alertRows.at(-1)?.id ?? state.alertsAfter;
      next.done = alertRows.length < batch;
    }

    if (rewrittenIncidents + rewrittenAlerts > 0) markScrubPending(tx, now);
    const nowIso = now.toISOString();
    tx.insert(pipelineState)
      .values({ key: VAULT_BACKFILL_KEY, value: next, updatedAt: nowIso })
      .onConflictDoUpdate({ target: pipelineState.key, set: { value: next, updatedAt: nowIso } })
      .run();
    return { incidents: rewrittenIncidents, alerts: rewrittenAlerts, done: next.done };
  });
  if (result.done) scrubIfPending(db, log);
  return result;
}
