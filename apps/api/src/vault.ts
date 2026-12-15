/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, eq, gt, inArray, isNotNull, ne, notInArray, sql, type SQL } from "drizzle-orm";
import { z } from "zod";
import {
  CAPTURED_CREDENTIAL_FIELDS,
  CLOUD_SECRET_HEADER,
  capturedEntrySchema,
  DISCARDED_DETAIL_FIELDS,
  type CapturedEntry,
} from "@f0/deception-shared";
import type { DbOrTx } from "./alerts/outbox.js";
import type { Db } from "./db/index.js";
import { alertChannels, alertDeliveries, alerts, incidents, incidentSecrets, pipelineState } from "./db/schema.js";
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
 * Ingest drops any `captured` list the sender supplied before splitting
 * (acceptSentCaptured): only the API says what was captured. An agent alone
 * may say what it lost: an entry `lost: true` for a value it held in memory
 * and could not send (it restarted, or its held values were full). A lost
 * entry stores no value and proves nothing.
 */

/** Requests to POST /incidents/:id/reveal one principal may make a minute. */
export const REVEALS_PER_MINUTE = 30;
/**
 * The longest a lost entry may say its value was: the 128 KiB body limit of
 * POST /api/v1/incidents bounds any value really captured. An agent's lost
 * entry over it is dropped, not capped: a length no report could have
 * carried is no fact to keep.
 */
export const MAX_LOST_LENGTH = 128 * 1024;
/** Rows the backfill reads (and rewrites) in one pass. */
export const VAULT_BACKFILL_BATCH = 500;
/** `pipeline_state` key holding the backfill's progress. */
export const VAULT_BACKFILL_KEY = "vault:backfill";

type Secret = { name: string; value: string };

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const capturedListSchema = z.array(capturedEntrySchema);

/**
 * The `captured` list a sender may supply, kept before splitCaptured at
 * ingest, on a copy. A report made with an agent key (`fromAgent`) keeps
 * the valid entries marked `lost: true` whose name is in
 * CAPTURED_CREDENTIAL_FIELDS and whose length is at most MAX_LOST_LENGTH,
 * the first per name, as `{ name, length, lost: true }`; every other entry,
 * and the whole list from any other sender (the gateway, the admin token, a
 * console key), is dropped. An event without a
 * `captured` key comes back as it is.
 *
 * A lost entry says only that the agent captured a value of that length and
 * lost it before sending it: no value is stored or revealed, no breadcrumb
 * password is compared, so it can never make an incident critical. A value
 * of the same name in the event's `detail` replaces it (splitCaptured
 * merges by name): what was sent wins over what was said lost.
 */
export function acceptSentCaptured(event: Record<string, unknown>, fromAgent: boolean): Record<string, unknown> {
  if (!Object.hasOwn(event, "captured")) return event;
  const { captured: sent, ...out } = event;
  if (!fromAgent || !Array.isArray(sent)) return out;
  const listed = new Set<string>(CAPTURED_CREDENTIAL_FIELDS);
  const kept = new Map<string, CapturedEntry>();
  for (const item of sent) {
    const entry = capturedEntrySchema.safeParse(item);
    if (!entry.success || entry.data.lost !== true) continue;
    const { name, length } = entry.data;
    if (!listed.has(name) || length > MAX_LOST_LENGTH || kept.has(name)) continue;
    kept.set(name, { name, length, lost: true });
  }
  if (kept.size > 0) out["captured"] = [...kept.values()];
  return out;
}

/**
 * Split the captured credentials out of an event, working on a copy.
 *
 * When `event.detail` is a plain object, every key in
 * CAPTURED_CREDENTIAL_FIELDS (matched exactly) is removed from it. A
 * non-empty string becomes a secret; a number, boolean, array or object
 * becomes a secret holding its JSON text; an empty string or null leaves
 * no secret. Each gives an entry `{ name, length }` (the secret's length,
 * or 0). `event.captured` is set to the entries, merged by name with valid
 * entries already there (which keep their `expired` or `lost` mark unless
 * a value of their name replaces them), only when there is at least one; a
 * `captured` that is not an array of valid entries is dropped. Nothing else is
 * touched: a listed name elsewhere in the event, in another case, or under
 * a `detail` that is not a plain object stays where it is. An event with no
 * listed field and no `captured` comes back equal to its input, so the
 * function is safe to apply twice.
 *
 * It also discards, from every event whatever its token or sender, the
 * presented cloud secret: every DISCARDED_DETAIL_FIELDS key of a plain
 * object `detail` (`cloud_secret`), and every `http.headers` entry named
 * CLOUD_SECRET_HEADER in any case. They are neither listed in `captured`
 * nor returned as secrets: a right secret kept in the vault would be a
 * second copy of the token's own, and a value dropped cannot be revealed.
 * Readers (redactStored) therefore hide them in events stored before.
 */
export function splitCaptured(event: Record<string, unknown>): { event: Record<string, unknown>; secrets: Secret[] } {
  const out: Record<string, unknown> = { ...event };
  const entries = new Map<string, CapturedEntry>();
  if (Object.hasOwn(out, "captured")) {
    const sent = capturedListSchema.safeParse(out["captured"]);
    if (sent.success) for (const entry of sent.data) entries.set(entry.name, entry);
    delete out["captured"];
  }
  const http = out["http"];
  if (isPlainObject(http) && isPlainObject(http["headers"])) {
    const headers = http["headers"];
    const named = Object.keys(headers).filter((name) => name.toLowerCase() === CLOUD_SECRET_HEADER);
    if (named.length > 0) {
      const kept: Record<string, unknown> = { ...headers };
      for (const name of named) delete kept[name];
      out["http"] = { ...http, headers: kept };
    }
  }
  const secrets: Secret[] = [];
  const detail = out["detail"];
  if (
    isPlainObject(detail) &&
    [...CAPTURED_CREDENTIAL_FIELDS, ...DISCARDED_DETAIL_FIELDS].some((name) => Object.hasOwn(detail, name))
  ) {
    const rest: Record<string, unknown> = { ...detail };
    for (const name of DISCARDED_DETAIL_FIELDS) delete rest[name];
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
 * transaction that writes the incident, after the incident row. A value
 * already stored for the incident under the same name makes the insert
 * throw (UNIQUE), unless `keepExisting` is set (the backfill), which keeps
 * the stored one.
 */
export function storeSecrets(
  tx: DbOrTx,
  sealer: Sealer,
  incidentId: string,
  secrets: Secret[],
  createdAt: string,
  opts: { keepExisting?: boolean } = {},
): void {
  const sealed = sealer.mode === "encrypted";
  for (const { name, value } of secrets) {
    const id = newId("sec");
    const insert = tx.insert(incidentSecrets).values({
      id,
      incidentId,
      name,
      value: sealed ? sealer.seal(value, aadFor("incident_secrets", "value", id)) : value,
      sealed,
      createdAt,
    });
    if (opts.keepExisting) {
      insert.onConflictDoNothing({ target: [incidentSecrets.incidentId, incidentSecrets.name] }).run();
    } else {
      insert.run();
    }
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
 * An incident's captured values by name, and the names of entries whose
 * value the retention sweep deleted (`expired: true`, the only thing that
 * says a value expired). Every stored value is returned, whatever the
 * event's `captured` list says: the vault row is the truth, the list a
 * description of it, read entry by entry (an invalid entry is ignored, the
 * valid ones still count). A value the backfill has not yet moved is taken
 * from the event itself; an entry of length 0 that is not expired is the
 * empty string (an attempt with an empty password). An entry with no value
 * that is neither is left out: nothing says it was ever stored. A `lost`
 * entry is never a value, whatever its length: the agent did not send one.
 *
 * `not_found`: no such incident; `nothing_captured`: nothing to reveal and
 * no expired entry; `expired`: nothing to reveal and at least one entry
 * expired. Whether a stored value is sealed is read from its flag. Throws
 * UnreadableSecretError when a sealed value does not open.
 */
export function revealSecrets(
  db: Db,
  sealer: Sealer,
  incidentId: string,
):
  | { status: "ok"; secrets: Record<string, string>; expired: string[] }
  | { status: "not_found" | "nothing_captured" | "expired" } {
  const row = db.select({ event: incidents.event }).from(incidents).where(eq(incidents.id, incidentId)).get();
  if (!row) return { status: "not_found" };
  const entries = new Map<string, CapturedEntry>();
  let notYetMoved: Secret[] = [];
  if (isPlainObject(row.event)) {
    const { captured, ...rest } = row.event;
    if (Array.isArray(captured)) {
      for (const item of captured) {
        const entry = capturedEntrySchema.safeParse(item);
        if (entry.success) entries.set(entry.data.name, entry.data);
      }
    }
    // Without the stored list, splitCaptured describes only what it splits
    // now; that description wins, as it does when splitCaptured merges.
    const split = splitCaptured(rest);
    notYetMoved = split.secrets;
    const fresh = capturedListSchema.safeParse(split.event["captured"]);
    if (fresh.success) for (const entry of fresh.data) entries.set(entry.name, entry);
  }

  // Maps, not objects: an entry's name may be any string ("__proto__").
  const out = new Map<string, string>();
  for (const { name, value } of notYetMoved) out.set(name, value);
  const stored = db
    .select()
    .from(incidentSecrets)
    .where(eq(incidentSecrets.incidentId, incidentId))
    .orderBy(asc(incidentSecrets.name))
    .all();
  for (const s of stored) {
    if (!s.sealed) {
      out.set(s.name, s.value);
      continue;
    }
    try {
      out.set(s.name, sealer.open(s.value, aadFor("incident_secrets", "value", s.id)));
    } catch (err) {
      if (err instanceof SealError) throw new UnreadableSecretError({ table: "incident_secrets", column: "value", rowId: s.id });
      throw err;
    }
  }
  for (const e of entries.values()) {
    if (e.length === 0 && e.expired !== true && e.lost !== true && !out.has(e.name)) out.set(e.name, "");
  }
  const expired = [...entries.values()].filter((e) => e.expired === true && !out.has(e.name)).map((e) => e.name);
  if (out.size === 0) return { status: expired.length > 0 ? "expired" : "nothing_captured" };
  return { status: "ok", secrets: Object.fromEntries(out), expired };
}

// ---------------------------------------------------------------------------
// Events stored before the vault

/**
 * SQL: whether the stored JSON text `json` must be read to find out if it
 * holds a listed field in the object at `<at>.detail`: it does, or SQLite
 * cannot parse the text (not JSON, or nested deeper than its JSON depth
 * limit), so the backfill reads it in JavaScript, as every reader does.
 */
function mayHoldCaptured(json: SQL, at: "$" | "$.event"): SQL {
  const present = CAPTURED_CREDENTIAL_FIELDS.map((name) => sql`json_type(${json}, ${`${at}.detail.${name}`}) IS NOT NULL`);
  return sql`(CASE WHEN json_valid(${json}) THEN (json_type(${json}, ${`${at}.detail`}) = 'object' AND (${sql.join(
    present,
    sql` OR `,
  )})) ELSE 1 END)`;
}

/** Whether `event` holds a listed field where splitCaptured takes it from. */
function holdsCaptured(event: unknown): event is Record<string, unknown> {
  if (!isPlainObject(event)) return false;
  const detail = event["detail"];
  return isPlainObject(detail) && CAPTURED_CREDENTIAL_FIELDS.some((name) => Object.hasOwn(detail, name));
}

/** The parsed JSON text, or undefined when it is not JSON. */
function parseJson(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

const errorClass = (err: unknown) => (err instanceof Error ? err.name : typeof err);

/**
 * The backfill's progress. Progress written by an earlier version (no
 * `version: 2`) starts over: its selection passed over events SQLite cannot
 * parse, and it did not clear receiver replies.
 */
const backfillStateSchema = z.object({
  version: z.literal(2),
  incidentsAfter: z.string(),
  alertsAfter: z.string(),
  /** The one-time clearing of old receiver replies (clearReceiverReplies) has run. */
  errorsCleared: z.boolean(),
  /** Rows left as they were (and a failed clearing of replies), each logged once. */
  skipped: z.number().int().min(0),
  done: z.boolean(),
});
type BackfillState = z.infer<typeof backfillStateSchema>;

function backfillState(db: DbOrTx): BackfillState {
  const row = db.select({ value: pipelineState.value }).from(pipelineState).where(eq(pipelineState.key, VAULT_BACKFILL_KEY)).get();
  const parsed = backfillStateSchema.safeParse(row?.value);
  // Unreadable progress starts over: a pass over a redacted row changes nothing.
  return parsed.success
    ? parsed.data
    : { version: 2, incidentsAfter: "", alertsAfter: "", errorsCleared: false, skipped: 0, done: false };
}

/**
 * SQL: the text `GET /incidents?q=` searches. It is always the stored event
 * with the listed fields removed, in SQL, before the match and before the
 * limit, whatever the backfill's state: a row the backfill could not
 * rewrite, or one an older version wrote after it finished, may still hold
 * a captured value. A row whose password holds the query is then neither
 * returned nor counted against the limit, and the answer is the one a query
 * that matches nothing in it would get. A row SQLite cannot parse is
 * searched as empty text.
 */
export function searchableEvent(): SQL {
  // The discarded cloud secret too (splitCaptured), in an event stored before
  // ingest dropped it: `detail.cloud_secret`, and every header named
  // CLOUD_SECRET_HEADER in any letter case, as splitCaptured drops them. A
  // JSON path names one key exactly, so the headers object is rebuilt
  // without them (json() keeps the rebuilt object JSON, not text); headers
  // that are not an object are left as they are.
  const paths = [...CAPTURED_CREDENTIAL_FIELDS, ...DISCARDED_DETAIL_FIELDS].map((name) => sql`${`$.detail.${name}`}`);
  const removed = sql`json_remove(${incidents.event}, ${sql.join(paths, sql`, `)})`;
  const headers = sql`json((SELECT json_group_object(h.key, CASE WHEN h.type IN ('object', 'array') THEN json(h.value) ELSE h.value END) FROM json_each(${incidents.event}, '$.http.headers') AS h WHERE lower(h.key) <> ${CLOUD_SECRET_HEADER}))`;
  return sql`(CASE WHEN json_valid(${incidents.event}) THEN (CASE WHEN json_type(${incidents.event}, '$.http.headers') = 'object' THEN json_set(${removed}, '$.http.headers', ${headers}) ELSE ${removed} END) ELSE '' END)`;
}

/** What an old receiver reply is replaced with. */
const REPLY_CLEARED = "cleared during upgrade";
/**
 * Channel kinds whose receivers may quote a field's value in an error reply
 * (an Elasticsearch mapping error does), which before the vault could be a
 * captured password.
 */
const QUOTING_KINDS = ["elasticsearch", "loki"];

/**
 * `message` of a `channel_failing` system alert (alerts/health.ts copies the
 * channel's last error into it) with that error replaced.
 */
function clearedFailingMessage(message: string): string {
  const m = /^(Alert channel "[\s\S]*?" is failing: )[\s\S]*?(\. \d+ alert\(s\) queued\.)$/.exec(message);
  return m ? `${m[1]}${REPLY_CLEARED}${m[2]}` : `Alert channel is failing: ${REPLY_CLEARED}.`;
}

/**
 * Replace receiver replies stored before the vault that may quote a
 * captured value: `alert_channels.last_error` of Elasticsearch and Loki
 * channels, `alert_deliveries.last_error` of their deliveries, and the
 * copy of a channel's last error in a stored `channel_failing` system
 * alert about such a channel or about one that no longer exists. Health
 * state and delivery status are left alone. Returns the rows changed.
 */
function clearReceiverReplies(tx: DbOrTx): number {
  let changed = tx
    .update(alertChannels)
    .set({ lastError: REPLY_CLEARED })
    .where(
      and(
        inArray(alertChannels.kind, QUOTING_KINDS),
        isNotNull(alertChannels.lastError),
        ne(alertChannels.lastError, REPLY_CLEARED),
      ),
    )
    .run().changes;
  changed += tx
    .update(alertDeliveries)
    .set({ lastError: REPLY_CLEARED })
    .where(
      and(
        inArray(
          alertDeliveries.channelId,
          tx.select({ id: alertChannels.id }).from(alertChannels).where(inArray(alertChannels.kind, QUOTING_KINDS)),
        ),
        isNotNull(alertDeliveries.lastError),
        ne(alertDeliveries.lastError, REPLY_CLEARED),
      ),
    )
    .run().changes;

  const otherChannels = new Set(
    tx
      .select({ id: alertChannels.id })
      .from(alertChannels)
      .where(notInArray(alertChannels.kind, QUOTING_KINDS))
      .all()
      .map((c) => c.id),
  );
  const failing = tx
    .select({ id: alerts.id, payload: sql<string>`${alerts.payload}` })
    .from(alerts)
    .where(
      and(
        eq(alerts.kind, "system"),
        sql`(CASE WHEN json_valid(${alerts.payload}) THEN json_extract(${alerts.payload}, '$.system.code') END) = 'channel_failing'`,
      ),
    )
    .all();
  for (const row of failing) {
    const payload = parseJson(row.payload);
    if (!isPlainObject(payload) || !isPlainObject(payload["system"])) continue;
    const system = payload["system"];
    const subject = system["subject"];
    const message = system["message"];
    if (typeof message !== "string" || (typeof subject === "string" && otherChannels.has(subject))) continue;
    const cleared = clearedFailingMessage(message);
    if (cleared === message) continue;
    tx.update(alerts)
      .set({ payload: { ...payload, system: { ...system, message: cleared } } })
      .where(eq(alerts.id, row.id))
      .run();
    changed += 1;
  }
  return changed;
}

/**
 * One pass of the backfill: rewrite at most `batch` stored rows whose event
 * still holds a captured value, incidents first, then alert payloads. An
 * incident's values go to the vault with `createdAt` its `received_at`
 * (its `seen_at` when it predates that column); a value already in the
 * vault under the same name is kept, and the event is rewritten all the
 * same. Rows are read in `id` order after a cursor kept in `pipeline_state`
 * (VAULT_BACKFILL_KEY), never by rowid, which VACUUM may renumber; only rows
 * that may need rewriting are read, among them every row SQLite cannot
 * parse, which is parsed here as every reader parses it. A row inserted
 * behind the cursor while the backfill runs was redacted at ingest, so
 * nothing is missed. A pass that reads no incident reads alerts; the first
 * such pass also clears old receiver replies (clearReceiverReplies); the
 * pass whose alert batch comes back short is the last.
 *
 * Each row is rewritten in its own savepoint. A row that is not JSON, or
 * whose rewrite throws, is left as it is, counted in the progress
 * (`skipped`) and logged once by table and row id (never its content), and
 * the cursor moves past it: one bad row cannot stall the backfill. Readers
 * and the search redact such a row on every read.
 *
 * A pass that rewrites a row sets the scrub marker in its transaction (the
 * old event may remain in freed pages until a VACUUM). The pass that
 * finishes runs scrubIfPending, outside any transaction; when the scrub
 * fails the marker stays and the next start retries it (when only its
 * checkpoint was blocked, the worker's finishOwedScrub does). Once done, each
 * call returns at once.
 */
export function backfillVault(
  db: Db,
  sealer: Sealer,
  batch: number = VAULT_BACKFILL_BATCH,
  log: { info(message: string): void; error(message: string): void } = console,
): { incidents: number; alerts: number; skipped: number; done: boolean } {
  if (backfillState(db).done) return { incidents: 0, alerts: 0, skipped: 0, done: true };
  const now = new Date();
  const skipped: string[] = [];
  const client = (db as unknown as { $client: { inTransaction: boolean } }).$client;
  const result = db.transaction((tx) => {
    skipped.length = 0;
    const state = backfillState(tx);
    const next: BackfillState = { ...state };
    let rewrittenIncidents = 0;
    let rewrittenAlerts = 0;
    let cleared = 0;
    /**
     * Runs `rewrite` in a savepoint; a throw leaves the row as it was and is
     * reported. A failure that ended the pass's transaction itself (SQLITE_FULL,
     * an I/O error, an interrupt) is not one row's: what follows would be
     * written outside it, the cursor past rows still holding their values. It
     * ends the pass, with nothing written; the next tick tries again.
     */
    const attempt = (table: string, id: string, rewrite: (sp: DbOrTx) => void): boolean => {
      try {
        tx.transaction((sp) => rewrite(sp));
        return true;
      } catch (err) {
        if (!client.inTransaction) throw err;
        skipped.push(`${table} row ${id} was left as it was (${errorClass(err)})`);
        return false;
      }
    };

    const rows = tx
      .select({
        id: incidents.id,
        event: sql<string>`${incidents.event}`,
        receivedAt: incidents.receivedAt,
        seenAt: incidents.seenAt,
      })
      .from(incidents)
      .where(and(gt(incidents.id, state.incidentsAfter), mayHoldCaptured(sql`${incidents.event}`, "$")))
      .orderBy(asc(incidents.id))
      .limit(batch)
      .all();
    if (rows.length > 0) {
      for (const row of rows) {
        const stored = parseJson(row.event);
        if (stored === undefined) {
          skipped.push(`incidents row ${row.id} was left as it was (its event is not JSON)`);
          continue;
        }
        if (!holdsCaptured(stored)) continue;
        const rewritten = attempt("incidents", row.id, (sp) => {
          const { event, secrets } = splitCaptured(stored);
          sp.update(incidents).set({ event }).where(eq(incidents.id, row.id)).run();
          storeSecrets(sp, sealer, row.id, secrets, row.receivedAt ?? row.seenAt, { keepExisting: true });
        });
        if (rewritten) rewrittenIncidents += 1;
      }
      next.incidentsAfter = rows.at(-1)?.id ?? state.incidentsAfter;
    } else {
      if (!state.errorsCleared) {
        try {
          tx.transaction((sp) => {
            cleared = clearReceiverReplies(sp);
          });
        } catch (err) {
          if (!client.inTransaction) throw err;
          skipped.push(`old receiver replies were not cleared (${errorClass(err)})`);
        }
        next.errorsCleared = true;
      }
      const alertRows = tx
        .select({ id: alerts.id, payload: sql<string>`${alerts.payload}` })
        .from(alerts)
        .where(and(gt(alerts.id, state.alertsAfter), mayHoldCaptured(sql`${alerts.payload}`, "$.event")))
        .orderBy(asc(alerts.id))
        .limit(batch)
        .all();
      for (const row of alertRows) {
        const payload = parseJson(row.payload);
        if (payload === undefined) {
          skipped.push(`alerts row ${row.id} was left as it was (its payload is not JSON)`);
          continue;
        }
        if (!isPlainObject(payload) || !holdsCaptured(payload["event"])) continue;
        const event = payload["event"];
        const rewritten = attempt("alerts", row.id, (sp) => {
          sp.update(alerts)
            .set({ payload: { ...payload, event: redactEvent(event) } })
            .where(eq(alerts.id, row.id))
            .run();
        });
        if (rewritten) rewrittenAlerts += 1;
      }
      next.alertsAfter = alertRows.at(-1)?.id ?? state.alertsAfter;
      next.done = alertRows.length < batch;
    }

    next.skipped = state.skipped + skipped.length;
    if (rewrittenIncidents + rewrittenAlerts + cleared > 0) markScrubPending(tx, now);
    const nowIso = now.toISOString();
    tx.insert(pipelineState)
      .values({ key: VAULT_BACKFILL_KEY, value: next, updatedAt: nowIso })
      .onConflictDoUpdate({ target: pipelineState.key, set: { value: next, updatedAt: nowIso } })
      .run();
    return {
      incidents: rewrittenIncidents,
      alerts: rewrittenAlerts,
      skipped: skipped.length,
      done: next.done,
      totalSkipped: next.skipped,
    };
  });
  // Logged once the pass has committed: the cursor is past these rows.
  for (const what of skipped) log.error(`Vault backfill: ${what}.`);
  if (result.done && result.totalSkipped > 0) {
    log.error(
      `Vault backfill finished with ${result.totalSkipped} item(s) left as they were (each logged by table and row id); ` +
        "reads and searches still redact them.",
    );
  }
  if (result.done) scrubIfPending(db, log);
  return { incidents: result.incidents, alerts: result.alerts, skipped: result.skipped, done: result.done };
}
