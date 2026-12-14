/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { setImmediate as yieldToEventLoop } from "node:timers/promises";
import { and, asc, eq, gt, sql, type SQL } from "drizzle-orm";
import type { DbOrTx } from "./alerts/outbox.js";
import { recordAudit, SYSTEM_ACTOR } from "./audit.js";
import { scrubFreedPages, truncateWal, type Db } from "./db/index.js";
import { alertChannels, incidentSecrets, pipelineState } from "./db/schema.js";
import { aadFor, SCRUB_PENDING_KEY, SealError, SEALED_PREFIX, type Sealer } from "./sealing.js";

/**
 * The stored columns that hold secrets (spec §4.4, "What is sealed"), and
 * start-up rule 2: with a master key, every value in them that is still
 * plaintext is sealed, in bounded batches.
 */

/** Where a stored value lives; never the value itself. */
export interface SealedValueRef {
  table: string;
  column: string;
  rowId: string;
}

/** The most rows one batch reads (and so seals) in one transaction. */
export const SEAL_BATCH_ROWS = 500;

export interface SealBatchResult {
  /** Rows this batch read: at most the batch's `limit`. Fewer ends the column's pass. */
  read: number;
  /** Rows this batch changed. */
  sealed: number;
  /** The id of the last row read; the next batch reads after it. */
  lastId: string | null;
}

export interface SealedColumn {
  /** The key this column's count has in sealAllPlaintext's result and audit row. */
  name: string;
  /**
   * One batch, run inside the transaction `tx`: read at most `limit` rows,
   * in id order after `after`, that hold a value still to be sealed (chosen
   * in SQL, so sealed rows are never read), and seal them. A value already
   * carrying SEALED_PREFIX is never sealed again; one that is read and does
   * not open is passed to `unreadable` (required: build entries with
   * textColumn or alongside channelConfigColumn, which report) and left as
   * it is.
   */
  sealBatch(
    tx: DbOrTx,
    sealer: Sealer,
    batch: { after: string | null; limit: number },
    unreadable: (ref: SealedValueRef) => void,
  ): SealBatchResult;
}

/**
 * What a caller, a delivery's error or an API response says when a stored
 * secret does not open; never the SealError's own text.
 */
export const SECRET_UNAVAILABLE = "stored secret could not be opened";

/**
 * A secret an operator sends must not look sealed (it would be stored as
 * if it were), and must hold no line break or NUL and no leading
 * byte-order mark: signing tools read the passphrase file's first line,
 * stop at a NUL, and osslsigncode strips a leading BOM, so such a value
 * would be silently shortened or altered.
 */
export function isStorableSecret(value: string): boolean {
  return !value.startsWith("f0enc:") && !value.startsWith("\uFEFF") && !/[\r\n\0]/.test(value);
}

/** SQL: whether `value` is a string still to be sealed (non-empty, without SEALED_PREFIX; case-sensitive). */
const stillPlaintext = (value: SQL) =>
  sql`(${value} <> '' AND substr(${value}, 1, ${SEALED_PREFIX.length}) <> ${SEALED_PREFIX})`;

// ---------------------------------------------------------------------------
// Alert-channel configs: only some fields are sealed, one by one.

/** Sealed at rest, and masked in every response. */
export const CHANNEL_SECRET_FIELDS = ["secret", "smtp_pass", "password"] as const;
/** Sealed at rest (an incoming-webhook or credential-bearing URL is a bearer secret), but shown, opened. */
export const CHANNEL_SHOWN_SEALED_FIELDS = ["url"] as const;
/** Every field of a channel config that is sealed at rest. */
export const CHANNEL_SEALED_FIELDS = [...CHANNEL_SECRET_FIELDS, ...CHANNEL_SHOWN_SEALED_FIELDS] as const;

const channelAad = (channelId: string, field: string) => aadFor("alert_channels", `config.${field}`, channelId);

/** `config` with `fn` applied to each sealed field that is a non-empty string. */
function mapSealedFields(
  config: Record<string, unknown>,
  fn: (value: string, field: string) => string,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...config };
  for (const field of CHANNEL_SEALED_FIELDS) {
    const value = out[field];
    if (typeof value === "string" && value !== "") out[field] = fn(value, field);
  }
  return out;
}

/** A copy of `config` with each non-empty sealed field (secrets and url) sealed for channel `channelId`. */
export function sealChannelConfig(
  sealer: Sealer,
  channelId: string,
  config: Record<string, unknown>,
): Record<string, unknown> {
  return mapSealedFields(config, (value, field) => sealer.seal(value, channelAad(channelId, field)));
}

/** A copy of `config` with each sealed field opened. Throws SealError when one does not open. */
export function openChannelConfig(
  sealer: Sealer,
  channelId: string,
  config: Record<string, unknown>,
): Record<string, unknown> {
  return mapSealedFields(config, (value, field) => sealer.open(value, channelAad(channelId, field)));
}

/**
 * `config` with each sealed field opened where it opens; a field that does
 * not is set to null and named in `unreadable`. For readers that must not
 * fail a whole list over one row.
 */
export function openChannelConfigLeniently(
  sealer: Sealer,
  channelId: string,
  config: Record<string, unknown>,
): { config: Record<string, unknown>; unreadable: SealError[] } {
  const unreadable: SealError[] = [];
  const out: Record<string, unknown> = { ...config };
  for (const field of CHANNEL_SEALED_FIELDS) {
    const value = out[field];
    if (typeof value !== "string" || value === "") continue;
    try {
      out[field] = sealer.open(value, channelAad(channelId, field));
    } catch (err) {
      if (!(err instanceof SealError)) throw err;
      out[field] = null;
      unreadable.push(err);
    }
  }
  return { config: out, unreadable };
}

// ---------------------------------------------------------------------------
// The registry

/** Whether a value carrying SEALED_PREFIX opens under `sealer`. */
function opens(sealer: Sealer, stored: string, aad: string): boolean {
  try {
    sealer.open(stored, aad);
    return true;
  } catch (err) {
    if (err instanceof SealError) return false;
    throw err;
  }
}

/**
 * The entry for a TEXT column sealed whole, with additional data
 * `<table>.<column>:<row id>`. `table`, `column` and `idColumn` are SQL
 * names fixed in code. Each batch reads, through the primary key, only rows
 * whose value is a non-empty string without SEALED_PREFIX, so it reads no
 * sealed value and has none to report as unreadable. Reuse this for any
 * column sealed whole whose values the API chose; a column whose plaintext
 * is attacker-chosen (and so may itself start with SEALED_PREFIX) needs a
 * flag instead, as incidentSecretsColumn has.
 */
export function textColumn(table: string, column: string, idColumn = "id"): SealedColumn {
  const t = sql.identifier(table);
  const c = sql.identifier(column);
  const id = sql.identifier(idColumn);
  return {
    name: `${table}.${column}`,
    sealBatch(tx, sealer, { after, limit }) {
      const rows = tx.all<{ id: string; value: string }>(sql`
        SELECT ${id} AS id, ${c} AS value FROM ${t}
        WHERE (${after} IS NULL OR ${id} > ${after}) AND ${stillPlaintext(sql`${c}`)}
        ORDER BY ${id} LIMIT ${limit}`);
      let sealed = 0;
      for (const row of rows) {
        const value = sealer.seal(row.value, aadFor(table, column, row.id));
        // Plaintext mode seals nothing; counting it would claim progress.
        if (!value.startsWith(SEALED_PREFIX)) continue;
        tx.run(sql`UPDATE ${t} SET ${c} = ${value} WHERE ${id} = ${row.id}`);
        sealed += 1;
      }
      return { read: rows.length, sealed, lastId: rows.at(-1)?.id ?? null };
    },
  };
}

/** SQL: whether channel config field `field` is a string still to be sealed. */
function channelFieldPlaintext(field: string): SQL {
  const path = `$.${field}`;
  return sql`(json_type(${alertChannels.config}, ${path}) = 'text' AND ${stillPlaintext(
    sql`json_extract(${alertChannels.config}, ${path})`,
  )})`;
}

/**
 * `alert_channels.config`: each sealed field (CHANNEL_SEALED_FIELDS) is
 * sealed through sealChannelConfig. Each batch reads only rows with at
 * least one field still in plaintext; in those rows a field that is already
 * sealed is checked, and reported when it does not open.
 */
export const channelConfigColumn: SealedColumn = {
  name: "alert_channels.config",
  sealBatch(tx, sealer, { after, limit }, unreadable) {
    const rows = tx
      .select({ id: alertChannels.id, config: alertChannels.config })
      .from(alertChannels)
      .where(
        and(
          after === null ? undefined : gt(alertChannels.id, after),
          sql`CASE WHEN json_valid(${alertChannels.config}) THEN (${sql.join(
            CHANNEL_SEALED_FIELDS.map(channelFieldPlaintext),
            sql` OR `,
          )}) ELSE 0 END`,
        ),
      )
      .orderBy(asc(alertChannels.id))
      .limit(limit)
      .all();
    let sealed = 0;
    for (const { id, config } of rows) {
      if (config === null || typeof config !== "object" || Array.isArray(config)) continue;
      const stored = config as Record<string, unknown>;
      const plaintext: Record<string, unknown> = {};
      for (const field of CHANNEL_SEALED_FIELDS) {
        const value = stored[field];
        if (typeof value !== "string" || value === "") continue;
        if (!value.startsWith(SEALED_PREFIX)) plaintext[field] = value;
        else if (!opens(sealer, value, channelAad(id, field))) {
          unreadable({ table: "alert_channels", column: `config.${field}`, rowId: id });
        }
      }
      // Only the plaintext fields go through the sealer; sealed ones stay as stored.
      const fresh = sealChannelConfig(sealer, id, plaintext);
      const values = Object.values(fresh);
      // Plaintext mode seals nothing; counting it would claim progress.
      if (values.length === 0 || !values.every((v) => typeof v === "string" && v.startsWith(SEALED_PREFIX))) continue;
      tx.update(alertChannels).set({ config: { ...stored, ...fresh } }).where(eq(alertChannels.id, id)).run();
      sealed += 1;
    }
    return { read: rows.length, sealed, lastId: rows.at(-1)?.id ?? null };
  },
};

/**
 * `incident_secrets.value`, the vault (vault.ts). Not a textColumn: a
 * captured value is attacker-chosen and may itself start with
 * SEALED_PREFIX, so the `sealed` flag, not the value's prefix, says what is
 * still to be sealed. Each batch reads, through the primary key, only rows
 * with `sealed = 0`, and seals the value and sets the flag in one UPDATE.
 * It reads no sealed value, so it has none to open and none to report as
 * unreadable.
 */
export const incidentSecretsColumn: SealedColumn = {
  name: "incident_secrets.value",
  sealBatch(tx, sealer, { after, limit }) {
    // Plaintext mode seals nothing; reading would claim progress.
    if (sealer.mode !== "encrypted") return { read: 0, sealed: 0, lastId: null };
    const rows = tx
      .select({ id: incidentSecrets.id, value: incidentSecrets.value })
      .from(incidentSecrets)
      .where(and(eq(incidentSecrets.sealed, false), after === null ? undefined : gt(incidentSecrets.id, after)))
      .orderBy(asc(incidentSecrets.id))
      .limit(limit)
      .all();
    for (const row of rows) {
      tx.update(incidentSecrets)
        .set({ value: sealer.seal(row.value, aadFor("incident_secrets", "value", row.id)), sealed: true })
        .where(eq(incidentSecrets.id, row.id))
        .run();
    }
    return { read: rows.length, sealed: rows.length, lastId: rows.at(-1)?.id ?? null };
  },
};

/** Every sealed column. */
export const SEALED_COLUMNS: SealedColumn[] = [
  textColumn("release_keys", "private_key"),
  textColumn("code_signing_certs", "pfx"),
  textColumn("code_signing_certs", "passphrase"),
  channelConfigColumn,
  incidentSecretsColumn,
  // Generated by the API (breadcrumbs/store.ts), never with the sealed prefix.
  textColumn("breadcrumbs", "password"),
  // The rendered file, which holds the password for most kinds; rendered by
  // the API, never with the sealed prefix (breadcrumbs/store.ts refuses one).
  textColumn("breadcrumbs", "content"),
  // A cloud decoy's ingest secret, drawn by the API, and the key secret an
  // operator pastes back, shape-checked (base64url, or the providers'
  // alphabets, so never the sealed prefix); null until armed, which no
  // batch reads (cloud/store.ts). The row id is the token id.
  textColumn("cloud_decoys", "ingest_secret", "token_id"),
  textColumn("cloud_decoys", "key_secret", "token_id"),
];

// ---------------------------------------------------------------------------
// Start-up rule 2

/**
 * Seal what is still plaintext in each column, in batches of at most
 * SEAL_BATCH_ROWS rows, one transaction per batch, yielding to the event
 * loop between batches. A column's pass ends at the first batch that reads
 * fewer rows than the limit (batches read in id order after the previous
 * batch's last row, so each batch makes progress and the pass ends even if
 * a row keeps failing to seal). Does nothing in plaintext mode. Idempotent:
 * a second run reads no sealed value, seals nothing and writes no row.
 *
 * When any value was sealed:
 * - one `system.secrets_sealed` audit row records the counts of the batches
 *   committed, also when a later batch or column throws (outcome `error`,
 *   and the error is rethrown);
 * - the batch that sealed it also set SCRUB_PENDING_KEY, in its own
 *   transaction: the old plaintext may still be on disk until
 *   scrubIfPending has run (call it after this).
 *
 * A stored value read alongside that carries the sealed prefix but does
 * not open is left as it is and reported through `warn`, one line per
 * column naming the table, column, count and row ids, never a value.
 */
export async function sealAllPlaintext(
  db: Db,
  sealer: Sealer,
  columns: SealedColumn[],
  now: Date,
  warn: (message: string) => void = (message) => console.warn(message),
): Promise<Record<string, number>> {
  if (sealer.mode === "plaintext") return {};
  const counts: Record<string, number> = {};
  const anySealed = () => Object.values(counts).some((n) => n > 0);
  const record = (outcome: "ok" | "error") => {
    if (!anySealed()) return;
    recordAudit(db, { actor: SYSTEM_ACTOR, action: "system.secrets_sealed", outcome, detail: { ...counts } }, now);
  };
  try {
    for (const column of columns) {
      const unreadable = new Map<string, string[]>();
      const report = ({ table, column: col, rowId }: SealedValueRef) => {
        const where = `${table}.${col}`;
        unreadable.set(where, [...(unreadable.get(where) ?? []), rowId]);
      };
      let after: string | null = null;
      for (;;) {
        const batch: SealBatchResult = db.transaction((tx) => {
          const result = column.sealBatch(tx, sealer, { after, limit: SEAL_BATCH_ROWS }, report);
          if (result.sealed > 0) markScrubPending(tx, now);
          return result;
        });
        counts[column.name] = (counts[column.name] ?? 0) + batch.sealed;
        if (batch.read < SEAL_BATCH_ROWS || batch.lastId === null) break;
        if (after !== null && batch.lastId <= after) break; // no progress: never loop on the same rows
        after = batch.lastId;
        await yieldToEventLoop();
      }
      for (const [where, ids] of unreadable) {
        warn(`${where}: ${ids.length} sealed value(s) do not open and are left as they are (rows: ${ids.join(", ")}).`);
      }
    }
  } catch (err) {
    try {
      record("error");
    } catch {
      // The column's own error is the one to report.
    }
    throw err;
  }
  record("ok");
  return counts;
}

// ---------------------------------------------------------------------------
// Scrubbing what sealing replaced, and what was deleted before there was a key

export { SCRUB_PENDING_KEY };

/**
 * Set SCRUB_PENDING_KEY, in the transaction of the change that replaced a
 * value which must not stay on disk (a sealing batch, or the vault's
 * backfill rewriting an event).
 */
export function markScrubPending(tx: DbOrTx, now: Date): void {
  // `true`, also over SCRUB_CHECKPOINT_OWED: a value replaced after the last
  // VACUUM owes a whole compaction, not only the checkpoint.
  tx.insert(pipelineState)
    .values({ key: SCRUB_PENDING_KEY, value: true, updatedAt: now.toISOString() })
    .onConflictDoUpdate({ target: pipelineState.key, set: { value: true, updatedAt: now.toISOString() } })
    .run();
}

/**
 * SCRUB_PENDING_KEY's value once a scrub's VACUUM succeeded and only its
 * truncating checkpoint is owed (a reader, such as an f0-backup, blocked it).
 */
const SCRUB_CHECKPOINT_OWED = "checkpoint";

/** How often the worker retries a scrub's blocked checkpoint (server.ts registers the job). */
export const SCRUB_RETRY_MS = 60_000;

/** Whether a scrub is still owed (shown on GET /status to an admin). */
export function scrubPending(db: DbOrTx): boolean {
  return (
    db.select({ key: pipelineState.key }).from(pipelineState).where(eq(pipelineState.key, SCRUB_PENDING_KEY)).get() !==
    undefined
  );
}

/**
 * Run scrubFreedPages when SCRUB_PENDING_KEY is set (this is the first start
 * with a master key, or a pass sealed rows, now or at an earlier start that
 * crashed or whose scrub failed), and clear the key only when it succeeded.
 * A failure does not throw: it logs one error line and the key stays, so
 * the next start retries. When only the closing checkpoint failed (a
 * reader, such as an f0-backup holding its snapshot, blocked it: it does
 * not wait), the key records that, and finishOwedScrub, run by the worker
 * every SCRUB_RETRY_MS, finishes the scrub once the reader is gone. Returns
 * "none" (nothing owed), "done" or "failed".
 */
export function scrubIfPending(
  db: Db,
  log: { info(message: string): void; error(message: string): void },
): "none" | "done" | "failed" {
  if (!scrubPending(db)) return "none";
  const result = scrubFreedPages(db, log);
  if (!result.ok && result.vacuumed) {
    // Synchronous since the VACUUM: no value was replaced in between.
    db.update(pipelineState)
      .set({ value: SCRUB_CHECKPOINT_OWED, updatedAt: new Date().toISOString() })
      .where(eq(pipelineState.key, SCRUB_PENDING_KEY))
      .run();
    log.error(
      `Compacting the database after sealing did not finish (${result.reason ?? "unknown reason"}): old plaintext ` +
        "may remain in the database file until it does. The checkpoint is retried every minute, and the next start compacts again.",
    );
    return "failed";
  }
  if (!result.ok) {
    log.error(
      `Compacting the database after sealing failed (${result.reason ?? "unknown reason"}): old plaintext may ` +
        "remain in the database file. It will be retried at the next start.",
    );
    return "failed";
  }
  db.delete(pipelineState).where(eq(pipelineState.key, SCRUB_PENDING_KEY)).run();
  return "done";
}

/**
 * The worker's half of a scrub whose checkpoint was blocked: when
 * SCRUB_PENDING_KEY says only the checkpoint is owed, a truncating
 * checkpoint (not waiting for a reader) empties the WAL, the VACUUM's
 * rewrite included, and the key is cleared. "busy": still blocked, tried
 * again at the next run, silently. "none": nothing of this kind owed (no
 * key, or a whole compaction is owed, which only a start runs: VACUUM
 * rewrites the file on the API's one thread). Never throws.
 */
export function finishOwedScrub(
  db: Db,
  log: { info(message: string): void; error(message: string): void },
): "none" | "done" | "busy" {
  try {
    const row = db
      .select({ value: pipelineState.value })
      .from(pipelineState)
      .where(eq(pipelineState.key, SCRUB_PENDING_KEY))
      .get();
    if (row?.value !== SCRUB_CHECKPOINT_OWED) return "none";
    if (!truncateWal(db)) return "busy";
    db.delete(pipelineState)
      .where(and(eq(pipelineState.key, SCRUB_PENDING_KEY), eq(pipelineState.value, SCRUB_CHECKPOINT_OWED)))
      .run();
    log.info("Compacting the database after sealing finished: its WAL checkpoint, blocked before, succeeded.");
    return "done";
  } catch (err) {
    log.error(`Compacting the database after sealing: the WAL checkpoint retry failed (${err instanceof Error ? err.name : typeof err}); it is tried again.`);
    return "busy";
  }
}
