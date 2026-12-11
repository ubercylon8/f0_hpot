/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { eq } from "drizzle-orm";
import type { DbOrTx } from "./alerts/outbox.js";
import { recordAudit, SYSTEM_ACTOR } from "./audit.js";
import type { Db } from "./db/index.js";
import { alertChannels, codeSigningCerts, releaseKeys } from "./db/schema.js";
import { aadFor, SealError, SEALED_PREFIX, type Sealer } from "./sealing.js";

/**
 * The stored columns that hold secrets (spec §4.4, "What is sealed"), and
 * start-up rule 2: with a master key, every value in them that is still
 * plaintext is sealed.
 */

/** Where a stored value lives; never the value itself. */
export interface SealedValueRef {
  table: string;
  column: string;
  rowId: string;
}

export interface SealedColumn {
  /** The key this column's count has in sealAllPlaintext's result and audit row. */
  name: string;
  /**
   * Seal this column's plaintext values through `tx`; returns the rows
   * changed. A value that already carries SEALED_PREFIX is never sealed
   * again: one that opens is left alone, one that does not is passed to
   * `unreadable` and left as it is.
   */
  sealPlaintext(tx: DbOrTx, sealer: Sealer, unreadable: (ref: SealedValueRef) => void): number;
}

/**
 * What a caller, a delivery's error or an API response says when a stored
 * secret does not open; never the SealError's own text.
 */
export const SECRET_UNAVAILABLE = "stored secret could not be opened";

/**
 * A secret an operator sends must not look sealed (it would be stored as
 * if it were) and must hold no line break (signing tools read the
 * passphrase file's first line).
 */
export function isStorableSecret(value: string): boolean {
  return !value.startsWith("f0enc:") && !/[\r\n]/.test(value);
}

// ---------------------------------------------------------------------------
// Alert-channel configs: only the secret fields are sealed, one by one.

export const CHANNEL_SECRET_FIELDS = ["secret", "smtp_pass", "password"] as const;

const channelAad = (channelId: string, field: string) => aadFor("alert_channels", `config.${field}`, channelId);

/** `config` with `fn` applied to each secret field that is a non-empty string. */
function mapSecretFields(
  config: Record<string, unknown>,
  fn: (value: string, field: string) => string,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...config };
  for (const field of CHANNEL_SECRET_FIELDS) {
    const value = out[field];
    if (typeof value === "string" && value !== "") out[field] = fn(value, field);
  }
  return out;
}

/** A copy of `config` with each non-empty secret field sealed for channel `channelId`. */
export function sealChannelConfig(
  sealer: Sealer,
  channelId: string,
  config: Record<string, unknown>,
): Record<string, unknown> {
  return mapSecretFields(config, (value, field) => sealer.seal(value, channelAad(channelId, field)));
}

/** A copy of `config` with each secret field opened. Throws SealError when one does not open. */
export function openChannelConfig(
  sealer: Sealer,
  channelId: string,
  config: Record<string, unknown>,
): Record<string, unknown> {
  return mapSecretFields(config, (value, field) => sealer.open(value, channelAad(channelId, field)));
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

/** A text column sealed whole, with additional data `<table>.<column>:<row id>`. */
function textColumn(spec: {
  table: string;
  column: string;
  rows: (tx: DbOrTx) => { id: string; value: string }[];
  write: (tx: DbOrTx, id: string, value: string) => void;
}): SealedColumn {
  return {
    name: `${spec.table}.${spec.column}`,
    sealPlaintext(tx, sealer, unreadable) {
      let sealed = 0;
      for (const { id, value } of spec.rows(tx)) {
        const aad = aadFor(spec.table, spec.column, id);
        if (value.startsWith(SEALED_PREFIX)) {
          if (!opens(sealer, value, aad)) unreadable({ table: spec.table, column: spec.column, rowId: id });
          continue;
        }
        spec.write(tx, id, sealer.seal(value, aad));
        sealed += 1;
      }
      return sealed;
    },
  };
}

const channelConfigColumn: SealedColumn = {
  name: "alert_channels.config",
  sealPlaintext(tx, sealer, unreadable) {
    let sealed = 0;
    const rows = tx.select({ id: alertChannels.id, config: alertChannels.config }).from(alertChannels).all();
    for (const { id, config } of rows) {
      if (config === null || typeof config !== "object" || Array.isArray(config)) continue;
      const stored = config as Record<string, unknown>;
      const plaintext: Record<string, unknown> = {};
      for (const field of CHANNEL_SECRET_FIELDS) {
        const value = stored[field];
        if (typeof value !== "string" || value === "") continue;
        if (!value.startsWith(SEALED_PREFIX)) plaintext[field] = value;
        else if (!opens(sealer, value, channelAad(id, field))) {
          unreadable({ table: "alert_channels", column: `config.${field}`, rowId: id });
        }
      }
      if (Object.keys(plaintext).length === 0) continue;
      // Only the plaintext fields go through the sealer; sealed ones stay as stored.
      const next = { ...stored, ...sealChannelConfig(sealer, id, plaintext) };
      tx.update(alertChannels).set({ config: next }).where(eq(alertChannels.id, id)).run();
      sealed += 1;
    }
    return sealed;
  },
};

/** Every sealed column. Task 7 adds the vault's. */
export const SEALED_COLUMNS: SealedColumn[] = [
  textColumn({
    table: "release_keys",
    column: "private_key",
    rows: (tx) => tx.select({ id: releaseKeys.id, value: releaseKeys.privateKey }).from(releaseKeys).all(),
    write: (tx, id, value) => tx.update(releaseKeys).set({ privateKey: value }).where(eq(releaseKeys.id, id)).run(),
  }),
  textColumn({
    table: "code_signing_certs",
    column: "pfx",
    rows: (tx) => tx.select({ id: codeSigningCerts.id, value: codeSigningCerts.pfx }).from(codeSigningCerts).all(),
    write: (tx, id, value) => tx.update(codeSigningCerts).set({ pfx: value }).where(eq(codeSigningCerts.id, id)).run(),
  }),
  textColumn({
    table: "code_signing_certs",
    column: "passphrase",
    rows: (tx) =>
      tx.select({ id: codeSigningCerts.id, value: codeSigningCerts.passphrase }).from(codeSigningCerts).all(),
    write: (tx, id, value) =>
      tx.update(codeSigningCerts).set({ passphrase: value }).where(eq(codeSigningCerts.id, id)).run(),
  }),
  channelConfigColumn,
];

// ---------------------------------------------------------------------------
// Start-up rule 2

/**
 * Seal what is still plaintext in each column, one transaction per column.
 * Does nothing in plaintext mode. Idempotent: a second run seals nothing
 * and writes no row.
 *
 * When any value was sealed, writes one `system.secrets_sealed` audit row
 * whose detail is the counts of the columns committed so far, also when a
 * later column throws (outcome `error`, and the error is rethrown), so what
 * was sealed is always recorded.
 *
 * A stored value that carries the sealed prefix but does not open is left
 * as it is and reported through `warn`, one line per column naming the
 * table, column, count and row ids, never a value.
 */
export function sealAllPlaintext(
  db: Db,
  sealer: Sealer,
  columns: SealedColumn[],
  now: Date,
  warn: (message: string) => void = (message) => console.warn(message),
): Record<string, number> {
  if (sealer.mode === "plaintext") return {};
  const counts: Record<string, number> = {};
  const record = (outcome: "ok" | "error") => {
    if (!Object.values(counts).some((n) => n > 0)) return;
    recordAudit(db, { actor: SYSTEM_ACTOR, action: "system.secrets_sealed", outcome, detail: { ...counts } }, now);
  };
  try {
    for (const column of columns) {
      const unreadable = new Map<string, string[]>();
      counts[column.name] = db.transaction((tx) =>
        column.sealPlaintext(tx, sealer, ({ table, column: col, rowId }) => {
          const where = `${table}.${col}`;
          unreadable.set(where, [...(unreadable.get(where) ?? []), rowId]);
        }),
      );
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
