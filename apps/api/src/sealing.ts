/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { asc, eq } from "drizzle-orm";
import type { SecretsAtRest } from "@f0/deception-shared";
import { recordAudit, SYSTEM_ACTOR } from "./audit.js";
import { StartupError } from "./auth.js";
import type { Db } from "./db/index.js";
import { dataKeys, pipelineState } from "./db/schema.js";
import { newId } from "./ids.js";

/**
 * Envelope encryption of stored secrets (spec §4.4).
 *
 * The master key (F0_MASTER_KEY or F0_MASTER_KEY_FILE) never enters the
 * database. It wraps random 32-byte data keys, stored in `data_keys`; values
 * are sealed under a data key:
 *
 *   f0enc:v1:<data key id>:<nonce>:<ciphertext and tag>    (base64url parts)
 *
 * AES-256-GCM with a fresh random 96-bit nonce per seal and a 128-bit tag.
 * The additional data is `<table>.<column>:<row id>` (aadFor), bound on seal
 * and on open, so a sealed value cannot be moved to another row or column.
 * A data key is wrapped the same way under the master key with additional
 * data `data_keys.wrapped:<id>`.
 *
 * Unwrapped data keys live only in this process's memory. No error, log line
 * or audit row holds a key, a plaintext or a ciphertext: messages name a
 * variable, a table, a column or a row id, never a value.
 */

export const SEALED_PREFIX = "f0enc:v1:";

/**
 * `pipeline_state` key set while plaintext that must not stay on disk may
 * still be in the database file: what an earlier version stored and then
 * deleted or replaced (it wrote without secure_delete), or the plaintext a
 * sealing pass has just replaced. Only a VACUUM removes it. Set with the
 * first data key (initSealing), by a sealing batch and by the vault's
 * backfill (markScrubPending in sealed-columns.ts); cleared once
 * scrubIfPending there has compacted the file.
 */
export const SCRUB_PENDING_KEY = "sealing:scrub_pending";

export class SealError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SealError";
  }
}

export interface Sealer {
  readonly mode: SecretsAtRest;
  /** Plaintext mode: returns its input. */
  seal(plaintext: string, aad: string): string;
  /** A value without SEALED_PREFIX is returned as it is. */
  open(stored: string, aad: string): string;
}

export const aadFor = (table: string, column: string, rowId: string) => `${table}.${column}:${rowId}`;

const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const ALGORITHM = "aes-256-gcm";

// ---------------------------------------------------------------------------
// Master keys

/** An environment variable's value, with an empty one counted as unset. */
function envValue(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const v = env[name];
  return v === undefined || v === "" ? undefined : v;
}

/** 32 bytes from canonical base64 (surrounding whitespace ignored), or StartupError naming `source`. */
function parseKey(raw: string, source: string, verb: "be" | "hold"): Buffer {
  const text = raw.trim();
  const key = Buffer.from(text, "base64");
  // Buffer.from skips characters outside the alphabet and ignores padding
  // bits; re-encoding refuses anything but the one canonical spelling.
  if (key.length !== KEY_BYTES || key.toString("base64") !== text) {
    throw new StartupError(`${source} must ${verb} 32 bytes, base64 encoded (generate one with: openssl rand -base64 32).`);
  }
  return key;
}

/**
 * The master keys from the environment. `current` comes from F0_MASTER_KEY
 * or from the file F0_MASTER_KEY_FILE names (never both); `old` from
 * F0_MASTER_KEY_OLD. Throws StartupError naming the variable at fault.
 */
export function loadMasterKeys(env: NodeJS.ProcessEnv): { current: Buffer | null; old: Buffer | null } {
  const inline = envValue(env, "F0_MASTER_KEY");
  const file = envValue(env, "F0_MASTER_KEY_FILE");
  if (inline !== undefined && file !== undefined) {
    throw new StartupError("F0_MASTER_KEY and F0_MASTER_KEY_FILE are both set. Set one of them.");
  }
  let current: Buffer | null = null;
  if (inline !== undefined) current = parseKey(inline, "F0_MASTER_KEY", "be");
  if (file !== undefined) {
    let content: string;
    try {
      content = readFileSync(file, "utf8");
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      throw new StartupError(`F0_MASTER_KEY_FILE names a file that cannot be read${code ? ` (${code})` : ""}.`);
    }
    current = parseKey(content, "F0_MASTER_KEY_FILE", "hold");
  }
  const oldValue = envValue(env, "F0_MASTER_KEY_OLD");
  const old = oldValue === undefined ? null : parseKey(oldValue, "F0_MASTER_KEY_OLD", "be");
  return { current, old };
}

// ---------------------------------------------------------------------------
// AES-256-GCM

/** `<nonce>:<ciphertext and tag>`, base64url, under a fresh random nonce. */
function encrypt(key: Buffer, plaintext: Buffer, aad: string): string {
  const nonce = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv(ALGORITHM, key, nonce, { authTagLength: TAG_BYTES });
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return `${nonce.toString("base64url")}:${ciphertext.toString("base64url")}`;
}

/** Bytes from canonical, unpadded base64url, or null. */
function fromBase64url(part: string): Buffer | null {
  if (!/^[A-Za-z0-9_-]+$/.test(part)) return null;
  const bytes = Buffer.from(part, "base64url");
  return bytes.toString("base64url") === part ? bytes : null;
}

/**
 * The plaintext of `<nonce>:<ciphertext and tag>`, or null when it is
 * malformed or does not authenticate under `key` and `aad`. Nothing is
 * returned before the tag has been checked.
 */
function decrypt(key: Buffer, nonceText: string, sealedText: string, aad: string): Buffer | null {
  const nonce = fromBase64url(nonceText);
  const sealed = fromBase64url(sealedText);
  if (!nonce || nonce.length !== NONCE_BYTES || !sealed || sealed.length < TAG_BYTES) return null;
  try {
    const decipher = createDecipheriv(ALGORITHM, key, nonce, { authTagLength: TAG_BYTES });
    decipher.setAAD(Buffer.from(aad, "utf8"));
    decipher.setAuthTag(sealed.subarray(sealed.length - TAG_BYTES));
    const head = decipher.update(sealed.subarray(0, sealed.length - TAG_BYTES));
    const tail = decipher.final(); // throws unless the tag authenticates
    return Buffer.concat([head, tail]);
  } catch {
    return null;
  }
}

/** Split `a:b` into exactly two parts. */
function twoParts(s: string): [string, string] | null {
  const parts = s.split(":");
  if (parts.length !== 2) return null;
  const [a, b] = parts;
  return a === undefined || b === undefined ? null : [a, b];
}

// ---------------------------------------------------------------------------
// Data keys

const wrapAad = (id: string) => aadFor("data_keys", "wrapped", id);

function wrapDataKey(master: Buffer, id: string, dataKey: Buffer): string {
  return encrypt(master, dataKey, wrapAad(id));
}

function unwrapDataKey(master: Buffer, id: string, wrapped: string): Buffer | null {
  const parts = twoParts(wrapped);
  if (!parts) return null;
  const key = decrypt(master, parts[0], parts[1], wrapAad(id));
  return key && key.length === KEY_BYTES ? key : null;
}

// ---------------------------------------------------------------------------
// Sealers

const plaintextSealer: Sealer = Object.freeze({
  mode: "plaintext" as const,
  seal: (plaintext: string) => plaintext,
  open: (stored: string, aad: string) => {
    if (!stored.startsWith(SEALED_PREFIX)) return stored;
    throw new SealError(`The sealed value for ${aad} cannot be opened: no master key is configured.`);
  },
});

/** A sealer over unwrapped data keys; `newestId` seals, the id a value names opens it. */
function encryptedSealer(keys: ReadonlyMap<string, Buffer>, newestId: string): Sealer {
  const newest = keys.get(newestId);
  if (!newest) throw new Error("the newest data key is not among the unwrapped keys");
  return Object.freeze({
    mode: "encrypted" as const,
    seal(plaintext: string, aad: string): string {
      return `${SEALED_PREFIX}${newestId}:${encrypt(newest, Buffer.from(plaintext, "utf8"), aad)}`;
    },
    open(stored: string, aad: string): string {
      if (!stored.startsWith(SEALED_PREFIX)) return stored;
      const parts = stored.slice(SEALED_PREFIX.length).split(":");
      if (parts.length !== 3) throw new SealError(`The sealed value for ${aad} is malformed.`);
      const [id, nonce, sealed] = parts as [string, string, string];
      const key = keys.get(id);
      if (!key) throw new SealError(`The sealed value for ${aad} names a data key this database does not hold.`);
      const plaintext = decrypt(key, nonce, sealed, aad);
      if (!plaintext) {
        throw new SealError(`The sealed value for ${aad} does not open: it is damaged or belongs to another row or column.`);
      }
      return plaintext.toString("utf8");
    },
  });
}

/**
 * Apply the start-up rules (spec §4.4) and return the sealer the API uses.
 *
 * 1. A master key and no data key: create one, and in the same transaction
 *    set SCRUB_PENDING_KEY. This is the first start with a master key, and
 *    whatever the database held before was written in plaintext: values
 *    that were deleted since are in no row for rule 2 to seal, yet may
 *    still be in the file. The marker makes the start compact it once.
 * 3. Data keys and no master key, or a master key (and old key) that does
 *    not unwrap every one of them: StartupError, before any row is written.
 * 4. No master key and no data keys: plaintext mode, and one
 *    `system.plaintext_mode` audit row per start.
 * Rotation: a data key only F0_MASTER_KEY_OLD unwraps is re-wrapped under
 * F0_MASTER_KEY, all in one transaction with one `system.master_key_rotated`
 * row. Values are not re-encrypted.
 *
 * Rule 2 (seal what is still plaintext) is sealAllPlaintext in sealed-columns.ts.
 */
export function initSealing(
  db: Db,
  env: NodeJS.ProcessEnv,
  now: Date,
  /** What loadMasterKeys(env) returns, for a caller that has read it already (server.ts reads it once). */
  masterKeys: { current: Buffer | null; old: Buffer | null } = loadMasterKeys(env),
): Sealer {
  const { current, old } = masterKeys;
  const rows = db.select().from(dataKeys).orderBy(asc(dataKeys.createdAt), asc(dataKeys.id)).all();

  if (!current) {
    if (rows.length > 0) {
      throw new StartupError(
        "This database holds encrypted secrets but F0_MASTER_KEY is not set. " +
          "Set F0_MASTER_KEY or F0_MASTER_KEY_FILE to the key it was encrypted with.",
      );
    }
    recordAudit(db, { actor: SYSTEM_ACTOR, action: "system.plaintext_mode", outcome: "ok" }, now);
    return plaintextSealer;
  }

  if (rows.length === 0) {
    const id = newId("dk");
    const dataKey = randomBytes(KEY_BYTES);
    const at = now.toISOString();
    db.transaction((tx) => {
      tx.insert(dataKeys).values({ id, wrapped: wrapDataKey(current, id, dataKey), createdAt: at }).run();
      tx.insert(pipelineState).values({ key: SCRUB_PENDING_KEY, value: true, updatedAt: at }).onConflictDoNothing().run();
    });
    return encryptedSealer(new Map([[id, dataKey]]), id);
  }

  // Unwrap every row before writing anything.
  const keys = new Map<string, Buffer>();
  const rewrap: { id: string; dataKey: Buffer }[] = [];
  for (const row of rows) {
    let dataKey = unwrapDataKey(current, row.id, row.wrapped);
    if (!dataKey && old) {
      dataKey = unwrapDataKey(old, row.id, row.wrapped);
      if (dataKey) rewrap.push({ id: row.id, dataKey });
    }
    if (!dataKey) {
      throw new StartupError(
        "F0_MASTER_KEY does not open this database's data key. " +
          "If you are rotating, start once with the previous key in F0_MASTER_KEY_OLD.",
      );
    }
    keys.set(row.id, dataKey);
  }

  if (rewrap.length > 0) {
    db.transaction((tx) => {
      for (const { id, dataKey } of rewrap) {
        tx.update(dataKeys).set({ wrapped: wrapDataKey(current, id, dataKey) }).where(eq(dataKeys.id, id)).run();
      }
      recordAudit(
        tx,
        { actor: SYSTEM_ACTOR, action: "system.master_key_rotated", outcome: "ok", detail: { dataKeys: rewrap.length } },
        now,
      );
    });
  }

  const newest = rows[rows.length - 1];
  if (!newest) throw new Error("unreachable: rows is not empty");
  return encryptedSealer(keys, newest.id);
}
