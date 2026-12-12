/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHmac, hkdfSync, randomBytes } from "node:crypto";
import { and, asc, eq, gt, ne } from "drizzle-orm";
import { recordAudit, SYSTEM_ACTOR } from "../audit.js";
import { StartupError } from "../auth.js";
import type { Db } from "../db/index.js";
import { breadcrumbs, pipelineState } from "../db/schema.js";
import { markScrubPending } from "../sealed-columns.js";
import { aadFor, SealError, type Sealer } from "../sealing.js";

/**
 * The key a breadcrumb password is HMAC'd under, so that ingest can find the
 * breadcrumb a captured password came from with one indexed equality query
 * (store.ts, findBreadcrumbByPassword) instead of opening every sealed
 * password.
 *
 * With a master key the HMAC key is derived from it (HKDF-SHA256, empty
 * salt, info "breadcrumb-password-hmac/v1") and is never stored. Without
 * one (plaintext mode, where every secret is readable in the database
 * anyway) it is 32 random bytes kept in `pipeline_state` under
 * BREADCRUMB_KEY_STATE, made on first use. The key id names the key without
 * revealing it: "m:" or "p:" and 8 bytes of HKDF output under another label.
 *
 * Each row records the id of the key its HMAC was made with. When the key
 * changes (a master-key rotation, a plaintext install given a master key),
 * rekeyBreadcrumbs, run at every start before any route, opens each row's
 * sealed password and HMACs it again under the current key. A master key
 * that was removed never gets that far: initSealing refuses to start while
 * the database holds sealed values, and nothing is deleted.
 *
 * Nothing here logs or audits a password, an HMAC or a key: messages name
 * row ids and counts only, and a BreadcrumbKey's bytes are not enumerable,
 * so neither JSON nor a logger's serialiser nor util.inspect shows them.
 */

export interface BreadcrumbKey {
  readonly id: string;
  /** Not enumerable: left out of JSON, object spread and inspection. */
  readonly key: Buffer;
}

/** `pipeline_state` key, plaintext mode only: base64 of the 32 random bytes. */
export const BREADCRUMB_KEY_STATE = "breadcrumbs:hmac_key";

/** The most rows one rekey batch reads, and so changes, in one transaction. */
export const REKEY_BATCH_ROWS = 500;

const KEY_INFO = "breadcrumb-password-hmac/v1";
const ID_INFO = "breadcrumb-password-hmac-id/v1";
const KEY_BYTES = 32;
const ID_BYTES = 8;
/** At most this many row ids are named in one warning line; the result lists them all. */
const WARN_IDS = 100;

const hkdf = (ikm: Buffer, info: string, length: number): Buffer =>
  Buffer.from(hkdfSync("sha256", ikm, Buffer.alloc(0), info, length));

function makeKey(prefix: "m" | "p", key: Buffer, idSource: Buffer): BreadcrumbKey {
  const out = { id: `${prefix}:${hkdf(idSource, ID_INFO, ID_BYTES).toString("hex")}` };
  Object.defineProperty(out, "key", { value: key, enumerable: false });
  return Object.freeze(out) as BreadcrumbKey;
}

/**
 * The current HMAC key: derived from `master` when there is one; otherwise
 * the random key in `pipeline_state`, made (and stored) on first use. A
 * stored value that is not canonical base64 of 32 bytes is a StartupError
 * naming the row, and the row is left as it is.
 */
export function loadBreadcrumbKey(db: Db, master: Buffer | null, now: Date): BreadcrumbKey {
  if (master) return makeKey("m", hkdf(master, KEY_INFO, KEY_BYTES), master);
  db.insert(pipelineState)
    .values({ key: BREADCRUMB_KEY_STATE, value: randomBytes(KEY_BYTES).toString("base64"), updatedAt: now.toISOString() })
    .onConflictDoNothing()
    .run();
  const row = db
    .select({ value: pipelineState.value })
    .from(pipelineState)
    .where(eq(pipelineState.key, BREADCRUMB_KEY_STATE))
    .get();
  const text = typeof row?.value === "string" ? row.value : "";
  const key = Buffer.from(text, "base64");
  if (key.length !== KEY_BYTES || key.toString("base64") !== text) {
    throw new StartupError(
      `pipeline_state ${BREADCRUMB_KEY_STATE} does not hold 32 bytes in base64. Delete that row and start again: ` +
        "a new key is made, and every breadcrumb password (readable without a master key) is HMAC'd under it.",
    );
  }
  return makeKey("p", key, key);
}

/** HMAC-SHA256 of the password's UTF-8 bytes under `key`, in lower-case hex. */
export function passwordHmac(key: BreadcrumbKey, password: string): string {
  return createHmac("sha256", key.key).update(password, "utf8").digest("hex");
}

const isUniqueViolation = (err: unknown) =>
  err instanceof Error && (err as { code?: unknown }).code === "SQLITE_CONSTRAINT_UNIQUE";

interface RekeyBatch {
  read: number;
  rekeyed: number;
  /** Rows whose password does not open. */
  closed: string[];
  /** Rows whose new HMAC another row already has. */
  shared: string[];
  lastId: string | null;
}

/** Row ids for a log line: at most WARN_IDS, then how many more. */
function idList(ids: string[]): string {
  const shown = ids.slice(0, WARN_IDS).join(", ");
  return ids.length > WARN_IDS ? `${shown} and ${ids.length - WARN_IDS} more` : shown;
}

/**
 * HMAC again, under `key`, every row whose `hmac_key_id` is another key's.
 * Run at start, after initSealing and before any route is registered.
 *
 * Rows are read in id order in batches of REKEY_BATCH_ROWS, each batch in
 * its own transaction. An interrupted run keeps the batches it committed,
 * and the next start goes on with the rows still under another key (the
 * filter is the key id, so a converted row is never read again). It runs
 * before the server listens: measured at about 0.3 s for 10,000 rows, and
 * about 4 ms for 10,000 rows when there is nothing to do.
 *
 * A row whose password does not open (`sealer.open` throws SealError) is
 * left exactly as it is, under its old key id, so no password lookup under
 * the current key ever matches it; so is a row whose new HMAC another row
 * already has (two breadcrumbs would share a password: only a damaged or
 * hand-edited database gets there). Both are named by id in a warning, at
 * every start until they are dealt with, and returned in `unreadable`.
 *
 * When `key` is a master key's and no row is left under another key, the
 * plaintext-mode random key in `pipeline_state`, if any, is deleted and
 * SCRUB_PENDING_KEY is set, so the start-up scrub removes it from the file.
 *
 * One `system.breadcrumb_keys_rekeyed` audit row `{ rekeyed, unreadable }`
 * (counts) when a row was rekeyed, a row was left behind (outcome `error`)
 * or the random key was dropped. A throw from anything but the sealer's
 * SealError ends the run: the counts committed so far are audited with
 * outcome `error`, and the error is rethrown.
 */
export function rekeyBreadcrumbs(
  db: Db,
  sealer: Sealer,
  key: BreadcrumbKey,
  now: Date,
  log: { warn(m: string): void },
): { rekeyed: number; unreadable: string[] } {
  let rekeyed = 0;
  const closed: string[] = [];
  const shared: string[] = [];
  const record = (outcome: "ok" | "error") =>
    recordAudit(
      db,
      {
        actor: SYSTEM_ACTOR,
        action: "system.breadcrumb_keys_rekeyed",
        outcome,
        detail: { rekeyed, unreadable: closed.length + shared.length },
      },
      now,
    );

  let after: string | null = null;
  try {
    for (;;) {
      const from: string | null = after;
      const batch: RekeyBatch = db.transaction((tx): RekeyBatch => {
        const rows = tx
          .select({ id: breadcrumbs.id, password: breadcrumbs.password })
          .from(breadcrumbs)
          .where(and(ne(breadcrumbs.hmacKeyId, key.id), from === null ? undefined : gt(breadcrumbs.id, from)))
          .orderBy(asc(breadcrumbs.id))
          .limit(REKEY_BATCH_ROWS)
          .all();
        const result: RekeyBatch = { read: rows.length, rekeyed: 0, closed: [], shared: [], lastId: rows.at(-1)?.id ?? null };
        for (const row of rows) {
          let password: string;
          try {
            password = sealer.open(row.password, aadFor("breadcrumbs", "password", row.id));
          } catch (err) {
            if (!(err instanceof SealError)) throw err;
            result.closed.push(row.id);
            continue;
          }
          try {
            tx.update(breadcrumbs)
              .set({ passwordHmac: passwordHmac(key, password), hmacKeyId: key.id })
              .where(eq(breadcrumbs.id, row.id))
              .run();
          } catch (err) {
            if (!isUniqueViolation(err)) throw err;
            result.shared.push(row.id);
            continue;
          }
          result.rekeyed += 1;
        }
        return result;
      });
      rekeyed += batch.rekeyed;
      closed.push(...batch.closed);
      shared.push(...batch.shared);
      if (batch.read < REKEY_BATCH_ROWS || batch.lastId === null) break;
      after = batch.lastId;
    }
  } catch (err) {
    if (rekeyed > 0) {
      try {
        record("error");
      } catch {
        // The rekey's own error is the one to report.
      }
    }
    throw err;
  }

  let dropped = false;
  if (key.id.startsWith("m:") && closed.length === 0 && shared.length === 0) {
    dropped = db.transaction((tx) => {
      const gone = tx.delete(pipelineState).where(eq(pipelineState.key, BREADCRUMB_KEY_STATE)).run();
      if (gone.changes === 0) return false;
      markScrubPending(tx, now);
      return true;
    });
  }

  if (closed.length > 0) {
    log.warn(
      `${closed.length} breadcrumb password(s) do not open: they are kept as they are, under the key they were ` +
        `HMAC'd with, and match no captured password until they open (rows: ${idList(closed)}).`,
    );
  }
  if (shared.length > 0) {
    log.warn(
      `${shared.length} breadcrumb(s) hold a password another breadcrumb already holds: they are kept under the key ` +
        `they were HMAC'd with and match no captured password (rows: ${idList(shared)}).`,
    );
  }
  const unreadable = [...closed, ...shared];
  if (rekeyed > 0 || dropped || unreadable.length > 0) record(unreadable.length > 0 ? "error" : "ok");
  return { rekeyed, unreadable };
}
