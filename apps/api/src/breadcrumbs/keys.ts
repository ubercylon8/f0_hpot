/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHmac, hkdfSync, randomBytes } from "node:crypto";
import { eq } from "drizzle-orm";
import { StartupError } from "../auth.js";
import type { DbOrTx } from "../alerts/outbox.js";
import { pipelineState } from "../db/schema.js";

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
 * BREADCRUMB_KEY_STATE, made on first use; the first start with a master
 * key deletes it (store.ts, rekeyBreadcrumbs). The key id names the key
 * without revealing it: "m:" or "p:" and 8 bytes of HKDF output under
 * another label.
 *
 * This module holds key material only; the rows, and the start-up rekey
 * that moves them to the current key, are store.ts's. Nothing here logs a
 * key, and a BreadcrumbKey's bytes are not enumerable, so neither JSON nor
 * a logger's serialiser nor util.inspect shows them.
 */

export interface BreadcrumbKey {
  readonly id: string;
  /** Not enumerable: left out of JSON, object spread and inspection. */
  readonly key: Buffer;
}

/** `pipeline_state` key, plaintext mode only: base64 of the 32 random bytes. */
export const BREADCRUMB_KEY_STATE = "breadcrumbs:hmac_key";

const KEY_INFO = "breadcrumb-password-hmac/v1";
const ID_INFO = "breadcrumb-password-hmac-id/v1";
const KEY_BYTES = 32;
const ID_BYTES = 8;

const hkdf = (ikm: Buffer, info: string, length: number): Buffer =>
  Buffer.from(hkdfSync("sha256", ikm, Buffer.alloc(0), info, length));

function makeKey(prefix: "m" | "p", key: Buffer, idSource: Buffer): BreadcrumbKey {
  const out = { id: `${prefix}:${hkdf(idSource, ID_INFO, ID_BYTES).toString("hex")}` };
  Object.defineProperty(out, "key", { value: key, enumerable: false });
  return Object.freeze(out) as BreadcrumbKey;
}

/** Whether `key` is derived from a master key (and not plaintext mode's random key). */
export const isMasterDerived = (key: BreadcrumbKey): boolean => key.id.startsWith("m:");

/**
 * The current HMAC key: derived from `master` when there is one; otherwise
 * the random key in `pipeline_state`, made (and stored) on first use. A
 * stored value that is not canonical base64 of 32 bytes is a StartupError
 * naming the row, and the row is left as it is.
 */
export function loadBreadcrumbKey(db: DbOrTx, master: Buffer | null, now: Date): BreadcrumbKey {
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
