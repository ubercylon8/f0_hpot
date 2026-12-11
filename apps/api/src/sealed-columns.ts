/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { DbOrTx } from "./alerts/outbox.js";
import { recordAudit, SYSTEM_ACTOR } from "./audit.js";
import type { Db } from "./db/index.js";
import type { Sealer } from "./sealing.js";

/**
 * The stored columns that hold secrets (spec §4.4, "What is sealed"), and
 * start-up rule 2: with a master key, every value in them that is still
 * plaintext is sealed.
 */

export interface SealedColumn {
  /** The key this column's count has in sealAllPlaintext's result and audit row. */
  name: string;
  /** Seal this column's plaintext values through `tx`; returns the rows changed. */
  sealPlaintext(tx: DbOrTx, sealer: Sealer): number;
}

/** Every sealed column. Tasks 6 and 7 add the entries. */
export const SEALED_COLUMNS: SealedColumn[] = [];

/**
 * Seal what is still plaintext in each column, one transaction per column.
 * Does nothing in plaintext mode. When any value was sealed, writes one
 * `system.secrets_sealed` audit row whose detail is the counts. Idempotent:
 * a second run seals nothing and writes no row.
 */
export function sealAllPlaintext(db: Db, sealer: Sealer, columns: SealedColumn[], now: Date): Record<string, number> {
  if (sealer.mode === "plaintext") return {};
  const counts: Record<string, number> = {};
  for (const column of columns) {
    counts[column.name] = db.transaction((tx) => column.sealPlaintext(tx, sealer));
  }
  if (Object.values(counts).some((n) => n > 0)) {
    recordAudit(db, { actor: SYSTEM_ACTOR, action: "system.secrets_sealed", outcome: "ok", detail: counts }, now);
  }
  return counts;
}
