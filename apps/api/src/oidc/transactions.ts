/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHash, randomBytes } from "node:crypto";
import { eq, lte, sql } from "drizzle-orm";
import type { Db } from "../db/index.js";
import { oidcTransactions as rows } from "../db/schema.js";

export const OIDC_TX_COOKIE = "f0_oidc_tx";
export const OIDC_TX_TTL_MS = 600_000;
export const OIDC_TX_MAX = 10_000;

export function safeReturnTo(raw: unknown): string {
  return typeof raw === "string" && raw.length <= 512 && raw.startsWith("/") &&
    !raw.startsWith("//") && !/[\\\x00-\x1f\x7f]/.test(raw) ? raw : "/";
}

export interface Transaction {
  purpose: "sign_in" | "step_up";
  state: string;
  nonce: string;
  verifier: string;
  sessionIdHash: string | null;
  returnTo: string;
}

function hash(id: string): string {
  return createHash("sha256").update(id).digest("hex");
}

export function openTransaction(db: Db, tx: Transaction, now: number, limit = OIDC_TX_MAX): string {
  const id = randomBytes(32).toString("base64url");
  const createdAt = new Date(now).toISOString();
  const expiresAt = new Date(now + OIDC_TX_TTL_MS).toISOString();
  const { verifier, ...data } = tx;
  db.transaction(store => {
    store.delete(rows).where(lte(rows.expiresAt, createdAt)).run();
    store.run(sql`DELETE FROM oidc_transactions WHERE rowid IN (
      SELECT rowid FROM oidc_transactions ORDER BY created_at, rowid
      LIMIT (SELECT max(0, count(*) - ${limit} + 1) FROM oidc_transactions)
    )`);
    store.insert(rows).values({ ...data, idHash: hash(id), createdAt, expiresAt }).run();
  });
  return id + "." + verifier;
}

export function takeTransaction(db: Db, cookieValue: string, now: number): Transaction | null {
  if (cookieValue.length > 512) return null;
  const parts = /^([\w-]{43})\.([\w.~-]{43,128})$/.exec(cookieValue);
  if (!parts?.[1] || !parts[2]) return null;
  const row = db.delete(rows).where(eq(rows.idHash, hash(parts[1]))).returning().get();
  if (!row || !(Date.parse(row.expiresAt) > now)) return null;
  const { state, nonce, sessionIdHash, purpose, returnTo } = row;
  return { state, nonce, sessionIdHash, purpose, returnTo, verifier: parts[2] };
}

function cookie(value: string, secure: boolean, seconds: number): string {
  return `${OIDC_TX_COOKIE}=${value}; HttpOnly; SameSite=Lax; Path=/api/v1/auth/oidc; Max-Age=${seconds}` +
    (secure ? "; Secure" : "");
}

export function txCookie(value: string, secure: boolean): string {
  return cookie(value, secure, OIDC_TX_TTL_MS / 1000);
}

export function clearedTxCookie(secure: boolean): string {
  return cookie("", secure, 0);
}
