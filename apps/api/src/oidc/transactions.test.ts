/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { expect, it } from "vitest";
import { createDb, migrate } from "../db/index.js";
import { clearedTxCookie, openTransaction, safeReturnTo, takeTransaction, txCookie } from "./transactions.js";

const tx = { purpose: "sign_in", state: "state", nonce: "nonce", verifier: "v".repeat(43),
  sessionIdHash: null, returnTo: "/" } as const;

it("allows only a single leading slash and a bounded same-origin path", () => {
  for (const bad of ["//evil.example.com", "/\\evil.example.com", "https://evil.example.com",
    "/" + "x".repeat(5000), 42, "/\n/evil.example.com"]) expect(safeReturnTo(bad)).toBe("/");
  for (const ok of ["/", "/incidents?x=1#y", "/" + "x".repeat(511)]) expect(safeReturnTo(ok)).toBe(ok);
});

it("keeps the verifier only in a single-use cookie and evicts the oldest transaction", () => {
  const db = createDb(":memory:");
  migrate(db);
  const first = openTransaction(db, tx, 0, 2);
  const second = openTransaction(db, tx, 1, 2);
  const third = openTransaction(db, tx, 2, 2);
  expect(second.split(".")[0]).toMatch(/^[\w-]{43}$/);
  expect(second.split(".")[1]).toBe(tx.verifier);
  const rows = db.all("SELECT * FROM oidc_transactions");
  expect(rows).toHaveLength(2);
  expect(JSON.stringify(rows)).not.toContain(tx.verifier);
  expect(JSON.stringify(rows)).not.toContain(second.split(".")[0]);
  for (const bad of [first, "bad", ".v", second.split(".")[0] + ".", second + "x".repeat(512)]) {
    expect(takeTransaction(db, bad, 3)).toBeNull();
  }
  expect(takeTransaction(db, second, 3)).toEqual(tx);
  expect(takeTransaction(db, second, 4)).toBeNull();
  expect(takeTransaction(db, third, 600002)).toBeNull();
  openTransaction(db, tx, 600003);
  openTransaction(db, tx, 1200003);
  expect(db.all("SELECT * FROM oidc_transactions")).toHaveLength(1);
});

it("limits the Lax cookie to OIDC", () => {
  const attrs = "; HttpOnly; SameSite=Lax; Path=/api/v1/auth/oidc; Max-Age=";
  expect(txCookie("v", false)).toBe("f0_oidc_tx=v" + attrs + "600");
  expect(txCookie("v", true)).toBe("f0_oidc_tx=v" + attrs + "600; Secure");
  expect(clearedTxCookie(true)).toBe("f0_oidc_tx=" + attrs + "0; Secure");
});
