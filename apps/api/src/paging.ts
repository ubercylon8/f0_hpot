/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Keyset paging: a list position is the (time, id) of the last row a page
 * held, carried as an opaque cursor. The next page starts strictly after it
 * in (time DESC, id DESC) order, so rows sharing one time are neither
 * skipped nor repeated across a page edge.
 */

const CURSOR_ID = /^[a-z0-9_]{1,64}$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;

/** The cursor for the position after the row (`at`, `id`): base64url of `<at>\n<id>`. */
export function encodeCursor(at: string, id: string): string {
  return Buffer.from(`${at}\n${id}`, "utf8").toString("base64url");
}

/**
 * The position a cursor names, or null when it is not one encodeCursor
 * could have given: `at` must parse as a date and `id` be 1 to 64 of
 * a-z 0-9 _.
 */
export function decodeCursor(cursor: string): { at: string; id: string } | null {
  if (!BASE64URL.test(cursor)) return null;
  const text = Buffer.from(cursor, "base64url").toString("utf8");
  const nl = text.indexOf("\n");
  if (nl < 0) return null;
  const at = text.slice(0, nl);
  const id = text.slice(nl + 1);
  if (Number.isNaN(Date.parse(at)) || !CURSOR_ID.test(id)) return null;
  return { at, id };
}
