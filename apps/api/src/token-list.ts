/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, count, desc, eq, inArray, sql, type SQL } from "drizzle-orm";
import {
  CLOUD_TOKEN_PROVIDER,
  TOKEN_LIST_LEGACY_CAP,
  isReviewDue,
  type CloudDecoyStatus,
  type TokenListPage,
  type TokenListQuery,
  type TokenListRow,
} from "@f0/deception-shared";
import { isCloudTokenType } from "@f0/deception-tokens-core";
import { cloudStatuses } from "./cloud/store.js";
import type { Db } from "./db/index.js";
import { incidents, storedTags, tokens } from "./db/schema.js";
import { decodeCursor, encodeCursor } from "./paging.js";

/** The token list (GET /api/v1/tokens) and a token's organising metadata. */

type TokenRow = typeof tokens.$inferSelect;

/** A list position GET /api/v1/tokens did not give (decodeCursor refused it). */
export class BadCursorError extends Error {
  constructor() {
    super("this list position is not one the API gave; start from the first page");
    this.name = "BadCursorError";
  }
}

/** A token's tags as stored (defined beside the column that reads through it). */
export { storedTags };

/**
 * The metadata fields every token answer carries. A token is due for review
 * when it is active and its review date has been reached (the same tokens
 * `review=due` lists).
 */
export function tokenMetaOf(
  row: TokenRow,
  now: number,
): { tags: string[]; owner: string | null; placement: string | null; reviewAt: string | null; reviewDue: boolean } {
  return {
    tags: storedTags(row.tags),
    owner: row.owner,
    placement: row.placement,
    reviewAt: row.reviewAt,
    reviewDue: row.status === "active" && isReviewDue(row.reviewAt, now),
  };
}

/**
 * A token's cloud decoy as its answers carry it: for the two cloud types its
 * stored status (`stored`), or not armed when it has none yet (no module
 * fetched, no key pasted back); null for every other type. No secret.
 */
export function cloudOf(type: string, stored: CloudDecoyStatus | null): CloudDecoyStatus | null {
  if (!isCloudTokenType(type)) return null;
  return stored ?? { provider: CLOUD_TOKEN_PROVIDER[type], state: "not_armed", keyId: null, armedAt: null, breadcrumbId: null };
}

/**
 * Incidents per token of the tokens `ids` names, from one grouped statement
 * on incidents_token_idx (none: an empty map, no statement). A token with
 * no incident has no entry. Its cost is the listed tokens' incidents, never
 * every incident.
 */
export function hitCounts(db: Db, ids: readonly string[]): Map<string, number> {
  if (ids.length === 0) return new Map();
  const rows = db
    .select({ tokenId: incidents.tokenId, hits: count() })
    .from(incidents)
    .where(inArray(incidents.tokenId, [...ids]))
    .groupBy(incidents.tokenId)
    .all();
  return new Map(rows.map((r) => [r.tokenId, r.hits]));
}

function listRows(db: Db, rows: readonly TokenRow[], hits: Map<string, number>, now: number): TokenListRow[] {
  const cloud = rows.some((r) => isCloudTokenType(r.type)) ? cloudStatuses(db) : new Map<string, CloudDecoyStatus>();
  return rows.map((row) => ({
    id: row.id,
    type: row.type as TokenListRow["type"],
    memo: row.memo,
    status: row.status as TokenListRow["status"],
    config: row.config as Record<string, unknown>,
    createdAt: row.createdAt,
    hitCount: hits.get(row.id) ?? 0,
    cloud: cloudOf(row.type, cloud.get(row.id) ?? null),
    ...tokenMetaOf(row, now),
  }));
}

/**
 * `text` as a LIKE pattern matching it anywhere, its `%`, `_` and `\`
 * escaped (with ESCAPE '\'): every list's `q` (tokens, incidents, groups).
 */
export function containsPattern(text: string): string {
  return `%${text.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
}

/** The query's filters, ANDed (the cursor is not one of them). */
function filtersOf(query: TokenListQuery, now: number): SQL[] {
  const where: SQL[] = [];
  if (query.types.length > 0) where.push(inArray(tokens.type, query.types));
  if (query.status !== undefined) where.push(eq(tokens.status, query.status));
  // A stored value that is not a JSON array reads as no tags here too, as
  // in storedTags: json_each would throw on text that is not JSON and walk
  // an object's values. CASE evaluates only the branch it takes.
  const storedArray = sql`CASE WHEN json_valid(${tokens.tags}) THEN (CASE WHEN json_type(${tokens.tags}) = 'array' THEN ${tokens.tags} ELSE '[]' END) ELSE '[]' END`;
  for (const tag of query.tags) {
    where.push(sql`EXISTS (SELECT 1 FROM json_each(${storedArray}) WHERE value = ${tag})`);
  }
  // NOCASE folds ASCII letters only, as the filter promises.
  if (query.owner !== undefined) where.push(sql`${tokens.owner} = ${query.owner} COLLATE NOCASE`);
  if (query.q !== undefined) {
    const p = containsPattern(query.q);
    // A directory account is shown by its account name, so it is found by
    // it too. CASE, as for the tags: json_extract throws on text that is
    // not JSON, and no other type's config is read.
    const accountName = sql`CASE WHEN ${tokens.type} = 'ad_account' AND json_valid(${tokens.config}) THEN json_extract(${tokens.config}, '$.sam_account_name') END`;
    where.push(
      sql`(${tokens.id} LIKE ${p} ESCAPE '\\' OR ${tokens.memo} LIKE ${p} ESCAPE '\\' OR ${tokens.owner} LIKE ${p} ESCAPE '\\' OR ${tokens.placement} LIKE ${p} ESCAPE '\\' OR ${accountName} LIKE ${p} ESCAPE '\\')`,
    );
  }
  if (query.review === "due") {
    // Stored review dates are UTC ISO (reviewAtSchema): they compare as text.
    where.push(eq(tokens.status, "active"), sql`${tokens.reviewAt} <= ${new Date(now).toISOString()}`);
  }
  return where;
}

/**
 * One page of the token list under the query's filters, newest first
 * (created_at, then id, descending), with `total` the count under the
 * filters and hit counts for the page's tokens from one statement. Throws
 * BadCursorError for a cursor decodeCursor refuses.
 */
export function listTokensPage(db: Db, query: TokenListQuery, now: number): TokenListPage {
  const filters = filtersOf(query, now);
  const conditions = [...filters];
  if (query.cursor !== undefined) {
    const after = decodeCursor(query.cursor);
    if (after === null) throw new BadCursorError();
    conditions.push(sql`(${tokens.createdAt}, ${tokens.id}) < (${after.at}, ${after.id})`);
  }
  const rows = db
    .select()
    .from(tokens)
    .where(and(...conditions))
    .orderBy(desc(tokens.createdAt), desc(tokens.id))
    .limit(query.limit + 1)
    .all();
  const page = rows.slice(0, query.limit);
  const last = page[page.length - 1];
  const total = db.select({ n: count() }).from(tokens).where(and(...filters)).get()?.n ?? 0;
  return {
    tokens: listRows(db, page, hitCounts(db, page.map((r) => r.id)), now),
    nextCursor: rows.length > query.limit && last !== undefined ? encodeCursor(last.createdAt, last.id) : null,
    total,
  };
}

/**
 * The parameterless list older consoles and MCP read: the newest
 * TOKEN_LIST_LEGACY_CAP tokens, `total` every token, hit counts from one
 * grouped statement over the incidents of the tokens listed (by
 * incidents_token_idx), not of every token.
 */
export function listTokensLegacy(db: Db, now: number): { rows: TokenListRow[]; total: number } {
  const rows = db
    .select()
    .from(tokens)
    .orderBy(desc(tokens.createdAt), desc(tokens.id))
    .limit(TOKEN_LIST_LEGACY_CAP)
    .all();
  const total = db.select({ n: count() }).from(tokens).get()?.n ?? 0;
  return { rows: listRows(db, rows, hitCounts(db, rows.map((r) => r.id)), now), total };
}
