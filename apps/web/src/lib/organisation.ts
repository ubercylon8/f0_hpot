// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { z } from "zod";
import {
  isReviewDue,
  MAX_TOKEN_TAGS,
  normalizeTags,
  TOKEN_LIST_SEARCH_MAX,
  TOKEN_OWNER_MAX,
  tokenStatusSchema,
  tokenTagSchema,
  tokenTagsSchema,
  tokenTypeSchema,
} from "@f0/deception-shared";

/*
 * Words and values for organising tokens: tags as typed, the review date,
 * the token list's filters, and reading a paged list back as far as it was
 * shown.
 */

/** The most tags a channel's filter names (any of them routes an incident): the API's own limit. */
export { CHANNEL_FILTER_TAGS_MAX } from "@f0/deception-shared";

/**
 * Tags as an operator types them, separated by commas or spaces: each
 * folded to lower case and checked, then sorted and made unique, then at
 * most `max` (a token's 16, a channel filter's 32). The error is the
 * schema's own words; with one, no tags.
 */
export function parseTagInput(text: string, max: number = MAX_TOKEN_TAGS): { tags: string[]; error: string | null } {
  const words = text.split(/[\s,]+/).filter((w) => w !== "");
  const schema =
    max === MAX_TOKEN_TAGS
      ? tokenTagsSchema
      : z
          .array(tokenTagSchema)
          .max(max * 4)
          .transform(normalizeTags)
          .pipe(z.array(z.string()).max(max, `at most ${max} tags`));
  const parsed = schema.safeParse(words);
  if (parsed.success) return { tags: parsed.data, error: null };
  return { tags: [], error: parsed.error.issues[0]?.message ?? "these tags cannot be used" };
}

/** `YYYY-MM-DD` of an instant, in the browser's time zone. */
export function localDay(iso: string): string {
  const d = new Date(iso);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** The start of a picked day (`YYYY-MM-DD`, a date field's value) in the browser's time zone, as UTC ISO; null when it is not a day. */
export function dayToIso(day: string): string | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (!m) return null;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const at = new Date(y, mo - 1, d, 0, 0, 0, 0);
  if (at.getFullYear() !== y || at.getMonth() !== mo - 1 || at.getDate() !== d) return null;
  return at.toISOString();
}

/** "review due since 2027-01-15" from the instant of the date, "review on 2027-01-15" before it; null without a date. */
export function reviewLabel(reviewAt: string | null, now: number): { text: string; due: boolean } | null {
  if (reviewAt === null) return null;
  const due = isReviewDue(reviewAt, now);
  return { text: `${due ? "review due since" : "review on"} ${localDay(reviewAt)}`, due };
}

/** The token list's filters as the page holds them: `""` or `"all"` is no filter on type or status. */
export interface TokenFilters {
  type: string;
  status: string;
  /** Every one must match. */
  tags: string[];
  owner: string;
  /** Over id, memo, owner and placement. */
  q: string;
  reviewDue: boolean;
}

export const EMPTY_TOKEN_FILTERS: TokenFilters = {
  type: "all",
  status: "all",
  tags: [],
  owner: "",
  q: "",
  reviewDue: false,
};

const isSet = (v: string) => v !== "" && v !== "all";

/**
 * The filters as GET /api/v1/tokens names them (and the page's address
 * mirrors them): only what is set, the tags as a repeated `tag`.
 */
export function tokenFiltersToQuery(f: TokenFilters): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  if (isSet(f.type)) out["type"] = f.type;
  if (isSet(f.status)) out["status"] = f.status;
  // Cut to what the API accepts: an address is anyone's to write.
  if (f.tags.length > 0) out["tag"] = f.tags.slice(0, MAX_TOKEN_TAGS);
  const owner = f.owner.trim().slice(0, TOKEN_OWNER_MAX).trim();
  if (owner !== "") out["owner"] = owner;
  const q = f.q.trim().slice(0, TOKEN_LIST_SEARCH_MAX).trim();
  if (q !== "") out["q"] = q;
  if (f.reviewDue) out["review"] = "due";
  return out;
}

/**
 * The filters an address names, as far as the API accepts them: a tag,
 * type or status that is not one is left out, the tags cut to 16, the
 * owner and the search to their lengths.
 */
export function tokenFiltersFromParams(p: URLSearchParams): TokenFilters {
  const tags = p
    .getAll("tag")
    .map((t) => tokenTagSchema.safeParse(t))
    .flatMap((r) => (r.success ? [r.data] : []));
  const type = tokenTypeSchema.safeParse(p.get("type"));
  const status = tokenStatusSchema.safeParse(p.get("status"));
  return {
    type: type.success ? type.data : "all",
    status: status.success ? status.data : "all",
    tags: normalizeTags(tags).slice(0, MAX_TOKEN_TAGS),
    owner: (p.get("owner") ?? "").slice(0, TOKEN_OWNER_MAX),
    q: (p.get("q") ?? "").slice(0, TOKEN_LIST_SEARCH_MAX),
    reviewDue: p.get("review") === "due",
  };
}

/**
 * A selection cut to the rows still shown, so it never acts on a row a
 * refresh dropped; the same set when every one is still shown.
 */
export function keepShown(selected: ReadonlySet<string>, rows: readonly { id: string }[]): ReadonlySet<string> {
  const shown = new Set(rows.map((r) => r.id));
  return [...selected].every((id) => shown.has(id)) ? selected : new Set([...selected].filter((id) => shown.has(id)));
}

/**
 * A keyset-paged list read again from its start as far as `want` rows, in
 * pages of at most `maxLimit`, the last one cut so the list ends where the
 * shown one did (its cursor then goes on from there). Stops early at the
 * list's end. `last` is the last page read.
 */
export async function collectPages<T, P extends { nextCursor: string | null }>(
  fetchPage: (limit: number, cursor: string | null) => Promise<P>,
  itemsOf: (page: P) => readonly T[],
  want: number,
  maxLimit: number,
): Promise<{ items: T[]; nextCursor: string | null; last: P }> {
  const items: T[] = [];
  let cursor: string | null = null;
  for (;;) {
    const limit = Math.max(1, Math.min(maxLimit, want - items.length));
    const page: P = await fetchPage(limit, cursor);
    items.push(...itemsOf(page));
    cursor = page.nextCursor;
    if (cursor === null || items.length >= want) return { items, nextCursor: cursor, last: page };
  }
}
