/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import { tokenCloudSchema, tokenIdSchema, tokenStatusSchema, tokenTypeSchema } from "./token.js";

/**
 * A token's organising metadata: tags, owner, placement and review date.
 * Placement and owner are the operator's own notes: they never reach a
 * generated artifact, the gateway or an alert payload.
 */

/** A tag: 1 to 32 of a-z 0-9 . _ -, starting with a letter or a digit. */
export const TOKEN_TAG_PATTERN = /^[a-z0-9][a-z0-9._-]{0,31}$/;
/** The most tags one token carries. */
export const MAX_TOKEN_TAGS = 16;
export const TOKEN_OWNER_MAX = 120;
export const TOKEN_PLACEMENT_MAX = 500;

/** One tag; folded to lower case before the check (`Finance` is `finance`). */
export const tokenTagSchema = z
  .string()
  .trim()
  .toLowerCase()
  .regex(TOKEN_TAG_PATTERN, "a tag is 1 to 32 of a-z 0-9 . _ -, starting with a letter or a digit");

/** Tags as stored: sorted by code unit, each once. */
export function normalizeTags(tags: readonly string[]): string[] {
  return [...new Set(tags)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/**
 * A token's tags as given: each folded and checked, then sorted and made
 * unique, then at most MAX_TOKEN_TAGS. More entries than that are taken
 * (up to 64) so a list that folds down to 16 passes.
 */
export const tokenTagsSchema = z
  .array(tokenTagSchema)
  .max(64)
  .transform(normalizeTags)
  .pipe(z.array(z.string()).max(MAX_TOKEN_TAGS, `at most ${MAX_TOKEN_TAGS} tags`));

const emptyToNull = (v: string): string | null => (v === "" ? null : v);

/** Who answers for the token; `""` clears it. */
export const tokenOwnerSchema = z.string().trim().max(TOKEN_OWNER_MAX).transform(emptyToNull);
/** Where and how the token was planted; `""` clears it. */
export const tokenPlacementSchema = z.string().trim().max(TOKEN_PLACEMENT_MAX).transform(emptyToNull);
/**
 * A time as given (any offset), kept as UTC ISO so stored times compare as
 * text. A time whose UTC form leaves the four-digit year (`+010000-…`, which
 * would sort before every real date) is refused.
 */
export const utcDatetimeSchema = z
  .string()
  .datetime({ offset: true })
  .transform((v) => new Date(v).toISOString())
  .refine((v) => /^\d{4}-/.test(v), "a date between the years 0000 and 9999");

/** When the token is due for review, as UTC ISO; a past date is taken (the token is due at once). */
export const reviewAtSchema = utcDatetimeSchema;

/** The metadata fields a token create (beside `type`, `memo`, `config`) or edit takes. */
export const tokenMetaInputSchema = z.object({
  tags: tokenTagsSchema.optional(),
  owner: tokenOwnerSchema.nullable().optional(),
  placement: tokenPlacementSchema.nullable().optional(),
  reviewAt: reviewAtSchema.nullable().optional(),
});
export type TokenMetaInput = z.infer<typeof tokenMetaInputSchema>;

/** The body of PATCH /api/v1/tokens/:id: the metadata and the memo, at least one. */
export const tokenPatchSchema = tokenMetaInputSchema
  .extend({ memo: z.string().max(500).nullable().optional() })
  .strict()
  .refine((p) => Object.values(p).some((v) => v !== undefined), "nothing to change");
export type TokenPatch = z.infer<typeof tokenPatchSchema>;

/** The most tokens one bulk tag change names. */
export const TOKEN_BULK_TAGS_MAX_IDS = 1000;

/** The body of the bulk tag route: tags to add to and remove from every token named. */
export const tokenBulkTagsSchema = z
  .object({
    ids: z.array(tokenIdSchema).min(1).max(TOKEN_BULK_TAGS_MAX_IDS),
    add: tokenTagsSchema.default([]),
    remove: tokenTagsSchema.default([]),
  })
  .strict()
  .refine((b) => b.add.length > 0 || b.remove.length > 0, "name a tag to add or remove")
  .refine((b) => !b.add.some((t) => b.remove.includes(t)), "a tag cannot be added and removed at once");
export type TokenBulkTags = z.infer<typeof tokenBulkTagsSchema>;

export const TOKEN_LIST_PAGE_DEFAULT = 100;
export const TOKEN_LIST_PAGE_MAX = 500;
/** The most rows the parameterless GET /api/v1/tokens (older consoles, MCP) answers. */
export const TOKEN_LIST_LEGACY_CAP = 5000;
/** The token list's search (`q`), at most this many characters. */
export const TOKEN_LIST_SEARCH_MAX = 200;

/**
 * The most types one token list query names. At least the console's file
 * token types (ten), so a file picker filters them on the server.
 */
export const TOKEN_LIST_TYPES_MAX = 16;

/**
 * The query of the paged GET /api/v1/tokens. `tag` may repeat (every one
 * must match); the parsed query names them `tags`, sorted and unique, empty
 * when none was given. `type` may repeat too (a token of any one of them);
 * the parsed query names them `types`, sorted and unique, empty for every
 * type. `q` is a case-insensitive substring of the id, memo, owner or
 * placement, or of a directory account token's account name.
 */
export const tokenListQuerySchema = z
  .object({
    type: z.union([tokenTypeSchema, z.array(tokenTypeSchema).max(TOKEN_LIST_TYPES_MAX)]).optional(),
    status: tokenStatusSchema.optional(),
    tag: z.union([tokenTagSchema, z.array(tokenTagSchema).max(MAX_TOKEN_TAGS)]).optional(),
    owner: z.string().trim().min(1).max(TOKEN_OWNER_MAX).optional(),
    q: z.string().trim().min(1).max(TOKEN_LIST_SEARCH_MAX).optional(),
    review: z.literal("due").optional(),
    limit: z.coerce.number().int().min(1).max(TOKEN_LIST_PAGE_MAX).default(TOKEN_LIST_PAGE_DEFAULT),
    cursor: z.string().min(1).max(200).optional(),
  })
  .transform(({ tag, type, ...rest }) => ({
    ...rest,
    tags: tag === undefined ? [] : normalizeTags(typeof tag === "string" ? [tag] : tag),
    types: type === undefined ? [] : [...new Set(typeof type === "string" ? [type] : type)].sort(),
  }));
/** The query as the API reads it: `tags` and `types` always present, `limit` defaulted. */
export type TokenListQuery = z.infer<typeof tokenListQuerySchema>;

/** One token of the paged list. */
export const tokenListRowSchema = z.object({
  id: z.string(),
  type: tokenTypeSchema,
  memo: z.string().nullable(),
  status: tokenStatusSchema,
  config: z.record(z.string(), z.unknown()),
  createdAt: z.string().datetime(),
  hitCount: z.number().int().nonnegative(),
  cloud: tokenCloudSchema,
  tags: z.array(z.string()),
  owner: z.string().nullable(),
  placement: z.string().nullable(),
  reviewAt: z.string().nullable(),
  reviewDue: z.boolean(),
});
export type TokenListRow = z.infer<typeof tokenListRowSchema>;

/** A page of the token list: `nextCursor` null on the last page, `total` the count under the filters. */
export const tokenListPageSchema = z.object({
  tokens: z.array(tokenListRowSchema),
  nextCursor: z.string().nullable(),
  total: z.number().int().nonnegative(),
});
export type TokenListPage = z.infer<typeof tokenListPageSchema>;

/** Whether a token is due for review at `now` (ms): its date reached, inclusive. */
export function isReviewDue(reviewAt: string | null, now: number): boolean {
  return reviewAt !== null && Date.parse(reviewAt) <= now;
}
