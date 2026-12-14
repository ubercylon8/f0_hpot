/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect } from "vitest";
import {
  isReviewDue,
  normalizeTags,
  reviewAtSchema,
  tokenBulkTagsSchema,
  tokenListPageSchema,
  tokenListQuerySchema,
  TOKEN_LIST_TYPES_MAX,
  tokenMetaInputSchema,
  tokenOwnerSchema,
  tokenPatchSchema,
  tokenPlacementSchema,
  tokenTagSchema,
  tokenTagsSchema,
  utcDatetimeSchema,
} from "./token-meta.js";

describe("tags", () => {
  it("folds, sorts and makes them unique", () => {
    expect(tokenTagsSchema.parse(["Prod", "prod ", "db", "a.b-c_d"])).toEqual(["a.b-c_d", "db", "prod"]);
    expect(tokenTagSchema.parse("Finance")).toBe("finance");
    expect(normalizeTags(["b", "a", "b", "B"])).toEqual(["B", "a", "b"]);
  });

  it("refuses a tag outside the pattern", () => {
    for (const bad of ["-x", "", "a b", "é", "a".repeat(33), ".a", "_a", "a/b"]) {
      expect(tokenTagsSchema.safeParse([bad]).success, JSON.stringify(bad)).toBe(false);
    }
    expect(tokenTagsSchema.safeParse(["a".repeat(32)]).success).toBe(true);
    const r = tokenTagSchema.safeParse("-x");
    expect(r.error?.issues[0]?.message).toBe("a tag is 1 to 32 of a-z 0-9 . _ -, starting with a letter or a digit");
  });

  it("takes at most 16 distinct tags, after folding", () => {
    const distinct = (n: number) => Array.from({ length: n }, (_, i) => `t${i}`);
    expect(tokenTagsSchema.safeParse(distinct(16)).success).toBe(true);
    const r = tokenTagsSchema.safeParse(distinct(17));
    expect(r.success).toBe(false);
    expect(r.error?.issues[0]?.message).toBe("at most 16 tags");
    const folding = [...distinct(16), "T0", "T1", "t2 ", " T3"];
    expect(folding).toHaveLength(20);
    expect(tokenTagsSchema.parse(folding)).toHaveLength(16);
    expect(tokenTagsSchema.safeParse(Array.from({ length: 65 }, () => "a")).success).toBe(false);
  });
});

describe("owner, placement, review date", () => {
  it("trims, caps, and clears on an empty string", () => {
    expect(tokenOwnerSchema.parse("  team-a  ")).toBe("team-a");
    expect(tokenOwnerSchema.parse("   ")).toBeNull();
    expect(tokenOwnerSchema.safeParse("o".repeat(120)).success).toBe(true);
    expect(tokenOwnerSchema.safeParse("o".repeat(121)).success).toBe(false);
    expect(tokenPlacementSchema.parse("")).toBeNull();
    expect(tokenPlacementSchema.safeParse("p".repeat(500)).success).toBe(true);
    expect(tokenPlacementSchema.safeParse("p".repeat(501)).success).toBe(false);
  });

  it("keeps the review date as UTC, and takes a past one", () => {
    expect(reviewAtSchema.parse("2027-01-01T01:00:00+01:00")).toBe("2027-01-01T00:00:00.000Z");
    expect(reviewAtSchema.parse("2020-01-01T00:00:00Z")).toBe("2020-01-01T00:00:00.000Z");
    expect(reviewAtSchema.safeParse("2027-01-01").success).toBe(false);
  });

  it("refuses a time whose UTC form leaves the four-digit year", () => {
    expect(utcDatetimeSchema.parse("9999-12-31T23:59:59Z")).toBe("9999-12-31T23:59:59.000Z");
    expect(utcDatetimeSchema.parse("0000-01-01T00:00:00Z")).toBe("0000-01-01T00:00:00.000Z");
    for (const bad of ["9999-12-31T23:59:59-01:00", "0000-01-01T00:00:00+01:00"]) {
      const r = utcDatetimeSchema.safeParse(bad);
      expect(r.success, bad).toBe(false);
      expect(r.error?.issues[0]?.message).toBe("a date between the years 0000 and 9999");
    }
    expect(reviewAtSchema.safeParse("9999-12-31T23:59:59-01:00").success).toBe(false);
  });

  it("takes every field as optional on create", () => {
    expect(tokenMetaInputSchema.parse({})).toEqual({});
    expect(tokenMetaInputSchema.parse({ owner: null, placement: null, reviewAt: null })).toEqual({
      owner: null,
      placement: null,
      reviewAt: null,
    });
  });

  it("is due at its date, inclusive", () => {
    const at = Date.parse("2027-01-01T00:00:00.000Z");
    expect(isReviewDue("2027-01-01T00:00:00.000Z", at)).toBe(true);
    expect(isReviewDue("2027-01-01T00:00:00.000Z", at - 1)).toBe(false);
    expect(isReviewDue(null, at)).toBe(false);
  });
});

describe("token patch", () => {
  it("needs at least one known field", () => {
    expect(tokenPatchSchema.safeParse({}).success).toBe(false);
    expect(tokenPatchSchema.safeParse({}).error?.issues[0]?.message).toBe("nothing to change");
    expect(tokenPatchSchema.safeParse({ tags: ["a"], color: "red" }).success).toBe(false);
  });

  it("takes the old console's body", () => {
    expect(tokenPatchSchema.parse({ memo: null })).toEqual({ memo: null });
    expect(tokenPatchSchema.safeParse({ memo: "m".repeat(501) }).success).toBe(false);
    expect(tokenPatchSchema.parse({ tags: ["B", "a"], owner: "" })).toEqual({ tags: ["a", "b"], owner: null });
  });
});

describe("bulk tags", () => {
  const ids = (n: number) => Array.from({ length: n }, () => "abcdefabcdef");

  it("names 1 to 1000 valid token ids", () => {
    expect(tokenBulkTagsSchema.safeParse({ ids: ids(1000), add: ["x"] }).success).toBe(true);
    expect(tokenBulkTagsSchema.safeParse({ ids: ids(1001), add: ["x"] }).success).toBe(false);
    expect(tokenBulkTagsSchema.safeParse({ ids: [], add: ["x"] }).success).toBe(false);
    expect(tokenBulkTagsSchema.safeParse({ ids: ["ABCDEFABCDEF"], add: ["x"] }).success).toBe(false);
  });

  it("needs a tag to add or remove, never the same one both ways", () => {
    const empty = tokenBulkTagsSchema.safeParse({ ids: ids(1), add: [], remove: [] });
    expect(empty.success).toBe(false);
    expect(empty.error?.issues[0]?.message).toBe("name a tag to add or remove");
    expect(tokenBulkTagsSchema.safeParse({ ids: ids(1) }).success).toBe(false);
    const both = tokenBulkTagsSchema.safeParse({ ids: ids(1), add: ["x"], remove: ["X"] });
    expect(both.success).toBe(false);
    expect(both.error?.issues[0]?.message).toBe("a tag cannot be added and removed at once");
    expect(tokenBulkTagsSchema.parse({ ids: ids(1), remove: ["x"] })).toEqual({ ids: ids(1), add: [], remove: ["x"] });
    expect(tokenBulkTagsSchema.safeParse({ ids: ids(1), add: ["x"], extra: 1 }).success).toBe(false);
  });
});

describe("token list query", () => {
  it("gives tags as a sorted list, one or repeated", () => {
    expect(tokenListQuerySchema.parse({ tag: "a" })).toEqual({ tags: ["a"], types: [], limit: 100 });
    expect(tokenListQuerySchema.parse({ tag: ["b", "a"] }).tags).toEqual(["a", "b"]);
    expect(tokenListQuerySchema.parse({}).tags).toEqual([]);
    expect(tokenListQuerySchema.safeParse({ tag: Array.from({ length: 17 }, (_, i) => `t${i}`) }).success).toBe(false);
  });

  it("gives types as a sorted unique list, one or repeated, at most TOKEN_LIST_TYPES_MAX", () => {
    expect(tokenListQuerySchema.parse({ type: "dns" }).types).toEqual(["dns"]);
    expect(tokenListQuerySchema.parse({ type: ["word_doc", "dns", "word_doc"] }).types).toEqual(["dns", "word_doc"]);
    expect(tokenListQuerySchema.parse({}).types).toEqual([]);
    expect(TOKEN_LIST_TYPES_MAX).toBe(16);
    expect(tokenListQuerySchema.safeParse({ type: Array.from({ length: 16 }, () => "dns") }).success).toBe(true);
    expect(tokenListQuerySchema.safeParse({ type: Array.from({ length: 17 }, () => "dns") }).success).toBe(false);
    expect(tokenListQuerySchema.safeParse({ type: ["dns", "gopher"] }).success).toBe(false);
  });

  it("bounds the page and knows its filters", () => {
    expect(tokenListQuerySchema.parse({ limit: "500" }).limit).toBe(500);
    expect(tokenListQuerySchema.safeParse({ limit: "501" }).success).toBe(false);
    expect(tokenListQuerySchema.safeParse({ limit: 0 }).success).toBe(false);
    expect(tokenListQuerySchema.parse({ review: "due" }).review).toBe("due");
    expect(tokenListQuerySchema.safeParse({ review: "late" }).success).toBe(false);
    expect(tokenListQuerySchema.safeParse({ type: "gopher" }).success).toBe(false);
    expect(tokenListQuerySchema.parse({ owner: " team ", q: " x " })).toMatchObject({ owner: "team", q: "x" });
    expect(tokenListQuerySchema.safeParse({ owner: "  " }).success).toBe(false);
    expect(tokenListQuerySchema.safeParse({ cursor: "" }).success).toBe(false);
  });

  it("checks a page", () => {
    const row = {
      id: "abcdefabcdef",
      type: "web_bug",
      memo: null,
      status: "active",
      config: {},
      createdAt: "2026-12-12T00:00:00.000Z",
      hitCount: 0,
      cloud: null,
      tags: ["a"],
      owner: null,
      placement: null,
      reviewAt: null,
      reviewDue: false,
    };
    expect(tokenListPageSchema.safeParse({ tokens: [row], nextCursor: null, total: 1 }).success).toBe(true);
    const { reviewDue: _r, ...noDue } = row;
    expect(tokenListPageSchema.safeParse({ tokens: [noDue], nextCursor: null, total: 1 }).success).toBe(false);
  });
});
