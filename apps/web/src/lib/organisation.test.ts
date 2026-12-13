// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it, vi } from "vitest";
import { MAX_TOKEN_TAGS, TOKEN_LIST_SEARCH_MAX, TOKEN_OWNER_MAX, tokenListQuerySchema } from "@f0/deception-shared";
import {
  CHANNEL_FILTER_TAGS_MAX,
  collectPages,
  dayToIso,
  EMPTY_TOKEN_FILTERS,
  keepShown,
  localDay,
  parseTagInput,
  reviewLabel,
  tokenFiltersFromParams,
  tokenFiltersToQuery,
} from "./organisation.js";

describe("parseTagInput", () => {
  it("splits on commas and spaces, folds, sorts and drops repeats", () => {
    expect(parseTagInput("Prod, db prod")).toEqual({ tags: ["db", "prod"], error: null });
    expect(parseTagInput("  ")).toEqual({ tags: [], error: null });
    expect(parseTagInput("a,,b\n c")).toEqual({ tags: ["a", "b", "c"], error: null });
  });

  it("says the schema's words for a tag it refuses", () => {
    expect(parseTagInput("ok -bad")).toEqual({
      tags: [],
      error: "a tag is 1 to 32 of a-z 0-9 . _ -, starting with a letter or a digit",
    });
    expect(parseTagInput("x".repeat(33)).error).toBe(
      "a tag is 1 to 32 of a-z 0-9 . _ -, starting with a letter or a digit",
    );
  });

  it("takes 16 tags and refuses a 17th in the schema's words", () => {
    const sixteen = Array.from({ length: 16 }, (_, i) => `t${i}`);
    expect(parseTagInput(sixteen.join(" ")).tags).toHaveLength(16);
    expect(parseTagInput([...sixteen, "t16"].join(" "))).toEqual({ tags: [], error: "at most 16 tags" });
    // Repeats fold before the count.
    expect(parseTagInput([...sixteen, "T0", "t1"].join(",")).error).toBeNull();
  });

  it("takes up to 32 for a channel filter", () => {
    expect(CHANNEL_FILTER_TAGS_MAX).toBe(32);
    const n = (k: number) => Array.from({ length: k }, (_, i) => `t${i}`).join(" ");
    expect(parseTagInput(n(32), CHANNEL_FILTER_TAGS_MAX).tags).toHaveLength(32);
    expect(parseTagInput(n(33), CHANNEL_FILTER_TAGS_MAX)).toEqual({ tags: [], error: "at most 32 tags" });
  });
});

describe("reviewLabel and dates", () => {
  const day = new Date(2027, 0, 15, 0, 0, 0, 0).getTime();

  it("is null without a date", () => {
    expect(reviewLabel(null, day)).toBeNull();
  });

  it("is due from the instant of the date, and names the day", () => {
    const at = new Date(day).toISOString();
    expect(reviewLabel(at, day - 1)).toEqual({ text: "review on 2027-01-15", due: false });
    expect(reviewLabel(at, day)).toEqual({ text: "review due since 2027-01-15", due: true });
    expect(reviewLabel(at, day + 86_400_000 * 3)).toEqual({ text: "review due since 2027-01-15", due: true });
  });

  it("turns a picked day into the start of that local day and back", () => {
    expect(dayToIso("2027-01-15")).toBe(new Date(day).toISOString());
    expect(localDay(new Date(day).toISOString())).toBe("2027-01-15");
    expect(dayToIso("")).toBeNull();
    expect(dayToIso("2027-13-01")).toBeNull();
    expect(dayToIso("not a day")).toBeNull();
  });
});

describe("token filters", () => {
  it("sends only what is set, tags as a repeated tag", () => {
    expect(tokenFiltersToQuery(EMPTY_TOKEN_FILTERS)).toEqual({});
    expect(
      tokenFiltersToQuery({
        type: "dns",
        status: "active",
        tags: ["db", "prod"],
        owner: "  Alice ",
        q: " vault ",
        reviewDue: true,
      }),
    ).toEqual({ type: "dns", status: "active", tag: ["db", "prod"], owner: "Alice", q: "vault", review: "due" });
    expect(tokenFiltersToQuery({ ...EMPTY_TOKEN_FILTERS, type: "all", status: "all", owner: " ", q: "" })).toEqual({});
  });

  it("reads the same names back from the address", () => {
    const p = new URLSearchParams("type=dns&status=paused&tag=prod&tag=db&tag=-bad&owner=Al&q=x&review=due");
    expect(tokenFiltersFromParams(p)).toEqual({
      type: "dns",
      status: "paused",
      tags: ["db", "prod"],
      owner: "Al",
      q: "x",
      reviewDue: true,
    });
    expect(tokenFiltersFromParams(new URLSearchParams(""))).toEqual(EMPTY_TOKEN_FILTERS);
  });

  // A copied or hand-made address must not turn into a 400: what the API
  // refuses is cut to its limits or left out before it is sent.
  it("never asks for more than the API accepts", () => {
    const many = Array.from({ length: 20 }, (_, i) => `tag=t${String(i).padStart(2, "0")}`).join("&");
    const read = tokenFiltersFromParams(
      new URLSearchParams(`${many}&type=nope&status=gone&owner=${"o".repeat(130)}&q=${"q".repeat(250)}`),
    );
    expect(read.tags).toHaveLength(MAX_TOKEN_TAGS);
    expect(read).toMatchObject({ type: "all", status: "all" });
    expect(read.owner).toHaveLength(TOKEN_OWNER_MAX);
    expect(read.q).toHaveLength(TOKEN_LIST_SEARCH_MAX);
    // The query is cut again, whatever the page holds.
    const query = tokenFiltersToQuery({
      ...EMPTY_TOKEN_FILTERS,
      tags: Array.from({ length: 20 }, (_, i) => `t${i}`),
      owner: "o".repeat(130),
      q: "q".repeat(250),
    });
    expect(query["tag"]).toHaveLength(MAX_TOKEN_TAGS);
    expect(query["owner"]).toHaveLength(TOKEN_OWNER_MAX);
    expect(query["q"]).toHaveLength(TOKEN_LIST_SEARCH_MAX);
    expect(tokenListQuerySchema.safeParse(query).success).toBe(true);
  });
});

describe("keepShown", () => {
  it("cuts a selection to the rows still shown, and keeps the same set when nothing goes", () => {
    const selected = new Set(["a", "b", "c"]);
    const rows = [{ id: "a" }, { id: "c" }, { id: "d" }];
    expect([...keepShown(selected, rows)]).toEqual(["a", "c"]);
    const all = new Set(["a", "d"]);
    // Unchanged: the same object, so a state setter does not render again.
    expect(keepShown(all, rows)).toBe(all);
    expect(keepShown(selected, []).size).toBe(0);
  });
});

describe("collectPages", () => {
  /** 250 rows served in pages, as the API does: `limit` rows after the cursor. */
  function server(n = 250) {
    const rows = Array.from({ length: n }, (_, i) => i);
    return vi.fn(async (limit: number, cursor: string | null) => {
      const from = cursor === null ? 0 : Number(cursor);
      const items = rows.slice(from, from + limit);
      const next = from + limit < rows.length ? String(from + limit) : null;
      return { items, nextCursor: next, total: rows.length };
    });
  }

  it("reads as many rows as were shown, in pages no larger than the API takes", async () => {
    const fetchPage = server();
    const r = await collectPages(fetchPage, (p) => p.items, 230, 100);
    expect(fetchPage.mock.calls).toEqual([
      [100, null],
      [100, "100"],
      [30, "200"],
    ]);
    expect(r.items).toEqual(Array.from({ length: 230 }, (_, i) => i));
    expect(r.nextCursor).toBe("230");
    expect(r.last.total).toBe(250);
  });

  it("stops at the last page", async () => {
    const fetchPage = server(120);
    const r = await collectPages(fetchPage, (p) => p.items, 500, 500);
    expect(fetchPage).toHaveBeenCalledTimes(1);
    expect(r.items).toHaveLength(120);
    expect(r.nextCursor).toBeNull();
  });
});
