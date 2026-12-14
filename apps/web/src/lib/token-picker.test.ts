// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// A token picker reads one page of at most 50 tokens, filtered by the API
// (type, status, and the search typed); typing reads once per settled
// query, an older answer never replaces a newer query's, and a list that
// could not be read is said as such rather than offered as an empty one.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { TokenListRow } from "@f0/deception-shared";
import { keepPinned, PICKER_SETTLE_MS, readTokenPicker, settledReader, TOKEN_PICKER_LIMIT, type TokenPick } from "./token-picker.js";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

function token(id: string, type: TokenListRow["type"], memo: string | null = null): TokenListRow {
  return {
    id,
    type,
    memo,
    status: "active",
    config: {},
    createdAt: "2026-12-01T00:00:00.000Z",
    hitCount: 0,
    cloud: null,
    tags: [],
    owner: null,
    placement: null,
    reviewAt: null,
    reviewDue: false,
  };
}

const ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz";
/** A token id of the API's alphabet for `n`. */
function idOf(n: number): string {
  let s = "";
  let v = n;
  for (let i = 0; i < 12; i++) {
    s += ALPHABET[v % ALPHABET.length];
    v = Math.floor(v / ALPHABET.length);
  }
  return s;
}

/**
 * An estate of 10,000 tokens behind a stubbed GET /tokens, newest first,
 * that filters by `type` (repeated: any of them) and `q` (id, memo, or an
 * ad_account's account name) and pages by `limit` and an index cursor, as
 * the API does. `make` gives the i-th token (by default word_doc and dns in turn).
 */
function estate(make: (i: number) => TokenListRow = (i) => token(idOf(i), i % 2 === 0 ? "word_doc" : "dns", `decoy ${i}`)) {
  const all = Array.from({ length: 10_000 }, (_, i) => make(i));
  const fetch = vi.fn(async (url: string) => {
    const u = new URL(url, "http://console.test");
    const q = u.searchParams.get("q");
    const types = u.searchParams.getAll("type");
    const limit = Number(u.searchParams.get("limit") ?? "100");
    const from = Number(u.searchParams.get("cursor") ?? "0");
    const account = (t: TokenListRow) => (t.type === "ad_account" ? String(t.config["sam_account_name"] ?? "") : "");
    const hits = all
      .filter((t) => types.length === 0 || types.includes(t.type))
      .filter((t) => q === null || t.id.includes(q) || (t.memo ?? "").includes(q) || account(t).includes(q));
    const tokens = hits.slice(from, from + limit);
    const next = from + tokens.length;
    return new Response(JSON.stringify({ tokens, nextCursor: next < hits.length ? String(next) : null, total: hits.length }), { status: 200 });
  });
  vi.stubGlobal("fetch", fetch);
  return { all, fetch };
}

describe("readTokenPicker", () => {
  it("reads one page of at most 50 over an estate of 10,000 tokens, and says more exist", async () => {
    const { fetch } = estate();
    const pick = await readTokenPicker({ status: "active" }, "", () => true);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch.mock.calls[0]?.[0]).toBe(`/api/v1/tokens?status=active&limit=${TOKEN_PICKER_LIMIT}`);
    expect(TOKEN_PICKER_LIMIT).toBe(50);
    if (pick === "unreadable") throw new Error("unreadable");
    expect(pick.rows).toHaveLength(50);
    expect(pick.more).toBe(true);
  });

  it("finds a token on page 20 (of 500 a page) by its name, in one request", async () => {
    const { all, fetch } = estate();
    const target = all[9_750];
    if (target === undefined) throw new Error("no target");
    const pick = await readTokenPicker({ status: "active" }, "  decoy 9750 ", () => true);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch.mock.calls[0]?.[0]).toBe(`/api/v1/tokens?status=active&q=decoy+9750&limit=${TOKEN_PICKER_LIMIT}`);
    if (pick === "unreadable") throw new Error("unreadable");
    expect(pick.rows.map((t) => t.id)).toEqual([target.id]);
    expect(pick.more).toBe(false);
    expect(pick.search).toBe("decoy 9750");
  });

  it("finds an ad_account on a later page by the account name it is shown by, in one request", async () => {
    // One in four is an ad_account with no memo, named only by its account.
    const { fetch } = estate((i) =>
      i % 4 === 3 ? { ...token(idOf(i), "ad_account"), config: { sam_account_name: `svc_acct_${i}`, kind: "user" } } : token(idOf(i), "dns", `decoy ${i}`),
    );
    const first = await readTokenPicker({ type: "ad_account", status: "active" }, "", () => true);
    if (first === "unreadable") throw new Error("unreadable");
    expect(first.more).toBe(true);
    expect(first.rows.some((t) => t.config["sam_account_name"] === "svc_acct_9751")).toBe(false);
    const pick = await readTokenPicker({ type: "ad_account", status: "active" }, "svc_acct_9751", () => true);
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(fetch.mock.calls[1]?.[0]).toBe("/api/v1/tokens?type=ad_account&status=active&q=svc_acct_9751&limit=50");
    if (pick === "unreadable") throw new Error("unreadable");
    expect(pick.rows.map((t) => t.id)).toEqual([idOf(9751)]);
  });

  it("asks for several types as a repeated type, so a page of 50 holds only those", async () => {
    // The newest 1,000 are dns: a page of every type would hold no word_doc.
    const { fetch } = estate((i) => token(idOf(i), i < 1000 ? "dns" : i % 2 === 0 ? "word_doc" : "pdf_doc"));
    const pick = await readTokenPicker({ type: ["word_doc", "pdf_doc"], status: "active" }, "", () => true);
    expect(fetch.mock.calls[0]?.[0]).toBe("/api/v1/tokens?type=word_doc&type=pdf_doc&status=active&limit=50");
    if (pick === "unreadable") throw new Error("unreadable");
    expect(pick.rows).toHaveLength(50);
    expect(pick.rows.every((t) => t.type === "word_doc" || t.type === "pdf_doc")).toBe(true);
  });

  it("keeps what the picker offers of the page read", async () => {
    estate();
    const pick = await readTokenPicker({}, "", (t) => t.type !== "dns");
    if (pick === "unreadable") throw new Error("unreadable");
    expect(pick.rows).toHaveLength(25);
    expect(pick.rows.every((t) => t.type === "word_doc")).toBe(true);
  });

  it("reports a list it could not read as unreadable", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ message: "down" }), { status: 500 })));
    await expect(readTokenPicker({ status: "active" }, "", () => true)).resolves.toBe("unreadable");
    // An answer of another shape is not a list either.
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify([token("aaaaaaaaaaaa", "dns")]), { status: 200 })));
    await expect(readTokenPicker({ status: "active" }, "", () => true)).resolves.toBe("unreadable");
  });
});

describe("settledReader", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  it("makes one request per settled query while typing", async () => {
    const read = vi.fn(async (search: string) => search);
    const show = vi.fn();
    const r = settledReader(read, show);
    for (const typed of ["d", "de", "dec", "deco", "decoy"]) {
      r.ask(typed);
      await vi.advanceTimersByTimeAsync(100);
    }
    expect(read).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(PICKER_SETTLE_MS);
    expect(read).toHaveBeenCalledTimes(1);
    expect(read.mock.calls[0]?.[0]).toBe("decoy");
    expect(show).toHaveBeenCalledWith("decoy", "decoy");
    r.ask("decoy 9");
    await vi.advanceTimersByTimeAsync(PICKER_SETTLE_MS);
    expect(read).toHaveBeenCalledTimes(2);
    expect(PICKER_SETTLE_MS).toBe(250);
    r.close();
  });

  it("drops an older query's answer that arrives after a newer one was sent, and cancels its request", async () => {
    const answers = new Map<string, (v: string) => void>();
    const signals = new Map<string, AbortSignal>();
    const read = vi.fn(
      (search: string, signal: AbortSignal) =>
        new Promise<string>((resolve) => {
          answers.set(search, resolve);
          signals.set(search, signal);
        }),
    );
    const show = vi.fn();
    const r = settledReader(read, show);
    r.now("old");
    r.now("new");
    expect(signals.get("old")?.aborted).toBe(true);
    answers.get("new")?.("new rows");
    await vi.advanceTimersByTimeAsync(0);
    answers.get("old")?.("old rows");
    await vi.advanceTimersByTimeAsync(0);
    expect(show.mock.calls).toEqual([["new rows", "new"]]);
    // A query typed while an answer is on its way: that answer is dropped too.
    r.now("third");
    r.ask("fourth");
    answers.get("third")?.("third rows");
    await vi.advanceTimersByTimeAsync(0);
    expect(show).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(PICKER_SETTLE_MS);
    answers.get("fourth")?.("fourth rows");
    await vi.advanceTimersByTimeAsync(0);
    expect(show.mock.calls.at(-1)).toEqual(["fourth rows", "fourth"]);
    r.close();
  });

  it("shows nothing once closed", async () => {
    let answer!: (v: string) => void;
    const show = vi.fn();
    const r = settledReader(() => new Promise<string>((resolve) => (answer = resolve)), show);
    r.now("x");
    r.close();
    answer("rows");
    await vi.advanceTimersByTimeAsync(PICKER_SETTLE_MS);
    expect(show).not.toHaveBeenCalled();
  });
});

describe("keepPinned", () => {
  const a = { id: "aaaaaaaaaaaa" };
  const b = { id: "bbbbbbbbbbbb" };
  const read = (search: string, more = false): TokenPick => ({ rows: [], more, search });

  it("keeps the chosen one in front while a read under another search leaves it out", () => {
    const pin = { item: a, search: "" };
    expect(keepPinned([b], pin, a.id, read("bbb"))).toEqual([a, b]);
    // Still loading, or unreadable: what was chosen stays.
    expect(keepPinned([], pin, a.id, null)).toEqual([a]);
    expect(keepPinned([], pin, a.id, "unreadable")).toEqual([a]);
  });

  it("drops it when a read under the search it was chosen under leaves it out (planted elsewhere, deactivated)", () => {
    expect(keepPinned([b], { item: a, search: "" }, a.id, read(""))).toEqual([b]);
    expect(keepPinned([b], { item: a, search: "dec" }, a.id, read("dec", true))).toEqual([b]);
  });

  it("adds nothing when the read has it, nothing is pinned, or another one is chosen", () => {
    expect(keepPinned([a, b], { item: a, search: "x" }, a.id, read(""))).toEqual([a, b]);
    expect(keepPinned([b], null, a.id, read("x"))).toEqual([b]);
    expect(keepPinned([b], { item: a, search: "" }, b.id, read("x"))).toEqual([b]);
    expect(keepPinned([b], { item: a, search: "" }, "", read("x"))).toEqual([b]);
  });
});
