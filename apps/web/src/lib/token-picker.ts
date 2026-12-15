// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * The tokens a picker offers: one page of at most TOKEN_PICKER_LIMIT,
 * filtered by the API (the picker's type and status, and the search typed
 * into it: the token list's `q`, which matches a token's id, memo, owner
 * and placement), kept by the picker's own rule. When more match than one
 * read holds the picker says so ("type to narrow"): a token is found by
 * searching for it, however large the estate, never by reading every page.
 * A list that could not be read is said as such ("unreadable"), never
 * offered as an empty one.
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { TOKEN_LIST_SEARCH_MAX } from "@f0/deception-shared";
import { api, type TokenListQueryInput, type TokenListRow } from "../api.js";

export type { TokenListQueryInput };

/** The most tokens one picker read asks for. */
export const TOKEN_PICKER_LIMIT = 50;
/** How long typing must pause before the search is read. */
export const PICKER_SETTLE_MS = 250;
/** The longest search the token list takes. */
export const PICKER_SEARCH_MAX = TOKEN_LIST_SEARCH_MAX;

/** What a picker read found. */
export interface TokenPick {
  /** The tokens read, kept by the picker's rule. */
  rows: TokenListRow[];
  /** More tokens match than one read holds: the picker asks to type to narrow. */
  more: boolean;
  /** The search this read was made with ("" for none). */
  search: string;
}

/** One page of the tokens under `query` and `search` that `keep` keeps, or "unreadable" when it could not be read. */
export async function readTokenPicker(
  query: TokenListQueryInput,
  search: string,
  keep: (t: TokenListRow) => boolean,
  signal?: AbortSignal,
): Promise<TokenPick | "unreadable"> {
  const q = search.trim().slice(0, PICKER_SEARCH_MAX);
  try {
    const page = await api.listTokensPage(
      {
        ...(query as Record<string, string | readonly string[] | undefined>),
        ...(q !== "" ? { q } : {}),
        limit: String(TOKEN_PICKER_LIMIT),
      },
      signal,
    );
    return { rows: page.tokens.filter(keep), more: page.nextCursor !== null, search: q };
  } catch {
    // A 401 has already sent the page to the sign-in screen.
    return "unreadable";
  }
}

/** Reads for the latest search only: `ask` once typing settles, `now` at once. */
export interface SettledReader {
  /** Reads `search` once no other is asked for PICKER_SETTLE_MS; an answer on its way is dropped. */
  ask(search: string): void;
  /** Reads `search` at once; an answer on its way is dropped. */
  now(search: string): void;
  /** Reads nothing more and drops what is on its way. */
  close(): void;
}

/**
 * Typing reads once per settled query, and only the latest query's answer
 * is shown: each read cancels the one before it (its signal) and an answer
 * for an older query, should it arrive anyway, is dropped.
 */
export function settledReader<A>(
  read: (search: string, signal: AbortSignal) => Promise<A>,
  show: (answer: A, search: string) => void,
  settleMs = PICKER_SETTLE_MS,
): SettledReader {
  let asked = 0;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let inFlight: AbortController | null = null;
  const drop = () => {
    asked += 1;
    if (timer !== null) clearTimeout(timer);
    timer = null;
    inFlight?.abort();
    inFlight = null;
  };
  const now = (search: string) => {
    drop();
    const mine = asked;
    const controller = new AbortController();
    inFlight = controller;
    void read(search, controller.signal).then(
      (answer) => {
        if (mine !== asked) return;
        inFlight = null;
        show(answer, search);
      },
      () => {},
    );
  };
  return {
    ask(search) {
      drop();
      timer = setTimeout(() => now(search), settleMs);
    },
    now,
    close: drop,
  };
}

/**
 * `readTokenPicker` for a component: null while the first read runs.
 * Read at once when the query changes, or when `reloadKey` does (after an
 * action that changes what is offered), and once typing settles when
 * `search` does; what was read before stays shown meanwhile. `keep` is not
 * part of the read's key: the one applied is the latest given when the
 * answer arrives (held in a ref), so a new function each render neither
 * reads again nor filters with a stale one. `enabled` false reads nothing
 * (a picker not shown).
 */
export function useTokenPicker(
  query: TokenListQueryInput,
  keep: (t: TokenListRow) => boolean,
  opts: { reloadKey?: number; search?: string; enabled?: boolean } = {},
): TokenPick | null | "unreadable" {
  const { reloadKey = 0, search = "", enabled = true } = opts;
  const [pick, setPick] = useState<TokenPick | null | "unreadable">(null);
  const keepRef = useRef(keep);
  keepRef.current = keep;
  const searchRef = useRef(search);
  searchRef.current = search;
  // The query as a value: a caller's literal object is new on every render.
  const key = JSON.stringify(query);
  const reader = useRef<SettledReader | null>(null);
  const shownKey = useRef(key);
  // The search last read (or asked for).
  const searched = useRef(search);

  useEffect(() => {
    if (!enabled) return;
    if (shownKey.current !== key) {
      shownKey.current = key;
      setPick(null);
    }
    const parsed = JSON.parse(key) as TokenListQueryInput;
    const r = settledReader(
      (s, signal) => readTokenPicker(parsed, s, (t) => keepRef.current(t), signal),
      (answer) => setPick(answer),
    );
    reader.current = r;
    searched.current = searchRef.current;
    r.now(searchRef.current);
    return () => {
      r.close();
      if (reader.current === r) reader.current = null;
    };
  }, [key, reloadKey, enabled]);

  // A search typed: read once it settles (the effect above read the one it started with).
  useEffect(() => {
    if (searched.current === search) return;
    searched.current = search;
    reader.current?.ask(search);
  }, [search]);

  return pick;
}

/**
 * Every token a picker has read while mounted, by id: a token chosen under
 * one search is still known (its type, memo, state) under another.
 */
export function useKnownTokens(pick: TokenPick | null | "unreadable"): ReadonlyMap<string, TokenListRow> {
  const seen = useRef(new Map<string, TokenListRow>());
  return useMemo(() => {
    if (pick !== null && pick !== "unreadable") for (const t of pick.rows) seen.current.set(t.id, t);
    return new Map(seen.current);
  }, [pick]);
}

/** Whether a read holds every token the picker could offer: made with no search, and no more than it read. */
export function wholeRead(pick: TokenPick | null | "unreadable"): boolean {
  return pick !== null && pick !== "unreadable" && !pick.more && pick.search === "";
}

/** A token chosen in a picker, with the search of the read it was chosen from. */
export interface Pin<T extends { id: string }> {
  item: T;
  search: string;
}

/**
 * What a picker offers, the chosen one kept in front while a read under
 * another search than the one it was chosen under leaves it out (typing
 * does not lose the choice). A read under that same search that leaves it
 * out says it is no longer offered (planted elsewhere, deactivated): it is
 * dropped. While a read is loading or unreadable, the choice stays.
 */
export function keepPinned<T extends { id: string }>(
  offered: readonly T[],
  pin: Pin<T> | null,
  chosenId: string,
  pick: TokenPick | null | "unreadable",
): readonly T[] {
  if (pin === null || chosenId === "" || pin.item.id !== chosenId) return offered;
  if (offered.some((t) => t.id === chosenId)) return offered;
  const readSearch = pick !== null && pick !== "unreadable" ? pick.search : null;
  return readSearch === pin.search ? offered : [pin.item, ...offered];
}

/** The search a pick was read under, "" before any read: the search a choice made from it pins. */
export function pickSearch(pick: TokenPick | null | "unreadable"): string {
  return pick !== null && pick !== "unreadable" ? pick.search : "";
}
