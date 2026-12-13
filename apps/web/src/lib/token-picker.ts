// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * The tokens a picker offers: every page of the filtered token list (500 a
 * page, without a cap, so the oldest token of a large estate is offered
 * too), kept by the picker's own rule. A list that could not be read is
 * said as such ("unreadable"), never offered as an empty one.
 */
import { useEffect, useRef, useState } from "react";
import { api, type TokenListQueryInput, type TokenListRow } from "../api.js";

export type { TokenListQueryInput };

/** Every token under `query` that `keep` keeps, or "unreadable" when a page could not be read. */
export async function readTokenPicker(
  query: TokenListQueryInput,
  keep: (t: TokenListRow) => boolean,
): Promise<TokenListRow[] | "unreadable"> {
  try {
    return (await api.listAllTokens(query)).filter(keep);
  } catch {
    // A 401 has already sent the page to the sign-in screen.
    return "unreadable";
  }
}

/**
 * `readTokenPicker` for a component: null while the first read runs.
 * Read again when the query changes, or when `reloadKey` does (after an
 * action that changes what is offered); the list read before stays shown
 * meanwhile. `keep` is not part of the read's key: the one applied is the
 * latest given when the answer arrives (held in a ref), so a new function
 * each render neither reads again nor filters with a stale one.
 */
export function useTokenPicker(
  query: TokenListQueryInput,
  keep: (t: TokenListRow) => boolean,
  reloadKey: number = 0,
): TokenListRow[] | null | "unreadable" {
  const [rows, setRows] = useState<TokenListRow[] | null | "unreadable">(null);
  const keepRef = useRef(keep);
  keepRef.current = keep;
  // The query as a value: a caller's literal object is new on every render.
  const key = JSON.stringify(query);
  const shownKey = useRef(key);
  useEffect(() => {
    let live = true;
    if (shownKey.current !== key) {
      shownKey.current = key;
      setRows(null);
    }
    void readTokenPicker(JSON.parse(key) as TokenListQueryInput, (t) => keepRef.current(t)).then((r) => {
      if (live) setRows(r);
    });
    return () => {
      live = false;
    };
  }, [key, reloadKey]);
  return rows;
}
