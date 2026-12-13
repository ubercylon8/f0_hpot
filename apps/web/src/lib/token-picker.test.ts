// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// A token picker reads every page of the filtered list (a fleet of more
// than one page still offers its oldest tokens), keeps the ones it offers,
// and says when the list could not be read rather than offering nothing.

import { afterEach, describe, expect, it, vi } from "vitest";
import type { TokenListRow } from "@f0/deception-shared";
import { readTokenPicker } from "./token-picker.js";

afterEach(() => {
  vi.unstubAllGlobals();
});

function token(id: string, type: TokenListRow["type"]): TokenListRow {
  return {
    id,
    type,
    memo: null,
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

describe("readTokenPicker", () => {
  it("reads every page and keeps what the picker offers", async () => {
    const pages = [
      { tokens: [token("aaaaaaaaaaaa", "word_doc"), token("bbbbbbbbbbbb", "dns")], nextCursor: "c1", total: 3 },
      { tokens: [token("cccccccccccc", "pdf_doc")], nextCursor: null, total: 3 },
    ];
    const fetch = vi.fn(async () => new Response(JSON.stringify(pages.shift()), { status: 200 }));
    vi.stubGlobal("fetch", fetch);
    const rows = await readTokenPicker({ status: "active" }, (t) => t.type !== "dns");
    expect(rows).not.toBe("unreadable");
    expect((rows as TokenListRow[]).map((t) => t.id)).toEqual(["aaaaaaaaaaaa", "cccccccccccc"]);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("reports a list it could not read as unreadable", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ message: "down" }), { status: 500 })));
    await expect(readTokenPicker({ status: "active" }, () => true)).resolves.toBe("unreadable");
    // An answer of another shape is not a list either.
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify([token("aaaaaaaaaaaa", "dns")]), { status: 200 })));
    await expect(readTokenPicker({ status: "active" }, () => true)).resolves.toBe("unreadable");
    // A page past the first that fails: nothing is offered from the pages before it.
    const pages: Response[] = [
      new Response(JSON.stringify({ tokens: [token("aaaaaaaaaaaa", "dns")], nextCursor: "c1", total: 2 }), { status: 200 }),
      new Response("boom", { status: 502 }),
    ];
    vi.stubGlobal("fetch", vi.fn(async () => pages.shift()!));
    await expect(readTokenPicker({}, () => true)).resolves.toBe("unreadable");
  });
});
