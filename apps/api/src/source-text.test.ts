/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

/**
 * Characters a reader cannot see: zero-width ones (U+180E, U+200B-U+200D,
 * U+2060-U+2064), bidi controls (U+061C, U+200E, U+200F, U+202A-U+202E,
 * U+2066-U+2069) and the byte-order mark (U+FEFF). In source they hide what
 * a pattern or a string holds from review; a source file names them by
 * their `\u` escapes instead. Test files may hold them as fixtures.
 */
const INVISIBLE = /[\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/u;

const ROOTS = [
  fileURLToPath(new URL("../../../packages/shared/src", import.meta.url)),
  fileURLToPath(new URL(".", import.meta.url)),
];

function sources(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...sources(full));
    else if (/\.tsx?$/.test(entry.name) && !/\.test\.tsx?$/.test(entry.name)) out.push(full);
  }
  return out;
}

/** `file:line U+XXXX` for each invisible character in `text`. */
function invisibles(file: string, text: string): string[] {
  const found: string[] = [];
  text.split("\n").forEach((line, i) => {
    for (const ch of line) {
      if (INVISIBLE.test(ch)) found.push(`${file}:${i + 1} U+${(ch.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}`);
    }
  });
  return found;
}

describe("source text", () => {
  it("finds each kind of invisible character (the check itself)", () => {
    const planted = ["\u200B", "\u200E", "\u202E", "\u2066", "\u061C", "\u180E", "\uFEFF"];
    for (const ch of planted) expect(invisibles("x.ts", `a${ch}b`), ch.codePointAt(0)?.toString(16)).toHaveLength(1);
    expect(invisibles("x.ts", "const re = /[\\u200B\\uFEFF]/u;")).toEqual([]);
  });

  it("no source file of the shared package or the API holds a zero-width, bidi-control or BOM character", () => {
    const files = ROOTS.flatMap(sources);
    expect(files.length).toBeGreaterThan(50);
    const found = files.flatMap((f) => invisibles(path.relative(process.cwd(), f), readFileSync(f, "utf8")));
    expect(found).toEqual([]);
    // Nor this test: it names them by their escapes too, so its pattern can be reviewed.
    expect(invisibles("source-text.test.ts", readFileSync(fileURLToPath(import.meta.url), "utf8"))).toEqual([]);
  });
});
