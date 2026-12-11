/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Text that came from outside (an attacker can choose an actor label, a
 * target, a header) shown so it cannot rearrange itself or its neighbours.
 *
 * React already escapes markup. What it does not stop is Unicode doing its
 * job: a right-to-left override turns "gnp.exe" into what reads as
 * "exe.png", zero-width and tag characters hide inside a name, and a line
 * separator breaks a line that should not break. Each such character (the
 * set is INVISIBLE, below) is therefore shown as its code point ("U+202E")
 * instead of acting, and the whole value sits
 * in its own bidirectional isolate, so nothing in it reorders the text
 * around it.
 */

/**
 * Characters that act on the text instead of showing in it, each shown as
 * its code point:
 * - every format character (Unicode category Cf): the bidirectional
 *   controls (ALM, LRM, RLM, the embeddings and overrides U+202A–U+202E,
 *   the isolates U+2066–U+2069), the zero-width space, non-joiner and
 *   joiner, the word joiner and invisible operators U+2060–U+2064, the
 *   byte-order mark, the soft hyphen U+00AD, the Mongolian vowel separator
 *   U+180E, and the tag characters U+E0001 and U+E0020–U+E007F;
 * - the line and paragraph separators U+2028 and U+2029;
 * - the variation selectors U+FE00–U+FE0F and U+E0100–U+E01EF, and the
 *   combining grapheme joiner U+034F, which change how a neighbour looks;
 * - private-use code points (category Co), which no font agrees on.
 * U+180E is listed apart for Unicode data from before it became Cf.
 */
const INVISIBLE = /[\p{Cf}\p{Co}\u2028\u2029\uFE00-\uFE0F\u{E0100}-\u{E01EF}\u034F\u180E]/gu;

/** "U+202E" for one character. */
function codePoint(ch: string): string {
  return `U+${(ch.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}`;
}

export type InertSegment = { text: string } | { codePoint: string };

/** `value` cut into plain runs and the invisible characters between them. */
export function inertSegments(value: string): InertSegment[] {
  const out: InertSegment[] = [];
  let last = 0;
  for (const m of value.matchAll(INVISIBLE)) {
    const at = m.index ?? 0;
    if (at > last) out.push({ text: value.slice(last, at) });
    out.push({ codePoint: codePoint(m[0]) });
    last = at + m[0].length;
  }
  if (last < value.length) out.push({ text: value.slice(last) });
  return out;
}

/** The same, as one plain string, for attributes (`title`) that cannot hold markup. */
export function inertString(value: string): string {
  return value.replace(INVISIBLE, (ch) => `[${codePoint(ch)}]`);
}

/**
 * `value` as inert text in a bidirectional isolate (`<bdi>`); each invisible
 * character shows as its code point in a muted style.
 */
export function InertText({ value, className }: { value: string; className?: string }) {
  return (
    <bdi className={className}>
      {inertSegments(value).map((s, i) =>
        "text" in s ? (
          s.text
        ) : (
          <span key={i} className="mx-px rounded-sm bg-raised px-0.5 font-mono text-[10px] text-faint">
            {s.codePoint}
          </span>
        ),
      )}
    </bdi>
  );
}
