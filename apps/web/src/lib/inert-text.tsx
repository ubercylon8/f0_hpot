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
 * "exe.png", and zero-width characters hide inside a name. Every
 * bidirectional control and invisible format character is therefore shown
 * as its code point ("U+202E") instead of acting, and the whole value sits
 * in its own bidirectional isolate, so nothing in it reorders the text
 * around it.
 */

/**
 * Bidirectional controls (LRM, RLM, ALM, the embeddings and overrides
 * U+202A–U+202E, the isolates U+2066–U+2069) and invisible format
 * characters: zero-width space, non-joiner and joiner, word joiner and the
 * invisible operators U+2060–U+2064, and the byte-order mark.
 */
const INVISIBLE = /[؜​-‏‪-‮⁠-⁤⁦-⁩﻿]/g;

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
