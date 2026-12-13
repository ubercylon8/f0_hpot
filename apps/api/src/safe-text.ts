/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/** Control, format and line or paragraph separator characters. */
const UNSAFE_CHARS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

/**
 * Text from an agent that is not an identity (a sensor's error text, a
 * sensor kind, a token id, an address), made safe to put in a message: each
 * control, format or line-breaking character becomes a space (an injected
 * line break cannot forge a second line in an email or a syslog record), and
 * the result is cut to `max` characters. A hostname, which names a subject
 * and its hourly limit, goes through `hostLabel` instead, which keeps two
 * different names apart.
 */
export function safeText(value: string, max: number): string {
  const chars = Array.from(value.replace(UNSAFE_CHARS, " ").trim());
  return chars.length > max ? chars.slice(0, max).join("") : chars.join("");
}
