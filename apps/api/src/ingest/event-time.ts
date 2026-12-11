/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/** How far in the past an event's own timestamp is trusted. */
export const MAX_EVENT_AGE_MS = 7 * 86_400_000;
/** How far in the future (clock skew) an event's own timestamp is trusted. */
export const MAX_EVENT_SKEW_MS = 300_000;

/**
 * The time an event happened, as an ISO string. A sender-supplied timestamp
 * is used only when it parses and falls within
 * [receivedAt - 7 d, receivedAt + 5 min]; otherwise the ingest time is used.
 */
export function resolveEventTime(raw: unknown, receivedAt: Date): string {
  const fallback = receivedAt.toISOString();
  if (typeof raw !== "string") return fallback;
  const ms = Date.parse(raw);
  if (Number.isNaN(ms)) return fallback;
  const now = receivedAt.getTime();
  if (ms < now - MAX_EVENT_AGE_MS || ms > now + MAX_EVENT_SKEW_MS) return fallback;
  return new Date(ms).toISOString();
}
