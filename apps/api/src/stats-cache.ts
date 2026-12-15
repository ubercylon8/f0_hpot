/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * How long GET /api/v1/stats answers from memory (Phase 5 design: the
 * dashboard's figures may be up to 5 s old; nothing else the API answers is
 * cached).
 */
export const STATS_CACHE_MS = 5_000;

/**
 * The dashboard's figures, computed at most once per STATS_CACHE_MS per
 * normalised filter set (`key`) and shared by every viewer in that time: a
 * console polling every 15 s and ten consoles cost the database the same.
 * The API's one thread computes them, so two viewers never compute at once.
 *
 * Cleared once a `critical` incident has committed (both ingest routes),
 * so the dashboard shows it at its next poll. Nothing else clears it: an
 * acknowledge, a suppression, a retention sweep or a token change shows
 * within STATS_CACHE_MS. A clock that went back computes again.
 */
export class StatsCache<T> {
  private readonly entries = new Map<string, { at: number; value: T }>();

  constructor(
    private readonly now: () => number,
    private readonly ttlMs: number = STATS_CACHE_MS,
    /** The most keys kept; past it the map starts over (no unbounded growth). */
    private readonly maxEntries = 16,
  ) {}

  /** The value for `key` computed within ttlMs, else `compute()`'s, kept from now. */
  get(key: string, compute: () => T): T {
    const t = this.now();
    const kept = this.entries.get(key);
    if (kept !== undefined && t >= kept.at && t - kept.at < this.ttlMs) return kept.value;
    const value = compute();
    if (kept === undefined && this.entries.size >= this.maxEntries) this.entries.clear();
    this.entries.set(key, { at: t, value });
    return value;
  }

  /** Forget every kept value: the next read computes. */
  clear(): void {
    this.entries.clear();
  }

  /** How many keys hold a value (expired or not). */
  get size(): number {
    return this.entries.size;
  }
}
