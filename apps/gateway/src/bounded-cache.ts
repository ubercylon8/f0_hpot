/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/** Entries the gateway keeps in each artifact cache. */
export const ARTIFACT_CACHE_MAX = 1000;

/**
 * A map that never holds more than `max` entries: a new key past the limit
 * pushes the oldest out; setting an existing key makes it the newest.
 */
export class BoundedCache<V> {
  private readonly map = new Map<string, V>();

  constructor(private readonly max: number = ARTIFACT_CACHE_MAX) {}

  get size(): number {
    return this.map.size;
  }

  get(key: string): V | undefined {
    return this.map.get(key);
  }

  set(key: string, value: V): void {
    this.map.delete(key);
    this.map.set(key, value);
    while (this.map.size > this.max) {
      const oldest = this.map.keys().next();
      if (oldest.done) break;
      this.map.delete(oldest.value);
    }
  }
}
