/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The connection settings createDb applies (db/index.ts), read back from a
 * database on disk: WAL, every commit synced (FULL: ingest gains speed from
 * fewer commits, never weaker ones), a 5 s wait on another connection's
 * lock, a 64 MiB page cache, foreign keys and secure delete on.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import type Database from "better-sqlite3";
import { afterAll, describe, expect, it } from "vitest";
import { createDb } from "./db/index.js";

const dirs: string[] = [];
afterAll(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

describe("createDb", () => {
  it("opens the database with the settings ingest relies on", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "f0-pragmas-"));
    dirs.push(dir);
    const db = createDb(path.join(dir, "api.db"));
    const client = (db as unknown as { $client: Database.Database }).$client;
    const read = (name: string) => client.pragma(name, { simple: true });
    try {
      expect(read("journal_mode")).toBe("wal");
      // 2 is FULL; NORMAL (1) could lose the last commits at a power cut.
      expect(read("synchronous")).toBe(2);
      expect(read("busy_timeout")).toBe(5000);
      expect(read("cache_size")).toBe(-65536);
      expect(read("foreign_keys")).toBe(1);
      expect(read("secure_delete")).toBe(1);
    } finally {
      client.close();
    }
  });
});
