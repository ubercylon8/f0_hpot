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
import Database from "better-sqlite3";
import { afterAll, describe, expect, it } from "vitest";
import { createDb, truncateWal } from "./db/index.js";
import { closeDatabase } from "./shutdown.js";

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

/**
 * A reader that holds a snapshot (f0-backup does, for its whole copy) keeps
 * a truncating checkpoint from finishing. The API's own checkpoints do not
 * wait for it: with its 5 s busy_timeout the synchronous call would hold
 * the API's one thread for 5 s, for a checkpoint the caller already retries
 * at its next run.
 */
describe("truncating checkpoints while a reader holds a snapshot", () => {
  function withReader() {
    const dir = mkdtempSync(path.join(tmpdir(), "f0-pragmas-"));
    dirs.push(dir);
    const file = path.join(dir, "api.db");
    const db = createDb(file);
    const client = (db as unknown as { $client: Database.Database }).$client;
    client.exec("CREATE TABLE t (v TEXT)");
    client.prepare("INSERT INTO t VALUES ('a')").run();
    const reader = new Database(file, { readonly: true, fileMustExist: true });
    reader.exec("BEGIN");
    reader.prepare("SELECT count(*) FROM t").get();
    // A commit after the snapshot: the WAL now holds a frame the reader must not lose.
    client.prepare("INSERT INTO t VALUES ('b')").run();
    return { db, client, reader };
  }

  it("truncateWal answers false at once, and the connection's busy_timeout is as it was", () => {
    const { db, client, reader } = withReader();
    try {
      const started = performance.now();
      expect(truncateWal(db)).toBe(false);
      expect(performance.now() - started).toBeLessThan(1000);
      expect(client.pragma("busy_timeout", { simple: true })).toBe(5000);
      reader.exec("COMMIT");
      expect(truncateWal(db)).toBe(true);
    } finally {
      reader.close();
      client.close();
    }
  });

  it("closeDatabase does not wait for the reader either", () => {
    const { db, reader } = withReader();
    const warnings: string[] = [];
    try {
      const started = performance.now();
      closeDatabase(db, { warn: (...args: unknown[]) => void warnings.push(String(args.at(-1))) } as never);
      expect(performance.now() - started).toBeLessThan(1000);
      expect(warnings.join("\n")).toMatch(/busy/);
    } finally {
      reader.close();
    }
  });
});
