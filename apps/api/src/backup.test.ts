/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync, rmSync, statSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import { afterEach, describe, expect, it, vi } from "vitest";
import { BACKUP_NAME, createBackup, main } from "./backup.js";
import { createDb, migrate } from "./db/index.js";

const apiDir = fileURLToPath(new URL("..", import.meta.url));
const dirs: string[] = [];
const children: ChildProcess[] = [];

afterEach(async () => {
  for (const child of children.splice(0)) {
    if (child.exitCode === null && child.signalCode === null) {
      const gone = new Promise<void>((resolve) => child.once("exit", () => resolve()));
      child.kill("SIGKILL");
      await gone;
    }
  }
  for (const dir of dirs.splice(0)) {
    // A test may have closed the backups directory to its owner.
    const backups = path.join(dir, "backups");
    if (existsSync(backups)) chmodSync(backups, 0o700);
    rmSync(dir, { recursive: true, force: true });
  }
});

const TOKEN = "t".repeat(12);

/** A database with the API's schema, one token and `n` incidents, closed again (its WAL left as the API leaves it). */
function seeded(n: number, eventBytes = 200): { dir: string; dbPath: string } {
  const dir = mkdtempSync(path.join(tmpdir(), "f0-backup-test-"));
  dirs.push(dir);
  const dbPath = path.join(dir, "f0_deception.db");
  const db = createDb(dbPath);
  migrate(db);
  const client = (db as unknown as { $client: Database.Database }).$client;
  client
    .prepare("INSERT INTO tokens (id, type, memo, status, config, created_at) VALUES (?, 'web_bug', 'backup test', 'active', '{}', ?)")
    .run(TOKEN, new Date().toISOString());
  const insert = client.prepare(
    "INSERT INTO incidents (id, token_id, severity, event, seen_at, received_at) VALUES (?, ?, 'low', ?, ?, ?)",
  );
  const pad = "x".repeat(eventBytes);
  client.transaction(() => {
    for (let i = 0; i < n; i++) {
      const at = new Date(Date.UTC(2026, 11, 1) + i * 1000).toISOString();
      insert.run(`seed${String(i).padStart(8, "0")}`, TOKEN, JSON.stringify({ kind: "http", pad }), at, at);
    }
  })();
  client.close();
  return { dir, dbPath };
}

function capture() {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { out: (line: string) => void out.push(line), err: (line: string) => void err.push(line) }, out, err };
}

const backupsOf = (dir: string) => path.join(dir, "backups");
const filesIn = (dir: string) => (existsSync(dir) ? readdirSync(dir).sort() : []);

function inspect(file: string): { check: string; incidents: number; journal: string } {
  const db = new Database(file, { readonly: true, fileMustExist: true });
  try {
    return {
      check: db.pragma("integrity_check", { simple: true }) as string,
      incidents: (db.prepare("SELECT count(*) AS n FROM incidents").get() as { n: number }).n,
      journal: db.pragma("journal_mode", { simple: true }) as string,
    };
  } finally {
    db.close();
  }
}

describe("f0-backup", () => {
  it("a backup of a database with rows passes integrity_check, holds them, and is the only file it leaves", async () => {
    const { dir, dbPath } = seeded(500);
    const { io, out, err } = capture();
    const code = await main([], { F0_DB_PATH: dbPath }, io, { uid: 1000 });
    expect(err).toEqual([]);
    expect(code).toBe(0);

    const files = filesIn(backupsOf(dir));
    expect(files).toHaveLength(1);
    const name = files[0] ?? "";
    expect(name).toMatch(BACKUP_NAME);
    expect(name).toMatch(/^f0_deception-\d{8}T\d{6}Z\.db$/);
    const file = path.join(backupsOf(dir), name);
    expect(inspect(file)).toEqual({ check: "ok", incidents: 500, journal: "delete" });

    // Closed to everyone but the API's user.
    expect(statSync(backupsOf(dir)).mode & 0o777).toBe(0o700);
    expect(statSync(file).mode & 0o777).toBe(0o600);

    const printed = out.join("\n");
    expect(printed).toContain(file);
    expect(printed).toContain(String(statSync(file).size));
    expect(printed).toMatch(/\b500 incidents\b/);
  });

  it("names the copy after the UTC time it was taken", async () => {
    const { dir, dbPath } = seeded(3);
    const result = await createBackup({ dbPath, now: new Date("2026-12-14T09:05:07.123Z") });
    expect(result.path).toBe(path.join(backupsOf(dir), "f0_deception-20261214T090507Z.db"));
    expect(result.incidents).toBe(3);
    expect(result.bytes).toBe(statSync(result.path).size);
  });

  it("a backup taken while another process inserts holds every row committed before it began, and the writer keeps committing", async () => {
    const { dir, dbPath } = seeded(4000, 1000);
    // A second process, as the API is: one incident per transaction, WAL and
    // synchronous FULL as the API's connection sets them.
    const writer = spawn(
      process.execPath,
      [
        "-e",
        `
        const Database = require("better-sqlite3");
        const db = new Database(process.argv[1]);
        db.pragma("journal_mode = WAL");
        db.pragma("synchronous = FULL");
        db.pragma("busy_timeout = 5000");
        const insert = db.prepare("INSERT INTO incidents (id, token_id, severity, event, seen_at, received_at) VALUES (?, ?, 'low', '{}', ?, ?)");
        let i = 0;
        const step = () => {
          for (let k = 0; k < 5; k++) {
            const at = new Date().toISOString();
            insert.run("live" + String(i++).padStart(8, "0"), process.argv[2], at, at);
          }
          setImmediate(step);
        };
        step();
        `,
        dbPath,
        TOKEN,
      ],
      { cwd: apiDir, stdio: ["ignore", "ignore", "pipe"] },
    );
    children.push(writer);
    let writerErr = "";
    writer.stderr?.on("data", (c: Buffer) => (writerErr += c.toString()));

    const observer = new Database(dbPath, { readonly: true, fileMustExist: true });
    const live = () => (observer.prepare("SELECT count(*) AS n FROM incidents WHERE id LIKE 'live%'").get() as { n: number }).n;
    try {
      await vi.waitFor(() => expect(live(), writerErr).toBeGreaterThan(20), { timeout: 10_000, interval: 20 });

      const committedBefore = new Set(
        (observer.prepare("SELECT id FROM incidents").all() as { id: string }[]).map((r) => r.id),
      );
      const seen: number[] = [];
      const pause = new Int32Array(new SharedArrayBuffer(4));
      const result = await createBackup({
        dbPath,
        // Small steps, each followed by a short pause, so the copy spans
        // well over a hundred milliseconds of the writer's commits.
        pagesPerStep: 16,
        onProgress: () => {
          seen.push(live());
          Atomics.wait(pause, 0, 0, 2);
        },
      });

      expect(writerErr).toBe("");
      expect(writer.exitCode).toBeNull();
      // Many steps, and the writer committed between the first and the last.
      expect(seen.length).toBeGreaterThan(50);
      const first = seen[0] ?? 0;
      const last = seen[seen.length - 1] ?? 0;
      expect(last).toBeGreaterThan(first);

      const copy = new Database(result.path, { readonly: true, fileMustExist: true });
      try {
        expect(copy.pragma("integrity_check", { simple: true })).toBe("ok");
        const inCopy = new Set((copy.prepare("SELECT id FROM incidents").all() as { id: string }[]).map((r) => r.id));
        for (const id of committedBefore) expect(inCopy.has(id), id).toBe(true);
        expect(result.incidents).toBe(inCopy.size);
        // One snapshot: rows the writer committed while the copy was made are not in it.
        const total = (observer.prepare("SELECT count(*) AS n FROM incidents").get() as { n: number }).n;
        expect(inCopy.size).toBeLessThan(total);
      } finally {
        copy.close();
      }
      expect(filesIn(backupsOf(dir))).toEqual([path.basename(result.path)]);
    } finally {
      observer.close();
    }
  });

  it("a copy that fails integrity_check is removed and the command fails", async () => {
    const { dir, dbPath } = seeded(2000, 500);
    // Overwrite a leaf page of an incidents index with garbage: the online
    // backup copies pages as they are, so the copy carries the damage.
    const db = new Database(dbPath);
    const page = (
      db.prepare("SELECT pageno FROM dbstat WHERE name = 'incidents_seen_idx' AND pagetype = 'leaf' LIMIT 1 OFFSET 1").get() as
        | { pageno: number }
        | undefined
    )?.pageno;
    const pageSize = db.pragma("page_size", { simple: true }) as number;
    db.pragma("wal_checkpoint(TRUNCATE)");
    db.close();
    expect(page).toBeGreaterThan(1);
    const fd = openSync(dbPath, "r+");
    writeSync(fd, Buffer.alloc(pageSize, 0xa5), 0, pageSize, ((page ?? 2) - 1) * pageSize);
    closeSync(fd);

    const { io, out, err } = capture();
    const code = await main([], { F0_DB_PATH: dbPath }, io, { uid: 1000 });
    expect(code).not.toBe(0);
    expect(out).toEqual([]);
    expect(err.join("\n")).toMatch(/integrity/i);
    expect(filesIn(backupsOf(dir))).toEqual([]);
  });

  it.skipIf(process.getuid?.() === 0)("a write failure leaves no partial file and exits non-zero", async () => {
    const { dir, dbPath } = seeded(50);
    mkdirSync(backupsOf(dir), { mode: 0o500 });
    chmodSync(backupsOf(dir), 0o500);
    const { io, out, err } = capture();
    const code = await main([], { F0_DB_PATH: dbPath }, io, { uid: 1000 });
    expect(code).not.toBe(0);
    expect(out).toEqual([]);
    expect(err.length).toBeGreaterThan(0);
    chmodSync(backupsOf(dir), 0o700);
    expect(filesIn(backupsOf(dir))).toEqual([]);
  });

  it("a database that does not exist is an error, and nothing is created", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "f0-backup-test-"));
    dirs.push(dir);
    const dbPath = path.join(dir, "f0_deception.db");
    const { io, err } = capture();
    const code = await main([], { F0_DB_PATH: dbPath }, io, { uid: 1000 });
    expect(code).not.toBe(0);
    expect(err.join("\n")).toMatch(/F0_DB_PATH/);
    expect(filesIn(dir)).toEqual([]);
  });

  it.each([
    ["../x.db"],
    ["a/b.db"],
    ["/tmp/x.db"],
    ["..\\x.db"],
    [".."],
    ["."],
    ["x..db"],
    [".hidden.db"],
    [""],
  ])("--out %j is refused: a bare file name only", async (name) => {
    const { dir, dbPath } = seeded(5);
    const { io, out, err } = capture();
    const code = await main(["--out", name], { F0_DB_PATH: dbPath }, io, { uid: 1000 });
    expect(code).toBe(2);
    expect(out).toEqual([]);
    expect(err.join("\n")).toMatch(/--out/);
    expect(filesIn(backupsOf(dir))).toEqual([]);
    expect(filesIn(dir).filter((f) => f !== "f0_deception.db" && !f.startsWith("f0_deception.db-"))).toEqual([]);
  });

  it("--out names the copy, still under backups/, and never replaces one", async () => {
    const { dir, dbPath } = seeded(7);
    const first = capture();
    expect(await main(["--out", "before-upgrade.db"], { F0_DB_PATH: dbPath }, first.io, { uid: 1000 })).toBe(0);
    const file = path.join(backupsOf(dir), "before-upgrade.db");
    expect(inspect(file).incidents).toBe(7);
    const size = statSync(file).size;

    const again = capture();
    expect(await main(["--out=before-upgrade.db"], { F0_DB_PATH: dbPath }, again.io, { uid: 1000 })).not.toBe(0);
    expect(again.err.join("\n")).toMatch(/exists/);
    expect(statSync(file).size).toBe(size);
    expect(filesIn(backupsOf(dir))).toEqual(["before-upgrade.db"]);
  });

  it("refuses unknown arguments, and to run as root", async () => {
    const { dir, dbPath } = seeded(1);
    const unknown = capture();
    expect(await main(["--force"], { F0_DB_PATH: dbPath }, unknown.io, { uid: 1000 })).toBe(2);
    const root = capture();
    expect(await main([], { F0_DB_PATH: dbPath }, root.io, { uid: 0 })).not.toBe(0);
    expect(root.err.join("\n")).toMatch(/root/);
    expect(filesIn(backupsOf(dir))).toEqual([]);
  });

  it("prints no configuration value, on success or on failure", async () => {
    const { dir, dbPath } = seeded(10);
    // Built at run time: the repository is scanned for secret-looking literals.
    const values = {
      F0_MASTER_KEY: randomBytes(32).toString("base64"),
      F0_ADMIN_TOKEN: randomBytes(24).toString("hex"),
      F0_INTERNAL_SECRET: randomBytes(24).toString("hex"),
      F0_ENROLLMENT_TOKEN: randomBytes(24).toString("hex"),
      F0_TOKEN_DOMAINS: `${randomBytes(6).toString("hex")}.example.test`,
    };
    const env = { ...values, F0_DB_PATH: dbPath };
    const runs = [
      await (async () => {
        const c = capture();
        expect(await main([], env, c.io, { uid: 1000 })).toBe(0);
        return c;
      })(),
      await (async () => {
        const c = capture();
        expect(await main([], { ...env, F0_DB_PATH: path.join(dir, "missing.db") }, c.io, { uid: 1000 })).not.toBe(0);
        return c;
      })(),
      await (async () => {
        const c = capture();
        expect(await main(["--out", "../x"], env, c.io, { uid: 1000 })).toBe(2);
        return c;
      })(),
    ];
    const printed = runs.flatMap((r) => [...r.out, ...r.err]).join("\n");
    expect(printed.length).toBeGreaterThan(0);
    for (const value of Object.values(values)) expect(printed).not.toContain(value);
  });
});
