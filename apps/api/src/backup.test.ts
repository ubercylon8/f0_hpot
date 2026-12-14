/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import { afterEach, describe, expect, it, vi } from "vitest";
import { BACKUP_NAME, BackupError, createBackup, main } from "./backup.js";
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

  it.skipIf(process.getuid?.() === 0)("a data directory it cannot write in is an error, and nothing is left", async () => {
    const { dir, dbPath } = seeded(50);
    // backups/ cannot be created beside the database (nor SQLite's -shm).
    chmodSync(dir, 0o500);
    try {
      const { io, out, err } = capture();
      const code = await main([], { F0_DB_PATH: dbPath }, io, { uid: 1000 });
      expect(code).toBe(1);
      expect(out).toEqual([]);
      expect(err.length).toBeGreaterThan(0);
    } finally {
      chmodSync(dir, 0o700);
    }
    expect(existsSync(backupsOf(dir))).toBe(false);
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

  // ------------------------------------------------------------ interrupted runs

  /**
   * A child process running the command (main, from the source through tsx)
   * with one page a step and a pause after each, so it is still copying when
   * the test signals it. It prints "copying" at its first step.
   */
  function slowChild(dbPath: string): { child: ChildProcess; copying: Promise<void>; exited: Promise<number | null> } {
    const child = spawn(
      process.execPath,
      [
        "--import",
        "tsx",
        "--input-type=module",
        "-e",
        `
        const { main } = await import("./src/backup.ts");
        const pause = new Int32Array(new SharedArrayBuffer(4));
        let said = false;
        const code = await main([], { F0_DB_PATH: process.argv[1] }, { out: () => {}, err: (l) => process.stderr.write(l + "\\n") }, {
          uid: 1000,
          signals: true,
          pagesPerStep: 1,
          onProgress: () => {
            if (!said) { said = true; process.stdout.write("copying\\n"); }
            Atomics.wait(pause, 0, 0, 5);
          },
        });
        process.exitCode = code;
        `,
        dbPath,
      ],
      { cwd: apiDir, stdio: ["ignore", "pipe", "pipe"] },
    );
    children.push(child);
    let stdout = "";
    let stderr = "";
    child.stderr?.on("data", (c: Buffer) => (stderr += c.toString()));
    const copying = new Promise<void>((resolve, reject) => {
      child.stdout?.on("data", (c: Buffer) => {
        stdout += c.toString();
        if (stdout.includes("copying")) resolve();
      });
      child.once("exit", (code) => reject(new Error(`exited ${code} before copying: ${stderr}`)));
    });
    const exited = new Promise<number | null>((resolve) => child.once("exit", (code) => resolve(code)));
    return { child, copying, exited };
  }

  const tempsIn = (dir: string) => filesIn(dir).filter((f) => f.startsWith(".f0-backup-"));

  it("a run stopped by SIGTERM or SIGINT removes its own temporary files and exits non-zero", async () => {
    for (const [signal, status] of [["SIGTERM", 143], ["SIGINT", 130]] as const) {
      const { dir, dbPath } = seeded(2000, 1000);
      const run = slowChild(dbPath);
      await run.copying;
      expect(tempsIn(backupsOf(dir)).length, "a temporary copy while it runs").toBeGreaterThan(0);
      run.child.kill(signal);
      expect(await run.exited, signal).toBe(status);
      expect(filesIn(backupsOf(dir)), signal).toEqual([]);
    }
  });

  it("the next run removes the temporary files of a run that was killed, and no live run's", async () => {
    const { dir, dbPath } = seeded(2000, 1000);
    const run = slowChild(dbPath);
    await run.copying;
    const pid = run.child.pid ?? 0;
    run.child.kill("SIGKILL");
    await run.exited;
    const left = tempsIn(backupsOf(dir));
    expect(left.length, "SIGKILL leaves the copy behind").toBeGreaterThan(0);
    expect(left.every((f) => f.startsWith(`.f0-backup-${pid}-`))).toBe(true);

    // A live process's temporary file, and a link named like a dead one's.
    const alive = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], { stdio: "ignore" });
    children.push(alive);
    const liveTemp = `.f0-backup-${alive.pid ?? 0}-abcdef.tmp`;
    writeFileSync(path.join(backupsOf(dir), liveTemp), "live", { mode: 0o600 });
    const outside = path.join(dir, "outside.txt");
    writeFileSync(outside, "keep me");
    const link = `.f0-backup-${pid}-012345.tmp`;
    symlinkSync(outside, path.join(backupsOf(dir), link));

    const { io, err } = capture();
    expect(await main([], { F0_DB_PATH: dbPath }, io, { uid: 1000 })).toBe(0);
    expect(err).toEqual([]);
    const after = filesIn(backupsOf(dir));
    expect(after.filter((f) => BACKUP_NAME.test(f))).toHaveLength(1);
    expect(after.filter((f) => f.startsWith(".f0-backup-")).sort()).toEqual([link, liveTemp].sort());
    expect(lstatSync(path.join(backupsOf(dir), link)).isSymbolicLink()).toBe(true);
    expect(readFileSync(outside, "utf8")).toBe("keep me");
  });

  it("a failure in the middle of the copy removes the partial file", async () => {
    const { dir, dbPath } = seeded(2000, 500);
    let steps = 0;
    const failing = createBackup({
      dbPath,
      pagesPerStep: 4,
      onProgress: () => {
        steps += 1;
        if (steps === 3) throw new Error("injected write failure");
      },
    });
    await expect(failing).rejects.toBeInstanceOf(BackupError);
    await expect(failing).rejects.toThrow(/injected write failure/);
    expect(steps).toBe(3);
    expect(filesIn(backupsOf(dir))).toEqual([]);
  });

  // ------------------------------------------------------------ guards

  it("refuses when the volume has too little free space for the copy", async () => {
    const { dir, dbPath } = seeded(200);
    const tight = await createBackup({ dbPath, statfs: () => ({ bavail: 1, bsize: 4096 }) }).then(
      () => null,
      (err: unknown) => err,
    );
    expect(tight).toBeInstanceOf(BackupError);
    expect(String((tight as Error).message)).toMatch(/free space/);
    expect(filesIn(backupsOf(dir))).toEqual([]);
    // Enough: the size of the database plus 10 % and 64 MiB.
    const result = await createBackup({ dbPath, statfs: () => ({ bavail: 1_000_000, bsize: 4096 }) });
    expect(result.incidents).toBe(200);
  });

  it("a full disk (bavail 0) is refused like any shortfall", async () => {
    const { dir, dbPath } = seeded(20);
    const { io, out, err } = capture();
    expect(await main([], { F0_DB_PATH: dbPath }, io, { uid: 1000, statfs: () => ({ bavail: 0, bsize: 4096 }) })).toBe(1);
    expect(out).toEqual([]);
    expect(err.join("\n")).toMatch(/not enough free space/);
    expect(filesIn(backupsOf(dir))).toEqual([]);
  });

  it.each([
    ["statfs throws", () => { throw Object.assign(new Error("statfs not supported"), { code: "ENOSYS" }); }],
    ["statfs reports no number", () => ({ bavail: Number.NaN, bsize: 4096 })],
  ])("when free space cannot be known (%s) it warns and makes the backup", async (_label, statfs) => {
    const { dir, dbPath } = seeded(20);
    const { io, out, err } = capture();
    expect(await main([], { F0_DB_PATH: dbPath }, io, { uid: 1000, statfs })).toBe(0);
    expect(err.join("\n")).toMatch(/warning: free space could not be checked/);
    expect(out.join("\n")).toMatch(/20 incidents/);
    expect(filesIn(backupsOf(dir)).filter((f) => BACKUP_NAME.test(f))).toHaveLength(1);
  });

  it("closes an existing backups/ of its own user to 0700, and refuses one of another user", async () => {
    const { dir, dbPath } = seeded(5);
    mkdirSync(backupsOf(dir), { mode: 0o755 });
    chmodSync(backupsOf(dir), 0o755);
    const { io } = capture();
    expect(await main([], { F0_DB_PATH: dbPath }, io, { uid: 1000 })).toBe(0);
    expect(statSync(backupsOf(dir)).mode & 0o777).toBe(0o700);

    const other = (process.getuid?.() ?? 1000) + 1;
    const refused = await createBackup({ dbPath, out: "x.db", ownerUid: other }).then(
      () => null,
      (err: unknown) => err,
    );
    expect(refused).toBeInstanceOf(BackupError);
    expect(String((refused as Error).message)).toMatch(/owned by another user/);
  });

  it("never replaces a file that takes the name while the copy is made", async () => {
    const { dir, dbPath } = seeded(2000, 500);
    const target = path.join(backupsOf(dir), "taken.db");
    let planted = false;
    const racing = await createBackup({
      dbPath,
      out: "taken.db",
      pagesPerStep: 8,
      onProgress: () => {
        if (!planted) {
          planted = true;
          writeFileSync(target, "someone else's", { mode: 0o600 });
        }
      },
    }).then(
      () => null,
      (err: unknown) => err,
    );
    expect(racing).toBeInstanceOf(BackupError);
    expect(String((racing as Error).message)).toMatch(/exists/);
    expect(readFileSync(target, "utf8")).toBe("someone else's");
    expect(filesIn(backupsOf(dir))).toEqual(["taken.db"]);
  });

  // ------------------------------------------------------------ --keep

  /** Back-date a file's modification time, as an earlier night's backup has. */
  const aged = (file: string, hours = 24) => {
    const at = new Date(Date.now() - hours * 3600_000);
    utimesSync(file, at, at);
  };

  function oldBackups(dir: string): { stamped: string[]; others: string[]; outside: string } {
    const b = backupsOf(dir);
    mkdirSync(b, { mode: 0o700 });
    const stamped = [
      "f0_deception-20260101T000000Z.db",
      "f0_deception-20260102T000000Z.db",
      "f0_deception-20260103T000000Z.db",
      "f0_deception-20260104T000000Z.db",
      "f0_deception-20260105T000000Z.db",
    ];
    for (const f of stamped) {
      writeFileSync(path.join(b, f), f, { mode: 0o600 });
      aged(path.join(b, f));
    }
    const outside = path.join(dir, "outside.db");
    writeFileSync(outside, "outside");
    // Not timestamp-named, or not regular files: never removed.
    writeFileSync(path.join(b, "before-upgrade.db"), "out", { mode: 0o600 });
    writeFileSync(path.join(b, "f0_deception-2025.db"), "near", { mode: 0o600 });
    writeFileSync(path.join(b, "f0_deception-20250101T000000Z.db.bak"), "near", { mode: 0o600 });
    symlinkSync(outside, path.join(b, "f0_deception-20240101T000000Z.db"));
    mkdirSync(path.join(b, "f0_deception-20240102T000000Z.db"));
    const others = [
      "before-upgrade.db",
      "f0_deception-2025.db",
      "f0_deception-20250101T000000Z.db.bak",
      "f0_deception-20240101T000000Z.db",
      "f0_deception-20240102T000000Z.db",
    ];
    return { stamped, others, outside };
  }

  it("--keep N removes the oldest timestamp-named backups beyond N, after the new one is verified, and nothing else", async () => {
    const { dir, dbPath } = seeded(5);
    const { stamped, others, outside } = oldBackups(dir);
    const { io, out, err } = capture();
    expect(await main(["--keep", "3"], { F0_DB_PATH: dbPath }, io, { uid: 1000 })).toBe(0);
    expect(err).toEqual([]);
    const after = filesIn(backupsOf(dir));
    const fresh = after.filter((f) => BACKUP_NAME.test(f) && !stamped.includes(f) && !others.includes(f));
    expect(fresh).toHaveLength(1);
    // The new one and the two newest old ones.
    expect(after.filter((f) => stamped.includes(f))).toEqual(stamped.slice(3));
    for (const f of others) expect(after, f).toContain(f);
    expect(readFileSync(outside, "utf8")).toBe("outside");
    expect(out.join("\n")).toMatch(/removed 3 older backups/);
  });

  it("--keep counts only timestamp-named copies: an --out copy is neither counted nor removed", async () => {
    const { dir, dbPath } = seeded(5);
    const { stamped } = oldBackups(dir);
    const { io } = capture();
    expect(await main(["--out", "nightly-extra.db", "--keep=2"], { F0_DB_PATH: dbPath }, io, { uid: 1000 })).toBe(0);
    const after = filesIn(backupsOf(dir));
    expect(after).toContain("nightly-extra.db");
    expect(after).toContain("before-upgrade.db");
    expect(after.filter((f) => stamped.includes(f))).toEqual(stamped.slice(3));
  });

  it("--keep never removes the copy it just made, even when other backups are dated later", async () => {
    const { dir, dbPath } = seeded(5);
    const b = backupsOf(dir);
    mkdirSync(b, { mode: 0o700 });
    // A clock set back, or files from one set ahead: these sort after the new copy.
    const future = ["f0_deception-20990101T000000Z.db", "f0_deception-20990102T000000Z.db", "f0_deception-20990103T000000Z.db"];
    for (const f of future) {
      writeFileSync(path.join(b, f), f, { mode: 0o600 });
      aged(path.join(b, f));
    }
    const { io, out, err } = capture();
    expect(await main(["--keep", "2"], { F0_DB_PATH: dbPath }, io, { uid: 1000 })).toBe(0);
    expect(err).toEqual([]);
    const written = /Backup written to (.+)$/.exec(out[0] ?? "")?.[1] ?? "";
    expect(existsSync(written), written).toBe(true);
    expect(inspect(written).incidents).toBe(5);
    // The new copy and the newest other one.
    expect(filesIn(b)).toEqual([path.basename(written), future[2] ?? ""].sort());
  });

  it("--keep 1 keeps only the new copy", async () => {
    const { dir, dbPath } = seeded(5);
    const { stamped } = oldBackups(dir);
    const { io } = capture();
    expect(await main(["--keep", "1"], { F0_DB_PATH: dbPath }, io, { uid: 1000 })).toBe(0);
    const left = filesIn(backupsOf(dir)).filter((f) => BACKUP_NAME.test(f) && lstatSync(path.join(backupsOf(dir), f)).isFile());
    expect(left).toHaveLength(1);
    expect(stamped).not.toContain(left[0]);
  });

  it("two overlapping --keep 1 runs never remove each other's new copy; an older backup still goes", async () => {
    const { dir, dbPath } = seeded(2000, 500);
    const b = backupsOf(dir);
    mkdirSync(b, { mode: 0o700 });
    const older = "f0_deception-20260101T000000Z.db";
    writeFileSync(path.join(b, older), "older", { mode: 0o600 });
    aged(path.join(b, older));
    // Interleaved on one event loop: each yields between steps of its copy,
    // so the second is still copying when the first prunes, and prunes after
    // the first's copy has its name.
    const [first, second] = await Promise.all([
      createBackup({ dbPath, keep: 1, pagesPerStep: 8, now: new Date("2026-12-14T03:15:00Z") }),
      createBackup({ dbPath, keep: 1, pagesPerStep: 16, now: new Date("2026-12-14T03:15:01Z") }),
    ]);
    expect(existsSync(first.path), "the first run's copy").toBe(true);
    expect(existsSync(second.path), "the second run's copy").toBe(true);
    expect(inspect(first.path).incidents).toBe(2000);
    expect(inspect(second.path).incidents).toBe(2000);
    expect(filesIn(b)).toEqual([path.basename(first.path), path.basename(second.path)].sort());
    expect([...first.removed, ...second.removed]).toEqual([older]);
  });

  it("a signal that arrives once the copy has its name neither removes it nor turns the run into a failure", async () => {
    const { dir, dbPath } = seeded(50);
    const { stamped } = oldBackups(dir);
    // The child signals itself while --keep removes the first old backup.
    const child = spawn(
      process.execPath,
      [
        "--import",
        "tsx",
        "--input-type=module",
        "-e",
        `
        import { rmSync } from "node:fs";
        const { main } = await import("./src/backup.ts");
        let signalled = false;
        const code = await main(["--keep", "1"], { F0_DB_PATH: process.argv[1] }, {
          out: (l) => process.stdout.write(l + "\\n"),
          err: (l) => process.stderr.write(l + "\\n"),
        }, {
          uid: 1000,
          signals: true,
          removeFile: (file) => {
            if (!signalled) { signalled = true; process.kill(process.pid, "SIGTERM"); }
            rmSync(file);
          },
        });
        process.exitCode = code;
        `,
        dbPath,
      ],
      { cwd: apiDir, stdio: ["ignore", "pipe", "pipe"] },
    );
    children.push(child);
    let stdout = "";
    let stderr = "";
    child.stdout?.on("data", (c: Buffer) => (stdout += c.toString()));
    child.stderr?.on("data", (c: Buffer) => (stderr += c.toString()));
    const code = await new Promise<number | null>((resolve) => child.once("exit", (c) => resolve(c)));
    expect(stderr).not.toMatch(/partial copy was removed/);
    expect(code, stderr).toBe(0);
    const written = /Backup written to (.+)$/m.exec(stdout)?.[1] ?? "";
    expect(existsSync(written), stdout).toBe(true);
    expect(inspect(written).incidents).toBe(50);
    // --keep ran to its end.
    expect(filesIn(backupsOf(dir)).filter((f) => stamped.includes(f))).toEqual([]);
  });

  it("--keep: a backup another run removed first is no error, and any other failure to remove is a warning, not a failed backup", async () => {
    const { dir, dbPath } = seeded(5);
    const { stamped } = oldBackups(dir);
    const { io, out, err } = capture();
    const code = await main(["--keep", "2"], { F0_DB_PATH: dbPath }, io, {
      uid: 1000,
      removeFile: (file: string) => {
        const base = path.basename(file);
        if (base === stamped[0]) {
          // As if a concurrent run had removed it a moment before.
          rmSync(file);
          throw Object.assign(new Error(`ENOENT: no such file, unlink '${file}'`), { code: "ENOENT" });
        }
        if (base === stamped[1]) throw Object.assign(new Error(`EACCES: permission denied, unlink '${file}'`), { code: "EACCES" });
        rmSync(file);
      },
    });
    expect(code).toBe(0);
    const printed = out.join("\n");
    expect(printed).toMatch(/Backup written to /);
    expect(printed).toMatch(/integrity_check ok/);
    // stamped[0] counts as gone; stamped[1] stays and is reported.
    expect(err.join("\n")).toMatch(/warning: .*could not be removed.*f0_deception-20260102T000000Z\.db/);
    expect(err.join("\n")).not.toMatch(/20260101T000000Z/);
    const after = filesIn(backupsOf(dir));
    expect(after).not.toContain(stamped[0]);
    expect(after).toContain(stamped[1]);
    expect(after).not.toContain(stamped[2]);
    expect(after).not.toContain(stamped[3]);
    expect(after).toContain(stamped[4]);
  });

  it("--keep removes nothing when the backup fails", async () => {
    const { dir, dbPath } = seeded(5);
    const { stamped, others } = oldBackups(dir);
    const { io } = capture();
    // The name is taken: the run fails after the copy.
    expect(await main(["--out", "before-upgrade.db", "--keep", "1"], { F0_DB_PATH: dbPath }, io, { uid: 1000 })).toBe(1);
    expect(filesIn(backupsOf(dir))).toEqual([...stamped, ...others].sort());
  });

  it.each([["0"], ["366"], ["x"], ["1.5"], ["-1"], [""]])("--keep %j is refused: a whole number from 1 to 365", async (n) => {
    const { dir, dbPath } = seeded(1);
    const { io, err } = capture();
    expect(await main(["--keep", n], { F0_DB_PATH: dbPath }, io, { uid: 1000 })).toBe(2);
    expect(err.join("\n")).toMatch(/--keep/);
    expect(filesIn(backupsOf(dir))).toEqual([]);
  });
});
