/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { chmodSync, closeSync, existsSync, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, renameSync, rmSync, statSync, unlinkSync } from "node:fs";
import path from "node:path";
import Database from "better-sqlite3";

/**
 * f0-backup: a consistent copy of the API's database, taken while the API
 * runs (`docker compose exec api f0-backup [--out <name>]`, as the API's own
 * user). The copy is made by SQLite's online backup from a read-only
 * connection that holds one read transaction for the whole copy: in WAL mode
 * a reader never blocks the API's writer, and the held snapshot keeps the
 * backup from restarting each time the API commits (without it, a stepped
 * backup of a database that is written to all the time never finishes).
 * The copy is written under a temporary name in `<data dir>/backups/`, made
 * self-contained (rollback journal, so no -wal file belongs to it), opened
 * read-only and checked (`PRAGMA integrity_check` must answer exactly `ok`,
 * and the incidents are counted), and only then given its name. On any
 * failure nothing is left behind and the exit status is not 0.
 *
 * It writes nowhere but that directory, never prints a configuration value
 * or anything read from the database other than the incident count, and
 * does not start as root.
 */

/** The name a backup gets when --out is not given: `f0_deception-<UTC YYYYMMDDTHHMMSSZ>.db`. */
export const BACKUP_NAME = /^f0_deception-\d{8}T\d{6}Z\.db$/;

/** Pages copied between two yields of the event loop (4 MiB at the API's 4 KiB page). */
export const DEFAULT_PAGES_PER_STEP = 1024;

/** A bare file name: no separator, no `..`, not hidden (the temporary files start with a dot). */
const OUT_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

const USAGE = "usage: f0-backup [--out <name>]";

/** A mistake in the command line (exit status 2). */
export class UsageError extends Error {}

/** The backup failed; nothing was left behind (exit status 1). */
export class BackupError extends Error {}

export interface BackupOptions {
  /** The live database (F0_DB_PATH). */
  dbPath: string;
  /** A bare file name for the copy, under backups/; default the UTC time. */
  out?: string;
  now?: Date;
  pagesPerStep?: number;
  /** Called after each step of the copy. */
  onProgress?: (progress: { totalPages: number; remainingPages: number }) => void;
}

export interface BackupResult {
  path: string;
  bytes: number;
  incidents: number;
}

export function timestampName(now: Date): string {
  const iso = now.toISOString(); // 2026-12-14T09:05:07.123Z
  const digits = (from: number, to: number) => iso.slice(from, to);
  return `f0_deception-${digits(0, 4)}${digits(5, 7)}${digits(8, 10)}T${digits(11, 13)}${digits(14, 16)}${digits(17, 19)}Z.db`;
}

export function checkOutName(name: string): string {
  if (!OUT_NAME.test(name) || name.includes("..")) {
    throw new UsageError(
      "--out takes a bare file name (letters, digits, '.', '_' and '-', not starting with '.'; no path separator, no '..'); the copy is always written under backups/ beside the database",
    );
  }
  return name;
}

function message(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** Remove a file if it is there; never throws. */
function removeQuietly(file: string): void {
  try {
    rmSync(file, { force: true });
  } catch {
    // Reported by the caller's own error; nothing more to do.
  }
}

function syncDir(dir: string): void {
  let fd: number | undefined;
  try {
    fd = openSync(dir, "r");
    fsyncSync(fd);
  } catch {
    // Not every file system lets a directory be synced; the file itself was.
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** `<data dir>/backups`, created 0700 when missing; refused when it is anything but a directory. */
function backupsDirFor(dataDir: string): string {
  const dir = path.join(dataDir, "backups");
  let created = false;
  try {
    mkdirSync(dir, { mode: 0o700 });
    created = true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw new BackupError(`cannot create ${dir}: ${message(err)}`);
  }
  const stat = lstatSync(dir);
  if (!stat.isDirectory()) throw new BackupError(`${dir} is not a directory (a link is refused): move it away and run again`);
  if (created) chmodSync(dir, 0o700);
  return dir;
}

/** The read-only check of a finished copy: the incident count, or a BackupError. */
function verify(file: string): number {
  const copy = new Database(file, { readonly: true, fileMustExist: true });
  try {
    let rows: { integrity_check: string }[];
    try {
      rows = copy.prepare("PRAGMA integrity_check").all() as { integrity_check: string }[];
    } catch (err) {
      throw new BackupError(`the copy failed PRAGMA integrity_check (${message(err)}): the live database may be damaged`);
    }
    const first = rows[0]?.integrity_check;
    if (rows.length !== 1 || first !== "ok") {
      throw new BackupError(
        `the copy failed PRAGMA integrity_check (${rows.length} problem${rows.length === 1 ? "" : "s"}; first: ${String(first ?? "none").slice(0, 200)}): the live database may be damaged`,
      );
    }
    let count: { n: number } | undefined;
    try {
      count = copy.prepare("SELECT count(*) AS n FROM incidents").get() as { n: number } | undefined;
    } catch (err) {
      throw new BackupError(`the copy has no incidents table (${message(err)}): F0_DB_PATH does not name the API's database`);
    }
    return count?.n ?? 0;
  } finally {
    copy.close();
  }
}

export async function createBackup(opts: BackupOptions): Promise<BackupResult> {
  const name = opts.out === undefined ? timestampName(opts.now ?? new Date()) : checkOutName(opts.out);
  const dbPath = path.resolve(opts.dbPath);
  const pagesPerStep = opts.pagesPerStep ?? DEFAULT_PAGES_PER_STEP;

  // Read-only, and never created: a wrong F0_DB_PATH fails here.
  let source: Database.Database;
  try {
    source = new Database(dbPath, { readonly: true, fileMustExist: true });
  } catch (err) {
    throw new BackupError(`cannot open the database F0_DB_PATH names: ${message(err)}`);
  }

  const created: string[] = [];
  let tmp: string | undefined;
  try {
    source.pragma("busy_timeout = 5000");
    const dir = backupsDirFor(path.dirname(dbPath));
    const target = path.join(dir, name);
    if (existsSync(target)) throw new BackupError(`${target} exists: give another name with --out`);

    // Created here, 0600, so SQLite writes into a file only this user reads.
    tmp = path.join(dir, `.f0-backup-${process.pid}-${randomBytes(6).toString("hex")}.tmp`);
    try {
      closeSync(openSync(tmp, "wx", 0o600));
    } catch (err) {
      tmp = undefined;
      throw new BackupError(`cannot write in ${dir}: ${message(err)}`);
    }
    created.push(tmp, `${tmp}-journal`, `${tmp}-wal`, `${tmp}-shm`);

    // One read transaction for the whole copy: a fixed snapshot of the
    // database as it was here, which the API's commits do not disturb.
    try {
      source.exec("BEGIN");
      source.prepare("SELECT count(*) FROM sqlite_schema").get();
    } catch (err) {
      throw new BackupError(`cannot read the database F0_DB_PATH names: ${message(err)}`);
    }
    try {
      await source.backup(tmp, {
        progress: (progress) => {
          opts.onProgress?.(progress);
          return pagesPerStep;
        },
      });
    } catch (err) {
      throw new BackupError(`the copy failed: ${message(err)}`);
    } finally {
      if (source.inTransaction) source.exec("COMMIT");
    }

    // The copy carries the live file's WAL flag; a restored file should need
    // nothing beside it (the API switches it back to WAL when it opens it).
    try {
      const copy = new Database(tmp, { fileMustExist: true });
      try {
        copy.pragma("journal_mode = DELETE");
      } finally {
        copy.close();
      }
    } catch (err) {
      throw new BackupError(`the copy could not be finished: ${message(err)}`);
    }

    const incidents = verify(tmp);

    // Never replace a file: a hard link fails when the name is taken.
    try {
      linkSync(tmp, target);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "EEXIST") throw new BackupError(`${target} exists: give another name with --out`);
      // A file system without hard links.
      if (existsSync(target)) throw new BackupError(`${target} exists: give another name with --out`);
      try {
        renameSync(tmp, target);
      } catch (renameErr) {
        throw new BackupError(`cannot name the copy ${target}: ${message(renameErr)}`);
      }
    }
    removeQuietly(tmp);
    syncDir(dir);
    return { path: target, bytes: statSync(target).size, incidents };
  } catch (err) {
    for (const file of created) removeQuietly(file);
    throw err instanceof BackupError || err instanceof UsageError ? err : new BackupError(message(err));
  } finally {
    source.close();
  }
}

export interface BackupIo {
  out(line: string): void;
  err(line: string): void;
}

function parseArgs(argv: string[]): { out?: string } {
  let out: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? "";
    if (arg === "--out") {
      const value = argv[i + 1];
      if (value === undefined) throw new UsageError("--out needs a file name");
      out = value;
      i++;
    } else if (arg.startsWith("--out=")) {
      out = arg.slice("--out=".length);
    } else {
      throw new UsageError(`unknown argument ${JSON.stringify(arg.slice(0, 40))}`);
    }
  }
  if (out !== undefined) checkOutName(out);
  return out === undefined ? {} : { out };
}

/** The command: its exit status (0 done, 1 failed, 2 usage). */
export async function main(
  argv: string[],
  env: Record<string, string | undefined>,
  io: BackupIo,
  opts: { uid?: number } = {},
): Promise<number> {
  if (argv.includes("--help") || argv.includes("-h")) {
    io.out(USAGE);
    io.out("Writes a verified copy of the API's database (F0_DB_PATH) to backups/ beside it.");
    return 0;
  }
  let args: { out?: string };
  try {
    args = parseArgs(argv);
  } catch (err) {
    io.err(`f0-backup: ${message(err)}`);
    io.err(USAGE);
    return 2;
  }
  if (opts.uid === 0) {
    io.err("f0-backup: refusing to run as root: run it as the API's own user (docker compose exec api f0-backup), so the copy and backups/ belong to that user");
    return 1;
  }
  try {
    const result = await createBackup({ dbPath: env.F0_DB_PATH || "./f0_deception.db", ...args });
    io.out(`Backup written to ${result.path}`);
    io.out(`${result.bytes} bytes, ${result.incidents} incidents, integrity_check ok`);
    return 0;
  } catch (err) {
    io.err(`f0-backup: ${message(err)}`);
    return err instanceof UsageError ? 2 : 1;
  }
}
