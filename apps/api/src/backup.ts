/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  rmSync,
  statfsSync,
  statSync,
  type Stats,
} from "node:fs";
import { constants as osConstants } from "node:os";
import path from "node:path";
import Database from "better-sqlite3";

/**
 * f0-backup: a consistent copy of the API's database, taken while the API
 * runs (`docker compose exec api f0-backup [--out <name>] [--keep <N>]`, as
 * the API's own user). The copy is made by SQLite's online backup from a
 * read-only connection that holds one read transaction for the whole copy:
 * in WAL mode a reader never blocks the API's writer, and the held snapshot
 * keeps the backup from restarting each time the API commits (without it, a
 * stepped backup of a database that is written to all the time never
 * finishes). The cost: the API's WAL cannot be checkpointed past the
 * snapshot until the copy ends, so it grows by what the API writes
 * meanwhile, and the API's truncating checkpoints answer busy (and are
 * retried at their next run) while it lasts.
 *
 * The copy is written under a temporary name in `<data dir>/backups/` (only
 * after a check that the volume has room for it), made self-contained
 * (rollback journal, so no -wal file belongs to it), opened read-only and
 * checked (`PRAGMA integrity_check` must answer exactly `ok`, and the
 * incidents are counted), and only then given its name, never replacing a
 * file. On any failure, and on SIGINT, SIGTERM or SIGHUP while it copies,
 * it removes what it wrote and exits non-zero; once the copy is taken, the
 * check, the naming and --keep run to their end. The temporary files of a
 * run that could not clean up (SIGKILL, a container stopped under it) are
 * removed by the next run. With --keep, the oldest timestamp-named backups
 * beyond N go once the new copy is verified, never one written since the
 * run started (an overlapping run's).
 *
 * It writes nowhere but that directory, never prints a configuration value
 * or anything read from the database other than the incident count, and
 * does not start as root.
 */

/** The name a backup gets when --out is not given: `f0_deception-<UTC YYYYMMDDTHHMMSSZ>.db`. */
export const BACKUP_NAME = /^f0_deception-\d{8}T\d{6}Z\.db$/;

/** Pages copied between two yields of the event loop (4 MiB at the API's 4 KiB page). */
export const DEFAULT_PAGES_PER_STEP = 1024;

/** --keep's range. */
export const KEEP_MAX = 365;

/** A bare file name: no separator, no `..`, not hidden (the temporary files start with a dot). */
const OUT_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/** A run's temporary files: `.f0-backup-<pid>-<hex>.tmp` and SQLite's files beside it. */
const TEMP_NAME = /^\.f0-backup-([1-9]\d{0,9})-[0-9a-f]+\.tmp(?:-journal|-wal|-shm)?$/;

/** Free space the copy needs beyond the database's size: 10 %, plus this. */
const SPACE_MARGIN_BYTES = 64 * 1024 * 1024;

/**
 * A timestamp-named backup modified this long before a run started, or
 * later, is never removed by its --keep: it may be the new copy of a run
 * that overlaps this one. The margin covers a file system whose clock is
 * coarser than the process's (FAT keeps 2 s).
 */
export const KEEP_SPARES_NEWER_THAN_MS = 60_000;

/** Signals that end a run after it removed its files. */
const SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"] as const;

const USAGE = "usage: f0-backup [--out <name>] [--keep <N>]";

/** A mistake in the command line (exit status 2). */
export class UsageError extends Error {}

/** The backup failed; nothing was left behind (exit status 1). */
export class BackupError extends Error {}

export interface FreeSpace {
  bavail: number | bigint;
  bsize: number | bigint;
}

export interface BackupOptions {
  /** The live database (F0_DB_PATH). */
  dbPath: string;
  /** A bare file name for the copy, under backups/; default the UTC time. */
  out?: string;
  /** After the copy is verified, keep only the newest N timestamp-named backups. */
  keep?: number;
  now?: Date;
  pagesPerStep?: number;
  /** Called after each step of the copy. */
  onProgress?: (progress: { totalPages: number; remainingPages: number }) => void;
  /** On SIGINT, SIGTERM and SIGHUP during the run: remove what it wrote and exit 128 + the signal's number. */
  signals?: boolean;
  /** The free space of a directory (default fs.statfsSync). When it fails, the check is skipped with a warning. */
  statfs?: (dir: string) => FreeSpace;
  /** How --keep removes a file (default fs.rmSync). */
  removeFile?: (file: string) => void;
  /** The user backups/ and the files it removes must belong to (default this process's). */
  ownerUid?: number;
}

export interface BackupResult {
  path: string;
  bytes: number;
  incidents: number;
  /** Older timestamp-named backups --keep removed. */
  removed: string[];
  /** What went wrong without failing the backup (the copy is written and verified). */
  warnings: string[];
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

export function checkKeep(value: string): number {
  const n = /^\d{1,3}$/.test(value) ? Number(value) : NaN;
  if (!Number.isInteger(n) || n < 1 || n > KEEP_MAX) {
    throw new UsageError(`--keep takes a whole number of backups from 1 to ${KEEP_MAX}`);
  }
  return n;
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

/** fsync a directory, best effort; never throws. */
function syncDir(dir: string): void {
  let fd: number | undefined;
  try {
    fd = openSync(dir, "r");
    fsyncSync(fd);
  } catch {
    // Not every file system lets a directory be synced; the file itself was.
  } finally {
    try {
      if (fd !== undefined) closeSync(fd);
    } catch {
      // Nothing was written through this descriptor: nothing is lost with it.
    }
  }
}

const mib = (bytes: number) => Math.ceil(bytes / (1024 * 1024)).toLocaleString("en-US");

/**
 * `<data dir>/backups`: created 0700 when missing; when it exists, closed to
 * 0700 if it belongs to `ownerUid`, refused if it belongs to another user or
 * is anything but a directory (a link included).
 */
function backupsDirFor(dataDir: string, ownerUid: number | undefined): string {
  const dir = path.join(dataDir, "backups");
  try {
    mkdirSync(dir, { mode: 0o700 });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw new BackupError(`cannot create ${dir}: ${message(err)}`);
  }
  const stat = lstatSync(dir);
  if (!stat.isDirectory()) throw new BackupError(`${dir} is not a directory (a link is refused): move it away and run again`);
  if (ownerUid !== undefined && stat.uid !== ownerUid) {
    throw new BackupError(`${dir} is owned by another user (uid ${stat.uid}): run f0-backup as the API's user, or give the directory to it`);
  }
  if ((stat.mode & 0o777) !== 0o700) {
    try {
      chmodSync(dir, 0o700);
    } catch (err) {
      throw new BackupError(`cannot close ${dir} to its owner (0700): ${message(err)}`);
    }
  }
  return dir;
}

/** The entry's lstat when it is a regular file of `ownerUid` (never a link); else undefined. */
function ownRegularFile(file: string, ownerUid: number | undefined): Stats | undefined {
  let stat: Stats;
  try {
    stat = lstatSync(file);
  } catch {
    return undefined;
  }
  if (!stat.isFile()) return undefined;
  if (ownerUid !== undefined && stat.uid !== ownerUid) return undefined;
  return stat;
}

function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    // EPERM: it exists, under another user.
    return (err as NodeJS.ErrnoException).code !== "ESRCH";
  }
}

/** Remove the temporary files of runs whose process is gone; never another live run's, never a link. */
function sweepStaleTemps(dir: string, ownerUid: number | undefined): void {
  for (const name of readdirSync(dir)) {
    const match = TEMP_NAME.exec(name);
    if (!match) continue;
    const pid = Number(match[1]);
    if (pid === process.pid || processAlive(pid)) continue;
    const file = path.join(dir, name);
    if (ownRegularFile(file, ownerUid)) removeQuietly(file);
  }
}

/** The incident count of a finished copy, checked read-only; or a BackupError. */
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

/**
 * --keep: of the timestamp-named backups (regular files of `ownerUid` only)
 * other than `justMade`, the oldest beyond `keep` are removed. `justMade` is
 * never removed, whatever the clock said, and counts as one of the `keep`
 * when it is timestamp-named itself. Nor is a backup modified since
 * `startedAt` (less KEEP_SPARES_NEWER_THAN_MS): it may be the new copy of a
 * run that overlaps this one, so two overlapping runs (a nightly
 * `--keep 1` and a manual one) can only leave one backup too many, never
 * none; the run that started last always keeps its own. A file already
 * gone (another run removed it) is no error; any other failure, listing the
 * directory included, is a warning: the backup is written either way.
 */
function pruneTimestamped(
  dir: string,
  justMade: string,
  keep: number,
  startedAt: number,
  ownerUid: number | undefined,
  removeFile: (file: string) => void,
): { removed: string[]; warnings: string[] } {
  const removed: string[] = [];
  const warnings: string[] = [];
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch (err) {
    warnings.push(`warning: --keep could not list ${dir} (${message(err)}); nothing was removed, the new backup is written and verified`);
    return { removed, warnings };
  }
  const candidates: string[] = [];
  let spared = 0;
  for (const name of names) {
    if (name === justMade || !BACKUP_NAME.test(name)) continue;
    const stat = ownRegularFile(path.join(dir, name), ownerUid);
    if (stat === undefined) continue;
    if (stat.mtimeMs >= startedAt - KEEP_SPARES_NEWER_THAN_MS) spared += 1;
    else candidates.push(name);
  }
  candidates.sort();
  // The spared ones count as kept: they are as new as this run's own.
  const keepOthers = Math.max(0, (BACKUP_NAME.test(justMade) ? keep - 1 : keep) - spared);
  const old = candidates.slice(0, Math.max(0, candidates.length - keepOthers));
  for (const name of old) {
    try {
      removeFile(path.join(dir, name));
      removed.push(name);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") continue;
      warnings.push(`--keep: ${path.join(dir, name)} could not be removed (${message(err)}); the new backup is written and verified`);
    }
  }
  if (removed.length > 0) syncDir(dir);
  return { removed, warnings };
}

export async function createBackup(opts: BackupOptions): Promise<BackupResult> {
  const name = opts.out === undefined ? timestampName(opts.now ?? new Date()) : checkOutName(opts.out);
  const dbPath = path.resolve(opts.dbPath);
  const pagesPerStep = opts.pagesPerStep ?? DEFAULT_PAGES_PER_STEP;
  const ownerUid = opts.ownerUid ?? process.getuid?.();
  // Wall-clock, as file modification times are (not opts.now, which only names the copy).
  const startedAt = Date.now();
  const statfs = opts.statfs ?? ((dir: string) => statfsSync(dir));
  const removeFile = opts.removeFile ?? ((file: string) => rmSync(file));
  const warnings: string[] = [];

  // Read-only, and never created: a wrong F0_DB_PATH fails here.
  let source: Database.Database;
  try {
    source = new Database(dbPath, { readonly: true, fileMustExist: true });
  } catch (err) {
    throw new BackupError(`cannot open the database F0_DB_PATH names: ${message(err)}`);
  }

  const created: string[] = [];
  // Set once the verified copy has its name: from then on a stop removes nothing.
  let named: string | undefined;
  // Node runs this from the event loop, so only while the copy itself runs
  // (between its steps): what follows it (the check, the naming, --keep)
  // is synchronous, and a signal that arrives meanwhile is taken by Node
  // and dropped when the handlers are removed at the end. The run then
  // finishes and reports as usual. `named` keeps the message true should
  // that ever change.
  const onSignal = (signal: NodeJS.Signals) => {
    if (named !== undefined) {
      process.stderr.write(`f0-backup: stopped by ${signal} after the backup was written and verified (${named}); --keep may have stopped part-way\n`);
      process.exit(0);
    }
    for (const file of created) removeQuietly(file);
    process.stderr.write(`f0-backup: stopped by ${signal}; the partial copy was removed\n`);
    process.exit(128 + (osConstants.signals[signal] ?? 1));
  };
  let listening = false;
  try {
    source.pragma("busy_timeout = 5000");
    // One read transaction for the whole copy: a fixed snapshot of the
    // database as it was here, which the API's commits do not disturb.
    let bytes: number;
    try {
      source.exec("BEGIN");
      source.prepare("SELECT count(*) FROM sqlite_schema").get();
      const pages = source.pragma("page_count", { simple: true }) as number;
      const pageSize = source.pragma("page_size", { simple: true }) as number;
      bytes = pages * pageSize;
    } catch (err) {
      throw new BackupError(`cannot read the database F0_DB_PATH names: ${message(err)}`);
    }

    const dir = backupsDirFor(path.dirname(dbPath), ownerUid);
    sweepStaleTemps(dir, ownerUid);
    const target = path.join(dir, name);
    if (existsSync(target)) throw new BackupError(`${target} exists: give another name with --out`);

    // The copy goes on the database's own volume: refuse before filling it.
    // A file system that cannot tell its free space is not refused for that.
    let free: number | undefined;
    try {
      const space = statfs(dir);
      free = Number(space.bavail) * Number(space.bsize);
      if (!Number.isFinite(free) || free < 0) {
        warnings.push("warning: free space could not be checked (the file system reports no usable figure); making the backup anyway");
        free = undefined;
      }
    } catch (err) {
      warnings.push(`warning: free space could not be checked (${message(err)}); making the backup anyway`);
    }
    const needed = Math.ceil(bytes * 1.1) + SPACE_MARGIN_BYTES;
    if (free !== undefined && free < needed) {
      throw new BackupError(
        `not enough free space in ${dir} for the copy: it needs about ${mib(needed)} MiB (the database's ${mib(bytes)} MiB, plus 10 % and 64 MiB), ${mib(free)} MiB are free`,
      );
    }

    if (opts.signals) {
      for (const signal of SIGNALS) process.on(signal, onSignal);
      listening = true;
    }

    // Named after this process, so a later run can tell a dead run's file
    // from a live one's; created here, 0600, so SQLite writes into a file
    // only this user reads.
    const tmp = path.join(dir, `.f0-backup-${process.pid}-${randomBytes(6).toString("hex")}.tmp`);
    try {
      closeSync(openSync(tmp, "wx", 0o600));
    } catch (err) {
      throw new BackupError(`cannot write in ${dir}: ${message(err)}`);
    }
    created.push(tmp, `${tmp}-journal`, `${tmp}-wal`, `${tmp}-shm`);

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
    let mode: unknown;
    try {
      const copy = new Database(tmp, { fileMustExist: true });
      try {
        mode = copy.pragma("journal_mode = DELETE", { simple: true });
      } finally {
        copy.close();
      }
    } catch (err) {
      throw new BackupError(`the copy could not be finished: ${message(err)}`);
    }
    if (mode !== "delete") throw new BackupError(`the copy could not be made self-contained (its journal mode stayed ${String(mode)})`);

    const incidents = verify(tmp);

    // A hard link fails when the name is taken, so a file is never replaced
    // (there is no fallback to rename, which would).
    try {
      linkSync(tmp, target);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EEXIST") throw new BackupError(`${target} exists: give another name with --out`);
      throw new BackupError(`cannot name the copy ${target} (it is given its name by a hard link): ${message(err)}`);
    }
    named = target;
    removeQuietly(tmp);
    syncDir(dir);
    const result: BackupResult = { path: target, bytes: statSync(target).size, incidents, removed: [], warnings };

    if (opts.keep !== undefined) {
      const pruned = pruneTimestamped(dir, name, opts.keep, startedAt, ownerUid, removeFile);
      result.removed = pruned.removed;
      warnings.push(...pruned.warnings);
    }
    return result;
  } catch (err) {
    for (const file of created) removeQuietly(file);
    throw err instanceof BackupError || err instanceof UsageError ? err : new BackupError(message(err));
  } finally {
    if (listening) for (const signal of SIGNALS) process.off(signal, onSignal);
    source.close();
  }
}

export interface BackupIo {
  out(line: string): void;
  err(line: string): void;
}

function parseArgs(argv: string[]): { out?: string; keep?: number } {
  const args: { out?: string; keep?: number } = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? "";
    const [flag, inline] = arg.startsWith("--") && arg.includes("=") ? [arg.slice(0, arg.indexOf("=")), arg.slice(arg.indexOf("=") + 1)] : [arg, undefined];
    if (flag !== "--out" && flag !== "--keep") throw new UsageError(`unknown argument ${JSON.stringify(arg.slice(0, 40))}`);
    let value = inline;
    if (value === undefined) {
      value = argv[i + 1];
      if (value === undefined) throw new UsageError(`${flag} needs a value`);
      i++;
    }
    if (flag === "--out") args.out = checkOutName(value);
    else args.keep = checkKeep(value);
  }
  return args;
}

export interface MainOptions {
  /** The running user: 0 is refused. */
  uid?: number;
  signals?: boolean;
  pagesPerStep?: number;
  onProgress?: BackupOptions["onProgress"];
  statfs?: BackupOptions["statfs"];
  removeFile?: BackupOptions["removeFile"];
}

/** The command: its exit status (0 done, 1 failed, 2 usage). */
export async function main(argv: string[], env: Record<string, string | undefined>, io: BackupIo, opts: MainOptions = {}): Promise<number> {
  if (argv.includes("--help") || argv.includes("-h")) {
    io.out(USAGE);
    io.out("Writes a verified copy of the API's database (F0_DB_PATH) to backups/ beside it;");
    io.out(`--keep N then removes the oldest timestamp-named backups beyond N (1 to ${KEEP_MAX}).`);
    return 0;
  }
  let args: { out?: string; keep?: number };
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
    const result = await createBackup({
      dbPath: env.F0_DB_PATH || "./f0_deception.db",
      ...args,
      ...(opts.signals !== undefined ? { signals: opts.signals } : {}),
      ...(opts.pagesPerStep !== undefined ? { pagesPerStep: opts.pagesPerStep } : {}),
      ...(opts.onProgress !== undefined ? { onProgress: opts.onProgress } : {}),
      ...(opts.statfs !== undefined ? { statfs: opts.statfs } : {}),
      ...(opts.removeFile !== undefined ? { removeFile: opts.removeFile } : {}),
    });
    for (const warning of result.warnings) io.err(`f0-backup: ${warning.startsWith("warning:") ? warning : `warning: ${warning}`}`);
    io.out(`Backup written to ${result.path}`);
    io.out(`${result.bytes} bytes, ${result.incidents} incidents, integrity_check ok`);
    if (args.keep !== undefined) {
      const n = result.removed.length;
      io.out(`--keep ${args.keep}: removed ${n} older backup${n === 1 ? "" : "s"}${n > 0 ? ` (${result.removed.join(", ")})` : ""}`);
    }
    return 0;
  } catch (err) {
    io.err(`f0-backup: ${message(err)}`);
    return err instanceof UsageError ? 2 : 1;
  }
}
