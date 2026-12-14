/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type Database from "better-sqlite3";
import type { FastifyBaseLogger, FastifyInstance } from "fastify";
import { checkpointWithoutWaiting, type Db } from "./db/index.js";

/** The process exits this long after the first signal, finished or not (spec §4.9). */
export const SHUTDOWN_TIMEOUT_MS = 10_000;

/** While the server closes, idle keep-alive connections are closed this often. */
export const IDLE_SWEEP_MS = 100;

/** The better-sqlite3 connection under the drizzle handle (the `Db` type omits it). */
export const sqliteOf = (db: Db): Database.Database => (db as unknown as { $client: Database.Database }).$client;

/** The shutdown sequence; `stopping` turns true at its first call and stays true. */
export type Shutdown = ((signal: string) => Promise<void>) & { readonly stopping: boolean };

/**
 * Checkpoint the WAL into the main file and close the database. Neither
 * step fails a shutdown: a busy or failed checkpoint is logged (SQLite
 * recovers the WAL at the next open) and a database that is already
 * closed is left alone.
 */
export function closeDatabase(db: Db, log: Pick<FastifyBaseLogger, "warn">): void {
  const client = sqliteOf(db);
  if (!client.open) return;
  try {
    // Not waiting for a reader (f0-backup's snapshot): within the stop grace period.
    const rows = checkpointWithoutWaiting(client) as { busy?: number }[] | undefined;
    const busy = rows?.[0]?.busy ?? 0;
    if (busy !== 0) log.warn("shutdown: the WAL checkpoint was busy; the WAL is recovered at the next start");
  } catch (err) {
    log.warn({ err }, "shutdown: the WAL checkpoint failed; the WAL is recovered at the next start");
  }
  try {
    client.close();
  } catch (err) {
    log.warn({ err }, "shutdown: closing the database failed");
  }
}

/**
 * Install the SIGTERM/SIGINT handlers (unless `opts.on === false`) and
 * return the sequence they run. On the first signal: arm a timer that
 * exits 1 after `timeoutMs`; close the server, which waits for requests in
 * flight and stops the delivery worker through its onClose hook; then
 * checkpoint and close the database and exit 0. A later signal does nothing.
 *
 * Fastify's close() before its boot has finished waits for the boot (the
 * onReady hooks: sealing, then compaction), so while nothing is listening
 * yet the server is not closed: no request can be in flight and the worker
 * has not started (startServer starts it only after listen, and not at all
 * once `stopping` is set), and the database is closed directly.
 *
 * Install it before listen(): a container's PID 1 ignores SIGTERM until a
 * handler exists, and start-up can take a while.
 */
export function installShutdown(
  parts: { app: FastifyInstance; db: Db },
  opts: { timeoutMs?: number; exit?: (code: number) => void; signals?: NodeJS.Signals[]; on?: boolean } = {},
): Shutdown {
  const { app, db } = parts;
  const timeoutMs = opts.timeoutMs ?? SHUTDOWN_TIMEOUT_MS;
  const exit = opts.exit ?? ((code: number) => process.exit(code));
  let stopping = false;

  const run = async (signal: string): Promise<void> => {
    if (stopping) return;
    stopping = true;
    let timedOut = false;
    let reaper: ReturnType<typeof setInterval> | undefined;
    const timer = setTimeout(() => {
      timedOut = true;
      clearInterval(reaper);
      try {
        app.log.error(`shutdown (${signal}) did not finish within ${timeoutMs} ms; exiting`);
      } finally {
        exit(1);
      }
    }, timeoutMs);
    timer.unref();
    let code = 0;
    try {
      app.log.info(`${signal}: shutting down`);
      if (app.server.listening) {
        // server.close() closes the connections idle at that moment, then
        // waits for the rest. A keep-alive connection whose request finishes
        // later becomes idle and would be waited for until the deadline, so
        // idle connections are closed again every IDLE_SWEEP_MS until close()
        // resolves (replies sent after the signal also carry
        // `connection: close`, see buildServer).
        reaper = setInterval(() => {
          try {
            app.server.closeIdleConnections();
          } catch {
            // the next sweep or the deadline deals with it
          }
        }, IDLE_SWEEP_MS);
        reaper.unref();
        try {
          await app.close();
        } catch (err) {
          app.log.error({ err }, `shutdown (${signal}): closing the server failed`);
          code = 1;
        } finally {
          clearInterval(reaper);
        }
      }
      closeDatabase(db, app.log);
    } catch {
      // Something outside the steps above threw (the logger itself, say):
      // still exit, never leave a rejection running until the timer.
      code = 1;
      try {
        closeDatabase(db, { warn: () => {} });
      } catch {
        // nothing left to do
      }
    }
    clearInterval(reaper);
    clearTimeout(timer);
    // Past the deadline exit(1) has been called already; never a second exit.
    if (!timedOut) exit(code);
  };

  const stop = Object.defineProperty(run, "stopping", { get: () => stopping, enumerable: true }) as Shutdown;
  if (opts.on !== false) {
    for (const signal of opts.signals ?? (["SIGTERM", "SIGINT"] as NodeJS.Signals[])) {
      process.on(signal, () => void stop(signal));
    }
  }
  return stop;
}
