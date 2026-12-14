// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * The console's server status (GET /status), read in one place: the shell
 * polls it every 30 seconds (StatusProvider) and every page reads it from
 * there. A page that needs a fresher one asks for a refresh; refreshes
 * asked while one is on its way are that one request.
 */
import { UnauthorizedError, type ServerStatus } from "../api.js";

export interface StatusSnapshot {
  /** The last status read; null until the first answer. */
  status: ServerStatus | null;
  /** Why the last read failed; null once one succeeds (a 401 is the sign-in screen's, not an error here). */
  error: string | null;
}

export interface StatusSource {
  get(): StatusSnapshot;
  /** Calls `listener` after each answer; answers the function that stops it. */
  subscribe(listener: () => void): () => void;
  /** Reads the status again: the read on its way if there is one, else a new one. */
  refresh(): Promise<void>;
}

export function createStatusSource(read: () => Promise<ServerStatus>): StatusSource {
  let snapshot: StatusSnapshot = { status: null, error: null };
  let inFlight: Promise<void> | null = null;
  const listeners = new Set<() => void>();
  const tell = () => {
    for (const fn of [...listeners]) fn();
  };
  return {
    get: () => snapshot,
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    refresh() {
      inFlight ??= (async () => {
        try {
          snapshot = { status: await read(), error: null };
        } catch (err) {
          if (err instanceof UnauthorizedError) return;
          snapshot = { status: snapshot.status, error: err instanceof Error ? err.message : String(err) };
        } finally {
          inFlight = null;
        }
        tell();
      })();
      return inFlight;
    },
  };
}
