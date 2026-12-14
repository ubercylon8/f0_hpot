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
  /**
   * Forgets the status and the read on its way (whose answer, made with
   * the credentials before, is dropped when it comes): someone else signed
   * in. The next refresh is a new request.
   */
  reset(): void;
}

export function createStatusSource(read: () => Promise<ServerStatus>): StatusSource {
  let snapshot: StatusSnapshot = { status: null, error: null };
  let inFlight: Promise<void> | null = null;
  // Bumped by reset: an answer to a read of an earlier generation is dropped.
  let generation = 0;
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
      if (inFlight !== null) return inFlight;
      const mine = generation;
      // A read that throws at once is a rejected one: the body below then
      // settles only after inFlight holds it, so its finally clears it.
      let answer: Promise<ServerStatus>;
      try {
        answer = read();
      } catch (err) {
        answer = Promise.reject(err instanceof Error ? err : new Error(String(err)));
      }
      inFlight = (async () => {
        let next: StatusSnapshot;
        try {
          next = { status: await answer, error: null };
        } catch (err) {
          if (err instanceof UnauthorizedError) return;
          next = { status: snapshot.status, error: err instanceof Error ? err.message : String(err) };
        } finally {
          // Within its generation the read on its way is this one; after a
          // reset it may be a newer one, which is left alone.
          if (mine === generation) inFlight = null;
        }
        if (mine !== generation) return;
        snapshot = next;
        tell();
      })();
      return inFlight;
    },
    reset() {
      generation += 1;
      inFlight = null;
      snapshot = { status: null, error: null };
      tell();
    },
  };
}
