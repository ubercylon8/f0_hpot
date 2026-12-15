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

/** A status source and the principal (who is signed in) whose status it holds. */
export interface PrincipalSource {
  principal: string;
  source: StatusSource;
}

/**
 * The source for `principal`: `held` while it is the same principal, else
 * a new one, with no status and no read on its way (an admin is sent fields
 * another role is not, and a read made with the earlier credentials lands
 * only in the earlier source). StatusProvider calls it while it renders, so
 * the render that first sees a new principal already hands its pages the
 * new source: no frame shows the earlier principal's status.
 */
export function sourceForPrincipal(held: PrincipalSource | null, principal: string, create: () => StatusSource): PrincipalSource {
  return held !== null && held.principal === principal ? held : { principal, source: create() };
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
      if (inFlight !== null) return inFlight;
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
          inFlight = null;
        }
        snapshot = next;
        tell();
      })();
      return inFlight;
    },
  };
}
