// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * The server status as React reads it. StatusProvider (in the shell) owns
 * the one 30-second poll of GET /status, paused while the tab is hidden;
 * useServerStatus gives a page that status and `refresh` (one request,
 * shared with any other asked meanwhile). A component rendered without the
 * provider reads the status once for itself.
 */
import { createContext, useContext, useEffect, useState, useSyncExternalStore, type ReactNode } from "react";
import { api, type ServerStatus } from "../api.js";
import { createStatusSource, type StatusSource } from "./status-source.js";
import { startPolling } from "./use-poll.js";

/** How often the shell reads the status. */
export const STATUS_POLL_MS = 30_000;

const StatusContext = createContext<StatusSource | null>(null);

/**
 * Polls the status for everything under it. When `principal` (who is
 * signed in) changes, the status read for the one before is forgotten and
 * read afresh, as a remount would: an admin is sent fields another role is
 * not, and the answer to a read made with the earlier credentials (the
 * poll's, on its way) is dropped.
 */
export function StatusProvider({ principal, children }: { principal: string; children: ReactNode }) {
  const [source] = useState(() => createStatusSource(() => api.getStatus()));
  const [shownFor, setShownFor] = useState(principal);
  useEffect(() => startPolling(() => void source.refresh(), STATUS_POLL_MS, { immediate: true }), [source]);
  useEffect(() => {
    if (principal === shownFor) return;
    setShownFor(principal);
    source.reset();
    void source.refresh();
  }, [principal, shownFor, source]);
  return <StatusContext.Provider value={source}>{children}</StatusContext.Provider>;
}

export interface ServerStatusState {
  status: ServerStatus | null;
  error: string | null;
  refresh: () => Promise<void>;
}

export function useServerStatus(): ServerStatusState {
  const shared = useContext(StatusContext);
  // Outside the provider: a source of its own, read once.
  const [own] = useState<StatusSource | null>(() => (shared === null ? createStatusSource(() => api.getStatus()) : null));
  const source = shared ?? own;
  if (source === null) throw new Error("unreachable: a status source");
  useEffect(() => {
    if (shared === null && own !== null) void own.refresh();
  }, [shared, own]);
  const snapshot = useSyncExternalStore(source.subscribe, source.get);
  return { status: snapshot.status, error: snapshot.error, refresh: source.refresh };
}
