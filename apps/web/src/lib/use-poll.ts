import { useCallback, useEffect, useRef, useState } from "react";
import { UnauthorizedError } from "../api.js";

export interface PollState<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  reload: () => Promise<void>;
}

/** What a poll watches to pause: the page's document, or a stand-in in tests. */
export interface VisibilitySource {
  readonly visibilityState: string;
  addEventListener(type: "visibilitychange", listener: () => void): void;
  removeEventListener(type: "visibilitychange", listener: () => void): void;
}

/** The page's document, or null where there is none (a test in Node): a poll then never pauses. */
function pageDocument(): VisibilitySource | null {
  return typeof document === "undefined" ? null : document;
}

/**
 * Calls `read` every `intervalMs` while the tab is shown, and at once when
 * `immediate`. A hidden tab (`visibilityState` "hidden") has no interval:
 * it reads nothing. Shown again, it reads exactly once at once and starts
 * the interval afresh from that read, so the reads missed while hidden are
 * not made up in a burst. Answers the function that stops it.
 */
export function startPolling(
  read: () => void,
  intervalMs: number,
  opts: { immediate?: boolean; doc?: VisibilitySource | null } = {},
): () => void {
  const doc = opts.doc === undefined ? pageDocument() : opts.doc;
  const hidden = () => doc !== null && doc.visibilityState === "hidden";
  let timer: ReturnType<typeof setInterval> | null = null;
  const run = () => {
    if (timer === null) timer = setInterval(read, intervalMs);
  };
  const pause = () => {
    if (timer !== null) clearInterval(timer);
    timer = null;
  };
  const onChange = () => {
    if (hidden()) {
      pause();
    } else if (timer === null) {
      read();
      run();
    }
  };
  if (!hidden()) {
    if (opts.immediate === true) read();
    run();
  }
  doc?.addEventListener("visibilitychange", onChange);
  return () => {
    pause();
    doc?.removeEventListener("visibilitychange", onChange);
  };
}

/**
 * `startPolling` for a component: `read` every `intervalMs` while `enabled`
 * (a poll that runs only while something is pending), paused while the tab
 * is hidden. `read` is held in a ref: a new function each render neither
 * restarts the interval nor runs a stale one.
 */
export function usePolling(read: () => void, intervalMs: number, enabled = true, immediate = false): void {
  const readRef = useRef(read);
  readRef.current = read;
  useEffect(() => {
    if (!enabled) return;
    return startPolling(() => readRef.current(), intervalMs, { immediate });
  }, [intervalMs, enabled, immediate]);
}

/** Fetch on mount and every intervalMs (default 15s), paused while the tab
 *  is hidden (startPolling). 401s are handled globally (login gate), so
 *  only real errors surface here. */
export function usePoll<T>(fn: () => Promise<T>, intervalMs = 15_000): PollState<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const fnRef = useRef(fn);
  fnRef.current = fn;

  const reload = useCallback(async () => {
    try {
      setData(await fnRef.current());
      setError(null);
    } catch (err) {
      if (!(err instanceof UnauthorizedError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => startPolling(() => void reload(), intervalMs, { immediate: true }), [reload, intervalMs]);

  return { data, error, loading, reload };
}
