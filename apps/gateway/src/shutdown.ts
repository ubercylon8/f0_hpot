/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type dgram from "node:dgram";
import type http from "node:http";
import type net from "node:net";

/**
 * Close the three listeners, ending idle keep-alive connections too, and
 * resolve when all have closed or `timeoutMs` has passed, whichever is first.
 */
export function closeListeners(
  l: { http: http.Server; dns: dgram.Socket; smtp: net.Server },
  timeoutMs: number,
): Promise<void> {
  const closed = Promise.all([
    new Promise<void>((resolve) => {
      l.http.close(() => resolve());
      l.http.closeIdleConnections();
    }),
    new Promise<void>((resolve) => {
      try {
        l.dns.close(() => resolve());
      } catch {
        resolve(); // already closed
      }
    }),
    new Promise<void>((resolve) => {
      l.smtp.close(() => resolve());
    }),
  ]).then(() => undefined);
  return new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      // Past the deadline: drop whatever is still connected.
      l.http.closeAllConnections();
      resolve();
    }, timeoutMs);
    void closed.then(() => {
      clearTimeout(timer);
      resolve();
    });
  });
}

export interface ShutdownDeps {
  listeners: { http: http.Server; dns: dgram.Socket; smtp: net.Server };
  queue: {
    flush(timeoutMs: number): Promise<void>;
    stats(): { queued: number };
    stop(): void;
  };
  stopBeacon(): void;
  closeMs: number;
  flushMs: number;
  log(message: string): void;
}

/**
 * Orderly stop. Listeners close first, so nothing new arrives and requests
 * already in flight finish and enqueue; only then is the queue flushed, the
 * undelivered count taken and the queue stopped. Any other order drops
 * triggers that finish during shutdown without a trace.
 */
export async function runShutdown(signal: string, d: ShutdownDeps): Promise<void> {
  await closeListeners(d.listeners, d.closeMs);
  await d.queue.flush(d.flushMs);
  const { queued } = d.queue.stats();
  if (queued > 0) {
    d.log(`gateway ${signal}: exiting with ${queued} incident forward(s) undelivered`);
  }
  d.stopBeacon();
  d.queue.stop();
}
