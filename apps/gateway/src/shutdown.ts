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
