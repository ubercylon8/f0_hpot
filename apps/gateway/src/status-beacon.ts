/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { GatewayStatusReport } from "@f0/deception-shared";

export interface BeaconOpts {
  stats: () => { queued: number; oldestAgeSec: number; dropped: number };
  /** Sends one report; resolves to the HTTP status. */
  post: (report: GatewayStatusReport) => Promise<number>;
  version: string;
  intervalMs?: number;
}

/**
 * Tells the API every `intervalMs` (30 s) that the gateway is alive (spec
 * §4.7). The report is numbers, a start time and a version only. A 404 (an API
 * without the route) or a failed post is not an error for the gateway: the first
 * failure of a run is logged once, then nothing until a success.
 */
export function startBeacon(opts: BeaconOpts): { stop(): void } {
  const startedAt = new Date().toISOString();
  let failing = false;

  const send = async (): Promise<void> => {
    let problem: string | null = null;
    try {
      const { queued, oldestAgeSec, dropped } = opts.stats();
      const status = await opts.post({ queued, oldestAgeSec, dropped, startedAt, version: opts.version });
      if (status < 200 || status >= 300) problem = `API answered ${status}`;
    } catch (err) {
      problem = err instanceof Error ? err.message : String(err);
    }
    if (problem === null) {
      failing = false;
    } else if (!failing) {
      failing = true;
      console.error(`gateway status report not delivered (${problem}); further failures are not logged`);
    }
  };

  void send();
  const timer = setInterval(() => void send(), opts.intervalMs ?? 30_000);
  timer.unref();
  return { stop: () => clearInterval(timer) };
}
