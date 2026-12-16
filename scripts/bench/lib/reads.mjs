/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Console reads during an overload scenario (the flood, the scanner): one
 * started every `everyMs`, over `routes` in turn, whether or not the one
 * before has answered (an open loop: a slow answer does not thin the
 * sample, and each read's latency is what a console polling on its own
 * timer would see).
 */

import { summary } from "./stats.mjs";

/** Separate successful latency from failures, just like the aggregate budget. */
export function readsByRoute(reads) {
  return Object.fromEntries(Object.entries(Object.groupBy(reads, (r) => r.name)).map(([name, samples]) => {
    const ok = samples.filter((r) => r.status === 200);
    return [name, { ...summary(ok.map((r) => r.ms)), failures: samples.length - ok.length }];
  }));
}

/**
 * Starts the reads; `stop()` stops starting them and resolves, once every
 * read started has answered, to `[{ name, status, ms }]` in the order they
 * were started. A read that got no answer (an error, a timeout) is status 0.
 * `call(path, { localAddress })` is the bench stack's `call`.
 */
export function readsEvery({ call, routes, everyMs, localAddress }) {
  const reads = [];
  const pending = [];
  let i = 0;
  const fire = () => {
    const route = routes[i++ % routes.length];
    const read = { name: route.name, status: null, ms: null };
    reads.push(read);
    const started = performance.now();
    pending.push(
      Promise.resolve()
        .then(() => call(route.path, localAddress ? { localAddress } : {}))
        .then(
          (res) => {
            read.status = res.status;
            read.ms = res.ms;
          },
          () => {
            read.status = 0;
            read.ms = performance.now() - started;
          },
        ),
    );
  };
  fire();
  const timer = setInterval(fire, everyMs);
  return {
    async stop() {
      clearInterval(timer);
      await Promise.all(pending);
      return reads;
    },
  };
}
