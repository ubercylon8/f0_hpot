/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Loaded into a process the bench starts (`node --expose-gc --import
 * <this file> <server>`), never by the product: on SIGUSR2 it reads
 * process.memoryUsage(), forces a full collection (twice, a second apart,
 * so what V8 frees and gives back has had its time), reads it again and
 * writes one line to stdout:
 *   f0-bench-memory {"gc":true,"before":{…MiB},"after":{…MiB}}
 * It opens nothing and reads nothing of the process it is in.
 */
const MiB = (n) => Math.round((n / 2 ** 20) * 10) / 10;
const snap = () => {
  const m = process.memoryUsage();
  return { rss: MiB(m.rss), heapTotal: MiB(m.heapTotal), heapUsed: MiB(m.heapUsed), external: MiB(m.external), arrayBuffers: MiB(m.arrayBuffers) };
};

process.on("SIGUSR2", () => {
  const before = snap();
  const gc = typeof globalThis.gc === "function";
  if (gc) globalThis.gc();
  setTimeout(() => {
    if (gc) globalThis.gc();
    process.stdout.write(`f0-bench-memory ${JSON.stringify({ gc, before, after: snap() })}\n`);
  }, 1_000);
});
process.stdout.write("f0-bench-probe ready\n");
