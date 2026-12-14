/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Small numeric helpers for the bench: percentiles, CPU time of a process.
 */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

/** p50, p95, p99 and max of `values` (ms), rounded to 0.1; nulls when empty. */
export function summary(values) {
  if (values.length === 0) return { n: 0, p50: null, p95: null, p99: null, max: null };
  const sorted = Float64Array.from(values).sort();
  const at = (q) => sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil(q * sorted.length) - 1))];
  const r = (x) => Math.round(x * 10) / 10;
  return { n: sorted.length, p50: r(at(0.5)), p95: r(at(0.95)), p99: r(at(0.99)), max: r(sorted[sorted.length - 1]) };
}

let clockTicks = null;
/** The kernel's clock ticks per second (getconf CLK_TCK), 100 when unknown. */
function ticksPerSecond() {
  if (clockTicks === null) {
    try {
      clockTicks = Number(execFileSync("getconf", ["CLK_TCK"], { encoding: "utf8" }).trim()) || 100;
    } catch {
      clockTicks = 100;
    }
  }
  return clockTicks;
}

/** CPU seconds (user + system) `pid` has used, from /proc; null when it is gone. */
export function cpuSeconds(pid) {
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    // The fields after the command (in parentheses, which may hold spaces).
    const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
    const utime = Number(fields[11]);
    const stime = Number(fields[12]);
    return (utime + stime) / ticksPerSecond();
  } catch {
    return null;
  }
}

/** Resident memory of `pid` in MiB (VmRSS), or null. */
export function rssMiB(pid) {
  try {
    const m = /VmRSS:\s+(\d+) kB/.exec(readFileSync(`/proc/${pid}/status`, "utf8"));
    return m ? Math.round((Number(m[1]) / 1024) * 10) / 10 : null;
  } catch {
    return null;
  }
}

/**
 * Samples `pid`'s resident memory (VmRSS) every `everyMs` until `stop()`,
 * which takes a last sample and answers { samples, firstMiB, maxMiB,
 * lastMiB } (nulls when the process was never read).
 */
export function rssSampler(pid, everyMs = 1_000) {
  const m = { samples: 0, firstMiB: null, maxMiB: null, lastMiB: null };
  const take = () => {
    const v = rssMiB(pid);
    if (v === null) return;
    m.samples++;
    if (m.firstMiB === null) m.firstMiB = v;
    m.maxMiB = Math.max(m.maxMiB ?? v, v);
    m.lastMiB = v;
  };
  take();
  const timer = setInterval(take, everyMs);
  return {
    stop() {
      clearInterval(timer);
      take();
      return { ...m };
    },
  };
}

/** Starts a CPU meter on `pid`; `read()` answers the percent of one core used since. */
export function cpuMeter(pid) {
  const t0 = performance.now();
  const c0 = cpuSeconds(pid);
  return {
    read() {
      const c1 = cpuSeconds(pid);
      const seconds = (performance.now() - t0) / 1000;
      if (c0 === null || c1 === null || seconds <= 0) return null;
      return Math.round(((c1 - c0) / seconds) * 1000) / 10;
    },
  };
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
