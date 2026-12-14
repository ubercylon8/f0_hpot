/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The bench's side of memory-probe-preload.mjs: where the preload is, and
 * the reports it wrote in a process's output.
 */
import { fileURLToPath } from "node:url";

/** The preload, as `node --import` takes it. */
export const PROBE_SCRIPT = fileURLToPath(new URL("./memory-probe-preload.mjs", import.meta.url));

/**
 * The node options that put the probe in a process: none unless `enabled`
 * (run.mjs --memory-probe), so a budget run's gateway runs as deployed.
 */
export function probeArgs(enabled) {
  return enabled ? ["--expose-gc", "--import", PROBE_SCRIPT] : [];
}

/** Every report in `text` (a process's output), oldest first; a line that does not parse is skipped. */
export function probeLines(text) {
  const out = [];
  for (const line of text.split("\n")) {
    const at = line.indexOf("f0-bench-memory ");
    if (at < 0) continue;
    try {
      out.push(JSON.parse(line.slice(at + "f0-bench-memory ".length)));
    } catch {
      // not a whole report
    }
  }
  return out;
}
