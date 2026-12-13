/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The budget gate: a run's results against budgets.json.
 */

/** The value at a dotted `path` of `suites`, undefined when any step is missing. */
export function valueAt(suites, path) {
  return path.split(".").reduce((v, k) => (v === null || v === undefined ? undefined : v[k]), suites);
}

/**
 * Each budget of a suite in `chosen` with its value and verdict. A value that
 * is not a number (the suite failed, the event was never recorded, a counter
 * was not read) is a miss, never a pass; Infinity (an unrecorded event's
 * latency) misses every `max`.
 */
export function compare(budgets, suites, chosen) {
  const rows = [];
  for (const b of budgets) {
    if (!b.metric || !chosen.includes(b.suite)) continue;
    const value = valueAt(suites, b.metric);
    const measured = typeof value === "number" && !Number.isNaN(value);
    let held = false;
    if (measured) {
      if (b.limit.equals !== undefined) held = value === b.limit.equals;
      else if (b.limit.max !== undefined) held = value <= b.limit.max;
      else if (b.limit.min !== undefined) held = value >= b.limit.min;
    }
    rows.push({
      id: b.id,
      metric: b.metric,
      value: value ?? null,
      limit: b.limit,
      verdict: held ? "held" : measured ? "MISSED" : "MISSED (not measured)",
    });
  }
  return { rows, missed: rows.filter((r) => r.verdict !== "held").length };
}

/** A limit as the table prints it. */
export function limitText(limit) {
  if (limit.equals !== undefined) return `= ${limit.equals}`;
  if (limit.max !== undefined) return `<= ${limit.max}`;
  return `>= ${limit.min}`;
}
