/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import { Scheduler } from "./scheduler.js";

const T0 = Date.parse("2026-12-13T12:00:00.000Z");

function scheduler() {
  const errors: string[] = [];
  const s = new Scheduler({ error: (_obj, message) => errors.push(message) });
  return { s, errors };
}

describe("the scheduler", () => {
  it("runs an `every` job on the first run, then once its cadence has passed, not on every tick", () => {
    const { s } = scheduler();
    const runs: number[] = [];
    s.every("job", 15_000, (t) => runs.push(t - T0));
    // A busy worker: a tick every 200 ms for a minute.
    for (let t = T0; t <= T0 + 60_000; t += 200) s.run(t);
    expect(runs).toEqual([0, 15_000, 30_000, 45_000, 60_000]);
  });

  it("runs an `every` job at once when the clock went back", () => {
    const { s } = scheduler();
    const runs: number[] = [];
    s.every("job", 15_000, (t) => runs.push(t - T0));
    s.run(T0);
    s.run(T0 + 1_000);
    s.run(T0 - 1_000);
    expect(runs).toEqual([0, -1_000]);
  });

  it("runs a `whenDue` job only once its due time is reached, never while it is Infinity", () => {
    const { s } = scheduler();
    let dueAt = Infinity;
    const runs: number[] = [];
    s.whenDue("job", () => dueAt, (t) => {
      runs.push(t - T0);
      dueAt = Infinity;
    });
    for (let t = T0; t < T0 + 10_000; t += 2_000) s.run(t);
    expect(runs).toEqual([]);
    dueAt = T0 + 61_000;
    for (let t = T0 + 10_000; t <= T0 + 70_000; t += 2_000) s.run(t);
    // The first tick at or after the due time.
    expect(runs).toEqual([62_000]);
  });

  it("runs a requested job at the next run, then keeps its cadence", () => {
    const { s } = scheduler();
    const runs: number[] = [];
    s.every("repair", 5_000, (t) => runs.push(t - T0));
    s.run(T0);
    s.run(T0 + 1_000);
    s.request("repair");
    s.run(T0 + 1_200);
    s.run(T0 + 1_400);
    s.run(T0 + 6_000);
    s.run(T0 + 6_200);
    expect(runs).toEqual([0, 1_200, 6_200]);
  });

  it("runs the jobs in the order they were registered; one that throws neither stops the others nor runs again before its turn", () => {
    const { s, errors } = scheduler();
    const order: string[] = [];
    s.every("a", 1_000, () => {
      order.push("a");
      throw new Error("boom");
    });
    s.whenDue("b", () => {
      throw new Error("no due time");
    }, () => order.push("b"));
    s.every("c", 1_000, () => order.push("c"));
    expect(s.run(T0)).toEqual(["a", "c"]);
    expect(s.run(T0 + 500)).toEqual([]);
    expect(order).toEqual(["a", "c"]);
    expect(errors).toEqual(["a failed", "b: could not tell whether it is due", "b: could not tell whether it is due"]);
  });

  it("refuses two jobs of one name and a request for an unknown one", () => {
    const { s } = scheduler();
    s.every("a", 1_000, () => {});
    expect(() => s.every("a", 1_000, () => {})).toThrow(/exists/);
    expect(() => s.request("b")).toThrow(/no background job/);
  });
});
