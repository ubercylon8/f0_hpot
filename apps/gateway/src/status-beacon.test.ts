/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { GatewayStatusReport } from "@f0/deception-shared";
import { startBeacon } from "./status-beacon.js";

const stats = () => ({ queued: 3, oldestAgeSec: 7, dropped: 1 });

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date("2026-12-10T12:00:00.000Z"));
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("startBeacon", () => {
  it("posts a report every 30 s with a fixed startedAt", async () => {
    const reports: GatewayStatusReport[] = [];
    const post = vi.fn(async (r: GatewayStatusReport) => {
      reports.push(r);
      return 204;
    });
    const beacon = startBeacon({ stats, post, version: "9.9.9" });
    await vi.advanceTimersByTimeAsync(0);
    expect(reports).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(30_000);
    await vi.advanceTimersByTimeAsync(30_000);
    expect(reports).toHaveLength(3);
    expect(new Set(reports.map((r) => r.startedAt)).size).toBe(1);
    expect(reports[0]).toEqual({
      queued: 3,
      oldestAgeSec: 7,
      dropped: 1,
      startedAt: "2026-12-10T12:00:00.000Z",
      version: "9.9.9",
    });
    beacon.stop();
    await vi.advanceTimersByTimeAsync(90_000);
    expect(reports).toHaveLength(3);
  });

  it("stays quiet when the API answers 404", async () => {
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    const post = vi.fn(async () => 404);
    const beacon = startBeacon({ stats, post, version: "1" });
    await vi.advanceTimersByTimeAsync(90_000);
    expect(post.mock.calls.length).toBeGreaterThanOrEqual(3);
    expect(err.mock.calls.length).toBeLessThanOrEqual(1);
    beacon.stop();
  });

  it("logs once per run of failures and again after a success", async () => {
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    const outcomes: (number | "throw")[] = ["throw", "throw", 204, "throw", 500, 204];
    const post = vi.fn(async () => {
      const o = outcomes.shift() ?? 204;
      if (o === "throw") throw new Error("down");
      return o;
    });
    const beacon = startBeacon({ stats, post, version: "1" });
    await vi.advanceTimersByTimeAsync(30_000 * 5);
    expect(post).toHaveBeenCalledTimes(6);
    // run 1 (two throws) -> one line; run 2 (throw, 500) -> one line
    expect(err).toHaveBeenCalledTimes(2);
    beacon.stop();
  });

  it("does not keep the process alive", () => {
    const unref = vi.fn();
    const spy = vi.spyOn(globalThis, "setInterval").mockImplementation((() => ({ unref })) as never);
    const beacon = startBeacon({ stats, post: async () => 204, version: "1" });
    expect(unref).toHaveBeenCalled();
    beacon.stop();
    spy.mockRestore();
  });
});
