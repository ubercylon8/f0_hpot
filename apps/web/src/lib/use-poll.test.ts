// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// A poll reads at once and then every interval while its tab is shown; a
// hidden tab reads nothing, and showing it again reads exactly once at once
// and starts the interval afresh (no catch-up burst).

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startPolling, type VisibilitySource } from "./use-poll.js";

class FakeDocument implements VisibilitySource {
  visibilityState: DocumentVisibilityState = "visible";
  private listeners = new Set<() => void>();
  addEventListener(_type: "visibilitychange", fn: () => void): void {
    this.listeners.add(fn);
  }
  removeEventListener(_type: "visibilitychange", fn: () => void): void {
    this.listeners.delete(fn);
  }
  set(state: DocumentVisibilityState): void {
    this.visibilityState = state;
    for (const fn of [...this.listeners]) fn();
  }
  get listening(): number {
    return this.listeners.size;
  }
}

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

describe("startPolling", () => {
  it("reads at once and every interval while shown", () => {
    const doc = new FakeDocument();
    const read = vi.fn();
    const stop = startPolling(read, 15_000, { immediate: true, doc });
    expect(read).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(45_000);
    expect(read).toHaveBeenCalledTimes(4);
    stop();
    vi.advanceTimersByTime(60_000);
    expect(read).toHaveBeenCalledTimes(4);
    expect(doc.listening).toBe(0);
  });

  it("makes no request while the tab is hidden, and exactly one when it is shown", () => {
    const doc = new FakeDocument();
    const read = vi.fn();
    const stop = startPolling(read, 15_000, { immediate: true, doc });
    expect(read).toHaveBeenCalledTimes(1);
    doc.set("hidden");
    vi.advanceTimersByTime(10 * 60_000);
    expect(read).toHaveBeenCalledTimes(1);
    doc.set("visible");
    expect(read).toHaveBeenCalledTimes(2);
    // The interval starts afresh from the read on showing: nothing more until it is due.
    vi.advanceTimersByTime(14_999);
    expect(read).toHaveBeenCalledTimes(2);
    vi.advanceTimersByTime(1);
    expect(read).toHaveBeenCalledTimes(3);
    stop();
  });

  it("does not read at mount in a hidden tab, only once it is shown", () => {
    const doc = new FakeDocument();
    doc.visibilityState = "hidden";
    const read = vi.fn();
    const stop = startPolling(read, 15_000, { immediate: true, doc });
    vi.advanceTimersByTime(60_000);
    expect(read).not.toHaveBeenCalled();
    doc.set("visible");
    expect(read).toHaveBeenCalledTimes(1);
    stop();
  });

  it("a poll that does not read at start (one that runs while something is pending) pauses the same way", () => {
    const doc = new FakeDocument();
    const read = vi.fn();
    const stop = startPolling(read, 10_000, { doc });
    expect(read).not.toHaveBeenCalled();
    vi.advanceTimersByTime(10_000);
    expect(read).toHaveBeenCalledTimes(1);
    doc.set("hidden");
    vi.advanceTimersByTime(60_000);
    expect(read).toHaveBeenCalledTimes(1);
    doc.set("visible");
    expect(read).toHaveBeenCalledTimes(2);
    stop();
  });

  it("a visibilitychange that leaves the tab shown does not read again", () => {
    const doc = new FakeDocument();
    const read = vi.fn();
    const stop = startPolling(read, 15_000, { immediate: true, doc });
    doc.set("visible");
    doc.set("visible");
    expect(read).toHaveBeenCalledTimes(1);
    stop();
  });

  it("without a document (no browser) it never pauses", () => {
    const read = vi.fn();
    const stop = startPolling(read, 1_000, { immediate: true, doc: null });
    vi.advanceTimersByTime(3_000);
    expect(read).toHaveBeenCalledTimes(4);
    stop();
  });
});
