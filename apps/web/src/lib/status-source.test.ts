// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// The console's one GET /status: the shell's poll and every page that asks
// for a fresher one share it, and refreshes asked while one is on its way
// are that one request.

import { afterEach, describe, expect, it, vi } from "vitest";
import { createStatusSource, sourceForPrincipal } from "./status-source.js";
import { UnauthorizedError, type ServerStatus } from "../api.js";

afterEach(() => {
  vi.unstubAllGlobals();
});

const STATUS = { geoipEnabled: true, enrollmentConfigured: true, alertThrottlePerMinute: 10 } as unknown as ServerStatus;

describe("createStatusSource", () => {
  it("coalesces refreshes asked while one is on its way into one request", async () => {
    let answer!: (s: ServerStatus) => void;
    const read = vi.fn(() => new Promise<ServerStatus>((resolve) => (answer = resolve)));
    const source = createStatusSource(read);
    const seen: (ServerStatus | null)[] = [];
    source.subscribe(() => seen.push(source.get().status));
    const a = source.refresh();
    const b = source.refresh();
    const c = source.refresh();
    expect(read).toHaveBeenCalledTimes(1);
    answer(STATUS);
    await Promise.all([a, b, c]);
    expect(source.get()).toEqual({ status: STATUS, error: null });
    expect(seen).toEqual([STATUS]);
    // Once answered, the next refresh is a new request.
    const d = source.refresh();
    expect(read).toHaveBeenCalledTimes(2);
    answer(STATUS);
    await d;
  });

  it("keeps the status it had when a refresh fails, and says why", async () => {
    const read = vi.fn<() => Promise<ServerStatus>>().mockResolvedValueOnce(STATUS).mockRejectedValueOnce(new Error("503: down"));
    const source = createStatusSource(read);
    await source.refresh();
    await source.refresh();
    expect(source.get()).toEqual({ status: STATUS, error: "503: down" });
  });

  it("does not report a 401 as an error (the sign-in screen handles it)", async () => {
    const source = createStatusSource(() => Promise.reject(new UnauthorizedError()));
    await source.refresh();
    expect(source.get().error).toBeNull();
  });

  it("a new principal gets a source of its own: no status yet, and the earlier one's read on its way never reaches it", async () => {
    const answers: ((s: ServerStatus) => void)[] = [];
    const read = vi.fn(() => new Promise<ServerStatus>((resolve) => answers.push(resolve)));
    const create = () => createStatusSource(read);
    const anonymous = sourceForPrincipal(null, "none", create);
    // The same principal keeps its source, render after render.
    expect(sourceForPrincipal(anonymous, "none", create)).toBe(anonymous);
    const first = anonymous.source.refresh();
    answers[0]?.(STATUS);
    await first;
    // The poll's read, made with the earlier credentials, is on its way.
    const old = anonymous.source.refresh();
    const signed = sourceForPrincipal(anonymous, "key_reader", create);
    expect(signed).not.toBe(anonymous);
    expect(signed.principal).toBe("key_reader");
    // The very render that sees the new principal hands its pages nothing of the earlier one's.
    expect(signed.source.get()).toEqual({ status: null, error: null });
    const seen: (ServerStatus | null)[] = [];
    signed.source.subscribe(() => seen.push(signed.source.get().status));
    const fresh = signed.source.refresh();
    // Not coalesced into the earlier principal's read: a request of its own.
    expect(read).toHaveBeenCalledTimes(3);
    const OPEN = { ...STATUS, authOpenMode: true } as unknown as ServerStatus;
    const SIGNED = { ...STATUS, authOpenMode: false } as unknown as ServerStatus;
    answers[1]?.(OPEN);
    await old;
    expect(signed.source.get().status).toBeNull();
    answers[2]?.(SIGNED);
    await fresh;
    expect(signed.source.get().status).toBe(SIGNED);
    expect(seen).toEqual([SIGNED]);
  });

  it("reads again after a read that throws at once", async () => {
    let calls = 0;
    const source = createStatusSource(() => {
      calls += 1;
      if (calls === 1) throw new Error("not a promise");
      return Promise.resolve(STATUS);
    });
    await source.refresh();
    await source.refresh();
    expect(calls).toBe(2);
    expect(source.get().status).toBe(STATUS);
  });

  it("stops telling a listener once it unsubscribes", async () => {
    const source = createStatusSource(() => Promise.resolve(STATUS));
    const fn = vi.fn();
    const off = source.subscribe(fn);
    off();
    await source.refresh();
    expect(fn).not.toHaveBeenCalled();
  });
});
