// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api.js";
import { priorityIncidents } from "./dashboard.js";

afterEach(() => vi.restoreAllMocks());

describe("dashboard triage", () => {
  it("requests only outstanding incidents in the highest populated buckets", async () => {
    const list = vi.spyOn(api, "listIncidents").mockResolvedValue([]);
    await priorityIncidents({ critical: 2, high: 0, medium: 12, low: 100 });
    expect(list.mock.calls).toEqual([
      [{ acknowledged: "false", severity: "critical", limit: "5" }],
      [{ acknowledged: "false", severity: "medium", limit: "3" }],
    ]);
  });
  it("never reads a lower severity while five critical incidents are outstanding", async () => {
    const list = vi.spyOn(api, "listIncidents").mockResolvedValue([]);
    await priorityIncidents({ critical: 5, high: 2, medium: 1, low: 1 });
    expect(list.mock.calls).toEqual([[{ acknowledged: "false", severity: "critical", limit: "5" }]]);
  });
  it("skips list requests for an empty queue", async () => {
    const list = vi.spyOn(api, "listIncidents").mockResolvedValue([]);
    expect(await priorityIncidents({ critical: 0, high: 0, medium: 0, low: 0 })).toEqual([]);
    expect(list).not.toHaveBeenCalled();
  });
});
