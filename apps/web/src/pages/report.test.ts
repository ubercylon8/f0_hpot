// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { fullWeeks } from "./report.js";

const date = "2028-03-02T01:00:00.000Z";
const timeline = Array.from({ length: 30 }, (_, i) => ({
  day: new Date(Date.parse(date) + (i - 29) * 86400000).toISOString().slice(0, 10),
  count: i === 0 || i === 29 ? 999 : i,
}));

describe("executive report", () => {
  it("excludes both partial days and compares two full weeks across leap day", () => {
    const report = fullWeeks(timeline, date);
    expect(report?.weeks.map(w => w.total)).toEqual([28, 77, 126, 175]);
    expect(report?.change).toBe(49);
    expect(report?.weeks.at(-1)?.last).toBe("2028-03-01");
  });

  it("reports zero volume and a decrease without dividing by zero", () => {
    const quiet = timeline.map(row => ({ ...row, count: 0 }));
    expect(fullWeeks(quiet, date)?.change).toBe(0);
    quiet[21]!.count = 1000000;
    expect(fullWeeks(quiet, date)?.change).toBe(-1000000);
  });

  it("rejects missing, duplicated, invalid and stale daily counts", () => {
    expect(fullWeeks(timeline.slice(1), date)).toBeNull();
    expect(fullWeeks(timeline.map(row => ({...row, count: -1})), date)).toBeNull();
    expect(fullWeeks(timeline.map(row => ({...row, day: timeline[0]!.day})), date)).toBeNull();
    expect(fullWeeks(timeline, "2028-03-03T01:00:00Z")).toBeNull();
  });
});
