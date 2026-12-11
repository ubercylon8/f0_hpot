// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { packAnswer } from "./heartbeat-answer.js";

describe("packAnswer", () => {
  it("takes deployments oldest first while they fit, keeping room for the first owed file", () => {
    expect(packAnswer(10, [30, 30, 30], [], 100)).toEqual({ deployments: 3, owed: [] });
    expect(packAnswer(10, [30, 30, 30], [20], 100)).toEqual({ deployments: 2, owed: [0] });
    // In order: a small one after one that does not fit waits its turn.
    expect(packAnswer(10, [30, 80, 5], [], 100)).toEqual({ deployments: 1, owed: [] });
  });

  it("always takes one deployment; alone over the bound, it goes with nothing else that carries bytes", () => {
    expect(packAnswer(10, [200, 5], [20, 20], 100)).toEqual({ deployments: 1, owed: [] });
    expect(packAnswer(10, [], [], 100)).toEqual({ deployments: 0, owed: [] });
  });

  it("always sends the first owed file's bytes, then each later one that fits", () => {
    expect(packAnswer(10, [], [120, 20], 100)).toEqual({ deployments: 0, owed: [0] });
    expect(packAnswer(10, [], [50, 50, 30], 100)).toEqual({ deployments: 0, owed: [0, 2] });
    expect(packAnswer(10, [85], [20], 100)).toEqual({ deployments: 1, owed: [0] });
  });
});
