// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { dataFieldSize, deploymentSize, packAnswer } from "./heartbeat-answer.js";

describe("packAnswer", () => {
  it("takes deployments oldest first while they fit, keeping room for the first owed file", () => {
    expect(packAnswer(10, [30, 30, 30], [], 100)).toEqual({ deployments: 3, owed: [] });
    expect(packAnswer(10, [30, 30, 30], [20], 100)).toEqual({ deployments: 2, owed: [0] });
    // In order: a small one after one that does not fit waits its turn.
    expect(packAnswer(10, [30, 80, 5], [], 100)).toEqual({ deployments: 1, owed: [] });
  });

  it("always takes one deployment; alone over the bound, it goes with the first owed file only", () => {
    expect(packAnswer(10, [200, 5], [20, 20], 100)).toEqual({ deployments: 1, owed: [0] });
    expect(packAnswer(10, [200, 5], [], 100)).toEqual({ deployments: 1, owed: [] });
    expect(packAnswer(10, [], [], 100)).toEqual({ deployments: 0, owed: [] });
  });

  it("always sends the first owed file's bytes, then each later one that fits", () => {
    expect(packAnswer(10, [], [120, 20], 100)).toEqual({ deployments: 0, owed: [0] });
    expect(packAnswer(10, [], [50, 50, 30], 100)).toEqual({ deployments: 0, owed: [0, 2] });
    expect(packAnswer(10, [85], [20], 100)).toEqual({ deployments: 1, owed: [0] });
  });

  it("counts a deployment's bytes exactly, with or without a payload", () => {
    const list = [
      { id: "dep_1", kind: "file", targetDir: "/srv/é", filename: "a.docx", url: null, payload: "QUJD" },
      { id: "dep_2", kind: "shortcut", targetDir: "/srv", filename: "b.url", url: "https://example.invalid/x", payload: null },
      { id: "dep_3", kind: "file", targetDir: "/srv", filename: "c.bin", url: null, payload: "" },
    ];
    const sizes = list.map(({ payload, ...meta }, i) => deploymentSize(meta, payload === null ? null : payload.length, i === 0));
    expect(sizes.reduce((a, b) => a + b, 0) + "[]".length).toBe(Buffer.byteLength(JSON.stringify(list)));
  });

  it("counts a file's data field exactly", () => {
    const without = { name: "a.bin", sha256: "0".repeat(64) };
    const withData = { ...without, data: "QUJD" };
    expect(Buffer.byteLength(JSON.stringify(withData)) - Buffer.byteLength(JSON.stringify(without))).toBe(dataFieldSize(4));
  });
});
