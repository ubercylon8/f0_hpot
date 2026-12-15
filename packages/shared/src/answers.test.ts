/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect } from "vitest";
import { serverStatusSchema } from "./index.js";

describe("authenticated server status", () => {
  it("allows an absent, null or configured Achilles URL", () => {
    const status = serverStatusSchema.pick({ achillesUrl: true });
    expect(status.parse({})).toEqual({});
    for (const achillesUrl of [null, "https://example.com"]) {
      expect(status.parse({ achillesUrl })).toEqual({ achillesUrl });
    }
  });
});
