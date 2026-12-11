/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import { startupRefusal } from "./startup.js";

describe("startupRefusal", () => {
  it("refuses an internal secret that is still a placeholder, naming the variable only", () => {
    const refusal = startupRefusal({ F0_INTERNAL_SECRET: "change-me-and-the-rest" });
    expect(refusal).toContain("F0_INTERNAL_SECRET");
    expect(refusal).toContain("openssl rand -hex 32");
    expect(refusal).not.toContain("and-the-rest");
  });

  it("accepts a real secret and none at all", () => {
    expect(startupRefusal({ F0_INTERNAL_SECRET: "s".repeat(24) })).toBeNull();
    expect(startupRefusal({})).toBeNull();
    // Not the gateway's to judge: it never reads the admin token.
    expect(startupRefusal({ F0_ADMIN_TOKEN: "change-me" })).toBeNull();
  });
});
