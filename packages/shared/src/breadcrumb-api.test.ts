/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import {
  ABANDONABLE_BREADCRUMB_STATES,
  breadcrumbAbandonSchema,
  breadcrumbPlantSchema,
  breadcrumbSchema,
  breadcrumbStateSchema,
  DELIVERED_BREADCRUMB_STATES,
  FINAL_BREADCRUMB_STATES,
  RETIRABLE_BREADCRUMB_STATES,
} from "./index.js";

const body = (over: Record<string, unknown> = {}) => ({
  kind: "ssh_config",
  path: "/home/alice/.ssh/config.old",
  target: { agentId: "agt_b", tokenId: "abcdefghjkmn" },
  ...over,
});

describe("the breadcrumb plant request", () => {
  it("takes no password, and no key it does not name", () => {
    expect(breadcrumbPlantSchema.safeParse(body()).success).toBe(true);
    expect(breadcrumbPlantSchema.safeParse(body({ password: "x".repeat(16) })).success).toBe(false);
    expect(breadcrumbPlantSchema.safeParse(body({ target: { agentId: "agt_b", tokenId: "abcdefghjkmn", port: 22 } })).success).toBe(false);
  });

  it("holds a given user name to the stored rule: 3 to 32 of a-z 0-9 . _ -", () => {
    for (const ok of ["svc_backup", "j.smith", "abc"]) expect(breadcrumbPlantSchema.safeParse(body({ username: ok })).success, ok).toBe(true);
    for (const bad of ["Svc_Backup", "ab", "a".repeat(33), "jöe", "svc backup"]) {
      expect(breadcrumbPlantSchema.safeParse(body({ username: bad })).success, bad).toBe(false);
    }
  });

  it("takes a host name or a bracketed IPv6 address as the target host, nothing that needs quoting", () => {
    for (const ok of ["srv02", "files01.example.com", "[2001:db8::1]", "192.0.2.7"]) {
      expect(breadcrumbPlantSchema.safeParse(body({ targetHost: ok })).success, ok).toBe(true);
    }
    for (const bad of ["srv02;id", "$(id)", "srv 02", "srv02\n", "a".repeat(254)]) {
      expect(breadcrumbPlantSchema.safeParse(body({ targetHost: bad })).success, bad).toBe(false);
    }
  });
});

describe("the breadcrumb row", () => {
  it("drops any key it does not name when parsed", () => {
    const row = {
      id: "brc_x",
      agentId: "agt_a",
      hostname: "ws01",
      kind: "ssh_config",
      path: "/home/alice/.ssh/config.old",
      tokenId: "abcdefghjkmn",
      tokenStatus: "revoked",
      username: "svc_backup",
      target: { agentId: "agt_b", hostname: null, tokenId: "abcdefghjkmn", kind: "ssh", host: "srv02", port: 2222, present: false },
      state: "planted",
      stateError: null,
      stateAt: null,
      plantedAt: "2026-12-12T00:00:00.000Z",
      retiredAt: null,
      lastAccessAt: null,
      password: "x".repeat(16),
    };
    expect(breadcrumbSchema.parse(row)).not.toHaveProperty("password");
    expect(breadcrumbSchema.parse(row).tokenStatus).toBe("revoked");
    expect(breadcrumbSchema.safeParse({ ...row, tokenStatus: "gone" }).success).toBe(false);
    expect(breadcrumbAbandonSchema.parse({ breadcrumb: { ...row, state: "abandoned" }, note: "left" }).breadcrumb.state).toBe("abandoned");
  });

  it("is delivered while pending, planted or refused; retired from those and retire_refused", () => {
    expect([...DELIVERED_BREADCRUMB_STATES]).toEqual(["pending", "planted", "refused"]);
    expect([...RETIRABLE_BREADCRUMB_STATES]).toEqual(["pending", "planted", "refused", "retire_refused"]);
  });

  it("ends in retired, orphaned or abandoned; abandoned only from a retirement refused or not confirmed", () => {
    expect([...FINAL_BREADCRUMB_STATES]).toEqual(["retired", "orphaned", "abandoned"]);
    expect([...ABANDONABLE_BREADCRUMB_STATES]).toEqual(["retiring", "retire_refused"]);
    expect(breadcrumbStateSchema.options).toContain("abandoned");
  });
});
