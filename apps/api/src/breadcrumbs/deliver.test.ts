/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import type { HostPlatform } from "@f0/deception-shared";
import { SYSTEM_ACTOR } from "../audit.js";
import { BreadcrumbAuditThrottle, ERROR_AUDIT_INTERVAL_MS, STATE_AUDIT_INTERVAL_MS, sensorUsesPath } from "./deliver.js";

describe("sensorUsesPath: a sensor's path against a breadcrumb's file, however each is spelt", () => {
  // [platform, sensor kind, sensor path, file, uses?]
  const table: [HostPlatform, string, string, string, boolean][] = [
    ["unix", "planted_credential", "/home/alice/notes/vpn.txt", "/home/alice/notes/vpn.txt", true],
    ["unix", "planted_credential", "/home/alice//notes/vpn.txt", "/home/alice/notes/vpn.txt", true],
    ["unix", "file_watch", "/home/alice/./notes/vpn.txt", "/home/alice/notes/vpn.txt", true],
    ["unix", "file_watch", "/home/alice/notes/", "/home/alice/notes/vpn.txt", true],
    ["unix", "file_watch", "/home/alice/notes//", "/home/alice//notes/vpn.txt", true],
    ["unix", "file_watch", "/home/alice/notes/.", "/home/alice/notes/vpn.txt", true],
    ["unix", "file_watch", "/home/Alice/notes/", "/home/alice/notes/vpn.txt", false],
    ["unix", "file_watch", "/home/alice/", "/home/alice/notes/vpn.txt", false],
    ["unix", "planted_credential", "/home/alice/notes", "/home/alice/notes/vpn.txt", false],
    ["unix", "ssh", "/home/alice/notes/vpn.txt", "/home/alice/notes/vpn.txt", false],
    ["darwin", "file_watch", "/users/ALICE/notes/", "/Users/alice/notes/vpn.txt", true],
    ["darwin", "planted_credential", "/Users/alice/./Notes/VPN.txt", "/Users/alice/notes/vpn.txt", true],
    ["darwin", "file_watch", "/Users/alice/notes/vpn", "/Users/alice/notes/vpn.txt", false],
    ["windows", "file_watch", "c:/users/ALICE/notes/", "C:\\Users\\alice\\notes\\vpn.txt", true],
    ["windows", "planted_credential", "C:\\Users\\alice\\.\\notes\\VPN.TXT", "C:\\Users\\alice\\notes\\vpn.txt", true],
    ["windows", "file_watch", "D:\\Users\\alice\\notes", "C:\\Users\\alice\\notes\\vpn.txt", false],
  ];
  it.each(table)("%s %s %s / %s", (platform, kind, sensorPath, file, uses) => {
    expect(sensorUsesPath(platform, kind, sensorPath, file)).toBe(uses);
  });
});

describe("BreadcrumbAuditThrottle: nothing held back is dropped", () => {
  const actor = SYSTEM_ACTOR;
  it("owes a held change of state once its minute has passed, once, as the last state reached", () => {
    const t = new BreadcrumbAuditThrottle();
    expect(t.state("brc_a", { from: "pending", to: "planted", actor }, 0)).toEqual({ from: "pending", to: "planted" });
    expect(t.state("brc_a", { from: "planted", to: "refused", actor }, 30_000)).toBeNull();
    expect(t.state("brc_a", { from: "refused", to: "planted", actor }, 40_000)).toBeNull();
    expect(t.state("brc_a", { from: "planted", to: "refused", actor }, 50_000)).toBeNull();
    expect(t.owed(59_999)).toEqual([]);
    const owed = t.owed(STATE_AUDIT_INTERVAL_MS);
    expect(owed).toEqual([{ id: "brc_a", actor, to: "refused", detail: { from: "planted", to: "refused", suppressed: 2 } }]);
    expect(t.owed(10 * STATE_AUDIT_INTERVAL_MS)).toEqual([]);
  });

  it("owes a held change of text after ten minutes, and everything at once at shutdown", () => {
    const t = new BreadcrumbAuditThrottle();
    expect(t.error("brc_b", { state: "refused", actor }, 0)).toEqual({ from: "refused", to: "refused", errorChanged: true });
    expect(t.error("brc_b", { state: "refused", actor }, 1000)).toBeNull();
    expect(t.owed(ERROR_AUDIT_INTERVAL_MS - 1)).toEqual([]);
    expect(t.owed(ERROR_AUDIT_INTERVAL_MS + 1000)).toHaveLength(1);
    t.state("brc_c", { from: "pending", to: "planted", actor }, 0);
    t.state("brc_c", { from: "planted", to: "refused", actor }, 1);
    expect(t.owed(Number.POSITIVE_INFINITY).map((r) => r.id)).toEqual(["brc_c"]);
  });

  it("keeps what it holds when it is full, owing it at once rather than forgetting it", () => {
    const t = new BreadcrumbAuditThrottle();
    for (let i = 0; i < 10_000; i++) {
      t.state(`brc_${i}`, { from: "pending", to: "planted", actor }, 0);
      t.state(`brc_${i}`, { from: "planted", to: "refused", actor }, 1);
    }
    t.state("brc_new", { from: "pending", to: "planted", actor }, 2);
    const owed = t.owed(3);
    expect(owed.map((r) => r.id)).toEqual(["brc_0"]);
    expect(owed[0]?.detail).toEqual({ from: "planted", to: "refused" });
    expect(t.owed(STATE_AUDIT_INTERVAL_MS + 1)).toHaveLength(9_999);
  });
});
