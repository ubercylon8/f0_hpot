/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type Database from "better-sqlite3";
import { createDb, migrate, type Db } from "../db/index.js";
import { backfillLabels, channelsFor, matchesFilter } from "./routing.js";

describe("matchesFilter", () => {
  const inc = { kind: "incident", severity: "medium", tokenType: "dns", tokenId: "abc" } as const;

  it("null matches everything", () => {
    expect(matchesFilter(null, inc)).toBe(true);
    expect(matchesFilter(null, { kind: "system", severity: "low" })).toBe(true);
    expect(matchesFilter({}, inc)).toBe(true);
  });

  it("minSeverity high rejects medium and accepts high", () => {
    expect(matchesFilter({ minSeverity: "high" }, inc)).toBe(false);
    expect(matchesFilter({ minSeverity: "high" }, { ...inc, severity: "high" })).toBe(true);
    expect(matchesFilter({ minSeverity: "medium" }, inc)).toBe(true);
  });

  it("tokenTypes and tokenIds combine with AND", () => {
    const f = { tokenTypes: ["dns" as const], tokenIds: ["abc"] };
    expect(matchesFilter(f, inc)).toBe(true);
    expect(matchesFilter(f, { ...inc, tokenType: "web_bug" })).toBe(false);
    expect(matchesFilter(f, { ...inc, tokenId: "zzz" })).toBe(false);
    expect(matchesFilter({ tokenTypes: ["dns"], minSeverity: "high" }, inc)).toBe(false);
  });

  it("matches a digest on its severity", () => {
    const d = { ...inc, kind: "digest" } as const;
    expect(matchesFilter({ minSeverity: "high" }, d)).toBe(false);
    expect(matchesFilter({ minSeverity: "high" }, { ...d, severity: "high" })).toBe(true);
  });

  it("a system alert ignores minSeverity and tokenTypes", () =>
    expect(
      matchesFilter({ minSeverity: "high", tokenTypes: ["dns"] }, { kind: "system", severity: "low" }),
    ).toBe(true));

  it("system: false turns system alerts off", () => {
    expect(matchesFilter({ system: false }, { kind: "system", severity: "high" })).toBe(false);
    expect(matchesFilter({ system: true }, { kind: "system", severity: "high" })).toBe(true);
    expect(matchesFilter({ system: false }, inc)).toBe(true);
  });
});

describe("channelsFor and backfillLabels", () => {
  let db: Db;
  let client: Database.Database;
  beforeEach(() => {
    db = createDb(":memory:");
    migrate(db);
    client = (db as unknown as { $client: Database.Database }).$client;
  });
  afterEach(() => client.close());

  const add = (
    id: string,
    o: { throttle?: boolean; filter?: object | null; enabled?: boolean; kind?: string } = {},
  ) =>
    client
      .prepare(
        "INSERT INTO alert_channels (id, kind, config, enabled, failure_count, created_at, label, filter, throttle) VALUES (?, ?, '{}', ?, 0, ?, ?, ?, ?)",
      )
      .run(
        id,
        o.kind ?? "webhook",
        o.enabled === false ? 0 : 1,
        new Date().toISOString(),
        id,
        o.filter ? JSON.stringify(o.filter) : null,
        o.throttle === false ? 0 : 1,
      );
  const inc = { kind: "incident", severity: "medium", tokenType: "dns", tokenId: "abc" } as const;

  it("an incident reaches every-incident channels always, throttled ones only when allowed", () => {
    add("t");
    add("e", { throttle: false });
    expect(channelsFor(db, inc, { throttleAllowed: true }).sort()).toEqual(["e", "t"]);
    expect(channelsFor(db, inc, { throttleAllowed: false })).toEqual(["e"]);
  });

  it("a digest goes to throttled channels only, and skips disabled and excluded ones", () => {
    add("t");
    add("t2", { enabled: false });
    add("t3");
    add("e", { throttle: false });
    const d = { ...inc, kind: "digest" } as const;
    expect(channelsFor(db, d, { throttleAllowed: true }).sort()).toEqual(["t", "t3"]);
    expect(channelsFor(db, d, { throttleAllowed: true, excludeChannelId: "t" })).toEqual(["t3"]);
  });

  it("applies each channel's filter; system alerts honour only system", () => {
    add("hi", { filter: { minSeverity: "high" } });
    add("off", { filter: { system: false } });
    expect(channelsFor(db, inc, { throttleAllowed: true })).toEqual(["off"]);
    expect(
      channelsFor(db, { kind: "system", severity: "low" }, { throttleAllowed: true }).sort(),
    ).toEqual(["hi"]);
  });

  it("backfills labels per kind in creation order", () => {
    const ins = client.prepare(
      "INSERT INTO alert_channels (id, kind, config, enabled, failure_count, created_at) VALUES (?, ?, '{}', 1, 0, ?)",
    );
    ins.run("c1", "webhook", "2026-01-01T00:00:00.000Z");
    ins.run("c2", "email", "2026-01-02T00:00:00.000Z");
    ins.run("c3", "webhook", "2026-01-03T00:00:00.000Z");
    client.prepare("UPDATE alert_channels SET label = 'keep' WHERE id = 'c2'").run();
    backfillLabels(client);
    const labels = Object.fromEntries(
      (client.prepare("SELECT id, label FROM alert_channels").all() as { id: string; label: string }[]).map(
        (r) => [r.id, r.label],
      ),
    );
    expect(labels).toEqual({ c1: "webhook 1", c2: "keep", c3: "webhook 2" });
  });
});
