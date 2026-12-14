/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import type Database from "better-sqlite3";
import type { IncidentSeverity } from "@f0/deception-shared";
import { createDb, migrate, type Db } from "../db/index.js";
import {
  MAX_TRACKED_SOURCES,
  QUIET_CLOSE_S,
  ThrottleStore,
  WINDOW_STEPS_S,
  type DigestSpec,
} from "./throttle.js";

/** `t` in these tests is seconds from this origin. */
const ORIGIN = Date.parse("2026-12-10T12:00:00.000Z");
const at = (t: number): number => ORIGIN + t * 1000;
const iso = (t: number): string => new Date(at(t)).toISOString();

let db: Db;
let client: Database.Database;
let store: ThrottleStore;
let seq = 0;

function makeStore(maxPerMinute = 1, maxPerTokenPerMinute = 10): ThrottleStore {
  return new ThrottleStore({ maxPerMinute, maxPerTokenPerMinute });
}

function hit(
  t: number,
  sourceIp: string | null = "198.51.100.7",
  severity: IncidentSeverity = "medium",
  tokenId = "tok1",
  s: ThrottleStore = store,
): boolean {
  seq += 1;
  return s.decide(db, { tokenId, sourceIp, severity, incidentId: `inc${seq}`, now: at(t) }).alert;
}

function close(t: number): DigestSpec[] {
  return store.closeDue(db, at(t));
}

function rowCount(tokenId: string): number {
  return (
    client.prepare("SELECT COUNT(*) AS n FROM alert_throttle WHERE token_id = ?").get(tokenId) as {
      n: number;
    }
  ).n;
}

beforeEach(() => {
  db = createDb(":memory:");
  migrate(db);
  client = (db as unknown as { $client: Database.Database }).$client;
  store = makeStore();
  seq = 0;
});

describe("ThrottleStore", () => {
  it("exports the spec's constants", () => {
    expect(WINDOW_STEPS_S).toEqual([60, 300, 900, 3600]);
    expect(QUIET_CLOSE_S).toBe(300);
    expect(MAX_TRACKED_SOURCES).toBe(200);
  });

  it("alerts once, then suppresses within the minute", () => {
    expect([hit(0), hit(10), hit(59)]).toEqual([true, false, false]);
  });

  it("honours maxPerMinute 2 in the first window", () => {
    store = makeStore(2);
    expect([hit(0), hit(1), hit(2)]).toEqual([true, true, false]);
  });

  it("different sources and tokens are independent", () => {
    expect(hit(0, "10.0.0.1", "medium", "tok1")).toBe(true);
    expect(hit(1, "10.0.0.2", "medium", "tok1")).toBe(true);
    expect(hit(2, "10.0.0.1", "medium", "tok2")).toBe(true);
    expect(hit(3, "10.0.0.1", "medium", "tok1")).toBe(false);
    expect(hit(4, "10.0.0.2", "medium", "tok1")).toBe(false);
    expect(hit(5, "10.0.0.1", "medium", "tok2")).toBe(false);
  });

  it("escalates the window 60 → 300 → 900 → 3600 → 3600", () => {
    const digestTimes: number[] = [];
    const counts: number[] = [];
    for (let t = 0; t <= 8460; t += 30) {
      for (const d of close(t)) {
        digestTimes.push(t);
        counts.push(d.suppressedCount);
      }
      hit(t);
    }
    expect(digestTimes).toEqual([60, 360, 1260, 4860, 8460]);
    // Hits on a window's closing second land in the next window.
    expect(counts).toEqual([1, 10, 30, 120, 120]);
  });

  it("suppresses every hit in a later window", () => {
    expect(hit(0)).toBe(true);
    expect(hit(30)).toBe(false);
    expect(close(60)).toHaveLength(1);
    expect(hit(61)).toBe(false);
    // Even with maxPerMinute room, a later window does not alert.
    store = makeStore(5);
    expect(hit(62)).toBe(false);
  });

  it("closes five minutes after the source goes quiet", () => {
    let last: DigestSpec[] = [];
    for (let t = 0; t <= 1260; t += 30) {
      last = close(t);
      hit(t);
    }
    expect(last).toHaveLength(1); // the 900 s window closed at t=1260
    expect(hit(1300)).toBe(false);
    expect(close(1599)).toEqual([]);
    const digests = close(1600);
    expect(digests).toHaveLength(1);
    expect(digests[0]).toMatchObject({
      suppressedCount: 2, // t=1260 and t=1300
      firstAt: iso(1260),
      lastAt: iso(1300),
    });
    // Reopened with nothing suppressed: no further quiet close.
    expect(close(1900)).toEqual([]);
    expect(close(1600 + 3600)).toEqual([]);
    expect(rowCount("tok1")).toBe(0);
  });

  it("forgets a key whose window closed with nothing suppressed", () => {
    expect(hit(0)).toBe(true);
    expect(close(61)).toEqual([]);
    expect(rowCount("tok1")).toBe(0);
    expect(hit(62)).toBe(true);
  });

  it("alerts at once on a more severe hit, then suppresses that severity", () => {
    expect(hit(0, "a", "medium")).toBe(true);
    expect(hit(5, "a", "high")).toBe(true);
    expect(hit(6, "a", "high")).toBe(false);
    expect(hit(7, "a", "low")).toBe(false);
  });

  it("a critical hit escapes a throttle a high one set", () => {
    expect(hit(0, "a", "high")).toBe(true);
    expect(hit(1, "a", "high")).toBe(false);
    expect(hit(2, "a", "critical")).toBe(true);
    expect(hit(3, "a", "critical")).toBe(false);
    expect(hit(4, "a", "high")).toBe(false);
  });

  it("a critical hit escapes a later window a run of high hits opened", () => {
    expect(hit(0, "a", "high")).toBe(true);
    expect(hit(1, "a", "high")).toBe(false);
    expect(close(60)).toHaveLength(1);
    expect(hit(61, "a", "high")).toBe(false);
    expect(hit(62, "a", "critical")).toBe(true);
    expect(hit(63, "a", "critical")).toBe(false);
  });

  it("a critical hit escapes the per-token ceiling", () => {
    for (let i = 0; i < 10; i++) expect(hit(i, `203.0.113.${i + 1}`, "high")).toBe(true);
    expect(hit(10, "203.0.113.50", "high")).toBe(false);
    expect(hit(11, "203.0.113.51", "critical")).toBe(true);
    expect(hit(12, "203.0.113.52", "critical")).toBe(false);
  });

  it("a digest of suppressed critical hits is critical", () => {
    expect(hit(0, "a", "critical")).toBe(true);
    hit(1, "a", "high");
    hit(2, "a", "critical");
    hit(3, "a", "low");
    const [d] = close(60);
    expect(d).toMatchObject({ severity: "critical", suppressedCount: 3 });
  });

  it("reads throttle rows stored before critical as before", () => {
    // A row a release with three levels wrote: its strings are unchanged.
    expect(hit(0, "a", "high")).toBe(true);
    client.prepare("UPDATE alert_throttle SET max_severity_alerted = 'high', max_severity_suppressed = 'medium'").run();
    expect(hit(1, "a", "high")).toBe(false);
    expect(hit(2, "a", "critical")).toBe(true);
    const [d] = close(60);
    expect(d).toMatchObject({ severity: "high", suppressedCount: 1 });
  });

  it("escalates in a later window too", () => {
    expect(hit(0, "a", "low")).toBe(true);
    expect(hit(10, "a", "low")).toBe(false);
    expect(close(60)).toHaveLength(1);
    expect(hit(70, "a", "medium")).toBe(true);
    expect(hit(80, "a", "medium")).toBe(false);
  });

  it("treats an absent source as one key", () => {
    expect(hit(0, null)).toBe(true);
    expect(hit(1, null)).toBe(false);
    const [d] = close(60);
    expect(d).toMatchObject({ tokenId: "tok1", sourceIp: null, suppressedCount: 1 });
    expect(d?.sources).toBeUndefined();
  });

  it("caps one token at the per-token ceiling across sources", () => {
    const verdicts: boolean[] = [];
    for (let i = 0; i < 12; i++) verdicts.push(hit(i * 2.5, `203.0.113.${i + 1}`));
    expect(verdicts.filter(Boolean)).toHaveLength(10);
    expect(verdicts.slice(10)).toEqual([false, false]);
    expect(rowCount("tok1")).toBe(11); // 10 sources + "*"
    const digests = close(61);
    expect(digests).toHaveLength(1);
    expect(digests[0]).toMatchObject({
      tokenId: "tok1",
      sourceIp: null,
      suppressedCount: 2,
      firstAt: iso(25),
      lastAt: iso(27.5),
      lastIncidentId: "inc12",
      severity: "medium",
    });
    expect(digests[0]?.sources?.distinct).toBe(2);
  });

  it("escalates above the ceiling", () => {
    for (let i = 0; i < 10; i++) expect(hit(i, `203.0.113.${i + 1}`, "medium")).toBe(true);
    expect(hit(10, "203.0.113.50", "medium")).toBe(false);
    expect(hit(11, "203.0.113.51", "high")).toBe(true);
    expect(hit(12, "203.0.113.52", "high")).toBe(false);
  });

  it("keeps suppressing at the token level in a later window", () => {
    store = makeStore(1, 1);
    expect(hit(0, "a")).toBe(true);
    expect(hit(1, "b")).toBe(false);
    expect(close(60)).toHaveLength(1);
    expect(hit(61, "c")).toBe(false); // new source, but the token row is in its 300 s window
    expect(rowCount("tok1")).toBe(1); // only "*"
  });

  it("lists at most five top sources", () => {
    store = makeStore(1, 1);
    expect(hit(0, "x")).toBe(true);
    // Counts: a 3, b 1, c 4, d 2, e 2, f 1, g 2 — ties broken by address.
    const plan: [string, number][] = [
      ["a", 3],
      ["b", 1],
      ["c", 4],
      ["d", 2],
      ["e", 2],
      ["f", 1],
      ["g", 2],
    ];
    let t = 1;
    for (const [ip, n] of plan) for (let i = 0; i < n; i++) expect(hit(t++, ip)).toBe(false);
    const [d] = close(60);
    expect(d?.suppressedCount).toBe(15);
    expect(d?.sources).toEqual({
      distinct: 7,
      top: [
        { ip: "c", count: 4 },
        { ip: "a", count: 3 },
        { ip: "d", count: 2 },
        { ip: "e", count: 2 },
        { ip: "g", count: 2 },
      ],
    });
  });

  it("records an absent source as '-' in the token-level sources", () => {
    store = makeStore(1, 1);
    hit(0, "x");
    hit(1, null);
    const [d] = close(60);
    expect(d?.sources?.top).toEqual([{ ip: "-", count: 1 }]);
  });

  it("tracks at most MAX_TRACKED_SOURCES distinct sources, counting the rest", () => {
    store = makeStore(1, 1);
    hit(0, "x");
    const n = MAX_TRACKED_SOURCES + 5;
    for (let i = 0; i < n; i++) hit(1 + i * 0.1, `s${String(i).padStart(4, "0")}`);
    hit(40, "s0000"); // already tracked: still counted against it
    const [d] = close(60);
    expect(d?.suppressedCount).toBe(n + 1);
    expect(d?.sources?.distinct).toBe(MAX_TRACKED_SOURCES);
    expect(d?.sources?.top[0]).toEqual({ ip: "s0000", count: 2 });
  });

  it("ranks the top sources by their most severe hit first, then by count", () => {
    store = makeStore(1, 1);
    // The token's one alert is critical: a later critical hit does not escalate past the ceiling.
    expect(store.decide(db, { tokenId: "tok1", sourceIp: "x", severity: "critical", incidentId: "inc0", now: at(0), force: true }).alert).toBe(true);
    let t = 1;
    // 450 low hits from five loud sources, then one critical from another, then a medium from a sixth.
    for (const ip of ["l1", "l2", "l3", "l4", "l5"]) for (let i = 0; i < 90; i++) expect(hit((t++) * 0.1, ip, "low")).toBe(false);
    expect(hit(50, "quiet", "critical")).toBe(false);
    expect(hit(50.5, "quiet", "low")).toBe(false); // its most severe hit ranks it, not its last
    expect(hit(51, "m", "medium")).toBe(false);
    const [d] = close(60);
    expect(d?.severity).toBe("critical");
    expect(d?.sources).toEqual({
      distinct: 7,
      top: [
        { ip: "quiet", count: 2 },
        { ip: "m", count: 1 },
        { ip: "l1", count: 90 },
        { ip: "l2", count: 90 },
        { ip: "l3", count: 90 },
      ],
    });
    // The next window starts with nothing counted or ranked.
    expect(client.prepare("SELECT sources, source_severity FROM alert_throttle WHERE source_ip = '*'").get()).toEqual({
      sources: null,
      source_severity: null,
    });
    expect(hit(61, "l1", "low")).toBe(false);
    expect(close(61 + 300)[0]?.sources).toEqual({ distinct: 1, top: [{ ip: "l1", count: 1 }] });
  });

  it("a source more severe than the least of MAX_TRACKED_SOURCES full ones takes its place", () => {
    store = makeStore(1, 1);
    store.decide(db, { tokenId: "tok1", sourceIp: "x", severity: "critical", incidentId: "inc0", now: at(0), force: true });
    for (let i = 0; i < MAX_TRACKED_SOURCES; i++) hit(1 + i * 0.1, `s${String(i).padStart(4, "0")}`, "low");
    hit(30, "s0000", "low"); // s0000 counts 2: not the one given up
    hit(40, "late", "low"); // as severe as the least: not tracked
    hit(41, "key", "critical"); // more severe: tracked, in place of the least-counted, last-named low one
    hit(42, "key", "critical");
    const [d] = close(60);
    expect(d?.suppressedCount).toBe(MAX_TRACKED_SOURCES + 4);
    expect(d?.sources?.distinct).toBe(MAX_TRACKED_SOURCES);
    expect(d?.sources?.top.slice(0, 2)).toEqual([
      { ip: "key", count: 2 },
      { ip: "s0000", count: 2 },
    ]);
    expect(d?.sources?.top.map((x) => x.ip)).not.toContain("late");
  });

  it("reports the most severe suppressed hit and resets it after a close", () => {
    expect(hit(0, "a", "high")).toBe(true);
    hit(1, "a", "low");
    hit(2, "a", "high");
    hit(3, "a", "medium");
    const [first] = close(60);
    expect(first).toMatchObject({ severity: "high", suppressedCount: 3, lastIncidentId: "inc4" });
    hit(61, "a", "low");
    const [second] = close(360);
    expect(second).toMatchObject({ severity: "low", suppressedCount: 1, firstAt: iso(61) });
  });

  it("a hit let through (escalated or forced) leaves the digest's last suppressed incident and time", () => {
    expect(hit(0, "a", "medium")).toBe(true);
    expect(hit(1, "a", "medium")).toBe(false); // inc2: the last one suppressed
    expect(hit(2, "a", "high")).toBe(true); // escalates
    seq += 1;
    expect(store.decide(db, { tokenId: "tok1", sourceIp: "a", severity: "medium", incidentId: `inc${seq}`, now: at(3), force: true }).alert).toBe(true);
    const [d] = close(60);
    expect(d).toMatchObject({ suppressedCount: 1, lastIncidentId: "inc2", firstAt: iso(1), lastAt: iso(1), severity: "medium" });
    // The next window: suppressed, then let through; the digest names the suppressed one.
    expect(hit(61, "a", "low")).toBe(false);
    expect(hit(62, "a", "critical")).toBe(true);
    const [next] = close(360);
    expect(next).toMatchObject({ suppressedCount: 1, lastIncidentId: `inc${seq - 1}`, firstAt: iso(61), lastAt: iso(61) });
  });

  it("closes rows in token, then source order", () => {
    hit(0, "b", "medium", "tok2");
    hit(1, "b", "medium", "tok2");
    hit(2, "b", "medium", "tok1");
    hit(3, "b", "medium", "tok1");
    hit(4, "a", "medium", "tok1");
    hit(5, "a", "medium", "tok1");
    const keys = close(120).map((d) => `${d.tokenId}/${d.sourceIp}`);
    expect(keys).toEqual(["tok1/a", "tok1/b", "tok2/b"]);
  });

  it("finds due rows through the indexes, without a table scan", () => {
    const prepare = vi.spyOn(client, "prepare");
    close(0);
    const select = prepare.mock.calls
      .map(([s]) => s)
      .find((s) => s.startsWith("select") && s.includes("alert_throttle"));
    prepare.mockRestore();
    expect(select).toBeDefined();
    const plan = client
      .prepare(`EXPLAIN QUERY PLAN ${select ?? ""}`)
      .all(at(0), at(0) - QUIET_CLOSE_S * 1000) as { detail: string }[];
    const details = plan.map((p) => p.detail).join("\n");
    expect(details).toContain("alert_throttle_window_end_idx");
    expect(details).toContain("alert_throttle_quiet_idx");
    expect(details).not.toMatch(/SCAN alert_throttle\b/);
  });

  it("earliestDue is when closeDue first closes something, read through the indexes", () => {
    expect(store.earliestDue(db)).toBe(Infinity);
    hit(0);
    // A first window: its end.
    expect(store.earliestDue(db)).toBe(at(60));
    expect(close(59)).toEqual([]);
    hit(30);
    // A suppressed hit: still the window's end (before its quiet close).
    expect(store.earliestDue(db)).toBe(at(60));
    expect(close(60)).toHaveLength(1);
    // Reopened at 60 for 300 s; a suppressed hit at 100 would close it
    // quietly at 400, but its end, 360, comes first.
    hit(100);
    expect(store.earliestDue(db)).toBe(at(360));
    // Another token's quiet close comes first: a 3600 s window whose last suppressed hit was at 10.
    client
      .prepare(
        "INSERT INTO alert_throttle (token_id, source_ip, window_start, window_len_s, max_severity_alerted, last_hit_at, last_incident_id, suppressed) VALUES ('tok2', '-', ?, 3600, 'medium', ?, 'inc', 1)",
      )
      .run(at(0), at(10));
    expect(store.earliestDue(db)).toBe(at(10 + QUIET_CLOSE_S));
    expect(close(10 + QUIET_CLOSE_S - 1)).toEqual([]);
    expect(close(10 + QUIET_CLOSE_S).map((d) => d.tokenId)).toEqual(["tok2"]);

    const prepare = vi.spyOn(client, "prepare");
    store.earliestDue(db);
    const selects = prepare.mock.calls.map(([s]) => s).filter((s) => s.startsWith("select"));
    prepare.mockRestore();
    expect(selects).toHaveLength(2);
    const details = selects
      .flatMap((s) => (client.prepare(`EXPLAIN QUERY PLAN ${s}`).all() as { detail: string }[]).map((p) => p.detail))
      .join("\n");
    expect(details).toContain("alert_throttle_window_end_idx");
    expect(details).toContain("alert_throttle_quiet_idx");
    expect(details).not.toMatch(/SCAN alert_throttle\b/);
  });

  it("does not let an address of '*' reach the token-level row", () => {
    store = makeStore(1, 1);
    expect(hit(0, "*")).toBe(true);
    expect(hit(1, "*")).toBe(false);
    const [d] = close(60);
    expect(d).toMatchObject({ sourceIp: null, suppressedCount: 1 });
    expect(d?.sources).toBeUndefined(); // counted on the absent-source row, not "*"
  });

  it("keeps its state across a new ThrottleStore over the same database", () => {
    expect(hit(0)).toBe(true);
    expect(hit(10)).toBe(false);
    store = makeStore();
    expect(hit(20)).toBe(false);
    const [d] = close(60);
    expect(d?.suppressedCount).toBe(2);
  });

  it("writes nothing when the caller's transaction rolls back", () => {
    expect(hit(0)).toBe(true);
    expect(() =>
      db.transaction((tx) => {
        store.decide(tx, {
          tokenId: "tok1",
          sourceIp: "198.51.100.7",
          severity: "medium",
          incidentId: "x",
          now: at(1),
        });
        store.closeDue(tx, at(61));
        throw new Error("rollback");
      }),
    ).toThrow("rollback");
    const r = client
      .prepare("SELECT suppressed FROM alert_throttle WHERE token_id = ? AND source_ip = ?")
      .get("tok1", "198.51.100.7") as { suppressed: number } | undefined;
    expect(r?.suppressed).toBe(0);
  });

  it("counts add up over a sustained run", () => {
    let alerts = 0;
    const digests: DigestSpec[] = [];
    const digestTimes: number[] = [];
    for (let t = 0; t <= 2101; t++) {
      for (const d of close(t)) {
        digests.push(d);
        digestTimes.push(t);
      }
      if (t <= 1800 && t % 4 === 0 && hit(t)) alerts += 1;
    }
    expect(alerts).toBe(1);
    expect(alerts + digests.reduce((n, d) => n + d.suppressedCount, 0)).toBe(451);
    expect(digestTimes).toEqual([60, 360, 1260, 2100]); // the last is the quiet close: 1800 + 300
    expect(digests.at(-1)?.lastAt).toBe(iso(1800));
  });

  it("keeps the token's tags at each window's first hit for the digest", () => {
    const tagged = (t: number, tokenTags: string[], severity: IncidentSeverity = "medium") => {
      seq += 1;
      return store.decide(db, { tokenId: "tok1", sourceIp: "a", severity, incidentId: `inc${seq}`, now: at(t), tokenTags })
        .alert;
    };
    expect(tagged(0, ["finance"])).toBe(true);
    // Later hits of the window, under other tags, change nothing.
    expect(tagged(10, ["hr"])).toBe(false);
    expect(tagged(20, [])).toBe(false);
    // The source row suppressed them: its digest alone.
    expect(close(60).map((d) => d.firstHitTags)).toEqual([["finance"]]);
    // The reopened window's first hit (suppressed on the source row) sets it again.
    expect(tagged(70, ["ops"])).toBe(false);
    expect(tagged(80, ["finance"])).toBe(false);
    const source = close(60 + 300).find((d) => d.sourceIp === "a");
    expect(source?.firstHitTags).toEqual(["ops"]);
  });

  it("keeps the tags of a reopened window's first hit when that hit alerts", () => {
    const tagged = (t: number, tokenTags: string[], severity: IncidentSeverity) => {
      seq += 1;
      return store.decide(db, { tokenId: "tok1", sourceIp: "a", severity, incidentId: `inc${seq}`, now: at(t), tokenTags })
        .alert;
    };
    expect(tagged(0, ["finance"], "medium")).toBe(true);
    expect(tagged(10, ["finance"], "medium")).toBe(false);
    expect(close(60).map((d) => d.firstHitTags)).toEqual([["finance"]]);
    // The reopened window's first hit is more severe than any alerted: it alerts, and its tags are kept.
    expect(tagged(70, ["ops"], "high")).toBe(true);
    expect(tagged(80, ["finance"], "medium")).toBe(false);
    const source = close(60 + 300).find((d) => d.sourceIp === "a");
    expect(source?.firstHitTags).toEqual(["ops"]);
  });

  it("reads first-hit tags that are not JSON as none", () => {
    expect(hit(0, "a")).toBe(true);
    expect(hit(1, "a")).toBe(false);
    client.prepare("UPDATE alert_throttle SET first_hit_tags = 'not json'").run();
    expect(close(60).map((d) => d.firstHitTags)).toEqual([[]]);
  });

  it("an upgrade gives rows from before first-hit tags none", () => {
    expect(hit(0, "a")).toBe(true);
    expect(hit(1, "a")).toBe(false);
    client.exec("ALTER TABLE alert_throttle DROP COLUMN first_hit_tags");
    migrate(db);
    expect(close(60).map((d) => d.firstHitTags)).toEqual([[]]);
  });
});
