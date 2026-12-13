/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import { createDb, migrate, type Db } from "./db/index.js";
import { incidentGroups } from "./db/schema.js";
import { groupSourceKey, groupUngrouped, joinGroup, registerSourceKeyFunction, SOURCE_KEY_SQL } from "./triage/groups.js";
import type { IncidentSeverity } from "@f0/deception-shared";
import type Database from "better-sqlite3";

/*
 * The one-time grouping of the incidents a database holds when it is
 * upgraded (backfillIncidentGroups, run by migrate): it must group exactly
 * as ingest would, run once, and leave nothing half done.
 */

const T0 = Date.parse("2025-03-01T08:00:00.000Z");
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

interface Row {
  id: string;
  tokenId: string;
  sourceIp: string | null;
  agentId: string | null;
  /** Ingest time; null: a row from before received_at. */
  receivedAt: number | null;
  seenAt: number;
  severity: IncidentSeverity;
  acknowledged: boolean;
}

const iso = (ms: number) => new Date(ms).toISOString();

/** The better-sqlite3 connection under a Db, for the raw SQL an upgrade test needs. */
const raw = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

/** Hits of one token and source at these offsets from T0 (ms); seen 5 s before received. */
function hits(
  prefix: string,
  tokenId: string,
  sourceIp: string | null,
  agentId: string | null,
  offsets: number[],
  opts: { legacy?: number[]; acked?: number[]; severities?: IncidentSeverity[] } = {},
): Row[] {
  return offsets.map((o, i) => ({
    id: `inc_${prefix}${String(i).padStart(2, "0")}`,
    tokenId,
    sourceIp,
    agentId,
    receivedAt: opts.legacy?.includes(i) ? null : T0 + o,
    seenAt: T0 + o - 5000,
    severity: opts.severities?.[i] ?? "medium",
    acknowledged: opts.acked?.includes(i) ?? false,
  }));
}

/** Two tokens; sources an address, an agent without one, none, and empty text; gaps of 23 h and 24 h. */
const FIXTURE: Row[] = [
  ...hits("a1", "tok_a", "203.0.113.5", null, [0, 23 * HOUR, 47 * HOUR, 47 * HOUR + DAY - 1], {
    acked: [0, 2],
    severities: ["low", "high", "medium", "low"],
  }),
  ...hits("a2", "tok_a", null, "agt_one", [HOUR, 2 * HOUR, 30 * HOUR], { legacy: [0, 1], severities: ["critical", "low", "low"] }),
  ...hits("a3", "tok_a", null, null, [5 * HOUR, 5 * HOUR, 29 * HOUR], { acked: [1] }),
  ...hits("b1", "tok_b", "203.0.113.5", null, [0, 10 * HOUR, 34 * HOUR - 1, 58 * HOUR - 1], {
    legacy: [0],
    acked: [1, 2],
    severities: ["medium", "high", "low", "low"],
  }),
  ...hits("b2", "tok_b", "", "agt_two", [3 * HOUR, 27 * HOUR]),
  ...hits("b3", "tok_b", "", null, [4 * HOUR, 4 * HOUR + DAY]),
  ...hits("b4", "tok_b", "2001:db8::7", "agt_two", [6 * HOUR]),
  // Sources that are no address, days later: keyed on the agent (b5 and b7, one group), else on - (b6).
  ...hits("b5", "tok_b", "agent:agt_one", "agt_two", [100 * HOUR]),
  ...hits("b6", "tok_b", "-", null, [101 * HOUR]),
  ...hits("b7", "tok_b", "fe80::1%eth0", "agt_two", [102 * HOUR]),
];

function insertTokens(db: Db, ids: readonly string[]): void {
  const stmt = raw(db).prepare("INSERT INTO tokens (id, type, created_at) VALUES (?, 'web_bug', ?)");
  for (const id of ids) stmt.run(id, iso(T0 - DAY));
}

function insertRows(db: Db, rows: readonly Row[]): void {
  const stmt = raw(db).prepare(
    `INSERT INTO incidents (id, token_id, severity, acknowledged, event, seen_at, received_at, source_ip, agent_id)
     VALUES (?, ?, ?, ?, '{}', ?, ?, ?, ?)`,
  );
  raw(db).transaction(() => {
    for (const r of rows) {
      stmt.run(
        r.id,
        r.tokenId,
        r.severity,
        r.acknowledged ? 1 : 0,
        iso(r.seenAt),
        r.receivedAt === null ? null : iso(r.receivedAt),
        r.sourceIp,
        r.agentId,
      );
    }
  })();
}

/** A database as an upgrade finds it: no group_id column, the indexes on it or the groups table. */
function upgradeDb(opts: { keepGroupTable?: boolean } = {}): Db {
  const db = createDb(":memory:");
  migrate(db);
  raw(db).exec(`
    DROP INDEX incidents_group_idx;
    DROP INDEX incidents_ungrouped_idx;
    DROP INDEX incidents_group_suppressed_idx;
    ALTER TABLE incidents DROP COLUMN group_id;
  `);
  if (!opts.keepGroupTable) raw(db).exec("DROP TABLE incident_groups");
  return db;
}

/** The fixture rows in a shuffled order, so storage order is not time order. */
const shuffled = (rows: readonly Row[]) => [...rows].sort((a, b) => (a.id.slice(-1) < b.id.slice(-1) ? -1 : 1)).reverse();

/** What ingest makes of the same hits, received one by one in time order (joinGroup). */
function groupedByIngest(rows: readonly Row[]): Db {
  const db = createDb(":memory:");
  migrate(db);
  insertTokens(db, [...new Set(rows.map((r) => r.tokenId))]);
  insertRows(db, rows);
  const order = [...rows].sort((a, b) => (a.receivedAt ?? a.seenAt) - (b.receivedAt ?? b.seenAt) || (a.id < b.id ? -1 : 1));
  db.transaction((tx) => {
    for (const r of order) {
      const groupId = joinGroup(tx, {
        incidentId: r.id,
        tokenId: r.tokenId,
        sourceKey: groupSourceKey(r.sourceIp, r.agentId),
        seenAt: iso(r.seenAt),
        receivedAt: iso(r.receivedAt ?? r.seenAt),
        severity: r.severity,
        acknowledged: r.acknowledged,
        suppressed: false,
      });
      raw(db).prepare("UPDATE incidents SET group_id = ? WHERE id = ?").run(groupId, r.id);
    }
  });
  return db;
}

/** The groups without their ids, and which incidents each holds. */
function groupsOf(db: Db) {
  const groups = raw(db)
    .prepare(
      `SELECT token_id, source_key, count, unacknowledged_count, suppressed_count, max_severity,
         first_seen_at, last_seen_at, first_received_at, last_received_at, last_incident_id, notes,
         (SELECT group_concat(id, ',') FROM (SELECT id FROM incidents i WHERE i.group_id = g.id ORDER BY id)) AS members
       FROM incident_groups g ORDER BY token_id, source_key, first_received_at`,
    )
    .all();
  const ungrouped = (raw(db).prepare("SELECT count(*) AS n FROM incidents WHERE group_id IS NULL").get() as { n: number }).n;
  return { groups, ungrouped };
}

function logCatcher() {
  const lines: string[] = [];
  return { lines, log: { info: (m: string) => lines.push(m) } };
}

describe("the incident group backfill", () => {
  it("groups the stored incidents exactly as ingest would have, and says how long it took", () => {
    const db = upgradeDb();
    insertTokens(db, ["tok_a", "tok_b"]);
    insertRows(db, shuffled(FIXTURE));
    const { lines, log } = logCatcher();
    migrate(db, log);

    const got = groupsOf(db);
    const want = groupsOf(groupedByIngest(FIXTURE));
    expect(got.ungrouped).toBe(0);
    expect(got.groups).toEqual(want.groups);
    // The fixture's edges: 23 h joins, exactly 24 h opens a new group.
    expect(got.groups).toHaveLength(15);
    expect(got.groups).toContainEqual(
      expect.objectContaining({
        token_id: "tok_a",
        source_key: "203.0.113.5",
        members: "inc_a100,inc_a101",
        count: 2,
        unacknowledged_count: 1,
        max_severity: "high",
        first_received_at: iso(T0),
        last_received_at: iso(T0 + 23 * HOUR),
        first_seen_at: iso(T0 - 5000),
        last_seen_at: iso(T0 + 23 * HOUR - 5000),
        last_incident_id: "inc_a101",
      }),
    );
    // Rows from before received_at: their seen time is their received time.
    expect(got.groups).toContainEqual(
      expect.objectContaining({
        source_key: "agent:agt_one",
        members: "inc_a200,inc_a201",
        max_severity: "critical",
        first_received_at: iso(T0 + HOUR - 5000),
        last_received_at: iso(T0 + 2 * HOUR - 5000),
      }),
    );
    // Two hits at one time: the larger id is the last.
    expect(got.groups).toContainEqual(
      expect.objectContaining({ source_key: "-", token_id: "tok_a", members: "inc_a300,inc_a301", last_incident_id: "inc_a301" }),
    );

    expect(lines).toHaveLength(2);
    expect(lines[0]).toBe(`Grouping ${FIXTURE.length} existing incidents by token and source (once, at this upgrade)…`);
    expect(lines[1]).toMatch(new RegExp(`^Grouped ${FIXTURE.length} incidents into 15 groups in \\d+ ms\\.$`));

    // Indexes made after the column.
    const indexes = raw(db).prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'incidents'").all();
    expect(indexes).toEqual(
      expect.arrayContaining([{ name: "incidents_group_idx" }, { name: "incidents_ungrouped_idx" }]),
    );
    // Its working tables are gone.
    expect(raw(db).prepare("SELECT name FROM temp.sqlite_master").all()).toEqual([]);
  });

  it("keys sources by groupSourceKey's rule, in SQL as in TypeScript", () => {
    const db = upgradeDb();
    insertTokens(db, ["tok_a", "tok_b"]);
    insertRows(db, FIXTURE);
    registerSourceKeyFunction(raw(db));
    const rows = raw(db)
      .prepare(`SELECT source_ip, agent_id, ${SOURCE_KEY_SQL} AS sk FROM incidents`)
      .all() as { source_ip: string | null; agent_id: string | null; sk: string }[];
    expect(rows).toHaveLength(FIXTURE.length);
    for (const r of rows) expect(r.sk, JSON.stringify(r)).toBe(groupSourceKey(r.source_ip, r.agent_id));
    expect(new Set(rows.map((r) => r.sk))).toEqual(
      new Set(["203.0.113.5", "agent:agt_one", "-", "agent:agt_two", "2001:db8::7"]),
    );
  });

  it("runs once: a second migrate changes nothing", () => {
    const db = upgradeDb();
    insertTokens(db, ["tok_a", "tok_b"]);
    insertRows(db, FIXTURE);
    migrate(db);
    const snapshot = () => ({
      groups: raw(db).prepare("SELECT * FROM incident_groups ORDER BY id").all(),
      incidents: raw(db).prepare("SELECT id, group_id FROM incidents ORDER BY id").all(),
    });
    const before = snapshot();
    const { lines, log } = logCatcher();
    migrate(db, log);
    expect(snapshot()).toEqual(before);
    expect(lines).toEqual([]);
  });

  it("leaves neither the column nor a group when it fails part way, and the next start completes it", () => {
    const db = upgradeDb({ keepGroupTable: true });
    insertTokens(db, ["tok_a", "tok_b"]);
    insertRows(db, FIXTURE);
    raw(db).exec(`
      CREATE TRIGGER backfill_breaks AFTER INSERT ON incident_groups
      WHEN (SELECT count(*) FROM incident_groups) >= 3
      BEGIN SELECT RAISE(ABORT, 'backfill test: the third group'); END;
    `);
    expect(() => migrate(db)).toThrow(/the third group/);
    const columns = (raw(db).pragma("table_info(incidents)") as { name: string }[]).map((c) => c.name);
    expect(columns).not.toContain("group_id");
    expect(db.select().from(incidentGroups).all()).toEqual([]);

    raw(db).exec("DROP TRIGGER backfill_breaks");
    migrate(db);
    expect(groupsOf(db)).toEqual(groupsOf(groupedByIngest(FIXTURE)));
  });

  it("starts, and repairs, with an incident whose token is gone: that one stays ungrouped", () => {
    const db = upgradeDb();
    insertTokens(db, ["tok_a", "tok_b"]);
    insertRows(db, FIXTURE);
    // Only a database written with foreign keys off can hold one.
    raw(db).pragma("foreign_keys = OFF");
    insertRows(db, hits("zz", "tok_gone", "203.0.113.5", null, [0]));
    raw(db).pragma("foreign_keys = ON");
    const { lines, log } = logCatcher();
    migrate(db, log);
    expect(lines[0]).toBe(`Grouping ${FIXTURE.length} existing incidents by token and source (once, at this upgrade)…`);
    expect(groupsOf(db)).toEqual({ ...groupsOf(groupedByIngest(FIXTURE)), ungrouped: 1 });
    expect(groupUngrouped(db)).toBe(0);
  });

  it("does nothing and says nothing on a new database", () => {
    const db = createDb(":memory:");
    const { lines, log } = logCatcher();
    migrate(db, log);
    expect(lines).toEqual([]);
    expect(db.select().from(incidentGroups).all()).toEqual([]);
  });

  it("groups 50,000 incidents over 200 tokens", () => {
    const db = upgradeDb();
    const tokenIds = Array.from({ length: 200 }, (_, i) => `tok_${String(i).padStart(3, "0")}`);
    insertTokens(db, tokenIds);
    // A fixed pseudo-random spread: 30 days, 40 addresses, agents, no source.
    let seed = 7;
    const rand = () => {
      seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
      return seed / 2_147_483_648;
    };
    const severities: IncidentSeverity[] = ["low", "medium", "high", "critical"];
    const rows: Row[] = Array.from({ length: 50_000 }, (_, i) => {
      const at = T0 + Math.floor(rand() * 30 * DAY);
      const pick = Math.floor(rand() * 44);
      return {
        id: `inc_${String(i).padStart(6, "0")}`,
        tokenId: tokenIds[i % 200] ?? "tok_000",
        sourceIp: pick < 40 ? `198.51.100.${pick}` : null,
        agentId: pick === 40 || pick === 41 ? `agt_${pick}` : null,
        receivedAt: rand() < 0.1 ? null : at,
        seenAt: at - 1000,
        severity: severities[Math.floor(rand() * 4)] ?? "low",
        acknowledged: rand() < 0.5,
      };
    });
    insertRows(db, rows);
    const { lines, log } = logCatcher();
    migrate(db, log);
    const totals = raw(db)
      .prepare("SELECT count(*) AS groups, sum(count) AS incidents, sum(unacknowledged_count) AS unacked FROM incident_groups")
      .get() as { groups: number; incidents: number; unacked: number };
    expect(totals.incidents).toBe(50_000);
    expect(totals.unacked).toBe(rows.filter((r) => !r.acknowledged).length);
    expect(totals.groups).toBeGreaterThan(200);
    expect((raw(db).prepare("SELECT count(*) AS n FROM incidents WHERE group_id IS NULL").get() as { n: number }).n).toBe(0);
    expect(lines[1]).toMatch(/^Grouped 50000 incidents into \d+ groups in \d+ ms\.$/);
  }, 120_000);
});
