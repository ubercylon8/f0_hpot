/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import { getTableName, is, Table } from "drizzle-orm";
import { afterEach, describe, expect, it } from "vitest";
import { createDb, migrate, type Db } from "../db/index.js";
import * as schema from "../db/schema.js";
import { initSealing, SealError, SEALED_PREFIX, type Sealer } from "../sealing.js";
import { buildServer } from "../server.js";
import { agentFixture } from "../test-helpers.js";
import { loadBreadcrumbKey, passwordHmac, type BreadcrumbKey } from "./keys.js";
import * as store from "./store.js";
import {
  BreadcrumbPasswordCollisionError,
  breadcrumbPassword,
  BreadcrumbUsernameInUseError,
  countBreadcrumbs,
  findBreadcrumbByPassword,
  findBreadcrumbByTargetUser,
  foldUsername,
  getBreadcrumb,
  insertBreadcrumb,
  KEY_DRIFT_CHECK_MS,
  listBreadcrumbs,
  MAX_PASSWORD_CANDIDATES,
  MAX_STATE_ERROR,
  orphanBreadcrumbsOfAgent,
  orphanBreadcrumbsOfTarget,
  PASSWORD_DRAWS,
  passwordCandidatesByUsername,
  passwordLookup,
  rekeyBreadcrumbs,
  setBreadcrumbState,
  type BreadcrumbRecord,
  type NewBreadcrumb,
} from "./store.js";

const testPassword = () => `Pw-${randomBytes(12).toString("hex")}`;
const masterKey = () => randomBytes(32).toString("base64");
const quiet = { warn: () => {} };

const dbs: Db[] = [];
afterEach(() => {
  for (const db of dbs.splice(0)) clientOf(db).close();
});

const clientOf = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

function memory(env: Record<string, string> = { F0_MASTER_KEY: masterKey() }): { db: Db; sealer: Sealer; key: BreadcrumbKey } {
  const db = createDb(":memory:");
  dbs.push(db);
  migrate(db);
  const sealer = initSealing(db, env, new Date());
  const master = env["F0_MASTER_KEY"] ? Buffer.from(env["F0_MASTER_KEY"], "base64") : null;
  return { db, sealer, key: loadBreadcrumbKey(db, master, new Date()) };
}

let seq = 0;
function crumb(over: Partial<NewBreadcrumb> = {}): NewBreadcrumb {
  seq += 1;
  return {
    agentId: "agt_a",
    hostname: "ws01",
    platform: "unix",
    kind: "ssh_config",
    path: `/home/alice/.ssh/config.old${seq}`,
    tokenId: `reftoken${seq}`,
    targetAgentId: "agt_b",
    targetTokenId: "targettokenb",
    targetKind: "ssh",
    targetHost: "srv02",
    targetPort: 22,
    targetShare: null,
    username: `svc_user${seq}`,
    domain: null,
    seed: randomBytes(16).toString("hex"),
    ...over,
  };
}

/** A generator handing out `values` in order, recording each draw. */
function drawing(values: string[]): { generate: () => string; draws: string[] } {
  const draws: string[] = [];
  return {
    draws,
    generate: () => {
      const v = values[draws.length] ?? values[values.length - 1]!;
      draws.push(v);
      return v;
    },
  };
}

// Stored rows as they are, secret columns included: tests only, through SQL
// (the store does not export its table).
type RawRow = Record<string, unknown> & { id: string; password: string; password_hmac: string; hmac_key_id: string };
const rowOf = (db: Db, id: string) => clientOf(db).prepare("SELECT * FROM breadcrumbs WHERE id = ?").get(id) as RawRow;
const count = (db: Db) => (clientOf(db).prepare("SELECT count(*) AS n FROM breadcrumbs").get() as { n: number }).n;
function setRow(db: Db, id: string, sets: Record<string, string | null>): void {
  const assignments = Object.keys(sets).map((c) => `${c} = @${c}`).join(", ");
  clientOf(db).prepare(`UPDATE breadcrumbs SET ${assignments} WHERE id = @id`).run({ ...sets, id });
}
function insertRaw(db: Db, row: Record<string, unknown>): void {
  const cols = Object.keys(row);
  clientOf(db)
    .prepare(`INSERT INTO breadcrumbs (${cols.join(", ")}) VALUES (${cols.map((c) => `@${c}`).join(", ")})`)
    .run(row);
}

const SECRET_FIELDS = ["password", "passwordHmac", "hmacKeyId"];
function expectNoSecrets(records: (BreadcrumbRecord | null)[]): void {
  for (const r of records) for (const f of SECRET_FIELDS) expect(r ?? {}).not.toHaveProperty(f);
}

describe("storing a breadcrumb", () => {
  it("stores the password sealed and returns no password, HMAC or key id; only breadcrumbPassword opens it", () => {
    const { db, sealer, key } = memory();
    const pw = testPassword();
    const record = insertBreadcrumb(db, sealer, key, crumb({ username: "svc_backup" }), new Date(), () => pw);
    expect(record.id).toMatch(/^brc_[23456789abcdefghjkmnpqrstuvwxyz]{12}$/);
    expectNoSecrets([record]);
    expect(JSON.stringify(record)).not.toContain(pw);
    expect(record).toMatchObject({ username: "svc_backup", usernameFolded: "svc_backup", state: "pending", passwordUnusable: null });
    const row = rowOf(db, record.id);
    expect(row.password.startsWith(SEALED_PREFIX)).toBe(true);
    expect(row.password).not.toContain(pw);
    expect(row.password_hmac).toBe(passwordHmac(key, pw));
    expect(row.hmac_key_id).toBe(key.id);
    expect(breadcrumbPassword(db, sealer, record.id)).toBe(pw);
    expect(breadcrumbPassword(db, sealer, "brc_unknown")).toBeNull();
  });

  it("in plaintext mode the password is stored as it is, and still opens through the one function", () => {
    const { db, sealer, key } = memory({});
    const pw = testPassword();
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => pw);
    expect(rowOf(db, id).password).toBe(pw);
    expect(breadcrumbPassword(db, sealer, id)).toBe(pw);
  });

  it("refuses a generated value that looks sealed or is not a plausible password, and stores nothing", () => {
    const { db, sealer, key } = memory();
    for (const bad of [`f0enc:v1:${testPassword()}`, "short", "x".repeat(129), `with space ${testPassword()}`]) {
      expect(() => insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => bad)).toThrow(/generated password/);
    }
    expect(count(db)).toBe(0);
  });

  it("refuses a seed that is not 32 hex characters", () => {
    const { db, sealer, key } = memory();
    expect(() => insertBreadcrumb(db, sealer, key, crumb({ seed: "abc" }), new Date(), testPassword)).toThrow(/seed/);
    expect(count(db)).toBe(0);
  });

  it("takes user names of 3 to 32 of a-z 0-9 . _ - only: no capital, no non-ASCII letter", () => {
    const { db, sealer, key } = memory();
    for (const bad of ["SVC_Backup", "ünal", "Ünal", "ab", "x".repeat(33), "svc backup", "svc@corp", "svc\\b"]) {
      expect(() => insertBreadcrumb(db, sealer, key, crumb({ username: bad }), new Date(), testPassword)).toThrow(/user name/);
    }
    expect(count(db)).toBe(0);
    for (const good of ["abc", "svc.backup-01_x", "x".repeat(32)]) {
      insertBreadcrumb(db, sealer, key, crumb({ username: good }), new Date(), testPassword);
    }
    expect(count(db)).toBe(3);
  });
});

describe("two breadcrumbs never share a password", () => {
  it("a draw that repeats a stored password is drawn again", () => {
    const { db, sealer, key } = memory();
    const p1 = testPassword();
    const p2 = testPassword();
    insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => p1);
    const second = drawing([p1, p2]);
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), second.generate);
    expect(second.draws).toEqual([p1, p2]);
    expect(breadcrumbPassword(db, sealer, id)).toBe(p2);
  });

  it(`gives up after ${PASSWORD_DRAWS} draws that all repeat, and stores nothing`, () => {
    const { db, sealer, key } = memory();
    const p1 = testPassword();
    insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => p1);
    const stuck = drawing([p1]);
    expect(() => insertBreadcrumb(db, sealer, key, crumb(), new Date(), stuck.generate)).toThrow(
      BreadcrumbPasswordCollisionError,
    );
    expect(stuck.draws).toHaveLength(PASSWORD_DRAWS);
    expect(count(db)).toBe(1);
  });

  it("the database refuses a second row with the same HMAC, whatever the code does", () => {
    const { db, sealer, key } = memory();
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    const row = rowOf(db, id);
    expect(() =>
      insertRaw(db, { ...row, id: "brc_copy", token_id: "othertoken2", username: "other", username_folded: "other" }),
    ).toThrow(/UNIQUE constraint failed: breadcrumbs\.password_hmac/);
  });
});

describe("one user name per target", () => {
  it("is refused for the same target and allowed for another", () => {
    const { db, sealer, key } = memory();
    insertBreadcrumb(db, sealer, key, crumb({ username: "svc_backup", targetTokenId: "targettokena" }), new Date(), testPassword);
    expect(() =>
      insertBreadcrumb(db, sealer, key, crumb({ username: "svc_backup", targetTokenId: "targettokena" }), new Date(), testPassword),
    ).toThrow(BreadcrumbUsernameInUseError);
    insertBreadcrumb(db, sealer, key, crumb({ username: "svc_backup", targetTokenId: "targettokenb" }), new Date(), testPassword);
    expect(count(db)).toBe(2);
  });

  it("a write around the code is refused too: the unique index, and the user-name check", () => {
    const { db, sealer, key } = memory();
    const { id } = insertBreadcrumb(db, sealer, key, crumb({ username: "svc_backup" }), new Date(), testPassword);
    const fresh = { ...rowOf(db, id), id: "brc_other", token_id: "othertoken2", password_hmac: "0".repeat(64) };
    expect(() => insertRaw(db, fresh)).toThrow(
      /UNIQUE constraint failed: breadcrumbs\.target_token_id, breadcrumbs\.username_folded/,
    );
    for (const [username, folded] of [
      ["Svc_backup", "svc_backup"],
      ["Svc_backup", "Svc_backup"],
      ["ünal", "ünal"],
      ["Ünal", "ünal"],
      ["ab", "ab"],
      ["svc_other", "svc_backup"],
    ] as const) {
      expect(() => insertRaw(db, { ...fresh, username, username_folded: folded })).toThrow(/CHECK constraint failed/);
    }
    expect(() => insertRaw(db, { ...fresh, username: "svc_other", username_folded: "svc_other", password_hmac: "abc" })).toThrow(
      /CHECK constraint failed/,
    );
  });

  it("folds a captured user name's ASCII letters, so it is compared with the stored name", () => {
    expect(foldUsername("SVC_Backup-01.X")).toBe("svc_backup-01.x");
    expect(foldUsername("ÜNAL")).toBe("Ünal");
  });
});

describe("finding a breadcrumb by password", () => {
  it("is one equality query on the password_hmac index", () => {
    const { db, sealer, key } = memory();
    for (let i = 0; i < 50; i++) insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    clientOf(db).exec("ANALYZE");
    const query = passwordLookup(db, key, passwordHmac(key, testPassword())).toSQL();
    const plan = clientOf(db)
      .prepare(`EXPLAIN QUERY PLAN ${query.sql}`)
      .all(...(query.params as unknown[])) as { detail: string }[];
    expect(plan.map((p) => p.detail)).toEqual([
      "SEARCH breadcrumbs USING INDEX breadcrumbs_password_hmac_idx (password_hmac=?)",
    ]);
  });

  it("computes the HMAC once whether or not the password is planted", () => {
    const { db, sealer, key } = memory();
    let calls = 0;
    const hmac = (k: BreadcrumbKey, p: string) => ((calls += 1), passwordHmac(k, p));
    expect(findBreadcrumbByPassword(db, key, testPassword(), { hmac, ...quiet })).toBeNull(); // empty table
    expect(calls).toBe(1);
    const pw = testPassword();
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => pw);
    expect(findBreadcrumbByPassword(db, key, pw, { hmac, ...quiet })?.id).toBe(id);
    expect(findBreadcrumbByPassword(db, key, testPassword(), { hmac, ...quiet })).toBeNull();
    expect(calls).toBe(3);
  });

  it("returns no secret column; a row under another key, or marked unusable, never matches", () => {
    const { db, sealer, key } = memory();
    const pw = testPassword();
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => pw);
    const found = findBreadcrumbByPassword(db, key, pw, quiet);
    expect(found?.id).toBe(id);
    expectNoSecrets([found]);
    setRow(db, id, { password_unusable: "does_not_open" });
    expect(findBreadcrumbByPassword(db, key, pw, quiet)).toBeNull();
    setRow(db, id, { password_unusable: null, hmac_key_id: "m:0000000000000000" });
    expect(findBreadcrumbByPassword(db, key, pw, quiet)).toBeNull();
  });

  it("notices rows under another API process's key, checks at most once a minute, and says so once", () => {
    const { db, sealer, key } = memory();
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    // This process holds another key: another process with another master key wrote the rows.
    const mine = loadBreadcrumbKey(db, randomBytes(32), new Date());
    let t = 1_000_000;
    const warnings: string[] = [];
    const opts = { warn: (m: string) => warnings.push(m), now: () => t };
    const pw = testPassword();

    expect(findBreadcrumbByPassword(db, mine, pw, opts)).toBeNull();
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain(id);
    expect(warnings[0]).toContain("one API process per database");
    t += KEY_DRIFT_CHECK_MS + 1;
    findBreadcrumbByPassword(db, mine, pw, opts);
    expect(warnings).toHaveLength(1); // still so, already said

    // This process's start moves the rows to its key: the next check finds nothing.
    rekeyBreadcrumbs(db, sealer, mine, new Date(), quiet);
    t += KEY_DRIFT_CHECK_MS + 1;
    findBreadcrumbByPassword(db, mine, pw, opts);
    expect(warnings).toHaveLength(1);

    // The other process moves them back: not seen until the minute is up, then said again.
    setRow(db, id, { hmac_key_id: key.id });
    t += 1000;
    findBreadcrumbByPassword(db, mine, pw, opts);
    expect(warnings).toHaveLength(1);
    t += KEY_DRIFT_CHECK_MS;
    findBreadcrumbByPassword(db, mine, pw, opts);
    expect(warnings).toHaveLength(2);
    expect(warnings.join("\n")).not.toContain(pw);
  });
});

describe("reading and changing rows without the secret columns", () => {
  function planted() {
    const { db, sealer, key } = memory();
    const at = (n: number) => new Date(Date.UTC(2026, 11, 1, 0, 0, n));
    const a1 = insertBreadcrumb(db, sealer, key, crumb({ agentId: "agt_a", targetTokenId: "tgt1", username: "svc_one" }), at(1), testPassword);
    const a2 = insertBreadcrumb(db, sealer, key, crumb({ agentId: "agt_a", targetTokenId: "tgt2", username: "svc_one" }), at(2), testPassword);
    const c1 = insertBreadcrumb(db, sealer, key, crumb({ agentId: "agt_c", targetTokenId: "tgt1", username: "svc_two" }), at(3), testPassword);
    return { db, sealer, key, a1, a2, c1 };
  }

  it("get, list (newest first, by agent, by state, bounded) and count", () => {
    const { db, a1, a2, c1 } = planted();
    expect(getBreadcrumb(db, a1.id)?.id).toBe(a1.id);
    expect(getBreadcrumb(db, "brc_unknown")).toBeNull();
    expect(listBreadcrumbs(db).map((r) => r.id)).toEqual([c1.id, a2.id, a1.id]);
    expect(listBreadcrumbs(db, { agentId: "agt_a" }).map((r) => r.id)).toEqual([a2.id, a1.id]);
    expect(listBreadcrumbs(db, { limit: 1 }).map((r) => r.id)).toEqual([c1.id]);
    expect(listBreadcrumbs(db, { states: ["planted"] })).toEqual([]);
    expect(countBreadcrumbs(db, "agt_a")).toBe(2);
    expect(countBreadcrumbs(db, "agt_a", ["pending"])).toBe(2);
    expect(countBreadcrumbs(db, "agt_a", ["planted"])).toBe(0);
    expectNoSecrets([getBreadcrumb(db, a1.id), ...listBreadcrumbs(db)]);
  });

  it("sets a state with its error and time; retired sets retiredAt; the agent and from-state guards hold", () => {
    const { db, a1, c1 } = planted();
    const at = new Date(Date.UTC(2026, 11, 2));
    expect(setBreadcrumbState(db, a1.id, { state: "refused", error: "e".repeat(MAX_STATE_ERROR + 50), at })).toBe(true);
    expect(getBreadcrumb(db, a1.id)).toMatchObject({ state: "refused", stateError: "e".repeat(MAX_STATE_ERROR), stateAt: at.toISOString() });
    // Another agent's report does not move it; nor does a change from a state it is not in.
    expect(setBreadcrumbState(db, a1.id, { state: "planted", at }, { agentId: "agt_c" })).toBe(false);
    expect(setBreadcrumbState(db, a1.id, { state: "retired", at }, { from: ["retiring"] })).toBe(false);
    expect(setBreadcrumbState(db, a1.id, { state: "planted", error: null, at }, { agentId: "agt_a", from: ["pending", "refused"] })).toBe(true);
    expect(getBreadcrumb(db, a1.id)).toMatchObject({ state: "planted", stateError: null, retiredAt: null });
    expect(setBreadcrumbState(db, a1.id, { state: "retired", at })).toBe(true);
    expect(getBreadcrumb(db, a1.id)?.retiredAt).toBe(at.toISOString());
    expect(getBreadcrumb(db, c1.id)?.state).toBe("pending");
  });

  it("orphans by planting agent or by target, sparing what is retired, and keeps the rows", () => {
    const { db, a1, a2, c1 } = planted();
    const at = new Date();
    setBreadcrumbState(db, a1.id, { state: "retired", at });
    expect(orphanBreadcrumbsOfAgent(db, "agt_a", at)).toBe(1);
    expect(getBreadcrumb(db, a1.id)?.state).toBe("retired");
    expect(getBreadcrumb(db, a2.id)?.state).toBe("orphaned");
    expect(orphanBreadcrumbsOfTarget(db, "tgt1", at)).toBe(1);
    expect(getBreadcrumb(db, c1.id)?.state).toBe("orphaned");
    expect(orphanBreadcrumbsOfAgent(db, "agt_a", at)).toBe(0);
    expect(count(db)).toBe(3);
  });

  it("finds by target and captured user name, and lists password candidates by user name, bounded", () => {
    const { db, sealer, key, a1 } = planted();
    expect(findBreadcrumbByTargetUser(db, "tgt1", "SVC_ONE")?.id).toBe(a1.id);
    expect(findBreadcrumbByTargetUser(db, "tgt3", "svc_one")).toBeNull();
    for (let i = 0; i < 20; i++) {
      insertBreadcrumb(db, sealer, key, crumb({ targetTokenId: `many${i}`, username: "svc_many" }), new Date(Date.UTC(2026, 11, 3, 0, 0, i)), testPassword);
    }
    const candidates = passwordCandidatesByUsername(db, key, "SVC_MANY", 100);
    expect(candidates).toHaveLength(MAX_PASSWORD_CANDIDATES);
    expect(candidates[0]?.targetTokenId).toBe("many19");
    expectNoSecrets(candidates);
    // A marked row, or one under another key, is no candidate.
    setRow(db, candidates[0]!.id, { password_unusable: "hmac_mismatch" });
    setRow(db, candidates[1]!.id, { hmac_key_id: "m:0000000000000000" });
    const after = passwordCandidatesByUsername(db, key, "svc_many");
    expect(after.map((r) => r.id)).not.toContain(candidates[0]!.id);
    expect(after.map((r) => r.id)).not.toContain(candidates[1]!.id);
  });
});

describe("the table", () => {
  it("has the indexes the lookups need, and no foreign key", () => {
    const { db } = memory();
    const client = clientOf(db);
    const indexes = (client.pragma("index_list(breadcrumbs)") as { name: string; unique: number; origin: string }[])
      .filter((i) => i.origin === "c")
      .map((i) => {
        const cols = (client.pragma(`index_info(${i.name})`) as { name: string }[]).map((c) => c.name);
        return `${i.name} ${i.unique ? "unique " : ""}(${cols.join(", ")})`;
      })
      .sort();
    expect(indexes).toEqual([
      "breadcrumbs_agent_idx (agent_id)",
      "breadcrumbs_password_hmac_idx unique (password_hmac)",
      "breadcrumbs_target_username_idx unique (target_token_id, username_folded)",
      "breadcrumbs_username_idx (username_folded)",
    ]);
    expect(client.pragma("foreign_key_list(breadcrumbs)")).toEqual([]);
    expect(client.pragma("foreign_keys", { simple: true })).toBe(1);
  });

  it("migrate is idempotent on a populated database", () => {
    const { db, sealer, key } = memory();
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    const before = rowOf(db, id);
    const ddl = () => clientOf(db).prepare("SELECT name, sql FROM sqlite_master WHERE tbl_name = 'breadcrumbs' ORDER BY name").all();
    const schemaBefore = ddl();
    migrate(db);
    migrate(db);
    expect(ddl()).toEqual(schemaBefore);
    expect(rowOf(db, id)).toEqual(before);
  });

  it("is in no schema drizzle's relational query is built from, and no module exports it", () => {
    const { db } = memory();
    const tableNames = (mod: Record<string, unknown>) =>
      Object.values(mod)
        .filter((v) => is(v, Table))
        .map((t) => getTableName(t as Table));
    expect(tableNames(schema)).not.toContain("breadcrumbs");
    expect(tableNames(schema).length).toBeGreaterThan(5);
    expect(tableNames(store)).toEqual([]);
    expect((db as unknown as { query: Record<string, unknown> }).query["breadcrumbs"]).toBeUndefined();
  });

  it("removing the planting agent, the target agent or the tokens a breadcrumb names leaves the breadcrumb", async () => {
    const saved = process.env.F0_ENROLLMENT_TOKEN;
    const { app, db, sealer } = buildServer({ dbPath: ":memory:" });
    try {
      await app.ready();
      const planter = await agentFixture(app, { hostname: "ws01" });
      const target = await agentFixture(app, { hostname: "srv02" });
      const targetToken = await target.sensorToken();
      const refToken = await planter.sensorToken();
      const key = loadBreadcrumbKey(db, null, new Date());
      const { id } = insertBreadcrumb(
        db,
        sealer,
        key,
        crumb({ agentId: planter.agentId, tokenId: refToken, targetAgentId: target.agentId, targetTokenId: targetToken }),
        new Date(),
        testPassword,
      );
      const before = rowOf(db, id);
      for (const url of [
        `/api/v1/agents/${planter.agentId}`,
        `/api/v1/agents/${target.agentId}`,
        `/api/v1/tokens/${targetToken}?hard=true`,
        `/api/v1/tokens/${refToken}?hard=true`,
      ]) {
        expect((await app.inject({ method: "DELETE", url })).statusCode).toBe(200);
      }
      expect(rowOf(db, id)).toEqual(before);
    } finally {
      await app.close();
      if (saved === undefined) delete process.env.F0_ENROLLMENT_TOKEN;
      else process.env.F0_ENROLLMENT_TOKEN = saved;
    }
  });
});

// ---------------------------------------------------------------------------
// The guard: no API source but the store names the table.

/** Sources that may name the table: the store, the migration (its DDL), and the sealing pass's column list. */
const GUARD_ALLOWED = new Set(["breadcrumbs/store.ts", "db/index.ts", "sealed-columns.ts"]);

const GUARD_RULES: [string, RegExp][] = [
  ["imports breadcrumbs from the schema", /\bimport\b[^;]*?\{[^}]*\bbreadcrumbs\b[^}]*\}[^;]*?\bfrom\s*["'`][^"'`]*schema(?:\.[jt]s)?["'`]/],
  ["schema.breadcrumbs", /\bschema\s*\??\.\s*breadcrumbs\b/],
  ["query.breadcrumbs", /\bquery\s*\??\.\s*breadcrumbs\b/],
  ['["breadcrumbs"]', /\[\s*["'`]breadcrumbs["'`]\s*\]/],
  ["a breadcrumbs table definition", /\bsqliteTable\s*\(\s*["'`]breadcrumbs["'`]/],
  ["a query builder on breadcrumbs", /\b(?:from|update|insert|delete|into|join|leftJoin|innerJoin|rightJoin|fullJoin)\s*\(\s*breadcrumbs\b/],
  ["SQL naming the table", /\b(?:from|into|update|join|table)\s+["`[]?breadcrumbs\b/i],
  ["the password's additional data", /["'`]breadcrumbs["'`]\s*,\s*["'`]password["'`]/],
];

/** The rules a source breaks; block comments and whole-line comments are left out first. */
function guardFindings(text: string): string[] {
  const code = text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  return GUARD_RULES.filter(([, re]) => re.test(code)).map(([name]) => name);
}

describe("the password, its HMAC and its key id are reachable only through the store", () => {
  it("no other non-test API source names the table", () => {
    const src = join(dirname(fileURLToPath(import.meta.url)), "..");
    const offenders: string[] = [];
    const walk = (d: string) => {
      for (const name of readdirSync(d)) {
        const p = join(d, name);
        if (statSync(p).isDirectory()) walk(p);
        else if (p.endsWith(".ts") && !p.endsWith(".test.ts")) {
          const rel = relative(src, p);
          if (GUARD_ALLOWED.has(rel)) continue;
          const found = guardFindings(readFileSync(p, "utf8"));
          if (found.length > 0) offenders.push(`${rel}: ${found.join(", ")}`);
        }
      }
    };
    walk(src);
    expect(offenders).toEqual([]);
  });

  it.each([
    ["a renamed import from the schema", 'import { breadcrumbs as bc } from "../db/schema.js";\nexport const all = (db) => db.select().from(bc).all();'],
    ["a multi-line renamed import", 'import {\n  agents,\n  breadcrumbs as crumbs,\n} from "./db/schema.js";'],
    ["the schema namespace", 'import * as schema from "../db/schema.js";\nconst t = schema.breadcrumbs;'],
    ["the relational query", "export const all = (db) => db.query.breadcrumbs.findMany();"],
    ["the relational query by key", 'export const all = (db) => db["query"]["breadcrumbs"].findMany();'],
    ["lower-case raw SQL", 'const rows = client.prepare("select password from breadcrumbs").all();'],
    ["raw SQL in a template", "const rows = db.all(sql`SELECT password_hmac FROM \"breadcrumbs\" WHERE id = ${id}`);"],
    ["an update returning every column", 'const rows = db.update(breadcrumbs).set({ state: "retired" }).where(eq(breadcrumbs.id, id)).returning().all();'],
    ["an insert with a chosen password", 'db.insert(breadcrumbs).values({ id, password: "chosen", passwordHmac: mac }).run();'],
    ["a second definition of the table", 'const t = sqliteTable("breadcrumbs", { password: text("password") });'],
    ["opening the password directly", 'sealer.open(value, aadFor("breadcrumbs", "password", id));'],
  ])("refuses %s", (_name, probe) => {
    expect(guardFindings(probe)).not.toEqual([]);
  });

  it.each([
    ["the store's functions", 'import { breadcrumbPassword, listBreadcrumbs } from "./breadcrumbs/store.js";\nconst rows = listBreadcrumbs(db);'],
    ["a comment that names the table", "// Values read from breadcrumbs are shown without the password.\nconst x = 1;"],
    ["an incident's link", "const link = incident.breadcrumb ?? null;"],
  ])("lets %s through", (_name, text) => {
    expect(guardFindings(text)).toEqual([]);
  });

  it("an unreadable sealed password is a SealError, never another row's value", () => {
    const { db, sealer, key } = memory();
    const a = insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    const b = insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    setRow(db, b.id, { password: rowOf(db, a.id).password });
    expect(() => breadcrumbPassword(db, sealer, b.id)).toThrow(SealError);
  });
});
