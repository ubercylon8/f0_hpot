/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { eq } from "drizzle-orm";
import Database from "better-sqlite3";
import { afterEach, describe, expect, it } from "vitest";
import { createDb, migrate, type Db } from "../db/index.js";
import { breadcrumbs } from "../db/schema.js";
import { initSealing, SealError, SEALED_PREFIX, type Sealer } from "../sealing.js";
import { buildServer } from "../server.js";
import { agentFixture } from "../test-helpers.js";
import { loadBreadcrumbKey, passwordHmac, type BreadcrumbKey } from "./keys.js";
import {
  BreadcrumbPasswordCollisionError,
  breadcrumbPassword,
  BreadcrumbUsernameInUseError,
  findBreadcrumbByPassword,
  foldUsername,
  insertBreadcrumb,
  PASSWORD_DRAWS,
  passwordLookup,
  type NewBreadcrumb,
} from "./store.js";

const testPassword = () => `Pw-${randomBytes(12).toString("hex")}`;
const masterKey = () => randomBytes(32).toString("base64");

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

const rowOf = (db: Db, id: string) => db.select().from(breadcrumbs).where(eq(breadcrumbs.id, id)).get()!;
const count = (db: Db) => db.select().from(breadcrumbs).all().length;

describe("storing a breadcrumb", () => {
  it("stores the password sealed and returns no password; only breadcrumbPassword opens it", () => {
    const { db, sealer, key } = memory();
    const pw = testPassword();
    const record = insertBreadcrumb(db, sealer, key, crumb({ username: "SVC_Backup" }), new Date(), () => pw);
    expect(record.id).toMatch(/^brc_[23456789abcdefghjkmnpqrstuvwxyz]{12}$/);
    expect(record).not.toHaveProperty("password");
    expect(record).not.toHaveProperty("passwordHmac");
    expect(JSON.stringify(record)).not.toContain(pw);
    expect(record).toMatchObject({ username: "SVC_Backup", usernameFolded: "svc_backup", state: "pending", hmacKeyId: key.id });
    const row = rowOf(db, record.id);
    expect(row.password.startsWith(SEALED_PREFIX)).toBe(true);
    expect(row.password).not.toContain(pw);
    expect(row.passwordHmac).toBe(passwordHmac(key, pw));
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
      db.insert(breadcrumbs).values({ ...row, id: "brc_copy", tokenId: "othertoken2", usernameFolded: "other", username: "other" }).run(),
    ).toThrow(/UNIQUE constraint failed: breadcrumbs\.password_hmac/);
  });
});

describe("one user name per target", () => {
  it("is refused by the database for the same target in any ASCII case, allowed for another target", () => {
    const { db, sealer, key } = memory();
    insertBreadcrumb(db, sealer, key, crumb({ username: "svc_backup", targetTokenId: "targettokena" }), new Date(), testPassword);
    expect(() =>
      insertBreadcrumb(db, sealer, key, crumb({ username: "SVC_Backup", targetTokenId: "targettokena" }), new Date(), testPassword),
    ).toThrow(BreadcrumbUsernameInUseError);
    insertBreadcrumb(db, sealer, key, crumb({ username: "SVC_Backup", targetTokenId: "targettokenb" }), new Date(), testPassword);
    expect(count(db)).toBe(2);
  });

  it("a write around the code is refused too: the index, and the fold checked against the user name", () => {
    const { db, sealer, key } = memory();
    const { id } = insertBreadcrumb(db, sealer, key, crumb({ username: "svc_backup" }), new Date(), testPassword);
    const row = rowOf(db, id);
    const fresh = { ...row, id: "brc_other", tokenId: "othertoken2", passwordHmac: "0".repeat(64) };
    expect(() => db.insert(breadcrumbs).values({ ...fresh, username: "Svc_Backup", usernameFolded: "svc_backup" }).run()).toThrow(
      /UNIQUE constraint failed: breadcrumbs\.target_token_id, breadcrumbs\.username_folded/,
    );
    expect(() => db.insert(breadcrumbs).values({ ...fresh, username: "Svc_Backup", usernameFolded: "Svc_Backup" }).run()).toThrow(
      /CHECK constraint failed/,
    );
    expect(() => db.insert(breadcrumbs).values({ ...fresh, passwordHmac: "abc" }).run()).toThrow(/CHECK constraint failed/);
  });

  it("folds ASCII letters only", () => {
    expect(foldUsername("SVC_Backup-01.X")).toBe("svc_backup-01.x");
    expect(foldUsername("ÉLAN")).toBe("Élan");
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
    expect(findBreadcrumbByPassword(db, key, testPassword(), hmac)).toBeNull(); // empty table
    expect(calls).toBe(1);
    const pw = testPassword();
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => pw);
    expect(findBreadcrumbByPassword(db, key, pw, hmac)?.id).toBe(id);
    expect(findBreadcrumbByPassword(db, key, testPassword(), hmac)).toBeNull();
    expect(calls).toBe(3);
  });

  it("returns no password, and a row under another key never matches", () => {
    const { db, sealer, key } = memory();
    const pw = testPassword();
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => pw);
    const found = findBreadcrumbByPassword(db, key, pw);
    expect(found).not.toHaveProperty("password");
    expect(found).not.toHaveProperty("passwordHmac");
    db.update(breadcrumbs).set({ hmacKeyId: "m:0000000000000000" }).where(eq(breadcrumbs.id, id)).run();
    expect(findBreadcrumbByPassword(db, key, pw)).toBeNull();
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

describe("the password column is read in one place", () => {
  it("no API source outside the breadcrumb store and its key module names it", () => {
    const src = join(dirname(fileURLToPath(import.meta.url)), "..");
    const allowed = new Set(["breadcrumbs/store.ts", "breadcrumbs/keys.ts", "db/schema.ts", "db/index.ts", "sealed-columns.ts"]);
    const offenders: string[] = [];
    const walk = (d: string) => {
      for (const name of readdirSync(d)) {
        const p = join(d, name);
        if (statSync(p).isDirectory()) walk(p);
        else if (p.endsWith(".ts") && !p.endsWith(".test.ts")) {
          const rel = relative(src, p);
          if (allowed.has(rel)) continue;
          const text = readFileSync(p, "utf8");
          if (
            /\bbreadcrumbs\.password\b/.test(text) ||
            /["'`]breadcrumbs["'`]\s*,\s*["'`]password["'`]/.test(text) ||
            /\bselect\(\s*\)\s*\.from\(\s*breadcrumbs\s*\)/.test(text) ||
            /\bFROM\s+breadcrumbs\b/.test(text)
          ) {
            offenders.push(rel);
          }
        }
      }
    };
    walk(src);
    expect(offenders).toEqual([]);
  });

  it("an unreadable sealed password is a SealError, never another row's value", () => {
    const { db, sealer, key } = memory();
    const a = insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    const b = insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    db.update(breadcrumbs).set({ password: rowOf(db, a.id).password }).where(eq(breadcrumbs.id, b.id)).run();
    expect(() => breadcrumbPassword(db, sealer, b.id)).toThrow(SealError);
  });
});
