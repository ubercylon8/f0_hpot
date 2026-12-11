/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createDecipheriv, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { sql } from "drizzle-orm";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import { StartupError } from "./auth.js";
import { createDb, migrate, type Db } from "./db/index.js";
import { aadFor, initSealing, loadMasterKeys, SealError, SEALED_PREFIX, type Sealer } from "./sealing.js";
import { sealAllPlaintext, type SealedColumn } from "./sealed-columns.js";
import { buildServer } from "./server.js";
import { bearer, makeKey } from "./test-helpers.js";

// Keys are built at run time: the repository is scanned for secret-looking literals.
const key = () => randomBytes(32).toString("base64");
const fixedKey = () => Buffer.alloc(32, 7).toString("base64");

const NOW = new Date("2026-12-11T12:00:00.000Z");
const NOT_SET =
  "This database holds encrypted secrets but F0_MASTER_KEY is not set. " +
  "Set F0_MASTER_KEY or F0_MASTER_KEY_FILE to the key it was encrypted with.";
const DOES_NOT_OPEN =
  "F0_MASTER_KEY does not open this database's data key. " +
  "If you are rotating, start once with the previous key in F0_MASTER_KEY_OLD.";

const MASTER_KEY_VARS = ["F0_MASTER_KEY", "F0_MASTER_KEY_FILE", "F0_MASTER_KEY_OLD"] as const;
const ENV = [...MASTER_KEY_VARS, "F0_ADMIN_TOKEN"] as const;
type StartEnv = Partial<Record<(typeof MASTER_KEY_VARS)[number], string>>;
// Every start has an admin token, so open mode (and its audit row) stays out of the way.
const ADMIN = "a".repeat(24);

let dir = "";
let dbPath = "";
const open: FastifyInstance[] = [];
const dbs: Db[] = [];

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "f0-sealing-"));
  dbPath = join(dir, "api.db");
});

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const db of dbs.splice(0)) clientOf(db).close();
  rmSync(dir, { recursive: true, force: true });
});

/**
 * Build a server on the temp-file database with an admin token and only
 * `env`'s master-key variables; the environment is restored.
 */
function start(env: StartEnv) {
  const saved: Record<string, string | undefined> = {};
  for (const v of ENV) {
    saved[v] = process.env[v];
    delete process.env[v];
  }
  Object.assign(process.env, env, { F0_ADMIN_TOKEN: ADMIN });
  try {
    const built = buildServer({ dbPath, now: () => NOW.getTime() });
    open.push(built.app);
    return built;
  } finally {
    for (const v of ENV) {
      if (saved[v] === undefined) delete process.env[v];
      else process.env[v] = saved[v];
    }
  }
}

/** The start's error, which must be a StartupError. */
function startupError(env: StartEnv): string {
  try {
    start(env);
  } catch (err) {
    expect(err).toBeInstanceOf(StartupError);
    return (err as Error).message;
  }
  throw new Error("start did not fail");
}

/** Read the temp-file database through a connection of its own. */
function query<T>(sql: string): T[] {
  const c = new Database(dbPath);
  try {
    return c.prepare(sql).all() as T[];
  } finally {
    c.close();
  }
}

type DataKeyRow = { id: string; wrapped: string; created_at: string };
const dataKeys = () => query<DataKeyRow>("SELECT * FROM data_keys ORDER BY created_at, id");
const auditActions = () => query<{ action: string; detail: string | null }>("SELECT action, detail FROM audit_log ORDER BY id");
const snapshot = () => ({ dataKeys: dataKeys(), audit: query("SELECT * FROM audit_log ORDER BY id") });

/** The better-sqlite3 connection under a Db (as db/index.ts reaches it). */
const clientOf = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

/** A sealer over its own in-memory database. */
function memorySealer(env: NodeJS.ProcessEnv): { db: Db; sealer: Sealer } {
  const db = createDb(":memory:");
  dbs.push(db);
  migrate(db);
  return { db, sealer: initSealing(db, env, NOW) };
}

/** Unwrap a data_keys row by hand, as the documented format says. */
function unwrapByHand(row: DataKeyRow, masterKey: string): Buffer {
  const [nonce, sealed, ...rest] = row.wrapped.split(":");
  expect(rest).toEqual([]);
  const n = Buffer.from(nonce ?? "", "base64url");
  const ct = Buffer.from(sealed ?? "", "base64url");
  const d = createDecipheriv("aes-256-gcm", Buffer.from(masterKey, "base64"), n, { authTagLength: 16 });
  d.setAAD(Buffer.from(`data_keys.wrapped:${row.id}`, "utf8"));
  d.setAuthTag(ct.subarray(ct.length - 16));
  return Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
}

/** `s` with the character at `i` replaced by a different one. */
function flipAt(s: string, i: number): string {
  const c = s[i];
  const replacement = c === "A" ? "B" : "A";
  return s.slice(0, i) + replacement + s.slice(i + 1);
}

describe("sealing a value", () => {
  const aad = aadFor("t", "c", "row1");

  it("seals in the documented format and opens again", () => {
    const { sealer } = memorySealer({ F0_MASTER_KEY: key() });
    const s = sealer.seal("hunter", aad);
    expect(s).toMatch(/^f0enc:v1:dk_[A-Za-z0-9_-]+:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]+$/);
    expect(s.startsWith(SEALED_PREFIX)).toBe(true);
    expect(s).not.toContain("hunter");
    expect(sealer.open(s, aad)).toBe("hunter");
    expect(sealer.seal("hunter", aad)).not.toBe(s); // fresh nonce
  });

  it("round-trips under a fixed key, including the empty and non-ASCII strings", () => {
    const { sealer } = memorySealer({ F0_MASTER_KEY: fixedKey() });
    expect(sealer.mode).toBe("encrypted");
    for (const p of ["", "x", "pässwörd ✓", "a".repeat(10_000)]) {
      expect(sealer.open(sealer.seal(p, aad), aad)).toBe(p);
    }
  });

  it("gives two seals of the same plaintext different text", () => {
    const { sealer } = memorySealer({ F0_MASTER_KEY: fixedKey() });
    const seen = new Set<string>();
    for (let i = 0; i < 50; i++) seen.add(sealer.seal("same", aad));
    expect(seen.size).toBe(50);
  });

  it("refuses a value moved to another row or column", () => {
    const { sealer } = memorySealer({ F0_MASTER_KEY: fixedKey() });
    const s = sealer.seal("hunter", aad);
    expect(() => sealer.open(s, aadFor("t", "c", "row2"))).toThrow(SealError);
    expect(() => sealer.open(s, aadFor("t", "d", "row1"))).toThrow(SealError);
    expect(() => sealer.open(s, aadFor("u", "c", "row1"))).toThrow(SealError);
  });

  it("refuses a truncated value", () => {
    const { sealer } = memorySealer({ F0_MASTER_KEY: fixedKey() });
    const s = sealer.seal("hunter", aad);
    expect(() => sealer.open(s.slice(0, -4), aad)).toThrow(SealError);
    expect(() => sealer.open(s.slice(0, -1), aad)).toThrow(SealError);
    // Every cut that keeps the prefix is refused, down to the bare prefix.
    for (let len = SEALED_PREFIX.length; len < s.length; len++) {
      expect(() => sealer.open(s.slice(0, len), aad)).toThrow(SealError);
    }
  });

  it("refuses a value with any character after the prefix altered", () => {
    const { sealer } = memorySealer({ F0_MASTER_KEY: fixedKey() });
    const s = sealer.seal("hunter", aad);
    for (let i = SEALED_PREFIX.length; i < s.length; i++) {
      expect(() => sealer.open(flipAt(s, i), aad), `position ${i}`).toThrow(SealError);
    }
    // Altering the prefix makes it a value that is not sealed: it comes back
    // as it is, never as the plaintext.
    for (let i = 0; i < SEALED_PREFIX.length; i++) {
      const altered = flipAt(s, i);
      expect(sealer.open(altered, aad)).toBe(altered);
    }
  });

  it("refuses appended bytes and extra parts", () => {
    const { sealer } = memorySealer({ F0_MASTER_KEY: fixedKey() });
    const s = sealer.seal("hunter", aad);
    expect(() => sealer.open(`${s}A`, aad)).toThrow(SealError);
    expect(() => sealer.open(`${s}:A`, aad)).toThrow(SealError);
    expect(() => sealer.open(`${s}=`, aad)).toThrow(SealError);
  });

  it("returns a value without the prefix as it is", () => {
    const { sealer } = memorySealer({ F0_MASTER_KEY: fixedKey() });
    expect(sealer.open("plain", aad)).toBe("plain");
  });

  it("uses the newest data key to seal and the named one to open, and not another", () => {
    const k = fixedKey();
    // Two databases under the same master key each make a data key; copy the
    // second into the first so it holds two, the copy the newer.
    const a = memorySealer({ F0_MASTER_KEY: k });
    const b = memorySealer({ F0_MASTER_KEY: k });
    const sealedUnderFirst = a.sealer.seal("hunter", aad);
    const second = clientOf(b.db).prepare("SELECT * FROM data_keys").get() as DataKeyRow;
    clientOf(a.db)
      .prepare("INSERT INTO data_keys (id, wrapped, created_at) VALUES (?, ?, ?)")
      .run(second.id, second.wrapped, "2026-12-12T00:00:00.000Z");
    const first = (clientOf(a.db).prepare("SELECT id FROM data_keys WHERE id != ?").get(second.id) as { id: string }).id;

    const both = initSealing(a.db, { F0_MASTER_KEY: k }, NOW);
    const sealedUnderSecond = both.seal("hunter", aad);
    expect(sealedUnderSecond.startsWith(`${SEALED_PREFIX}${second.id}:`)).toBe(true);
    expect(sealedUnderFirst.startsWith(`${SEALED_PREFIX}${first}:`)).toBe(true);
    expect(both.open(sealedUnderFirst, aad)).toBe("hunter");
    expect(both.open(sealedUnderSecond, aad)).toBe("hunter");

    // The same nonce and ciphertext, relabelled with the other key's id.
    const relabel = (s: string, from: string, to: string) => s.replace(`${SEALED_PREFIX}${from}:`, `${SEALED_PREFIX}${to}:`);
    expect(() => both.open(relabel(sealedUnderFirst, first, second.id), aad)).toThrow(SealError);
    expect(() => both.open(relabel(sealedUnderSecond, second.id, first), aad)).toThrow(SealError);
    // An id no row holds.
    expect(() => both.open(relabel(sealedUnderFirst, first, "dk_nosuchkey222"), aad)).toThrow(SealError);
  });

  it("does not put a plaintext or a key in a SealError's message", () => {
    const k = fixedKey();
    const { sealer } = memorySealer({ F0_MASTER_KEY: k });
    const s = sealer.seal("hunter", aad);
    for (const bad of [flipAt(s, s.length - 2), s.slice(0, -3)]) {
      try {
        sealer.open(bad, aadFor("t", "c", "row2"));
        throw new Error("open did not fail");
      } catch (err) {
        expect(err).toBeInstanceOf(SealError);
        const msg = (err as Error).message;
        expect(msg).not.toContain("hunter");
        expect(msg).not.toContain(k);
        expect(msg).not.toContain(s.slice(SEALED_PREFIX.length));
      }
    }
  });
});

describe("master key variables", () => {
  it("names the variable for a malformed key", () => {
    const path = join(dir, "key");
    writeFileSync(path, key());
    const k1 = key();
    expect(() => loadMasterKeys({ F0_MASTER_KEY: randomBytes(31).toString("base64") })).toThrow(/F0_MASTER_KEY/);
    expect(() => loadMasterKeys({ F0_MASTER_KEY: randomBytes(33).toString("base64") })).toThrow(/F0_MASTER_KEY/);
    expect(() => loadMasterKeys({ F0_MASTER_KEY: "not base64 !!" })).toThrow(/F0_MASTER_KEY/);
    expect(() => loadMasterKeys({ F0_MASTER_KEY: k1, F0_MASTER_KEY_FILE: path })).toThrow(/F0_MASTER_KEY_FILE/);
    expect(() => loadMasterKeys({ F0_MASTER_KEY_FILE: "/nonexistent/key" })).toThrow(/F0_MASTER_KEY_FILE/);
    expect(() => loadMasterKeys({ F0_MASTER_KEY_FILE: dir })).toThrow(/F0_MASTER_KEY_FILE/);
    const badFile = join(dir, "bad");
    writeFileSync(badFile, "short\n");
    expect(() => loadMasterKeys({ F0_MASTER_KEY_FILE: badFile })).toThrow(/F0_MASTER_KEY_FILE/);
    expect(() => loadMasterKeys({ F0_MASTER_KEY: k1, F0_MASTER_KEY_OLD: "nope" })).toThrow(/F0_MASTER_KEY_OLD/);
    for (const thrown of [
      () => loadMasterKeys({ F0_MASTER_KEY: randomBytes(31).toString("base64") }),
      () => loadMasterKeys({ F0_MASTER_KEY: k1, F0_MASTER_KEY_FILE: path }),
    ]) {
      expect(thrown).toThrow(StartupError);
    }
  });

  it("never echoes a key value in its error", () => {
    const bad = randomBytes(31).toString("base64");
    const k1 = key();
    for (const env of [
      { F0_MASTER_KEY: bad },
      { F0_MASTER_KEY: k1, F0_MASTER_KEY_OLD: bad },
      { F0_MASTER_KEY: k1, F0_MASTER_KEY_FILE: join(dir, "key") },
    ]) {
      try {
        loadMasterKeys(env);
        throw new Error("did not fail");
      } catch (err) {
        expect(err).toBeInstanceOf(StartupError);
        expect((err as Error).message).not.toContain(bad);
        expect((err as Error).message).not.toContain(k1);
        expect((err as Error).message).not.toContain(dir);
      }
    }
  });

  it("refuses base64 that is not in canonical form", () => {
    // 43 characters and padding, with the last character carrying non-zero
    // padding bits: Node would decode it to the same 32 bytes as the canonical form.
    const canonical = Buffer.alloc(32, 0).toString("base64");
    expect(canonical.at(-2)).toBe("A");
    expect(() => loadMasterKeys({ F0_MASTER_KEY: `${canonical.slice(0, -2)}B=` })).toThrow(/F0_MASTER_KEY/);
    expect(() => loadMasterKeys({ F0_MASTER_KEY: canonical.slice(0, -1) })).toThrow(/F0_MASTER_KEY/);
    expect(loadMasterKeys({ F0_MASTER_KEY: canonical }).current).toEqual(Buffer.alloc(32, 0));
  });

  it("accepts a key file that ends in a newline", () => {
    const k1 = key();
    const path = join(dir, "key");
    writeFileSync(path, `${k1}\n`);
    const fromFile = loadMasterKeys({ F0_MASTER_KEY_FILE: path });
    expect(fromFile.current).toEqual(loadMasterKeys({ F0_MASTER_KEY: k1 }).current);
    expect(fromFile.current).toEqual(Buffer.from(k1, "base64"));
    expect(fromFile.old).toBeNull();
  });

  it("reads the old key", () => {
    const k1 = key();
    const k2 = key();
    const keys = loadMasterKeys({ F0_MASTER_KEY: k2, F0_MASTER_KEY_OLD: k1 });
    expect(keys.current).toEqual(Buffer.from(k2, "base64"));
    expect(keys.old).toEqual(Buffer.from(k1, "base64"));
  });

  it("treats an empty variable as unset", () => {
    expect(loadMasterKeys({ F0_MASTER_KEY: "" })).toEqual({ current: null, old: null });
    expect(loadMasterKeys({ F0_MASTER_KEY_FILE: "" })).toEqual({ current: null, old: null });
    expect(loadMasterKeys({ F0_MASTER_KEY_OLD: "" })).toEqual({ current: null, old: null });
    expect(loadMasterKeys({})).toEqual({ current: null, old: null });
    const k1 = key();
    expect(loadMasterKeys({ F0_MASTER_KEY: k1, F0_MASTER_KEY_FILE: "" }).current).toEqual(Buffer.from(k1, "base64"));
  });
});

describe("start-up rules", () => {
  it("rule 1: creates one data key, wrapped", () => {
    const k1 = key();
    start({ F0_MASTER_KEY: k1 });
    const rows = dataKeys();
    expect(rows).toHaveLength(1);
    const row = rows[0]!;
    expect(row.id).toMatch(/^dk_[23456789abcdefghjkmnpqrstuvwxyz]+$/);
    expect(row.created_at).toBe(NOW.toISOString());
    expect(row.wrapped).toMatch(/^[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]+$/);
    // The row holds the data key wrapped under the master key, never the key itself.
    const dk = unwrapByHand(row, k1);
    expect(dk).toHaveLength(32);
    for (const enc of ["base64", "base64url", "hex"] as const) {
      expect(row.wrapped).not.toContain(dk.toString(enc));
    }

    start({ F0_MASTER_KEY: k1 });
    expect(dataKeys()).toEqual(rows);
    expect(auditActions().map((r) => r.action)).not.toContain("system.plaintext_mode");
  });

  it("rule 1 also takes the key from F0_MASTER_KEY_FILE", () => {
    const k1 = key();
    const path = join(dir, "key");
    writeFileSync(path, `${k1}\n`);
    const built = start({ F0_MASTER_KEY_FILE: path });
    expect(built.sealer.mode).toBe("encrypted");
    expect(unwrapByHand(dataKeys()[0]!, k1)).toHaveLength(32);
    // The same key given inline opens what the file-keyed start sealed.
    const s = built.sealer.seal("hunter", aadFor("t", "c", "r"));
    expect(start({ F0_MASTER_KEY: k1 }).sealer.open(s, aadFor("t", "c", "r"))).toBe("hunter");
  });

  it("rule 3: refuses to start without the key once data keys exist", () => {
    start({ F0_MASTER_KEY: key() });
    const before = snapshot();
    expect(startupError({})).toBe(NOT_SET);
    expect(startupError({ F0_MASTER_KEY: "" })).toBe(NOT_SET);
    expect(startupError({ F0_MASTER_KEY_OLD: key() })).toBe(NOT_SET);
    expect(snapshot()).toEqual(before);
  });

  it("rule 3: refuses a key that does not unwrap", () => {
    const k1 = key();
    start({ F0_MASTER_KEY: k1 });
    const before = snapshot();
    expect(startupError({ F0_MASTER_KEY: key() })).toBe(DOES_NOT_OPEN);
    // An old key that does not open it either changes nothing.
    expect(startupError({ F0_MASTER_KEY: key(), F0_MASTER_KEY_OLD: key() })).toBe(DOES_NOT_OPEN);
    expect(snapshot()).toEqual(before);
  });

  it("rule 3: refuses a damaged data key row", () => {
    const k1 = key();
    start({ F0_MASTER_KEY: k1 });
    const row = dataKeys()[0]!;
    const c = new Database(dbPath);
    c.prepare("UPDATE data_keys SET wrapped = ? WHERE id = ?").run(flipAt(row.wrapped, row.wrapped.length - 3), row.id);
    c.close();
    const before = snapshot();
    expect(startupError({ F0_MASTER_KEY: k1 })).toBe(DOES_NOT_OPEN);
    expect(startupError({ F0_MASTER_KEY: key(), F0_MASTER_KEY_OLD: k1 })).toBe(DOES_NOT_OPEN);
    expect(snapshot()).toEqual(before);
  });

  it("rule 4: no key and no data keys runs in plaintext mode", async () => {
    const built = start({});
    expect(built.sealer.mode).toBe("plaintext");
    const aad = aadFor("t", "c", "row1");
    expect(built.sealer.seal("hunter", aad)).toBe("hunter");
    expect(built.sealer.open("hunter", aad)).toBe("hunter");
    expect(() => built.sealer.open(`${SEALED_PREFIX}dk_x:AAAAAAAAAAAAAAAA:AAAA`, aad)).toThrow(SealError);
    expect(dataKeys()).toEqual([]);
    const plaintextRows = () => auditActions().filter((r) => r.action === "system.plaintext_mode");
    expect(plaintextRows()).toHaveLength(1);

    await built.app.ready();
    const res = await built.app.inject({ method: "GET", url: "/api/v1/status", headers: bearer(ADMIN) });
    expect(res.json()).toMatchObject({ secretsAtRest: "plaintext" });

    start({});
    expect(plaintextRows()).toHaveLength(2);
    const row = query<{ actor_kind: string; outcome: string }>(
      "SELECT actor_kind, outcome FROM audit_log WHERE action = 'system.plaintext_mode'",
    )[0];
    expect(row).toEqual({ actor_kind: "system", outcome: "ok" });
  });

  it("adding a key later moves plaintext mode to encrypted", () => {
    start({});
    const k1 = key();
    const built = start({ F0_MASTER_KEY: k1 });
    expect(built.sealer.mode).toBe("encrypted");
    expect(dataKeys()).toHaveLength(1);
    expect(auditActions().filter((r) => r.action === "system.plaintext_mode")).toHaveLength(1);
  });

  it("rotation re-wraps the data key and leaves values alone", () => {
    const k1 = key();
    const k2 = key();
    const aad = aadFor("t", "c", "row1");
    const v = start({ F0_MASTER_KEY: k1 }).sealer.seal("hunter", aad);
    const [original] = dataKeys();
    const dk = unwrapByHand(original!, k1);

    const rotated = start({ F0_MASTER_KEY: k2, F0_MASTER_KEY_OLD: k1 });
    expect(rotated.sealer.open(v, aad)).toBe("hunter");
    const rows = dataKeys();
    expect(rows).toHaveLength(1);
    expect(rows[0]!.id).toBe(original!.id);
    expect(rows[0]!.wrapped).not.toBe(original!.wrapped);
    expect(unwrapByHand(rows[0]!, k2)).toEqual(dk);
    const rotations = () => auditActions().filter((r) => r.action === "system.master_key_rotated");
    expect(rotations()).toHaveLength(1);
    expect(JSON.parse(rotations()[0]!.detail ?? "null")).toEqual({ dataKeys: 1 });
    // Values sealed before the rotation keep their text.
    expect(rotated.sealer.seal("hunter", aad).startsWith(`${SEALED_PREFIX}${original!.id}:`)).toBe(true);

    // An old key that is set but not needed changes nothing.
    const before = snapshot();
    start({ F0_MASTER_KEY: k2, F0_MASTER_KEY_OLD: k1 });
    expect(snapshot()).toEqual(before);

    expect(start({ F0_MASTER_KEY: k2 }).sealer.open(v, aad)).toBe("hunter");
    expect(startupError({ F0_MASTER_KEY: k1 })).toBe(DOES_NOT_OPEN);
    expect(snapshot()).toEqual(before);
  });
});

describe("sealAllPlaintext (rule 2)", () => {
  const TABLE = "fixture_secrets";

  function fixtureColumn(): SealedColumn {
    return {
      name: "fixture",
      sealPlaintext(tx, sealer) {
        const rows = tx.all<{ id: string; value: string }>(
          sql`SELECT id, value FROM fixture_secrets WHERE value NOT LIKE ${`${SEALED_PREFIX}%`}`,
        );
        for (const r of rows) {
          tx.run(
            sql`UPDATE fixture_secrets SET value = ${sealer.seal(r.value, aadFor(TABLE, "value", r.id))} WHERE id = ${r.id}`,
          );
        }
        return rows.length;
      },
    };
  }

  function seedFixture(db: Db): void {
    clientOf(db).exec(`CREATE TABLE ${TABLE} (id TEXT PRIMARY KEY, value TEXT NOT NULL)`);
    clientOf(db).prepare(`INSERT INTO ${TABLE} VALUES (?, ?), (?, ?)`).run("r1", "one", "r2", "two");
  }

  const values = (db: Db) =>
    clientOf(db).prepare(`SELECT id, value FROM ${TABLE} ORDER BY id`).all() as { id: string; value: string }[];
  const sealedRows = (db: Db) =>
    (clientOf(db).prepare("SELECT action, detail FROM audit_log WHERE action = 'system.secrets_sealed'").all() as {
      detail: string;
    }[]).map((r) => JSON.parse(r.detail) as unknown);

  it("seals what is plaintext, once", () => {
    const { db, sealer } = memorySealer({ F0_MASTER_KEY: key() });
    seedFixture(db);
    expect(sealAllPlaintext(db, sealer, [fixtureColumn()], NOW)).toEqual({ fixture: 2 });
    const after = values(db);
    for (const r of after) expect(r.value.startsWith(SEALED_PREFIX)).toBe(true);
    expect(after.map((r) => sealer.open(r.value, aadFor(TABLE, "value", r.id)))).toEqual(["one", "two"]);
    expect(sealedRows(db)).toEqual([{ fixture: 2 }]);

    expect(sealAllPlaintext(db, sealer, [fixtureColumn()], NOW)).toEqual({ fixture: 0 });
    expect(values(db)).toEqual(after);
    expect(sealedRows(db)).toHaveLength(1);
  });

  it("does nothing in plaintext mode", () => {
    const { db, sealer } = memorySealer({});
    expect(sealer.mode).toBe("plaintext");
    seedFixture(db);
    const before = values(db);
    expect(sealAllPlaintext(db, sealer, [fixtureColumn()], NOW)).toEqual({});
    expect(values(db)).toEqual(before);
    expect(sealedRows(db)).toEqual([]);
  });

  it("rolls back a column whose sealing fails", () => {
    const { db, sealer } = memorySealer({ F0_MASTER_KEY: key() });
    seedFixture(db);
    const failing: SealedColumn = {
      name: "failing",
      sealPlaintext(tx) {
        tx.run(sql`UPDATE fixture_secrets SET value = 'clobbered'`);
        throw new Error("boom");
      },
    };
    expect(() => sealAllPlaintext(db, sealer, [failing], NOW)).toThrow("boom");
    expect(values(db).map((r) => r.value)).toEqual(["one", "two"]);
  });
});

describe("status", () => {
  it("shows secretsAtRest, open mode and admin-token use to an admin only", async () => {
    const built = start({ F0_MASTER_KEY: key() });
    await built.app.ready();
    const get = async (headers: Record<string, string>) => {
      const res = await built.app.inject({ method: "GET", url: "/api/v1/status", headers });
      expect(res.statusCode).toBe(200);
      return res.json<Record<string, unknown>>();
    };
    const SECURITY_KEYS = ["secretsAtRest", "authOpenMode", "envAdminLastUsedAt"];

    const asAdmin = await get(bearer(ADMIN));
    expect(asAdmin).toMatchObject({ secretsAtRest: "encrypted", authOpenMode: false, envAdminLastUsedAt: NOW.toISOString() });

    const adminKey = makeKey(built.db, "admin");
    const asAdminKey = await get(bearer(adminKey.key));
    expect(Object.keys(asAdminKey)).toEqual(expect.arrayContaining(SECURITY_KEYS));

    const rest = (o: Record<string, unknown>) =>
      Object.fromEntries(Object.entries(o).filter(([k]) => !SECURITY_KEYS.includes(k)));
    for (const role of ["viewer", "analyst", "operator"] as const) {
      const body = await get(bearer(makeKey(built.db, role).key));
      for (const k of SECURITY_KEYS) expect(body, `${role} ${k}`).not.toHaveProperty(k);
      expect(body).toEqual(rest(asAdmin));
    }
  });

  it("reports envAdminLastUsedAt as null before the admin token is used", async () => {
    const built = start({});
    await built.app.ready();
    const k = makeKey(built.db, "admin");
    const res = await built.app.inject({ method: "GET", url: "/api/v1/status", headers: bearer(k.key) });
    expect(res.json()).toMatchObject({ envAdminLastUsedAt: null, secretsAtRest: "plaintext", authOpenMode: false });
  });
});
