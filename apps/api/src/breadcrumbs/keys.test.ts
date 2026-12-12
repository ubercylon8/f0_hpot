/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { hkdfSync, randomBytes } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { inspect } from "node:util";
import Database from "better-sqlite3";
import { eq } from "drizzle-orm";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { StartupError } from "../auth.js";
import { createDb, migrate, type Db } from "../db/index.js";
import { auditLog, pipelineState } from "../db/schema.js";
import { SEALED_COLUMNS, sealAllPlaintext, SCRUB_PENDING_KEY, scrubPending } from "../sealed-columns.js";
import { aadFor, initSealing, SealError, SEALED_PREFIX, type Sealer } from "../sealing.js";
import { buildServer } from "../server.js";
import { BREADCRUMB_KEY_STATE, loadBreadcrumbKey, passwordHmac, type BreadcrumbKey } from "./keys.js";
import {
  breadcrumbPassword,
  findBreadcrumbByPassword,
  insertBreadcrumb,
  REKEY_BATCH_ROWS,
  REKEY_PROGRESS_STATE,
  rekeyBreadcrumbs,
  VERIFY_CURSOR_STATE,
  VERIFY_ROWS_PER_START,
  type NewBreadcrumb,
} from "./store.js";

// Keys and passwords are made at run time: the repository is scanned for
// secret-looking literals.
const masterKey = () => randomBytes(32).toString("base64");
const testPassword = () => `Pw-${randomBytes(12).toString("hex")}`;
const silent = { warn: () => {} };
const quiet = { warn: () => {} };

const START_VARS = ["F0_MASTER_KEY", "F0_MASTER_KEY_FILE", "F0_MASTER_KEY_OLD", "F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET"] as const;

let dir = "";
const open = new Set<Db>();

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "f0-breadcrumb-keys-"));
});

afterEach(() => {
  for (const db of open) close(db);
  rmSync(dir, { recursive: true, force: true });
});

const clientOf = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

function close(db: Db): void {
  open.delete(db);
  clientOf(db).close();
}

/** The database file `name` in the test's directory, migrated. */
function openDb(name = "api.db"): Db {
  const db = createDb(join(dir, name));
  open.add(db);
  migrate(db);
  return db;
}

/** Close `db` and open its file again: a restart. */
function reopen(db: Db, name = "api.db"): Db {
  close(db);
  return openDb(name);
}

/** The sealer and breadcrumb key a start with `env` makes, as buildServer makes them. */
function boot(db: Db, env: Record<string, string>, now = new Date()): { sealer: Sealer; key: BreadcrumbKey } {
  const sealer = initSealing(db, env, now);
  const master = env["F0_MASTER_KEY"] ? Buffer.from(env["F0_MASTER_KEY"], "base64") : null;
  return { sealer, key: loadBreadcrumbKey(db, master, now) };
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

/** Plant one breadcrumb; the password is seen only as the generator hands it to the store. */
function plant(db: Db, sealer: Sealer, key: BreadcrumbKey): { id: string; password: string } {
  let password = "";
  const row = insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => (password = testPassword()));
  return { id: row.id, password };
}

/** A stored row as it is, secret columns included: tests only, through SQL (the store does not export its table). */
interface RawRow {
  id: string;
  password: string;
  password_hmac: string;
  hmac_key_id: string;
  password_unusable: string | null;
  [column: string]: unknown;
}
const rowOf = (db: Db, id: string) => clientOf(db).prepare("SELECT * FROM breadcrumbs WHERE id = ?").get(id) as RawRow;
const allRows = (db: Db) => clientOf(db).prepare("SELECT * FROM breadcrumbs ORDER BY id").all() as RawRow[];
function setRow(db: Db, id: string, sets: Record<string, string | null>): void {
  const assignments = Object.keys(sets).map((c) => `${c} = @${c}`).join(", ");
  clientOf(db).prepare(`UPDATE breadcrumbs SET ${assignments} WHERE id = @id`).run({ ...sets, id });
}
const countUnder = (db: Db, keyId: string) =>
  (clientOf(db).prepare("SELECT count(*) AS n FROM breadcrumbs WHERE hmac_key_id = ?").get(keyId) as { n: number }).n;

const stateRow = (db: Db, key = BREADCRUMB_KEY_STATE) =>
  db.select().from(pipelineState).where(eq(pipelineState.key, key)).get();
const rekeyAudit = (db: Db) =>
  db.select().from(auditLog).where(eq(auditLog.action, "system.breadcrumb_keys_rekeyed")).all();
const clearScrubPending = (db: Db) => db.delete(pipelineState).where(eq(pipelineState.key, SCRUB_PENDING_KEY)).run();

/** A sealer that counts opens, and throws a plain Error at open number `failAt`. */
function counting(sealer: Sealer, failAt = 0): Sealer & { opened: number } {
  const out = {
    mode: sealer.mode,
    seal: sealer.seal,
    opened: 0,
    open(v: string, aad: string) {
      out.opened += 1;
      if (out.opened === failAt) throw new Error("interrupted");
      return sealer.open(v, aad);
    },
  };
  return out;
}

describe("the breadcrumb HMAC key", () => {
  it("plaintext mode makes one random key and keeps it", () => {
    let db = openDb();
    const k1 = loadBreadcrumbKey(db, null, new Date());
    const k2 = loadBreadcrumbKey(db, null, new Date());
    expect(k1.id).toMatch(/^p:[0-9a-f]{16}$/);
    expect(k1.key.length).toBe(32);
    expect(k2.id).toBe(k1.id);
    expect(k2.key.equals(k1.key)).toBe(true);
    const row = stateRow(db);
    expect(row).toBeDefined();
    expect(Buffer.from(row!.value as string, "base64").equals(k1.key)).toBe(true);
    // The id is derived from the key, and shows none of it.
    expect(k1.id.slice(2)).toBe(
      Buffer.from(hkdfSync("sha256", k1.key, Buffer.alloc(0), "breadcrumb-password-hmac-id/v1", 8)).toString("hex"),
    );
    expect(k1.key.toString("hex")).not.toContain(k1.id.slice(2));

    // A restart reads the same key; another database makes its own.
    db = reopen(db);
    expect(loadBreadcrumbKey(db, null, new Date()).id).toBe(k1.id);
    expect(loadBreadcrumbKey(openDb("other.db"), null, new Date()).id).not.toBe(k1.id);
  });

  it("derives the key from the master key, the same on every start", () => {
    const A = randomBytes(32);
    const B = randomBytes(32);
    const one = openDb("one.db");
    const two = openDb("two.db");
    const a1 = loadBreadcrumbKey(one, A, new Date());
    const a2 = loadBreadcrumbKey(two, A, new Date());
    expect(a1.id).toMatch(/^m:[0-9a-f]{16}$/);
    expect(a2.id).toBe(a1.id);
    expect(a2.key.equals(a1.key)).toBe(true);
    expect(a1.key.equals(Buffer.from(hkdfSync("sha256", A, Buffer.alloc(0), "breadcrumb-password-hmac/v1", 32)))).toBe(
      true,
    );
    expect(a1.id.slice(2)).toBe(
      Buffer.from(hkdfSync("sha256", A, Buffer.alloc(0), "breadcrumb-password-hmac-id/v1", 8)).toString("hex"),
    );
    expect(a1.key.equals(A)).toBe(false);
    const b = loadBreadcrumbKey(one, B, new Date());
    expect(b.id).not.toBe(a1.id);
    expect(b.key.equals(a1.key)).toBe(false);
    // Nothing is stored with a master key.
    expect(stateRow(one)).toBeUndefined();
    expect(stateRow(two)).toBeUndefined();
  });

  it("a stored random key that is not 32 bytes of base64 refuses the start, naming the row", () => {
    const db = openDb();
    db.insert(pipelineState).values({ key: BREADCRUMB_KEY_STATE, value: "not a key", updatedAt: new Date().toISOString() }).run();
    expect(() => loadBreadcrumbKey(db, null, new Date())).toThrow(StartupError);
    expect(() => loadBreadcrumbKey(db, null, new Date())).toThrow(/breadcrumbs:hmac_key/);
    expect(stateRow(db)?.value).toBe("not a key");
  });

  it("the key bytes are left out of JSON and inspection", () => {
    const key = loadBreadcrumbKey(openDb(), randomBytes(32), new Date());
    for (const text of [JSON.stringify(key), inspect(key, { depth: 5 }), JSON.stringify({ ...key })]) {
      expect(text).toContain(key.id);
      expect(text).not.toContain(key.key.toString("hex"));
      expect(text).not.toContain(key.key.toString("base64"));
      expect(text).not.toMatch(/Buffer|"data"/);
    }
  });

  it("passwordHmac is HMAC-SHA256 under the key, in hex", () => {
    const key = loadBreadcrumbKey(openDb(), randomBytes(32), new Date());
    const pw = testPassword();
    const mac = passwordHmac(key, pw);
    expect(mac).toMatch(/^[0-9a-f]{64}$/);
    expect(passwordHmac(key, pw)).toBe(mac);
    expect(passwordHmac(key, `${pw}x`)).not.toBe(mac);
  });
});

describe("rekeying at start", () => {
  it("rekeys after a rotation", () => {
    const A = masterKey();
    const B = masterKey();
    let db = openDb();
    const first = boot(db, { F0_MASTER_KEY: A });
    const { id, password } = plant(db, first.sealer, first.key);
    expect(rowOf(db, id).password.startsWith(SEALED_PREFIX)).toBe(true);
    expect(rowOf(db, id).hmac_key_id).toBe(first.key.id);

    db = reopen(db);
    const second = boot(db, { F0_MASTER_KEY: B, F0_MASTER_KEY_OLD: A });
    expect(second.key.id).not.toBe(first.key.id);
    // Until the rekey, the password does not match under the new key.
    expect(findBreadcrumbByPassword(db, second.key, password, quiet)).toBeNull();

    expect(rekeyBreadcrumbs(db, second.sealer, second.key, new Date(), silent)).toEqual({
      rekeyed: 1,
      unreadable: [],
      verified: 1,
    });
    const row = rowOf(db, id);
    expect(row.password_hmac).toBe(passwordHmac(second.key, password));
    expect(row.hmac_key_id).toBe(second.key.id);
    expect(findBreadcrumbByPassword(db, second.key, password, quiet)?.id).toBe(id);
    const audit = rekeyAudit(db);
    expect(audit).toHaveLength(1);
    expect(audit[0]?.outcome).toBe("ok");
    expect(audit[0]?.detail).toEqual({ rekeyed: 1, unreadable: 0, verified: 1 });

    // The rotation is finished: a start with B alone changes nothing.
    db = reopen(db);
    const third = boot(db, { F0_MASTER_KEY: B });
    expect(rekeyBreadcrumbs(db, third.sealer, third.key, new Date(), silent)).toEqual({
      rekeyed: 0,
      unreadable: [],
      verified: 1,
    });
    expect(findBreadcrumbByPassword(db, third.key, password, quiet)?.id).toBe(id);
    expect(rekeyAudit(db)).toHaveLength(1);
  });

  it("rekeys a plaintext install given a master key and drops the random key", async () => {
    let db = openDb();
    const plain = boot(db, {});
    expect(plain.sealer.mode).toBe("plaintext");
    const { id, password } = plant(db, plain.sealer, plain.key);
    expect(rowOf(db, id).password).toBe(password);
    expect(stateRow(db)).toBeDefined();

    db = reopen(db);
    const keyed = boot(db, { F0_MASTER_KEY: masterKey() });
    await sealAllPlaintext(db, keyed.sealer, SEALED_COLUMNS, new Date(), () => {});
    expect(rowOf(db, id).password.startsWith(SEALED_PREFIX)).toBe(true);
    // The first data key and the sealing pass both owe a scrub; clear it to see the rekey set it.
    clearScrubPending(db);

    expect(rekeyBreadcrumbs(db, keyed.sealer, keyed.key, new Date(), silent)).toMatchObject({ rekeyed: 1, unreadable: [] });
    expect(stateRow(db)).toBeUndefined();
    expect(scrubPending(db)).toBe(true);
    expect(rowOf(db, id).hmac_key_id).toBe(keyed.key.id);
    expect(findBreadcrumbByPassword(db, keyed.key, password, quiet)?.id).toBe(id);
    expect(rekeyAudit(db).map((r) => r.detail)).toEqual([{ rekeyed: 1, unreadable: 0, verified: 1 }]);
  });

  it("drops the random key once a master key is set, even when a row is left behind", () => {
    let db = openDb();
    const plain = boot(db, {});
    const good = plant(db, plain.sealer, plain.key);
    const bad = plant(db, plain.sealer, plain.key);
    // A damaged value: it looks sealed, and no data key opens it.
    setRow(db, bad.id, { password: `${SEALED_PREFIX}dk_missing:AAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA` });

    db = reopen(db);
    const keyed = boot(db, { F0_MASTER_KEY: masterKey() });
    clearScrubPending(db);
    const result = rekeyBreadcrumbs(db, keyed.sealer, keyed.key, new Date(), silent);
    expect(result).toMatchObject({ rekeyed: 1, unreadable: [bad.id] });
    expect(stateRow(db)).toBeUndefined();
    expect(scrubPending(db)).toBe(true);
    expect(findBreadcrumbByPassword(db, keyed.key, good.password, quiet)?.id).toBe(good.id);
    expect(findBreadcrumbByPassword(db, keyed.key, bad.password, quiet)).toBeNull();
    expect(rowOf(db, bad.id).hmac_key_id).toBe(plain.key.id);
  });

  it("a row that does not open keeps its key id, is marked, and is named, not shown", () => {
    const A = masterKey();
    let db = openDb();
    const first = boot(db, { F0_MASTER_KEY: A });
    const good = plant(db, first.sealer, first.key);
    const bad = plant(db, first.sealer, first.key);
    // The good row's sealed password, copied to the bad row: it does not open under the bad row's id.
    setRow(db, bad.id, { password: rowOf(db, good.id).password });
    const before = rowOf(db, bad.id);

    db = reopen(db);
    const second = boot(db, { F0_MASTER_KEY: masterKey(), F0_MASTER_KEY_OLD: A });
    const warnings: string[] = [];
    const result = rekeyBreadcrumbs(db, second.sealer, second.key, new Date(), { warn: (m) => warnings.push(m) });
    expect(result).toEqual({ rekeyed: 1, unreadable: [bad.id], verified: 1 });
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain(`${bad.id} (does_not_open)`);
    for (const value of [
      bad.password,
      good.password,
      before.password,
      before.password_hmac,
      passwordHmac(second.key, bad.password),
      second.key.key.toString("hex"),
      second.key.key.toString("base64"),
      first.key.key.toString("hex"),
    ]) {
      expect(warnings[0]).not.toContain(value);
    }
    // Kept as it was, under its old key, and marked: it never matches by password.
    expect(rowOf(db, bad.id)).toEqual({ ...before, password_unusable: "does_not_open" });
    expect(findBreadcrumbByPassword(db, second.key, bad.password, quiet)).toBeNull();
    expect(findBreadcrumbByPassword(db, second.key, good.password, quiet)?.id).toBe(good.id);
    expect(() => breadcrumbPassword(db, second.sealer, bad.id)).toThrow(SealError);
    const audit = rekeyAudit(db);
    expect(audit.map((r) => [r.outcome, r.detail])).toEqual([
      ["error", { rekeyed: 1, unreadable: 1, verified: 1, rows: [bad.id] }],
    ]);
    expect(JSON.stringify(audit)).not.toContain(bad.password);

    // The next start names it again (warning and audit row) and changes nothing.
    const again: string[] = [];
    expect(rekeyBreadcrumbs(db, second.sealer, second.key, new Date(), { warn: (m) => again.push(m) })).toEqual({
      rekeyed: 0,
      unreadable: [bad.id],
      verified: 1,
    });
    expect(again).toHaveLength(1);
    expect(rowOf(db, bad.id)).toEqual({ ...before, password_unusable: "does_not_open" });
    expect(rekeyAudit(db).map((r) => r.detail)).toEqual([
      { rekeyed: 1, unreadable: 1, verified: 1, rows: [bad.id] },
      { rekeyed: 0, unreadable: 1, verified: 1, rows: [bad.id] },
    ]);
  });

  it("a row whose password another breadcrumb already has under the new key is kept and marked", () => {
    const db = openDb();
    const { sealer, key } = boot(db, { F0_MASTER_KEY: masterKey() });
    const a = plant(db, sealer, key);
    const b = plant(db, sealer, key);
    // Only a damaged or hand-edited database gets here: b holds a's password, under another key id.
    setRow(db, b.id, {
      password: sealer.seal(a.password, aadFor("breadcrumbs", "password", b.id)),
      hmac_key_id: "m:0000000000000000",
    });
    const warnings: string[] = [];
    expect(rekeyBreadcrumbs(db, sealer, key, new Date(), { warn: (m) => warnings.push(m) })).toMatchObject({
      rekeyed: 0,
      unreadable: [b.id],
    });
    expect(rowOf(db, b.id)).toMatchObject({ hmac_key_id: "m:0000000000000000", password_unusable: "shared_password" });
    expect(findBreadcrumbByPassword(db, key, a.password, quiet)?.id).toBe(a.id);
    expect(warnings.join("\n")).toContain(`${b.id} (shared_password)`);
    expect(warnings.join("\n")).not.toContain(a.password);
  });

  it("leaves rows under the current key alone, after checking them", () => {
    const db = openDb();
    const { sealer, key } = boot(db, { F0_MASTER_KEY: masterKey() });
    const { id } = plant(db, sealer, key);
    const before = rowOf(db, id);
    const c = counting(sealer);
    expect(rekeyBreadcrumbs(db, c, key, new Date(), silent)).toEqual({ rekeyed: 0, unreadable: [], verified: 1 });
    expect(c.opened).toBe(1);
    expect(rowOf(db, id)).toEqual(before);
    expect(rekeyAudit(db)).toEqual([]);
  });
});

describe("checking rows under the current key", () => {
  it("a sealed password that no longer opens under an unchanged key is found, marked and never matches", () => {
    const db = openDb();
    const { sealer, key } = boot(db, { F0_MASTER_KEY: masterKey() });
    const a = plant(db, sealer, key);
    const b = plant(db, sealer, key);
    setRow(db, b.id, { password: rowOf(db, a.id).password });
    // The HMAC still matches b's password: before the check, a lookup finds b.
    expect(findBreadcrumbByPassword(db, key, b.password, quiet)?.id).toBe(b.id);

    const warnings: string[] = [];
    expect(rekeyBreadcrumbs(db, sealer, key, new Date(), { warn: (m) => warnings.push(m) })).toEqual({
      rekeyed: 0,
      unreadable: [b.id],
      verified: 2,
    });
    expect(rowOf(db, b.id).password_unusable).toBe("does_not_open");
    expect(findBreadcrumbByPassword(db, key, b.password, quiet)).toBeNull();
    expect(warnings[0]).toContain(`${b.id} (does_not_open)`);
    expect(rekeyAudit(db).map((r) => [r.outcome, r.detail])).toEqual([
      ["error", { rekeyed: 0, unreadable: 1, verified: 2, rows: [b.id] }],
    ]);
  });

  it("an HMAC that does not match its password is marked: a hand-set HMAC never makes a password match", () => {
    const db = openDb();
    const { sealer, key } = boot(db, { F0_MASTER_KEY: masterKey() });
    const a = plant(db, sealer, key);
    const chosen = testPassword();
    setRow(db, a.id, { password_hmac: passwordHmac(key, chosen) });
    expect(findBreadcrumbByPassword(db, key, chosen, quiet)?.id).toBe(a.id);

    expect(rekeyBreadcrumbs(db, sealer, key, new Date(), silent)).toMatchObject({ unreadable: [a.id] });
    expect(rowOf(db, a.id).password_unusable).toBe("hmac_mismatch");
    expect(findBreadcrumbByPassword(db, key, chosen, quiet)).toBeNull();
    expect(findBreadcrumbByPassword(db, key, a.password, quiet)).toBeNull();
  });

  it("a marked row that checks out again is cleared, and the change is audited", () => {
    const db = openDb();
    const { sealer, key } = boot(db, { F0_MASTER_KEY: masterKey() });
    const a = plant(db, sealer, key);
    setRow(db, a.id, { password_unusable: "does_not_open" });
    expect(findBreadcrumbByPassword(db, key, a.password, quiet)).toBeNull();
    expect(rekeyBreadcrumbs(db, sealer, key, new Date(), silent)).toEqual({ rekeyed: 0, unreadable: [], verified: 1 });
    expect(rowOf(db, a.id).password_unusable).toBeNull();
    expect(findBreadcrumbByPassword(db, key, a.password, quiet)?.id).toBe(a.id);
    expect(rekeyAudit(db).map((r) => [r.outcome, r.detail])).toEqual([["ok", { rekeyed: 0, unreadable: 0, verified: 1 }]]);
  });

  it(`checks at most ${VERIFY_ROWS_PER_START} rows a start, in turn, so every row is checked across starts`, () => {
    const db = openDb();
    const { sealer, key } = boot(db, { F0_MASTER_KEY: masterKey() });
    const ROWS = VERIFY_ROWS_PER_START + 600;
    const ids: string[] = [];
    db.transaction((tx) => {
      for (let i = 0; i < ROWS; i++) ids.push(insertBreadcrumb(tx, sealer, key, crumb(), new Date(), testPassword).id);
    });
    ids.sort();

    const c = counting(sealer);
    expect(rekeyBreadcrumbs(db, c, key, new Date(), silent)).toEqual({
      rekeyed: 0,
      unreadable: [],
      verified: VERIFY_ROWS_PER_START,
    });
    expect(c.opened).toBe(VERIFY_ROWS_PER_START);
    expect(stateRow(db, VERIFY_CURSOR_STATE)?.value).toBe(ids[VERIFY_ROWS_PER_START - 1]);

    // A row the first start already checked goes bad: the next start reaches it after the rows the first did not.
    const early = ids[5]!;
    setRow(db, early, { password: rowOf(db, ids[6]!).password });
    const second = counting(sealer);
    expect(rekeyBreadcrumbs(db, second, key, new Date(), silent)).toEqual({
      rekeyed: 0,
      unreadable: [early],
      verified: VERIFY_ROWS_PER_START,
    });
    expect(second.opened).toBe(VERIFY_ROWS_PER_START);
    // 600 rows after the cursor, then 9,400 from the start.
    expect(stateRow(db, VERIFY_CURSOR_STATE)?.value).toBe(ids[VERIFY_ROWS_PER_START - 600 - 1]);
  });
});

describe("a large rekey", () => {
  it("10,000 rows: bounded batches, resumable after an interruption, audited at the next start, and quick", () => {
    const A = masterKey();
    let db = openDb();
    const first = boot(db, { F0_MASTER_KEY: A });
    const ROWS = 10_000;
    const sample = new Map<string, string>();
    db.transaction((tx) => {
      for (let i = 0; i < ROWS; i++) {
        let password = "";
        const row = insertBreadcrumb(tx, first.sealer, first.key, crumb(), new Date(), () => (password = testPassword()));
        if (i % 997 === 0) sample.set(row.id, password);
      }
    });

    db = reopen(db);
    const second = boot(db, { F0_MASTER_KEY: masterKey(), F0_MASTER_KEY_OLD: A });

    // Interrupted while opening the 1,201st password: the two batches before it are committed, with their count.
    const failing = counting(second.sealer, 2 * REKEY_BATCH_ROWS + 201);
    expect(() => rekeyBreadcrumbs(db, failing, second.key, new Date(), silent)).toThrow("interrupted");
    expect(countUnder(db, second.key.id)).toBe(2 * REKEY_BATCH_ROWS);
    expect(stateRow(db, REKEY_PROGRESS_STATE)?.value).toEqual({ rekeyed: 2 * REKEY_BATCH_ROWS });
    expect(rekeyAudit(db)).toEqual([]);

    // The next start finishes the rest, only the rest, and its audit row counts the interrupted run's batches.
    const started = performance.now();
    const result = rekeyBreadcrumbs(db, second.sealer, second.key, new Date(), silent);
    const ms = performance.now() - started;
    expect(result).toEqual({ rekeyed: ROWS - 2 * REKEY_BATCH_ROWS, unreadable: [], verified: ROWS });
    expect(countUnder(db, second.key.id)).toBe(ROWS);
    for (const [id, password] of sample) expect(findBreadcrumbByPassword(db, second.key, password, quiet)?.id).toBe(id);
    expect(rekeyAudit(db).map((r) => [r.outcome, r.detail])).toEqual([
      ["ok", { rekeyed: ROWS, unreadable: 0, verified: ROWS, earlierRun: 2 * REKEY_BATCH_ROWS }],
    ]);
    expect(stateRow(db, REKEY_PROGRESS_STATE)).toBeUndefined();
    // Measured at about 0.4 s (rekey and check) for 10,000 rows on a laptop; the bound is for slow CI runners.
    expect(ms).toBeLessThan(10_000);
    expect(allRows(db).every((r) => r.password_unusable === null)).toBe(true);
  });
});

describe("the server's start", () => {
  /** Run `fn` with exactly `vars` set among START_VARS; the environment is restored. */
  function withEnv<T>(vars: Record<string, string>, fn: () => T): T {
    const saved = new Map(START_VARS.map((n) => [n, process.env[n]]));
    for (const n of START_VARS) delete process.env[n];
    Object.assign(process.env, vars);
    try {
      return fn();
    } finally {
      for (const [n, v] of saved) {
        if (v === undefined) delete process.env[n];
        else process.env[n] = v;
      }
    }
  }

  async function start(vars: Record<string, string>) {
    const built = withEnv(vars, () => buildServer({ dbPath: join(dir, "api.db") }));
    await built.app.ready();
    return built;
  }

  async function stop(built: Awaited<ReturnType<typeof start>>) {
    await built.app.close();
    clientOf(built.db).close();
  }

  it("rekeys before it serves, and a plaintext install's random key leaves the database file", async () => {
    const plain = await start({});
    const plainKey = loadBreadcrumbKey(plain.db, null, new Date());
    const { id, password } = plant(plain.db, plain.sealer, plainKey);
    await stop(plain);

    const master = masterKey();
    const keyed = await start({ F0_MASTER_KEY: master });
    const key = loadBreadcrumbKey(keyed.db, Buffer.from(master, "base64"), new Date());
    const row = rowOf(keyed.db, id);
    expect(row.hmac_key_id).toBe(key.id);
    expect(row.password.startsWith(SEALED_PREFIX)).toBe(true);
    expect(findBreadcrumbByPassword(keyed.db, key, password, quiet)?.id).toBe(id);
    expect(stateRow(keyed.db)).toBeUndefined();
    expect(rekeyAudit(keyed.db).map((r) => r.detail)).toEqual([{ rekeyed: 1, unreadable: 0, verified: 1 }]);
    // The start-up scrub has run: neither the old key nor the plaintext password is left in the files.
    expect(scrubPending(keyed.db)).toBe(false);
    await stop(keyed);
    const needles = [plainKey.key.toString("base64"), password];
    for (const name of readdirSync(dir).filter((n) => n.startsWith("api.db"))) {
      const bytes = readFileSync(join(dir, name)).toString("latin1");
      for (const needle of needles) expect(bytes.includes(needle)).toBe(false);
    }
  });

  it("reads the master keys once, for both the sealer and the breadcrumb key", () => {
    const source = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "server.ts"), "utf8");
    expect(source.match(/\bloadMasterKeys\(/g)).toHaveLength(1);
    expect(source).toMatch(/initSealing\(db, process\.env, new Date\(now\(\)\), masterKeys\)/);
    expect(source).toMatch(/loadBreadcrumbKey\(db, masterKeys\.current,/);
  });

  it("a master key removed: the API refuses to start and deletes nothing", async () => {
    const master = masterKey();
    const keyed = await start({ F0_MASTER_KEY: master });
    const key = loadBreadcrumbKey(keyed.db, Buffer.from(master, "base64"), new Date());
    const { id } = plant(keyed.db, keyed.sealer, key);
    const before = rowOf(keyed.db, id);
    await stop(keyed);

    expect(() => withEnv({}, () => buildServer({ dbPath: join(dir, "api.db") }))).toThrow(StartupError);
    expect(() => withEnv({}, () => buildServer({ dbPath: join(dir, "api.db") }))).toThrow(/F0_MASTER_KEY is not set/);
    const db = openDb();
    expect(allRows(db)).toEqual([before]);
    expect(stateRow(db)).toBeUndefined();
    expect(rekeyAudit(db)).toEqual([]);
  });
});
