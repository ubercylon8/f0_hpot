/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { hkdfSync, randomBytes } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspect } from "node:util";
import { eq, sql } from "drizzle-orm";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { StartupError } from "../auth.js";
import { createDb, migrate, type Db } from "../db/index.js";
import { auditLog, breadcrumbs, pipelineState } from "../db/schema.js";
import { SEALED_COLUMNS, sealAllPlaintext, SCRUB_PENDING_KEY, scrubPending } from "../sealed-columns.js";
import { aadFor, initSealing, SealError, SEALED_PREFIX, type Sealer } from "../sealing.js";
import { buildServer } from "../server.js";
import {
  BREADCRUMB_KEY_STATE,
  loadBreadcrumbKey,
  passwordHmac,
  REKEY_BATCH_ROWS,
  rekeyBreadcrumbs,
  type BreadcrumbKey,
} from "./keys.js";
import { breadcrumbPassword, findBreadcrumbByPassword, insertBreadcrumb, type NewBreadcrumb } from "./store.js";

// Keys and passwords are made at run time: the repository is scanned for
// secret-looking literals.
const masterKey = () => randomBytes(32).toString("base64");
const testPassword = () => `Pw-${randomBytes(12).toString("hex")}`;
const silent = { warn: () => {} };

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

function close(db: Db): void {
  open.delete(db);
  (db as unknown as { $client: { close(): void } }).$client.close();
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

const rowOf = (db: Db, id: string) => db.select().from(breadcrumbs).where(eq(breadcrumbs.id, id)).get()!;
const stateRow = (db: Db) => db.select().from(pipelineState).where(eq(pipelineState.key, BREADCRUMB_KEY_STATE)).get();
const rekeyAudit = (db: Db) =>
  db.select().from(auditLog).where(eq(auditLog.action, "system.breadcrumb_keys_rekeyed")).all();
const clearScrubPending = (db: Db) => db.delete(pipelineState).where(eq(pipelineState.key, SCRUB_PENDING_KEY)).run();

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
    expect(rowOf(db, id).hmacKeyId).toBe(first.key.id);

    db = reopen(db);
    const second = boot(db, { F0_MASTER_KEY: B, F0_MASTER_KEY_OLD: A });
    expect(second.key.id).not.toBe(first.key.id);
    // Until the rekey, the password does not match under the new key.
    expect(findBreadcrumbByPassword(db, second.key, password)).toBeNull();

    expect(rekeyBreadcrumbs(db, second.sealer, second.key, new Date(), silent)).toEqual({ rekeyed: 1, unreadable: [] });
    const row = rowOf(db, id);
    expect(row.passwordHmac).toBe(passwordHmac(second.key, password));
    expect(row.hmacKeyId).toBe(second.key.id);
    expect(findBreadcrumbByPassword(db, second.key, password)?.id).toBe(id);
    const audit = rekeyAudit(db);
    expect(audit).toHaveLength(1);
    expect(audit[0]?.outcome).toBe("ok");
    expect(audit[0]?.detail).toEqual({ rekeyed: 1, unreadable: 0 });

    // The rotation is finished: a start with B alone changes nothing.
    db = reopen(db);
    const third = boot(db, { F0_MASTER_KEY: B });
    expect(rekeyBreadcrumbs(db, third.sealer, third.key, new Date(), silent)).toEqual({ rekeyed: 0, unreadable: [] });
    expect(findBreadcrumbByPassword(db, third.key, password)?.id).toBe(id);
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

    expect(rekeyBreadcrumbs(db, keyed.sealer, keyed.key, new Date(), silent)).toEqual({ rekeyed: 1, unreadable: [] });
    expect(stateRow(db)).toBeUndefined();
    expect(scrubPending(db)).toBe(true);
    expect(rowOf(db, id).hmacKeyId).toBe(keyed.key.id);
    expect(findBreadcrumbByPassword(db, keyed.key, password)?.id).toBe(id);
    expect(rekeyAudit(db).map((r) => r.detail)).toEqual([{ rekeyed: 1, unreadable: 0 }]);
  });

  it("a row that does not open keeps its key id and is named, not shown", () => {
    const A = masterKey();
    let db = openDb();
    const first = boot(db, { F0_MASTER_KEY: A });
    const good = plant(db, first.sealer, first.key);
    const bad = plant(db, first.sealer, first.key);
    // The good row's sealed password, copied to the bad row: it does not open under the bad row's id.
    db.update(breadcrumbs).set({ password: rowOf(db, good.id).password }).where(eq(breadcrumbs.id, bad.id)).run();
    const before = rowOf(db, bad.id);

    db = reopen(db);
    const second = boot(db, { F0_MASTER_KEY: masterKey(), F0_MASTER_KEY_OLD: A });
    const warnings: string[] = [];
    const result = rekeyBreadcrumbs(db, second.sealer, second.key, new Date(), { warn: (m) => warnings.push(m) });
    expect(result).toEqual({ rekeyed: 1, unreadable: [bad.id] });
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain(bad.id);
    for (const value of [
      bad.password,
      good.password,
      before.password,
      before.passwordHmac,
      passwordHmac(second.key, bad.password),
      second.key.key.toString("hex"),
      second.key.key.toString("base64"),
      first.key.key.toString("hex"),
    ]) {
      expect(warnings[0]).not.toContain(value);
    }
    // Kept as it was, under its old key: it never matches by password.
    expect(rowOf(db, bad.id)).toEqual(before);
    expect(findBreadcrumbByPassword(db, second.key, bad.password)).toBeNull();
    expect(findBreadcrumbByPassword(db, second.key, good.password)?.id).toBe(good.id);
    expect(() => breadcrumbPassword(db, second.sealer, bad.id)).toThrow(SealError);
    expect(rekeyAudit(db).map((r) => [r.outcome, r.detail])).toEqual([["error", { rekeyed: 1, unreadable: 1 }]]);

    // The next start names it again and changes nothing.
    const again: string[] = [];
    expect(rekeyBreadcrumbs(db, second.sealer, second.key, new Date(), { warn: (m) => again.push(m) })).toEqual({
      rekeyed: 0,
      unreadable: [bad.id],
    });
    expect(again).toHaveLength(1);
    expect(rowOf(db, bad.id)).toEqual(before);
  });

  it("a row whose password another breadcrumb already has under the new key is kept and named", () => {
    const db = openDb();
    const { sealer, key } = boot(db, { F0_MASTER_KEY: masterKey() });
    const a = plant(db, sealer, key);
    const b = plant(db, sealer, key);
    // Only a damaged or hand-edited database gets here: b holds a's password, under another key id.
    db.update(breadcrumbs)
      .set({ password: sealer.seal(a.password, aadFor("breadcrumbs", "password", b.id)), hmacKeyId: "m:0000000000000000" })
      .where(eq(breadcrumbs.id, b.id))
      .run();
    const warnings: string[] = [];
    expect(rekeyBreadcrumbs(db, sealer, key, new Date(), { warn: (m) => warnings.push(m) })).toEqual({
      rekeyed: 0,
      unreadable: [b.id],
    });
    expect(rowOf(db, b.id).hmacKeyId).toBe("m:0000000000000000");
    expect(findBreadcrumbByPassword(db, key, a.password)?.id).toBe(a.id);
    expect(warnings.join("\n")).toContain(b.id);
    expect(warnings.join("\n")).not.toContain(a.password);
  });

  it("leaves rows under the current key alone", () => {
    const db = openDb();
    const { sealer, key } = boot(db, { F0_MASTER_KEY: masterKey() });
    const { id } = plant(db, sealer, key);
    const before = rowOf(db, id);
    let opened = 0;
    const counting: Sealer = { mode: sealer.mode, seal: sealer.seal, open: (v, aad) => ((opened += 1), sealer.open(v, aad)) };
    expect(rekeyBreadcrumbs(db, counting, key, new Date(), silent)).toEqual({ rekeyed: 0, unreadable: [] });
    expect(opened).toBe(0);
    expect(rowOf(db, id)).toEqual(before);
    expect(rekeyAudit(db)).toEqual([]);
  });

  it("10,000 rows: bounded batches, resumable after an interruption, and quick", () => {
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
    const underNew = () =>
      db.select({ n: sql<number>`count(*)` }).from(breadcrumbs).where(eq(breadcrumbs.hmacKeyId, second.key.id)).get()!.n;

    // Interrupted while opening the 1,201st password: the two batches before it are committed.
    let opened = 0;
    const failing: Sealer = {
      mode: second.sealer.mode,
      seal: second.sealer.seal,
      open: (v, aad) => {
        opened += 1;
        if (opened === 2 * REKEY_BATCH_ROWS + 201) throw new Error("interrupted");
        return second.sealer.open(v, aad);
      },
    };
    expect(() => rekeyBreadcrumbs(db, failing, second.key, new Date(), silent)).toThrow("interrupted");
    expect(underNew()).toBe(2 * REKEY_BATCH_ROWS);

    // The next start finishes the rest, and only the rest.
    const started = performance.now();
    const result = rekeyBreadcrumbs(db, second.sealer, second.key, new Date(), silent);
    const ms = performance.now() - started;
    expect(result).toEqual({ rekeyed: ROWS - 2 * REKEY_BATCH_ROWS, unreadable: [] });
    expect(underNew()).toBe(ROWS);
    for (const [id, password] of sample) expect(findBreadcrumbByPassword(db, second.key, password)?.id).toBe(id);
    expect(rekeyAudit(db).map((r) => [r.outcome, r.detail])).toEqual([
      ["error", { rekeyed: 2 * REKEY_BATCH_ROWS, unreadable: 0 }],
      ["ok", { rekeyed: ROWS - 2 * REKEY_BATCH_ROWS, unreadable: 0 }],
    ]);
    // Measured at about 0.3 s for 10,000 rows on a laptop; the bound is for slow CI runners.
    expect(ms).toBeLessThan(10_000);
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
    (built.db as unknown as { $client: { close(): void } }).$client.close();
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
    expect(row.hmacKeyId).toBe(key.id);
    expect(row.password.startsWith(SEALED_PREFIX)).toBe(true);
    expect(findBreadcrumbByPassword(keyed.db, key, password)?.id).toBe(id);
    expect(stateRow(keyed.db)).toBeUndefined();
    expect(rekeyAudit(keyed.db).map((r) => r.detail)).toEqual([{ rekeyed: 1, unreadable: 0 }]);
    // The start-up scrub has run: neither the old key nor the plaintext password is left in the files.
    expect(scrubPending(keyed.db)).toBe(false);
    await stop(keyed);
    const needles = [plainKey.key.toString("base64"), password];
    for (const name of readdirSync(dir).filter((n) => n.startsWith("api.db"))) {
      const bytes = readFileSync(join(dir, name)).toString("latin1");
      for (const needle of needles) expect(bytes.includes(needle)).toBe(false);
    }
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
    expect(db.select().from(breadcrumbs).all()).toEqual([before]);
    expect(stateRow(db)).toBeUndefined();
    expect(rekeyAudit(db)).toEqual([]);
  });
});
