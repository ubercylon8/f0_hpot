/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHash, randomBytes } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import type Database from "better-sqlite3";
import { getTableName, is, Table } from "drizzle-orm";
import { afterEach, describe, expect, it } from "vitest";
import { breadcrumbUsernameSchema, cloudDecoyStatusSchema } from "@f0/deception-shared";
import { cloudNames, FORBIDDEN_WORDS } from "../breadcrumbs/wording.js";
import { createDb, migrate, type Db } from "../db/index.js";
import * as schema from "../db/schema.js";
import { SEALED_COLUMNS, sealAllPlaintext } from "../sealed-columns.js";
import { initSealing, SealError, SEALED_PREFIX, type Sealer } from "../sealing.js";
import * as store from "./store.js";
import {
  armCloudDecoy,
  cloudCredentialsFile,
  cloudModuleInput,
  cloudStatus,
  deleteCloudDecoy,
  ensureCloudDecoy,
} from "./store.js";

// Keys are built at run time: the repository is scanned for secret-looking literals.
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const draw = (alphabet: string, n: number) => [...randomBytes(n)].map((b) => alphabet[b % alphabet.length]).join("");
const awsKey = () => ({ accessKeyId: "AK" + "IA" + draw(B32, 16), secretAccessKey: draw(B64, 40) });
const guid = () => {
  const h = randomBytes(16).toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
};
const azureKey = () => ({ tenantId: guid(), clientId: guid(), clientSecret: draw(B64, 40) });

const masterKey = () => randomBytes(32).toString("base64");
const dbs: Db[] = [];
afterEach(() => {
  for (const db of dbs.splice(0)) clientOf(db).close();
});
const clientOf = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

function memory(env: Record<string, string> = { F0_MASTER_KEY: masterKey() }): { db: Db; sealer: Sealer } {
  const db = createDb(":memory:");
  dbs.push(db);
  migrate(db);
  return { db, sealer: initSealing(db, env, new Date()) };
}

// Stored rows as they are, secret columns included: tests only, through SQL
// (the store does not export its table).
type RawRow = Record<string, string | null>;
const rowOf = (db: Db, tokenId: string) =>
  clientOf(db).prepare("SELECT * FROM cloud_decoys WHERE token_id = ?").get(tokenId) as RawRow | undefined;

let seq = 0;
/** A fresh token id of the id alphabet (lower case, no 0, 1, i, l, o). */
function tokenId(): string {
  seq += 1;
  const alphabet = "23456789abcdefghjkmnpqrstuvwxyz";
  return [...createHash("sha256").update(`t${seq}`).digest()].slice(0, 12).map((b) => alphabet[b % alphabet.length]).join("");
}

const NOW = new Date("2026-12-12T10:00:00.000Z");

describe("the cloud store", () => {
  it("the ingest secret and key secret are sealed with a master key and open again", () => {
    const { db, sealer } = memory();
    const id = tokenId();
    ensureCloudDecoy(db, sealer, id, "aws", NOW);
    const input = cloudModuleInput(db, sealer, id);
    expect(input).not.toBeNull();
    const ingest = input!.ingestSecret;
    expect(ingest).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const key = awsKey();
    expect(armCloudDecoy(db, sealer, id, key, NOW)).toBe("armed");

    const raw = rowOf(db, id)!;
    expect(raw["ingest_secret"]!.startsWith(SEALED_PREFIX)).toBe(true);
    expect(raw["key_secret"]!.startsWith(SEALED_PREFIX)).toBe(true);
    expect(JSON.stringify(raw)).not.toContain(ingest);
    expect(JSON.stringify(raw)).not.toContain(key.secretAccessKey);
    expect(raw["key_id"]).toBe(key.accessKeyId);

    // They open again, each under its own additional data.
    expect(cloudModuleInput(db, sealer, id)?.ingestSecret).toBe(ingest);
    const file = cloudCredentialsFile(db, sealer, id, {});
    expect(file?.body).toContain(`aws_secret_access_key = ${key.secretAccessKey}`);
    // A sealed value moved to another row does not open there.
    const other = tokenId();
    ensureCloudDecoy(db, sealer, other, "aws", NOW);
    clientOf(db).prepare("UPDATE cloud_decoys SET ingest_secret = ? WHERE token_id = ?").run(raw["ingest_secret"], other);
    expect(() => cloudModuleInput(db, sealer, other)).toThrow(SealError);
  });

  it("stores them in clear without a master key, and the first start with one seals them", async () => {
    const db = createDb(":memory:");
    dbs.push(db);
    migrate(db);
    const plain = initSealing(db, {}, NOW);
    expect(plain.mode).toBe("plaintext");
    const id = tokenId();
    ensureCloudDecoy(db, plain, id, "azure", NOW);
    const key = azureKey();
    armCloudDecoy(db, plain, id, key, NOW);
    const ingest = cloudModuleInput(db, plain, id)!.ingestSecret;
    expect(rowOf(db, id)).toMatchObject({ ingest_secret: ingest, key_secret: key.clientSecret, tenant_id: key.tenantId });

    expect(SEALED_COLUMNS.map((c) => c.name)).toEqual(expect.arrayContaining(["cloud_decoys.ingest_secret", "cloud_decoys.key_secret"]));
    const keyed = initSealing(db, { F0_MASTER_KEY: masterKey() }, NOW);
    const counts = await sealAllPlaintext(db, keyed, SEALED_COLUMNS, NOW, () => {});
    expect(counts).toMatchObject({ "cloud_decoys.ingest_secret": 1, "cloud_decoys.key_secret": 1 });
    const raw = rowOf(db, id)!;
    expect(raw["ingest_secret"]!.startsWith(SEALED_PREFIX)).toBe(true);
    expect(raw["key_secret"]!.startsWith(SEALED_PREFIX)).toBe(true);
    expect(cloudModuleInput(db, keyed, id)?.ingestSecret).toBe(ingest);
    expect(cloudCredentialsFile(db, keyed, id, {})?.body).toContain(`AZURE_CLIENT_SECRET=${key.clientSecret}`);
    // A row not armed has no key secret to seal, and a second pass seals nothing.
    ensureCloudDecoy(db, keyed, tokenId(), "aws", NOW);
    expect(await sealAllPlaintext(db, keyed, SEALED_COLUMNS, NOW, () => {})).toMatchObject({
      "cloud_decoys.ingest_secret": 0,
      "cloud_decoys.key_secret": 0,
    });
  });

  it("ensureCloudDecoy twice keeps one secret", () => {
    const { db, sealer } = memory();
    const id = tokenId();
    ensureCloudDecoy(db, sealer, id, "aws", NOW);
    const first = rowOf(db, id);
    const secret = cloudModuleInput(db, sealer, id)?.ingestSecret;
    ensureCloudDecoy(db, sealer, id, "aws", new Date(NOW.getTime() + 60_000));
    expect(rowOf(db, id)).toEqual(first);
    expect(cloudModuleInput(db, sealer, id)?.ingestSecret).toBe(secret);
    expect((clientOf(db).prepare("SELECT count(*) AS n FROM cloud_decoys").get() as { n: number }).n).toBe(1);
    // Another token draws another secret and another seed.
    const other = tokenId();
    ensureCloudDecoy(db, sealer, other, "aws", NOW);
    expect(cloudModuleInput(db, sealer, other)?.ingestSecret).not.toBe(secret);
    expect(rowOf(db, other)?.["seed"]).not.toBe(first?.["seed"]);
    // A row is never turned to the other provider.
    expect(() => ensureCloudDecoy(db, sealer, id, "azure", NOW)).toThrow();
    expect(() => ensureCloudDecoy(db, sealer, "NOT-AN-ID", "aws", NOW)).toThrow();
  });

  it("a status names the state, the key id and the time, never a secret", () => {
    const { db, sealer } = memory();
    const id = tokenId();
    expect(cloudStatus(db, id)).toBeNull();
    ensureCloudDecoy(db, sealer, id, "aws", NOW);
    expect(cloudStatus(db, id)).toEqual({ provider: "aws", state: "not_armed", keyId: null, armedAt: null, breadcrumbId: null });
    expect(cloudCredentialsFile(db, sealer, id, {})).toBeNull();
    const key = awsKey();
    armCloudDecoy(db, sealer, id, key, NOW);
    const status = cloudStatus(db, id);
    expect(cloudDecoyStatusSchema.parse(status)).toEqual({
      provider: "aws",
      state: "armed",
      keyId: key.accessKeyId,
      armedAt: NOW.toISOString(),
      breadcrumbId: null,
    });
    expect(JSON.stringify(status)).not.toContain(key.secretAccessKey);

    // A re-arm replaces the key.
    const again = awsKey();
    const later = new Date(NOW.getTime() + 60_000);
    expect(armCloudDecoy(db, sealer, id, again, later)).toBe("armed");
    expect(cloudStatus(db, id)).toMatchObject({ keyId: again.accessKeyId, armedAt: later.toISOString() });
    expect(cloudCredentialsFile(db, sealer, id, {})?.body).toContain(again.secretAccessKey);
    expect(cloudCredentialsFile(db, sealer, id, {})?.body).not.toContain(key.secretAccessKey);
  });

  it("arming checks the key's shape for the row's provider, and needs the row", () => {
    const { db, sealer } = memory();
    const aws = tokenId();
    const azure = tokenId();
    expect(() => armCloudDecoy(db, sealer, aws, awsKey(), NOW)).toThrow(/no cloud decoy/);
    ensureCloudDecoy(db, sealer, aws, "aws", NOW);
    ensureCloudDecoy(db, sealer, azure, "azure", NOW);
    const bad = { ...awsKey(), accessKeyId: "AK" + "IA" + "short" };
    let thrown: unknown;
    try {
      armCloudDecoy(db, sealer, aws, bad, NOW);
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(Error);
    // The error names neither value.
    expect((thrown as Error).message).not.toContain(bad.accessKeyId);
    expect((thrown as Error).message).not.toContain(bad.secretAccessKey);
    expect(() => armCloudDecoy(db, sealer, aws, azureKey(), NOW)).toThrow();
    expect(() => armCloudDecoy(db, sealer, azure, awsKey(), NOW)).toThrow();
    expect(cloudStatus(db, aws)?.state).toBe("not_armed");
    expect(cloudStatus(db, azure)?.state).toBe("not_armed");
    const key = azureKey();
    expect(armCloudDecoy(db, sealer, azure, key, NOW)).toBe("armed");
    expect(cloudStatus(db, azure)).toMatchObject({ provider: "azure", state: "armed", keyId: key.clientId });
  });

  it("the credentials file is the armed key, in the form and line ending asked for", () => {
    const { db, sealer } = memory();
    const aws = tokenId();
    ensureCloudDecoy(db, sealer, aws, "aws", NOW);
    const key = awsKey();
    armCloudDecoy(db, sealer, aws, key, NOW);
    const names = cloudModuleInput(db, sealer, aws)!.names;
    expect(cloudCredentialsFile(db, sealer, aws, {})).toEqual({
      filename: "credentials",
      body:
        `[${names.profile}]\naws_access_key_id = ${key.accessKeyId}\n` +
        `aws_secret_access_key = ${key.secretAccessKey}\nregion = ${names.region}\n`,
    });
    expect(cloudCredentialsFile(db, sealer, aws, { profile: "ops", region: false, eol: "\r\n" })?.body).toBe(
      `[ops]\r\naws_access_key_id = ${key.accessKeyId}\r\naws_secret_access_key = ${key.secretAccessKey}\r\n`,
    );

    const azure = tokenId();
    ensureCloudDecoy(db, sealer, azure, "azure", NOW);
    const az = azureKey();
    armCloudDecoy(db, sealer, azure, az, NOW);
    const azNames = cloudModuleInput(db, sealer, azure)!.names;
    expect(cloudCredentialsFile(db, sealer, azure, {})).toEqual({
      filename: ".env",
      body: `AZURE_TENANT_ID=${az.tenantId}\nAZURE_CLIENT_ID=${az.clientId}\nAZURE_CLIENT_SECRET=${az.clientSecret}\n`,
    });
    const json = cloudCredentialsFile(db, sealer, azure, { form: "json" });
    expect(json?.filename).toBe("azure-credentials.json");
    expect(JSON.parse(json!.body)).toEqual({
      appId: az.clientId,
      displayName: azNames.identity,
      password: az.clientSecret,
      tenant: az.tenantId,
    });
    expect(cloudCredentialsFile(db, sealer, tokenId(), {})).toBeNull();
  });

  it("deleteCloudDecoy removes the row and its secrets", () => {
    const { db, sealer } = memory();
    const id = tokenId();
    ensureCloudDecoy(db, sealer, id, "aws", NOW);
    armCloudDecoy(db, sealer, id, awsKey(), NOW);
    db.transaction((tx) => deleteCloudDecoy(tx, id));
    expect(rowOf(db, id)).toBeUndefined();
    expect(cloudStatus(db, id)).toBeNull();
    expect(cloudModuleInput(db, sealer, id)).toBeNull();
  });
});

describe("cloud names", () => {
  // Seeds derived from a counter: the same seeds on every run.
  const seeds = Array.from({ length: 4000 }, (_, i) => createHash("sha256").update(`seed${i}`).digest("hex").slice(0, 32));

  it("are drawn from the seed: the same seed gives the same names, another seed others", () => {
    const seed = seeds[0]!;
    expect(cloudNames(seed, "aws")).toEqual(cloudNames(seed, "aws"));
    const identities = new Set(seeds.slice(0, 200).map((s) => cloudNames(s, "aws").identity));
    expect(identities.size).toBeGreaterThan(150);
    expect(() => cloudNames("not a seed", "aws")).toThrow();
  });

  it("no word list names the product, and every name has the shape its consumer takes", () => {
    for (const provider of ["aws", "azure"] as const) {
      const words = { identity: new Set<string>(), profile: new Set<string>(), region: new Set<string>() };
      for (const seed of seeds) {
        const names = cloudNames(seed, provider);
        for (const [part, value] of Object.entries(names) as [keyof typeof words, string][]) {
          expect(value, `${provider} ${part}`).not.toMatch(FORBIDDEN_WORDS);
          for (const w of value.split(/[-._]/)) words[part].add(w);
        }
        // An IAM user name and an Entra ID display name; a credentials-file
        // section that is also a breadcrumb's user name; a region or location.
        expect(names.identity).toMatch(/^[a-z][a-z-]{2,62}[a-z]$/);
        expect(breadcrumbUsernameSchema.safeParse(names.profile).success, names.profile).toBe(true);
        expect(names.region).toMatch(/^[a-z0-9-]{1,32}$/);
      }
      // Every word each list holds is drawn within these seeds (each list is
      // small), so the checks above cover every list, word by word.
      for (const set of Object.values(words)) for (const w of set) expect(w).not.toMatch(FORBIDDEN_WORDS);
      expect(words.region.size).toBeGreaterThan(5);
    }
    // AWS regions and Azure locations are told apart by shape.
    expect(cloudNames(seeds[1]!, "aws").region).toMatch(/^[a-z]{2}-[a-z]+-\d$/);
    expect(cloudNames(seeds[1]!, "azure").region).toMatch(/^[a-z0-9]+$/);
  });
});

describe("the migration", () => {
  const columns = (c: Database.Database, table: string) =>
    (c.pragma(`table_info(${table})`) as { name: string }[]).map((x) => x.name);
  const tables = (c: Database.Database) =>
    (c.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[]).map((t) => t.name);

  /** A database as an earlier build left it, with a token and an incident in it. */
  function older(era: "master" | "pr2"): Db {
    const db = createDb(":memory:");
    dbs.push(db);
    migrate(db);
    const c = clientOf(db);
    c.exec("DROP TABLE cloud_decoys");
    if (era === "master") {
      // What the breadcrumbs pull request added; the rest is master's.
      c.exec("DROP INDEX incidents_breadcrumb_alerted_idx");
      c.exec("DROP TABLE breadcrumbs");
      c.exec("ALTER TABLE incidents DROP COLUMN breadcrumb");
      c.exec("ALTER TABLE incidents DROP COLUMN breadcrumb_id");
      c.exec("ALTER TABLE agents DROP COLUMN host_writes");
      c.exec("ALTER TABLE agent_deployments DROP COLUMN note");
      c.exec("ALTER TABLE alert_throttle DROP COLUMN last_suppressed_at");
    }
    const at = "2026-12-01T00:00:00.000Z";
    c.prepare("INSERT INTO tokens (id, type, memo, status, config, created_at) VALUES ('awskeystzken', 'aws_keys', 'm', 'active', '{}', ?)").run(at);
    return db;
  }

  it.each(["master", "pr2"] as const)("adds cloud_decoys to a %s-era database with data, twice without harm", (era) => {
    const db = older(era);
    const c = clientOf(db);
    expect(tables(c)).not.toContain("cloud_decoys");
    const tokensBefore = c.prepare("SELECT * FROM tokens").all();
    migrate(db);
    const ddl = () => c.prepare("SELECT name, sql FROM sqlite_master WHERE tbl_name = 'cloud_decoys' ORDER BY name").all();
    const schemaOnce = ddl();
    expect(columns(c, "cloud_decoys")).toEqual([
      "token_id",
      "provider",
      "seed",
      "ingest_secret",
      "key_id",
      "key_secret",
      "tenant_id",
      "armed_at",
      "created_at",
    ]);
    expect(c.pragma("foreign_key_list(cloud_decoys)")).toEqual([]);
    const sealer = initSealing(db, { F0_MASTER_KEY: masterKey() }, NOW);
    ensureCloudDecoy(db, sealer, "awskeystzken", "aws", NOW);
    armCloudDecoy(db, sealer, "awskeystzken", awsKey(), NOW);
    const row = rowOf(db, "awskeystzken");
    migrate(db);
    expect(ddl()).toEqual(schemaOnce);
    expect(rowOf(db, "awskeystzken")).toEqual(row);
    expect(c.prepare("SELECT * FROM tokens").all()).toEqual(tokensBefore);
    if (era === "master") expect(tables(c)).toContain("breadcrumbs");
  });
});

// ---------------------------------------------------------------------------
// The guard: no API source but the store names the table.
//
// A guard against accidents, not a sandbox, as for breadcrumbs/store.test.ts:
// it reads source text for the ways a change would ordinarily reach the
// table, and a name built from string parts defeats it. Review covers what
// it cannot see.

/** Sources that may name the table, and only on these lines: the migration's DDL, the sealing list. */
const GUARD_ALLOWED_LINES: Record<string, RegExp[]> = {
  "db/index.ts": [/^\s*CREATE TABLE IF NOT EXISTS cloud_decoys \($/],
  "sealed-columns.ts": [/^\s*textColumn\("cloud_decoys", "(?:ingest_secret|key_secret)", "token_id"\),$/],
};
const GUARD_EXEMPT = new Set(["cloud/store.ts"]);

const GUARD_RULES: [string, RegExp][] = [
  ["imports cloudDecoys from the schema", /\bimport\b[^;]*?\{[^}]*\bcloudDecoys\b[^}]*\}[^;]*?\bfrom\s*["'`][^"'`]*schema(?:\.[jt]s)?["'`]/],
  ["schema.cloudDecoys", /\bschema\s*\??\.\s*cloud_?[dD]ecoys\b/],
  ["query.cloudDecoys", /\bquery\s*\??\.\s*cloud_?[dD]ecoys\b/],
  ['["cloud_decoys"]', /\[\s*["'`]cloud_?[dD]ecoys["'`]\s*\]/],
  ["a table definition", /\bsqliteTable\s*\(\s*["'`]cloud_decoys["'`]/],
  ["a query builder on the table", /\b(?:from|update|insert|delete|into|join|leftJoin|innerJoin|rightJoin|fullJoin)\s*\(\s*cloudDecoys\b/],
  ["SQL naming the table", /\b(?:from|into|update|join|table)\s+(?:["'`[]?\w+["'`\]]?\s*\.\s*)?["'`[]?cloud_decoys\b/i],
  ["a secret column's additional data", /["'`]cloud_decoys["'`]\s*,\s*["'`](?:ingest_secret|key_secret)["'`]/],
  ["the table's name", /["'`]cloud_decoys["'`]/],
];

/** The rules a source breaks; block comments, whole-line comments and `allowed` lines are left out first. */
function guardFindings(text: string, allowed: RegExp[] = []): string[] {
  const code = text
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/^\s*\/\/.*$/gm, "")
    .split("\n")
    .filter((line) => !allowed.some((re) => re.test(line)))
    .join("\n");
  return GUARD_RULES.filter(([, re]) => re.test(code)).map(([name]) => name);
}

/** Every non-test API source, by its path under src. */
function apiSources(): [string, string][] {
  const src = join(dirname(fileURLToPath(import.meta.url)), "..");
  const out: [string, string][] = [];
  const walk = (d: string) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      if (statSync(p).isDirectory()) walk(p);
      else if (p.endsWith(".ts") && !p.endsWith(".test.ts")) out.push([relative(src, p), readFileSync(p, "utf8")]);
    }
  };
  walk(src);
  return out;
}

describe("the cloud secrets are reachable only through the store", () => {
  it("no other API source names cloud_decoys", () => {
    const offenders: string[] = [];
    for (const [rel, text] of apiSources()) {
      if (GUARD_EXEMPT.has(rel)) continue;
      const found = guardFindings(text, GUARD_ALLOWED_LINES[rel]);
      if (found.length > 0) offenders.push(`${rel}: ${found.join(", ")}`);
    }
    expect(offenders).toEqual([]);
    // The allowed lines are there, and allowed only as they are.
    const sources = Object.fromEntries(apiSources());
    expect(sources["db/index.ts"]).toMatch(/^\s*CREATE TABLE IF NOT EXISTS cloud_decoys \($/m);
    expect(guardFindings('  client.prepare("SELECT key_secret FROM cloud_decoys").all();', GUARD_ALLOWED_LINES["db/index.ts"])).not.toEqual([]);
    expect(guardFindings('  sealer.open(v, aadFor("cloud_decoys", "key_secret", id));', GUARD_ALLOWED_LINES["sealed-columns.ts"])).not.toEqual([]);
  });

  it("is in no schema drizzle's relational query is built from, and no module exports it", () => {
    const { db } = memory();
    const tableNames = (mod: Record<string, unknown>) =>
      Object.values(mod)
        .filter((v) => is(v, Table))
        .map((t) => getTableName(t as Table));
    expect(tableNames(schema)).not.toContain("cloud_decoys");
    expect(tableNames(store)).toEqual([]);
    expect((db as unknown as { query: Record<string, unknown> }).query["cloud_decoys"]).toBeUndefined();
    expect((db as unknown as { query: Record<string, unknown> }).query["cloudDecoys"]).toBeUndefined();
  });

  it("cloudModuleInput and cloudCredentialsFile are called only from the files named", () => {
    const callers = (fn: string) =>
      apiSources()
        .filter(([rel, text]) => rel !== "cloud/store.ts" && new RegExp(`\\b${fn}\\b`).test(text))
        .map(([rel]) => rel)
        .sort();
    // The module download alone opens the ingest secret.
    expect(callers("cloudModuleInput")).toEqual(["routes/cloud.ts"]);
    // The credentials download opens the key; the decoy files and the
    // breadcrumb plant join it when they are built.
    expect(callers("cloudCredentialsFile")).toEqual(["routes/cloud.ts"]);
  });

  it.each([
    ["a renamed import from the schema", 'import { cloudDecoys as cd } from "../db/schema.js";'],
    ["the schema namespace", 'import * as schema from "../db/schema.js";\nconst t = schema.cloudDecoys;'],
    ["the relational query", "export const all = (db) => db.query.cloudDecoys.findMany();"],
    ["lower-case raw SQL", 'const rows = client.prepare("select key_secret from cloud_decoys").all();'],
    ["raw SQL in a template", "const rows = db.all(sql`SELECT ingest_secret FROM \"cloud_decoys\" WHERE token_id = ${id}`);"],
    ["a second definition of the table", 'const t = sqliteTable("cloud_decoys", { keySecret: text("key_secret") });'],
    ["opening the key directly", 'sealer.open(value, aadFor("cloud_decoys", "key_secret", id));'],
    ["a schema-qualified name", 'const rows = client.prepare("SELECT key_secret FROM main.cloud_decoys").all();'],
    ["the name as a string", 'const t = "cloud_decoys";'],
  ])("refuses %s", (_name, probe) => {
    expect(guardFindings(probe)).not.toEqual([]);
  });

  it.each([
    ["the store's functions", 'import { cloudStatus } from "../cloud/store.js";\nconst s = cloudStatus(db, id);'],
    ["a comment that names the table", "// The key is read from cloud_decoys by the store alone.\nconst x = 1;"],
  ])("lets %s through", (_name, text) => {
    expect(guardFindings(text)).toEqual([]);
  });
});
