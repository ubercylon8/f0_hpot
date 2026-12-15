/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Builds a benchmark estate into a new database file (lib/estate.mjs says
 * what is in it), through the API's built schema, migrations and functions.
 *
 *   pnpm build
 *   node scripts/bench/seed.mjs --size small|full [--db .bench/<size>.db] [--seed 1] [--anchor <ISO time>] [--force]
 *   node scripts/bench/seed.mjs --db <file> --checksum      # counts and checksum of an existing estate
 *
 * The database gets the API's pragmas and migrations (createDb, migrate),
 * so the API opens it as one of its own. Beside it, <db>.estate.json holds
 * the seed, size, anchor, counts and checksum; run.mjs reads it (the agents'
 * keys follow from the seed). The same seed, size and anchor give the same
 * rows and checksum. No network, no server: nothing listens.
 */
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildEstate, estateChecksum, SIZES } from "./lib/estate.mjs";
import { BENCH_DIR, Database, ensureDirFor, estateFileOf, fileBytes, loadApi, parseArgs, requireBuilt, warnIfTmpfs } from "./lib/api-modules.mjs";

let args;
try {
  args = parseArgs(process.argv.slice(2), { db: "value", size: "value", seed: "value", anchor: "value", force: "flag", checksum: "flag" });
} catch (err) {
  console.error(err.message);
  process.exit(2);
}

if (args.checksum) {
  if (!args.db || !existsSync(args.db)) {
    console.error("--checksum needs --db <existing file>");
    process.exit(2);
  }
  const client = new Database(args.db, { readonly: true });
  const { counts, checksum } = estateChecksum(client);
  client.close();
  console.log(JSON.stringify({ db: args.db, counts, checksum }, null, 2));
  process.exit(0);
}

const size = args.size;
if (!size || !(size in SIZES)) {
  console.error(`--size ${Object.keys(SIZES).join("|")} is required`);
  process.exit(2);
}
const seed = args.seed === undefined ? 1 : Number(args.seed);
if (!Number.isSafeInteger(seed) || seed < 0) {
  console.error("--seed takes a non-negative integer");
  process.exit(2);
}
// The year of incidents ends at the anchor: now, to the minute, unless given.
const anchor = args.anchor === undefined ? Math.floor(Date.now() / 60_000) * 60_000 : Date.parse(args.anchor);
if (!Number.isFinite(anchor)) {
  console.error("--anchor takes an ISO time");
  process.exit(2);
}
const dbPath = args.db ?? join(BENCH_DIR, `${size}.db`);
requireBuilt();
warnIfTmpfs(dbPath);
ensureDirFor(dbPath);
const sidecars = [`${dbPath}-wal`, `${dbPath}-shm`, estateFileOf(dbPath)];
if (existsSync(dbPath)) {
  if (!args.force) {
    console.error(`${dbPath} exists: pass --force to replace it`);
    process.exit(2);
  }
  for (const p of [dbPath, ...sidecars]) rmSync(p, { force: true });
}

const api = await loadApi();
const db = api.createDb(dbPath);
api.migrate(db);
const client = db.$client;
// A seeding connection's own settings (none outlives it): a large page cache.
client.pragma("cache_size = -262144");
console.log(`seeding ${size} estate (seed ${seed}, anchor ${new Date(anchor).toISOString()}) into ${dbPath}`);
const result = buildEstate(db, api, { size, seed, anchor, log: (m) => console.log(`  ${m}`) });
client.pragma("wal_checkpoint(TRUNCATE)");
const { counts, checksum } = estateChecksum(client);
client.close();
const estate = { ...result, db: dbPath, bytes: fileBytes(dbPath), counts, checksum };
writeFileSync(estateFileOf(dbPath), `${JSON.stringify(estate, null, 2)}\n`);
console.log(JSON.stringify({ size, seed, anchor: result.anchor, seconds: result.seconds, bytes: estate.bytes, counts, checksum }, null, 2));
// Sanity: what was written is what the checksum read.
const back = JSON.parse(readFileSync(estateFileOf(dbPath), "utf8"));
if (back.checksum !== checksum) process.exit(1);
