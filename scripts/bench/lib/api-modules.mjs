/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The API's own built modules (apps/api/dist), as the estate builder takes
 * them (estate.mjs `api`), and the paths and checks the bench scripts share.
 * Nothing here has a dependency of its own: better-sqlite3, drizzle-orm and
 * dns-packet are the API's and the gateway's, resolved from their packages.
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
export const API_DIST = join(ROOT, "apps/api/dist");
export const API_JS = join(API_DIST, "server.js");
export const GATEWAY_JS = join(ROOT, "apps/gateway/dist/server.js");
/** Where bench databases go by default: on disk, in the repository (ignored by git). */
export const BENCH_DIR = join(ROOT, ".bench");

const fromApi = createRequire(join(ROOT, "apps/api/package.json"));
const fromGateway = createRequire(join(ROOT, "apps/gateway/package.json"));

/** better-sqlite3 as the API loads it (a CommonJS module). */
export const Database = fromApi("better-sqlite3");
/** dns-packet as the gateway loads it (a CommonJS module). */
export const dnsPacket = fromGateway("dns-packet");

export function requireBuilt() {
  for (const [what, path] of [
    ["API", API_JS],
    ["gateway", GATEWAY_JS],
  ]) {
    if (!existsSync(path)) {
      console.error(`${what} build not found (${path}): run pnpm build`);
      process.exit(2);
    }
  }
}

const mod = (rel) => import(pathToFileURL(join(API_DIST, rel)).href);

/** The API's modules the estate builder writes through. */
export async function loadApi() {
  const [db, schema, sealing, vault, cloud, outbox, attack, auth, groups, tokensCore, drizzle] = await Promise.all([
    mod("db/index.js"),
    mod("db/schema.js"),
    mod("sealing.js"),
    mod("vault.js"),
    mod("cloud/store.js"),
    mod("alerts/outbox.js"),
    mod("attack.js"),
    mod("auth.js"),
    mod("triage/groups.js"),
    import(pathToFileURL(join(ROOT, "packages/tokens-core/dist/index.js")).href),
    // The ESM entry the API's own `import "drizzle-orm"` resolves to.
    import(pathToFileURL(join(dirname(fromApi.resolve("drizzle-orm")), "index.js")).href),
  ]);
  return {
    createDb: db.createDb,
    migrate: db.migrate,
    schema,
    initSealing: sealing.initSealing,
    backfillVault: vault.backfillVault,
    splitCaptured: vault.splitCaptured,
    storeSecrets: vault.storeSecrets,
    ensureCloudDecoy: cloud.ensureCloudDecoy,
    armCloudDecoy: cloud.armCloudDecoy,
    cloudModuleInput: cloud.cloudModuleInput,
    cloudStatus: cloud.cloudStatus,
    enqueueAlert: outbox.enqueueAlert,
    incidentTechniques: attack.incidentTechniques,
    hashAgentKey: auth.hashAgentKey,
    hashApiKey: auth.hashApiKey,
    newApiKey: auth.newApiKey,
    backfillIncidentGroups: groups.backfillIncidentGroups,
    getTokenType: tokensCore.getTokenType,
    eq: drizzle.eq,
  };
}

/** The file system type of the directory that holds `path` (findmnt), or null when unknown. */
export function fsTypeOf(path) {
  try {
    return execFileSync("findmnt", ["-n", "-o", "FSTYPE", "-T", dirname(resolve(path))], { encoding: "utf8" }).trim() || null;
  } catch {
    return null;
  }
}

/**
 * Warns when `path` is on tmpfs (or ramfs): a commit there never reaches a
 * disk, so what the bench measures of ingest (synchronous=FULL commits) and
 * growth means nothing. Answers whether it warned.
 */
export function warnIfTmpfs(path) {
  const fs = fsTypeOf(path);
  if (fs === "tmpfs" || fs === "ramfs") {
    console.error(`WARNING: ${path} is on ${fs} (memory): commits never reach a disk there, so ingest and growth numbers are meaningless. Use a path on disk (the default is ${BENCH_DIR}).`);
    return true;
  }
  return false;
}

export function ensureDirFor(path) {
  mkdirSync(dirname(resolve(path)), { recursive: true });
}

/** The estate file seed.mjs writes beside a database: its seed, size, anchor, counts and checksum. */
export const estateFileOf = (dbPath) => `${dbPath}.estate.json`;

export function fileBytes(path) {
  try {
    return statSync(path).size;
  } catch {
    return 0;
  }
}

/** `--name value` and `--flag` arguments; refuses anything not in `known`. */
export function parseArgs(argv, known) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    // `pnpm bench -- --db …` may pass the separator on.
    if (a === "--") continue;
    if (!a.startsWith("--")) throw new Error(`unexpected argument ${a}`);
    const name = a.slice(2);
    const spec = known[name];
    if (spec === undefined) throw new Error(`unknown option --${name}; known: ${Object.keys(known).map((k) => `--${k}`).join(" ")}`);
    if (spec === "flag") out[name] = true;
    else {
      const v = argv[++i];
      if (v === undefined) throw new Error(`--${name} needs a value`);
      out[name] = v;
    }
  }
  return out;
}
