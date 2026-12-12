/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, eq } from "drizzle-orm";
import type { HostPlatform } from "@f0/deception-shared";
import type { DbOrTx } from "../alerts/outbox.js";
import { breadcrumbs } from "../db/schema.js";
import { newId } from "../ids.js";
import { aadFor, SEALED_PREFIX, type Sealer } from "../sealing.js";
import { passwordHmac, type BreadcrumbKey } from "./keys.js";

/**
 * The breadcrumb rows, and the only code that writes or reads a
 * breadcrumb's password (a test holds every other API source to that).
 *
 * - The password is generated, never given: insertBreadcrumb takes the
 *   breadcrumb's other fields and a generator, and draws the password
 *   itself. What it returns, like every reader here but one, has neither
 *   the password nor its HMAC.
 * - breadcrumbPassword is the one function that opens a password. Its
 *   callers: the reveal route, behind `credentials:reveal`; the delivery of
 *   the breadcrumb's content to the agent that plants it; the NTLM check at
 *   ingest, which compares and returns nothing.
 * - Two rows under one key never share a password: the HMAC's index is
 *   unique, and a draw that repeats a stored password is drawn again.
 */

/** A breadcrumb as every reader but breadcrumbPassword sees it: no password, no HMAC. */
export type BreadcrumbRecord = Omit<typeof breadcrumbs.$inferSelect, "password" | "passwordHmac">;

/** The columns of a BreadcrumbRecord; adding the password or its HMAC here is a type error. */
const RECORD_COLUMNS = {
  id: breadcrumbs.id,
  agentId: breadcrumbs.agentId,
  hostname: breadcrumbs.hostname,
  platform: breadcrumbs.platform,
  kind: breadcrumbs.kind,
  path: breadcrumbs.path,
  tokenId: breadcrumbs.tokenId,
  targetAgentId: breadcrumbs.targetAgentId,
  targetTokenId: breadcrumbs.targetTokenId,
  targetKind: breadcrumbs.targetKind,
  targetHost: breadcrumbs.targetHost,
  targetPort: breadcrumbs.targetPort,
  targetShare: breadcrumbs.targetShare,
  username: breadcrumbs.username,
  usernameFolded: breadcrumbs.usernameFolded,
  domain: breadcrumbs.domain,
  hmacKeyId: breadcrumbs.hmacKeyId,
  seed: breadcrumbs.seed,
  state: breadcrumbs.state,
  stateError: breadcrumbs.stateError,
  stateAt: breadcrumbs.stateAt,
  createdAt: breadcrumbs.createdAt,
  retiredAt: breadcrumbs.retiredAt,
} satisfies { [K in keyof BreadcrumbRecord]: (typeof breadcrumbs)[K] };

/** What a caller gives to plant a breadcrumb. There is no password field. */
export interface NewBreadcrumb {
  agentId: string;
  /** The planting agent's, at plant time. */
  hostname: string;
  platform: HostPlatform;
  kind: string;
  path: string;
  /** The breadcrumb's own reference token. */
  tokenId: string;
  targetAgentId: string;
  targetTokenId: string;
  targetKind: string;
  targetHost: string;
  targetPort: number;
  targetShare: string | null;
  username: string;
  domain: string | null;
  /** 16 random bytes, hex: chooses the wording, never the password. */
  seed: string;
}

/** Draws a fresh password from cryptographic randomness. */
export type PasswordGenerator = () => string;

/** Draws per insert: the first, and at most three more while the draw repeats a stored password. */
export const PASSWORD_DRAWS = 4;

export class BreadcrumbUsernameInUseError extends Error {
  constructor() {
    super("this user name is already planted for this target");
    this.name = "BreadcrumbUsernameInUseError";
  }
}

export class BreadcrumbPasswordCollisionError extends Error {
  constructor() {
    super(`each of ${PASSWORD_DRAWS} generated passwords is one another breadcrumb already holds`);
    this.name = "BreadcrumbPasswordCollisionError";
  }
}

/** ASCII lower case, as SQLite's lower() and the table's check fold it. */
export const foldUsername = (username: string): string => username.replace(/[A-Z]/g, (c) => c.toLowerCase());

/** 12 to 128 printable ASCII characters, no space. */
const PLAUSIBLE_PASSWORD = /^[\x21-\x7e]{12,128}$/;
const SEED = /^[0-9a-f]{32}$/;

/** Which unique index a failed insert hit, from SQLite's message (which names columns, never values). */
function uniqueIndexHit(err: unknown): "password" | "username" | null {
  if (!(err instanceof Error) || (err as { code?: unknown }).code !== "SQLITE_CONSTRAINT_UNIQUE") return null;
  if (err.message.includes("breadcrumbs.password_hmac")) return "password";
  if (err.message.includes("breadcrumbs.target_token_id, breadcrumbs.username_folded")) return "username";
  return null;
}

const recordById = (db: DbOrTx, id: string): BreadcrumbRecord | undefined =>
  db.select(RECORD_COLUMNS).from(breadcrumbs).where(eq(breadcrumbs.id, id)).get();

/**
 * Store a new breadcrumb, state `pending`, with a password drawn from
 * `generate`, sealed, and HMAC'd under `key`. A draw that another row
 * already holds is drawn again, PASSWORD_DRAWS times in all, then
 * BreadcrumbPasswordCollisionError. The same user name (in any ASCII case)
 * already planted for the same target is BreadcrumbUsernameInUseError.
 * Nothing is stored when it throws. Run it inside the caller's transaction
 * when other rows go with it.
 */
export function insertBreadcrumb(
  db: DbOrTx,
  sealer: Sealer,
  key: BreadcrumbKey,
  input: NewBreadcrumb,
  now: Date,
  generate: PasswordGenerator,
): BreadcrumbRecord {
  if (!SEED.test(input.seed)) throw new Error("a breadcrumb's seed is 32 lower-case hex characters");
  if (!Number.isInteger(input.targetPort) || input.targetPort < 1 || input.targetPort > 65535) {
    throw new Error("a breadcrumb's target port is from 1 to 65535");
  }
  const id = newId("brc");
  // Field by field: whatever else the input object carries is not stored.
  const row = {
    id,
    agentId: input.agentId,
    hostname: input.hostname,
    platform: input.platform,
    kind: input.kind,
    path: input.path,
    tokenId: input.tokenId,
    targetAgentId: input.targetAgentId,
    targetTokenId: input.targetTokenId,
    targetKind: input.targetKind,
    targetHost: input.targetHost,
    targetPort: input.targetPort,
    targetShare: input.targetShare,
    username: input.username,
    usernameFolded: foldUsername(input.username),
    domain: input.domain,
    hmacKeyId: key.id,
    seed: input.seed,
    state: "pending",
    createdAt: now.toISOString(),
  };
  for (let draw = 0; draw < PASSWORD_DRAWS; draw++) {
    const password: unknown = generate();
    if (typeof password !== "string" || !PLAUSIBLE_PASSWORD.test(password) || password.startsWith(SEALED_PREFIX.slice(0, 6))) {
      throw new Error("the generated password is not 12 to 128 printable ASCII characters without a space, or looks sealed");
    }
    try {
      db.insert(breadcrumbs)
        .values({
          ...row,
          password: sealer.seal(password, aadFor("breadcrumbs", "password", id)),
          passwordHmac: passwordHmac(key, password),
        })
        .run();
    } catch (err) {
      const hit = uniqueIndexHit(err);
      if (hit === "password") continue;
      if (hit === "username") throw new BreadcrumbUsernameInUseError();
      throw err;
    }
    const stored = recordById(db, id);
    if (!stored) throw new Error("unreachable: the breadcrumb just stored is not there");
    return stored;
  }
  throw new BreadcrumbPasswordCollisionError();
}

/**
 * The query findBreadcrumbByPassword runs: one equality on
 * `breadcrumbs_password_hmac_idx` (unique, so at most one row), and the key
 * id, so a row still under another key never matches.
 */
export function passwordLookup(db: DbOrTx, key: BreadcrumbKey, hmac: string) {
  return db
    .select(RECORD_COLUMNS)
    .from(breadcrumbs)
    .where(and(eq(breadcrumbs.passwordHmac, hmac), eq(breadcrumbs.hmacKeyId, key.id)));
}

/**
 * The breadcrumb that holds `password` under the current key, or null. The
 * HMAC is computed on every call and the indexed query always runs, empty
 * table or not; what a hit costs beyond a miss is reading the one row.
 * `hmac` is for tests that count the work.
 */
export function findBreadcrumbByPassword(
  db: DbOrTx,
  key: BreadcrumbKey,
  password: string,
  hmac: (key: BreadcrumbKey, password: string) => string = passwordHmac,
): BreadcrumbRecord | null {
  return passwordLookup(db, key, hmac(key, password)).get() ?? null;
}

/**
 * The password of breadcrumb `id`, opened; null when there is no such row.
 * Throws SealError when the stored value does not open. The one reader of
 * the password: see the module comment for who may call it.
 */
export function breadcrumbPassword(db: DbOrTx, sealer: Sealer, id: string): string | null {
  const row = db.select({ password: breadcrumbs.password }).from(breadcrumbs).where(eq(breadcrumbs.id, id)).get();
  if (!row) return null;
  return sealer.open(row.password, aadFor("breadcrumbs", "password", id));
}
