/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, count, desc, eq, gt, inArray, isNotNull, isNull, lte, ne, notInArray, sql } from "drizzle-orm";
import { check, index, integer, sqliteTable, text, uniqueIndex } from "drizzle-orm/sqlite-core";
import type { HostPlatform } from "@f0/deception-shared";
import type { DbOrTx } from "../alerts/outbox.js";
import { recordAudit, SYSTEM_ACTOR } from "../audit.js";
import type { Db } from "../db/index.js";
import { pipelineState } from "../db/schema.js";
import { newId } from "../ids.js";
import { markScrubPending } from "../sealed-columns.js";
import { aadFor, SealError, SEALED_PREFIX, type Sealer } from "../sealing.js";
import { BREADCRUMB_KEY_STATE, isMasterDerived, passwordHmac, type BreadcrumbKey } from "./keys.js";

/**
 * The breadcrumb rows. The table is defined here and not exported (and a
 * test holds every other API source to never naming it), so this module is
 * the only code that can read or write a password, its HMAC or its key id.
 *
 * - The password is generated, never given: insertBreadcrumb takes the
 *   other fields and a generator, and draws the password itself.
 * - Every reader returns a BreadcrumbRecord, which has no password, HMAC
 *   or key id, except breadcrumbPassword, the one function that opens a
 *   password. Its callers: the reveal route, behind `credentials:reveal`;
 *   the delivery of the breadcrumb's content to the agent that plants it;
 *   the NTLM check at ingest, which compares and returns nothing.
 * - Two rows under one key never share a password: the HMAC's index is
 *   unique, and a draw that repeats a stored password is drawn again.
 * - At every start rekeyBreadcrumbs moves rows to the current HMAC key and
 *   checks that sealed passwords still open and match their HMAC; a row
 *   that does not is marked (`password_unusable`) and never matches a
 *   captured password.
 *
 * One API process per database: a second process with another master key
 * would rekey the rows to its key at its start, and this one would stop
 * matching them. findBreadcrumbByPassword notices (at most once a minute)
 * and logs it.
 *
 * Nothing here logs or audits a password, an HMAC or a key: messages name
 * row ids, reasons and counts only.
 */

/**
 * The table (DDL in db/index.ts, migrate). Defined here and not exported,
 * and not in db/schema.ts, so it is not in the schema drizzle's relational
 * `db.query` is built from either: no other module can name it.
 *
 * No foreign key: a removed agent or token leaves its breadcrumbs in place,
 * so a credential copied before the removal is still attributed.
 *
 * - `password`: sealed (`breadcrumbs.password:<id>`, SEALED_COLUMNS).
 * - `password_hmac`: HMAC-SHA256 of the password under the key whose id is
 *   `hmac_key_id` (keys.ts); the unique index keeps two rows under one key
 *   from sharing a password and is what ingest looks up.
 * - `password_unusable`: null, or why the start-up check found the row
 *   unusable for a password match (UnusableReason, below); such a row
 *   never matches a captured password.
 * - `username`: 3 to 32 of `a-z 0-9 . _ -`, checked here;
 *   `username_folded` equals it (it is the column the lookups and the
 *   per-target unique index use, and captured names are folded to ASCII
 *   lower case before they are compared with it).
 */
const breadcrumbs = sqliteTable(
  "breadcrumbs",
  {
    id: text("id").primaryKey(),
    agentId: text("agent_id").notNull(),
    hostname: text("hostname").notNull(),
    platform: text("platform").notNull(),
    kind: text("kind").notNull(),
    path: text("path").notNull(),
    tokenId: text("token_id").notNull(),
    targetAgentId: text("target_agent_id").notNull(),
    targetTokenId: text("target_token_id").notNull(),
    targetKind: text("target_kind").notNull(),
    targetHost: text("target_host").notNull(),
    targetPort: integer("target_port").notNull(),
    targetShare: text("target_share"),
    username: text("username").notNull(),
    usernameFolded: text("username_folded").notNull(),
    domain: text("domain"),
    password: text("password").notNull(),
    passwordHmac: text("password_hmac").notNull(),
    hmacKeyId: text("hmac_key_id").notNull(),
    passwordUnusable: text("password_unusable"),
    seed: text("seed").notNull(),
    state: text("state").notNull().default("pending"),
    stateError: text("state_error"),
    stateAt: text("state_at"),
    createdAt: text("created_at").notNull(),
    retiredAt: text("retired_at"),
  },
  (t) => [
    uniqueIndex("breadcrumbs_target_username_idx").on(t.targetTokenId, t.usernameFolded),
    uniqueIndex("breadcrumbs_password_hmac_idx").on(t.passwordHmac),
    index("breadcrumbs_agent_idx").on(t.agentId),
    index("breadcrumbs_username_idx").on(t.usernameFolded),
    check(
      "breadcrumbs_username",
      sql`length(${t.username}) BETWEEN 3 AND 32 AND ${t.username} NOT GLOB '*[^a-z0-9._-]*' AND ${t.usernameFolded} = ${t.username}`,
    ),
    check(
      "breadcrumbs_password_hmac_hex",
      sql`length(${t.passwordHmac}) = 64 AND ${t.passwordHmac} NOT GLOB '*[^0-9a-f]*'`,
    ),
  ],
);

export const BREADCRUMB_STATES = [
  "pending",
  "planted",
  "refused",
  "retiring",
  "retired",
  "retire_refused",
  "orphaned",
] as const;
export type BreadcrumbState = (typeof BREADCRUMB_STATES)[number];

/** Why a row's password is unusable for a match (`password_unusable`). */
export type UnusableReason =
  /** The sealed password does not open. */
  | "does_not_open"
  /** It opens, but its HMAC under the row's key is not the stored one. */
  | "hmac_mismatch"
  /** Another breadcrumb holds the same password under the current key. */
  | "shared_password";

/** A breadcrumb as every reader but breadcrumbPassword sees it: no password, HMAC or key id. */
export type BreadcrumbRecord = Omit<typeof breadcrumbs.$inferSelect, "password" | "passwordHmac" | "hmacKeyId">;

/** The columns of a BreadcrumbRecord; adding a secret column here is a type error. */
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
  passwordUnusable: breadcrumbs.passwordUnusable,
  seed: breadcrumbs.seed,
  state: breadcrumbs.state,
  stateError: breadcrumbs.stateError,
  stateAt: breadcrumbs.stateAt,
  createdAt: breadcrumbs.createdAt,
  retiredAt: breadcrumbs.retiredAt,
} satisfies { [K in keyof BreadcrumbRecord]: (typeof breadcrumbs)[K] };

// ---------------------------------------------------------------------------
// Creating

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
  /** 3 to 32 of `a-z 0-9 . _ -` (BREADCRUMB_USERNAME). */
  username: string;
  domain: string | null;
  /** 16 random bytes, hex: chooses the wording, never the password. */
  seed: string;
}

/** Draws a fresh password from cryptographic randomness. */
export type PasswordGenerator = () => string;

/** Draws per insert: the first, and at most three more while the draw repeats a stored password. */
export const PASSWORD_DRAWS = 4;

/**
 * A breadcrumb's user name: ASCII only, so no case or Unicode variant of a
 * name (which NTLM would fold to the same user) can be planted twice on one
 * target. Also a CHECK on the table.
 */
export const BREADCRUMB_USERNAME = /^[a-z0-9._-]{3,32}$/;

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

/** ASCII lower case: how a captured user name is compared with `username_folded`. */
export const foldUsername = (username: string): string => username.replace(/[A-Z]/g, (c) => c.toLowerCase());

/** 12 to 128 printable ASCII characters, no space. */
const PLAUSIBLE_PASSWORD = /^[\x21-\x7e]{12,128}$/;
const SEED = /^[0-9a-f]{32}$/;

const isUniqueViolation = (err: unknown): err is Error =>
  err instanceof Error && (err as { code?: unknown }).code === "SQLITE_CONSTRAINT_UNIQUE";

/** Which unique index a failed write hit, from SQLite's message (which names columns, never values). */
function uniqueIndexHit(err: unknown): "password" | "username" | null {
  if (!isUniqueViolation(err)) return null;
  if (err.message.includes("breadcrumbs.password_hmac")) return "password";
  if (err.message.includes("breadcrumbs.target_token_id, breadcrumbs.username_folded")) return "username";
  return null;
}

/**
 * Store a new breadcrumb, state `pending`, with a password drawn from
 * `generate`, sealed, and HMAC'd under `key`. A draw that another row
 * already holds is drawn again, PASSWORD_DRAWS times in all, then
 * BreadcrumbPasswordCollisionError. The same user name already planted for
 * the same target is BreadcrumbUsernameInUseError. Nothing is stored when it
 * throws. Run it inside the caller's transaction when other rows go with it.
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
  if (!BREADCRUMB_USERNAME.test(input.username)) {
    throw new Error("a breadcrumb's user name is 3 to 32 of a-z, 0-9, '.', '_' and '-'");
  }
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
    const stored = getBreadcrumb(db, id);
    if (!stored) throw new Error("unreachable: the breadcrumb just stored is not there");
    return stored;
  }
  throw new BreadcrumbPasswordCollisionError();
}

// ---------------------------------------------------------------------------
// Reading (no secret column)

/** The most rows a list returns. */
export const MAX_LIST_ROWS = 500;

export function getBreadcrumb(db: DbOrTx, id: string): BreadcrumbRecord | null {
  return db.select(RECORD_COLUMNS).from(breadcrumbs).where(eq(breadcrumbs.id, id)).get() ?? null;
}

/** Newest first, at most `limit` (1 to MAX_LIST_ROWS, default MAX_LIST_ROWS); every row, or one agent's, or some states. */
export function listBreadcrumbs(
  db: DbOrTx,
  opts: { agentId?: string; states?: readonly BreadcrumbState[]; limit?: number } = {},
): BreadcrumbRecord[] {
  const limit = Math.max(1, Math.min(MAX_LIST_ROWS, Math.floor(opts.limit ?? MAX_LIST_ROWS)));
  return db
    .select(RECORD_COLUMNS)
    .from(breadcrumbs)
    .where(
      and(
        opts.agentId === undefined ? undefined : eq(breadcrumbs.agentId, opts.agentId),
        opts.states === undefined ? undefined : inArray(breadcrumbs.state, [...opts.states]),
      ),
    )
    .orderBy(desc(breadcrumbs.createdAt), desc(breadcrumbs.id))
    .limit(limit)
    .all();
}

/** How many of the agent's breadcrumbs are in `states` (all states when omitted). */
export function countBreadcrumbs(db: DbOrTx, agentId: string, states?: readonly BreadcrumbState[]): number {
  const row = db
    .select({ n: count() })
    .from(breadcrumbs)
    .where(and(eq(breadcrumbs.agentId, agentId), states === undefined ? undefined : inArray(breadcrumbs.state, [...states])))
    .get();
  return row?.n ?? 0;
}

/** The breadcrumb planted for `targetTokenId` under this user name (folded), whatever its state. */
export function findBreadcrumbByTargetUser(db: DbOrTx, targetTokenId: string, username: string): BreadcrumbRecord | null {
  return (
    db
      .select(RECORD_COLUMNS)
      .from(breadcrumbs)
      .where(and(eq(breadcrumbs.targetTokenId, targetTokenId), eq(breadcrumbs.usernameFolded, foldUsername(username))))
      .get() ?? null
  );
}

/** The most rows passwordCandidatesByUsername returns: the NTLM verification bound per incident. */
export const MAX_PASSWORD_CANDIDATES = 16;

/**
 * Breadcrumbs with this user name (folded) whose password can be checked
 * against a capture: under `key`, not marked unusable. Newest first, at
 * most `limit`, never more than MAX_PASSWORD_CANDIDATES.
 */
export function passwordCandidatesByUsername(
  db: DbOrTx,
  key: BreadcrumbKey,
  username: string,
  limit = MAX_PASSWORD_CANDIDATES,
): BreadcrumbRecord[] {
  return db
    .select(RECORD_COLUMNS)
    .from(breadcrumbs)
    .where(
      and(
        eq(breadcrumbs.usernameFolded, foldUsername(username)),
        eq(breadcrumbs.hmacKeyId, key.id),
        isNull(breadcrumbs.passwordUnusable),
      ),
    )
    .orderBy(desc(breadcrumbs.createdAt), desc(breadcrumbs.id))
    .limit(Math.max(0, Math.min(MAX_PASSWORD_CANDIDATES, Math.floor(limit))))
    .all();
}

// ---------------------------------------------------------------------------
// State changes

/** The most characters of an error a state keeps. */
export const MAX_STATE_ERROR = 500;

/**
 * Set a breadcrumb's state, its error (null clears it; cut to
 * MAX_STATE_ERROR) and `state_at`; `retired` also sets `retired_at`. With
 * `only.agentId`, only a row of that agent changes; with `only.from`, only
 * a row in one of those states. Returns whether a row changed.
 */
export function setBreadcrumbState(
  db: DbOrTx,
  id: string,
  change: { state: BreadcrumbState; error?: string | null; at: Date },
  only: { agentId?: string; from?: readonly BreadcrumbState[] } = {},
): boolean {
  const at = change.at.toISOString();
  const result = db
    .update(breadcrumbs)
    .set({
      state: change.state,
      stateError: change.error == null ? null : change.error.slice(0, MAX_STATE_ERROR),
      stateAt: at,
      ...(change.state === "retired" ? { retiredAt: at } : {}),
    })
    .where(
      and(
        eq(breadcrumbs.id, id),
        only.agentId === undefined ? undefined : eq(breadcrumbs.agentId, only.agentId),
        only.from === undefined ? undefined : inArray(breadcrumbs.state, [...only.from]),
      ),
    )
    .run();
  return result.changes > 0;
}

const NOT_ORPHANABLE: BreadcrumbState[] = ["retired", "orphaned"];

/** Every breadcrumb planted by `agentId` and not retired becomes `orphaned`; the rows stay. Returns how many. */
export function orphanBreadcrumbsOfAgent(db: DbOrTx, agentId: string, at: Date): number {
  return db
    .update(breadcrumbs)
    .set({ state: "orphaned", stateAt: at.toISOString() })
    .where(and(eq(breadcrumbs.agentId, agentId), notInArray(breadcrumbs.state, NOT_ORPHANABLE)))
    .run().changes;
}

/** Every breadcrumb aimed at `targetTokenId` and not retired becomes `orphaned`; the rows stay. Returns how many. */
export function orphanBreadcrumbsOfTarget(db: DbOrTx, targetTokenId: string, at: Date): number {
  return db
    .update(breadcrumbs)
    .set({ state: "orphaned", stateAt: at.toISOString() })
    .where(and(eq(breadcrumbs.targetTokenId, targetTokenId), notInArray(breadcrumbs.state, NOT_ORPHANABLE)))
    .run().changes;
}

// ---------------------------------------------------------------------------
// The password

/**
 * The query findBreadcrumbByPassword runs: one equality on
 * `breadcrumbs_password_hmac_idx` (unique, so at most one row), then the
 * key id and the unusable mark, so a row under another key or marked
 * unusable never matches.
 */
export function passwordLookup(db: DbOrTx, key: BreadcrumbKey, hmac: string) {
  return db
    .select(RECORD_COLUMNS)
    .from(breadcrumbs)
    .where(and(eq(breadcrumbs.passwordHmac, hmac), eq(breadcrumbs.hmacKeyId, key.id), isNull(breadcrumbs.passwordUnusable)));
}

/** How often findBreadcrumbByPassword checks for rows under another key than its own. */
export const KEY_DRIFT_CHECK_MS = 60_000;
const driftChecks = new WeakMap<object, { at: number; keyId: string; warned: boolean }>();

/**
 * At most once per KEY_DRIFT_CHECK_MS per database handle: whether a row
 * that could match is under another key id than `key`'s, which happens
 * only when another API process with another master key has rekeyed the
 * rows. One warning when that starts; another only after it stopped and
 * started again. The check reads the table without an index: about
 * 0.4 ms for 10,000 rows, once a minute.
 */
function checkKeyDrift(db: DbOrTx, key: BreadcrumbKey, now: number, warn: (m: string) => void): void {
  const last = driftChecks.get(db);
  if (last && last.keyId === key.id && now >= last.at && now - last.at < KEY_DRIFT_CHECK_MS) return;
  const other = db
    .select({ id: breadcrumbs.id })
    .from(breadcrumbs)
    .where(and(ne(breadcrumbs.hmacKeyId, key.id), isNull(breadcrumbs.passwordUnusable)))
    .limit(1)
    .get();
  const warned = last !== undefined && last.keyId === key.id && last.warned;
  if (other && !warned) {
    warn(
      `Breadcrumb passwords in this database are HMAC'd under a key this API process does not hold (row ${other.id}, ` +
        "perhaps more): another API process with another master key uses this database. Those breadcrumbs match no " +
        "captured password in this process. Run one API process per database.",
    );
  }
  driftChecks.set(db, { at: now, keyId: key.id, warned: other !== undefined });
}

export interface PasswordLookupOptions {
  /** For tests that count the work; default passwordHmac. */
  hmac?: (key: BreadcrumbKey, password: string) => string;
  /** Where the key-drift warning goes; default console.warn. */
  warn?: (message: string) => void;
  /** Milliseconds; default Date.now. */
  now?: () => number;
}

/**
 * The breadcrumb that holds `password` under the current key, or null. The
 * HMAC is computed on every call and the indexed query always runs, empty
 * table or not; what a hit costs beyond a miss is reading the one row.
 */
export function findBreadcrumbByPassword(
  db: DbOrTx,
  key: BreadcrumbKey,
  password: string,
  opts: PasswordLookupOptions = {},
): BreadcrumbRecord | null {
  const mac = (opts.hmac ?? passwordHmac)(key, password);
  checkKeyDrift(db, key, (opts.now ?? Date.now)(), opts.warn ?? ((m) => console.warn(m)));
  return passwordLookup(db, key, mac).get() ?? null;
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

// ---------------------------------------------------------------------------
// The start-up pass: rekey, then verify

/** The most rows one batch reads, and so changes, in one transaction. */
export const REKEY_BATCH_ROWS = 500;
/** Rows under the current key checked per start: all of them up to this many, else this many in turn. */
export const VERIFY_ROWS_PER_START = 10_000;
/** `pipeline_state`: rows rekeyed by batches committed and not yet audited (an interrupted run's). */
export const REKEY_PROGRESS_STATE = "breadcrumbs:rekey_progress";
/** `pipeline_state`: the id the rolling check stopped after, when there are more rows than one start checks. */
export const VERIFY_CURSOR_STATE = "breadcrumbs:verify_cursor";
/** At most this many row ids in a warning or an audit row; the result lists them all. */
const NAMED_IDS = 100;

interface StoredRow {
  id: string;
  password: string;
  passwordHmac: string;
  passwordUnusable: string | null;
}

const STORED_COLUMNS = {
  id: breadcrumbs.id,
  password: breadcrumbs.password,
  passwordHmac: breadcrumbs.passwordHmac,
  passwordUnusable: breadcrumbs.passwordUnusable,
};

function openStored(sealer: Sealer, row: StoredRow): string | null {
  try {
    return sealer.open(row.password, aadFor("breadcrumbs", "password", row.id));
  } catch (err) {
    if (err instanceof SealError) return null;
    throw err;
  }
}

/** Set or clear a row's mark; returns whether it changed. */
function mark(tx: DbOrTx, row: StoredRow, reason: UnusableReason | null): boolean {
  if (row.passwordUnusable === reason) return false;
  tx.update(breadcrumbs).set({ passwordUnusable: reason }).where(eq(breadcrumbs.id, row.id)).run();
  return true;
}

function readState(tx: DbOrTx, key: string): unknown {
  return tx.select({ value: pipelineState.value }).from(pipelineState).where(eq(pipelineState.key, key)).get()?.value;
}

function writeState(tx: DbOrTx, key: string, value: unknown, now: Date): void {
  tx.insert(pipelineState)
    .values({ key, value, updatedAt: now.toISOString() })
    .onConflictDoUpdate({ target: pipelineState.key, set: { value, updatedAt: now.toISOString() } })
    .run();
}

const progressCount = (value: unknown): number =>
  typeof value === "object" && value !== null && Number.isSafeInteger((value as { rekeyed?: unknown }).rekeyed)
    ? ((value as { rekeyed: number }).rekeyed)
    : 0;

export interface RekeyResult {
  /** Rows this run moved to the current key. */
  rekeyed: number;
  /** Every row marked unusable after this run, by id. */
  unreadable: string[];
  /** Rows under the current key this run checked. */
  verified: number;
}

/**
 * The start-up pass, run after initSealing and before any route.
 *
 * 1. Rekey: every row whose `hmac_key_id` is another key's is opened and
 *    HMAC'd again under `key` (a master-key rotation, a plaintext install
 *    given a key). Batches of REKEY_BATCH_ROWS rows in id order, a
 *    transaction each; each batch also adds its count to
 *    REKEY_PROGRESS_STATE, so a run that is interrupted (killed, or a
 *    throw: the start then fails) keeps what it committed, the next start
 *    goes on with the rows left (the filter is the key id), and that
 *    start's audit row counts the earlier batches too. A row that does not
 *    open keeps its old key id and is marked `does_not_open`; a row whose
 *    new HMAC another row already has is marked `shared_password`.
 * 2. Verify: rows under `key` are opened and their HMAC compared: every row
 *    when there are at most VERIFY_ROWS_PER_START, otherwise that many per
 *    start in turn from VERIFY_CURSOR_STATE. One that does not open is
 *    marked `does_not_open`, one whose HMAC differs `hmac_mismatch`; a
 *    marked row that passes again is cleared. Measured: about 0.06 s for
 *    10,000 rows, the most one start does (0.4 s to rekey and check them).
 * 3. With a master-derived key, the plaintext-mode random key is deleted
 *    from `pipeline_state` if it is there (nothing needs it: a rekey opens
 *    the passwords), and a scrub is owed.
 *
 * Marked rows are named (id and reason) in one warning, and one
 * `system.breadcrumb_keys_rekeyed` audit row
 * `{ rekeyed, unreadable, verified, earlierRun?, rows? }` is written when
 * a row was rekeyed (now or by an interrupted run), a mark changed, a row
 * is marked (outcome `error`, every start until it is dealt with), or the
 * random key was dropped. A throw from anything but the sealer's SealError
 * ends the pass and the start.
 */
export function rekeyBreadcrumbs(
  db: Db,
  sealer: Sealer,
  key: BreadcrumbKey,
  now: Date,
  log: { warn(m: string): void },
): RekeyResult {
  let rekeyed = 0;
  let marksChanged = 0;

  // 1. Rekey.
  let after: string | null = null;
  for (;;) {
    const from: string | null = after;
    const batch: { read: number; lastId: string | null } = db.transaction((tx) => {
      const rows = tx
        .select(STORED_COLUMNS)
        .from(breadcrumbs)
        .where(and(ne(breadcrumbs.hmacKeyId, key.id), from === null ? undefined : gt(breadcrumbs.id, from)))
        .orderBy(asc(breadcrumbs.id))
        .limit(REKEY_BATCH_ROWS)
        .all();
      let done = 0;
      for (const row of rows) {
        const password = openStored(sealer, row);
        if (password === null) {
          if (mark(tx, row, "does_not_open")) marksChanged += 1;
          continue;
        }
        try {
          tx.update(breadcrumbs)
            .set({ passwordHmac: passwordHmac(key, password), hmacKeyId: key.id, passwordUnusable: null })
            .where(eq(breadcrumbs.id, row.id))
            .run();
        } catch (err) {
          if (!isUniqueViolation(err)) throw err;
          if (mark(tx, row, "shared_password")) marksChanged += 1;
          continue;
        }
        if (row.passwordUnusable !== null) marksChanged += 1;
        done += 1;
      }
      if (done > 0) {
        writeState(tx, REKEY_PROGRESS_STATE, { rekeyed: progressCount(readState(tx, REKEY_PROGRESS_STATE)) + done }, now);
      }
      rekeyed += done;
      return { read: rows.length, lastId: rows.at(-1)?.id ?? null };
    });
    if (batch.read < REKEY_BATCH_ROWS || batch.lastId === null) break;
    after = batch.lastId;
  }

  // 2. Verify.
  const total = db.select({ n: count() }).from(breadcrumbs).where(eq(breadcrumbs.hmacKeyId, key.id)).get()?.n ?? 0;
  const rolling = total > VERIFY_ROWS_PER_START;
  const saved = readState(db, VERIFY_CURSOR_STATE);
  const cursor = rolling && typeof saved === "string" ? saved : null;
  const budget = Math.min(total, VERIFY_ROWS_PER_START);
  let verified = 0;
  let lastChecked: string | null = null;
  let start: string | null = cursor;
  let upTo: string | null = null;
  let wrapped = cursor === null;
  while (verified < budget) {
    const limit = Math.min(REKEY_BATCH_ROWS, budget - verified);
    const from: string | null = start;
    const until: string | null = upTo;
    const batch: { read: number; lastId: string | null } = db.transaction((tx) => {
      const rows = tx
        .select(STORED_COLUMNS)
        .from(breadcrumbs)
        .where(
          and(
            eq(breadcrumbs.hmacKeyId, key.id),
            from === null ? undefined : gt(breadcrumbs.id, from),
            until === null ? undefined : lte(breadcrumbs.id, until),
          ),
        )
        .orderBy(asc(breadcrumbs.id))
        .limit(limit)
        .all();
      for (const row of rows) {
        const password = openStored(sealer, row);
        const reason: UnusableReason | null =
          password === null ? "does_not_open" : passwordHmac(key, password) !== row.passwordHmac ? "hmac_mismatch" : null;
        if (mark(tx, row, reason)) marksChanged += 1;
      }
      return { read: rows.length, lastId: rows.at(-1)?.id ?? null };
    });
    verified += batch.read;
    if (batch.lastId !== null) lastChecked = batch.lastId;
    if (batch.read < limit) {
      if (!wrapped) {
        // From the cursor to the end; now from the start up to the cursor.
        wrapped = true;
        start = null;
        upTo = cursor;
        continue;
      }
      lastChecked = null; // the whole table was checked
      break;
    }
    start = batch.lastId;
  }
  if (rolling && lastChecked !== null) writeState(db, VERIFY_CURSOR_STATE, lastChecked, now);
  else db.delete(pipelineState).where(eq(pipelineState.key, VERIFY_CURSOR_STATE)).run();

  // 3. The plaintext-mode random key, once a master key is set.
  let dropped = false;
  if (isMasterDerived(key)) {
    dropped = db.transaction((tx) => {
      const gone = tx.delete(pipelineState).where(eq(pipelineState.key, BREADCRUMB_KEY_STATE)).run();
      if (gone.changes === 0) return false;
      markScrubPending(tx, now);
      return true;
    });
  }

  // What is marked now, and the record of it.
  const marked = db
    .select({ id: breadcrumbs.id, reason: breadcrumbs.passwordUnusable })
    .from(breadcrumbs)
    .where(isNotNull(breadcrumbs.passwordUnusable))
    .orderBy(asc(breadcrumbs.id))
    .all();
  const unreadable = marked.map((m) => m.id);
  if (marked.length > 0) {
    const named = marked.slice(0, NAMED_IDS).map((m) => `${m.id} (${m.reason})`);
    const more = marked.length > NAMED_IDS ? ` and ${marked.length - NAMED_IDS} more` : "";
    log.warn(
      `${marked.length} breadcrumb(s) cannot be matched by password: kept as they are, they match no captured ` +
        `password until the cause is dealt with (rows: ${named.join(", ")}${more}).`,
    );
  }
  db.transaction((tx) => {
    const all = progressCount(readState(tx, REKEY_PROGRESS_STATE));
    if (all === 0 && !dropped && marked.length === 0 && marksChanged === 0) return;
    const earlier = all - rekeyed;
    recordAudit(
      tx,
      {
        actor: SYSTEM_ACTOR,
        action: "system.breadcrumb_keys_rekeyed",
        outcome: marked.length > 0 ? "error" : "ok",
        detail: {
          rekeyed: all,
          unreadable: marked.length,
          verified,
          ...(earlier > 0 ? { earlierRun: earlier } : {}),
          ...(marked.length > 0 ? { rows: unreadable.slice(0, NAMED_IDS) } : {}),
        },
      },
      now,
    );
    tx.delete(pipelineState).where(eq(pipelineState.key, REKEY_PROGRESS_STATE)).run();
  });
  return { rekeyed, unreadable, verified };
}
