/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, count, desc, eq, gt, inArray, isNotNull, isNull, lte, ne, notInArray, sql } from "drizzle-orm";
import { check, index, integer, sqliteTable, text, uniqueIndex } from "drizzle-orm/sqlite-core";
import {
  ABANDONABLE_BREADCRUMB_STATES,
  BREADCRUMB_CLOUD_PROVIDER,
  breadcrumbStateSchema,
  DELIVERED_BREADCRUMB_STATES,
  FINAL_BREADCRUMB_STATES,
  RETIRABLE_BREADCRUMB_STATES,
  type BreadcrumbKind,
  type BreadcrumbState as SharedBreadcrumbState,
  type HostPlatform,
} from "@f0/deception-shared";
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
 * - Every reader returns a BreadcrumbRecord, which has no password, HMAC,
 *   key id or content, except two functions. breadcrumbPassword, which
 *   opens a password and returns it; its one caller is the reveal route,
 *   behind `credentials:reveal`. breadcrumbFilesForAgent, which opens the
 *   rendered files (they hold the password for most kinds) for the agent
 *   that plants them and no other; its one caller is the heartbeat delivery
 *   (deliver.ts). Two more open or compare a password and return only a
 *   BreadcrumbRecord or null: findBreadcrumbByPassword compares the
 *   password's HMAC, and findBreadcrumbByNtlmResponse opens up to 16
 *   passwords itself, inside the function, to check an NTLM response
 *   against them; their one caller is attribution at ingest (attribute.ts).
 *   A test holds breadcrumbPassword, breadcrumbFilesForAgent and
 *   findBreadcrumbByNtlmResponse to those callers.
 * - The file is rendered once, when the breadcrumb is planted, and stored
 *   sealed with its template version: delivery never renders again, so a
 *   later change to a template or a word list cannot change the bytes of a
 *   planted file (the agent would refuse its own file as changed).
 * - Every state change takes the states it may start from from
 *   BREADCRUMB_TRANSITIONS (statesInto) and names the agent.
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
 *   lower case before they are compared with it). The index holds only rows
 *   in a state that is not final (FINAL_STATES): a retired, orphaned or
 *   abandoned breadcrumb's user name may be planted again on its target.
 * - `content`: the rendered file, sealed (`breadcrumbs.content:<id>`,
 *   SEALED_COLUMNS); null for a row stored before files were stored (such a
 *   row is never delivered). `template_version`: RENDER_TEMPLATE_VERSION of
 *   the renderer that made it.
 * - `removal_id`: set each time the row becomes `retiring`; the removal the
 *   heartbeat sends carries it, and only a result naming it settles the row,
 *   so a result of an earlier attempt, repeated or replayed, changes nothing.
 *
 * A cloud breadcrumb (`aws_profile`, `azure_profile`) carries a cloud
 * decoy's key and points at no sensor. Its row keeps the columns by a
 * convention (no column added, no check loosened): `target_token_id` is the
 * cloud token, `target_kind` its provider (`aws`, `azure`: not a sensor
 * kind), `target_agent_id` and `target_host` empty, `target_port` 0,
 * `target_share` null, `username` the profile. Its password is generated as
 * for every row and is in no file, so no capture can match it. The unique
 * index on `target_token_id` over the cloud kinds whose `released_at` is
 * null keeps one cloud token to one breadcrumb that holds it
 * (cloudTokenBacked): every row, in every state, holds its token for ever,
 * except one whose file was never written, released when it ends.
 * - `write_state`: what is known of the planted file's write, recorded as
 *   it is learnt, never inferred from the state. `none` (stored, never
 *   delivered), `delivered` (sent to the agent in a heartbeat answer, or the
 *   agent's last word on it no proof that nothing was written), `refused`
 *   (the agent's last report is a refusal of its host writer that comes
 *   before any write: preWriteRefusal), `written` (the agent confirmed it
 *   running, a removal found the file, or the file's reference token had an
 *   event from the agent; never left). Null: a row stored before the column
 *   existed, taken as written. Set for every kind, read for cloud rows only.
 * - `released_at`: when a cloud row ended (retired, orphaned, abandoned)
 *   with `write_state` `none` or `refused`: its file was never written, so
 *   no key reached the host, and the token is free for another breadcrumb
 *   (or a new key). Set once, at that change, and never cleared: a proof of
 *   a write that comes after is recorded in `write_state` and frees nothing
 *   back. Null for every other row.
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
    content: text("content"),
    templateVersion: integer("template_version"),
    removalId: text("removal_id"),
    writeState: text("write_state"),
    releasedAt: text("released_at"),
  },
  (t) => [
    uniqueIndex("breadcrumbs_target_username_live_idx")
      .on(t.targetTokenId, t.usernameFolded)
      .where(sql`state NOT IN ('retired', 'orphaned', 'abandoned')`),
    uniqueIndex("breadcrumbs_password_hmac_idx").on(t.passwordHmac),
    uniqueIndex("breadcrumbs_cloud_token_reserved_idx")
      .on(t.targetTokenId)
      .where(sql`kind IN ('aws_profile','azure_profile') AND released_at IS NULL`),
    index("breadcrumbs_agent_idx").on(t.agentId),
    index("breadcrumbs_token_idx").on(t.tokenId),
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

export const BREADCRUMB_STATES = breadcrumbStateSchema.options;
export type BreadcrumbState = SharedBreadcrumbState;

/** Why a row's password is unusable for a match (`password_unusable`). */
export type UnusableReason =
  /** The sealed password does not open. */
  | "does_not_open"
  /** It opens, but its HMAC under the row's key is not the stored one. */
  | "hmac_mismatch"
  /** Another breadcrumb holds the same password under the current key. */
  | "shared_password";

/** A breadcrumb as every reader but breadcrumbPassword sees it: no password, HMAC or key id. */
export type BreadcrumbRecord = Omit<typeof breadcrumbs.$inferSelect, "password" | "passwordHmac" | "hmacKeyId" | "content">;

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
  templateVersion: breadcrumbs.templateVersion,
  removalId: breadcrumbs.removalId,
  writeState: breadcrumbs.writeState,
  releasedAt: breadcrumbs.releasedAt,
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

/**
 * Renders the breadcrumb's file once its password is drawn (render.ts); the
 * file is stored sealed with `version`, and never rendered again.
 */
export interface BreadcrumbRenderer {
  version: number;
  render(password: string): string;
}

/** The most bytes of UTF-8 a stored file may hold (render.ts: BREADCRUMB_MAX_BYTES). */
export const MAX_CONTENT_BYTES = 8192;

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

/** A cloud breadcrumb for a cloud token another holds (in any state; one released, its file never written, holds none). */
export class BreadcrumbCloudTokenInUseError extends Error {
  constructor() {
    super("a breadcrumb already carries this cloud token's key");
    this.name = "BreadcrumbCloudTokenInUseError";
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
function uniqueIndexHit(err: unknown): "password" | "username" | "cloud_token" | null {
  if (!isUniqueViolation(err)) return null;
  if (err.message.includes("breadcrumbs.password_hmac")) return "password";
  if (err.message.includes("breadcrumbs.target_token_id, breadcrumbs.username_folded")) return "username";
  if (/breadcrumbs\.target_token_id$/.test(err.message)) return "cloud_token";
  return null;
}

/** The cloud kinds, as the index and the lookups name them (literal, so the partial index applies). */
const CLOUD_KINDS_SQL = sql`kind IN ('aws_profile','azure_profile')`;
/** The cloud rows that hold their token: breadcrumbs_cloud_token_reserved_idx's terms, literal. */
const RESERVING_SQL = sql`kind IN ('aws_profile','azure_profile') AND released_at IS NULL`;
/**
 * Every kind but the cloud ones: the rows a captured credential or a user
 * name may be compared with. A cloud row's password is in no file and its
 * user name is a profile, so neither is evidence of anything; such a row is
 * reached by its cloud token only (findCloudBreadcrumb).
 */
const SENSOR_KINDS_SQL = sql`kind NOT IN ('aws_profile','azure_profile')`;

/** The convention a cloud breadcrumb's row keeps (see the table), or why the input breaks it. */
function cloudConventionRefusal(input: NewBreadcrumb): string | null {
  const provider = BREADCRUMB_CLOUD_PROVIDER[input.kind as BreadcrumbKind];
  if (provider === undefined) return null;
  if (input.targetKind !== provider) return `its target kind is its provider, ${provider}`;
  if (input.targetAgentId !== "" || input.targetHost !== "") return "it names no target agent or host";
  if (input.targetPort !== 0) return "its target port is 0";
  if (input.targetShare !== null || input.domain !== null) return "it has no share or domain";
  return null;
}

/**
 * Store a new breadcrumb, state `pending`, with a password drawn from
 * `generate`, sealed, and HMAC'd under `key`, and, given a `renderer`, the
 * file it renders with that password, sealed, with the renderer's version.
 * A draw that another row already holds is drawn again, PASSWORD_DRAWS times
 * in all, then BreadcrumbPasswordCollisionError. The same user name already
 * planted for the same target is BreadcrumbUsernameInUseError. Nothing is
 * stored when it throws. Run it inside the caller's transaction when other
 * rows go with it.
 */
export function insertBreadcrumb(
  db: DbOrTx,
  sealer: Sealer,
  key: BreadcrumbKey,
  input: NewBreadcrumb,
  now: Date,
  generate: PasswordGenerator,
  renderer?: BreadcrumbRenderer,
): BreadcrumbRecord {
  if (renderer !== undefined && (!Number.isSafeInteger(renderer.version) || renderer.version < 1)) {
    throw new Error("a breadcrumb's template version is a positive integer");
  }
  if (!SEED.test(input.seed)) throw new Error("a breadcrumb's seed is 32 lower-case hex characters");
  if (!BREADCRUMB_USERNAME.test(input.username)) {
    throw new Error("a breadcrumb's user name is 3 to 32 of a-z, 0-9, '.', '_' and '-'");
  }
  const cloud = BREADCRUMB_CLOUD_PROVIDER[input.kind as BreadcrumbKind] !== undefined;
  if (cloud) {
    const refused = cloudConventionRefusal(input);
    if (refused !== null) throw new Error(`a cloud breadcrumb's row: ${refused}`);
  } else if (!Number.isInteger(input.targetPort) || input.targetPort < 1 || input.targetPort > 65535) {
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
    writeState: "none",
  };
  for (let draw = 0; draw < PASSWORD_DRAWS; draw++) {
    const password: unknown = generate();
    if (typeof password !== "string" || !PLAUSIBLE_PASSWORD.test(password) || password.startsWith(SEALED_PREFIX.slice(0, 6))) {
      throw new Error("the generated password is not 12 to 128 printable ASCII characters without a space, or looks sealed");
    }
    let content: string | null = null;
    if (renderer !== undefined) {
      const rendered: unknown = renderer.render(password);
      if (
        typeof rendered !== "string" ||
        rendered.length === 0 ||
        Buffer.byteLength(rendered, "utf8") > MAX_CONTENT_BYTES ||
        rendered.startsWith(SEALED_PREFIX.slice(0, 6))
      ) {
        throw new Error(`the rendered file is not 1 to ${MAX_CONTENT_BYTES} bytes, or looks sealed`);
      }
      content = sealer.seal(rendered, aadFor("breadcrumbs", "content", id));
    }
    try {
      db.insert(breadcrumbs)
        .values({
          ...row,
          password: sealer.seal(password, aadFor("breadcrumbs", "password", id)),
          passwordHmac: passwordHmac(key, password),
          content,
          templateVersion: renderer?.version ?? null,
        })
        .run();
    } catch (err) {
      const hit = uniqueIndexHit(err);
      if (hit === "password") continue;
      // A cloud token's one breadcrumb holds its target, whichever index SQLite checked first.
      if (hit === "cloud_token" || (hit === "username" && cloud)) throw new BreadcrumbCloudTokenInUseError();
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

/**
 * Newest first, at most `limit` (1 to MAX_LIST_ROWS, default MAX_LIST_ROWS);
 * every row, or one agent's, some states, some ids. `liveFirst`: the rows
 * not in a final state (FINAL_STATES) before the final ones, each newest
 * first, so a cut list keeps every live row it can.
 */
export function listBreadcrumbs(
  db: DbOrTx,
  opts: { agentId?: string; states?: readonly BreadcrumbState[]; ids?: readonly string[]; limit?: number; liveFirst?: boolean } = {},
): BreadcrumbRecord[] {
  if (opts.ids !== undefined && opts.ids.length === 0) return [];
  const limit = Math.max(1, Math.min(MAX_LIST_ROWS, Math.floor(opts.limit ?? MAX_LIST_ROWS)));
  return db
    .select(RECORD_COLUMNS)
    .from(breadcrumbs)
    .where(
      and(
        opts.agentId === undefined ? undefined : eq(breadcrumbs.agentId, opts.agentId),
        opts.states === undefined ? undefined : inArray(breadcrumbs.state, [...opts.states]),
        opts.ids === undefined ? undefined : inArray(breadcrumbs.id, [...opts.ids]),
      ),
    )
    .orderBy(
      ...(opts.liveFirst === true ? [sql`${breadcrumbs.state} IN ('retired', 'orphaned', 'abandoned')`] : []),
      desc(breadcrumbs.createdAt),
      desc(breadcrumbs.id),
    )
    .limit(limit)
    .all();
}

/** How many of the agent's breadcrumbs (every agent's when `agentId` is undefined) are in `states` (all states when omitted). */
export function countBreadcrumbs(db: DbOrTx, agentId: string | undefined, states?: readonly BreadcrumbState[]): number {
  const row = db
    .select({ n: count() })
    .from(breadcrumbs)
    .where(
      and(
        agentId === undefined ? undefined : eq(breadcrumbs.agentId, agentId),
        states === undefined ? undefined : inArray(breadcrumbs.state, [...states]),
      ),
    )
    .get();
  return row?.n ?? 0;
}

/**
 * How many breadcrumbs each agent has in `states` (all states when
 * omitted): one row per agent that has any, by agent id. One statement,
 * whatever the size of the fleet.
 */
export function countBreadcrumbsByAgent(db: DbOrTx, states?: readonly BreadcrumbState[]): { agentId: string; count: number }[] {
  return db
    .select({ agentId: breadcrumbs.agentId, count: count() })
    .from(breadcrumbs)
    .where(states === undefined ? undefined : inArray(breadcrumbs.state, [...states]))
    .groupBy(breadcrumbs.agentId)
    .orderBy(breadcrumbs.agentId)
    .all();
}

/**
 * The agents (planting agents) with a `planted` breadcrumb: its file is on
 * the host, as the agent last reported. One read, whatever the number of
 * rows.
 */
export function agentsWithPlantedBreadcrumbs(db: DbOrTx): Set<string> {
  const rows = db
    .selectDistinct({ agentId: breadcrumbs.agentId })
    .from(breadcrumbs)
    .where(eq(breadcrumbs.state, "planted"))
    .all();
  return new Set(rows.map((r) => r.agentId));
}

/**
 * The breadcrumb planted for `targetTokenId` under this user name (folded):
 * the one in a state that is not final (there is at most one), else the
 * newest final one, else null.
 */
export function findBreadcrumbByTargetUser(db: DbOrTx, targetTokenId: string, username: string): BreadcrumbRecord | null {
  return (
    db
      .select(RECORD_COLUMNS)
      .from(breadcrumbs)
      .where(and(eq(breadcrumbs.targetTokenId, targetTokenId), eq(breadcrumbs.usernameFolded, foldUsername(username))))
      .orderBy(sql`${breadcrumbs.state} IN ('retired', 'orphaned', 'abandoned')`, desc(breadcrumbs.createdAt), desc(breadcrumbs.id))
      .get() ?? null
  );
}

/**
 * Whether a cloud breadcrumb holds cloud token `cloudTokenId` (in any state,
 * final ones too, unless released: its file was never written): then no
 * other may carry it, and its key may not be replaced (cloud/store.ts,
 * armCloudDecoy). No secret.
 */
export function cloudTokenBacked(db: DbOrTx, cloudTokenId: string): boolean {
  return (
    db
      .select({ id: breadcrumbs.id })
      .from(breadcrumbs)
      .where(and(eq(breadcrumbs.targetTokenId, cloudTokenId), RESERVING_SQL))
      .get() !== undefined
  );
}

/**
 * The breadcrumb that holds each cloud token, by cloud token id (one at
 * most each: the index; a released one holds none): those of
 * `cloudTokenIds`, or every one when it is omitted. For the cloud decoy's
 * status (`breadcrumbId`). No secret.
 */
export function cloudBreadcrumbIds(db: DbOrTx, cloudTokenIds?: readonly string[]): Map<string, string> {
  if (cloudTokenIds !== undefined && cloudTokenIds.length === 0) return new Map();
  return new Map(
    db
      .select({ tokenId: breadcrumbs.targetTokenId, id: breadcrumbs.id })
      .from(breadcrumbs)
      .where(and(RESERVING_SQL, cloudTokenIds === undefined ? undefined : inArray(breadcrumbs.targetTokenId, [...cloudTokenIds])))
      .all()
      .map((r) => [r.tokenId, r.id] as const),
  );
}

/**
 * The cloud breadcrumb that holds cloud token `cloudTokenId`, in any state
 * (final ones too: the key was copied before the file went), or null. One
 * at most (breadcrumbs_cloud_token_reserved_idx). A released one is never
 * returned: its file was never written, so it carried no key (the token
 * may since be another's); nor is a sensor breadcrumb, whatever its target.
 * For attribution of a used cloud key at ingest (attribute.ts,
 * attributeCloudKey). No secret.
 */
export function findCloudBreadcrumb(db: DbOrTx, cloudTokenId: string): BreadcrumbRecord | null {
  return db.select(RECORD_COLUMNS).from(breadcrumbs).where(and(eq(breadcrumbs.targetTokenId, cloudTokenId), RESERVING_SQL)).get() ?? null;
}

/**
 * Which of `cloudTokenIds` a cloud breadcrumb that is not final (FINAL_STATES)
 * carries: their key is planted, or may be, and only that breadcrumb's
 * retirement takes it away; such a token may not be deleted. No secret.
 */
export function cloudTokensPlanted(db: DbOrTx, cloudTokenIds: readonly string[]): string[] {
  if (cloudTokenIds.length === 0) return [];
  return db
    .select({ tokenId: breadcrumbs.targetTokenId })
    .from(breadcrumbs)
    .where(
      and(CLOUD_KINDS_SQL, inArray(breadcrumbs.targetTokenId, [...cloudTokenIds]), notInArray(breadcrumbs.state, [...FINAL_STATES])),
    )
    .all()
    .map((r) => r.tokenId);
}

/**
 * A cloud token's hard delete: the rendered file (`content`, which holds its
 * key) of every cloud breadcrumb whose target is `cloudTokenId` is cleared,
 * so the key goes with the token. Run in the delete's transaction; the
 * delete is refused while one of them is not final (cloudTokensPlanted), so
 * none is delivered again. Returns how many rows were cleared.
 */
export function clearCloudBreadcrumbFiles(db: DbOrTx, cloudTokenId: string): number {
  return db
    .update(breadcrumbs)
    .set({ content: null })
    .where(and(eq(breadcrumbs.targetTokenId, cloudTokenId), CLOUD_KINDS_SQL, isNotNull(breadcrumbs.content)))
    .run().changes;
}

/** Whether a breadcrumb that is not final holds this user name (folded) on `targetTokenId`. */
export function usernameTaken(db: DbOrTx, targetTokenId: string, username: string): boolean {
  const found = findBreadcrumbByTargetUser(db, targetTokenId, username);
  return found !== null && !FINAL_STATES.includes(found.state as BreadcrumbState);
}

/** The most rows passwordCandidatesByUsername returns: the NTLM verification bound per incident. */
export const MAX_PASSWORD_CANDIDATES = 16;

/**
 * Breadcrumbs with this user name (folded) whose password can be checked
 * against a capture: under `key`, not marked unusable, not of a cloud kind
 * (a cloud row's password is in no file: it would only take a slot).
 * Newest first, at most `limit`, never more than MAX_PASSWORD_CANDIDATES.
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
        SENSOR_KINDS_SQL,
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
 * The state changes a breadcrumb may make, from each state: the one source
 * every state-changing function here takes its from-states from
 * (statesInto). `retiring` is entered only through beginRetire (which sets
 * the removal id), `orphaned` only through orphanBreadcrumbsOfAgent and
 * `abandoned` only through abandonBreadcrumb; `retired`, `orphaned` and
 * `abandoned` are final.
 *
 * - pending, planted, refused: delivered to the planting agent as a planted
 *   file; the agent's report moves it between planted (`running`) and
 *   refused (`failed`, with the agent's error).
 * - retiring: no longer delivered; a removal goes out with its removal id.
 * - retired (removed, or nothing there) and retire_refused (the agent left
 *   the file: changed, not its own, refused), from the removal's result.
 * - orphaned: the planting agent was removed; no agent can remove the file.
 * - abandoned: an operator gave up a refused retirement (the file was left
 *   on the host) or one never confirmed (it may still be there).
 */
export const BREADCRUMB_TRANSITIONS: Readonly<Record<BreadcrumbState, readonly BreadcrumbState[]>> = {
  pending: ["planted", "refused", "retiring", "orphaned"],
  planted: ["refused", "retiring", "orphaned"],
  refused: ["planted", "refused", "retiring", "orphaned"],
  retiring: ["retired", "retire_refused", "orphaned", "abandoned"],
  retire_refused: ["retiring", "orphaned", "abandoned"],
  retired: [],
  orphaned: [],
  abandoned: [],
};

/** The states BREADCRUMB_TRANSITIONS lets a breadcrumb go to `to` from. */
export function statesInto(to: BreadcrumbState): BreadcrumbState[] {
  return BREADCRUMB_STATES.filter((from) => BREADCRUMB_TRANSITIONS[from].includes(to));
}

/** The states a breadcrumb never leaves (no transition out); its path and user name are free again. */
export const FINAL_STATES: readonly BreadcrumbState[] = FINAL_BREADCRUMB_STATES;

/** The states a breadcrumb is delivered to its agent in (as a planted file). */
export const DELIVERED_STATES: readonly BreadcrumbState[] = DELIVERED_BREADCRUMB_STATES;
/** The states an operator may retire a breadcrumb from (statesInto("retiring"); a test holds them equal). */
export const RETIRABLE_STATES: readonly BreadcrumbState[] = RETIRABLE_BREADCRUMB_STATES;
/** The states an operator may abandon a breadcrumb from (statesInto("abandoned")). */
export const ABANDONABLE_STATES: readonly BreadcrumbState[] = ABANDONABLE_BREADCRUMB_STATES;

/** A change setBreadcrumbState makes: the ones an agent's report causes. */
export type ReportedState = "planted" | "refused";

function assertTransitions(from: readonly BreadcrumbState[], to: BreadcrumbState): void {
  if (from.length === 0) throw new Error("a state change names the states it may start from");
  for (const f of from) {
    if (!BREADCRUMB_TRANSITIONS[f].includes(to)) throw new Error(`a breadcrumb does not go from ${f} to ${to}`);
  }
}

/**
 * The host writer's refusals (agent internal/hostwrite) that can come only
 * before the file is written: a path or a place it refuses, a file already
 * there that is not its own (exists_not_ours, at a plant), a record it
 * cannot keep. Not changed_since_written, not_regular or in_use, which name
 * a file the agent wrote.
 */
const PRE_WRITE_REASONS = new Set([
  "denied",
  "empty",
  "too_long",
  "unc",
  "bad_character",
  "not_absolute",
  "bad_segment",
  "stream",
  "trailing_dot_or_space",
  "device_name",
  "short_name",
  "parent_outside_home",
  "exists_not_ours",
  "manifest_full",
  "manifest_unreadable",
  "unavailable",
]);

/**
 * The agent cuts a sensor's state error to 500 bytes (maxStateError in
 * agent/internal/sensors/guard.go), backing off up to 3 bytes so as not to
 * split a character (truncateUTF8): a text of AGENT_STATE_ERROR_MAX_BYTES
 * less 3 bytes or more may have been cut.
 */
export const AGENT_STATE_ERROR_MAX_BYTES = 500;

/**
 * Whether an agent's failure text, as the agent sent it, is its host writer
 * refusing a plant before any write: `path refused (<reason>): <detail>`
 * from the start, the reason one of PRE_WRITE_REASONS, and no word in the
 * detail of a file the agent wrote (a refused location can be one it wrote
 * to before). A text the agent may have cut (AGENT_STATE_ERROR_MAX_BYTES)
 * may have lost those words, so it is no such proof (conservative: the
 * write is taken as possible). Any other text (a panic, a watch that
 * failed, a file deleted or changed) is no such proof either. A tampered
 * file the agent reports as exists_not_ours also sends an event on the
 * reference token (noteBreadcrumbTriggered).
 */
export function preWriteRefusal(text: string | null): boolean {
  if (text === null) return false;
  if (Buffer.byteLength(text, "utf8") >= AGENT_STATE_ERROR_MAX_BYTES - 3) return false;
  const m = /^path refused \(([a-z_]+)\): /.exec(text);
  if (m === null || !PRE_WRITE_REASONS.has(m[1] ?? "")) return false;
  return !/written by this agent|this agent wrote/.test(text);
}

/** The write states a row may still move between; `written` and null (a row from before) never change. */
const OPEN_WRITE_STATES = ["none", "delivered", "refused"] as const;

/**
 * The breadcrumbs of `ids` just sent to their agent in a heartbeat answer:
 * `none` becomes `delivered` (once; nothing else changes).
 */
export function noteBreadcrumbsDelivered(db: DbOrTx, ids: readonly string[]): void {
  if (ids.length === 0) return;
  db.update(breadcrumbs)
    .set({ writeState: "delivered" })
    .where(and(inArray(breadcrumbs.id, [...ids]), eq(breadcrumbs.writeState, "none")))
    .run();
}

/**
 * An agent's event on `referenceTokenId`, reported by `agentId`: the planted
 * file of that agent's cloud breadcrumb watched by that token was written
 * (its sensor watches only a file it planted). Its `write_state` becomes
 * `written`. Returns how many rows changed.
 */
export function noteBreadcrumbTriggered(db: DbOrTx, referenceTokenId: string, agentId: string): number {
  return db
    .update(breadcrumbs)
    .set({ writeState: "written" })
    .where(
      and(
        eq(breadcrumbs.tokenId, referenceTokenId),
        eq(breadcrumbs.agentId, agentId),
        CLOUD_KINDS_SQL,
        inArray(breadcrumbs.writeState, [...OPEN_WRITE_STATES]),
      ),
    )
    .run().changes;
}

/**
 * `released_at` for a row entering a final state at `at`: set for a cloud
 * row whose file was never written (`write_state` none or refused, as it is
 * before the change), else left null. An SQL expression over the row's
 * columns, so it is decided in the same statement as the state.
 */
const releasedAtOnEnd = (at: string) =>
  sql`CASE WHEN ${CLOUD_KINDS_SQL} AND ${breadcrumbs.writeState} IN ('none', 'refused') THEN ${at} ELSE NULL END`;

/**
 * Set a delivered breadcrumb's state as its agent reports it (or, `by`
 * "api", as the API refuses to send it): `planted` or `refused`, its error
 * (null clears it; cut to MAX_STATE_ERROR) and `state_at`, and from an
 * agent's report what it says of the write (`write_state`; read from
 * `agentText`, the agent's text before it was made safe and cut, when
 * given, else from `error`). Only a row of `only.agentId` in one of `only.from` changes,
 * and each of `only.from` must be allowed to go to the new state
 * (BREADCRUMB_TRANSITIONS; a programming error throws). Returns whether a
 * row changed.
 */
export function setBreadcrumbState(
  db: DbOrTx,
  id: string,
  change: { state: ReportedState; error?: string | null; at: Date; by?: "agent" | "api"; agentText?: string | null },
  only: { agentId: string; from: readonly BreadcrumbState[] },
): boolean {
  assertTransitions(only.from, change.state);
  // The API's own refusal (by "api": the row was not sent) says nothing of
  // the write: write_state stays as it was, so a row never sent stays
  // `none` and frees its cloud token when it ends.
  const byApi = change.by === "api";
  // What the report says of the write (write_state, see the table): running
  // is a write; a refusal before any write is `refused`; any other failure
  // is no proof either way, `delivered`. Written, or a row from before
  // (null), stays so.
  const told = change.state === "planted" ? "written" : preWriteRefusal(change.agentText !== undefined ? change.agentText : (change.error ?? null))
        ? "refused"
        : "delivered";
  const result = db
    .update(breadcrumbs)
    .set({
      state: change.state,
      stateError: change.error == null ? null : change.error.slice(0, MAX_STATE_ERROR),
      stateAt: change.at.toISOString(),
      ...(byApi
        ? {}
        : {
            writeState: sql`CASE WHEN ${breadcrumbs.writeState} IN ('none', 'delivered', 'refused') THEN ${told} ELSE ${breadcrumbs.writeState} END`,
          }),
    })
    .where(and(eq(breadcrumbs.id, id), eq(breadcrumbs.agentId, only.agentId), inArray(breadcrumbs.state, [...only.from])))
    .run();
  return result.changes > 0;
}

/**
 * The operator's retire: a row of `only.agentId` in a RETIRABLE_STATES state
 * becomes `retiring`, with a new removal id and no error. Returns the
 * removal id, or null when no row changed.
 */
export function beginRetire(db: DbOrTx, id: string, at: Date, only: { agentId: string }): string | null {
  const removalId = newId("rmv");
  const result = db
    .update(breadcrumbs)
    .set({ state: "retiring", stateError: null, stateAt: at.toISOString(), removalId })
    .where(and(eq(breadcrumbs.id, id), eq(breadcrumbs.agentId, only.agentId), inArray(breadcrumbs.state, statesInto("retiring"))))
    .run();
  return result.changes > 0 ? removalId : null;
}

/** The removals owed to an agent: its `retiring` rows, longest waiting first, at most `limit`. */
export function listRemovals(db: DbOrTx, agentId: string, limit: number): { id: string; breadcrumbId: string; path: string }[] {
  return db
    .select({ id: breadcrumbs.removalId, breadcrumbId: breadcrumbs.id, path: breadcrumbs.path })
    .from(breadcrumbs)
    .where(and(eq(breadcrumbs.agentId, agentId), eq(breadcrumbs.state, "retiring"), isNotNull(breadcrumbs.removalId)))
    .orderBy(asc(breadcrumbs.stateAt), asc(breadcrumbs.id))
    .limit(Math.max(0, Math.floor(limit)))
    .all()
    .flatMap((r) => (r.id === null ? [] : [{ id: r.id, breadcrumbId: r.breadcrumbId, path: r.path }]));
}

/**
 * A removal's result: the `retiring` row of `agentId` whose removal id is
 * `removalId` becomes `retired` (with `retired_at`) or `retire_refused`
 * (with the error). `wrote`: the result found the file the agent wrote
 * (removed, changed), so `write_state` becomes `written` first. A cloud row
 * that becomes retired without a write known is released (releasedAtOnEnd).
 * Anything else (another agent's removal, an earlier attempt's id, a row
 * already settled) changes nothing. Returns the breadcrumb's id, or null
 * when no row changed.
 */
export function settleRemoval(
  db: DbOrTx,
  agentId: string,
  removalId: string,
  change: { state: "retired" | "retire_refused"; error?: string | null; at: Date; wrote?: boolean },
): string | null {
  // A removal settles a `retiring` row only, into a state the table allows from there.
  const from = statesInto(change.state).filter((s) => s === "retiring");
  assertTransitions(from, change.state);
  const mine = and(eq(breadcrumbs.agentId, agentId), eq(breadcrumbs.removalId, removalId), inArray(breadcrumbs.state, from));
  const row = db.select({ id: breadcrumbs.id }).from(breadcrumbs).where(mine).get();
  if (!row) return null;
  const at = change.at.toISOString();
  if (change.wrote === true) {
    db.update(breadcrumbs)
      .set({ writeState: "written" })
      .where(and(eq(breadcrumbs.id, row.id), inArray(breadcrumbs.writeState, [...OPEN_WRITE_STATES])))
      .run();
  }
  const result = db
    .update(breadcrumbs)
    .set({
      state: change.state,
      stateError: change.error == null ? null : change.error.slice(0, MAX_STATE_ERROR),
      stateAt: at,
      ...(change.state === "retired" ? { retiredAt: at, releasedAt: releasedAtOnEnd(at) } : {}),
    })
    .where(and(eq(breadcrumbs.id, row.id), mine))
    .run();
  return result.changes > 0 ? row.id : null;
}

/** The agent's breadcrumbs that are not final, by id and path (a new one, or a sensor, may not take one of their paths). */
export function pathsInUse(db: DbOrTx, agentId: string): { id: string; path: string }[] {
  return db
    .select({ id: breadcrumbs.id, path: breadcrumbs.path })
    .from(breadcrumbs)
    .where(and(eq(breadcrumbs.agentId, agentId), notInArray(breadcrumbs.state, [...FINAL_STATES])))
    .all();
}

/**
 * Every breadcrumb planted by `agentId` in a state that may become
 * `orphaned` becomes it (its agent is gone: no agent can remove its file any
 * more); the rows stay and still attribute. A cloud row whose file was
 * never written is released (releasedAtOnEnd). Returns their ids.
 */
export function orphanBreadcrumbsOfAgent(db: DbOrTx, agentId: string, at: Date): string[] {
  const from = statesInto("orphaned");
  const ids = db
    .select({ id: breadcrumbs.id })
    .from(breadcrumbs)
    .where(and(eq(breadcrumbs.agentId, agentId), inArray(breadcrumbs.state, from)))
    .all()
    .map((r) => r.id);
  if (ids.length === 0) return [];
  db.update(breadcrumbs)
    .set({ state: "orphaned", stateAt: at.toISOString(), releasedAt: releasedAtOnEnd(at.toISOString()) })
    .where(and(inArray(breadcrumbs.id, ids), inArray(breadcrumbs.state, from)))
    .run();
  return ids;
}

/**
 * The operator's abandon: a row of `only.agentId` whose retirement was
 * refused (statesInto("abandoned")) becomes `abandoned`, final; its error
 * (why the file was left) stays. A cloud row whose file was never written
 * is released (releasedAtOnEnd). Returns whether a row changed.
 */
export function abandonBreadcrumb(db: DbOrTx, id: string, at: Date, only: { agentId: string }): boolean {
  const result = db
    .update(breadcrumbs)
    .set({ state: "abandoned", stateAt: at.toISOString(), releasedAt: releasedAtOnEnd(at.toISOString()) })
    .where(and(eq(breadcrumbs.id, id), eq(breadcrumbs.agentId, only.agentId), inArray(breadcrumbs.state, statesInto("abandoned"))))
    .run();
  return result.changes > 0;
}

// ---------------------------------------------------------------------------
// The file

/** A breadcrumb with its rendered file: the file opened, null when none is stored, or the SealError it did not open with. */
export interface BreadcrumbFile {
  row: BreadcrumbRecord;
  file: string | null | SealError;
}

/**
 * The agent's breadcrumbs in `states`, oldest first, each with its rendered
 * file opened, in one query: only `agentId`'s rows. A file that does not
 * open is given as its SealError, for the caller to refuse that one alone.
 * Its one caller is the heartbeat delivery (deliver.ts); a test holds it to
 * that.
 */
export function breadcrumbFilesForAgent(
  db: DbOrTx,
  sealer: Sealer,
  agentId: string,
  states: readonly BreadcrumbState[],
): BreadcrumbFile[] {
  if (states.length === 0) return [];
  return db
    .select({ ...RECORD_COLUMNS, content: breadcrumbs.content })
    .from(breadcrumbs)
    .where(and(eq(breadcrumbs.agentId, agentId), inArray(breadcrumbs.state, [...states])))
    .orderBy(asc(breadcrumbs.createdAt), asc(breadcrumbs.id))
    .all()
    .map(({ content, ...row }) => {
      if (content === null) return { row, file: null };
      try {
        return { row, file: sealer.open(content, aadFor("breadcrumbs", "content", row.id)) };
      } catch (err) {
        if (err instanceof SealError) return { row, file: err };
        throw err;
      }
    });
}

// ---------------------------------------------------------------------------
// The password

/** The query findBreadcrumbByPassword runs; not exported (a builder would hand out the table). */
function passwordLookup(db: DbOrTx, key: BreadcrumbKey, hmac: string) {
  return db
    .select(RECORD_COLUMNS)
    .from(breadcrumbs)
    .where(
      and(eq(breadcrumbs.passwordHmac, hmac), eq(breadcrumbs.hmacKeyId, key.id), isNull(breadcrumbs.passwordUnusable), SENSOR_KINDS_SQL),
    );
}

/**
 * The SQL text and parameters of that query, as plain data, for a test
 * that asks SQLite for its plan: one equality on
 * `breadcrumbs_password_hmac_idx` (unique, so at most one row), then the
 * key id, the unusable mark and the kind, so a row under another key,
 * marked unusable, or of a cloud kind never matches.
 */
export function passwordLookupSql(db: DbOrTx, key: BreadcrumbKey, hmac: string): { sql: string; params: unknown[] } {
  const q = passwordLookup(db, key, hmac).toSQL();
  return { sql: q.sql, params: [...q.params] };
}

/** How often findBreadcrumbByPassword checks for rows under another key than its own. */
export const KEY_DRIFT_CHECK_MS = 60_000;
/**
 * Per key id, per process: when the check last ran and whether it found
 * rows under another key. Keyed on the key id, not the handle: every
 * transaction is a new handle, and a cache per handle would scan and warn
 * on every lookup made in one. At most a few entries (one key per process).
 */
const driftChecks = new Map<string, { at: number; warned: boolean }>();
const MAX_DRIFT_ENTRIES = 16;

/**
 * At most once per KEY_DRIFT_CHECK_MS per key id in this process, whatever
 * handle is passed: whether a row that could match is under another key id
 * than `key`'s, which happens only when another API process with another
 * master key has rekeyed the rows. One warning when that starts; another
 * only after it stopped and started again. The check reads the table
 * without an index: about 0.4 ms for 10,000 rows, once a minute.
 */
function checkKeyDrift(db: DbOrTx, key: BreadcrumbKey, now: number, warn: (m: string) => void): void {
  const last = driftChecks.get(key.id);
  if (last && now >= last.at && now - last.at < KEY_DRIFT_CHECK_MS) return;
  const other = db
    .select({ id: breadcrumbs.id })
    .from(breadcrumbs)
    .where(and(ne(breadcrumbs.hmacKeyId, key.id), isNull(breadcrumbs.passwordUnusable)))
    .limit(1)
    .get();
  const warned = last !== undefined && last.warned;
  if (other && !warned) {
    warn(
      `Breadcrumb passwords in this database are HMAC'd under a key this API process does not hold (row ${other.id}, ` +
        "perhaps more): another API process with another master key uses this database. Those breadcrumbs match no " +
        "captured password in this process. Run one API process per database.",
    );
  }
  if (!driftChecks.has(key.id) && driftChecks.size >= MAX_DRIFT_ENTRIES) driftChecks.clear();
  driftChecks.set(key.id, { at: now, warned: other !== undefined });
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
  content: string | null;
}

const STORED_COLUMNS = {
  id: breadcrumbs.id,
  password: breadcrumbs.password,
  passwordHmac: breadcrumbs.passwordHmac,
  passwordUnusable: breadcrumbs.passwordUnusable,
  content: breadcrumbs.content,
};

/** Whether a row's stored file, when it has one, opens. */
function contentOpens(sealer: Sealer, row: StoredRow): boolean {
  if (row.content === null) return true;
  try {
    sealer.open(row.content, aadFor("breadcrumbs", "content", row.id));
    return true;
  } catch (err) {
    if (err instanceof SealError) return false;
    throw err;
  }
}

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
  /** Rows checked this run whose stored file does not open (never delivered), by id; absent when there are none. */
  contentUnreadable?: string[];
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
 *    marked row that passes again is cleared. The stored file is opened
 *    too: one that does not open is named (the delivery leaves it out and
 *    shows the breadcrumb refused). Measured: about 0.06 s for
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
  const contentUnreadable: string[] = [];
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
        if (!contentOpens(sealer, row)) contentUnreadable.push(row.id);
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
  if (contentUnreadable.length > 0) {
    const more = contentUnreadable.length > NAMED_IDS ? ` and ${contentUnreadable.length - NAMED_IDS} more` : "";
    log.warn(
      `${contentUnreadable.length} breadcrumb file(s) stored sealed do not open: they are not delivered, and each shows ` +
        `refused until it is retired (rows: ${contentUnreadable.slice(0, NAMED_IDS).join(", ")}${more}).`,
    );
  }
  db.transaction((tx) => {
    const all = progressCount(readState(tx, REKEY_PROGRESS_STATE));
    if (all === 0 && !dropped && marked.length === 0 && marksChanged === 0 && contentUnreadable.length === 0) return;
    const earlier = all - rekeyed;
    recordAudit(
      tx,
      {
        actor: SYSTEM_ACTOR,
        action: "system.breadcrumb_keys_rekeyed",
        outcome: marked.length > 0 || contentUnreadable.length > 0 ? "error" : "ok",
        detail: {
          rekeyed: all,
          unreadable: marked.length,
          verified,
          ...(earlier > 0 ? { earlierRun: earlier } : {}),
          ...(marked.length > 0 ? { rows: unreadable.slice(0, NAMED_IDS) } : {}),
          ...(contentUnreadable.length > 0
            ? { contentUnreadable: contentUnreadable.length, contentRows: contentUnreadable.slice(0, NAMED_IDS) }
            : {}),
        },
      },
      now,
    );
    tx.delete(pipelineState).where(eq(pipelineState.key, REKEY_PROGRESS_STATE)).run();
  });
  return { rekeyed, unreadable, verified, ...(contentUnreadable.length > 0 ? { contentUnreadable } : {}) };
}

// ---------------------------------------------------------------------------
// Attribution at ingest (Task 10; its one caller is breadcrumbs/attribute.ts)

/**
 * The breadcrumbs planted for `targetTokenId` under this user name (folded),
 * in the order findBreadcrumbByTargetUser picks from: the one in a state
 * that is not final first (there is at most one), then the newest final
 * ones; at most `limit` (1 to 16, default 2). Two rows mean the name alone
 * does not say which breadcrumb a capture came from. Never a cloud row: its
 * target is a cloud token and its name a profile, which no honeypot asks for.
 */
export function breadcrumbsByTargetUser(db: DbOrTx, targetTokenId: string, username: string, limit = 2): BreadcrumbRecord[] {
  return db
    .select(RECORD_COLUMNS)
    .from(breadcrumbs)
    .where(and(eq(breadcrumbs.targetTokenId, targetTokenId), eq(breadcrumbs.usernameFolded, foldUsername(username)), SENSOR_KINDS_SQL))
    .orderBy(sql`${breadcrumbs.state} IN ('retired', 'orphaned', 'abandoned')`, desc(breadcrumbs.createdAt), desc(breadcrumbs.id))
    .limit(Math.max(1, Math.min(MAX_PASSWORD_CANDIDATES, Math.floor(limit))))
    .all();
}

/**
 * What the NTLM check is given for a slot no candidate fills, or whose
 * sealed password does not open: a verification is still run on it, and its
 * answer is never taken. Any value of a candidate's length does. For a slot
 * no row fills it is also opened, sealed as a row's password is (under a
 * row id no breadcrumb has), so that an empty slot costs what a full one
 * does: per sealer, made once.
 */
const PADDING_CANDIDATE = "p".repeat(24);
const PADDING_ROW = "brc_padding";
const sealedPadding = new WeakMap<Sealer, string>();
function openPadding(sealer: Sealer): void {
  let sealed = sealedPadding.get(sealer);
  if (sealed === undefined) {
    sealed = sealer.seal(PADDING_CANDIDATE, aadFor("breadcrumbs", "password", PADDING_ROW));
    sealedPadding.set(sealer, sealed);
  }
  sealer.open(sealed, aadFor("breadcrumbs", "password", PADDING_ROW));
}

/**
 * The breadcrumb whose password computes `capture`'s NTLM response, or
 * null. The candidates are the breadcrumbs with the capture's user name
 * (folded), under `key`, not marked unusable (a `password_unusable` row
 * never matches), not of a cloud kind (whose profile may share the name and
 * whose password is in no file), in any state: those planted for `targetTokenId` first,
 * then those not in a final state (FINAL_STATES), so retired ones sharing
 * the name cannot push a live one out, then the newest; at most
 * MAX_PASSWORD_CANDIDATES. Each one's password is
 * opened here and handed to `verify` (ntlm-verify.ts, verifyNtlmResponse),
 * and goes no further: the answer is a BreadcrumbRecord, without it.
 *
 * Constant in shape: when the user name could be a breadcrumb's
 * (BREADCRUMB_USERNAME, folded), MAX_PASSWORD_CANDIDATES slots are opened
 * and verified, a slot no candidate fills on PADDING_CANDIDATE (opened
 * too), a password that does not open on it as well, and the loop runs on
 * after a match; so the time it takes says little of whether, or how many,
 * breadcrumbs hold the name (measured: about 0.30 ms against 0.29 ms; what
 * is left is reading up to 16 index entries). A name no breadcrumb can hold
 * runs nothing. A password that does not open is named to `warn` by row id
 * (no value) and skipped; another error throws. The id of every row whose
 * password was opened and verified is added to `checked`, when given: the
 * rows the response was compared with.
 */
export function findBreadcrumbByNtlmResponse<C extends { user: string }>(
  db: DbOrTx,
  sealer: Sealer,
  key: BreadcrumbKey,
  capture: C,
  targetTokenId: string,
  verify: (capture: C, password: string) => boolean,
  warn: (message: string) => void,
  checked?: Set<string>,
): BreadcrumbRecord | null {
  const folded = foldUsername(capture.user);
  if (!BREADCRUMB_USERNAME.test(folded)) return null;
  // Two columns: what a row costs to read does not grow with the record;
  // the matching one is read whole after the loop.
  const rows = db
    .select({ id: breadcrumbs.id, sealed: breadcrumbs.password })
    .from(breadcrumbs)
    .where(
      and(
        eq(breadcrumbs.usernameFolded, folded),
        eq(breadcrumbs.hmacKeyId, key.id),
        isNull(breadcrumbs.passwordUnusable),
        SENSOR_KINDS_SQL,
      ),
    )
    .orderBy(
      sql`${breadcrumbs.targetTokenId} = ${targetTokenId} DESC`,
      sql`${breadcrumbs.state} IN ('retired', 'orphaned', 'abandoned')`,
      desc(breadcrumbs.createdAt),
      desc(breadcrumbs.id),
    )
    .limit(MAX_PASSWORD_CANDIDATES)
    .all();
  let found: string | null = null;
  for (let slot = 0; slot < MAX_PASSWORD_CANDIDATES; slot++) {
    const row = rows[slot];
    let candidate: string | null = null;
    if (row === undefined) {
      openPadding(sealer);
    } else {
      try {
        candidate = sealer.open(row.sealed, aadFor("breadcrumbs", "password", row.id));
      } catch (err) {
        if (!(err instanceof SealError)) throw err;
        warn(`breadcrumb ${row.id}: its sealed password does not open; left out of an NTLM check`);
      }
    }
    const verified = verify(capture, candidate ?? PADDING_CANDIDATE);
    if (candidate !== null && row !== undefined) checked?.add(row.id);
    if (verified && candidate !== null && row !== undefined && found === null) found = row.id;
  }
  return found === null ? null : getBreadcrumb(db, found);
}

/**
 * Whether breadcrumb `id`'s password was compared by findBreadcrumbByPassword
 * under `key`: its HMAC is under that key and it is not marked unusable.
 * Says nothing of the password; for attribution's account of its check.
 */
export function breadcrumbPasswordComparable(db: DbOrTx, key: BreadcrumbKey, id: string): boolean {
  return (
    db
      .select({ id: breadcrumbs.id })
      .from(breadcrumbs)
      .where(and(eq(breadcrumbs.id, id), eq(breadcrumbs.hmacKeyId, key.id), isNull(breadcrumbs.passwordUnusable)))
      .get() !== undefined
  );
}
