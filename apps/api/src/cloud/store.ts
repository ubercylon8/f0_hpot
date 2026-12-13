/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { and, eq, isNotNull, sql } from "drizzle-orm";
import { sqliteTable, text } from "drizzle-orm/sqlite-core";
import {
  awsArmSchema,
  azureArmSchema,
  cloudProviderSchema,
  tokenIdSchema,
  type AwsArm,
  type AzureArm,
  type CloudDecoyStatus,
  type CloudProvider,
} from "@f0/deception-shared";
import { renderAwsCredentials, renderAzureCredentials, type CloudNames } from "@f0/deception-tokens-core";
import type { DbOrTx } from "../alerts/outbox.js";
import { cloudBreadcrumbIds, cloudTokenBacked } from "../breadcrumbs/store.js";
import { cloudNames, newSeed } from "../breadcrumbs/wording.js";
import { secretEquals } from "../secret-compare.js";
import { aadFor, SealError, type Sealer } from "../sealing.js";

/**
 * The cloud decoys: for each `aws_keys` or `azure_config` token, the secret
 * its cloud presents with each event (the ingest secret) and the key the
 * operator pasted back after applying its module. The table is defined here
 * and not exported (and a test holds every other API source to never naming
 * it), so this module is the only code that can read or write either secret.
 *
 * - Both secrets are sealed at rest when a master key is set
 *   (`cloud_decoys.ingest_secret:<token id>`, `cloud_decoys.key_secret:<token
 *   id>`, SEALED_COLUMNS); without one they are stored in clear, like every
 *   other sealed column, and the first start with a key seals them.
 * - The ingest secret is drawn here, never given: 32 bytes from the CSPRNG,
 *   base64url (43 characters of `A-Z a-z 0-9 _ -`, which the module
 *   renderers place in a header and a URL path segment).
 * - The key is checked by its shape alone (awsArmSchema, azureArmSchema):
 *   nothing here, or anywhere in the API, contacts a cloud provider.
 * - Every reader but three returns no secret. cloudModuleInput opens the
 *   ingest secret; its one caller is the module download. cloudCredentialsFile
 *   opens the key and renders the credentials file; its callers are the
 *   credentials download, the decoy files and the breadcrumb plant.
 *   cloudKeySecretForReveal opens the key and returns its secret; its one
 *   caller is the breadcrumb reveal. A test holds each to those callers.
 *   cloudSecretVerdict opens the ingest secret
 *   too, to compare a presented one with it in constant time, and returns
 *   only the verdict; its one caller is ingest (routes/tokens.ts).
 * - Ingest also keeps here the provider's identity of each verified event
 *   (cloud_event_keys: a digest, no secret), so that a cloud's second
 *   delivery of one event records nothing.
 * - Every check and the write it decides are synchronous, with no `await`
 *   between them.
 *
 * Nothing here logs, audits or throws a secret: messages name the token
 * and the field, never a value.
 */

/**
 * The table (DDL in db/index.ts, migrate). Defined here and not exported,
 * and not in db/schema.ts, so it is not in the schema drizzle's relational
 * `db.query` is built from: no other module can name it.
 *
 * No foreign key: the token's hard delete removes the row in its own
 * transaction (deleteCloudDecoy).
 *
 * - `seed`: 16 random bytes, hex; draws the decoy's names (cloudNames),
 *   never a secret.
 * - `ingest_secret`: sealed (see above).
 * - `key_id`: the armed key's id (AWS access key id, Azure client id), shown
 *   in the token's status; `key_secret`, sealed; `tenant_id` (Azure only);
 *   `armed_at`. All four null until the decoy is armed.
 * - `arm_nonce`: 16 random bytes, hex, drawn at each arming (never from the
 *   key): part of the credentials file's version (cloudFileVersion). Null
 *   in a row armed before it existed.
 * - `served_nonce`: the arm nonce (empty for a row armed before nonces) of
 *   the key last carried to an agent in a sensor's decoy file
 *   (noteCloudKeyServed). While it is the current arm nonce the key was
 *   served, and no breadcrumb may carry it (cloudKeyServed): one key, one
 *   place, for good. Null: never served (also a row from before it).
 */
const cloudDecoys = sqliteTable("cloud_decoys", {
  tokenId: text("token_id").primaryKey(),
  provider: text("provider").notNull(),
  seed: text("seed").notNull(),
  ingestSecret: text("ingest_secret").notNull(),
  keyId: text("key_id"),
  keySecret: text("key_secret"),
  tenantId: text("tenant_id"),
  armedAt: text("armed_at"),
  createdAt: text("created_at").notNull(),
  armNonce: text("arm_nonce"),
  servedNonce: text("served_nonce"),
});

const ingestAad = (tokenId: string) => aadFor("cloud_decoys", "ingest_secret", tokenId);
const keyAad = (tokenId: string) => aadFor("cloud_decoys", "key_secret", tokenId);

/** A stored provider, checked: a row of another value is not one this code wrote. */
function providerOf(stored: string): CloudProvider {
  const parsed = cloudProviderSchema.safeParse(stored);
  if (!parsed.success) throw new Error("a cloud decoy row names no known provider");
  return parsed.data;
}

// ---------------------------------------------------------------------------
// Creating

/**
 * The token's decoy row, made on first use with a fresh seed and ingest
 * secret (sealed). Idempotent: a row already there is left as it is, so its
 * secret never changes. Throws when the token id is not one, or when the
 * row there is of the other provider.
 */
export function ensureCloudDecoy(db: DbOrTx, sealer: Sealer, tokenId: string, provider: CloudProvider, now: Date): void {
  if (!tokenIdSchema.safeParse(tokenId).success) throw new Error("a cloud decoy's token id is not a token id");
  const checked = providerOf(provider);
  db.insert(cloudDecoys)
    .values({
      tokenId,
      provider: checked,
      seed: newSeed(),
      ingestSecret: sealer.seal(randomBytes(32).toString("base64url"), ingestAad(tokenId)),
      createdAt: now.toISOString(),
    })
    .onConflictDoNothing({ target: cloudDecoys.tokenId })
    .run();
  const stored = db.select({ provider: cloudDecoys.provider }).from(cloudDecoys).where(eq(cloudDecoys.tokenId, tokenId)).get();
  if (stored === undefined) throw new Error("unreachable: the cloud decoy just stored is not there");
  if (stored.provider !== checked) throw new Error("this token's cloud decoy is of the other provider");
}

// ---------------------------------------------------------------------------
// Reading (no secret)

/** The columns a status is made of: no secret. */
const STATUS_COLUMNS = {
  tokenId: cloudDecoys.tokenId,
  provider: cloudDecoys.provider,
  keyId: cloudDecoys.keyId,
  armedAt: cloudDecoys.armedAt,
};

function toStatus(row: { provider: string; keyId: string | null; armedAt: string | null }, breadcrumbId: string | null): CloudDecoyStatus {
  const armed = row.keyId !== null && row.armedAt !== null;
  return {
    provider: providerOf(row.provider),
    state: armed ? "armed" : "not_armed",
    keyId: armed ? row.keyId : null,
    armedAt: armed ? row.armedAt : null,
    // The breadcrumb that holds the token (breadcrumbs/store.ts, in any state but released), if one does.
    breadcrumbId,
  };
}

/** The token's decoy as the API answers it, or null when it has none yet. No secret. */
export function cloudStatus(db: DbOrTx, tokenId: string): CloudDecoyStatus | null {
  const row = db.select(STATUS_COLUMNS).from(cloudDecoys).where(eq(cloudDecoys.tokenId, tokenId)).get();
  return row === undefined ? null : toStatus(row, cloudBreadcrumbIds(db, [tokenId]).get(tokenId) ?? null);
}

/** Every decoy's status by token id, in one query (the token list). No secret. */
export function cloudStatuses(db: DbOrTx): Map<string, CloudDecoyStatus> {
  const carried = cloudBreadcrumbIds(db);
  return new Map(
    db
      .select(STATUS_COLUMNS)
      .from(cloudDecoys)
      .all()
      .map((row) => [row.tokenId, toStatus(row, carried.get(row.tokenId) ?? null)]),
  );
}

/** The tokens whose decoy has a key armed, in one query (the coverage view). No secret. */
export function armedCloudTokenIds(db: DbOrTx): Set<string> {
  return new Set(
    db
      .select({ tokenId: cloudDecoys.tokenId })
      .from(cloudDecoys)
      .where(and(isNotNull(cloudDecoys.keyId), isNotNull(cloudDecoys.armedAt)))
      .all()
      .map((row) => row.tokenId),
  );
}

// ---------------------------------------------------------------------------
// Arming

/**
 * Store the key pasted back for the token's decoy, sealed, replacing any
 * key armed before: `armed`. `key_in_use` (nothing written) when a
 * breadcrumb, in any state, holds the token (cloudTokenBacked: not one
 * released, whose file was never written). The
 * key must have the shape of the row's provider (checked again here); a
 * key of another shape, or a token
 * without a row (ensureCloudDecoy first), throws, naming no value.
 */
export function armCloudDecoy(db: DbOrTx, sealer: Sealer, tokenId: string, key: AwsArm | AzureArm, now: Date): "armed" | "key_in_use" {
  const row = db.select({ provider: cloudDecoys.provider }).from(cloudDecoys).where(eq(cloudDecoys.tokenId, tokenId)).get();
  if (row === undefined) throw new Error("no cloud decoy for this token");
  let fields: { keyId: string; secret: string; tenantId: string | null };
  if (providerOf(row.provider) === "aws") {
    const parsed = awsArmSchema.safeParse(key);
    if (!parsed.success) throw new Error("not an AWS access key of the expected shape");
    fields = { keyId: parsed.data.accessKeyId, secret: parsed.data.secretAccessKey, tenantId: null };
  } else {
    const parsed = azureArmSchema.safeParse(key);
    if (!parsed.success) throw new Error("not an Azure service principal of the expected shape");
    fields = { keyId: parsed.data.clientId, secret: parsed.data.clientSecret, tenantId: parsed.data.tenantId };
  }
  if (cloudTokenBacked(db, tokenId)) return "key_in_use";
  const armNonce = randomBytes(16).toString("hex");
  db.update(cloudDecoys)
    .set({
      keyId: fields.keyId,
      keySecret: sealer.seal(fields.secret, keyAad(tokenId)),
      tenantId: fields.tenantId,
      armedAt: now.toISOString(),
      armNonce,
      // A key served as a decoy file stays held when the same key (id and
      // secret) is armed again: only a new key frees the token.
      ...(sameKeyServed(db, sealer, tokenId, fields) ? { servedNonce: armNonce } : {}),
    })
    .where(eq(cloudDecoys.tokenId, tokenId))
    .run();
  return "armed";
}

/**
 * Whether the key armed now on the token was served (cloudKeyServed) and
 * is the key `fields` names: the same key id and the same secret. A stored
 * secret that does not open is taken as the same (the key stays held).
 */
function sameKeyServed(db: DbOrTx, sealer: Sealer, tokenId: string, fields: { keyId: string; secret: string }): boolean {
  if (!cloudKeyServed(db, tokenId)) return false;
  const row = db
    .select({ keyId: cloudDecoys.keyId, keySecret: cloudDecoys.keySecret })
    .from(cloudDecoys)
    .where(eq(cloudDecoys.tokenId, tokenId))
    .get();
  if (row === undefined || row.keyId !== fields.keyId || row.keySecret === null) return false;
  try {
    return secretEquals(sealer.open(row.keySecret, keyAad(tokenId)), fields.secret);
  } catch (err) {
    if (err instanceof SealError) return true;
    throw err;
  }
}

/**
 * A sensor's decoy file carries the token's armed key to an agent now (the
 * heartbeat answer has its bytes): the arm nonce of that key is recorded
 * (`served_nonce`). Call it in the same synchronous step as the file is
 * rendered, so the nonce is that of the key in it.
 */
export function noteCloudKeyServed(db: DbOrTx, tokenId: string): void {
  db.update(cloudDecoys)
    .set({ servedNonce: sql`coalesce(${cloudDecoys.armNonce}, '')` })
    .where(and(eq(cloudDecoys.tokenId, tokenId), isNotNull(cloudDecoys.keyId)))
    .run();
}

/**
 * Whether the key armed now on the token was ever carried to an agent in a
 * sensor's decoy file: it may have been taken from there, so no breadcrumb
 * may carry it (routes/breadcrumbs.ts). Only arming a new key ends it.
 */
export function cloudKeyServed(db: DbOrTx, tokenId: string): boolean {
  const row = db
    .select({ armNonce: cloudDecoys.armNonce, servedNonce: cloudDecoys.servedNonce, keyId: cloudDecoys.keyId })
    .from(cloudDecoys)
    .where(eq(cloudDecoys.tokenId, tokenId))
    .get();
  return row !== undefined && row.keyId !== null && row.servedNonce !== null && row.servedNonce === (row.armNonce ?? "");
}

// ---------------------------------------------------------------------------
// Opening a secret (callers held by a test)

/**
 * What the module download renders the token's module from: the ingest
 * secret, opened, and the decoy's names. Null when the token has no row.
 * Throws SealError when the stored secret does not open. One caller: the
 * module download (routes/cloud.ts).
 */
export function cloudModuleInput(db: DbOrTx, sealer: Sealer, tokenId: string): { ingestSecret: string; names: CloudNames } | null {
  const row = db
    .select({ provider: cloudDecoys.provider, seed: cloudDecoys.seed, ingestSecret: cloudDecoys.ingestSecret })
    .from(cloudDecoys)
    .where(eq(cloudDecoys.tokenId, tokenId))
    .get();
  if (row === undefined) return null;
  return {
    ingestSecret: sealer.open(row.ingestSecret, ingestAad(tokenId)),
    names: cloudNames(row.seed, providerOf(row.provider)),
  };
}

/** How a credentials file is written; every field has a default. */
export interface CloudCredentialsOptions {
  /** Line ending: `\n` (default), or `\r\n` for a Windows host. */
  eol?: "\n" | "\r\n";
  /** AWS: the profile (section) name; default the decoy's drawn profile. */
  profile?: string;
  /** AWS: whether a `region` line names the region the module watches (default true). */
  region?: boolean;
  /** Azure: `env` (default), the three variables the SDKs read, or `json`, as `az ad sp create-for-rbac` prints. */
  form?: "env" | "json";
}

/**
 * The armed key's credentials file, opened and rendered, with the name it
 * is usually given: AWS `credentials`; Azure `.env` or
 * `azure-credentials.json`. Null when the token has no row or is not armed.
 * Throws SealError when the stored key does not open, and the renderer's
 * Error for a profile it refuses. Callers: the credentials download
 * (routes/cloud.ts), the decoy files and the breadcrumb plant.
 */
export function cloudCredentialsFile(
  db: DbOrTx,
  sealer: Sealer,
  tokenId: string,
  opts: CloudCredentialsOptions,
): { filename: string; body: string } | null {
  const row = db
    .select({
      provider: cloudDecoys.provider,
      seed: cloudDecoys.seed,
      keyId: cloudDecoys.keyId,
      keySecret: cloudDecoys.keySecret,
      tenantId: cloudDecoys.tenantId,
      armedAt: cloudDecoys.armedAt,
    })
    .from(cloudDecoys)
    .where(eq(cloudDecoys.tokenId, tokenId))
    .get();
  if (row === undefined || row.keyId === null || row.keySecret === null || row.armedAt === null) return null;
  const provider = providerOf(row.provider);
  const names = cloudNames(row.seed, provider);
  const eol = opts.eol ?? "\n";
  const secret = sealer.open(row.keySecret, keyAad(tokenId));
  if (provider === "aws") {
    return {
      filename: "credentials",
      body: renderAwsCredentials({
        profile: opts.profile ?? names.profile,
        accessKeyId: row.keyId,
        secretAccessKey: secret,
        region: opts.region === false ? null : names.region,
        eol,
      }),
    };
  }
  if (row.tenantId === null) return null;
  const form = opts.form ?? "env";
  return {
    filename: form === "json" ? "azure-credentials.json" : ".env",
    body: renderAzureCredentials({
      form,
      displayName: names.identity,
      tenantId: row.tenantId,
      clientId: row.keyId,
      clientSecret: secret,
      eol,
    }),
  };
}

// ---------------------------------------------------------------------------
// Removing

/** Remove the token's decoy and both its secrets; run in the token's hard-delete transaction. */
export function deleteCloudDecoy(tx: DbOrTx, tokenId: string): void {
  tx.delete(cloudDecoys).where(eq(cloudDecoys.tokenId, tokenId)).run();
}

// ---------------------------------------------------------------------------
// Ingest (Task 5)

/** Tokens whose ingest secret did not open, logged once each while the process runs. */
const unreadableLogged = new Set<string>();
const MAX_UNREADABLE_LOGGED = 1000;

/**
 * Whether the secret a cloud event presented is the token's ingest secret:
 * `matched`, `wrong` (one was presented and it is not), or `absent` (none:
 * `presented` is not a non-empty string). Compares inside the store; the
 * token's secret never leaves it. One caller: ingest (routes/tokens.ts), and
 * only for the gateway's own principal.
 *
 * secretEquals compares the SHA-256 digests of both sides, so the time does
 * not depend on where they differ or on the stored secret's length. A token
 * without a row (its module never fetched: no secret was drawn) and a row
 * whose secret does not open are `wrong`, after the same comparison against
 * a fresh random value, so neither answers faster than a real mismatch. The
 * second is logged once per token, by its id, never a value.
 */
export function cloudSecretVerdict(
  db: DbOrTx,
  sealer: Sealer,
  tokenId: string,
  presented: unknown,
  log: { warn(message: string): void } = console,
): "matched" | "wrong" | "absent" {
  if (typeof presented !== "string" || presented.length === 0) return "absent";
  const row = db.select({ ingestSecret: cloudDecoys.ingestSecret }).from(cloudDecoys).where(eq(cloudDecoys.tokenId, tokenId)).get();
  let stored: string | null = null;
  if (row !== undefined) {
    try {
      stored = sealer.open(row.ingestSecret, ingestAad(tokenId));
    } catch (err) {
      if (!(err instanceof SealError)) throw err;
      if (!unreadableLogged.has(tokenId)) {
        if (unreadableLogged.size >= MAX_UNREADABLE_LOGGED) unreadableLogged.clear();
        unreadableLogged.add(tokenId);
        log.warn(`cloud decoy ${tokenId}: its ingest secret does not open; every secret presented for it is counted wrong`);
      }
    }
  }
  if (stored === null) {
    secretEquals(presented, randomBytes(32).toString("base64url"));
    return "wrong";
  }
  return secretEquals(presented, stored) ? "matched" : "wrong";
}

/**
 * The verified cloud events recorded, by the provider's own identity of
 * each (cloudEventIdentity in cloud/ingest.ts, a SHA-256 hex digest): one
 * row per `key_used` incident that had one. No secret. The row goes with
 * its incident (foreign key, ON DELETE CASCADE: retention, a token's hard
 * delete); the unique index on (token_id, event_key) is the lookup.
 */
const cloudEventKeys = sqliteTable("cloud_event_keys", {
  incidentId: text("incident_id").primaryKey(),
  tokenId: text("token_id").notNull(),
  eventKey: text("event_key").notNull(),
});

/**
 * The incident already recorded for this verified event on this token, or
 * null. Call it in the transaction that records the incident, before it.
 */
export function cloudEventRecorded(tx: DbOrTx, tokenId: string, eventKey: string): string | null {
  const row = tx
    .select({ incidentId: cloudEventKeys.incidentId })
    .from(cloudEventKeys)
    .where(and(eq(cloudEventKeys.tokenId, tokenId), eq(cloudEventKeys.eventKey, eventKey)))
    .get();
  return row?.incidentId ?? null;
}

/** Record a verified event's identity for its incident; in the incident's transaction, after the incident row. */
export function recordCloudEvent(tx: DbOrTx, tokenId: string, eventKey: string, incidentId: string): void {
  tx.insert(cloudEventKeys).values({ incidentId, tokenId, eventKey }).run();
}

// ---------------------------------------------------------------------------
// Decoy files (Task 6)

/**
 * The version of the token's credentials file: the time it was armed, the
 * armed key's id and the arming's random nonce (`<armed_at> <key id>
 * <nonce>`; a row armed before the nonce existed has none), or null when
 * the token has no row or is not armed. It names no secret and is derived
 * from none; each arming gives a new one, even two in one millisecond with
 * one key id.
 * The decoy files key the hash they keep for the file by it (decoy-files.ts),
 * so a re-armed key is measured and served again.
 */
export function cloudFileVersion(db: DbOrTx, tokenId: string): string | null {
  const row = db
    .select({ keyId: cloudDecoys.keyId, armedAt: cloudDecoys.armedAt, armNonce: cloudDecoys.armNonce })
    .from(cloudDecoys)
    .where(eq(cloudDecoys.tokenId, tokenId))
    .get();
  if (row === undefined || row.keyId === null || row.armedAt === null) return null;
  return row.armNonce === null ? `${row.armedAt} ${row.keyId}` : `${row.armedAt} ${row.keyId} ${row.armNonce}`;
}

// ---------------------------------------------------------------------------
// The breadcrumb reveal (Task 7)

/**
 * The armed key's secret (the AWS secret access key, the Azure client
 * secret), opened: what an `aws_profile` or `azure_profile` breadcrumb
 * carries. Null when the token has no row (its token was deleted, its
 * secrets with it) or is not armed. Throws SealError when the stored key
 * does not open. One caller: the breadcrumb reveal (routes/breadcrumbs.ts),
 * behind `credentials:reveal`, limited and audited there.
 */
export function cloudKeySecretForReveal(db: DbOrTx, sealer: Sealer, tokenId: string): string | null {
  const row = db
    .select({ keySecret: cloudDecoys.keySecret, armedAt: cloudDecoys.armedAt })
    .from(cloudDecoys)
    .where(eq(cloudDecoys.tokenId, tokenId))
    .get();
  if (row === undefined || row.keySecret === null || row.armedAt === null) return null;
  return sealer.open(row.keySecret, keyAad(tokenId));
}
