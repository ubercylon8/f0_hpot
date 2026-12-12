/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { eq } from "drizzle-orm";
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
import { cloudNames, newSeed } from "../breadcrumbs/wording.js";
import { aadFor, type Sealer } from "../sealing.js";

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
 * - Every reader but two returns no secret. cloudModuleInput opens the
 *   ingest secret; its one caller is the module download. cloudCredentialsFile
 *   opens the key and renders the credentials file; its callers are the
 *   credentials download, the decoy files and the breadcrumb plant. A test
 *   holds both to those callers.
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
});

const ingestAad = (tokenId: string) => aadFor("cloud_decoys", "ingest_secret", tokenId);
const keyAad = (tokenId: string) => aadFor("cloud_decoys", "key_secret", tokenId);

/** A stored provider, checked: a row of another value is not one this code wrote. */
function providerOf(stored: string): CloudProvider {
  const parsed = cloudProviderSchema.safeParse(stored);
  if (!parsed.success) throw new Error("a cloud decoy row names no known provider");
  return parsed.data;
}

/**
 * Whether a breadcrumb carries this token's key, so that it may not be
 * replaced. No breadcrumb can carry a cloud key while the plant route
 * refuses the cloud kinds, so this is false until the breadcrumb store
 * answers it (its cloudTokenBacked takes this one's place).
 */
function cloudTokenBacked(_db: DbOrTx, _tokenId: string): boolean {
  return false;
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

function toStatus(row: { provider: string; keyId: string | null; armedAt: string | null }): CloudDecoyStatus {
  const armed = row.keyId !== null && row.armedAt !== null;
  return {
    provider: providerOf(row.provider),
    state: armed ? "armed" : "not_armed",
    keyId: armed ? row.keyId : null,
    armedAt: armed ? row.armedAt : null,
    // The breadcrumb that carries the key: none can yet (see cloudTokenBacked).
    breadcrumbId: null,
  };
}

/** The token's decoy as the API answers it, or null when it has none yet. No secret. */
export function cloudStatus(db: DbOrTx, tokenId: string): CloudDecoyStatus | null {
  const row = db.select(STATUS_COLUMNS).from(cloudDecoys).where(eq(cloudDecoys.tokenId, tokenId)).get();
  return row === undefined ? null : toStatus(row);
}

/** Every decoy's status by token id, in one query (the token list). No secret. */
export function cloudStatuses(db: DbOrTx): Map<string, CloudDecoyStatus> {
  return new Map(db.select(STATUS_COLUMNS).from(cloudDecoys).all().map((row) => [row.tokenId, toStatus(row)]));
}

// ---------------------------------------------------------------------------
// Arming

/**
 * Store the key pasted back for the token's decoy, sealed, replacing any
 * key armed before: `armed`. `key_in_use` (nothing written) when a
 * breadcrumb carries the stored key. The key must have the shape of the
 * row's provider (checked again here); a key of another shape, or a token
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
  db.update(cloudDecoys)
    .set({
      keyId: fields.keyId,
      keySecret: sealer.seal(fields.secret, keyAad(tokenId)),
      tenantId: fields.tenantId,
      armedAt: now.toISOString(),
    })
    .where(eq(cloudDecoys.tokenId, tokenId))
    .run();
  return "armed";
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
