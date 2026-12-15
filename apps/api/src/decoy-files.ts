// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { createHash } from "node:crypto";
import { and, eq, inArray, sql } from "drizzle-orm";
import {
  DECOY_FILE_LIMITS,
  decoyFileNameSchema,
  decoyFileSchema,
  type DecoyFile,
  type DeliveredDecoyFile,
  type UndeliveredFile,
  type UndeliveredReason,
} from "@f0/deception-shared";
import { getTokenType, isCloudTokenType } from "@f0/deception-tokens-core";
import type { DbOrTx } from "./alerts/outbox.js";
import { cloudCredentialsFile, cloudFileVersion, noteCloudKeyServed } from "./cloud/store.js";
import type { Db } from "./db/index.js";
import { agentGroupSensors, agentSensors, tokenFiles, tokens } from "./db/schema.js";
import { SealError, type Sealer } from "./sealing.js";

/**
 * The decoy files a sensor serves (an SMB share, the SSH shell): stored as
 * configured, a token's file by reference (`token_id`), and rendered to
 * its bytes only in the heartbeat that delivers it to the agent.
 *
 * A cloud token's file (aws_keys, azure_config) is its armed key's
 * credentials file, rendered from the sealed cloud store at each delivery
 * (cloudCredentialsFile, with the decoy's default profile), never a
 * token_files row; one that is not armed is left out as `not_armed`.
 */

/**
 * What a token gives a decoy file, looked up once: why it cannot, or its
 * type, the version and size of its file to plant. The version is the
 * token_files row id, or for a cloud token its cloudFileVersion (the
 * arming's time and key id: no secret).
 */
type TokenFacts = { reason: UndeliveredReason; status?: string } | { size: number; tokenType: string; version: string };

/**
 * Each token's facts, by token id, looked up once per sensor save,
 * heartbeat or listing (one map shared by every agent a listing shows):
 * many agents serving the same token files cost one lookup a token.
 */
export type DecoyMemo = Map<string, TokenFacts>;

/**
 * What is left of DECOY_FILE_LIMITS.maxAgentArtifactBytes; one per sensor
 * save, heartbeat or agent in a listing, shared by the agent's sensors,
 * and charged for every file entry. `memo` holds the tokens' facts.
 */
export interface DecoyBudget {
  remaining: number;
  memo: DecoyMemo;
}

export const decoyBudget = (memo: DecoyMemo = new Map()): DecoyBudget => ({
  remaining: DECOY_FILE_LIMITS.maxAgentArtifactBytes,
  memo,
});

const MAX_BYTES = DECOY_FILE_LIMITS.maxArtifactBytes;
const DAY_MS = 86_400_000;

/** The token_files index of a type's file to plant (TokenTypeDefinition.plantFileIndex). */
function plantIndex(tokenType: string): number {
  return getTokenType(tokenType as Parameters<typeof getTokenType>[0])?.plantFileIndex ?? 0;
}

/**
 * The SHA-256 (hex) and size in bytes of each token's file to plant, by
 * token id, with the version of the file they were computed from. A token
 * file is replaced (deleted and inserted under a new id), never updated in
 * place, so the row id marks the version: a token has one file to plant,
 * so the map holds at most one entry per token file. A cloud token's file
 * has no row: its version is cloudFileVersion, which each arming changes,
 * and `cloud` marks the entry. Neither the key nor the version holds a
 * secret. forgetDecoyHash drops a token's entry where its files are
 * deleted or replaced (routes/tokens.ts), and sweepDecoyHashes, at most
 * once a minute, any entry whose row (for a cloud token, whose token) is
 * gone by another path (a cascade, a future writer).
 */
const decoyHashes = new Map<string, { version: string; cloud: boolean; sha256: string; size: number }>();

/** Drops the hash kept for a token's file; called when the token's files are deleted or replaced. */
export function forgetDecoyHash(tokenId: string): void {
  decoyHashes.delete(tokenId);
}

const SWEEP_EVERY_MS = 60_000;
const SWEEP_CHUNK = 500;
let lastSweep = Number.NEGATIVE_INFINITY;

/**
 * Drops every kept hash whose token_files row no longer exists (for a cloud
 * token's file, whose token no longer exists), if the last sweep was a
 * minute or more before `nowMs` (or `force`). Reads ids only.
 */
export function sweepDecoyHashes(db: DbOrTx, nowMs: number, force = false): void {
  if ((!force && nowMs - lastSweep < SWEEP_EVERY_MS) || decoyHashes.size === 0) return;
  lastSweep = nowMs;
  const entries = [...decoyHashes.entries()];
  for (let i = 0; i < entries.length; i += SWEEP_CHUNK) {
    const chunk = entries.slice(i, i + SWEEP_CHUNK);
    const rowIds = chunk.flatMap(([, e]) => (e.cloud ? [] : [e.version]));
    const cloudIds = chunk.flatMap(([tokenId, e]) => (e.cloud ? [tokenId] : []));
    const liveRows = new Set(
      rowIds.length === 0
        ? []
        : db
            .select({ id: tokenFiles.id })
            .from(tokenFiles)
            .where(inArray(tokenFiles.id, rowIds))
            .all()
            .map((r) => r.id),
    );
    const liveTokens = new Set(
      cloudIds.length === 0
        ? []
        : db
            .select({ id: tokens.id })
            .from(tokens)
            .where(inArray(tokens.id, cloudIds))
            .all()
            .map((r) => r.id),
    );
    for (const [tokenId, e] of chunk) {
      if (!(e.cloud ? liveTokens.has(tokenId) : liveRows.has(e.version))) decoyHashes.delete(tokenId);
    }
  }
}

/** Drops every kept hash, as a start does (for tests). */
export function clearDecoyHashes(): void {
  decoyHashes.clear();
}

/** The most tokens one warm-up pass measures (DecoyHashWarmUp). */
export const DECOY_WARM_CHUNK = 50;

/**
 * The decoded bytes of file one warm-up pass reads before it stops: about
 * sixteen files at the 256 KiB limit, where 50 could be 12.5 MiB read,
 * decoded and hashed in one tick of the API's one thread.
 */
export const DECOY_WARM_BYTES = 4 << 20;

/**
 * Fills decoyHashes after a start, so that the first listing and the first
 * heartbeats do not read every decoy file's content between them: each
 * `pass` (a worker tick, scheduler.ts) measures the next tokens an agent's
 * sensor names as a decoy file (files[].token_id), as a listing would
 * (tokenFacts: a token with no file, or not active, is passed over), at
 * most DECOY_WARM_CHUNK of them and stopping once DECOY_WARM_BYTES of file
 * have been measured (at least one token a pass). The tokens are listed at
 * the first pass; one named later was measured when its sensors were
 * saved. Once every listed token has had its turn the warm-up is `done`
 * and never runs again. A token whose file changes meanwhile, or one it
 * has not reached, is measured on demand, as before. A pass that fails on
 * a token goes on with the rest and then throws the first error (the
 * scheduler logs it); the failed token is measured on demand. If the
 * tokens cannot be listed, that is logged once and the warm-up is done:
 * every token is then measured on demand, as before it existed.
 */
export class DecoyHashWarmUp {
  private queue: string[] | null = null;
  private next = 0;
  private finished = false;

  constructor(
    private readonly db: DbOrTx,
    private readonly sealer: Sealer,
    private readonly log: { error(obj: object, message: string): void },
  ) {}

  /** Every listed token has had its turn, or none could be listed: no pass is due again. */
  get done(): boolean {
    return this.finished;
  }

  pass(): void {
    if (this.finished) return;
    if (this.queue === null) {
      try {
        this.queue = namedDecoyTokens(this.db);
      } catch (err) {
        this.finished = true;
        this.log.error({ err }, "decoy hash warm-up: could not list the tokens sensors serve; each is measured when first asked for");
        return;
      }
    }
    const queue = this.queue;
    let failed: unknown = null;
    let tokensRead = 0;
    let bytesRead = 0;
    while (this.next < queue.length && tokensRead < DECOY_WARM_CHUNK && bytesRead < DECOY_WARM_BYTES) {
      const tokenId = queue[this.next++]!;
      tokensRead++;
      if (decoyHashes.has(tokenId)) continue;
      try {
        tokenFacts(this.db, this.sealer, tokenId);
      } catch (err) {
        failed ??= err;
      }
      bytesRead += decoyHashes.get(tokenId)?.size ?? 0;
    }
    if (this.next >= queue.length) {
      this.finished = true;
      this.queue = null;
    }
    if (failed !== null) throw failed;
  }
}

/** Every token an agent's sensor names as a decoy file, once each. A config SQLite cannot read as JSON names nothing. */
function namedDecoyTokens(db: DbOrTx): string[] {
  return db
    .all<{ id: string }>(
      // json_each is given NULL (no rows) for a config it cannot read, so
      // no row of it can fail the query, whatever order SQLite takes.
      sql`SELECT DISTINCT json_extract(f.value, '$.token_id') AS id
          FROM ${agentSensors},
            json_each(CASE WHEN json_valid(${agentSensors.config}) AND json_type(${agentSensors.config}, '$.files') = 'array'
              THEN ${agentSensors.config} END, '$.files') AS f
          WHERE f.type = 'object' AND json_type(f.value, '$.token_id') = 'text'
          ORDER BY id`,
    )
    .map((r) => r.id);
}

/** Whether a hash is kept for a token's file (for tests). */
export function hasCachedDecoyHash(tokenId: string): boolean {
  return decoyHashes.has(tokenId);
}

/** The version a token's kept hash was computed from, if one is kept (for tests). */
export function cachedDecoyVersion(tokenId: string): string | undefined {
  return decoyHashes.get(tokenId)?.version;
}

/**
 * The file a token of a type other than the two cloud types plants on a
 * host or a share: its token_files row at the type's plantFileIndex, its
 * data in standard padded base64; null when it has none. A cloud token's
 * rows hold its readme, never a key: its file is fileToPlant's.
 */
export function plantableFile(
  db: DbOrTx,
  tokenId: string,
  tokenType: string,
): { filename: string; contentType: string; data: string } | null {
  const row = db
    .select({ filename: tokenFiles.filename, contentType: tokenFiles.contentType, data: tokenFiles.data })
    .from(tokenFiles)
    .where(and(eq(tokenFiles.tokenId, tokenId), eq(tokenFiles.idx, plantIndex(tokenType))))
    .get();
  if (!row) return null;
  // Re-encoded: an uploaded image is stored as the operator sent it, which
  // may lack padding, and the agent decodes standard base64 only.
  return { filename: row.filename, contentType: row.contentType, data: Buffer.from(row.data, "base64").toString("base64") };
}

/** Cloud tokens whose key did not open, said once each while the process runs (bounded). */
const unopenedLogged = new Set<string>();
const MAX_UNOPENED_LOGGED = 1000;

/**
 * The bytes (standard padded base64) of the file a token plants as a decoy
 * file: a cloud token's armed credentials file, rendered from the sealed
 * store with its default profile (and, for AWS, the region line its module
 * watches); any other token's plantableFile. null when there is none, or
 * when a cloud token's key does not open (SealError): the file is left out
 * (`no_file`), and one warning names the token, once per token while the
 * process runs, never a secret or a sealed value.
 */
function fileToPlant(db: DbOrTx, sealer: Sealer, tokenId: string, tokenType: string): string | null {
  if (!isCloudTokenType(tokenType)) return plantableFile(db, tokenId, tokenType)?.data ?? null;
  try {
    const file = cloudCredentialsFile(db, sealer, tokenId, {});
    return file === null ? null : Buffer.from(file.body, "utf8").toString("base64");
  } catch (err) {
    if (!(err instanceof SealError)) throw err;
    if (!unopenedLogged.has(tokenId)) {
      if (unopenedLogged.size >= MAX_UNOPENED_LOGGED) unopenedLogged.clear();
      unopenedLogged.add(tokenId);
      // To the console, as the cloud store's own line for an ingest secret that does not open.
      console.warn(`cloud token ${tokenId}: its cloud key does not open; check the data key`);
    }
    return null;
  }
}

/**
 * Measures a token's file to plant (of version `version`, see TokenFacts):
 * its SHA-256 and size, kept in decoyHashes, so its content is read once
 * for as long as the version stands. null when it is gone.
 */
function measureFile(
  db: DbOrTx,
  sealer: Sealer,
  tokenId: string,
  tokenType: string,
  version: string,
): { sha256: string; size: number } | null {
  const known = decoyHashes.get(tokenId);
  if (known?.version === version) return known;
  const data = fileToPlant(db, sealer, tokenId, tokenType);
  if (data === null) return null;
  const bytes = Buffer.from(data, "base64");
  const measured = {
    version,
    cloud: isCloudTokenType(tokenType),
    sha256: createHash("sha256").update(bytes).digest("hex"),
    size: bytes.length,
  };
  decoyHashes.set(tokenId, measured);
  return measured;
}

/**
 * What token `tokenId` gives a decoy file (TokenFacts), in one query that
 * reads the length of its files, not their content; the size of the file
 * to plant is the one kept beside its hash, measured once (measureFile). A
 * cloud token takes one more query, for its version (no secret), and is
 * `not_armed` while it has none.
 */
function tokenFacts(db: DbOrTx, sealer: Sealer, tokenId: string): TokenFacts {
  const rows = db
    .select({
      status: tokens.status,
      type: tokens.type,
      rowId: tokenFiles.id,
      idx: tokenFiles.idx,
      length: sql<number | null>`octet_length(${tokenFiles.data})`,
    })
    .from(tokens)
    .leftJoin(tokenFiles, eq(tokenFiles.tokenId, tokens.id))
    .where(eq(tokens.id, tokenId))
    .all();
  const token = rows[0];
  if (!token) return { reason: "token_missing" };
  if (token.status !== "active") return { reason: "token_inactive", status: token.status };
  if (isCloudTokenType(token.type)) {
    const version = cloudFileVersion(db, tokenId);
    if (version === null) return { reason: "not_armed" };
    const measured = measureFile(db, sealer, tokenId, token.type, version);
    if (measured === null) return { reason: "no_file" };
    if (measured.size > MAX_BYTES) return { reason: "too_large" };
    return { size: measured.size, tokenType: token.type, version };
  }
  const index = plantIndex(token.type);
  const file = rows.find((r) => r.rowId !== null && r.idx === index);
  if (!file?.rowId) return { reason: "no_file" };
  // Four base64 characters hold three bytes: a file its stored length puts
  // past the limit is too large unread.
  if (Math.floor(((file.length ?? 0) * 3) / 4) - 2 > MAX_BYTES) return { reason: "too_large" };
  const measured = measureFile(db, sealer, tokenId, token.type, file.rowId);
  if (measured === null) return { reason: "no_file" };
  if (measured.size > MAX_BYTES) return { reason: "too_large" };
  return { size: measured.size, tokenType: token.type, version: file.rowId };
}

/**
 * Why token `tokenId` cannot give a decoy file, or its type and the size of
 * its file, which is then taken from `budget` (each file entry is charged,
 * however many name the token; its facts are looked up once in
 * budget.memo). Whether the token is bound to an agent does not matter:
 * the stored sensor configuration is what authorises the delivery, and a
 * binding would let the agent raise incidents on the token.
 */
function tokenFileCheck(db: DbOrTx, sealer: Sealer, tokenId: string, budget: DecoyBudget | undefined): TokenFacts {
  let facts = budget?.memo.get(tokenId);
  if (facts === undefined) {
    facts = tokenFacts(db, sealer, tokenId);
    budget?.memo.set(tokenId, facts);
  }
  if ("reason" in facts || budget === undefined) return facts;
  if (facts.size > budget.remaining) return { reason: "over_budget" };
  budget.remaining -= facts.size;
  return facts;
}

/** The end of a sentence that starts "token <id>", for a 400. */
function problemText(check: { reason: UndeliveredReason; status?: string }): string {
  switch (check.reason) {
    case "token_missing":
      return "not found";
    case "token_inactive":
      return `is ${check.status ?? "not active"}`;
    case "no_file":
      return "has no file to plant";
    case "too_large":
      return `is larger than ${MAX_BYTES} bytes`;
    case "over_budget":
      return `takes this agent's token files over ${DECOY_FILE_LIMITS.maxAgentArtifactBytes} bytes`;
    case "invalid":
      return "is not a valid file";
    case "agent_too_old":
      return "cannot reach an agent older than decoy files";
    case "not_armed":
      return "is a cloud decoy that is not armed";
  }
}

/**
 * The first reason a sensor's files cannot be saved, as a sentence for a
 * 400 (`sensor "smb" file "x.docx": token <id> is revoked`), or null. A
 * token file must name an active token that has a file to plant of at most
 * 256 KiB; with `budget`, the token files of all the agent's sensors
 * together stay within DECOY_FILE_LIMITS.maxAgentArtifactBytes. A cloud
 * token that is not armed yet is saved, and left out (`not_armed`) until it
 * is: it costs no budget meanwhile. Every value it names was checked by
 * decoyFileSchema, so none is large.
 */
export function decoyFilesError(
  tx: DbOrTx,
  sealer: Sealer,
  kind: string,
  files: DecoyFile[],
  budget?: DecoyBudget,
): string | null {
  for (const f of files) {
    if (!("token_id" in f)) continue;
    const check = tokenFileCheck(tx, sealer, f.token_id, budget);
    if (!("reason" in check) || check.reason === "not_armed") continue;
    return `sensor "${kind}" file "${f.name}": token ${f.token_id} ${problemText(check)}`;
  }
  return null;
}

/**
 * Whether any agent's sensor config, or any group's profile sensor (a
 * group without members included: a member it gains is given the file),
 * enabled or not, names `tokenId` as a decoy file (`files[].token_id`). One
 * key, one place: a cloud breadcrumb may not carry a token a sensor's file
 * does (routes/breadcrumbs.ts). Run it in the transaction of the write it
 * guards. A config SQLite cannot read as JSON names nothing.
 */
export function cloudTokenServed(tx: DbOrTx, tokenId: string): boolean {
  const names = (config: typeof agentSensors.config | typeof agentGroupSensors.config) =>
    sql`json_valid(${config}) AND json_type(${config}, '$.files') = 'array' AND EXISTS (SELECT 1 FROM json_each(${config}, '$.files') AS f WHERE f.type = 'object' AND json_extract(f.value, '$.token_id') = ${tokenId})`;
  return (
    tx.select({ id: agentSensors.id }).from(agentSensors).where(names(agentSensors.config)).limit(1).get() !== undefined ||
    tx.select({ id: agentGroupSensors.id }).from(agentGroupSensors).where(names(agentGroupSensors.config)).limit(1).get() !==
      undefined
  );
}

/** The decoy files a stored sensor config names (its object entries), as decoyFilesError reads them. */
export function storedDecoyFiles(config: unknown): DecoyFile[] {
  const files = typeof config === "object" && config !== null && !Array.isArray(config) ? (config as Record<string, unknown>)["files"] : undefined;
  return Array.isArray(files) ? (files.filter((f) => typeof f === "object" && f !== null && !Array.isArray(f)) as DecoyFile[]) : [];
}

/** An RFC 3339 time in whole seconds, as the agent and decoyFileSchema take it. */
const rfc3339Seconds = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

/**
 * Each file without `modified` gets `now` less 1 to 180 days and less up to
 * a day's seconds (32 bits of the hash, so any second of the day), both
 * from sha256(sensorTokenId + "\0" + name): stable for a sensor and a name,
 * different between files and between sensors. A file that has `modified`
 * keeps it, so a sensor set the console sends back as it loaded it keeps
 * its dates.
 */
export function stampModified(files: DecoyFile[], sensorTokenId: string, now: Date): DecoyFile[] {
  return files.map((f) => {
    if (f.modified !== undefined) return f;
    const sum = createHash("sha256").update(`${sensorTokenId}\0${f.name}`).digest();
    const days = 1 + (sum.readUInt32BE(0) % 180);
    const seconds = sum.readUInt32BE(4) % 86_400;
    return { ...f, modified: rfc3339Seconds(now.getTime() - days * DAY_MS - seconds * 1000) };
  });
}

type PlannedFile =
  | { name: string; modified: string; text: string }
  | { name: string; modified: string; tokenId: string; tokenType: string; version: string; size: number };

/**
 * Which of a stored config's files the agent is given, taking each token
 * file's size from `budget`, and which are left out and why. null when the
 * config has no `files` key. At most DECOY_FILE_LIMITS.maxFiles entries
 * are read; the rest are left out as invalid.
 */
function planFiles(
  db: DbOrTx,
  sealer: Sealer,
  config: Record<string, unknown>,
  budget: DecoyBudget,
): { planned: PlannedFile[]; undelivered: UndeliveredFile[] } | null {
  const stored = config["files"];
  if (stored === undefined) return null;
  const planned: PlannedFile[] = [];
  const undelivered: UndeliveredFile[] = [];
  const entries: unknown[] = Array.isArray(stored) ? stored : [stored];
  entries.forEach((entry, i) => {
    const parsed = i < DECOY_FILE_LIMITS.maxFiles && Array.isArray(stored) ? decoyFileSchema.safeParse(entry) : null;
    // One without modified was saved before files were stamped; stamping it
    // here would move its time at every heartbeat.
    if (!parsed?.success || parsed.data.modified === undefined) {
      const name = (entry as { name?: unknown } | null)?.name;
      undelivered.push({ name: decoyFileNameSchema.safeParse(name).success ? (name as string) : `#${i + 1}`, reason: "invalid" });
      return;
    }
    const f = parsed.data;
    const modified = parsed.data.modified;
    if ("text" in f) {
      planned.push({ name: f.name, modified, text: f.text });
      return;
    }
    const check = tokenFileCheck(db, sealer, f.token_id, budget);
    if ("reason" in check) undelivered.push({ name: f.name, reason: check.reason });
    else
      planned.push({
        name: f.name,
        modified,
        tokenId: f.token_id,
        tokenType: check.tokenType,
        version: check.version,
        size: check.size,
      });
  });
  return { planned, undelivered };
}

/**
 * A stored sensor config as the agent receives it: `files` rewritten to
 * deliveredDecoyFileSchema's form, an inline file as `{ name, modified,
 * text }` and a token file as `{ name, modified, artifact_of, sha256, data }`
 * (the bytes of fileToPlant and their SHA-256), and the files left out:
 * one whose token is gone or no longer active, is a cloud token not armed,
 * has no file, is over 256 KiB or over `budget` (shared by the agent's
 * sensors, in the order they were saved), or an entry that is not a valid
 * stored file. Every other key is
 * returned as stored. A token file whose hash is in `have` (the heartbeat's
 * decoy_have) goes without `data`; it still counts against the budget. A
 * file the agent does not hold also goes without `data` for now and is
 * listed in `owed`: the heartbeat adds the bytes of those that fit in its
 * answer (heartbeat-answer.ts). With no `have` (an agent of a release
 * before decoy files by hash, which cannot hold them) every token file goes
 * without `data` and is listed undelivered as `agent_too_old`: sending its
 * bytes on every beat, outside the answer's bound, was what decoy_have
 * ended.
 */
export function deliverSensorConfig(
  db: Db,
  sealer: Sealer,
  config: Record<string, unknown>,
  budget: DecoyBudget,
  have?: ReadonlySet<string>,
): { config: Record<string, unknown>; undelivered: UndeliveredFile[]; owed: OwedDecoyFile[] } {
  const plan = planFiles(db, sealer, config, budget);
  const owed: OwedDecoyFile[] = [];
  if (plan === null) return { config, undelivered: [], owed };
  const files: DeliveredDecoyFile[] = [];
  const undelivered = [...plan.undelivered];
  for (const p of plan.planned) {
    if ("text" in p) {
      files.push(p);
      continue;
    }
    // Measured when it was planned (tokenFacts), in the same synchronous
    // step, so still the version p.version.
    const measured = measureFile(db, sealer, p.tokenId, p.tokenType, p.version);
    if (measured === null) {
      undelivered.push({ name: p.name, reason: "no_file" });
      continue;
    }
    const file: DeliveredDecoyFile = { name: p.name, modified: p.modified, artifact_of: p.tokenId, sha256: measured.sha256 };
    files.push(file);
    if (have === undefined) {
      undelivered.push({ name: p.name, reason: "agent_too_old" });
      continue;
    }
    if (!have.has(measured.sha256)) {
      const { tokenId, tokenType } = p;
      // Read (a cloud key opened) only if it goes, in the same synchronous
      // step, so still the version p.version.
      owed.push({
        file,
        length: 4 * Math.ceil(measured.size / 3),
        load: () => {
          const data = fileToPlant(db, sealer, tokenId, tokenType);
          // The bytes go to the agent: a cloud key carried in them is served
          // (held from every breadcrumb until a new key is armed).
          if (data !== null && isCloudTokenType(tokenType)) noteCloudKeyServed(db, tokenId);
          return data;
        },
      });
    }
  }
  return { config: { ...config, files }, undelivered, owed };
}

/**
 * A token file the agent does not hold, delivered for now with its sha256
 * alone. `load` gives its bytes (base64, at most `length` characters) to set
 * on `file` when they fit in the heartbeat's answer; one left without them
 * is late, not undelivered: the agent asks again on its next heartbeat.
 */
export interface OwedDecoyFile {
  file: DeliveredDecoyFile;
  length: number;
  load: () => string | null;
}

/**
 * The files deliverSensorConfig would leave out, without reading any file's
 * content but to measure one not measured before. `tooOld`: the agent's
 * last heartbeat listed no decoy_have, so its token files are left out as
 * agent_too_old.
 */
export function undeliveredFiles(
  db: Db,
  sealer: Sealer,
  config: Record<string, unknown>,
  budget: DecoyBudget,
  tooOld = false,
): UndeliveredFile[] {
  const plan = planFiles(db, sealer, config, budget);
  if (plan === null) return [];
  if (!tooOld) return plan.undelivered;
  const old = plan.planned.filter((p) => !("text" in p)).map((p) => ({ name: p.name, reason: "agent_too_old" as const }));
  return [...plan.undelivered, ...old];
}
