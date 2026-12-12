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
import { getTokenType } from "@f0/deception-tokens-core";
import type { DbOrTx } from "./alerts/outbox.js";
import type { Db } from "./db/index.js";
import { tokenFiles, tokens } from "./db/schema.js";

/**
 * The decoy files a sensor serves (an SMB share, the SSH shell): stored as
 * configured, a token's file by reference (`token_id`), and rendered to
 * its bytes only in the heartbeat that delivers it to the agent.
 */

/**
 * What a token gives a decoy file, looked up once: why it cannot, or its
 * type and the id and size of its file to plant.
 */
type TokenFacts = { reason: UndeliveredReason; status?: string } | { size: number; tokenType: string; rowId: string };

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
 * token id, with the token_files row they were computed from. A token file
 * is replaced (deleted and inserted under a new id), never updated in
 * place, so the row id marks the version: a token has one file to plant,
 * so the map holds at most one entry per token file. forgetDecoyHash drops
 * a token's entry where its files are deleted or replaced
 * (routes/tokens.ts), and sweepDecoyHashes, at most once a minute, any
 * entry whose row is gone by another path (a cascade, a future writer).
 */
const decoyHashes = new Map<string, { rowId: string; sha256: string; size: number }>();

/** Drops the hash kept for a token's file; called when the token's files are deleted or replaced. */
export function forgetDecoyHash(tokenId: string): void {
  decoyHashes.delete(tokenId);
}

const SWEEP_EVERY_MS = 60_000;
const SWEEP_CHUNK = 500;
let lastSweep = Number.NEGATIVE_INFINITY;

/**
 * Drops every kept hash whose token_files row no longer exists, if the last
 * sweep was a minute or more before `nowMs` (or `force`). Reads row ids
 * only.
 */
export function sweepDecoyHashes(db: DbOrTx, nowMs: number, force = false): void {
  if ((!force && nowMs - lastSweep < SWEEP_EVERY_MS) || decoyHashes.size === 0) return;
  lastSweep = nowMs;
  const entries = [...decoyHashes.entries()];
  for (let i = 0; i < entries.length; i += SWEEP_CHUNK) {
    const chunk = entries.slice(i, i + SWEEP_CHUNK);
    const live = new Set(
      db
        .select({ id: tokenFiles.id })
        .from(tokenFiles)
        .where(inArray(tokenFiles.id, chunk.map(([, e]) => e.rowId)))
        .all()
        .map((r) => r.id),
    );
    for (const [tokenId, e] of chunk) if (!live.has(e.rowId)) decoyHashes.delete(tokenId);
  }
}

/** Whether a hash is kept for a token's file (for tests). */
export function hasCachedDecoyHash(tokenId: string): boolean {
  return decoyHashes.has(tokenId);
}

/**
 * The file a token plants on a host or a share: its token_files row at the
 * type's plantFileIndex (for aws_keys and azure_config the credentials, not
 * the readme), its data in standard padded base64; null when it has none.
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

/**
 * Measures a token's file to plant (row `rowId`): its SHA-256 and size,
 * kept in decoyHashes, so its content is read once for as long as the row
 * stands. null when the row is gone.
 */
function measureFile(db: DbOrTx, tokenId: string, tokenType: string, rowId: string): { sha256: string; size: number } | null {
  const known = decoyHashes.get(tokenId);
  if (known?.rowId === rowId) return known;
  const file = plantableFile(db, tokenId, tokenType);
  if (file === null) return null;
  const bytes = Buffer.from(file.data, "base64");
  const measured = { rowId, sha256: createHash("sha256").update(bytes).digest("hex"), size: bytes.length };
  decoyHashes.set(tokenId, measured);
  return measured;
}

/**
 * What token `tokenId` gives a decoy file (TokenFacts), in one query that
 * reads the length of its files, not their content; the size of the file
 * to plant is the one kept beside its hash, measured once (measureFile).
 */
function tokenFacts(db: DbOrTx, tokenId: string): TokenFacts {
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
  const index = plantIndex(token.type);
  const file = rows.find((r) => r.rowId !== null && r.idx === index);
  if (!file?.rowId) return { reason: "no_file" };
  // Four base64 characters hold three bytes: a file its stored length puts
  // past the limit is too large unread.
  if (Math.floor(((file.length ?? 0) * 3) / 4) - 2 > MAX_BYTES) return { reason: "too_large" };
  const measured = measureFile(db, tokenId, token.type, file.rowId);
  if (measured === null) return { reason: "no_file" };
  if (measured.size > MAX_BYTES) return { reason: "too_large" };
  return { size: measured.size, tokenType: token.type, rowId: file.rowId };
}

/**
 * Why token `tokenId` cannot give a decoy file, or its type and the size of
 * its file, which is then taken from `budget` (each file entry is charged,
 * however many name the token; its facts are looked up once in
 * budget.memo). Whether the token is bound to an agent does not matter:
 * the stored sensor configuration is what authorises the delivery, and a
 * binding would let the agent raise incidents on the token.
 */
function tokenFileCheck(db: DbOrTx, tokenId: string, budget: DecoyBudget | undefined): TokenFacts {
  let facts = budget?.memo.get(tokenId);
  if (facts === undefined) {
    facts = tokenFacts(db, tokenId);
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
 * together stay within DECOY_FILE_LIMITS.maxAgentArtifactBytes. Every value
 * it names was checked by decoyFileSchema, so none is large.
 */
export function decoyFilesError(
  tx: DbOrTx,
  kind: string,
  files: DecoyFile[],
  budget?: DecoyBudget,
): string | null {
  for (const f of files) {
    if (!("token_id" in f)) continue;
    const check = tokenFileCheck(tx, f.token_id, budget);
    if ("reason" in check) return `sensor "${kind}" file "${f.name}": token ${f.token_id} ${problemText(check)}`;
  }
  return null;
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
  | { name: string; modified: string; tokenId: string; tokenType: string; rowId: string; size: number };

/**
 * Which of a stored config's files the agent is given, taking each token
 * file's size from `budget`, and which are left out and why. null when the
 * config has no `files` key. At most DECOY_FILE_LIMITS.maxFiles entries
 * are read; the rest are left out as invalid.
 */
function planFiles(
  db: DbOrTx,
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
    const check = tokenFileCheck(db, f.token_id, budget);
    if ("reason" in check) undelivered.push({ name: f.name, reason: check.reason });
    else
      planned.push({
        name: f.name,
        modified,
        tokenId: f.token_id,
        tokenType: check.tokenType,
        rowId: check.rowId,
        size: check.size,
      });
  });
  return { planned, undelivered };
}

/**
 * A stored sensor config as the agent receives it: `files` rewritten to
 * deliveredDecoyFileSchema's form, an inline file as `{ name, modified,
 * text }` and a token file as `{ name, modified, artifact_of, sha256, data }`
 * (the bytes of plantableFile and their SHA-256), and the files left out:
 * one whose token is gone or no longer active, has no file, is over 256 KiB
 * or over `budget` (shared by the agent's sensors, in the order they were
 * saved), or an entry that is not a valid stored file. Every other key is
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
  config: Record<string, unknown>,
  budget: DecoyBudget,
  have?: ReadonlySet<string>,
): { config: Record<string, unknown>; undelivered: UndeliveredFile[]; owed: OwedDecoyFile[] } {
  const plan = planFiles(db, config, budget);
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
    // step, so still the row p.rowId.
    const measured = measureFile(db, p.tokenId, p.tokenType, p.rowId);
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
      // Read only if it goes, in the same synchronous step, so still the
      // row p.rowId.
      owed.push({ file, length: 4 * Math.ceil(measured.size / 3), load: () => plantableFile(db, tokenId, tokenType)?.data ?? null });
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
export function undeliveredFiles(db: Db, config: Record<string, unknown>, budget: DecoyBudget, tooOld = false): UndeliveredFile[] {
  const plan = planFiles(db, config, budget);
  if (plan === null) return [];
  if (!tooOld) return plan.undelivered;
  const old = plan.planned.filter((p) => !("text" in p)).map((p) => ({ name: p.name, reason: "agent_too_old" as const }));
  return [...plan.undelivered, ...old];
}
