// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { createHash } from "node:crypto";
import { and, eq, sql } from "drizzle-orm";
import { DECOY_FILE_LIMITS, decoyFileSchema, type DecoyFile, type DeliveredDecoyFile } from "@f0/deception-shared";
import { getTokenType } from "@f0/deception-tokens-core";
import type { DbOrTx } from "./alerts/outbox.js";
import type { Db } from "./db/index.js";
import { agentTokens, tokenFiles, tokens } from "./db/schema.js";

/**
 * The decoy files a sensor serves (an SMB share, the SSH shell): stored as
 * configured, a token's file by reference (`token_id`), and rendered to
 * its bytes only in the heartbeat that delivers it to the agent.
 */

/**
 * The most bytes of token files one agent is given in one heartbeat, all
 * its sensors together: one full sensor's worth (16 files of 256 KiB). With
 * the 1 MiB that a saved sensor set can take, this bounds the sensors in a
 * heartbeat's answer to under 7 MiB.
 */
export const DECOY_DELIVERY_MAX_BYTES = DECOY_FILE_LIMITS.maxFiles * DECOY_FILE_LIMITS.maxArtifactBytes;

/** What is left of DECOY_DELIVERY_MAX_BYTES; one per sensor save or heartbeat, shared by its sensors. */
export interface DecoyBudget {
  remaining: number;
}

export const decoyBudget = (): DecoyBudget => ({ remaining: DECOY_DELIVERY_MAX_BYTES });

const MAX_BYTES = DECOY_FILE_LIMITS.maxArtifactBytes;
const DAY_MS = 86_400_000;

/** The token_files index of a type's file to plant (TokenTypeDefinition.plantFileIndex). */
function plantIndex(tokenType: string): number {
  return getTokenType(tokenType as Parameters<typeof getTokenType>[0])?.plantFileIndex ?? 0;
}

/**
 * The size of a token's file to plant, read from the length of its stored
 * base64 without loading it; null when the token has none. An upper bound
 * when the stored value is not clean base64.
 */
function plantableSize(db: DbOrTx, tokenId: string, tokenType: string): number | null {
  const row = db
    .select({
      length: sql<number>`length(${tokenFiles.data})`,
      tail: sql<string>`substr(${tokenFiles.data}, -2)`,
    })
    .from(tokenFiles)
    .where(and(eq(tokenFiles.tokenId, tokenId), eq(tokenFiles.idx, plantIndex(tokenType))))
    .get();
  if (!row) return null;
  const padding = row.tail.endsWith("==") ? 2 : row.tail.endsWith("=") ? 1 : 0;
  return Math.max(0, Math.floor((row.length * 3) / 4) - padding);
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
 * Why token `tokenId` cannot give a decoy file (the end of a sentence that
 * starts "token <id>"), or the size of its file, which is then taken from
 * `budget`. With `agentId`, the token must also be bound to that agent.
 */
function tokenFileCheck(
  db: DbOrTx,
  tokenId: string,
  budget: DecoyBudget | undefined,
  agentId?: string,
): { problem: string } | { size: number; tokenType: string } {
  const token = db.select({ status: tokens.status, type: tokens.type }).from(tokens).where(eq(tokens.id, tokenId)).get();
  if (!token) return { problem: "not found" };
  if (token.status !== "active") return { problem: `is ${token.status}` };
  if (agentId !== undefined) {
    const bound = db
      .select({ tokenId: agentTokens.tokenId })
      .from(agentTokens)
      .where(and(eq(agentTokens.agentId, agentId), eq(agentTokens.tokenId, tokenId)))
      .get();
    if (!bound) return { problem: "is not bound to this agent" };
  }
  const size = plantableSize(db, tokenId, token.type);
  if (size === null) return { problem: "has no file to plant" };
  if (size > MAX_BYTES) return { problem: `is larger than ${MAX_BYTES} bytes` };
  if (budget !== undefined) {
    if (size > budget.remaining) {
      return { problem: `takes this agent's token files over ${DECOY_DELIVERY_MAX_BYTES} bytes` };
    }
    budget.remaining -= size;
  }
  return { size, tokenType: token.type };
}

/**
 * The first reason a sensor's files cannot be saved, as a sentence for a
 * 400 (`sensor "smb" file "x.docx": token <id> is revoked`), or null. A
 * token file must name an active token that has a file to plant of at most
 * 256 KiB; with `budget`, the token files of all the agent's sensors
 * together stay within DECOY_DELIVERY_MAX_BYTES. Every value it names was
 * checked by decoyFileSchema, so none is large.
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
    if ("problem" in check) return `sensor "${kind}" file "${f.name}": token ${f.token_id} ${check.problem}`;
  }
  return null;
}

/** An RFC 3339 time in whole seconds, as the agent and decoyFileSchema take it. */
const rfc3339Seconds = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

/**
 * Each file without `modified` gets `now` less 1 to 180 days and less up to
 * a day's seconds, both from sha256(sensorTokenId + "\0" + name): stable
 * for a sensor and a name, different between files and between sensors. A
 * file that has `modified` keeps it, so a sensor set the console sends
 * back as it loaded it keeps its dates.
 */
export function stampModified(files: DecoyFile[], sensorTokenId: string, now: Date): DecoyFile[] {
  return files.map((f) => {
    if (f.modified !== undefined) return f;
    const sum = createHash("sha256").update(`${sensorTokenId}\0${f.name}`).digest();
    const days = 1 + (sum.readUInt32BE(0) % 180);
    const seconds = sum.readUInt16BE(4) % 86_400;
    return { ...f, modified: rfc3339Seconds(now.getTime() - days * DAY_MS - seconds * 1000) };
  });
}

export interface DeliverOptions {
  /** The agent the heartbeat is from: a token file is delivered only for a token bound to it. */
  agentId: string;
  /** Shared by the sensors of one heartbeat. */
  budget: DecoyBudget;
  /** Told about each file left out; never given a file's content. */
  log: (message: string) => void;
}

/**
 * A stored sensor config as the agent receives it: `files` rewritten to
 * deliveredDecoyFileSchema's form, an inline file as `{ name, modified,
 * text }` and a token file as `{ name, modified, data, artifact_of }` (the
 * bytes of plantableFile). A file whose token is gone, no longer active, not
 * bound to the agent, without a file, over 256 KiB or over the heartbeat's
 * budget is left out and logged, as is an entry that is not a valid stored
 * file (one without `modified` was saved before it was stamped). Every other
 * key is returned as stored.
 */
export function deliverSensorConfig(
  db: Db,
  config: Record<string, unknown>,
  opts: DeliverOptions,
): Record<string, unknown> {
  const stored = config["files"];
  if (stored === undefined) return config;
  const entries: unknown[] = Array.isArray(stored) ? stored.slice(0, DECOY_FILE_LIMITS.maxFiles) : [];
  if (!Array.isArray(stored)) {
    opts.log("decoy files left out: not a list");
  } else if (stored.length > entries.length) {
    opts.log(`decoy files beyond the first ${DECOY_FILE_LIMITS.maxFiles} left out`);
  }
  const files: DeliveredDecoyFile[] = [];
  entries.forEach((entry, i) => {
    const parsed = decoyFileSchema.safeParse(entry);
    if (!parsed.success || parsed.data.modified === undefined) {
      opts.log(`decoy file ${i + 1} left out: not a valid stored file`);
      return;
    }
    const f = parsed.data;
    const modified = parsed.data.modified;
    if ("text" in f) {
      files.push({ name: f.name, modified, text: f.text });
      return;
    }
    const check = tokenFileCheck(db, f.token_id, opts.budget, opts.agentId);
    const file = "problem" in check ? null : plantableFile(db, f.token_id, check.tokenType);
    if (file === null) {
      const problem = "problem" in check ? check.problem : "has no file to plant";
      opts.log(`decoy file "${f.name}" left out: token ${f.token_id} ${problem}`);
      return;
    }
    files.push({ name: f.name, modified, data: file.data, artifact_of: f.token_id });
  });
  return { ...config, files };
}
