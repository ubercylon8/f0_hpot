// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * The sensor editor's model: which fields each kind shows, a row's state,
 * its issues under the shared schemas, and where the API's refusal of a
 * save belongs. No markup here; the editor is sensor-editor.tsx.
 */
import {
  DECOY_FILE_LIMITS,
  FILE_SERVING_SENSOR_KINDS,
  PERSONA_OS,
  WINLOG_MAX_ACCOUNTS,
  decoyFilesSchema,
  isDirectoryTokenType,
  sensorBannerSchema,
  sensorKindSchema,
  smbShareNameSchema,
  type DecoyFile,
  type SensorKind,
  type UndeliveredReason,
  undeliveredReasonSchema,
} from "@f0/deception-shared";
import { ApiError, type TokenListRow } from "../../api.js";
import { FILE_TOKEN_TYPES } from "@/lib/token-types";
import { useTokenPicker, type TokenListQueryInput, type TokenPick } from "@/lib/token-picker";
import {
  WINLOG_NO_TOKENS,
  WINLOG_ONE_PER_AGENT,
  WINLOG_REFUSAL_CODES,
  WINLOG_WINDOWS_ONLY,
  winlogOffered,
  winlogTooMany,
} from "@/lib/directory";

// token_id is deliberately absent here: every sensor needs one, and the API
// provisions it when a row arrives without one. It lives behind the per-row
// "token:" disclosure for the case where several sensors should share a token.
// The kinds are the shared list (what the API accepts and the agent runs);
// a kind added there and not here fails the build.
export type SensorField = "port" | "path" | "label" | "share" | "banner" | "tokens";
export const SENSOR_FIELDS: Record<SensorKind, readonly SensorField[]> = {
  ssh: ["port", "banner"],
  http_login: ["port"],
  smb: ["port", "share"],
  rdp: ["port"],
  planted_credential: ["path", "label"],
  file_watch: ["path", "label"],
  // The accounts it watches are a list of tokens (SensorRowState.tokens), not a field.
  winlog: ["tokens"],
};

/**
 * Sensor kinds that serve decoy files (the SMB share, the SSH shell's home
 * directory): the only ones the API takes `files` and `share` on.
 */
export const FILE_KINDS: ReadonlySet<string> = new Set(FILE_SERVING_SENSOR_KINDS);

// Server personas the agent ships: the shared PERSONA_OS, held to
// agent/internal/sensors/persona.go by a test on each side
// (packages/shared/test-vectors/personas.json).
export const SENSOR_PERSONAS: readonly string[] = Object.keys(PERSONA_OS);

/** Sensor kinds whose advertised server identity (persona, domain) is configurable. */
export const IDENTITY_KINDS = new Set(["smb", "rdp"]);

/**
 * Sensor kinds that take a host name: the identity kinds, and the SSH
 * sensor, whose shell shows it in its prompt, `hostname` and /etc/hostname.
 */
export const HOSTNAME_KINDS = new Set([...IDENTITY_KINDS, "ssh"]);

export function fieldsFor(kind: string): readonly SensorField[] {
  const known = sensorKindSchema.safeParse(kind);
  return known.success ? SENSOR_FIELDS[known.data] : ["port"];
}

/** Render a sensor's config for the read-only list. */
export function sensorSummary(config: Record<string, unknown>): string {
  const bits: string[] = [];
  if (config["port"] !== undefined && config["port"] !== null) bits.push(`port ${String(config["port"])}`);
  if (config["path"]) bits.push(String(config["path"]));
  const watched = config["tokens"];
  if (Array.isArray(watched)) bits.push(`${watched.length} account${watched.length === 1 ? "" : "s"}`);
  if (config["label"]) bits.push(`“${String(config["label"])}”`);
  if (typeof config["share"] === "string" && config["share"]) bits.push(`share ${config["share"]}`);
  const files = config["files"];
  if (Array.isArray(files) && files.length > 0) bits.push(`${files.length} file${files.length === 1 ? "" : "s"}`);
  return bits.join(" · ");
}

export interface SensorRowState {
  /** The stored sensor this row edits, sent back so the API keeps it (and its run); absent for a new row. */
  id?: string;
  kind: string;
  enabled: boolean;
  port: string;
  path: string;
  label: string;
  token_id: string;
  persona: string;
  domain: string;
  hostname: string;
  /** The SSH sensor's banner; empty for the agent's default. */
  banner: string;
  /**
   * The config as loaded ({} for a new row, and once its kind changes):
   * saved back with the form's fields set on it, so keys the form does not
   * show (a banner, content, keys set through the API) are kept.
   */
  stored: Record<string, unknown>;
  /** A winlog sensor's watched ad_account token ids. */
  tokens: string[];
  share: string;
  files: DecoyFile[];
  /** UI-only: whether this row's token override is expanded. */
  advanced: boolean;
}

/**
 * The decoy files of a loaded config, as the editor holds them. The API
 * checked them on save; an entry that is not an object is left out, and
 * one the schema refuses is shown with its issue rather than dropped.
 */
export function loadedFiles(value: unknown): DecoyFile[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((e): e is Record<string, unknown> => typeof e === "object" && e !== null && !Array.isArray(e))
    .map((e) => ({ ...e, name: typeof e["name"] === "string" ? e["name"] : "" }) as DecoyFile);
}

export const isTokenFile = (f: DecoyFile): f is Extract<DecoyFile, { token_id: string }> => "token_id" in f;

/** Bytes of UTF-8, as the shared schema counts inline text. */
export const utf8Bytes = (s: string) => new TextEncoder().encode(s).length;

/** A byte limit as the operator reads it: "256 KiB", "4 MiB". */
export const kib = (n: number) => (n >= 1_048_576 ? `${n / 1_048_576} MiB` : `${n / 1024} KiB`);

/** What each reason the API gives for a file it did not send to the agent means. */
export const UNDELIVERED_REASONS: Readonly<Record<UndeliveredReason, string>> = {
  token_missing: "its token no longer exists",
  token_inactive: "its token is paused or revoked: only an active token's file is sent",
  no_file: "its token has no file to serve",
  too_large: `its token's file is over ${kib(DECOY_FILE_LIMITS.maxArtifactBytes)}`,
  over_budget: `this agent's token files are over ${kib(DECOY_FILE_LIMITS.maxAgentArtifactBytes)} together`,
  invalid: "the stored entry is not a valid file",
  agent_too_old: "this agent's release predates decoy files: upgrade the agent",
  not_armed: "its cloud decoy is not armed yet: the file is sent once the token is armed on the Tokens page",
};

/** A file the API does not send to the agent: its name as stored, and why. */
export interface UndeliveredNote {
  name: string;
  why: string;
}

/**
 * The files of a sensor the API does not send to the agent (`undelivered`
 * in GET /agents), by folded name (to find the file in the editor), each
 * with its name as stored and why. A reason the console does not know (an
 * API newer than it) is shown as the API gave it.
 */
export function undeliveredFiles(sensor: {
  undelivered?: readonly { name: string; reason: string }[];
}): ReadonlyMap<string, UndeliveredNote> {
  const out = new Map<string, UndeliveredNote>();
  for (const { name, reason } of sensor.undelivered ?? []) {
    const known = undeliveredReasonSchema.safeParse(reason);
    out.set(asciiFold(name), { name, why: known.success ? UNDELIVERED_REASONS[known.data] : reason });
  }
  return out;
}

export const NONE_UNDELIVERED: ReadonlyMap<string, UndeliveredNote> = new Map();

/** ASCII case folded, as the agent and the shared schema compare file names. */
export const asciiFold = (s: string) => s.replace(/[A-Z]/g, (c) => c.toLowerCase());

/**
 * A field of a row that an issue can name: `kind`, `port`, `share`,
 * `banner`, `token_id`, `path`, `label`, `persona`, `domain`, `hostname`,
 * `files` (the list as a whole), or one part of a file,
 * `file.<index>.<name|text|token>`.
 */
export type FieldKey = string;

export interface RowIssue {
  field: FieldKey;
  message: string;
}

export type SchemaIssue = NonNullable<ReturnType<typeof decoyFilesSchema.safeParse>["error"]>["issues"][number];

/**
 * The first issue of a parse. A union of file shapes is described by the
 * shape it came closest to, as the API describes it in a 400.
 */
export function firstIssue(issues: readonly SchemaIssue[]): SchemaIssue | undefined {
  const first = issues[0];
  if (first?.code === "invalid_union" && first.errors.length > 0) {
    const closest = first.errors.reduce((a, b) => (b.length < a.length ? b : a));
    const inner = firstIssue(closest);
    if (inner) return { ...inner, path: [...first.path, ...inner.path] } as SchemaIssue;
  }
  return first;
}

/** The tokens a loaded config lists (a winlog sensor's), ids only. */
export function loadedTokens(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((x): x is string => typeof x === "string") : [];
}

/**
 * Whether a kind is offered for an agent of this platform, and if not,
 * why. winlog is for a Windows agent; a row that already holds the kind is
 * still shown (disabled it runs nothing and is saved anywhere).
 */
export function kindOffer(kind: string, platform: string): { offered: boolean; reason: string | null } {
  if (kind === "winlog" && !winlogOffered(platform)) return { offered: false, reason: WINLOG_WINDOWS_ONLY };
  return { offered: true, reason: null };
}

/**
 * The sentence a refusal code of a winlog sensor is placed with: the API's
 * own words. A winlog_token_invalid that starts `sensor "` is about another
 * row (a decoy file, or a sensor's own token_id, naming an ad_account
 * token): null, so the general placement (placeRefusal) puts it there.
 */
export function winlogRefusal(code: string | null, message: string, rows: readonly SensorRowState[]): Refusal | null {
  if (code === null || !WINLOG_REFUSAL_CODES.has(code)) return null;
  if (message.startsWith('sensor "')) return null;
  const index = /^sensors\.(\d+)[.:]/.exec(message)?.[1];
  let row = index !== undefined && rows[Number(index)]?.kind === "winlog" ? Number(index) : -1;
  if (row < 0) row = rows.findIndex((r) => r.kind === "winlog" && r.enabled);
  if (row < 0) row = rows.findIndex((r) => r.kind === "winlog");
  return row < 0 ? { row: null, field: null, message } : { row, field: code === "winlog_windows_only" ? "kind" : "tokens", message };
}

/**
 * "select all" of a winlog sensor's accounts: the active ones in list order,
 * up to the shared cap the API takes; none once all of those are chosen.
 */
export function winlogSelectAll(chosen: readonly string[], activeIds: readonly string[]): string[] {
  const fit = activeIds.slice(0, WINLOG_MAX_ACCOUNTS);
  return fit.length > 0 && fit.every((x) => chosen.includes(x)) ? [] : fit;
}

/** Whether another account can be ticked (the API refuses a list over the cap). */
export function winlogCanAdd(chosen: readonly string[]): boolean {
  return chosen.length < WINLOG_MAX_ACCOUNTS;
}

/** Why fewer accounts than are listed can be chosen; null when the cap does not matter. */
export function winlogCapNote(chosen: number, active: number): string | null {
  const cap = `A winlog sensor watches at most ${WINLOG_MAX_ACCOUNTS} accounts`;
  if (chosen >= WINLOG_MAX_ACCOUNTS) return `${cap}: take one off to add another.`;
  if (active > WINLOG_MAX_ACCOUNTS) return `${cap}: select all chooses the first ${WINLOG_MAX_ACCOUNTS} of the ${active}.`;
  return null;
}

/**
 * The first thing wrong with a row's banner, share, files or watched
 * accounts, or null. `platform` is the agent's; `rows` all of its rows, to
 * tell a second enabled winlog sensor.
 */
export function rowIssue(r: SensorRowState, platform?: string, rows?: readonly SensorRowState[]): RowIssue | null {
  if (r.kind === "winlog" && r.enabled) {
    if (platform !== undefined && !winlogOffered(platform)) return { field: "kind", message: WINLOG_WINDOWS_ONLY };
    if (r.tokens.length === 0) return { field: "tokens", message: WINLOG_NO_TOKENS };
    if (r.tokens.length > WINLOG_MAX_ACCOUNTS) return { field: "tokens", message: winlogTooMany(r.tokens.length) };
    if (rows !== undefined && rows.filter((x) => x.kind === "winlog" && x.enabled).length > 1) {
      return { field: "tokens", message: WINLOG_ONE_PER_AGENT };
    }
  }
  if (fieldsFor(r.kind).includes("banner") && r.banner !== "") {
    const banner = sensorBannerSchema.safeParse(r.banner);
    if (!banner.success) return { field: "banner", message: banner.error.issues[0]?.message ?? "banner: not valid" };
  }
  if (fieldsFor(r.kind).includes("share") && r.share !== "") {
    const share = smbShareNameSchema.safeParse(r.share);
    if (!share.success) return { field: "share", message: `share name: ${share.error.issues[0]?.message ?? "not valid"}` };
  }
  if (!FILE_KINDS.has(r.kind)) return null;
  const files = decoyFilesSchema.safeParse(r.files);
  if (files.success) return null;
  const issue = firstIssue(files.error.issues);
  if (!issue) return { field: "files", message: "the files are not valid" };
  const [index, key] = issue.path;
  if (typeof index !== "number") return { field: "files", message: issue.message };
  if (key === "token_id") return { field: `file.${index}.token`, message: `file ${index + 1}: choose a token` };
  const part = key === "text" ? "text" : "name";
  return { field: `file.${index}.${part}`, message: `file ${index + 1}, ${part}: ${issue.message}` };
}

/**
 * Where a refused save's message belongs: a row and the field it names,
 * when it names one. `hiddenKey` is a key of the row's config the form
 * does not show, when the message names one.
 */
export interface Refusal {
  row: number | null;
  field: FieldKey | null;
  message: string;
  hiddenKey?: string;
}

/** Whether row `r` shows a control for config key `key`. */
function shows(r: SensorRowState, key: string): boolean {
  if (key === "token_id") return true;
  if (key === "files") return FILE_KINDS.has(r.kind);
  if (key === "persona" || key === "domain") return IDENTITY_KINDS.has(r.kind);
  if (key === "hostname") return HOSTNAME_KINDS.has(r.kind);
  return (fieldsFor(r.kind) as readonly string[]).includes(key);
}

/**
 * Whether a refused sensor save is placed on the field it names
 * (placeRefusal): a 400, or a 409 whose sentence names its sensor and file
 * the same way (breadcrumb_path; cloud_token_in_use, a decoy file naming a
 * cloud token a breadcrumb holds).
 */
export function placedSaveRefusal(err: unknown): err is ApiError {
  return (
    err instanceof ApiError &&
    (err.status === 400 || (err.status === 409 && (err.code === "breadcrumb_path" || err.code === "cloud_token_in_use")))
  );
}

/**
 * Places the API's 400 on the field it names. The API names a field by
 * its path (`sensors.0.config.files.2.name: …`) or, for a token, by the
 * sensor's kind and the file's name (`sensor "smb" file "x.docx": token …`,
 * `sensor "ssh" names unknown token …`).
 */
export function placeRefusal(message: string, rows: readonly SensorRowState[]): Refusal {
  // 400 port_clash: "sensors.<i> and sensors.<j> both listen on port <p>"
  // (or "… and sensors.<p> of group <name> …"): at the first sensor's port.
  const clash = /^sensors\.(\d+) and /.exec(message);
  if (clash) {
    const row = Number(clash[1]);
    const r = rows[row];
    return r && shows(r, "port") ? { row, field: "port", message } : { row: null, field: null, message };
  }
  const path = /^sensors\.(\d+)\.(config\.)?([^.:]+)(?:\.(\d+)(?:\.(\w+))?)?:/.exec(message);
  if (path) {
    const row = Number(path[1]);
    const r = rows[row];
    const key = path[3];
    if (!r || key === undefined) return { row: null, field: null, message };
    if (path[2] === undefined) return { row, field: key === "kind" ? "kind" : null, message };
    if (!shows(r, key)) return { row, field: null, message, hiddenKey: key };
    if (key === "files") {
      if (path[4] === undefined) return { row, field: "files", message };
      const part = path[5] === "text" ? "text" : path[5] === "token_id" ? "token" : "name";
      return { row, field: `file.${path[4]}.${part}`, message };
    }
    return { row, field: key, message };
  }
  const named = /^sensor "([a-z_]+)"(?: file "([^"]*)")?/.exec(message);
  if (named) {
    const kind = named[1];
    const file = named[2];
    if (file !== undefined) {
      for (const [row, r] of rows.entries()) {
        if (r.kind !== kind) continue;
        const index = r.files.findIndex((f) => asciiFold(f.name) === asciiFold(file));
        const target = r.files[index];
        if (target) return { row, field: `file.${index}.${isTokenFile(target) ? "token" : "name"}`, message };
      }
      return { row: null, field: null, message };
    }
    const token = /names (?:\w+ )?token (\S+)/.exec(message)?.[1];
    const byToken = rows.findIndex((r) => r.kind === kind && token !== undefined && r.token_id.trim() === token);
    const row = byToken >= 0 ? byToken : rows.findIndex((r) => r.kind === kind);
    if (row >= 0) return { row, field: "token_id", message };
  }
  return { row: null, field: null, message };
}

export const selectClass =
  "h-8 rounded-md border border-border bg-raised px-2 text-sm text-foreground focus-visible:outline-2 focus-visible:outline-accent";

const AD_TOKENS = { type: "ad_account", status: "active" } as const;
/** What the decoy files' picker asks for: the active tokens of the types that can have a file, filtered by the API. */
export const FILE_TOKENS = { type: [...FILE_TOKEN_TYPES], status: "active" } as const satisfies TokenListQueryInput;
const isAdAccount = (t: TokenListRow) => isDirectoryTokenType(t.type);
const hasFile = (t: TokenListRow) => FILE_TOKEN_TYPES.has(t.type);

/**
 * The active ad_account tokens, for a winlog sensor to watch: a page of
 * them under `search` (read only while `enabled`: a winlog sensor is
 * edited); null while they load, "unreadable" when they could not be read.
 */
export function useAdTokens(search: string, enabled: boolean): TokenPick | null | "unreadable" {
  return useTokenPicker(AD_TOKENS, isAdAccount, { search, enabled });
}

/**
 * Tokens a decoy file can be the file of: a page of the active ones of the
 * types that can have a file (FILE_TOKEN_TYPES, asked of the API, so a page
 * of 50 holds only those) under `search`; read only while `enabled` (a
 * sensor that serves files is edited). One that has none (an image not
 * uploaded yet) is refused by the API on save, and its message is shown at
 * the file's token field.
 */
export function useFileTokens(search: string, enabled: boolean): TokenPick | null | "unreadable" {
  return useTokenPicker(FILE_TOKENS, hasFile, { search, enabled });
}

/** One account a winlog sensor's list shows. */
export interface WinlogAccountRow {
  id: string;
  /** The account name (sam_account_name), else the token id. */
  name: string;
  kind: string;
  /** False only for a chosen token a whole read shows is not an active ad_account. */
  active: boolean;
}

/**
 * A winlog sensor's account list: the accounts `read` (one page under the
 * search; null while loading), then every chosen one it leaves out, named
 * as it was seen (`known`) unless the read is `whole` (no search, no more):
 * then a chosen one it lacks is known not to be an active ad_account. And
 * what "select all" chooses from (`allIds`): the chosen ones first, in
 * their order (so the cap never drops one), then those shown that are not;
 * never one known not to be active.
 */
export function winlogAccountRows(
  read: readonly TokenListRow[] | null,
  chosen: readonly string[],
  known: ReadonlyMap<string, TokenListRow>,
  whole: boolean,
): { rows: WinlogAccountRow[]; allIds: string[] } {
  const account = (t: TokenListRow): WinlogAccountRow => ({
    id: t.id,
    name: typeof t.config["sam_account_name"] === "string" ? t.config["sam_account_name"] : t.id,
    kind: typeof t.config["kind"] === "string" ? t.config["kind"] : "",
    active: true,
  });
  const rows = (read ?? []).map(account);
  for (const c of chosen) {
    if (rows.some((r) => r.id === c)) continue;
    const seen = known.get(c);
    rows.push(seen !== undefined && !whole ? account(seen) : { id: c, name: c, kind: "", active: !whole });
  }
  const activeIds = rows.filter((r) => r.active).map((r) => r.id);
  const allIds = [...chosen.filter((c) => activeIds.includes(c)), ...activeIds.filter((x) => !chosen.includes(x))];
  return { rows, allIds };
}

const rowKeys = new WeakMap<object, string>();
let rowKeysGiven = 0;

/**
 * A key that follows a sensor row through its edits (an edit spreads the
 * row; `stored`, the config it was loaded with or a new row's own empty
 * one, is kept), so what a row's block holds for itself (its files' token
 * search) stays with it when a row before it is removed. A new kind starts
 * from a new empty config (changeKind): a new key, a block of its own.
 */
export function rowKey(r: SensorRowState): string {
  let key = rowKeys.get(r.stored);
  if (key === undefined) {
    rowKeysGiven += 1;
    key = `row-${rowKeysGiven}`;
    rowKeys.set(r.stored, key);
  }
  return key;
}

/**
 * The files blocks' searches (by rowKey) of the rows still in `rows`: a
 * removed row's goes with it. The same map when nothing was dropped, so an
 * edit that removes no row changes no state.
 */
export function searchesOfRows(searches: ReadonlyMap<string, string>, rows: readonly SensorRowState[]): ReadonlyMap<string, string> {
  const live = new Set(rows.map(rowKey));
  if ([...searches.keys()].every((key) => live.has(key))) return searches;
  return new Map([...searches].filter(([key]) => live.has(key)));
}
