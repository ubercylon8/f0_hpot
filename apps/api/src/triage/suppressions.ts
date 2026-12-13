/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, eq, gt, isNull, lte } from "drizzle-orm";
import {
  cidrContains,
  cidrTooBroad,
  parseAddress,
  parseCidr,
  SUPPRESSION_MAX_MS,
  suppressionStateOf,
  TOKEN_TAG_PATTERN,
  tokenTypeSchema,
  type IncidentSeverity,
  type Suppression,
} from "@f0/deception-shared";
import type { DbOrTx } from "../alerts/outbox.js";
import { raiseSystemAlert, systemAlertLimitKey } from "../alerts/health.js";
import { safeText } from "../alerts/agent-monitor.js";
import { pipelineState, suppressions } from "../db/schema.js";

/*
 * Suppressions: for a window, the incidents from a network (optionally only
 * on tokens with one of some tags, or of some types) are recorded and
 * grouped as ever, but no alert is sent for them and they never reach the
 * throttle or a digest. They stop alerts, never detection: a critical
 * incident (a breadcrumb's password proved, a cloud key used) is never
 * suppressed, a lookup that fails means "not suppressed", and a stored row
 * that does not read back (a hand edit) suppresses nothing.
 */

type SuppressionRow = typeof suppressions.$inferSelect;

/**
 * The furthest ahead a suppression may start (create and edit): it is
 * announced when it is made, and a start months away would begin long after
 * anyone remembers it.
 */
export const SUPPRESSION_MAX_LEAD_MS = 30 * 86_400_000;

/** One hit as the ingest lookup sees it. */
export interface SuppressionHit {
  sourceIp: string | null;
  tokenTags: readonly string[];
  tokenType: string;
  severity: IncidentSeverity;
  /** The ingest time (`receivedAt`), UTC ISO. */
  at: string;
}

/**
 * A stored scope list (`token_tags`, `token_types`): its values when it is
 * a JSON array of valid ones, else null. Never throws.
 */
function scopeList(stored: string, valid: (v: string) => boolean): string[] | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stored) as unknown;
  } catch {
    return null;
  }
  if (!Array.isArray(parsed)) return null;
  return parsed.every((v): v is string => typeof v === "string" && valid(v)) ? parsed : null;
}

const isTag = (v: string) => TOKEN_TAG_PATTERN.test(v);
const isTokenType = (v: string) => tokenTypeSchema.safeParse(v).success;

/**
 * The suppression that holds back this hit's alert, or null: none for a
 * `critical` hit or a source that is not an address; else the first live
 * one (by `created_at`, `id`) whose network holds the address (an
 * IPv4-mapped address as IPv4) and whose tags (when it has any) share one
 * with the token and whose types (when it has any) hold the token's type.
 * The window is half-open: from `starts_at` until `ends_at`.
 */
export function matchSuppression(tx: DbOrTx, hit: SuppressionHit): { id: string } | null {
  if (hit.severity === "critical") return null;
  if (hit.sourceIp === null) return null;
  const address = parseAddress(hit.sourceIp.trim());
  if (address === null) return null;
  const at = Date.parse(hit.at);
  const rows = tx
    .select({
      id: suppressions.id,
      cidr: suppressions.cidr,
      tokenTags: suppressions.tokenTags,
      tokenTypes: suppressions.tokenTypes,
      startsAt: suppressions.startsAt,
      endsAt: suppressions.endsAt,
    })
    .from(suppressions)
    .where(and(isNull(suppressions.endedAt), lte(suppressions.startsAt, hit.at), gt(suppressions.endsAt, hit.at)))
    .orderBy(asc(suppressions.createdAt), asc(suppressions.id))
    .all();
  for (const row of rows) {
    // The text compare above, held to the times' own reading: a stored time
    // that does not parse suppresses nothing (suppressionStateOf: expired).
    if (suppressionStateOf({ startsAt: row.startsAt, endsAt: row.endsAt, endedAt: null }, at) !== "active") continue;
    // Longer than a suppression may last (a hand edit): it suppresses nothing.
    if (Date.parse(row.endsAt) - Date.parse(row.startsAt) > SUPPRESSION_MAX_MS) continue;
    const network = parseCidr(row.cidr);
    if (!network.ok || cidrTooBroad(network.cidr) || !cidrContains(network.cidr, address)) continue;
    const tags = scopeList(row.tokenTags, isTag);
    const types = scopeList(row.tokenTypes, isTokenType);
    if (tags === null || types === null) continue;
    if (tags.length > 0 && !tags.some((t) => hit.tokenTags.includes(t))) continue;
    if (types.length > 0 && !types.includes(hit.tokenType)) continue;
    return { id: row.id };
  }
  return null;
}

/** Whether a stored row's token tags and types read back (else it suppresses nothing, and is shown with none). */
export function scopeReadable(row: Pick<SuppressionRow, "tokenTags" | "tokenTypes">): boolean {
  return scopeList(row.tokenTags, isTag) !== null && scopeList(row.tokenTypes, isTokenType) !== null;
}

/** A stored row as the API answers it, with its state at `now` (ms). A scope list that does not read back shows as none. */
export function suppressionOf(row: SuppressionRow, now: number): Suppression {
  return {
    id: row.id,
    cidr: row.cidr,
    tokenTags: scopeList(row.tokenTags, isTag) ?? [],
    tokenTypes: (scopeList(row.tokenTypes, isTokenType) ?? []) as Suppression["tokenTypes"],
    startsAt: row.startsAt,
    endsAt: row.endsAt,
    reason: row.reason,
    createdAt: row.createdAt,
    createdBy: row.createdBy,
    updatedAt: row.updatedAt,
    revision: row.revision,
    endedAt: row.endedAt,
    endedBy: row.endedBy,
    state: suppressionStateOf(row, now),
  };
}

/** Reads one suppression row; undefined when there is none. */
export function suppressionRow(tx: DbOrTx, id: string): SuppressionRow | undefined {
  return tx.select().from(suppressions).where(eq(suppressions.id, id)).get();
}

/** The `system` alert that tells every channel of a suppression's change. */
export function suppressionMessage(change: { action: "created" | "changed" | "ended"; row: Suppression; actor: string }): string {
  const { row } = change;
  const actor = safeText(change.actor, 120);
  if (change.action === "ended") {
    return `Suppression ${row.id} of ${row.cidr} was ended by ${actor}: alerts for its incidents are sent again.`;
  }
  const tags = row.tokenTags.length > 0 ? ` on tokens tagged ${row.tokenTags.join(", ")}` : "";
  const types = row.tokenTypes.length > 0 ? ` of type ${row.tokenTypes.join(", ")}` : "";
  return (
    `Suppression ${row.id} was ${change.action} by ${actor}: alerts for incidents from ${row.cidr}${tags}${types} ` +
    `are not sent from ${row.startsAt} to ${row.endsAt}; the incidents are still recorded. ` +
    `Critical incidents are never suppressed. Reason: ${safeText(row.reason, 200)}`
  );
}

/**
 * Raises `suppression_changed` (high) for one create, edit or end, to every
 * channel whose filter takes system alerts. The subject `<id>:<revision>`
 * is new at every change, so the hourly limit never defers one; its limit
 * row is removed again at once, as no later alert can share the subject.
 * Returns whether an alert was enqueued (false: no channel takes it).
 */
export function announceSuppression(
  tx: DbOrTx,
  change: { action: "created" | "changed" | "ended"; row: Suppression; actor: string },
  now: Date,
  maxAgeHours: number,
): boolean {
  const subject = `${change.row.id}:${change.row.revision}`;
  const alertId = raiseSystemAlert(
    tx,
    { code: "suppression_changed", subject, severity: "high", message: suppressionMessage(change) },
    now,
    maxAgeHours,
  );
  tx.delete(pipelineState).where(eq(pipelineState.key, systemAlertLimitKey("suppression_changed", subject))).run();
  return alertId !== null;
}
