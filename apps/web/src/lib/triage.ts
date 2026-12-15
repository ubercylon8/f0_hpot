// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import {
  cidrTooBroad,
  INCIDENT_GROUP_BULK_ACK_MAX,
  INCIDENT_GROUP_WINDOW_MS,
  parseCidr,
  SUPPRESSION_MAX_LEAD_MS,
  SUPPRESSION_REASON_MAX,
  SUPPRESSION_REFUSAL_MESSAGES,
  suppressionWindowError,
  type IncidentGroup,
  type SourceLabels,
  type Suppression,
  type SuppressionChange,
  type SuppressionState,
} from "@f0/deception-shared";
import type { Incident } from "../api.js";
import { collectPages, parseTagInput } from "./organisation.js";
import { localDateTime } from "./time.js";

/*
 * Words for triage: what is known about a source, an incident group's
 * lines, and suppressions (their state, scope and the form's rules, in the
 * words the API uses when it refuses one).
 */

/** Groups the groups view shows at first and adds on "load more"; the API's own default. */
export const GROUP_PAGE = 50;
/** The most groups one request reads (the API's most). */
export const GROUP_PAGE_MAX = 200;
/** The most shown groups a refresh reads again, as the incident list's (INCIDENT_PAGE_MAX). */
export const GROUP_REFRESH_MAX = 500;

/**
 * The groups view read again from its start (the 15 s refresh, a reload):
 * as many groups as are shown (at least GROUP_PAGE), at most
 * GROUP_REFRESH_MAX, in requests of at most GROUP_PAGE_MAX. A longer list
 * is cut back to GROUP_REFRESH_MAX, its cursor going on from there ("load
 * more" reaches the rest again), so a refresh never re-reads more than that
 * however far the list was loaded.
 */
export async function refreshGroupList<P extends { nextCursor: string | null; groups: readonly unknown[] }>(
  fetchPage: (limit: number, cursor: string | null) => Promise<P>,
  shown: number,
): Promise<{ items: P["groups"][number][]; nextCursor: string | null }> {
  const want = Math.min(GROUP_REFRESH_MAX, Math.max(GROUP_PAGE, shown));
  const r = await collectPages(fetchPage, (p): P["groups"] => p.groups, want, GROUP_PAGE_MAX);
  return { items: r.items, nextCursor: r.nextCursor };
}

/**
 * What the console knows about a source address, in one line: the known
 * network ("scanners (10.20.0.0/16)") and the agents whose last heartbeat
 * came from it ("agent ws01", "agents a, b, c, d, e and 2 more"); null when
 * nothing is known. Labels only: never a reason for a severity.
 */
export function sourceLabelText(labels: SourceLabels | null | undefined): string | null {
  if (!labels) return null;
  const parts: string[] = [];
  if (labels.network) parts.push(`${labels.network.label} (${labels.network.cidr})`);
  const names = labels.agents.map((a) => a.hostname);
  const total = names.length + labels.agentsMore;
  if (total === 1 && names.length === 1) parts.push(`agent ${names[0]}`);
  else if (names.length > 0) parts.push(`agents ${names.join(", ")}${labels.agentsMore > 0 ? ` and ${labels.agentsMore} more` : ""}`);
  else if (labels.agentsMore > 0) parts.push(`${labels.agentsMore} agents`);
  return parts.length > 0 ? parts.join(" · ") : null;
}

/** For each agent a label names, when its last heartbeat came from the address. */
export function sourceLabelAgentLines(labels: SourceLabels | null | undefined): string[] {
  return (labels?.agents ?? []).map((a) => `agent ${a.hostname}: last heartbeat from this address ${localDateTime(a.lastSeenAt)}`);
}

/** "12 hits, 3 unacknowledged, 12 suppressed" (the suppressed part only when some are). */
export function groupCountLine(g: Pick<IncidentGroup, "count" | "unacknowledgedCount" | "suppressedCount">): string {
  const hits = `${g.count} hit${g.count === 1 ? "" : "s"}`;
  const suppressed = g.suppressedCount > 0 ? `, ${g.suppressedCount} suppressed` : "";
  return `${hits}, ${g.unacknowledgedCount} unacknowledged${suppressed}`;
}

/**
 * "active" while a new hit from the source would still join the group (its
 * last hit less than 24 hours ago, by the time it was received), else
 * "quiet since <that time>".
 */
export function groupQuietLine(g: Pick<IncidentGroup, "open" | "lastReceivedAt">, now: number): string {
  const open = g.open && now - Date.parse(g.lastReceivedAt) < INCIDENT_GROUP_WINDOW_MS;
  return open ? "active" : `quiet since ${localDateTime(g.lastReceivedAt)}`;
}

/**
 * The `through` of a bulk acknowledgement: the newest `lastReceivedAt` among
 * the selected groups as shown, null when none of them is shown. It is the
 * server's own time, so a browser clock running ahead cannot acknowledge a
 * hit received after the list was read. The API compares it as text with
 * `received_at`, so the newest is the greatest string of the same format.
 */
export function bulkAckThrough(
  shown: readonly Pick<IncidentGroup, "id" | "lastReceivedAt">[],
  ids: readonly string[],
): string | null {
  const wanted = new Set(ids);
  let through: string | null = null;
  for (const g of shown) {
    if (wanted.has(g.id) && (through === null || g.lastReceivedAt > through)) through = g.lastReceivedAt;
  }
  return through;
}

/**
 * Acknowledge one shown group: its hits up to its newest one as shown
 * (`lastReceivedAt`), so a hit received after the read stays unacknowledged.
 * `client` is the console's `api`, passed in so the bound is tested here.
 */
export function ackShownGroup<R>(
  client: { ackIncidentGroup(id: string, through: string): Promise<R> },
  g: Pick<IncidentGroup, "id" | "lastReceivedAt">,
): Promise<R> {
  return client.ackIncidentGroup(g.id, g.lastReceivedAt);
}

/**
 * Acknowledge the selected groups still shown, `INCIDENT_GROUP_BULK_ACK_MAX`
 * a request, each bounded by `bulkAckThrough`; the count acknowledged, or
 * null (nothing sent) when none of them is shown.
 */
export async function ackShownGroups(
  client: { bulkAckIncidentGroups(ids: string[], through: string): Promise<{ acknowledged: number }> },
  shown: readonly Pick<IncidentGroup, "id" | "lastReceivedAt">[],
  ids: readonly string[],
): Promise<number | null> {
  const through = bulkAckThrough(shown, ids);
  if (through === null) return null;
  const visible = new Set(shown.map((g) => g.id));
  const named = ids.filter((id) => visible.has(id));
  let acknowledged = 0;
  for (let i = 0; i < named.length; i += INCIDENT_GROUP_BULK_ACK_MAX) {
    acknowledged += (await client.bulkAckIncidentGroups(named.slice(i, i + INCIDENT_GROUP_BULK_ACK_MAX), through)).acknowledged;
  }
  return acknowledged;
}

/** The group's source: its address, else the reporting agent, else none. */
export function groupSourceText(g: Pick<IncidentGroup, "sourceIp" | "agentId">): string {
  if (g.sourceIp !== null) return g.sourceIp;
  if (g.agentId !== null) return `agent ${g.agentId}`;
  return "no source address";
}

/** The group's latest incident, shaped as an incident for incidentSummary; null when it has none. */
export function groupLatestIncident(g: IncidentGroup): Incident | null {
  const latest = g.latest;
  if (latest === null) return null;
  const kind = typeof latest.event["kind"] === "string" ? latest.event["kind"] : "unknown";
  return {
    id: latest.id,
    tokenId: g.tokenId,
    tokenType: g.tokenType,
    severity: latest.severity,
    acknowledged: false,
    event: { ...(latest.event as Omit<Incident["event"], "kind">), kind },
    seenAt: latest.seenAt,
    receivedAt: g.lastReceivedAt,
  };
}

const STATE_WORDS: Readonly<Record<SuppressionState, string>> = {
  scheduled: "scheduled",
  active: "active",
  expired: "expired",
  ended: "ended",
};

export function suppressionStateLabel(state: SuppressionState): string {
  return STATE_WORDS[state] ?? state;
}

/** "all tokens", or "tokens tagged a, b of type dns". */
export function suppressionScopeLine(s: Pick<Suppression, "tokenTags" | "tokenTypes">): string {
  if (s.tokenTags.length === 0 && s.tokenTypes.length === 0) return "all tokens";
  const parts = ["tokens"];
  if (s.tokenTags.length > 0) parts.push(`tagged ${s.tokenTags.join(", ")}`);
  if (s.tokenTypes.length > 0) parts.push(`of type${s.tokenTypes.length === 1 ? "" : "s"} ${s.tokenTypes.join(", ")}`);
  return parts.join(" ");
}

/** Said when a suppression change reached no channel. */
export const NOBODY_TOLD = "No channel receives system alerts: nobody was told about this change.";

/**
 * What the console says after a suppression change: `done` when it was
 * announced, a warning when no channel was told, and "nothing changed" for
 * an edit the API found to change nothing (it announced nothing, as there
 * was nothing to tell).
 */
export function suppressionChangeNotice(
  change: SuppressionChange,
  done: string,
): { tone: "success" | "warning"; text: string; nobodyTold: boolean } {
  if (change.unchanged) return { tone: "success", text: "nothing changed", nobodyTold: false };
  if (change.announced) return { tone: "success", text: done, nobodyTold: false };
  return { tone: "warning", text: NOBODY_TOLD, nobodyTold: true };
}

/** A suppression as its form holds it: `startsAt` null is now; times as UTC ISO. */
export interface SuppressionForm {
  cidr: string;
  /** As typed: commas or spaces between tags. */
  tags: string;
  startsAt: string | null;
  endsAt: string | null;
  reason: string;
}

/**
 * Why the form cannot be sent, or null: the network as typed (the parser's
 * words), then the rules the API holds a suppression to, in its words (a
 * /16 or /48 at most; an end after the start and in the future; at most 90
 * days from its start; a start at most 30 days ahead), then the tags and
 * the reason.
 */
export function suppressionFormError(input: SuppressionForm, now: number): string | null {
  if (input.cidr.trim() === "") return "enter the network to suppress, as 198.51.100.0/24 or one address";
  const network = parseCidr(input.cidr);
  if (!network.ok) return network.message;
  if (cidrTooBroad(network.cidr)) return SUPPRESSION_REFUSAL_MESSAGES.cidr_too_broad;
  const tags = parseTagInput(input.tags);
  if (tags.error !== null) return tags.error;
  if (input.endsAt === null) return "choose when it ends: a suppression always ends";
  const startsAt = input.startsAt ?? new Date(now).toISOString();
  const window = suppressionWindowError(startsAt, input.endsAt, now);
  if (window !== null) return SUPPRESSION_REFUSAL_MESSAGES[window];
  if (Date.parse(startsAt) - now > SUPPRESSION_MAX_LEAD_MS) return SUPPRESSION_REFUSAL_MESSAGES.start_too_late;
  const reason = input.reason.trim();
  if (reason === "") return "give a reason: it is shown beside every incident it covers";
  if (reason.length > SUPPRESSION_REASON_MAX) return `a reason is at most ${SUPPRESSION_REASON_MAX} characters`;
  return null;
}

/** An instant as a local date-time field's value: `2027-03-01T09:05`. */
export function localInputValue(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** A local date-time field's value as UTC ISO; null when empty or not a time. */
export function fromLocalInput(value: string): string | null {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$/.test(value)) return null;
  const ms = new Date(value).getTime();
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

/**
 * The start a suppression form means. On an edit (`stored` given), the
 * stored start, to the millisecond, while the field is as it was, cleared
 * or not a time: the API keeps a start it is not sent, so the form's check
 * and its body read the same start. Otherwise the field's time; for a new
 * one an empty field is null, "now".
 */
export function suppressionFormStart(field: string, stored: { startsAt: string } | null): string | null {
  if (stored === null) return fromLocalInput(field);
  if (field === localInputValue(Date.parse(stored.startsAt))) return stored.startsAt;
  return fromLocalInput(field) ?? stored.startsAt;
}
