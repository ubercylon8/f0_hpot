// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * The fleet's words: a host that would answer as two operating systems, a
 * port two sensors would both bind, an agent waiting for approval, a save
 * refused because someone saved first, and a group change refused on its
 * members. No markup: a value an agent chose (a host name) is in the text
 * these give, and the caller shows it through InertText.
 */
import {
  FINAL_BREADCRUMB_STATES,
  GROUP_SENSOR_KINDS,
  breadcrumbStateSchema,
  type BreadcrumbState,
  SENSOR_DEFAULT_PORTS,
  portClashes,
  sensorKindSchema,
  type AgentApproval,
  type EnrollApproval,
  type HostSensor,
  type MemberRefusal,
  type PersonaConflict,
  type SensorKind,
} from "@f0/deception-shared";
import { api } from "../api.js";
import { localDateTime } from "./time.js";

/** The warning for a host whose sensors would present Linux and Windows at once; it never blocks a save. */
export function personaWarningText(c: PersonaConflict): string {
  return (
    `This host would answer as Linux (${c.linux.join(", ")}) and as Windows (${c.windows.join(", ")}): ` +
    "an attacker who sees both knows it is a decoy."
  );
}

/** A sensor as a clash names it: its kind, and the group it comes from when it is a group's (not editable here). */
export interface ClashRow {
  kind: string;
  group?: string | null;
}

/** "sensor 2 (ssh)" for an own sensor at index 1; "the smb sensor of group <name>" for a group's. */
function clashSide(i: number, rows: readonly ClashRow[]): string {
  const r = rows[i];
  if (r === undefined) return `sensor ${i + 1}`;
  return r.group != null ? `the ${r.kind} sensor of group ${r.group}` : `sensor ${i + 1} (${r.kind})`;
}

/**
 * Two enabled sensors that would bind one port (`portClashes` over `rows`,
 * the agent's own first, then its group's), and which of them to move: a
 * group's sensor is changed in the group, not here.
 */
export function portClashText(c: { port: number; first: number; second: number }, rows: readonly ClashRow[]): string {
  const own = [c.first, c.second].filter((i) => rows[i] !== undefined && rows[i]?.group == null);
  const fix =
    own.length === 2
      ? "give one of them another port"
      : own.length === 1
        ? `give sensor ${own[0]! + 1} another port`
        : "change them in the group";
  return `${clashSide(c.first, rows)} and ${clashSide(c.second, rows)} both listen on port ${c.port}: ${fix}.`;
}

/**
 * For each of the agent's own sensors, the port clash to show at its port
 * field, or null: `own` and `group` as the agent would run them (own
 * first). A clash is shown on the own sensor that can be moved: the later
 * one of two own sensors, the own one beside a group's.
 */
export function clashIssues(
  own: readonly HostSensor[],
  group: readonly (HostSensor & { group: string })[],
): (string | null)[] {
  const all = [...own, ...group];
  const rows: ClashRow[] = [...own.map((s) => ({ kind: s.kind })), ...group.map((s) => ({ kind: s.kind, group: s.group }))];
  const out: (string | null)[] = own.map(() => null);
  for (const c of portClashes(all)) {
    const at = c.second < own.length ? c.second : c.first < own.length ? c.first : null;
    if (at !== null && out[at] === null) out[at] = portClashText(c, rows);
  }
  return out;
}

/** The API's words for a port that is no port (400 port_invalid), without the field's path. */
export const PORT_INVALID = "a port is a whole number from 1 to 65535 (or leave it out for the sensor's default)";

/**
 * What is wrong with a port typed for a sensor of `kind`, or null: empty is
 * the kind's default; a kind that listens on none takes any value (the API
 * keeps it as sent).
 */
export function portFieldIssue(kind: string, port: string): string | null {
  if (!Object.hasOwn(SENSOR_DEFAULT_PORTS, kind)) return null;
  const typed = port.trim();
  if (typed === "") return null;
  const n = /^[0-9]{1,5}$/.test(typed) ? Number(typed) : Number.NaN;
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? null : PORT_INVALID;
}

/**
 * The port a typed field sends, as the API reads it: trimmed, and empty
 * (or only spaces) is left out for the sensor's default, never 0. A field
 * that is no port is refused before the save (portFieldIssue).
 */
export function portToSend(typed: string): number | undefined {
  const t = typed.trim();
  return t === "" ? undefined : Number(t);
}

/** "waiting for approval since <time>" for an agent that waits; null for an approved one (or an API that does not say). */
export function approvalLabel(a: { approval?: AgentApproval | null; pendingSince?: string | null }): string | null {
  if (a.approval !== "pending") return null;
  return a.pendingSince ? `waiting for approval since ${localDateTime(a.pendingSince)}` : "waiting for approval";
}

/**
 * What a sensor save refused with 409 sensors_changed says: the edit stays
 * in the form until the operator loads the current sensors. `current` is
 * the version the API holds now (the "Load current sensors" control reads it).
 */
export function sensorsChangedText(current: number): string {
  void current;
  return (
    "Someone changed this agent's sensors since you opened them. Your edit is kept here: " +
    "load the current sensors to start again from them."
  );
}

/** The name the API gives the F0_ENROLLMENT_TOKEN token (agents.enrolled_via `bootstrap`). */
/**
 * Whether a sensor editor may open on the rows the page holds at version
 * `loaded`, after a save answered `saved`: once the page has read the saved
 * version or a later one. Opened before, it would start from the rows the
 * save replaced and be refused 409 sensors_changed. `saved` null: no save
 * to wait for (none yet, or an answer without a version); `loaded`
 * undefined: an older API that keeps no version.
 */
export function editorCurrent(loaded: number | undefined, saved: number | null): boolean {
  return saved === null || loaded === undefined || loaded >= saved;
}

export const BOOTSTRAP_LABEL = "bootstrap enrollment token";

/**
 * The enrolment token an agent enrolled with, by name: the bootstrap token,
 * a managed token's label, or its id when it was deleted since.
 */
export function enrolledWithLabel(
  enrolledVia: string | null | undefined,
  tokens: readonly { id: string; label: string }[],
): string {
  if (enrolledVia == null || enrolledVia === "") return "not recorded";
  if (enrolledVia === "bootstrap") return BOOTSTRAP_LABEL;
  return tokens.find((t) => t.id === enrolledVia)?.label ?? enrolledVia;
}

/** Whether the bootstrap token's agents wait for approval, and the setting that says so. */
export function bootstrapApprovalText(approval: EnrollApproval): string {
  return approval === "auto"
    ? "Agents it enrolls are approved automatically (F0_ENROLL_APPROVAL=auto)."
    : "Agents it enrolls wait for approval on this page (F0_ENROLL_APPROVAL=required).";
}

/** The most refused members named one per line; the rest are counted. */
export const MEMBER_REFUSAL_LINES_MAX = 20;

/** The most characters of a host name a line shows. */
const HOST_IN_LINE_MAX = 64;

/**
 * A group change refused on its members (409 member_refused), one line per
 * member: its host name (cut at 64 characters) and the API's words; past
 * 20, how many more.
 */
export function memberRefusalLines<T extends Pick<MemberRefusal, "hostname" | "message">>(r: readonly T[]): string[] {
  const lines = r.slice(0, MEMBER_REFUSAL_LINES_MAX).map((m) => {
    const host = [...m.hostname];
    const name = host.length > HOST_IN_LINE_MAX ? `${host.slice(0, HOST_IN_LINE_MAX).join("")}…` : m.hostname;
    return `${name}: ${m.message}`;
  });
  if (r.length > MEMBER_REFUSAL_LINES_MAX) lines.push(`and ${r.length - MEMBER_REFUSAL_LINES_MAX} more`);
  return lines;
}

/** The most agents a member-add refusal names; the rest are counted. */
export const REFUSED_AGENTS_NAMED_MAX = 5;

/** The agent ids a 404 agent_not_found or 409 agent_in_group names in its `agents` field: strings only. */
export function refusedAgentIds(body: Readonly<Record<string, unknown>>): string[] {
  const listed = body["agents"];
  return Array.isArray(listed) ? listed.filter((a): a is string => typeof a === "string") : [];
}

/**
 * The agents a member add was refused for, in words: each by its host name
 * (cut at 64 characters) when the page knows it, else by its id (an agent
 * retired meanwhile); past 5, how many more.
 */
export function refusedAgentsText(ids: readonly string[], hostnames: ReadonlyMap<string, string>): string {
  const named = ids.slice(0, REFUSED_AGENTS_NAMED_MAX).map((id) => {
    const host = hostnames.get(id);
    if (host === undefined) return id;
    const chars = [...host];
    return chars.length > HOST_IN_LINE_MAX ? `${chars.slice(0, HOST_IN_LINE_MAX).join("")}…` : host;
  });
  const more = ids.length - named.length;
  return more > 0 ? `${named.join(", ")} and ${more} more` : named.join(", ");
}

/** Whose sensors the editor holds: an agent's own, or a group's profile. */
export type SensorEditorMode = "agent" | "group";

/**
 * The kinds the sensor editor offers: every kind for an agent; for a group
 * only those that listen or watch (GROUP_SENSOR_KINDS), so planted files
 * and winlog stay on each agent.
 */
export function editorKinds(mode: SensorEditorMode): readonly SensorKind[] {
  return mode === "group" ? GROUP_SENSOR_KINDS : sensorKindSchema.options;
}

/** The sentence under a group's profile: what a group does not carry. */
export const GROUP_CARRIES_SENSORS_ONLY =
  "A group carries sensors only. Planted files, breadcrumbs, deployments and winlog stay on each agent.";

/** What removing an agent from its group does, said where it is confirmed. */
export const GROUP_REMOVE_WORDS = "Its group sensors stop on that host; its own sensors stay";

/** A group's profile in a line for the list: its kinds in order, a disabled one marked off. */
export function groupSensorsSummary(sensors: readonly { kind: string; enabled: boolean }[]): string {
  if (sensors.length === 0) return "no sensors";
  return sensors.map((s) => (s.enabled ? s.kind : `${s.kind} (off)`)).join(" · ");
}

/**
 * The breadcrumbs that are not final each agent planted, by agent id, and
 * whether a count is only a lower bound (`cut`); null when they could not
 * be read (liveBreadcrumbCounts in the agents page reads them).
 */
export type LiveCounts = { counts: ReadonlyMap<string, number>; cut: boolean } | null;

/** The states whose file is (or may still be) on the host, with an agent asked to keep or remove it. */
export const LIVE_BREADCRUMB_STATES: readonly BreadcrumbState[] = breadcrumbStateSchema.options.filter(
  (s) => !(FINAL_BREADCRUMB_STATES as readonly BreadcrumbState[]).includes(s),
);

/**
 * How many breadcrumbs that are not final each of `agentIds` planted: one
 * read of the whole fleet's counts (GET /breadcrumbs/counts), whatever the
 * number of agents, exact (`cut` false). Null when it could not be read.
 */
export async function liveBreadcrumbCounts(agentIds: readonly string[]): Promise<LiveCounts> {
  try {
    const wanted = new Set(agentIds);
    const counts = new Map<string, number>();
    for (const row of await api.breadcrumbCounts(LIVE_BREADCRUMB_STATES)) {
      if (wanted.has(row.agentId)) counts.set(row.agentId, row.count);
    }
    return { counts, cut: false };
  } catch {
    return null;
  }
}

function liveTotal(found: NonNullable<LiveCounts>): number {
  return [...found.counts.values()].reduce((a, b) => a + b, 0);
}

/**
 * What retiring agents does to their breadcrumbs, in a sentence: their
 * files stay on the hosts, and no agent (so not the console) can remove
 * them once the agent is gone. `undefined` while counting.
 */
export function orphanWarning(found: LiveCounts | undefined): string {
  if (found === undefined) return "Counting the breadcrumbs this would leave on hosts…";
  if (found === null) {
    return "Retire its breadcrumbs first: once an agent is retired, no agent can remove their files, which stay on the host until they are removed there by hand.";
  }
  const n = liveTotal(found);
  if (n === 0 && !found.cut) return "No breadcrumb is left behind: none is planted or pending.";
  return (
    `${found.cut ? "At least " : ""}${n} breadcrumb${n === 1 ? "" : "s"} not yet retired: their files stay on the host` +
    " and can no longer be removed from the console once the agent is retired. Retire them first (Breadcrumbs, in the agent's drawer)."
  );
}

/**
 * What rejecting a pending agent does to the breadcrumbs it holds (a
 * re-enrolment held for approval keeps those it planted before). Unlike
 * Retire's words it gives no "retire them first": a pending agent's
 * heartbeat is sent no removal, so a breadcrumb retired now would not be
 * removed before the reject either. `undefined` while counting.
 */
export function rejectOrphanWarning(found: LiveCounts | undefined): string {
  if (found === undefined) return "Counting the breadcrumbs this would leave on the host…";
  if (found === null) {
    return "Its breadcrumbs could not be counted: any not yet retired stay on the host when it is rejected, and can then be removed only there, by hand.";
  }
  const n = liveTotal(found);
  if (n === 0 && !found.cut) return "No breadcrumb is left behind: none is planted or pending.";
  const one = n === 1;
  return (
    `${found.cut ? "At least " : ""}${n} breadcrumb${one ? "" : "s"} not yet retired: rejecting leaves ${one ? "its file" : "their files"} on the host,` +
    ` and a pending agent is sent no removal, so ${one ? "it" : "they"} can then be removed only there, by hand.`
  );
}
