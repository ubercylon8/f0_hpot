// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import {
  ATTACK_TACTIC_NAMES,
  attackSchema,
  attackTechniqueIdSchema,
  type AttackTactic,
  type AttackTechnique,
  type CoverageHosts,
  type CoverageTechnique,
} from "@f0/deception-shared";
import { inertString } from "./inert-text.js";

/*
 * The Coverage page's words and order, and the ATT&CK techniques an
 * incident or a group carries. The technique table is the API's (it comes
 * from packages/shared); host names are an agent's own words and reach a
 * title attribute only through inertString.
 */

/** Each tactic as MITRE writes it on the matrix (the shared table). */
export const TACTIC_LABELS: Readonly<Record<AttackTactic, string>> = ATTACK_TACTIC_NAMES;

/** "Initial Access, Privilege Escalation". */
export function tacticsText(tactics: readonly AttackTactic[]): string {
  return tactics.map((t) => TACTIC_LABELS[t]).join(", ");
}

/**
 * The technique's page on attack.mitre.org (`T1558.003` → `.../T1558/003/`);
 * null for anything that is not a technique id, so no other text reaches a link.
 */
export function techniqueUrl(id: string): string | null {
  if (!attackTechniqueIdSchema.safeParse(id).success) return null;
  return `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
}

/** The techniques of an incident's or a group's `attack`; none when absent (an older API) or when it does not fit. */
export function techniquesOf(attack: unknown): AttackTechnique[] {
  if (attack == null) return [];
  const parsed = attackSchema.safeParse(attack);
  return parsed.success ? parsed.data.techniques : [];
}

/** The active decoys a technique has: its tokens and its sensors. */
const decoys = (t: CoverageTechnique) => t.tokens + t.sensors;

/** A technique some token or sensor would witness. */
export function isCovered(t: CoverageTechnique): boolean {
  return decoys(t) > 0;
}

/**
 * The covered techniques first, by decoys (most first), then hosts, then
 * id; then the uncovered ones by id. A new array: the answer stays as given.
 */
export function sortTechniques(techniques: readonly CoverageTechnique[]): CoverageTechnique[] {
  return [...techniques].sort((a, b) => {
    const covered = Number(isCovered(b)) - Number(isCovered(a));
    if (covered !== 0) return covered;
    const byDecoys = decoys(b) - decoys(a);
    if (byDecoys !== 0) return byDecoys;
    const byHosts = b.hosts - a.hosts;
    if (byHosts !== 0) return byHosts;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
}

/** "15 more": what a list of `total` leaves out after `shown`; null when nothing. */
export function moreText(shown: number, total: number): string | null {
  const n = total - shown;
  return n > 0 ? `${n} more` : null;
}

/**
 * A list cut to its first `limit` rows until opened. `more` counts every
 * row not shown, the answer's own and those past its cap (`total`);
 * `canOpen` says whether opening would show any more of them.
 */
export function clampRows<T>(
  rows: readonly T[],
  total: number,
  limit: number,
  open: boolean,
): { shown: T[]; more: string | null; canOpen: boolean } {
  const shown = open ? [...rows] : rows.slice(0, limit);
  return {
    shown,
    more: moreText(shown.length, Math.max(total, rows.length)),
    canOpen: shown.length < rows.length,
  };
}

/** The hosts a technique names, one per line, made inert, and how many it leaves out; undefined when none. */
export function hostSampleTitle(t: CoverageTechnique): string | undefined {
  if (t.hostSample.length === 0) return undefined;
  const lines = t.hostSample.map((h) => inertString(h.hostname));
  const more = moreText(t.hostSample.length, t.hosts);
  if (more !== null) lines.push(more);
  return lines.join("\n");
}

const plural = (n: number, one: string, many: string) => (n === 1 ? one : many);

/**
 * "3 of 5 hosts have a decoy.", with the hosts not seen for over a day
 * (stale: what they hold covers nothing) and the agents that wait for
 * approval (a count only).
 */
export function hostsLine(hosts: CoverageHosts, pendingAgents: number, staleAgents: number): string {
  const parts = [
    hosts.total === 0
      ? "No approved agent yet."
      : `${hosts.withDecoy} of ${hosts.total} ${plural(hosts.total, "host has", "hosts have")} a decoy.`,
  ];
  if (staleAgents > 0) {
    parts.push(
      `${staleAgents} ${plural(staleAgents, "host has", "hosts have")} not been seen for over a day, so ${plural(staleAgents, "its", "their")} decoys count for nothing.`,
    );
  }
  if (pendingAgents > 0) {
    parts.push(
      `${pendingAgents} ${plural(pendingAgents, "agent waits", "agents wait")} for approval and ${plural(pendingAgents, "is", "are")} not counted.`,
    );
  }
  return parts.join(" ");
}

/** A host without a decoy's mark: "stale" when it was not seen for over a day, null otherwise. */
export function staleMark(host: { stale: boolean }): { label: string; title: string } | null {
  return host.stale
    ? {
        label: "stale",
        title: "Not seen for over a day: its sensors, delivered tokens and breadcrumbs count for nothing until it is.",
      }
    : null;
}
