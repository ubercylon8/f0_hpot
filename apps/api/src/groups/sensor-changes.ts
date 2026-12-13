/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { hostLabel } from "../alerts/render.js";
import { safeText } from "../safe-text.js";

/*
 * A group's profile runs on every member, so one group save, or one member
 * removal, can stop sensors on many hosts at once. A change that stops a
 * running profile sensor on at least one member is announced by a
 * `group_sensors_reduced` system alert (routes/agent-groups.ts), as a
 * channel change that can narrow its reach is (alerts/channel-changes.ts):
 * a session that may edit groups cannot quietly stop detection across the
 * fleet. A change that only widens (a sensor added or enabled), changes a
 * sensor's settings, or removes a sensor that was already off is silent.
 */

/** A profile sensor as the comparison reads it. */
interface ProfileSensor {
  id: string;
  kind: string;
  enabled: boolean;
}

/** What a profile save took away, against the profile before it. */
export interface ProfileReduction {
  /** Profile sensors gone (an id no longer there, or now another kind), whether they ran or not. */
  removed: number;
  /** Profile sensors that ran and are now off. */
  disabled: number;
  /** The kinds of the removed sensors that ran, in profile order: they stop on every member. */
  stoppedRemoved: string[];
  /** The kinds of the disabled sensors, in profile order. */
  stoppedDisabled: string[];
}

/** How `after` reduces the profile `before`: sensors removed, sensors turned off. */
export function profileReduction(before: readonly ProfileSensor[], after: readonly ProfileSensor[]): ProfileReduction {
  const out: ProfileReduction = { removed: 0, disabled: 0, stoppedRemoved: [], stoppedDisabled: [] };
  for (const b of before) {
    const a = after.find((r) => r.id === b.id && r.kind === b.kind);
    if (a === undefined) {
      out.removed++;
      if (b.enabled) out.stoppedRemoved.push(b.kind);
    } else if (b.enabled && !a.enabled) {
      out.disabled++;
      out.stoppedDisabled.push(b.kind);
    }
  }
  return out;
}

/** How a group is named in the alert: its name as a label, and its id. */
const groupName = (g: { id: string; name: string }): string => `group "${hostLabel(g.name)}" (${g.id})`;

/** The `group_sensors_reduced` message for a profile save that stopped sensors on `members` hosts. */
export function groupReducedMessage(
  g: { id: string; name: string },
  actor: string,
  r: Pick<ProfileReduction, "stoppedRemoved" | "stoppedDisabled">,
  members: number,
): string {
  const what = [
    ...(r.stoppedRemoved.length > 0 ? [`removed ${r.stoppedRemoved.join(", ")}`] : []),
    ...(r.stoppedDisabled.length > 0 ? [`disabled ${r.stoppedDisabled.join(", ")}`] : []),
  ];
  return (
    `Agent ${groupName(g)} was changed by ${safeText(actor, 120)}: ${what.join("; ")}. ` +
    `These sensors stop on its ${members} member host(s) at their next heartbeat; their own sensors stay.`
  );
}

/** The `group_sensors_reduced` message for a member removal that stopped the group's `stopped` sensors on it. */
export function memberRemovedMessage(
  g: { id: string; name: string },
  agent: { id: string; hostname: string },
  actor: string,
  stopped: readonly string[],
): string {
  return (
    `Agent ${hostLabel(agent.hostname)} (${agent.id}) was removed from agent ${groupName(g)} by ${safeText(actor, 120)}: ` +
    `the group's ${stopped.join(", ")} ${stopped.length === 1 ? "stops" : "stop"} on it at its next heartbeat; its own sensors stay.`
  );
}
