/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { SEVERITY_RANK, type AlertChannelFilter } from "@f0/deception-shared";
import { safeText } from "./agent-monitor.js";

/*
 * A channel change that can narrow what the channel receives is announced
 * by a `channel_changed` system alert (routes/alerts.ts), so a session that
 * may edit channels cannot quietly stop alerts reaching one. A change that
 * only widens raises nothing, nor does one its receiver would notice for
 * itself: a new secret or another signing makes deliveries fail, which
 * `channel_failing` reports.
 */

/** What a change can narrow: the parts of a channel that decide what it receives. */
export interface ChannelReach {
  enabled: boolean;
  throttle: boolean;
  filter: AlertChannelFilter | null;
}

/**
 * Whether `after` takes fewer of the values than `before`: a list that was
 * empty (everything) is now not, or a value it held is gone.
 */
function listNarrowed(before: readonly string[] | undefined, after: readonly string[] | undefined): boolean {
  if (!after || after.length === 0) return false;
  if (!before || before.length === 0) return true;
  return before.some((v) => !after.includes(v));
}

/**
 * What the change from `before` to `after` takes away from what the channel
 * receives, in words, in a fixed order; empty for a change that does not.
 * `rerouted` names the config fields changed that decide where it sends
 * (never a secret's, never a value). A channel already off is judged on its
 * filter all the same: turning it on again is a widening, which is silent.
 */
export function narrowings(before: ChannelReach, after: ChannelReach, rerouted: readonly string[]): string[] {
  const out: string[] = [];
  const b = before.filter ?? {};
  const a = after.filter ?? {};
  if (before.enabled && !after.enabled) out.push("it is turned off");
  if (b.system !== false && a.system === false) out.push("it no longer takes system alerts");
  const fromMin = b.minSeverity ?? "low";
  const toMin = a.minSeverity ?? "low";
  if (SEVERITY_RANK[toMin] > SEVERITY_RANK[fromMin]) out.push(`minimum severity raised from ${fromMin} to ${toMin}`);
  if (listNarrowed(b.tokenTypes, a.tokenTypes)) out.push(`takes only token types ${(a.tokenTypes ?? []).join(", ")}`);
  if (listNarrowed(b.tokenIds, a.tokenIds)) {
    const n = a.tokenIds?.length ?? 0;
    out.push(`takes only ${n} named token${n === 1 ? "" : "s"}`);
  }
  if (listNarrowed(b.tags, a.tags)) out.push(`takes only tokens tagged ${(a.tags ?? []).join(", ")}`);
  if (!before.throttle && after.throttle) {
    out.push("now throttled (past the per-token limit, incidents come as digests)");
  }
  if (rerouted.length > 0) out.push(`sends elsewhere (${rerouted.join(", ")} changed)`);
  return out;
}

/** How a channel is named in the alert: its label as safe text, its kind and id. */
function channelName(ch: { id: string; kind: string; label: string | null }): string {
  return `Alert channel "${safeText(ch.label ?? ch.kind, 80)}" (${ch.kind}, ${ch.id})`;
}

/** The `channel_changed` message for an edit that narrowed it in the `what` ways. */
export function channelChangedMessage(
  ch: { id: string; kind: string; label: string | null },
  actor: string,
  what: readonly string[],
  gone: boolean,
): string {
  const tail = gone ? "Alerts it took before no longer reach it." : "Alerts it took before may no longer reach it.";
  return `${channelName(ch)} was changed by ${safeText(actor, 120)}: ${what.join("; ")}. ${tail}`;
}

/** The `channel_changed` message for a delete. */
export function channelDeletedMessage(ch: { id: string; kind: string; label: string | null }, actor: string): string {
  return `${channelName(ch)} was deleted by ${safeText(actor, 120)}: alerts it took no longer reach it.`;
}
