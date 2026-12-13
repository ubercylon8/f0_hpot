/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, eq, gt, isNull } from "drizzle-orm";
import type { DbOrTx } from "../alerts/outbox.js";
import { safeText } from "../alerts/agent-monitor.js";
import { alertChannels, suppressions } from "../db/schema.js";

/*
 * A token's tags are read at ingest twice: a tag-scoped suppression holds
 * its alerts back, and a channel with a tag filter hears of it or not. A
 * tag change is therefore a way to widen a suppression or to steer alerts
 * away from a channel, and one that touches a tag either of them names is
 * announced (`token_tags_changed`, routes/tokens.ts). A tag nothing reads
 * stays silent, so ordinary tagging makes no noise.
 */

/** Who reads one tag: the live suppressions scoped by it, the enabled channels filtering by it. */
export interface TagReaders {
  suppressions: string[];
  channels: { id: string; kind: string; label: string | null }[];
}

/**
 * Every tag a live suppression (scheduled or active: not ended, not past
 * its end) is scoped by, or an enabled channel's filter routes by, with who
 * reads it; oldest first. A stored scope that does not read back is passed
 * over: such a row suppresses nothing (triage/suppressions.ts).
 */
export function tagsInUse(tx: DbOrTx, nowIso: string): Map<string, TagReaders> {
  const uses = new Map<string, TagReaders>();
  const readers = (tag: string): TagReaders => {
    let r = uses.get(tag);
    if (!r) {
      r = { suppressions: [], channels: [] };
      uses.set(tag, r);
    }
    return r;
  };
  const live = tx
    .select({ id: suppressions.id, tokenTags: suppressions.tokenTags })
    .from(suppressions)
    .where(and(isNull(suppressions.endedAt), gt(suppressions.endsAt, nowIso)))
    .orderBy(asc(suppressions.createdAt), asc(suppressions.id))
    .all();
  for (const row of live) {
    let tags: unknown;
    try {
      tags = JSON.parse(row.tokenTags);
    } catch {
      continue;
    }
    if (!Array.isArray(tags)) continue;
    for (const t of new Set(tags)) if (typeof t === "string") readers(t).suppressions.push(row.id);
  }
  const channels = tx
    .select({ id: alertChannels.id, kind: alertChannels.kind, label: alertChannels.label, filter: alertChannels.filter })
    .from(alertChannels)
    .where(eq(alertChannels.enabled, true))
    .orderBy(asc(alertChannels.createdAt), asc(alertChannels.id))
    .all();
  for (const ch of channels) {
    for (const t of new Set(ch.filter?.tags ?? [])) readers(t).channels.push({ id: ch.id, kind: ch.kind, label: ch.label });
  }
  return uses;
}

/** At most this many suppressions or channels are named for one tag; the rest are counted. */
const NAMED_PER_TAG = 3;

function listed(items: string[]): string {
  const named = items.slice(0, NAMED_PER_TAG);
  const more = items.length - named.length;
  if (more > 0) return `${named.join(", ")} and ${more} more`;
  if (named.length <= 1) return named.join("");
  return `${named.slice(0, -1).join(", ")} and ${named[named.length - 1]}`;
}

/**
 * The `token_tags_changed` alert for one request's tag changes, or null
 * when none of them touches a tag in `inUse`. Names the tags that matter,
 * who reads each, how many tokens moved and the actor; never a token's
 * owner or placement.
 */
export function tagChangeAnnouncement(
  changes: readonly { before: readonly string[]; after: readonly string[] }[],
  inUse: ReadonlyMap<string, TagReaders>,
  actor: string,
): { subject: string; message: string } | null {
  const added = new Set<string>();
  const removed = new Set<string>();
  let moved = 0;
  for (const c of changes) {
    const plus = c.after.filter((t) => !c.before.includes(t) && inUse.has(t));
    const minus = c.before.filter((t) => !c.after.includes(t) && inUse.has(t));
    for (const t of plus) added.add(t);
    for (const t of minus) removed.add(t);
    if (plus.length > 0 || minus.length > 0) moved++;
  }
  if (moved === 0) return null;
  const tags = [...new Set([...added, ...removed])].sort();
  const what = [
    ...(added.size > 0 ? [`added ${[...added].sort().join(", ")}`] : []),
    ...(removed.size > 0 ? [`removed ${[...removed].sort().join(", ")}`] : []),
  ];
  const who = tags.map((t) => {
    const r = inUse.get(t) ?? { suppressions: [], channels: [] };
    const clauses = [
      ...(r.suppressions.length > 0 ? [`in the scope of ${listed(r.suppressions.map((id) => `live suppression ${id}`))}`] : []),
      ...(r.channels.length > 0
        ? [
            `in the filter of ${listed(
              r.channels.map((ch) => `channel "${safeText(ch.label ?? ch.kind, 80)}" (${ch.kind}, ${ch.id})`),
            )}`,
          ]
        : []),
    ];
    return `${t} is ${clauses.join(" and ")}`;
  });
  return {
    subject: tags.join(","),
    message:
      `Token tags were changed on ${moved} token(s) by ${safeText(actor, 120)}: ${what.join("; ")}. ${who.join("; ")}. ` +
      "Which of these tokens' alerts are held back, and which channels they reach, may have changed.",
  };
}
