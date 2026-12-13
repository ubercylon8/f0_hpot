/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type Database from "better-sqlite3";
import { SEVERITY_RANK, type AlertChannelFilter, type AlertKind, type IncidentSeverity } from "@f0/deception-shared";
import { eq } from "drizzle-orm";
import { alertChannels } from "../db/schema.js";
import type { DbOrTx } from "./outbox.js";

/** What routing needs to know about an alert (spec §4.6). */
export interface RoutedAlert {
  kind: AlertKind;
  severity: IncidentSeverity;
  tokenType?: string;
  tokenId?: string;
  /** The token's tags when the alert is made; none when absent. */
  tokenTags?: readonly string[];
}

/**
 * Whether a channel's filter lets the alert through. A system alert is only
 * ever turned off by `system: false`. For incidents and digests
 * `minSeverity`, `tokenTypes`, `tokenIds` and `tags` combine with AND; an
 * absent field, or an empty list, matches everything. `tags` is any-of: one
 * of the token's tags must be in it. `minSeverity` is a threshold
 * compared by rank, so a filter stored before `critical` existed (its levels
 * are a subset) admits it: every channel that receives `high` receives
 * `critical`.
 */
export function matchesFilter(filter: AlertChannelFilter | null, a: RoutedAlert): boolean {
  if (!filter) return true;
  if (a.kind === "system") return filter.system !== false;
  if (filter.minSeverity && SEVERITY_RANK[a.severity] < SEVERITY_RANK[filter.minSeverity]) {
    return false;
  }
  if (filter.tokenTypes && filter.tokenTypes.length > 0) {
    if (a.tokenType === undefined || !(filter.tokenTypes as string[]).includes(a.tokenType)) {
      return false;
    }
  }
  if (filter.tokenIds && filter.tokenIds.length > 0) {
    if (a.tokenId === undefined || !filter.tokenIds.includes(a.tokenId)) return false;
  }
  const tags = filter.tags;
  if (tags && tags.length > 0) {
    if (!a.tokenTags?.some((t) => tags.includes(t))) return false;
  }
  return true;
}

/**
 * The enabled channels that should receive the alert. An incident reaches an
 * every-incident channel (`throttle = false`) always and a throttled one only
 * when the throttle verdict allows an alert; a digest reaches throttled
 * channels only; a system alert reaches both modes.
 */
export function channelsFor(
  tx: DbOrTx,
  a: RoutedAlert,
  opts: { throttleAllowed: boolean; excludeChannelId?: string },
): string[] {
  return tx
    .select({ id: alertChannels.id, filter: alertChannels.filter, throttle: alertChannels.throttle })
    .from(alertChannels)
    .where(eq(alertChannels.enabled, true))
    .all()
    .filter((c) => {
      if (c.id === opts.excludeChannelId) return false;
      if (a.kind === "incident" && c.throttle && !opts.throttleAllowed) return false;
      if (a.kind === "digest" && !c.throttle) return false;
      return matchesFilter(c.filter ?? null, a);
    })
    .map((c) => c.id);
}

/**
 * Names the channels that have no label `<kind> <n>`, `n` counting from 1 by
 * `created_at` within the kind. `migrate` runs it once, in the run that adds
 * the column.
 */
export function backfillLabels(client: Database.Database): void {
  const rows = client
    .prepare("SELECT id, kind FROM alert_channels WHERE label IS NULL ORDER BY created_at, id")
    .all() as { id: string; kind: string }[];
  const update = client.prepare("UPDATE alert_channels SET label = ? WHERE id = ?");
  const seen = new Map<string, number>();
  for (const r of rows) {
    const n = (seen.get(r.kind) ?? 0) + 1;
    seen.set(r.kind, n);
    update.run(`${r.kind} ${n}`, r.id);
  }
}
