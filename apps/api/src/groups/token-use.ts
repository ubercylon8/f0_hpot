/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { asc, eq } from "drizzle-orm";
import type { DbOrTx } from "../alerts/outbox.js";
import { hostLabel } from "../alerts/render.js";
import { agentGroups, agentGroupSensors } from "../db/schema.js";

/**
 * Which of `ids` a group's profile sensor names, as its own token or a
 * decoy file's, with those groups (by name). Such a token is not
 * hard-deleted: a member joining later would be given a sensor or a file
 * naming nothing.
 */
export function tokensInGroupProfiles(db: DbOrTx, ids: readonly string[]): Map<string, { id: string; name: string }[]> {
  const wanted = new Set(ids);
  const out = new Map<string, { id: string; name: string }[]>();
  const note = (tokenId: unknown, group: { id: string; name: string }) => {
    if (typeof tokenId !== "string" || !wanted.has(tokenId)) return;
    const by = out.get(tokenId) ?? [];
    if (!by.some((g) => g.id === group.id)) by.push(group);
    out.set(tokenId, by);
  };
  const rows = db
    .select({ config: agentGroupSensors.config, id: agentGroups.id, name: agentGroups.name })
    .from(agentGroupSensors)
    .innerJoin(agentGroups, eq(agentGroups.id, agentGroupSensors.groupId))
    .orderBy(asc(agentGroups.name), asc(agentGroups.id))
    .all();
  for (const row of rows) {
    if (typeof row.config !== "object" || row.config === null) continue;
    const config = row.config as { token_id?: unknown; files?: unknown };
    const group = { id: row.id, name: row.name };
    note(config.token_id, group);
    if (!Array.isArray(config.files)) continue;
    for (const f of config.files as unknown[]) {
      if (typeof f === "object" && f !== null) note((f as { token_id?: unknown }).token_id, group);
    }
  }
  return out;
}

/** The 409 group_token_in_use's sentence: the tokens, and the groups whose profile names them. */
export function groupTokenInUseMessage(used: Map<string, { id: string; name: string }[]>): string {
  const ids = [...used.keys()];
  const groups = new Map<string, string>();
  for (const by of used.values()) for (const g of by) groups.set(g.id, `${hostLabel(g.name)} (${g.id})`);
  const names = [...groups.values()];
  const one = ids.length === 1;
  return (
    `${one ? "this token is" : "these tokens are"} named by the sensor profile of ` +
    `${names.length === 1 ? "group" : "groups"} ${names.join(", ")}: remove ${one ? "it" : "them"} from the profile first, ` +
    `then delete ${one ? "it" : "them"}; nothing was deleted (${ids.join(", ")})`
  );
}
