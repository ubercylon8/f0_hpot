/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, eq, inArray, isNotNull, notInArray } from "drizzle-orm";
import {
  hostPlatformOf,
  isDirectoryTokenType,
  portClashes,
  TOKEN_ID_MAX_LENGTH,
  type DecoyFile,
  type GroupSensorInput,
  type GroupSensorKind,
  type MemberRefusal,
} from "@f0/deception-shared";
import type { DbOrTx } from "../alerts/outbox.js";
import { hostLabel } from "../alerts/render.js";
import { activeBreadcrumbCount, sensorUsesPath } from "../breadcrumbs/deliver.js";
import { cloudTokenBacked, pathsInUse } from "../breadcrumbs/store.js";
import { agentGroups, agentGroupSensors, agents, agentSensors, tokens } from "../db/schema.js";
import { decoyBudget, decoyFilesError, stampModified, storedDecoyFiles, type DecoyBudget } from "../decoy-files.js";
import { newId, newTokenId } from "../ids.js";
import { bindToken, cloudTokenCarriedMessage } from "../routes/agents.js";
import type { Sealer } from "../sealing.js";
import {
  bumpSensorsVersion,
  groupSensorLabel,
  planOwnRows,
  portAsNumber,
  portInvalid,
  sameSensor,
  SENSOR_ORDER,
  sensorRuleErrors,
  type RuleRow,
} from "../sensor-save.js";

// A group's sensor profile, and its rows on each member: a profile sensor is
// materialised as one agent_sensors row per member (group_id and
// group_sensor_id set), which the heartbeat delivers after the member's own
// sensors, so every rule keyed on agent_sensors holds for it. A change that
// would make any member break a rule changes nothing on any member.

/** A sensor of a group's profile as stored and as each member is given it. */
export interface GroupSensorRow {
  id: string;
  position: number;
  kind: GroupSensorKind;
  enabled: boolean;
  config: Record<string, unknown>;
}

/**
 * A profile the group save refuses as a whole: its code and words are those
 * of PUT /api/v1/agents/:id/sensors for the same fault (a code where that
 * route answers a bare 400), and its status (400; 409 cloud_token_in_use).
 */
export class ProfileError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: 400 | 409 = 400,
  ) {
    super(message);
  }
}

const isConfigObject = (c: unknown): c is Record<string, unknown> =>
  typeof c === "object" && c !== null && !Array.isArray(c);

/** The group's profile as stored, in profile order. */
export function profileRows(db: DbOrTx, groupId: string): GroupSensorRow[] {
  return db
    .select()
    .from(agentGroupSensors)
    .where(eq(agentGroupSensors.groupId, groupId))
    .orderBy(asc(agentGroupSensors.position))
    .all()
    .map((r) => ({
      id: r.id,
      position: r.position,
      kind: r.kind as GroupSensorKind,
      enabled: r.enabled,
      config: isConfigObject(r.config) ? r.config : {},
    }));
}

/**
 * Why a profile sensor cannot report against the token it names, checked as
 * the agent's own save checks it (it exists, is active, is no ad_account),
 * or null when it can.
 */
export function profileTokenError(tx: DbOrTx, kind: string, tokenId: string): ProfileError | null {
  if (tokenId.length > TOKEN_ID_MAX_LENGTH) return new ProfileError("sensor_token_invalid", `sensor "${kind}": token_id is not a token id`);
  const target = tx.select({ type: tokens.type, status: tokens.status }).from(tokens).where(eq(tokens.id, tokenId)).get();
  if (!target) return new ProfileError("sensor_token_invalid", `sensor "${kind}" names unknown token ${tokenId}`);
  if (isDirectoryTokenType(target.type)) {
    return new ProfileError(
      "winlog_token_invalid",
      `sensor "${kind}" names ad_account token ${tokenId} as its own token_id: an ad_account token is listed in a winlog sensor's tokens`,
    );
  }
  if (target.status !== "active") {
    return new ProfileError("sensor_token_invalid", `sensor "${kind}" names ${target.status} token ${tokenId} — detections would be dropped`);
  }
  return null;
}

/**
 * The token a profile sensor reports against: the one it names
 * (profileTokenError), or (none named) a honeypot token minted for it,
 * named after the group (plan's call, decision 2: one token for the
 * profile sensor, bound to every member).
 */
function profileToken(tx: DbOrTx, kind: string, supplied: unknown, groupName: string, now: Date): string {
  const tokenId = typeof supplied === "string" ? supplied.trim() : "";
  if (tokenId === "") {
    const minted = newTokenId();
    const host = `group ${hostLabel(groupName)}`;
    tx.insert(tokens)
      .values({
        id: minted,
        type: "honeypot",
        memo: `${host} · ${kind}`,
        status: "active",
        config: { sensor: kind, host },
        createdAt: now.toISOString(),
      })
      .run();
    return minted;
  }
  const problem = profileTokenError(tx, kind, tokenId);
  if (problem !== null) throw problem;
  return tokenId;
}

/**
 * The first stored profile sensor whose own token can no longer receive its
 * detections (revoked or deleted since the profile was saved), as a 409
 * profile_token_invalid naming the sensor and the token: a member joining
 * would run a sensor that reports into a void. Null when every one can.
 */
export function storedProfileTokenError(tx: DbOrTx, groupName: string, profile: readonly GroupSensorRow[]): ProfileError | null {
  for (const p of profile) {
    const tokenId = p.config["token_id"];
    const problem =
      typeof tokenId === "string" ? profileTokenError(tx, p.kind, tokenId) : new ProfileError("sensor_token_invalid", `sensor "${p.kind}" names no token`);
    if (problem === null) continue;
    return new ProfileError(
      "profile_token_invalid",
      `${groupSensorLabel(groupName, p.position)}: ${problem.message}; save the group with another token for it ` +
        "(or none, and one is made), then add its members",
      409,
    );
  }
  return null;
}

/**
 * A profile as it is stored and given to members, after the checks that
 * need no member: ports (a decimal string stored as its number; one that is
 * no port refused; two enabled sensors on one port refused), ids (a sent id
 * keeps that profile sensor, an identical sensor sent without one keeps its
 * id, as an agent's own save does), each sensor's token (named: it exists,
 * is active and is no ad_account; none: one minted), and its decoy files
 * (no ad_account, no cloud token a breadcrumb holds, within one agent's
 * budget for the whole profile), dated once (plan's call, decision 3).
 * Throws a ProfileError; writes only the tokens it mints, so the caller's
 * transaction is rolled back on any later refusal.
 */
export function prepareProfile(
  tx: DbOrTx,
  sealer: Sealer,
  group: { id: string; name: string },
  sensors: readonly GroupSensorInput[],
  now: Date,
): GroupSensorRow[] {
  const sent = sensors.map((s) => ({ ...s, config: portAsNumber(s.kind, s.config) }));
  const badPort = sent.findIndex((s) => portInvalid(s.kind, s.config));
  if (badPort !== -1) {
    throw new ProfileError(
      "port_invalid",
      `sensors.${badPort}.config.port: a port is a whole number from 1 to 65535 (or leave it out for the sensor's default)`,
    );
  }
  const clashes = portClashes(sent);
  if (clashes.length > 0) {
    throw new ProfileError(
      "port_clash",
      clashes.map((c) => `sensors.${c.first} and sensors.${c.second} both listen on port ${c.port}`).join("; "),
    );
  }
  const stored = profileRows(tx, group.id);
  const plan = planOwnRows(stored, sent);
  if (plan.foreignIds.length > 0) {
    const named = new Map<string, number>();
    for (const [i, s] of sent.entries()) {
      if (s.id === undefined) continue;
      const earlier = named.get(s.id);
      named.set(s.id, i);
      if (earlier !== undefined) throw new ProfileError("sensor_unknown", `sensors.${i}: ${s.id} is named by sensors.${earlier} too`);
      if (!stored.some((r) => r.id === s.id)) {
        throw new ProfileError("sensor_unknown", `sensors.${i}: ${s.id} is not a sensor of this group: load the group again`);
      }
    }
  }
  const keptBy = new Map<object, string>(plan.keep.map((k) => [k.input, k.id]));
  // The token files of the whole profile share one agent's budget.
  const budget = decoyBudget();
  return sent.map((s, position) => {
    const tokenId = profileToken(tx, s.kind, s.config["token_id"], group.name, now);
    const config: Record<string, unknown> = { ...s.config, token_id: tokenId };
    const decoys = s.config.files;
    if (decoys !== undefined) {
      for (const f of decoys) {
        if (!("token_id" in f)) continue;
        const named = tx.select({ type: tokens.type }).from(tokens).where(eq(tokens.id, f.token_id)).get();
        if (named !== undefined && isDirectoryTokenType(named.type)) {
          throw new ProfileError(
            "winlog_token_invalid",
            `sensor "${s.kind}" file "${f.name}": ad_account token ${f.token_id} is an account in the directory, not a file: ` +
              "it is listed in a winlog sensor's tokens",
          );
        }
        // One key, one place: a cloud token a breadcrumb holds is no file here.
        if (cloudTokenBacked(tx, f.token_id)) {
          throw new ProfileError("cloud_token_in_use", cloudTokenCarriedMessage(s.kind, f.name, f.token_id), 409);
        }
      }
      const problem = decoyFilesError(tx, sealer, s.kind, decoys, budget);
      if (problem !== null) throw new ProfileError("decoy_files", problem);
      config["files"] = stampModified(decoys, tokenId, now);
    }
    return { id: keptBy.get(s) ?? newId("ags"), position, kind: s.kind, enabled: s.enabled, config };
  });
}

/** Whether the profile `next` is the stored one: the same sensors, ids and order. */
export function sameProfile(stored: readonly GroupSensorRow[], next: readonly GroupSensorRow[]): boolean {
  return (
    stored.length === next.length &&
    stored.every((r, i) => {
      const n = next[i];
      return n !== undefined && r.id === n.id && sameSensor(r, n);
    })
  );
}

/** Store `rows` as the group's profile: rows kept by id updated, the others deleted. */
export function writeProfile(tx: DbOrTx, groupId: string, rows: readonly GroupSensorRow[]): void {
  const ids = rows.map((r) => r.id);
  tx.delete(agentGroupSensors)
    .where(and(eq(agentGroupSensors.groupId, groupId), ids.length > 0 ? notInArray(agentGroupSensors.id, ids) : undefined))
    .run();
  for (const r of rows) {
    const values = { position: r.position, kind: r.kind, enabled: r.enabled, config: r.config };
    tx.insert(agentGroupSensors)
      .values({ id: r.id, groupId, ...values })
      .onConflictDoUpdate({ target: agentGroupSensors.id, set: values })
      .run();
  }
}

/** Charge the token files of a member's sensors to its budget, as its heartbeat does; their own faults are not the group's. */
function chargeFiles(tx: DbOrTx, sealer: Sealer, kind: string, files: readonly DecoyFile[], budget: DecoyBudget): void {
  for (const f of files) decoyFilesError(tx, sealer, kind, [f], budget);
}

/**
 * Give `profile` to the agents `agentIds` (each a member of the group, or
 * joining it). Each member is checked first with its rows as they would be,
 * its own and the profile's in delivery order: sensorRuleErrors (a port two
 * enabled sensors bind, the cap with its active breadcrumbs, a file_watch
 * path for its platform), a profile file_watch on a breadcrumb's path, and
 * the profile's token files within its decoy budget after its own. A member
 * that breaks any is refused, with every rule it breaks; when one is,
 * nothing is written (the caller throws to roll back what it wrote).
 * Otherwise each member's row of each profile sensor is inserted, or
 * updated in place (its id kept, its state cleared, changed_at set) when it
 * differs, its rows of sensors no longer in the profile deleted, each row's
 * token bound to it, and its sensors_version raised once when any of its
 * rows changed. `changed`: those members.
 */
export function materialise(
  tx: DbOrTx,
  sealer: Sealer,
  groupId: string,
  profile: readonly GroupSensorRow[],
  agentIds: readonly string[],
  now: Date,
): { changed: string[]; refusals: MemberRefusal[] } {
  const groupName = tx.select({ name: agentGroups.name }).from(agentGroups).where(eq(agentGroups.id, groupId)).get()?.name ?? groupId;
  const label = (p: GroupSensorRow) => groupSensorLabel(groupName, p.position);
  const refusals: MemberRefusal[] = [];
  const writes: { agentId: string; mine: (typeof agentSensors.$inferSelect)[] }[] = [];
  for (const agentId of agentIds) {
    const agent = tx
      .select({ hostname: agents.hostname, platform: agents.platform })
      .from(agents)
      .where(eq(agents.id, agentId))
      .get();
    if (agent === undefined) continue;
    const rows = tx.select().from(agentSensors).where(eq(agentSensors.agentId, agentId)).orderBy(...SENSOR_ORDER).all();
    const isMine = (r: (typeof rows)[number]) => r.groupSensorId !== null && r.groupId === groupId;
    // Its own rows (and any row of another group) stay as they are.
    const others = rows.filter((r) => !isMine(r));
    let own = 0;
    const would: RuleRow[] = [
      ...others.map((r) => ({
        kind: r.kind,
        enabled: r.enabled,
        config: isConfigObject(r.config) ? r.config : {},
        label: r.groupSensorId === null ? `own sensors.${own++}` : `sensor ${r.id}`,
      })),
      ...profile.map((p) => ({ kind: p.kind, enabled: p.enabled, config: p.config, label: label(p) })),
    ];
    const errors = sensorRuleErrors(agent, would, activeBreadcrumbCount(tx, agentId));
    // The agent will not remove a breadcrumb's file a file_watch watches, and
    // a breadcrumb that is not final keeps its path.
    const host = hostPlatformOf(agent.platform);
    const crumbPaths = host === null ? [] : pathsInUse(tx, agentId);
    for (const p of profile) {
      const path = p.config["path"];
      if (host === null || !p.enabled || typeof path !== "string") continue;
      const hit = crumbPaths.find((b) => sensorUsesPath(host, p.kind, path, b.path));
      if (hit === undefined) continue;
      errors.push({
        error: "breadcrumb_path",
        message:
          `${label(p)}: breadcrumb ${hit.id} has its file at ${hit.path}, which this ${p.kind} sensor would use: ` +
          "retire or abandon the breadcrumb first, or choose another path",
      });
    }
    // Its own token files come first in its budget, as in its heartbeat.
    const budget = decoyBudget();
    for (const r of others) chargeFiles(tx, sealer, r.kind, storedDecoyFiles(r.config), budget);
    for (const p of profile) {
      const problem = decoyFilesError(tx, sealer, p.kind, storedDecoyFiles(p.config), budget);
      if (problem !== null) errors.push({ error: "decoy_files", message: `${label(p)}: ${problem}` });
    }
    const first = errors[0];
    if (first !== undefined) {
      refusals.push({ agentId, hostname: agent.hostname, error: first.error, message: errors.map((e) => e.message).join("; ") });
      continue;
    }
    writes.push({ agentId, mine: rows.filter(isMine) });
  }
  if (refusals.length > 0) return { changed: [], refusals };

  const at = now.toISOString();
  const inProfile = new Set(profile.map((p) => p.id));
  const changed: string[] = [];
  for (const { agentId, mine } of writes) {
    const byProfileSensor = new Map(mine.map((r) => [r.groupSensorId, r]));
    const gone = mine.filter((r) => r.groupSensorId === null || !inProfile.has(r.groupSensorId)).map((r) => r.id);
    let rowsChanged = gone.length > 0;
    if (gone.length > 0) tx.delete(agentSensors).where(and(eq(agentSensors.agentId, agentId), inArray(agentSensors.id, gone))).run();
    for (const p of profile) {
      const row = byProfileSensor.get(p.id);
      if (row === undefined) {
        tx.insert(agentSensors)
          .values({
            id: newId("sns"),
            agentId,
            kind: p.kind,
            enabled: p.enabled,
            config: p.config,
            createdAt: at,
            changedAt: at,
            groupId,
            groupSensorId: p.id,
          })
          .run();
        rowsChanged = true;
      } else if (!sameSensor(row, p)) {
        tx.update(agentSensors)
          .set({ kind: p.kind, enabled: p.enabled, config: p.config, state: null, stateError: null, stateAt: null, changedAt: at })
          .where(and(eq(agentSensors.id, row.id), eq(agentSensors.agentId, agentId)))
          .run();
        rowsChanged = true;
      }
      const tokenId = p.config["token_id"];
      if (typeof tokenId === "string") bindToken(tx, agentId, tokenId, at);
    }
    if (rowsChanged) {
      bumpSensorsVersion(tx, agentId, null);
      changed.push(agentId);
    }
  }
  return { changed, refusals: [] };
}

/**
 * The agent leaves its group: its rows of the group's profile are deleted
 * and its group_id cleared; its sensors_version rises when a row went.
 * Its token bindings stay (a binding goes only with the agent). `removed`:
 * how many of its rows went; `stopped`: the kinds of those that were
 * enabled, in delivery order.
 */
export function releaseMember(tx: DbOrTx, agentId: string): { removed: number; stopped: string[] } {
  const mine = and(eq(agentSensors.agentId, agentId), isNotNull(agentSensors.groupSensorId));
  const stopped = tx
    .select({ kind: agentSensors.kind, enabled: agentSensors.enabled })
    .from(agentSensors)
    .where(mine)
    .orderBy(...SENSOR_ORDER)
    .all()
    .filter((r) => r.enabled)
    .map((r) => r.kind);
  const removed = tx.delete(agentSensors).where(mine).run().changes;
  tx.update(agents).set({ groupId: null }).where(eq(agents.id, agentId)).run();
  if (removed > 0) bumpSensorsVersion(tx, agentId, null);
  return { removed, stopped };
}
