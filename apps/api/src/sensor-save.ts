/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, eq, sql } from "drizzle-orm";
import {
  hostPathKey,
  hostPlatformOf,
  MAX_AGENT_SENSORS,
  portClashes,
  SENSOR_DEFAULT_PORTS,
  type AgentSensorInput,
  type HostSensor,
  type MemberRefusal,
} from "@f0/deception-shared";
import type { DbOrTx } from "./alerts/outbox.js";
import { hostLabel } from "./alerts/render.js";
import { safeText } from "./safe-text.js";
import { agentGroupSensors, agents, agentSensors } from "./db/schema.js";

// What a save of an agent's sensors keeps, and the rules a set of sensors
// on one host is held to: by PUT /api/v1/agents/:id/sensors for the agent's
// own rows, and per member by a group's save.

/**
 * An agent's sensors in the order they are delivered: its own first, in the
 * order they were saved (creation time, then insertion order: ids are
 * random), then its group's in the profile's order (plan's call, decision 4).
 */
export const SENSOR_ORDER = [
  sql`${agentSensors.groupSensorId} IS NOT NULL`,
  sql`(SELECT ${agentGroupSensors.position} FROM ${agentGroupSensors} WHERE ${agentGroupSensors.id} = ${agentSensors.groupSensorId})`,
  asc(agentSensors.createdAt),
  sql`rowid`,
] as const;

/** How a refusal names a row of a group's profile: its index in the group's body, and the group. */
export function groupSensorLabel(groupName: string, position: number): string {
  return `sensors.${position} of group ${hostLabel(groupName)}`;
}

/**
 * Add one to the agent's `sensors_version`, only while it is still `from`
 * (null: whatever it is). The new version; null when no row changed: no
 * such agent, or a `from` someone else's change has passed.
 */
export function bumpSensorsVersion(tx: DbOrTx, agentId: string, from: number | null): number | null {
  const where = from === null ? eq(agents.id, agentId) : and(eq(agents.id, agentId), eq(agents.sensorsVersion, from));
  const row = tx
    .update(agents)
    .set({ sensorsVersion: sql`${agents.sensorsVersion} + 1` })
    .where(where)
    .returning({ version: agents.sensorsVersion })
    .get();
  return row?.version ?? null;
}

/** A stored row of the agent's own (`group_sensor_id` null). */
export interface OwnRow {
  id: string;
  kind: string;
  enabled: boolean;
  config: unknown;
}

/** JSON with every object's keys sorted: two configs that differ only in key order read the same. */
function canonical(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) =>
    typeof v === "object" && v !== null && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : v,
  );
}

/** Whether two sensors are the same: kind, enabled and config (key order aside). */
export function sameSensor(a: { kind: string; enabled: boolean; config: unknown }, b: { kind: string; enabled: boolean; config: unknown }): boolean {
  return a.kind === b.kind && a.enabled === b.enabled && canonical(a.config) === canonical(b.config);
}

/**
 * What a save does with the agent's own stored rows. A sent row with an id
 * keeps that row (`changed` when its kind, enabled or config differs); then
 * a sent row without one keeps the first stored row not yet kept that is
 * identical to it (an older console sends no ids), so an unchanged sensor
 * keeps its id, its state and its panics. The other sent rows are new; the
 * stored rows none kept are removed. `foreignIds`: sent ids that name no
 * own row (another agent's, a group's, none at all, or one already named).
 * `keep` and `insert` are in the order sent.
 */
export function planOwnRows(
  stored: readonly OwnRow[],
  sent: readonly AgentSensorInput[],
): {
  keep: { id: string; input: AgentSensorInput; changed: boolean }[];
  insert: AgentSensorInput[];
  remove: string[];
  foreignIds: string[];
} {
  const byId = new Map(stored.map((r) => [r.id, r]));
  const taken = new Set<string>();
  const kept = new Map<number, { id: string; input: AgentSensorInput; changed: boolean }>();
  const foreignIds: string[] = [];
  sent.forEach((input, i) => {
    if (input.id === undefined) return;
    const row = byId.get(input.id);
    if (row === undefined || taken.has(row.id)) {
      foreignIds.push(input.id);
      return;
    }
    taken.add(row.id);
    kept.set(i, { id: row.id, input, changed: !sameSensor(row, input) });
  });
  sent.forEach((input, i) => {
    if (input.id !== undefined) return;
    const row = stored.find((r) => !taken.has(r.id) && sameSensor(r, input));
    if (row === undefined) return;
    taken.add(row.id);
    kept.set(i, { id: row.id, input, changed: false });
  });
  const keep: { id: string; input: AgentSensorInput; changed: boolean }[] = [];
  const insert: AgentSensorInput[] = [];
  sent.forEach((input, i) => {
    const k = kept.get(i);
    if (k !== undefined) keep.push(k);
    else if (input.id === undefined) insert.push(input);
  });
  return { keep, insert, remove: stored.filter((r) => !taken.has(r.id)).map((r) => r.id), foreignIds };
}

/**
 * A listening sensor's config with a `port` given as a decimal string of a
 * port (1 to 65535) stored as that number: the agent reads a port only as a
 * JSON number and binds its default for a string, while the clash check
 * (sensorPort) reads the string. Any other config is returned as it is (a
 * string that is no port reads as the default on both sides).
 */
export function portAsNumber<T extends Record<string, unknown>>(kind: string, config: T): T {
  const port = config["port"];
  if (!Object.hasOwn(SENSOR_DEFAULT_PORTS, kind) || typeof port !== "string" || !/^[0-9]{1,5}$/.test(port)) return config;
  const n = Number(port);
  return n >= 1 && n <= 65535 ? { ...config, port: n } : config;
}

/**
 * Whether a listening sensor's config names a `port` that is no port: not
 * a whole number from 1 to 65535 (after portAsNumber, so a decimal string
 * of one is a port). The agent reads a port only as a JSON number and binds
 * whatever whole part it has (0: any port the system picks), or its default
 * for anything else, so such a value would make it bind a port the clash
 * check does not see. A sensor without `port` binds its kind's default.
 */
export function portInvalid(kind: string, config: Record<string, unknown>): boolean {
  if (!Object.hasOwn(SENSOR_DEFAULT_PORTS, kind) || !Object.hasOwn(config, "port")) return false;
  const port = portAsNumber(kind, config)["port"];
  return !(typeof port === "number" && Number.isInteger(port) && port >= 1 && port <= 65535);
}

/**
 * A sensor as the host rules see it, and how a refusal names it: `label`,
 * else `sensors.<i>` (its index in the rows checked, which is its index in
 * the body of an agent's own save).
 */
export interface RuleRow extends HostSensor {
  label?: string;
}

/**
 * The rules one host's sensors break, in the order the agent is given them
 * (`rows`: its own, then its group's), with `breadcrumbs` active
 * breadcrumbs beside them: two enabled sensors on one port (port_clash,
 * each later one named against the first), more than MAX_AGENT_SENSORS in
 * all (too_many_sensors), and an enabled file_watch whose path is not
 * absolute on the agent's platform, or on a platform the host path rules
 * do not cover (path_platform, platform_unknown). Empty: none.
 */
export function sensorRuleErrors(
  agent: { platform: string },
  rows: readonly RuleRow[],
  breadcrumbs: number,
): { error: MemberRefusal["error"]; message: string }[] {
  const errors: { error: MemberRefusal["error"]; message: string }[] = [];
  const name = (i: number) => rows[i]?.label ?? `sensors.${i}`;
  for (const c of portClashes(rows)) {
    errors.push({ error: "port_clash", message: `${name(c.first)} and ${name(c.second)} both listen on port ${c.port}` });
  }
  if (rows.length + breadcrumbs > MAX_AGENT_SENSORS) {
    errors.push({
      error: "too_many_sensors",
      message:
        `${rows.length} sensors and ${breadcrumbs} breadcrumbs are over the ${MAX_AGENT_SENSORS} an agent runs; ` +
        "retire breadcrumbs or remove sensors",
    });
  }
  const host = hostPlatformOf(agent.platform);
  let unknownNamed = false;
  rows.forEach((s, i) => {
    if (s.kind !== "file_watch" || !s.enabled) return;
    if (host === null) {
      if (!unknownNamed) {
        unknownNamed = true;
        errors.push({
          error: "platform_unknown",
          message:
            `this agent reports its platform as ${JSON.stringify(safeText(agent.platform, 64))}, which the host path rules ` +
            "do not cover: a file_watch path cannot be checked for it",
        });
      }
      return;
    }
    const path = s.config["path"];
    if (typeof path !== "string" || hostPathKey(host, path) === null) {
      // The path is not repeated: it may be long, and the caller has it.
      const why = `not an absolute path on a ${host} host, which a file_watch sensor watches`;
      errors.push({
        error: "path_platform",
        message: s.label === undefined ? `sensors.${i}.config.path: ${why}` : `${s.label}: its config.path is ${why}`,
      });
    }
  });
  return errors;
}
