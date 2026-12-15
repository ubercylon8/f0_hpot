/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import {
  agentApprovalSchema,
  agentStatusSchema,
  FILE_SERVING_SENSOR_KINDS,
  hostWriteStatusSchema,
  MAX_AGENT_SENSORS,
  sensorConfigSchema,
  sensorKindSchema,
  type SensorConfig,
  type SensorKind,
} from "./agent.js";

// Fleet policy: sensor profiles shared by a group of agents, the version an
// agent's sensors are edited from, enrolment approval, and the two checks a
// set of sensors is held to on one host (a port two sensors would both bind,
// and a host that would present two operating systems).

/**
 * The sensor kinds a group profile may hold: the ones that listen or watch.
 * Never `planted_credential` (a write to the host) or `winlog` (its token
 * list stays per agent).
 */
export const GROUP_SENSOR_KINDS = ["ssh", "http_login", "smb", "rdp", "file_watch"] as const satisfies readonly SensorKind[];
export const groupSensorKindSchema = z.enum(GROUP_SENSOR_KINDS);
export type GroupSensorKind = z.infer<typeof groupSensorKindSchema>;

/**
 * The port each listening sensor binds when its config names none: the
 * defaults of the agent's `intVal(cfg, "port", …)` (agent/internal/sensors).
 */
export const SENSOR_DEFAULT_PORTS = { ssh: 2222, http_login: 8081, smb: 445, rdp: 3389 } as const;

/**
 * The port a sensor listens on: its config's `port` when that is an integer
 * from 1 to 65535 or a decimal string of one, else the kind's default; null
 * for a kind that listens on none.
 */
export function sensorPort(kind: string, config: Record<string, unknown>): number | null {
  if (!Object.hasOwn(SENSOR_DEFAULT_PORTS, kind)) return null;
  const fallback = SENSOR_DEFAULT_PORTS[kind as keyof typeof SENSOR_DEFAULT_PORTS];
  const raw = config["port"];
  const port =
    typeof raw === "number" ? raw : typeof raw === "string" && /^[0-9]{1,5}$/.test(raw) ? Number(raw) : Number.NaN;
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : fallback;
}

/** A sensor as the host checks see it. */
export interface HostSensor {
  kind: string;
  enabled: boolean;
  config: Record<string, unknown>;
}

/**
 * The enabled sensors that would bind a port an earlier enabled sensor in
 * the list binds: each as `second`, with the index of the first sensor on
 * that port as `first`. Disabled sensors bind nothing.
 */
export function portClashes(sensors: readonly HostSensor[]): { port: number; first: number; second: number }[] {
  const holder = new Map<number, number>();
  const clashes: { port: number; first: number; second: number }[] = [];
  sensors.forEach((s, i) => {
    if (!s.enabled) return;
    const port = sensorPort(s.kind, s.config);
    if (port === null) return;
    const first = holder.get(port);
    if (first === undefined) holder.set(port, i);
    else clashes.push({ port, first, second: i });
  });
  return clashes;
}

/**
 * The operating system each server persona of the agent presents
 * (agent/internal/sensors/persona.go). Held to the agent's list by
 * packages/shared/test-vectors/personas.json, which a test on each side
 * reads, so a persona added on one side alone fails a test.
 */
export const PERSONA_OS: Readonly<Record<string, "linux" | "windows">> = {
  "windows-server-2019": "windows",
  "windows-server-2022": "windows",
  "windows-11": "windows",
  "samba-ubuntu-2204": "linux",
};

/** The persona an SMB sensor presents when its config names none, or one the agent does not know. */
export const DEFAULT_PERSONA = "windows-server-2019";

/** The sensors that present each operating system, by label (`ssh`, `rdp`, `smb (<persona>)`). */
export interface PersonaConflict {
  linux: string[];
  windows: string[];
}

/**
 * The enabled sensors that would make one host look like both Linux and
 * Windows: `ssh` presents Linux, `rdp` Windows, `smb` its persona's system;
 * `http_login` and `file_watch` present none. Null unless both lists have
 * a sensor. A warning only: it never refuses a save.
 */
export function personaConflict(sensors: readonly HostSensor[]): PersonaConflict | null {
  const found: PersonaConflict = { linux: [], windows: [] };
  for (const s of sensors) {
    if (!s.enabled) continue;
    if (s.kind === "ssh") found.linux.push("ssh");
    else if (s.kind === "rdp") found.windows.push("rdp");
    else if (s.kind === "smb") {
      const asked = s.config["persona"];
      const persona = typeof asked === "string" && Object.hasOwn(PERSONA_OS, asked) ? asked : DEFAULT_PERSONA;
      found[PERSONA_OS[persona] ?? "windows"].push(`smb (${persona})`);
    }
  }
  return found.linux.length > 0 && found.windows.length > 0 ? found : null;
}

/** Whether a managed enrolment token's agents wait for an operator's approval (`required`) or not (`auto`). */
export const enrollApprovalSchema = z.enum(["required", "auto"]);
export type EnrollApproval = z.infer<typeof enrollApprovalSchema>;

/** The most agent groups, and agent ids one member call names. */
export const MAX_AGENT_GROUPS = 200;
export const AGENT_GROUP_MEMBERS_PER_CALL = 200;
export const AGENT_GROUP_NAME_MAX = 80;
export const AGENT_GROUP_DESCRIPTION_MAX = 500;

/** Only the sensors that serve files (an SMB share, the SSH shell) take `files` or a `share`. */
function onlyFileServingTakeFiles<T extends { kind: string; config: SensorConfig }>(s: T, ctx: z.RefinementCtx<T>): void {
  if ((FILE_SERVING_SENSOR_KINDS as readonly string[]).includes(s.kind)) return;
  for (const key of ["files", "share"] as const) {
    if (s.config[key] !== undefined) {
      ctx.addIssue({ code: "custom", path: ["config", key], message: `only an smb or ssh sensor takes ${key}` });
    }
  }
}

/**
 * One sensor of an agent's own, as PUT /api/v1/agents/:id/sensors takes it.
 * `id` names a stored row of the agent's to keep; banner, share and files
 * are checked wherever they appear; other config keys are kept as sent (the
 * console keeps keys it does not show).
 */
export const agentSensorInputSchema = z
  .object({
    id: z.string().regex(/^sns_[0-9a-z]{12}$/).optional(),
    kind: sensorKindSchema,
    enabled: z.boolean().default(true),
    config: sensorConfigSchema.default({}),
  })
  .superRefine(onlyFileServingTakeFiles);
export type AgentSensorInput = z.infer<typeof agentSensorInputSchema>;

/**
 * The body of PUT /api/v1/agents/:id/sensors: the agent's own sensors, and
 * the `sensorsVersion` they were edited from. The route answers a body
 * without the version (an older console's save).
 */
export const agentSensorsSaveSchema = z
  .object({
    sensors: z.array(agentSensorInputSchema).max(MAX_AGENT_SENSORS),
    sensorsVersion: z.number().int().min(0).optional(),
  })
  .strict();
export type AgentSensorsSave = z.infer<typeof agentSensorsSaveSchema>;

/** One sensor of a group's profile: a group kind, and `id` names a stored profile sensor to keep. */
export const groupSensorInputSchema = z
  .object({
    id: z.string().regex(/^ags_[0-9a-z]{12}$/).optional(),
    kind: groupSensorKindSchema,
    enabled: z.boolean().default(true),
    config: sensorConfigSchema.default({}),
  })
  .superRefine(onlyFileServingTakeFiles);
export type GroupSensorInput = z.infer<typeof groupSensorInputSchema>;

const groupNameSchema = z.string().trim().min(1).max(AGENT_GROUP_NAME_MAX);
const groupDescriptionSchema = z
  .string()
  .trim()
  .max(AGENT_GROUP_DESCRIPTION_MAX)
  .transform((v) => (v === "" ? null : v))
  .nullable();
const groupSensorsSchema = z.array(groupSensorInputSchema).max(MAX_AGENT_SENSORS);

/** POST /api/v1/agent-groups: a new group and its profile. */
export const agentGroupInputSchema = z
  .object({
    name: groupNameSchema,
    description: groupDescriptionSchema.optional(),
    sensors: groupSensorsSchema.default([]),
  })
  .strict();
export type AgentGroupInput = z.infer<typeof agentGroupInputSchema>;

/**
 * PUT /api/v1/agent-groups/:id: what changes, and the `version` it was
 * edited from. A field left out is kept (the sensors too: no default here).
 */
export const agentGroupSaveSchema = z
  .object({
    name: groupNameSchema.optional(),
    description: groupDescriptionSchema.optional(),
    sensors: groupSensorsSchema.optional(),
    version: z.number().int().min(1),
  })
  .strict();
export type AgentGroupSave = z.infer<typeof agentGroupSaveSchema>;

/** A member add: the agents to join the group. */
export const agentGroupMembersSchema = z
  .object({ agentIds: z.array(z.string().min(1).max(64)).min(1).max(AGENT_GROUP_MEMBERS_PER_CALL) })
  .strict();
export type AgentGroupMembers = z.infer<typeof agentGroupMembersSchema>;

/** A member a group change would break a rule on, and which: the whole change is refused. */
export const memberRefusalSchema = z.object({
  agentId: z.string(),
  hostname: z.string(),
  error: z.enum(["port_clash", "too_many_sensors", "platform_unknown", "path_platform", "breadcrumb_path", "decoy_files"]),
  message: z.string(),
});
export type MemberRefusal = z.infer<typeof memberRefusalSchema>;

/** A group as the API answers it: its profile and how many agents are in it. */
export const agentGroupSchema = z.object({
  id: z.string(),
  name: z.string(),
  description: z.string().nullable(),
  version: z.number().int().min(1),
  sensors: z.array(
    z.object({
      id: z.string(),
      kind: groupSensorKindSchema,
      enabled: z.boolean(),
      config: z.record(z.string(), z.unknown()),
    }),
  ),
  memberCount: z.number().int().min(0),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
});
export type AgentGroup = z.infer<typeof agentGroupSchema>;

/** GET /api/v1/agent-groups: every group, by name. */
export const agentGroupListSchema = z.object({ groups: z.array(agentGroupSchema) });
export type AgentGroupList = z.infer<typeof agentGroupListSchema>;

/** A member of a group as the group's page lists it. */
export const agentGroupMemberSchema = z.object({
  id: z.string(),
  hostname: z.string(),
  platform: z.string(),
  status: agentStatusSchema,
  approval: agentApprovalSchema,
  sensorsVersion: z.number().int().min(0),
});
export type AgentGroupMember = z.infer<typeof agentGroupMemberSchema>;

export const personaConflictSchema = z.object({ linux: z.array(z.string()), windows: z.array(z.string()) });

/**
 * GET /api/v1/agent-groups/:id: the group, its members, and the members
 * whose own sensors beside the profile's would present two operating
 * systems (personaConflict; a warning, never a refusal).
 */
export const agentGroupDetailSchema = z.object({
  group: agentGroupSchema,
  members: z.array(agentGroupMemberSchema),
  personaWarnings: z.array(z.object({ agentId: z.string(), hostname: z.string(), conflict: personaConflictSchema })),
});
export type AgentGroupDetail = z.infer<typeof agentGroupDetailSchema>;

/** The `view` of GET /api/v1/agents: every sensor and its config (`full`), or counts only (`summary`). */
export const agentListViewSchema = z.enum(["full", "summary"]);
export type AgentListView = z.infer<typeof agentListViewSchema>;

/** A row of GET /api/v1/agents?view=summary: no sensors, no configuration, only their counts. */
export const agentSummarySchema = z.object({
  id: z.string(),
  hostname: z.string(),
  platform: z.string(),
  version: z.string(),
  memo: z.string().nullable(),
  status: agentStatusSchema,
  lastSeenAt: z.string().datetime(),
  reenrollUntil: z.string().datetime().nullable(),
  lastSourceIp: z.string().nullable(),
  hostWrites: hostWriteStatusSchema.nullable(),
  approval: agentApprovalSchema,
  groupId: z.string().nullable(),
  sensorsVersion: z.number().int().min(0),
  sensorCounts: z.object({
    total: z.number().int().min(0),
    enabled: z.number().int().min(0),
    failed: z.number().int().min(0),
  }),
});
export type AgentSummary = z.infer<typeof agentSummarySchema>;
