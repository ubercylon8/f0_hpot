/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { readFileSync } from "node:fs";
import { describe, it, expect } from "vitest";
import {
  AGENT_GROUP_DESCRIPTION_MAX,
  AGENT_GROUP_MEMBERS_PER_CALL,
  AGENT_GROUP_NAME_MAX,
  agentApprovalSchema,
  agentGroupDetailSchema,
  agentGroupInputSchema,
  agentGroupListSchema,
  agentGroupMembersSchema,
  agentGroupSaveSchema,
  agentGroupSchema,
  agentListViewSchema,
  agentSensorInputSchema,
  agentSensorsSaveSchema,
  agentSummarySchema,
  DEFAULT_PERSONA,
  enrollApprovalSchema,
  GROUP_SENSOR_KINDS,
  groupSensorInputSchema,
  groupSensorKindSchema,
  MAX_AGENT_GROUPS,
  memberRefusalSchema,
  PERSONA_OS,
  personaConflict,
  portClashes,
  SENSOR_DEFAULT_PORTS,
  sensorKindSchema,
  sensorPort,
} from "./index.js";

const on = (kind: string, config: Record<string, unknown> = {}) => ({ kind, enabled: true, config });
const off = (kind: string, config: Record<string, unknown> = {}) => ({ kind, enabled: false, config });
const sensorId = (prefix: string) => `${prefix}_${"a1b2c3d4e5f6"}`;

describe("sensorPort", () => {
  it("reads a sensor's port as the agent does, else its default", () => {
    expect(sensorPort("ssh", {})).toBe(2222);
    expect(sensorPort("ssh", { port: 2200 })).toBe(2200);
    expect(sensorPort("ssh", { port: "2200" })).toBe(2200);
    expect(sensorPort("http_login", {})).toBe(8081);
    expect(sensorPort("smb", {})).toBe(445);
    expect(sensorPort("rdp", {})).toBe(3389);
    expect(SENSOR_DEFAULT_PORTS).toEqual({ ssh: 2222, http_login: 8081, smb: 445, rdp: 3389 });
  });

  it("falls back to the default for a port that is not one", () => {
    for (const port of [0, "22x", 65536, -1, 22.5, "", " 22", "0x16", null, true, [22], {}]) {
      expect(sensorPort("ssh", { port }), JSON.stringify(port)).toBe(2222);
    }
    expect(sensorPort("ssh", { port: 65535 })).toBe(65535);
    expect(sensorPort("ssh", { port: "1" })).toBe(1);
  });

  it("is null for a kind that listens on no port", () => {
    expect(sensorPort("file_watch", {})).toBeNull();
    expect(sensorPort("file_watch", { port: 2222 })).toBeNull();
    expect(sensorPort("planted_credential", {})).toBeNull();
    expect(sensorPort("winlog", {})).toBeNull();
    for (const kind of ["toString", "constructor", "__proto__", "SSH", ""]) expect(sensorPort(kind, {}), kind).toBeNull();
  });
});

describe("portClashes", () => {
  it("finds two sensors on one port, by their indexes", () => {
    expect(portClashes([on("ssh"), on("ssh", { port: 2222 })])).toEqual([{ port: 2222, first: 0, second: 1 }]);
    expect(portClashes([on("smb"), on("rdp"), on("http_login", { port: 445 })])).toEqual([{ port: 445, first: 0, second: 2 }]);
  });

  it("ignores a disabled sensor and a sensor without a port", () => {
    expect(portClashes([on("ssh"), off("ssh")])).toEqual([]);
    expect(portClashes([off("ssh"), on("ssh"), on("file_watch"), on("file_watch")])).toEqual([]);
    expect(portClashes([on("ssh"), on("http_login"), on("smb"), on("rdp")])).toEqual([]);
  });

  it("names each later sensor against the first on its port", () => {
    expect(portClashes([on("ssh"), on("ssh"), on("ssh", { port: "2222" })])).toEqual([
      { port: 2222, first: 0, second: 1 },
      { port: 2222, first: 0, second: 2 },
    ]);
  });
});

describe("personas", () => {
  it("holds the table in test-vectors/personas.json", () => {
    const vector = JSON.parse(readFileSync(new URL("../test-vectors/personas.json", import.meta.url), "utf8")) as {
      default: string;
      personas: Record<string, string>;
    };
    expect(PERSONA_OS).toEqual(vector.personas);
    expect(DEFAULT_PERSONA).toBe(vector.default);
    expect(PERSONA_OS).toEqual({
      "windows-server-2019": "windows",
      "windows-server-2022": "windows",
      "windows-11": "windows",
      "samba-ubuntu-2204": "linux",
    });
    expect(DEFAULT_PERSONA).toBe("windows-server-2019");
  });

  it("names the sensors of each operating system when a host would present both", () => {
    expect(personaConflict([on("ssh"), on("rdp")])).toEqual({ linux: ["ssh"], windows: ["rdp"] });
    expect(personaConflict([on("ssh"), on("smb")])).toEqual({ linux: ["ssh"], windows: ["smb (windows-server-2019)"] });
    expect(personaConflict([on("ssh"), on("smb", { persona: "no-such-persona" })])).toEqual({
      linux: ["ssh"],
      windows: ["smb (windows-server-2019)"],
    });
    expect(personaConflict([on("smb", { persona: "samba-ubuntu-2204" }), on("rdp"), on("smb", { persona: "windows-11" })])).toEqual({
      linux: ["smb (samba-ubuntu-2204)"],
      windows: ["rdp", "smb (windows-11)"],
    });
  });

  it("is null when one operating system is presented, or none", () => {
    expect(personaConflict([on("ssh"), on("smb", { persona: "samba-ubuntu-2204" })])).toBeNull();
    expect(personaConflict([on("ssh"), off("rdp")])).toBeNull();
    expect(personaConflict([on("rdp"), on("smb"), on("http_login"), on("file_watch")])).toBeNull();
    expect(personaConflict([on("ssh"), on("http_login"), on("file_watch")])).toBeNull();
    expect(personaConflict([])).toBeNull();
    // A persona that names an Object.prototype member is not a persona.
    expect(personaConflict([on("ssh"), on("smb", { persona: "toString" })])).toEqual({
      linux: ["ssh"],
      windows: ["smb (windows-server-2019)"],
    });
  });
});

describe("approval", () => {
  it("knows the two enrolment modes and the two agent states", () => {
    expect(enrollApprovalSchema.options).toEqual(["required", "auto"]);
    expect(agentApprovalSchema.options).toEqual(["pending", "approved"]);
  });
});

describe("group sensor kinds", () => {
  it("are the listening and watching kinds, never a host write or winlog", () => {
    expect([...GROUP_SENSOR_KINDS]).toEqual(["ssh", "http_login", "smb", "rdp", "file_watch"]);
    expect(groupSensorKindSchema.options).toEqual([...GROUP_SENSOR_KINDS]);
    for (const k of GROUP_SENSOR_KINDS) expect(sensorKindSchema.safeParse(k).success, k).toBe(true);
    expect(groupSensorKindSchema.safeParse("planted_credential").success).toBe(false);
    expect(groupSensorKindSchema.safeParse("winlog").success).toBe(false);
  });
});

describe("agentSensorsSaveSchema", () => {
  it("takes sensors with or without their ids, and the version they were edited from", () => {
    const parsed = agentSensorsSaveSchema.parse({
      sensors: [{ id: sensorId("sns"), kind: "ssh", config: { port: 2200 } }, { kind: "winlog" }],
      sensorsVersion: 3,
    });
    expect(parsed).toEqual({
      sensors: [
        { id: sensorId("sns"), kind: "ssh", enabled: true, config: { port: 2200 } },
        { kind: "winlog", enabled: true, config: {} },
      ],
      sensorsVersion: 3,
    });
    // The route, not the schema, answers a save without its version.
    expect(agentSensorsSaveSchema.safeParse({ sensors: [] }).success).toBe(true);
  });

  it("refuses an unknown key, an id of another shape and a bad version", () => {
    const ok = (v: unknown) => agentSensorsSaveSchema.safeParse(v).success;
    expect(ok({ sensors: [], sensorsVersion: 0, extra: 1 })).toBe(false);
    for (const id of [sensorId("ags"), "sns_A1B2C3D4E5F6", "sns_a1b2c3d4e5f", "sns_a1b2c3d4e5f6a", "x", ""]) {
      expect(ok({ sensors: [{ id, kind: "ssh" }], sensorsVersion: 0 }), id).toBe(false);
    }
    for (const sensorsVersion of [-1, 1.5, "1", null]) {
      expect(ok({ sensors: [], sensorsVersion }), String(sensorsVersion)).toBe(false);
    }
  });

  it("caps the sensors at 64", () => {
    const many = (n: number) => Array.from({ length: n }, () => ({ kind: "file_watch" }));
    expect(agentSensorsSaveSchema.safeParse({ sensors: many(64), sensorsVersion: 0 }).success).toBe(true);
    expect(agentSensorsSaveSchema.safeParse({ sensors: many(65), sensorsVersion: 0 }).success).toBe(false);
  });

  it("keeps files and a share to the sensors that serve them", () => {
    const files = [{ name: "a.txt", text: "x" }];
    expect(agentSensorInputSchema.safeParse({ kind: "smb", config: { files, share: "data" } }).success).toBe(true);
    expect(agentSensorInputSchema.safeParse({ kind: "ssh", config: { files } }).success).toBe(true);
    const refused = agentSensorInputSchema.safeParse({ kind: "rdp", config: { files, share: "data" } });
    expect(refused.success).toBe(false);
    expect(refused.error?.issues.map((i) => i.path.join("."))).toEqual(["config.files", "config.share"]);
    expect(agentSensorInputSchema.safeParse({ kind: "smb", config: { banner: "\n" } }).success).toBe(false);
  });
});

describe("groupSensorInputSchema", () => {
  it("takes a group kind and a group sensor id only", () => {
    const ok = (v: unknown) => groupSensorInputSchema.safeParse(v).success;
    expect(ok({ id: sensorId("ags"), kind: "smb", config: { share: "data" } })).toBe(true);
    expect(ok({ kind: "file_watch" })).toBe(true);
    expect(ok({ id: sensorId("sns"), kind: "smb" })).toBe(false);
    expect(ok({ kind: "planted_credential" })).toBe(false);
    expect(ok({ kind: "winlog" })).toBe(false);
    expect(ok({ kind: "http_login", config: { files: [] } })).toBe(false);
  });
});

describe("agent group input", () => {
  it("trims the name and description, empty description to null, sensors defaulted", () => {
    expect(agentGroupInputSchema.parse({ name: "  web tier ", description: "  " })).toEqual({
      name: "web tier",
      description: null,
      sensors: [],
    });
    expect(agentGroupInputSchema.parse({ name: "a", description: " b " })).toEqual({ name: "a", description: "b", sensors: [] });
    expect(agentGroupInputSchema.parse({ name: "a" })).toEqual({ name: "a", sensors: [] });
  });

  it("bounds the name, description and sensors, and refuses unknown keys", () => {
    const ok = (v: unknown) => agentGroupInputSchema.safeParse(v).success;
    expect(AGENT_GROUP_NAME_MAX).toBe(80);
    expect(AGENT_GROUP_DESCRIPTION_MAX).toBe(500);
    expect(ok({ name: "n".repeat(80) })).toBe(true);
    expect(ok({ name: "n".repeat(81) })).toBe(false);
    expect(ok({ name: "   " })).toBe(false);
    expect(ok({})).toBe(false);
    expect(ok({ name: "a", description: "d".repeat(500) })).toBe(true);
    expect(ok({ name: "a", description: "d".repeat(501) })).toBe(false);
    expect(ok({ name: "a", sensors: Array.from({ length: 64 }, () => ({ kind: "ssh" })) })).toBe(true);
    expect(ok({ name: "a", sensors: Array.from({ length: 65 }, () => ({ kind: "ssh" })) })).toBe(false);
    expect(ok({ name: "a", sensors: [{ kind: "winlog" }] })).toBe(false);
    expect(ok({ name: "a", members: [] })).toBe(false);
  });

  it("a save names its version and changes only what it sends", () => {
    expect(agentGroupSaveSchema.parse({ version: 1 })).toEqual({ version: 1 });
    expect(agentGroupSaveSchema.parse({ version: 2, description: "" })).toEqual({ version: 2, description: null });
    expect(agentGroupSaveSchema.parse({ version: 2, sensors: [{ kind: "rdp" }] })).toEqual({
      version: 2,
      sensors: [{ kind: "rdp", enabled: true, config: {} }],
    });
    for (const bad of [{}, { version: 0 }, { version: 1.5 }, { version: 1, name: "" }, { version: 1, extra: 1 }]) {
      expect(agentGroupSaveSchema.safeParse(bad).success, JSON.stringify(bad)).toBe(false);
    }
  });

  it("a member call takes 1 to 200 agent ids", () => {
    const ids = (n: number) => Array.from({ length: n }, (_, i) => `agt_${i}`);
    expect(MAX_AGENT_GROUPS).toBe(200);
    expect(AGENT_GROUP_MEMBERS_PER_CALL).toBe(200);
    expect(agentGroupMembersSchema.safeParse({ agentIds: ids(200) }).success).toBe(true);
    expect(agentGroupMembersSchema.safeParse({ agentIds: ids(201) }).success).toBe(false);
    expect(agentGroupMembersSchema.safeParse({ agentIds: [] }).success).toBe(false);
    expect(agentGroupMembersSchema.safeParse({ agentIds: [""] }).success).toBe(false);
    expect(agentGroupMembersSchema.safeParse({ agentIds: ["a".repeat(65)] }).success).toBe(false);
    expect(agentGroupMembersSchema.safeParse({ agentIds: ["agt_1"], extra: 1 }).success).toBe(false);
  });
});

describe("group and summary answers", () => {
  const at = "2026-12-13T00:00:00.000Z";

  it("a group carries its profile and member count", () => {
    const group = {
      id: "grp_1",
      name: "web tier",
      description: null,
      version: 1,
      sensors: [{ id: sensorId("ags"), kind: "ssh", enabled: true, config: { port: 2200 } }],
      memberCount: 3,
      createdAt: at,
      updatedAt: at,
    };
    expect(agentGroupSchema.parse(group)).toEqual(group);
    expect(agentGroupSchema.safeParse({ ...group, sensors: [{ ...group.sensors[0], kind: "winlog" }] }).success).toBe(false);
  });

  it("a group's page lists its members and the persona warnings", () => {
    const group = {
      id: "agg_1",
      name: "web tier",
      description: "edge hosts",
      version: 2,
      sensors: [],
      memberCount: 1,
      createdAt: at,
      updatedAt: at,
    };
    const detail = {
      group,
      members: [{ id: "agt_1", hostname: "host-a", platform: "linux/amd64", status: "online", approval: "approved", sensorsVersion: 3 }],
      personaWarnings: [{ agentId: "agt_1", hostname: "host-a", conflict: { linux: ["ssh"], windows: ["rdp"] } }],
    };
    expect(agentGroupDetailSchema.parse(detail)).toEqual(detail);
    expect(agentGroupListSchema.parse({ groups: [group] })).toEqual({ groups: [group] });
    expect(agentGroupDetailSchema.safeParse({ ...detail, members: [{ ...detail.members[0], sensorsVersion: -1 }] }).success).toBe(false);
  });

  it("a refused member names the rule it breaks", () => {
    const refusal = { agentId: "agt_1", hostname: "host-a", error: "port_clash", message: "sensors.0 and sensors.2 both listen on port 2222" };
    expect(memberRefusalSchema.parse(refusal)).toEqual(refusal);
    expect(memberRefusalSchema.shape.error.options).toEqual([
      "port_clash",
      "too_many_sensors",
      "platform_unknown",
      "path_platform",
      "breadcrumb_path",
      "decoy_files",
    ]);
    expect(memberRefusalSchema.safeParse({ ...refusal, error: "other" }).success).toBe(false);
  });

  it("an agent summary has counts and no sensors", () => {
    const summary = {
      id: "agt_1",
      hostname: "host-a",
      platform: "linux/amd64",
      version: "0.1.0",
      memo: null,
      status: "online",
      lastSeenAt: at,
      reenrollUntil: null,
      lastSourceIp: "198.51.100.7",
      hostWrites: null,
      approval: "approved",
      groupId: null,
      sensorsVersion: 4,
      sensorCounts: { total: 3, enabled: 2, failed: 1 },
    };
    expect(agentSummarySchema.parse(summary)).toEqual(summary);
    expect(agentSummarySchema.parse({ ...summary, sensors: [] })).not.toHaveProperty("sensors");
    expect(agentSummarySchema.safeParse({ ...summary, approval: "rejected" }).success).toBe(false);
    expect(agentListViewSchema.options).toEqual(["full", "summary"]);
  });
});
