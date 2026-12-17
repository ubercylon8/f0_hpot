/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect } from "vitest";
import {
  ROLE_PERMISSIONS,
  roleHas,
  permissionSchema,
  CAPTURED_CREDENTIAL_FIELDS,
  accessKeyCreateInputSchema,
  auditActionSchema,
  auditActorKindSchema,
  meResponseSchema,
  authConfigResponseSchema,
  signInErrorCodeSchema,
  userIdParamsSchema,
  userListResponseSchema,
  auditQuerySchema,
  CLOUD_AUDIT_ACTIONS,
  heartbeatSensorsSchema,
  agentInfoSchema,
  systemAlertCodeSchema,
  credentialRevealSchema,
  capturedEntrySchema,
  PLACEHOLDER_SECRET_PREFIX,
  placeholderSecretRefusal,
  STEP_UP_WINDOW_MS,
  type Role,
} from "./index.js";

describe("roles", () => {
  it("grants exactly the table in §4.1", () => {
    const sorted = (r: Role) => [...ROLE_PERMISSIONS[r]].sort();
    expect(sorted("viewer")).toEqual(["read"]);
    expect(sorted("analyst")).toEqual(["credentials:reveal", "incidents:triage", "read"]);
    expect(sorted("operator")).toEqual(["agents:write", "channels:write", "incidents:triage", "read", "tokens:write"]);
    expect(sorted("admin")).toEqual([...permissionSchema.options].sort());
    expect(roleHas("operator", "credentials:reveal")).toBe(false);
    expect(roleHas("analyst", "credentials:reveal")).toBe(true);
  });
});

describe("vocabulary", () => {
  it("names the captured credential fields", () =>
    expect([...CAPTURED_CREDENTIAL_FIELDS]).toEqual(["password", "hashcat"]));

  it("has 86 audit actions", () => expect(auditActionSchema.options).toHaveLength(86));

  it("ends the audit actions with the approval, group and enrolment-token actions", () =>
    expect(auditActionSchema.options.slice(-8)).toEqual([
      "agent.approve",
      "agent.reject",
      "agent_group.create",
      "agent_group.update",
      "agent_group.delete",
      "agent_group.members_add",
      "agent_group.member_remove",
      "enrollment_token.update",
    ]));

  it("lists the organisation, triage and step-up actions", () => {
    for (const action of [
      "token.bulk_tags",
      "incident_group.ack",
      "incident_group.bulk_ack",
      "incident_group.notes",
      "incident_group.workflow",
      "known_network.create",
      "known_network.update",
      "known_network.delete",
      "suppression.create",
      "suppression.update",
      "suppression.end",
      "auth.step_up",
      "auth.step_up_failed",
    ]) {
      expect(auditActionSchema.safeParse(action).success, action).toBe(true);
    }
    expect(STEP_UP_WINDOW_MS).toBe(5 * 60_000);
  });

  it("the three cloud audit actions are listed", () => {
    for (const action of ["token.cloud_module", "token.cloud_arm", "token.cloud_credentials"]) {
      expect(auditActionSchema.options, action).toContain(action);
    }
    for (const action of CLOUD_AUDIT_ACTIONS) expect(auditActionSchema.safeParse(action).success, action).toBe(true);
  });

  it("requires a role when creating a key", () => {
    const p = (v: unknown) => accessKeyCreateInputSchema.safeParse(v).success;
    expect(p({ label: "x" })).toBe(false);
    expect(p({ label: "x", role: "viewer" })).toBe(true);
    expect(p({ label: "x", role: "viewer", expires_in_days: 0 })).toBe(false);
    expect(p({ label: "x", role: "viewer", expires_in_days: 3650 })).toBe(true);
    expect(p({ label: "x", role: "viewer", expires_in_days: 3651 })).toBe(false);
    expect(p({ label: "x", role: "viewer", extra: 1 })).toBe(false);
  });

  it("accepts a sensor state list and caps it", () => {
    const one = { id: "sns_1", kind: "ssh", state: "running", panics: 0 };
    expect(heartbeatSensorsSchema.safeParse([one]).success).toBe(true);
    expect(heartbeatSensorsSchema.safeParse([{ ...one, state: "degraded" }]).success).toBe(false);
    expect(heartbeatSensorsSchema.safeParse(Array.from({ length: 65 }, () => one)).success).toBe(false);
    expect(heartbeatSensorsSchema.safeParse([{ ...one, error: "e".repeat(501) }]).success).toBe(false);
  });

  it("a listed sensor reads unknown until its agent reports, and takes the reported fields", () => {
    const agent = {
      id: "agt_1",
      hostname: "host-a",
      platform: "linux/amd64",
      version: "0.1.0",
      status: "online",
      lastSeenAt: "2026-12-10T10:00:00.000Z",
    };
    const sensor = { kind: "ssh", enabled: true, config: {} };
    expect(agentInfoSchema.parse({ ...agent, sensors: [sensor] }).sensors[0]).toEqual({
      ...sensor,
      state: "unknown",
      stateError: null,
      stateAt: null,
      panics: 0,
      undelivered: [],
    });
    const reported = {
      ...sensor,
      state: "failed",
      stateError: "bind",
      stateAt: agent.lastSeenAt,
      panics: 2,
      undelivered: [{ name: "a.docx", reason: "over_budget" }],
    };
    expect(agentInfoSchema.parse({ ...agent, sensors: [reported] }).sensors[0]).toEqual(reported);
    expect(agentInfoSchema.safeParse({ ...agent, sensors: [{ ...sensor, state: "stopped" }] }).success).toBe(false);
    expect(
      agentInfoSchema.safeParse({ ...agent, sensors: [{ ...sensor, undelivered: [{ name: "a", reason: "lost" }] }] }).success,
    ).toBe(false);
  });

  it("carries an agent's last heartbeat address, optional for an older API", () => {
    const agent = { id: "agt_1", hostname: "h", platform: "linux", version: "1", status: "online", lastSeenAt: "2026-12-12T00:00:00.000Z", sensors: [] };
    expect(agentInfoSchema.parse(agent).lastSourceIp).toBeUndefined();
    expect(agentInfoSchema.parse({ ...agent, lastSourceIp: null }).lastSourceIp).toBeNull();
    expect(agentInfoSchema.parse({ ...agent, lastSourceIp: "198.51.100.7" }).lastSourceIp).toBe("198.51.100.7");
  });

  it("knows the six agent alert codes", () => {
    for (const c of ["agent_silent", "agent_recovered", "sensor_failed", "agent_report_refused", "agent_enroll_refused", "agent_pending_approval"])
      expect(systemAlertCodeSchema.safeParse(c).success).toBe(true);
  });

  it("an agent and its sensors carry approval, group and version, each optional for an older API", () => {
    const agent = { id: "agt_1", hostname: "h", platform: "linux", version: "1", status: "online", lastSeenAt: "2026-12-12T00:00:00.000Z" };
    const sensor = { kind: "ssh", enabled: true, config: {} };
    const old = agentInfoSchema.parse({ ...agent, sensors: [sensor] });
    expect(old).not.toHaveProperty("approval");
    expect(old.sensors[0]).not.toHaveProperty("id");
    const now = agentInfoSchema.parse({
      ...agent,
      approval: "pending",
      groupId: "grp_1",
      sensorsVersion: 2,
      sensors: [{ ...sensor, id: "sns_a1b2c3d4e5f6", groupId: null }],
    });
    expect([now.approval, now.groupId, now.sensorsVersion]).toEqual(["pending", "grp_1", 2]);
    expect([now.sensors[0]?.id, now.sensors[0]?.groupId]).toEqual(["sns_a1b2c3d4e5f6", null]);
    expect(agentInfoSchema.safeParse({ ...agent, sensors: [], approval: "auto" }).success).toBe(false);
    expect(agentInfoSchema.safeParse({ ...agent, sensors: [], sensorsVersion: -1 }).success).toBe(false);
  });
});

describe("audit query", () => {
  it("reads query-string values, defaults the limit and caps it at 200", () => {
    expect(auditQuerySchema.parse({})).toEqual({ limit: 50 });
    expect(auditQuerySchema.parse({ before: "12", limit: "200", action: "token.create", outcome: "denied" })).toEqual({
      before: 12,
      limit: 200,
      action: "token.create",
      outcome: "denied",
    });
    for (const bad of [{ limit: "201" }, { limit: "0" }, { before: "0" }, { action: "nope" }, { actor: "" }, { since: "yesterday" }])
      expect(auditQuerySchema.safeParse(bad).success).toBe(false);
    expect(auditQuerySchema.safeParse({ since: "2026-12-11T09:00:00+01:00" }).success).toBe(true);
  });
});

describe("captured entries", () => {
  it("may say a value was lost on the way, optional", () => {
    expect(capturedEntrySchema.parse({ name: "password", length: 8 })).toEqual({ name: "password", length: 8 });
    expect(capturedEntrySchema.parse({ name: "password", length: 8, lost: true })).toEqual({ name: "password", length: 8, lost: true });
    expect(capturedEntrySchema.safeParse({ name: "password", length: 8, lost: "yes" }).success).toBe(false);
  });
});

describe("credential reveal", () => {
  it("takes values by name and the expired names, and nothing but strings", () => {
    expect(credentialRevealSchema.safeParse({ secrets: { password: "x" } }).success).toBe(true);
    expect(credentialRevealSchema.safeParse({ secrets: { password: "" }, expired: ["hashcat"] }).success).toBe(true);
    expect(credentialRevealSchema.safeParse({ secrets: { password: 1 } }).success).toBe(false);
    expect(credentialRevealSchema.safeParse({ secrets: {}, expired: "hashcat" }).success).toBe(false);
    expect(credentialRevealSchema.safeParse({ expired: [] }).success).toBe(false);
  });
});

describe("placeholder secrets", () => {
  const NAMES = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN"];

  it("names the first variable that still holds a placeholder, and never its value", () => {
    expect(PLACEHOLDER_SECRET_PREFIX).toBe("change-me");
    for (const name of NAMES) {
      const refusal = placeholderSecretRefusal({ [name]: "change-me-and-the-rest" }, NAMES);
      expect(refusal).toContain(name);
      expect(refusal).toContain("openssl rand -hex 32");
      expect(refusal).not.toContain("and-the-rest");
    }
    expect(placeholderSecretRefusal({ F0_ADMIN_TOKEN: "  change-me" }, NAMES)).toContain("F0_ADMIN_TOKEN");
    expect(
      placeholderSecretRefusal({ F0_ADMIN_TOKEN: "x".repeat(24), F0_ENROLLMENT_TOKEN: "change-me" }, NAMES),
    ).toContain("F0_ENROLLMENT_TOKEN");
  });

  it("accepts unset, empty and real values, and only looks at the names given", () => {
    expect(placeholderSecretRefusal({}, NAMES)).toBeNull();
    expect(placeholderSecretRefusal({ F0_ADMIN_TOKEN: "", F0_INTERNAL_SECRET: "x".repeat(24) }, NAMES)).toBeNull();
    // Only a value that begins with the placeholder: one that merely holds it is someone's own.
    expect(placeholderSecretRefusal({ F0_ADMIN_TOKEN: "do-not-change-me" }, NAMES)).toBeNull();
    expect(placeholderSecretRefusal({ F0_OTHER: "change-me" }, NAMES)).toBeNull();
  });
});

describe("provider sign-in", () => {
  it("recognises users in sessions and audit records", () => {
    expect(meResponseSchema.shape.kind.parse("user")).toBe("user");
    expect(auditActorKindSchema.parse("user")).toBe("user");
  });

  it.each(["user.list", "user.disable", "user.enable", "user.sessions_end"])("audits %s", action => {
    expect(auditActionSchema.parse(action)).toBe(action);
  });

  it("limits sign-in errors to the fixed codes", () => {
    expect(signInErrorCodeSchema.options).toEqual([
      "provider_error", "expired", "no_role", "disabled", "step_up_stale", "step_up_mismatch",
    ]);
  });

  it("requires twelve lowercase id characters after usr_", () => {
    const id = "usr_23456789abcd";
    expect(userIdParamsSchema.parse({ id })).toEqual({ id });
    for (const bad of ["usr_23456789abcD", id + "e"]) {
      expect(userIdParamsSchema.safeParse({ id: bad }).success).toBe(false);
    }
  });

  it("bounds the provider name", () => {
    const config = (size: number) => ({
      oidc: { enabled: true, providerName: "p".repeat(size) }, keySignIn: false,
    });
    expect(authConfigResponseSchema.parse(config(64))).toEqual(config(64));
    expect(authConfigResponseSchema.safeParse(config(65)).success).toBe(false);
  });

  it("limits the People list and omits identity fields", () => {
    const row = {
      id: "usr_23456789abcd", email: null, name: null, role: "viewer",
      disabledAt: null, createdAt: new Date(0).toISOString(), lastSignInAt: null,
    };
    const users = Array(500).fill({ ...row, issuer: "https://example.com", subject: "1" });
    expect(userListResponseSchema.parse({ users }).users[0]).toEqual(row);
    expect(userListResponseSchema.safeParse({ users: [...users, row] }).success).toBe(false);
  });
});
