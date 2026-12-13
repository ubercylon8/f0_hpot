/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { Writable } from "node:stream";
import { desc, eq, sql } from "drizzle-orm";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { agentGroupSchema, type AgentGroup } from "@f0/deception-shared";
import { buildServer } from "./server.js";
import { alertDeliveries, alerts, auditLog, pipelineState } from "./db/schema.js";
import type { AlertPayload, AlertSender } from "./alerts/types.js";
import { agentFixture, bearer, makeKey } from "./test-helpers.js";

// One group save, or one member removal, can stop a group's sensors on
// every member it has. A change that removes or disables a running profile
// sensor on at least one member is announced: one `group_sensors_reduced`
// (high) per request, past the hourly limit, to every channel that takes
// system alerts; and its audit row counts what was removed, disabled and is
// still enabled. A change that only widens, or reaches no host, is silent.

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_ENROLLMENT_TOKEN", "F0_MASTER_KEY"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const closers: (() => Promise<void>)[] = [];

beforeEach(() => {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
  delete process.env.F0_INTERNAL_SECRET;
  delete process.env.F0_OPEN_MODE;
});

afterEach(async () => {
  while (closers.length > 0) await closers.pop()?.();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const SSH = { kind: "ssh", enabled: true, config: { port: 2200 } };
const SMB = { kind: "smb", enabled: true, config: { share: "Finance" } };

async function setup() {
  const clock = { t: Date.parse("2026-12-13T09:00:00.000Z") };
  const sender: AlertSender = { async send() {} };
  const logStream = new Writable({ write: (_c, _e, done) => done() });
  const built = buildServer({ dbPath: ":memory:", senders: { webhook: sender }, now: () => (clock.t += 1000), logStream });
  closers.push(() => built.app.close());
  await built.app.ready();
  const { app, db } = built;
  const admin = bearer(ADMIN);
  const operator = bearer(makeKey(db, "operator", { label: "night shift" }).key);
  const call = (method: "POST" | "PUT" | "DELETE", url: string, payload?: unknown, headers = operator) =>
    app.inject({ method, url, headers, ...(payload === undefined ? {} : { payload: payload as Record<string, unknown> }) });
  const channel = async (label: string, filter: Record<string, unknown> | null = null) => {
    const res = await call("POST", "/api/v1/alert-channels", { kind: "webhook", label, filter, config: { url: `http://127.0.0.1:9/${label}` } }, admin);
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const group = async (name: string, sensors: unknown[]): Promise<AgentGroup> => {
    const res = await call("POST", "/api/v1/agent-groups", { name, sensors });
    expect(res.statusCode, res.body).toBe(201);
    return agentGroupSchema.parse((res.json() as { group: unknown }).group);
  };
  const join = async (groupId: string, agentIds: string[]) => {
    const res = await call("POST", `/api/v1/agent-groups/${groupId}/members`, { agentIds });
    expect(res.statusCode, res.body).toBe(200);
  };
  const save = async (g: AgentGroup, sensors: unknown[]): Promise<AgentGroup> => {
    const res = await call("PUT", `/api/v1/agent-groups/${g.id}`, { version: g.version, sensors });
    expect(res.statusCode, res.body).toBe(200);
    return agentGroupSchema.parse((res.json() as { group: unknown }).group);
  };
  const leave = async (groupId: string, agentId: string) => {
    const res = await call("DELETE", `/api/v1/agent-groups/${groupId}/members/${agentId}`);
    expect(res.statusCode, res.body).toBe(200);
  };
  /** Every group_sensors_reduced alert, oldest first, with the channels it was queued for. */
  const announced = () =>
    db
      .select()
      .from(alerts)
      .where(eq(alerts.kind, "system"))
      .orderBy(alerts.createdAt, alerts.id)
      .all()
      .map((a) => ({ id: a.id, severity: a.severity, payload: a.payload as AlertPayload }))
      .filter((a) => a.payload.system?.code === "group_sensors_reduced")
      .map((a) => ({
        severity: a.severity,
        subject: a.payload.system?.subject,
        message: a.payload.system?.message ?? "",
        to: db
          .select({ id: alertDeliveries.channelId })
          .from(alertDeliveries)
          .where(eq(alertDeliveries.alertId, a.id))
          .all()
          .map((d) => d.id)
          .sort(),
      }));
  const lastAudit = (action: string) =>
    db.select().from(auditLog).where(eq(auditLog.action, action)).orderBy(desc(auditLog.id)).limit(1).get();
  const host = (hostname: string) => agentFixture(app, { hostname, admin });
  return { app, db, channel, group, join, save, leave, announced, lastAudit, host };
}

/** A profile sensor as a save sends it back: its id, kind, enabled and config. */
const back = (s: AgentGroup["sensors"][number], enabled = s.enabled) => ({ id: s.id, kind: s.kind, enabled, config: s.config });

describe("a group save that stops sensors on its members", () => {
  it("emptying the profile raises one high alert to every system channel, and the audit counts what went", async () => {
    const s = await setup();
    const a = await s.channel("ops-a");
    const b = await s.channel("ops-b");
    await s.channel("no-system", { system: false });
    const g = await s.group("web tier", [SSH, SMB]);
    const hosts = [await s.host("host-a"), await s.host("host-b"), await s.host("host-c")];
    await s.join(g.id, hosts.map((h) => h.agentId));
    expect(s.announced()).toEqual([]);

    await s.save(g, []);
    const raised = s.announced();
    expect(raised).toHaveLength(1);
    expect(raised[0]).toEqual({
      severity: "high",
      subject: g.id,
      message:
        `Agent group "web tier" (${g.id}) was changed by night shift: removed ssh, smb. ` +
        "These sensors stop on its 3 member host(s) at their next heartbeat; their own sensors stay.",
      to: [a, b].sort(),
    });
    expect(s.lastAudit("agent_group.update")?.detail).toMatchObject({
      version: { from: 1, to: 2 },
      sensors: 0,
      enabled: 0,
      removed: 2,
      disabled: 0,
      changedMembers: 3,
    });
    // Past the hourly limit: nothing kept to hold the next one back.
    expect(s.db.select().from(pipelineState).where(sql`${pipelineState.key} LIKE 'system:group_sensors_reduced:%'`).all()).toEqual([]);
  });

  it("disabling a sensor raises it, each time, and the audit counts the disabled and the still enabled", async () => {
    const s = await setup();
    const a = await s.channel("ops-a");
    const g = await s.group("db tier", [SSH, SMB]);
    const h = await s.host("host-a");
    await s.join(g.id, [h.agentId]);
    const [ssh, smb] = g.sensors as [AgentGroup["sensors"][number], AgentGroup["sensors"][number]];

    const once = await s.save(g, [back(ssh), back(smb, false)]);
    expect(s.lastAudit("agent_group.update")?.detail).toMatchObject({ sensors: 2, enabled: 1, removed: 0, disabled: 1, changedMembers: 1 });
    // The second reduction within the hour is announced too.
    await s.save(once, [back(ssh, false), back(smb, false)]);
    const raised = s.announced();
    expect(raised.map((r) => r.message)).toEqual([
      `Agent group "db tier" (${g.id}) was changed by night shift: disabled smb. ` +
        "These sensors stop on its 1 member host(s) at their next heartbeat; their own sensors stay.",
      `Agent group "db tier" (${g.id}) was changed by night shift: disabled ssh. ` +
        "These sensors stop on its 1 member host(s) at their next heartbeat; their own sensors stay.",
    ]);
    expect(raised.every((r) => r.severity === "high" && r.to.join() === a)).toBe(true);
  });

  it("a widening or neutral save raises nothing: a sensor enabled or added, a banner changed, a disabled sensor removed", async () => {
    const s = await setup();
    await s.channel("ops-a");
    const g = await s.group("lab", [SSH, { ...SMB, enabled: false }]);
    const h = await s.host("host-a");
    await s.join(g.id, [h.agentId]);
    const [ssh, smb] = g.sensors as [AgentGroup["sensors"][number], AgentGroup["sensors"][number]];

    // A disabled sensor enabled.
    const v2 = await s.save(g, [back(ssh), back(smb, true)]);
    expect(s.lastAudit("agent_group.update")?.detail).toMatchObject({ sensors: 2, enabled: 2, removed: 0, disabled: 0, changedMembers: 1 });
    // A changed banner, and a new sensor.
    const v3 = await s.save(v2, [
      { ...back(ssh), config: { ...ssh.config, banner: "SSH-2.0-OpenSSH_9.6" } },
      back(smb, true),
      { kind: "http_login", enabled: true, config: {} },
    ]);
    expect(v3.sensors.map((x) => x.kind)).toEqual(["ssh", "smb", "http_login"]);
    expect(s.lastAudit("agent_group.update")?.detail).toMatchObject({ sensors: 3, enabled: 3, removed: 0, disabled: 0, changedMembers: 1 });

    // A disabled sensor removed: it ran nowhere.
    const other = await s.group("lab-2", [SSH, { ...SMB, enabled: false }]);
    await s.join(other.id, [(await s.host("host-b")).agentId]);
    await s.save(other, [back(other.sensors[0]!)]);
    expect(s.lastAudit("agent_group.update")?.detail).toMatchObject({ sensors: 1, enabled: 1, removed: 1, disabled: 0, changedMembers: 1 });
    expect(s.announced()).toEqual([]);
  });

  it("a reduction no host runs raises nothing: a group without members", async () => {
    const s = await setup();
    await s.channel("ops-a");
    const g = await s.group("empty", [SSH]);
    await s.save(g, []);
    expect(s.lastAudit("agent_group.update")?.detail).toMatchObject({ sensors: 0, removed: 1, changedMembers: 0 });
    expect(s.announced()).toEqual([]);
  });
});

describe("removing a member stops the group's sensors on it", () => {
  it("raises one high alert naming the host, and the audit names the removed member and the count", async () => {
    const s = await setup();
    const a = await s.channel("ops-a");
    const g = await s.group("web tier", [SSH, { ...SMB, enabled: false }]);
    const h = await s.host("host-a");
    await s.join(g.id, [h.agentId]);

    await s.leave(g.id, h.agentId);
    expect(s.announced()).toEqual([
      {
        severity: "high",
        subject: g.id,
        message:
          `Agent host-a (${h.agentId}) was removed from agent group "web tier" (${g.id}) by night shift: ` +
          "the group's ssh stops on it at its next heartbeat; its own sensors stay.",
        to: [a],
      },
    ]);
    expect(s.lastAudit("agent_group.member_remove")?.detail).toEqual({
      agent: h.agentId,
      sensorsRemoved: true,
      removed: 2,
      removedMembers: [h.agentId],
    });
  });

  it("raises nothing when the group ran nothing on it: an empty profile, or only disabled sensors", async () => {
    const s = await setup();
    await s.channel("ops-a");
    const empty = await s.group("empty", []);
    const idle = await s.group("idle", [{ ...SSH, enabled: false }]);
    const h = await s.host("host-a");
    await s.join(empty.id, [h.agentId]);
    await s.leave(empty.id, h.agentId);
    expect(s.lastAudit("agent_group.member_remove")?.detail).toEqual({
      agent: h.agentId,
      sensorsRemoved: false,
      removed: 0,
      removedMembers: [h.agentId],
    });
    await s.join(idle.id, [h.agentId]);
    await s.leave(idle.id, h.agentId);
    expect(s.lastAudit("agent_group.member_remove")?.detail).toMatchObject({ sensorsRemoved: true, removed: 1 });
    expect(s.announced()).toEqual([]);
  });
});
