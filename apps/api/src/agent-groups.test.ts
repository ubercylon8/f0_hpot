/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes, randomInt } from "node:crypto";
import { Writable } from "node:stream";
import { and, count, desc, eq, isNotNull } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import type Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  agentGroupDetailSchema,
  agentGroupListSchema,
  agentGroupSchema,
  MAX_AGENT_GROUPS,
  type AgentGroup,
  type MemberRefusal,
} from "@f0/deception-shared";
import { agentGroups, agentSensors, agentTokens, auditLog, tokens } from "./db/schema.js";
import { materialise } from "./groups/profile.js";
import { newId, newTokenId } from "./ids.js";
import { cloudTokenServedMessage } from "./routes/breadcrumbs.js";
import { buildServer } from "./server.js";
import { agentFixture, bearer, makeKey, putSensors, sensorsVersionOf, type AgentFixture } from "./test-helpers.js";

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_OPEN_MODE",
  "F0_ENROLLMENT_TOKEN",
  "F0_MASTER_KEY",
  "F0_GATEWAY_ORIGIN",
  "F0_TOKEN_DOMAINS",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const open: FastifyInstance[] = [];

beforeEach(() => {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
  delete process.env.F0_INTERNAL_SECRET;
  delete process.env.F0_OPEN_MODE;
});

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const quiet = () => new Writable({ write: (_chunk, _enc, done) => done() });
const HOST_WRITES_OK = { state: "ok", entries: 0 };

interface Listed {
  id: string;
  kind: string;
  enabled: boolean;
  groupId: string | null;
  config: Record<string, unknown>;
  state: string;
  panics: number;
}

async function setup() {
  // A clock that moves a second at every reading: a heartbeat is always
  // later than the save before it, as on a real host.
  const clock = { t: Date.parse("2026-12-13T00:00:00.000Z") };
  const built = buildServer({ dbPath: ":memory:", logStream: quiet(), now: () => (clock.t += 1000) });
  open.push(built.app);
  await built.app.ready();
  const { app, db, sealer } = built;
  const admin = bearer(ADMIN);
  const call = (method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE", url: string, payload?: unknown, headers = admin) =>
    app.inject({ method, url, headers, ...(payload === undefined ? {} : { payload: payload as Record<string, unknown> }) });
  const create = (body: Record<string, unknown>) => call("POST", "/api/v1/agent-groups", body);
  const created = async (body: Record<string, unknown>): Promise<AgentGroup> => {
    const res = await create(body);
    expect(res.statusCode, res.body).toBe(201);
    return agentGroupSchema.parse((res.json() as { group: unknown }).group);
  };
  const save = (id: string, body: Record<string, unknown>) => call("PUT", `/api/v1/agent-groups/${id}`, body);
  const add = (id: string, agentIds: string[]) => call("POST", `/api/v1/agent-groups/${id}/members`, { agentIds });
  const detail = async (id: string) => {
    const res = await call("GET", `/api/v1/agent-groups/${id}`);
    expect(res.statusCode, res.body).toBe(200);
    return agentGroupDetailSchema.parse(res.json());
  };
  const listed = async (agentId: string): Promise<{ sensorsVersion: number; groupId: string | null; sensors: Listed[] }> => {
    const res = await call("GET", "/api/v1/agents");
    expect(res.statusCode, res.body).toBe(200);
    const row = (res.json() as { id: string; sensorsVersion: number; groupId: string | null; sensors: Listed[] }[]).find(
      (a) => a.id === agentId,
    );
    if (!row) throw new Error(`no agent ${agentId}`);
    return row;
  };
  const beat = async (a: AgentFixture, sensors?: unknown[]) => {
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(a.agentKey),
      payload: { agent_id: a.agentId, host_writes: HOST_WRITES_OK, ...(sensors === undefined ? {} : { sensors }) },
    });
    expect(res.statusCode, res.body).toBe(200);
    return res.json() as { sensors: { id: string; kind: string; config: Record<string, unknown> }[] };
  };
  const tokenCount = () => db.select({ n: count() }).from(tokens).get()?.n ?? 0;
  const groupRows = () => db.select({ n: count() }).from(agentSensors).where(isNotNull(agentSensors.groupSensorId)).get()?.n ?? 0;
  const bound = (agentId: string) =>
    db
      .select({ tokenId: agentTokens.tokenId })
      .from(agentTokens)
      .where(eq(agentTokens.agentId, agentId))
      .all()
      .map((r) => r.tokenId)
      .sort();
  const lastAudit = (action: string) =>
    db.select().from(auditLog).where(eq(auditLog.action, action)).orderBy(desc(auditLog.id)).limit(1).get();
  /** A token row as another part of the console would have left it. */
  const token = (type: string, status = "active") => {
    const id = newTokenId();
    db.insert(tokens).values({ id, type, memo: "m", status, config: {}, createdAt: new Date().toISOString() }).run();
    return id;
  };
  return { app, db, sealer, admin, call, create, created, save, add, detail, listed, beat, tokenCount, groupRows, bound, lastAudit, token };
}

type Stack = Awaited<ReturnType<typeof setup>>;

/** A custom_image token whose file (its image) is `bytes` long. */
async function imageToken(s: Stack, bytes: number): Promise<string> {
  const made = await s.call("POST", "/api/v1/tokens", { type: "custom_image", memo: "t" });
  expect(made.statusCode, made.body).toBe(201);
  const id = (made.json() as { id: string }).id;
  const res = await s.call("POST", `/api/v1/tokens/${id}/image`, {
    data: randomBytes(bytes).toString("base64"),
    contentType: "image/png",
    filename: "p.png",
  });
  expect(res.statusCode, res.body).toBe(200);
  return id;
}

const SSH = { kind: "ssh", enabled: true, config: { port: 2200 } };

describe("a group's profile", () => {
  it("is materialised into each member's rows, kept by id through a profile save, and read-only on the agent", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "host-a", admin: s.admin });
    const b = await agentFixture(s.app, { hostname: "host-b", admin: s.admin });
    const c = await agentFixture(s.app, { hostname: "host-c", admin: s.admin });
    expect((await putSensors(s.app, s.admin, a.agentId, [{ kind: "http_login", enabled: true, config: {} }])).statusCode).toBe(200);
    const image = await imageToken(s, 512);

    const smb = {
      kind: "smb",
      enabled: true,
      config: { share: "Finance", banner: "Samba 4.15", persona: "samba-ubuntu-2204", files: [{ name: "readme.txt", text: "hello" }, { name: "p.png", token_id: image }] },
    };
    const tokensBefore = s.tokenCount();
    const group = await s.created({ name: "web tier", description: "edge hosts", sensors: [SSH, smb] });
    expect(group).toMatchObject({ name: "web tier", description: "edge hosts", version: 1, memberCount: 0 });
    expect(group.sensors.map((x) => [x.kind, x.id.startsWith("ags_")])).toEqual([
      ["ssh", true],
      ["smb", true],
    ]);
    // One honeypot token minted for each profile sensor, named after the group.
    expect(s.tokenCount()).toBe(tokensBefore + 2);
    const [sshProfile, smbProfile] = group.sensors as [AgentGroup["sensors"][number], AgentGroup["sensors"][number]];
    const sshToken = sshProfile.config["token_id"] as string;
    const smbToken = smbProfile.config["token_id"] as string;
    expect(s.db.select().from(tokens).where(eq(tokens.id, sshToken)).get()).toMatchObject({
      type: "honeypot",
      memo: "group web tier · ssh",
      config: { sensor: "ssh", host: "group web tier" },
    });
    // Dated once, in the profile.
    const files = smbProfile.config["files"] as { modified?: string }[];
    expect(files.every((f) => typeof f.modified === "string")).toBe(true);
    // No member: no row anywhere.
    expect(s.groupRows()).toBe(0);
    expect(s.lastAudit("agent_group.create")).toMatchObject({
      outcome: "ok",
      targetType: "agent_group",
      targetId: group.id,
      detail: { sensors: 2, kinds: ["ssh", "smb"], token_ids: [sshToken, smbToken, image] },
    });

    const versionA = await sensorsVersionOf(s.app, s.admin, a.agentId);
    const added = await s.add(group.id, [a.agentId, b.agentId]);
    expect(added.statusCode, added.body).toBe(200);
    expect(added.json()).toEqual({ ok: true, added: [a.agentId, b.agentId] });
    const la = await s.listed(a.agentId);
    expect(la.groupId).toBe(group.id);
    expect(la.sensorsVersion).toBe(versionA + 1);
    expect(la.sensors.map((x) => [x.kind, x.groupId])).toEqual([
      ["http_login", null],
      ["ssh", group.id],
      ["smb", group.id],
    ]);
    expect((await s.listed(b.agentId)).sensors.map((x) => [x.kind, x.groupId])).toEqual([
      ["ssh", group.id],
      ["smb", group.id],
    ]);
    expect((await s.listed(c.agentId)).sensors).toEqual([]);
    // The heartbeat delivers the agent's own rows, then the group's.
    const delivered = await s.beat(a);
    expect(delivered.sensors.map((x) => [x.id, x.kind])).toEqual(la.sensors.map((x) => [x.id, x.kind]));
    expect(delivered.sensors[1]?.config["token_id"]).toBe(sshToken);
    // Each row bound to its profile sensor's token.
    expect(s.bound(b.agentId)).toEqual([sshToken, smbToken].sort());
    expect(s.bound(a.agentId)).toEqual(expect.arrayContaining([sshToken, smbToken]));
    expect((await s.detail(group.id)).group.memberCount).toBe(2);

    // The agent's own editor: a group row's id is refused, a save of its own rows leaves the group's.
    const own = la.sensors[0]!;
    const groupSsh = la.sensors[1]!;
    const owned = await s.call("PUT", `/api/v1/agents/${a.agentId}/sensors`, {
      sensors: [{ id: own.id, kind: own.kind, enabled: own.enabled, config: own.config }, { id: groupSsh.id, kind: "ssh", enabled: true, config: { port: 2201 } }],
      sensorsVersion: la.sensorsVersion,
    });
    expect(owned.statusCode, owned.body).toBe(409);
    expect(owned.json()).toEqual({ error: "sensor_group_owned", message: "sensors.1 belongs to group web tier: change it in the group" });
    // An own sensor on a group row's port is named against the group's sensor.
    const clash = await s.call("PUT", `/api/v1/agents/${a.agentId}/sensors`, {
      sensors: [{ id: own.id, kind: own.kind, enabled: own.enabled, config: own.config }, { kind: "rdp", enabled: true, config: { port: 445 } }],
      sensorsVersion: la.sensorsVersion,
    });
    expect(clash.statusCode, clash.body).toBe(400);
    expect(clash.json()).toEqual({ error: "port_clash", message: "sensors.1 and sensors.1 of group web tier both listen on port 445" });
    const ownSave = await s.call("PUT", `/api/v1/agents/${a.agentId}/sensors`, {
      sensors: [{ id: own.id, kind: own.kind, enabled: own.enabled, config: own.config }, { kind: "rdp", enabled: true, config: {} }],
      sensorsVersion: la.sensorsVersion,
    });
    expect(ownSave.statusCode, ownSave.body).toBe(200);
    const afterOwn = await s.listed(a.agentId);
    expect(afterOwn.sensors.map((x) => [x.kind, x.groupId])).toEqual([
      ["http_login", null],
      ["rdp", null],
      ["ssh", group.id],
      ["smb", group.id],
    ]);
    expect(afterOwn.sensors.slice(2).map((x) => x.id)).toEqual(la.sensors.slice(1).map((x) => x.id));
    // Its own rdp beside the profile's ssh: one host, two systems (a warning).
    const warned = await s.detail(group.id);
    expect(warned.personaWarnings).toEqual([
      { agentId: a.agentId, hostname: "host-a", conflict: { linux: ["ssh", "smb (samba-ubuntu-2204)"], windows: ["rdp"] } },
    ]);
    expect(warned.members.map((m) => [m.id, m.hostname, m.approval, m.sensorsVersion])).toEqual([
      [a.agentId, "host-a", "approved", afterOwn.sensorsVersion],
      [b.agentId, "host-b", "approved", 1],
    ]);

    // Both members report their rows running.
    for (const m of [a, b]) {
      await s.beat(m);
      const rows = (await s.listed(m.agentId)).sensors;
      await s.beat(m, rows.map((x) => ({ id: x.id, kind: x.kind, state: "running", panics: 0 })));
    }
    const before = { a: await s.listed(a.agentId), b: await s.listed(b.agentId) };
    expect(before.a.sensors.every((x) => x.state === "running")).toBe(true);

    // A profile save that changes smb's banner.
    const changedAtOf = (agentId: string) =>
      new Map(
        s.db
          .select({ kind: agentSensors.kind, changedAt: agentSensors.changedAt })
          .from(agentSensors)
          .where(and(eq(agentSensors.agentId, agentId), isNotNull(agentSensors.groupSensorId)))
          .all()
          .map((r) => [r.kind, r.changedAt]),
      );
    const changedAtBefore = changedAtOf(b.agentId);
    expect(changedAtBefore.get("smb")).toEqual(expect.any(String));
    const changedSmb = { ...smbProfile, config: { ...smbProfile.config, banner: "Samba 4.17" } };
    const saved = await s.save(group.id, { version: 1, sensors: [sshProfile, changedSmb] });
    expect(saved.statusCode, saved.body).toBe(200);
    const body = saved.json() as { group: AgentGroup; changedMembers: string[] };
    expect(body.group.version).toBe(2);
    expect(body.group.sensors.map((x) => x.id)).toEqual([sshProfile.id, smbProfile.id]);
    expect(body.changedMembers).toEqual([a.agentId, b.agentId]);
    for (const m of [a, b]) {
      const was = before[m === a ? "a" : "b"];
      const now = await s.listed(m.agentId);
      expect(now.sensorsVersion).toBe(was.sensorsVersion + 1);
      expect(now.sensors.map((x) => x.id)).toEqual(was.sensors.map((x) => x.id));
      const ssh = now.sensors.find((x) => x.kind === "ssh")!;
      const smbRow = now.sensors.find((x) => x.kind === "smb")!;
      expect(ssh.state).toBe("running");
      expect(smbRow.state).toBe("unknown");
      expect(smbRow.config["banner"]).toBe("Samba 4.17");
      // No token minted again, dates kept.
      expect(smbRow.config["token_id"]).toBe(smbToken);
      expect(smbRow.config["files"]).toEqual(smbProfile.config["files"]);
    }
    // The changed row's changed_at moves (a state the agent reports from
    // before the change is not stored); the unchanged one's stays.
    const changedAtAfter = changedAtOf(b.agentId);
    expect(changedAtAfter.get("ssh")).toBe(changedAtBefore.get("ssh"));
    expect(Date.parse(changedAtAfter.get("smb") ?? "")).toBeGreaterThan(Date.parse(changedAtBefore.get("smb") ?? ""));
    expect(s.lastAudit("agent_group.update")).toMatchObject({
      outcome: "ok",
      detail: { version: { from: 1, to: 2 }, sensors: 2, kinds: ["ssh", "smb"], changedMembers: 2, token_ids: [sshToken, smbToken, image] },
    });
    expect(JSON.stringify(s.lastAudit("agent_group.update")?.detail)).not.toContain("hello");

    // A save from the version before it.
    const stale = await s.save(group.id, { version: 1, sensors: [sshProfile] });
    expect(stale.statusCode, stale.body).toBe(409);
    expect(stale.json()).toEqual({
      error: "sensors_changed",
      message: "This group was changed since you loaded it (version 1, now 2): load it again, then make your change.",
      version: 2,
    });
    expect((await s.listed(b.agentId)).sensors).toHaveLength(2);

    // The version is compared again in the save's transaction: a change
    // landing after the first check refuses the save, and nothing is written.
    const client = (s.db as unknown as { $client: Database.Database }).$client;
    const prepare = client.prepare.bind(client);
    let raced = false;
    const spy = vi.spyOn(client, "prepare").mockImplementation(((text: string) => {
      if (!raced && text.startsWith('update "agent_groups" set')) {
        raced = true;
        prepare("UPDATE agent_groups SET version = version + 1 WHERE id = ?").run(group.id);
      }
      return prepare(text);
    }) as typeof client.prepare);
    const racing = await s.save(group.id, { version: 2, sensors: [sshProfile] });
    spy.mockRestore();
    expect(raced).toBe(true);
    expect(racing.statusCode, racing.body).toBe(409);
    expect(racing.json()).toMatchObject({ error: "sensors_changed", version: 3 });
    expect((await s.listed(b.agentId)).sensors).toHaveLength(2);
    s.db.update(agentGroups).set({ version: 2 }).where(eq(agentGroups.id, group.id)).run();

    // A save that changes nothing leaves every version where it was.
    const same = await s.save(group.id, { version: 2, sensors: body.group.sensors, name: "web tier" });
    expect(same.statusCode, same.body).toBe(200);
    expect(same.json()).toMatchObject({ group: { version: 2 }, changedMembers: [] });
    expect(await sensorsVersionOf(s.app, s.admin, b.agentId)).toBe(before.b.sensorsVersion + 1);

    // A sensor removed from the profile goes from every member; a rename is only the group's.
    const dropped = await s.save(group.id, { version: 2, sensors: [body.group.sensors[0]], name: "Web Tier" });
    expect(dropped.statusCode, dropped.body).toBe(200);
    expect(dropped.json()).toMatchObject({ group: { version: 3, name: "Web Tier" }, changedMembers: [a.agentId, b.agentId] });
    expect((await s.listed(b.agentId)).sensors.map((x) => [x.id, x.kind])).toEqual([[before.b.sensors[0]!.id, "ssh"]]);
    // The stored profile lost it too: a member joining now gets the ssh alone.
    expect((dropped.json() as { group: AgentGroup }).group.sensors.map((x) => [x.id, x.kind])).toEqual([[sshProfile.id, "ssh"]]);
    expect((await s.detail(group.id)).group.sensors.map((x) => x.id)).toEqual([sshProfile.id]);
    expect((await s.add(group.id, [c.agentId])).statusCode).toBe(200);
    expect((await s.listed(c.agentId)).sensors.map((x) => x.kind)).toEqual(["ssh"]);
  });
});

describe("profile order", () => {
  it("is the members' delivery order: a reorder moves their rows, keeps their ids and changes no member's version", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "host-a", admin: s.admin });
    const group = await s.created({ name: "web", sensors: [SSH, { kind: "smb", enabled: true, config: {} }] });
    expect((await s.add(group.id, [a.agentId])).statusCode).toBe(200);
    const before = await s.listed(a.agentId);
    expect(before.sensors.map((x) => x.kind)).toEqual(["ssh", "smb"]);
    const [ssh, smb] = group.sensors;
    const res = await s.save(group.id, { version: 1, sensors: [smb, ssh] });
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toMatchObject({ group: { version: 2 }, changedMembers: [] });
    const after = await s.listed(a.agentId);
    expect(after.sensorsVersion).toBe(before.sensorsVersion);
    expect(after.sensors.map((x) => x.id)).toEqual([before.sensors[1]!.id, before.sensors[0]!.id]);
    expect((await s.beat(a)).sensors.map((x) => x.kind)).toEqual(["smb", "ssh"]);
  });
});

describe("Review Focus 1: a member that would break a rule", () => {
  it("refuses the whole save, names each member and its reason, and changes nothing", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "host-a", admin: s.admin });
    const b = await agentFixture(s.app, { hostname: "host-b", admin: s.admin });
    const c = await agentFixture(s.app, { hostname: "host-c", platform: "plan9/amd64", admin: s.admin });
    const d = await agentFixture(s.app, { hostname: "host-d", platform: "windows/amd64", admin: s.admin });
    // a: its own ssh on 2222 (the default).
    expect((await putSensors(s.app, s.admin, a.agentId, [{ kind: "ssh", enabled: true, config: {} }])).statusCode).toBe(200);
    // b: 60 sensors of its own and 4 breadcrumbs.
    const sixty = Array.from({ length: 60 }, () => ({ kind: "http_login", enabled: false, config: {} }));
    expect((await putSensors(s.app, s.admin, b.agentId, sixty)).statusCode).toBe(200);
    await s.beat(b);
    const target = (await s.listed(a.agentId)).sensors[0]!.config["token_id"] as string;
    for (let i = 0; i < 4; i++) {
      const res = await s.call("POST", `/api/v1/agents/${b.agentId}/breadcrumbs`, {
        kind: "credentials_note",
        path: `/home/alice/notes/access-${i}.txt`,
        target: { agentId: a.agentId, tokenId: target },
      });
      expect(res.statusCode, res.body).toBe(201);
    }
    const group = await s.created({ name: "fleet", sensors: [] });
    expect((await s.add(group.id, [a.agentId, b.agentId, c.agentId, d.agentId])).statusCode).toBe(200);

    const members = [a, b, c, d];
    const versions = async () => Promise.all(members.map((m) => sensorsVersionOf(s.app, s.admin, m.agentId)));
    const rows = async () => Promise.all(members.map(async (m) => (await s.listed(m.agentId)).sensors));
    const versionsBefore = await versions();
    const rowsBefore = await rows();
    const tokensBefore = s.tokenCount();

    const res = await s.save(group.id, {
      version: 1,
      sensors: [
        { kind: "ssh", enabled: true, config: {} },
        { kind: "file_watch", enabled: true, config: { path: "/etc/passwd" } },
      ],
    });
    expect(res.statusCode, res.body).toBe(409);
    const refusals: MemberRefusal[] = [
      {
        agentId: a.agentId,
        hostname: "host-a",
        error: "port_clash",
        message: "own sensors.0 and sensors.0 of group fleet both listen on port 2222",
      },
      {
        agentId: b.agentId,
        hostname: "host-b",
        error: "too_many_sensors",
        message: "62 sensors and 4 breadcrumbs are over the 64 an agent runs; retire breadcrumbs or remove sensors",
      },
      {
        agentId: c.agentId,
        hostname: "host-c",
        error: "platform_unknown",
        message:
          'this agent reports its platform as "plan9/amd64", which the host path rules do not cover: a file_watch path cannot be checked for it',
      },
      {
        agentId: d.agentId,
        hostname: "host-d",
        error: "path_platform",
        message: "sensors.1 of group fleet: its config.path is not an absolute path on a windows host, which a file_watch sensor watches",
      },
    ];
    expect(res.json()).toEqual({ error: "member_refused", message: "4 member(s) would break a rule; nothing was changed", members: refusals });
    expect(await versions()).toEqual(versionsBefore);
    expect(await rows()).toEqual(rowsBefore);
    expect(s.tokenCount()).toBe(tokensBefore);
    expect((await s.detail(group.id)).group).toMatchObject({ version: 1, sensors: [] });
    expect(s.lastAudit("agent_group.update")).toMatchObject({ outcome: "error", detail: { error: "member_refused", members: 4 } });
    // materialise itself writes nothing when a member is refused (not only through the caller's rollback).
    const direct = s.db.transaction((tx) =>
      materialise(
        tx,
        s.sealer,
        group.id,
        [{ id: "ags_aaaaaaaaaaaa", position: 0, kind: "ssh", enabled: true, config: { token_id: target } }],
        members.map((m) => m.agentId),
        new Date(),
      ),
    );
    // a and b are refused; c and d alone would take the ssh.
    expect(direct.changed).toEqual([]);
    expect(direct.refusals.map((r) => [r.agentId, r.error])).toEqual([
      [a.agentId, "port_clash"],
      [b.agentId, "too_many_sensors"],
    ]);
    expect(await versions()).toEqual(versionsBefore);
    expect(await rows()).toEqual(rowsBefore);

    // Joining is checked the same way: a fifth agent with its own ssh on 2222 joins a group that has one.
    const ok = await s.created({ name: "ssh only", sensors: [{ kind: "ssh", enabled: true, config: {} }] });
    const e = await agentFixture(s.app, { hostname: "host-e", admin: s.admin });
    expect((await putSensors(s.app, s.admin, e.agentId, [{ kind: "ssh", enabled: true, config: {} }])).statusCode).toBe(200);
    const tokensNow = s.tokenCount();
    const joined = await s.add(ok.id, [e.agentId]);
    expect(joined.statusCode, joined.body).toBe(409);
    expect(joined.json()).toMatchObject({
      error: "member_refused",
      members: [{ agentId: e.agentId, error: "port_clash", message: "own sensors.0 and sensors.0 of group ssh only both listen on port 2222" }],
    });
    expect((await s.listed(e.agentId)).groupId).toBeNull();
    expect(s.tokenCount()).toBe(tokensNow);
  });

  it("refuses a profile file_watch on a member's breadcrumb, and a profile's token files past a member's budget", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "host-a", admin: s.admin });
    const b = await agentFixture(s.app, { hostname: "host-b", admin: s.admin });
    expect((await putSensors(s.app, s.admin, a.agentId, [{ kind: "ssh", enabled: true, config: {} }])).statusCode).toBe(200);
    await s.beat(b);
    const target = (await s.listed(a.agentId)).sensors[0]!.config["token_id"] as string;
    const crumb = await s.call("POST", `/api/v1/agents/${b.agentId}/breadcrumbs`, {
      kind: "credentials_note",
      path: "/home/alice/notes/access.txt",
      target: { agentId: a.agentId, tokenId: target },
    });
    expect(crumb.statusCode, crumb.body).toBe(201);
    const crumbId = (crumb.json() as { id: string }).id;
    const group = await s.created({ name: "watchers", sensors: [] });
    expect((await s.add(group.id, [b.agentId])).statusCode).toBe(200);
    const watch = await s.save(group.id, { version: 1, sensors: [{ kind: "file_watch", enabled: true, config: { path: "/home/alice/notes" } }] });
    expect(watch.statusCode, watch.body).toBe(409);
    expect((watch.json() as { members: MemberRefusal[] }).members).toEqual([
      {
        agentId: b.agentId,
        hostname: "host-b",
        error: "breadcrumb_path",
        message:
          `sensors.0 of group watchers: breadcrumb ${crumbId} has its file at /home/alice/notes/access.txt, which this file_watch sensor would use: ` +
          "retire or abandon the breadcrumb first, or choose another path",
      },
    ]);

    // Its own token files fill b's budget: the profile's one file is over it.
    const images = [];
    for (let i = 0; i < 16; i++) images.push(await imageToken(s, 262144));
    const ownFiles = images.map((token_id, i) => ({ name: `p${i}.png`, token_id }));
    expect((await putSensors(s.app, s.admin, b.agentId, [{ kind: "smb", enabled: true, config: { files: ownFiles } }])).statusCode).toBe(200);
    const over = await s.save(group.id, {
      version: 1,
      sensors: [{ kind: "ssh", enabled: true, config: { files: [{ name: "one.png", token_id: images[0] }] } }],
    });
    expect(over.statusCode, over.body).toBe(409);
    expect((over.json() as { members: MemberRefusal[] }).members).toEqual([
      {
        agentId: b.agentId,
        hostname: "host-b",
        error: "decoy_files",
        message: `sensors.0 of group watchers: sensor "ssh" file "one.png": token ${images[0]} takes this agent's token files over 4194304 bytes`,
      },
    ]);

    // The other way: the group's file is given first, then the agent's own
    // save of 16 files would push it out of its budget, and is refused.
    expect((await putSensors(s.app, s.admin, b.agentId, [])).statusCode).toBe(200);
    const given = await s.save(group.id, {
      version: 1,
      sensors: [{ kind: "ssh", enabled: true, config: { files: [{ name: "one.png", token_id: images[0] }] } }],
    });
    expect(given.statusCode, given.body).toBe(200);
    const pushing = await putSensors(s.app, s.admin, b.agentId, [{ kind: "smb", enabled: true, config: { files: ownFiles } }]);
    expect(pushing.statusCode, pushing.body).toBe(400);
    expect((pushing.json() as { message: string }).message).toBe(
      `sensors.0 of group watchers: sensor "ssh" file "one.png": token ${images[0]} takes this agent's token files over 4194304 bytes: ` +
        "remove token files from this agent's own sensors",
    );
    // Fifteen fit beside it.
    const fifteen = await putSensors(s.app, s.admin, b.agentId, [{ kind: "smb", enabled: true, config: { files: ownFiles.slice(1) } }]);
    expect(fifteen.statusCode, fifteen.body).toBe(200);

    // A disabled file_watch watches nothing: on the breadcrumb's path it is saved.
    const disabled = await s.save(group.id, {
      version: 2,
      sensors: [
        { kind: "ssh", enabled: true, config: { files: [{ name: "one.png", token_id: images[0] }] } },
        { kind: "file_watch", enabled: false, config: { path: "/home/alice/notes" } },
      ],
    });
    expect(disabled.statusCode, disabled.body).toBe(200);

    // A profile's sensors share one agent's budget: 16 files on one and a 17th on another are over it.
    const heavy = await s.create({
      name: "heavy",
      sensors: [
        { kind: "ssh", enabled: true, config: { files: ownFiles } },
        { kind: "smb", enabled: true, config: { files: [{ name: "one.png", token_id: images[0] }] } },
      ],
    });
    expect(heavy.statusCode, heavy.body).toBe(400);
    expect(heavy.json()).toEqual({
      error: "decoy_files",
      message: `sensor "smb" file "one.png": token ${images[0]} takes this agent's token files over 4194304 bytes`,
    });

    // A group file unusable for its own reason (its token revoked) is the
    // group's to fix: it does not refuse the agent's own save.
    expect((await s.call("PATCH", `/api/v1/tokens/${images[0]}/status`, { status: "revoked" })).statusCode).toBe(200);
    const ownAgain = await putSensors(s.app, s.admin, b.agentId, [{ kind: "smb", enabled: true, config: { files: ownFiles.slice(2) } }]);
    expect(ownAgain.statusCode, ownAgain.body).toBe(200);
  });
});

describe("a profile's own checks", () => {
  it("refuses a kind a group does not carry, and a token the agent's save would refuse, with that save's words", async () => {
    const s = await setup();
    for (const kind of ["planted_credential", "winlog"]) {
      const res = await s.create({ name: `g-${kind}`, sensors: [{ kind, enabled: false, config: {} }] });
      expect(res.statusCode, res.body).toBe(400);
    }
    const revoked = s.token("honeypot", "revoked");
    const directory = s.token("ad_account");
    const tokensBefore = s.tokenCount();
    const refused = async (sensors: unknown[], status: number, body: Record<string, unknown>) => {
      const res = await s.create({ name: "refused", sensors });
      expect(res.statusCode, res.body).toBe(status);
      expect(res.json()).toEqual(body);
    };
    await refused([{ kind: "ssh", enabled: true, config: { token_id: revoked } }], 400, {
      error: "sensor_token_invalid",
      message: `sensor "ssh" names revoked token ${revoked} — detections would be dropped`,
    });
    await refused([{ kind: "ssh", enabled: true, config: { token_id: "nosuchtoken2" } }], 400, {
      error: "sensor_token_invalid",
      message: 'sensor "ssh" names unknown token nosuchtoken2',
    });
    await refused([{ kind: "rdp", enabled: true, config: { token_id: directory } }], 400, {
      error: "winlog_token_invalid",
      message: `sensor "rdp" names ad_account token ${directory} as its own token_id: an ad_account token is listed in a winlog sensor's tokens`,
    });
    await refused([{ kind: "smb", enabled: true, config: { files: [{ name: "x.txt", token_id: directory }] } }], 400, {
      error: "winlog_token_invalid",
      message: `sensor "smb" file "x.txt": ad_account token ${directory} is an account in the directory, not a file: it is listed in a winlog sensor's tokens`,
    });
    await refused([{ kind: "smb", enabled: true, config: { files: [{ name: "x.txt", token_id: revoked }] } }], 400, {
      error: "decoy_files",
      message: `sensor "smb" file "x.txt": token ${revoked} is revoked`,
    });
    await refused([SSH, { kind: "http_login", enabled: true, config: { port: "2200" } }], 400, {
      error: "port_clash",
      message: "sensors.0 and sensors.1 both listen on port 2200",
    });
    await refused([{ kind: "ssh", enabled: true, config: { port: "22x" } }], 400, {
      error: "port_invalid",
      message: "sensors.0.config.port: a port is a whole number from 1 to 65535 (or leave it out for the sensor's default)",
    });
    await refused([{ id: "ags_aaaaaaaaaaaa", kind: "ssh", enabled: true, config: {} }], 400, {
      error: "sensor_unknown",
      message: "sensors.0: ags_aaaaaaaaaaaa is not a sensor of this group: load the group again",
    });
    // A refused profile mints nothing and makes no group.
    expect(s.tokenCount()).toBe(tokensBefore);
    expect(s.db.select({ n: count() }).from(agentGroups).get()?.n).toBe(0);

    // A decimal string port is stored as its number.
    const g = await s.created({ name: "ports", sensors: [{ kind: "ssh", enabled: true, config: { port: "2200" } }] });
    expect(g.sensors[0]?.config["port"]).toBe(2200);
    // A profile sensor named twice in one save.
    const twice = await s.save(g.id, { version: 1, sensors: [g.sensors[0], { ...g.sensors[0], enabled: false }] });
    expect(twice.statusCode, twice.body).toBe(400);
    expect(twice.json()).toEqual({ error: "sensor_unknown", message: `sensors.1: ${g.sensors[0]?.id} is named by sensors.0 too` });
  });

  it("names, counts and versions groups", async () => {
    const s = await setup();
    const first = await s.created({ name: "Alpha" });
    expect(first).toMatchObject({ name: "Alpha", description: null, version: 1, sensors: [], memberCount: 0 });
    const taken = await s.create({ name: "alpha" });
    expect(taken.statusCode, taken.body).toBe(409);
    expect(taken.json()).toEqual({ error: "group_name_taken", message: "a group is already named alpha (names are compared ignoring case): choose another name" });
    const other = await s.created({ name: "beta" });
    const rename = await s.save(other.id, { version: 1, name: "ALPHA" });
    expect(rename.statusCode, rename.body).toBe(409);
    expect(rename.json()).toMatchObject({ error: "group_name_taken" });
    expect((await s.detail(other.id)).group).toMatchObject({ name: "beta", version: 1 });
    const described = await s.save(other.id, { version: 1, description: "  batch hosts  " });
    expect(described.statusCode, described.body).toBe(200);
    expect(described.json()).toMatchObject({ group: { description: "batch hosts", version: 2 }, changedMembers: [] });
    expect((await s.save("agg_nosuchgroup1", { version: 1 })).statusCode).toBe(404);

    const list = await s.call("GET", "/api/v1/agent-groups");
    expect(list.statusCode).toBe(200);
    expect(agentGroupListSchema.parse(list.json()).groups.map((g) => g.name)).toEqual(["Alpha", "beta"]);

    for (let i = 2; i < MAX_AGENT_GROUPS; i++) {
      s.db
        .insert(agentGroups)
        .values({ id: newId("agg"), name: `g${i}`, version: 1, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() })
        .run();
    }
    const tooMany = await s.create({ name: "one more" });
    expect(tooMany.statusCode, tooMany.body).toBe(409);
    expect(tooMany.json()).toEqual({ error: "too_many_groups", message: `at most ${MAX_AGENT_GROUPS} agent groups; delete one first` });
  });
});

describe("membership", () => {
  it("one group at a time; leaving keeps own sensors and bindings; a group with members stays", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "host-a", admin: s.admin });
    const b = await agentFixture(s.app, { hostname: "host-b", admin: s.admin });
    expect((await putSensors(s.app, s.admin, a.agentId, [{ kind: "http_login", enabled: true, config: {} }])).statusCode).toBe(200);
    const web = await s.created({ name: "web", sensors: [SSH] });
    const db = await s.created({ name: "db", sensors: [] });
    expect((await s.add(web.id, [a.agentId, b.agentId])).statusCode).toBe(200);

    // Unknown ids, and an agent in another group.
    const unknown = await s.add(db.id, ["agt_nosuchagent1", a.agentId]);
    expect(unknown.statusCode, unknown.body).toBe(404);
    expect(unknown.json()).toEqual({ error: "agent_not_found", message: "1 agent(s) not found", agents: ["agt_nosuchagent1"] });
    const elsewhere = await s.add(db.id, [a.agentId]);
    expect(elsewhere.statusCode, elsewhere.body).toBe(409);
    expect(elsewhere.json()).toMatchObject({ error: "agent_in_group", agents: [a.agentId] });
    expect((await s.listed(a.agentId)).groupId).toBe(web.id);
    // Already a member: skipped.
    const again = await s.add(web.id, [a.agentId]);
    expect(again.statusCode, again.body).toBe(200);
    expect(again.json()).toEqual({ ok: true, added: [] });

    // Leaving: the group rows go, its own rows and its bindings stay.
    const was = await s.listed(a.agentId);
    const boundBefore = s.bound(a.agentId);
    expect((await s.call("DELETE", `/api/v1/agent-groups/${web.id}/members/${b.agentId}x`)).statusCode).toBe(404);
    expect((await s.call("DELETE", `/api/v1/agent-groups/${db.id}/members/${a.agentId}`)).statusCode).toBe(404);
    const left = await s.call("DELETE", `/api/v1/agent-groups/${web.id}/members/${a.agentId}`);
    expect(left.statusCode, left.body).toBe(200);
    const after = await s.listed(a.agentId);
    expect(after.groupId).toBeNull();
    expect(after.sensorsVersion).toBe(was.sensorsVersion + 1);
    expect(after.sensors).toEqual([was.sensors[0]]);
    expect(s.bound(a.agentId)).toEqual(boundBefore);
    expect(s.lastAudit("agent_group.member_remove")).toMatchObject({ outcome: "ok", targetId: web.id, detail: { agent: a.agentId, sensorsRemoved: true } });
    // Then it may join another; leaving a group whose profile is empty changes none of its rows, nor its version.
    expect((await s.add(db.id, [a.agentId])).statusCode).toBe(200);
    const inEmpty = await sensorsVersionOf(s.app, s.admin, a.agentId);
    expect((await s.call("DELETE", `/api/v1/agent-groups/${db.id}/members/${a.agentId}`)).statusCode).toBe(200);
    expect(await sensorsVersionOf(s.app, s.admin, a.agentId)).toBe(inEmpty);
    expect(s.lastAudit("agent_group.member_remove")).toMatchObject({ detail: { agent: a.agentId, sensorsRemoved: false } });
    expect((await s.add(db.id, [a.agentId])).statusCode).toBe(200);

    // A group with members is not deleted; an empty one is.
    const busy = await s.call("DELETE", `/api/v1/agent-groups/${web.id}`);
    expect(busy.statusCode, busy.body).toBe(409);
    expect(busy.json()).toMatchObject({ error: "group_not_empty", members: 1 });
    // Retiring its last member leaves the count right.
    expect((await s.call("DELETE", `/api/v1/agents/${b.agentId}`)).statusCode).toBe(200);
    expect((await s.detail(web.id)).group.memberCount).toBe(0);
    const gone = await s.call("DELETE", `/api/v1/agent-groups/${web.id}`);
    expect(gone.statusCode, gone.body).toBe(200);
    expect((await s.call("GET", `/api/v1/agent-groups/${web.id}`)).statusCode).toBe(404);
    expect(s.lastAudit("agent_group.delete")).toMatchObject({ outcome: "ok", targetId: web.id, detail: { sensors: 1 } });
  });

  it("a member add re-checks the profile's own tokens: one revoked since the save is not given to a new member", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "host-a", admin: s.admin });
    const group = await s.created({ name: "web", sensors: [SSH] });
    const tokenId = group.sensors[0]?.config["token_id"] as string;
    expect((await s.call("PATCH", `/api/v1/tokens/${tokenId}/status`, { status: "revoked" })).statusCode).toBe(200);
    const boundBefore = s.bound(a.agentId);
    const res = await s.add(group.id, [a.agentId]);
    expect(res.statusCode, res.body).toBe(409);
    expect(res.json()).toEqual({
      error: "profile_token_invalid",
      message:
        `sensors.0 of group web: sensor "ssh" names revoked token ${tokenId} — detections would be dropped; ` +
        "save the group with another token for it (or none, and one is made), then add its members",
    });
    const after = await s.listed(a.agentId);
    expect(after).toMatchObject({ groupId: null, sensorsVersion: 0, sensors: [] });
    expect(s.bound(a.agentId)).toEqual(boundBefore);
    expect(s.lastAudit("agent_group.members_add")).toMatchObject({ outcome: "error", detail: { error: "profile_token_invalid" } });
  });

  it("a token a group's profile names is not hard-deleted, alone or in a bulk delete", async () => {
    const s = await setup();
    const image = await imageToken(s, 512);
    const group = await s.created({
      name: "web",
      sensors: [{ kind: "smb", enabled: true, config: { files: [{ name: "p.png", token_id: image }] } }],
    });
    const own = group.sensors[0]?.config["token_id"] as string;
    for (const [tokenId, label] of [[own, "its own token"], [image, "a file's token"]] as const) {
      const res = await s.call("DELETE", `/api/v1/tokens/${tokenId}?hard=true`);
      expect(res.statusCode, `${label}: ${res.body}`).toBe(409);
      expect(res.json()).toEqual({
        error: "group_token_in_use",
        message: `this token is named by the sensor profile of group web (${group.id}): remove it from the profile first, then delete it; nothing was deleted (${tokenId})`,
      });
    }
    const bulk = await s.call("POST", "/api/v1/tokens/bulk", { ids: [own, image], action: "delete" });
    expect(bulk.statusCode, bulk.body).toBe(409);
    expect(bulk.json()).toMatchObject({ error: "group_token_in_use" });
    expect(s.db.select({ n: count() }).from(tokens).where(eq(tokens.id, own)).get()?.n).toBe(1);
    // A revoke (the soft delete) is not refused; once out of the profile, the token may go.
    expect((await s.call("DELETE", `/api/v1/tokens/${image}`)).statusCode).toBe(200);
    const emptied = await s.save(group.id, { version: 1, sensors: [] });
    expect(emptied.statusCode, emptied.body).toBe(200);
    expect((await s.call("DELETE", `/api/v1/tokens/${own}?hard=true`)).statusCode).toBe(200);
  });

  it("a group's rows count toward the 64 a breadcrumb plant checks", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "host-a", admin: s.admin });
    const b = await agentFixture(s.app, { hostname: "host-b", admin: s.admin });
    expect((await putSensors(s.app, s.admin, a.agentId, [{ kind: "ssh", enabled: true, config: {} }])).statusCode).toBe(200);
    const target = (await s.listed(a.agentId)).sensors[0]!.config["token_id"] as string;
    const own = Array.from({ length: 32 }, () => ({ kind: "http_login", enabled: false, config: {} }));
    expect((await putSensors(s.app, s.admin, b.agentId, own)).statusCode).toBe(200);
    const profile = Array.from({ length: 32 }, () => ({ kind: "rdp", enabled: false, config: {} }));
    const group = await s.created({ name: "full", sensors: profile });
    expect((await s.add(group.id, [b.agentId])).statusCode).toBe(200);
    await s.beat(b);
    const res = await s.call("POST", `/api/v1/agents/${b.agentId}/breadcrumbs`, {
      kind: "credentials_note",
      path: "/home/alice/notes/access.txt",
      target: { agentId: a.agentId, tokenId: target },
    });
    expect(res.statusCode, res.body).toBe(409);
    expect(res.json()).toMatchObject({ error: "sensor_cap" });
  });

  it("an analyst key may read groups and change none", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "host-a", admin: s.admin });
    const group = await s.created({ name: "web", sensors: [SSH] });
    expect((await s.add(group.id, [a.agentId])).statusCode).toBe(200);
    const analyst = bearer(makeKey(s.db, "analyst").key);
    expect((await s.call("GET", "/api/v1/agent-groups", undefined, analyst)).statusCode).toBe(200);
    expect((await s.call("GET", `/api/v1/agent-groups/${group.id}`, undefined, analyst)).statusCode).toBe(200);
    const writes: [method: "POST" | "PUT" | "DELETE", url: string, body?: unknown][] = [
      ["POST", "/api/v1/agent-groups", { name: "x" }],
      ["PUT", `/api/v1/agent-groups/${group.id}`, { version: 1, name: "y" }],
      ["DELETE", `/api/v1/agent-groups/${group.id}`],
      ["POST", `/api/v1/agent-groups/${group.id}/members`, { agentIds: [a.agentId] }],
      ["DELETE", `/api/v1/agent-groups/${group.id}/members/${a.agentId}`],
    ];
    for (const [method, url, body] of writes) {
      const res = await s.call(method, url, body, analyst);
      expect(res.statusCode, `${method} ${url}`).toBe(403);
    }
    expect((await s.detail(group.id)).group).toMatchObject({ name: "web", version: 1, memberCount: 1 });
  });
});

describe("a cloud token's key in one place", () => {
  const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const draw = (alphabet: string, n: number) => Array.from({ length: n }, () => alphabet[randomInt(alphabet.length)]).join("");

  async function armedAws(s: Stack): Promise<string> {
    const made = await s.call("POST", "/api/v1/tokens", { type: "aws_keys", memo: "m" });
    expect(made.statusCode, made.body).toBe(201);
    const id = (made.json() as { id: string }).id;
    const armed = await s.call("POST", `/api/v1/tokens/${id}/cloud/arm`, {
      accessKeyId: "AK" + "IA" + draw(B32, 16),
      secretAccessKey: draw(B64, 40),
    });
    expect(armed.statusCode, armed.body).toBe(200);
    return id;
  }

  it("a profile file is refused for a key a breadcrumb holds, and a breadcrumb for a key a profile serves", async () => {
    process.env.F0_GATEWAY_ORIGIN = "https://ingest.example.com";
    process.env.F0_TOKEN_DOMAINS = "tokens.example.com,ingest.example.com";
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "host-a", admin: s.admin });
    await s.beat(a);
    const held = await armedAws(s);
    const plant = (cloudTokenId: string, n: number) =>
      s.call("POST", `/api/v1/agents/${a.agentId}/breadcrumbs`, { kind: "aws_profile", path: `/home/alice/.aws/credentials.bak${n}`, cloudTokenId });
    const planted = await plant(held, 1);
    expect(planted.statusCode, planted.body).toBe(201);
    const refused = await s.create({ name: "cloud", sensors: [{ kind: "smb", enabled: true, config: { files: [{ name: "credentials", token_id: held }] } }] });
    expect(refused.statusCode, refused.body).toBe(409);
    expect(refused.json()).toMatchObject({ error: "cloud_token_in_use" });

    // A group without members serving a key: no breadcrumb may carry it.
    const served = await armedAws(s);
    await s.created({ name: "cloud", sensors: [{ kind: "smb", enabled: true, config: { files: [{ name: "credentials", token_id: served }] } }] });
    const second = await plant(served, 2);
    expect(second.statusCode, second.body).toBe(409);
    expect(second.json()).toEqual({ error: "cloud_token_in_use", message: cloudTokenServedMessage });
  });
});

describe("the audit of member changes", () => {
  it("records who joined, refusals included", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "host-a", admin: s.admin });
    const group = await s.created({ name: "web", sensors: [SSH] });
    const res: LightMyRequestResponse = await s.add(group.id, [a.agentId]);
    expect(res.statusCode).toBe(200);
    expect(s.lastAudit("agent_group.members_add")).toMatchObject({
      outcome: "ok",
      targetType: "agent_group",
      targetId: group.id,
      detail: { added: 1, agents: [a.agentId], changedMembers: 1 },
    });
    expect(
      s.db
        .select({ n: count() })
        .from(agentSensors)
        .where(and(eq(agentSensors.agentId, a.agentId), eq(agentSensors.groupId, group.id)))
        .get()?.n,
    ).toBe(1);
  });
});
