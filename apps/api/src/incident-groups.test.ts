/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { Writable } from "node:stream";
import type Database from "better-sqlite3";
import { afterEach, describe, expect, it } from "vitest";
import { desc, eq, sql } from "drizzle-orm";
import type { LightMyRequestResponse } from "fastify";
import type { IncidentGroup, IncidentGroupPage } from "@f0/deception-shared";
import { buildServer } from "./server.js";
import { SEARCH_SCAN_ROWS } from "./paging.js";
import { migrate } from "./db/index.js";
import { alerts, auditLog, incidentGroups, incidents } from "./db/schema.js";
import type { AlertSender } from "./alerts/types.js";
import { RetentionSweep } from "./retention.js";
import { groupSourceKey, groupUngrouped, recountGroups } from "./triage/groups.js";
import { agentEvent, agentFixture, bearer, makeKey } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_TRUSTED_PROXIES", "F0_ENROLLMENT_TOKEN"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const INTERNAL = "i".repeat(24);

const T0 = Date.parse("2026-12-12T12:00:00.000Z");
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

const closers: (() => Promise<void>)[] = [];

afterEach(async () => {
  while (closers.length > 0) await closers.pop()?.();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

async function setup() {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = INTERNAL;
  delete process.env.F0_OPEN_MODE;
  delete process.env.F0_TRUSTED_PROXIES;
  const clock = { t: T0 };
  const sender: AlertSender = { async send() {} };
  const logLines: string[] = [];
  const logStream = new Writable({
    write: (chunk: Buffer, _enc, done) => {
      logLines.push(chunk.toString("utf8"));
      done();
    },
  });
  const built = buildServer({ dbPath: ":memory:", senders: { webhook: sender }, now: () => clock.t, logStream });
  closers.push(() => built.app.close());
  await built.app.ready();
  const { app, db } = built;
  const admin = bearer(ADMIN);
  const gw = bearer(INTERNAL);
  const call = (
    method: "GET" | "POST" | "PATCH" | "DELETE",
    url: string,
    payload?: unknown,
    headers: Record<string, string> = admin,
  ): Promise<LightMyRequestResponse> =>
    app.inject({
      method,
      url,
      headers,
      ...(payload !== undefined ? { payload: payload as Record<string, unknown> } : {}),
    });
  const webBug = async (): Promise<string> => {
    const res = await call("POST", "/api/v1/tokens", { type: "web_bug" });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  /** A gateway hit on a web_bug from `sourceIp` (none: null) at the clock's time; the answer. */
  const post = (tokenId: string, sourceIp: string | null, opts: { eventId?: string; path?: string } = {}) =>
    call(
      "POST",
      "/api/v1/incidents",
      {
        tokenId,
        ...(opts.eventId !== undefined ? { eventId: opts.eventId } : {}),
        event: {
          kind: "http",
          tokenHint: tokenId,
          timestamp: new Date(clock.t).toISOString(),
          ...(sourceIp !== null ? { sourceIp } : {}),
          http: {
            method: "GET",
            host: `${tokenId}.tokens.example.test`,
            path: opts.path ?? `/${tokenId}/pixel.gif`,
          },
        },
      },
      gw,
    );
  const hit = async (tokenId: string, sourceIp: string | null, opts: { eventId?: string; path?: string } = {}) => {
    const res = await post(tokenId, sourceIp, opts);
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const list = async (query = ""): Promise<IncidentGroupPage> => {
    const res = await call("GET", `/api/v1/incident-groups${query}`);
    expect(res.statusCode, res.body).toBe(200);
    return res.json() as IncidentGroupPage;
  };
  const groupsOf = async (tokenId: string): Promise<IncidentGroup[]> =>
    (await list(`?token_id=${tokenId}&limit=200`)).groups;
  const groupOfIncident = (incidentId: string): string | null =>
    db.select({ g: incidents.groupId }).from(incidents).where(eq(incidents.id, incidentId)).get()?.g ?? null;
  /** Every group whose stored unacknowledged count differs from its incident rows. */
  const drifted = () =>
    db
      .all<{ id: string; stored: number; actual: number }>(
        sql`SELECT g.id, g.unacknowledged_count AS stored,
              (SELECT count(*) FROM incidents i WHERE i.group_id = g.id AND i.acknowledged = 0) AS actual
            FROM incident_groups g`,
      )
      .filter((r) => r.stored !== r.actual);
  return { app, db, clock, call, admin, gw, webBug, post, hit, list, groupsOf, groupOfIncident, drifted, logLines };
}

describe("groupSourceKey", () => {
  it("is the address, else the agent, else -", () => {
    expect(groupSourceKey("203.0.113.5", "agt_x")).toBe("203.0.113.5");
    expect(groupSourceKey(null, "agt_x")).toBe("agent:agt_x");
    expect(groupSourceKey("", "agt_x")).toBe("agent:agt_x");
    expect(groupSourceKey(null, null)).toBe("-");
    expect(groupSourceKey("", "")).toBe("-");
  });

  it("takes the address only when it is one: anything else falls to the agent, else -", () => {
    // Accepted as reported (not rewritten): any case, any IPv6 form.
    expect(groupSourceKey("2001:DB8::7", "agt_x")).toBe("2001:DB8::7");
    expect(groupSourceKey("::ffff:203.0.113.5", null)).toBe("::ffff:203.0.113.5");
    // A source that names another agent's key, or none, cannot pose as one.
    expect(groupSourceKey("agent:agt_other", "agt_x")).toBe("agent:agt_x");
    expect(groupSourceKey("-", "agt_x")).toBe("agent:agt_x");
    expect(groupSourceKey("agent:agt_other", null)).toBe("-");
    for (const notAnAddress of ["unknown", "host.example.test", "fe80::1%eth0", " 203.0.113.5", "203.0.113.5:443"]) {
      expect(groupSourceKey(notAnAddress, "agt_x"), notAnAddress).toBe("agent:agt_x");
      expect(groupSourceKey(notAnAddress, null), notAnAddress).toBe("-");
    }
  });
});

describe("incident groups at ingest", () => {
  it("groups one token's hits by source address", async () => {
    const s = await setup();
    const token = await s.webBug();
    const ids: string[] = [];
    for (let i = 0; i < 3; i += 1) {
      ids.push(await s.hit(token, "203.0.113.5"));
      s.clock.t += 60_000;
    }
    let groups = await s.groupsOf(token);
    expect(groups).toHaveLength(1);
    const [g] = groups;
    expect(g).toMatchObject({
      tokenId: token,
      tokenType: "web_bug",
      tokenTags: [],
      sourceKey: "203.0.113.5",
      sourceIp: "203.0.113.5",
      agentId: null,
      count: 3,
      unacknowledgedCount: 3,
      suppressedCount: 0,
      maxSeverity: "medium",
      open: true,
      notes: null,
      suppressions: [],
      firstReceivedAt: new Date(T0).toISOString(),
      lastReceivedAt: new Date(T0 + 120_000).toISOString(),
      firstSeenAt: new Date(T0).toISOString(),
      lastSeenAt: new Date(T0 + 120_000).toISOString(),
    });
    expect(g?.latest?.id).toBe(ids[2]);
    expect(g?.sourceLabels).toEqual({ network: null, agents: [], agentsMore: 0 });
    for (const id of ids) expect(s.groupOfIncident(id)).toBe(g?.id);

    await s.hit(token, "198.51.100.7");
    groups = await s.groupsOf(token);
    expect(groups.map((x) => [x.sourceKey, x.count])).toEqual([
      ["198.51.100.7", 1],
      ["203.0.113.5", 3],
    ]);

    // The incident list and detail name the group.
    const listed = (await s.call("GET", `/api/v1/incidents?group_id=${g?.id}`)).json() as { id: string; groupId: string; suppressedBy: null }[];
    expect(listed.map((r) => r.id).sort()).toEqual([...ids].sort());
    expect(listed.every((r) => r.groupId === g?.id && r.suppressedBy === null)).toBe(true);
    const detail = (await s.call("GET", `/api/v1/incidents/${ids[0]}`)).json() as { groupId: string; suppressedBy: null };
    expect(detail).toMatchObject({ groupId: g?.id, suppressedBy: null });
    expect((await s.call("GET", "/api/v1/incidents?group_id=nope")).statusCode).toBe(400);
  });

  it("keys an agent's event without an address on the agent, and a gateway event without one on -", async () => {
    const s = await setup();
    const agent = await agentFixture(s.app, { admin: s.admin });
    const sensorToken = await agent.sensorToken();
    const res = await agent.report({
      tokenId: sensorToken,
      severity: "high",
      event: agentEvent(sensorToken, {}, new Date(s.clock.t).toISOString(), "unknown"),
    });
    expect(res.statusCode, res.body).toBe(201);
    const [g] = await s.groupsOf(sensorToken);
    expect(g).toMatchObject({
      sourceKey: `agent:${agent.agentId}`,
      sourceIp: null,
      agentId: agent.agentId,
      sourceLabels: null,
      maxSeverity: "high",
      count: 1,
    });

    const token = await s.webBug();
    await s.hit(token, null);
    const [none] = await s.groupsOf(token);
    expect(none).toMatchObject({ sourceKey: "-", sourceIp: null, agentId: null, sourceLabels: null, count: 1 });
  });

  it("an agent's event whose source names another agent, or none, is keyed on its own agent", async () => {
    const s = await setup();
    const agent = await agentFixture(s.app, { admin: s.admin });
    const sensorToken = await agent.sensorToken();
    for (const posed of ["agent:agt_someoneelse", "-"]) {
      const res = await agent.report({
        tokenId: sensorToken,
        severity: "medium",
        event: agentEvent(sensorToken, {}, new Date(s.clock.t).toISOString(), posed),
      });
      expect(res.statusCode, res.body).toBe(201);
    }
    const groups = await s.groupsOf(sensorToken);
    expect(groups).toHaveLength(1);
    expect(groups[0]).toMatchObject({ sourceKey: `agent:${agent.agentId}`, sourceIp: null, agentId: agent.agentId, count: 2 });
  });

  it("joins a hit less than 24 hours after the last, and opens a new group at exactly 24 hours", async () => {
    const s = await setup();
    const token = await s.webBug();
    await s.hit(token, "203.0.113.5");
    s.clock.t += DAY - 1;
    await s.hit(token, "203.0.113.5");
    let groups = await s.groupsOf(token);
    expect(groups.map((g) => g.count)).toEqual([2]);
    expect(groups[0]?.open).toBe(true);

    s.clock.t += DAY;
    await s.hit(token, "203.0.113.5");
    groups = await s.groupsOf(token);
    expect(groups.map((g) => [g.count, g.open])).toEqual([
      [1, true],
      [2, false],
    ]);
    expect(groups[1]?.lastReceivedAt).toBe(new Date(T0 + DAY - 1).toISOString());
  });

  it("carries the highest severity of its incidents", async () => {
    const s = await setup();
    const agent = await agentFixture(s.app, { admin: s.admin });
    const token = await agent.sensorToken();
    for (const severity of ["low", "high", "medium"]) {
      const res = await agent.report({
        tokenId: token,
        severity,
        event: agentEvent(token, {}, new Date(s.clock.t).toISOString(), "203.0.113.5"),
      });
      expect(res.statusCode, res.body).toBe(201);
      if (severity === "low") expect((await s.groupsOf(token))[0]?.maxSeverity).toBe("low");
    }
    const [g] = await s.groupsOf(token);
    expect(g).toMatchObject({ maxSeverity: "high", count: 3 });
    expect(g?.latest?.severity).toBe("medium");
  });

  it("leaves a group's count unchanged on a repeated eventId", async () => {
    const s = await setup();
    const token = await s.webBug();
    await s.hit(token, "203.0.113.5", { eventId: "evtoneevtoneevtone01" });
    const again = await s.post(token, "203.0.113.5", { eventId: "evtoneevtoneevtone01" });
    expect(again.statusCode).toBe(200);
    expect(again.json()).toMatchObject({ duplicate: true });
    const [g] = await s.groupsOf(token);
    expect(g).toMatchObject({ count: 1, unacknowledgedCount: 1 });
  });

  it("shows the latest incident redacted: captured names, never a value", async () => {
    const s = await setup();
    const agent = await agentFixture(s.app, { admin: s.admin });
    const token = await agent.sensorToken();
    const password = `pw-${Math.random().toString(36).slice(2, 10)}`;
    const res = await agent.report({
      tokenId: token,
      event: agentEvent(token, { username: "root", password }, new Date(s.clock.t).toISOString(), "203.0.113.5"),
    });
    expect(res.statusCode, res.body).toBe(201);
    const page = await s.list(`?token_id=${token}`);
    expect(page.groups[0]?.latest?.event["captured"]).toEqual([{ name: "password", length: password.length }]);
    expect(JSON.stringify(page)).not.toContain(password);
  });
});

describe("acknowledging groups and incidents", () => {
  it("acknowledges a whole group, and a new hit makes it unacknowledged again", async () => {
    const s = await setup();
    const token = await s.webBug();
    const ids = [await s.hit(token, "203.0.113.5"), await s.hit(token, "203.0.113.5")];
    const [g] = await s.groupsOf(token);
    const res = await s.call("POST", `/api/v1/incident-groups/${g?.id}/ack`, {});
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toEqual({ ok: true, acknowledged: 2, unacknowledgedCount: 0 });
    for (const id of ids) {
      expect(s.db.select({ a: incidents.acknowledged }).from(incidents).where(eq(incidents.id, id)).get()?.a).toBe(true);
    }
    const audit = s.db.select().from(auditLog).where(eq(auditLog.action, "incident_group.ack")).orderBy(desc(auditLog.id)).get();
    expect(audit).toMatchObject({ targetType: "incident_group", targetId: g?.id, outcome: "ok" });
    expect(audit?.detail).toEqual({ acknowledged: 2, through: null });
    expect((await s.list("?acknowledged=true")).groups.map((x) => x.id)).toEqual([g?.id]);
    expect((await s.list("?acknowledged=false")).groups).toEqual([]);

    s.clock.t += 1000;
    await s.hit(token, "203.0.113.5");
    expect((await s.groupsOf(token))[0]).toMatchObject({ count: 3, unacknowledgedCount: 1 });
    expect((await s.list("?acknowledged=false")).groups.map((x) => x.id)).toEqual([g?.id]);

    // An already acknowledged group: nothing changes.
    const twice = await s.call("POST", `/api/v1/incident-groups/${g?.id}/ack`);
    expect(twice.json()).toEqual({ ok: true, acknowledged: 1, unacknowledgedCount: 0 });
    expect((await s.call("POST", "/api/v1/incident-groups/grp_nonenonenone/ack", {})).statusCode).toBe(404);
    expect((await s.call("POST", `/api/v1/incident-groups/${g?.id}/ack`, { through: "yesterday" })).statusCode).toBe(400);
    expect((await s.call("POST", `/api/v1/incident-groups/${g?.id}/ack`, { extra: 1 })).statusCode).toBe(400);
  });

  it("compares `through` with the time a hit was received, not the time its event says", async () => {
    const s = await setup();
    const agent = await agentFixture(s.app, { admin: s.admin });
    const token = await agent.sensorToken();
    const report = async (timestamp: number) => {
      const res = await agent.report({
        tokenId: token,
        event: agentEvent(token, {}, new Date(timestamp).toISOString(), "203.0.113.5"),
      });
      expect(res.statusCode, res.body).toBe(201);
      return (res.json() as { id: string }).id;
    };
    const onTime = await report(T0);
    // Spooled while the API was away: received an hour later, seen three hours before.
    s.clock.t = T0 + HOUR;
    const late = await report(T0 - 3 * HOUR);
    const [g] = await s.groupsOf(token);
    expect(g).toMatchObject({
      count: 2,
      firstSeenAt: new Date(T0 - 3 * HOUR).toISOString(),
      lastSeenAt: new Date(T0).toISOString(),
      firstReceivedAt: new Date(T0).toISOString(),
      lastReceivedAt: new Date(T0 + HOUR).toISOString(),
    });
    expect(g?.latest?.id).toBe(late);
    // The page was drawn at T0 + 30 min: the late hit had not arrived yet.
    const res = await s.call("POST", `/api/v1/incident-groups/${g?.id}/ack`, { through: new Date(T0 + HOUR / 2).toISOString() });
    expect(res.json()).toEqual({ ok: true, acknowledged: 1, unacknowledgedCount: 1 });
    const acked = (id: string) => s.db.select({ a: incidents.acknowledged }).from(incidents).where(eq(incidents.id, id)).get()?.a;
    expect([acked(onTime), acked(late)]).toEqual([true, false]);
  });

  it("acknowledges only what was received up to `through`", async () => {
    const s = await setup();
    const token = await s.webBug();
    const ids: string[] = [];
    for (let i = 0; i < 3; i += 1) {
      ids.push(await s.hit(token, "203.0.113.5"));
      s.clock.t += 1000;
    }
    const [g] = await s.groupsOf(token);
    // The second hit's received time, given with an offset: compared in UTC.
    const through = "2026-12-12T13:00:01.000+01:00";
    const res = await s.call("POST", `/api/v1/incident-groups/${g?.id}/ack`, { through });
    expect(res.json()).toEqual({ ok: true, acknowledged: 2, unacknowledgedCount: 1 });
    const acked = ids.map((id) => s.db.select({ a: incidents.acknowledged }).from(incidents).where(eq(incidents.id, id)).get()?.a);
    expect(acked).toEqual([true, true, false]);
    const audit = s.db.select().from(auditLog).where(eq(auditLog.action, "incident_group.ack")).orderBy(desc(auditLog.id)).get();
    expect(audit?.detail).toEqual({ acknowledged: 2, through: "2026-12-12T12:00:01.000Z" });
  });

  it("keeps every group's unacknowledged count equal to its incident rows, whatever acknowledges them in any order", async () => {
    const s = await setup();
    const mcp = makeKey(s.db, "analyst", { label: "mcp" });
    type Op = (a: string[], b: string[], groups: { a: string; b: string }) => Promise<LightMyRequestResponse>;
    const ops: Record<string, Op> = {
      single: (a) => s.call("PATCH", `/api/v1/incidents/${a[0]}/ack`),
      mcp: (_a, b) => s.call("PATCH", `/api/v1/incidents/${b[1]}/ack`, undefined, bearer(mcp.key)),
      bulk: (a, b) => s.call("POST", "/api/v1/incidents/bulk-ack", { ids: [a[0], a[1], b[0]] }),
      group: (a, _b, g) =>
        s.call("POST", `/api/v1/incident-groups/${g.a}/ack`, { through: new Date(T0 + 2000).toISOString() }),
      groupBulk: (_a, _b, g) => s.call("POST", "/api/v1/incident-groups/bulk-ack", { ids: [g.a, g.b] }),
    };
    const names = Object.keys(ops);
    // Every order of four of them, and the bulk group ack last or not at all.
    const orders: string[][] = [];
    const permute = (rest: string[], done: string[]) => {
      if (done.length === 4) return void orders.push(done);
      for (const n of rest) permute(rest.filter((x) => x !== n), [...done, n]);
    };
    permute(names.filter((n) => n !== "groupBulk"), []);
    for (const order of [...orders, [...names]]) {
      s.clock.t = T0;
      const token = await s.webBug();
      const a: string[] = [];
      const b: string[] = [];
      for (let i = 0; i < 4; i += 1) {
        a.push(await s.hit(token, "203.0.113.5"));
        b.push(await s.hit(token, "198.51.100.7"));
        s.clock.t += 1000;
      }
      const ga = s.groupOfIncident(a[0] ?? "");
      const gb = s.groupOfIncident(b[0] ?? "");
      expect(ga).not.toBeNull();
      for (const name of order) {
        const res = await ops[name]?.(a, b, { a: ga ?? "", b: gb ?? "" });
        expect(res?.statusCode, `${order.join(",")}: ${name} ${res?.body}`).toBe(200);
        expect(s.drifted(), `${order.join(",")} after ${name}`).toEqual([]);
        // A hit between the operations: counted unacknowledged in its group.
        await s.hit(token, "203.0.113.5");
        expect(s.drifted()).toEqual([]);
      }
    }
  });

  it("answers single and bulk incident acks as before, counting only rows that changed", async () => {
    const s = await setup();
    const token = await s.webBug();
    const ids = [await s.hit(token, "203.0.113.5"), await s.hit(token, "203.0.113.5")];
    expect((await s.call("PATCH", `/api/v1/incidents/${ids[0]}/ack`)).json()).toEqual({ ok: true });
    // Already acknowledged: still ok.
    expect((await s.call("PATCH", `/api/v1/incidents/${ids[0]}/ack`)).json()).toEqual({ ok: true });
    expect((await s.call("PATCH", "/api/v1/incidents/inc_none/ack")).statusCode).toBe(404);
    const bulk = await s.call("POST", "/api/v1/incidents/bulk-ack", { ids: [...ids, "inc_none"] });
    expect(bulk.json()).toEqual({ ok: true, updated: 1 });
    expect((await s.groupsOf(token))[0]?.unacknowledgedCount).toBe(0);
  });

  it("bulk-acknowledges up to 200 groups", async () => {
    const s = await setup();
    const token = await s.webBug();
    await s.hit(token, "203.0.113.5");
    await s.hit(token, "198.51.100.7");
    const groups = await s.groupsOf(token);
    const ids = groups.map((g) => g.id);
    const res = await s.call("POST", "/api/v1/incident-groups/bulk-ack", { ids: [...ids, "grp_nonenonenone"] });
    expect(res.json()).toEqual({ ok: true, acknowledged: 2 });
    expect((await s.groupsOf(token)).map((g) => g.unacknowledgedCount)).toEqual([0, 0]);
    const audit = s.db.select().from(auditLog).where(eq(auditLog.action, "incident_group.bulk_ack")).get();
    expect(audit?.detail).toEqual({ count: 3, acknowledged: 2, through: null });

    // With `through`: in every group named, only what was received up to it.
    s.clock.t += 1000;
    await s.hit(token, "203.0.113.5");
    s.clock.t += 1000;
    await s.hit(token, "198.51.100.7");
    s.clock.t += 1000;
    await s.hit(token, "198.51.100.7");
    const withThrough = await s.call("POST", "/api/v1/incident-groups/bulk-ack", {
      ids,
      through: new Date(s.clock.t - 1000).toISOString(),
    });
    expect(withThrough.json()).toEqual({ ok: true, acknowledged: 2 });
    expect(new Map((await s.groupsOf(token)).map((g) => [g.sourceKey, g.unacknowledgedCount]))).toEqual(
      new Map([
        ["203.0.113.5", 0],
        ["198.51.100.7", 1],
      ]),
    );
    expect(s.drifted()).toEqual([]);

    const many = Array.from({ length: 201 }, (_, i) => `grp_${String(i).padStart(12, "0")}`);
    expect((await s.call("POST", "/api/v1/incident-groups/bulk-ack", { ids: many })).statusCode).toBe(400);
    expect((await s.call("POST", "/api/v1/incident-groups/bulk-ack", { ids: many.slice(0, 200) })).json()).toEqual({
      ok: true,
      acknowledged: 0,
    });
    expect((await s.call("POST", "/api/v1/incident-groups/bulk-ack", { ids: [] })).statusCode).toBe(400);
  });
});

describe("incident investigations", () => {
  it("upgrades existing groups without losing notes or resetting assignments on restart", async () => {
    const s = await setup();
    const token = await s.webBug();
    const lastIncidentId = await s.hit(token, "203.0.113.5");
    s.db.update(incidentGroups).set({ notes: "prior findings" }).run();
    s.db.run(sql`ALTER TABLE incident_groups DROP COLUMN investigation_status`);
    s.db.run(sql`ALTER TABLE incident_groups DROP COLUMN assignee`);
    s.db.run(sql`ALTER TABLE incident_groups DROP COLUMN resolution`);
    s.db.run(sql`ALTER TABLE incident_groups DROP COLUMN workflow_version`);
    migrate(s.db);
    const [g] = await s.groupsOf(token);
    expect(g).toMatchObject({
      notes: "prior findings", workflow: { status: "new", assignee: null, resolution: null, version: 0 },
    });
    const update = { ...g?.workflow, assignee: "On call", notes: g?.notes, count: 1, lastIncidentId };
    expect((await s.call("PATCH", `/api/v1/incident-groups/${g?.id}/workflow`, update)).statusCode).toBe(200);
    migrate(s.db);
    expect((await s.groupsOf(token))[0]).toMatchObject({
      notes: "prior findings", workflow: { assignee: "On call", version: 1 },
    });
  });

  it("assigns, filters and resolves independently of acknowledgement, then reopens on a fresh hit", async () => {
    const s = await setup();
    const token = await s.webBug();
    const lastIncidentId = await s.hit(token, "203.0.113.5");
    const [g] = (await s.list("?unassigned=true&status=new")).groups;
    expect(g?.workflow).toEqual({ status: "new", assignee: null, resolution: null, version: 0 });
    const url = `/api/v1/incident-groups/${g?.id}/workflow`;
    const draft = { lastIncidentId, count: 1, version: 0, assignee: "  Team A ", status: "investigating", resolution: null, notes: "reviewed" };
    expect((await s.call("PATCH", url, draft)).statusCode).toBe(200);
    expect((await s.list("?assignee=Team%20A&status=investigating")).groups).toHaveLength(1);
    expect((await s.list("?unassigned=true")).groups).toHaveLength(0);
    const done = { ...draft, status: "resolved", resolution: "test", version: 1 };
    expect((await s.call("PATCH", url, done)).statusCode).toBe(200);
    expect((await s.list("?status=resolved&acknowledged=false")).groups[0]?.workflow?.resolution).toBe("test");
    expect(s.db.select().from(auditLog).where(eq(auditLog.action, "incident_group.workflow")).get())
      .toMatchObject({ targetId: g?.id, outcome: "ok" });
    await s.hit(token, "203.0.113.5");
    expect((await s.groupsOf(token))[0]).toMatchObject({
      id: g?.id, count: 2, notes: "reviewed", unacknowledgedCount: 2,
      workflow: { status: "investigating", resolution: null, assignee: "Team A", version: 3 },
    });
    expect((await s.call("PATCH", url, { ...draft, version: 3, assignee: null })).statusCode).toBe(200);
    expect((await s.list("?unassigned=true")).groups).toHaveLength(1);
  });

  it("rejects stale edits, including old notes clients and activity arriving before resolution", async () => {
    const s = await setup();
    const token = await s.webBug();
    const lastIncidentId = await s.hit(token, "203.0.113.5");
    const [g] = await s.groupsOf(token);
    const base = `/api/v1/incident-groups/${g?.id}`;
    const save = (changes: object) => s.call("PATCH", base + "/workflow", {
      lastIncidentId, count: 1, version: 0, assignee: null, status: "resolved", resolution: "confirmed", notes: null, ...changes,
    });
    for (const invalid of [{ resolution: null }, { status: "new" }, { resolution: "unknown" },
      { assignee: "x".repeat(81) }, { assignee: "a\nb" }, { notes: "x".repeat(4001) }, { extra: 1 }]) {
      expect((await save(invalid)).statusCode).toBe(400);
    }
    await s.call("PATCH", base + "/notes", { notes: "keep this" });
    expect((await save({})).statusCode).toBe(409);
    await s.hit(token, "203.0.113.5");
    expect((await save({ version: 1 })).statusCode).toBe(409);
    expect((await save({ version: 1, count: 2 })).statusCode).toBe(409);
    expect((await s.groupsOf(token))[0]).toMatchObject({ notes: "keep this", workflow: { status: "new" } });
  });
});

describe("group notes", () => {
  it("saves and clears a group's notes", async () => {
    const s = await setup();
    const token = await s.webBug();
    await s.hit(token, "203.0.113.5");
    const [g] = await s.groupsOf(token);
    const url = `/api/v1/incident-groups/${g?.id}/notes`;
    expect((await s.call("PATCH", url, { notes: "the weekly scan" })).json()).toEqual({ ok: true });
    expect((await s.groupsOf(token))[0]?.notes).toBe("the weekly scan");
    expect(s.db.select().from(auditLog).where(eq(auditLog.action, "incident_group.notes")).get()).toMatchObject({
      targetId: g?.id,
      outcome: "ok",
    });
    expect((await s.call("PATCH", url, { notes: null })).json()).toEqual({ ok: true });
    expect((await s.groupsOf(token))[0]?.notes).toBeNull();
    expect((await s.call("PATCH", url, { notes: "x".repeat(4001) })).statusCode).toBe(400);
    expect((await s.call("PATCH", url, {})).statusCode).toBe(400);
    expect((await s.call("PATCH", "/api/v1/incident-groups/grp_nonenonenone/notes", { notes: "x" })).statusCode).toBe(404);
  });
});

describe("the group list", () => {
  it("pages newest first, each group once", async () => {
    const s = await setup();
    const token = await s.webBug();
    const sources = ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5"];
    for (const ip of sources) {
      await s.hit(token, ip);
      // Two groups share a last received time: the id orders them.
      if (ip !== "203.0.113.2") s.clock.t += 1000;
    }
    const seen: string[] = [];
    let cursor: string | null = null;
    let pages = 0;
    do {
      const page: IncidentGroupPage = await s.list(`?limit=2${cursor !== null ? `&cursor=${cursor}` : ""}`);
      expect(page.groups.length).toBeLessThanOrEqual(2);
      seen.push(...page.groups.map((g) => g.sourceKey));
      cursor = page.nextCursor;
      pages += 1;
    } while (cursor !== null && pages < 10);
    expect(pages).toBe(3);
    expect(seen.slice().sort()).toEqual(sources);
    expect(seen[0]).toBe("203.0.113.5");
    expect(seen[4]).toBe("203.0.113.1");

    const bad = await s.call("GET", "/api/v1/incident-groups?cursor=zzz");
    expect(bad.statusCode).toBe(400);
    expect(bad.json()).toEqual({
      error: "bad_cursor",
      message: "this list position is not one the API gave; start from the first page",
    });
    expect((await s.call("GET", "/api/v1/incident-groups?limit=201")).statusCode).toBe(400);
  });

  it("searches text literally: % and _ in q match themselves, in the group list and the incident list", async () => {
    const s = await setup();
    const bug = await s.webBug();
    await s.hit(bug, "203.0.113.5", { path: `/${bug}/pixel.gif?c=1_0&d=5%off` });
    await s.hit(bug, "198.51.100.7", { path: `/${bug}/pixel.gif?c=100&d=50off` });
    const keys = async (q: string) =>
      (await s.list(`?q=${encodeURIComponent(q)}`)).groups.map((g) => g.sourceKey).sort();
    const incidentSources = async (q: string) => {
      const res = await s.call("GET", `/api/v1/incidents?q=${encodeURIComponent(q)}`);
      expect(res.statusCode, res.body).toBe(200);
      return (res.json() as { sourceIp: string | null }[]).map((i) => i.sourceIp).sort();
    };
    for (const search of [keys, incidentSources]) {
      expect(await search("1_0")).toEqual(["203.0.113.5"]);
      expect(await search("5%off")).toEqual(["203.0.113.5"]);
      expect(await search("c=100")).toEqual(["198.51.100.7"]);
      expect(await search("%")).toEqual(["203.0.113.5"]);
      expect(await search("\\")).toEqual([]);
    }
  });

  it("q reads the incidents of groups adding up to SEARCH_SCAN_ROWS a request, and goes on by the cursor past a page with no match", async () => {
    const s = await setup();
    const bug = await s.webBug();
    const needle = await s.hit(bug, "198.51.100.7", { path: `/${bug}/pixel.gif?needle-far` });
    s.clock.t += 60_000;
    const hay = await s.hit(bug, "203.0.113.5");
    const hayGroup = s.groupOfIncident(hay);
    // The newer group holds more incidents than one search reads, none a match.
    const client = (s.db as unknown as { $client: Database.Database }).$client;
    const cols = (client.prepare("PRAGMA table_info(incidents)").all() as { name: string }[]).map((c) => c.name);
    const pick = cols.map((c) => (c === "id" ? "printf('inc_fill%07d', k)" : c === "event_id" ? "NULL" : c));
    client
      .prepare(
        `WITH RECURSIVE n(k) AS (SELECT 1 UNION ALL SELECT k + 1 FROM n WHERE k < ?)
         INSERT INTO incidents (${cols.join(", ")}) SELECT ${pick.join(", ")} FROM n, (SELECT * FROM incidents WHERE id = ?)`,
      )
      .run(SEARCH_SCAN_ROWS, hay);
    client.prepare("UPDATE incident_groups SET count = count + ? WHERE id = ?").run(SEARCH_SCAN_ROWS, hayGroup);
    const first = await s.list("?q=needle-far");
    expect(first.groups).toEqual([]);
    expect(first.nextCursor).toEqual(expect.any(String));
    const second = await s.list(`?q=needle-far&cursor=${first.nextCursor}`);
    expect(second.groups.map((g) => g.id)).toEqual([s.groupOfIncident(needle)]);
    expect(second.nextCursor).toBeNull();
    // Without q, the list is not bounded this way: both groups on one page.
    expect((await s.list("")).groups).toHaveLength(2);
  });

  it("filters by acknowledgement, severity, type, token, source, text and suppression", async () => {
    const s = await setup();
    const bug = await s.webBug();
    await s.hit(bug, "203.0.113.5", { path: `/${bug}/pixel.gif?campaign=spring` });
    await s.hit(bug, "198.51.100.7");
    const agent = await agentFixture(s.app, { admin: s.admin });
    const ssh = await agent.sensorToken();
    const password = `pw-${Math.random().toString(36).slice(2, 10)}`;
    const res = await agent.report({
      tokenId: ssh,
      severity: "high",
      event: agentEvent(ssh, { username: "root", password }, new Date(s.clock.t).toISOString(), "192.0.2.10"),
    });
    expect(res.statusCode, res.body).toBe(201);
    const all = (await s.list()).groups;
    expect(all).toHaveLength(3);
    const byKey = new Map(all.map((g) => [g.sourceKey, g]));
    const sshType = byKey.get("192.0.2.10")?.tokenType;
    const keys = async (q: string) => (await s.list(q)).groups.map((g) => g.sourceKey).sort();

    expect(await keys("?severity=high")).toEqual(["192.0.2.10"]);
    expect(await keys("?severity=medium")).toEqual(["198.51.100.7", "203.0.113.5"]);
    expect(await keys("?type=web_bug")).toEqual(["198.51.100.7", "203.0.113.5"]);
    expect(await keys(`?type=${sshType}`)).toEqual(["192.0.2.10"]);
    expect(await keys(`?token_id=${ssh}`)).toEqual(["192.0.2.10"]);
    expect(await keys("?source_ip=198.51.100.7")).toEqual(["198.51.100.7"]);
    expect(await keys("?q=campaign%3Dspring")).toEqual(["203.0.113.5"]);
    expect(await keys("?q=pw-")).toEqual([]);
    expect(await keys(`?q=${password}`)).toEqual([]);
    expect(await keys("?q=root")).toEqual(["192.0.2.10"]);
    // An event stored before the vault still holds its password: never searched.
    const legacy = `pw-${Math.random().toString(36).slice(2, 10)}`;
    s.db.run(sql`UPDATE incidents SET event = json_set(event, '$.detail.password', ${legacy}) WHERE token_id = ${ssh}`);
    expect(await keys(`?q=${legacy}`)).toEqual([]);
    expect(await keys("?q=pw-")).toEqual([]);
    expect(await keys("?q=root")).toEqual(["192.0.2.10"]);

    await s.call("POST", `/api/v1/incident-groups/${byKey.get("198.51.100.7")?.id}/ack`, {});
    expect(await keys("?acknowledged=true")).toEqual(["198.51.100.7"]);
    expect(await keys("?acknowledged=false")).toEqual(["192.0.2.10", "203.0.113.5"]);

    // Suppression counts are set by the suppression work; here by hand.
    s.db.update(incidentGroups).set({ suppressedCount: 1 }).where(eq(incidentGroups.sourceKey, "203.0.113.5")).run();
    s.db.update(incidentGroups).set({ suppressedCount: 0 }).where(eq(incidentGroups.sourceKey, "198.51.100.7")).run();
    expect(await keys("?suppressed=only")).toEqual(["203.0.113.5"]);
    expect(await keys("?suppressed=exclude")).toEqual(["192.0.2.10", "198.51.100.7"]);
    expect((await s.call("GET", "/api/v1/incident-groups?suppressed=all")).statusCode).toBe(400);
  });

  it("is readable by a viewer, and its writes are not", async () => {
    const s = await setup();
    const token = await s.webBug();
    await s.hit(token, "203.0.113.5");
    const [g] = await s.groupsOf(token);
    const viewer = bearer(makeKey(s.db, "viewer").key);
    expect((await s.call("GET", "/api/v1/incident-groups", undefined, viewer)).statusCode).toBe(200);
    expect((await s.call("POST", `/api/v1/incident-groups/${g?.id}/ack`, {}, viewer)).statusCode).toBe(403);
    expect((await s.call("POST", "/api/v1/incident-groups/bulk-ack", { ids: [g?.id] }, viewer)).statusCode).toBe(403);
    expect((await s.call("PATCH", `/api/v1/incident-groups/${g?.id}/workflow`, {}, viewer)).statusCode).toBe(403);
    expect((await s.call("PATCH", `/api/v1/incident-groups/${g?.id}/notes`, { notes: "x" }, viewer)).statusCode).toBe(403);
  });
});

describe("when grouping fails", () => {
  it("records the incident and its alert ungrouped, and a worker tick groups it later", async () => {
    const s = await setup();
    const channel = await s.call("POST", "/api/v1/alert-channels", {
      kind: "webhook",
      label: "hook",
      config: { url: "https://hook.example.test/x" },
    });
    expect(channel.statusCode, channel.body).toBe(201);
    const token = await s.webBug();
    s.db.run(sql`DROP TABLE incident_groups`);
    const res = await s.post(token, "203.0.113.5");
    expect(res.statusCode, res.body).toBe(201);
    const id = (res.json() as { id: string }).id;
    s.clock.t += 1000;
    const second = (await s.hit(token, "203.0.113.5"));
    expect(s.groupOfIncident(id)).toBeNull();
    expect(s.groupOfIncident(second)).toBeNull();
    expect(s.db.select().from(alerts).where(eq(alerts.incidentId, id)).all()).toHaveLength(1);
    // Said once (within the minute), by the error's class alone.
    const said = s.logLines.filter((l) => l.includes("could not join its group"));
    expect(said).toHaveLength(1);
    expect(said[0]).toContain('"errorClass":"SqliteError"');
    expect(said[0]).not.toContain("incident_groups");

    migrate(s.db);
    expect(groupUngrouped(s.db)).toBe(2);
    expect(groupUngrouped(s.db)).toBe(0);
    const [g] = await s.groupsOf(token);
    expect(g).toMatchObject({ count: 2, unacknowledgedCount: 2, lastReceivedAt: new Date(T0 + 1000).toISOString() });
    expect(g?.latest?.id).toBe(second);
    expect(s.groupOfIncident(id)).toBe(g?.id);
  });

  it("fails the request and writes nothing when the join ends the whole transaction; a retry records the incident and its alert", async () => {
    const s = await setup();
    const channel = await s.call("POST", "/api/v1/alert-channels", {
      kind: "webhook",
      label: "hook",
      config: { url: "https://hook.example.test/x" },
    });
    expect(channel.statusCode, channel.body).toBe(201);
    const token = await s.webBug();
    // As SQLITE_FULL or IOERR would: the whole transaction is rolled back.
    s.db.run(sql`CREATE TRIGGER groups_full BEFORE INSERT ON incident_groups BEGIN SELECT RAISE(ROLLBACK, 'disk full'); END`);
    const eventId = "retryretryretry00001";
    const failed = await s.post(token, "203.0.113.5", { eventId });
    expect(failed.statusCode, failed.body).toBe(500);
    expect(s.db.select().from(incidents).all()).toEqual([]);
    expect(s.db.select().from(alerts).all()).toEqual([]);
    expect(s.db.select().from(incidentGroups).all()).toEqual([]);

    s.db.run(sql`DROP TRIGGER groups_full`);
    const retried = await s.post(token, "203.0.113.5", { eventId });
    expect(retried.statusCode, retried.body).toBe(201);
    const id = (retried.json() as { id: string }).id;
    expect(s.db.select().from(alerts).where(eq(alerts.incidentId, id)).all()).toHaveLength(1);
    expect((await s.groupsOf(token))[0]).toMatchObject({ count: 1 });
    expect(s.groupOfIncident(id)).not.toBeNull();
  });

  it("repairs a late incident into the group it fell in, never into one opened after it", async () => {
    const s = await setup();
    const token = await s.webBug();
    const at = (ms: number) => {
      s.clock.t = T0 + ms;
      return s.hit(token, "203.0.113.5");
    };
    const first = await at(0);
    const late = await at(HOUR);
    const third = await at(2 * HOUR);
    const g0 = s.groupOfIncident(first) ?? "";
    // The T0+1h incident's join failed: ungrouped, and its group counted without it.
    s.db.update(incidents).set({ groupId: null }).where(eq(incidents.id, late)).run();
    recountGroups(s.db, [g0]);
    // A new group opens at T0+27h (25 h after the last hit), before the repair runs.
    const fourth = await at(27 * HOUR);
    const g1 = s.groupOfIncident(fourth);
    expect(g1).not.toBe(g0);
    expect(groupUngrouped(s.db)).toBe(1);
    expect(s.groupOfIncident(late)).toBe(g0);
    const rows = new Map(s.db.select().from(incidentGroups).all().map((g) => [g.id, g]));
    expect(rows.get(g0)).toMatchObject({
      count: 3,
      firstReceivedAt: new Date(T0).toISOString(),
      lastReceivedAt: new Date(T0 + 2 * HOUR).toISOString(),
      lastIncidentId: third,
    });
    expect(rows.get(g1 ?? "")).toMatchObject({ count: 1, firstReceivedAt: new Date(T0 + 27 * HOUR).toISOString() });
    expect(s.drifted()).toEqual([]);
  });

  it("repairs an incident older than every group of its source into a group of its own", async () => {
    const s = await setup();
    const token = await s.webBug();
    const early = await s.hit(token, "203.0.113.5");
    s.clock.t = T0 + HOUR;
    const later = await s.hit(token, "203.0.113.5");
    const g = s.groupOfIncident(later) ?? "";
    s.db.update(incidents).set({ groupId: null }).where(eq(incidents.id, early)).run();
    recountGroups(s.db, [g]);
    expect(groupUngrouped(s.db)).toBe(1);
    const own = s.groupOfIncident(early);
    expect(own).not.toBe(g);
    const rows = new Map(s.db.select().from(incidentGroups).all().map((x) => [x.id, x]));
    // The existing group's first received time does not move back.
    expect(rows.get(g)).toMatchObject({ count: 1, firstReceivedAt: new Date(T0 + HOUR).toISOString() });
    expect(rows.get(own ?? "")).toMatchObject({ count: 1, firstReceivedAt: new Date(T0).toISOString(), lastIncidentId: early });
  });

  it("skips an incident it cannot place, places the rest, never stalls on it, and says so once a minute", async () => {
    const s = await setup();
    const token = await s.webBug();
    const ids: string[] = [];
    for (const ip of ["203.0.113.1", "203.0.113.2", "203.0.113.3"]) {
      ids.push(await s.hit(token, ip));
      s.clock.t += 1000;
    }
    const [poison = "", second = "", third = ""] = ids;
    s.db.run(sql`UPDATE incidents SET group_id = NULL`);
    s.db.run(sql`DELETE FROM incident_groups`);
    s.db.run(sql.raw(`CREATE TRIGGER poison BEFORE UPDATE OF group_id ON incidents WHEN NEW.id = '${poison}' BEGIN SELECT RAISE(ABORT, 'poison'); END`));
    const warned: { obj: Record<string, unknown>; msg: string }[] = [];
    const log = { warn: (obj: object, msg: string) => void warned.push({ obj: obj as Record<string, unknown>, msg }) };

    // The oldest incident fails every time; one a call: it never holds back the next.
    expect(groupUngrouped(s.db, 1, { now: T0, log })).toBe(0);
    expect(groupUngrouped(s.db, 1, { now: T0 + 1000, log })).toBe(1);
    expect(groupUngrouped(s.db, 1, { now: T0 + 2000, log })).toBe(1);
    expect(s.groupOfIncident(second)).not.toBeNull();
    expect(s.groupOfIncident(third)).not.toBeNull();
    // The end of a pass; the next starts over at the poisoned one.
    expect(groupUngrouped(s.db, 1, { now: T0 + 3000, log })).toBe(0);
    expect(groupUngrouped(s.db, 500, { now: T0 + 4000, log })).toBe(0);
    expect(s.groupOfIncident(poison)).toBeNull();
    // Its failed join left no group behind (its savepoint was rolled back).
    expect(s.db.select().from(incidentGroups).all().map((g) => g.sourceKey).sort()).toEqual(["203.0.113.2", "203.0.113.3"]);
    // Said once in the minute; then with the count since.
    expect(warned).toEqual([{ obj: { errorClass: "SqliteError", skipped: 1 }, msg: expect.stringContaining("could not be placed") as string }]);
    expect(groupUngrouped(s.db, 500, { now: T0 + 61_000, log })).toBe(0);
    expect(warned[1]?.obj).toEqual({ errorClass: "SqliteError", skipped: 2 });

    s.db.run(sql`DROP TRIGGER poison`);
    expect(groupUngrouped(s.db, 500, { now: T0 + 62_000, log })).toBe(1);
    expect(s.groupOfIncident(poison)).not.toBeNull();
    expect(s.drifted()).toEqual([]);
  });

  it("throws, placing nothing, when a placement ends the whole transaction", async () => {
    const s = await setup();
    const token = await s.webBug();
    const id = await s.hit(token, "203.0.113.5");
    s.clock.t += 1000;
    const next = await s.hit(token, "198.51.100.7");
    s.db.run(sql`UPDATE incidents SET group_id = NULL`);
    s.db.run(sql`DELETE FROM incident_groups`);
    // The first placement ends the transaction; the second must not then be written outside it.
    s.db.run(
      sql`CREATE TRIGGER groups_full BEFORE INSERT ON incident_groups WHEN NEW.source_key = '203.0.113.5' BEGIN SELECT RAISE(ROLLBACK, 'disk full'); END`,
    );
    expect(() => groupUngrouped(s.db)).toThrow();
    expect(s.groupOfIncident(id)).toBeNull();
    expect(s.groupOfIncident(next)).toBeNull();
    expect(s.db.select().from(incidentGroups).all()).toEqual([]);
    s.db.run(sql`DROP TRIGGER groups_full`);
    expect(groupUngrouped(s.db)).toBe(2);
  });

  it("places an ungrouped incident with its own acknowledgement and joins it to an existing group", async () => {
    const s = await setup();
    const token = await s.webBug();
    const first = await s.hit(token, "203.0.113.5");
    s.clock.t += 1000;
    const second = await s.hit(token, "203.0.113.5");
    s.db.update(incidents).set({ groupId: null, acknowledged: true }).where(eq(incidents.id, second)).run();
    s.db.run(sql`UPDATE incident_groups SET count = 1, unacknowledged_count = 1, last_received_at = first_received_at, last_incident_id = ${first}`);
    expect(groupUngrouped(s.db)).toBe(1);
    const [g] = await s.groupsOf(token);
    expect(g).toMatchObject({ count: 2, unacknowledgedCount: 1, lastReceivedAt: new Date(T0 + 1000).toISOString() });
    expect(g?.latest?.id).toBe(second);
  });
});

describe("deleting incidents", () => {
  it("removes a token's groups with its hard delete", async () => {
    const s = await setup();
    const token = await s.webBug();
    const other = await s.webBug();
    await s.hit(token, "203.0.113.5");
    await s.hit(token, "198.51.100.7");
    await s.hit(other, "203.0.113.5");
    expect((await s.call("DELETE", `/api/v1/tokens/${token}?hard=true`)).statusCode).toBe(200);
    expect(s.db.select().from(incidentGroups).all().map((g) => g.tokenId)).toEqual([other]);
  });

  it("counts a group again after the retention sweep, and deletes it once empty", async () => {
    const s = await setup();
    const token = await s.webBug();
    const ids: string[] = [];
    for (let i = 0; i < 3; i += 1) {
      ids.push(await s.hit(token, "203.0.113.5"));
      s.clock.t += HOUR;
    }
    // The newest one acknowledged: the recount sees it.
    await s.call("PATCH", `/api/v1/incidents/${ids[2]}/ack`);
    // Two held back by a suppression (as ingest marks them), one of them swept.
    s.db.run(sql`UPDATE incidents SET suppressed_by = 'sup_test' WHERE id IN (${ids[1]}, ${ids[2]})`);
    s.db.run(sql`UPDATE incident_groups SET suppressed_count = 2`);
    const sweep = new RetentionSweep(s.db, { credentialDays: 0, incidentDays: 1, auditDays: 0 }, { info() {}, error() {} });
    // Cutoff T0 + 1.5 h: the two oldest go.
    expect(sweep.run(T0 + DAY + 1.5 * HOUR).incidents).toBe(2);
    const [g] = s.db.select().from(incidentGroups).all();
    const third = new Date(T0 + 2 * HOUR).toISOString();
    expect(g).toMatchObject({
      count: 1,
      unacknowledgedCount: 0,
      suppressedCount: 1,
      firstSeenAt: third,
      lastSeenAt: third,
      firstReceivedAt: third,
      lastReceivedAt: third,
      lastIncidentId: ids[2],
      maxSeverity: "medium",
    });
    expect(sweep.run(T0 + DAY + 3 * HOUR).incidents).toBe(1);
    expect(s.db.select().from(incidentGroups).all()).toEqual([]);
  });
});
