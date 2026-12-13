/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type Database from "better-sqlite3";
import { Writable } from "node:stream";
import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { agentSummarySchema, dashboardStatsSchema } from "@f0/deception-shared";
import type { Db } from "./db/index.js";
import { incidents, tokens } from "./db/schema.js";
import { buildServer } from "./server.js";
import { agentFixture, bearer } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_ENROLLMENT_TOKEN"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const open: FastifyInstance[] = [];

beforeEach(() => {
  process.env.F0_ADMIN_TOKEN = ADMIN;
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
const clientOf = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

async function setup() {
  // A clock that moves a second at every reading: a heartbeat is always
  // later than the save before it, as on a real host.
  const clock = { t: Date.parse("2026-12-13T00:00:00.000Z") };
  const built = buildServer({ dbPath: ":memory:", logStream: quiet(), now: () => (clock.t += 1000) });
  open.push(built.app);
  await built.app.ready();
  const admin = bearer(ADMIN);
  const get = (url: string) => built.app.inject({ method: "GET", url, headers: admin });
  return { app: built.app, db: built.db, admin, get };
}

describe("GET /api/v1/agents?view=summary", () => {
  it("counts each agent's sensors and answers no sensor and no configuration", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { admin: s.admin });
    const idle = await agentFixture(s.app, { admin: s.admin });
    const put = await s.app.inject({
      method: "PUT",
      url: `/api/v1/agents/${a.agentId}/sensors`,
      headers: s.admin,
      payload: {
        sensors: [
          { kind: "http_login", enabled: true, config: { app_name: "MARKER-zz" } },
          { kind: "ssh", enabled: true, config: { banner: "SSH-2.0-OpenSSH_9.6 MARKER-zz" } },
          { kind: "rdp", enabled: false, config: {} },
        ],
        sensorsVersion: 0,
      },
    });
    expect(put.statusCode, put.body).toBe(200);
    const full = (await s.get("/api/v1/agents")).json() as { id: string; sensors: { id: string; kind: string }[] }[];
    const ssh = full.find((x) => x.id === a.agentId)!.sensors.find((x) => x.kind === "ssh")!;
    const beat = (sensors: unknown[]) =>
      s.app.inject({ method: "POST", url: "/api/v1/agent/heartbeat", headers: bearer(a.agentKey), payload: { agent_id: a.agentId, sensors } });
    // The first heartbeat after the save gives the agent its sensors; the next one reports them.
    expect((await beat([])).statusCode).toBe(200);
    const reported = await beat([{ id: ssh.id, kind: "ssh", state: "failed", error: "bind: address in use", panics: 0 }]);
    expect(reported.statusCode, reported.body).toBe(200);

    const res = await s.get("/api/v1/agents?view=summary");
    expect(res.statusCode, res.body).toBe(200);
    expect(res.body).not.toContain("MARKER-zz");
    expect(res.body).not.toContain("config");
    const rows = res.json() as Record<string, unknown>[];
    for (const row of rows) {
      expect(row).not.toHaveProperty("sensors");
      expect(() => agentSummarySchema.strict().parse(row)).not.toThrow();
    }
    const mine = rows.find((r) => r["id"] === a.agentId)!;
    expect(mine).toMatchObject({
      approval: "approved",
      groupId: null,
      sensorsVersion: 1,
      sensorCounts: { total: 3, enabled: 2, failed: 1 },
    });
    expect(rows.find((r) => r["id"] === idle.agentId)).toMatchObject({ sensorsVersion: 0, sensorCounts: { total: 0, enabled: 0, failed: 0 } });
  });

  it("refuses a view it does not know", async () => {
    const s = await setup();
    const res = await s.get("/api/v1/agents?view=bogus");
    expect(res.statusCode).toBe(400);
    expect((await s.get("/api/v1/agents?view=full")).statusCode).toBe(200);
  });
});

describe("GET /api/v1/agents (full)", () => {
  it("reads the sensors of five agents in one statement, and gives each row its version and each sensor its id and group", async () => {
    const s = await setup();
    const ids: string[] = [];
    for (let i = 0; i < 5; i += 1) {
      const a = await agentFixture(s.app, { admin: s.admin });
      ids.push(a.agentId);
      const put = await s.app.inject({
        method: "PUT",
        url: `/api/v1/agents/${a.agentId}/sensors`,
        headers: s.admin,
        payload: { sensors: [{ kind: "ssh", enabled: true, config: {} }, { kind: "rdp", enabled: true, config: {} }], sensorsVersion: 0 },
      });
      expect(put.statusCode, put.body).toBe(200);
    }
    const spy = vi.spyOn(clientOf(s.db), "prepare");
    const res = await s.get("/api/v1/agents");
    const sensorStatements = spy.mock.calls.filter(([text]) => String(text).includes('"agent_sensors"')).length;
    spy.mockRestore();
    expect(res.statusCode).toBe(200);
    expect(sensorStatements).toBe(1);
    const rows = res.json() as { id: string; approval: string; groupId: unknown; sensorsVersion: number; sensors: Record<string, unknown>[] }[];
    for (const id of ids) {
      const row = rows.find((r) => r.id === id)!;
      expect(row).toMatchObject({ approval: "approved", groupId: null, sensorsVersion: 1 });
      expect(row.sensors.map((x) => x["kind"])).toEqual(["ssh", "rdp"]);
      for (const x of row.sensors) {
        expect(x["id"]).toMatch(/^sns_[0-9a-z]{12}$/);
        expect(x["groupId"]).toBeNull();
        expect(x).not.toHaveProperty("groupSensorId");
      }
    }
  });
});

describe("GET /api/v1/stats topTokens", () => {
  it("lists at most six tokens by hits, then by id", async () => {
    const s = await setup();
    const at = new Date().toISOString();
    // Hits: t-a 2, t-b 5, t-c 5, t-d 1, t-e 3, t-f 1, t-g 4, t-h 0.
    const hits: [string, number][] = [
      ["tkaaaaaaaaaa", 2],
      ["tkbbbbbbbbbb", 5],
      ["tkcccccccccc", 5],
      ["tkdddddddddd", 1],
      ["tkeeeeeeeeee", 3],
      ["tkffffffffff", 1],
      ["tkgggggggggg", 4],
      ["tkhhhhhhhhhh", 0],
    ];
    for (const [id, n] of hits) {
      s.db.insert(tokens).values({ id, type: id === "tkcccccccccc" ? "dns" : "web_bug", status: "active", config: {}, createdAt: at }).run();
      for (let i = 0; i < n; i += 1) {
        s.db.insert(incidents).values({ id: `inc_${id}${i}`, tokenId: id, severity: "medium", event: { kind: "http" }, seenAt: at }).run();
      }
    }
    const res = await s.get("/api/v1/stats");
    expect(res.statusCode).toBe(200);
    const stats = dashboardStatsSchema.parse(res.json());
    expect(stats.topTokens).toEqual([
      { id: "tkbbbbbbbbbb", type: "web_bug", hitCount: 5 },
      { id: "tkcccccccccc", type: "dns", hitCount: 5 },
      { id: "tkgggggggggg", type: "web_bug", hitCount: 4 },
      { id: "tkeeeeeeeeee", type: "web_bug", hitCount: 3 },
      { id: "tkaaaaaaaaaa", type: "web_bug", hitCount: 2 },
      { id: "tkdddddddddd", type: "web_bug", hitCount: 1 },
    ]);
  });

  it("is empty with no incidents", async () => {
    const s = await setup();
    expect(dashboardStatsSchema.parse((await s.get("/api/v1/stats")).json()).topTokens).toEqual([]);
  });
});
