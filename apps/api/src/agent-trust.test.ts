/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { desc } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import type Database from "better-sqlite3";
import { getTokenType } from "@f0/deception-tokens-core";
import { REFUSAL_AUDIT_MAX_KEYS, RefusalAudit } from "./audit.js";
import { createDb, migrate, type Db } from "./db/index.js";
import { auditLog } from "./db/schema.js";
import { hostnameKey } from "./routes/agents.js";
import { buildServer } from "./server.js";
import { agentEvent, agentFixture, bearer, makeKey, putSensors } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const INTERNAL = "i".repeat(24);
const ENROLL = "e".repeat(24);
const HOUR = 3_600_000;

const open: FastifyInstance[] = [];

afterEach(async () => {
  vi.restoreAllMocks();
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const client = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

async function setup() {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = INTERNAL;
  process.env.F0_ENROLLMENT_TOKEN = ENROLL;
  delete process.env.F0_OPEN_MODE;
  const clock = { t: Date.now() };
  const built = buildServer({ dbPath: ":memory:", now: () => clock.t });
  open.push(built.app);
  // Every request logger's warn calls, for the tests that check what is logged.
  const warnings: unknown[][] = [];
  built.app.addHook("onRequest", async (req) => {
    const warn = req.log.warn.bind(req.log);
    req.log.warn = ((...args: unknown[]) => {
      warnings.push(args);
      return (warn as (...a: unknown[]) => void)(...args);
    }) as typeof req.log.warn;
  });
  await built.app.ready();
  const { app, db } = built;
  const admin = bearer(ADMIN);

  const inject = (
    method: "GET" | "POST" | "PUT" | "DELETE",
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
  const post = (url: string, payload: unknown, headers: Record<string, string> = admin) =>
    inject("POST", url, payload, headers);
  const get = (url: string, headers: Record<string, string> = admin) => inject("GET", url, undefined, headers);
  const count = (table: string) =>
    (client(db).prepare(`SELECT count(*) AS n FROM ${table}`).get() as { n: number }).n;
  /** audit_log, newest first. */
  const auditRows = () => db.select().from(auditLog).orderBy(desc(auditLog.id)).all();
  const enroll = (hostname: string, enrollmentToken: string = ENROLL, remoteAddress = "127.0.0.1") =>
    app.inject({
      method: "POST",
      url: "/api/v1/agent/enroll",
      remoteAddress,
      payload: { enrollment_token: enrollmentToken, hostname, platform: "linux/amd64" },
    });
  const heartbeat = (agentId: string, agentKey: string) =>
    app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: { ...bearer(agentKey), "x-agent-id": agentId },
      payload: { agent_id: agentId },
    });
  const mkToken = async (type = "web_bug") => {
    const res = await post("/api/v1/tokens", { type, memo: "t" });
    expect(res.statusCode).toBe(201);
    return res.json<{ id: string }>().id;
  };
  const agent = (hostname?: string) => agentFixture(app, { admin, ...(hostname ? { hostname } : {}) });
  const incidentRows = () =>
    client(db).prepare("SELECT id, token_id, severity, agent_id FROM incidents").all() as {
      id: string;
      token_id: string;
      severity: string;
      agent_id: string | null;
    }[];
  return { app, db, clock, admin, warnings, inject, post, get, count, auditRows, enroll, heartbeat, mkToken, agent, incidentRows };
}

/** A gateway-style event that the web_bug token's own rule matches. */
function pixelEvent(tokenId: string): Record<string, unknown> {
  return {
    kind: "http",
    tokenHint: tokenId,
    timestamp: new Date().toISOString(),
    sourceIp: "198.51.100.7",
    http: {
      method: "GET",
      host: `${tokenId}.tokens.example.com`,
      path: `/${tokenId}/pixel.gif`,
      userAgent: "curl/8",
    },
  };
}

describe("agent reports are bound to assigned tokens", () => {
  it("an agent reports a token it was given", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const tokenId = await a.sensorToken();
    const res = await a.report({ tokenId, severity: "low", event: agentEvent(tokenId) });
    expect(res.statusCode).toBe(201);
    expect(s.incidentRows()).toEqual([
      { id: res.json<{ id: string }>().id, token_id: tokenId, severity: "low", agent_id: a.agentId },
    ]);
  });

  it("an agent reporting another agent's token gets 422 and nothing is recorded", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const b = await s.agent("host-b");
    const tokenB = await b.sensorToken();
    const res = await a.report({ tokenId: tokenB, severity: "high", event: agentEvent(tokenB) });
    expect(res.statusCode).toBe(422);
    expect(res.json()).toEqual({ error: "token_not_assigned" });
    expect(s.count("incidents")).toBe(0);
    expect(s.count("alerts")).toBe(0);
    expect(s.auditRows()[0]).toMatchObject({
      action: "agent.report_refused",
      actorKind: "agent",
      actorId: a.agentId,
      targetType: "token",
      targetId: tokenB,
      outcome: "denied",
    });
  });

  it("a refused report stores nothing in any table but the audit log and its system alert", async () => {
    const s = await setup();
    const ch = await s.post("/api/v1/alert-channels", {
      kind: "webhook",
      label: "hook",
      config: { url: "https://hook.example.com/x" },
      throttle: false,
    });
    expect(ch.statusCode).toBe(201);
    const a = await s.agent("host-a");
    const b = await s.agent("host-b");
    const tokenB = await b.sensorToken();
    const before = { audit: s.count("audit_log"), throttle: s.count("alert_throttle") };
    const res = await a.report({
      tokenId: tokenB,
      severity: "high",
      eventId: "d".repeat(32),
      event: agentEvent(tokenB, { event: "credential_attempt", user: "root", password: "pw-not-kept" }),
    });
    expect(res.statusCode).toBe(422);
    for (const table of ["incidents", "incident_secrets"]) {
      expect(s.count(table), table).toBe(0);
    }
    // The one alert is the agent_report_refused system alert (Task 10),
    // which names the host and carries nothing of the refused event.
    const stored = client(s.db).prepare("SELECT kind, payload FROM alerts").all() as { kind: string; payload: string }[];
    expect(stored.map((r) => [r.kind, (JSON.parse(r.payload) as { system?: { code: string } }).system?.code])).toEqual([
      ["system", "agent_report_refused"],
    ]);
    expect(stored[0]?.payload).not.toContain("pw-not-kept");
    expect(s.count("alert_deliveries")).toBe(1);
    expect(s.count("alert_throttle")).toBe(before.throttle);
    expect(s.count("audit_log")).toBe(before.audit + 1);
  });

  it("a refused report does not say whether its eventId was seen", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const b = await s.agent("host-b");
    const tokenB = await b.sensorToken();
    const eventId = "e".repeat(32);
    expect((await b.report({ tokenId: tokenB, severity: "high", eventId, event: agentEvent(tokenB) })).statusCode).toBe(201);
    // b's retry is a duplicate; a's report of the same event is refused, not a duplicate.
    expect((await b.report({ tokenId: tokenB, severity: "high", eventId, event: agentEvent(tokenB) })).statusCode).toBe(200);
    const res = await a.report({ tokenId: tokenB, severity: "high", eventId, event: agentEvent(tokenB) });
    expect(res.statusCode).toBe(422);
    expect(res.json()).toEqual({ error: "token_not_assigned" });
    expect(s.count("incidents")).toBe(1);
  });

  it("an unknown token is 422 to an agent, not 404", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const res = await a.report({ tokenId: "unknowntoken", severity: "high", event: agentEvent("unknowntoken") });
    expect(res.statusCode).toBe(422);
    expect(res.json()).toEqual({ error: "token_not_assigned" });
    expect(s.auditRows()[0]).toMatchObject({ action: "agent.report_refused", targetId: "unknowntoken" });
  });

  it("a bound token that was deleted is 422, like one never assigned", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const tokenId = await s.mkToken();
    await a.assign(tokenId);
    expect((await s.inject("DELETE", `/api/v1/tokens/${tokenId}?hard=true`)).statusCode).toBe(200);
    const res = await a.report({ tokenId, severity: "high", event: agentEvent(tokenId) });
    expect(res.statusCode).toBe(422);
    expect(res.json()).toEqual({ error: "token_not_assigned" });
    expect(s.auditRows()[0]).toMatchObject({ action: "agent.report_refused", actorId: a.agentId, targetId: tokenId });
  });

  it("writes at most one refusal row a minute per agent and token", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const refused = () => s.auditRows().filter((r) => r.action === "agent.report_refused");
    for (let i = 0; i < 5; i++) {
      expect((await a.report({ tokenId: "unknowntoken", event: agentEvent("unknowntoken") })).statusCode).toBe(422);
    }
    expect(refused()).toHaveLength(1);
    expect(refused()[0]?.detail).toBeNull();
    // The next row says how many refusals got none since the last one.
    expect((await a.report({ tokenId: "othertoken", event: agentEvent("othertoken") })).statusCode).toBe(422);
    expect(refused()).toHaveLength(2);
    expect(refused()[0]).toMatchObject({ targetId: "othertoken", detail: { suppressed: 4 } });
    s.clock.t += 60_000;
    expect((await a.report({ tokenId: "unknowntoken", event: agentEvent("unknowntoken") })).statusCode).toBe(422);
    expect(refused()).toHaveLength(3);
    expect(refused()[0]?.detail).toBeNull();
  });

  it("writes at most five refusal rows a minute per agent, then the count of the rest", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const b = await s.agent("host-b");
    const refusedBy = (agentId: string) =>
      s.auditRows().filter((r) => r.action === "agent.report_refused" && r.actorId === agentId);
    // 599 rotating ids: the route admits 600 reports a minute per agent
    // (real time), and the 600th is sent in the next minute of the clock.
    for (let i = 0; i < 599; i++) {
      const tokenId = `rot${i}`;
      expect((await a.report({ tokenId, event: agentEvent(tokenId) })).statusCode).toBe(422);
    }
    expect(refusedBy(a.agentId)).toHaveLength(5);
    // Another agent has its own ceiling.
    expect((await b.report({ tokenId: "rot0", event: agentEvent("rot0") })).statusCode).toBe(422);
    expect(refusedBy(b.agentId)).toHaveLength(1);
    expect(refusedBy(b.agentId)[0]?.detail).toBeNull();
    s.clock.t += 60_000;
    expect((await a.report({ tokenId: "next", event: agentEvent("next") })).statusCode).toBe(422);
    expect(refusedBy(a.agentId)).toHaveLength(6);
    expect(refusedBy(a.agentId)[0]).toMatchObject({ targetId: "next", detail: { suppressed: 594 } });
  });

  it("a token id over 64 characters is 400 for every caller and is not audited", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const operator = makeKey(s.db, "operator");
    const long = "k".repeat(65);
    const audit = s.count("audit_log");
    const body = { tokenId: long, severity: "high", event: agentEvent(long) };
    expect((await a.report(body)).statusCode).toBe(400);
    for (const headers of [bearer(operator.key), bearer(INTERNAL)]) {
      expect((await s.post("/api/v1/incidents", body, headers)).statusCode).toBe(400);
    }
    expect(s.count("audit_log")).toBe(audit);
    // 64 is still an id the agent may be refused for.
    const max = "k".repeat(64);
    expect((await a.report({ tokenId: max, event: agentEvent(max) })).statusCode).toBe(422);
  });

  it("a token stays bound after its sensor is removed", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const tokenId = await a.sensorToken();
    expect((await putSensors(s.app, s.admin, a.agentId, [])).statusCode).toBe(200);
    const res = await a.report({ tokenId, severity: "high", event: agentEvent(tokenId) });
    expect(res.statusCode).toBe(201);
  });

  it("a token may be bound to two agents", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const b = await s.agent("host-b");
    const tokenId = await a.sensorToken();
    await b.assign(tokenId);
    expect((await a.report({ tokenId, severity: "high", event: agentEvent(tokenId) })).statusCode).toBe(201);
    expect((await b.report({ tokenId, severity: "medium", event: agentEvent(tokenId) })).statusCode).toBe(201);
    expect(s.incidentRows().map((r) => r.agent_id).sort()).toEqual([a.agentId, b.agentId].sort());
  });

  it("a deployment binds its token", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const tokenId = await s.mkToken();
    expect((await a.report({ tokenId, severity: "high", event: agentEvent(tokenId) })).statusCode).toBe(422);
    // A release with host-write records: deployments go to no other.
    const beat = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: { ...bearer(a.agentKey), "x-agent-id": a.agentId },
      payload: { agent_id: a.agentId, host_writes: { state: "ok", entries: 0 } },
    });
    expect(beat.statusCode).toBe(200);
    const dep = await s.post(`/api/v1/agents/${a.agentId}/deploy`, { token_id: tokenId, target_dir: "/tmp/bait" });
    expect(dep.statusCode).toBe(201);
    expect((await a.report({ tokenId, severity: "high", event: agentEvent(tokenId) })).statusCode).toBe(201);
  });

  it("an agent-style event from the gateway or a console key is judged by the token's rules", async () => {
    const s = await setup();
    const tokenId = await s.mkToken("web_bug");
    const operator = makeKey(s.db, "operator");
    const body = { tokenId, severity: "high", event: agentEvent(tokenId) };
    for (const headers of [bearer(INTERNAL), bearer(operator.key), bearer(ADMIN)]) {
      const res = await s.post("/api/v1/incidents", body, headers);
      expect(res.statusCode).toBe(404);
    }
    expect(s.count("incidents")).toBe(0);

    // The same severity and sensor on an http event the rule matches: the
    // rule's severity, and no agent.
    const matching = { tokenId, severity: "high", event: { ...pixelEvent(tokenId), detail: { sensor: "ssh" } } };
    for (const headers of [bearer(INTERNAL), bearer(operator.key)]) {
      expect((await s.post("/api/v1/incidents", matching, headers)).statusCode).toBe(201);
    }
    const rows = s.incidentRows();
    expect(rows).toHaveLength(2);
    expect(rows.every((r) => r.severity === "medium" && r.agent_id === null)).toBe(true);
  });

  it("an event a token rule cannot read is 404 for the gateway and a console key", async () => {
    const s = await setup();
    const operator = makeKey(s.db, "operator");
    for (const type of ["dns", "windows_folder", "email", "web_bug"]) {
      const tokenId = await s.mkToken(type);
      for (const event of [{ kind: "dns", dns: {} }, { kind: "http", http: {} }, { kind: "smtp", smtp: {} }]) {
        for (const headers of [bearer(INTERNAL), bearer(operator.key)]) {
          // No tokenHint: the rule has to read the part's fields (a hint alone matches a dns token).
          const res = await s.post("/api/v1/incidents", { tokenId, event }, headers);
          expect(res.statusCode, `${type} ${event.kind}`).toBe(404);
        }
      }
    }
    expect(s.count("incidents")).toBe(0);
  });

  it("a rule that throws is a non-match: 404, logged with the type and error class only", async () => {
    const s = await setup();
    const tokenId = await s.mkToken("web_bug");
    const rule = getTokenType("web_bug");
    if (!rule) throw new Error("web_bug is not registered");
    vi.spyOn(rule, "matchTrigger").mockImplementation(() => {
      throw new RangeError("rule failed");
    });
    const marker = "ua-marker-not-to-be-logged";
    const event = { ...pixelEvent(tokenId), http: { ...(pixelEvent(tokenId)["http"] as object), userAgent: marker } };
    const res = await s.post("/api/v1/incidents", { tokenId, event }, bearer(INTERNAL));
    expect(res.statusCode).toBe(404);
    expect(s.count("incidents")).toBe(0);
    const logged = s.warnings.filter((w) => String(w[1]).includes("token trigger rule failed"));
    expect(logged).toEqual([
      [{ tokenType: "web_bug", errorClass: "RangeError" }, "token trigger rule failed on an event; treated as no match"],
    ]);
    expect(JSON.stringify(s.warnings)).not.toContain(marker);
  });

  it("an agent's report needs no detail.sensor and keeps its own severity", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const tokenId = await s.mkToken("web_bug");
    await a.assign(tokenId);
    const res = await a.report({ tokenId, severity: "high", event: { kind: "agent", sourceIp: "203.0.113.9" } });
    expect(res.statusCode).toBe(201);
    expect(s.incidentRows()[0]).toMatchObject({ severity: "high", agent_id: a.agentId });
  });

  it("refuses a body over 128 KiB", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const tokenId = await a.sensorToken();
    const sized = (bytes: number) => {
      const shell = (pad: string) =>
        JSON.stringify({ tokenId, severity: "high", event: agentEvent(tokenId, { pad }) });
      const body = shell("x".repeat(bytes - shell("").length));
      expect(Buffer.byteLength(body)).toBe(bytes);
      return body;
    };
    const send = (payload: string) =>
      s.app.inject({
        method: "POST",
        url: "/api/v1/incidents",
        headers: { ...a.headers, "content-type": "application/json" },
        payload,
      });
    const audit = s.count("audit_log");
    expect((await send(sized(131_073))).statusCode).toBe(413);
    expect(s.count("incidents")).toBe(0);
    expect(s.count("audit_log")).toBe(audit);
    expect((await send(sized(131_072))).statusCode).toBe(201);
    const detail = { event: "file_read", blob: "z".repeat(64 * 1024) };
    expect((await a.report({ tokenId, severity: "high", event: agentEvent(tokenId, detail) })).statusCode).toBe(201);
  });

  it("refuses a severity it does not know, and records an agent's critical as high", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const tokenId = await a.sensorToken();
    for (const severity of ["CRITICAL", "HIGH", "", "urgent"]) {
      const res = await a.report({ tokenId, severity, event: agentEvent(tokenId) });
      expect(res.statusCode, severity).toBe(400);
    }
    expect(s.count("incidents")).toBe(0);
    // Only the API raises an incident to critical: an agent key cannot.
    const res = await a.report({ tokenId, severity: "critical", event: agentEvent(tokenId) });
    expect(res.statusCode).toBe(201);
    expect(s.incidentRows()[0]).toMatchObject({ severity: "high", agent_id: a.agentId });
  });
});

describe("incident reads name the agent", () => {
  it("returns agentId on the list and the agent on the detail, null once it is revoked", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const tokenId = await a.sensorToken();
    const id = (await a.report({ tokenId, severity: "high", event: agentEvent(tokenId) })).json<{ id: string }>().id;
    const bug = await s.mkToken();
    const gwId = (await s.post("/api/v1/incidents", { tokenId: bug, event: pixelEvent(bug) }, bearer(INTERNAL))).json<{
      id: string;
    }>().id;

    const list = (await s.get("/api/v1/incidents")).json<{ id: string; agentId: string | null }[]>();
    expect(list.find((i) => i.id === id)?.agentId).toBe(a.agentId);
    expect(list.find((i) => i.id === gwId)?.agentId).toBeNull();
    const detail = (await s.get(`/api/v1/incidents/${id}`)).json<{ agentId: string; agent: unknown }>();
    expect(detail.agentId).toBe(a.agentId);
    expect(detail.agent).toEqual({ id: a.agentId, hostname: "host-a" });
    expect((await s.get(`/api/v1/incidents/${gwId}`)).json<{ agent: unknown }>().agent).toBeNull();

    expect((await s.inject("DELETE", `/api/v1/agents/${a.agentId}`)).statusCode).toBe(200);
    const after = (await s.get(`/api/v1/incidents/${id}`)).json<{ agentId: string; agent: unknown }>();
    expect(after.agentId).toBe(a.agentId);
    expect(after.agent).toBeNull();
  });
});

describe("the upgrade fill", () => {
  it("the upgrade fill binds current sensors and deployment records, and skips orphans", () => {
    const db = createDb(":memory:");
    migrate(db);
    const c = client(db);
    // The schema before this change: the migration's additions are additive,
    // so taking them away leaves exactly what an older database has.
    c.exec("DROP TABLE agent_tokens");
    c.exec("ALTER TABLE incidents DROP COLUMN agent_id");
    c.exec("ALTER TABLE agents DROP COLUMN reenroll_until");
    const columns = (table: string) => (c.pragma(`table_info(${table})`) as { name: string }[]).map((x) => x.name);
    const tables = () => (c.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[]).map((x) => x.name);
    expect(tables()).not.toContain("agent_tokens");
    expect(columns("incidents")).not.toContain("agent_id");
    expect(columns("agents")).not.toContain("reenroll_until");
    const at = "2026-12-01T00:00:00.000Z";
    c.prepare("INSERT INTO agents (id, agent_key_hash, hostname, created_at) VALUES (?, 'h', ?, ?)").run("agt_a", "host-a", at);
    c.prepare("INSERT INTO agents (id, agent_key_hash, hostname, created_at) VALUES (?, 'h', ?, ?)").run("agt_b", "host-b", at);
    const sensor = c.prepare("INSERT INTO agent_sensors (id, agent_id, kind, config, created_at) VALUES (?, ?, 'ssh', ?, ?)");
    sensor.run("sns_1", "agt_a", JSON.stringify({ token_id: "tokensensora" }), at);
    sensor.run("sns_2", "agt_a", JSON.stringify({ token_id: 42 }), at);
    sensor.run("sns_3", "agt_b", "{}", at);
    sensor.run("sns_4", "agt_b", "not json {", at);
    c.prepare("INSERT INTO tokens (id, type, created_at) VALUES ('tokensensora', 'honeypot', ?)").run(at);
    c.prepare("INSERT INTO incidents (id, token_id, event, seen_at) VALUES ('inc_old', 'tokensensora', '{}', ?)").run(at);
    const deployment = c.prepare(
      "INSERT INTO agent_deployments (id, agent_id, token_id, kind, target_dir, filename, created_at) VALUES (?, ?, ?, 'shortcut', '/tmp', 'x.url', ?)",
    );
    deployment.run("dep_1", "agt_b", "tokendeployb", at);
    deployment.run("dep_2", "agt_b", "tokendeployb", at);
    deployment.run("dep_3", "agt_gone", "tokenorphan", at);

    migrate(db);
    expect(columns("incidents")).toContain("agent_id");
    expect(columns("agents")).toContain("reenroll_until");
    expect(c.prepare("SELECT agent_id FROM incidents").all()).toEqual([{ agent_id: null }]);
    expect(c.prepare("SELECT reenroll_until FROM agents").all()).toEqual([{ reenroll_until: null }, { reenroll_until: null }]);
    const rows = () =>
      c.prepare("SELECT agent_id, token_id, assigned_at FROM agent_tokens ORDER BY agent_id, token_id").all();
    expect(rows()).toEqual([
      { agent_id: "agt_a", token_id: "tokensensora", assigned_at: at },
      { agent_id: "agt_b", token_id: "tokendeployb", assigned_at: at },
    ]);
    migrate(db);
    expect(rows()).toHaveLength(2);
  });
});

describe("enrollment cannot take over a host", () => {
  const MESSAGE =
    'An agent named host-a is already enrolled. Ask an operator to choose "Allow re-enrollment" for it in the console, then enroll again within one hour.';

  it("enrolling under an existing hostname is refused", async () => {
    const s = await setup();
    const first = await s.enroll("host-a");
    expect(first.statusCode).toBe(201);
    const { agent_id: id, agent_key: key } = first.json<{ agent_id: string; agent_key: string }>();
    const res = await s.enroll("host-a");
    expect(res.statusCode).toBe(409);
    expect(res.json().error).toBe("hostname_enrolled");
    expect(res.json().message).toMatch(/Allow re-enrollment/);
    expect(res.json()).toEqual({ error: "hostname_enrolled", message: MESSAGE });
    expect((await s.heartbeat(id, key)).statusCode).toBe(200);
    expect(s.auditRows().find((r) => r.action === "agent.enroll_refused")).toMatchObject({
      actorKind: "anonymous",
      targetType: "agent",
      targetId: id,
      outcome: "denied",
      sourceIp: "127.0.0.1",
    });
    expect(s.auditRows().filter((r) => r.action === "agent.enroll")).toEqual([
      expect.objectContaining({ targetId: id, outcome: "ok", detail: { reenrolled: false, approval: "approved" } }),
    ]);
  });

  it("compares hostnames without case or surrounding spaces", async () => {
    const s = await setup();
    expect((await s.enroll("host-a")).statusCode).toBe(201);
    for (const name of ["HOST-A", " Host-A "]) {
      const res = await s.enroll(name);
      expect(res.statusCode, name).toBe(409);
      expect(res.json<{ message: string }>().message).toContain(`An agent named ${name} is already enrolled.`);
    }
    expect(s.count("agents")).toBe(1);
  });

  it("a refused enrollment does not use up a managed enrollment token", async () => {
    const s = await setup();
    const created = await s.post("/api/v1/enrollment-tokens", { label: "rack" });
    expect(created.statusCode).toBe(201);
    const { id, token } = created.json<{ id: string; token: string }>();
    const uses = async () =>
      (await s.get("/api/v1/enrollment-tokens")).json<{ id: string; uses: number }[]>().find((t) => t.id === id)?.uses;
    expect((await s.enroll("host-a", token)).statusCode).toBe(201);
    expect(await uses()).toBe(1);
    expect((await s.enroll("host-a", token)).statusCode).toBe(409);
    expect(await uses()).toBe(1);
    expect((await s.enroll("host-b", token)).statusCode).toBe(201);
    expect(await uses()).toBe(2);
  });

  it("writes at most one refusal row a minute per address and hostname", async () => {
    const s = await setup();
    expect((await s.enroll("host-a")).statusCode).toBe(201);
    const refused = () => s.auditRows().filter((r) => r.action === "agent.enroll_refused");
    for (let i = 0; i < 3; i++) expect((await s.enroll("HOST-A")).statusCode).toBe(409);
    expect(refused()).toHaveLength(1);
    s.clock.t += 60_000;
    expect((await s.enroll("host-a")).statusCode).toBe(409);
    expect(refused()).toHaveLength(2);
  });

  it("writes at most five refusal rows a minute per address, then the count of the rest", async () => {
    const s = await setup();
    // Enrolled from one address; refused from another (each is limited to 10 a minute).
    for (let i = 0; i < 7; i++) expect((await s.enroll(`host-${i}`, ENROLL, "192.0.2.1")).statusCode).toBe(201);
    const refused = () => s.auditRows().filter((r) => r.action === "agent.enroll_refused");
    for (let i = 0; i < 7; i++) expect((await s.enroll(`host-${i}`, ENROLL, "192.0.2.2")).statusCode).toBe(409);
    expect(refused()).toHaveLength(5);
    expect(refused().every((r) => r.sourceIp === "192.0.2.2" && r.detail === null)).toBe(true);
    s.clock.t += 60_000;
    expect((await s.enroll("host-0", ENROLL, "192.0.2.2")).statusCode).toBe(409);
    expect(refused()).toHaveLength(6);
    expect(refused()[0]?.detail).toEqual({ suppressed: 2 });
  });

  it("a hostname with whitespace or control characters inside is 400", async () => {
    const s = await setup();
    const bad = ["host\ta", "host a", "host\u00a0a", "host-a\n", "\nhost-a", "host\u200ba", "host\u2003a", "host\u0085a", "host\u0000a", "host\u2028a", "\t", ".", " . "];
    // One address per attempt: the route admits 10 a minute per address.
    for (const [i, name] of bad.entries()) {
      const res = await s.enroll(name, ENROLL, `198.51.100.${i + 1}`);
      expect(res.statusCode, JSON.stringify(name)).toBe(400);
    }
    expect(s.count("agents")).toBe(0);
    // Left alone: surrounding ASCII spaces, underscores, non-ASCII letters.
    for (const name of [" host-b ", "host_c", "hôte-d"]) {
      expect((await s.enroll(name)).statusCode, name).toBe(201);
    }
  });

  it("a hostname with an invisible, private-use, unassigned or lone surrogate code point is 400", async () => {
    const s = await setup();
    expect((await s.enroll("host-a")).statusCode).toBe(201);
    // Each would enroll as a host apart from host-a yet read as "host-a".
    const lookalikes = [
      "\u200e", // left-to-right mark (Cf)
      "\u00ad", // soft hyphen (Cf)
      "\u202e", // right-to-left override (Cf)
      "\u2066", // left-to-right isolate (Cf)
      "\u061c", // Arabic letter mark (Cf)
      "\u{e0041}", // tag letter A (Cf)
      "\ue000", // private use (Co)
      "\u0378", // unassigned (Cn)
      "\ud800", // lone surrogate (Cs)
      "\u3000", // ideographic space
    ];
    for (const [i, mark] of lookalikes.entries()) {
      for (const name of [`host-a${mark}`, `ho${mark}st-a`]) {
        const res = await s.enroll(name, ENROLL, `198.51.100.${i * 2 + (name.startsWith("host-a") ? 1 : 2)}`);
        expect(res.statusCode, JSON.stringify(name)).toBe(400);
      }
    }
    expect(s.count("agents")).toBe(1);
  });

  it("hostnameKey trims only the surrounding ASCII spaces", () => {
    expect(hostnameKey(" Host-A ")).toBe("host-a");
    expect(hostnameKey("   host-a.")).toBe("host-a");
    expect(hostnameKey("host a")).toBe("host a");
    expect(hostnameKey(" \thost-a\t ")).toBe("\thost-a\t");
    expect(hostnameKey("    ")).toBe("");
    expect(hostnameKey("")).toBe("");
  });

  it("a long run of spaces inside a hostname is handled in linear time", async () => {
    const name = `a${" ".repeat(100_000)}b`;
    const started = performance.now();
    expect(hostnameKey(name)).toBe(name);
    expect(hostnameKey(` ${name} `)).toBe(name);
    expect(performance.now() - started).toBeLessThan(500);
    const s = await setup();
    const res = await s.enroll(name);
    expect(res.statusCode).toBe(400);
    expect(performance.now() - started).toBeLessThan(2_000);
  });

  it("one trailing dot is ignored when comparing hostnames", async () => {
    const s = await setup();
    expect((await s.enroll("host-a")).statusCode).toBe(201);
    const res = await s.enroll("Host-A.");
    expect(res.statusCode).toBe(409);
    expect(res.json<{ message: string }>().message).toContain("An agent named Host-A. is already enrolled.");
    expect((await s.enroll("host-a..")).statusCode).toBe(201);
    // Both spellings are one hostname to the refusal throttle.
    const refused = () => s.auditRows().filter((r) => r.action === "agent.enroll_refused");
    expect(refused()).toHaveLength(1);
    expect((await s.enroll(" HOST-A ")).statusCode).toBe(409);
    expect(refused()).toHaveLength(1);
  });

  it("after the window is opened, re-enrollment succeeds once", async () => {
    const s = await setup();
    const first = (await s.enroll("host-a")).json<{ agent_id: string; agent_key: string }>();
    const id = first.agent_id;
    const opened = await s.post(`/api/v1/agents/${id}/reenroll`, {}, s.admin);
    expect(opened.statusCode).toBe(200);
    const again = await s.enroll("host-a");
    expect(again.statusCode).toBe(200);
    const second = again.json<{ agent_id: string; agent_key: string }>();
    expect(second.agent_id).toBe(id);
    expect((await s.heartbeat(id, second.agent_key)).statusCode).toBe(200);
    expect((await s.heartbeat(id, first.agent_key)).statusCode).toBe(401);
    expect((await s.enroll("host-a")).statusCode).toBe(409);
    expect(s.auditRows().filter((r) => r.action === "agent.enroll").map((r) => r.detail)).toEqual([
      { reenrolled: true, approval: "approved" },
      { reenrolled: false, approval: "approved" },
    ]);
  });

  it("re-enrollment keeps the agent's bindings", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    const tokenId = await a.sensorToken();
    expect((await s.post(`/api/v1/agents/${a.agentId}/reenroll`, {})).statusCode).toBe(200);
    const again = (await s.enroll("host-a")).json<{ agent_id: string; agent_key: string }>();
    const res = await s.app.inject({
      method: "POST",
      url: "/api/v1/incidents",
      headers: { ...bearer(again.agent_key), "x-agent-id": again.agent_id },
      payload: { tokenId, severity: "high", event: agentEvent(tokenId) },
    });
    expect(res.statusCode).toBe(201);
  });

  it("the window lasts one hour", async () => {
    const s = await setup();
    const id = (await s.enroll("host-a")).json<{ agent_id: string }>().agent_id;
    const opened = await s.post(`/api/v1/agents/${id}/reenroll`, {});
    expect(opened.json()).toEqual({ reenrollUntil: new Date(s.clock.t + HOUR).toISOString() });
    s.clock.t += HOUR + 1;
    expect((await s.enroll("host-a")).statusCode).toBe(409);
  });

  it("opening the window again extends it from the later call", async () => {
    const s = await setup();
    const id = (await s.enroll("host-a")).json<{ agent_id: string }>().agent_id;
    expect((await s.post(`/api/v1/agents/${id}/reenroll`, {})).statusCode).toBe(200);
    s.clock.t += HOUR / 2;
    expect((await s.post(`/api/v1/agents/${id}/reenroll`, {})).statusCode).toBe(200);
    s.clock.t += HOUR - 1;
    const agents = (await s.get("/api/v1/agents")).json<{ id: string; reenrollUntil: string | null }[]>();
    expect(agents.find((x) => x.id === id)?.reenrollUntil).toBe(new Date(s.clock.t + 1).toISOString());
    expect((await s.enroll("host-a")).statusCode).toBe(200);
    const after = (await s.get("/api/v1/agents")).json<{ id: string; reenrollUntil: string | null }[]>();
    expect(after.find((x) => x.id === id)?.reenrollUntil).toBeNull();
  });

  it("a revoked host enrolls as new", async () => {
    const s = await setup();
    const a = await s.agent("host-a");
    await a.sensorToken();
    const id = a.agentId;
    expect(s.count("agent_tokens")).toBe(1);
    expect((await s.inject("DELETE", `/api/v1/agents/${id}`)).statusCode).toBe(200);
    // Its bindings go with it.
    expect(s.count("agent_tokens")).toBe(0);
    const res = await s.enroll("host-a");
    expect(res.statusCode).toBe(201);
    expect(res.json<{ agent_id: string }>().agent_id).not.toBe(id);
  });

  it("opening the window needs agents:write and is audited", async () => {
    const s = await setup();
    const id = (await s.enroll("host-a")).json<{ agent_id: string }>().agent_id;
    const viewer = makeKey(s.db, "viewer");
    expect((await s.post(`/api/v1/agents/${id}/reenroll`, {}, bearer(viewer.key))).statusCode).toBe(403);
    const operator = makeKey(s.db, "operator");
    const res = await s.post(`/api/v1/agents/${id}/reenroll`, {}, bearer(operator.key));
    expect(res.statusCode).toBe(200);
    expect(s.auditRows()[0]).toMatchObject({
      action: "agent.reenroll_open",
      actorKind: "key",
      actorId: operator.id,
      targetType: "agent",
      targetId: id,
      outcome: "ok",
    });
    expect((await s.post("/api/v1/agents/agt_unknown/reenroll", {}, bearer(operator.key))).statusCode).toBe(404);
  });
});

describe("the refusal audit limiter", () => {
  it("keeps every store at or under its cap and empties after a quiet minute", () => {
    const audit = new RefusalAudit(60_000, 5, 100);
    for (let i = 0; i < 2_000; i++) audit.admit(`agent-${i}`, `agent-${i}\n${i}`, 1_000 + i);
    const full = audit.sizes();
    expect(full.pairs).toBeLessThanOrEqual(100);
    expect(full.windows).toBeLessThanOrEqual(100);
    expect(full.unwritten).toBeLessThanOrEqual(100);
    audit.admit("late", "late\nx", 1_000 + 2_000 + 60_000);
    expect(audit.sizes()).toMatchObject({ pairs: 1, windows: 1 });

    const shared = new RefusalAudit();
    for (let i = 0; i < 2_000; i++) shared.admit(`g${i % 7}`, `g${i % 7}\n${i}`, 5_000);
    expect(shared.sizes().pairs).toBeLessThanOrEqual(REFUSAL_AUDIT_MAX_KEYS);
    expect(shared.sizes().pairs).toBe(35);
    shared.admit("g0", "g0\nlast", 5_000 + 60_000);
    expect(shared.sizes()).toEqual({ pairs: 1, windows: 1, unwritten: 6 });
  });

  it("600 refusals with rotating ids in a minute write five, and the next row counts the rest", () => {
    const audit = new RefusalAudit();
    const written = [];
    for (let i = 0; i < 600; i++) {
      const d = audit.admit("agt_a", `agt_a\n${i}`, 10_000 + i);
      if (d.write) written.push(d);
    }
    expect(written).toEqual(Array.from({ length: 5 }, () => ({ write: true, suppressed: 0 })));
    expect(audit.admit("agt_b", "agt_b\n0", 10_600)).toEqual({ write: true, suppressed: 0 });
    expect(audit.admit("agt_a", "agt_a\nnext", 10_000 + 60_000)).toEqual({ write: true, suppressed: 595 });
  });
});
