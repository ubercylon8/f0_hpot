/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import type Database from "better-sqlite3";
import { eq } from "drizzle-orm";
import type { LightMyRequestResponse } from "fastify";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  TOKEN_TYPE_TECHNIQUES,
  attackTacticSchema,
  type AttackTechnique,
  type IncidentGroupPage,
} from "@f0/deception-shared";
import { ATTACK_TACTIC_NAMES, incidentTechniques } from "./attack.js";
import { buildServer } from "./server.js";
import type { Db } from "./db/index.js";
import { alerts, incidents, tokens } from "./db/schema.js";
import { raiseSystemAlert } from "./alerts/health.js";
import type { AlertSender } from "./alerts/types.js";
import { agentEvent, agentFixture, bearer, putSensors, type AgentFixture } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_ENROLLMENT_TOKEN"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const INTERNAL = "i".repeat(24);

const KERB = { sam_account_name: "svc-backup", kind: "kerberoast", spn: "MSSQLSvc/db01.example.test:1433" };

const ids = (techniques: readonly AttackTechnique[] | undefined) => (techniques ?? []).map((t) => t.id);
const raw = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

const closers: (() => Promise<void>)[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  while (closers.length > 0) await closers.pop()?.();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

describe("incidentTechniques", () => {
  const ssh = (sensor: unknown) => ({ kind: "agent", tokenHint: "t", timestamp: "x", detail: { sensor } });

  it("an agent's SSH event on a honeypot token lists the sensor's techniques", () => {
    expect(ids(incidentTechniques({ tokenType: "honeypot", tokenConfig: { sensor: "ssh" }, event: ssh("ssh") }))).toEqual([
      "T1021.004",
      "T1110",
    ]);
  });

  it("an ad_account token adds its kind's techniques; the kind of another type's config is ignored", () => {
    expect(ids(incidentTechniques({ tokenType: "ad_account", tokenConfig: KERB, event: {} }))).toEqual([
      "T1087.002",
      "T1558.003",
    ]);
    expect(ids(incidentTechniques({ tokenType: "web_bug", tokenConfig: { kind: "kerberoast" }, event: {} }))).toEqual(["T1005"]);
    expect(ids(incidentTechniques({ tokenType: "ad_account", tokenConfig: { kind: "nope" }, event: {} }))).toEqual(["T1087.002"]);
  });

  it("a token that no longer exists, or a type the table does not know, lists nothing", () => {
    // Not even its agent event's sensor: the incident lists none.
    expect(incidentTechniques({ tokenType: null, tokenConfig: null, event: ssh("ssh") })).toEqual([]);
    expect(incidentTechniques({ tokenType: undefined, tokenConfig: undefined, event: undefined })).toEqual([]);
    expect(incidentTechniques({ tokenType: "no_such", tokenConfig: {}, event: {} })).toEqual([]);
  });

  it("an agent's event naming an unknown sensor lists only the type's techniques", () => {
    for (const sensor of ["nope", "SSH", "ssh ", "__proto__", "constructor", 7, null, { toString: () => "ssh" }]) {
      expect(ids(incidentTechniques({ tokenType: "web_bug", tokenConfig: {}, event: ssh(sensor) })), String(sensor)).toEqual(
        TOKEN_TYPE_TECHNIQUES.web_bug,
      );
    }
  });

  it("only an agent's event names a sensor", () => {
    const gateway = { kind: "http", tokenHint: "t", timestamp: "x", detail: { sensor: "ssh" } };
    expect(ids(incidentTechniques({ tokenType: "web_bug", tokenConfig: {}, event: gateway }))).toEqual(["T1005"]);
  });

  it("accepts any event or config shape without throwing", () => {
    const shapes: unknown[] = [null, undefined, "agent", 7, [], [ssh("ssh")], { kind: "agent" }, { kind: "agent", detail: "ssh" }, { kind: "agent", detail: ["ssh"] }, { kind: "agent", detail: null }];
    for (const event of shapes) {
      for (const tokenConfig of shapes) {
        expect(() => incidentTechniques({ tokenType: "ad_account", tokenConfig, event })).not.toThrow();
      }
    }
    // A getter that throws is not read past the kind check.
    const hostile = Object.defineProperty({ kind: "http" }, "detail", {
      get() {
        throw new Error("read");
      },
    });
    expect(ids(incidentTechniques({ tokenType: "dns", tokenConfig: {}, event: hostile }))).toEqual(["T1018"]);
  });

  it("names every tactic in MITRE's words", () => {
    for (const t of attackTacticSchema.options) expect(ATTACK_TACTIC_NAMES[t]).toMatch(/^[A-Z][A-Za-z ]+$/);
    expect(ATTACK_TACTIC_NAMES["command-and-control"]).toBe("Command and Control");
  });
});

// ---- the API's answers ----------------------------------------------------------

async function setup() {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = INTERNAL;
  delete process.env.F0_OPEN_MODE;
  const sender: AlertSender = { async send() {} };
  const built = buildServer({ dbPath: ":memory:", senders: { webhook: sender } });
  closers.push(() => built.app.close());
  await built.app.ready();
  const { app, db } = built;
  const admin = bearer(ADMIN);
  const get = async (url: string): Promise<LightMyRequestResponse> => app.inject({ method: "GET", url, headers: admin });
  const mkToken = async (type: string, config?: Record<string, unknown>): Promise<string> => {
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/tokens",
      headers: admin,
      payload: { type, memo: "m", ...(config === undefined ? {} : { config }) },
    });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const reported = async (agent: AgentFixture, tokenId: string, detail: Record<string, unknown>): Promise<string> => {
    const res = await agent.report({
      tokenId,
      eventId: randomBytes(8).toString("hex"),
      event: agentEvent(tokenId, detail),
    });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  return { app, db, admin, get, mkToken, reported };
}

type Answered = { id: string; attack?: { techniques: AttackTechnique[] } };

describe("incident answers carry their techniques", () => {
  it("an agent's SSH incident lists T1021.004 in the list, the detail and the token's incidents", async () => {
    const s = await setup();
    const agent = await agentFixture(s.app, { admin: s.admin });
    const token = await agent.sensorToken();
    const id = await s.reported(agent, token, { sensor: "ssh" });

    const listed = (await s.get("/api/v1/incidents")).json() as Answered[];
    const detail = (await s.get(`/api/v1/incidents/${id}`)).json() as Answered & { tokenConfig?: unknown };
    const ofToken = (await s.get(`/api/v1/tokens/${token}/incidents`)).json() as Answered[];
    for (const answered of [listed.find((r) => r.id === id), detail, ofToken.find((r) => r.id === id)]) {
      expect(ids(answered?.attack?.techniques)).toEqual(["T1021.004", "T1110"]);
      // Each technique as the table names it.
      expect(answered?.attack?.techniques[0]).toEqual({
        id: "T1021.004",
        name: "Remote Services: SSH",
        tactics: ["lateral-movement"],
      });
    }
    // The token's config is read for the techniques, never answered.
    expect(detail).not.toHaveProperty("tokenConfig");
    expect(listed[0]).not.toHaveProperty("tokenConfig");
  });

  it("a kerberoast ad_account incident lists T1558.003, and its group the union of its token's techniques", async () => {
    const s = await setup();
    const win = await agentFixture(s.app, { hostname: "dc01", platform: "windows/amd64", admin: s.admin });
    const token = await s.mkToken("ad_account", KERB);
    const saved = await putSensors(s.app, s.admin, win.agentId, [{ kind: "winlog", enabled: true, config: { tokens: [token] } }]);
    expect(saved.statusCode, saved.body).toBe(200);
    const id = await s.reported(win, token, { sensor: "winlog", event: "service_ticket_requested" });

    const detail = (await s.get(`/api/v1/incidents/${id}`)).json() as Answered;
    expect(ids(detail.attack?.techniques)).toEqual(["T1087.002", "T1110", "T1558", "T1558.003"]);

    const page = (await s.get(`/api/v1/incident-groups?token_id=${token}`)).json() as IncidentGroupPage;
    expect(page.groups).toHaveLength(1);
    expect(ids(page.groups[0]?.attack?.techniques)).toEqual(["T1087.002", "T1110", "T1558", "T1558.003"]);
  });

  it("an agent's event naming an unknown sensor lists only its token type's techniques", async () => {
    const s = await setup();
    const agent = await agentFixture(s.app, { admin: s.admin });
    const token = await s.mkToken("web_bug");
    await agent.assign(token);
    const id = await s.reported(agent, token, { sensor: "telnet" });
    const detail = (await s.get(`/api/v1/incidents/${id}`)).json() as Answered;
    expect(ids(detail.attack?.techniques)).toEqual(["T1005"]);
    const page = (await s.get(`/api/v1/incident-groups?token_id=${token}`)).json() as IncidentGroupPage;
    expect(ids(page.groups[0]?.attack?.techniques)).toEqual(["T1005"]);
  });

  it("a gateway hit's group carries its token type's techniques", async () => {
    const s = await setup();
    const token = await s.mkToken("dns");
    const res = await s.app.inject({
      method: "POST",
      url: "/api/v1/incidents",
      headers: bearer(INTERNAL),
      payload: {
        tokenId: token,
        event: {
          kind: "dns",
          tokenHint: token,
          timestamp: new Date().toISOString(),
          sourceIp: "198.51.100.7",
          dns: { queryName: `${token}.tokens.example.test`, queryType: "A" },
        },
      },
    });
    expect(res.statusCode, res.body).toBe(201);
    const page = (await s.get(`/api/v1/incident-groups?token_id=${token}`)).json() as IncidentGroupPage;
    expect(ids(page.groups[0]?.attack?.techniques)).toEqual(["T1018"]);
  });

  it("an incident whose token was hard-deleted lists no technique and is still answered", async () => {
    const s = await setup();
    const agent = await agentFixture(s.app, { admin: s.admin });
    const token = await agent.sensorToken();
    const id = await s.reported(agent, token, { sensor: "ssh" });
    // Only a row stored while foreign keys were off can outlive its token.
    raw(s.db).pragma("foreign_keys = OFF");
    s.db.delete(tokens).where(eq(tokens.id, token)).run();
    raw(s.db).pragma("foreign_keys = ON");
    expect(s.db.select().from(incidents).where(eq(incidents.id, id)).get()).toBeDefined();

    const res = await s.get(`/api/v1/tokens/${token}/incidents`);
    expect(res.statusCode, res.body).toBe(200);
    const rows = res.json() as Answered[];
    expect(rows.map((r) => r.id)).toEqual([id]);
    expect(rows[0]?.attack).toEqual({ techniques: [] });
  });

  it("a list costs the same number of queries for one incident or many (no lookup per row)", async () => {
    const s = await setup();
    const agent = await agentFixture(s.app, { admin: s.admin });
    const token = await agent.sensorToken();
    const prepared = vi.spyOn(raw(s.db), "prepare");
    const count = async (url: string): Promise<number> => {
      prepared.mockClear();
      expect((await s.get(url)).statusCode).toBe(200);
      return prepared.mock.calls.length;
    };
    const urls = ["/api/v1/incidents", `/api/v1/tokens/${token}/incidents`, "/api/v1/incident-groups"];
    // One request at a time: each count is its own.
    const counts = async (): Promise<number[]> => {
      const found: number[] = [];
      for (const url of urls) found.push(await count(url));
      return found;
    };
    await s.reported(agent, token, { sensor: "ssh" });
    const one = await counts();
    for (const n of one) expect(n).toBeGreaterThan(0);
    for (let i = 0; i < 4; i += 1) {
      const res = await agent.report({
        tokenId: token,
        eventId: randomBytes(8).toString("hex"),
        event: agentEvent(token, { sensor: "ssh" }, new Date().toISOString(), `203.0.113.${20 + i}`),
      });
      expect(res.statusCode, res.body).toBe(201);
    }
    const page = (await s.get("/api/v1/incident-groups")).json() as IncidentGroupPage;
    expect(page.groups).toHaveLength(5);
    for (const g of page.groups) expect(ids(g.attack?.techniques)).toEqual(["T1021.004", "T1110"]);
    expect(await counts()).toEqual(one);
  });
});

describe("alerts carry their techniques from when they were queued", () => {
  it("an incident alert's stored payload holds them; a system alert's none", async () => {
    const s = await setup();
    const channel = await s.app.inject({
      method: "POST",
      url: "/api/v1/alert-channels",
      headers: s.admin,
      payload: { kind: "webhook", label: "hook", config: { url: "https://hook.example.test/in" } },
    });
    expect(channel.statusCode, channel.body).toBe(201);
    const agent = await agentFixture(s.app, { admin: s.admin });
    const token = await agent.sensorToken();
    const id = await s.reported(agent, token, { sensor: "ssh" });
    const row = s.db.select().from(alerts).where(eq(alerts.incidentId, id)).get();
    expect(ids((row?.payload as { attack?: { techniques: AttackTechnique[] } }).attack?.techniques)).toEqual([
      "T1021.004",
      "T1110",
    ]);

    const systemId = raiseSystemAlert(
      s.db,
      { code: "channel_changed", subject: "hook", message: "changed", severity: "low", exempt: true },
      new Date(),
      24,
    );
    expect(systemId).not.toBeNull();
    const system = s.db.select().from(alerts).where(eq(alerts.id, systemId as string)).get();
    expect(system?.payload).not.toHaveProperty("attack");
  });
});
