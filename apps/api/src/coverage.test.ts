/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes, randomInt } from "node:crypto";
import { Writable } from "node:stream";
import type Database from "better-sqlite3";
import { eq } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  agentInfoSchema,
  ATTACK_TECHNIQUES,
  COVERAGE_AGENTS_MAX,
  COVERAGE_HOST_SAMPLE_MAX,
  COVERAGE_REVIEW_DUE_MAX,
  COVERAGE_STALE_MS,
  coverageSchema,
  type Coverage,
  type CoverageTechnique,
} from "@f0/deception-shared";
import { COVERAGE_READS, buildCoverage } from "./coverage.js";
import { armCloudDecoy, ensureCloudDecoy } from "./cloud/store.js";
import type { Db } from "./db/index.js";
import { agentDeployments, agents, agentSensors, knownNetworks, tokens } from "./db/schema.js";
import { loadBreadcrumbKey } from "./breadcrumbs/keys.js";
import { abandonBreadcrumb, beginRetire, insertBreadcrumb, setBreadcrumbState } from "./breadcrumbs/store.js";
import { newId, newTokenId } from "./ids.js";
import type { Sealer } from "./sealing.js";
import { buildServer } from "./server.js";
import { agentFixture, bearer, makeKey, putSensors, type AgentFixture } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_ENROLLMENT_TOKEN"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "c".repeat(24);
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

const START = Date.parse("2026-12-13T00:00:00.000Z");
const PAST = "2026-01-01T00:00:00.000Z";
const FUTURE = "2027-06-01T00:00:00.000Z";

interface Stack {
  app: FastifyInstance;
  db: Db;
  sealer: Sealer;
  admin: Record<string, string>;
  now: () => number;
}

async function setup(): Promise<Stack> {
  // A clock that moves a second at every reading, as in the fleet tests.
  const clock = { t: START };
  const now = () => (clock.t += 1000);
  const built = buildServer({ dbPath: ":memory:", logStream: quiet(), now });
  open.push(built.app);
  await built.app.ready();
  return { app: built.app, db: built.db, sealer: built.sealer, admin: bearer(ADMIN), now };
}

async function coverage(s: Stack, headers: Record<string, string> = s.admin): Promise<Coverage> {
  const res = await s.app.inject({ method: "GET", url: "/api/v1/coverage", headers });
  expect(res.statusCode, res.body).toBe(200);
  return coverageSchema.parse(res.json());
}

async function mkToken(s: Stack, type: string, config?: Record<string, unknown>, memo = "m"): Promise<string> {
  const res = await s.app.inject({
    method: "POST",
    url: "/api/v1/tokens",
    headers: s.admin,
    payload: { type, memo, ...(config === undefined ? {} : { config }) },
  });
  expect(res.statusCode, res.body).toBe(201);
  return (res.json() as { id: string }).id;
}

const technique = (c: Coverage, id: keyof typeof ATTACK_TECHNIQUES): CoverageTechnique => {
  const t = c.techniques.find((x) => x.id === id);
  if (t === undefined) throw new Error(`no technique ${id}`);
  return t;
};
/**
 * How many SQL statements `run` executes: every call of all, get, run or
 * iterate on a statement prepared meanwhile, so a statement prepared once
 * and run per agent counts each run.
 */
function statementsOf(db: Db, run: () => void): number {
  const client = clientOf(db);
  const prepare = client.prepare;
  let executions = 0;
  client.prepare = ((source: string) => {
    const statement = prepare.call(client, source);
    const counted = statement as unknown as Record<"all" | "get" | "run" | "iterate", (...args: unknown[]) => unknown>;
    for (const method of ["all", "get", "run", "iterate"] as const) {
      const original = counted[method].bind(statement);
      counted[method] = (...args: unknown[]) => {
        executions++;
        return original(...args);
      };
    }
    return statement;
  }) as typeof client.prepare;
  try {
    run();
  } finally {
    client.prepare = prepare;
  }
  return executions;
}

const setStatus = (s: Stack, tokenId: string, status: "active" | "paused" | "revoked") =>
  s.app.inject({ method: "PATCH", url: `/api/v1/tokens/${tokenId}/status`, headers: s.admin, payload: { status } });
const counts = (t: CoverageTechnique) => ({ tokens: t.tokens, sensors: t.sensors, hosts: t.hosts });
const sample = (t: CoverageTechnique) => t.hostSample.map((h) => h.hostname);

const KERB = { sam_account_name: "svc-backup", kind: "kerberoast", spn: "MSSQLSvc/db01.example.test:1433" };

const setSourceIp = (s: Stack, agentId: string, ip: string) =>
  s.db.update(agents).set({ lastSourceIp: ip }).where(eq(agents.id, agentId)).run();

function deployed(s: Stack, agentId: string, tokenId: string, status: "pending" | "done" | "failed" = "done"): void {
  s.db
    .insert(agentDeployments)
    .values({ id: newId("dep"), agentId, tokenId, kind: "file", targetDir: "/tmp/bait", filename: "q3.docx", status })
    .run();
}

/**
 * The small estate every count is pinned on:
 * - alpha (approved): an enabled ssh sensor and a disabled rdp sensor;
 * - bravo (approved): no sensor, a word_doc delivered;
 * - charlie (pending): an enabled ssh sensor and a word_doc delivered;
 * - delta (approved): nothing but a deployment still pending;
 * - echo (approved): nothing but a revoked token's file delivered;
 * - a retired agent that had an ssh sensor;
 * - tokens: that word_doc, a kerberoast account, a revoked web_bug, a dns
 *   token due for review, a revoked token past its review date, and a
 *   web_bug whose review is later.
 */
async function smallEstate(s: Stack) {
  const fixture = (hostname: string) => agentFixture(s.app, { hostname, admin: s.admin });
  const alpha = await fixture("alpha");
  const bravo = await fixture("bravo");
  const charlie = await fixture("charlie");
  const delta = await fixture("delta");
  const echo = await fixture("echo");
  const retired = await fixture("retired-host");

  const ok = async (a: AgentFixture, sensors: unknown[]) => {
    const res = await putSensors(s.app, s.admin, a.agentId, sensors);
    expect(res.statusCode, res.body).toBe(200);
  };
  await ok(alpha, [
    { kind: "ssh", enabled: true, config: {} },
    { kind: "rdp", enabled: false, config: {} },
  ]);
  await ok(charlie, [{ kind: "ssh", enabled: true, config: {} }]);
  await ok(retired, [{ kind: "ssh", enabled: true, config: {} }]);
  expect((await s.app.inject({ method: "DELETE", url: `/api/v1/agents/${retired.agentId}`, headers: s.admin })).statusCode).toBe(200);
  s.db.update(agents).set({ approval: "pending", pendingSince: new Date(START).toISOString() }).where(eq(agents.id, charlie.agentId)).run();

  const doc = await mkToken(s, "word_doc");
  const kerb = await mkToken(s, "ad_account", KERB);
  const revoked = await mkToken(s, "web_bug");
  const due = await mkToken(s, "dns", undefined, "hosts file on the jump box");
  const revokedDue = await mkToken(s, "web_bug");
  const later = await mkToken(s, "web_bug");
  s.db.update(tokens).set({ status: "revoked" }).where(eq(tokens.id, revoked)).run();
  s.db.update(tokens).set({ reviewAt: PAST, owner: "CORP\\it-ops" }).where(eq(tokens.id, due)).run();
  s.db.update(tokens).set({ reviewAt: PAST, status: "revoked" }).where(eq(tokens.id, revokedDue)).run();
  s.db.update(tokens).set({ reviewAt: FUTURE }).where(eq(tokens.id, later)).run();
  deployed(s, bravo.agentId, doc);
  // A revoked token's file is no decoy.
  deployed(s, echo.agentId, revoked);
  deployed(s, charlie.agentId, doc);
  deployed(s, delta.agentId, doc, "pending");

  setSourceIp(s, alpha.agentId, "192.0.2.10");
  setSourceIp(s, bravo.agentId, "192.0.2.20");
  setSourceIp(s, charlie.agentId, "192.0.2.40");
  setSourceIp(s, delta.agentId, "2001:db8::30");
  const network = async (cidr: string, label: string) => {
    const res = await s.app.inject({ method: "POST", url: "/api/v1/known-networks", headers: s.admin, payload: { cidr, label } });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const lab = await network("192.0.2.0/24", "lab");
  // Inside lab, with the same network address: an agent counts in each network holding it.
  const labLow = await network("192.0.2.0/25", "lab low half");
  const v6 = await network("2001:db8::/32", "v6 office");
  const dmz = await network("198.51.100.0/24", "dmz");
  return { alpha, bravo, charlie, delta, echo, doc, kerb, due, lab, labLow, v6, dmz };
}

describe("GET /api/v1/coverage", () => {
  it("pins every count on a small estate", async () => {
    const s = await setup();
    const e = await smallEstate(s);
    const c = await coverage(s);

    expect(c.generatedAt).toMatch(/^2026-12-13T/);
    // Every technique of the table, in its order, covered or not.
    expect(c.techniques.map((t) => t.id)).toEqual(Object.keys(ATTACK_TECHNIQUES));
    expect(technique(c, "T1110")).toMatchObject({ name: "Brute Force", tactics: ["credential-access"] });

    // alpha's enabled ssh sensor; charlie's (pending) and the retired agent's are not counted.
    expect(counts(technique(c, "T1021.004"))).toEqual({ tokens: 0, sensors: 1, hosts: 1 });
    expect(sample(technique(c, "T1021.004"))).toEqual(["alpha"]);
    expect(counts(technique(c, "T1110"))).toEqual({ tokens: 0, sensors: 1, hosts: 1 });
    // alpha's rdp sensor is disabled.
    expect(counts(technique(c, "T1021.001"))).toEqual({ tokens: 0, sensors: 0, hosts: 0 });
    expect(technique(c, "T1021.001").hostSample).toEqual([]);
    // The word_doc and the web_bug due later; the revoked ones add nothing. The word_doc is on
    // bravo only (charlie is pending, delta's deployment not delivered).
    expect(counts(technique(c, "T1005"))).toEqual({ tokens: 2, sensors: 0, hosts: 1 });
    expect(counts(technique(c, "T1039"))).toEqual({ tokens: 1, sensors: 0, hosts: 1 });
    expect(technique(c, "T1039").hostSample).toEqual([{ agentId: e.bravo.agentId, hostname: "bravo" }]);
    // The kerberoast account, on no sensor: only a winlog sensor reports an ad_account token,
    // so it counts nowhere.
    expect(counts(technique(c, "T1087.002"))).toEqual({ tokens: 0, sensors: 0, hosts: 0 });
    expect(counts(technique(c, "T1558.003"))).toEqual({ tokens: 0, sensors: 0, hosts: 0 });
    expect(counts(technique(c, "T1558.004"))).toEqual({ tokens: 0, sensors: 0, hosts: 0 });
    expect(counts(technique(c, "T1018"))).toEqual({ tokens: 1, sensors: 0, hosts: 0 });
    // The sensors' honeypot tokens map to nothing of their own.
    expect(c.techniques.filter((t) => t.tokens > 0).map((t) => t.id)).toEqual(["T1005", "T1018", "T1039"]);

    expect(c.hosts).toEqual({
      total: 4,
      withDecoy: 2,
      without: [
        { agentId: e.delta.agentId, hostname: "delta", lastSeenAt: expect.any(String), stale: false },
        { agentId: e.echo.agentId, hostname: "echo", lastSeenAt: expect.any(String), stale: false },
      ],
      withoutTotal: 2,
    });
    expect(c.staleAgents).toBe(0);
    expect(c.agentsWithoutEnabledSensor).toEqual([
      { agentId: e.bravo.agentId, hostname: "bravo" },
      { agentId: e.delta.agentId, hostname: "delta" },
      { agentId: e.echo.agentId, hostname: "echo" },
    ]);
    expect(c.agentsWithoutEnabledSensorTotal).toBe(3);
    expect(c.pendingAgents).toBe(1);

    // By label. charlie (pending) is in both lab networks but not counted.
    expect(c.networks).toEqual([
      { id: e.dmz, cidr: "198.51.100.0/24", label: "dmz", agents: 0, agentsWithDecoy: 0 },
      { id: e.lab, cidr: "192.0.2.0/24", label: "lab", agents: 2, agentsWithDecoy: 2 },
      { id: e.labLow, cidr: "192.0.2.0/25", label: "lab low half", agents: 2, agentsWithDecoy: 2 },
      { id: e.v6, cidr: "2001:db8::/32", label: "v6 office", agents: 1, agentsWithDecoy: 0 },
    ]);

    expect(c.reviewDue).toEqual({
      total: 1,
      tokens: [{ id: e.due, type: "dns", memo: "hosts file on the jump box", owner: "CORP\\it-ops", reviewAt: PAST }],
    });
  });

  it("counts a token a sensor names with the sensor, never on its own, while the token is active", async () => {
    const s = await setup();
    const dc = await agentFixture(s.app, { hostname: "dc01", platform: "windows/amd64", admin: s.admin });
    const kerb = await mkToken(s, "ad_account", KERB);
    const save = await putSensors(s.app, s.admin, dc.agentId, [{ kind: "winlog", enabled: true, config: { tokens: [kerb] } }]);
    expect(save.statusCode, save.body).toBe(200);

    let c = await coverage(s);
    // winlog's own techniques, and the kerberoast account's through it.
    for (const id of ["T1558", "T1110", "T1087.002", "T1558.003"] as const) {
      expect(counts(technique(c, id)), id).toEqual({ tokens: 0, sensors: 1, hosts: 1 });
      expect(sample(technique(c, id))).toEqual(["dc01"]);
    }

    // Revoked, the account was the sensor's only one: its events are dropped, so the sensor
    // covers nothing and its host has no decoy. The account is still not counted on its own,
    // and the sensor is still an enabled one.
    expect((await setStatus(s, kerb, "revoked")).statusCode).toBe(200);
    c = await coverage(s);
    for (const id of ["T1558", "T1110", "T1087.002", "T1558.003"] as const) {
      expect(counts(technique(c, id)), id).toEqual({ tokens: 0, sensors: 0, hosts: 0 });
    }
    expect(c.hosts).toMatchObject({ total: 1, withDecoy: 0, withoutTotal: 1 });
    expect(c.agentsWithoutEnabledSensorTotal).toBe(0);
  });

  it("a winlog sensor covers while one of its accounts is active, with that account's techniques only", async () => {
    const s = await setup();
    const dc = await agentFixture(s.app, { hostname: "dc01", platform: "windows/amd64", admin: s.admin });
    const kerb = await mkToken(s, "ad_account", KERB);
    const asrep = await mkToken(s, "ad_account", { sam_account_name: "svc-legacy", kind: "asrep" });
    const save = await putSensors(s.app, s.admin, dc.agentId, [{ kind: "winlog", enabled: true, config: { tokens: [kerb, asrep] } }]);
    expect(save.statusCode, save.body).toBe(200);
    expect((await setStatus(s, kerb, "paused")).statusCode).toBe(200);
    const c = await coverage(s);
    expect(counts(technique(c, "T1558"))).toEqual({ tokens: 0, sensors: 1, hosts: 1 });
    expect(counts(technique(c, "T1558.004"))).toEqual({ tokens: 0, sensors: 1, hosts: 1 });
    expect(counts(technique(c, "T1558.003"))).toEqual({ tokens: 0, sensors: 0, hosts: 0 });
    expect(c.hosts).toMatchObject({ total: 1, withDecoy: 1 });
  });

  it("a sensor whose token is paused covers nothing until the token is active again", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "alpha", admin: s.admin });
    const save = await putSensors(s.app, s.admin, a.agentId, [{ kind: "ssh", enabled: true, config: {} }]);
    expect(save.statusCode, save.body).toBe(200);
    const own = s.db.select({ config: agentSensors.config }).from(agentSensors).where(eq(agentSensors.agentId, a.agentId)).get();
    const tokenId = (own?.config as { token_id?: string } | undefined)?.token_id ?? "";
    expect(tokenId).not.toBe("");

    expect((await setStatus(s, tokenId, "paused")).statusCode).toBe(200);
    let c = await coverage(s);
    expect(counts(technique(c, "T1021.004"))).toEqual({ tokens: 0, sensors: 0, hosts: 0 });
    expect(c.hosts).toMatchObject({ total: 1, withDecoy: 0, withoutTotal: 1 });
    // Still an enabled sensor.
    expect(c.agentsWithoutEnabledSensorTotal).toBe(0);

    expect((await setStatus(s, tokenId, "active")).statusCode).toBe(200);
    c = await coverage(s);
    expect(counts(technique(c, "T1021.004"))).toEqual({ tokens: 0, sensors: 1, hosts: 1 });
    expect(c.hosts).toMatchObject({ total: 1, withDecoy: 1, withoutTotal: 0 });
  });

  it("a token a disabled sensor or a sensor's token_id names is bound: counted with its sensor, never on its own", async () => {
    const s = await setup();
    const dc = await agentFixture(s.app, { hostname: "dc01", platform: "windows/amd64", admin: s.admin });
    const ws = await agentFixture(s.app, { hostname: "ws01", admin: s.admin });
    const kerb = await mkToken(s, "ad_account", KERB);
    const doc = await mkToken(s, "word_doc");
    const off = await putSensors(s.app, s.admin, dc.agentId, [{ kind: "winlog", enabled: false, config: { tokens: [kerb] } }]);
    expect(off.statusCode, off.body).toBe(200);
    const ssh = await putSensors(s.app, s.admin, ws.agentId, [{ kind: "ssh", enabled: true, config: { token_id: doc } }]);
    expect(ssh.statusCode, ssh.body).toBe(200);

    const c = await coverage(s);
    // The disabled winlog's account: bound, so not a token; its sensor is off, so not a sensor.
    expect(counts(technique(c, "T1558.003"))).toEqual({ tokens: 0, sensors: 0, hosts: 0 });
    expect(counts(technique(c, "T1087.002"))).toEqual({ tokens: 0, sensors: 0, hosts: 0 });
    // The word_doc the ssh sensor reports against: counted with the sensor.
    // (A `tokens` list on any sensor but winlog is not read: see the next test.)
    expect(counts(technique(c, "T1005"))).toEqual({ tokens: 0, sensors: 1, hosts: 1 });
    expect(counts(technique(c, "T1039"))).toEqual({ tokens: 0, sensors: 1, hosts: 1 });
    expect(counts(technique(c, "T1021.004"))).toEqual({ tokens: 0, sensors: 1, hosts: 1 });
  });

  it("reads `tokens` from a winlog sensor only", async () => {
    const s = await setup();
    const ws = await agentFixture(s.app, { hostname: "ws01", admin: s.admin });
    const doc = await mkToken(s, "word_doc");
    const own = await mkToken(s, "honeypot");
    // Written directly: the sensor save keeps no `tokens` on an ssh sensor.
    s.db
      .insert(agentSensors)
      .values({ id: newId("sen"), agentId: ws.agentId, kind: "ssh", enabled: true, config: { token_id: own, tokens: [doc] } })
      .run();
    const c = await coverage(s);
    // The word_doc is not bound by the ssh row, so it counts on its own, and adds nothing to the sensor.
    expect(counts(technique(c, "T1005"))).toEqual({ tokens: 1, sensors: 0, hosts: 0 });
    expect(counts(technique(c, "T1021.004"))).toEqual({ tokens: 0, sensors: 1, hosts: 1 });
  });

  it("counts an ad_account token only through a winlog sensor that names it", async () => {
    const s = await setup();
    const ws = await agentFixture(s.app, { hostname: "ws01", admin: s.admin });
    await mkToken(s, "ad_account", KERB);
    const asrep = await mkToken(s, "ad_account", { sam_account_name: "svc-legacy", kind: "asrep" });
    // An ssh row naming an account as its token_id (written directly: the save refuses it) does not
    // report it either: the account's techniques come from no sensor but winlog.
    s.db
      .insert(agentSensors)
      .values({ id: newId("sen"), agentId: ws.agentId, kind: "ssh", enabled: true, config: { token_id: asrep } })
      .run();
    const c = await coverage(s);
    for (const id of ["T1087.002", "T1558.003", "T1558.004"] as const) {
      expect(counts(technique(c, id)), id).toEqual({ tokens: 0, sensors: 0, hosts: 0 });
    }
    // The ssh sensor itself covers: its token is active.
    expect(counts(technique(c, "T1021.004"))).toEqual({ tokens: 0, sensors: 1, hosts: 1 });
  });

  it("a sensor its agent reports as failed covers nothing; one with no state yet, or running, covers", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "alpha", admin: s.admin });
    const save = await putSensors(s.app, s.admin, a.agentId, [{ kind: "ssh", enabled: true, config: {} }]);
    expect(save.statusCode, save.body).toBe(200);
    const setState = (state: "running" | "failed" | null) =>
      s.db.update(agentSensors).set({ state }).where(eq(agentSensors.agentId, a.agentId)).run();

    // Just saved: no state reported yet.
    let c = await coverage(s);
    expect(counts(technique(c, "T1021.004"))).toEqual({ tokens: 0, sensors: 1, hosts: 1 });
    expect(c.hosts).toMatchObject({ total: 1, withDecoy: 1 });

    setState("failed");
    c = await coverage(s);
    expect(counts(technique(c, "T1021.004"))).toEqual({ tokens: 0, sensors: 0, hosts: 0 });
    expect(c.hosts).toMatchObject({ total: 1, withDecoy: 0, withoutTotal: 1 });
    // Still an enabled sensor: the agent was told to run it.
    expect(c.agentsWithoutEnabledSensorTotal).toBe(0);

    setState("running");
    c = await coverage(s);
    expect(counts(technique(c, "T1021.004"))).toEqual({ tokens: 0, sensors: 1, hosts: 1 });
    expect(c.hosts).toMatchObject({ total: 1, withDecoy: 1 });
  });

  it("an agent not seen for more than 24 hours covers nothing and is listed stale", async () => {
    expect(COVERAGE_STALE_MS).toBe(24 * 60 * 60 * 1000);
    const s = await setup();
    const ws = await agentFixture(s.app, { hostname: "ws01", admin: s.admin });
    const save = await putSensors(s.app, s.admin, ws.agentId, [{ kind: "ssh", enabled: true, config: {} }]);
    expect(save.statusCode, save.body).toBe(200);
    const doc = await mkToken(s, "word_doc");
    deployed(s, ws.agentId, doc);
    setSourceIp(s, ws.agentId, "192.0.2.10");
    const lan = await s.app.inject({
      method: "POST",
      url: "/api/v1/known-networks",
      headers: s.admin,
      payload: { cidr: "192.0.2.0/24", label: "lan" },
    });
    expect(lan.statusCode, lan.body).toBe(201);
    const seen = START + 7 * 86_400_000;
    s.db.update(agents).set({ lastSeenAt: new Date(seen).toISOString() }).where(eq(agents.id, ws.agentId)).run();

    // Seen exactly 24 hours ago: still covering.
    let c = buildCoverage(s.db, seen + COVERAGE_STALE_MS);
    expect(counts(technique(c, "T1021.004"))).toEqual({ tokens: 0, sensors: 1, hosts: 1 });
    expect(counts(technique(c, "T1005"))).toEqual({ tokens: 1, sensors: 0, hosts: 1 });
    expect(c.hosts).toEqual({ total: 1, withDecoy: 1, without: [], withoutTotal: 0 });
    expect(c.staleAgents).toBe(0);
    expect(c.networks[0]).toMatchObject({ agents: 1, agentsWithDecoy: 1 });

    // A millisecond later: its sensor and its delivered file count for nothing. The word_doc
    // itself still fires through the gateway, so it is still a token.
    const stale = (at: number, lastSeenAt: string | null) => {
      c = buildCoverage(s.db, at);
      expect(counts(technique(c, "T1021.004"))).toEqual({ tokens: 0, sensors: 0, hosts: 0 });
      expect(counts(technique(c, "T1005"))).toEqual({ tokens: 1, sensors: 0, hosts: 0 });
      expect(c.hosts).toMatchObject({ total: 1, withDecoy: 0, withoutTotal: 1 });
      expect(c.hosts.without).toEqual([{ agentId: ws.agentId, hostname: "ws01", lastSeenAt, stale: true }]);
      expect(c.staleAgents).toBe(1);
      expect(c.networks[0]).toMatchObject({ agents: 1, agentsWithDecoy: 0 });
      // Still an agent with an enabled sensor: it was told to run one.
      expect(c.agentsWithoutEnabledSensorTotal).toBe(0);
    };
    stale(seen + COVERAGE_STALE_MS + 1, new Date(seen).toISOString());

    // Never heard from since enrolment (no lastSeenAt): its enrolment time is when it was last seen.
    s.db.update(agents).set({ lastSeenAt: null, createdAt: new Date(seen).toISOString() }).where(eq(agents.id, ws.agentId)).run();
    expect(buildCoverage(s.db, seen + COVERAGE_STALE_MS).hosts.withDecoy).toBe(1);
    stale(seen + COVERAGE_STALE_MS + 1, null);
  });

  it("a cloud token covers only once its key is armed", async () => {
    const s = await setup();
    const ws = await agentFixture(s.app, { hostname: "ws01", admin: s.admin });
    const aws = await mkToken(s, "aws_keys");
    const azure = await mkToken(s, "azure_config");
    // Its decoy set up (as the module download does), no key yet.
    ensureCloudDecoy(s.db, s.sealer, aws, "aws", new Date(START));
    ensureCloudDecoy(s.db, s.sealer, azure, "azure", new Date(START));
    deployed(s, ws.agentId, aws);

    let c = await coverage(s);
    for (const id of ["T1552.001", "T1078.004"] as const) {
      expect(counts(technique(c, id)), id).toEqual({ tokens: 0, sensors: 0, hosts: 0 });
    }
    expect(c.hosts).toMatchObject({ total: 1, withDecoy: 0, withoutTotal: 1 });

    const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const draw = (alphabet: string, n: number) => Array.from({ length: n }, () => alphabet[randomInt(alphabet.length)]).join("");
    const key = { accessKeyId: "AK" + "IA" + draw(B32, 16), secretAccessKey: draw(B64, 40) };
    expect(armCloudDecoy(s.db, s.sealer, aws, key, new Date(START))).toBe("armed");

    // The armed aws token, not the azure one still waiting for its key.
    c = await coverage(s);
    for (const id of ["T1552.001", "T1078.004"] as const) {
      expect(counts(technique(c, id)), id).toEqual({ tokens: 1, sensors: 0, hosts: 1 });
    }
    expect(c.hosts).toMatchObject({ total: 1, withDecoy: 1, withoutTotal: 0 });
  });

  it("a token is due for review from the very moment of its review date", async () => {
    const s = await setup();
    const at = START + 3_600_000;
    const due = await mkToken(s, "dns");
    const notYet = await mkToken(s, "dns");
    s.db.update(tokens).set({ reviewAt: new Date(at).toISOString() }).where(eq(tokens.id, due)).run();
    s.db.update(tokens).set({ reviewAt: new Date(at + 1).toISOString() }).where(eq(tokens.id, notYet)).run();
    const c = buildCoverage(s.db, at);
    expect(c.reviewDue.total).toBe(1);
    expect(c.reviewDue.tokens.map((t) => t.id)).toEqual([due]);
    expect(buildCoverage(s.db, at - 1).reviewDue).toEqual({ total: 0, tokens: [] });
  });

  it("only a planted breadcrumb gives its agent a decoy: not a pending, refused or withdrawn one", async () => {
    const s = await setup();
    const ws = await agentFixture(s.app, { hostname: "ws01", admin: s.admin });
    const key = loadBreadcrumbKey(s.db, null, new Date(START));
    const crumb = insertBreadcrumb(
      s.db,
      s.sealer,
      key,
      {
        agentId: ws.agentId,
        hostname: "ws01",
        platform: "unix",
        kind: "credentials_note",
        path: "/home/alice/notes/servers.txt",
        tokenId: newTokenId(),
        targetAgentId: "agt_0000000000000001",
        targetTokenId: newTokenId(),
        targetKind: "ssh",
        targetHost: "srv02",
        targetPort: 22,
        targetShare: null,
        username: "svc_files",
        domain: null,
        seed: randomBytes(16).toString("hex"),
      },
      new Date(START),
      () => `Pw-${randomBytes(12).toString("hex")}`,
    );

    const decoys = async () => (await coverage(s)).hosts.withDecoy;
    const move = (state: "planted" | "refused", from: "pending" | "planted" | "refused") =>
      expect(setBreadcrumbState(s.db, crumb.id, { state, at: new Date(START) }, { agentId: ws.agentId, from: [from] })).toBe(true);
    // Pending: not written yet.
    expect(await decoys()).toBe(0);
    move("planted", "pending");
    const c = await coverage(s);
    expect(c.hosts).toMatchObject({ total: 1, withDecoy: 1, without: [], withoutTotal: 0 });
    // A breadcrumb is not a sensor.
    expect(c.agentsWithoutEnabledSensorTotal).toBe(1);
    // Its agent not seen for more than 24 hours: the breadcrumb gives it no decoy.
    const seenAt = s.db.select({ at: agents.lastSeenAt }).from(agents).where(eq(agents.id, ws.agentId)).get()?.at ?? "";
    expect(buildCoverage(s.db, Date.parse(seenAt) + COVERAGE_STALE_MS).hosts.withDecoy).toBe(1);
    expect(buildCoverage(s.db, Date.parse(seenAt) + COVERAGE_STALE_MS + 1).hosts).toMatchObject({ withDecoy: 0, withoutTotal: 1 });
    // Refused: the agent did not write it.
    move("refused", "planted");
    expect(await decoys()).toBe(0);
    move("planted", "refused");
    expect(await decoys()).toBe(1);

    // Retiring: withdrawn, then abandoned (final).
    expect(beginRetire(s.db, crumb.id, new Date(START), { agentId: ws.agentId })).not.toBeNull();
    expect(await decoys()).toBe(0);
    expect(abandonBreadcrumb(s.db, crumb.id, new Date(START), { agentId: ws.agentId })).toBe(true);
    expect((await coverage(s)).hosts).toMatchObject({ total: 1, withDecoy: 0, withoutTotal: 1 });
  });

  it("answers a viewer key", async () => {
    const s = await setup();
    const viewer = makeKey(s.db, "viewer");
    await coverage(s, bearer(viewer.key));
    expect((await s.app.inject({ method: "GET", url: "/api/v1/coverage" })).statusCode).toBe(401);
  });

  it("runs a fixed number of SQL statements, whatever the estate", async () => {
    // One per table, one for the tokens due for review, one for the armed cloud keys.
    expect(COVERAGE_READS).toBe(8);
    const s = await setup();
    expect(statementsOf(s.db, () => buildCoverage(s.db, START))).toBe(COVERAGE_READS);
    await smallEstate(s);
    expect(statementsOf(s.db, () => buildCoverage(s.db, START))).toBe(COVERAGE_READS);
  });
});

describe("GET /api/v1/coverage on a large estate", () => {
  const TOKENS = 10_000;
  const AGENTS = 500;
  const SENSORS = 5_000;
  const NETWORKS = 1_000;
  // The agents with sensors (25 each); the other 300 have none, so the lists of agents overflow their cap.
  const SENSOR_AGENTS = 200;
  const DUE = 120;

  // Half the aws_keys tokens (one in sixteen of the rest) have their key armed.
  const isAws = (i: number) => i >= SENSORS && i % 8 === 6;
  const armed = (i: number) => isAws(i) && i % 16 === 6;

  function seed(db: Db, sealer: Sealer): void {
    const chunks = <T>(rows: T[], size = 500): T[][] =>
      Array.from({ length: Math.ceil(rows.length / size) }, (_, i) => rows.slice(i * size, (i + 1) * size));
    const at = new Date(START).toISOString();
    const agentId = (i: number) => `agt_${i.toString(16).padStart(16, "0")}`;
    // Half the tokens are the sensors' honeypot tokens, the rest spread over the other types.
    const types = ["web_bug", "dns", "word_doc", "excel_doc", "pdf_doc", "windows_folder", "aws_keys", "email"];
    const tokenRows = Array.from({ length: TOKENS }, (_, i) => ({
      // Token ids of the id alphabet: the cloud store refuses anything else.
      id: newTokenId(),
      type: i < SENSORS ? "honeypot" : (types[i % types.length] ?? "web_bug"),
      memo: `token ${i}`,
      status: i % 10 === 9 ? "revoked" : "active",
      config: {},
      createdAt: at,
      reviewAt: i >= SENSORS && i < SENSORS + DUE ? new Date(START - (i + 1) * 60_000).toISOString() : null,
    }));
    const agentRows = Array.from({ length: AGENTS }, (_, i) => ({
      id: agentId(i),
      agentKeyHash: "x",
      hostname: `host-${i.toString().padStart(4, "0")}`,
      lastSeenAt: at,
      createdAt: at,
      lastSourceIp: `10.${Math.floor(i / 256) % 4}.${i % 256}.7`,
    }));
    const kinds = ["ssh", "http_login", "smb", "rdp", "file_watch"];
    const sensorRows = Array.from({ length: SENSORS }, (_, i) => ({
      id: `sen_${i}`,
      agentId: agentId(i % SENSOR_AGENTS),
      kind: kinds[i % kinds.length] ?? "ssh",
      enabled: i % 7 !== 0,
      config: { token_id: tokenRows[i]?.id ?? "" },
      createdAt: at,
    }));
    const networkRows = Array.from({ length: NETWORKS }, (_, i) => ({
      id: `net_${i}`,
      cidr: `10.${Math.floor(i / 256)}.${i % 256}.0/24`,
      label: `net ${i}`,
      createdAt: at,
      updatedAt: at,
    }));
    const deploymentRows = Array.from({ length: 300 }, (_, i) => ({
      id: `dep_${i}`,
      agentId: agentId(i % SENSOR_AGENTS),
      tokenId: tokenRows[SENSORS + i]?.id ?? "",
      kind: "file",
      targetDir: "/tmp/bait",
      filename: "q3.docx",
      status: "done",
    }));
    db.transaction((tx) => {
      for (const c of chunks(tokenRows)) tx.insert(tokens).values(c).run();
      for (const c of chunks(agentRows)) tx.insert(agents).values(c).run();
      for (const c of chunks(sensorRows)) tx.insert(agentSensors).values(c).run();
      for (const c of chunks(networkRows)) tx.insert(knownNetworks).values(c).run();
      for (const c of chunks(deploymentRows)) tx.insert(agentDeployments).values(c).run();
      const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
      const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
      const draw = (alphabet: string, n: number) => Array.from({ length: n }, () => alphabet[randomInt(alphabet.length)]).join("");
      for (let i = SENSORS; i < TOKENS; i++) {
        if (!isAws(i)) continue;
        const id = tokenRows[i]?.id ?? "";
        ensureCloudDecoy(tx, sealer, id, "aws", new Date(START));
        if (armed(i)) {
          const key = { accessKeyId: "AK" + "IA" + draw(B32, 16), secretAccessKey: draw(B64, 40) };
          expect(armCloudDecoy(tx, sealer, id, key, new Date(START))).toBe("armed");
        }
      }
    });
  }

  it("answers 10,000 tokens, 500 agents, 5,000 sensors and 1,000 networks in under a second, every list within its cap", async () => {
    const s = await setup();
    seed(s.db, s.sealer);

    const started = performance.now();
    const res = await s.app.inject({ method: "GET", url: "/api/v1/coverage", headers: s.admin });
    const took = performance.now() - started;
    expect(res.statusCode, res.body).toBe(200);
    expect(took).toBeLessThan(1000);
    const c = coverageSchema.parse(res.json());

    expect(c.techniques).toHaveLength(Object.keys(ATTACK_TECHNIQUES).length);
    for (const t of c.techniques) expect(t.hostSample.length).toBeLessThanOrEqual(COVERAGE_HOST_SAMPLE_MAX);
    // ssh: one sensor in five, six in seven of them enabled.
    const sshSensors = Array.from({ length: SENSORS }, (_, i) => i).filter((i) => i % 5 === 0 && i % 7 !== 0);
    const ssh = technique(c, "T1021.004");
    expect(ssh.sensors).toBe(sshSensors.length);
    expect(ssh.hosts).toBe(new Set(sshSensors.map((i) => i % SENSOR_AGENTS)).size);
    expect(ssh.hostSample).toHaveLength(COVERAGE_HOST_SAMPLE_MAX);
    expect(ssh.hostSample[0]?.hostname).toBe("host-0000");

    expect(c.hosts.total).toBe(AGENTS);
    // A host has a decoy with an enabled sensor whose token is active (one in ten tokens is
    // revoked), or a delivered file of an active token (an aws_keys one only when armed). The
    // agents whose number ends in 9 have neither.
    const revoked = (token: number) => token % 10 === 9;
    const covered = new Set([
      ...Array.from({ length: SENSORS }, (_, i) => i).filter((i) => i % 7 !== 0 && !revoked(i)).map((i) => i % SENSOR_AGENTS),
      ...Array.from({ length: 300 }, (_, i) => SENSORS + i)
        .filter((i) => !revoked(i) && (!isAws(i) || armed(i)))
        .map((i) => (i - SENSORS) % SENSOR_AGENTS),
    ]);
    // The aws_keys tokens: the armed, active ones only.
    const armedActive = Array.from({ length: TOKENS }, (_, i) => i).filter((i) => armed(i) && !revoked(i)).length;
    expect(armedActive).toBeGreaterThan(0);
    expect(technique(c, "T1552.001").tokens).toBe(armedActive);
    expect(covered.size).toBe(SENSOR_AGENTS - SENSOR_AGENTS / 10);
    expect(c.hosts.withDecoy).toBe(covered.size);
    expect(c.hosts.withoutTotal).toBe(AGENTS - covered.size);
    expect(c.hosts.without).toHaveLength(COVERAGE_AGENTS_MAX);
    expect(c.agentsWithoutEnabledSensorTotal).toBe(AGENTS - SENSOR_AGENTS);
    expect(c.agentsWithoutEnabledSensor).toHaveLength(COVERAGE_AGENTS_MAX);
    expect(c.networks).toHaveLength(NETWORKS);
    expect(c.networks.reduce((n, x) => n + x.agents, 0)).toBe(AGENTS);
    // 120 due, one in ten of them revoked.
    expect(c.reviewDue.total).toBe(Array.from({ length: DUE }, (_, i) => SENSORS + i).filter((i) => i % 10 !== 9).length);
    expect(c.reviewDue.tokens).toHaveLength(COVERAGE_REVIEW_DUE_MAX);
    // Oldest first.
    const dates = c.reviewDue.tokens.map((t) => t.reviewAt);
    expect(dates).toEqual([...dates].sort());

    // The same fixed set of statements as on an empty estate.
    expect(statementsOf(s.db, () => buildCoverage(s.db, START))).toBe(COVERAGE_READS);
  });
});

describe("GET /api/v1/agents/:id", () => {
  it("answers one agent as the full list gives it, 404 for an unknown id and 400 for a malformed one, to a viewer too", async () => {
    const s = await setup();
    const a = await agentFixture(s.app, { hostname: "alpha", admin: s.admin });
    await agentFixture(s.app, { hostname: "bravo", admin: s.admin });
    const put = await putSensors(s.app, s.admin, a.agentId, [
      { kind: "ssh", enabled: true, config: {} },
      { kind: "rdp", enabled: false, config: {} },
    ]);
    expect(put.statusCode, put.body).toBe(200);
    const viewer = bearer(makeKey(s.db, "viewer").key);

    const one = await s.app.inject({ method: "GET", url: `/api/v1/agents/${a.agentId}`, headers: viewer });
    expect(one.statusCode, one.body).toBe(200);
    const listed = (await s.app.inject({ method: "GET", url: "/api/v1/agents", headers: viewer })).json() as { id: string }[];
    // The same row, field for field (reenrollUntil and status derive from the same clock reading in each).
    expect(one.json()).toEqual(listed.find((x) => x.id === a.agentId));
    const row = agentInfoSchema.parse(one.json());
    expect(row.sensors.map((x) => x.kind)).toEqual(["ssh", "rdp"]);

    const missing = await s.app.inject({ method: "GET", url: "/api/v1/agents/agt_0000000000000000", headers: viewer });
    expect(missing.statusCode).toBe(404);
    expect(missing.json()).toEqual({ error: "not_found", message: "agent not found" });

    for (const bad of ["agt_XYZ", "nope", "agt_00000000000000000", encodeURIComponent("agt_000000000000000g")]) {
      const res = await s.app.inject({ method: "GET", url: `/api/v1/agents/${bad}`, headers: viewer });
      expect(res.statusCode, bad).toBe(400);
    }
    expect((await s.app.inject({ method: "GET", url: `/api/v1/agents/${a.agentId}` })).statusCode).toBe(401);
  });
});
