/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { Writable } from "node:stream";
import { afterEach, describe, expect, it } from "vitest";
import { desc, eq } from "drizzle-orm";
import type { LightMyRequestResponse } from "fastify";
import type { SourceLabels } from "@f0/deception-shared";
import { buildServer } from "./server.js";
import { alertDeliveries, alerts, auditLog } from "./db/schema.js";
import type { AlertSender } from "./alerts/types.js";
import { agentEvent, agentFixture, bearer, makeKey } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_TRUSTED_PROXIES", "F0_ENROLLMENT_TOKEN"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const INTERNAL = "i".repeat(24);

const T0 = Date.parse("2026-12-12T12:00:00.000Z");

const closers: (() => Promise<void>)[] = [];

afterEach(async () => {
  while (closers.length > 0) await closers.pop()?.();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

interface NetworkRow {
  id: string;
  cidr: string;
  label: string;
  note: string | null;
  createdAt: string;
  updatedAt: string;
}

async function setup(opts: { trustedProxies?: string } = {}) {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = INTERNAL;
  delete process.env.F0_OPEN_MODE;
  if (opts.trustedProxies !== undefined) process.env.F0_TRUSTED_PROXIES = opts.trustedProxies;
  else delete process.env.F0_TRUSTED_PROXIES;
  const clock = { t: T0 };
  const sent: unknown[] = [];
  const sender: AlertSender = {
    async send(_config, payload) {
      sent.push(payload);
    },
  };
  // The server log, kept: one test reads what it says about a damaged row.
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
  const createNetwork = async (body: Record<string, unknown>): Promise<NetworkRow> => {
    const res = await call("POST", "/api/v1/known-networks", body);
    expect(res.statusCode, res.body).toBe(201);
    return res.json() as NetworkRow;
  };
  const listNetworks = async (): Promise<NetworkRow[]> => {
    const res = await call("GET", "/api/v1/known-networks");
    expect(res.statusCode, res.body).toBe(200);
    return res.json() as NetworkRow[];
  };
  const lastAudit = (action: string) =>
    db.select().from(auditLog).where(eq(auditLog.action, action)).orderBy(desc(auditLog.id)).get();
  const webBug = async (): Promise<string> => {
    const res = await call("POST", "/api/v1/tokens", { type: "web_bug" });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  /** A gateway hit on a web_bug from `sourceIp`; the new incident's id. */
  const hit = async (tokenId: string, sourceIp: string): Promise<string> => {
    const res = await call(
      "POST",
      "/api/v1/incidents",
      {
        tokenId,
        event: {
          kind: "http",
          tokenHint: tokenId,
          timestamp: new Date(clock.t).toISOString(),
          sourceIp,
          http: { method: "GET", host: `${tokenId}.tokens.example.test`, path: `/${tokenId}/pixel.gif` },
        },
      },
      gw,
    );
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const incidentList = async (): Promise<Map<string, { severity: string; sourceLabels: SourceLabels | null }>> => {
    const res = await call("GET", "/api/v1/incidents");
    expect(res.statusCode, res.body).toBe(200);
    const rows = res.json() as { id: string; severity: string; sourceLabels: SourceLabels | null }[];
    return new Map(rows.map((r) => [r.id, r]));
  };
  const incidentDetail = async (id: string) => {
    const res = await call("GET", `/api/v1/incidents/${id}`);
    expect(res.statusCode, res.body).toBe(200);
    return res.json() as { severity: string; sourceLabels: SourceLabels | null };
  };
  const heartbeat = (agentId: string, agentKey: string, extra: { headers?: Record<string, string>; remoteAddress?: string } = {}) =>
    app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: { ...bearer(agentKey), ...extra.headers },
      payload: { agent_id: agentId },
      ...(extra.remoteAddress !== undefined ? { remoteAddress: extra.remoteAddress } : {}),
    });
  const agentRow = async (agentId: string) => {
    const res = await call("GET", "/api/v1/agents");
    expect(res.statusCode, res.body).toBe(200);
    return (res.json() as { id: string; lastSourceIp: string | null }[]).find((a) => a.id === agentId);
  };
  const raw = (db as unknown as { $client: { prepare(q: string): { run(...a: unknown[]): unknown } } }).$client;
  return {
    app,
    db,
    clock,
    sent,
    logLines,
    admin,
    call,
    createNetwork,
    listNetworks,
    lastAudit,
    webBug,
    hit,
    incidentList,
    incidentDetail,
    heartbeat,
    agentRow,
    raw,
  };
}

describe("known networks: create, list, edit, delete", () => {
  it("stores a network canonical, answers the row and audits it", async () => {
    const s = await setup();
    const row = await s.createNetwork({ cidr: " 2001:DB8::/32 ", label: " lab ", note: " v6 lab " });
    expect(row).toEqual({
      id: expect.stringMatching(/^net_[23456789abcdefghjkmnpqrstuvwxyz]{12}$/) as unknown as string,
      cidr: "2001:db8::/32",
      label: "lab",
      note: "v6 lab",
      createdAt: new Date(T0).toISOString(),
      updatedAt: new Date(T0).toISOString(),
    });
    expect(await s.listNetworks()).toEqual([row]);
    const audit = s.lastAudit("known_network.create");
    expect(audit).toMatchObject({
      outcome: "ok",
      actorKind: "env_admin",
      targetType: "known_network",
      targetId: row.id,
      detail: { cidr: "2001:db8::/32", label: "lab" },
    });
    // A bare address is its own /32; an empty note is none.
    expect(await s.createNetwork({ cidr: "198.51.100.7", label: "one host", note: "" })).toMatchObject({
      cidr: "198.51.100.7/32",
      note: null,
    });
  });

  it("lists by label, then cidr", async () => {
    const s = await setup();
    await s.createNetwork({ cidr: "10.0.0.0/8", label: "b" });
    await s.createNetwork({ cidr: "192.0.2.0/24", label: "a" });
    await s.createNetwork({ cidr: "10.0.0.0/16", label: "a" });
    expect((await s.listNetworks()).map((n) => `${n.label} ${n.cidr}`)).toEqual([
      "a 10.0.0.0/16",
      "a 192.0.2.0/24",
      "b 10.0.0.0/8",
    ]);
  });

  it("refuses a network with host bits set, naming the network meant, and stores nothing", async () => {
    const s = await setup();
    const res = await s.call("POST", "/api/v1/known-networks", { cidr: "10.1.2.3/8", label: "corp" });
    expect(res.statusCode).toBe(400);
    expect((res.json() as { message: string }).message).toContain("10.0.0.0/8");
    for (const body of [
      { cidr: "unknown", label: "x" },
      { cidr: "10.0.0.0/8", label: "" },
      { cidr: "10.0.0.0/8", label: "l".repeat(81) },
      { cidr: "10.0.0.0/8", label: "x", note: "n".repeat(501) },
      { cidr: "10.0.0.0/8", label: "x", extra: 1 },
      { label: "x" },
    ]) {
      expect((await s.call("POST", "/api/v1/known-networks", body)).statusCode, JSON.stringify(body)).toBe(400);
    }
    expect(await s.listNetworks()).toEqual([]);
  });

  it("refuses a network already stored, however it is written", async () => {
    const s = await setup();
    await s.createNetwork({ cidr: "10.0.0.0/8", label: "corp" });
    for (const cidr of [" 10.0.0.0/8", "::ffff:10.0.0.0/104"]) {
      const res = await s.call("POST", "/api/v1/known-networks", { cidr, label: "again" });
      expect(res.statusCode, cidr).toBe(409);
      expect(res.json()).toEqual({ error: "cidr_exists", message: "10.0.0.0/8 is already named corp" });
    }
    expect(await s.listNetworks()).toHaveLength(1);
  });

  it("refuses the 1001st network", async () => {
    const s = await setup();
    const at = new Date(T0).toISOString();
    for (let i = 0; i < 1000; i++) {
      s.raw
        .prepare("INSERT INTO known_networks (id, cidr, label, note, created_at, updated_at) VALUES (?, ?, ?, NULL, ?, ?)")
        .run(`net_bulk${i}`, `10.${i >> 8}.${i & 255}.0/24`, `n${i}`, at, at);
    }
    const res = await s.call("POST", "/api/v1/known-networks", { cidr: "198.51.100.0/24", label: "one more" });
    expect(res.statusCode).toBe(409);
    expect(res.json()).toEqual({ error: "too_many_networks", message: "at most 1000 known networks; remove one first" });
    expect(await s.listNetworks()).toHaveLength(1000);
    // An edit is not a new network.
    expect((await s.call("PATCH", "/api/v1/known-networks/net_bulk0", { label: "renamed" })).statusCode).toBe(200);
    // One removed, one may be added.
    expect((await s.call("DELETE", "/api/v1/known-networks/net_bulk1")).statusCode).toBe(200);
    await s.createNetwork({ cidr: "198.51.100.0/24", label: "one more" });
  });

  it("edits a network's fields, refuses a cidr another network has, and audits the change", async () => {
    const s = await setup();
    const corp = await s.createNetwork({ cidr: "10.0.0.0/8", label: "corp", note: "office" });
    await s.createNetwork({ cidr: "192.0.2.0/24", label: "dmz" });
    s.clock.t = T0 + 60_000;

    let res = await s.call("PATCH", `/api/v1/known-networks/${corp.id}`, { label: "head office" });
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toEqual({ ...corp, label: "head office", updatedAt: new Date(T0 + 60_000).toISOString() });
    expect(s.lastAudit("known_network.update")).toMatchObject({
      outcome: "ok",
      targetType: "known_network",
      targetId: corp.id,
      detail: { fields: ["label"], cidr: "10.0.0.0/8", label: "head office" },
    });

    res = await s.call("PATCH", `/api/v1/known-networks/${corp.id}`, { cidr: "10.0.0.0/16", note: null });
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toMatchObject({ cidr: "10.0.0.0/16", label: "head office", note: null });
    expect(s.lastAudit("known_network.update")?.detail).toEqual({
      fields: ["cidr", "note"],
      cidr: "10.0.0.0/16",
      label: "head office",
    });

    // Its own values again: no conflict, nothing written, nothing audited; the row as it is.
    const before = (await s.listNetworks()).find((n) => n.id === corp.id);
    const audits = () => s.db.select().from(auditLog).where(eq(auditLog.action, "known_network.update")).all().length;
    const auditedBefore = audits();
    s.clock.t = T0 + 120_000;
    res = await s.call("PATCH", `/api/v1/known-networks/${corp.id}`, { cidr: " 10.0.0.0/16", label: "head office", note: "" });
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toEqual(before);
    expect((await s.listNetworks()).find((n) => n.id === corp.id)).toEqual(before);
    expect(audits()).toBe(auditedBefore);
    // A refused edit is still audited, as an error.
    expect((await s.call("PATCH", `/api/v1/known-networks/${corp.id}`, { label: "" })).statusCode).toBe(400);
    expect(audits()).toBe(auditedBefore + 1);
    expect(s.lastAudit("known_network.update")?.outcome).toBe("error");

    res = await s.call("PATCH", `/api/v1/known-networks/${corp.id}`, { cidr: "192.0.2.0/24" });
    expect(res.statusCode).toBe(409);
    expect(res.json()).toEqual({ error: "cidr_exists", message: "192.0.2.0/24 is already named dmz" });

    res = await s.call("PATCH", `/api/v1/known-networks/${corp.id}`, { cidr: "10.1.2.3/8" });
    expect(res.statusCode).toBe(400);
    expect((res.json() as { message: string }).message).toContain("10.0.0.0/8");
    expect((await s.call("PATCH", `/api/v1/known-networks/${corp.id}`, {})).statusCode).toBe(400);
    expect((await s.call("PATCH", `/api/v1/known-networks/${corp.id}`, { label: "x", extra: 1 })).statusCode).toBe(400);
    expect((await s.call("PATCH", "/api/v1/known-networks/net_nothere", { label: "x" })).statusCode).toBe(404);

    expect((await s.listNetworks()).find((n) => n.id === corp.id)).toMatchObject({ cidr: "10.0.0.0/16", label: "head office" });
  });

  it("deletes a network and audits what it was; a second delete is 404", async () => {
    const s = await setup();
    const corp = await s.createNetwork({ cidr: "10.0.0.0/8", label: "corp" });
    const res = await s.call("DELETE", `/api/v1/known-networks/${corp.id}`);
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toEqual({ ok: true });
    expect(s.lastAudit("known_network.delete")).toMatchObject({
      outcome: "ok",
      targetType: "known_network",
      targetId: corp.id,
      detail: { cidr: "10.0.0.0/8", label: "corp" },
    });
    expect(await s.listNetworks()).toEqual([]);
    expect((await s.call("DELETE", `/api/v1/known-networks/${corp.id}`)).statusCode).toBe(404);
  });

  it("lets an analyst read the list and nothing more", async () => {
    const s = await setup();
    const corp = await s.createNetwork({ cidr: "10.0.0.0/8", label: "corp" });
    const analyst = bearer(makeKey(s.db, "analyst").key);
    expect((await s.call("GET", "/api/v1/known-networks", undefined, analyst)).statusCode).toBe(200);
    expect((await s.call("POST", "/api/v1/known-networks", { cidr: "192.0.2.0/24", label: "x" }, analyst)).statusCode).toBe(403);
    expect((await s.call("PATCH", `/api/v1/known-networks/${corp.id}`, { label: "x" }, analyst)).statusCode).toBe(403);
    expect((await s.call("DELETE", `/api/v1/known-networks/${corp.id}`, undefined, analyst)).statusCode).toBe(403);
    expect(await s.listNetworks()).toEqual([corp]);
  });
});

describe("an agent's last heartbeat address", () => {
  it("is the forwarded address behind a trusted proxy", async () => {
    const s = await setup({ trustedProxies: "127.0.0.1" });
    const fx = await agentFixture(s.app, { admin: s.admin });
    expect((await s.agentRow(fx.agentId))?.lastSourceIp).toBeNull();
    const res = await s.heartbeat(fx.agentId, fx.agentKey, { headers: { "x-forwarded-for": "192.0.2.44" } });
    expect(res.statusCode, res.body).toBe(200);
    expect((await s.agentRow(fx.agentId))?.lastSourceIp).toBe("192.0.2.44");
  });

  it("is the socket address without the trust, canonical, and follows the latest beat", async () => {
    const s = await setup();
    const fx = await agentFixture(s.app, { admin: s.admin });
    let res = await s.heartbeat(fx.agentId, fx.agentKey, { headers: { "x-forwarded-for": "192.0.2.44" } });
    expect(res.statusCode, res.body).toBe(200);
    expect((await s.agentRow(fx.agentId))?.lastSourceIp).toBe("127.0.0.1");
    res = await s.heartbeat(fx.agentId, fx.agentKey, { remoteAddress: "::ffff:198.51.100.20" });
    expect(res.statusCode, res.body).toBe(200);
    expect((await s.agentRow(fx.agentId))?.lastSourceIp).toBe("198.51.100.20");
    res = await s.heartbeat(fx.agentId, fx.agentKey, { remoteAddress: "2001:DB8:0:0::5" });
    expect(res.statusCode, res.body).toBe(200);
    expect((await s.agentRow(fx.agentId))?.lastSourceIp).toBe("2001:db8::5");
    // A link-local address with a zone id is no address here: the beat stores none.
    res = await s.heartbeat(fx.agentId, fx.agentKey, { remoteAddress: "fe80::1%eth0" });
    expect(res.statusCode, res.body).toBe(200);
    expect((await s.agentRow(fx.agentId))?.lastSourceIp).toBeNull();
  });
});

describe("source labels on incidents", () => {
  it("names the most specific known network of each incident's source, in the list and the detail", async () => {
    const s = await setup();
    const corp = await s.createNetwork({ cidr: "10.0.0.0/8", label: "corp" });
    const scanners = await s.createNetwork({ cidr: "10.20.0.0/16", label: "scanners" });
    const token = await s.webBug();
    const fromScanner = await s.hit(token, "10.20.1.5");
    const fromCorp = await s.hit(token, "10.9.9.9");
    const fromMapped = await s.hit(token, "::ffff:10.20.1.5");
    const fromV6 = await s.hit(token, "2001:db8::1");

    const fx = await agentFixture(s.app, { admin: s.admin });
    const agentToken = await fx.sensorToken();
    const reported = await fx.report({ tokenId: agentToken, event: agentEvent(agentToken, {}, new Date(T0).toISOString(), "unknown") });
    expect(reported.statusCode, reported.body).toBe(201);
    const fromUnknown = (reported.json() as { id: string }).id;

    const scannersLabel = { network: { id: scanners.id, cidr: "10.20.0.0/16", label: "scanners" }, agents: [], agentsMore: 0 };
    const list = await s.incidentList();
    expect(list.get(fromScanner)?.sourceLabels).toEqual(scannersLabel);
    expect(list.get(fromCorp)?.sourceLabels).toEqual({
      network: { id: corp.id, cidr: "10.0.0.0/8", label: "corp" },
      agents: [],
      agentsMore: 0,
    });
    expect(list.get(fromMapped)?.sourceLabels).toEqual(scannersLabel);
    expect(list.get(fromV6)?.sourceLabels).toEqual({ network: null, agents: [], agentsMore: 0 });
    expect(list.get(fromUnknown)?.sourceLabels).toBeNull();

    expect((await s.incidentDetail(fromScanner)).sourceLabels).toEqual(scannersLabel);
    expect((await s.incidentDetail(fromV6)).sourceLabels).toEqual({ network: null, agents: [], agentsMore: 0 });
    expect((await s.incidentDetail(fromUnknown)).sourceLabels).toBeNull();

    // The token's own incident list carries the same labels.
    for (const [tokenId, ids] of [
      [token, [fromScanner, fromCorp, fromMapped, fromV6]],
      [agentToken, [fromUnknown]],
    ] as const) {
      const res = await s.call("GET", `/api/v1/tokens/${tokenId}/incidents`);
      expect(res.statusCode, res.body).toBe(200);
      const rows = new Map((res.json() as { id: string; sourceLabels: SourceLabels | null }[]).map((r) => [r.id, r.sourceLabels]));
      expect(rows.size).toBe(ids.length);
      for (const id of ids) expect(rows.get(id), id).toEqual(list.get(id)?.sourceLabels);
    }

    // Labels are read, not stored: an edit shows on the incidents at once.
    await s.call("PATCH", `/api/v1/known-networks/${scanners.id}`, { label: "red team" });
    expect((await s.incidentDetail(fromScanner)).sourceLabels?.network?.label).toBe("red team");
    await s.call("DELETE", `/api/v1/known-networks/${scanners.id}`);
    expect((await s.incidentDetail(fromScanner)).sourceLabels?.network?.label).toBe("corp");
  });

  it("names the agents whose last heartbeat came from the source: five by hostname, and how many more", async () => {
    const s = await setup();
    const names = ["host-g", "host-c", "host-a", "host-f", "host-b", "host-e", "host-d"];
    const seen = new Date(T0).toISOString();
    const behindNat: { id: string; hostname: string; lastSeenAt: string }[] = [];
    for (const hostname of names) {
      const fx = await agentFixture(s.app, { hostname, admin: s.admin });
      expect((await s.heartbeat(fx.agentId, fx.agentKey, { remoteAddress: "192.0.2.50" })).statusCode).toBe(200);
      behindNat.push({ id: fx.agentId, hostname, lastSeenAt: seen });
    }
    const solo = await agentFixture(s.app, { hostname: "solo", admin: s.admin });
    expect((await s.heartbeat(solo.agentId, solo.agentKey, { remoteAddress: "192.0.2.60" })).statusCode).toBe(200);
    await s.createNetwork({ cidr: "192.0.2.0/24", label: "lab" });

    const token = await s.webBug();
    const fromNat = await s.hit(token, "192.0.2.50");
    const fromSolo = await s.hit(token, "::ffff:192.0.2.60");
    const fromOther = await s.hit(token, "192.0.2.61");

    const sorted = [...behindNat].sort((a, b) => (a.hostname < b.hostname ? -1 : 1));
    const nat = (await s.incidentDetail(fromNat)).sourceLabels;
    expect(nat?.agents).toEqual(sorted.slice(0, 5));
    expect(nat?.agentsMore).toBe(2);
    expect(nat?.network?.label).toBe("lab");
    expect((await s.incidentList()).get(fromNat)?.sourceLabels).toEqual(nat);
    expect((await s.incidentDetail(fromSolo)).sourceLabels?.agents).toEqual([{ id: solo.agentId, hostname: "solo", lastSeenAt: seen }]);
    expect((await s.incidentDetail(fromSolo)).sourceLabels?.agentsMore).toBe(0);
    expect((await s.incidentDetail(fromOther)).sourceLabels?.agents).toEqual([]);

    // The agent moves: its next heartbeat's address is the one that counts.
    expect((await s.heartbeat(solo.agentId, solo.agentKey, { remoteAddress: "192.0.2.61" })).statusCode).toBe(200);
    expect((await s.incidentDetail(fromSolo)).sourceLabels?.agents).toEqual([]);
    expect((await s.incidentDetail(fromOther)).sourceLabels?.agents).toEqual([{ id: solo.agentId, hostname: "solo", lastSeenAt: seen }]);
  });

  it("names an agent only while its last heartbeat is at most 7 days old, with that heartbeat's time", async () => {
    const s = await setup();
    const DAY = 86_400_000;
    const fx = await agentFixture(s.app, { hostname: "lab-host", admin: s.admin });
    expect((await s.heartbeat(fx.agentId, fx.agentKey, { remoteAddress: "192.0.2.70" })).statusCode).toBe(200);
    const token = await s.webBug();
    const id = await s.hit(token, "192.0.2.70");
    const named = [{ id: fx.agentId, hostname: "lab-host", lastSeenAt: new Date(T0).toISOString() }];

    s.clock.t = T0 + 7 * DAY;
    expect((await s.incidentDetail(id)).sourceLabels).toEqual({ network: null, agents: named, agentsMore: 0 });
    expect((await s.incidentList()).get(id)?.sourceLabels?.agents).toEqual(named);

    s.clock.t = T0 + 7 * DAY + 1;
    expect((await s.incidentDetail(id)).sourceLabels).toEqual({ network: null, agents: [], agentsMore: 0 });
    expect((await s.incidentList()).get(id)?.sourceLabels?.agents).toEqual([]);
    const own = (await s.call("GET", `/api/v1/tokens/${token}/incidents`)).json() as { sourceLabels: SourceLabels | null }[];
    expect(own[0]?.sourceLabels?.agents).toEqual([]);

    // A new heartbeat names it again, with its new time.
    expect((await s.heartbeat(fx.agentId, fx.agentKey, { remoteAddress: "192.0.2.70" })).statusCode).toBe(200);
    expect((await s.incidentDetail(id)).sourceLabels?.agents).toEqual([
      { id: fx.agentId, hostname: "lab-host", lastSeenAt: new Date(T0 + 7 * DAY + 1).toISOString() },
    ]);

    // The stale ones do not count among the "more" either.
    const others: string[] = [];
    for (let i = 0; i < 6; i++) {
      const o = await agentFixture(s.app, { hostname: `old-${i}`, admin: s.admin });
      expect((await s.heartbeat(o.agentId, o.agentKey, { remoteAddress: "192.0.2.70" })).statusCode).toBe(200);
      others.push(o.agentId);
    }
    expect((await s.incidentDetail(id)).sourceLabels?.agentsMore).toBe(2);
    s.clock.t = T0 + 14 * DAY + 2;
    expect((await s.incidentDetail(id)).sourceLabels).toMatchObject({ agents: [], agentsMore: 0 });
  });

  it("never changes a severity: a medium hit from a labelled network stays medium and alerts as before", async () => {
    const s = await setup();
    const channel = await s.call("POST", "/api/v1/alert-channels", {
      kind: "webhook",
      label: "hook",
      config: { url: "https://hook.example.test/in" },
    });
    expect(channel.statusCode, channel.body).toBe(201);
    await s.createNetwork({ cidr: "198.51.100.0/24", label: "scanners" });
    const labelled = await s.webBug();
    const plain = await s.webBug();
    const fromLabelled = await s.hit(labelled, "198.51.100.7");
    const fromPlain = await s.hit(plain, "203.0.113.9");

    for (const [id, label] of [
      [fromLabelled, "scanners"],
      [fromPlain, null],
    ] as const) {
      const d = await s.incidentDetail(id);
      expect(d.severity).toBe("medium");
      expect(d.sourceLabels?.network?.label ?? null).toBe(label);
      const raised = s.db.select({ severity: alerts.severity, id: alerts.id }).from(alerts).where(eq(alerts.incidentId, id)).all();
      expect(raised).toEqual([{ severity: "medium", id: expect.any(String) as unknown as string }]);
      const deliveries = s.db
        .select({ id: alertDeliveries.id })
        .from(alertDeliveries)
        .where(eq(alertDeliveries.alertId, raised[0]?.id ?? ""))
        .all();
      expect(deliveries).toHaveLength(1);
      // Nothing about the label reaches the alert.
      const payload = s.db.select({ payload: alerts.payload }).from(alerts).where(eq(alerts.incidentId, id)).get();
      expect(JSON.stringify(payload)).not.toContain("scanners");
    }
  });

  it("skips a damaged stored network, says so once in the log, and still answers", async () => {
    const s = await setup();
    const damaged = await s.createNetwork({ cidr: "10.0.0.0/8", label: "damaged" });
    await s.createNetwork({ cidr: "10.20.0.0/16", label: "scanners" });
    s.raw.prepare("UPDATE known_networks SET cidr = ? WHERE id = ?").run("10.1.2.3/8", damaged.id);
    const token = await s.webBug();
    const fromCorp = await s.hit(token, "10.9.9.9");
    const fromScanner = await s.hit(token, "10.20.1.5");

    for (let i = 0; i < 3; i++) {
      const list = await s.incidentList();
      expect(list.get(fromCorp)?.sourceLabels).toEqual({ network: null, agents: [], agentsMore: 0 });
      expect(list.get(fromScanner)?.sourceLabels?.network?.label).toBe("scanners");
      expect((await s.incidentDetail(fromCorp)).sourceLabels?.network).toBeNull();
    }
    // The list of networks shows the row as stored, so it can be fixed or removed.
    expect((await s.listNetworks()).find((n) => n.id === damaged.id)?.cidr).toBe("10.1.2.3/8");
    const said = s.logLines.filter((l) => l.includes(damaged.id));
    expect(said).toHaveLength(1);
    expect(said[0]).toContain("known network");
    expect((await s.call("DELETE", `/api/v1/known-networks/${damaged.id}`)).statusCode).toBe(200);
  });
});
