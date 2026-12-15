/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHmac, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import dgram from "node:dgram";
import { Writable } from "node:stream";
import nodemailer from "nodemailer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { eq } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import type Database from "better-sqlite3";
import {
  breadcrumbSchema,
  incidentSchema,
  suggestBreadcrumbPath,
  type BreadcrumbKind,
  type IncidentBreadcrumb,
} from "@f0/deception-shared";
import { createDb, migrate, type Db } from "./db/index.js";
import { alerts, auditLog, incidents } from "./db/schema.js";
import { buildServer } from "./server.js";
import { agentFixture, agentEvent, bearer, makeKey, putSensors, type AgentFixture } from "./test-helpers.js";
import { attributionDeps, MAX_NTLM_CANDIDATES } from "./breadcrumbs/attribute.js";
import { loadBreadcrumbKey, passwordHmac, type BreadcrumbKey } from "./breadcrumbs/keys.js";
import { insertBreadcrumb } from "./breadcrumbs/store.js";
import { ntowfV2, verifyNtlmResponse, type HashcatCapture } from "./ntlm-verify.js";
import { renderText } from "./alerts/email.js";
import { syslogSender } from "./alerts/syslog.js";
import { elasticsearchSender, lokiSender } from "./alerts/siem.js";
import { webhookSender } from "./alerts/webhook.js";
import type { AlertPayload, AlertSender } from "./alerts/types.js";
import type { Sealer } from "./sealing.js";
import { breadcrumbAlertedQuery, breadcrumbAlertedRecently, type AlertPipeline } from "./alerts/pipeline.js";

// Attribution at ingest (Task 10): a credential captured by an agent's
// honeypot is linked to the breadcrumb that carried it, through POST
// /api/v1/incidents. The store's side is in breadcrumbs/attribute.test.ts.

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_OPEN_MODE",
  "F0_ENROLLMENT_TOKEN",
  "F0_MASTER_KEY",
  "F0_MASTER_KEY_OLD",
  "F0_MASTER_KEY_FILE",
  "F0_AGENT_RELEASE_DIR",
  "F0_MAX_ALERTS_PER_MINUTE",
  "F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const masterKey = () => randomBytes(32).toString("base64");

const open: FastifyInstance[] = [];
const dirs: string[] = [];

beforeEach(() => {
  for (const v of ENV) delete process.env[v];
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_MASTER_KEY = masterKey();
});

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  for (const k of Object.keys(attributionDeps) as (keyof typeof attributionDeps)[]) delete attributionDeps[k];
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const HOST_WRITES_OK = { state: "ok", entries: 0 };

interface Stack {
  app: FastifyInstance;
  db: Db;
  sealer: Sealer;
  log: () => string;
  admin: Record<string, string>;
  /** ws01: plants the breadcrumbs. */
  a: AgentFixture;
  /** srv02: the honeypots (ssh; smb with a share; smb without). */
  b: AgentFixture;
  bSsh: string;
  bSmb: string;
  bSmbNoShare: string;
  bRdp: string;
  /** What the webhook channel was sent (when the worker ticks). */
  sent: AlertPayload[];
  pipeline: AlertPipeline;
  /** The server's clock: Date.now() plus `clock.offset` milliseconds. */
  clock: { offset: number };
}

async function heartbeat(app: FastifyInstance, agent: AgentFixture): Promise<void> {
  const res = await app.inject({
    method: "POST",
    url: "/api/v1/agent/heartbeat",
    headers: bearer(agent.agentKey),
    payload: { agent_id: agent.agentId, host_writes: HOST_WRITES_OK },
  });
  expect(res.statusCode, res.body).toBe(200);
}

async function sensorsOf(app: FastifyInstance, admin: Record<string, string>, agentId: string) {
  const res = await app.inject({ method: "GET", url: "/api/v1/agents", headers: admin });
  const agent = (res.json() as { id: string; sensors: { kind: string; config: Record<string, unknown> }[] }[]).find((x) => x.id === agentId);
  return agent?.sensors ?? [];
}

async function saveSensors(app: FastifyInstance, admin: Record<string, string>, agentId: string, sensors: unknown[]): Promise<string[]> {
  const res = await putSensors(app, admin, agentId, sensors);
  expect(res.statusCode, res.body).toBe(200);
  return (await sensorsOf(app, admin, agentId)).map((s) => s.config["token_id"] as string);
}

async function setup(opts: { dbPath?: string } = {}): Promise<Stack> {
  let text = "";
  const logStream = new Writable({
    write(chunk, _enc, cb) {
      text += String(chunk);
      cb();
    },
  });
  const sent: AlertPayload[] = [];
  const recorder: AlertSender = {
    async send(_config, alert) {
      sent.push(alert);
    },
  };
  const clock = { offset: 0 };
  const built = buildServer({
    dbPath: opts.dbPath ?? ":memory:",
    logStream,
    senders: { webhook: recorder },
    now: () => Date.now() + clock.offset,
  });
  open.push(built.app);
  await built.app.ready();
  const admin = bearer(ADMIN);
  const channel = await built.app.inject({
    method: "POST",
    url: "/api/v1/alert-channels",
    headers: admin,
    payload: { kind: "webhook", label: "receiver", config: { url: "http://127.0.0.1:9/hook" } },
  });
  expect(channel.statusCode, channel.body).toBe(201);
  const a = await agentFixture(built.app, { hostname: "ws01", admin });
  const b = await agentFixture(built.app, { hostname: "srv02", admin });
  await heartbeat(built.app, a);
  const [bSsh, bSmb, bSmbNoShare, bRdp] = await saveSensors(built.app, admin, b.agentId, [
    { kind: "ssh", enabled: true, config: {} },
    { kind: "smb", enabled: true, config: { share: "files", port: 445, domain: "CORP" } },
    { kind: "smb", enabled: true, config: { port: 4450 } },
    { kind: "rdp", enabled: true, config: {} },
  ]);
  return {
    app: built.app,
    db: built.db,
    sealer: built.sealer,
    log: () => text,
    admin,
    a,
    b,
    bSsh: bSsh!,
    bSmb: bSmb!,
    bSmbNoShare: bSmbNoShare!,
    bRdp: bRdp!,
    sent,
    pipeline: built.pipeline,
    clock,
  };
}

/** Another enrolled agent with one ssh honeypot of its own. */
async function honeypotAgent(s: Stack, hostname: string): Promise<{ agent: AgentFixture; ssh: string }> {
  const agent = await agentFixture(s.app, { hostname, admin: s.admin });
  const [ssh] = await saveSensors(s.app, s.admin, agent.agentId, [{ kind: "ssh", enabled: true, config: {} }]);
  return { agent, ssh: ssh! };
}

let pathSeq = 0;
/**
 * Plant a breadcrumb on A (or `on`) for a target and reveal its password,
 * as an analyst would; the password exists only at run time.
 */
async function plant(
  s: Stack,
  opts: { kind?: BreadcrumbKind; target: { agentId: string; tokenId: string }; username?: string; on?: AgentFixture },
): Promise<{ id: string; username: string; password: string }> {
  pathSeq += 1;
  const kind = opts.kind ?? "credentials_note";
  const path = suggestBreadcrumbPath("unix", kind, pathSeq).replace("<user>", `user${pathSeq}`);
  const res = await s.app.inject({
    method: "POST",
    url: `/api/v1/agents/${(opts.on ?? s.a).agentId}/breadcrumbs`,
    headers: s.admin,
    payload: { kind, path, target: opts.target, ...(opts.username ? { username: opts.username } : {}) },
  });
  expect(res.statusCode, res.body).toBe(201);
  const row = breadcrumbSchema.parse(res.json());
  const revealed = await s.app.inject({
    method: "POST",
    url: `/api/v1/breadcrumbs/${row.id}/reveal`,
    headers: bearer(makeKey(s.db, "analyst").key),
  });
  expect(revealed.statusCode, revealed.body).toBe(200);
  return { id: row.id, username: row.username, password: (revealed.json() as { password: string }).password };
}

const sshAttempt = (user: string, password: unknown) => ({ event: "credential_attempt", user, password, auth: "password" });
const smbAttempt = (user: string, line: string, domain = "WORKGROUP") => ({
  sensor: "smb",
  event: "ntlm_credentials",
  username: user,
  domain,
  host: "kali",
  hashcat: line,
});

let eventSeq = 0;
const freshEventId = () => `${Date.now().toString(36)}${(eventSeq++).toString(36).padStart(8, "0")}${randomBytes(4).toString("hex")}`;

function report(
  agent: AgentFixture,
  tokenId: string,
  detail: Record<string, unknown>,
  opts: { eventId?: string; ip?: string; severity?: string } = {},
): Promise<LightMyRequestResponse> {
  return agent.report({
    tokenId,
    severity: opts.severity ?? "high",
    ...(opts.eventId ? { eventId: opts.eventId } : {}),
    event: agentEvent(tokenId, detail, new Date().toISOString(), opts.ip ?? "203.0.113.9"),
  });
}

async function reported(agent: AgentFixture, tokenId: string, detail: Record<string, unknown>, opts: { ip?: string } = {}): Promise<string> {
  const res = await report(agent, tokenId, detail, opts);
  expect(res.statusCode, res.body).toBe(201);
  return (res.json() as { id: string }).id;
}

/**
 * An incident as GET /incidents/:id answers it, read with the shared
 * incidentSchema (an agent's event and the link included).
 */
interface Read {
  id: string;
  tokenId: string;
  severity: string;
  throttled: boolean;
  event: Record<string, unknown>;
  breadcrumb: IncidentBreadcrumb | null;
}
function readIncident(body: unknown): Read {
  const raw = body as Read;
  const parsed = incidentSchema.parse(body);
  return { ...raw, breadcrumb: parsed.breadcrumb ?? null };
}
async function incident(s: Stack, id: string, headers: Record<string, string> = s.admin): Promise<Read> {
  const res = await s.app.inject({ method: "GET", url: `/api/v1/incidents/${id}`, headers });
  expect(res.statusCode, res.body).toBe(200);
  return readIncident(res.json());
}

const alertsOf = (db: Db, incidentId: string) =>
  db.select().from(alerts).where(eq(alerts.incidentId, incidentId)).all().map((r) => r.payload as AlertPayload);

/** A well-formed link, for rows written by hand. */
const LINK_SAMPLE: IncidentBreadcrumb = {
  id: "brc_sample0000000000",
  kind: "ssh_config",
  plantedOn: { agentId: "agt_sample", hostname: "ws09" },
  match: "password",
  proof: "password",
  confidence: "confirmed",
  ambiguous: false,
  state: "planted",
  onTarget: true,
};

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

/** An NTLMv2 line as the agent writes it: a random challenge and blob, the proof from ntowfV2. */
function v2Line(phrase: string, user: string, domain = "WORKGROUP", challenge = randomBytes(8)): string {
  const blob = Buffer.concat([Buffer.from("0101000000000000", "hex"), randomBytes(40)]);
  const proof = createHmac("md5", ntowfV2(phrase, user, domain)).update(challenge).update(blob).digest();
  return `${user}::${domain}:${hex(challenge)}:${hex(proof)}:${hex(blob)}`;
}

const wrong = () => `Wrong-${randomBytes(12).toString("hex")}`;

/** Counting deps for the route (attributionDeps), the real work underneath. */
function countWork() {
  const n = { hmac: 0, verify: 0 };
  attributionDeps.hmac = (key: BreadcrumbKey, password: string) => {
    n.hmac += 1;
    return passwordHmac(key, password);
  };
  attributionDeps.verify = (c: HashcatCapture, password: string) => {
    n.verify += 1;
    return verifyNtlmResponse(c, password);
  };
  return n;
}

/** The datagram the syslog sender writes; no socket is opened. */
async function syslogMessage(alert: AlertPayload): Promise<string> {
  let out = "";
  vi.spyOn(dgram, "createSocket").mockReturnValue({
    send: (buf: Buffer, _p: number, _h: string, cb: (e: Error | null) => void) => {
      out = buf.toString("utf8");
      cb(null);
    },
    close: () => {},
  } as unknown as dgram.Socket);
  await syslogSender.send({ host: "127.0.0.1" }, alert);
  return out;
}

async function emailText(alert: AlertPayload): Promise<string> {
  let text = "";
  vi.spyOn(nodemailer, "createTransport").mockReturnValue({
    sendMail: async (m: { text: string }) => {
      text = m.text;
    },
  } as never);
  const { emailSender } = await import("./alerts/email.js");
  await emailSender.send({ smtp_host: "x", from: "a@x", to: "b@x" }, alert);
  return text;
}

/** The body a fetch-based sender posts; no connection is made. */
async function posted(send: (a: AlertPayload) => Promise<void>, alert: AlertPayload): Promise<string> {
  let body = "";
  vi.stubGlobal("fetch", async (_u: string, init: { body: string | Buffer }) => {
    body = String(init.body);
    return new Response("{}", { status: 200 });
  });
  await send(alert);
  vi.unstubAllGlobals();
  return body;
}

function expectLink(b: IncidentBreadcrumb | null | undefined, want: Partial<IncidentBreadcrumb>): IncidentBreadcrumb {
  expect(b).toBeTruthy();
  expect(b).toMatchObject(want);
  return b!;
}

describe("attribution at ingest", () => {
  it("an SSH password from a breadcrumb: critical, names the breadcrumb and host A; the alert says so", async () => {
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const id = await reported(s.b, s.bSsh, sshAttempt(crumb.username, crumb.password));
    const inc = await incident(s, id);
    const want: IncidentBreadcrumb = {
      id: crumb.id,
      kind: "ssh_config",
      plantedOn: { agentId: s.a.agentId, hostname: "ws01" },
      match: "password",
      proof: "password",
      confidence: "confirmed",
      ambiguous: false,
      state: "pending",
      onTarget: true,
    };
    expect(inc.severity).toBe("critical");
    expect(inc.breadcrumb).toEqual(want);
    // The list says so too, without a second request.
    const listed = await s.app.inject({ method: "GET", url: "/api/v1/incidents", headers: s.admin });
    expect((listed.json() as Read[]).find((i) => i.id === id)?.breadcrumb).toEqual(want);
    const perToken = await s.app.inject({ method: "GET", url: `/api/v1/tokens/${s.bSsh}/incidents`, headers: s.admin });
    expect((perToken.json() as Read[]).find((i) => i.id === id)?.breadcrumb).toEqual(want);

    const [payload, ...more] = alertsOf(s.db, id);
    expect(more).toEqual([]);
    expect(payload?.severity).toBe("critical");
    expect(payload?.breadcrumb).toEqual(want);
    const alert = payload!;
    const line = `Credential from breadcrumb ssh_config ${crumb.id} planted on ws01 (${s.a.agentId}); the password matched; breadcrumb pending`;
    expect(renderText(alert)).toContain(line);
    expect(await emailText(alert)).toContain("planted on ws01");
    const syslog = await syslogMessage(alert);
    expect(syslog).toContain(line);
    expect(syslog).toContain(`breadcrumb_id="${crumb.id}" breadcrumb_match="password"`);
    const lokiBody = await posted((x) => lokiSender.send({ url: "http://loki" }, x), alert);
    expect(lokiBody).toContain("planted on ws01");
    const esBody = JSON.parse(await posted((x) => elasticsearchSender.send({ url: "http://es" }, x), alert)) as Record<string, unknown>;
    expect(esBody["breadcrumb"]).toEqual(want);
    expect(String(esBody["message"])).toContain("planted on ws01");
    const hook = JSON.parse(await posted((x) => webhookSender.send({ url: "http://hook" }, x), alert)) as Record<string, unknown>;
    expect(hook["breadcrumb"]).toEqual(want);
    for (const out of [renderText(alert), syslog, lokiBody, JSON.stringify(esBody), JSON.stringify(hook)]) {
      expect(out).not.toContain(crumb.password);
    }
  });

  it("the same password on another honeypot still names the breadcrumb, off its target", async () => {
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const c = await honeypotAgent(s, "files01");
    // Another user name too: the password is the proof, the name is not asked.
    const inc = await incident(s, await reported(c.agent, c.ssh, sshAttempt("root", crumb.password)));
    expect(inc.severity).toBe("critical");
    expectLink(inc.breadcrumb, { id: crumb.id, match: "password", onTarget: false, plantedOn: { agentId: s.a.agentId, hostname: "ws01" } });
    expect(renderText(alertsOf(s.db, inc.id)[0]!)).toContain("; used on another honeypot than its target");
  });

  it("a verified NTLMv2 response is a password match", async () => {
    const s = await setup();
    const crumb = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_files" });
    const work = countWork();
    // The client upper-cases the name as it likes; the fold finds the breadcrumb.
    const inc = await incident(s, await reported(s.b, s.bSmb, smbAttempt("SVC_Files", v2Line(crumb.password, "SVC_Files"))));
    expect(inc.severity).toBe("critical");
    expectLink(inc.breadcrumb, { id: crumb.id, match: "password", proof: "ntlm", confidence: "confirmed", onTarget: true });
    expect(work).toEqual({ hmac: 0, verify: MAX_NTLM_CANDIDATES });
    expect(renderText(alertsOf(s.db, inc.id)[0]!)).toContain("; the password matched (NTLM response)");
  });

  it("an NTLM response that does not verify is a likely link on the target only", async () => {
    const s = await setup();
    const crumb = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_files" });
    const onTarget = await incident(s, await reported(s.b, s.bSmb, smbAttempt("svc_files", v2Line(wrong(), "svc_files"))));
    expect(onTarget.severity).toBe("high");
    expectLink(onTarget.breadcrumb, { id: crumb.id, match: "username", proof: "username", confidence: "likely", ambiguous: false, onTarget: true });
    const said = renderText(alertsOf(s.db, onTarget.id)[0]!);
    expect(said).toContain(`The user name of breadcrumb credentials_note ${crumb.id} (planted on ws01, ${s.a.agentId}) was tried; the password did not match the planted one`);
    expect(said).not.toContain("Credential from breadcrumb");
    const elsewhere = await incident(s, await reported(s.b, s.bSmbNoShare, smbAttempt("svc_files", v2Line(wrong(), "svc_files"))));
    expect(elsewhere.severity).toBe("high");
    expect(elsewhere.breadcrumb).toBeNull();
  });

  it("two breadcrumbs with one user name on different targets: the target decides", async () => {
    const s = await setup();
    const one = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_ops" });
    const two = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmbNoShare }, username: "svc_ops" });
    const first = await incident(s, await reported(s.b, s.bSmb, smbAttempt("svc_ops", v2Line(wrong(), "svc_ops"))));
    const second = await incident(s, await reported(s.b, s.bSmbNoShare, smbAttempt("svc_ops", v2Line(wrong(), "svc_ops"))));
    expectLink(first.breadcrumb, { id: one.id, match: "username" });
    expectLink(second.breadcrumb, { id: two.id, match: "username" });
    // And the password proof: each password names its own breadcrumb, wherever used.
    const crossed = await incident(s, await reported(s.b, s.bSmb, smbAttempt("svc_ops", v2Line(two.password, "svc_ops"))));
    expectLink(crossed.breadcrumb, { id: two.id, match: "password", proof: "ntlm", onTarget: false });
  });

  it("a user name an older abandoned breadcrumb also held is a likely link, said to be ambiguous", async () => {
    const s = await setup();
    const old = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_ops" });
    const retired = await s.app.inject({ method: "POST", url: `/api/v1/breadcrumbs/${old.id}/retire`, headers: s.admin });
    expect(retired.statusCode, retired.body).toBe(200);
    // The agent left the file (it was changed); the operator gives up on it.
    const removal = (
      (await s.app.inject({
        method: "POST",
        url: "/api/v1/agent/heartbeat",
        headers: bearer(s.a.agentKey),
        payload: { agent_id: s.a.agentId, host_writes: HOST_WRITES_OK },
      })).json() as { removals: { id: string }[] }
    ).removals[0];
    expect(removal).toBeTruthy();
    const settled = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(s.a.agentKey),
      payload: { agent_id: s.a.agentId, host_writes: HOST_WRITES_OK, removal_results: [{ id: removal!.id, outcome: "changed", error: "changed" }] },
    });
    expect(settled.statusCode, settled.body).toBe(200);
    const abandon = await s.app.inject({ method: "POST", url: `/api/v1/breadcrumbs/${old.id}/abandon`, headers: s.admin });
    expect(abandon.statusCode, abandon.body).toBe(200);
    const fresh = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_ops" });

    const byName = await incident(s, await reported(s.b, s.bSmb, smbAttempt("svc_ops", v2Line(wrong(), "svc_ops"))));
    expectLink(byName.breadcrumb, { id: fresh.id, match: "username", ambiguous: true, state: "pending" });
    expect(renderText(alertsOf(s.db, byName.id)[0]!)).toContain("more than one breadcrumb had that user name on this target");
    // The abandoned one's password, still in its file on ws01, names it alone.
    const proved = await incident(s, await reported(s.b, s.bSmb, smbAttempt("svc_ops", v2Line(old.password, "svc_ops"))));
    expectLink(proved.breadcrumb, { id: old.id, match: "password", ambiguous: false, state: "abandoned" });
    expect(proved.severity).toBe("critical");
  });

  it("verifies at most 16 candidates", async () => {
    const s = await setup();
    // 17 breadcrumbs sharing a user name on 17 targets, stored directly
    // (the route plants one per target sensor; the store is the same).
    const key = loadBreadcrumbKey(s.db, Buffer.from(process.env.F0_MASTER_KEY!, "base64"), new Date());
    for (let i = 0; i < 17; i++) {
      const pw = `Pw-${randomBytes(12).toString("hex")}`;
      insertBreadcrumb(s.db, s.sealer, key, {
        agentId: s.a.agentId,
        hostname: "ws01",
        platform: "unix",
        kind: "credentials_note",
        path: `/home/alice/notes/n${i}.txt`,
        tokenId: `reftoken${i}`,
        targetAgentId: s.b.agentId,
        targetTokenId: i === 0 ? s.bSmb : `elsewhere${i}`,
        targetKind: "smb",
        targetHost: "srv02",
        targetPort: 445,
        targetShare: "files",
        username: "shared",
        domain: null,
        seed: randomBytes(16).toString("hex"),
      }, new Date(), () => pw);
    }
    const work = countWork();
    const inc = await incident(s, await reported(s.b, s.bSmb, smbAttempt("shared", v2Line(wrong(), "shared"))));
    expect(work.verify).toBe(MAX_NTLM_CANDIDATES);
    expectLink(inc.breadcrumb, { match: "username", onTarget: true });
  });

  it("one HMAC and at most 16 verifications per incident", async () => {
    const s = await setup();
    const crumb = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_files" });
    const work = countWork();
    // Both fields, neither the breadcrumb's: one HMAC, then the NTLM check.
    const both = await reported(s.b, s.bSmb, { ...smbAttempt("svc_files", v2Line(wrong(), "svc_files")), password: wrong() });
    expect(work).toEqual({ hmac: 1, verify: MAX_NTLM_CANDIDATES });
    expectLink((await incident(s, both)).breadcrumb, { id: crumb.id, match: "username" });
    // A password sent as an array is one secret (its JSON text): one HMAC.
    work.hmac = 0;
    work.verify = 0;
    const arr = await reported(s.b, s.bSsh, sshAttempt("x", [wrong(), wrong(), wrong()]));
    expect(work).toEqual({ hmac: 1, verify: 0 });
    expect((await incident(s, arr)).breadcrumb).toBeNull();
  });

  it("the 601st report in a minute from one agent does no attribution work", async () => {
    const s = await setup();
    const work = countWork();
    const answers: number[] = [];
    for (let i = 0; i < 600; i++) answers.push((await report(s.b, s.bSsh, sshAttempt("root", wrong()))).statusCode);
    expect(answers.every((c) => c === 201)).toBe(true);
    expect(work.hmac).toBe(600);
    const over = await report(s.b, s.bSsh, sshAttempt("root", wrong()));
    expect(over.statusCode).toBe(429);
    expect(work).toEqual({ hmac: 600, verify: 0 });
  }, 60_000);

  it("one HMAC for a password incident, whatever was sent before", async () => {
    const s = await setup();
    await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    // 1,000 reports: B's 500 and, on the same token, a second agent's 500
    // (the route's limit is 600 a minute per agent).
    const c = await agentFixture(s.app, { hostname: "files01", admin: s.admin });
    await c.assign(s.bSsh);
    const work = countWork();
    const started = performance.now();
    for (let i = 0; i < 1000; i++) {
      const res = await report(i % 2 === 0 ? s.b : c, s.bSsh, sshAttempt(`user${i}`, wrong()));
      expect(res.statusCode).toBe(201);
    }
    const perReportMs = (performance.now() - started) / 1000;
    expect(work).toEqual({ hmac: 1000, verify: 0 });
    const linked = s.db.select({ b: incidents.breadcrumb }).from(incidents).all().filter((r) => r.b !== null);
    expect(linked).toEqual([]);
    // The whole request, attribution included, in-process: well under 10 ms.
    expect(perReportMs).toBeLessThan(10);
  }, 60_000);

  it("a password planted before a rotation still matches", async () => {
    const dir = mkdtempSync(join(tmpdir(), "f0-attribution-"));
    dirs.push(dir);
    const dbPath = join(dir, "api.db");
    const first = masterKey();
    process.env.F0_MASTER_KEY = first;
    const s1 = await setup({ dbPath });
    const crumb = await plant(s1, { kind: "ssh_config", target: { agentId: s1.b.agentId, tokenId: s1.bSsh } });
    await s1.app.close();
    open.splice(open.indexOf(s1.app), 1);
    (s1.db as unknown as { $client: Database.Database }).$client.close();

    process.env.F0_MASTER_KEY = masterKey();
    process.env.F0_MASTER_KEY_OLD = first;
    const built = buildServer({ dbPath });
    open.push(built.app);
    await built.app.ready();
    const b = { ...s1.b, report: (body: Parameters<AgentFixture["report"]>[0]) =>
      built.app.inject({ method: "POST", url: "/api/v1/incidents", headers: s1.b.headers, payload: body }) };
    const res = await report(b as AgentFixture, s1.bSsh, sshAttempt(crumb.username, crumb.password));
    expect(res.statusCode, res.body).toBe(201);
    const got = await built.app.inject({ method: "GET", url: `/api/v1/incidents/${(res.json() as { id: string }).id}`, headers: s1.admin });
    const inc = readIncident(got.json());
    expect(inc.severity).toBe("critical");
    expectLink(inc.breadcrumb, { id: crumb.id, match: "password" });
  });

  it("an orphaned breadcrumb still attributes", async () => {
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const del = await s.app.inject({ method: "DELETE", url: `/api/v1/agents/${s.a.agentId}`, headers: s.admin });
    expect(del.statusCode, del.body).toBe(200);
    const inc = await incident(s, await reported(s.b, s.bSsh, sshAttempt(crumb.username, crumb.password)));
    expect(inc.severity).toBe("critical");
    expectLink(inc.breadcrumb, { id: crumb.id, state: "orphaned", plantedOn: { agentId: s.a.agentId, hostname: "ws01" } });
    expect(renderText(alertsOf(s.db, inc.id)[0]!)).toContain("planted on ws01");
  });

  it("the link is a copy: it stays as it was when the breadcrumb is retired later", async () => {
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const id = await reported(s.b, s.bSsh, sshAttempt(crumb.username, crumb.password));
    const before = (await incident(s, id)).breadcrumb;
    const del = await s.app.inject({ method: "DELETE", url: `/api/v1/agents/${s.a.agentId}`, headers: s.admin });
    expect(del.statusCode).toBe(200);
    expect((await incident(s, id)).breadcrumb).toEqual(before);
  });

  it("a console key's incident is not attributed", async () => {
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const work = countWork();
    for (const headers of [bearer(makeKey(s.db, "operator").key), s.admin]) {
      const res = await s.app.inject({
        method: "POST",
        url: "/api/v1/incidents",
        headers,
        payload: { tokenId: s.bSsh, severity: "high", event: agentEvent(s.bSsh, sshAttempt(crumb.username, crumb.password)) },
      });
      // A honeypot token's rules match no event but an agent's: nothing is recorded.
      expect(res.statusCode, res.body).toBe(404);
    }
    expect(work).toEqual({ hmac: 0, verify: 0 });
    expect(s.db.select().from(incidents).all()).toEqual([]);
  });

  it("the password is nowhere in the incident, its alert, or the audit log", async () => {
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const smb = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_files" });
    const line = v2Line(smb.password, "svc_files");
    const ids = [
      await reported(s.b, s.bSsh, sshAttempt(crumb.username, crumb.password)),
      await reported(s.b, s.bSmb, smbAttempt("svc_files", line)),
    ];
    const key = loadBreadcrumbKey(s.db, Buffer.from(process.env.F0_MASTER_KEY!, "base64"), new Date());
    const forbidden = [crumb.password, smb.password, passwordHmac(key, crumb.password), passwordHmac(key, smb.password), line.split(":")[4]!];
    const client = (s.db as unknown as { $client: Database.Database }).$client;
    const tables = (client.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[])
      .map((t) => t.name)
      // The vault holds the captures (sealed); the store holds the breadcrumbs (sealed).
      .filter((n) => n !== "incident_secrets" && n !== "breadcrumbs");
    expect(tables).toEqual(expect.arrayContaining(["incidents", "alerts", "audit_log"]));
    const dump = tables.map((t) => JSON.stringify(client.prepare(`SELECT * FROM "${t}"`).all())).join("\n");
    const reads = [
      ...(await Promise.all(ids.map((id) => s.app.inject({ method: "GET", url: `/api/v1/incidents/${id}`, headers: s.admin })))),
      await s.app.inject({ method: "GET", url: "/api/v1/incidents", headers: s.admin }),
      await s.app.inject({ method: "GET", url: "/api/v1/audit", headers: s.admin }),
    ].map((r) => r.body);
    for (const text of [dump, s.log(), ...reads, ...ids.flatMap((id) => alertsOf(s.db, id).map((a) => renderText(a)))]) {
      for (const f of forbidden) expect(text).not.toContain(f);
    }
    expect(s.db.select().from(auditLog).all().filter((r) => r.action === "incident.create")).toEqual([]);
  });

  it("a repeated event answers 200 duplicate and attributes nothing twice", async () => {
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const work = countWork();
    const eventId = freshEventId();
    const first = await report(s.b, s.bSsh, sshAttempt(crumb.username, crumb.password), { eventId });
    expect(first.statusCode).toBe(201);
    const again = await report(s.b, s.bSsh, sshAttempt(crumb.username, crumb.password), { eventId });
    expect(again.statusCode).toBe(200);
    expect(again.json()).toMatchObject({ duplicate: true, id: (first.json() as { id: string }).id });
    expect(work.hmac).toBe(1);
    expect(s.db.select().from(incidents).all()).toHaveLength(1);
    expect(s.db.select().from(alerts).all()).toHaveLength(1);
  });
});

describe("the intruder and the insider", () => {
  it("an NTLM exchange captured elsewhere and replayed to the honeypot is no password match", async () => {
    const s = await setup();
    const crumb = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_files" });
    // A real response of the breadcrumb's password to another host's
    // challenge: the honeypot records its own challenge beside it.
    const elsewhere = v2Line(crumb.password, "svc_files").split(":");
    elsewhere[3] = hex(randomBytes(8));
    const inc = await incident(s, await reported(s.b, s.bSmb, smbAttempt("svc_files", elsewhere.join(":"))));
    expect(inc.severity).toBe("high");
    expectLink(inc.breadcrumb, { id: crumb.id, match: "username", confidence: "likely" });
  });

  it("a 4 KiB user name, a truncated line or a response type the verifier does not know: recorded, nothing verified", async () => {
    const s = await setup();
    const crumb = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_files" });
    const work = countWork();
    const huge = "u".repeat(4096);
    const long = await incident(s, await reported(s.b, s.bSmb, smbAttempt(huge, v2Line(crumb.password, huge))));
    expect(long.breadcrumb).toBeNull();
    expect(long.severity).toBe("high");
    const good = v2Line(crumb.password, "svc_files");
    const truncated = await incident(s, await reported(s.b, s.bSmb, smbAttempt("svc_files", good.slice(0, good.length / 2))));
    const parts = good.split(":");
    const unknown = await incident(s, await reported(s.b, s.bSmb, smbAttempt("svc_files", [parts[0], "", parts[2], "ab".repeat(20), parts[4], parts[5]].join(":"))));
    for (const inc of [truncated, unknown]) {
      // The name the client sent still links, on the target only, as likely.
      expectLink(inc.breadcrumb, { id: crumb.id, match: "username" });
      expect(inc.severity).toBe("high");
    }
    expect(work).toEqual({ hmac: 0, verify: 0 });
    // The captures are kept in the vault, as any other.
    expect((long.event as { captured?: unknown }).captured).toEqual([{ name: "hashcat", length: expect.any(Number) }]);
  });

  it("a spray of planted user names with wrong passwords: bounded work, one alert per breadcrumb, no audit row", async () => {
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const smb = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_files" });
    const auditBefore = s.db.select().from(auditLog).all().length;
    const work = countWork();
    const started = performance.now();
    const ids: string[] = [];
    for (let i = 0; i < 250; i++) {
      ids.push(await reported(s.b, s.bSsh, sshAttempt(crumb.username, wrong())));
      ids.push(await reported(s.b, s.bSmb, smbAttempt("svc_files", v2Line(wrong(), "svc_files"))));
    }
    const perReportMs = (performance.now() - started) / ids.length;
    expect(work).toEqual({ hmac: 250, verify: 250 * MAX_NTLM_CANDIDATES });
    // Every one is linked, likely, and none is raised.
    const rows = s.db.select().from(incidents).all();
    expect(rows.every((r) => r.breadcrumb !== null && r.breadcrumb.match === "username" && r.severity === "high")).toBe(true);
    // Alerts: each token's first, then the throttle; a digest later counts the rest.
    expect(s.db.select().from(alerts).all()).toHaveLength(2);
    expect(rows.filter((r) => !r.throttled)).toHaveLength(2);
    // Agents' reports are not audited one by one, and attribution adds none.
    expect(s.db.select().from(auditLog).all()).toHaveLength(auditBefore);
    expect(perReportMs).toBeLessThan(15);
  }, 60_000);

  it("only a password proof goes through the throttle; a likely link is the throttle's, and the digest counts it", async () => {
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const other = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    // A burst from one source: the first alerts, the rest are throttled.
    for (let i = 0; i < 20; i++) await reported(s.b, s.bSsh, sshAttempt(`guess${i}`, wrong()));
    expect(s.db.select().from(alerts).all()).toHaveLength(1);
    // A planted user name with a wrong password: linked, likely, and throttled
    // like any other hit (a blind spray of common names must not page anyone
    // with the planting host's name).
    const byName = await incident(s, await reported(s.b, s.bSsh, sshAttempt(crumb.username, wrong())));
    expectLink(byName.breadcrumb, { id: crumb.id, match: "username" });
    expect(byName.throttled).toBe(true);
    expect(alertsOf(s.db, byName.id)).toEqual([]);
    // The password: critical, through (the throttle lets a more severe hit escalate).
    const proved = await incident(s, await reported(s.b, s.bSsh, sshAttempt(crumb.username, crumb.password)));
    expect(proved.severity).toBe("critical");
    expect(proved.throttled).toBe(false);
    expect(alertsOf(s.db, proved.id)[0]?.breadcrumb).toMatchObject({ id: crumb.id, match: "password" });
    // The same breadcrumb's password again within the hour: the throttle's.
    const again = await incident(s, await reported(s.b, s.bSsh, sshAttempt(crumb.username, crumb.password)));
    expect(again.throttled).toBe(true);
    const last = await reported(s.b, s.bSsh, sshAttempt("guess-last", wrong()));
    // Another breadcrumb's password: a critical has alerted already, so only
    // the first-proof rule lets it through.
    const otherProved = await incident(s, await reported(s.b, s.bSsh, sshAttempt(other.username, other.password)));
    expect(otherProved.severity).toBe("critical");
    expect(otherProved.throttled).toBe(false);
    expect(s.db.select().from(alerts).all()).toHaveLength(3);
    // The digest: every throttled hit counted (the likely link and the
    // repeated proof included), and its last incident is the last one
    // suppressed, not the proof let through after it.
    s.pipeline.sweep(Date.now() + s.clock.offset + 2 * 3_600_000);
    const digests = s.db.select().from(alerts).all().filter((a) => a.kind === "digest").map((a) => a.payload as AlertPayload);
    expect(digests).toHaveLength(1);
    expect(digests[0]?.digest?.suppressedCount).toBe(19 + 1 + 1 + 1);
    expect(digests[0]?.incidentId).toBe(last);
    expect(digests[0]?.severity).toBe("critical");
  });

  it("the first-proof lookup: a password link alerted on this token within the hour, and nothing else", async () => {
    const s = await setup();
    const client = (s.db as unknown as { $client: Database.Database }).$client;
    const now = Date.now();
    const insert = client.prepare(
      "INSERT INTO incidents (id, token_id, severity, event, seen_at, received_at, throttled, breadcrumb, breadcrumb_id) VALUES (?, ?, ?, '{}', ?, ?, ?, ?, ?)",
    );
    const link = (match: "password" | "username") =>
      JSON.stringify({ id: "brc_x", match, proof: match, confidence: match === "password" ? "confirmed" : "likely" });
    let n = 0;
    const row = (o: { token?: string; throttled?: boolean; agoMs?: number; match?: "password" | "username"; crumb?: string }) => {
      const at = new Date(now - (o.agoMs ?? 60_000)).toISOString();
      insert.run(`inc_t${n++}`, o.token ?? s.bSsh, "critical", at, at, o.throttled ? 1 : 0, link(o.match ?? "password"), o.crumb ?? "brc_x");
    };
    const recent = () => s.db.transaction((tx) => breadcrumbAlertedRecently(tx, s.bSsh, "brc_x", now));
    expect(recent()).toBe(false);
    row({ throttled: true }); // throttled: not alerted
    row({ agoMs: 2 * 3_600_000 }); // alerted, but over an hour ago
    row({ token: s.bSmb }); // alerted, on another token
    row({ match: "username" }); // alerted, a likely link
    row({ crumb: "brc_y" }); // alerted, another breadcrumb
    expect(recent()).toBe(false);
    row({});
    expect(recent()).toBe(true);
  });

  it("the first-proof lookup reads its index, and stays fast with 100,000 linked incidents", async () => {
    const s = await setup();
    const client = (s.db as unknown as { $client: Database.Database }).$client;
    const now = Date.now();
    const insert = client.prepare(
      "INSERT INTO incidents (id, token_id, severity, event, seen_at, received_at, throttled, breadcrumb, breadcrumb_id) VALUES (?, ?, 'high', '{}', ?, ?, 1, ?, 'brc_spray')",
    );
    const linkJson = JSON.stringify({ id: "brc_spray", match: "username" });
    client.transaction(() => {
      for (let i = 0; i < 100_000; i++) {
        const at = new Date(now - i * 500).toISOString();
        insert.run(`inc_s${i}`, i % 2 === 0 ? s.bSsh : s.bSmb, at, at, linkJson);
      }
    })();
    const plan = s.db.transaction((tx) => {
      const q = breadcrumbAlertedQuery(tx, s.bSsh, "brc_spray", now).toSQL();
      return client.prepare(`EXPLAIN QUERY PLAN ${q.sql}`).all(...(q.params as unknown[])) as { detail: string }[];
    });
    const details = plan.map((p) => p.detail).join("\n");
    expect(details).toContain("USING INDEX incidents_breadcrumb_alerted_idx (breadcrumb_id=? AND token_id=? AND throttled=? AND received_at>?)");
    expect(details).not.toMatch(/\bSCAN\b/);
    const started = performance.now();
    for (let i = 0; i < 200; i++) s.db.transaction((tx) => breadcrumbAlertedRecently(tx, s.bSsh, "brc_spray", now));
    // Measured at a few microseconds; a scan of the 50,000 rows takes tens of milliseconds.
    expect((performance.now() - started) / 200).toBeLessThan(5);
  }, 60_000);

  it("a console key or the gateway, posting a planted credential on a token whose rules match, learns nothing", async () => {
    process.env.F0_INTERNAL_SECRET = "i".repeat(24);
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const smb = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_files" });
    const made = await s.app.inject({ method: "POST", url: "/api/v1/tokens", headers: s.admin, payload: { type: "web_bug", memo: "t", config: {} } });
    expect(made.statusCode, made.body).toBe(201);
    const bug = (made.json() as { id: string }).id;
    const work = countWork();
    const callers: [string, Record<string, string>][] = [
      ["operator key", bearer(makeKey(s.db, "operator").key)],
      ["admin token", s.admin],
      ["gateway", bearer("i".repeat(24))],
    ];
    for (const [who, headers] of callers) {
      for (const detail of [
        { event: "credential_attempt", user: crumb.username, password: crumb.password },
        smbAttempt("svc_files", v2Line(smb.password, "svc_files")),
        { event: "credential_attempt", user: crumb.username, password: wrong() },
      ]) {
        const res = await s.app.inject({
          method: "POST",
          url: "/api/v1/incidents",
          headers,
          payload: {
            tokenId: bug,
            eventId: freshEventId(),
            event: {
              kind: "http",
              tokenHint: bug,
              timestamp: new Date().toISOString(),
              sourceIp: "203.0.113.30",
              http: { method: "GET", path: `/${bug}/pixel.gif`, host: "t.example.com", headers: {} },
              detail,
            },
          },
        });
        expect(res.statusCode, `${who}: ${res.body}`).toBe(201);
        const inc = await incident(s, (res.json() as { id: string }).id);
        expect(inc.severity, who).toBe("medium");
        expect(inc.breadcrumb, who).toBeNull();
        expect(alertsOf(s.db, inc.id)[0]?.breadcrumb, who).toBeUndefined();
      }
    }
    expect(work).toEqual({ hmac: 0, verify: 0 });
  });

  it("a user name link says what the password check did: no match, nothing captured, or could not check", async () => {
    const s = await setup();
    const client = (s.db as unknown as { $client: Database.Database }).$client;
    const unusable = (id: string) => client.prepare("UPDATE breadcrumbs SET password_unusable = 'hmac_mismatch' WHERE id = ?").run(id);
    const ssh = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const sshMarked = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const smb = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_files" });
    const smbMarked = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_two" });
    const smbSealed = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_three" });
    unusable(sshMarked.id);
    unusable(smbMarked.id);
    // A sealed password that does not open: another row's, under the wrong AAD.
    client.prepare("UPDATE breadcrumbs SET password = (SELECT password FROM breadcrumbs WHERE id = ?) WHERE id = ?").run(smb.id, smbSealed.id);
    const NO_MATCH = "the password did not match the planted one";
    const NOTHING = "no password was captured to check";
    const UNCHECKED = "the password could not be checked against the planted one (treat as possibly the planted credential)";
    const cases: [string, string, { id: string }, Record<string, unknown>, "no_match" | "nothing_captured" | "not_checkable", string][] = [
      ["ssh, wrong password", s.bSsh, ssh, sshAttempt(ssh.username, wrong()), "no_match", NO_MATCH],
      ["ssh, no password", s.bSsh, ssh, { event: "credential_attempt", user: ssh.username, auth: "password" }, "nothing_captured", NOTHING],
      // The reviewer's case: the real password, its row unusable.
      ["ssh, row unusable, the real password", s.bSsh, sshMarked, sshAttempt(sshMarked.username, sshMarked.password), "not_checkable", UNCHECKED],
      ["ntlm, wrong password", s.bSmb, smb, smbAttempt("svc_files", v2Line(wrong(), "svc_files")), "no_match", NO_MATCH],
      ["ntlm, no line", s.bSmb, smb, { sensor: "smb", event: "ntlm_credentials", username: "svc_files", domain: "WORKGROUP", host: "kali" }, "nothing_captured", NOTHING],
      ["ntlm, a line that does not parse", s.bSmb, smb, smbAttempt("svc_files", v2Line(smb.password, "svc_files").slice(0, 40)), "not_checkable", UNCHECKED],
      ["ntlm, row unusable, the real password", s.bSmb, smbMarked, smbAttempt("svc_two", v2Line(smbMarked.password, "svc_two")), "not_checkable", UNCHECKED],
      ["ntlm, sealed password does not open, the real one", s.bSmb, smbSealed, smbAttempt("svc_three", v2Line(smbSealed.password, "svc_three")), "not_checkable", UNCHECKED],
    ];
    let n = 0;
    for (const [what, token, crumb, detail, check, words] of cases) {
      const inc = await incident(s, await reported(s.b, token, detail, { ip: `198.51.100.${++n}` }));
      expect(inc.severity, what).toBe("high");
      expectLink(inc.breadcrumb, { id: crumb.id, match: "username", passwordCheck: check });
      const alert = alertsOf(s.db, inc.id)[0];
      expect(alert?.breadcrumb?.passwordCheck, what).toBe(check);
      const text = renderText(alert!);
      expect(text, what).toContain(`was tried; ${words}`);
      for (const other of [NO_MATCH, NOTHING, UNCHECKED].filter((x) => x !== words)) expect(text, what).not.toContain(other);
    }
  });

  it("a value the agent lost proves nothing: a breadcrumb's user name is a likely link and the incident stays high", async () => {
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const lost = { name: "password", length: crumb.password.length, lost: true };
    for (const severity of ["high", "critical"]) {
      const res = await s.b.report({
        tokenId: s.bSsh,
        severity,
        event: { ...agentEvent(s.bSsh, { event: "credential_attempt", user: crumb.username, auth: "password" }), captured: [lost] },
      });
      expect(res.statusCode, res.body).toBe(201);
      const inc = await incident(s, (res.json() as { id: string }).id);
      expect(inc.severity, severity).toBe("high");
      expectLink(inc.breadcrumb, { id: crumb.id, match: "username", confidence: "likely", passwordCheck: "nothing_captured" });
      expect(inc.event["captured"]).toEqual([lost]);
    }
  });

  it("a stored SSH, RDP and SMB incident, linked, parse with the shared incidentSchema", async () => {
    const s = await setup();
    const ssh = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const rdp = await plant(s, { kind: "rdp_file", target: { agentId: s.b.agentId, tokenId: s.bRdp } });
    const smb = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_files" });
    const cases: [string, Record<string, unknown>, Partial<IncidentBreadcrumb>][] = [
      ["ssh", { sensor: "ssh", ...sshAttempt(ssh.username, ssh.password), client_version: "SSH-2.0-OpenSSH_9.6" }, { id: ssh.id, proof: "password" }],
      [
        "rdp",
        { sensor: "rdp", event: "credssp_credentials", username: rdp.username, domain: "WS01", host: "kali", hashcat: v2Line(rdp.password, rdp.username, "WS01") },
        { id: rdp.id, proof: "ntlm" },
      ],
      ["smb", smbAttempt("svc_files", v2Line(wrong(), "svc_files")), { id: smb.id, proof: "username" }],
    ];
    const tokenOf: Record<string, string> = { ssh: s.bSsh, rdp: s.bRdp, smb: s.bSmb };
    for (const [kind, detail, want] of cases) {
      const res = await s.app.inject({ method: "GET", url: `/api/v1/incidents/${await reported(s.b, tokenOf[kind]!, detail, { ip: `198.51.100.${kind.length}` })}`, headers: s.admin });
      const parsed = incidentSchema.parse(res.json());
      expect(parsed.event, kind).toMatchObject({ kind: "agent", tokenHint: tokenOf[kind], detail: { sensor: kind } });
      expect((parsed.event as { captured?: unknown }).captured, kind).toEqual([{ name: kind === "ssh" ? "password" : "hashcat", length: expect.any(Number) }]);
      expectLink(parsed.breadcrumb, want);
    }
  });

  it("a stored link that is no link is read as none, and the log names the incident and why", async () => {
    const s = await setup();
    const id = await reported(s.b, s.bSsh, sshAttempt("someone", wrong()));
    const bad = { ...JSON.parse(JSON.stringify(LINK_SAMPLE)), proof: "username" };
    (s.db as unknown as { $client: Database.Database }).$client
      .prepare("UPDATE incidents SET breadcrumb = ?, breadcrumb_id = ? WHERE id = ?")
      .run(JSON.stringify(bad), bad.id, id);
    expect((await incident(s, id)).breadcrumb).toBeNull();
    const list = await s.app.inject({ method: "GET", url: "/api/v1/incidents", headers: s.admin });
    expect((list.json() as { id: string; breadcrumb: unknown }[]).find((r) => r.id === id)?.breadcrumb).toBeNull();
    const byToken = await s.app.inject({ method: "GET", url: `/api/v1/tokens/${s.bSsh}/incidents`, headers: s.admin });
    expect((byToken.json() as { id: string; breadcrumb: unknown }[]).find((r) => r.id === id)?.breadcrumb).toBeNull();
    // Read again: still none, and the warning is not repeated.
    expect((await incident(s, id)).breadcrumb).toBeNull();
    await s.app.inject({ method: "GET", url: "/api/v1/incidents", headers: s.admin });
    const lines = s.log().split("\n").filter((l) => l.includes(id) && l.includes("breadcrumb link"));
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain("match, proof and confidence disagree");
    expect(s.log()).not.toContain("ws09");
  });

  it("the migration replaces the first breadcrumb index, and runs again unchanged", () => {
    const db = createDb(":memory:");
    migrate(db);
    const client = (db as unknown as { $client: Database.Database }).$client;
    const indexes = () =>
      (client.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'incidents' AND name LIKE '%breadcrumb%'").all() as { name: string }[]).map(
        (r) => r.name,
      );
    // A database migrated by the first version of the column.
    client.exec("DROP INDEX incidents_breadcrumb_alerted_idx");
    client.exec("CREATE INDEX incidents_breadcrumb_idx ON incidents (breadcrumb_id) WHERE breadcrumb_id IS NOT NULL");
    migrate(db);
    expect(indexes()).toEqual(["incidents_breadcrumb_alerted_idx"]);
    migrate(db);
    expect(indexes()).toEqual(["incidents_breadcrumb_alerted_idx"]);
  });

  it("a planted user name in a honeypot shell's other reports is not linked again", async () => {
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    for (const detail of [
      { event: "command", user: crumb.username, command: "id" },
      { event: "file_read", user: crumb.username, file: "/etc/hostname" },
      { event: "publickey_attempt", user: crumb.username, algorithm: "ssh-ed25519" },
    ]) {
      const inc = await incident(s, await reported(s.b, s.bSsh, detail));
      expect(inc.breadcrumb, detail.event).toBeNull();
    }
    // An http_login form post is a credential attempt: no password is
    // reported, so its link can only be likely, and says no password was checked.
    const login = await incident(s, await reported(s.b, s.bSsh, { sensor: "http_login", method: "POST", path: "/login", username: crumb.username, password_len: 9 }, { ip: "198.51.100.20" }));
    expectLink(login.breadcrumb, { id: crumb.id, match: "username" });
    expect(renderText(alertsOf(s.db, login.id)[0]!)).toContain("was tried; no password was captured to check");
  });

  it("a compromised agent: refused on a token it was not given; no link it can make names another host", async () => {
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const c = await honeypotAgent(s, "files01");
    const work = countWork();
    // C claims a capture on B's honeypot: refused before any lookup.
    const refused = await report(c.agent, s.bSsh, sshAttempt(crumb.username, crumb.password));
    expect(refused.statusCode).toBe(422);
    expect(work).toEqual({ hmac: 0, verify: 0 });
    // On its own token, a planted user name with a made-up password links nothing:
    // the name links only on the breadcrumb's own target.
    const named = await incident(s, await reported(c.agent, c.ssh, sshAttempt(crumb.username, wrong())));
    expect(named.breadcrumb).toBeNull();
    expect(named.severity).toBe("high");
    // The planting agent holds its file, password included. Given a
    // honeypot of its own, it can make a critical incident naming that
    // breadcrumb, on its own token, planted on its own host: nothing about
    // another host or another agent's honeypot.
    const [aSsh] = await saveSensors(s.app, s.admin, s.a.agentId, [{ kind: "ssh", enabled: true, config: {} }]);
    const forged = await incident(s, await reported(s.a, aSsh!, sshAttempt("root", crumb.password)));
    expect(forged.severity).toBe("critical");
    expectLink(forged.breadcrumb, { id: crumb.id, onTarget: false, plantedOn: { agentId: s.a.agentId, hostname: "ws01" } });
    expect(forged.tokenId).toBe(aSsh);
    expect(s.db.select().from(incidents).where(eq(incidents.tokenId, s.bSsh)).all()).toEqual([]);
    // An agent's own `critical` is still recorded as high.
    const claimed = await report(c.agent, c.ssh, sshAttempt("root", wrong()), { severity: "critical" });
    expect((await incident(s, (claimed.json() as { id: string }).id)).severity).toBe("high");
  });

  it("a console viewer sees the link and never the password", async () => {
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    const id = await reported(s.b, s.bSsh, sshAttempt(crumb.username, crumb.password));
    const viewer = bearer(makeKey(s.db, "viewer").key);
    const res = await s.app.inject({ method: "GET", url: `/api/v1/incidents/${id}`, headers: viewer });
    expect(res.statusCode).toBe(200);
    expectLink(readIncident(res.json()).breadcrumb, { id: crumb.id, match: "password" });
    expect(res.body).not.toContain(crumb.password);
    const list = await s.app.inject({ method: "GET", url: "/api/v1/incidents", headers: viewer });
    expect(list.body).toContain(crumb.id);
    expect(list.body).not.toContain(crumb.password);
    for (const url of [`/api/v1/incidents/${id}/reveal`, `/api/v1/breadcrumbs/${crumb.id}/reveal`]) {
      expect((await s.app.inject({ method: "POST", url, headers: viewer })).statusCode).toBe(403);
    }
  });

  it("a failure inside attribution never loses the incident, and its log line holds no value", async () => {
    const s = await setup();
    const crumb = await plant(s, { kind: "ssh_config", target: { agentId: s.b.agentId, tokenId: s.bSsh } });
    attributionDeps.hmac = () => {
      throw new TypeError(`refused ${crumb.password}`);
    };
    const inc = await incident(s, await reported(s.b, s.bSsh, sshAttempt(crumb.username, crumb.password)));
    expect(inc.breadcrumb).toBeNull();
    expect(inc.severity).toBe("high");
    expect(alertsOf(s.db, inc.id)).toHaveLength(1);
    expect(s.log()).toContain("breadcrumb attribution failed at its password step (TypeError)");
    expect(s.log()).not.toContain(crumb.password);
    delete attributionDeps.hmac;

    // A breadcrumb whose sealed password no longer opens: left out of the
    // NTLM check, named in the log by id; the incident is recorded.
    const smb = await plant(s, { target: { agentId: s.b.agentId, tokenId: s.bSmb }, username: "svc_files" });
    const client = (s.db as unknown as { $client: Database.Database }).$client;
    client.prepare("UPDATE breadcrumbs SET password = (SELECT password FROM breadcrumbs WHERE id = ?) WHERE id = ?").run(crumb.id, smb.id);
    const broken = await incident(s, await reported(s.b, s.bSmb, smbAttempt("svc_files", v2Line(smb.password, "svc_files"))));
    expectLink(broken.breadcrumb, { id: smb.id, match: "username", passwordCheck: "not_checkable" });
    expect(s.log()).toContain(`breadcrumb ${smb.id}: its sealed password does not open`);
    expect(s.log()).not.toContain(smb.password);
  });
});
