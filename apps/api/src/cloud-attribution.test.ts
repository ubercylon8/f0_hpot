/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes, randomInt, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import dgram from "node:dgram";
import { Writable } from "node:stream";
import type Database from "better-sqlite3";
import { eq } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import nodemailer from "nodemailer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  breadcrumbSchema,
  CLOUD_EVENT_ID_PATTERN,
  incidentBreadcrumbSentence,
  incidentBreadcrumbSchema,
  type CloudProvider,
  type IncidentBreadcrumb,
} from "@f0/deception-shared";
import { renderText } from "./alerts/email.js";
import { addressSource, KEY_USED_FORCED_PER_HOUR, keyUsedAlertedQuery, keyUsedForced, type AlertPipeline } from "./alerts/pipeline.js";
import { MAX_TRACKED_SOURCES } from "./alerts/throttle.js";
import { elasticsearchSender, lokiSender } from "./alerts/siem.js";
import { syslogSender } from "./alerts/syslog.js";
import type { AlertPayload, AlertSender } from "./alerts/types.js";
import { webhookSender } from "./alerts/webhook.js";
import { attributeCloudKey, attributionDeps } from "./breadcrumbs/attribute.js";
import { loadBreadcrumbKey, type BreadcrumbKey } from "./breadcrumbs/keys.js";
import {
  breadcrumbsByTargetUser,
  findBreadcrumbByPassword,
  findCloudBreadcrumb,
  insertBreadcrumb,
  type NewBreadcrumb,
} from "./breadcrumbs/store.js";
import { createDb, migrate, type Db } from "./db/index.js";
import { alerts, alertThrottle } from "./db/schema.js";
import { initSealing, type Sealer } from "./sealing.js";
import { buildServer } from "./server.js";
import { agentFixture, bearer, makeKey, type AgentFixture } from "./test-helpers.js";

/*
 * Task 8: a key_used incident names the breadcrumb that planted the key, so
 * its alert says on which host the key was taken; and every key_used gets
 * past the throttle once per (token, source address) per hour, so probes
 * that fill a token's alert ceiling cannot hide a real use.
 */

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_OPEN_MODE",
  "F0_MASTER_KEY",
  "F0_GATEWAY_ORIGIN",
  "F0_ENROLLMENT_TOKEN",
  "F0_AGENT_RELEASE_DIR",
  "F0_MAX_ALERTS_PER_MINUTE",
  "F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const GATEWAY = randomBytes(24).toString("hex");
/** The gateway's own view of the sender: the cloud's delivery address. */
const FORWARDER = "192.0.2.50";
const ADDRESS_A = "203.0.113.10";
const ADDRESS_B = "203.0.113.20";
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const draw = (alphabet: string, n: number) => Array.from({ length: n }, () => alphabet[randomInt(alphabet.length)]).join("");
const awsArm = () => ({ accessKeyId: "AK" + "IA" + draw(B32, 16), secretAccessKey: draw(B64, 40) });
const guid = () => {
  const h = randomBytes(16).toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
};
const azureArm = () => ({ tenantId: guid(), clientId: guid(), clientSecret: draw(B64, 40) });

type Rec = Record<string, unknown>;
const obj = (v: unknown): Rec => v as Rec;

const fixture = (name: string): Rec =>
  JSON.parse(readFileSync(new URL(`../../../packages/shared/test-vectors/cloud-events/${name}`, import.meta.url), "utf8")) as Rec;
const AWS_BODY = fixture("aws-cloudtrail-api-call.json");
const AZURE_BODY = fixture("azure-log-alert-v2.json");

/** The fields the gateway forwards from the AWS fixture's record: a fresh eventID, its time in the last hour, `over` applied. */
function awsFields(over: { sourceIPAddress?: string; accessKeyId?: string; eventTime?: string } = {}): Rec {
  const record = obj(AWS_BODY["detail"]);
  const identity = obj(record["userIdentity"] ?? {});
  const out: Rec = {};
  for (const k of ["eventName", "eventSource", "sourceIPAddress", "userAgent", "awsRegion", "errorCode"]) {
    if (typeof record[k] === "string") out[k] = record[k];
  }
  out["eventTime"] = new Date(Date.now() - 30 * 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const eventId = randomUUID();
  expect(CLOUD_EVENT_ID_PATTERN.test(eventId)).toBe(true);
  out["eventId"] = eventId;
  if (typeof identity["accessKeyId"] === "string") out["accessKeyId"] = identity["accessKeyId"];
  if (over.sourceIPAddress !== undefined) out["sourceIPAddress"] = over.sourceIPAddress;
  if (over.accessKeyId !== undefined) out["accessKeyId"] = over.accessKeyId;
  if (over.eventTime !== undefined) out["eventTime"] = over.eventTime;
  return out;
}

let signIn = 0;
/** The Azure fixture's dimensions as the gateway forwards them: each call another sign-in. */
function azureFields(): Rec {
  const data = obj(AZURE_BODY["data"]);
  const essentials = obj(data["essentials"]);
  const allOf = obj(obj(obj(data["alertContext"])["condition"])["allOf"]) as unknown as Rec[];
  const dims = new Map((allOf[0]!["dimensions"] as { name: string; value: string }[]).map((d) => [d.name, d.value]));
  signIn += 1;
  return {
    appId: dims.get("AppId"),
    ipAddress: dims.get("IPAddress"),
    resultType: dims.get("ResultType"),
    resourceDisplayName: dims.get("ResourceDisplayName"),
    createdDateTime: new Date(Date.now() - 20 * 60_000 - signIn * 1000).toISOString(),
    alertId: essentials["alertId"],
    alertRule: essentials["alertRule"],
    severity: essentials["severity"],
    signalType: essentials["signalType"],
    monitorCondition: essentials["monitorCondition"],
    firedDateTime: new Date(Date.now() - 10 * 60_000).toISOString(),
  };
}

/** A cloud event as the gateway forwards it; `secret` undefined: none presented. */
function cloudEvent(tokenId: string, provider: CloudProvider, opts: { fields?: Rec; secret?: string; sourceIp?: string } = {}): Rec {
  const fields = opts.fields ?? (provider === "aws" ? awsFields() : azureFields());
  return {
    kind: "http",
    // The host's first label, as the gateway names it.
    tokenHint: "tokens",
    timestamp: new Date().toISOString(),
    sourceIp: opts.sourceIp ?? FORWARDER,
    sourcePort: 40123,
    http: {
      method: "POST",
      host: "tokens.example.com",
      path: `/${tokenId}/${provider}`,
      userAgent: "Amazon/EventBridge/ApiDestinations",
      headers: { "content-type": "application/json; charset=utf-8" },
    },
    detail: { cloud: { provider, body: "read", [provider]: fields }, ...(opts.secret === undefined ? {} : { cloud_secret: opts.secret }) },
  };
}

const open: FastifyInstance[] = [];
const dbs: Db[] = [];

beforeEach(() => {
  for (const v of ENV) delete process.env[v];
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = GATEWAY;
  process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
  process.env.F0_GATEWAY_ORIGIN = "https://ingest.example.com";
  // The origin's host is a token domain (routes/cloud.ts, gatewayOriginRefusal); the first one names tokens.
  process.env.F0_TOKEN_DOMAINS = "tokens.example.com,ingest.example.com";
});

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const db of dbs.splice(0)) (db as unknown as { $client: Database.Database }).$client.close();
  for (const k of Object.keys(attributionDeps) as (keyof typeof attributionDeps)[]) delete attributionDeps[k];
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

interface Read {
  id: string;
  tokenId: string;
  severity: string;
  sourceIp: string | null;
  throttled: boolean;
  event: Rec;
  breadcrumb: IncidentBreadcrumb | null;
}

interface Armed {
  id: string;
  /** The ingest secret the cloud presents (read from the module). */
  ingest: string;
  /** The pasted-back key's secret part. */
  keySecret: string;
  keyId: string;
}

async function setup() {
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
  const built = buildServer({ dbPath: ":memory:", logStream, senders: { webhook: recorder }, now: () => Date.now() + clock.offset });
  open.push(built.app);
  await built.app.ready();
  const app = built.app;
  const admin = bearer(ADMIN);
  const channel = await app.inject({
    method: "POST",
    url: "/api/v1/alert-channels",
    headers: admin,
    payload: { kind: "webhook", label: "receiver", config: { url: "http://127.0.0.1:9/hook" } },
  });
  expect(channel.statusCode, channel.body).toBe(201);
  const a = await agentFixture(app, { hostname: "ws01", admin });
  const beat = await app.inject({
    method: "POST",
    url: "/api/v1/agent/heartbeat",
    headers: bearer(a.agentKey),
    payload: { agent_id: a.agentId, host_writes: { state: "ok", entries: 0 } },
  });
  expect(beat.statusCode, beat.body).toBe(200);
  const client = (built.db as unknown as { $client: Database.Database }).$client;
  let pathSeq = 0;
  const s = {
    app,
    db: built.db,
    client,
    admin,
    a,
    clock,
    pipeline: built.pipeline as AlertPipeline,
    log: () => text,
    async armed(provider: CloudProvider): Promise<Armed> {
      const created = await app.inject({
        method: "POST",
        url: "/api/v1/tokens",
        headers: admin,
        payload: { type: provider === "aws" ? "aws_keys" : "azure_config", memo: "m" },
      });
      expect(created.statusCode, created.body).toBe(201);
      const id = (created.json() as { id: string }).id;
      const module = await app.inject({ method: "GET", url: `/api/v1/tokens/${id}/cloud/module`, headers: admin });
      expect(module.statusCode).toBe(200);
      const m =
        provider === "aws"
          ? /\bvalue\s*=\s*"([A-Za-z0-9_-]+)"/.exec(module.body)
          : new RegExp(`/${id}/azure/([A-Za-z0-9_-]+)"`).exec(module.body);
      const ingest = m?.[1];
      expect(ingest).toBeDefined();
      const key = provider === "aws" ? awsArm() : azureArm();
      const armed = await app.inject({ method: "POST", url: `/api/v1/tokens/${id}/cloud/arm`, headers: admin, payload: key });
      expect(armed.statusCode, armed.body).toBe(200);
      return {
        id,
        ingest: ingest!,
        keySecret: "secretAccessKey" in key ? key.secretAccessKey : key.clientSecret,
        keyId: "accessKeyId" in key ? key.accessKeyId : key.clientId,
      };
    },
    /** A cloud breadcrumb on ws01 carrying `cloudTokenId`'s key. */
    async plant(cloudTokenId: string, provider: CloudProvider): Promise<{ id: string; username: string }> {
      pathSeq += 1;
      const body =
        provider === "aws"
          ? { kind: "aws_profile", path: `/home/alice/.aws/credentials.bak${pathSeq}`, cloudTokenId }
          : { kind: "azure_profile", path: `/home/alice/.azure/sp${pathSeq}.json`, cloudTokenId };
      const res = await app.inject({ method: "POST", url: `/api/v1/agents/${a.agentId}/breadcrumbs`, headers: admin, payload: body });
      expect(res.statusCode, res.body).toBe(201);
      const row = breadcrumbSchema.parse(res.json());
      return { id: row.id, username: row.username };
    },
    post(tokenId: string, event: Rec, headers: Record<string, string> = bearer(GATEWAY)) {
      return app.inject({
        method: "POST",
        url: "/api/v1/incidents",
        headers,
        payload: { tokenId, severity: "low", eventId: randomBytes(16).toString("hex"), event },
      });
    },
    async incident(res: LightMyRequestResponse): Promise<Read> {
      expect(res.statusCode, res.body).toBe(201);
      const id = (res.json() as { id: string }).id;
      const got = await app.inject({ method: "GET", url: `/api/v1/incidents/${id}`, headers: admin });
      expect(got.statusCode).toBe(200);
      // The link as the shared schema reads it. (Not the whole incident:
      // a key_used with no stated source has no `sourceIp` in its event,
      // which triggerEventSchema requires.)
      const raw = got.json() as Read;
      return { ...raw, breadcrumb: incidentBreadcrumbSchema.nullable().parse(raw.breadcrumb ?? null) };
    },
    alertsOf: (incidentId: string) =>
      built.db.select().from(alerts).where(eq(alerts.incidentId, incidentId)).all().map((r) => r.payload as AlertPayload),
  };
  return s;
}
type Stack = Awaited<ReturnType<typeof setup>>;

const detailOf = (inc: Read) => obj(inc.event["detail"]);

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

/** Counts the store lookups the ingest makes for a cloud link (attributionDeps), the real lookup underneath. */
function countLookups(): { n: number } {
  const calls = { n: 0 };
  attributionDeps.findCloud = (db, id) => {
    calls.n += 1;
    return findCloudBreadcrumb(db, id);
  };
  return calls;
}

describe("a used cloud key names its breadcrumb", () => {
  it("a used key planted by a breadcrumb: critical, names the breadcrumb and host A; the alert says so", async () => {
    const s = await setup();
    for (const provider of ["aws", "azure"] as const) {
      const cloud = await s.armed(provider);
      const crumb = await s.plant(cloud.id, provider);
      const kind = provider === "aws" ? "aws_profile" : "azure_profile";
      const inc = await s.incident(await s.post(cloud.id, cloudEvent(cloud.id, provider, { secret: cloud.ingest })));
      const want: IncidentBreadcrumb = {
        id: crumb.id,
        kind,
        plantedOn: { agentId: s.a.agentId, hostname: "ws01" },
        match: "key",
        proof: "cloud_key",
        confidence: "confirmed",
        ambiguous: false,
        state: "pending",
        onTarget: true,
      };
      expect(inc.severity).toBe("critical");
      expect(detailOf(inc)["event"]).toBe("key_used");
      expect(inc.breadcrumb).toEqual(want);
      // The list and the token's incidents say so too.
      const listed = await s.app.inject({ method: "GET", url: "/api/v1/incidents", headers: s.admin });
      expect((listed.json() as Read[]).find((i) => i.id === inc.id)?.breadcrumb).toEqual(want);
      const perToken = await s.app.inject({ method: "GET", url: `/api/v1/tokens/${cloud.id}/incidents`, headers: s.admin });
      expect((perToken.json() as Read[]).find((i) => i.id === inc.id)?.breadcrumb).toEqual(want);

      const [alert, ...more] = s.alertsOf(inc.id);
      expect(more).toEqual([]);
      expect(alert?.severity).toBe("critical");
      expect(alert?.breadcrumb).toEqual(want);
      // The words are the shared sentence's, every channel.
      const said = incidentBreadcrumbSentence(want);
      const line = `Key from breadcrumb ${kind} ${crumb.id} planted on ws01 (${s.a.agentId}); the cloud key was used (${provider === "aws" ? "AWS" : "Azure"}); breadcrumb pending`;
      expect([said.subject, said.outcome, ...said.notes].join("; ")).toBe(line);
      expect(renderText(alert!)).toContain(line);
      expect(await emailText(alert!)).toContain("planted on ws01");
      const syslog = await syslogMessage(alert!);
      expect(syslog).toContain(line);
      expect(syslog).toContain(`breadcrumb_id="${crumb.id}" breadcrumb_match="key"`);
      const lokiBody = await posted((x) => lokiSender.send({ url: "http://loki" }, x), alert!);
      expect(lokiBody).toContain("planted on ws01");
      const esBody = JSON.parse(await posted((x) => elasticsearchSender.send({ url: "http://es" }, x), alert!)) as Rec;
      expect(esBody["breadcrumb"]).toEqual(want);
      expect(String(esBody["message"])).toContain("planted on ws01");
      const hook = JSON.parse(await posted((x) => webhookSender.send({ url: "http://hook" }, x), alert!)) as Rec;
      expect(hook["breadcrumb"]).toEqual(want);
      // No secret anywhere: neither the ingest secret nor the key.
      const outputs = [renderText(alert!), syslog, lokiBody, JSON.stringify(esBody), JSON.stringify(hook), JSON.stringify(inc), s.log()];
      for (const out of outputs) {
        expect(out).not.toContain(cloud.ingest);
        expect(out).not.toContain(cloud.keySecret);
      }
    }
  });

  it("a key id the decoy did not issue (a temporary one) still names the breadcrumb, and is never called another key", async () => {
    const s = await setup();
    const cloud = await s.armed("aws");
    const crumb = await s.plant(cloud.id, "aws");
    // sts:GetSessionToken: the decoy's identity, with a temporary key id.
    const fields = awsFields({ accessKeyId: "AS" + "IA" + draw(B32, 16) });
    const inc = await s.incident(await s.post(cloud.id, cloudEvent(cloud.id, "aws", { fields, secret: cloud.ingest })));
    expect(obj(detailOf(inc)["cloud"])["keyMatches"]).toBe(false);
    expect(inc.breadcrumb).toMatchObject({ id: crumb.id, match: "key", proof: "cloud_key" });
    const text = renderText(s.alertsOf(inc.id)[0]!);
    expect(text).toContain(`Key from breadcrumb aws_profile ${crumb.id} planted on ws01`);
    // Said as the decoy's identity with another key id (alerts/render.ts CLOUD_KEY_MATCH_WORDS), never as another key.
    expect(text).toContain("made as the decoy's identity with another key id (for example a temporary one)");
    expect(text).not.toMatch(/not (?:our|the decoy's|this token's) key|another key(?! id)/i);
  });

  it("a key with no breadcrumb is key_used without a link", async () => {
    const s = await setup();
    const cloud = await s.armed("aws");
    const calls = countLookups();
    const inc = await s.incident(await s.post(cloud.id, cloudEvent(cloud.id, "aws", { secret: cloud.ingest })));
    expect(inc.severity).toBe("critical");
    expect(detailOf(inc)["event"]).toBe("key_used");
    expect(inc.breadcrumb).toBeNull();
    expect(calls.n).toBe(1);
    expect(s.alertsOf(inc.id)[0]).not.toHaveProperty("breadcrumb");
    // Another cloud token's breadcrumb is not this one's.
    const other = await s.armed("aws");
    await s.plant(other.id, "aws");
    const again = await s.incident(await s.post(cloud.id, cloudEvent(cloud.id, "aws", { secret: cloud.ingest })));
    expect(again.breadcrumb).toBeNull();
  });

  it("a retired breadcrumb's key still names it, with its state", async () => {
    const s = await setup();
    const cloud = await s.armed("aws");
    const crumb = await s.plant(cloud.id, "aws");
    const retired = await s.app.inject({ method: "POST", url: `/api/v1/breadcrumbs/${crumb.id}/retire`, headers: s.admin });
    expect(retired.statusCode, retired.body).toBe(200);
    const beat = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(s.a.agentKey),
      payload: { agent_id: s.a.agentId, host_writes: { state: "ok", entries: 0 } },
    });
    const removal = (beat.json() as { removals: { id: string }[] }).removals[0];
    expect(removal).toBeDefined();
    const settled = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(s.a.agentKey),
      payload: { agent_id: s.a.agentId, host_writes: { state: "ok", entries: 0 }, removal_results: [{ id: removal!.id, outcome: "removed" }] },
    });
    expect(settled.statusCode).toBe(200);
    // The key was copied before the file went: its use still names the breadcrumb.
    const inc = await s.incident(await s.post(cloud.id, cloudEvent(cloud.id, "aws", { secret: cloud.ingest })));
    expect(inc.breadcrumb).toMatchObject({ id: crumb.id, match: "key", state: "retired", plantedOn: { hostname: "ws01" } });
    expect(renderText(s.alertsOf(inc.id)[0]!)).toContain("; breadcrumb retired");
    // The link is a copy: the incident keeps it.
    expect((await s.incident(await s.post(cloud.id, cloudEvent(cloud.id, "aws", { secret: cloud.ingest })))).breadcrumb?.state).toBe("retired");
  });

  it("a breadcrumb released (its file never written) is never named; the one planted after it is", async () => {
    const s = await setup();
    const cloud = await s.armed("aws");
    const first = await s.plant(cloud.id, "aws");
    const beat = (extra: Record<string, unknown> = {}) =>
      s.app.inject({
        method: "POST",
        url: "/api/v1/agent/heartbeat",
        headers: bearer(s.a.agentKey),
        payload: { agent_id: s.a.agentId, host_writes: { state: "ok", entries: 0 }, ...extra },
      });
    expect((await beat()).statusCode).toBe(200);
    const error = "path refused (exists_not_ours): a file is at the path that this agent did not create";
    expect((await beat({ sensors: [{ id: first.id, kind: "planted_credential", state: "failed", panics: 0, error }] })).statusCode).toBe(200);
    for (const step of ["retire", "abandon"]) {
      const res = await s.app.inject({ method: "POST", url: `/api/v1/breadcrumbs/${first.id}/${step}`, headers: s.admin });
      expect(res.statusCode, res.body).toBe(200);
    }
    // Released: a use of the key names no breadcrumb (none carried it).
    const before = await s.incident(await s.post(cloud.id, cloudEvent(cloud.id, "aws", { secret: cloud.ingest })));
    expect(before.severity).toBe("critical");
    expect(before.breadcrumb).toBeNull();
    const second = await s.plant(cloud.id, "aws");
    const after = await s.incident(await s.post(cloud.id, cloudEvent(cloud.id, "aws", { secret: cloud.ingest })));
    expect(after.breadcrumb).toMatchObject({ id: second.id, match: "key", state: "pending" });
  });

  it("a probe never looks up a breadcrumb", async () => {
    const s = await setup();
    const cloud = await s.armed("aws");
    await s.plant(cloud.id, "aws");
    const calls = countLookups();
    const wrong = cloud.ingest.slice(0, -1) + (cloud.ingest.endsWith("A") ? "B" : "A");
    const operator = bearer(makeKey(s.db, "operator").key);
    const probes: [string, Rec, Record<string, string>][] = [
      ["no secret", cloudEvent(cloud.id, "aws"), bearer(GATEWAY)],
      ["a wrong secret of the right length", cloudEvent(cloud.id, "aws", { secret: wrong }), bearer(GATEWAY)],
      ["the key's own secret", cloudEvent(cloud.id, "aws", { secret: cloud.keySecret }), bearer(GATEWAY)],
      ["a console key with the right secret", cloudEvent(cloud.id, "aws", { secret: cloud.ingest }), operator],
      ["the admin with the right secret", cloudEvent(cloud.id, "aws", { secret: cloud.ingest }), s.admin],
    ];
    for (const [name, event, headers] of probes) {
      const inc = await s.incident(await s.post(cloud.id, event, headers));
      expect(detailOf(inc)["event"], name).toBe("probe");
      expect(inc.breadcrumb, name).toBeNull();
    }
    expect(calls.n).toBe(0);
    // The verified one: one lookup.
    const used = await s.incident(await s.post(cloud.id, cloudEvent(cloud.id, "aws", { secret: cloud.ingest })));
    expect(used.breadcrumb).not.toBeNull();
    expect(calls.n).toBe(1);
  });

  it("an agent's event on a cloud token never gets a cloud link, and a cloud row is no password or user-name candidate", async () => {
    const s = await setup();
    const cloud = await s.armed("aws");
    const crumb = await s.plant(cloud.id, "aws");
    const calls = countLookups();
    // An agent bound to the cloud token (as Task 5's test binds one) reports
    // the profile's name, the right ingest secret, and a credential attempt.
    const b: AgentFixture = await agentFixture(s.app, { hostname: "srv02", admin: s.admin });
    await b.assign(cloud.id);
    const res = await b.report({
      tokenId: cloud.id,
      severity: "high",
      event: {
        kind: "agent",
        tokenHint: cloud.id,
        timestamp: new Date().toISOString(),
        sourceIp: ADDRESS_A,
        detail: {
          sensor: "ssh",
          event: "credential_attempt",
          user: crumb.username,
          password: cloud.ingest,
          cloud_secret: cloud.ingest,
          cloud: { provider: "aws", body: "read", aws: awsFields() },
        },
      },
    });
    const inc = await s.incident(res);
    expect(inc.breadcrumb).toBeNull();
    expect(inc.severity).toBe("high");
    expect(detailOf(inc)["secret"]).toBe("not_checked");
    expect(calls.n).toBe(0);
    // Nothing failed on the way: the cloud row was never offered as a candidate.
    expect(s.log()).not.toContain("breadcrumb attribution failed");
  });
});

describe("the store's cloud lookup", () => {
  function memory(): { db: Db; sealer: Sealer; key: BreadcrumbKey } {
    const db = createDb(":memory:");
    dbs.push(db);
    migrate(db);
    const env = { F0_MASTER_KEY: randomBytes(32).toString("base64") };
    const sealer = initSealing(db, env, new Date());
    return { db, sealer, key: loadBreadcrumbKey(db, Buffer.from(env.F0_MASTER_KEY, "base64"), new Date()) };
  }
  let seq = 0;
  const row = (over: Partial<NewBreadcrumb>): NewBreadcrumb => {
    seq += 1;
    return {
      agentId: "agt_a",
      hostname: "ws01",
      platform: "unix",
      kind: "aws_profile",
      path: `/home/alice/.aws/credentials.bak${seq}`,
      tokenId: `reftoken${seq}`,
      targetAgentId: "",
      targetTokenId: "cloudtoken1",
      targetKind: "aws",
      targetHost: "",
      targetPort: 0,
      targetShare: null,
      username: "deploy-ci",
      domain: null,
      seed: randomBytes(16).toString("hex"),
      ...over,
    };
  };
  const pw = () => `Pw-${randomBytes(12).toString("hex")}`;

  it("finds the one cloud breadcrumb of a cloud token, in any state, and never a sensor breadcrumb", () => {
    const { db, sealer, key } = memory();
    expect(findCloudBreadcrumb(db, "cloudtoken1")).toBeNull();
    // A sensor breadcrumb whose target id is the same text: not a cloud one.
    insertBreadcrumb(
      db,
      sealer,
      key,
      row({
        kind: "ssh_config",
        username: "svc_ops",
        targetTokenId: "cloudtoken1",
        targetKind: "ssh",
        targetAgentId: "agt_b",
        targetHost: "srv02",
        targetPort: 22,
      }),
      new Date(),
      pw,
    );
    expect(findCloudBreadcrumb(db, "cloudtoken1")).toBeNull();
    expect(attributeCloudKey(db, "cloudtoken1")).toBeNull();
    const cloud = insertBreadcrumb(db, sealer, key, row({}), new Date(), pw);
    expect(findCloudBreadcrumb(db, "cloudtoken1")?.id).toBe(cloud.id);
    expect(findCloudBreadcrumb(db, "cloudtoken2")).toBeNull();
    expect(attributeCloudKey(db, "cloudtoken1")).toEqual({
      id: cloud.id,
      kind: "aws_profile",
      plantedOn: { agentId: "agt_a", hostname: "ws01" },
      match: "key",
      proof: "cloud_key",
      confidence: "confirmed",
      ambiguous: false,
      state: "pending",
      onTarget: true,
    });
    // Final states too.
    (db as unknown as { $client: Database.Database }).$client.prepare("UPDATE breadcrumbs SET state = 'abandoned' WHERE id = ?").run(cloud.id);
    expect(attributeCloudKey(db, "cloudtoken1")?.state).toBe("abandoned");
  });

  it("a cloud row's password and profile name are never a password or user-name candidate", () => {
    const { db, sealer, key } = memory();
    const password = pw();
    const cloud = insertBreadcrumb(db, sealer, key, row({}), new Date(), () => password);
    expect(cloud.kind).toBe("aws_profile");
    expect(findBreadcrumbByPassword(db, key, password, { warn: () => {} })).toBeNull();
    expect(breadcrumbsByTargetUser(db, "cloudtoken1", "deploy-ci")).toEqual([]);
  });

  it("a failure inside the lookup gives no link and logs no value", () => {
    const { db } = memory();
    const lines: string[] = [];
    const link = attributeCloudKey(
      db,
      "cloudtoken1",
      {
        findCloud: () => {
          throw new TypeError("boom");
        },
      },
      { warn: (m) => lines.push(m) },
    );
    expect(link).toBeNull();
    expect(lines).toEqual(["cloud key attribution failed (TypeError); the incident is recorded without a breadcrumb"]);
  });
});

describe("a key_used passes the throttle once per token and source an hour", () => {
  /** `n` probes from as many addresses: they fill the token's alert ceiling (10 a minute). */
  async function probes(s: Stack, tokenId: string, n: number, from = 1): Promise<void> {
    for (let i = 0; i < n; i++) {
      const res = await s.post(tokenId, cloudEvent(tokenId, "aws", { sourceIp: `198.51.100.${from + i}` }));
      expect(res.statusCode).toBe(201);
    }
  }
  const used = (s: Stack, cloud: Armed, address: string) =>
    s.post(cloud.id, cloudEvent(cloud.id, "aws", { fields: awsFields({ sourceIPAddress: address }), secret: cloud.ingest }));

  for (const linked of [false, true]) {
    it(`after 60 probes: A alerts, A again is the throttle's, B alerts; no probe passes (${linked ? "with" : "without"} a breadcrumb)`, async () => {
      const s = await setup();
      const cloud = await s.armed("aws");
      const crumb = linked ? await s.plant(cloud.id, "aws") : null;
      await probes(s, cloud.id, 60);
      const alerted = () => s.db.select().from(alerts).all().filter((x) => x.kind === "incident").length;
      expect(alerted()).toBe(10);

      const a = await s.incident(await used(s, cloud, ADDRESS_A));
      expect(a.severity).toBe("critical");
      expect(a.sourceIp).toBe(ADDRESS_A);
      expect(a.throttled).toBe(false);
      expect(a.breadcrumb?.id ?? null).toBe(crumb?.id ?? null);
      const again = await s.incident(await used(s, cloud, ADDRESS_A));
      expect(again.throttled).toBe(true);
      const b = await s.incident(await used(s, cloud, ADDRESS_B));
      expect(b.throttled).toBe(false);
      expect(s.alertsOf(b.id)).toHaveLength(1);
      expect(alerted()).toBe(12);
      // No probe gets through, from a new address, with a wrong secret, or from a console key with the right one.
      const late = await s.incident(await s.post(cloud.id, cloudEvent(cloud.id, "aws", { sourceIp: "198.51.100.200" })));
      expect(late.throttled).toBe(true);
      const handMade = await s.incident(await s.post(cloud.id, cloudEvent(cloud.id, "aws", { secret: cloud.ingest, sourceIp: ADDRESS_B }), s.admin));
      expect(detailOf(handMade)["event"]).toBe("probe");
      expect(handMade.throttled).toBe(true);
      expect(alerted()).toBe(12);
    });
  }

  it("a key_used with no stated address counts as one source, unknown", async () => {
    const s = await setup();
    const cloud = await s.armed("aws");
    await probes(s, cloud.id, 30);
    const first = await s.incident(await used(s, cloud, "AWS Internal"));
    expect(first.sourceIp).toBeNull();
    expect(first.throttled).toBe(false);
    const second = await s.incident(await used(s, cloud, "ec2.amazonaws.com"));
    expect(second.sourceIp).toBeNull();
    expect(second.throttled).toBe(true);
    // A stated address is another source.
    expect((await s.incident(await used(s, cloud, ADDRESS_A))).throttled).toBe(false);
  });

  it("the hour runs from when a use was received, not from the time its event states", async () => {
    const s = await setup();
    const cloud = await s.armed("aws");
    await probes(s, cloud.id, 30);
    // CloudTrail can deliver late: both events state a time six days back.
    const old = new Date(Date.now() - 6 * 24 * 3_600_000).toISOString().replace(/\.\d{3}Z$/, "Z");
    const late = () =>
      s.post(cloud.id, cloudEvent(cloud.id, "aws", { fields: awsFields({ sourceIPAddress: ADDRESS_A, eventTime: old }), secret: cloud.ingest }));
    const first = await s.incident(await late());
    expect(first.throttled).toBe(false);
    expect(Date.now() - Date.parse((first as unknown as { seenAt: string }).seenAt)).toBeGreaterThan(5 * 24 * 3_600_000);
    expect((await s.incident(await late())).throttled).toBe(true);
  });

  it("an hour later the same source passes again", async () => {
    const s = await setup();
    const cloud = await s.armed("aws");
    await probes(s, cloud.id, 20);
    expect((await s.incident(await used(s, cloud, ADDRESS_A))).throttled).toBe(false);
    await probes(s, cloud.id, 20, 21);
    s.clock.offset = 61 * 60_000;
    // The token's window reopens with the critical already alerted: only the hourly rule lets these through.
    await probes(s, cloud.id, 20, 41);
    expect((await s.incident(await used(s, cloud, ADDRESS_B))).throttled).toBe(false);
    expect((await s.incident(await used(s, cloud, ADDRESS_A))).throttled).toBe(false);
  });

  it(`at most ${10} key_used a token an hour are forced: 300 uses from 300 addresses give 10 alerts, the rest a digest`, async () => {
    expect(KEY_USED_FORCED_PER_HOUR).toBe(10);
    const s = await setup();
    const cloud = await s.armed("aws");
    const nets = ["192.0.2", "198.51.100", "203.0.113"];
    const ids: string[] = [];
    for (let i = 0; i < 300; i++) {
      const res = await used(s, cloud, `${nets[i % 3]}.${Math.floor(i / 3) + 1}`);
      expect(res.statusCode).toBe(201);
      ids.push((res.json() as { id: string }).id);
    }
    const incidentAlerts = s.db.select().from(alerts).all().filter((x) => x.kind === "incident");
    expect(incidentAlerts).toHaveLength(KEY_USED_FORCED_PER_HOUR);
    expect(incidentAlerts.map((x) => x.incidentId).sort()).toEqual(ids.slice(0, KEY_USED_FORCED_PER_HOUR).sort());
    // The throttle holds the token's row and one row per forced use, no more.
    expect(s.db.select().from(alertThrottle).all()).toHaveLength(1 + KEY_USED_FORCED_PER_HOUR);
    // The rest are counted in the token's digest, with how many sources sent them (counted up to MAX_TRACKED_SOURCES).
    s.pipeline.sweep(Date.now() + 2 * 3_600_000);
    const digests = s.db.select().from(alerts).all().filter((x) => x.kind === "digest").map((x) => x.payload as AlertPayload);
    expect(digests).toHaveLength(1);
    expect(digests[0]?.digest?.suppressedCount).toBe(300 - KEY_USED_FORCED_PER_HOUR);
    expect(digests[0]?.digest?.sources?.distinct).toBe(Math.min(300 - KEY_USED_FORCED_PER_HOUR, MAX_TRACKED_SOURCES));
    expect(digests[0]?.severity).toBe("critical");
  }, 60_000);

  it("a key_used past the ceiling, among 450 probes from 5 loud sources, is named among the digest's top sources", async () => {
    const s = await setup();
    const cloud = await s.armed("aws");
    for (let i = 1; i <= KEY_USED_FORCED_PER_HOUR; i++) {
      expect((await s.incident(await used(s, cloud, `198.51.100.${i}`))).throttled).toBe(false);
    }
    const loud = ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5"];
    for (const ip of loud) {
      for (let i = 0; i < 90; i++) {
        const res = await s.post(cloud.id, cloudEvent(cloud.id, "aws", { sourceIp: ip }));
        expect(res.statusCode).toBe(201);
      }
    }
    const late = await s.incident(await used(s, cloud, "192.0.2.77"));
    expect(late.throttled).toBe(true);
    s.pipeline.sweep(Date.now() + 2 * 3_600_000);
    const digests = s.db.select().from(alerts).all().filter((x) => x.kind === "digest").map((x) => x.payload as AlertPayload);
    const tokenDigest = digests.find((d) => d.digest?.sources !== undefined);
    expect(tokenDigest?.severity).toBe("critical");
    expect(tokenDigest?.digest?.suppressedCount).toBe(451);
    expect(tokenDigest?.digest?.sources?.top[0]).toEqual({ ip: "192.0.2.77", count: 1 });
  }, 60_000);

  it("two addresses in one IPv6 /64 are one source; another /64 is another", async () => {
    const s = await setup();
    const cloud = await s.armed("aws");
    await probes(s, cloud.id, 30);
    expect((await s.incident(await used(s, cloud, "2001:db8:1:2::10"))).throttled).toBe(false);
    expect((await s.incident(await used(s, cloud, "2001:db8:1:2:ffff:ffff:ffff:1"))).throttled).toBe(true);
    expect((await s.incident(await used(s, cloud, "2001:db8:1:3::10"))).throttled).toBe(false);
  });

  it("the eleventh use is the throttle's; an hour later it alerts again", async () => {
    const s = await setup();
    const cloud = await s.armed("aws");
    for (let i = 1; i <= KEY_USED_FORCED_PER_HOUR; i++) {
      expect((await s.incident(await used(s, cloud, `198.51.100.${i}`))).throttled).toBe(false);
    }
    expect((await s.incident(await used(s, cloud, "198.51.100.11"))).throttled).toBe(true);
    s.clock.offset = 61 * 60_000;
    expect((await s.incident(await used(s, cloud, "198.51.100.11"))).throttled).toBe(false);
  });

  it("addressSource folds an IPv6 address to its /64 and leaves the rest", () => {
    expect(addressSource(null)).toBeNull();
    expect(addressSource("203.0.113.10")).toBe("203.0.113.10");
    expect(addressSource("2001:db8:1:2::10")).toBe("2001:0db8:0001:0002::/64");
    expect(addressSource("2001:DB8:1:2:ffff:ffff:ffff:1")).toBe("2001:0db8:0001:0002::/64");
    expect(addressSource("2001:db8::")).toBe("2001:0db8:0000:0000::/64");
    expect(addressSource("::1")).toBe("0000:0000:0000:0000::/64");
    // An IPv4 address written as IPv6 is the IPv4 address.
    expect(addressSource("::ffff:192.0.2.7")).toBe("192.0.2.7");
    expect(addressSource("::ffff:c000:207")).toBe("192.0.2.7");
    // Text that is no address is its own source (never stored for a key_used: statedAddress refuses it).
    expect(addressSource("AWS Internal")).toBe("AWS Internal");
  });

  it("the lookup: alerted key_used on this token within the hour, counted, and each one's source", async () => {
    const s = await setup();
    const now = Date.now();
    const insert = s.client.prepare(
      "INSERT INTO incidents (id, token_id, severity, event, seen_at, received_at, throttled, source_ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    );
    const tok = (await s.armed("aws")).id;
    const other = (await s.armed("aws")).id;
    let n = 0;
    const add = (o: { token?: string; severity?: string; event?: string; throttled?: boolean; agoMs?: number; ip?: string | null; raw?: string }) => {
      const at = new Date(now - (o.agoMs ?? 60_000)).toISOString();
      insert.run(
        `inc_k${n++}`,
        o.token ?? tok,
        o.severity ?? "critical",
        o.raw ?? JSON.stringify({ detail: { event: o.event ?? "key_used" } }),
        at,
        at,
        o.throttled ? 1 : 0,
        o.ip === undefined ? ADDRESS_A : o.ip,
      );
    };
    const forced = (ip: string | null) => s.db.transaction((tx) => keyUsedForced(tx, tok, ip, now));
    expect(forced(ADDRESS_A)).toBe(true);
    add({ throttled: true }); // suppressed: not alerted
    add({ agoMs: 2 * 3_600_000 }); // over an hour ago
    add({ token: other }); // another token
    add({ event: "probe", severity: "low" }); // a probe
    add({ event: "probe" }); // not a key_used, whatever its severity
    add({ raw: "[".repeat(3000) + "]".repeat(3000) }); // JSON SQLite cannot read: never one, never an error
    expect(forced(ADDRESS_A)).toBe(true);
    add({ ip: ADDRESS_B });
    add({ ip: null }); // unknown source
    expect(forced(ADDRESS_A)).toBe(true);
    expect(forced(null)).toBe(false);
    expect(forced(ADDRESS_B)).toBe(false);
    add({});
    expect(forced(ADDRESS_A)).toBe(false);
    add({ ip: "2001:db8:1:2::10" });
    expect(forced("2001:db8:1:2:ffff::1")).toBe(false);
    expect(forced("2001:db8:1:3::1")).toBe(true);
    // Four counted so far; six more make the ceiling, and then no new source is forced.
    for (let i = 1; i <= 5; i++) add({ ip: `198.51.100.${i}` });
    expect(forced("198.51.100.99")).toBe(true);
    add({ ip: "198.51.100.6" });
    expect(forced("198.51.100.99")).toBe(false);
  });

  it("the lookup reads its index, and stays fast with 100,000 probes on the token", async () => {
    const s = await setup();
    const tok = (await s.armed("aws")).id;
    const now = Date.now();
    const insert = s.client.prepare(
      "INSERT INTO incidents (id, token_id, severity, event, seen_at, received_at, throttled, source_ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    );
    const probe = JSON.stringify({ detail: { event: "probe" } });
    const keyUsed = JSON.stringify({ detail: { event: "key_used" } });
    s.client.transaction(() => {
      for (let i = 0; i < 100_000; i++) {
        const at = new Date(now - i * 30).toISOString();
        insert.run(`inc_p${i}`, tok, "low", probe, at, at, i % 10 === 0 ? 0 : 1, ADDRESS_A);
      }
      // Alerted key_used older than the hour, many: the index reaches none of them.
      for (let i = 0; i < 5_000; i++) {
        const at = new Date(now - 2 * 3_600_000 - i * 1000).toISOString();
        insert.run(`inc_o${i}`, tok, "critical", keyUsed, at, at, 0, `198.51.100.${(i % 250) + 1}`);
      }
    })();
    const plan = s.db.transaction((tx) => {
      const q = keyUsedAlertedQuery(tx, tok, now).toSQL();
      return s.client.prepare(`EXPLAIN QUERY PLAN ${q.sql}`).all(...(q.params as unknown[])) as { detail: string }[];
    });
    const details = plan.map((p) => p.detail).join("\n");
    expect(details).toContain("USING INDEX incidents_key_used_window_idx (token_id=? AND received_at>?)");
    expect(details).not.toMatch(/\bSCAN\b/);
    const started = performance.now();
    for (let i = 0; i < 200; i++) s.db.transaction((tx) => keyUsedForced(tx, tok, ADDRESS_A, now));
    expect((performance.now() - started) / 200).toBeLessThan(5);
  }, 60_000);
});
