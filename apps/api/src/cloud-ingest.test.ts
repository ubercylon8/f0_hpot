/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes, randomInt, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { Writable } from "node:stream";
import type Database from "better-sqlite3";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { CLOUD_EVENT_ID_PATTERN, cloudEventDetailSchema, type CloudProvider } from "@f0/deception-shared";
import type { AlertSender } from "./alerts/types.js";
import type { Db } from "./db/index.js";
import { SEALED_PREFIX } from "./sealing.js";
import { buildServer } from "./server.js";
import { agentFixture, bearer, makeKey, quietLog } from "./test-helpers.js";
import { statedAddress } from "./cloud/ingest.js";
import { redactStored, splitCaptured } from "./vault.js";

/*
 * Ingest of the two cloud paths' events (Task 5): the gateway's presented
 * secret is compared with the token's inside the cloud store, only for the
 * gateway's principal; a match is a critical `key_used` whose source is the
 * cloud event's caller, anything else a low `probe`; the presented secret is
 * stored nowhere.
 */

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_OPEN_MODE",
  "F0_MASTER_KEY",
  "F0_GATEWAY_ORIGIN",
  "F0_ENROLLMENT_TOKEN",
  "F0_AGENT_RELEASE_DIR",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const GATEWAY = randomBytes(24).toString("hex");
const ORIGIN = "https://ingest.example.com";
/** The gateway's own view of the sender: the cloud's delivery address. */
const FORWARDER = "192.0.2.50";
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const draw = (alphabet: string, n: number) => Array.from({ length: n }, () => alphabet[randomInt(alphabet.length)]).join("");
const awsArm = () => ({ accessKeyId: "AK" + "IA" + draw(B32, 16), secretAccessKey: draw(B64, 40) });
const guid = () => {
  const h = randomBytes(16).toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
};
const azureArm = () => ({ tenantId: guid(), clientId: guid(), clientSecret: draw(B64, 40) });

const fixture = (name: string): Record<string, unknown> =>
  JSON.parse(
    readFileSync(new URL(`../../../packages/shared/test-vectors/cloud-events/${name}`, import.meta.url), "utf8"),
  ) as Record<string, unknown>;
const AWS_BODY = fixture("aws-cloudtrail-api-call.json");
const AZURE_BODY = fixture("azure-log-alert-v2.json");

type Rec = Record<string, unknown>;
const obj = (v: unknown): Rec => v as Rec;

/**
 * The AWS fixture's CloudTrail record, its time moved into the last hour and
 * a fresh `eventID` (each call is another API call), with `over` applied.
 */
function awsRecord(over: Rec = {}): Rec {
  const detail = structuredClone(obj(AWS_BODY["detail"]));
  detail["eventTime"] = new Date(Date.now() - 30 * 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
  detail["eventID"] = randomUUID();
  return { ...detail, ...over };
}

/** The nine fields the gateway takes from a CloudTrail record (apps/gateway/src/cloud-body.ts). */
function awsFields(record: Rec): Rec {
  const identity = obj(record["userIdentity"] ?? {});
  const out: Rec = {};
  for (const k of ["eventName", "eventSource", "sourceIPAddress", "userAgent", "awsRegion", "eventTime", "errorCode"]) {
    if (typeof record[k] === "string") out[k] = record[k];
  }
  if (typeof identity["accessKeyId"] === "string") out["accessKeyId"] = identity["accessKeyId"];
  if (typeof record["eventID"] === "string" && CLOUD_EVENT_ID_PATTERN.test(record["eventID"])) out["eventId"] = record["eventID"];
  return out;
}

/** The Azure fixture's dimensions and essentials as the gateway forwards them, the sign-in's time moved into the last hour. */
function azureFields(over: Rec = {}): Rec {
  const data = obj(AZURE_BODY["data"]);
  const essentials = obj(data["essentials"]);
  const allOf = obj(obj(obj(data["alertContext"])["condition"])["allOf"]) as unknown as Rec[];
  const dims = new Map((allOf[0]!["dimensions"] as { name: string; value: string }[]).map((d) => [d.name, d.value]));
  return {
    appId: dims.get("AppId"),
    ipAddress: dims.get("IPAddress"),
    resultType: dims.get("ResultType"),
    resourceDisplayName: dims.get("ResourceDisplayName"),
    createdDateTime: new Date(Date.now() - 20 * 60_000).toISOString(),
    alertId: essentials["alertId"],
    alertRule: essentials["alertRule"],
    severity: essentials["severity"],
    signalType: essentials["signalType"],
    monitorCondition: essentials["monitorCondition"],
    firedDateTime: new Date(Date.now() - 10 * 60_000).toISOString(),
    ...over,
  };
}

interface EventOpts {
  /** The gateway's fields (`detail.cloud.aws` / `.azure`); null for a body that was not read. */
  fields?: Rec | null;
  /** The presented secret (`detail.cloud_secret`); undefined for none. */
  secret?: unknown;
  /** Replaces `detail` whole. */
  detail?: Rec;
  /** Merged into `detail`. */
  extraDetail?: Rec;
  /** Replaces `detail.cloud` whole. */
  cloud?: unknown;
  headers?: Record<string, string>;
  sourceIp?: string;
}

/** A cloud event as the gateway forwards it (apps/gateway/src/http.ts serveCloud). */
function cloudEvent(tokenId: string, provider: CloudProvider, opts: EventOpts = {}): Rec {
  const fields = opts.fields === undefined ? (provider === "aws" ? awsFields(awsRecord()) : azureFields()) : opts.fields;
  const cloud: Rec = { provider, body: fields === null ? "too_large" : "read" };
  if (fields !== null) cloud[provider] = fields;
  const detail: Rec = opts.detail ?? {
    cloud: opts.cloud === undefined ? cloud : opts.cloud,
    ...(opts.secret === undefined ? {} : { cloud_secret: opts.secret }),
    ...opts.extraDetail,
  };
  return {
    kind: "http",
    tokenHint: "",
    timestamp: new Date().toISOString(),
    sourceIp: opts.sourceIp ?? FORWARDER,
    sourcePort: 40123,
    http: {
      method: "POST",
      host: "tokens.example.com",
      path: `/${tokenId}/${provider}`,
      userAgent: "Amazon/EventBridge/ApiDestinations",
      headers: { "content-type": "application/json; charset=utf-8", ...opts.headers },
    },
    detail,
  };
}

const newEventId = () => randomBytes(16).toString("hex");

const servers: FastifyInstance[] = [];

beforeEach(() => {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = GATEWAY;
  process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
  process.env.F0_GATEWAY_ORIGIN = ORIGIN;
  // The origin's host is a token domain (routes/cloud.ts, gatewayOriginRefusal); the first one names tokens.
  process.env.F0_TOKEN_DOMAINS = "tokens.example.com,ingest.example.com";
  delete process.env.F0_OPEN_MODE;
  delete process.env.F0_AGENT_RELEASE_DIR;
  delete process.env.F0_ENROLLMENT_TOKEN;
});

afterEach(async () => {
  while (servers.length > 0) await servers.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

interface Incident {
  id: string;
  tokenId: string;
  severity: string;
  sourceIp: string | null;
  seenAt: string;
  event: Rec;
}

async function setup() {
  let text = "";
  const logStream = new Writable({
    write(chunk, _enc, cb) {
      text += String(chunk);
      cb();
    },
  });
  const sent: unknown[] = [];
  const recorder: AlertSender = {
    async send(_config, alert) {
      sent.push(alert);
    },
  };
  const built = buildServer({ dbPath: ":memory:", logStream, senders: { webhook: recorder } });
  servers.push(built.app);
  await built.app.ready();
  const app = built.app;
  const db: Db = built.db;
  const admin = bearer(ADMIN);
  const channel = await app.inject({
    method: "POST",
    url: "/api/v1/alert-channels",
    headers: admin,
    payload: { kind: "webhook", label: "receiver", config: { url: "http://127.0.0.1:9/hook" } },
  });
  expect(channel.statusCode, channel.body).toBe(201);
  const gateway = bearer(GATEWAY);
  const client = (db as unknown as { $client: Database.Database }).$client;
  const s = {
    app,
    db,
    client,
    admin,
    gateway,
    log: () => text,
    /** The alerts the webhook channel was handed. */
    sent: () => JSON.stringify(sent),
    async mkToken(type: string): Promise<string> {
      const res = await app.inject({ method: "POST", url: "/api/v1/tokens", headers: admin, payload: { type, memo: "m" } });
      expect(res.statusCode, res.body).toBe(201);
      return (res.json() as { id: string }).id;
    },
    /** The token's ingest secret, read from its module as the operator would apply it. */
    async ingestSecret(id: string, provider: CloudProvider): Promise<string> {
      const res = await app.inject({ method: "GET", url: `/api/v1/tokens/${id}/cloud/module`, headers: admin });
      expect(res.statusCode, res.body).toBe(200);
      const m =
        provider === "aws"
          ? /\bvalue\s*=\s*"([A-Za-z0-9_-]+)"/.exec(res.body)
          : new RegExp(`/${id}/azure/([A-Za-z0-9_-]+)"`).exec(res.body);
      expect(m?.[1]).toBeDefined();
      return m![1]!;
    },
    async arm(id: string, body: unknown): Promise<void> {
      const res = await app.inject({ method: "POST", url: `/api/v1/tokens/${id}/cloud/arm`, headers: admin, payload: body as Rec });
      expect(res.statusCode, res.body).toBe(200);
    },
    post(tokenId: string, event: Rec, headers: Record<string, string> = gateway, eventId: string | null = newEventId()) {
      return app.inject({
        method: "POST",
        url: "/api/v1/incidents",
        headers,
        payload: { tokenId, severity: "low", ...(eventId === null ? {} : { eventId }), event },
      });
    },
    async incident(res: LightMyRequestResponse): Promise<Incident> {
      expect(res.statusCode, res.body).toBe(201);
      const id = (res.json() as { id: string }).id;
      const got = await app.inject({ method: "GET", url: `/api/v1/incidents/${id}`, headers: admin });
      expect(got.statusCode).toBe(200);
      return got.json() as Incident;
    },
    count: (tokenId: string) =>
      (client.prepare("SELECT count(*) AS n FROM incidents WHERE token_id = ?").get(tokenId) as { n: number }).n,
    /** Every row of every table, as text. */
    dump(): string {
      const tables = (client.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[]).map((t) => t.name);
      return tables.map((t) => JSON.stringify(client.prepare(`SELECT * FROM "${t}"`).all())).join("\n");
    },
  };
  return s;
}
type Stack = Awaited<ReturnType<typeof setup>>;

const cloudOf = (inc: Incident) => obj(obj(inc.event["detail"])["cloud"]);
const detailOf = (inc: Incident) => obj(inc.event["detail"]);

describe("the vault split discards a presented cloud secret", () => {
  it("drops detail.cloud_secret and the x-api-key header in any case, lists neither, vaults neither", () => {
    const presented = randomBytes(16).toString("hex");
    const event = {
      kind: "http",
      http: { path: "/p", headers: { "x-api-key": presented, "X-API-KEY": presented, accept: "*/*" } },
      detail: { cloud_secret: presented, password: "pw", keep: 1 },
    };
    const { event: out, secrets } = splitCaptured(event);
    expect(JSON.stringify(out)).not.toContain(presented);
    expect(out["http"]).toEqual({ path: "/p", headers: { accept: "*/*" } });
    expect(out["detail"]).toEqual({ keep: 1 });
    expect(out["captured"]).toEqual([{ name: "password", length: 2 }]);
    expect(secrets).toEqual([{ name: "password", value: "pw" }]);
    // The input is untouched, and a second pass changes nothing.
    expect(event.detail.cloud_secret).toBe(presented);
    expect(splitCaptured(out).event).toEqual(out);
    // Only the secret: an event without it comes back equal, and so does one whose detail is not an object.
    const plain = { kind: "http", http: { headers: { accept: "*/*" } }, detail: { cloud: { provider: "aws" } } };
    expect(splitCaptured(plain).event).toEqual(plain);
    expect(redactStored({ detail: { cloud_secret: [presented] } })).toEqual({ detail: {} });
  });
});

describe("ingest of a cloud event", () => {
  it("the right secret: critical key_used, source the event's address, time the event's", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const secret = await s.ingestSecret(id, "aws");
    const record = awsRecord();
    const inc = await s.incident(await s.post(id, cloudEvent(id, "aws", { fields: awsFields(record), secret })));
    expect(inc.severity).toBe("critical");
    expect(inc.sourceIp).toBe("203.0.113.10");
    expect(inc.seenAt).toBe(new Date(String(record["eventTime"])).toISOString());
    expect(detailOf(inc)["event"]).toBe("key_used");
    expect(detailOf(inc)["secret"]).toBe("matched");
    expect(cloudOf(inc)["forwarder"]).toBe(FORWARDER);
    expect(inc.event["sourceIp"]).toBe("203.0.113.10");
    expect(inc.event).not.toHaveProperty("sourcePort");
    expect(cloudEventDetailSchema.safeParse(cloudOf(inc)).success).toBe(true);
  });

  it("no secret: low probe with the forwarder's address", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    await s.ingestSecret(id, "aws");
    const inc = await s.incident(await s.post(id, cloudEvent(id, "aws")));
    expect(inc.severity).toBe("low");
    expect(inc.sourceIp).toBe(FORWARDER);
    expect(detailOf(inc)["event"]).toBe("probe");
    expect(detailOf(inc)["secret"]).toBe("absent");
    expect(cloudOf(inc)).not.toHaveProperty("forwarder");
    expect(cloudOf(inc)).not.toHaveProperty("keyMatches");
  });

  it("a wrong secret of the right length is a probe", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const secret = await s.ingestSecret(id, "aws");
    // Same length, same alphabet, one character changed.
    const wrong = (secret[0] === "A" ? "B" : "A") + secret.slice(1);
    expect(wrong.length).toBe(secret.length);
    const inc = await s.incident(await s.post(id, cloudEvent(id, "aws", { secret: wrong })));
    expect(inc.severity).toBe("low");
    expect(detailOf(inc)["event"]).toBe("probe");
    expect(detailOf(inc)["secret"]).toBe("wrong");
    expect(inc.sourceIp).toBe(FORWARDER);
    // Another token's secret is wrong for this one.
    const other = await s.mkToken("aws_keys");
    const otherSecret = await s.ingestSecret(other, "aws");
    const crossed = await s.incident(await s.post(id, cloudEvent(id, "aws", { secret: otherSecret })));
    expect(detailOf(crossed)["secret"]).toBe("wrong");
    // A secret of any other type is none presented.
    for (const shape of [12345, ["x"], { v: secret }, true, ""]) {
      const inc2 = await s.incident(await s.post(id, cloudEvent(id, "aws", { secret: shape })));
      expect(inc2.severity).toBe("low");
      expect(detailOf(inc2)["secret"]).toBe("absent");
    }
  });

  it("a console key that knows the secret gets a probe", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const secret = await s.ingestSecret(id, "aws");
    const operator = bearer(makeKey(s.db, "operator").key);
    for (const headers of [operator, s.admin]) {
      const inc = await s.incident(await s.post(id, cloudEvent(id, "aws", { secret }), headers));
      expect(inc.severity).toBe("low");
      expect(detailOf(inc)["event"]).toBe("probe");
      expect(detailOf(inc)["secret"]).toBe("not_checked");
      expect(inc.sourceIp).toBe(FORWARDER);
    }
  });

  it("an agent bound to the token that sends the secret is never key_used and never critical", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const secret = await s.ingestSecret(id, "aws");
    const agent = await agentFixture(s.app, { admin: s.admin });
    await agent.assign(id);
    const event = cloudEvent(id, "aws", { secret, extraDetail: { event: "key_used", secret: "matched" } });
    event["kind"] = "agent";
    event["tokenHint"] = id;
    const res = await agent.report({ tokenId: id, severity: "critical", event });
    const inc = await s.incident(res);
    // The agent's own severity, at most high (invariant 12); the secret is not checked.
    expect(inc.severity).toBe("high");
    expect(detailOf(inc)["secret"]).toBe("not_checked");
    expect(detailOf(inc)["event"]).toBe("probe");
    expect(detailOf(inc)).not.toHaveProperty("cloud_secret");
    expect(cloudOf(inc)).not.toHaveProperty("forwarder");
    expect(s.dump()).not.toContain(secret);
  });

  it("open mode's anonymous caller that sends the secret gets a probe", async () => {
    delete process.env.F0_ADMIN_TOKEN;
    delete process.env.F0_INTERNAL_SECRET;
    process.env.F0_OPEN_MODE = "1";
    const built = buildServer({ dbPath: ":memory:", logStream: quietLog() });
    servers.push(built.app);
    await built.app.ready();
    const app = built.app;
    const created = await app.inject({ method: "POST", url: "/api/v1/tokens", payload: { type: "aws_keys", memo: "m" } });
    expect(created.statusCode).toBe(201);
    const id = (created.json() as { id: string }).id;
    const module = await app.inject({ method: "GET", url: `/api/v1/tokens/${id}/cloud/module` });
    expect(module.statusCode).toBe(200);
    const secret = /\bvalue\s*=\s*"([A-Za-z0-9_-]+)"/.exec(module.body)?.[1];
    expect(secret).toBeDefined();
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/incidents",
      payload: { tokenId: id, eventId: newEventId(), event: cloudEvent(id, "aws", { secret }) },
    });
    expect(res.statusCode, res.body).toBe(201);
    const inc = (await app.inject({ method: "GET", url: `/api/v1/incidents/${(res.json() as { id: string }).id}` })).json() as Incident;
    expect(inc.severity).toBe("low");
    expect(detailOf(inc)["secret"]).toBe("not_checked");
    expect(detailOf(inc)["event"]).toBe("probe");
  });

  it("a probe keeps the sender's address", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    await s.ingestSecret(id, "aws");
    const fields = awsFields(awsRecord({ sourceIPAddress: "198.51.100.9" }));
    const inc = await s.incident(await s.post(id, cloudEvent(id, "aws", { fields })));
    expect(inc.severity).toBe("low");
    expect(inc.sourceIp).toBe(FORWARDER);
    expect(inc.event["sourceIp"]).toBe(FORWARDER);
    expect(JSON.stringify(inc.event)).not.toContain('"forwarder"');
    // The body's own time is not taken for a probe either.
    expect(Math.abs(Date.parse(inc.seenAt) - Date.now())).toBeLessThan(60_000);
  });

  it("a service name is no address", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const secret = await s.ingestSecret(id, "aws");
    for (const text of [
      "AWS Internal",
      "sts.amazonaws.com",
      "ec2.amazonaws.com",
      "203.0.113.10 ",
      "203.0.113.10, 198.51.100.9",
      "203.0.113.999",
      "x".repeat(64),
      "",
    ]) {
      const fields = awsFields(awsRecord({ sourceIPAddress: text }));
      const inc = await s.incident(await s.post(id, cloudEvent(id, "aws", { fields, secret })));
      expect(inc.severity).toBe("critical");
      expect(inc.sourceIp, text).toBeNull();
      expect(inc.event, text).not.toHaveProperty("sourceIp");
      expect(inc.event).not.toHaveProperty("sourcePort");
      expect(cloudOf(inc)["forwarder"]).toBe(FORWARDER);
    }
    // A key_used whose body was not read: no caller is stated, the source is unknown.
    const unread = await s.incident(await s.post(id, cloudEvent(id, "aws", { fields: null, secret })));
    expect(unread.severity).toBe("critical");
    expect(unread.sourceIp).toBeNull();
    expect(cloudOf(unread)).toMatchObject({ provider: "aws", body: "too_large", forwarder: FORWARDER, keyMatches: null });
    // An IPv6 literal is an address.
    const v6 = await s.incident(
      await s.post(id, cloudEvent(id, "aws", { fields: awsFields(awsRecord({ sourceIPAddress: "2001:db8::7" })), secret })),
    );
    expect(v6.sourceIp).toBe("2001:db8::7");
    // A hint elsewhere in the detail does not become the source of a key_used.
    const hinted = await s.incident(
      await s.post(
        id,
        cloudEvent(id, "aws", { fields: awsFields(awsRecord({ sourceIPAddress: "AWS Internal" })), secret, extraDetail: { ip: "198.51.100.77" } }),
      ),
    );
    expect(hinted.sourceIp).toBeNull();
  });

  it("keyMatches says whether the event named the armed key", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const secret = await s.ingestSecret(id, "aws");
    const keyMatches = async (accessKeyId: string | undefined) => {
      const record = awsRecord();
      const identity = { ...obj(record["userIdentity"]) };
      if (accessKeyId === undefined) delete identity["accessKeyId"];
      else identity["accessKeyId"] = accessKeyId;
      const inc = await s.incident(await s.post(id, cloudEvent(id, "aws", { fields: awsFields({ ...record, userIdentity: identity }), secret })));
      expect(inc.severity).toBe("critical");
      return cloudOf(inc)["keyMatches"];
    };
    const arm = awsArm();
    // Not armed: nothing to compare with.
    expect(await keyMatches(arm.accessKeyId)).toBeNull();
    await s.arm(id, arm);
    expect(await keyMatches(arm.accessKeyId)).toBe(true);
    // A temporary key (GetSessionToken) of the same identity names another id.
    expect(await keyMatches("AS" + "IA" + draw(B32, 16))).toBe(false);
    // No key in the event.
    expect(await keyMatches(undefined)).toBeNull();

    const az = await s.mkToken("azure_config");
    const azSecret = await s.ingestSecret(az, "azure");
    const sp = azureArm();
    await s.arm(az, sp);
    const azInc = await s.incident(await s.post(az, cloudEvent(az, "azure", { fields: azureFields({ appId: sp.clientId }), secret: azSecret })));
    expect(cloudOf(azInc)["keyMatches"]).toBe(true);
  });

  it("an Azure alert with the path secret is key_used with IPAddress as source", async () => {
    const s = await setup();
    const id = await s.mkToken("azure_config");
    const secret = await s.ingestSecret(id, "azure");
    const fields = azureFields();
    const inc = await s.incident(await s.post(id, cloudEvent(id, "azure", { fields, secret })));
    expect(inc.severity).toBe("critical");
    expect(inc.sourceIp).toBe("198.51.100.7");
    expect(inc.seenAt).toBe(fields["createdDateTime"]);
    expect(detailOf(inc)).toMatchObject({ event: "key_used", secret: "matched" });
    expect(cloudOf(inc)).toMatchObject({ provider: "azure", body: "read", forwarder: FORWARDER, keyMatches: null });
    // Without the secret: a probe.
    const probe = await s.incident(await s.post(id, cloudEvent(id, "azure", { fields })));
    expect(probe.severity).toBe("low");
    expect(probe.sourceIp).toBe(FORWARDER);
  });

  it("a paused cloud token records nothing", async () => {
    const s = await setup();
    for (const status of ["paused", "revoked"] as const) {
      const id = await s.mkToken("aws_keys");
      const secret = await s.ingestSecret(id, "aws");
      const set = await s.app.inject({ method: "PATCH", url: `/api/v1/tokens/${id}/status`, headers: s.admin, payload: { status } });
      expect(set.statusCode).toBe(200);
      for (const event of [cloudEvent(id, "aws", { secret }), cloudEvent(id, "aws")]) {
        const res = await s.post(id, event);
        expect(res.statusCode).toBe(404);
        expect(res.body).not.toContain(secret);
      }
      expect(s.count(id)).toBe(0);
    }
  });

  it("a cloud token whose module was never fetched has no secret to match; an unarmed one has", async () => {
    const s = await setup();
    const fresh = await s.mkToken("aws_keys");
    // No row yet: a secret presented cannot be the token's.
    const someSecret = randomBytes(32).toString("base64url");
    const wrong = await s.incident(await s.post(fresh, cloudEvent(fresh, "aws", { secret: someSecret })));
    expect(wrong.severity).toBe("low");
    expect(detailOf(wrong)["secret"]).toBe("wrong");
    const absent = await s.incident(await s.post(fresh, cloudEvent(fresh, "aws")));
    expect(detailOf(absent)["secret"]).toBe("absent");
    // Module fetched, key not pasted back: the module is applied, its key used.
    const unarmed = await s.mkToken("aws_keys");
    const secret = await s.ingestSecret(unarmed, "aws");
    const used = await s.incident(await s.post(unarmed, cloudEvent(unarmed, "aws", { secret })));
    expect(used.severity).toBe("critical");
    expect(cloudOf(used)["keyMatches"]).toBeNull();
  });

  it("a stored secret that does not open is a wrong one, logged once by token id", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const secret = await s.ingestSecret(id, "aws");
    s.client.prepare("UPDATE cloud_decoys SET ingest_secret = ? WHERE token_id = ?").run(`${SEALED_PREFIX}nokey:AAAA:BBBB`, id);
    for (let i = 0; i < 2; i += 1) {
      const inc = await s.incident(await s.post(id, cloudEvent(id, "aws", { secret })));
      expect(inc.severity).toBe("low");
      expect(detailOf(inc)["secret"]).toBe("wrong");
    }
    const lines = s.log().split("\n").filter((l) => l.includes(id) && l.includes("does not open"));
    expect(lines.length).toBe(1);
    expect(s.log()).not.toContain(secret);
  });

  it("hostile detail cannot make a probe critical or break ingest", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    await s.ingestSecret(id, "aws");
    let deep: Rec = { leaf: true };
    for (let i = 0; i < 4000; i += 1) deep = { d: deep };
    const hostile: Rec[] = [
      { cloud: "aws", event: "key_used", secret: "matched" },
      { cloud: { provider: "aws", body: "read", keyMatches: true, forwarder: "203.0.113.10" }, event: "key_used", secret: "matched" },
      { cloud: { provider: "aws", body: "read", aws: { sourceIPAddress: "203.0.113.10" }, azure: { ipAddress: "198.51.100.1" } } },
      { cloud: { provider: "azure", body: "read", azure: { ipAddress: "198.51.100.1" } } },
      { cloud: null, cloud_secret: null },
      { cloud: [1, 2, 3], cloud_secret: { nested: "x" } },
      { cloud: { provider: "aws", body: "read", aws: { sourceIPAddress: 5 } } },
      { deep, cloud_secret: "z".repeat(5000) },
      { password: "hunter2", hashcat: "x", cloud_secret: ["a"], cloud: { provider: "aws", body: "nope" } },
    ];
    for (const detail of hostile) {
      const inc = await s.incident(await s.post(id, cloudEvent(id, "aws", { detail })));
      expect(inc.severity, JSON.stringify(detail).slice(0, 80)).toBe("low");
      expect(detailOf(inc)["event"]).toBe("probe");
      expect(["absent", "wrong"]).toContain(detailOf(inc)["secret"]);
      expect(inc.sourceIp).toBe(FORWARDER);
      expect(detailOf(inc)).not.toHaveProperty("cloud_secret");
      const cloud = detailOf(inc)["cloud"];
      if (cloud !== undefined) {
        // What is stored is a cloud detail of the token's provider, and no more.
        const parsed = cloudEventDetailSchema.safeParse(cloud);
        expect(parsed.success).toBe(true);
        expect(obj(cloud)["provider"]).toBe("aws");
        expect(cloud).not.toHaveProperty("azure");
        expect(cloud).not.toHaveProperty("keyMatches");
        expect(cloud).not.toHaveProperty("forwarder");
      }
    }
    // Neither provider's block passes under the other's name, on either token.
    const az = await s.mkToken("azure_config");
    const azSecret = await s.ingestSecret(az, "azure");
    const mixed = await s.incident(
      await s.post(az, cloudEvent(az, "azure", { secret: azSecret, cloud: { provider: "aws", body: "read", aws: { sourceIPAddress: "203.0.113.10" } } })),
    );
    expect(mixed.severity).toBe("critical");
    expect(cloudOf(mixed)["provider"]).toBe("azure");
    expect(cloudOf(mixed)).not.toHaveProperty("aws");
    expect(mixed.sourceIp).toBeNull();
    const both = await s.incident(
      await s.post(az, cloudEvent(az, "azure", { secret: azSecret, cloud: { provider: "azure", body: "read", azure: azureFields(), aws: awsFields(awsRecord()) } })),
    );
    expect(cloudEventDetailSchema.parse(cloudOf(both))).toMatchObject({ provider: "azure" });
    expect(cloudOf(both)).not.toHaveProperty("aws");
  });

  it("the presented secret is nowhere after ingest", async () => {
    const s = await setup();
    const aws = await s.mkToken("aws_keys");
    const awsSecret = await s.ingestSecret(aws, "aws");
    const az = await s.mkToken("azure_config");
    const azSecret = await s.ingestSecret(az, "azure");
    const plain = await s.mkToken("web_bug");
    const wrong = randomBytes(32).toString("base64url");
    const operator = bearer(makeKey(s.db, "operator").key);
    const sent: { tokenId: string; event: Rec; headers?: Record<string, string> }[] = [
      // The gateway's, matching and not, with the header as a sender may leave it.
      { tokenId: aws, event: cloudEvent(aws, "aws", { secret: awsSecret, headers: { "x-api-key": awsSecret } }) },
      { tokenId: aws, event: cloudEvent(aws, "aws", { secret: wrong, headers: { "X-Api-Key": wrong } }) },
      { tokenId: az, event: cloudEvent(az, "azure", { secret: azSecret }) },
      { tokenId: az, event: cloudEvent(az, "azure", { secret: wrong }) },
      // A console key's (audited).
      { tokenId: aws, event: cloudEvent(aws, "aws", { secret: awsSecret, headers: { "x-api-key": awsSecret } }), headers: operator },
      // A non-cloud token's event carrying a cloud secret: the gateway's and a console key's.
      { tokenId: plain, event: { ...cloudEvent(plain, "aws", { secret: awsSecret, headers: { "x-api-key": wrong } }), http: { method: "GET", host: "tokens.example.com", path: `/${plain}/pixel.gif`, headers: { "x-api-key": wrong } } } },
      { tokenId: plain, event: { ...cloudEvent(plain, "aws", { secret: wrong }), http: { method: "GET", host: "tokens.example.com", path: `/${plain}/pixel.gif` } }, headers: operator },
    ];
    const ids: string[] = [];
    for (const { tokenId, event, headers } of sent) {
      const res = await s.post(tokenId, event, headers ?? s.gateway);
      expect(res.statusCode, res.body).toBe(201);
      expect(res.body).not.toContain(awsSecret);
      ids.push((res.json() as { id: string }).id);
    }
    const reads: string[] = [];
    for (const id of ids) {
      const got = await s.app.inject({ method: "GET", url: `/api/v1/incidents/${id}`, headers: s.admin });
      reads.push(got.body);
      const reveal = await s.app.inject({ method: "POST", url: `/api/v1/incidents/${id}/reveal`, headers: s.admin });
      reads.push(reveal.body);
      // Nothing was captured: no `captured` entry names the secret.
      expect((got.json() as Incident).event).not.toHaveProperty("captured");
    }
    reads.push((await s.app.inject({ method: "GET", url: "/api/v1/incidents", headers: s.admin })).body);
    const haystacks = { db: s.dump(), reads: reads.join("\n"), log: s.log(), sent: s.sent() };
    for (const [where, text] of Object.entries(haystacks)) {
      for (const needle of [awsSecret, azSecret, wrong]) expect(text.includes(needle), `${where}`).toBe(false);
      expect(text, where).not.toContain("cloud_secret");
    }
    // The search finds no incident by it (last: the request's own URL, with the secret, is logged).
    for (const q of [awsSecret, azSecret, wrong, awsSecret.slice(0, 12)]) {
      const found = await s.app.inject({ method: "GET", url: `/api/v1/incidents?q=${encodeURIComponent(q)}`, headers: s.admin });
      expect(found.json()).toEqual([]);
    }
    // The alerts were written (the outbox holds them) and the console key's ingest was audited.
    expect((s.client.prepare("SELECT count(*) AS n FROM alerts WHERE kind = 'incident'").get() as { n: number }).n).toBeGreaterThan(0);
    expect((s.client.prepare("SELECT count(*) AS n FROM audit_log WHERE action = 'incident.create'").get() as { n: number }).n).toBe(2);
    expect((s.client.prepare("SELECT count(*) AS n FROM incident_secrets").get() as { n: number }).n).toBe(0);
  });

  it("an older stored event holding cloud_secret is redacted on read", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const presented = randomBytes(32).toString("base64url");
    const event = cloudEvent(id, "aws", { secret: presented, headers: { "x-api-key": presented } });
    s.client
      .prepare("INSERT INTO incidents (id, token_id, severity, event, seen_at, received_at) VALUES (?, ?, 'low', ?, ?, ?)")
      .run("inc_old1", id, JSON.stringify(event), new Date().toISOString(), new Date().toISOString());
    const one = await s.app.inject({ method: "GET", url: "/api/v1/incidents/inc_old1", headers: s.admin });
    expect(one.statusCode).toBe(200);
    const list = await s.app.inject({ method: "GET", url: "/api/v1/incidents", headers: s.admin });
    for (const body of [one.body, list.body]) {
      expect(body).not.toContain(presented);
      expect(body).not.toContain("cloud_secret");
      expect(body).not.toContain("x-api-key");
    }
    expect(obj(obj((one.json() as Incident).event)["detail"])["cloud"]).toMatchObject({ provider: "aws" });
    expect(obj(obj((one.json() as Incident).event)["http"])["headers"]).toMatchObject({ "content-type": expect.any(String) });
    // The search does not find it by the secret either.
    const found = await s.app.inject({ method: "GET", url: `/api/v1/incidents?q=${presented.slice(0, 16)}`, headers: s.admin });
    expect(found.json()).toEqual([]);
  });

  it("the search never finds an older event by its secret header, in any letter case", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const presented: string[] = [];
    let n = 0;
    for (const name of ["x-api-key", "X-Api-Key", "X-API-KEY", "x-API-key"]) {
      const value = randomBytes(32).toString("base64url");
      presented.push(value);
      const event = cloudEvent(id, "aws", { headers: { [name]: value, "x-other": `kept${n}` } });
      s.client
        .prepare("INSERT INTO incidents (id, token_id, severity, event, seen_at, received_at) VALUES (?, ?, 'low', ?, ?, ?)")
        .run(`inc_case${n++}`, id, JSON.stringify(event), new Date().toISOString(), new Date().toISOString());
    }
    for (const value of presented) {
      const found = await s.app.inject({ method: "GET", url: `/api/v1/incidents?q=${value.slice(0, 16)}`, headers: s.admin });
      expect(found.statusCode).toBe(200);
      expect(found.json()).toEqual([]);
    }
    // The other headers are still searched.
    const kept = await s.app.inject({ method: "GET", url: "/api/v1/incidents?q=kept2", headers: s.admin });
    expect((kept.json() as Incident[]).map((i) => i.id)).toEqual(["inc_case2"]);
    // So is an event whose headers are not an object, or whose JSON SQLite cannot read.
    s.client
      .prepare("INSERT INTO incidents (id, token_id, severity, event, seen_at, received_at) VALUES (?, ?, 'low', ?, ?, ?)")
      .run("inc_case_odd", id, JSON.stringify({ http: { headers: ["x-api-key", "oddvalue1"] } }), new Date().toISOString(), new Date().toISOString());
    const odd = await s.app.inject({ method: "GET", url: "/api/v1/incidents?q=oddvalue1", headers: s.admin });
    expect(odd.statusCode).toBe(200);
    expect((odd.json() as Incident[]).map((i) => i.id)).toEqual(["inc_case_odd"]);
  });
});

describe("statedAddress", () => {
  it("takes an IP literal only: never a zone id, a name or a list", () => {
    expect(statedAddress("203.0.113.10")).toBe("203.0.113.10");
    expect(statedAddress("2001:db8::7")).toBe("2001:db8::7");
    for (const text of ["fe80::1%evil.example.com", "fe80::1%eth0", "fe80::1%25eth0", "%", "AWS Internal", "", null, undefined]) {
      expect(statedAddress(text), String(text)).toBeNull();
    }
  });

  it("a key_used stating an IPv6 address with a zone id has no source", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const secret = await s.ingestSecret(id, "aws");
    const fields = awsFields(awsRecord({ sourceIPAddress: "fe80::1%evil.example.com" }));
    const inc = await s.incident(await s.post(id, cloudEvent(id, "aws", { fields, secret })));
    expect(inc.severity).toBe("critical");
    expect(inc.sourceIp).toBeNull();
    expect(inc.event).not.toHaveProperty("sourceIp");
  });
});

/** Where the store keeps the identity of each verified event it recorded (cloud/store.ts). */
const KEY_TABLE = "cloud_event_keys";
const keyRows = (s: Stack) => (s.client.prepare(`SELECT count(*) AS n FROM ${KEY_TABLE}`).get() as { n: number }).n;

describe("a verified cloud event is recorded once", () => {
  /** An Azure sign-in as one alert names it; each test posts it more than once. */
  const signIn = () => azureFields({ createdDateTime: new Date(Date.now() - 15 * 60_000).toISOString() });

  it("the same Azure sign-in posted twice records one key_used", async () => {
    const s = await setup();
    const id = await s.mkToken("azure_config");
    const secret = await s.ingestSecret(id, "azure");
    const fields = signIn();
    const first = await s.post(id, cloudEvent(id, "azure", { fields, secret }));
    expect(first.statusCode).toBe(201);
    // The next run's alert: other alert fields, another gateway event id.
    const again = await s.post(id, cloudEvent(id, "azure", { fields: { ...fields, alertId: "/other", firedDateTime: new Date().toISOString() }, secret }));
    expect(again.statusCode).toBe(200);
    expect(again.json()).toEqual({ id: (first.json() as { id: string }).id, duplicate: true });
    expect(s.count(id)).toBe(1);
    // Another sign-in (another time, address or result) is another incident.
    for (const over of [
      { createdDateTime: new Date(Date.now() - 14 * 60_000).toISOString() },
      { ipAddress: "198.51.100.8" },
      { resultType: "50126" },
    ]) {
      expect((await s.post(id, cloudEvent(id, "azure", { fields: { ...fields, ...over }, secret }))).statusCode).toBe(201);
    }
    expect(s.count(id)).toBe(4);
    // The same sign-in on another token is that token's.
    const other = await s.mkToken("azure_config");
    const otherSecret = await s.ingestSecret(other, "azure");
    expect((await s.post(other, cloudEvent(other, "azure", { fields, secret: otherSecret }))).statusCode).toBe(201);
  });

  it("a probe naming a sign-in neither suppresses nor is suppressed by the verified one", async () => {
    const s = await setup();
    const id = await s.mkToken("azure_config");
    const secret = await s.ingestSecret(id, "azure");
    const fields = signIn();
    const wrong = randomBytes(32).toString("base64url");
    // Probes first, with the sign-in's identity: each recorded.
    expect((await s.post(id, cloudEvent(id, "azure", { fields, secret: wrong }))).statusCode).toBe(201);
    expect((await s.post(id, cloudEvent(id, "azure", { fields }))).statusCode).toBe(201);
    // The verified event is still recorded.
    const verified = await s.post(id, cloudEvent(id, "azure", { fields, secret }));
    expect(verified.statusCode).toBe(201);
    expect((await s.incident(verified)).severity).toBe("critical");
    // And a probe after it too.
    expect((await s.post(id, cloudEvent(id, "azure", { fields, secret: wrong }))).statusCode).toBe(201);
    // A console key that knows the secret gets a probe, recorded, not a duplicate.
    const operator = bearer(makeKey(s.db, "operator").key);
    expect((await s.post(id, cloudEvent(id, "azure", { fields, secret }), operator)).statusCode).toBe(201);
    expect(s.count(id)).toBe(5);
  });

  it("a verified event without a usable identity is always recorded", async () => {
    const s = await setup();
    const az = await s.mkToken("azure_config");
    const azSecret = await s.ingestSecret(az, "azure");
    const partial = signIn();
    delete partial["createdDateTime"];
    for (const fields of [partial, partial, null, null]) {
      expect((await s.post(az, cloudEvent(az, "azure", { fields, secret: azSecret }))).statusCode).toBe(201);
    }
    expect(s.count(az)).toBe(4);
    // An AWS event without its CloudTrail eventID (or a body not read) is recorded each time.
    const aws = await s.mkToken("aws_keys");
    const awsSecret = await s.ingestSecret(aws, "aws");
    const fields = awsFields(awsRecord());
    delete fields["eventId"];
    for (const f of [fields, fields, null, null]) {
      expect((await s.post(aws, cloudEvent(aws, "aws", { fields: f, secret: awsSecret }))).statusCode).toBe(201);
    }
    expect(s.count(aws)).toBe(4);
  });

  it("the same verified CloudTrail event delivered twice records one incident", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const secret = await s.ingestSecret(id, "aws");
    const fields = awsFields(awsRecord());
    expect(fields["eventId"]).toMatch(CLOUD_EVENT_ID_PATTERN);
    // EventBridge's retry: the same record, another delivery (the gateway gives it another event id).
    const first = await s.post(id, cloudEvent(id, "aws", { fields, secret }));
    expect(first.statusCode).toBe(201);
    const again = await s.post(id, cloudEvent(id, "aws", { fields, secret }));
    expect(again.statusCode).toBe(200);
    expect(again.json()).toEqual({ id: (first.json() as { id: string }).id, duplicate: true });
    expect(s.count(id)).toBe(1);
    // Another call (another eventID, all else equal) is another incident.
    expect((await s.post(id, cloudEvent(id, "aws", { fields: { ...fields, eventId: randomUUID() }, secret }))).statusCode).toBe(201);
    // The same eventID on another token is that token's.
    const other = await s.mkToken("aws_keys");
    const otherSecret = await s.ingestSecret(other, "aws");
    expect((await s.post(other, cloudEvent(other, "aws", { fields, secret: otherSecret }))).statusCode).toBe(201);
    expect(s.count(id)).toBe(2);
  });

  it("a probe carrying a CloudTrail event's id records as a probe and does not stop the verified one", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const secret = await s.ingestSecret(id, "aws");
    const fields = awsFields(awsRecord());
    const wrong = randomBytes(32).toString("base64url");
    const operator = bearer(makeKey(s.db, "operator").key);
    // Before the real event: a wrong secret, none, and a console key that knows the secret.
    for (const [presented, headers] of [[wrong, s.gateway], [undefined, s.gateway], [secret, operator]] as const) {
      const probe = await s.incident(await s.post(id, cloudEvent(id, "aws", { fields, secret: presented }), headers));
      expect(probe.severity).toBe("low");
      expect(detailOf(probe)["event"]).toBe("probe");
      expect(obj(cloudOf(probe)["aws"])["eventId"]).toBe(fields["eventId"]);
    }
    const verified = await s.incident(await s.post(id, cloudEvent(id, "aws", { fields, secret })));
    expect(verified.severity).toBe("critical");
    expect(detailOf(verified)["event"]).toBe("key_used");
    // After it, a probe with the id is still recorded; the real event's second delivery is not.
    expect((await s.post(id, cloudEvent(id, "aws", { fields, secret: wrong }))).statusCode).toBe(201);
    expect((await s.post(id, cloudEvent(id, "aws", { fields, secret }))).statusCode).toBe(200);
    expect(s.count(id)).toBe(5);
  });

  it("the gateway's retry of one event is still a duplicate by its event id", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const secret = await s.ingestSecret(id, "aws");
    const eventId = newEventId();
    const event = cloudEvent(id, "aws", { secret });
    const first = await s.post(id, event, s.gateway, eventId);
    expect(first.statusCode).toBe(201);
    const again = await s.post(id, event, s.gateway, eventId);
    expect(again.statusCode).toBe(200);
    expect(again.json()).toEqual({ id: (first.json() as { id: string }).id, duplicate: true });
  });

  it("a sign-in's record goes with its incident", async () => {
    const s = await setup();
    const id = await s.mkToken("azure_config");
    const secret = await s.ingestSecret(id, "azure");
    const fields = signIn();
    const first = await s.post(id, cloudEvent(id, "azure", { fields, secret }));
    expect(first.statusCode).toBe(201);
    s.client.prepare("DELETE FROM incidents WHERE id = ?").run((first.json() as { id: string }).id);
    // Once the incident is gone (retention, a hard delete), the sign-in is recorded again.
    expect((await s.post(id, cloudEvent(id, "azure", { fields, secret }))).statusCode).toBe(201);
    const hard = await s.app.inject({ method: "DELETE", url: `/api/v1/tokens/${id}?hard=true`, headers: s.admin });
    expect(hard.statusCode).toBe(200);
    expect(keyRows(s)).toBe(0);
  });

  it("the duplicate lookup reads an index, with 100,000 incidents on the token", async () => {
    const s = await setup();
    const id = await s.mkToken("azure_config");
    const secret = await s.ingestSecret(id, "azure");
    const fields = signIn();
    const insert = s.client.prepare(
      "INSERT INTO incidents (id, token_id, severity, event, seen_at, received_at) VALUES (?, ?, 'critical', ?, ?, ?)",
    );
    const at = new Date().toISOString();
    const filler = JSON.stringify(cloudEvent(id, "azure", { fields: azureFields({ createdDateTime: "2026-01-01T00:00:00Z" }) }));
    s.client.transaction(() => {
      for (let i = 0; i < 100_000; i += 1) insert.run(`inc_fill${i.toString(36)}`, id, filler, at, at);
    })();
    // Every filler a verified sign-in of its own, as ingest records them.
    const insertKey = s.client.prepare(`INSERT INTO ${KEY_TABLE} (incident_id, token_id, event_key) VALUES (?, ?, ?)`);
    s.client.transaction(() => {
      for (let i = 0; i < 100_000; i += 1) insertKey.run(`inc_fill${i.toString(36)}`, id, `${i.toString(16).padStart(64, "0")}`);
    })();
    const plan = s.client
      .prepare(`EXPLAIN QUERY PLAN SELECT incident_id FROM ${KEY_TABLE} WHERE token_id = ? AND event_key = ?`)
      .all(id, "0".repeat(64)) as { detail: string }[];
    expect(plan.map((p) => p.detail).join(" ")).toMatch(/USING (COVERING )?INDEX/);
    const first = await s.post(id, cloudEvent(id, "azure", { fields, secret }));
    expect(first.statusCode).toBe(201);
    const started = process.hrtime.bigint();
    const again = await s.post(id, cloudEvent(id, "azure", { fields, secret }));
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    expect(again.statusCode).toBe(200);
    console.log(`duplicate verified event with 100,000 incidents on the token: ${ms.toFixed(1)} ms`);
    expect(ms).toBeLessThan(250);
  }, 60_000);
});

// GET /api/v1/stats is kept for up to 5 s (stats-cache.ts); a critical
// clears it once committed, through either ingest route, so the dashboard
// shows a key_used at its next poll. A probe (low) leaves it as it was.
describe("a critical clears the cached GET /stats", () => {
  type Figures = { bySeverity: { low: number; critical: number } };
  const statsOf = async (s: Stack): Promise<Figures> => {
    const res = await s.app.inject({ method: "GET", url: "/api/v1/stats", headers: s.admin });
    expect(res.statusCode, res.body).toBe(200);
    return res.json() as Figures;
  };

  it("through POST /api/v1/incidents", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const secret = await s.ingestSecret(id, "aws");
    expect((await statsOf(s)).bySeverity).toMatchObject({ low: 0, critical: 0 });
    // A probe without the secret is low: the figures stay as cached.
    expect((await s.incident(await s.post(id, cloudEvent(id, "aws")))).severity).toBe("low");
    expect((await statsOf(s)).bySeverity).toMatchObject({ low: 0, critical: 0 });
    const used = await s.incident(await s.post(id, cloudEvent(id, "aws", { fields: awsFields(awsRecord()), secret })));
    expect(used.severity).toBe("critical");
    expect((await statsOf(s)).bySeverity).toMatchObject({ low: 1, critical: 1 });
  });

  it("through POST /api/v1/incidents/batch", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const secret = await s.ingestSecret(id, "aws");
    const batch = async (events: Rec[]) => {
      const res = await s.app.inject({
        method: "POST",
        url: "/api/v1/incidents/batch",
        headers: s.gateway,
        payload: { events: events.map((event) => ({ tokenId: id, severity: "low", eventId: newEventId(), event })) },
      });
      expect(res.statusCode, res.body).toBe(200);
      return (res.json() as { results: { status: string; severity?: string }[] }).results;
    };
    expect((await statsOf(s)).bySeverity).toMatchObject({ low: 0, critical: 0 });
    expect(await batch([cloudEvent(id, "aws")])).toEqual([expect.objectContaining({ status: "recorded", severity: "low" })]);
    expect((await statsOf(s)).bySeverity).toMatchObject({ low: 0, critical: 0 });
    const results = await batch([cloudEvent(id, "aws"), cloudEvent(id, "aws", { fields: awsFields(awsRecord()), secret })]);
    expect(results.map((r) => r.severity)).toEqual(["low", "critical"]);
    expect((await statsOf(s)).bySeverity).toMatchObject({ low: 2, critical: 1 });
  });
});
