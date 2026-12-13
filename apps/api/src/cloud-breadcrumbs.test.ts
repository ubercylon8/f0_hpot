/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes, randomInt } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import type Database from "better-sqlite3";
import { desc, eq } from "drizzle-orm";
import type { FastifyInstance, InjectOptions, LightMyRequestResponse } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  CLOUD_PROFILE_NOT_DEFAULT,
  MAX_AGENT_SENSORS,
  breadcrumbListSchema,
  breadcrumbSchema,
  breadcrumbUsernameSchema,
  cloudDecoyStatusSchema,
  type Breadcrumb,
} from "@f0/deception-shared";
import type { Db } from "./db/index.js";
import { auditLog } from "./db/schema.js";
import {
  CLOUD_KEY_SERVED_MESSAGE,
  CLOUD_PLANT_MESSAGES,
  CLOUD_REVEAL_GONE,
  CLOUD_REVEAL_RELEASED,
  cloudTokenServedMessage,
} from "./routes/breadcrumbs.js";
import { cloudTokenCarriedMessage } from "./routes/agents.js";
import { cloudTokenInactiveReason } from "./breadcrumbs/deliver.js";
import { CLOUD_REFUSAL_MESSAGES } from "./routes/cloud.js";
import { SEALED_PREFIX } from "./sealing.js";
import { buildServer } from "./server.js";
import { agentEvent, agentFixture, bearer, makeKey, putSensors, sensorsVersionOf, type AgentFixture } from "./test-helpers.js";

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_OPEN_MODE",
  "F0_ENROLLMENT_TOKEN",
  "F0_MASTER_KEY",
  "F0_AGENT_RELEASE_DIR",
  "F0_GATEWAY_ORIGIN",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const draw = (alphabet: string, n: number) => Array.from({ length: n }, () => alphabet[randomInt(alphabet.length)]).join("");
const awsArm = () => ({ accessKeyId: "AK" + "IA" + draw(B32, 16), secretAccessKey: draw(B64, 40) });
const guid = () => {
  const h = randomBytes(16).toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
};
const azureArm = () => ({ tenantId: guid(), clientId: guid(), clientSecret: draw(B64, 40) });

const open: FastifyInstance[] = [];

beforeEach(() => {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
  process.env.F0_GATEWAY_ORIGIN = "https://ingest.example.com";
  // The origin's host is a token domain (routes/cloud.ts, gatewayOriginRefusal); the first one names tokens.
  process.env.F0_TOKEN_DOMAINS = "tokens.example.com,ingest.example.com";
  delete process.env.F0_INTERNAL_SECRET;
  delete process.env.F0_OPEN_MODE;
  delete process.env.F0_AGENT_RELEASE_DIR;
});

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const HOST_WRITES_OK = { state: "ok", entries: 0 };

interface Stack {
  app: FastifyInstance;
  db: Db;
  log: () => string;
  admin: Record<string, string>;
  /** linux, host writes ok. */
  a: AgentFixture;
  /** Every answer a test read, bodies as text, for the sweeps. */
  seen: string[];
}

async function setup(): Promise<Stack> {
  let text = "";
  const logStream = new Writable({
    write(chunk, _enc, cb) {
      text += String(chunk);
      cb();
    },
  });
  const built = buildServer({ dbPath: ":memory:", logStream });
  open.push(built.app);
  await built.app.ready();
  const admin = bearer(ADMIN);
  const a = await agentFixture(built.app, { hostname: "ws01", admin });
  const s: Stack = { app: built.app, db: built.db, log: () => text, admin, a, seen: [] };
  await heartbeat(s, a);
  return s;
}

async function inject(s: Stack, opts: InjectOptions): Promise<LightMyRequestResponse> {
  const res = await s.app.inject(opts);
  s.seen.push(res.body);
  return res;
}

async function heartbeat(s: Stack, agent: AgentFixture, extra: Record<string, unknown> = {}) {
  const res = await s.app.inject({
    method: "POST",
    url: "/api/v1/agent/heartbeat",
    headers: bearer(agent.agentKey),
    payload: { agent_id: agent.agentId, host_writes: HOST_WRITES_OK, ...extra },
  });
  expect(res.statusCode, res.body).toBe(200);
  return { body: res.body, ...(res.json() as {
    sensors: { id: string; kind: string; enabled: boolean; config: Record<string, unknown> }[];
    removals: { id: string; path: string }[];
  }) };
}

async function mkToken(s: Stack, type: string): Promise<string> {
  const res = await inject(s, { method: "POST", url: "/api/v1/tokens", headers: s.admin, payload: { type, memo: "m" } });
  expect(res.statusCode, res.body).toBe(201);
  return (res.json() as { id: string }).id;
}

const arm = (s: Stack, id: string, body: unknown) =>
  inject(s, { method: "POST", url: `/api/v1/tokens/${id}/cloud/arm`, headers: s.admin, payload: body as Record<string, unknown> });

/** An armed aws_keys (or azure_config) token and its key. */
async function armedToken(s: Stack, provider: "aws"): Promise<{ id: string; key: ReturnType<typeof awsArm>; secret: string; keyId: string }>;
async function armedToken(s: Stack, provider: "azure"): Promise<{ id: string; key: ReturnType<typeof azureArm>; secret: string; keyId: string }>;
async function armedToken(s: Stack, provider: "aws" | "azure") {
  const id = await mkToken(s, provider === "aws" ? "aws_keys" : "azure_config");
  const key = provider === "aws" ? awsArm() : azureArm();
  const res = await arm(s, id, key);
  expect(res.statusCode, res.body).toBe(200);
  const secret = "secretAccessKey" in key ? key.secretAccessKey : key.clientSecret;
  const keyId = "accessKeyId" in key ? key.accessKeyId : key.clientId;
  return { id, key, secret, keyId };
}

const setStatus = (s: Stack, id: string, status: string) =>
  inject(s, { method: "PATCH", url: `/api/v1/tokens/${id}/status`, headers: s.admin, payload: { status } });

let n = 0;
const cloudPlant = (cloudTokenId: string, over: Record<string, unknown> = {}) => ({
  kind: "aws_profile",
  path: `/home/alice/.aws/credentials.bak${++n}`,
  cloudTokenId,
  ...over,
});

function plant(s: Stack, body: Record<string, unknown>, headers: Record<string, string> = s.admin, agentId: string = s.a.agentId) {
  return inject(s, { method: "POST", url: `/api/v1/agents/${agentId}/breadcrumbs`, headers, payload: body });
}

async function planted(s: Stack, body: Record<string, unknown>, headers: Record<string, string> = s.admin, agentId: string = s.a.agentId): Promise<Breadcrumb> {
  const res = await plant(s, body, headers, agentId);
  expect(res.statusCode, res.body).toBe(201);
  return breadcrumbSchema.parse(res.json());
}

async function list(s: Stack, headers: Record<string, string> = s.admin): Promise<Breadcrumb[]> {
  const res = await inject(s, { method: "GET", url: "/api/v1/breadcrumbs", headers });
  expect(res.statusCode).toBe(200);
  return breadcrumbListSchema.parse(res.json());
}

async function one(s: Stack, id: string): Promise<Breadcrumb> {
  const found = (await list(s)).find((r) => r.id === id);
  if (!found) throw new Error(`breadcrumb ${id} not listed`);
  return found;
}

const reveal = (s: Stack, id: string, headers: Record<string, string>) =>
  inject(s, { method: "POST", url: `/api/v1/breadcrumbs/${id}/reveal`, headers });
const retire = (s: Stack, id: string) => inject(s, { method: "POST", url: `/api/v1/breadcrumbs/${id}/retire`, headers: s.admin });

const auditRows = (db: Db, action?: string) =>
  db
    .select()
    .from(auditLog)
    .where(action === undefined ? undefined : eq(auditLog.action, action))
    .orderBy(desc(auditLog.id))
    .all();

const clientOf = (db: Db) => (db as unknown as { $client: Database.Database }).$client;
const breadcrumbCount = (db: Db) => (clientOf(db).prepare("SELECT count(*) AS n FROM breadcrumbs").get() as { n: number }).n;
const tokenCount = (db: Db) => (clientOf(db).prepare("SELECT count(*) AS n FROM tokens").get() as { n: number }).n;
const rawContent = (db: Db, id: string) =>
  (clientOf(db).prepare("SELECT content, password FROM breadcrumbs WHERE id = ?").get(id) as { content: string; password: string });

async function cloudStatusOf(s: Stack, tokenId: string) {
  const res = await inject(s, { method: "GET", url: `/api/v1/tokens/${tokenId}`, headers: s.admin });
  expect(res.statusCode).toBe(200);
  return cloudDecoyStatusSchema.parse((res.json() as { cloud: unknown }).cloud);
}

/** An INI section's `key = value` lines. */
function iniSection(text: string, name: string): Map<string, string> | null {
  let inside = false;
  let found: Map<string, string> | null = null;
  for (const line of text.split(/\r?\n/)) {
    const head = /^\[([^\]]+)\]$/.exec(line.trim());
    if (head) {
      inside = head[1] === name;
      if (inside) found = new Map();
      continue;
    }
    const eq = line.indexOf("=");
    if (inside && found && eq > 0) found.set(line.slice(0, eq).trim(), line.slice(eq + 1).trim());
  }
  return found;
}

describe("planting a cloud breadcrumb", () => {
  it("plants an aws_profile for an armed token: pending, delivered as planted_credential 0600 content", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const row = await planted(s, cloudPlant(cloud.id));
    expect(row).toMatchObject({
      agentId: s.a.agentId,
      hostname: "ws01",
      kind: "aws_profile",
      state: "pending",
      target: null,
      cloud: { tokenId: cloud.id, provider: "aws", status: "active", armed: true, keyId: cloud.keyId },
      tokenStatus: "active",
    });
    // The profile is drawn (a breadcrumb user name); the breadcrumb has its own reference token.
    expect(breadcrumbUsernameSchema.safeParse(row.username).success).toBe(true);
    expect(row.tokenId).not.toBe(cloud.id);
    expect(JSON.stringify(row)).not.toContain(cloud.secret);

    // Delivered to its agent exactly as any breadcrumb: a planted_credential sensor with the
    // stored file and nothing more. The agent's host writer creates every planted file 0600
    // (agent/internal/hostwrite): no mode travels, so none can be asked for.
    const beat = await heartbeat(s, s.a);
    const sensor = beat.sensors.find((x) => x.id === row.id);
    expect(sensor).toBeDefined();
    expect(sensor).toMatchObject({ kind: "planted_credential", enabled: true });
    expect(Object.keys(sensor!.config).sort()).toEqual(["breadcrumb_id", "content", "label", "path", "token_id"]);
    expect(sensor!.config).toMatchObject({ path: row.path, token_id: row.tokenId, breadcrumb_id: row.id, label: row.path });
    const section = iniSection(String(sensor!.config["content"]), row.username);
    expect(section?.get("aws_access_key_id")).toBe(cloud.key.accessKeyId);
    expect(section?.get("aws_secret_access_key")).toBe(cloud.key.secretAccessKey);
    // Stored sealed: neither the file nor the key is in clear in the database.
    const raw = rawContent(s.db, row.id);
    expect(raw.content.startsWith(SEALED_PREFIX)).toBe(true);
    expect(raw.content).not.toContain(cloud.secret);

    // The agent's report moves it as any other.
    await heartbeat(s, s.a, { sensors: [{ id: row.id, kind: "planted_credential", state: "running", panics: 0 }] });
    expect(await one(s, row.id)).toMatchObject({ state: "planted" });
    // Its reference token is bound to the planting agent: a read of the planted file is recorded.
    const read = await s.a.report({
      tokenId: row.tokenId,
      severity: "high",
      event: agentEvent(row.tokenId, { sensor: "planted_credential", event: "watched_file_accessed", path: row.path }),
    });
    expect(read.statusCode, read.body).toBe(201);

    // The cloud token's status names the breadcrumb that carries its key, in the token and the list.
    expect(await cloudStatusOf(s, cloud.id)).toMatchObject({ state: "armed", breadcrumbId: row.id });
    const tokens = (await inject(s, { method: "GET", url: "/api/v1/tokens", headers: s.admin })).json() as { id: string; cloud: unknown }[];
    expect(tokens.find((t) => t.id === cloud.id)?.cloud).toMatchObject({ breadcrumbId: row.id });

    // An Azure one with a given profile: its form follows the file's name.
    const az = await armedToken(s, "azure");
    const azRow = await planted(s, cloudPlant(az.id, { kind: "azure_profile", path: "/home/alice/.azure/sp.json", profile: "deploy-ci" }));
    expect(azRow).toMatchObject({ kind: "azure_profile", username: "deploy-ci", target: null, cloud: { provider: "azure", keyId: az.keyId } });
    const azSensor = (await heartbeat(s, s.a)).sensors.find((x) => x.id === azRow.id);
    expect(JSON.parse(String(azSensor?.config["content"]))).toMatchObject({
      appId: az.key.clientId,
      password: az.key.clientSecret,
      tenant: az.key.tenantId,
    });
    expect(auditRows(s.db, "breadcrumb.plant")[0]).toMatchObject({
      outcome: "ok",
      targetType: "breadcrumb",
      targetId: azRow.id,
      detail: { agentId: s.a.agentId, kind: "azure_profile", path: "/home/alice/.azure/sp.json", cloudTokenId: az.id, profile: "deploy-ci" },
    });
  });

  it("refuses an unarmed token (cloud_not_armed), an azure token for aws_profile (cloud_token_invalid), a paused token (cloud_token_invalid)", async () => {
    const s = await setup();
    const unarmed = await mkToken(s, "aws_keys");
    // Set up (its module fetched: the decoy has its row) and not armed.
    const fetched = await mkToken(s, "aws_keys");
    expect((await inject(s, { method: "GET", url: `/api/v1/tokens/${fetched}/cloud/module`, headers: s.admin })).statusCode).toBe(200);
    const azure = await armedToken(s, "azure");
    const paused = await armedToken(s, "aws");
    const revoked = await armedToken(s, "aws");
    expect((await setStatus(s, paused.id, "paused")).statusCode).toBe(200);
    expect((await setStatus(s, revoked.id, "revoked")).statusCode).toBe(200);
    const other = await mkToken(s, "web_bug");
    const before = { crumbs: breadcrumbCount(s.db), tokens: tokenCount(s.db) };
    const cases: [Record<string, unknown>, number, string, string][] = [
      [cloudPlant(unarmed), 409, "cloud_not_armed", CLOUD_PLANT_MESSAGES.cloud_not_armed],
      [cloudPlant(fetched), 409, "cloud_not_armed", CLOUD_PLANT_MESSAGES.cloud_not_armed],
      [cloudPlant(azure.id), 400, "cloud_token_invalid", CLOUD_PLANT_MESSAGES.cloud_token_invalid.provider("aws_profile", "azure_config")],
      [cloudPlant(paused.id), 400, "cloud_token_invalid", CLOUD_PLANT_MESSAGES.cloud_token_invalid.inactive("paused")],
      [cloudPlant(revoked.id), 400, "cloud_token_invalid", CLOUD_PLANT_MESSAGES.cloud_token_invalid.inactive("revoked")],
      [cloudPlant(other), 400, "cloud_token_invalid", CLOUD_PLANT_MESSAGES.cloud_token_invalid.provider("aws_profile", "web_bug")],
      [cloudPlant("abcdefghjkmn"), 400, "cloud_token_invalid", CLOUD_PLANT_MESSAGES.cloud_token_invalid.missing],
    ];
    for (const [body, status, error, message] of cases) {
      const res = await plant(s, body);
      expect(res.statusCode, res.body).toBe(status);
      expect(res.json()).toEqual({ error, message });
      expect(auditRows(s.db, "breadcrumb.plant")[0]).toMatchObject({ outcome: "error", detail: { error } });
    }
    // Nothing was stored: no breadcrumb, no reference token.
    expect({ crumbs: breadcrumbCount(s.db), tokens: tokenCount(s.db) }).toEqual(before);
    // The shapes are the plant schema's: a cloud kind takes no target, a sensor kind no cloud token.
    for (const body of [
      { kind: "aws_profile", path: "/home/alice/.aws/x", target: { agentId: s.a.agentId, tokenId: unarmed } },
      { kind: "credentials_note", path: "/home/alice/notes/x.txt", cloudTokenId: unarmed },
      { ...cloudPlant(azure.id), password: "Chosen-password-1" },
    ]) {
      const res = await plant(s, body);
      expect(res.statusCode, res.body).toBe(400);
      expect(res.json()).toMatchObject({ error: "invalid_request" });
    }
  });

  it("a stored key that does not open answers 500 secret_unreadable and leaves no token and no breadcrumb behind", async () => {
    const s = await setup();
    const t = await armedToken(s, "aws");
    const sealed = clientOf(s.db).prepare("SELECT key_secret AS k FROM cloud_decoys WHERE token_id = ?").get(t.id) as { k: string };
    expect(sealed.k.startsWith(SEALED_PREFIX)).toBe(true);
    // The last character changed: well formed, but it does not open.
    const flipped = sealed.k.slice(0, -1) + (sealed.k.endsWith("A") ? "B" : "A");
    clientOf(s.db).prepare("UPDATE cloud_decoys SET key_secret = ? WHERE token_id = ?").run(flipped, t.id);
    const before = { tokens: tokenCount(s.db), crumbs: breadcrumbCount(s.db) };
    const res = await plant(s, cloudPlant(t.id));
    expect(res.statusCode, res.body).toBe(500);
    expect(res.json()).toEqual({ error: "secret_unreadable" });
    expect({ tokens: tokenCount(s.db), crumbs: breadcrumbCount(s.db) }).toEqual(before);
  });

  it("at the sensor cap a cloud plant is refused before its token is looked at", async () => {
    const s = await setup();
    const unarmed = await mkToken(s, "aws_keys");
    // Each on a port of its own: two on one port are refused (port_clash).
    const many = Array.from({ length: MAX_AGENT_SENSORS }, (_, i) => ({ kind: "http_login", enabled: true, config: { port: 20000 + i } }));
    const saved = await putSensors(s.app, s.admin, s.a.agentId, many);
    expect(saved.statusCode, saved.body).toBe(200);
    const res = await plant(s, cloudPlant(unarmed));
    expect(res.statusCode).toBe(409);
    expect(res.json()).toEqual({
      error: "sensor_cap",
      message: `this agent runs ${MAX_AGENT_SENSORS} sensors and 0 breadcrumbs, the ${MAX_AGENT_SENSORS} it can: retire a breadcrumb or remove a sensor first`,
    });
    expect(breadcrumbCount(s.db)).toBe(0);
  });

  it("the AWS config file is never planted (the host path rule); every file written is a credentials section [<name>]", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    for (const path of ["/home/alice/.aws/config", "/home/alice/.AWS/Config"]) {
      const res = await plant(s, cloudPlant(cloud.id, { path }));
      expect(res.statusCode, path).toBe(400);
      expect(res.json(), path).toMatchObject({ error: "path_refused" });
    }
    expect(breadcrumbCount(s.db)).toBe(0);
    for (const path of ["/home/alice/.aws/credentials", "/home/alice/.aws/config.bak", "/home/alice/aws/config"]) {
      const token = await armedToken(s, "aws");
      const row = await planted(s, cloudPlant(token.id, { path, profile: "deploy-ci" }));
      const sensor = (await heartbeat(s, s.a)).sensors.find((x) => x.id === row.id);
      const text = String(sensor?.config["content"]);
      expect(text.split("\n")[0], path).toBe("[deploy-ci]");
      expect(iniSection(text, "deploy-ci")?.get("aws_access_key_id"), path).toBe(token.key.accessKeyId);
    }
  });

  it("the shared checks come first: an agent too old for a host-write record, a refused path, a path in use", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const old = await agentFixture(s.app, { hostname: "ws03", admin: s.admin });
    const tooOld = await plant(s, cloudPlant(cloud.id), s.admin, old.agentId);
    expect(tooOld.statusCode).toBe(409);
    expect(tooOld.json()).toMatchObject({ error: "agent_too_old" });
    const denied = await plant(s, cloudPlant(cloud.id, { path: "/etc/cron.d/aws" }));
    expect(denied.statusCode).toBe(400);
    expect(denied.json()).toMatchObject({ error: "path_refused" });
    const row = await planted(s, cloudPlant(cloud.id));
    // The path is checked before the token: a path in use is said first.
    const other = await armedToken(s, "aws");
    const same = await plant(s, cloudPlant(other.id, { path: row.path }));
    expect(same.statusCode).toBe(409);
    expect(same.json()).toMatchObject({ error: "path_in_use" });
  });

  it("a second breadcrumb on one cloud token is refused, even after the first is retired", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const first = await planted(s, cloudPlant(cloud.id));
    const refusal = { error: "cloud_token_in_use", message: CLOUD_PLANT_MESSAGES.cloud_token_in_use };
    const second = await plant(s, cloudPlant(cloud.id));
    expect(second.statusCode).toBe(409);
    expect(second.json()).toEqual(refusal);
    // On another agent too.
    const b = await agentFixture(s.app, { hostname: "ws02", admin: s.admin });
    await heartbeat(s, b);
    expect((await plant(s, cloudPlant(cloud.id), s.admin, b.agentId)).json()).toEqual(refusal);
    // Retired: still the key's one place.
    expect((await retire(s, first.id)).statusCode).toBe(200);
    const [removal] = (await heartbeat(s, s.a)).removals;
    await heartbeat(s, s.a, { removal_results: [{ id: removal!.id, outcome: "removed" }] });
    expect(await one(s, first.id)).toMatchObject({ state: "retired" });
    const after = await plant(s, cloudPlant(cloud.id));
    expect(after.statusCode).toBe(409);
    expect(after.json()).toEqual(refusal);
    expect(breadcrumbCount(s.db)).toBe(1);
    expect(await cloudStatusOf(s, cloud.id)).toMatchObject({ breadcrumbId: first.id });
  });

  it("a plant refused before any write frees its token once it ends: planted again on another agent, the token's from then", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const abandon = (id: string) => inject(s, { method: "POST", url: `/api/v1/breadcrumbs/${id}/abandon`, headers: s.admin });
    const refusal = { error: "cloud_token_in_use", message: CLOUD_PLANT_MESSAGES.cloud_token_in_use };
    const b = await agentFixture(s.app, { hostname: "ws02", admin: s.admin });
    await heartbeat(s, b);
    const first = await planted(s, cloudPlant(cloud.id));
    expect((await heartbeat(s, s.a)).sensors.map((x) => x.id)).toContain(first.id);
    // The host writer refused it: a real credentials file is at the path.
    const notOurs = `path refused (exists_not_ours): a file is at ${first.path} that this agent did not create; it is used only while its bytes are exactly what was asked for`;
    await heartbeat(s, s.a, { sensors: [{ id: first.id, kind: "planted_credential", state: "failed", panics: 0, error: notOurs }] });
    expect(await one(s, first.id)).toMatchObject({ state: "refused" });
    // Live, and retiring: still the token's.
    expect((await plant(s, cloudPlant(cloud.id), s.admin, b.agentId)).json()).toEqual(refusal);
    expect((await retire(s, first.id)).json()).toMatchObject({ state: "retiring" });
    expect((await plant(s, cloudPlant(cloud.id), s.admin, b.agentId)).json()).toEqual(refusal);
    expect((await arm(s, cloud.id, awsArm())).json()).toMatchObject({ error: "key_in_use" });
    // Abandoned (never confirmed): no key reached the host; the token is free.
    expect((await abandon(first.id)).statusCode).toBe(200);
    expect(await one(s, first.id)).toMatchObject({ state: "abandoned" });
    expect(await cloudStatusOf(s, cloud.id)).toMatchObject({ breadcrumbId: null });
    const res = await plant(s, cloudPlant(cloud.id), s.admin, b.agentId);
    expect(res.statusCode, res.body).toBe(201);
    const second = breadcrumbSchema.parse(res.json());
    // Both listed, the token's status names the new one, and only it reveals the key.
    const both = (await list(s)).filter((r) => r.cloud?.tokenId === cloud.id);
    expect(both.map((r) => [r.id, r.state]).sort()).toEqual(
      [
        [first.id, "abandoned"],
        [second.id, "pending"],
      ].sort(),
    );
    expect(await cloudStatusOf(s, cloud.id)).toMatchObject({ breadcrumbId: second.id });
    const analyst = bearer(makeKey(s.db, "analyst").key);
    const released = await reveal(s, first.id, analyst);
    expect(released.statusCode).toBe(404);
    expect(released.json()).toEqual({ error: "not_found", message: CLOUD_REVEAL_RELEASED });
    expect(released.body).not.toContain(cloud.secret);
    expect((await reveal(s, second.id, analyst)).json()).toEqual({ password: cloud.secret });
    // The new one holds it as the first did.
    expect((await plant(s, cloudPlant(cloud.id))).json()).toEqual(refusal);
    expect((await arm(s, cloud.id, awsArm())).json()).toMatchObject({ error: "key_in_use" });
  });

  it("a plant once confirmed, or delivered and never answered, holds its token after it ends", async () => {
    const s = await setup();
    const refusal = { error: "cloud_token_in_use", message: CLOUD_PLANT_MESSAGES.cloud_token_in_use };
    const abandon = (id: string) => inject(s, { method: "POST", url: `/api/v1/breadcrumbs/${id}/abandon`, headers: s.admin });
    // Confirmed running, then refused, then retired with the file removed.
    const a = await armedToken(s, "aws");
    const ra = await planted(s, cloudPlant(a.id));
    await heartbeat(s, s.a);
    await heartbeat(s, s.a, { sensors: [{ id: ra.id, kind: "planted_credential", state: "running", panics: 0 }] });
    const notOurs = "path refused (exists_not_ours): a file is at the path that this agent did not create";
    await heartbeat(s, s.a, { sensors: [{ id: ra.id, kind: "planted_credential", state: "failed", panics: 0, error: notOurs }] });
    await retire(s, ra.id);
    const [removal] = (await heartbeat(s, s.a)).removals;
    await heartbeat(s, s.a, { removal_results: [{ id: removal!.id, outcome: "missing" }] });
    expect(await one(s, ra.id)).toMatchObject({ state: "retired" });
    expect((await plant(s, cloudPlant(a.id))).json()).toEqual(refusal);
    // Delivered, no word from the agent (the answer may have been lost), retired and abandoned.
    const c = await armedToken(s, "aws");
    const rc = await planted(s, cloudPlant(c.id));
    expect((await heartbeat(s, s.a)).sensors.map((x) => x.id)).toContain(rc.id);
    await retire(s, rc.id);
    expect((await abandon(rc.id)).statusCode).toBe(200);
    expect((await plant(s, cloudPlant(c.id))).json()).toEqual(refusal);
    // Refused before a write, but its reference token had an event from the agent: the file was there.
    const d = await armedToken(s, "aws");
    const rd = await planted(s, cloudPlant(d.id));
    await heartbeat(s, s.a);
    await heartbeat(s, s.a, { sensors: [{ id: rd.id, kind: "planted_credential", state: "failed", panics: 0, error: notOurs }] });
    const touched = await s.a.report({
      tokenId: rd.tokenId,
      severity: "high",
      event: agentEvent(rd.tokenId, { sensor: "planted_credential", event: "bait_file_touched", path: rd.path }),
    });
    expect(touched.statusCode, touched.body).toBe(201);
    await retire(s, rd.id);
    expect((await abandon(rd.id)).statusCode).toBe(200);
    expect((await plant(s, cloudPlant(d.id))).json()).toEqual(refusal);
    // A removal that found the file (removed) proves it too.
    const e = await armedToken(s, "aws");
    const re = await planted(s, cloudPlant(e.id));
    await heartbeat(s, s.a);
    await heartbeat(s, s.a, { sensors: [{ id: re.id, kind: "planted_credential", state: "failed", panics: 0, error: notOurs }] });
    await retire(s, re.id);
    const [removalE] = (await heartbeat(s, s.a)).removals;
    await heartbeat(s, s.a, { removal_results: [{ id: removalE!.id, outcome: "removed" }] });
    expect((await plant(s, cloudPlant(e.id))).json()).toEqual(refusal);
    // A removal that found the file changed (left in place) proves it too, abandoned after.
    const g = await armedToken(s, "aws");
    const rg = await planted(s, cloudPlant(g.id));
    await heartbeat(s, s.a);
    await heartbeat(s, s.a, { sensors: [{ id: rg.id, kind: "planted_credential", state: "failed", panics: 0, error: notOurs }] });
    await retire(s, rg.id);
    const [removalG] = (await heartbeat(s, s.a)).removals;
    await heartbeat(s, s.a, { removal_results: [{ id: removalG!.id, outcome: "changed", error: "the file has other bytes" }] });
    expect(await one(s, rg.id)).toMatchObject({ state: "retire_refused" });
    expect((await abandon(rg.id)).statusCode).toBe(200);
    expect((await plant(s, cloudPlant(g.id))).json()).toEqual(refusal);
    // Refused before a write and retired with nothing there: free.
    const f = await armedToken(s, "aws");
    const rf = await planted(s, cloudPlant(f.id));
    await heartbeat(s, s.a);
    await heartbeat(s, s.a, { sensors: [{ id: rf.id, kind: "planted_credential", state: "failed", panics: 0, error: notOurs }] });
    await retire(s, rf.id);
    const [removalF] = (await heartbeat(s, s.a)).removals;
    await heartbeat(s, s.a, { removal_results: [{ id: removalF!.id, outcome: "missing" }] });
    expect((await plant(s, cloudPlant(f.id))).statusCode).toBe(201);
    // Wording, pinned.
    expect(CLOUD_REVEAL_RELEASED).toBe(
      "this breadcrumb's file was never written (its agent refused it, or it ended before one was), so it no longer holds its cloud token, which may carry another breadcrumb or key now: nothing is revealed for it",
    );
  });

  it("a plant the API refused before sending it frees its token when it ends; one sent first holds it", async () => {
    const s = await setup();
    const refusal = { error: "cloud_token_in_use", message: CLOUD_PLANT_MESSAGES.cloud_token_in_use };
    const abandon = (id: string) => inject(s, { method: "POST", url: `/api/v1/breadcrumbs/${id}/abandon`, headers: s.admin });
    const end = async (id: string) => {
      expect((await retire(s, id)).json()).toMatchObject({ state: "retiring" });
      expect((await abandon(id)).statusCode).toBe(200);
    };
    // Never sent: the agent now reports no host-write record, so the API refuses it (agent_too_old).
    const a = await armedToken(s, "aws");
    const ra = await planted(s, cloudPlant(a.id));
    const old = await heartbeat(s, s.a, { host_writes: undefined });
    expect(old.sensors.map((x) => x.id)).not.toContain(ra.id);
    expect(await one(s, ra.id)).toMatchObject({ state: "refused" });
    await end(ra.id);
    await heartbeat(s, s.a); // upgraded: a host-write record again, so it may plant
    expect((await plant(s, cloudPlant(a.id))).statusCode).toBe(201);
    // Sent first, then refused by the API: it may have been written, so it holds the token.
    const b = await armedToken(s, "aws");
    const rb = await planted(s, cloudPlant(b.id));
    expect((await heartbeat(s, s.a)).sensors.map((x) => x.id)).toContain(rb.id);
    await heartbeat(s, s.a, { host_writes: undefined });
    expect(await one(s, rb.id)).toMatchObject({ state: "refused" });
    await end(rb.id);
    await heartbeat(s, s.a);
    expect((await plant(s, cloudPlant(b.id))).json()).toEqual(refusal);
  });

  it("the refusals about a token a breadcrumb holds say what the code does", () => {
    // Held by a breadcrumb planted now or before (one whose file was never written lets it go when it ends).
    expect(CLOUD_PLANT_MESSAGES.cloud_token_in_use).toBe(
      "a breadcrumb already carries this cloud token's key (planted now, or at some time before): a key is planted in one place only; " +
        "make a new cloud token for another host",
    );
    expect(CLOUD_REFUSAL_MESSAGES.key_in_use).toBe(
      "a breadcrumb carries this decoy's key (planted now, or at some time before), so the key cannot be replaced: make a new cloud token for a new key",
    );
    // Delete is refused while the breadcrumb is in any state but a final one.
    expect(CLOUD_REFUSAL_MESSAGES.cloud_token_planted).toBe(
      "a breadcrumb that is not retired, orphaned or abandoned carries this cloud token's key: retire it (or abandon its refused retirement) " +
        "first, then delete the token (deleting it now would leave the key planted with nothing watching it)",
    );
  });

  it("a profile named default, in any letter case, is refused for either kind, saying why; a drawn one is never default", async () => {
    const s = await setup();
    for (const provider of ["aws", "azure"] as const) {
      const cloud = provider === "aws" ? await armedToken(s, "aws") : await armedToken(s, "azure");
      const kind = provider === "aws" ? {} : { kind: "azure_profile", path: `/home/alice/.azure/sp${++n}.json` };
      const before = breadcrumbCount(s.db);
      for (const profile of ["default", "DEFAULT"]) {
        const res = await plant(s, cloudPlant(cloud.id, { ...kind, profile }));
        expect(res.statusCode, profile).toBe(400);
        expect(res.json(), profile).toEqual({ error: "invalid_request", message: `profile: ${CLOUD_PROFILE_NOT_DEFAULT}` });
      }
      expect(breadcrumbCount(s.db)).toBe(before);
      const drawn = await planted(s, cloudPlant(cloud.id, kind));
      expect(drawn.username.toLowerCase()).not.toBe("default");
    }
    // The credentials file the console downloads is written with the drawn profile, never default.
    const cloud = await armedToken(s, "aws");
    const file = await inject(s, { method: "GET", url: `/api/v1/tokens/${cloud.id}/cloud/credentials`, headers: s.admin });
    expect(file.statusCode).toBe(200);
    expect(file.body).toMatch(/^\[[a-z0-9._-]+\]$/m);
    expect(file.body).not.toMatch(/^\[default\]$/im);
  });

  it("two plants racing on one token: one wins", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const b = await agentFixture(s.app, { hostname: "ws02", admin: s.admin });
    await heartbeat(s, b);
    const results = await Promise.all([
      plant(s, cloudPlant(cloud.id, { profile: "ops" })),
      plant(s, cloudPlant(cloud.id, { profile: "ops" }), s.admin, b.agentId),
      plant(s, cloudPlant(cloud.id)),
    ]);
    expect(results.map((r) => r.statusCode).sort()).toEqual([201, 409, 409]);
    for (const r of results.filter((x) => x.statusCode === 409)) expect(r.json()).toMatchObject({ error: "cloud_token_in_use" });
    expect(breadcrumbCount(s.db)).toBe(1);
  });

  it("re-arming a key a breadcrumb carries is refused", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const row = await planted(s, cloudPlant(cloud.id));
    const before = await cloudStatusOf(s, cloud.id);
    const res = await arm(s, cloud.id, awsArm());
    expect(res.statusCode).toBe(409);
    expect(res.json()).toMatchObject({ error: "key_in_use" });
    expect(await cloudStatusOf(s, cloud.id)).toEqual(before);
    // Retired, the key is still the one the planted file held: still refused.
    await retire(s, row.id);
    expect((await arm(s, cloud.id, awsArm())).json()).toMatchObject({ error: "key_in_use" });
    const [removal] = (await heartbeat(s, s.a)).removals;
    await heartbeat(s, s.a, { removal_results: [{ id: removal!.id, outcome: "removed" }] });
    expect(await one(s, row.id)).toMatchObject({ state: "retired" });
    expect((await arm(s, cloud.id, awsArm())).json()).toMatchObject({ error: "key_in_use" });
    expect(await cloudStatusOf(s, cloud.id)).toEqual(before);
    // A token no breadcrumb carries re-arms as before.
    const free = await armedToken(s, "aws");
    expect((await arm(s, free.id, awsArm())).statusCode).toBe(200);
  });

  it("the list shows target null and the cloud status; a deleted cloud token shows missing", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const row = await planted(s, cloudPlant(cloud.id));
    const agentList = (await inject(s, { method: "GET", url: `/api/v1/agents/${s.a.agentId}/breadcrumbs`, headers: s.admin })).json();
    expect(breadcrumbListSchema.parse(agentList)[0]).toMatchObject({ id: row.id, target: null, cloud: { status: "active", armed: true } });
    expect((await setStatus(s, cloud.id, "paused")).statusCode).toBe(200);
    expect((await one(s, row.id)).cloud).toMatchObject({ status: "paused", armed: true, keyId: cloud.keyId });
    expect((await setStatus(s, cloud.id, "revoked")).statusCode).toBe(200);
    expect((await one(s, row.id)).cloud).toMatchObject({ status: "revoked" });
    // Deleting the token is refused while the breadcrumb is not final: its key would be planted and watched by nothing.
    const del = () => inject(s, { method: "DELETE", url: `/api/v1/tokens/${cloud.id}?hard=true`, headers: s.admin });
    const planted409 = { error: "cloud_token_planted", message: CLOUD_REFUSAL_MESSAGES.cloud_token_planted };
    const pending = await del();
    expect(pending.statusCode).toBe(409);
    expect(pending.json()).toEqual(planted409);
    expect(auditRows(s.db, "token.delete")[0]).toMatchObject({ outcome: "error", detail: { error: "cloud_token_planted" } });
    expect((await retire(s, row.id)).json()).toMatchObject({ state: "retiring" });
    expect((await del()).json()).toEqual(planted409);
    expect(await cloudStatusOf(s, cloud.id)).toMatchObject({ state: "armed", breadcrumbId: row.id });
    // Retired (final): the token may go, its secrets with it, and the breadcrumb says so.
    const [removal] = (await heartbeat(s, s.a)).removals;
    await heartbeat(s, s.a, { removal_results: [{ id: removal!.id, outcome: "removed" }] });
    expect((await del()).statusCode).toBe(200);
    expect((await one(s, row.id)).cloud).toEqual({ tokenId: cloud.id, provider: "aws", status: "missing", armed: false, keyId: null });
    const analyst = bearer(makeKey(s.db, "analyst").key);
    const gone = await reveal(s, row.id, analyst);
    expect(gone.statusCode).toBe(404);
    expect(gone.json()).toEqual({ error: "not_found", message: CLOUD_REVEAL_GONE });
    // Said as it is: the token and its stored key went; the breadcrumb was final first, and its state says which.
    expect(CLOUD_REVEAL_GONE).toBe(
      "the cloud token was deleted, and its stored key with it; this breadcrumb was retired, orphaned or abandoned first (see its state)",
    );
    // A sensor breadcrumb's row is unchanged by this: cloud null, target set (breadcrumbs.test.ts covers it).
  });

  it("a bulk delete naming a token a live breadcrumb carries deletes nothing; a soft revoke is allowed", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const free = await armedToken(s, "aws");
    const other = await mkToken(s, "web_bug");
    await planted(s, cloudPlant(cloud.id));
    const bulk = await inject(s, {
      method: "POST",
      url: "/api/v1/tokens/bulk",
      headers: s.admin,
      payload: { ids: [other, cloud.id, free.id], action: "delete" },
    });
    expect(bulk.statusCode).toBe(409);
    expect(bulk.json()).toMatchObject({ error: "cloud_token_planted" });
    expect((bulk.json() as { message: string }).message).toContain(cloud.id);
    const ids = ((await inject(s, { method: "GET", url: "/api/v1/tokens", headers: s.admin })).json() as { id: string }[]).map((t) => t.id);
    for (const id of [other, cloud.id, free.id]) expect(ids).toContain(id);
    // Revoking keeps the row and its secrets: allowed, the breadcrumb shows it.
    expect((await inject(s, { method: "DELETE", url: `/api/v1/tokens/${cloud.id}`, headers: s.admin })).statusCode).toBe(200);
    expect(await cloudStatusOf(s, cloud.id)).toMatchObject({ state: "armed" });
    // Without it the bulk delete goes through.
    const rest = await inject(s, { method: "POST", url: "/api/v1/tokens/bulk", headers: s.admin, payload: { ids: [other, free.id], action: "delete" } });
    expect(rest.statusCode).toBe(200);
  });

  it("reveal gives the cloud secret to credentials:reveal only, audited", async () => {
    const s = await setup();
    for (const provider of ["aws", "azure"] as const) {
      const cloud = provider === "aws" ? await armedToken(s, "aws") : await armedToken(s, "azure");
      const row = await planted(
        s,
        cloudPlant(cloud.id, provider === "aws" ? {} : { kind: "azure_profile", path: `/home/alice/.azure/sp${++n}.json` }),
      );
      const analyst = bearer(makeKey(s.db, "analyst").key);
      const res = await reveal(s, row.id, analyst);
      expect(res.statusCode).toBe(200);
      expect(res.headers["cache-control"]).toBe("no-store");
      expect(res.json()).toEqual({ password: cloud.secret });
      for (const role of ["operator", "viewer"] as const) {
        const refused = await reveal(s, row.id, bearer(makeKey(s.db, role).key));
        expect(refused.statusCode, role).toBe(403);
        expect(refused.body).not.toContain(cloud.secret);
      }
      const audits = auditRows(s.db, "breadcrumb.reveal").filter((r) => r.targetId === row.id);
      expect(audits.map((r) => r.outcome).sort()).toEqual(["denied", "denied", "ok"]);
      expect(audits.find((r) => r.outcome === "ok")?.detail).toEqual({
        kind: provider === "aws" ? "aws_profile" : "azure_profile",
        agentId: s.a.agentId,
        targetTokenId: cloud.id,
        state: "pending",
      });
      expect(JSON.stringify(audits)).not.toContain(cloud.secret);
      expect(s.log()).not.toContain(cloud.secret);
    }
  });

  it("retire sends a removal as for any breadcrumb", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const row = await planted(s, cloudPlant(cloud.id));
    const res = await retire(s, row.id);
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ state: "retiring", target: null, cloud: { tokenId: cloud.id } });
    const answer = await heartbeat(s, s.a);
    expect(answer.sensors.map((x) => x.id)).not.toContain(row.id);
    expect(answer.removals).toEqual([{ id: expect.any(String), path: row.path }]);
    await heartbeat(s, s.a, { removal_results: [{ id: answer.removals[0]!.id, outcome: "removed" }] });
    expect(await one(s, row.id)).toMatchObject({ state: "retired" });
    expect((await heartbeat(s, s.a)).removals).toEqual([]);
  });

  it("the secret key is in no log, audit row, error message or list answer: plant, list, deliver, retire, a refused plant", async () => {
    const s = await setup();
    const aws = await armedToken(s, "aws");
    const az = await armedToken(s, "azure");
    const secrets = [aws.secret, az.secret];
    const b = await agentFixture(s.app, { hostname: "ws02", admin: s.admin });
    await heartbeat(s, b);
    const rows = [
      await planted(s, cloudPlant(aws.id)),
      await planted(s, cloudPlant(az.id, { kind: "azure_profile", path: "/home/alice/.azure/deploy.env" })),
    ];
    // Refused plants: in use, a refused path, a bad body naming the token.
    await plant(s, cloudPlant(aws.id));
    await plant(s, cloudPlant(az.id, { path: "/etc/passwd" }));
    await plant(s, { kind: "aws_profile", path: "/home/alice/.aws/x", cloudTokenId: aws.id, target: {} });
    await list(s);
    await inject(s, { method: "GET", url: `/api/v1/agents/${s.a.agentId}/breadcrumbs`, headers: s.admin });
    for (const url of ["/api/v1/agents", "/api/v1/tokens", `/api/v1/tokens/${aws.id}`, `/api/v1/tokens/${az.id}`, "/api/v1/audit"]) {
      await inject(s, { method: "GET", url, headers: s.admin });
    }
    // Delivery: the planting agent's answer carries each file once, in its content; no other agent's does.
    const mine = await heartbeat(s, s.a);
    for (const [i, secret] of secrets.entries()) {
      const sensor = mine.sensors.find((x) => x.id === rows[i]!.id);
      expect(String(sensor?.config["content"])).toContain(secret);
      expect(mine.body.split(secret).length - 1).toBe(1);
    }
    s.seen.push((await heartbeat(s, b)).body);
    await heartbeat(s, s.a, { sensors: rows.map((r) => ({ id: r.id, kind: "planted_credential", state: "failed", panics: 0, error: "x" })) });
    for (const r of rows) await retire(s, r.id);
    const removals = (await heartbeat(s, s.a)).removals;
    s.seen.push(JSON.stringify(removals));
    await heartbeat(s, s.a, { removal_results: removals.map((r) => ({ id: r.id, outcome: "removed" })) });
    await list(s);
    const audit = JSON.stringify(auditRows(s.db));
    for (const secret of secrets) {
      for (const [i, body] of s.seen.entries()) expect(body.includes(secret), `answer ${i}`).toBe(false);
      expect(audit.includes(secret)).toBe(false);
      expect(s.log().includes(secret)).toBe(false);
      for (const r of rows) expect(rawContent(s.db, r.id).content.includes(secret)).toBe(false);
    }
    expect(s.seen.length).toBeGreaterThan(15);
  });

  it("the caller-holding test still holds", () => {
    const src = dirname(fileURLToPath(import.meta.url));
    const sources: [string, string][] = [];
    const walk = (d: string) => {
      for (const name of readdirSync(d)) {
        const p = join(d, name);
        if (statSync(p).isDirectory()) walk(p);
        else if (p.endsWith(".ts") && !p.endsWith(".test.ts")) sources.push([relative(src, p), readFileSync(p, "utf8")]);
      }
    };
    walk(src);
    const callers = (fn: string, home: string) =>
      sources
        .filter(([rel, text]) => rel !== home && new RegExp(`\\b${fn}\\b`).test(text))
        .map(([rel]) => rel)
        .sort();
    expect(callers("breadcrumbFilesForAgent", "breadcrumbs/store.ts")).toEqual(["breadcrumbs/deliver.ts"]);
    expect(callers("breadcrumbPassword", "breadcrumbs/store.ts")).toEqual(["routes/breadcrumbs.ts"]);
    expect(callers("cloudKeySecretForReveal", "cloud/store.ts")).toEqual(["routes/breadcrumbs.ts"]);
    expect(callers("cloudCredentialsFile", "cloud/store.ts")).toEqual(["decoy-files.ts", "routes/breadcrumbs.ts", "routes/cloud.ts"]);
  });
});

describe("one key, one place: a breadcrumb and a sensor's decoy file never carry the same cloud token", () => {
  const share = async (s: Stack, tokenId: string, agent: AgentFixture = s.a, name = "credentials") =>
    inject(s, {
      method: "PUT",
      url: `/api/v1/agents/${agent.agentId}/sensors`,
      headers: s.admin,
      payload: {
        sensors: [{ kind: "smb", config: { share: "Finance", files: [{ name, token_id: tokenId }] } }],
        sensorsVersion: await sensorsVersionOf(s.app, s.admin, agent.agentId),
      },
    });
  const noSensors = async (s: Stack, agent: AgentFixture = s.a) =>
    inject(s, {
      method: "PUT",
      url: `/api/v1/agents/${agent.agentId}/sensors`,
      headers: s.admin,
      payload: { sensors: [], sensorsVersion: await sensorsVersionOf(s.app, s.admin, agent.agentId) },
    });

  it("a share may not serve a token a breadcrumb holds; a released breadcrumb holds none", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const crumb = await planted(s, cloudPlant(cloud.id));
    const b = await agentFixture(s.app, { hostname: "ws02", admin: s.admin });
    await heartbeat(s, b);
    for (const agent of [s.a, b]) {
      const res = await share(s, cloud.id, agent);
      expect(res.statusCode, res.body).toBe(409);
      expect(res.json()).toEqual({ error: "cloud_token_in_use", message: cloudTokenCarriedMessage("smb", "credentials", cloud.id) });
      expect(res.body).not.toContain(cloud.secret);
    }
    // Nothing was saved: the share serves nothing.
    const beat = await heartbeat(s, b);
    expect(beat.sensors.find((x) => x.kind === "smb")).toBeUndefined();
    // Released (refused before a write, then abandoned): the token is free for a share.
    await heartbeat(s, s.a);
    const notOurs = "path refused (exists_not_ours): a file is at the path that this agent did not create";
    await heartbeat(s, s.a, { sensors: [{ id: crumb.id, kind: "planted_credential", state: "failed", panics: 0, error: notOurs }] });
    await retire(s, crumb.id);
    expect((await inject(s, { method: "POST", url: `/api/v1/breadcrumbs/${crumb.id}/abandon`, headers: s.admin })).statusCode).toBe(200);
    expect((await share(s, cloud.id, b)).statusCode).toBe(200);
  });

  it("a plant may not carry a token any sensor's decoy file names; once the file is gone, a key never delivered may be planted", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const b = await agentFixture(s.app, { hostname: "ws02", admin: s.admin });
    await heartbeat(s, b);
    expect((await share(s, cloud.id, b)).statusCode).toBe(200);
    const res = await plant(s, cloudPlant(cloud.id));
    expect(res.statusCode).toBe(409);
    expect(res.json()).toEqual({ error: "cloud_token_in_use", message: cloudTokenServedMessage });
    expect(breadcrumbCount(s.db)).toBe(0);
    // Its own agent too.
    expect((await plant(s, cloudPlant(cloud.id), s.admin, b.agentId)).statusCode).toBe(409);
    // Heartbeats that carried no bytes of it (an agent too old for decoy files, then one that says it holds the
    // file already): never served by this server.
    const beat = await heartbeat(s, b);
    const listed = (beat.sensors.find((x) => x.kind === "smb")?.config["files"] ?? []) as { sha256?: string; data?: string }[];
    expect(listed[0]?.sha256).toMatch(/^[0-9a-f]{64}$/);
    const held = await heartbeat(s, b, { decoy_have: [listed[0]!.sha256] });
    for (const answer of [beat, held]) {
      const files = (answer.sensors.find((x) => x.kind === "smb")?.config["files"] ?? []) as { data?: string }[];
      expect(files.every((f) => f.data === undefined)).toBe(true);
    }
    // The sensor's file removed (another token's file in its place): the plant goes through, and the token is the breadcrumb's.
    expect((await noSensors(s, b)).statusCode).toBe(200);
    const other = await armedToken(s, "aws");
    expect((await share(s, other.id, b)).statusCode).toBe(200);
    expect((await plant(s, cloudPlant(cloud.id))).statusCode).toBe(201);
    expect((await share(s, cloud.id, b)).statusCode).toBe(409);
  });

  it("a token saved in a sensor while not armed, then armed after the file is gone, was never served", async () => {
    const s = await setup();
    const id = await mkToken(s, "aws_keys");
    const b = await agentFixture(s.app, { hostname: "ws02", admin: s.admin });
    await heartbeat(s, b);
    expect((await share(s, id, b)).statusCode).toBe(200);
    await heartbeat(s, b, { decoy_have: [] });
    expect((await noSensors(s, b)).statusCode).toBe(200);
    expect((await arm(s, id, awsArm())).statusCode).toBe(200);
    expect((await plant(s, cloudPlant(id))).statusCode).toBe(201);
  });

  it("a key a sensor delivered stays held after its file is gone, through a re-arm with the same key, until a new key is armed", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const b = await agentFixture(s.app, { hostname: "ws02", admin: s.admin });
    await heartbeat(s, b);
    expect((await share(s, cloud.id, b)).statusCode).toBe(200);
    // The heartbeat that carries the file's bytes serves the key.
    const beat = await heartbeat(s, b, { decoy_have: [] });
    const smb = beat.sensors.find((x) => x.kind === "smb");
    const files = (smb?.config["files"] ?? []) as { data?: string }[];
    expect(files.map((f) => (f.data ? Buffer.from(f.data, "base64").toString() : "")).join("|")).toContain(cloud.secret);
    expect((await noSensors(s, b)).statusCode).toBe(200);
    // On another host, or the same: refused, the file being gone.
    for (const agent of [s.a.agentId, b.agentId]) {
      const res = await plant(s, cloudPlant(cloud.id), s.admin, agent);
      expect(res.statusCode).toBe(409);
      expect(res.json()).toEqual({ error: "cloud_token_in_use", message: CLOUD_KEY_SERVED_MESSAGE });
      expect(res.body).not.toContain(cloud.secret);
    }
    // The same key armed again: still the key that was served.
    expect((await arm(s, cloud.id, cloud.key)).statusCode).toBe(200);
    expect((await plant(s, cloudPlant(cloud.id))).json()).toEqual({ error: "cloud_token_in_use", message: CLOUD_KEY_SERVED_MESSAGE });
    // The same key id with another secret is a new key (as a new client secret of one Azure app is).
    const sameId = { ...awsArm(), accessKeyId: cloud.key.accessKeyId };
    expect((await arm(s, cloud.id, sameId)).statusCode).toBe(200);
    expect((await plant(s, cloudPlant(cloud.id))).statusCode).toBe(201);
    expect(breadcrumbCount(s.db)).toBe(1);
  });

  it("a new key armed after a delivery frees the token; a row from before the column was never served", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const b = await agentFixture(s.app, { hostname: "ws02", admin: s.admin });
    await heartbeat(s, b);
    expect((await share(s, cloud.id, b)).statusCode).toBe(200);
    await heartbeat(s, b, { decoy_have: [] });
    expect((await noSensors(s, b)).statusCode).toBe(200);
    expect((await arm(s, cloud.id, awsArm())).statusCode).toBe(200);
    expect((await plant(s, cloudPlant(cloud.id))).statusCode).toBe(201);
    // A served nonce cleared (a row from before the column): not held.
    const t = await armedToken(s, "aws");
    expect((await share(s, t.id, b)).statusCode).toBe(200);
    await heartbeat(s, b, { decoy_have: [] });
    expect((await noSensors(s, b)).statusCode).toBe(200);
    expect((await plant(s, cloudPlant(t.id))).statusCode).toBe(409);
    clientOf(s.db).prepare("UPDATE cloud_decoys SET served_nonce = NULL WHERE token_id = ?").run(t.id);
    expect((await plant(s, cloudPlant(t.id))).statusCode).toBe(201);
  });

  it("a breadcrumb whose file was ever written holds the token from every share for good: retired or orphaned", async () => {
    const s = await setup();
    const b = await agentFixture(s.app, { hostname: "ws02", admin: s.admin });
    await heartbeat(s, b);
    for (const end of ["retired", "orphaned"] as const) {
      const cloud = await armedToken(s, "aws");
      const owner = end === "orphaned" ? await agentFixture(s.app, { hostname: "ws03", admin: s.admin }) : s.a;
      if (end === "orphaned") await heartbeat(s, owner);
      const row = await planted(s, cloudPlant(cloud.id), s.admin, owner.agentId);
      await heartbeat(s, owner);
      await heartbeat(s, owner, { sensors: [{ id: row.id, kind: "planted_credential", state: "running", panics: 0 }] });
      if (end === "retired") {
        await retire(s, row.id);
        const [removal] = (await heartbeat(s, owner)).removals;
        await heartbeat(s, owner, { removal_results: [{ id: removal!.id, outcome: "removed" }] });
      } else {
        expect((await inject(s, { method: "DELETE", url: `/api/v1/agents/${owner.agentId}`, headers: s.admin })).statusCode).toBe(200);
      }
      expect(await one(s, row.id), end).toMatchObject({ state: end });
      const res = await share(s, cloud.id, b);
      expect(res.statusCode, end).toBe(409);
      expect(res.json()).toMatchObject({ error: "cloud_token_in_use" });
    }
  });

  it("racing a plant and a share save on one token: at most one wins, in either order", async () => {
    for (const first of ["plant", "share"] as const) {
      const s = await setup();
      const cloud = await armedToken(s, "aws");
      const b = await agentFixture(s.app, { hostname: "ws02", admin: s.admin });
      await heartbeat(s, b);
      const runs = [() => plant(s, cloudPlant(cloud.id)), () => share(s, cloud.id, b)];
      const results = await Promise.all(first === "plant" ? runs.map((r) => r()) : [...runs].reverse().map((r) => r()));
      const codes = results.map((r) => r.statusCode).sort();
      expect(codes.filter((c) => c === 409), first).toHaveLength(1);
      expect(codes.filter((c) => c === 200 || c === 201), first).toHaveLength(1);
    }
  });

  it("the words say which side holds the key", () => {
    expect(cloudTokenServedMessage).toBe(
      "a sensor's decoy file (on a share or in a honeypot's files) already carries this cloud token's key: a key is planted in one place only; " +
        "remove that file from its sensor, or make a new cloud token for this breadcrumb",
    );
    expect(cloudTokenCarriedMessage("smb", "credentials", "abcdefabcdef")).toBe(
      'sensor "smb" file "credentials": a breadcrumb already carries the key of cloud token abcdefabcdef (planted now, or at some time ' +
        "before): a key is planted in one place only; make a new cloud token for this file",
    );
  });
});

describe("a cloud token's hard delete takes its key out of every breadcrumb's stored file", () => {
  for (const sealed of [true, false]) {
    it(`the rendered file is cleared in the same transaction (${sealed ? "with" : "without"} a master key)`, async () => {
      if (!sealed) delete process.env.F0_MASTER_KEY;
      const s = await setup();
      const cloud = await armedToken(s, "aws");
      const row = await planted(s, cloudPlant(cloud.id));
      const keep = await armedToken(s, "aws");
      const other = await planted(s, cloudPlant(keep.id));
      const raw = () => clientOf(s.db).prepare("SELECT * FROM breadcrumbs WHERE id = ?").get(row.id) as Record<string, unknown>;
      await heartbeat(s, s.a);
      await heartbeat(s, s.a, { sensors: [{ id: row.id, kind: "planted_credential", state: "running", panics: 0 }] });
      await retire(s, row.id);
      const [removal] = (await heartbeat(s, s.a)).removals;
      await heartbeat(s, s.a, { removal_results: [{ id: removal!.id, outcome: "removed" }] });
      expect(String(raw()["content"]).startsWith(SEALED_PREFIX)).toBe(sealed);
      if (!sealed) expect(String(raw()["content"])).toContain(cloud.secret);
      const del = await inject(s, { method: "DELETE", url: `/api/v1/tokens/${cloud.id}?hard=true`, headers: s.admin });
      expect(del.statusCode, del.body).toBe(200);
      const after = raw();
      expect(after["content"]).toBeNull();
      expect(after["state"]).toBe("retired");
      expect(JSON.stringify(after)).not.toContain(cloud.secret);
      expect(JSON.stringify(after)).not.toContain(cloud.keyId);
      // The reveal says so, and another token's breadcrumb keeps its file.
      const gone = await reveal(s, row.id, bearer(makeKey(s.db, "analyst").key));
      expect(gone.json()).toEqual({ error: "not_found", message: CLOUD_REVEAL_GONE });
      expect(rawContent(s.db, other.id).content).not.toBeNull();
      // The bulk delete clears it too.
      const third = await armedToken(s, "aws");
      const r3 = await planted(s, cloudPlant(third.id));
      await retire(s, r3.id);
      const [rm3] = (await heartbeat(s, s.a)).removals;
      await heartbeat(s, s.a, { removal_results: [{ id: rm3!.id, outcome: "removed" }] });
      const bulk = await inject(s, { method: "POST", url: "/api/v1/tokens/bulk", headers: s.admin, payload: { action: "delete", ids: [third.id] } });
      expect(bulk.statusCode, bulk.body).toBe(200);
      expect(rawContent(s.db, r3.id).content).toBeNull();
    });
  }
});

describe("a cloud breadcrumb is not delivered while its cloud token is not active", () => {
  it("paused or revoked: a pending one is refused by the API (said in the list), delivered again once active; a planted one stays", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const pending = await planted(s, cloudPlant(cloud.id));
    const other = await armedToken(s, "aws");
    const watched = await planted(s, cloudPlant(other.id));
    await heartbeat(s, s.a);
    await heartbeat(s, s.a, { sensors: [{ id: watched.id, kind: "planted_credential", state: "running", panics: 0 }] });
    // pending was sent once above: make it a row never sent, as a fresh plant on a paused token would be.
    clientOf(s.db).prepare("UPDATE breadcrumbs SET write_state = 'none' WHERE id = ?").run(pending.id);
    for (const status of ["paused", "revoked"] as const) {
      expect((await setStatus(s, cloud.id, status)).statusCode).toBe(200);
      expect((await setStatus(s, other.id, status)).statusCode).toBe(200);
      const beat = await heartbeat(s, s.a);
      const sent = beat.sensors.map((x) => x.id);
      expect(sent, status).not.toContain(pending.id);
      expect(beat.body, status).not.toContain(cloud.secret);
      // A file already planted stays planted, and watched.
      expect(sent, status).toContain(watched.id);
      expect(await one(s, watched.id), status).toMatchObject({ state: "planted" });
      expect(await one(s, pending.id), status).toMatchObject({ state: "refused", stateError: cloudTokenInactiveReason(status) });
      // Nothing was sent: what is known of the write is as it was.
      expect(clientOf(s.db).prepare("SELECT write_state FROM breadcrumbs WHERE id = ?").get(pending.id)).toEqual({ write_state: "none" });
    }
    expect((await setStatus(s, cloud.id, "active")).statusCode).toBe(200);
    const again = await heartbeat(s, s.a);
    expect(again.sensors.map((x) => x.id)).toContain(pending.id);
    expect(cloudTokenInactiveReason("paused")).toBe(
      "its cloud token is paused: its key is not planted until the token is active again (a file already planted stays planted, and watched)",
    );
  });
});

describe("a refusal the agent may have cut proves nothing", () => {
  it("is judged as the agent sent it, before it is trimmed: 500 bytes ending in spaces is a cut text", async () => {
    const s = await setup();
    const cloud = await armedToken(s, "aws");
    const row = await planted(s, cloudPlant(cloud.id));
    await heartbeat(s, s.a);
    const head = "path refused (denied): /home/alice/";
    // The agent's cut (500 bytes, agent/internal/sensors/guard.go maxStateError) fell in "... this agent wrote".
    const sent = `${head}${"d".repeat(500 - head.length - 4)}    `;
    expect(Buffer.byteLength(sent)).toBe(500);
    await heartbeat(s, s.a, { sensors: [{ id: row.id, kind: "planted_credential", state: "failed", panics: 0, error: sent }] });
    expect(await one(s, row.id)).toMatchObject({ state: "refused", stateError: sent.trim() });
    expect(clientOf(s.db).prepare("SELECT write_state FROM breadcrumbs WHERE id = ?").get(row.id)).toEqual({ write_state: "delivered" });
  });
});
