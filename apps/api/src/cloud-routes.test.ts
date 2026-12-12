/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes, randomInt } from "node:crypto";
import { Writable } from "node:stream";
import type Database from "better-sqlite3";
import { desc, eq } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { cloudDecoyStatusSchema, cloudRefusalSchema, tokenResponseSchema } from "@f0/deception-shared";
import type { Db } from "./db/index.js";
import { auditLog } from "./db/schema.js";
import { SEALED_PREFIX } from "./sealing.js";
import { CLOUD_FORBIDDEN_MESSAGES } from "./routes/cloud.js";
import { buildServer } from "./server.js";
import { bearer, makeKey } from "./test-helpers.js";
import { REVEALS_PER_MINUTE } from "./vault.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_MASTER_KEY", "F0_GATEWAY_ORIGIN", "F0_AGENT_RELEASE_DIR"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const ORIGIN = "https://ingest.example.com";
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
  process.env.F0_GATEWAY_ORIGIN = ORIGIN;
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

interface Stack {
  app: FastifyInstance;
  db: Db;
  admin: Record<string, string>;
  log: () => string;
  mkToken(type: string): Promise<string>;
  module(id: string, headers?: Record<string, string>): Promise<LightMyRequestResponse>;
  arm(id: string, body: unknown, headers?: Record<string, string>): Promise<LightMyRequestResponse>;
  credentials(id: string, headers?: Record<string, string>): Promise<LightMyRequestResponse>;
  audits(action: string): { actorKind: string; targetType: string | null; targetId: string | null; outcome: string; detail: unknown }[];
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
  const app = built.app;
  const admin = bearer(ADMIN);
  return {
    app,
    db: built.db,
    admin,
    log: () => text,
    async mkToken(type) {
      const res = await app.inject({ method: "POST", url: "/api/v1/tokens", headers: admin, payload: { type, memo: "m" } });
      expect(res.statusCode, res.body).toBe(201);
      return (res.json() as { id: string }).id;
    },
    module: (id, headers = admin) => app.inject({ method: "GET", url: `/api/v1/tokens/${id}/cloud/module`, headers }),
    arm: (id, body, headers = admin) =>
      app.inject({ method: "POST", url: `/api/v1/tokens/${id}/cloud/arm`, headers, payload: body as Record<string, unknown> }),
    credentials: (id, headers = admin) => app.inject({ method: "GET", url: `/api/v1/tokens/${id}/cloud/credentials`, headers }),
    audits: (action) =>
      built.db
        .select({
          actorKind: auditLog.actorKind,
          targetType: auditLog.targetType,
          targetId: auditLog.targetId,
          outcome: auditLog.outcome,
          detail: auditLog.detail,
        })
        .from(auditLog)
        .where(eq(auditLog.action, action))
        .orderBy(desc(auditLog.id))
        .all(),
  };
}

const rawRow = (db: Db, tokenId: string) =>
  (db as unknown as { $client: Database.Database }).$client.prepare("SELECT * FROM cloud_decoys WHERE token_id = ?").get(tokenId) as
    | Record<string, string | null>
    | undefined;

/** The ingest secret the module carries: the value of the AWS connection's `value`. */
const awsIngestOf = (module: string) => /\bvalue\s*=\s*"([A-Za-z0-9_-]+)"/.exec(module)?.[1];

describe("the cloud routes", () => {
  it("a viewer cannot fetch the module, arm or download", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const viewer = bearer(makeKey(s.db, "viewer").key);
    for (const res of [await s.module(id, viewer), await s.arm(id, awsArm(), viewer), await s.credentials(id, viewer)]) {
      expect(res.statusCode).toBe(403);
      expect(res.body).not.toContain(ORIGIN);
    }
    expect(rawRow(s.db, id)).toBeUndefined();
    // A viewer still reads the state.
    const read = await s.app.inject({ method: "GET", url: `/api/v1/tokens/${id}`, headers: viewer });
    expect(read.json()).toMatchObject({ cloud: { provider: "aws", state: "not_armed" } });
  });

  it("the two downloads need credentials:reveal as well as tokens:write; arming needs tokens:write", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const operator = bearer(makeKey(s.db, "operator").key);
    const analyst = bearer(makeKey(s.db, "analyst").key);
    const admin = bearer(makeKey(s.db, "admin").key);

    // An operator (tokens:write) is refused both downloads by the missing credentials:reveal, before anything is made.
    for (const res of [await s.module(id, operator), await s.credentials(id, operator)]) {
      expect(res.statusCode).toBe(403);
      expect(res.json()).toEqual({ error: "forbidden", permission: "credentials:reveal" });
    }
    expect(rawRow(s.db, id)).toBeUndefined();
    // It may arm: pasting a key shows no secret.
    const key = awsArm();
    expect((await s.arm(id, key, operator)).statusCode).toBe(200);

    // An analyst (credentials:reveal) is refused them by the missing tokens:write, and arming too.
    const mod = await s.module(id, analyst);
    expect(mod.statusCode).toBe(403);
    expect(mod.json()).toEqual({
      error: "forbidden",
      permission: "tokens:write",
      message: CLOUD_FORBIDDEN_MESSAGES.module,
    });
    const file = await s.credentials(id, analyst);
    expect(file.statusCode).toBe(403);
    expect(file.json()).toEqual({
      error: "forbidden",
      permission: "tokens:write",
      message: CLOUD_FORBIDDEN_MESSAGES.credentials,
    });
    expect(file.body).not.toContain(key.secretAccessKey);
    expect((await s.arm(id, awsArm(), analyst)).json()).toEqual({ error: "forbidden", permission: "tokens:write" });
    expect(rawRow(s.db, id)?.["key_id"]).toBe(key.accessKeyId);

    // Each refusal is an audit row of its own, denied.
    expect(s.audits("token.cloud_module").map((r) => r.outcome)).toEqual(["denied", "denied"]);
    expect(s.audits("token.cloud_credentials").map((r) => r.outcome)).toEqual(["denied", "denied"]);

    // An admin key holds both.
    expect((await s.module(id, admin)).statusCode).toBe(200);
    expect((await s.credentials(id, admin)).body).toContain(key.secretAccessKey);
  });

  it("a revoked token is refused all three, 409 token_inactive; a paused one is not", async () => {
    const s = await setup();
    const revoked = await s.mkToken("aws_keys");
    const paused = await s.mkToken("azure_config");
    expect((await s.module(revoked)).statusCode).toBe(200);
    expect((await s.arm(revoked, awsArm())).statusCode).toBe(200);
    const status = (id: string, value: string) =>
      s.app.inject({ method: "PATCH", url: `/api/v1/tokens/${id}/status`, headers: s.admin, payload: { status: value } });
    expect((await status(revoked, "revoked")).statusCode).toBe(200);
    expect((await status(paused, "paused")).statusCode).toBe(200);
    const before = rawRow(s.db, revoked);
    for (const res of [await s.module(revoked), await s.arm(revoked, awsArm()), await s.credentials(revoked)]) {
      expect(res.statusCode).toBe(409);
      expect(res.json()).toEqual({
        error: "token_inactive",
        message: "this token is revoked: its cloud decoy can no longer be set up, armed or downloaded",
      });
      expect(res.body).not.toContain("aws_secret_access_key");
    }
    expect(rawRow(s.db, revoked)).toEqual(before);
    for (const row of s.audits("token.cloud_arm").slice(0, 1)) expect(row.detail).toMatchObject({ error: "token_inactive" });

    expect((await s.module(paused)).statusCode).toBe(200);
    expect((await s.arm(paused, azureArm())).statusCode).toBe(200);
    expect((await s.credentials(paused)).statusCode).toBe(200);
  });

  it("a module needs the gateway's bare https origin: 409 gateway_origin_not_https names the setting, never credentials", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const pass = "pw" + randomBytes(6).toString("hex");
    const cases: [string, string][] = [
      ["http://127.0.0.1:8080", "http://127.0.0.1:8080"],
      [`https://ops:${pass}@ingest.example.com`, "https://ingest.example.com with a path, query or credentials"],
      ["https://ingest.example.com/hooks?x=1", "https://ingest.example.com with a path, query or credentials"],
      ["ingest.example.com", "not a URL"],
    ];
    for (const [origin, shown] of cases) {
      process.env.F0_GATEWAY_ORIGIN = origin;
      const res = await s.module(id);
      expect(res.statusCode, origin).toBe(409);
      expect(res.json()).toEqual({
        error: "gateway_origin_not_https",
        message:
          "the module needs the gateway's public https origin, which the cloud posts each event to: set F0_GATEWAY_ORIGIN " +
          `on the API to it (https://<host>, no path, query or credentials); it is now ${shown}`,
      });
      expect(res.body).not.toContain(pass);
      expect(res.body).not.toContain("hooks");
    }
    // Refused before the decoy is made, and audited by its code.
    expect(rawRow(s.db, id)).toBeUndefined();
    expect(s.audits("token.cloud_module")[0]).toMatchObject({ outcome: "error", detail: { provider: "aws", error: "gateway_origin_not_https" } });
    expect(JSON.stringify(s.audits("token.cloud_module"))).not.toContain(pass);
    expect(s.log()).not.toContain(pass);
    process.env.F0_GATEWAY_ORIGIN = ORIGIN;
    expect((await s.module(id)).statusCode).toBe(200);
  });

  it("a module and an arm need the gateway origin's host to be a token domain: 409 gateway_origin_not_token_domain", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const az = await s.mkToken("azure_config");
    // The hosts the gateway answers but never as a cloud path: a name below a token domain (its first label is
    // taken for a token id), and a name that is no token domain at all (421).
    for (const host of ["gw.tokens.example.com", "canary.example.net"]) {
      process.env.F0_GATEWAY_ORIGIN = `https://${host}`;
      const message =
        `the gateway answers a cloud event only on a token domain (F0_TOKEN_DOMAINS: tokens.example.com, ingest.example.com), ` +
        `and the origin the cloud would post to is https://${host}: set F0_GATEWAY_ORIGIN on the API to https:// and one of them`;
      for (const res of [await s.module(id), await s.arm(id, awsArm()), await s.module(az)]) {
        expect(res.statusCode, host).toBe(409);
        expect(res.json()).toEqual({ error: "gateway_origin_not_token_domain", message });
      }
      expect(rawRow(s.db, id)).toBeUndefined();
    }
    expect(s.audits("token.cloud_module")[0]).toMatchObject({ outcome: "error", detail: { error: "gateway_origin_not_token_domain" } });
    expect(s.audits("token.cloud_arm")[0]).toMatchObject({ outcome: "error", detail: { error: "gateway_origin_not_token_domain" } });
    // The domains' case and the origin's port do not matter; the bare token domain itself is a cloud path's host.
    process.env.F0_TOKEN_DOMAINS = " Tokens.Example.com , INGEST.example.com";
    for (const origin of ["https://ingest.example.com", "https://tokens.example.com:8443", "https://tokens.example.com"]) {
      process.env.F0_GATEWAY_ORIGIN = origin;
      expect((await s.module(id)).statusCode, origin).toBe(200);
    }
    // Without F0_TOKEN_DOMAINS the API's domain is tokens.example.com, as the gateway's is.
    delete process.env.F0_TOKEN_DOMAINS;
    process.env.F0_GATEWAY_ORIGIN = "https://ingest.example.com";
    expect((await s.module(id)).json()).toMatchObject({ error: "gateway_origin_not_token_domain" });
    process.env.F0_GATEWAY_ORIGIN = "https://tokens.example.com";
    expect((await s.arm(id, awsArm())).statusCode).toBe(200);
    // An origin that is not https is still said so first.
    process.env.F0_GATEWAY_ORIGIN = "http://tokens.example.com";
    expect((await s.module(id)).json()).toMatchObject({ error: "gateway_origin_not_https" });
    expect(cloudRefusalSchema.options).toContain("gateway_origin_not_token_domain");
  });

  it("a download whose audit row cannot be written sends nothing", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const key = awsArm();
    expect((await s.arm(id, key)).statusCode).toBe(200);
    // The audit log refuses the rows, as a full disk or a damaged table would.
    (s.db as unknown as { $client: Database.Database }).$client.exec(
      "CREATE TRIGGER audit_down BEFORE INSERT ON audit_log WHEN NEW.action IN ('token.cloud_module', 'token.cloud_credentials') " +
        "BEGIN SELECT RAISE(ABORT, 'audit log is down'); END",
    );
    const mod = await s.module(id);
    expect(mod.statusCode).toBe(500);
    expect(mod.json()).toEqual({
      error: "audit_unavailable",
      message: "The download could not be recorded in the audit log, so no module was sent.",
    });
    expect(mod.headers["cache-control"]).toBe("no-store");
    expect(mod.body).not.toContain(ORIGIN);
    const file = await s.credentials(id);
    expect(file.statusCode).toBe(500);
    expect(file.json()).toEqual({
      error: "audit_unavailable",
      message: "The download could not be recorded in the audit log, so no credentials file was sent.",
    });
    expect(file.body).not.toContain(key.secretAccessKey);
    expect(file.body).not.toContain(key.accessKeyId);
    expect(s.log()).toContain("audit log write failed: no credentials file was sent");
    expect(s.log()).not.toContain(key.secretAccessKey);

    // With the log writable again both go through, each with one row.
    (s.db as unknown as { $client: Database.Database }).$client.exec("DROP TRIGGER audit_down");
    expect((await s.module(id)).statusCode).toBe(200);
    expect((await s.credentials(id)).body).toContain(key.secretAccessKey);
    expect(s.audits("token.cloud_module")).toHaveLength(1);
    expect(s.audits("token.cloud_credentials")).toHaveLength(1);
  });

  it("the module names the token's URL and secret; a second fetch gives the same text", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const first = await s.module(id);
    expect(first.statusCode, first.body).toBe(200);
    expect(first.headers["content-type"]).toMatch(/^text\/plain/);
    expect(first.headers["cache-control"]).toBe("no-store");
    expect(first.body).toContain(`"${ORIGIN}/${id}/aws"`);
    const ingest = awsIngestOf(first.body);
    expect(ingest).toMatch(/^[A-Za-z0-9_-]{43}$/);
    // Stored sealed: the secret is not in the row.
    expect(rawRow(s.db, id)?.["ingest_secret"]?.startsWith(SEALED_PREFIX)).toBe(true);
    expect(JSON.stringify(rawRow(s.db, id))).not.toContain(ingest!);

    const second = await s.module(id);
    expect(second.body).toBe(first.body);

    const azure = await s.mkToken("azure_config");
    const az = await s.module(azure);
    expect(az.statusCode).toBe(200);
    const azSecret = new RegExp(`"${ORIGIN.replace(/[.\\/]/g, "\\$&")}/${azure}/azure/([A-Za-z0-9_-]{43})"`).exec(az.body)?.[1];
    expect(azSecret).toBeDefined();
    expect(azSecret).not.toBe(ingest);

    // Not a cloud token: refused, and nothing stored.
    const pixel = await s.mkToken("web_bug");
    const res = await s.module(pixel);
    expect(res.statusCode).toBe(400);
    expect(res.json()).toMatchObject({ error: "not_cloud_token" });
    expect(rawRow(s.db, pixel)).toBeUndefined();
    expect((await s.module("nosuchtoken2")).statusCode).toBe(404);
    // Neither secret reached the log.
    expect(s.log()).not.toContain(ingest!);
    expect(s.log()).not.toContain(azSecret!);
  });

  it("arming stores the key and GET shows armed with the key id, never the secret", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const key = awsArm();
    const res = await s.arm(id, key);
    expect(res.statusCode, res.body).toBe(200);
    const status = cloudDecoyStatusSchema.parse(res.json());
    expect(status).toMatchObject({ provider: "aws", state: "armed", keyId: key.accessKeyId, breadcrumbId: null });
    expect(res.body).not.toContain(key.secretAccessKey);
    expect(rawRow(s.db, id)?.["key_secret"]?.startsWith(SEALED_PREFIX)).toBe(true);

    const one = await s.app.inject({ method: "GET", url: `/api/v1/tokens/${id}`, headers: s.admin });
    expect(tokenResponseSchema.parse(one.json()).cloud).toEqual(status);
    expect(one.body).not.toContain(key.secretAccessKey);
    const list = await s.app.inject({ method: "GET", url: "/api/v1/tokens", headers: s.admin });
    const rows = list.json() as { id: string; cloud: unknown }[];
    expect(rows.find((r) => r.id === id)?.cloud).toEqual(status);
    expect(list.body).not.toContain(key.secretAccessKey);
    // Another type has no cloud status.
    const pixel = await s.mkToken("web_bug");
    expect((await s.app.inject({ method: "GET", url: `/api/v1/tokens/${pixel}`, headers: s.admin })).json()).toMatchObject({ cloud: null });

    // The credentials file carries the key.
    const file = await s.credentials(id);
    expect(file.statusCode).toBe(200);
    expect(file.headers["cache-control"]).toBe("no-store");
    expect(file.headers["content-disposition"]).toBe('attachment; filename="credentials"');
    expect(file.body).toContain(`aws_access_key_id = ${key.accessKeyId}\n`);
    expect(file.body).toContain(`aws_secret_access_key = ${key.secretAccessKey}\n`);

    // A re-arm replaces the key.
    const again = awsArm();
    expect((await s.arm(id, again)).json()).toMatchObject({ state: "armed", keyId: again.accessKeyId });
    const after = await s.credentials(id);
    expect(after.body).toContain(again.secretAccessKey);
    expect(after.body).not.toContain(key.secretAccessKey);

    // Azure: the tenant, the client id and the secret.
    const azure = await s.mkToken("azure_config");
    const az = azureArm();
    expect((await s.arm(azure, az)).json()).toMatchObject({ provider: "azure", state: "armed", keyId: az.clientId });
    const env = await s.credentials(azure);
    expect(env.body).toBe(`AZURE_TENANT_ID=${az.tenantId}\nAZURE_CLIENT_ID=${az.clientId}\nAZURE_CLIENT_SECRET=${az.clientSecret}\n`);
    expect(s.log()).not.toContain(key.secretAccessKey);
    expect(s.log()).not.toContain(az.clientSecret);
  });

  it("credentials before arming is 409 not_armed", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const before = await s.credentials(id);
    expect(before.statusCode).toBe(409);
    expect(before.json()).toEqual({
      error: "not_armed",
      message: "this cloud decoy is not armed: apply its module and paste the key back first",
    });
    expect((await s.module(id)).statusCode).toBe(200);
    expect((await s.credentials(id)).statusCode).toBe(409);
    const pixel = await s.mkToken("web_bug");
    expect((await s.credentials(pixel)).json()).toMatchObject({ error: "not_cloud_token" });
    expect((await s.arm(pixel, awsArm())).json()).toMatchObject({ error: "not_cloud_token" });
  });

  it("a malformed id is 400 invalid_key naming accessKeyId, without echoing it", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const good = awsArm();
    const badId = "AK" + "IA" + draw(B32, 16).toLowerCase();
    const res = await s.arm(id, { ...good, accessKeyId: badId });
    expect(res.statusCode).toBe(400);
    expect(res.json()).toEqual({
      error: "invalid_key",
      message: "accessKeyId: 20 characters, AKIA then 16 of A-Z and 2-7",
    });
    expect(res.body).not.toContain(badId);
    expect(res.body).not.toContain(good.secretAccessKey);

    const badSecret = draw(B64, 39);
    const both = await s.arm(id, { accessKeyId: badId, secretAccessKey: badSecret });
    expect(both.json()).toEqual({
      error: "invalid_key",
      message: "accessKeyId: 20 characters, AKIA then 16 of A-Z and 2-7; secretAccessKey: 40 characters of A-Z, a-z, 0-9, / and +",
    });
    expect(both.body).not.toContain(badSecret);
    // An extra field is refused without naming it back; an Azure body on an AWS token too.
    const extra = await s.arm(id, { ...good, note: "hello-there" });
    expect(extra.json()).toEqual({ error: "invalid_key", message: "the body holds accessKeyId and secretAccessKey, nothing else" });
    expect(extra.body).not.toContain("hello-there");
    expect((await s.arm(id, azureArm())).json()).toMatchObject({ error: "invalid_key" });
    const notObject = await s.arm(id, ["text"]);
    expect(notObject.statusCode).toBe(400);
    expect(notObject.json()).toEqual({ error: "invalid_key", message: "the body holds accessKeyId and secretAccessKey, nothing else" });

    const azure = await s.mkToken("azure_config");
    const az = azureArm();
    const azBad = await s.arm(azure, { ...az, tenantId: "nope", clientSecret: "short" });
    expect(azBad.json()).toEqual({
      error: "invalid_key",
      message:
        "tenantId: a UUID, 8-4-4-4-12 hexadecimal digits whose 13th digit is 1 to 8 and 17th is 8, 9, a or b " +
        "(the nil and all-f UUIDs also pass); clientSecret: 16 to 256 characters of A-Z, a-z, 0-9 and ~ . _ + / = -",
    });
    // The words and the check agree: an 8-4-4-4-12 id of no UUID version is refused; the nil UUID and an
    // upper-case UUID pass.
    const noVersion = await s.arm(azure, { ...az, clientId: "12345678-1234-1234-1234-123456789012" });
    expect(noVersion.json()).toMatchObject({ error: "invalid_key", message: expect.stringMatching(/^clientId: a UUID, /) });
    const badVariant = await s.arm(azure, { ...az, clientId: "12345678-1234-4234-c234-123456789012" });
    expect(badVariant.json()).toMatchObject({ error: "invalid_key" });
    expect((await s.arm(azure, { ...az, tenantId: "00000000-0000-0000-0000-000000000000" })).statusCode).toBe(200);
    expect((await s.arm(azure, { ...az, clientId: az.clientId.toUpperCase() })).statusCode).toBe(200);
    // Nothing was armed, and the audit rows record the refusal by its code alone.
    expect(rawRow(s.db, id)?.["key_id"] ?? null).toBeNull();
    for (const row of s.audits("token.cloud_arm").filter((r) => r.targetId === id)) {
      expect(row.outcome).not.toBe("ok");
      expect(row.detail).toMatchObject({ error: "invalid_key" });
      expect(JSON.stringify(row.detail)).not.toContain(badId);
      expect(JSON.stringify(row.detail)).not.toContain(badSecret);
    }
  });

  it("deleting the token removes its row", async () => {
    const s = await setup();
    const soft = await s.mkToken("aws_keys");
    const hard = await s.mkToken("aws_keys");
    const bulk = await s.mkToken("azure_config");
    for (const id of [soft, hard]) expect((await s.arm(id, awsArm())).statusCode).toBe(200);
    expect((await s.arm(bulk, azureArm())).statusCode).toBe(200);
    // A revoke keeps the token, and so its decoy.
    expect((await s.app.inject({ method: "DELETE", url: `/api/v1/tokens/${soft}`, headers: s.admin })).statusCode).toBe(200);
    expect(rawRow(s.db, soft)).toBeDefined();
    expect((await s.app.inject({ method: "DELETE", url: `/api/v1/tokens/${hard}?hard=true`, headers: s.admin })).statusCode).toBe(200);
    expect(rawRow(s.db, hard)).toBeUndefined();
    const res = await s.app.inject({
      method: "POST",
      url: "/api/v1/tokens/bulk",
      headers: s.admin,
      payload: { ids: [bulk], action: "delete" },
    });
    expect(res.statusCode).toBe(200);
    expect(rawRow(s.db, bulk)).toBeUndefined();
    expect(rawRow(s.db, soft)).toBeDefined();
  });

  it("the audit rows name the token and hold no secret", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    const mod = await s.module(id);
    const ingest = awsIngestOf(mod.body)!;
    const key = awsArm();
    await s.arm(id, key);
    await s.credentials(id);
    const expected = {
      "token.cloud_module": { provider: "aws" },
      "token.cloud_arm": { provider: "aws", keyId: key.accessKeyId },
      "token.cloud_credentials": { provider: "aws", keyId: key.accessKeyId },
    };
    for (const [action, detail] of Object.entries(expected)) {
      const rows = s.audits(action);
      expect(rows, action).toHaveLength(1);
      expect(rows[0]).toMatchObject({ actorKind: "env_admin", targetType: "token", targetId: id, outcome: "ok", detail });
    }
    const all = JSON.stringify(
      s.db.select().from(auditLog).all(),
    );
    for (const secret of [ingest, key.secretAccessKey]) {
      expect(all).not.toContain(secret);
      expect(s.log()).not.toContain(secret);
    }
  });

  it("the module and credentials downloads share the reveal limit", async () => {
    const s = await setup();
    const id = await s.mkToken("aws_keys");
    await s.arm(id, awsArm());
    for (let i = 0; i < REVEALS_PER_MINUTE; i++) {
      expect((i % 2 === 0 ? await s.module(id) : await s.credentials(id)).statusCode).toBe(200);
    }
    const limited = await s.credentials(id);
    expect(limited.statusCode).toBe(429);
    expect(limited.body).not.toContain("aws_secret_access_key");
    expect((await s.module(id)).statusCode).toBe(429);
  });
});
