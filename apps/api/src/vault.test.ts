/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type Database from "better-sqlite3";
import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { roleSchema } from "@f0/deception-shared";
import { enqueueAlert } from "./alerts/outbox.js";
import type { AlertPayload, AlertSender } from "./alerts/types.js";
import type { Db } from "./db/index.js";
import { SEALED_COLUMNS, scrubPending } from "./sealed-columns.js";
import { SEALED_PREFIX } from "./sealing.js";
import { buildServer } from "./server.js";
import { agentEvent, agentFixture, bearer, makeKey } from "./test-helpers.js";
import { backfillVault, MAX_LOST_LENGTH, REVEALS_PER_MINUTE, splitCaptured, VAULT_BACKFILL_BATCH } from "./vault.js";

// ---------------------------------------------------------------------------
// Fixtures. Passwords and keys are built at run time: the repository is
// scanned for secret-looking literals.

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_OPEN_MODE",
  "F0_ENROLLMENT_TOKEN",
  "F0_MASTER_KEY",
  "F0_MASTER_KEY_FILE",
  "F0_MASTER_KEY_OLD",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

const ADMIN = "a".repeat(24);
const admin = bearer(ADMIN);
const newPw = (prefix = "pw") => `${prefix}-${randomBytes(6).toString("hex")}`;
const masterKey = () => randomBytes(32).toString("base64");
/** An NTLMv2 hashcat line of the shape the SMB, SMB1 and RDP sensors send, with random parts. */
const hashcatLine = () =>
  `root::CORP:${randomBytes(8).toString("hex")}:${randomBytes(16).toString("hex")}:${randomBytes(24).toString("hex")}`;

type Built = ReturnType<typeof buildServer>;

let dir = "";
let dbPath = "";
const running: Built[] = [];
let sent: Record<string, AlertPayload[]> = {};

const recorder = (kind: string): AlertSender => ({
  async send(_config, alert) {
    (sent[kind] ??= []).push(alert);
  },
});
const senders = { webhook: recorder("webhook"), elasticsearch: recorder("elasticsearch") };

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "f0-vault-"));
  dbPath = join(dir, "api.db");
  sent = { webhook: [], elasticsearch: [] };
  logged = { info: [], error: [] };
});

afterEach(async () => {
  vi.restoreAllMocks();
  while (running.length > 0) {
    const b = running.at(-1);
    if (b) await stop(b);
  }
  rmSync(dir, { recursive: true, force: true });
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

/** A server on the temp-file database with the admin token set, and `key` as its master key (or none). */
async function start(
  opts: { key?: string; internalSecret?: string; now?: () => number; beforeReady?: (b: Built) => void } = {},
): Promise<Built> {
  for (const v of ENV) delete process.env[v];
  process.env.F0_ADMIN_TOKEN = ADMIN;
  if (opts.internalSecret) process.env.F0_INTERNAL_SECRET = opts.internalSecret;
  process.env.F0_ENROLLMENT_TOKEN = "e".repeat(24);
  if (opts.key) process.env.F0_MASTER_KEY = opts.key;
  const built = buildServer({ dbPath, senders, ...(opts.now ? { now: opts.now } : {}) });
  running.push(built);
  opts.beforeReady?.(built);
  await built.app.ready();
  return built;
}

async function stop(b: Built): Promise<void> {
  const i = running.indexOf(b);
  if (i >= 0) running.splice(i, 1);
  await b.app.close();
  client(b.db).close();
}

const client = (db: Db) => (db as unknown as { $client: Database.Database }).$client;
const allRows = (db: Db, table: string) => client(db).prepare(`SELECT * FROM ${table}`).all();

const get = (app: FastifyInstance, url: string, headers: Record<string, string> = admin) =>
  app.inject({ method: "GET", url, headers });
const reveal = (app: FastifyInstance, id: string, headers: Record<string, string> = admin) =>
  app.inject({ method: "POST", url: `/api/v1/incidents/${id}/reveal`, headers, payload: {} });

async function channels(app: FastifyInstance): Promise<void> {
  for (const [kind, url] of [
    ["webhook", "https://hook.example.com/in"],
    ["elasticsearch", "https://es.example.com"],
  ] as const) {
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/alert-channels",
      headers: admin,
      payload: { kind, label: kind, config: { url } },
    });
    expect(res.statusCode, res.body).toBe(201);
  }
}

/** An agent reports an SSH login with `password` to a honeypot token it was given. */
async function sshLogin(b: Built, password = newPw(), extra: Record<string, unknown> = {}) {
  const agent = await agentFixture(b.app, { admin });
  const tokenId = await agent.sensorToken();
  const res = await agent.report({
    tokenId,
    severity: "high",
    event: agentEvent(tokenId, { event: "credential_attempt", user: "root", password, ...extra }),
  });
  expect(res.statusCode, res.body).toBe(201);
  return { agent, tokenId, id: (res.json() as { id: string }).id, pw: password };
}

/** A token row written directly, for incidents written as the released version did. */
function insertToken(db: Db): string {
  const id = `tok${randomBytes(4).toString("hex")}`;
  client(db)
    .prepare("INSERT INTO tokens (id, type, status, config, created_at) VALUES (?, 'web_bug', 'active', '{}', ?)")
    .run(id, new Date().toISOString());
  return id;
}

/** An incident row as the released version wrote it: the event exactly as reported. */
function insertRawIncident(
  db: Db,
  tokenId: string,
  event: Record<string, unknown>,
  opts: { id?: string; seenAt?: string; receivedAt?: string } = {},
): string {
  const id = opts.id ?? `inc_${randomBytes(6).toString("hex")}`;
  const seenAt = opts.seenAt ?? new Date().toISOString();
  client(db)
    .prepare("INSERT INTO incidents (id, token_id, severity, event, seen_at, received_at) VALUES (?, ?, 'high', ?, ?, ?)")
    .run(id, tokenId, JSON.stringify(event), seenAt, opts.receivedAt ?? seenAt);
  return id;
}

function insertRawAlert(db: Db, tokenId: string, event: Record<string, unknown>, id = `alr_${randomBytes(6).toString("hex")}`) {
  const now = new Date().toISOString();
  const payload = {
    kind: "incident",
    alertId: id,
    incidentId: "inc_gone",
    tokenId,
    tokenType: "web_bug",
    severity: "high",
    seenAt: now,
    receivedAt: now,
    event,
  };
  client(db)
    .prepare("INSERT INTO alerts (id, kind, incident_id, token_id, severity, payload, created_at) VALUES (?, 'incident', 'inc_gone', ?, 'high', ?, ?)")
    .run(id, tokenId, JSON.stringify(payload), now);
  return id;
}

const sshEvent = (tokenId: string, password: string) =>
  agentEvent(tokenId, { event: "credential_attempt", user: "root", password });

/** An agent's SSH login event whose password the agent no longer holds. */
const sshEventWithout = (tokenId: string) => agentEvent(tokenId, { event: "credential_attempt", user: "root", auth: "password" });

/** What the retention sweep does to an incident's entries when it deletes their values. */
function markExpired(db: Db, incidentId: string, names: string[]): void {
  const row = client(db).prepare("SELECT event FROM incidents WHERE id = ?").get(incidentId) as { event: string };
  const event = JSON.parse(row.event) as { captured: { name: string; expired?: boolean }[] };
  event.captured = event.captured.map((e) => (names.includes(e.name) ? { ...e, expired: true } : e));
  client(db).prepare("UPDATE incidents SET event = ? WHERE id = ?").run(JSON.stringify(event), incidentId);
}

/** A JSON object nested `depth` levels deep. */
function nested(depth: number): Record<string, unknown> {
  const root: Record<string, unknown> = {};
  let cur = root;
  for (let i = 0; i < depth; i++) {
    const next: Record<string, unknown> = {};
    cur["n"] = next;
    cur = next;
  }
  return root;
}

/** The backfill's progress as it stands once finished. */
const BACKFILL_DONE = { version: 2, incidentsAfter: "", alertsAfter: "", errorsCleared: true, skipped: 0, done: true };

/** What the backfill logs (the scrub's lines), kept off the console. */
let logged: { info: string[]; error: string[] } = { info: [], error: [] };
const log = { info: (m: string) => void logged.info.push(m), error: (m: string) => void logged.error.push(m) };

/** Run the backfill until it says it is done; the passes' results. */
function backfillToDone(b: Built) {
  const passes = [];
  for (let i = 0; i < 20; i++) {
    const r = backfillVault(b.db, b.sealer, undefined, log);
    passes.push(r);
    if (r.done) return passes;
  }
  throw new Error("the backfill did not finish in 20 passes");
}

/** Matches of `pattern` in the database file and each of its sibling files (-wal, -shm). */
function onDisk(pattern: RegExp): string[] {
  const found: string[] = [];
  for (const name of readdirSync(dir).filter((n) => n.startsWith("api.db"))) {
    const text = readFileSync(join(dir, name)).toString("latin1");
    for (const m of text.matchAll(pattern)) found.push(`${m[0]} in ${name}`);
  }
  return found;
}

// ---------------------------------------------------------------------------

describe("splitCaptured", () => {
  const pw = newPw();

  it("splits listed fields out of detail", () => {
    const { event, secrets } = splitCaptured({ kind: "agent", detail: { sensor: "ssh", user: "root", password: pw } });
    expect(event.detail).toEqual({ sensor: "ssh", user: "root" });
    expect(event.captured).toEqual([{ name: "password", length: pw.length }]);
    expect(secrets).toEqual([{ name: "password", value: pw }]);
  });

  it("never leaves a listed field behind, whatever its type", () => {
    for (const v of ["", null, 0, 12345, true, ["a"], { nested: pw }]) {
      const { event } = splitCaptured({ detail: { sensor: "ssh", password: v, hashcat: v } });
      expect(Object.keys(event.detail as object)).toEqual(["sensor"]);
      expect(JSON.stringify(event)).not.toContain(pw);
    }
  });

  it("stores a non-string value as its JSON text, and an empty one as an entry with no secret", () => {
    const { event, secrets } = splitCaptured({ detail: { sensor: "ssh", password: { nested: pw }, hashcat: "" } });
    const text = JSON.stringify({ nested: pw });
    expect(secrets).toEqual([{ name: "password", value: text }]);
    expect(event.captured).toEqual([
      { name: "password", length: text.length },
      { name: "hashcat", length: 0 },
    ]);
    expect(splitCaptured({ detail: { password: null } }).secrets).toEqual([]);
    expect(splitCaptured({ detail: { password: 12345 } }).secrets).toEqual([{ name: "password", value: "12345" }]);
  });

  it("is idempotent and leaves other events alone", () => {
    const first = splitCaptured({ kind: "agent", detail: { sensor: "ssh", password: pw, hashcat: "line" } });
    const second = splitCaptured(first.event);
    expect(second.event).toEqual(first.event);
    expect(second.secrets).toEqual([]);

    const http = {
      kind: "http",
      tokenHint: "abc234def567",
      timestamp: new Date().toISOString(),
      sourceIp: "203.0.113.9",
      http: { method: "GET", host: "abc234def567.tokens.example.com", path: "/abc234def567/pixel.gif" },
    };
    const split = splitCaptured(http);
    expect(split.event).toEqual(http);
    expect(split.secrets).toEqual([]);
  });

  it("works on a copy", () => {
    const input = { kind: "agent", detail: { sensor: "ssh", password: pw } };
    splitCaptured(input);
    expect(input.detail.password).toBe(pw);
  });

  it("drops a captured list supplied by the sender", () => {
    expect(splitCaptured({ kind: "agent", captured: "x" }).event).not.toHaveProperty("captured");
    expect(splitCaptured({ kind: "agent", captured: [{ name: 1 }] }).event).not.toHaveProperty("captured");
    expect(splitCaptured({ kind: "agent", captured: [] }).event).not.toHaveProperty("captured");
    // A valid list is kept and merged by name: the value split now wins.
    const merged = splitCaptured({
      detail: { password: pw },
      captured: [
        { name: "password", length: 1 },
        { name: "other", length: 2 },
      ],
    }).event.captured;
    expect(merged).toEqual([
      { name: "password", length: pw.length },
      { name: "other", length: 2 },
    ]);
  });

  it("matches the listed names only, exactly, and only in a detail object", () => {
    // Shapes no shipped sensor sends: left where they are.
    for (const event of [
      { detail: { sensor: "ssh", Password: pw } },
      { detail: { sensor: "ssh", auth: { password: pw } } },
      { password: pw, detail: { sensor: "ssh" } },
      { detail: [{ password: pw }] },
      { detail: `password=${pw}` },
    ]) {
      const { event: out, secrets } = splitCaptured(event);
      expect(out).toEqual(event);
      expect(secrets).toEqual([]);
    }
  });

  it("keeps a value with NUL, line breaks or great length exactly as sent", () => {
    for (const value of [`a\0b${pw}`, `line1\r\nline2${pw}`, "x".repeat(100_000)]) {
      const { event, secrets } = splitCaptured({ detail: { password: value } });
      expect(secrets).toEqual([{ name: "password", value }]);
      expect(event.captured).toEqual([{ name: "password", length: value.length }]);
    }
  });
});

describe("ingest", () => {
  it("an SSH login's password is in no stored event, alert payload or read route", async () => {
    const b = await start();
    await channels(b.app);
    const { id, tokenId, pw } = await sshLogin(b);
    await b.worker.tick();

    expect(JSON.stringify(allRows(b.db, "incidents"))).not.toContain(pw);
    expect(JSON.stringify(allRows(b.db, "alerts"))).not.toContain(pw);
    expect(sent["webhook"]).toHaveLength(1);
    expect(sent["elasticsearch"]).toHaveLength(1);
    expect(JSON.stringify(sent["webhook"])).not.toContain(pw);
    expect(JSON.stringify(sent["elasticsearch"])).not.toContain(pw);
    for (const url of [
      "/api/v1/incidents",
      `/api/v1/incidents/${id}`,
      `/api/v1/tokens/${tokenId}/incidents`,
      `/api/v1/incidents?q=${pw}`,
    ]) {
      const res = await get(b.app, url);
      expect(res.statusCode, url).toBe(200);
      expect(res.body, url).not.toContain(pw);
    }
    expect((await get(b.app, `/api/v1/incidents/${id}`)).json().event.captured).toEqual([
      { name: "password", length: pw.length },
    ]);
    expect(sent["webhook"]?.[0]?.event).toMatchObject({ captured: [{ name: "password", length: pw.length }] });
  });

  // A detail that is not an object would keep its credential fields: the
  // vault splits only fields of an object detail. Refused at ingest, for
  // every caller, before anything is stored.
  const notObjects: { name: string; detail: (pw: string) => unknown }[] = [
    { name: "an array", detail: (pw) => [{ password: pw }] },
    { name: "a string", detail: (pw) => `password=${pw}` },
    { name: "a number", detail: () => 42 },
    { name: "null", detail: () => null },
  ];
  it.each(notObjects)("a report whose detail is $name is 400 for every caller and stores nothing", async ({ detail }) => {
    const internal = "i".repeat(24);
    const b = await start({ internalSecret: internal });
    await channels(b.app);
    const agent = await agentFixture(b.app, { admin });
    const agentToken = await agent.sensorToken();
    const webToken = insertToken(b.db);
    const pw = newPw();
    const httpEvent = {
      kind: "http",
      tokenHint: webToken,
      timestamp: new Date().toISOString(),
      sourceIp: "203.0.113.9",
      http: { method: "GET", host: `${webToken}.tokens.example.com`, path: `/${webToken}/pixel.gif` },
      detail: detail(pw),
    };
    const answers = [
      await agent.report({ tokenId: agentToken, severity: "high", event: { ...agentEvent(agentToken), detail: detail(pw) } }),
      ...(await Promise.all(
        [bearer(internal), admin, bearer(makeKey(b.db, "admin").key)].map((headers) =>
          b.app.inject({ method: "POST", url: "/api/v1/incidents", headers, payload: { tokenId: webToken, event: httpEvent } }),
        ),
      )),
    ];
    // Agent key, gateway internal secret, admin token, console key.
    expect(answers.map((r) => r.statusCode)).toEqual([400, 400, 400, 400]);
    for (const res of answers) expect(res.json().message).toMatch(/detail must be an object/);
    await b.worker.tick();
    expect(allRows(b.db, "incidents")).toEqual([]);
    expect(allRows(b.db, "incident_secrets")).toEqual([]);
    expect(allRows(b.db, "alerts")).toEqual([]);
    expect(sent["webhook"]).toEqual([]);
    // The same gateway-style event with an object detail is taken, and its
    // password goes to the vault (the agent's case is the test above).
    const ok = await b.app.inject({
      method: "POST",
      url: "/api/v1/incidents",
      headers: bearer(internal),
      payload: { tokenId: webToken, event: { ...httpEvent, detail: { password: pw } } },
    });
    expect(ok.statusCode, ok.body).toBe(201);
    await b.worker.tick();
    expect(allRows(b.db, "incident_secrets")).toHaveLength(1);
    expect(JSON.stringify(allRows(b.db, "incidents"))).not.toContain(pw);
    expect(JSON.stringify(allRows(b.db, "alerts"))).not.toContain(pw);
    expect(JSON.stringify(sent["webhook"])).not.toContain(pw);
    expect(sent["webhook"]).toHaveLength(1);
  });

  // One case per shape a shipped sensor sends (agent/internal/sensors/).
  const hc = hashcatLine();
  const shapes: { name: string; detail: Record<string, unknown>; captured: string | null; value?: string }[] = [
    { name: "ssh credential_attempt", detail: { sensor: "ssh", event: "credential_attempt", user: "root", password: "sshpw-x1", auth: "password", client_version: "SSH-2.0-Go" }, captured: "password", value: "sshpw-x1" },
    { name: "smb ntlm_credentials", detail: { sensor: "smb", event: "ntlm_credentials", username: "root", domain: "CORP", host: "WS1", hashcat: hc }, captured: "hashcat", value: hc },
    { name: "smb1 legacy_credentials", detail: { sensor: "smb", event: "legacy_credentials", protocol: "SMB1-legacy", username: "root", domain: "CORP", hashcat: hc }, captured: "hashcat", value: hc },
    { name: "smb1 ntlm_credentials", detail: { sensor: "smb", event: "ntlm_credentials", protocol: "SMB1", username: "root", domain: "CORP", host: "WS1", hashcat: hc }, captured: "hashcat", value: hc },
    { name: "rdp credssp_credentials", detail: { sensor: "rdp", event: "credssp_credentials", username: "root", domain: "CORP", host: "WS1", hashcat: hc }, captured: "hashcat", value: hc },
    { name: "http_login attempt (length only)", detail: { sensor: "http_login", method: "POST", path: "/login", user_agent: "curl/8", username: "root", password_len: 8 }, captured: null },
    { name: "planted_credential", detail: { sensor: "planted_credential", event: "bait_file_touched", access: "bait_file_read", label: "aws", path: "/home/u/.aws/credentials", before: "1", after: "2" }, captured: null },
    { name: "spool_overflow", detail: { sensor: "agent", event: "spool_overflow", dropped: 3 }, captured: null },
  ];

  it.each(shapes)("each sensor's shape: $name", async ({ detail, captured, value }) => {
    const b = await start();
    const agent = await agentFixture(b.app, { admin });
    const tokenId = await agent.sensorToken();
    const event = { kind: "agent", tokenHint: tokenId, timestamp: new Date().toISOString(), sourceIp: "203.0.113.9", detail: { source_ip: "203.0.113.9", ...detail } };
    const res = await agent.report({ tokenId, severity: "high", event });
    expect(res.statusCode, res.body).toBe(201);
    const id = (res.json() as { id: string }).id;
    const shown = (await get(b.app, `/api/v1/incidents/${id}`)).json() as { event: Record<string, unknown> };
    if (captured === null || value === undefined) {
      expect(shown.event).not.toHaveProperty("captured");
      expect(shown.event["detail"]).toEqual(event.detail);
      expect(allRows(b.db, "incident_secrets")).toEqual([]);
      expect((await reveal(b.app, id)).statusCode).toBe(404);
      return;
    }
    expect(JSON.stringify(allRows(b.db, "incidents"))).not.toContain(value);
    expect(shown.event["captured"]).toEqual([{ name: captured, length: value.length }]);
    expect(shown.event["detail"]).not.toHaveProperty(captured);
    const r = await reveal(b.app, id);
    expect(r.json()).toEqual({ secrets: { [captured]: value } });
  });

  it("a duplicate event stores nothing twice", async () => {
    const b = await start();
    const agent = await agentFixture(b.app, { admin });
    const tokenId = await agent.sensorToken();
    const pw = newPw();
    const body = { tokenId, severity: "high", eventId: randomBytes(10).toString("hex"), event: sshEvent(tokenId, pw) };
    const first = await agent.report(body);
    expect(first.statusCode).toBe(201);
    const again = await agent.report(body);
    expect(again.statusCode).toBe(200);
    expect(again.json()).toMatchObject({ duplicate: true });
    expect(allRows(b.db, "incident_secrets")).toHaveLength(1);
  });

  it("a captured list the sender supplies is dropped: only the API says what was captured", async () => {
    const b = await start();
    const agent = await agentFixture(b.app, { admin });
    const tokenId = await agent.sensorToken();
    const res = await agent.report({
      tokenId,
      severity: "high",
      event: { ...agentEvent(tokenId, { event: "command_execution", user: "root" }), captured: [{ name: "x", length: 5 }] },
    });
    expect(res.statusCode, res.body).toBe(201);
    const id = (res.json() as { id: string }).id;
    const [row] = allRows(b.db, "incidents") as { event: string }[];
    expect(JSON.parse(row?.event ?? "null")).not.toHaveProperty("captured");
    expect((await get(b.app, `/api/v1/incidents/${id}`)).json().event).not.toHaveProperty("captured");
    expect((await reveal(b.app, id)).statusCode).toBe(404);
  });

  it("an agent's lost entry is stored as sent, reveals nothing and names no value", async () => {
    const b = await start();
    await channels(b.app);
    const agent = await agentFixture(b.app, { admin });
    const tokenId = await agent.sensorToken();
    const lost = { name: "password", length: 8, lost: true };
    const res = await agent.report({
      tokenId,
      severity: "high",
      event: { ...agentEvent(tokenId, { event: "credential_attempt", user: "root", auth: "password" }), captured: [lost] },
    });
    expect(res.statusCode, res.body).toBe(201);
    const id = (res.json() as { id: string }).id;
    const [row] = allRows(b.db, "incidents") as { event: string; severity: string }[];
    expect(JSON.parse(row?.event ?? "null").captured).toEqual([lost]);
    expect(row?.severity).toBe("high");
    expect((await get(b.app, `/api/v1/incidents/${id}`)).json().event.captured).toEqual([lost]);
    expect(allRows(b.db, "incident_secrets")).toHaveLength(0);
    const revealed = await reveal(b.app, id);
    expect(revealed.statusCode).toBe(404);
    expect(revealed.json()).toMatchObject({ error: "nothing_captured" });
    const [alert] = allRows(b.db, "alerts") as { payload: string }[];
    expect(JSON.parse(alert?.payload ?? "null").event.captured).toEqual([lost]);
  });

  it("an agent's lost entry of length 0 reveals nothing either", async () => {
    const b = await start();
    const agent = await agentFixture(b.app, { admin });
    const tokenId = await agent.sensorToken();
    const res = await agent.report({
      tokenId,
      severity: "high",
      event: { ...sshEventWithout(tokenId), captured: [{ name: "password", length: 0, lost: true }] },
    });
    expect(res.statusCode, res.body).toBe(201);
    expect((await reveal(b.app, (res.json() as { id: string }).id)).json()).toMatchObject({ error: "nothing_captured" });
  });

  it("an agent keeps only lost entries of the listed fields, one per name, and nothing else they carry", async () => {
    const b = await start();
    const agent = await agentFixture(b.app, { admin });
    const tokenId = await agent.sensorToken();
    const res = await agent.report({
      tokenId,
      severity: "high",
      event: {
        ...sshEventWithout(tokenId),
        captured: [
          { name: "password", length: 5 }, // not lost: only the API says what it captured
          { name: "cloud_secret", length: 5, lost: true }, // not a listed field
          { name: "Password", length: 5, lost: true },
          { name: "hashcat", length: -1, lost: true }, // not a valid entry
          { name: "hashcat", length: 7, lost: true, expired: true },
          { name: "hashcat", length: 9, lost: true },
          "password",
        ],
      },
    });
    expect(res.statusCode, res.body).toBe(201);
    const [row] = allRows(b.db, "incidents") as { event: string }[];
    expect(JSON.parse(row?.event ?? "null").captured).toEqual([{ name: "hashcat", length: 7, lost: true }]);
  });

  it("a lost entry longer than any report could carry is dropped, one at the limit kept", async () => {
    expect(MAX_LOST_LENGTH).toBe(128 * 1024);
    const b = await start();
    const agent = await agentFixture(b.app, { admin });
    const tokenId = await agent.sensorToken();
    const res = await agent.report({
      tokenId,
      severity: "high",
      event: {
        ...sshEventWithout(tokenId),
        captured: [
          { name: "password", length: MAX_LOST_LENGTH + 1, lost: true },
          { name: "password", length: 2 ** 53 - 1, lost: true },
          { name: "hashcat", length: MAX_LOST_LENGTH, lost: true },
        ],
      },
    });
    expect(res.statusCode, res.body).toBe(201);
    const [row] = allRows(b.db, "incidents") as { event: string }[];
    expect(JSON.parse(row?.event ?? "null").captured).toEqual([{ name: "hashcat", length: MAX_LOST_LENGTH, lost: true }]);
  });

  it("a lost entry with its value present is the value's: its length, not lost", async () => {
    const b = await start();
    const agent = await agentFixture(b.app, { admin });
    const tokenId = await agent.sensorToken();
    const pw = newPw();
    const res = await agent.report({
      tokenId,
      severity: "high",
      event: { ...sshEvent(tokenId, pw), captured: [{ name: "password", length: 99, lost: true }] },
    });
    expect(res.statusCode, res.body).toBe(201);
    const id = (res.json() as { id: string }).id;
    const [row] = allRows(b.db, "incidents") as { event: string }[];
    expect(JSON.parse(row?.event ?? "null").captured).toEqual([{ name: "password", length: pw.length }]);
    expect((await reveal(b.app, id)).json()).toEqual({ secrets: { password: pw } });
  });

  it("the length the agent writes is the API's for a non-ASCII value (UTF-16 code units)", () => {
    // agent/internal/spool/held_test.go writes "pässwörd-zz" as 11.
    const { event } = splitCaptured({ detail: { password: "pässwörd-zz" } });
    expect(event["captured"]).toEqual([{ name: "password", length: 11 }]);
    expect(splitCaptured({ detail: { password: "a\u{1F600}b" } }).event["captured"]).toEqual([{ name: "password", length: 4 }]);
  });

  it("a lost entry from any other sender is dropped: the gateway, the admin token, a console key", async () => {
    const internal = "i".repeat(24);
    const b = await start({ internalSecret: internal });
    const webToken = insertToken(b.db);
    const event = {
      kind: "http",
      tokenHint: webToken,
      timestamp: new Date().toISOString(),
      sourceIp: "203.0.113.9",
      http: { method: "GET", host: `${webToken}.tokens.example.com`, path: `/${webToken}/pixel.gif` },
      captured: [{ name: "password", length: 8, lost: true }],
    };
    for (const headers of [bearer(internal), admin, bearer(makeKey(b.db, "admin").key)]) {
      const res = await b.app.inject({ method: "POST", url: "/api/v1/incidents", headers, payload: { tokenId: webToken, event } });
      expect(res.statusCode, res.body).toBe(201);
      const read = (await get(b.app, `/api/v1/incidents/${(res.json() as { id: string }).id}`)).json();
      expect(read.event).not.toHaveProperty("captured");
    }
    for (const row of allRows(b.db, "incidents") as { event: string }[]) expect(JSON.parse(row.event)).not.toHaveProperty("captured");
  });

  it("a gateway event is stored as it was sent", async () => {
    const b = await start();
    const created = await b.app.inject({ method: "POST", url: "/api/v1/tokens", headers: admin, payload: { type: "web_bug" } });
    const tokenId = (created.json() as { id: string }).id;
    const event = {
      kind: "http",
      tokenHint: tokenId,
      timestamp: new Date().toISOString(),
      sourceIp: "203.0.113.7",
      http: { method: "GET", host: `${tokenId}.tokens.example.com`, path: `/${tokenId}/pixel.gif`, userAgent: "curl/8" },
    };
    const res = await b.app.inject({ method: "POST", url: "/api/v1/incidents", headers: admin, payload: { tokenId, event } });
    expect(res.statusCode, res.body).toBe(201);
    const id = (res.json() as { id: string }).id;
    expect((await get(b.app, `/api/v1/incidents/${id}`)).json().event).toEqual(event);
  });
});

describe("reveal", () => {
  it.each(roleSchema.options)("reveal as %s", async (role) => {
    const b = await start();
    const { id, pw } = await sshLogin(b);
    const res = await reveal(b.app, id, bearer(makeKey(b.db, role).key));
    if (role === "analyst" || role === "admin") {
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ secrets: { password: pw } });
      expect(res.headers["cache-control"]).toBe("no-store");
    } else {
      expect(res.statusCode).toBe(403);
      expect(res.json()).toEqual({ error: "forbidden", permission: "credentials:reveal" });
    }
  });

  it("a reveal writes an audit row without the value", async () => {
    const b = await start();
    const { id, pw } = await sshLogin(b);
    const analyst = makeKey(b.db, "analyst");
    expect((await reveal(b.app, id, bearer(analyst.key))).statusCode).toBe(200);
    const rows = allRows(b.db, "audit_log") as { action: string; outcome: string; target_type: string; target_id: string; actor_id: string; detail: string }[];
    const reveals = rows.filter((r) => r.action === "credential.reveal");
    expect(reveals).toHaveLength(1);
    expect(reveals[0]).toMatchObject({ outcome: "ok", target_type: "incident", target_id: id, actor_id: analyst.id });
    expect(JSON.parse(reveals[0]?.detail ?? "null")).toEqual({ names: ["password"] });
    expect(JSON.stringify(rows)).not.toContain(pw);
  });

  it("a reveal that cannot be audited reveals nothing", async () => {
    const logged: unknown[][] = [];
    const b = await start({
      beforeReady: ({ app }) =>
        app.addHook("onRequest", async (request) => {
          const log = request.log;
          request.log = Object.create(log, {
            error: { value: (...args: unknown[]) => logged.push(args) },
          }) as typeof log;
        }),
    });
    const { id, pw } = await sshLogin(b);
    const analyst = makeKey(b.db, "analyst");
    // The audit log refuses the row, as a full disk or a damaged table would.
    client(b.db).exec(
      "CREATE TRIGGER audit_down BEFORE INSERT ON audit_log WHEN NEW.action = 'credential.reveal' " +
        "BEGIN SELECT RAISE(ABORT, 'audit log is down'); END",
    );
    const refused = await reveal(b.app, id, bearer(analyst.key));
    expect(refused.statusCode).toBe(500);
    expect(refused.json()).toEqual({
      error: "audit_unavailable",
      message: "The reveal could not be recorded in the audit log, so nothing was revealed.",
    });
    expect(refused.body).not.toContain(pw);
    expect(refused.headers["cache-control"]).toBe("no-store");
    expect(logged.some((args) => args[1] === "audit log write failed: nothing was revealed")).toBe(true);
    expect(JSON.stringify(logged.map((args) => args[1]))).not.toContain(pw);

    // With the log writable again the reveal goes through, with one row.
    client(b.db).exec("DROP TRIGGER audit_down");
    const ok = await reveal(b.app, id, bearer(analyst.key));
    expect(ok.statusCode).toBe(200);
    expect(ok.json()).toEqual({ secrets: { password: pw } });
    const rows = allRows(b.db, "audit_log") as { action: string; outcome: string; actor_id: string }[];
    expect(rows.filter((r) => r.action === "credential.reveal")).toEqual([
      expect.objectContaining({ outcome: "ok", actor_id: analyst.id }),
    ]);
  });

  it("a refused reveal is audited as denied", async () => {
    const b = await start();
    const { id, pw } = await sshLogin(b);
    const viewer = makeKey(b.db, "viewer");
    expect((await reveal(b.app, id, bearer(viewer.key))).statusCode).toBe(403);
    const rows = allRows(b.db, "audit_log") as { action: string; outcome: string; actor_id: string; target_id: string }[];
    expect(rows.filter((r) => r.action === "credential.reveal")).toEqual([
      expect.objectContaining({ outcome: "denied", actor_id: viewer.id, target_id: id }),
    ]);
    expect(JSON.stringify(rows)).not.toContain(pw);
  });

  it("reveal answers 404 for no incident and for nothing captured, each with its own code", async () => {
    const b = await start();
    const missing = await reveal(b.app, "inc_none");
    expect(missing.statusCode).toBe(404);
    expect(missing.json()).toEqual({ error: "not_found", message: "incident not found" });
    const agent = await agentFixture(b.app, { admin });
    const tokenId = await agent.sensorToken();
    const res = await agent.report({ tokenId, event: agentEvent(tokenId, { event: "command_execution", user: "root", command: ["id"] }) });
    expect(res.statusCode).toBe(201);
    const none = await reveal(b.app, (res.json() as { id: string }).id);
    expect(none.statusCode).toBe(404);
    expect(none.json()).toEqual({ error: "nothing_captured", message: "nothing was captured for this incident" });
    expect(none.headers["cache-control"]).toBe("no-store");
  });

  it("reveal answers 410 when every entry is marked expired, and only then", async () => {
    const b = await start();
    const { id } = await sshLogin(b);
    client(b.db).prepare("DELETE FROM incident_secrets").run();
    // An entry with no value that retention did not mark is not "expired".
    expect((await reveal(b.app, id)).statusCode).toBe(404);
    markExpired(b.db, id, ["password"]);
    const res = await reveal(b.app, id);
    expect(res.statusCode).toBe(410);
    expect(res.json()).toEqual({ error: "expired" });
  });

  it("an invalid captured entry hides nothing: valid entries and stored values still count", async () => {
    const b = await start();
    const hc = hashcatLine();
    const { id, pw } = await sshLogin(b, newPw(), { hashcat: hc });
    client(b.db).prepare("DELETE FROM incident_secrets WHERE incident_id = ? AND name = 'hashcat'").run(id);
    const setCaptured = (captured: unknown) => {
      const row = client(b.db).prepare("SELECT event FROM incidents WHERE id = ?").get(id) as { event: string };
      client(b.db).prepare("UPDATE incidents SET event = ? WHERE id = ?").run(JSON.stringify({ ...JSON.parse(row.event), captured }), id);
    };
    // One valid live entry, one valid expired entry, one invalid entry.
    setCaptured([{ name: "password", length: pw.length }, { name: "hashcat", length: hc.length, expired: true }, { name: 1 }]);
    let res = await reveal(b.app, id);
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ secrets: { password: pw }, expired: ["hashcat"] });
    // A list with no valid entry at all: the stored value is still the truth.
    setCaptured("not a list");
    res = await reveal(b.app, id);
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ secrets: { password: pw } });
  });

  it("an empty captured password reveals as the empty string", async () => {
    const b = await start();
    const { id } = await sshLogin(b, "");
    expect(allRows(b.db, "incident_secrets")).toEqual([]);
    const res = await reveal(b.app, id);
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ secrets: { password: "" } });
  });

  it("an incident with one expired and one live entry reveals the live one and names the expired one", async () => {
    const b = await start();
    const hc = hashcatLine();
    const { id, pw } = await sshLogin(b, newPw(), { hashcat: hc });
    // What the retention sweep does to an expired value: delete it and mark its entry.
    client(b.db).prepare("DELETE FROM incident_secrets WHERE incident_id = ? AND name = 'hashcat'").run(id);
    markExpired(b.db, id, ["hashcat"]);
    const res = await reveal(b.app, id);
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ secrets: { password: pw }, expired: ["hashcat"] });
    expect(res.body).not.toContain(hc);
  });

  it("a value that does not open answers 500 and logs only where it is", async () => {
    const b = await start({ key: masterKey() });
    const one = await sshLogin(b);
    const two = await sshLogin(b);
    const rows = allRows(b.db, "incident_secrets") as { id: string; incident_id: string; value: string }[];
    const a = rows.find((r) => r.incident_id === one.id);
    const other = rows.find((r) => r.incident_id === two.id);
    if (!a || !other) throw new Error("secrets not stored");
    // Another row's sealed value: well formed, but bound to that row.
    client(b.db).prepare("UPDATE incident_secrets SET value = ? WHERE id = ?").run(other.value, a.id);
    const logged: unknown[][] = [];
    vi.spyOn(b.app.log, "error").mockImplementation(((...args: unknown[]) => void logged.push(args)) as never);
    const res = await reveal(b.app, one.id);
    expect(res.statusCode).toBe(500);
    expect(res.json()).toEqual({ error: "secret_unreadable" });
    expect(logged).toHaveLength(1);
    expect(logged[0]?.[0]).toEqual({ table: "incident_secrets", column: "value", rowId: a.id });
    expect(JSON.stringify(logged)).not.toContain(one.pw);
    expect(JSON.stringify(logged)).not.toContain(two.pw);
  });

  it(`answers 429 after ${REVEALS_PER_MINUTE} reveals a minute by one principal`, async () => {
    const b = await start();
    const { id } = await sshLogin(b);
    const analyst = bearer(makeKey(b.db, "analyst").key);
    for (let i = 0; i < REVEALS_PER_MINUTE; i++) expect((await reveal(b.app, id, analyst)).statusCode).toBe(200);
    const limited = await reveal(b.app, id, analyst);
    expect(limited.statusCode).toBe(429);
    expect(limited.body).not.toContain("pw-");
    // Another principal has its own allowance.
    expect((await reveal(b.app, id)).statusCode).toBe(200);
  });

  it("deleting the token deletes its incidents' secrets", async () => {
    const b = await start();
    const { tokenId } = await sshLogin(b);
    expect(allRows(b.db, "incident_secrets")).toHaveLength(1);
    const res = await b.app.inject({ method: "DELETE", url: `/api/v1/tokens/${tokenId}?hard=true`, headers: admin });
    expect(res.statusCode).toBe(200);
    expect(allRows(b.db, "incident_secrets")).toEqual([]);
  });

  it("reveals a value the backfill has not reached yet", async () => {
    const b = await start();
    const pw = newPw();
    const id = insertRawIncident(b.db, insertToken(b.db), sshEvent("x", pw));
    expect((await reveal(b.app, id)).json()).toEqual({ secrets: { password: pw } });
  });
});

describe("at rest", () => {
  it("with a master key the stored value is sealed", async () => {
    const b = await start({ key: masterKey() });
    const { pw } = await sshLogin(b);
    const rows = allRows(b.db, "incident_secrets") as { value: string; sealed: number }[];
    expect(rows).toHaveLength(1);
    expect(rows[0]?.sealed).toBe(1);
    expect(rows[0]?.value.startsWith(SEALED_PREFIX)).toBe(true);
    client(b.db).pragma("wal_checkpoint(TRUNCATE)");
    expect(readFileSync(dbPath).toString("latin1")).not.toContain(pw);
  });

  it("a captured password that looks like a sealed value survives", async () => {
    const lookalike = "f0enc:v1:x:y:z";
    const plain = await start();
    const { id } = await sshLogin(plain, lookalike);
    expect(allRows(plain.db, "incident_secrets")).toEqual([expect.objectContaining({ value: lookalike, sealed: 0 })]);
    expect((await reveal(plain.app, id)).json()).toEqual({ secrets: { password: lookalike } });
    await stop(plain);

    // The start-up pass seals it (by the flag, not by its look), and it still opens.
    const sealed = await start({ key: masterKey() });
    const [row] = allRows(sealed.db, "incident_secrets") as { value: string; sealed: number }[];
    expect(row?.sealed).toBe(1);
    expect(row?.value).not.toBe(lookalike);
    expect((await reveal(sealed.app, id)).json()).toEqual({ secrets: { password: lookalike } });
  });

  it("the vault's column is among the sealed columns", () => {
    expect(SEALED_COLUMNS.map((c) => c.name)).toContain("incident_secrets.value");
  });

  it("a value with NUL and line breaks comes back exactly, in both modes", async () => {
    const value = `a\0b\r\nc-${randomBytes(4).toString("hex")}`;
    const plain = await start();
    const { id } = await sshLogin(plain, value);
    expect((await reveal(plain.app, id)).json()).toEqual({ secrets: { password: value } });
    await stop(plain);
    const sealed = await start({ key: masterKey() });
    expect((await reveal(sealed.app, id)).json()).toEqual({ secrets: { password: value } });
  });
});

describe("alerts", () => {
  /** Marks the backfill finished, so what is tested is the path itself, not the backfill reaching it first. */
  const backfillDone = (db: Db) =>
    client(db)
      .prepare("INSERT INTO pipeline_state (key, value, updated_at) VALUES ('vault:backfill', ?, ?)")
      .run(JSON.stringify(BACKFILL_DONE), new Date().toISOString());

  it("an alert queued before the upgrade is sent without its credential", async () => {
    const b = await start();
    backfillDone(b.db);
    await channels(b.app);
    const channelIds = (allRows(b.db, "alert_channels") as { id: string }[]).map((c) => c.id);
    const pw = newPw();
    const now = new Date();
    enqueueAlert(
      b.db,
      {
        kind: "incident",
        incidentId: "inc_old",
        tokenId: "tokold",
        severity: "high",
        payload: {
          kind: "incident",
          incidentId: "inc_old",
          tokenId: "tokold",
          tokenType: "web_bug",
          severity: "high",
          seenAt: now.toISOString(),
          receivedAt: now.toISOString(),
          event: sshEvent("tokold", pw) as never,
        },
      },
      channelIds,
      now,
      24,
    );
    expect(JSON.stringify(allRows(b.db, "alerts"))).toContain(pw);
    await b.worker.tick();
    expect(sent["webhook"]).toHaveLength(1);
    expect(sent["elasticsearch"]).toHaveLength(1);
    expect(JSON.stringify(sent)).not.toContain(pw);
    expect(sent["webhook"]?.[0]?.event).toMatchObject({ captured: [{ name: "password", length: pw.length }] });
  });

  it("a digest built from an incident the backfill has not reached carries no credential", async () => {
    const clock = { t: Date.now() };
    const b = await start({ now: () => clock.t });
    backfillDone(b.db);
    await channels(b.app);
    const { agent, tokenId } = await sshLogin(b);
    const pw = newPw();
    const res = await agent.report({ tokenId, severity: "high", event: sshEvent(tokenId, newPw()) });
    const suppressed = (res.json() as { id: string }).id;
    // The suppressed incident as the released version stored it.
    client(b.db).prepare("UPDATE incidents SET event = ? WHERE id = ?").run(JSON.stringify(sshEvent(tokenId, pw)), suppressed);
    await b.worker.tick();
    clock.t += 61_000;
    await b.worker.tick();
    const digests = (sent["webhook"] ?? []).filter((a) => a.kind === "digest");
    expect(digests).toHaveLength(1);
    expect(digests[0]?.incidentId).toBe(suppressed);
    expect(JSON.stringify(sent)).not.toContain(pw);
    expect(JSON.stringify(allRows(b.db, "alerts"))).not.toContain(pw);
  });
});

describe("search", () => {
  it("a search for a password, or part of one, answers as a search that matches nothing", async () => {
    const b = await start();
    const tokenId = insertToken(b.db);
    const pw = newPw("zq");
    const fragment = pw.slice(0, 7);
    // The newest incident: written before the upgrade, not yet backfilled.
    const raw = insertRawIncident(b.db, tokenId, sshEvent(tokenId, pw), { seenAt: new Date(Date.now() + 60_000).toISOString() });
    // An older one whose user name legitimately holds the fragment.
    const legit = insertRawIncident(b.db, tokenId, agentEvent(tokenId, { event: "credential_attempt", user: fragment }));
    // And one vaulted at ingest with the same password.
    const vaulted = await sshLogin(b, pw);
    const nothing = "nomatch-" + randomBytes(4).toString("hex");

    const body = async (q: string, extra = "") => {
      const res = await get(b.app, `/api/v1/incidents?q=${encodeURIComponent(q)}${extra}`);
      expect(res.statusCode).toBe(200);
      return res.body;
    };
    const ids = async (q: string, extra = "") => (JSON.parse(await body(q, extra)) as { id: string }[]).map((r) => r.id);

    expect(await body(pw)).toBe(await body(nothing));
    expect(await body(pw.slice(0, 10))).toBe(await body(nothing)); // a prefix, longer than the fragment
    expect(await body(pw.slice(3))).toBe(await body(nothing));
    // The fragment finds the row that holds it and only that one, with or
    // without a limit the password-holding rows would otherwise fill.
    expect(await ids(fragment)).toEqual([legit]);
    expect(await ids(fragment, "&limit=1")).toEqual([legit]);
    expect(raw).not.toBe(vaulted.id);

    // After the backfill: the same answers.
    backfillToDone(b);
    expect(await body(pw)).toBe(await body(nothing));
    expect(await ids(fragment, "&limit=1")).toEqual([legit]);
  });
});

describe("backfill", () => {
  it("redacts on read before the backfill reaches a row", async () => {
    const b = await start();
    const tokenId = insertToken(b.db);
    const pw = newPw();
    const id = insertRawIncident(b.db, tokenId, sshEvent(tokenId, pw));
    for (const url of ["/api/v1/incidents", `/api/v1/incidents/${id}`, `/api/v1/tokens/${tokenId}/incidents`]) {
      const res = await get(b.app, url);
      expect(res.body, url).not.toContain(pw);
    }
    expect((await get(b.app, `/api/v1/incidents/${id}`)).json().event.captured).toEqual([{ name: "password", length: pw.length }]);
    expect(JSON.stringify(allRows(b.db, "incidents"))).toContain(pw);
  });

  it("backfills 500 rows a pass and records progress", async () => {
    expect(VAULT_BACKFILL_BATCH).toBe(500);
    const b = await start();
    const tokenId = insertToken(b.db);
    const base = Date.parse("2026-01-01T00:00:00.000Z");
    const incidentPws = new Map<string, { pw: string; receivedAt: string }>();
    const alertPws: string[] = [];
    client(b.db).transaction(() => {
      for (let i = 0; i < 1200; i++) {
        const pw = newPw("old");
        const receivedAt = new Date(base + i * 1000).toISOString();
        const id = insertRawIncident(b.db, tokenId, sshEvent(tokenId, pw), { seenAt: new Date(base + i * 1000 - 5).toISOString(), receivedAt });
        incidentPws.set(id, { pw, receivedAt });
      }
      for (let i = 0; i < 700; i++) {
        const pw = newPw("old");
        insertRawAlert(b.db, tokenId, sshEvent(tokenId, pw));
        alertPws.push(pw);
      }
    })();

    expect(backfillVault(b.db, b.sealer, undefined, log)).toMatchObject({ incidents: 500, done: false });
    const passes = [backfillVault(b.db, b.sealer, undefined, log), backfillVault(b.db, b.sealer, undefined, log), backfillVault(b.db, b.sealer, undefined, log)];
    expect(passes.map((p) => p.done)).toEqual([false, false, false]);
    const last = backfillVault(b.db, b.sealer, undefined, log);
    expect(last.done).toBe(true);
    expect([...passes, last].map((p) => [p.incidents, p.alerts])).toEqual([
      [500, 0],
      [200, 0],
      [0, 500],
      [0, 200],
    ]);

    const events = JSON.stringify(allRows(b.db, "incidents"));
    const payloads = JSON.stringify(allRows(b.db, "alerts"));
    expect(events).not.toMatch(/old-[0-9a-f]{12}/);
    expect(payloads).not.toMatch(/old-[0-9a-f]{12}/);
    const secrets = allRows(b.db, "incident_secrets") as { incident_id: string; name: string; value: string; created_at: string }[];
    expect(secrets).toHaveLength(1200);
    for (const s of secrets) {
      const want = incidentPws.get(s.incident_id);
      expect(s.name).toBe("password");
      expect(s.value).toBe(want?.pw);
      expect(s.created_at).toBe(want?.receivedAt);
    }
    const state = client(b.db).prepare("SELECT value FROM pipeline_state WHERE key = 'vault:backfill'").get() as { value: string };
    expect(JSON.parse(state.value)).toMatchObject({ done: true });

    // A further call changes nothing.
    const before = JSON.stringify([allRows(b.db, "incidents"), allRows(b.db, "alerts"), allRows(b.db, "incident_secrets")]);
    expect(backfillVault(b.db, b.sealer, undefined, log)).toEqual({ incidents: 0, alerts: 0, skipped: 0, done: true });
    expect(JSON.stringify([allRows(b.db, "incidents"), allRows(b.db, "alerts"), allRows(b.db, "incident_secrets")])).toBe(before);
  });

  it("runs from the worker's tick", async () => {
    const b = await start();
    const tokenId = insertToken(b.db);
    const pw = newPw();
    insertRawIncident(b.db, tokenId, sshEvent(tokenId, pw));
    insertRawAlert(b.db, tokenId, sshEvent(tokenId, pw));
    await b.worker.tick(); // incidents
    await b.worker.tick(); // alerts, then done
    expect(JSON.stringify(allRows(b.db, "incidents"))).not.toContain(pw);
    expect(JSON.stringify(allRows(b.db, "alerts"))).not.toContain(pw);
    expect(allRows(b.db, "incident_secrets")).toHaveLength(1);
  });

  /** 1 200 incidents and 700 alerts, each with its own password, written as the released version did. */
  async function oldDatabase(): Promise<void> {
    const old = await start({
      beforeReady: (b) => {
        client(b.db).pragma("secure_delete = OFF");
      },
    });
    const tokenId = insertToken(old.db);
    for (let i = 0; i < 1200; i++) insertRawIncident(old.db, tokenId, sshEvent(tokenId, newPw("old")));
    for (let i = 0; i < 700; i++) insertRawAlert(old.db, tokenId, sshEvent(tokenId, newPw("old")));
    client(old.db).pragma("wal_checkpoint(TRUNCATE)");
    // The needles are found where they are: the check below can see them.
    expect(onDisk(/old-[0-9a-f]{12}/g).length).toBeGreaterThanOrEqual(1900);
    await stop(old);
  }

  it("with a master key, the database files hold none of the old passwords once it is done", async () => {
    await oldDatabase();
    const upgraded = await start({
      key: masterKey(),
      beforeReady: (b) => {
        client(b.db).pragma("secure_delete = OFF");
      },
    });
    const passes = backfillToDone(upgraded);
    expect(passes.reduce((n, p) => n + p.incidents, 0)).toBe(1200);
    expect(passes.reduce((n, p) => n + p.alerts, 0)).toBe(700);
    expect(scrubPending(upgraded.db)).toBe(false);
    expect(logged.info.some((l) => /^Database compaction finished after \d+ ms\.$/.test(l))).toBe(true);
    await stop(upgraded);
    expect(onDisk(/old-[0-9a-f]{12}/g)).toEqual([]);
  });

  it("a failed scrub keeps the marker for the next start", async () => {
    await oldDatabase();
    const upgraded = await start({ key: masterKey() });
    const c = client(upgraded.db);
    const exec = c.exec.bind(c);
    vi.spyOn(c, "exec").mockImplementation((source: string) => {
      if (source === "VACUUM") throw new Error("database or disk is full");
      return exec(source);
    });
    backfillToDone(upgraded);
    expect(scrubPending(upgraded.db)).toBe(true);
    expect(logged.error).toHaveLength(1);
    expect(logged.error[0]).toContain("database or disk is full");
    vi.restoreAllMocks();
    await stop(upgraded);

    // The next start's scrub (onReady) clears it.
    const next = await start({ key: process.env.F0_MASTER_KEY });
    expect(scrubPending(next.db)).toBe(false);
  });

  it("without a master key, no event and no alert keeps a password; the vault holds them in plaintext", async () => {
    await oldDatabase();
    const upgraded = await start();
    backfillToDone(upgraded);
    expect(JSON.stringify(allRows(upgraded.db, "incidents"))).not.toMatch(/old-[0-9a-f]{12}/);
    expect(JSON.stringify(allRows(upgraded.db, "alerts"))).not.toMatch(/old-[0-9a-f]{12}/);
    // Plaintext mode protects nothing at rest: the passwords are in the vault as they were sent.
    const secrets = allRows(upgraded.db, "incident_secrets") as { value: string; sealed: number }[];
    expect(secrets).toHaveLength(1200);
    expect(secrets.every((s) => s.sealed === 0 && /^old-[0-9a-f]{12}$/.test(s.value))).toBe(true);
  });
});

describe("backfill edge cases", () => {
  const nothing = () => "nomatch-" + randomBytes(4).toString("hex");
  const search = async (b: Built, q: string) => {
    const res = await get(b.app, `/api/v1/incidents?q=${encodeURIComponent(q)}`);
    expect(res.statusCode).toBe(200);
    return res.body;
  };
  const backfillState = (db: Db) =>
    JSON.parse((client(db).prepare("SELECT value FROM pipeline_state WHERE key = 'vault:backfill'").get() as { value: string }).value) as Record<string, unknown>;

  it("an event nested deeper than SQLite's JSON limit is rewritten by the backfill and never found by its password", async () => {
    const b = await start();
    const tokenId = insertToken(b.db);
    const pw = newPw("zq");
    const id = insertRawIncident(b.db, tokenId, { ...sshEvent(tokenId, pw), extra: nested(1100) });
    expect(client(b.db).prepare("SELECT json_valid(event) AS v FROM incidents WHERE id = ?").get(id)).toEqual({ v: 0 });

    const passes = backfillToDone(b);
    expect(passes.reduce((n, p) => n + p.incidents, 0)).toBe(1);
    expect(await search(b, pw)).toBe(await search(b, nothing()));
    expect(JSON.stringify(allRows(b.db, "incidents"))).not.toContain(pw);
    expect((await reveal(b.app, id)).json()).toEqual({ secrets: { password: pw } });
  });

  it("search never reads a stored password, whatever the backfill's state", async () => {
    const b = await start();
    backfillDoneState(b.db);
    const tokenId = insertToken(b.db);
    const pw = newPw("zq");
    // Written by an older version after the backfill finished (a downgrade, then an upgrade).
    insertRawIncident(b.db, tokenId, sshEvent(tokenId, pw));
    expect(await search(b, pw)).toBe(await search(b, nothing()));
    expect(await search(b, pw.slice(2))).toBe(await search(b, nothing()));
  });

  it("a row whose secret is already stored is rewritten and keeps the stored secret", async () => {
    const b = await start();
    const tokenId = insertToken(b.db);
    const pw = newPw();
    const kept = newPw("kept");
    const id = insertRawIncident(b.db, tokenId, sshEvent(tokenId, pw));
    client(b.db)
      .prepare("INSERT INTO incident_secrets (id, incident_id, name, value, sealed, created_at) VALUES ('sec_kept', ?, 'password', ?, 0, ?)")
      .run(id, kept, new Date().toISOString());
    const other = newPw();
    const otherId = insertRawIncident(b.db, tokenId, sshEvent(tokenId, other));

    const passes = backfillToDone(b);
    expect(passes.at(-1)?.done).toBe(true);
    expect(passes.reduce((n, p) => n + p.skipped, 0)).toBe(0);
    expect(JSON.stringify(allRows(b.db, "incidents"))).not.toContain(pw);
    expect(JSON.stringify(allRows(b.db, "incidents"))).not.toContain(other);
    const secrets = allRows(b.db, "incident_secrets") as { id: string; incident_id: string; value: string }[];
    expect(secrets.filter((s) => s.incident_id === id)).toEqual([expect.objectContaining({ id: "sec_kept", value: kept })]);
    expect(secrets.filter((s) => s.incident_id === otherId)).toEqual([expect.objectContaining({ value: other })]);
    expect(logged.error).toEqual([]);
  });

  it("a row that fails is skipped, counted and logged once by id, and the backfill still finishes", async () => {
    const b = await start();
    const tokenId = insertToken(b.db);
    const bad = newPw("bad");
    const good = newPw("good");
    const badId = insertRawIncident(b.db, tokenId, sshEvent(tokenId, bad));
    const goodId = insertRawIncident(b.db, tokenId, sshEvent(tokenId, good));
    // An alert payload that is not JSON at all: reported, never read as an event.
    const brokenId = `alr_${randomBytes(6).toString("hex")}`;
    client(b.db)
      .prepare("INSERT INTO alerts (id, kind, incident_id, token_id, severity, payload, created_at) VALUES (?, 'incident', 'inc_gone', ?, 'high', ?, ?)")
      .run(brokenId, tokenId, `{"event": {"detail": {"password": "${bad}"`, new Date().toISOString());
    // One row's vault insert fails, with an error message that quotes the value.
    client(b.db).exec(
      `CREATE TRIGGER refuse_one BEFORE INSERT ON incident_secrets WHEN NEW.value = '${bad}' BEGIN SELECT RAISE(ABORT, 'refused ${bad}'); END`,
    );

    const passes = backfillToDone(b);
    expect(passes.reduce((n, p) => n + p.skipped, 0)).toBe(2);
    expect(backfillState(b.db)).toMatchObject({ done: true, skipped: 2 });
    expect(logged.error.filter((l) => l.includes(badId))).toHaveLength(1);
    expect(logged.error.filter((l) => l.includes(brokenId))).toHaveLength(1);
    expect(JSON.stringify(logged)).not.toContain(bad);
    // The other row went through; the failed one keeps its event and its value.
    expect(JSON.stringify(allRows(b.db, "incidents"))).not.toContain(good);
    expect((allRows(b.db, "incident_secrets") as { incident_id: string }[]).map((s) => s.incident_id)).toEqual([goodId]);
    expect((await reveal(b.app, badId)).json()).toEqual({ secrets: { password: bad } });
    // Done, and still no search finds the password the failed row holds.
    expect(await search(b, bad)).toBe(await search(b, nothing()));
    // A later call does not log the same rows again.
    backfillVault(b.db, b.sealer, undefined, log);
    expect(logged.error.filter((l) => l.includes(badId))).toHaveLength(1);
  });

  it("a failure that ends the pass's whole transaction stops it: nothing after it is written, the cursor stays", async () => {
    const b = await start();
    const tokenId = insertToken(b.db);
    const first = newPw("first");
    const second = newPw("second");
    const progress = () =>
      (client(b.db).prepare("SELECT value FROM pipeline_state WHERE key = 'vault:backfill'").get() as { value: string } | undefined)
        ?.value;
    const before = progress();
    const firstId = insertRawIncident(b.db, tokenId, sshEvent(tokenId, first), { id: "inc_0000000001" });
    const secondId = insertRawIncident(b.db, tokenId, sshEvent(tokenId, second), { id: "inc_0000000002" });
    // A rollback of the whole transaction, as SQLITE_FULL, an I/O error or an interrupt would.
    client(b.db).exec(
      `CREATE TRIGGER end_all BEFORE INSERT ON incident_secrets WHEN NEW.value = '${first}' BEGIN SELECT RAISE(ROLLBACK, 'gone'); END`,
    );
    expect(() => backfillVault(b.db, b.sealer, undefined, log)).toThrow();
    expect(client(b.db).inTransaction).toBe(false);
    // Nothing was written outside the transaction: the cursor did not move past
    // either row, and the second row was not rewritten on its own.
    expect(progress()).toBe(before);
    const events = allRows(b.db, "incidents") as { id: string; event: string }[];
    expect(events.find((r) => r.id === firstId)?.event).toContain(first);
    expect(events.find((r) => r.id === secondId)?.event).toContain(second);
    expect(allRows(b.db, "incident_secrets")).toEqual([]);

    // The cause gone, the next passes rewrite both.
    client(b.db).exec("DROP TRIGGER end_all");
    backfillToDone(b);
    expect(JSON.stringify(allRows(b.db, "incidents"))).not.toContain(first);
    expect(JSON.stringify(allRows(b.db, "incidents"))).not.toContain(second);
    expect((allRows(b.db, "incident_secrets") as { incident_id: string }[]).map((s) => s.incident_id).sort()).toEqual([firstId, secondId]);
  });

  it("the same holds where old receiver replies are cleared", async () => {
    const b = await start();
    const nowIso = new Date().toISOString();
    client(b.db)
      .prepare(
        "INSERT INTO alert_channels (id, kind, config, enabled, failure_count, created_at, label, last_error) VALUES ('ch_es', 'elasticsearch', '{}', 1, 0, ?, 'es', 'elasticsearch responded 400: x')",
      )
      .run(nowIso);
    const pw = newPw("alert");
    const alertId = insertRawAlert(b.db, "tokx", sshEvent("tokx", pw));
    const progress = () =>
      (client(b.db).prepare("SELECT value FROM pipeline_state WHERE key = 'vault:backfill'").get() as { value: string } | undefined)
        ?.value;
    const before = progress();
    client(b.db).exec("CREATE TRIGGER end_all BEFORE UPDATE ON alert_channels BEGIN SELECT RAISE(ROLLBACK, 'gone'); END");
    expect(() => backfillVault(b.db, b.sealer, undefined, log)).toThrow();
    expect(client(b.db).inTransaction).toBe(false);
    expect(progress()).toBe(before);
    expect(JSON.stringify(allRows(b.db, "alerts").filter((r) => (r as { id: string }).id === alertId))).toContain(pw);

    client(b.db).exec("DROP TRIGGER end_all");
    backfillToDone(b);
    expect(JSON.stringify(allRows(b.db, "alerts"))).not.toContain(pw);
    expect((allRows(b.db, "alert_channels") as { last_error: string }[])[0]?.last_error).toBe("cleared during upgrade");
  });

  it("clears old receiver replies of Elasticsearch and Loki channels, once", async () => {
    const b = await start();
    const quoted = newPw("es");
    const hookReply = newPw("hook");
    const nowIso = new Date().toISOString();
    const channel = (kind: string, lastError: string) => {
      const id = `ch_${kind}_${randomBytes(3).toString("hex")}`;
      client(b.db)
        .prepare(
          "INSERT INTO alert_channels (id, kind, config, enabled, failure_count, created_at, label, failing_since, last_error) VALUES (?, ?, '{}', 1, 4, ?, ?, ?, ?)",
        )
        .run(id, kind, nowIso, kind, nowIso, lastError);
      return id;
    };
    const esReply = `elasticsearch responded 400: {"error":{"reason":"failed to parse field [event.detail.password] of type [long]: '${quoted}'"}}`;
    const es = channel("elasticsearch", esReply);
    const loki = channel("loki", `loki responded 400: entry rejected: ${quoted}`);
    const hook = channel("webhook", `webhook responded 500: ${hookReply}`);

    const alertId = insertRawAlert(b.db, "tokx", { kind: "http" });
    const delivery = (channelId: string, status: string, lastError: string) =>
      client(b.db)
        .prepare(
          "INSERT INTO alert_deliveries (id, alert_id, channel_id, status, attempts, next_attempt_at, expires_at, last_error, created_at, updated_at) VALUES (?, ?, ?, ?, 3, ?, ?, ?, ?, ?)",
        )
        .run(`dlv_${randomBytes(4).toString("hex")}`, alertId, channelId, status, nowIso, nowIso, lastError, nowIso, nowIso);
    delivery(es, "dead", esReply);
    delivery(loki, "pending", `loki responded 400: ${quoted}`);
    delivery(hook, "dead", `webhook responded 500: ${hookReply}`);

    const systemAlert = (subject: string, error: string) => {
      const id = `alr_${randomBytes(6).toString("hex")}`;
      const payload = {
        kind: "system",
        system: { code: "channel_failing", subject, message: `Alert channel "x" is failing: ${error}. 3 alert(s) queued.` },
      };
      client(b.db)
        .prepare("INSERT INTO alerts (id, kind, severity, payload, created_at) VALUES (?, 'system', 'high', ?, ?)")
        .run(id, JSON.stringify(payload), nowIso);
      return id;
    };
    const aboutEs = systemAlert(es, esReply);
    const aboutDeleted = systemAlert("ch_deleted", `elasticsearch responded 400: ${quoted}`);
    const aboutHook = systemAlert(hook, `webhook responded 500: ${hookReply}`);

    backfillToDone(b);

    const channels = allRows(b.db, "alert_channels") as { id: string; last_error: string; failing_since: string; failure_count: number }[];
    for (const id of [es, loki]) {
      expect(channels.find((c) => c.id === id)).toMatchObject({ last_error: "cleared during upgrade", failing_since: nowIso, failure_count: 4 });
    }
    expect(channels.find((c) => c.id === hook)?.last_error).toContain(hookReply);
    const deliveries = allRows(b.db, "alert_deliveries") as { channel_id: string; status: string; last_error: string }[];
    expect(deliveries.find((d) => d.channel_id === es)).toMatchObject({ status: "dead", last_error: "cleared during upgrade" });
    expect(deliveries.find((d) => d.channel_id === loki)).toMatchObject({ status: "pending", last_error: "cleared during upgrade" });
    expect(deliveries.find((d) => d.channel_id === hook)?.last_error).toContain(hookReply);
    const message = (id: string) =>
      (JSON.parse((client(b.db).prepare("SELECT payload FROM alerts WHERE id = ?").get(id) as { payload: string }).payload) as {
        system: { message: string };
      }).system.message;
    expect(message(aboutEs)).toBe('Alert channel "x" is failing: cleared during upgrade. 3 alert(s) queued.');
    expect(message(aboutDeleted)).toBe('Alert channel "x" is failing: cleared during upgrade. 3 alert(s) queued.');
    expect(message(aboutHook)).toContain(hookReply);
    expect(JSON.stringify([allRows(b.db, "alert_channels"), allRows(b.db, "alert_deliveries"), allRows(b.db, "alerts")])).not.toContain(quoted);
    // The rewrite owed a compaction, and the finishing pass ran it.
    expect(logged.info.some((l) => /^Database compaction finished after \d+ ms\.$/.test(l))).toBe(true);

    // Once: an error recorded after the upgrade is the operator's to read.
    client(b.db).prepare("UPDATE alert_channels SET last_error = 'elasticsearch responded 503: later' WHERE id = ?").run(es);
    backfillVault(b.db, b.sealer, undefined, log);
    expect((allRows(b.db, "alert_channels") as { id: string; last_error: string }[]).find((c) => c.id === es)?.last_error).toBe(
      "elasticsearch responded 503: later",
    );
  });

  it("a database whose backfill finished under the earlier version is read again", async () => {
    const b = await start();
    client(b.db)
      .prepare("INSERT INTO pipeline_state (key, value, updated_at) VALUES ('vault:backfill', ?, ?)")
      .run(JSON.stringify({ incidentsAfter: "", alertsAfter: "", done: true }), new Date().toISOString());
    const tokenId = insertToken(b.db);
    const pw = newPw();
    insertRawIncident(b.db, tokenId, { ...sshEvent(tokenId, pw), extra: nested(1100) });
    backfillToDone(b);
    expect(JSON.stringify(allRows(b.db, "incidents"))).not.toContain(pw);
  });
});

/** Marks the backfill finished. */
function backfillDoneState(db: Db): void {
  client(db)
    .prepare("INSERT INTO pipeline_state (key, value, updated_at) VALUES ('vault:backfill', ?, ?)")
    .run(JSON.stringify(BACKFILL_DONE), new Date().toISOString());
}
