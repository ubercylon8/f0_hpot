/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * POST /api/v1/incidents/batch (Phase 5, Task 2): the gateway's events in
 * one transaction, each in a savepoint of its own, each given exactly what
 * POST /api/v1/incidents would have given it alone. The main check is a
 * comparison: the same estate built twice, the same events sent one by one
 * to the single route on one and in batches to the batch route on the
 * other, and every row ingest writes (incidents, the vault, the outbox and
 * its deliveries, the throttle, the groups, the cloud event keys, the audit
 * log) compared, ids aside.
 */
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { Writable } from "node:stream";
import type Database from "better-sqlite3";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { breadcrumbSchema, incidentBatchAnswerSchema, INCIDENT_BATCH_MAX, type IncidentBatchResult } from "@f0/deception-shared";
import type { AlertPipeline } from "./alerts/pipeline.js";
import type { Db } from "./db/index.js";
import { buildServer } from "./server.js";
import { agentFixture, bearer, makeKey, statementsOfAsync } from "./test-helpers.js";

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_OPEN_MODE",
  "F0_MASTER_KEY",
  "F0_GATEWAY_ORIGIN",
  "F0_TOKEN_DOMAINS",
  "F0_ENROLLMENT_TOKEN",
  "F0_AGENT_RELEASE_DIR",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const GATEWAY = randomBytes(24).toString("hex");
const MASTER = randomBytes(32).toString("base64");
const ORIGIN = "https://ingest.example.com";
/** The clock of the whole file: only `Date` is frozen, so both estates see the same times. */
const START = Date.parse("2026-12-13T12:00:00.000Z");
/** The gateway's own view of a cloud event's sender. */
const FORWARDER = "192.0.2.50";
/** One armed AWS key for every estate, so the stored events are the same. */
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const pick = (alphabet: string, n: number) => Array.from(randomBytes(n), (b) => alphabet[b % alphabet.length]).join("");
const AWS_KEY = { accessKeyId: "AK" + "IA" + pick(B32, 16), secretAccessKey: pick(B64, 40) };

type Rec = Record<string, unknown>;
const AWS_BODY = JSON.parse(
  readFileSync(new URL("../../../packages/shared/test-vectors/cloud-events/aws-cloudtrail-api-call.json", import.meta.url), "utf8"),
) as Rec;

/** What the gateway forwards from the AWS fixture's record, with a CloudTrail event id of our choosing. */
function awsFields(eventId: string): Rec {
  const record = AWS_BODY["detail"] as Rec;
  const identity = (record["userIdentity"] ?? {}) as Rec;
  const out: Rec = {};
  for (const k of ["eventName", "eventSource", "sourceIPAddress", "userAgent", "awsRegion", "errorCode"]) {
    if (typeof record[k] === "string") out[k] = record[k];
  }
  out["eventTime"] = new Date(START - 30 * 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
  out["eventId"] = eventId;
  if (typeof identity["accessKeyId"] === "string") out["accessKeyId"] = identity["accessKeyId"];
  return out;
}

/** A cloud event as the gateway forwards it (apps/gateway/src/http.ts). */
function awsEvent(tokenId: string, cloudEventId: string, secret: string | undefined): Rec {
  return {
    kind: "http",
    tokenHint: "",
    timestamp: new Date(START).toISOString(),
    sourceIp: FORWARDER,
    sourcePort: 40123,
    http: {
      method: "POST",
      host: "tokens.example.com",
      path: `/${tokenId}/aws`,
      userAgent: "Amazon/EventBridge/ApiDestinations",
      headers: { "content-type": "application/json; charset=utf-8" },
    },
    detail: {
      cloud: { provider: "aws", body: "read", aws: awsFields(cloudEventId) },
      ...(secret === undefined ? {} : { cloud_secret: secret }),
    },
  };
}

/** A web bug's hit as the gateway forwards it. */
function bugEvent(tokenId: string, ip: string, opts: { path?: string; detail?: Rec } = {}): Rec {
  return {
    kind: "http",
    tokenHint: "",
    timestamp: new Date(START).toISOString(),
    sourceIp: ip,
    http: {
      method: "GET",
      host: "tokens.example.com",
      path: opts.path ?? `/${tokenId}/pixel.gif`,
      userAgent: "batch-test",
      headers: { host: "tokens.example.com" },
    },
    ...(opts.detail ? { detail: opts.detail } : {}),
  };
}

const eid = (n: number) => n.toString(16).padStart(32, "0");

const open: FastifyInstance[] = [];

beforeAll(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(START);
});

afterAll(() => {
  vi.useRealTimers();
});

function applyEnv(): void {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = GATEWAY;
  process.env.F0_MASTER_KEY = MASTER;
  process.env.F0_GATEWAY_ORIGIN = ORIGIN;
  process.env.F0_TOKEN_DOMAINS = "tokens.example.com,ingest.example.com";
  delete process.env.F0_OPEN_MODE;
  delete process.env.F0_AGENT_RELEASE_DIR;
  delete process.env.F0_ENROLLMENT_TOKEN;
}

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

/** An API on an in-memory database, its webhook sender a no-op. */
async function server() {
  applyEnv();
  let log = "";
  const logStream = new Writable({
    write(chunk, _enc, cb) {
      log += String(chunk);
      cb();
    },
  });
  const built = buildServer({ dbPath: ":memory:", logStream, senders: { webhook: { send: async () => {} } } });
  open.push(built.app);
  await built.app.ready();
  const client = (built.db as unknown as { $client: Database.Database }).$client;
  return { app: built.app, db: built.db as Db, client, pipeline: built.pipeline as AlertPipeline, log: () => log };
}

/**
 * The comparison's estate, built by the same calls in the same order: two
 * webhook channels (one for every incident, one throttled), web bugs (one
 * tagged `quiet`, one paused), an armed AWS key token planted as a cloud
 * breadcrumb on an agent, and two suppressions (198.51.100.0/24 for tokens
 * tagged `quiet`, 203.0.113.0/24 for every token).
 */
async function estate() {
  const s = await server();
  const admin = bearer(ADMIN);
  const call = async (method: "POST" | "PATCH", url: string, payload: Rec, want = 201) => {
    const res = await s.app.inject({ method, url, headers: admin, payload });
    expect(res.statusCode, `${method} ${url}: ${res.body}`).toBe(want);
    return res.json() as Rec;
  };
  await call("POST", "/api/v1/alert-channels", { kind: "webhook", label: "all", config: { url: "http://127.0.0.1:9/a" } });
  await call("POST", "/api/v1/alert-channels", {
    kind: "webhook",
    label: "throttled",
    config: { url: "http://127.0.0.1:9/b" },
    throttle: true,
  });
  const token = async (type: string, tags: string[] = []) =>
    String((await call("POST", "/api/v1/tokens", { type, memo: "m", ...(tags.length > 0 ? { tags } : {}) }))["id"]);
  const bug = await token("web_bug");
  const quiet = await token("web_bug", ["quiet"]);
  const paused = await token("web_bug");
  await call("PATCH", `/api/v1/tokens/${paused}/status`, { status: "paused" }, 200);
  const aws = await token("aws_keys");
  const module = await s.app.inject({ method: "GET", url: `/api/v1/tokens/${aws}/cloud/module`, headers: admin });
  expect(module.statusCode).toBe(200);
  const ingest = /\bvalue\s*=\s*"([A-Za-z0-9_-]+)"/.exec(module.body)?.[1];
  if (ingest === undefined) throw new Error("no ingest secret in the module");
  await call("POST", `/api/v1/tokens/${aws}/cloud/arm`, AWS_KEY, 200);
  const agent = await agentFixture(s.app, { hostname: "ws01", admin });
  const beat = await s.app.inject({
    method: "POST",
    url: "/api/v1/agent/heartbeat",
    headers: bearer(agent.agentKey),
    payload: { agent_id: agent.agentId, host_writes: { state: "ok", entries: 0 } },
  });
  expect(beat.statusCode, beat.body).toBe(200);
  const crumb = breadcrumbSchema.parse(
    await call("POST", `/api/v1/agents/${agent.agentId}/breadcrumbs`, { kind: "aws_profile", path: "/home/alice/.aws/credentials.bak", cloudTokenId: aws }),
  );
  const endsAt = new Date(START + 86_400_000).toISOString();
  await call("POST", "/api/v1/suppressions", { cidr: "198.51.100.0/24", tokenTags: ["quiet"], endsAt, reason: "the scanner" });
  await call("POST", "/api/v1/suppressions", { cidr: "203.0.113.0/24", endsAt, reason: "the lab" });
  const auditMark = (s.client.prepare("SELECT max(rowid) AS n FROM audit_log").get() as { n: number }).n;
  return {
    ...s,
    bug,
    quiet,
    paused,
    aws,
    ingest,
    auditMark,
    /** Values that differ between two estates built alike, and the name each stands for. */
    known: {
      [bug]: "<bug>",
      [quiet]: "<quiet>",
      [paused]: "<paused>",
      [aws]: "<aws>",
      [agent.agentId]: "<agent>",
      // (Its user name is in no row ingest writes: a cloud breadcrumb's link
      // names the breadcrumb and its host, never a user.)
      [crumb.id]: "<crumb>",
    } as Record<string, string>,
  };
}
type Estate = Awaited<ReturnType<typeof estate>>;

/**
 * The events of the comparison, in order: alerted, throttled, a repeat in
 * the same batch, a captured password (the vault), an unknown token, a
 * paused token, a path the rule refuses, a suppressed hit and an
 * unsuppressed one from the same network, a key_used (critical, linked to
 * its breadcrumb, not suppressed though its network is), the same cloud
 * event again under another eventId (a duplicate by the cloud's identity),
 * a wrong secret and no secret (probes), an event that does not parse, a
 * hit the every-token suppression holds back, one larger than the single
 * route takes, and more hits past the token's alert ceiling.
 */
function scenario(e: Estate): Rec[] {
  const ev = (tokenId: string, n: number | null, event: Rec) => ({ tokenId, ...(n === null ? {} : { eventId: eid(n) }), event });
  const cloudId = "0b5e7c1a-2f3d-4e5f-8a9b-0c1d2e3f4a5b";
  return [
    ev(e.bug, 1, bugEvent(e.bug, "192.0.2.10")),
    ev(e.bug, 2, bugEvent(e.bug, "192.0.2.10")),
    ev(e.bug, 1, bugEvent(e.bug, "192.0.2.10")),
    ev(e.bug, null, bugEvent(e.bug, "192.0.2.11", { detail: { username: "alice", password: "pa55-word" } })),
    ev("zzzzzzzzzzzz", 5, bugEvent("zzzzzzzzzzzz", "192.0.2.12")),
    ev(e.paused, 6, bugEvent(e.paused, "192.0.2.12")),
    ev(e.bug, 7, bugEvent(e.bug, "192.0.2.12", { path: "/elsewhere/pixel.gif" })),
    ev(e.quiet, 8, bugEvent(e.quiet, "198.51.100.7")),
    ev(e.bug, 9, bugEvent(e.bug, "198.51.100.7")),
    ev(e.aws, 10, awsEvent(e.aws, cloudId, e.ingest)),
    ev(e.aws, 11, awsEvent(e.aws, cloudId, e.ingest)),
    ev(e.aws, 12, awsEvent(e.aws, "1b5e7c1a-2f3d-4e5f-8a9b-0c1d2e3f4a5b", `${e.ingest.slice(0, -1)}${e.ingest.endsWith("A") ? "B" : "A"}`)),
    ev(e.aws, 13, awsEvent(e.aws, "2b5e7c1a-2f3d-4e5f-8a9b-0c1d2e3f4a5b", undefined)),
    { tokenId: e.bug, eventId: "NOT-AN-ID", event: bugEvent(e.bug, "192.0.2.13") },
    ev(e.bug, 15, bugEvent(e.bug, "203.0.113.99")),
    // Larger than the single route's 128 KiB body limit (a field the schema lets through).
    ev(e.bug, 28, { ...bugEvent(e.bug, "192.0.2.14"), pad: "x".repeat(140_000) }),
    ...Array.from({ length: 12 }, (_, i) => ev(e.bug, 16 + i, bugEvent(e.bug, `192.0.2.${100 + i}`))),
  ];
}

/** The single route's answer as a batch result (the batch's own codes). */
function asResult(res: LightMyRequestResponse, severityOf: (id: string) => string): IncidentBatchResult {
  const body = res.json() as Rec;
  if (res.statusCode === 201) {
    const id = String(body["id"]);
    return { status: "recorded", incidentId: id, severity: severityOf(id) as "low" };
  }
  if (res.statusCode === 200 && body["duplicate"] === true) return { status: "duplicate", incidentId: String(body["id"]) };
  if (res.statusCode === 400) return { status: "rejected", code: "invalid" };
  if (res.statusCode === 413) return { status: "rejected", code: "too_large" };
  if (res.statusCode === 404) {
    return { status: "rejected", code: String(body["message"]).includes("no active token") ? "unknown_token" : "no_match" };
  }
  throw new Error(`the single route answered ${res.statusCode}: ${res.body}`);
}

/** Every row ingest writes, as text with each estate's own ids named alike (incident, alert, group ids by first appearance). */
function rowsOf(e: Estate, results: unknown): string {
  const q = (sql: string) => e.client.prepare(sql).all();
  const text = JSON.stringify(
    {
      incidents: q("SELECT * FROM incidents ORDER BY rowid"),
      // The value is sealed under a fresh nonce: its name, row and seal stand for it.
      secrets: q("SELECT id, incident_id, name, sealed, created_at FROM incident_secrets ORDER BY rowid"),
      alerts: q("SELECT * FROM alerts ORDER BY rowid"),
      deliveries: q("SELECT * FROM alert_deliveries ORDER BY rowid"),
      throttle: q("SELECT * FROM alert_throttle ORDER BY rowid"),
      groups: q("SELECT * FROM incident_groups ORDER BY rowid"),
      cloudEvents: q("SELECT * FROM cloud_event_keys ORDER BY rowid"),
      audit: e.client.prepare("SELECT * FROM audit_log WHERE rowid > ? ORDER BY rowid").all(e.auditMark),
      results,
    },
    null,
    1,
  );
  let out = text;
  for (const [value, name] of Object.entries(e.known)) out = out.split(value).join(name);
  const seen = new Map<string, string>();
  return out.replace(/\b(?:inc_[0-9a-z]+|[a-z]{2,5}_[23456789abcdefghjkmnpqrstuvwxyz]{12})\b/g, (m) => {
    let name = seen.get(m);
    if (name === undefined) {
      name = `<id${seen.size}>`;
      seen.set(m, name);
    }
    return name;
  });
}

async function postBatch(e: { app: FastifyInstance }, events: unknown[], headers: Record<string, string> = bearer(GATEWAY)) {
  return e.app.inject({ method: "POST", url: "/api/v1/incidents/batch", headers, payload: { events } });
}

async function batchResults(e: { app: FastifyInstance }, events: unknown[]): Promise<IncidentBatchResult[]> {
  const res = await postBatch(e, events);
  expect(res.statusCode, res.body).toBe(200);
  const answer = incidentBatchAnswerSchema.parse(res.json());
  expect(answer.results).toHaveLength(events.length);
  return answer.results;
}

describe("a batch gives each event what the single route gives it", () => {
  for (const size of [INCIDENT_BATCH_MAX, 3, 1]) {
    it(`batches of ${size === INCIDENT_BATCH_MAX ? "all the events" : size}: the same answers and the same rows`, async () => {
      const single = await estate();
      const severityOf = (id: string) =>
        (single.client.prepare("SELECT severity FROM incidents WHERE id = ?").get(id) as { severity: string }).severity;
      const singleResults: IncidentBatchResult[] = [];
      for (const body of scenario(single)) {
        const res = await single.app.inject({ method: "POST", url: "/api/v1/incidents", headers: bearer(GATEWAY), payload: body });
        singleResults.push(asResult(res, severityOf));
      }

      const batched = await estate();
      const events = scenario(batched);
      const results: IncidentBatchResult[] = [];
      for (let i = 0; i < events.length; i += size) results.push(...(await batchResults(batched, events.slice(i, i + size))));

      // What the scenario is meant to cover, held on the single route's answers.
      expect(singleResults.map((r) => (r.status === "rejected" ? r.code : r.status))).toEqual([
        "recorded",
        "recorded",
        "duplicate",
        "recorded",
        "unknown_token",
        "unknown_token",
        "no_match",
        "recorded",
        "recorded",
        "recorded",
        "duplicate",
        "recorded",
        "recorded",
        "invalid",
        "recorded",
        "too_large",
        ...Array.from({ length: 12 }, () => "recorded"),
      ]);
      expect(rowsOf(batched, results)).toBe(rowsOf(single, singleResults));
    });
  }

  it("the comparison sees what it compares: the scenario reaches the vault, a breadcrumb, a suppression and the throttle", async () => {
    const e = await estate();
    const results = await batchResults(e, scenario(e));
    const row = (i: number) => {
      const r = results[i];
      if (r?.status !== "recorded") throw new Error(`event ${i} was not recorded`);
      return e.client.prepare("SELECT * FROM incidents WHERE id = ?").get(r.incidentId) as Rec;
    };
    expect(row(1)["throttled"]).toBe(1);
    expect((e.client.prepare("SELECT count(*) AS n FROM incident_secrets WHERE incident_id = ?").get(row(3)["id"]) as { n: number }).n).toBe(1);
    expect(String(row(3)["event"])).not.toContain("pa55-word");
    expect(row(7)["suppressed_by"]).not.toBeNull();
    expect(row(8)["suppressed_by"]).toBeNull();
    expect(row(9)).toMatchObject({ severity: "critical", suppressed_by: null, breadcrumb_id: expect.any(String) });
    expect(results[9]).toMatchObject({ severity: "critical" });
    expect(row(11)["severity"]).toBe("low");
    expect(row(14)["suppressed_by"]).not.toBeNull();
    expect(results[15]).toEqual({ status: "rejected", code: "too_large" });
    expect(results.slice(16).filter((r) => r.status === "recorded")).toHaveLength(12);
    expect(String(JSON.stringify(results))).not.toContain(e.ingest);
    expect(JSON.stringify(e.client.prepare("SELECT * FROM incidents").all())).not.toContain(e.ingest);
  });
});

describe("the batch's own rules", () => {
  async function plain() {
    const s = await server();
    const res = await s.app.inject({
      method: "POST",
      url: "/api/v1/tokens",
      headers: bearer(ADMIN),
      payload: { type: "web_bug", memo: "m" },
    });
    expect(res.statusCode).toBe(201);
    const ch = await s.app.inject({
      method: "POST",
      url: "/api/v1/alert-channels",
      headers: bearer(ADMIN),
      payload: { kind: "webhook", label: "all", config: { url: "http://127.0.0.1:9/a" } },
    });
    expect(ch.statusCode).toBe(201);
    return { ...s, bug: (res.json() as { id: string }).id };
  }
  const count = (s: { client: Database.Database }, table: string) =>
    (s.client.prepare(`SELECT count(*) AS n FROM ${table}`).get() as { n: number }).n;

  it("the same eventId twice in one batch: one recorded, one a duplicate of it", async () => {
    const s = await plain();
    const body = { tokenId: s.bug, eventId: eid(1), event: bugEvent(s.bug, "192.0.2.10") };
    const results = await batchResults(s, [body, body]);
    expect(results[0]).toMatchObject({ status: "recorded" });
    expect(results[1]).toEqual({ status: "duplicate", incidentId: results[0]?.status === "recorded" ? results[0].incidentId : "" });
    expect(count(s, "incidents")).toBe(1);
    // And in a later batch.
    expect(await batchResults(s, [body])).toEqual([results[1]]);
  });

  it("opens the batch's transaction IMMEDIATE, so busy_timeout covers a second writer", async () => {
    const s = await plain();
    const behaviours: string[] = [];
    const native = s.client.transaction.bind(s.client);
    vi.spyOn(s.client, "transaction").mockImplementation(((fn: (...a: unknown[]) => unknown) =>
      new Proxy(native(fn), {
        get(target, prop, receiver) {
          if (prop === "deferred" || prop === "immediate" || prop === "exclusive") behaviours.push(prop);
          return Reflect.get(target, prop, receiver) as unknown;
        },
      })) as typeof s.client.transaction);
    const results = await batchResults(s, [{ tokenId: s.bug, eventId: eid(1), event: bugEvent(s.bug, "192.0.2.10") }]);
    expect(results[0]).toMatchObject({ status: "recorded" });
    expect(behaviours).toEqual(["immediate"]);
  });

  it("logs a batch's events refused as invalid or too large, by count, never their content", async () => {
    const s = await plain();
    const results = await batchResults(s, [
      { tokenId: s.bug, eventId: eid(1), event: bugEvent(s.bug, "192.0.2.10") },
      { tokenId: s.bug, eventId: "NOT-AN-ID", event: bugEvent(s.bug, "192.0.2.13", { detail: { marker: "c0ntent-mark" } }) },
      { tokenId: s.bug, eventId: eid(3), event: { ...bugEvent(s.bug, "192.0.2.14"), pad: `c0ntent-mark${"x".repeat(140_000)}` } },
      { tokenId: "zzzzzzzzzzzz", eventId: eid(4), event: bugEvent("zzzzzzzzzzzz", "192.0.2.15") },
    ]);
    expect(results.map((r) => (r.status === "rejected" ? r.code : r.status))).toEqual(["recorded", "invalid", "too_large", "unknown_token"]);
    const warn = s
      .log()
      .split("\n")
      .filter((l) => l.includes("refused as invalid or too large"))
      .map((l) => JSON.parse(l) as Rec);
    expect(warn).toHaveLength(1);
    expect(warn[0]).toMatchObject({ level: 40, invalid: 1, tooLarge: 1, events: 4 });
    expect(s.log()).not.toContain("c0ntent-mark");
    // A batch with none of them logs nothing of the kind.
    await batchResults(s, [{ tokenId: s.bug, eventId: eid(5), event: bugEvent(s.bug, "192.0.2.16") }]);
    expect(s.log().split("refused as invalid or too large")).toHaveLength(2);
  });

  it("an event that throws is rolled back alone, everything it wrote with it, and answered internal; the others commit", async () => {
    const s = await plain();
    // The last write of an event: by then its incident, throttle row,
    // alert, delivery and group are written, in its savepoint.
    s.client.exec(
      `CREATE TRIGGER poison BEFORE INSERT ON incident_secrets
       WHEN NEW.incident_id IN (SELECT id FROM incidents WHERE source_ip = '192.0.2.66')
       BEGIN SELECT RAISE(ABORT, 'poisoned by the test'); END`,
    );
    const nudges = vi.spyOn(s.pipeline, "afterCommit");
    const results = await batchResults(s, [
      { tokenId: s.bug, eventId: eid(1), event: bugEvent(s.bug, "192.0.2.10") },
      { tokenId: s.bug, eventId: eid(2), event: bugEvent(s.bug, "192.0.2.66", { detail: { password: "pa55-word" } }) },
      { tokenId: s.bug, eventId: eid(3), event: bugEvent(s.bug, "192.0.2.11", { detail: { password: "pa55-word" } }) },
    ]);
    expect(results.map((r) => r.status)).toEqual(["recorded", "rejected", "recorded"]);
    expect(results[1]).toEqual({ status: "rejected", code: "internal" });
    expect(nudges).toHaveBeenCalledTimes(1);
    const sources = (s.client.prepare("SELECT source_ip FROM incidents ORDER BY rowid").all() as { source_ip: string }[]).map((r) => r.source_ip);
    expect(sources).toEqual(["192.0.2.10", "192.0.2.11"]);
    const all = JSON.stringify([
      s.client.prepare("SELECT * FROM alerts").all(),
      s.client.prepare("SELECT * FROM alert_throttle").all(),
      s.client.prepare("SELECT * FROM incident_groups").all(),
    ]);
    expect(all).not.toContain("192.0.2.66");
    expect(count(s, "incident_secrets")).toBe(1);
    expect(count(s, "alerts")).toBe(2);
    expect(count(s, "alert_deliveries")).toBe(2);
    expect(count(s, "incident_groups")).toBe(2);
    // The log names the error's class, never the event.
    expect(s.log()).toContain("SqliteError");
    expect(s.log()).not.toContain("pa55-word");
    // Sent again once the fault is gone, it is recorded; the others are duplicates.
    s.client.exec("DROP TRIGGER poison");
    const again = await batchResults(s, [
      { tokenId: s.bug, eventId: eid(1), event: bugEvent(s.bug, "192.0.2.10") },
      { tokenId: s.bug, eventId: eid(2), event: bugEvent(s.bug, "192.0.2.66", { detail: { password: "pa55-word" } }) },
    ]);
    expect(again.map((r) => r.status)).toEqual(["duplicate", "recorded"]);
  });

  it("an event that closes a due throttle window and is rolled back leaves the window to the next sweep: one digest, none lost", async () => {
    const s = await plain();
    const ch = await s.app.inject({
      method: "POST",
      url: "/api/v1/alert-channels",
      headers: bearer(ADMIN),
      payload: { kind: "webhook", label: "throttled", config: { url: "http://127.0.0.1:9/b" }, throttle: true },
    });
    expect(ch.statusCode).toBe(201);
    const digests = () =>
      (s.client.prepare("SELECT count(*) AS n FROM alerts WHERE kind = 'digest'").get() as { n: number }).n;
    try {
      // The first hit alerts and opens a window; the second is counted in it.
      const opened = await batchResults(s, [
        { tokenId: s.bug, eventId: eid(1), event: bugEvent(s.bug, "192.0.2.20") },
        { tokenId: s.bug, eventId: eid(2), event: bugEvent(s.bug, "192.0.2.20") },
      ]);
      expect(opened.map((r) => r.status)).toEqual(["recorded", "recorded"]);
      expect(count(s, "alert_throttle")).toBeGreaterThan(0);
      // Past the window: the next ingest closes it first, in its own savepoint.
      vi.setSystemTime(START + 10 * 60_000);
      s.client.exec(
        `CREATE TRIGGER poison BEFORE INSERT ON incident_secrets
         WHEN NEW.incident_id IN (SELECT id FROM incidents WHERE source_ip = '192.0.2.66')
         BEGIN SELECT RAISE(ABORT, 'poisoned by the test'); END`,
      );
      const throttleBefore = JSON.stringify(s.client.prepare("SELECT * FROM alert_throttle ORDER BY rowid").all());
      const results = await batchResults(s, [
        { tokenId: s.bug, eventId: eid(3), event: bugEvent(s.bug, "192.0.2.66", { detail: { password: "pa55-word" } }) },
      ]);
      expect(results).toEqual([{ status: "rejected", code: "internal" }]);
      // Rolled back with it: the window is still open, its digest not written.
      expect(digests()).toBe(0);
      expect(JSON.stringify(s.client.prepare("SELECT * FROM alert_throttle ORDER BY rowid").all())).toBe(throttleBefore);
      // The pipeline does not believe it closed: the next sweep reads again and closes it, once.
      s.pipeline.sweep(Date.now());
      expect(digests()).toBe(1);
      s.pipeline.sweep(Date.now());
      expect(digests()).toBe(1);
    } finally {
      vi.setSystemTime(START);
    }
  });

  it("an error that ends the batch's transaction fails the whole batch: nothing of it is recorded, and a retry records all", async () => {
    const s = await plain();
    s.client.exec(
      `CREATE TRIGGER full BEFORE INSERT ON incidents WHEN NEW.source_ip = '192.0.2.66'
       BEGIN SELECT RAISE(ROLLBACK, 'disk full'); END`,
    );
    const nudges = vi.spyOn(s.pipeline, "afterCommit");
    const events = [
      { tokenId: s.bug, eventId: eid(1), event: bugEvent(s.bug, "192.0.2.10") },
      { tokenId: s.bug, eventId: eid(2), event: bugEvent(s.bug, "192.0.2.66") },
      { tokenId: s.bug, eventId: eid(3), event: bugEvent(s.bug, "192.0.2.11") },
    ];
    const res = await postBatch(s, events);
    expect(res.statusCode).toBe(500);
    expect(nudges).not.toHaveBeenCalled();
    expect(count(s, "incidents")).toBe(0);
    expect(count(s, "alerts")).toBe(0);
    expect(count(s, "alert_throttle")).toBe(0);
    expect(s.client.inTransaction).toBe(false);
    s.client.exec("DROP TRIGGER full");
    expect((await batchResults(s, events)).map((r) => r.status)).toEqual(["recorded", "recorded", "recorded"]);
    expect(count(s, "incidents")).toBe(3);
  });

  it("nudges the worker once a batch, after the commit, and not for a batch that recorded nothing", async () => {
    const s = await plain();
    const nudges = vi.spyOn(s.pipeline, "afterCommit");
    const events = Array.from({ length: 5 }, (_, i) => ({ tokenId: s.bug, eventId: eid(i + 1), event: bugEvent(s.bug, `192.0.2.${10 + i}`) }));
    await batchResults(s, events);
    expect(nudges).toHaveBeenCalledTimes(1);
    expect((await batchResults(s, events)).every((r) => r.status === "duplicate")).toBe(true);
    expect(await batchResults(s, [{ tokenId: "zzzzzzzzzzzz", event: bugEvent("zzzzzzzzzzzz", "192.0.2.9") }])).toEqual([
      { status: "rejected", code: "unknown_token" },
    ]);
    expect(nudges).toHaveBeenCalledTimes(1);
  });

  it(`a full batch (${INCIDENT_BATCH_MAX} events) is one transaction and one nudge`, async () => {
    const s = await plain();
    const nudges = vi.spyOn(s.pipeline, "afterCommit");
    const events = Array.from({ length: INCIDENT_BATCH_MAX }, (_, i) => ({
      tokenId: s.bug,
      eventId: eid(i + 1),
      event: bugEvent(s.bug, `192.0.2.${1 + (i % 200)}`),
    }));
    const { sql } = await statementsOfAsync(s.db, async () => {
      expect((await batchResults(s, events)).every((r) => r.status === "recorded")).toBe(true);
    });
    expect(sql.filter((q) => q.startsWith("BEGIN"))).toHaveLength(1);
    expect(sql.filter((q) => q.startsWith("COMMIT"))).toHaveLength(1);
    expect(nudges).toHaveBeenCalledTimes(1);
  });

  it("answers 400 for an envelope that does not parse: no events, more than 100, or no list", async () => {
    const s = await plain();
    const one = { tokenId: s.bug, event: bugEvent(s.bug, "192.0.2.10") };
    for (const payload of [{ events: [] }, { events: Array.from({ length: INCIDENT_BATCH_MAX + 1 }, () => one) }, { events: one }, {}, []]) {
      const res = await s.app.inject({ method: "POST", url: "/api/v1/incidents/batch", headers: bearer(GATEWAY), payload });
      expect(res.statusCode, JSON.stringify(payload).slice(0, 80)).toBe(400);
    }
    expect(count(s, "incidents")).toBe(0);
    // 100 is taken.
    expect(await batchResults(s, Array.from({ length: INCIDENT_BATCH_MAX }, () => one))).toHaveLength(INCIDENT_BATCH_MAX);
    expect(count(s, "incidents")).toBe(INCIDENT_BATCH_MAX);
  });

  it("takes up to 1 MiB, more than the single route's 128 KiB, and answers 413 above it", async () => {
    const s = await plain();
    // Events padded in a field the schema lets through (bounded by the body limit alone).
    const padded = (n: number, pad: number) =>
      Array.from({ length: n }, (_, i) => ({ tokenId: s.bug, eventId: eid(i + 1), event: { ...bugEvent(s.bug, "192.0.2.10"), pad: "x".repeat(pad) } }));
    const big = padded(10, 90_000);
    expect(JSON.stringify({ events: big }).length).toBeGreaterThan(131_072 * 6);
    expect(JSON.stringify({ events: big }).length).toBeLessThan(1_048_576);
    expect((await batchResults(s, big)).every((r) => r.status === "recorded")).toBe(true);
    const over = padded(12, 90_000);
    expect(JSON.stringify({ events: over }).length).toBeGreaterThan(1_048_576);
    const res = await postBatch(s, over);
    expect(res.statusCode).toBe(413);
    expect(count(s, "incidents")).toBe(10);
  });

  it("is the gateway's alone: an agent key, a console key (even an admin's) and no key are refused", async () => {
    const s = await plain();
    const events = [{ tokenId: s.bug, event: bugEvent(s.bug, "192.0.2.10") }];
    const agent = await agentFixture(s.app, { admin: bearer(ADMIN) });
    await agent.assign(s.bug);
    const writer = makeKey(s.db, "admin");
    const refused: [string, Record<string, string>, number][] = [
      // A service credential on a route outside its scope: 401 (route-access.ts).
      ["an agent", agent.headers, 401],
      // A console principal without the route's permission (it names none): 403.
      ["the admin token", bearer(ADMIN), 403],
      ["an admin key", bearer(writer.key), 403],
      ["no key", {}, 401],
    ];
    for (const [who, headers, status] of refused) {
      const res = await postBatch(s, events, headers);
      expect(res.statusCode, who).toBe(status);
    }
    expect(count(s, "incidents")).toBe(0);
    // The agent's own route still takes its report.
    expect((await agent.report({ tokenId: s.bug, severity: "high", event: bugEvent(s.bug, "192.0.2.10") })).statusCode).toBe(201);
  });

  it("is refused in open mode, where the caller is anonymous and not the gateway", async () => {
    delete process.env.F0_ADMIN_TOKEN;
    delete process.env.F0_INTERNAL_SECRET;
    process.env.F0_OPEN_MODE = "1";
    const built = buildServer({ dbPath: ":memory:", logStream: new Writable({ write: (_c, _e, cb) => cb() }) });
    open.push(built.app);
    await built.app.ready();
    const tok = await built.app.inject({ method: "POST", url: "/api/v1/tokens", payload: { type: "web_bug", memo: "m" } });
    const id = (tok.json() as { id: string }).id;
    const res = await built.app.inject({
      method: "POST",
      url: "/api/v1/incidents/batch",
      payload: { events: [{ tokenId: id, event: bugEvent(id, "192.0.2.10") }] },
    });
    expect(res.statusCode).toBe(403);
    expect(res.json()).toMatchObject({ error: "gateway_only" });
  });
});

describe("statements", () => {
  /** The statements `n` gateway events cost, sent one by one or in one batch, each from a source of its own. */
  async function cost(n: number, tokensUsed: "one" | "each", how: "single" | "batch"): Promise<number> {
    const s = await server();
    const ch = await s.app.inject({
      method: "POST",
      url: "/api/v1/alert-channels",
      headers: bearer(ADMIN),
      payload: { kind: "webhook", label: "all", config: { url: "http://127.0.0.1:9/a" } },
    });
    expect(ch.statusCode).toBe(201);
    const ids: string[] = [];
    for (let i = 0; i < (tokensUsed === "one" ? 1 : n); i++) {
      const res = await s.app.inject({ method: "POST", url: "/api/v1/tokens", headers: bearer(ADMIN), payload: { type: "web_bug", memo: "m" } });
      ids.push((res.json() as { id: string }).id);
    }
    const events = Array.from({ length: n }, (_, i) => {
      const id = ids[tokensUsed === "one" ? 0 : i]!;
      return { tokenId: id, eventId: eid(i + 1), event: bugEvent(id, `192.0.2.${10 + i}`) };
    });
    const { count, sql } = await statementsOfAsync(s.db, async () => {
      if (how === "batch") {
        expect((await batchResults(s, events)).every((r) => r.status === "recorded")).toBe(true);
      } else {
        for (const body of events) {
          const res = await s.app.inject({ method: "POST", url: "/api/v1/incidents", headers: bearer(GATEWAY), payload: body });
          expect(res.statusCode, res.body).toBe(201);
        }
      }
    });
    expect(sql.filter((q) => q.startsWith("BEGIN"))).toHaveLength(how === "batch" ? 1 : n);
    return count;
  }

  // The counts, for the record: BENCH_BATCH_COUNTS_OUT=<file>.
  const counts: Record<string, number> = {};
  afterAll(() => {
    const out = process.env.BENCH_BATCH_COUNTS_OUT;
    if (out) writeFileSync(out, `${JSON.stringify(counts, null, 2)}\n`);
  });

  it("a batch on one token costs no more statements an event than the single route, and commits once", async () => {
    const single = await cost(10, "one", "single");
    const batch = await cost(10, "one", "batch");
    Object.assign(counts, { oneTokenSingle: single, oneTokenBatch: batch });
    expect(batch / 10).toBeLessThanOrEqual(single / 10);
  });

  it("a batch over ten tokens costs at most its own BEGIN and COMMIT more than the single route", async () => {
    const single = await cost(10, "each", "single");
    const batch = await cost(10, "each", "batch");
    Object.assign(counts, { tenTokensSingle: single, tenTokensBatch: batch });
    expect(batch).toBeLessThanOrEqual(single + 2);
  });
});
