/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { retentionStatusSchema, roleSchema, type CapturedEntry } from "@f0/deception-shared";
import { StartupError } from "./auth.js";
import type { Db } from "./db/index.js";
import {
  RETENTION_BATCH,
  RETENTION_INTERVAL_MS,
  RetentionSweep,
  retentionConfig,
  type RetentionConfig,
} from "./retention.js";
import { buildServer } from "./server.js";
import { bearer, makeKey } from "./test-helpers.js";
import { storeSecrets } from "./vault.js";

// ---------------------------------------------------------------------------
// Fixtures. Rows are inserted directly with chosen times; values are plainly
// fake or built at run time (the repository is scanned for secret-looking
// literals).

const DAY = 86_400_000;
const NOW = Date.parse("2026-12-11T12:00:00.000Z");
const iso = (ms: number) => new Date(ms).toISOString();

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_OPEN_MODE",
  "F0_ENROLLMENT_TOKEN",
  "F0_MASTER_KEY",
  "F0_MASTER_KEY_FILE",
  "F0_MASTER_KEY_OLD",
  "F0_CREDENTIAL_RETENTION_DAYS",
  "F0_INCIDENT_RETENTION_DAYS",
  "F0_AUDIT_RETENTION_DAYS",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

const ADMIN = "a".repeat(24);
const admin = bearer(ADMIN);

type Built = ReturnType<typeof buildServer>;

let dir = "";
let dbPath = "";
const running: Built[] = [];
let logged: { info: string[]; error: string[] } = { info: [], error: [] };
const log = { info: (m: string) => void logged.info.push(m), error: (m: string) => void logged.error.push(m) };

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "f0-retention-"));
  dbPath = join(dir, "api.db");
  logged = { info: [], error: [] };
});

afterEach(async () => {
  for (const b of running.splice(0)) {
    await b.app.close();
    client(b.db).close();
  }
  rmSync(dir, { recursive: true, force: true });
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

/** A server on a temp-file database with the admin token set; its clock reads NOW unless told otherwise. */
async function start(opts: { env?: Record<string, string>; key?: string; now?: () => number } = {}): Promise<Built> {
  for (const v of ENV) delete process.env[v];
  process.env.F0_ADMIN_TOKEN = ADMIN;
  Object.assign(process.env, opts.env ?? {});
  if (opts.key) process.env.F0_MASTER_KEY = opts.key;
  const built = buildServer({ dbPath, now: opts.now ?? (() => NOW) });
  running.push(built);
  await built.app.ready();
  return built;
}

const DEFAULTS: RetentionConfig = { credentialDays: 30, incidentDays: 0, auditDays: 365 };
const sweepOf = (b: Built, config: Partial<RetentionConfig> = {}) =>
  new RetentionSweep(b.db, { ...DEFAULTS, ...config }, log);

const client = (db: Db) => (db as unknown as { $client: Database.Database }).$client;
const count = (b: Built, table: string) =>
  (client(b.db).prepare(`SELECT count(*) AS n FROM ${table}`).get() as { n: number }).n;
const ids = (b: Built, table: string) =>
  (client(b.db).prepare(`SELECT id FROM ${table} ORDER BY id`).all() as { id: string }[]).map((r) => r.id);
const rid = (prefix: string) => `${prefix}_${randomBytes(6).toString("hex")}`;

function insertToken(b: Built): string {
  const id = `tok${randomBytes(4).toString("hex")}`;
  client(b.db)
    .prepare("INSERT INTO tokens (id, type, status, config, created_at) VALUES (?, 'web_bug', 'active', '{}', ?)")
    .run(id, iso(NOW - 500 * DAY));
  return id;
}

/** An agent incident received at `receivedAt` (null: a row from before that column, dated by seen_at). */
function insertIncident(
  b: Built,
  tokenId: string,
  opts: { receivedAt: number | null; seenAt?: number; captured?: CapturedEntry[] },
): string {
  const id = rid("inc");
  const seenAt = opts.seenAt ?? opts.receivedAt ?? NOW;
  const event = {
    kind: "agent",
    tokenHint: tokenId,
    timestamp: iso(seenAt),
    sourceIp: "203.0.113.9",
    detail: { sensor: "ssh", event: "credential_attempt", user: "root" },
    ...(opts.captured ? { captured: opts.captured } : {}),
  };
  client(b.db)
    .prepare("INSERT INTO incidents (id, token_id, severity, event, seen_at, received_at) VALUES (?, ?, 'high', ?, ?, ?)")
    .run(id, tokenId, JSON.stringify(event), iso(seenAt), opts.receivedAt === null ? null : iso(opts.receivedAt));
  return id;
}

function insertSecret(b: Built, incidentId: string, name: string, value: string, createdAt: number): void {
  client(b.db)
    .prepare("INSERT INTO incident_secrets (id, incident_id, name, value, sealed, created_at) VALUES (?, ?, ?, ?, 0, ?)")
    .run(rid("sec"), incidentId, name, value, iso(createdAt));
}

/** An incident with one captured password of 9 characters, received and vaulted at `at`. */
function credentialIncident(b: Built, tokenId: string, at: number): string {
  const id = insertIncident(b, tokenId, { receivedAt: at, captured: [{ name: "password", length: 9 }] });
  insertSecret(b, id, "password", "x".repeat(9), at);
  return id;
}

function insertAudit(b: Built, at: number): void {
  client(b.db)
    .prepare("INSERT INTO audit_log (at, actor_kind, action, outcome) VALUES (?, 'system', 'system.open_mode', 'ok')")
    .run(iso(at));
}

function insertSession(b: Built, expiresAt: number): string {
  const id = randomBytes(16).toString("hex");
  client(b.db)
    .prepare("INSERT INTO sessions (id_hash, admin_token_hash, created_at, expires_at) VALUES (?, 'h', ?, ?)")
    .run(id, iso(expiresAt - 12 * 3_600_000), iso(expiresAt));
  return id;
}

function insertChannel(b: Built): string {
  const id = rid("ch");
  client(b.db)
    .prepare("INSERT INTO alert_channels (id, kind, config, enabled, failure_count, created_at, label) VALUES (?, 'webhook', '{}', 1, 0, ?, 'hook')")
    .run(id, iso(NOW));
  return id;
}

function insertAlert(b: Built, incidentId: string | null, kind = "incident"): string {
  const id = rid("alr");
  client(b.db)
    .prepare("INSERT INTO alerts (id, kind, incident_id, token_id, severity, payload, created_at) VALUES (?, ?, ?, 'tok', 'high', '{}', ?)")
    .run(id, kind, incidentId, iso(NOW - 8 * DAY));
  return id;
}

function insertDelivery(b: Built, alertId: string, channelId: string, status: string): string {
  const id = rid("dlv");
  const t = iso(NOW - 8 * DAY);
  client(b.db)
    .prepare(
      "INSERT INTO alert_deliveries (id, alert_id, channel_id, status, next_attempt_at, expires_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .run(id, alertId, channelId, status, t, iso(NOW + DAY), t, t);
  return id;
}

const event = (b: Built, id: string) =>
  JSON.parse(
    (client(b.db).prepare("SELECT event FROM incidents WHERE id = ?").get(id) as { event: string }).event,
  ) as { captured: CapturedEntry[] };

const reveal = (b: Built, id: string) =>
  b.app.inject({ method: "POST", url: `/api/v1/incidents/${id}/reveal`, headers: admin, payload: {} });

const retentionRows = (b: Built) =>
  client(b.db)
    .prepare("SELECT * FROM audit_log WHERE action = 'system.retention' ORDER BY id")
    .all() as { actor_kind: string; outcome: string; at: string; detail: string }[];

const lastRun = (b: Built) =>
  (client(b.db).prepare("SELECT value FROM pipeline_state WHERE key = 'retention:last'").get() as
    | { value: string }
    | undefined)?.value;
const setLastRun = (b: Built, at: number) =>
  client(b.db)
    .prepare(
      "INSERT INTO pipeline_state (key, value, updated_at) VALUES ('retention:last', ?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
    )
    .run(JSON.stringify(iso(at)), iso(at));

/** The database file and its -wal and -shm siblings that hold `needle`. */
function onDisk(needle: string): string[] {
  return readdirSync(dir)
    .filter((n) => n.startsWith("api.db"))
    .filter((n) => readFileSync(join(dir, n)).toString("latin1").includes(needle));
}

// ---------------------------------------------------------------------------

describe("retentionConfig", () => {
  it("defaults to 30, 0 and 365 days", () =>
    expect(retentionConfig({})).toEqual({ credentialDays: 30, incidentDays: 0, auditDays: 365 }));

  it("reads each variable, and an empty value counts as unset", () => {
    expect(
      retentionConfig({ F0_CREDENTIAL_RETENTION_DAYS: "7", F0_INCIDENT_RETENTION_DAYS: "90", F0_AUDIT_RETENTION_DAYS: "0" }),
    ).toEqual({ credentialDays: 7, incidentDays: 90, auditDays: 0 });
    expect(retentionConfig({ F0_CREDENTIAL_RETENTION_DAYS: "" })).toEqual(DEFAULTS);
  });

  it("refuses a value that is not a whole number of days", () => {
    for (const v of ["abc", "-1", "1.5"]) {
      expect(() => retentionConfig({ F0_AUDIT_RETENTION_DAYS: v })).toThrow(/F0_AUDIT_RETENTION_DAYS/);
      expect(() => retentionConfig({ F0_AUDIT_RETENTION_DAYS: v })).toThrow(StartupError);
    }
    expect(() => retentionConfig({ F0_CREDENTIAL_RETENTION_DAYS: "1e3" })).toThrow(/F0_CREDENTIAL_RETENTION_DAYS/);
    expect(() => retentionConfig({ F0_INCIDENT_RETENTION_DAYS: "9".repeat(30) })).toThrow(/F0_INCIDENT_RETENTION_DAYS/);
  });

  it("a bad value stops the API from starting", () => {
    for (const v of ENV) delete process.env[v];
    process.env.F0_ADMIN_TOKEN = ADMIN;
    process.env.F0_INCIDENT_RETENTION_DAYS = "seven";
    expect(() => buildServer({ dbPath })).toThrow(/F0_INCIDENT_RETENTION_DAYS/);
  });
});

describe("run", () => {
  it("deletes a credential after 30 days and marks it expired", async () => {
    const b = await start();
    const tok = insertToken(b);
    const oldIncident = credentialIncident(b, tok, NOW - 30 * DAY - 1);
    const newIncident = credentialIncident(b, tok, NOW - 29 * DAY);
    const r = sweepOf(b).run(NOW);
    expect(r.secrets).toBe(1);
    expect(event(b, oldIncident).captured).toEqual([{ name: "password", length: 9, expired: true }]);
    expect(event(b, newIncident).captured[0]?.expired).toBeUndefined();
    expect((await reveal(b, oldIncident)).statusCode).toBe(410);
    expect((await reveal(b, newIncident)).statusCode).toBe(200);
  });

  it("keeps a credential exactly at the boundary", async () => {
    const b = await start();
    const atBoundary = credentialIncident(b, insertToken(b), NOW - 30 * DAY);
    expect(sweepOf(b).run(NOW).secrets).toBe(0);
    expect(event(b, atBoundary).captured).toEqual([{ name: "password", length: 9 }]);
    expect(count(b, "incident_secrets")).toBe(1);
  });

  it("keeps incidents by default and their rows stay readable", async () => {
    const b = await start();
    const old = insertIncident(b, insertToken(b), { receivedAt: NOW - 400 * DAY });
    expect(sweepOf(b).run(NOW).incidents).toBe(0);
    const res = await b.app.inject({ method: "GET", url: "/api/v1/incidents", headers: admin });
    expect(res.statusCode).toBe(200);
    expect((res.json() as { id: string }[]).map((r) => r.id)).toContain(old);
  });

  it("deletes old incidents and their secrets when told to", async () => {
    const b = await start();
    const tok = insertToken(b);
    const old = credentialIncident(b, tok, NOW - 7 * DAY - 1);
    insertSecret(b, old, "hashcat", "y".repeat(5), NOW - DAY); // vaulted later: goes with its incident
    const beforeTheColumn = insertIncident(b, tok, { receivedAt: null, seenAt: NOW - 8 * DAY });
    const atBoundary = credentialIncident(b, tok, NOW - 7 * DAY);
    const r = sweepOf(b, { credentialDays: 0, incidentDays: 7 }).run(NOW);
    expect(r).toEqual({ secrets: 0, incidents: 2, audit: 0, sessions: 0 });
    expect(ids(b, "incidents")).toEqual([atBoundary]);
    expect(ids(b, "incidents")).not.toContain(beforeTheColumn);
    expect(
      (client(b.db).prepare("SELECT incident_id FROM incident_secrets").all() as { incident_id: string }[]).map(
        (s) => s.incident_id,
      ),
    ).toEqual([atBoundary]);
  });

  it("0 keeps credentials and audit rows", async () => {
    const b = await start();
    credentialIncident(b, insertToken(b), NOW - 1000 * DAY);
    insertAudit(b, NOW - 1000 * DAY);
    const audit = count(b, "audit_log");
    expect(sweepOf(b, { credentialDays: 0, incidentDays: 0, auditDays: 0 }).run(NOW)).toEqual({
      secrets: 0,
      incidents: 0,
      audit: 0,
      sessions: 0,
    });
    expect(count(b, "incident_secrets")).toBe(1);
    expect(count(b, "incidents")).toBe(1);
    expect(count(b, "audit_log")).toBe(audit);
  });

  it("deletes audit rows after 365 days", async () => {
    const b = await start();
    insertAudit(b, NOW - 366 * DAY);
    insertAudit(b, NOW - 365 * DAY); // at the boundary: kept
    insertAudit(b, NOW - 364 * DAY);
    const before = count(b, "audit_log");
    expect(sweepOf(b).run(NOW).audit).toBe(1);
    const ats = (client(b.db).prepare("SELECT at FROM audit_log").all() as { at: string }[]).map((r) => r.at);
    expect(ats).not.toContain(iso(NOW - 366 * DAY));
    expect(ats).toEqual(expect.arrayContaining([iso(NOW - 365 * DAY), iso(NOW - 364 * DAY)]));
    // The one deleted row, plus the run's own record.
    expect(count(b, "audit_log")).toBe(before - 1 + 1);
  });

  it("deletes expired sessions and keeps live ones", async () => {
    const b = await start();
    const expired = insertSession(b, NOW - 1);
    const atNow = insertSession(b, NOW);
    const live = insertSession(b, NOW + 3_600_000);
    expect(sweepOf(b).run(NOW).sessions).toBe(1);
    const left = (client(b.db).prepare("SELECT id_hash FROM sessions").all() as { id_hash: string }[]).map((r) => r.id_hash);
    expect(left).not.toContain(expired);
    expect(left.sort()).toEqual([atNow, live].sort());
  });

  it("removes 2 500 rows in one run", async () => {
    expect(RETENTION_BATCH).toBe(1000);
    const b = await start();
    const tok = insertToken(b);
    const incidentIds: string[] = [];
    client(b.db).transaction(() => {
      for (let i = 0; i < 1250; i++) {
        const id = insertIncident(b, tok, {
          receivedAt: NOW - 40 * DAY,
          captured: [
            { name: "password", length: 9 },
            { name: "hashcat", length: 5 },
          ],
        });
        insertSecret(b, id, "password", "x".repeat(9), NOW - 40 * DAY + i);
        insertSecret(b, id, "hashcat", "y".repeat(5), NOW - 40 * DAY + i);
        incidentIds.push(id);
      }
    })();
    expect(sweepOf(b).run(NOW).secrets).toBe(2500);
    expect(count(b, "incident_secrets")).toBe(0);
    for (const id of [incidentIds[0], incidentIds[1249]]) {
      expect(event(b, id ?? "").captured).toEqual([
        { name: "password", length: 9, expired: true },
        { name: "hashcat", length: 5, expired: true },
      ]);
    }
  });

  it("records a run that deleted something, after its deletions, and nothing else", async () => {
    const b = await start();
    for (let i = 0; i < 3; i++) insertAudit(b, NOW - 400 * DAY);
    const sweep = sweepOf(b);
    expect(sweep.run(NOW)).toEqual({ secrets: 0, incidents: 0, audit: 3, sessions: 0 });
    // The audit rows are gone and the run's own record is left behind.
    const rows = retentionRows(b);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ actor_kind: "system", outcome: "ok", at: iso(NOW) });
    expect(JSON.parse(rows[0]?.detail ?? "null")).toEqual({
      secrets: 0,
      incidents: 0,
      audit: 3,
      sessions: 0,
      credentialDays: 30,
      incidentDays: 0,
      auditDays: 365,
    });
    // A run that deletes nothing writes no record.
    expect(sweep.run(NOW + 1000)).toEqual({ secrets: 0, incidents: 0, audit: 0, sessions: 0 });
    expect(retentionRows(b)).toHaveLength(1);
  });

  it("deletes an incident's alerts and deliveries with it, and waits while one is pending or sending", async () => {
    const b = await start();
    const tok = insertToken(b);
    const channel = insertChannel(b);
    const old = NOW - 8 * DAY;

    // Deliveries in every state: not deleted while one is pending or sending.
    const busy = credentialIncident(b, tok, old);
    const busyAlert = insertAlert(b, busy);
    const pending = insertDelivery(b, busyAlert, channel, "pending");
    const sending = insertDelivery(b, busyAlert, channel, "sending");
    insertDelivery(b, busyAlert, channel, "sent");
    insertDelivery(b, busyAlert, channel, "dead");
    const busyDigest = insertAlert(b, busy, "digest");
    insertDelivery(b, busyDigest, channel, "sent");

    // Every delivery settled: deleted now, with its alerts and their deliveries.
    const settled = credentialIncident(b, tok, old);
    const settledAlert = insertAlert(b, settled);
    for (const s of ["sent", "dead", "cancelled", "summarized"]) insertDelivery(b, settledAlert, channel, s);
    insertDelivery(b, insertAlert(b, settled, "digest"), channel, "sent");

    // Kept: a system alert (no incident) and throttle state naming the incident.
    const system = insertAlert(b, null, "system");
    insertDelivery(b, system, channel, "sent");
    client(b.db)
      .prepare(
        "INSERT INTO alert_throttle (token_id, source_ip, window_start, window_len_s, max_severity_alerted, last_hit_at, last_incident_id) VALUES (?, '-', ?, 60, 'high', ?, ?)",
      )
      .run(tok, old, old, settled);

    const sweep = sweepOf(b, { credentialDays: 0, incidentDays: 7 });
    expect(sweep.run(NOW).incidents).toBe(1);
    expect(ids(b, "incidents")).toEqual([busy]);
    expect(ids(b, "alerts").sort()).toEqual([busyAlert, busyDigest, system].sort());
    expect(count(b, "alert_deliveries")).toBe(6);
    expect(count(b, "incident_secrets")).toBe(1);
    expect(count(b, "alert_throttle")).toBe(1);
    expect(logged.error).toEqual([]);

    // Once its deliveries settle, the next run deletes it.
    client(b.db).prepare("UPDATE alert_deliveries SET status = 'dead' WHERE id = ?").run(pending);
    client(b.db).prepare("UPDATE alert_deliveries SET status = 'sent' WHERE id = ?").run(sending);
    expect(sweep.run(NOW).incidents).toBe(1);
    expect(count(b, "incidents")).toBe(0);
    expect(ids(b, "alerts")).toEqual([system]);
    expect(count(b, "alert_deliveries")).toBe(1);
    expect(count(b, "incident_secrets")).toBe(0);
    expect(logged.error).toEqual([]);
  });

  it("waits for an incident whose only delivery is sending, and for one whose only delivery is pending", async () => {
    const b = await start();
    const tok = insertToken(b);
    const channel = insertChannel(b);
    const old = NOW - 8 * DAY;
    const sendingOnly = insertIncident(b, tok, { receivedAt: old });
    const sending = insertDelivery(b, insertAlert(b, sendingOnly), channel, "sending");
    const pendingOnly = insertIncident(b, tok, { receivedAt: old });
    const pending = insertDelivery(b, insertAlert(b, pendingOnly), channel, "pending");
    const settled = insertIncident(b, tok, { receivedAt: old });
    insertDelivery(b, insertAlert(b, settled), channel, "sent");

    const sweep = sweepOf(b, { incidentDays: 7 });
    expect(sweep.run(NOW).incidents).toBe(1);
    expect(ids(b, "incidents")).toEqual([sendingOnly, pendingOnly].sort());
    client(b.db).prepare("UPDATE alert_deliveries SET status = 'sent' WHERE id IN (?, ?)").run(sending, pending);
    expect(sweep.run(NOW).incidents).toBe(2);
    expect(count(b, "incidents")).toBe(0);
  });

  it("reads through indexes: deliveries by alert_id for the cascade and the in-delivery check, audit rows by at", async () => {
    const b = await start();
    const tok = insertToken(b);
    const channel = insertChannel(b);
    const id = insertIncident(b, tok, { receivedAt: NOW - 8 * DAY });
    insertDelivery(b, insertAlert(b, id), channel, "sent");
    insertAudit(b, NOW - 400 * DAY);
    // Every statement the sweep prepares, then the plan SQLite gives each.
    const c = client(b.db);
    const statements: string[] = [];
    const prepare = c.prepare.bind(c);
    vi.spyOn(c, "prepare").mockImplementation(((source: string) => {
      statements.push(source);
      return prepare(source);
    }) as typeof c.prepare);
    expect(sweepOf(b, { incidentDays: 7 }).run(NOW)).toMatchObject({ incidents: 1, audit: 1 });
    vi.restoreAllMocks();
    const plan = (source: string) =>
      (c.prepare(`EXPLAIN QUERY PLAN ${source}`).all(...Array<string>((source.match(/\?/g) ?? []).length).fill("x")) as {
        detail: string;
      }[]).map((r) => r.detail);
    const planOf = (pattern: RegExp) => {
      const source = statements.find((st) => pattern.test(st));
      expect(source, String(pattern)).toBeDefined();
      return plan(source ?? "");
    };
    const viaAlertId = /^SEARCH alert_deliveries USING (COVERING )?INDEX alert_deliveries_alert_idx \(alert_id=\?\)$/;

    // The in-delivery check (NOT EXISTS) and the alert delete's cascade to deliveries.
    for (const steps of [planOf(/not exists/i), planOf(/^delete from "alerts"/i)]) {
      expect(steps.some((d) => viaAlertId.test(d)), steps.join(" | ")).toBe(true);
      expect(steps.filter((d) => /alert_deliveries/.test(d) && !viaAlertId.test(d)), steps.join(" | ")).toEqual([]);
    }
    const audit = planOf(/^delete from "audit_log"/i);
    expect(audit.some((d) => /USING (COVERING )?INDEX audit_log_at_idx/.test(d)), audit.join(" | ")).toBe(true);
    expect(audit.filter((d) => /^SCAN audit_log/.test(d))).toEqual([]);
  });

  it("a failing kind does not stop the others, and is logged once by kind and error class", async () => {
    const b = await start();
    const tok = insertToken(b);
    credentialIncident(b, tok, NOW - 40 * DAY);
    insertIncident(b, tok, { receivedAt: NOW - 40 * DAY });
    insertAudit(b, NOW - 400 * DAY);
    insertSession(b, NOW - 1);
    client(b.db).exec("CREATE TRIGGER no_incident_delete BEFORE DELETE ON incidents BEGIN SELECT RAISE(ABORT, 'refused'); END");

    const sweep = sweepOf(b, { incidentDays: 30 });
    expect(sweep.runIfDue(NOW)).toEqual({ secrets: 1, incidents: 0, audit: 1, sessions: 1 });
    expect(logged.error).toHaveLength(1);
    expect(logged.error[0]).toMatch(/incidents/);
    expect(logged.error[0]).toMatch(/SqliteError/);
    expect(count(b, "incidents")).toBe(2);
    expect(retentionRows(b)).toEqual([expect.objectContaining({ outcome: "error" })]);
    // The run time is recorded: a failure is not retried on every tick.
    expect(lastRun(b)).toBe(JSON.stringify(iso(NOW)));
    expect(sweep.runIfDue(NOW + 1000)).toBeNull();
    expect(logged.error).toHaveLength(1);
  });

  it("checkpoints the WAL so a deleted sealed value is in none of the database files", async () => {
    const b = await start({ key: randomBytes(32).toString("base64") });
    expect(b.sealer.mode).toBe("encrypted");
    const tok = insertToken(b);
    const id = insertIncident(b, tok, { receivedAt: NOW - 31 * DAY, captured: [{ name: "password", length: 15 }] });
    storeSecrets(b.db, b.sealer, id, [{ name: "password", value: `pw-${randomBytes(6).toString("hex")}` }], iso(NOW - 31 * DAY));
    const sealed = (client(b.db).prepare("SELECT value, sealed FROM incident_secrets").get() as { value: string; sealed: number });
    expect(sealed.sealed).toBe(1);
    // The check can see it before the run.
    expect(onDisk(sealed.value).length).toBeGreaterThan(0);

    expect(sweepOf(b).run(NOW).secrets).toBe(1);
    expect(onDisk(sealed.value)).toEqual([]);
    expect(readdirSync(dir).filter((n) => n.startsWith("api.db"))).toEqual(
      expect.arrayContaining(["api.db", "api.db-wal", "api.db-shm"]),
    );
  });
});

describe("runIfDue", () => {
  it("runs at most once an hour", async () => {
    expect(RETENTION_INTERVAL_MS).toBe(3_600_000);
    const b = await start();
    const sweep = sweepOf(b);
    const t = NOW;
    expect(sweep.runIfDue(t)).not.toBeNull();
    expect(sweep.runIfDue(t + RETENTION_INTERVAL_MS - 1)).toBeNull();
    expect(sweep.runIfDue(t + RETENTION_INTERVAL_MS)).not.toBeNull();
    expect(lastRun(b)).toBe(JSON.stringify(iso(t + RETENTION_INTERVAL_MS)));
  });

  it("runs on the first call after a start, whatever the stored time, then hourly from it", async () => {
    const b = await start();
    setLastRun(b, NOW - 600_000); // a run ten minutes before a restart
    const sweep = sweepOf(b);
    expect(sweep.runIfDue(NOW)).not.toBeNull();
    expect(sweep.runIfDue(NOW + 1)).toBeNull();
  });

  it("runs now when the stored time is in the future (the clock went back)", async () => {
    const b = await start();
    const sweep = sweepOf(b);
    expect(sweep.runIfDue(NOW)).not.toBeNull();
    setLastRun(b, NOW + DAY);
    expect(sweep.runIfDue(NOW + 600_000)).not.toBeNull();
    expect(lastRun(b)).toBe(JSON.stringify(iso(NOW + 600_000)));
    expect(sweep.runIfDue(NOW + 1_200_000)).toBeNull();
  });

  it("runs from the delivery worker's tick", async () => {
    const clock = { t: NOW };
    const b = await start({ env: { F0_CREDENTIAL_RETENTION_DAYS: "1" }, now: () => clock.t });
    const tok = insertToken(b);
    credentialIncident(b, tok, NOW - 2 * DAY);
    await b.worker.tick();
    expect(count(b, "incident_secrets")).toBe(0);
    expect(retentionRows(b)).toHaveLength(1);

    credentialIncident(b, tok, NOW - 2 * DAY);
    clock.t += 60_000;
    await b.worker.tick();
    expect(count(b, "incident_secrets")).toBe(1);
    clock.t = NOW + RETENTION_INTERVAL_MS;
    await b.worker.tick();
    expect(count(b, "incident_secrets")).toBe(0);
  });
});

describe("status", () => {
  it("status reports the retention in effect", async () => {
    const b = await start({
      env: { F0_CREDENTIAL_RETENTION_DAYS: "10", F0_INCIDENT_RETENTION_DAYS: "20", F0_AUDIT_RETENTION_DAYS: "0" },
    });
    const want = { credentialDays: 10, incidentDays: 20, auditDays: 0 };
    for (const headers of [admin, ...roleSchema.options.map((role) => bearer(makeKey(b.db, role).key))]) {
      const res = await b.app.inject({ method: "GET", url: "/api/v1/status", headers });
      expect(res.statusCode).toBe(200);
      const body = res.json() as { retention: unknown };
      expect(retentionStatusSchema.parse(body.retention)).toEqual(want);
    }
  });
});
