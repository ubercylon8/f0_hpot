/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { Writable } from "node:stream";
import { afterEach, describe, expect, it, vi } from "vitest";
import { and, eq, sql } from "drizzle-orm";
import type { LightMyRequestResponse } from "fastify";
import {
  breadcrumbSchema,
  suggestBreadcrumbPath,
  suppressionChangeSchema,
  suppressionSchema,
  type IncidentGroupPage,
  type Suppression,
  type SuppressionChange,
} from "@f0/deception-shared";
import { buildServer } from "./server.js";
import { migrate } from "./db/index.js";
import { alertDeliveries, alerts, alertThrottle, auditLog, incidents, pipelineState, suppressions } from "./db/schema.js";
import type { AlertPayload, AlertSender } from "./alerts/types.js";
import type { DbOrTx } from "./alerts/outbox.js";
import { agentEvent, agentFixture, bearer, makeKey, type AgentFixture } from "./test-helpers.js";

// The ingest lookup as it is, unless a test puts something before it (the
// one test of a failure that ends the transaction itself).
const lookup = vi.hoisted(() => ({ before: null as ((tx: unknown) => void) | null }));
vi.mock("./triage/suppressions.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./triage/suppressions.js")>();
  return {
    ...real,
    matchSuppression: (tx: DbOrTx, hit: Parameters<typeof real.matchSuppression>[1]) => {
      lookup.before?.(tx);
      return real.matchSuppression(tx, hit);
    },
  };
});

// Suppressions (triage/suppressions.ts, routes/sources.ts): they hold back
// alerts, never the incidents, never a critical one; every change is
// audited and announced by a system alert.

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_OPEN_MODE",
  "F0_TRUSTED_PROXIES",
  "F0_ENROLLMENT_TOKEN",
  "F0_MASTER_KEY",
  "F0_MAX_ALERTS_PER_MINUTE",
  "F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const INTERNAL = "i".repeat(24);

const T0 = Date.parse("2026-12-12T12:00:00.000Z");
const MINUTE = 60_000;
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const iso = (t: number) => new Date(t).toISOString();

const closers: (() => Promise<void>)[] = [];

afterEach(async () => {
  lookup.before = null;
  vi.restoreAllMocks();
  while (closers.length > 0) await closers.pop()?.();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

async function setup(opts: { channelFilter?: Record<string, unknown> } = {}) {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = INTERNAL;
  process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
  process.env.F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE = "10";
  delete process.env.F0_MAX_ALERTS_PER_MINUTE;
  delete process.env.F0_OPEN_MODE;
  delete process.env.F0_TRUSTED_PROXIES;
  delete process.env.F0_ENROLLMENT_TOKEN;
  const clock = { t: T0 };
  const sent: AlertPayload[] = [];
  const sender: AlertSender = {
    async send(_config, alert) {
      sent.push(alert);
    },
  };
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
  const { app, db, worker } = built;
  const admin = bearer(ADMIN);
  const gw = bearer(INTERNAL);
  const call = (
    method: "GET" | "POST" | "PATCH" | "PUT" | "DELETE",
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
  const mkChannel = async (label: string, extra: Record<string, unknown>) => {
    const res = await call("POST", "/api/v1/alert-channels", {
      kind: "webhook",
      label,
      config: { url: `http://127.0.0.1:9/${label}` },
      ...extra,
    });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const filter = opts.channelFilter ? { filter: opts.channelFilter } : {};
  // One throttled channel, one that hears every incident.
  const throttledChannel = await mkChannel("throttled", { ...filter });
  const everyChannel = await mkChannel("every", { throttle: false, ...filter });
  const token = async (body: Record<string, unknown> = {}): Promise<string> => {
    const res = await call("POST", "/api/v1/tokens", { type: "web_bug", ...body });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  /** A gateway hit on a web_bug from `sourceIp`, received at the clock's time; its event's own time `eventAt` (default the same). */
  const post = (tokenId: string, sourceIp: string, eventAt?: number) =>
    call(
      "POST",
      "/api/v1/incidents",
      {
        tokenId,
        event: {
          kind: "http",
          tokenHint: tokenId,
          timestamp: iso(eventAt ?? clock.t),
          sourceIp,
          http: { method: "GET", host: `${tokenId}.tokens.example.test`, path: `/${tokenId}/pixel.gif` },
        },
      },
      gw,
    );
  const hit = async (tokenId: string, sourceIp: string, eventAt?: number): Promise<string> => {
    const res = await post(tokenId, sourceIp, eventAt);
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  /** The alert rows about one incident (its own and a digest naming it). */
  const alertsOf = (incidentId: string) => db.select().from(alerts).where(eq(alerts.incidentId, incidentId)).all();
  /** The channels an incident's own alert was queued for. */
  const channelsOf = (incidentId: string): string[] =>
    db
      .select({ channelId: alertDeliveries.channelId })
      .from(alerts)
      .innerJoin(alertDeliveries, eq(alertDeliveries.alertId, alerts.id))
      .where(and(eq(alerts.incidentId, incidentId), eq(alerts.kind, "incident")))
      .all()
      .map((r) => r.channelId)
      .sort();
  const systemAlerts = () =>
    db
      .select()
      .from(alerts)
      .where(eq(alerts.kind, "system"))
      .all()
      .map((a) => ({ id: a.id, payload: a.payload as AlertPayload }))
      .filter((a) => a.payload.system?.code === "suppression_changed");
  const deliveriesOf = (alertId: string) =>
    db
      .select({ channelId: alertDeliveries.channelId })
      .from(alertDeliveries)
      .where(eq(alertDeliveries.alertId, alertId))
      .all()
      .map((r) => r.channelId)
      .sort();
  const create = async (body: Record<string, unknown>, headers = admin): Promise<SuppressionChange> => {
    const res = await call("POST", "/api/v1/suppressions", { reason: "weekly scan", endsAt: iso(clock.t + DAY), ...body }, headers);
    expect(res.statusCode, res.body).toBe(201);
    return suppressionChangeSchema.parse(res.json());
  };
  const incident = async (id: string) => {
    const res = await call("GET", `/api/v1/incidents/${id}`);
    expect(res.statusCode, res.body).toBe(200);
    return res.json() as { id: string; throttled: boolean; suppressedBy: string | null; suppression: { id: string; reason: string } | null; severity: string };
  };
  const listIncidents = async (query = "") => {
    const res = await call("GET", `/api/v1/incidents${query}`);
    expect(res.statusCode, res.body).toBe(200);
    return res.json() as { id: string; suppression: { id: string; reason: string } | null }[];
  };
  return {
    app,
    db,
    worker,
    clock,
    sent,
    logLines,
    call,
    admin,
    gw,
    throttledChannel,
    everyChannel,
    token,
    post,
    hit,
    alertsOf,
    channelsOf,
    systemAlerts,
    deliveriesOf,
    create,
    incident,
    listIncidents,
  };
}

const refusal = (res: LightMyRequestResponse) => res.json() as { error: string; message: string };

describe("suppression routes", () => {
  it("creates one: 201, audited, announced on every channel with its network, window and reason", async () => {
    const s = await setup();
    const change = await s.create({ cidr: "198.51.100.0/24", reason: "the weekly scanner", endsAt: iso(T0 + 7 * DAY) });
    expect(change.announced).toBe(true);
    const sup = change.suppression;
    expect(sup).toMatchObject({
      cidr: "198.51.100.0/24",
      tokenTags: [],
      tokenTypes: [],
      startsAt: iso(T0),
      endsAt: iso(T0 + 7 * DAY),
      reason: "the weekly scanner",
      createdAt: iso(T0),
      createdBy: "admin token",
      updatedAt: iso(T0),
      revision: 1,
      endedAt: null,
      endedBy: null,
      state: "active",
    });
    expect(sup.id).toMatch(/^sup_/);

    const audit = s.db.select().from(auditLog).where(eq(auditLog.action, "suppression.create")).all();
    expect(audit).toHaveLength(1);
    expect(audit[0]).toMatchObject({ outcome: "ok", targetType: "suppression", targetId: sup.id });
    // The audit row holds the scope the alert names.
    expect(audit[0]?.detail).toEqual({ cidr: sup.cidr, tokenTags: [], tokenTypes: [], startsAt: sup.startsAt, endsAt: sup.endsAt });

    const announced = s.systemAlerts();
    expect(announced).toHaveLength(1);
    const a = announced[0]!;
    expect(a.payload.severity).toBe("high");
    expect(a.payload.system?.subject).toBe(`${sup.id}:1`);
    expect(a.payload.system?.message).toBe(
      `Suppression ${sup.id} was created by admin token: alerts for incidents from 198.51.100.0/24 ` +
        `are not sent from ${iso(T0)} to ${iso(T0 + 7 * DAY)}; the incidents are still recorded. ` +
        "Critical incidents are never suppressed. Reason: the weekly scanner",
    );
    expect(s.deliveriesOf(a.id)).toEqual([s.throttledChannel, s.everyChannel].sort());
    // The subject never repeats, so no hourly-limit row is kept for it.
    expect(s.db.select().from(pipelineState).where(sql`${pipelineState.key} LIKE 'system:suppression_changed:%'`).all()).toEqual([]);

    // Listed, with its state.
    const list = await s.call("GET", "/api/v1/suppressions");
    expect(list.statusCode).toBe(200);
    expect(suppressionSchema.array().parse(list.json())).toEqual([sup]);
  });

  it("names its tags and types in the message, and the reason and actor only as safe text", async () => {
    const s = await setup();
    const { key } = makeKey(s.db, "operator", { label: "Ops\nlead" });
    const change = await s.create(
      { cidr: "2001:DB8:1::/48", tokenTags: ["prod", "db"], tokenTypes: ["web_bug", "dns"], reason: "line one\nline two" },
      bearer(key),
    );
    expect(change.suppression).toMatchObject({ cidr: "2001:db8:1::/48", tokenTags: ["db", "prod"], tokenTypes: ["dns", "web_bug"] });
    expect(change.suppression.createdBy).toBe("Ops\nlead");
    const message = s.systemAlerts()[0]?.payload.system?.message ?? "";
    expect(message).toContain("was created by Ops lead:");
    expect(message).toContain("from 2001:db8:1::/48 on tokens tagged db, prod of type dns, web_bug are not sent");
    expect(message).toMatch(/Reason: line one line two$/);
  });

  it("is created but not announced when no channel takes system alerts", async () => {
    const s = await setup({ channelFilter: { system: false } });
    const change = await s.create({ cidr: "198.51.100.0/24" });
    expect(change.announced).toBe(false);
    expect(s.systemAlerts()).toEqual([]);
    expect(s.db.select().from(suppressions).all()).toHaveLength(1);
  });

  it("refuses a network broader than a /16 or a /48, and windows that are not one", async () => {
    const s = await setup();
    const post = (body: Record<string, unknown>) =>
      s.call("POST", "/api/v1/suppressions", { reason: "r", endsAt: iso(T0 + DAY), ...body });

    for (const cidr of ["198.50.0.0/15", "2001:db8::/47", "0.0.0.0/0"]) {
      const res = await post({ cidr });
      expect(res.statusCode, cidr).toBe(400);
      expect(refusal(res)).toEqual({ error: "cidr_too_broad", message: "a suppression covers at most a /16 (IPv4) or a /48 (IPv6)" });
    }
    expect((await post({ cidr: "198.51.0.0/16" })).statusCode).toBe(201);
    expect((await post({ cidr: "2001:db8::/48" })).statusCode).toBe(201);

    const tooLong = await post({ cidr: "198.51.100.0/24", endsAt: iso(T0 + 90 * DAY + 1) });
    expect(tooLong.statusCode).toBe(400);
    expect(refusal(tooLong)).toEqual({ error: "window_too_long", message: "a suppression lasts at most 90 days from its start" });
    expect((await post({ cidr: "198.51.100.0/24", endsAt: iso(T0 + 90 * DAY) })).statusCode).toBe(201);
    // From its own start: a later start allows a later end.
    expect(
      (await post({ cidr: "198.51.100.0/24", startsAt: iso(T0 + DAY), endsAt: iso(T0 + 91 * DAY) })).statusCode,
    ).toBe(201);

    for (const window of [
      { endsAt: iso(T0 - 1) },
      { endsAt: iso(T0) },
      { startsAt: iso(T0 + 2 * DAY), endsAt: iso(T0 + DAY) },
    ]) {
      const res = await post({ cidr: "198.51.100.0/24", ...window });
      expect(res.statusCode).toBe(400);
      expect(refusal(res)).toEqual({ error: "window_invalid", message: "the end must be after the start and in the future" });
    }
    // Bad bodies: 400, nothing stored.
    const before = s.db.select().from(suppressions).all().length;
    for (const body of [
      { cidr: "198.51.100.7/24" },
      { cidr: "198.51.100.0/24", reason: "  " },
      { cidr: "198.51.100.0/24", endsAt: undefined },
      { cidr: "198.51.100.0/24", extra: 1 },
    ]) {
      expect((await post(body)).statusCode).toBe(400);
    }
    expect(s.db.select().from(suppressions).all()).toHaveLength(before);
  });

  it("allows at most 100 live suppressions; expired and ended ones do not count", async () => {
    const s = await setup();
    const insert = (n: number, o: { endsAt: string; endedAt?: string }) =>
      s.db
        .insert(suppressions)
        .values({
          id: `sup_seed${n.toString().padStart(8, "0")}`,
          cidr: `198.51.100.${n % 250}/32`,
          startsAt: iso(T0 - DAY),
          endsAt: o.endsAt,
          reason: "seeded",
          createdAt: iso(T0 - DAY),
          createdBy: "seed",
          updatedAt: iso(T0 - DAY),
          endedAt: o.endedAt ?? null,
        })
        .run();
    for (let n = 0; n < 99; n += 1) insert(n, { endsAt: iso(T0 + DAY) });
    insert(500, { endsAt: iso(T0) }); // expired at this instant
    insert(501, { endsAt: iso(T0 + DAY), endedAt: iso(T0 - 1) });
    const hundredth = await s.create({ cidr: "203.0.113.0/24" });
    const res = await s.call("POST", "/api/v1/suppressions", { cidr: "192.0.2.0/24", reason: "r", endsAt: iso(T0 + DAY) });
    expect(res.statusCode).toBe(409);
    expect(refusal(res)).toEqual({
      error: "too_many_suppressions",
      message: "at most 100 suppressions can be live at once; end one first",
    });
    expect((await s.call("POST", `/api/v1/suppressions/${hundredth.suppression.id}/end`)).statusCode).toBe(200);
    await s.create({ cidr: "192.0.2.0/24" });
  });

  it("edits: revision and an announcement per change; the window re-checked from its own start", async () => {
    const s = await setup();
    // Scheduled: from tomorrow, for a day.
    const { suppression: sched } = await s.create({ cidr: "198.51.100.0/24", startsAt: iso(T0 + DAY), endsAt: iso(T0 + 2 * DAY) });
    expect(sched.state).toBe("scheduled");

    const tooLong = await s.call("PATCH", `/api/v1/suppressions/${sched.id}`, { endsAt: iso(T0 + DAY + 91 * DAY) });
    expect(tooLong.statusCode).toBe(400);
    expect(refusal(tooLong).error).toBe("window_too_long");
    const broad = await s.call("PATCH", `/api/v1/suppressions/${sched.id}`, { cidr: "198.0.0.0/8" });
    expect(refusal(broad).error).toBe("cidr_too_broad");
    const before = await s.call("PATCH", `/api/v1/suppressions/${sched.id}`, { endsAt: iso(T0 + DAY - 1) });
    expect(refusal(before).error).toBe("window_invalid");
    expect(s.systemAlerts()).toHaveLength(1); // a refusal announces nothing

    s.clock.t += 10_000;
    const longest = await s.call("PATCH", `/api/v1/suppressions/${sched.id}`, { endsAt: iso(T0 + DAY + 90 * DAY), reason: "longer scan" });
    expect(longest.statusCode, longest.body).toBe(200);
    const edited = suppressionChangeSchema.parse(longest.json());
    expect(edited.announced).toBe(true);
    expect(edited.suppression).toMatchObject({ revision: 2, updatedAt: iso(T0 + 10_000), createdAt: iso(T0), reason: "longer scan" });
    // A scheduled one's start may move.
    s.clock.t += 10_000;
    const moved = await s.call("PATCH", `/api/v1/suppressions/${sched.id}`, { startsAt: iso(T0 + 2 * DAY) });
    expect(moved.statusCode, moved.body).toBe(200);
    expect(suppressionChangeSchema.parse(moved.json()).suppression).toMatchObject({ revision: 3, startsAt: iso(T0 + 2 * DAY) });

    // Two changes inside one minute: two announcements, distinct subjects.
    const subjects = s.systemAlerts().map((a) => a.payload.system?.subject);
    expect(subjects).toEqual([`${sched.id}:1`, `${sched.id}:2`, `${sched.id}:3`]);
    const changedMessage = s.systemAlerts()[1]?.payload.system?.message ?? "";
    expect(changedMessage).toContain(`Suppression ${sched.id} was changed by admin token:`);
    expect(changedMessage).toContain("Reason: longer scan");

    const updates = s.db.select().from(auditLog).where(eq(auditLog.action, "suppression.update")).all();
    expect(updates.filter((u) => u.outcome === "ok").map((u) => u.detail)).toEqual([
      { fields: ["endsAt", "reason"], cidr: "198.51.100.0/24", endsAt: iso(T0 + 91 * DAY) },
      { fields: ["startsAt"], cidr: "198.51.100.0/24", endsAt: iso(T0 + 91 * DAY) },
    ]);

    // An active one: its start cannot change (sending back the same start is no change).
    const { suppression: active } = await s.create({ cidr: "203.0.113.0/24" });
    const started = await s.call("PATCH", `/api/v1/suppressions/${active.id}`, { startsAt: iso(s.clock.t + MINUTE) });
    expect(started.statusCode).toBe(409);
    expect(refusal(started)).toEqual({
      error: "suppression_started",
      message: "the start of a suppression that has begun cannot change",
    });
    const same = await s.call("PATCH", `/api/v1/suppressions/${active.id}`, { startsAt: active.startsAt, reason: "same start" });
    expect(same.statusCode, same.body).toBe(200);

    expect((await s.call("PATCH", "/api/v1/suppressions/sup_missing00000", { reason: "x" })).statusCode).toBe(404);
    expect((await s.call("PATCH", `/api/v1/suppressions/${active.id}`, {})).statusCode).toBe(400);
  });

  it("an edit that changes nothing answers the row as it is: no revision, no announcement, no audit row", async () => {
    const s = await setup();
    const { suppression: sup } = await s.create({ cidr: "2001:db8::/48", tokenTags: ["lab"], tokenTypes: ["dns"] });
    const audits = () => s.db.select().from(auditLog).where(eq(auditLog.action, "suppression.update")).all();
    s.clock.t += 10_000;
    // Every field sent back as it is, the cidr written another way.
    const res = await s.call("PATCH", `/api/v1/suppressions/${sup.id}`, {
      cidr: "2001:DB8:0::/48",
      tokenTags: ["lab"],
      tokenTypes: ["dns"],
      startsAt: sup.startsAt,
      endsAt: sup.endsAt,
      reason: sup.reason,
    });
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toEqual({ suppression: sup, announced: false, unchanged: true });
    expect(suppressionChangeSchema.parse(res.json())).toEqual({ suppression: sup, announced: false, unchanged: true });
    expect(s.systemAlerts()).toHaveLength(1);
    expect(audits()).toEqual([]);
    expect((await s.call("GET", "/api/v1/suppressions")).json()).toEqual([sup]);
    // A real change after it is revision 2, as ever.
    const changed = await s.call("PATCH", `/api/v1/suppressions/${sup.id}`, { reason: "longer" });
    expect(suppressionChangeSchema.parse(changed.json())).toMatchObject({ announced: true, suppression: { revision: 2 } });
    expect(changed.json()).not.toHaveProperty("unchanged");
    expect(audits()).toHaveLength(1);
  });

  it("ends one: announced; then an edit or a second end is refused; an expired one is ended too", async () => {
    const s = await setup();
    const { suppression: sup } = await s.create({ cidr: "198.51.100.0/24" });
    s.clock.t += 5_000;
    const res = await s.call("POST", `/api/v1/suppressions/${sup.id}/end`);
    expect(res.statusCode, res.body).toBe(200);
    const ended = suppressionChangeSchema.parse(res.json());
    expect(ended).toMatchObject({
      announced: true,
      suppression: { state: "ended", endedAt: iso(T0 + 5_000), endedBy: "admin token", revision: 2 },
    });
    const messages = s.systemAlerts().map((a) => a.payload.system);
    expect(messages[1]).toEqual({
      code: "suppression_changed",
      subject: `${sup.id}:2`,
      message: `Suppression ${sup.id} of 198.51.100.0/24 was ended by admin token: alerts for its incidents are sent again.`,
    });
    expect(s.db.select().from(auditLog).where(eq(auditLog.action, "suppression.end")).all()[0]).toMatchObject({
      outcome: "ok",
      targetType: "suppression",
      targetId: sup.id,
    });

    const ENDED = { error: "suppression_ended", message: "this suppression has ended; create a new one" };
    const patch = await s.call("PATCH", `/api/v1/suppressions/${sup.id}`, { reason: "again" });
    expect(patch.statusCode).toBe(409);
    expect(refusal(patch)).toEqual(ENDED);
    const again = await s.call("POST", `/api/v1/suppressions/${sup.id}/end`);
    expect(again.statusCode).toBe(409);
    expect(refusal(again)).toEqual(ENDED);
    expect((await s.call("POST", "/api/v1/suppressions/sup_missing00000/end")).statusCode).toBe(404);

    // Expired: its end has passed.
    const { suppression: short } = await s.create({ cidr: "203.0.113.0/24", endsAt: iso(s.clock.t + MINUTE) });
    s.clock.t += MINUTE;
    expect(refusal(await s.call("PATCH", `/api/v1/suppressions/${short.id}`, { reason: "x" }))).toEqual(ENDED);
    expect(refusal(await s.call("POST", `/api/v1/suppressions/${short.id}/end`))).toEqual(ENDED);

    // The list: live first by end, then the rest newest first.
    const { suppression: later } = await s.create({ cidr: "192.0.2.0/24", endsAt: iso(s.clock.t + 3 * DAY) });
    const { suppression: sooner } = await s.create({ cidr: "192.0.2.128/25", endsAt: iso(s.clock.t + DAY) });
    const list = suppressionSchema.array().parse((await s.call("GET", "/api/v1/suppressions")).json()) as Suppression[];
    expect(list.map((x) => [x.id, x.state])).toEqual([
      [sooner.id, "active"],
      [later.id, "active"],
      [short.id, "expired"],
      [sup.id, "ended"],
    ]);
  });

  it("refuses to edit a row whose stored tags or types do not read back (it would cover every token)", async () => {
    const s = await setup();
    for (const damaged of [{ tokenTags: "not json" }, { tokenTypes: '["no_such_type"]' }]) {
      const { suppression: sup } = await s.create({ cidr: "198.51.100.0/24", tokenTags: ["lab"], tokenTypes: ["web_bug"] });
      s.db.update(suppressions).set(damaged).where(eq(suppressions.id, sup.id)).run();
      const stored = s.db.select().from(suppressions).where(eq(suppressions.id, sup.id)).get();
      const res = await s.call("PATCH", `/api/v1/suppressions/${sup.id}`, { reason: "longer" });
      expect(res.statusCode).toBe(409);
      expect(refusal(res)).toEqual({
        error: "suppression_unreadable",
        message: "this suppression's stored token tags or types cannot be read; end it and create a new one",
      });
      expect(s.db.select().from(suppressions).where(eq(suppressions.id, sup.id)).get()).toEqual(stored);
      // It can still be ended.
      expect((await s.call("POST", `/api/v1/suppressions/${sup.id}/end`)).statusCode).toBe(200);
    }
  });

  it("starts at most 30 days from now, when created or edited", async () => {
    const s = await setup();
    const TOO_LATE = { error: "start_too_late", message: "a suppression starts at most 30 days from now" };
    const late = await s.call("POST", "/api/v1/suppressions", {
      cidr: "198.51.100.0/24",
      reason: "r",
      startsAt: iso(T0 + 30 * DAY + 1),
      endsAt: iso(T0 + 31 * DAY),
    });
    expect(late.statusCode).toBe(400);
    expect(refusal(late)).toEqual(TOO_LATE);
    const { suppression: sup } = await s.create({ cidr: "198.51.100.0/24", startsAt: iso(T0 + 30 * DAY), endsAt: iso(T0 + 31 * DAY) });
    expect(sup.state).toBe("scheduled");
    const moved = await s.call("PATCH", `/api/v1/suppressions/${sup.id}`, { startsAt: iso(T0 + 30 * DAY + 1) });
    expect(moved.statusCode).toBe(400);
    expect(refusal(moved)).toEqual(TOO_LATE);
    // A day later the same start is 29 days ahead, and may move a day on.
    s.clock.t += DAY;
    const later = await s.call("PATCH", `/api/v1/suppressions/${sup.id}`, { startsAt: iso(T0 + 31 * DAY), endsAt: iso(T0 + 32 * DAY) });
    expect(later.statusCode, later.body).toBe(200);
  });

  it("wakes the delivery worker after each announced change, and not when none was announced", async () => {
    const s = await setup();
    const nudge = vi.spyOn(s.worker, "nudge");
    const { suppression: sup } = await s.create({ cidr: "198.51.100.0/24" });
    expect(nudge).toHaveBeenCalledTimes(1);
    expect((await s.call("PATCH", `/api/v1/suppressions/${sup.id}`, { reason: "x" })).statusCode).toBe(200);
    expect(nudge).toHaveBeenCalledTimes(2);
    expect((await s.call("POST", `/api/v1/suppressions/${sup.id}/end`)).statusCode).toBe(200);
    expect(nudge).toHaveBeenCalledTimes(3);

    const quiet = await setup({ channelFilter: { system: false } });
    const quietNudge = vi.spyOn(quiet.worker, "nudge");
    const { suppression: q } = await quiet.create({ cidr: "198.51.100.0/24" });
    expect((await quiet.call("PATCH", `/api/v1/suppressions/${q.id}`, { reason: "x" })).statusCode).toBe(200);
    expect((await quiet.call("POST", `/api/v1/suppressions/${q.id}/end`)).statusCode).toBe(200);
    expect(quietNudge).not.toHaveBeenCalled();
  });

  it("an analyst may read but not create, edit or end", async () => {
    const s = await setup();
    const { suppression: sup } = await s.create({ cidr: "198.51.100.0/24" });
    const analyst = bearer(makeKey(s.db, "analyst").key);
    expect((await s.call("GET", "/api/v1/suppressions", undefined, analyst)).statusCode).toBe(200);
    expect(
      (await s.call("POST", "/api/v1/suppressions", { cidr: "203.0.113.0/24", reason: "r", endsAt: iso(T0 + DAY) }, analyst)).statusCode,
    ).toBe(403);
    expect((await s.call("PATCH", `/api/v1/suppressions/${sup.id}`, { reason: "x" }, analyst)).statusCode).toBe(403);
    expect((await s.call("POST", `/api/v1/suppressions/${sup.id}/end`, undefined, analyst)).statusCode).toBe(403);
    expect(s.db.select().from(suppressions).get()).toMatchObject({ reason: "weekly scan", revision: 1, endedAt: null });
    expect(s.systemAlerts()).toHaveLength(1);
  });
});

describe("suppression at ingest", () => {
  it("records a suppressed hit, groups it unacknowledged, and alerts nobody", async () => {
    const s = await setup();
    const tokenId = await s.token();
    const { suppression: sup } = await s.create({ cidr: "198.51.100.0/24", reason: "the weekly scanner" });
    const alertsBefore = s.db.select().from(alerts).all().length;

    const id = await s.hit(tokenId, "198.51.100.7");
    const stored = s.db.select().from(incidents).where(eq(incidents.id, id)).get();
    expect(stored).toMatchObject({ suppressedBy: sup.id, throttled: false, acknowledged: false });
    expect(s.alertsOf(id)).toEqual([]);
    expect(s.db.select().from(alerts).all()).toHaveLength(alertsBefore);
    expect(s.db.select().from(alertThrottle).all()).toEqual([]);

    const detail = await s.incident(id);
    expect(detail).toMatchObject({ suppressedBy: sup.id, suppression: { id: sup.id, reason: "the weekly scanner" }, throttled: false });

    const groups = (await s.call("GET", `/api/v1/incident-groups?token_id=${tokenId}`)).json() as IncidentGroupPage;
    expect(groups.groups).toHaveLength(1);
    expect(groups.groups[0]).toMatchObject({
      count: 1,
      suppressedCount: 1,
      unacknowledgedCount: 1,
      suppressions: [{ id: sup.id, reason: "the weekly scanner" }],
    });

    // Another source on the same token alerts as ever, and is listed without a suppression.
    const other = await s.hit(tokenId, "203.0.113.9");
    expect(s.channelsOf(other)).toEqual([s.throttledChannel, s.everyChannel].sort());
    expect((await s.incident(other)).suppression).toBeNull();

    const all = await s.listIncidents();
    expect(all.find((i) => i.id === id)?.suppression).toEqual({ id: sup.id, reason: "the weekly scanner" });
    expect(all.find((i) => i.id === other)?.suppression).toBeNull();
    expect((await s.listIncidents("?suppressed=exclude")).map((i) => i.id)).toEqual([other]);
    expect((await s.listIncidents("?suppressed=only")).map((i) => i.id)).toEqual([id]);
    expect((await s.call("GET", "/api/v1/incidents?suppressed=some")).statusCode).toBe(400);

    // The stats count it among the unacknowledged.
    const stats = (await s.call("GET", "/api/v1/stats")).json() as { incidents: { total: number; unacked: number } };
    expect(stats.incidents).toMatchObject({ total: 2, unacked: 2 });
  });

  it("matches an IPv4-mapped source, and only the tags and types it names", async () => {
    const s = await setup();
    const plain = await s.token();
    const prod = await s.token({ tags: ["prod"] });
    const lab = await s.token({ tags: ["lab", "x"] });
    const { suppression: everything } = await s.create({ cidr: "198.51.100.0/25" });
    const { suppression: labOnly } = await s.create({ cidr: "198.51.100.128/25", tokenTags: ["lab"] });
    await s.create({ cidr: "192.0.2.0/24", tokenTypes: ["dns"] });
    const { suppression: webOnly } = await s.create({ cidr: "203.0.113.0/25", tokenTypes: ["web_bug"] });

    const mapped = await s.hit(plain, "::ffff:198.51.100.7");
    expect(s.db.select().from(incidents).where(eq(incidents.id, mapped)).get()?.suppressedBy).toBe(everything.id);
    expect(s.alertsOf(mapped)).toEqual([]);

    // Tagged prod, under a suppression scoped to lab: alerts.
    const prodHit = await s.hit(prod, "198.51.100.200");
    expect(s.channelsOf(prodHit)).toEqual([s.throttledChannel, s.everyChannel].sort());
    // Tagged lab: suppressed.
    const labHit = await s.hit(lab, "198.51.100.201");
    expect(s.db.select().from(incidents).where(eq(incidents.id, labHit)).get()?.suppressedBy).toBe(labOnly.id);
    // A web_bug under a suppression scoped to dns: alerts.
    const webUnderDns = await s.hit(plain, "192.0.2.10");
    expect(s.channelsOf(webUnderDns)).toEqual([s.throttledChannel, s.everyChannel].sort());
    expect(s.db.select().from(incidents).where(eq(incidents.id, webUnderDns)).get()?.suppressedBy).toBeNull();
    // Scoped to web_bug: suppressed.
    const webHit = await s.hit(plain, "203.0.113.5");
    expect(s.db.select().from(incidents).where(eq(incidents.id, webHit)).get()?.suppressedBy).toBe(webOnly.id);
    // A source that is no address is never suppressed.
    const agentless = await s.hit(plain, "unknown-host.example.test");
    expect(s.alertsOf(agentless).length).toBeGreaterThan(0);
  });

  it("holds back alerts only inside its half-open window", async () => {
    const s = await setup();
    const tokenId = await s.token();
    const { suppression: sched } = await s.create({ cidr: "198.51.100.0/24", startsAt: iso(T0 + HOUR), endsAt: iso(T0 + 2 * HOUR) });

    // Before a scheduled start: alerts.
    s.clock.t = T0 + HOUR - 1;
    const early = await s.hit(tokenId, "198.51.100.7");
    expect(s.channelsOf(early)).toContain(s.everyChannel);
    // At the start: suppressed.
    s.clock.t = T0 + HOUR;
    const atStart = await s.hit(tokenId, "198.51.100.7");
    expect(s.db.select().from(incidents).where(eq(incidents.id, atStart)).get()?.suppressedBy).toBe(sched.id);
    s.clock.t = T0 + 2 * HOUR - 1;
    const last = await s.hit(tokenId, "198.51.100.7");
    expect(s.alertsOf(last)).toEqual([]);
    // At its end: alerts.
    s.clock.t = T0 + 2 * HOUR;
    const atEnd = await s.hit(tokenId, "198.51.100.7");
    expect(s.channelsOf(atEnd)).toContain(s.everyChannel);
    expect(s.db.select().from(incidents).where(eq(incidents.id, atEnd)).get()?.suppressedBy).toBeNull();

    // Ended early: alerts again at once.
    const { suppression: next } = await s.create({ cidr: "198.51.100.0/24" });
    const held = await s.hit(tokenId, "198.51.100.8");
    expect(s.db.select().from(incidents).where(eq(incidents.id, held)).get()?.suppressedBy).toBe(next.id);
    expect((await s.call("POST", `/api/v1/suppressions/${next.id}/end`)).statusCode).toBe(200);
    const after = await s.hit(tokenId, "198.51.100.9");
    expect(s.channelsOf(after)).toContain(s.everyChannel);
  });

  it("a suppressed flood consumes none of the token's alert ceiling, and no digest counts it", async () => {
    const s = await setup();
    const tokenId = await s.token();
    await s.create({ cidr: "198.51.100.0/24" });
    // 200 hits from 200 addresses of the scanner's network: unsuppressed,
    // the 11th distinct source would already be over the token's ceiling (10).
    for (let n = 1; n <= 200; n += 1) await s.hit(tokenId, `198.51.100.${n}`);
    expect(s.db.select().from(alerts).where(eq(alerts.tokenId, tokenId)).all()).toEqual([]);
    expect(s.db.select().from(alertThrottle).all()).toEqual([]);

    // Another source's first hit on the same token alerts, the throttled channel included.
    const real = await s.hit(tokenId, "203.0.113.9");
    expect(s.channelsOf(real)).toEqual([s.throttledChannel, s.everyChannel].sort());
    // Two more from it are throttled; more of the flood comes in meanwhile.
    await s.hit(tokenId, "203.0.113.9");
    await s.hit(tokenId, "203.0.113.9");
    for (let n = 201; n <= 210; n += 1) await s.hit(tokenId, `198.51.100.${n}`);
    // The window closes: its digest counts the two throttled hits, none of the flood.
    s.clock.t += 10 * MINUTE;
    await s.worker.tick();
    const digests = s.db
      .select()
      .from(alerts)
      .where(and(eq(alerts.tokenId, tokenId), eq(alerts.kind, "digest")))
      .all()
      .map((a) => a.payload as AlertPayload);
    expect(digests).toHaveLength(1);
    expect(digests[0]?.digest?.suppressedCount).toBe(2);
    expect(JSON.stringify(digests[0])).not.toContain("198.51.100.");
    // Every incident is recorded, the hit count included.
    expect(s.db.select({ n: sql<number>`count(*)` }).from(incidents).where(eq(incidents.tokenId, tokenId)).get()?.n).toBe(213);
  });

  it("never suppresses a critical incident: a breadcrumb's password proved from the scanner's address", async () => {
    const s = await setup();
    const a: AgentFixture = await agentFixture(s.app, { hostname: "ws01", admin: s.admin });
    const b: AgentFixture = await agentFixture(s.app, { hostname: "srv02", admin: s.admin });
    const beat = await s.call(
      "POST",
      "/api/v1/agent/heartbeat",
      { agent_id: a.agentId, host_writes: { state: "ok", entries: 0 } },
      bearer(a.agentKey),
    );
    expect(beat.statusCode, beat.body).toBe(200);
    const saved = await s.call("PUT", `/api/v1/agents/${b.agentId}/sensors`, { sensors: [{ kind: "ssh", enabled: true, config: {} }] });
    expect(saved.statusCode, saved.body).toBe(200);
    const agentsRes = (await s.call("GET", "/api/v1/agents")).json() as { id: string; sensors: { config: Record<string, unknown> }[] }[];
    const ssh = agentsRes.find((x) => x.id === b.agentId)?.sensors[0]?.config["token_id"] as string;
    expect(ssh).toBeTruthy();
    const planted = await s.call("POST", `/api/v1/agents/${a.agentId}/breadcrumbs`, {
      kind: "credentials_note",
      path: suggestBreadcrumbPath("unix", "credentials_note", 1).replace("<user>", "user1"),
      target: { agentId: b.agentId, tokenId: ssh },
    });
    expect(planted.statusCode, planted.body).toBe(201);
    const crumb = breadcrumbSchema.parse(planted.json());
    const revealed = await s.call("POST", `/api/v1/breadcrumbs/${crumb.id}/reveal`, undefined, bearer(makeKey(s.db, "analyst").key));
    expect(revealed.statusCode, revealed.body).toBe(200);
    const password = (revealed.json() as { password: string }).password;

    await s.create({ cidr: "198.51.100.0/24" });
    const report = (detail: Record<string, unknown>) =>
      b.report({ tokenId: ssh, severity: "high", event: agentEvent(ssh, detail, iso(s.clock.t), "198.51.100.7") });
    // A wrong password from the scanner: high, suppressed.
    const wrong = await report({ event: "credential_attempt", user: crumb.username, password: `Wrong-${randomBytes(8).toString("hex")}`, auth: "password" });
    expect(wrong.statusCode, wrong.body).toBe(201);
    const wrongId = (wrong.json() as { id: string }).id;
    expect((await s.incident(wrongId)).severity).toBe("high");
    expect(s.alertsOf(wrongId)).toEqual([]);
    // The breadcrumb's password from the same address: critical, alerts.
    const proved = await report({ event: "credential_attempt", user: crumb.username, password, auth: "password" });
    expect(proved.statusCode, proved.body).toBe(201);
    const provedId = (proved.json() as { id: string }).id;
    const inc = await s.incident(provedId);
    expect(inc.severity).toBe("critical");
    expect(inc.suppressedBy).toBeNull();
    expect(s.channelsOf(provedId)).toEqual([s.throttledChannel, s.everyChannel].sort());
  });

  it("fails open: a lookup that throws leaves the incident alerting, logged once a minute by class", async () => {
    const s = await setup();
    const tokenId = await s.token();
    await s.create({ cidr: "198.51.100.0/24" });
    s.db.run(sql`DROP TABLE suppressions`);
    const first = await s.hit(tokenId, "198.51.100.7");
    expect(s.channelsOf(first)).toEqual([s.throttledChannel, s.everyChannel].sort());
    expect(s.db.select().from(incidents).where(eq(incidents.id, first)).get()?.suppressedBy).toBeNull();
    await s.hit(tokenId, "198.51.100.8");
    const warned = () => s.logLines.filter((l) => l.includes("the suppression lookup failed"));
    expect(warned()).toHaveLength(1);
    expect(warned()[0]).toContain("SqliteError");
    expect(warned()[0]).not.toContain("suppressions");
    s.clock.t += MINUTE;
    await s.hit(tokenId, "198.51.100.9");
    expect(warned()).toHaveLength(2);
    // migrate brings the table back.
    migrate(s.db);
    expect(s.db.select().from(suppressions).all()).toEqual([]);
  });

  it("a failure that ends the transaction itself fails the request and stores nothing", async () => {
    const s = await setup();
    const tokenId = await s.token();
    await s.create({ cidr: "198.51.100.0/24" });
    // As SQLITE_FULL or an interrupt would: the transaction is gone when the lookup throws.
    lookup.before = (tx) => {
      (tx as DbOrTx).run(sql`ROLLBACK`);
      throw new Error("the database is full");
    };
    const alertsBefore = s.db.select().from(alerts).all().length;
    const res = await s.call(
      "POST",
      "/api/v1/incidents",
      {
        tokenId,
        eventId: "evtrollback00000001",
        event: {
          kind: "http",
          tokenHint: tokenId,
          timestamp: iso(s.clock.t),
          sourceIp: "203.0.113.9",
          http: { method: "GET", host: `${tokenId}.tokens.example.test`, path: `/${tokenId}/pixel.gif` },
        },
      },
      s.gw,
    );
    expect(res.statusCode, res.body).toBe(500);
    expect(s.db.select().from(incidents).all()).toEqual([]);
    expect(s.db.select().from(alerts).all()).toHaveLength(alertsBefore);
    expect(s.logLines.filter((l) => l.includes("the suppression lookup failed"))).toEqual([]);
    // The sender's retry, once the database is well again, records it once.
    lookup.before = null;
    const retried = await s.call(
      "POST",
      "/api/v1/incidents",
      {
        tokenId,
        eventId: "evtrollback00000001",
        event: {
          kind: "http",
          tokenHint: tokenId,
          timestamp: iso(s.clock.t),
          sourceIp: "203.0.113.9",
          http: { method: "GET", host: `${tokenId}.tokens.example.test`, path: `/${tokenId}/pixel.gif` },
        },
      },
      s.gw,
    );
    expect(retried.statusCode, retried.body).toBe(201);
    expect(s.channelsOf((retried.json() as { id: string }).id)).toEqual([s.throttledChannel, s.everyChannel].sort());
  });

  it("matches by the time the hit was received, never by the time its event claims", async () => {
    const s = await setup();
    const tokenId = await s.token();
    const { suppression: sup } = await s.create({ cidr: "198.51.100.0/24", startsAt: iso(T0 + MINUTE), endsAt: iso(T0 + HOUR) });
    // Received before the start, its event claiming a time inside the window: alerts.
    const early = await s.hit(tokenId, "198.51.100.7", T0 + 2 * MINUTE);
    expect(s.db.select().from(incidents).where(eq(incidents.id, early)).get()).toMatchObject({
      seenAt: iso(T0 + 2 * MINUTE),
      suppressedBy: null,
    });
    expect(s.channelsOf(early)).toContain(s.everyChannel);
    // Received inside the window, its event claiming a time before the start: suppressed.
    s.clock.t = T0 + 30 * MINUTE;
    const late = await s.hit(tokenId, "198.51.100.8", T0 - HOUR);
    expect(s.db.select().from(incidents).where(eq(incidents.id, late)).get()).toMatchObject({
      seenAt: iso(T0 - HOUR),
      suppressedBy: sup.id,
    });
    expect(s.alertsOf(late)).toEqual([]);
  });

  it("a tag scope matches a token with any one of its tags", async () => {
    const s = await setup();
    const prodOnly = await s.token({ tags: ["prod"] });
    const neither = await s.token({ tags: ["dev"] });
    const { suppression: sup } = await s.create({ cidr: "198.51.100.0/24", tokenTags: ["lab", "prod"] });
    const held = await s.hit(prodOnly, "198.51.100.7");
    expect(s.db.select().from(incidents).where(eq(incidents.id, held)).get()?.suppressedBy).toBe(sup.id);
    const sent = await s.hit(neither, "198.51.100.7");
    expect(s.db.select().from(incidents).where(eq(incidents.id, sent)).get()?.suppressedBy).toBeNull();
    expect(s.channelsOf(sent)).toEqual([s.throttledChannel, s.everyChannel].sort());
  });

  it("a group names at most three of the suppressions that held back its alerts", async () => {
    const s = await setup();
    const tokenId = await s.token();
    const ids: string[] = [];
    // One source, one token, four suppressions in turn: one group.
    for (let n = 0; n < 4; n += 1) {
      const { suppression } = await s.create({ cidr: "198.51.100.0/24", reason: `scan ${n}` });
      ids.push(suppression.id);
      await s.hit(tokenId, "198.51.100.7");
      s.clock.t += MINUTE;
      expect((await s.call("POST", `/api/v1/suppressions/${suppression.id}/end`)).statusCode).toBe(200);
    }
    const page = (await s.call("GET", `/api/v1/incident-groups?token_id=${tokenId}`)).json() as IncidentGroupPage;
    expect(page.groups).toHaveLength(1);
    const group = page.groups[0]!;
    expect(group).toMatchObject({ count: 4, suppressedCount: 4, unacknowledgedCount: 4 });
    const reasonOf = new Map(ids.map((id, n) => [id, `scan ${n}`]));
    // The three first by id, each with its reason.
    expect(group.suppressions).toEqual([...ids].sort().slice(0, 3).map((id) => ({ id, reason: reasonOf.get(id) })));
  });

  it("a stored row that does not read back suppresses nothing", async () => {
    const s = await setup();
    const tokenId = await s.token();
    const { suppression: sup } = await s.create({ cidr: "198.51.100.0/24" });
    const damage = async (set: Record<string, string>, ip: string) => {
      s.db.update(suppressions).set(set).where(eq(suppressions.id, sup.id)).run();
      const id = await s.hit(tokenId, ip);
      expect(s.db.select().from(incidents).where(eq(incidents.id, id)).get()?.suppressedBy, JSON.stringify(set)).toBeNull();
    };
    await damage({ tokenTags: "not json" }, "198.51.100.1");
    await damage({ tokenTags: "[]", tokenTypes: '["no_such_type"]' }, "198.51.100.2");
    await damage({ tokenTypes: "[]", cidr: "198.0.0.0/8" }, "198.51.100.3");
    await damage({ cidr: "198.51.100.7/24" }, "198.51.100.4");
    await damage({ cidr: "198.51.100.0/24", endsAt: "soon" }, "198.51.100.5");
    // Longer than 90 days (a hand edit): suppresses nothing; exactly 90 days does.
    await damage({ startsAt: iso(T0 - 90 * DAY), endsAt: iso(T0 + DAY) }, "198.51.100.8");
    s.db.update(suppressions).set({ startsAt: iso(T0 - 89 * DAY) }).where(eq(suppressions.id, sup.id)).run();
    const ninety = await s.hit(tokenId, "198.51.100.9");
    expect(s.db.select().from(incidents).where(eq(incidents.id, ninety)).get()?.suppressedBy).toBe(sup.id);
    s.db.update(suppressions).set({ startsAt: iso(T0) }).where(eq(suppressions.id, sup.id)).run();
    // Read past, not failed on: the lookup itself never threw.
    expect(s.logLines.filter((l) => l.includes("the suppression lookup failed"))).toEqual([]);
    // Restored, it suppresses again.
    s.db.update(suppressions).set({ endsAt: iso(T0 + DAY) }).where(eq(suppressions.id, sup.id)).run();
    const id = await s.hit(tokenId, "198.51.100.6");
    expect(s.db.select().from(incidents).where(eq(incidents.id, id)).get()?.suppressedBy).toBe(sup.id);
  });
});
