/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { Writable } from "node:stream";
import { afterEach, describe, expect, it } from "vitest";
import { desc, eq, sql } from "drizzle-orm";
import { buildServer } from "./server.js";
import { alertDeliveries, alerts, auditLog, pipelineState } from "./db/schema.js";
import type { AlertPayload, AlertSender } from "./alerts/types.js";
import { bearer, makeKey } from "./test-helpers.js";

// A token's tags decide two things at ingest: whether a tag-scoped
// suppression holds its alerts back, and which tag-filtered channels hear
// of it. A tag change that touches a tag a live suppression or an enabled
// channel names is announced: one `token_tags_changed` (high) per request,
// whether one token moved or a thousand. A tag nothing reads stays silent.

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const INTERNAL = "i".repeat(24);
const T0 = Date.parse("2026-12-13T09:00:00.000Z");
const HOUR = 3_600_000;

const closers: (() => Promise<void>)[] = [];

afterEach(async () => {
  while (closers.length > 0) await closers.pop()?.();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

async function setup() {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = INTERNAL;
  delete process.env.F0_OPEN_MODE;
  const clock = { t: T0 };
  const sender: AlertSender = { async send() {} };
  const logStream = new Writable({ write: (_c, _e, done) => done() });
  const built = buildServer({ dbPath: ":memory:", senders: { webhook: sender }, now: () => clock.t, logStream });
  closers.push(() => built.app.close());
  await built.app.ready();
  const { app, db } = built;
  const admin = bearer(ADMIN);
  const call = (method: "POST" | "PATCH", url: string, payload: unknown, headers = admin) =>
    app.inject({ method, url, headers, payload: payload as Record<string, unknown> });
  const ok = async (method: "POST" | "PATCH", url: string, payload: unknown, headers = admin) => {
    const res = await call(method, url, payload, headers);
    expect(res.statusCode, res.body).toBeLessThan(300);
    return res.json() as Record<string, unknown>;
  };
  const channel = async (label: string, filter: Record<string, unknown> | null = null) =>
    (
      await ok("POST", "/api/v1/alert-channels", {
        kind: "webhook",
        label,
        filter,
        config: { url: `http://127.0.0.1:9/${label}` },
      })
    ).id as string;
  const token = async (tags: string[] = [], extra: Record<string, unknown> = {}) =>
    (await ok("POST", "/api/v1/tokens", { type: "web_bug", tags, ...extra })).id as string;
  const suppress = async (tokenTags: string[], startsAt = T0) =>
    (
      (await ok("POST", "/api/v1/suppressions", {
        cidr: "198.51.100.0/24",
        tokenTags,
        reason: "weekly scan",
        startsAt: new Date(startsAt).toISOString(),
        endsAt: new Date(startsAt + 4 * HOUR).toISOString(),
      })) as { suppression: { id: string } }
    ).suppression.id;
  const bulk = (body: Record<string, unknown>, headers = admin) => call("POST", "/api/v1/tokens/bulk-tags", body, headers);
  const patch = (id: string, body: Record<string, unknown>) => call("PATCH", `/api/v1/tokens/${id}`, body);
  /** Every token_tags_changed alert, with the channels it was queued for. */
  const announced = () =>
    db
      .select()
      .from(alerts)
      .where(eq(alerts.kind, "system"))
      .all()
      .map((a) => ({ id: a.id, severity: a.severity, payload: a.payload as AlertPayload }))
      .filter((a) => a.payload.system?.code === "token_tags_changed")
      .map((a) => ({
        severity: a.severity,
        message: a.payload.system?.message ?? "",
        to: db
          .select({ id: alertDeliveries.channelId })
          .from(alertDeliveries)
          .where(eq(alertDeliveries.alertId, a.id))
          .all()
          .map((d) => d.id)
          .sort(),
      }));
  const lastAudit = (action: string) =>
    db.select().from(auditLog).where(eq(auditLog.action, action)).orderBy(desc(auditLog.id)).get();
  return { app, db, clock, channel, token, suppress, bulk, patch, announced, lastAudit };
}

const sorted = (...ids: string[]) => [...ids].sort();

describe("retagging into a suppression's scope (the review's scenario A)", () => {
  it("a bulk add of the suppression's tag raises one alert naming the tag, the count and the actor", async () => {
    const s = await setup();
    const a = await s.channel("ops-a");
    const b = await s.channel("ops-b");
    const sup = await s.suppress(["scanner-ok"]);
    const owner = "owner-text-q7";
    const placement = "placement-text-q7";
    const ids = [await s.token([], { owner, placement }), await s.token(["lab"]), await s.token(["scanner-ok"])];
    const operator = makeKey(s.db, "operator", { label: "night shift" });
    const res = await s.bulk({ ids, add: ["scanner-ok", "misc"] }, bearer(operator.key));
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toEqual({ ok: true, updated: 3 });
    const raised = s.announced();
    expect(raised).toHaveLength(1);
    expect(raised[0]?.severity).toBe("high");
    expect(raised[0]?.to).toEqual(sorted(a, b));
    // The third token held the tag already: two tokens moved into the scope.
    expect(raised[0]?.message).toBe(
      "Token tags were changed on 2 token(s) by night shift: added scanner-ok. " +
        `scanner-ok is in the scope of live suppression ${sup}. ` +
        "Which of these tokens' alerts are held back, and which channels they reach, may have changed.",
    );
    expect(raised[0]?.message).not.toContain(owner);
    expect(raised[0]?.message).not.toContain(placement);
    // The audit row names the tokens that changed.
    expect(s.lastAudit("token.bulk_tags")?.detail).toEqual({
      count: 3,
      add: ["misc", "scanner-ok"],
      remove: [],
      updated: 3,
      tokens: ids,
    });
    // Exempt from the hourly limit: a second retag a second later is told too.
    s.clock.t += 1000;
    expect((await s.bulk({ ids, remove: ["scanner-ok"] })).statusCode).toBe(200);
    expect(s.announced()).toHaveLength(2);
    expect(s.db.select().from(pipelineState).where(sql`${pipelineState.key} LIKE 'system:token_tags_changed:%'`).all()).toEqual([]);
  });

  it("a scheduled suppression counts; an ended or expired one does not", async () => {
    const s = await setup();
    await s.channel("ops-a");
    await s.suppress(["later"], T0 + HOUR);
    const gone = await s.suppress(["ended"]);
    expect((await s.app.inject({ method: "POST", url: `/api/v1/suppressions/${gone}/end`, headers: bearer(ADMIN) })).statusCode).toBe(200);
    await s.suppress(["expired"]);
    s.clock.t += 5 * HOUR;
    const id = await s.token();
    expect((await s.patch(id, { tags: ["ended", "expired"] })).statusCode).toBe(200);
    expect(s.announced()).toEqual([]);
    // The scheduled one has expired by now as well; a new scheduled one counts.
    const sup = await s.suppress(["later"], s.clock.t + HOUR);
    expect((await s.patch(id, { tags: ["later"] })).statusCode).toBe(200);
    expect(s.announced().map((x) => x.message)).toEqual([
      `Token tags were changed on 1 token(s) by admin token: added later. later is in the scope of live suppression ${sup}. ` +
        "Which of these tokens' alerts are held back, and which channels they reach, may have changed.",
    ]);
  });
});

describe("retagging out of a channel's filter (the review's scenario B)", () => {
  it("a PATCH that drops the tag a channel routes by raises one alert, told to every channel", async () => {
    const s = await setup();
    const prod = await s.channel("prod-only", { tags: ["prod"] });
    const other = await s.channel("ops-b");
    const id = await s.token(["prod", "db"]);
    expect((await s.patch(id, { tags: [] })).statusCode).toBe(200);
    const raised = s.announced();
    expect(raised).toHaveLength(1);
    expect(raised[0]?.to).toEqual(sorted(prod, other));
    expect(raised[0]?.message).toBe(
      "Token tags were changed on 1 token(s) by admin token: removed prod. " +
        `prod is in the filter of channel "prod-only" (webhook, ${prod}). ` +
        "Which of these tokens' alerts are held back, and which channels they reach, may have changed.",
    );
  });

  it("a bulk remove does the same, and a tag that is both is named once with both", async () => {
    const s = await setup();
    const prod = await s.channel("prod-only", { tags: ["prod", "db"] });
    const sup = await s.suppress(["prod"]);
    const ids = [await s.token(["prod"]), await s.token(["prod", "db"])];
    expect((await s.bulk({ ids, remove: ["prod", "db"] })).statusCode).toBe(200);
    expect(s.announced().map((x) => x.message)).toEqual([
      "Token tags were changed on 2 token(s) by admin token: removed db, prod. " +
        `db is in the filter of channel "prod-only" (webhook, ${prod}); ` +
        `prod is in the scope of live suppression ${sup} and in the filter of channel "prod-only" (webhook, ${prod}). ` +
        "Which of these tokens' alerts are held back, and which channels they reach, may have changed.",
    ]);
  });

  it("many suppressions and channels on one tag are counted past three", async () => {
    const s = await setup();
    for (let i = 0; i < 5; i++) await s.channel(`c${i}`, { tags: ["prod"] });
    const id = await s.token(["prod"]);
    expect((await s.patch(id, { tags: [] })).statusCode).toBe(200);
    const message = s.announced()[0]?.message ?? "";
    expect(message).toMatch(/prod is in the filter of channel "c\d" \(webhook, chan_\w+\), channel "c\d" \(webhook, chan_\w+\), channel "c\d" \(webhook, chan_\w+\) and 2 more\./);
  });
});

describe("a tag change nothing routes or suppresses by is silent", () => {
  it("ordinary tags, a disabled channel's tags, a channel with no tag filter, a change that changes nothing", async () => {
    const s = await setup();
    const off = await s.channel("off", { tags: ["quiet"] });
    expect(
      (await s.app.inject({ method: "PATCH", url: `/api/v1/alert-channels/${off}`, headers: bearer(ADMIN), payload: { enabled: false } }))
        .statusCode,
    ).toBe(200);
    await s.channel("all");
    const sup = await s.suppress(["scanner-ok"]);
    const id = await s.token(["scanner-ok"]);
    expect((await s.patch(id, { tags: ["scanner-ok", "misc", "quiet"] })).statusCode).toBe(200);
    expect((await s.bulk({ ids: [id], add: ["more"], remove: ["misc"] })).statusCode).toBe(200);
    // scanner-ok sent again: the token keeps it, nothing moved.
    expect((await s.bulk({ ids: [id], add: ["scanner-ok"] })).statusCode).toBe(200);
    expect((await s.patch(id, { tags: ["scanner-ok", "more", "quiet"], memo: "m" })).statusCode).toBe(200);
    expect(s.announced()).toEqual([]);
    expect(sup).toBeTruthy();
  });

  it("a refused bulk change raises nothing", async () => {
    const s = await setup();
    await s.channel("prod-only", { tags: ["prod"] });
    const full = await s.token(Array.from({ length: 16 }, (_, i) => `t${i}`));
    const res = await s.bulk({ ids: [full], add: ["prod"] });
    expect(res.statusCode).toBe(400);
    expect(s.announced()).toEqual([]);
  });
});

describe("the bulk audit row", () => {
  it("names the first 20 tokens that changed, with the count", async () => {
    const s = await setup();
    const ids: string[] = [];
    for (let i = 0; i < 25; i++) ids.push(await s.token(i === 0 ? ["x"] : []));
    expect((await s.bulk({ ids, add: ["x"] })).statusCode).toBe(200);
    expect(s.lastAudit("token.bulk_tags")?.detail).toEqual({
      count: 25,
      add: ["x"],
      remove: [],
      updated: 24,
      tokens: ids.slice(1, 21),
    });
  });
});
