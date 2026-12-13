/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { Writable } from "node:stream";
import { afterEach, describe, expect, it } from "vitest";
import { eq, sql } from "drizzle-orm";
import { buildServer } from "./server.js";
import { alertDeliveries, alerts, pipelineState } from "./db/schema.js";
import type { AlertPayload, AlertSender } from "./alerts/types.js";
import { bearer, makeKey } from "./test-helpers.js";

// A channel change that can narrow what a channel receives raises one
// `channel_changed` system alert (high). Its recipients are the channels
// that take system alerts before the change: the changed channel itself
// too, unless the change turns it off, deletes it or points it elsewhere.
// A change that only widens, or that a receiver would notice (a secret, the
// signing), raises nothing.

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_MASTER_KEY"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const T0 = Date.parse("2026-12-13T09:00:00.000Z");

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
  process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
  delete process.env.F0_INTERNAL_SECRET;
  delete process.env.F0_OPEN_MODE;
  const clock = { t: T0 };
  const sender: AlertSender = { async send() {} };
  const logStream = new Writable({ write: (_c, _e, done) => done() });
  const built = buildServer({ dbPath: ":memory:", senders: { webhook: sender }, now: () => clock.t, logStream });
  closers.push(() => built.app.close());
  await built.app.ready();
  const { app, db } = built;
  const admin = bearer(ADMIN);
  const call = (method: "POST" | "PATCH" | "DELETE", url: string, payload?: unknown, headers = admin) =>
    app.inject({ method, url, headers, ...(payload !== undefined ? { payload: payload as Record<string, unknown> } : {}) });
  const channel = async (label: string, extra: Record<string, unknown> = {}) => {
    const res = await call("POST", "/api/v1/alert-channels", {
      kind: "webhook",
      label,
      config: { url: `http://127.0.0.1:9/${label}` },
      ...extra,
    });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const patch = async (id: string, body: Record<string, unknown>) => {
    const res = await call("PATCH", `/api/v1/alert-channels/${id}`, body);
    expect(res.statusCode, res.body).toBe(200);
    return res;
  };
  /** Every channel_changed alert, oldest first, with the channels it was queued for. */
  const changed = () =>
    db
      .select()
      .from(alerts)
      .where(eq(alerts.kind, "system"))
      .orderBy(alerts.createdAt, alerts.id)
      .all()
      .map((a) => ({ id: a.id, severity: a.severity, payload: a.payload as AlertPayload }))
      .filter((a) => a.payload.system?.code === "channel_changed")
      .map((a) => ({
        severity: a.severity,
        subject: a.payload.system?.subject ?? "",
        message: a.payload.system?.message ?? "",
        to: db
          .select({ id: alertDeliveries.channelId })
          .from(alertDeliveries)
          .where(eq(alertDeliveries.alertId, a.id))
          .all()
          .map((d) => d.id)
          .sort(),
      }));
  return { app, db, clock, call, channel, patch, changed };
}

const sorted = (...ids: string[]) => [...ids].sort();

describe("a channel change that can narrow what it receives is announced", () => {
  // [what, the change, whether the changed channel itself is told, words the message holds]
  const CASES: [string, Record<string, unknown>, boolean, string][] = [
    ["disabled", { enabled: false }, false, "turned off"],
    ["system alerts off", { filter: { system: false } }, true, "no longer takes system alerts"],
    ["minimum severity raised", { filter: { minSeverity: "high" } }, true, "minimum severity raised from low to high"],
    ["types narrowed", { filter: { tokenTypes: ["web_bug"] } }, true, "takes only token types web_bug"],
    ["ids narrowed", { filter: { tokenIds: ["tok_one"] } }, true, "takes only 1 named token"],
    ["tags narrowed", { filter: { tags: ["prod"] } }, true, "takes only tokens tagged prod"],
    ["throttled", { throttle: true }, true, "now throttled"],
    ["pointed elsewhere", { config: { url: "http://127.0.0.1:9/elsewhere" } }, false, "sends elsewhere (url changed)"],
  ];

  for (const [what, body, self, words] of CASES) {
    it(`${what}: once, high, to the channels that took system alerts before`, async () => {
      const s = await setup();
      const a = await s.channel("ops-a", { throttle: false });
      const b = await s.channel("ops-b");
      const c = await s.channel("ops-c");
      await s.patch(a, body);
      const raised = s.changed();
      expect(raised).toHaveLength(1);
      expect(raised[0]?.severity).toBe("high");
      expect(raised[0]?.to).toEqual(self ? sorted(a, b, c) : sorted(b, c));
      expect(raised[0]?.message).toContain(`Alert channel "ops-a" (webhook, ${a}) was changed by admin token`);
      expect(raised[0]?.message).toContain(words);
      // Where it sends is never in the message: a url can be the credential.
      expect(raised[0]?.message).not.toContain("127.0.0.1");
    });
  }

  it("delete: to the other channels, naming the channel", async () => {
    const s = await setup();
    const a = await s.channel("ops-a");
    const b = await s.channel("ops-b");
    const res = await s.call("DELETE", `/api/v1/alert-channels/${a}`);
    expect(res.statusCode, res.body).toBe(200);
    expect(s.changed()).toEqual([
      expect.objectContaining({
        severity: "high",
        to: [b],
        message: `Alert channel "ops-a" (webhook, ${a}) was deleted by admin token: alerts it took no longer reach it.`,
      }),
    ]);
    expect((await s.call("DELETE", `/api/v1/alert-channels/${a}`)).statusCode).toBe(404);
    expect(s.changed()).toHaveLength(1);
  });

  it("several narrowings in one edit are one alert naming each; the actor is the key's label", async () => {
    const s = await setup();
    const a = await s.channel("ops-a", { throttle: false, filter: { tags: ["prod", "lab"] } });
    const b = await s.channel("ops-b");
    const operator = makeKey(s.db, "operator", { label: "night shift" });
    const res = await s.call(
      "PATCH",
      `/api/v1/alert-channels/${a}`,
      { throttle: true, filter: { tags: ["prod"], minSeverity: "medium", system: false } },
      bearer(operator.key),
    );
    expect(res.statusCode, res.body).toBe(200);
    const [only, ...rest] = s.changed();
    expect(rest).toEqual([]);
    expect(only?.to).toEqual(sorted(a, b));
    expect(only?.message).toBe(
      `Alert channel "ops-a" (webhook, ${a}) was changed by night shift: it no longer takes system alerts; ` +
        "minimum severity raised from low to medium; takes only tokens tagged prod; now throttled " +
        "(past the per-token limit, incidents come as digests). Alerts it took before may no longer reach it.",
    );
  });

  it("is never held back by the hourly limit, and leaves no limit row", async () => {
    const s = await setup();
    const a = await s.channel("ops-a");
    await s.channel("ops-b");
    await s.patch(a, { filter: { minSeverity: "medium" } });
    s.clock.t += 1000;
    await s.patch(a, { filter: { minSeverity: "high" } });
    s.clock.t += 1000;
    await s.patch(a, { enabled: false });
    expect(s.changed().map((x) => x.message.split(": ")[1])).toEqual([
      "minimum severity raised from low to medium. Alerts it took before may no longer reach it.",
      "minimum severity raised from medium to high. Alerts it took before may no longer reach it.",
      "it is turned off. Alerts it took before no longer reach it.",
    ]);
    expect(s.db.select().from(pipelineState).where(sql`${pipelineState.key} LIKE 'system:channel_changed:%'`).all()).toEqual([]);
  });

  it("a channel already off that is narrowed is announced to the others: turning it on again is silent", async () => {
    const s = await setup();
    const a = await s.channel("ops-a");
    const b = await s.channel("ops-b");
    await s.patch(a, { enabled: false });
    s.clock.t += 1000;
    await s.patch(a, { filter: { tags: ["lab"] } });
    expect(s.changed().map((x) => x.to)).toEqual([[b], [b]]);
  });

  it("the label in the message is safe text", async () => {
    const s = await setup();
    const a = await s.channel("ops-a");
    await s.channel("ops-b");
    await s.patch(a, { label: "evil‮ label" });
    await s.patch(a, { filter: { system: false } });
    expect(s.changed()[0]?.message).toContain(`Alert channel "evil  label" (webhook, ${a})`);
  });
});

describe("the last channel that takes system alerts", () => {
  it("is told itself when it stops taking them, so the last one is never silent", async () => {
    const s = await setup();
    const a = await s.channel("ops-a");
    const b = await s.channel("ops-b");
    await s.patch(a, { filter: { system: false } });
    s.clock.t += 1000;
    await s.patch(b, { filter: { system: false } });
    expect(s.changed().map((x) => x.to)).toEqual([sorted(a, b), [b]]);
    // From now on nobody takes system alerts: a suppression is not announced.
    const created = await s.call("POST", "/api/v1/suppressions", {
      cidr: "198.51.100.0/24",
      reason: "weekly scan",
      endsAt: new Date(s.clock.t + 3_600_000).toISOString(),
    });
    expect(created.statusCode, created.body).toBe(201);
    expect(created.json()).toMatchObject({ announced: false });
  });

  it("turned off, deleted or pointed elsewhere, it has nobody to tell (a known limit)", async () => {
    for (const change of ["disable", "delete", "repoint"] as const) {
      const s = await setup();
      const a = await s.channel("ops-a");
      if (change === "delete") expect((await s.call("DELETE", `/api/v1/alert-channels/${a}`)).statusCode).toBe(200);
      else await s.patch(a, change === "disable" ? { enabled: false } : { config: { url: "http://127.0.0.1:9/other" } });
      expect(s.changed()).toEqual([]);
    }
  });
});

describe("a change that cannot narrow what a channel receives raises nothing", () => {
  it("a create, a label, turning on, widening every filter, unthrottling, a new secret or signing", async () => {
    const s = await setup();
    const a = await s.channel("ops-a", {
      filter: { minSeverity: "high", tokenTypes: ["web_bug"], tokenIds: ["tok_one"], tags: ["prod"], system: false },
    });
    await s.channel("ops-b");
    const secret = `s-${randomBytes(6).toString("hex")}`;
    for (const body of [
      { label: "renamed" },
      { filter: { minSeverity: "medium", tokenTypes: ["web_bug", "dns"], tokenIds: ["tok_one", "tok_two"], tags: ["prod", "lab"] } },
      { filter: { tokenTypes: [], tags: [] } },
      { filter: null },
      { throttle: false },
      { config: { signing: "legacy" } },
      { config: { url: "http://127.0.0.1:9/ops-a", secret } },
    ]) {
      await s.patch(a, body);
    }
    await s.patch(a, { enabled: false });
    expect(s.changed()).toHaveLength(1);
    await s.patch(a, { enabled: true });
    // The same filter sent back, and enable sent to a channel already on.
    await s.patch(a, { filter: null, enabled: true });
    expect(s.changed()).toHaveLength(1);
    expect(JSON.stringify(s.changed())).not.toContain(secret);
  });

  it("a refused edit raises nothing", async () => {
    const s = await setup();
    const a = await s.channel("ops-a");
    await s.channel("ops-b");
    const res = await s.call("PATCH", `/api/v1/alert-channels/${a}`, { filter: { system: false }, config: { url: "not a url" } });
    expect(res.statusCode).toBe(400);
    expect(s.changed()).toEqual([]);
  });
});
