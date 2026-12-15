/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { Writable } from "node:stream";
import { afterEach, describe, expect, it, vi } from "vitest";
import { eq, inArray } from "drizzle-orm";
import { buildServer } from "./server.js";
import { alerts, pipelineState, tokens } from "./db/schema.js";
import { systemAlertLimitKey } from "./alerts/health.js";
import type { AlertPayload, AlertSender } from "./alerts/types.js";
import { REVIEW_ALERTS_PER_RUN, REVIEW_CHECK_INTERVAL_MS, ReviewDueJob } from "./review-due.js";
import { agentEvent, agentFixture } from "./test-helpers.js";

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_MAX_ALERTS_PER_MINUTE",
  "F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE",
  "F0_ALERT_MAX_AGE_HOURS",
  "F0_ENROLLMENT_TOKEN",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

const HOUR = 3_600_000;
const quiet = () => new Writable({ write: (_chunk, _enc, done) => done() });
const TAIL =
  "It is still active and still alerts: check that it is still where it was planted, then set a new review date.";

async function setup(opts: { channel?: boolean } = {}) {
  for (const v of ENV) delete process.env[v];
  const clock = { t: Date.parse("2026-12-12T10:00:00.000Z") };
  const calls: AlertPayload[] = [];
  const sender: AlertSender = {
    async send(_config, payload) {
      calls.push(payload);
    },
  };
  const built = buildServer({
    dbPath: ":memory:",
    senders: { webhook: sender },
    now: () => clock.t,
    logStream: quiet(),
  });
  await built.app.ready();
  const { app, db } = built;
  const mkChannel = async () => {
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/alert-channels",
      payload: { kind: "webhook", label: "hook", config: { url: "https://hook.example.invalid/a" } },
    });
    expect(res.statusCode).toBe(201);
  };
  if (opts.channel !== false) await mkChannel();
  const mkToken = async (meta: Record<string, unknown> = {}) => {
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/tokens",
      payload: { type: "web_bug", memo: "t", config: {}, ...meta },
    });
    expect(res.statusCode).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const patch = async (id: string, body: Record<string, unknown>) => {
    const res = await app.inject({ method: "PATCH", url: `/api/v1/tokens/${id}`, payload: body });
    expect(res.statusCode).toBe(200);
  };
  const at = (ms: number) => new Date(ms).toISOString();
  let nudges = 0;
  const job = new ReviewDueJob(db, { maxAgeHours: 24, onAlert: () => nudges++ });
  const reviewAlerts = () =>
    db
      .select({ payload: alerts.payload, severity: alerts.severity })
      .from(alerts)
      .where(eq(alerts.kind, "system"))
      .all()
      .map((r) => ({ ...(r.payload as AlertPayload), rowSeverity: r.severity }))
      .filter((p) => p.system?.code === "token_review_due");
  const alertedFor = (id: string) =>
    db.select({ v: tokens.reviewAlertedFor }).from(tokens).where(eq(tokens.id, id)).get()?.v;
  return {
    ...built,
    clock,
    calls,
    job,
    nudges: () => nudges,
    mkChannel,
    mkToken,
    patch,
    at,
    reviewAlerts,
    alertedFor,
  };
}

describe("review-due job", () => {
  afterEach(() => {
    for (const v of ENV) {
      if (saved[v] === undefined) delete process.env[v];
      else process.env[v] = saved[v];
    }
  });

  it("raises one token_review_due once the date passes, and not again", async () => {
    const s = await setup();
    try {
      const reviewAt = s.at(s.clock.t + 1000);
      const id = await s.mkToken({ owner: "OWNER-rd-zz", tags: ["prod"], placement: "PLACEMENT-rd-zz" });
      await s.patch(id, { reviewAt });
      expect(s.job.runIfDue(s.clock.t)).toBe(0);
      expect(s.reviewAlerts()).toEqual([]);

      s.clock.t += REVIEW_CHECK_INTERVAL_MS;
      expect(s.job.runIfDue(s.clock.t)).toBe(1);
      const [a, ...more] = s.reviewAlerts();
      expect(more).toEqual([]);
      expect(a?.rowSeverity).toBe("low");
      expect(a?.severity).toBe("low");
      expect(a?.system).toEqual({
        code: "token_review_due",
        subject: id,
        message: `Token ${id} (web_bug) reached its review date ${reviewAt}. ${TAIL}`,
      });
      expect(s.nudges()).toBe(1);
      expect(s.alertedFor(id)).toBe(reviewAt);

      s.clock.t += 2 * HOUR;
      expect(s.job.runIfDue(s.clock.t)).toBe(0);
      expect(s.reviewAlerts()).toHaveLength(1);
      expect(s.nudges()).toBe(1);

      // Nothing else about the token changed: it is still active and due.
      const got = (await s.app.inject({ method: "GET", url: `/api/v1/tokens/${id}` })).json() as Record<string, unknown>;
      expect(got).toMatchObject({
        status: "active",
        tags: ["prod"],
        owner: "OWNER-rd-zz",
        placement: "PLACEMENT-rd-zz",
        reviewAt,
        reviewDue: true,
      });
    } finally {
      await s.app.close();
    }
  });

  it("no review-due alert carries the token's owner or placement", async () => {
    const s = await setup();
    try {
      const reviewAt = s.at(s.clock.t - 1);
      const id = await s.mkToken({ reviewAt, owner: "OWNER-rd-zz", placement: "PLACEMENT-rd-zz" });
      expect(s.job.runIfDue(s.clock.t)).toBe(1);
      expect(s.reviewAlerts()[0]?.system?.message).toBe(
        `Token ${id} (web_bug) reached its review date ${reviewAt}. ${TAIL}`,
      );
      // Neither the stored alert nor what the channel was sent.
      const stored = s.db.select({ payload: alerts.payload }).from(alerts).all();
      expect(stored).toHaveLength(1);
      while (await s.worker.tick());
      expect(s.calls.filter((p) => p.system?.code === "token_review_due")).toHaveLength(1);
      for (const text of [...stored.map((r) => JSON.stringify(r.payload)), ...s.calls.map((p) => JSON.stringify(p))]) {
        expect(text).not.toContain("OWNER-rd-zz");
        expect(text).not.toContain("PLACEMENT-rd-zz");
      }
    } finally {
      await s.app.close();
    }
  });

  it("a paused or revoked token raises nothing", async () => {
    const s = await setup();
    try {
      const reviewAt = s.at(s.clock.t - 1000);
      const active = await s.mkToken({ reviewAt });
      const paused = await s.mkToken({ reviewAt });
      const revoked = await s.mkToken({ reviewAt });
      s.db.update(tokens).set({ status: "paused" }).where(eq(tokens.id, paused)).run();
      s.db.update(tokens).set({ status: "revoked" }).where(eq(tokens.id, revoked)).run();
      expect(s.job.runIfDue(s.clock.t)).toBe(1);
      expect(s.reviewAlerts().map((a) => a.system?.subject)).toEqual([active]);
      expect(s.alertedFor(paused)).toBeNull();
      expect(s.alertedFor(revoked)).toBeNull();
    } finally {
      await s.app.close();
    }
  });

  it("a new review date that passes in turn raises again", async () => {
    const s = await setup();
    try {
      const id = await s.mkToken({ reviewAt: s.at(s.clock.t - 1000) });
      expect(s.job.runIfDue(s.clock.t)).toBe(1);

      const next = s.at(s.clock.t + 2 * HOUR);
      await s.patch(id, { reviewAt: next });
      s.clock.t += HOUR;
      expect(s.job.runIfDue(s.clock.t)).toBe(0);
      s.clock.t += HOUR + 1;
      expect(s.job.runIfDue(s.clock.t)).toBe(1);
      const raised = s.reviewAlerts();
      expect(raised).toHaveLength(2);
      expect(raised[1]?.system?.message).toContain(`reached its review date ${next}.`);
      expect(s.alertedFor(id)).toBe(next);
    } finally {
      await s.app.close();
    }
  });

  it("with no channel nothing is marked, and a later run raises", async () => {
    const s = await setup({ channel: false });
    try {
      const reviewAt = s.at(s.clock.t - 1000);
      const id = await s.mkToken({ reviewAt });
      expect(s.job.runIfDue(s.clock.t)).toBe(0);
      expect(s.alertedFor(id)).toBeNull();
      expect(s.nudges()).toBe(0);

      await s.mkChannel();
      s.clock.t += HOUR + 1;
      expect(s.job.runIfDue(s.clock.t)).toBe(1);
      expect(s.reviewAlerts().map((a) => a.system?.subject)).toEqual([id]);
      expect(s.alertedFor(id)).toBe(reviewAt);
    } finally {
      await s.app.close();
    }
  });

  it(`raises at most ${REVIEW_ALERTS_PER_RUN} a run, earliest review date first`, async () => {
    const s = await setup();
    try {
      const ids: string[] = [];
      for (let i = 0; i < 150; i++) ids.push(await s.mkToken());
      // Each its own date, the last created the earliest.
      ids.forEach((id, i) =>
        s.db
          .update(tokens)
          .set({ reviewAt: s.at(s.clock.t - 1000 - i * 1000) })
          .where(eq(tokens.id, id))
          .run(),
      );
      expect(s.job.runIfDue(s.clock.t)).toBe(100);
      const run1 = s.reviewAlerts();
      expect(new Set(run1.map((a) => a.system?.subject))).toEqual(new Set(ids.slice(50)));
      // The capped run's last alert (the latest date it reached) counts the rest, and only it.
      const noted = run1.filter((a) => a.system?.message.includes("more token"));
      expect(noted.map((a) => a.system?.subject)).toEqual([ids[50]]);
      expect(noted[0]?.system?.message).toMatch(
        / then set a new review date\. 50 more tokens are past their review date; they follow in later checks\.$/,
      );

      s.clock.t += REVIEW_CHECK_INTERVAL_MS;
      expect(s.job.runIfDue(s.clock.t)).toBe(50);
      expect(new Set(s.reviewAlerts().map((a) => a.system?.subject))).toEqual(new Set(ids));
      expect(s.reviewAlerts().filter((a) => a.system?.message.includes("more token"))).toHaveLength(1);
      const marked = s.db
        .select({ id: tokens.id })
        .from(tokens)
        .where(inArray(tokens.id, ids))
        .all()
        .filter((r) => s.alertedFor(r.id) !== null);
      expect(marked).toHaveLength(150);

      s.clock.t += REVIEW_CHECK_INTERVAL_MS;
      expect(s.job.runIfDue(s.clock.t)).toBe(0);
    } finally {
      await s.app.close();
    }
  });

  it("a capped run with one token left says so; a run of exactly the cap adds nothing", async () => {
    const s = await setup();
    try {
      // Rows written directly: only the job's reading of them matters here.
      const insert = (prefix: string, n: number) => {
        for (let i = 0; i < n; i++) {
          s.db
            .insert(tokens)
            .values({ id: `${prefix}${String(i).padStart(4, "0")}`, type: "web_bug", reviewAt: s.at(s.clock.t - 1000) })
            .run();
        }
      };
      insert("aaa", REVIEW_ALERTS_PER_RUN + 1);
      expect(s.job.runIfDue(s.clock.t)).toBe(REVIEW_ALERTS_PER_RUN);
      const noted = s.reviewAlerts().filter((a) => a.system?.message.includes("more token"));
      expect(noted.map((a) => a.system?.subject)).toEqual([`aaa${String(REVIEW_ALERTS_PER_RUN - 1).padStart(4, "0")}`]);
      expect(noted[0]?.system?.message).toMatch(/ 1 more token is past its review date; it follows in a later check\.$/);
      s.clock.t += REVIEW_CHECK_INTERVAL_MS;
      expect(s.job.runIfDue(s.clock.t)).toBe(1);

      insert("bbb", REVIEW_ALERTS_PER_RUN);
      s.clock.t += REVIEW_CHECK_INTERVAL_MS;
      expect(s.job.runIfDue(s.clock.t)).toBe(REVIEW_ALERTS_PER_RUN);
      expect(s.reviewAlerts().filter((a) => a.system?.message.includes("more token"))).toHaveLength(1);
    } finally {
      await s.app.close();
    }
  });

  it("a token past its review date still triggers and alerts", async () => {
    const s = await setup();
    try {
      const id = await s.mkToken({ reviewAt: s.at(s.clock.t - 1000) });
      expect(s.job.runIfDue(s.clock.t)).toBe(1);
      const agent = await agentFixture(s.app);
      await agent.assign(id);
      const res = await agent.report({
        tokenId: id,
        severity: "high",
        event: agentEvent(id, {}, s.at(s.clock.t), "203.0.113.5"),
      });
      expect(res.statusCode).toBe(201);
      const incidentAlerts = s.db
        .select({ tokenId: alerts.tokenId })
        .from(alerts)
        .where(eq(alerts.kind, "incident"))
        .all();
      expect(incidentAlerts).toEqual([{ tokenId: id }]);
    } finally {
      await s.app.close();
    }
  });

  it("runs on the first call, then at most once in its interval", async () => {
    const s = await setup();
    try {
      const a = await s.mkToken({ reviewAt: s.at(s.clock.t - 1000) });
      const start = s.clock.t;
      expect(s.job.runIfDue(start)).toBe(1);

      const b = await s.mkToken({ reviewAt: s.at(start - 1000) });
      expect(s.job.runIfDue(start + REVIEW_CHECK_INTERVAL_MS - 1)).toBe(0);
      expect(s.alertedFor(b)).toBeNull();
      expect(s.job.runIfDue(start + REVIEW_CHECK_INTERVAL_MS)).toBe(1);
      expect(s.reviewAlerts().map((x) => x.system?.subject)).toEqual([a, b]);
    } finally {
      await s.app.close();
    }
  });

  it("a review date equal to now is due", async () => {
    const s = await setup();
    try {
      const id = await s.mkToken({ reviewAt: s.at(s.clock.t) });
      expect(s.job.runIfDue(s.clock.t)).toBe(1);
      expect(s.reviewAlerts().map((a) => a.system?.subject)).toEqual([id]);
    } finally {
      await s.app.close();
    }
  });

  it("a run that throws waits the full interval before the next", async () => {
    const s = await setup();
    try {
      const id = await s.mkToken({ reviewAt: s.at(s.clock.t - 1000) });
      const start = s.clock.t;
      const spy = vi.spyOn(s.db, "transaction").mockImplementationOnce(() => {
        throw new Error("database is locked");
      });
      expect(() => s.job.runIfDue(start)).toThrow("database is locked");
      spy.mockRestore();
      expect(s.job.runIfDue(start + 1)).toBe(0);
      expect(s.job.runIfDue(start + REVIEW_CHECK_INTERVAL_MS - 1)).toBe(0);
      expect(s.alertedFor(id)).toBeNull();
      expect(s.job.runIfDue(start + REVIEW_CHECK_INTERVAL_MS)).toBe(1);
      expect(s.alertedFor(id)).not.toBeNull();
    } finally {
      await s.app.close();
    }
  });

  it("a hard-deleted token takes its review-due limit row with it, single or bulk", async () => {
    const s = await setup();
    try {
      const reviewAt = s.at(s.clock.t - 1000);
      const one = await s.mkToken({ reviewAt });
      const two = await s.mkToken({ reviewAt });
      const kept = await s.mkToken({ reviewAt });
      expect(s.job.runIfDue(s.clock.t)).toBe(3);
      const limitRows = () =>
        s.db
          .select({ key: pipelineState.key })
          .from(pipelineState)
          .all()
          .map((r) => r.key)
          .filter((k) => k.startsWith("system:token_review_due:"))
          .sort();
      expect(limitRows()).toEqual([one, two, kept].map((id) => systemAlertLimitKey("token_review_due", id)).sort());

      const del = await s.app.inject({ method: "DELETE", url: `/api/v1/tokens/${one}?hard=true` });
      expect(del.statusCode).toBe(200);
      expect(limitRows()).toEqual([two, kept].map((id) => systemAlertLimitKey("token_review_due", id)).sort());

      const bulk = await s.app.inject({
        method: "POST",
        url: "/api/v1/tokens/bulk",
        payload: { ids: [two], action: "delete" },
      });
      expect(bulk.statusCode).toBe(200);
      expect(limitRows()).toEqual([systemAlertLimitKey("token_review_due", kept)]);
    } finally {
      await s.app.close();
    }
  });

  it("is a step of the delivery worker's tick", async () => {
    const s = await setup();
    try {
      const id = await s.mkToken({ reviewAt: s.at(s.clock.t - 1000) });
      while (await s.worker.tick());
      const sent = s.calls.filter((p) => p.system?.code === "token_review_due");
      expect(sent.map((p) => p.system?.subject)).toEqual([id]);
    } finally {
      await s.app.close();
    }
  });
});
