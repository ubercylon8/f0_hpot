/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { eq } from "drizzle-orm";
import type { GatewayStatusReport } from "@f0/deception-shared";
import { buildServer } from "./server.js";
import { createDb, migrate } from "./db/index.js";
import { alertChannels, alerts } from "./db/schema.js";
import { GatewayMonitor, GATEWAY_SILENT_MS } from "./alerts/gateway-monitor.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

const T0 = Date.parse("2026-12-10T12:00:00.000Z");
const HOUR = 3_600_000;
const START = "2026-12-10T11:00:00.000Z";

const rep = (over: Partial<GatewayStatusReport> = {}): GatewayStatusReport => ({
  queued: 0,
  oldestAgeSec: 0,
  dropped: 0,
  startedAt: START,
  version: "0.1.0",
  ...over,
});

const cleanup: (() => Promise<void> | void)[] = [];
afterEach(async () => {
  for (const c of cleanup.splice(0)) await c();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

/** An open-mode server with one webhook channel and a monitor on its db. */
async function setup(opts: { channel?: boolean } = {}) {
  for (const v of ENV) delete process.env[v];
  const { app, db } = buildServer({ dbPath: ":memory:" });
  await app.ready();
  cleanup.push(() => app.close());
  const addChannel = async () => {
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/alert-channels",
      payload: { kind: "webhook", label: "A", config: { url: "https://a.example.invalid/h" } },
    });
    expect(res.statusCode).toBe(201);
  };
  if (opts.channel !== false) await addChannel();
  const clock = { t: T0 };
  const onAlert = vi.fn();
  const monitor = new GatewayMonitor(db, { maxAgeHours: 24, now: () => clock.t, onAlert });
  const systemAlerts = (code?: string) =>
    db
      .select()
      .from(alerts)
      .where(eq(alerts.kind, "system"))
      .all()
      .map((a) => (a.payload as { system: { code: string; message: string }; severity: string }))
      .filter((p) => code === undefined || p.system.code === code);
  return { app, db, monitor, clock, onAlert, systemAlerts, addChannel };
}

describe("GatewayMonitor", () => {
  it("is unknown and raises nothing before any report", async () => {
    const s = await setup();
    s.monitor.check(T0 + 10 * HOUR);
    expect(s.monitor.status()).toEqual({ state: "unknown", lastSeenAt: null, queued: 0, dropped: 0 });
    expect(s.systemAlerts()).toHaveLength(0);
  });

  it("raises gateway_silent once, 120 s after the last report", async () => {
    const s = await setup();
    s.monitor.report(rep());
    s.monitor.check(T0 + GATEWAY_SILENT_MS - 1_000);
    expect(s.systemAlerts("gateway_silent")).toHaveLength(0);
    s.monitor.check(T0 + GATEWAY_SILENT_MS + 1_000);
    const a = s.systemAlerts("gateway_silent");
    expect(a).toHaveLength(1);
    expect(a[0]!.system.message).toBe("Gateway has not reported for 121 s. Tokens may be blind.");
    expect(a[0]!.severity).toBe("high");
    expect(s.onAlert).toHaveBeenCalledTimes(1);
    s.monitor.check(T0 + 200_000);
    expect(s.systemAlerts("gateway_silent")).toHaveLength(1);
    expect(s.monitor.status().state).toBe("silent");
  });

  it("raises gateway_recovered when reports resume", async () => {
    const s = await setup();
    s.monitor.report(rep());
    s.monitor.check(T0 + 130_000);
    s.clock.t = T0 + 140_000;
    s.monitor.report(rep());
    const a = s.systemAlerts("gateway_recovered");
    expect(a).toHaveLength(1);
    expect(a[0]!.severity).toBe("low");
    expect(s.monitor.status().state).toBe("ok");
    s.clock.t = T0 + 170_000;
    s.monitor.report(rep());
    expect(s.systemAlerts("gateway_recovered")).toHaveLength(1);
  });

  it("raises gateway_silent again when an outage follows a recovery inside the hour", async () => {
    const s = await setup();
    const MIN = 60_000;
    s.monitor.report(rep());
    s.monitor.check(T0 + 121_000);
    expect(s.systemAlerts("gateway_silent")).toHaveLength(1);
    s.clock.t = T0 + 5 * MIN;
    s.monitor.report(rep());
    expect(s.systemAlerts("gateway_recovered")).toHaveLength(1);
    // Dies for good; the hourly limit suppresses the alert, the state is silent.
    s.monitor.check(T0 + 30 * MIN + 121_000);
    expect(s.systemAlerts("gateway_silent")).toHaveLength(1);
    expect(s.monitor.status().state).toBe("silent");
    s.monitor.check(T0 + 63 * MIN);
    expect(s.systemAlerts("gateway_silent")).toHaveLength(2);
    s.monitor.check(T0 + 64 * MIN);
    s.monitor.check(T0 + 200 * MIN);
    expect(s.systemAlerts("gateway_silent")).toHaveLength(2);
  });

  it("announces an outage once a channel exists", async () => {
    const s = await setup({ channel: false });
    s.monitor.report(rep());
    s.monitor.check(T0 + 130_000);
    s.monitor.check(T0 + 140_000);
    expect(s.systemAlerts()).toHaveLength(0);
    await s.addChannel();
    s.monitor.check(T0 + 150_000);
    s.monitor.check(T0 + 160_000);
    const a = s.systemAlerts("gateway_silent");
    expect(a).toHaveLength(1);
    expect(a[0]!.system.message).toBe("Gateway has not reported for 150 s. Tokens may be blind.");
  });

  it("does not announce a recovery from an outage nobody was told about", async () => {
    const s = await setup({ channel: false });
    s.monitor.report(rep());
    s.monitor.check(T0 + 130_000);
    await s.addChannel();
    s.clock.t = T0 + 140_000;
    s.monitor.report(rep());
    expect(s.systemAlerts("gateway_recovered")).toHaveLength(0);
    expect(s.monitor.status().state).toBe("ok");
  });

  it("raises gateway_dropped for newly dropped events only", async () => {
    const s = await setup();
    s.monitor.report(rep({ dropped: 0 }));
    s.clock.t += 30_000;
    s.monitor.report(rep({ dropped: 5 }));
    s.clock.t += 30_000;
    s.monitor.report(rep({ dropped: 5 }));
    const a = s.systemAlerts("gateway_dropped");
    expect(a).toHaveLength(1);
    expect(a[0]!.system.message).toBe("Gateway dropped 5 event(s) it could not forward.");
    expect(a[0]!.severity).toBe("high");
  });

  it("counts from zero after a gateway restart", async () => {
    const s = await setup();
    s.monitor.report(rep({ dropped: 9 }));
    expect(s.systemAlerts("gateway_dropped")).toHaveLength(1);
    s.clock.t += 2 * HOUR;
    s.monitor.report(rep({ dropped: 2, startedAt: "2026-12-10T13:00:00.000Z" }));
    const a = s.systemAlerts("gateway_dropped");
    expect(a).toHaveLength(2);
    expect(a[1]!.system.message).toBe("Gateway dropped 2 event(s) it could not forward.");
  });

  it("carries drops suppressed by the hourly limit to the next alert", async () => {
    const s = await setup();
    s.monitor.report(rep({ dropped: 5 }));
    s.clock.t += 10 * 60_000;
    s.monitor.report(rep({ dropped: 8 })); // +3, limited
    expect(s.systemAlerts("gateway_dropped")).toHaveLength(1);
    s.clock.t += HOUR;
    s.monitor.report(rep({ dropped: 10 })); // +2, hour passed
    const a = s.systemAlerts("gateway_dropped");
    expect(a).toHaveLength(2);
    expect(a[0]!.system.message).toContain("dropped 5 ");
    expect(a[1]!.system.message).toContain("dropped 5 "); // 3 + 2
  });

  it("retries unreported drops on a later report even when nothing new was dropped", async () => {
    const s = await setup();
    s.monitor.report(rep({ dropped: 5 }));
    s.clock.t += 10 * 60_000;
    s.monitor.report(rep({ dropped: 8 })); // +3, limited
    s.clock.t += HOUR;
    s.monitor.report(rep({ dropped: 8 })); // nothing new; the 3 are still owed
    const a = s.systemAlerts("gateway_dropped");
    expect(a.map((x) => x.system.message)).toEqual([
      "Gateway dropped 5 event(s) it could not forward.",
      "Gateway dropped 3 event(s) it could not forward.",
    ]);
    s.clock.t += 30_000;
    s.monitor.report(rep({ dropped: 8 }));
    expect(s.systemAlerts("gateway_dropped")).toHaveLength(2);
  });

  it("retries unreported drops on the check when the gateway goes quiet", async () => {
    const s = await setup();
    s.monitor.report(rep({ dropped: 5 }));
    s.clock.t += 10 * 60_000;
    s.monitor.report(rep({ dropped: 8 })); // +3, limited; then no more reports
    s.monitor.check(T0 + 30 * 60_000);
    expect(s.systemAlerts("gateway_dropped")).toHaveLength(1);
    s.monitor.check(T0 + HOUR + 1_000);
    expect(s.systemAlerts("gateway_dropped").map((x) => x.system.message)).toEqual([
      "Gateway dropped 5 event(s) it could not forward.",
      "Gateway dropped 3 event(s) it could not forward.",
    ]);
    s.monitor.check(T0 + 3 * HOUR);
    expect(s.systemAlerts("gateway_dropped")).toHaveLength(2);
  });

  it("a gateway_recovered held back by the hourly limit is raised later", async () => {
    const s = await setup();
    const MIN = 60_000;
    s.monitor.report(rep());
    s.monitor.check(T0 + 121_000); // silent #1
    s.clock.t = T0 + 5 * MIN;
    s.monitor.report(rep()); // recovered #1
    s.clock.t = T0 + 30 * MIN;
    s.monitor.report(rep()); // then quiet for good
    s.monitor.check(T0 + 63 * MIN); // silent #2, an hour after #1
    expect(s.systemAlerts("gateway_silent")).toHaveLength(2);
    s.clock.t = T0 + 64 * MIN;
    s.monitor.report(rep()); // back, but recovered #1 was less than an hour ago
    expect(s.systemAlerts("gateway_recovered")).toHaveLength(1);
    expect(s.monitor.status().state).toBe("ok");
    s.monitor.check(T0 + 66 * MIN);
    expect(s.systemAlerts("gateway_recovered")).toHaveLength(2);
    s.monitor.check(T0 + 67 * MIN);
    s.clock.t = T0 + 68 * MIN;
    s.monitor.report(rep());
    expect(s.systemAlerts("gateway_recovered")).toHaveLength(2);
  });

  it("an outage that resumes before its recovery went out is not announced twice", async () => {
    const s = await setup();
    const MIN = 60_000;
    s.monitor.report(rep());
    s.monitor.check(T0 + 121_000); // silent #1
    s.clock.t = T0 + 5 * MIN;
    s.monitor.report(rep()); // recovered #1
    s.clock.t = T0 + 30 * MIN;
    s.monitor.report(rep());
    s.monitor.check(T0 + 63 * MIN); // silent #2
    s.clock.t = T0 + 64 * MIN;
    s.monitor.report(rep()); // recovery held back
    s.monitor.check(T0 + 64 * MIN + 121_000); // quiet again: the operator's last word is still "silent"
    expect(s.monitor.status().state).toBe("silent");
    s.monitor.check(T0 + 3 * HOUR);
    expect(s.systemAlerts("gateway_silent")).toHaveLength(2);
    expect(s.systemAlerts("gateway_recovered")).toHaveLength(1);
    s.clock.t = T0 + 3 * HOUR + MIN;
    s.monitor.report(rep());
    expect(s.systemAlerts("gateway_recovered")).toHaveLength(2);
  });

  it("remembers the gateway across an API restart, measuring silence from the restart", async () => {
    for (const v of ENV) delete process.env[v];
    const dir = mkdtempSync(join(tmpdir(), "gwmon-"));
    cleanup.push(() => rmSync(dir, { recursive: true, force: true }));
    const dbPath = join(dir, "t.db");
    const first = buildServer({ dbPath });
    await first.app.ready();
    const ch = await first.app.inject({
      method: "POST",
      url: "/api/v1/alert-channels",
      payload: { kind: "webhook", label: "A", config: { url: "https://a.example.invalid/h" } },
    });
    expect(ch.statusCode).toBe(201);
    new GatewayMonitor(first.db, { maxAgeHours: 24, now: () => T0 }).report(rep());
    await first.app.close();

    // The API was down for ten minutes; the gateway could not report to it.
    const restart = T0 + 10 * 60_000;
    const db = createDb(dbPath);
    migrate(db);
    const clock = { t: restart };
    const monitor = new GatewayMonitor(db, { maxAgeHours: 24, now: () => clock.t });
    const codes = () =>
      db
        .select()
        .from(alerts)
        .where(eq(alerts.kind, "system"))
        .all()
        .map((r) => (r.payload as { system: { code: string; message: string } }).system);
    expect(monitor.status().state).toBe("ok");
    // No false alarm right after the restart: the gateway gets 120 s to report.
    monitor.check(restart);
    monitor.check(restart + 60_000);
    monitor.check(restart + GATEWAY_SILENT_MS);
    expect(codes()).toEqual([]);
    expect(monitor.status().state).toBe("ok");
    // A gateway that stays quiet is announced 120 s after the API came up.
    monitor.check(restart + GATEWAY_SILENT_MS + 1_000);
    expect(codes()).toEqual([
      { code: "gateway_silent", subject: "gateway", message: "Gateway has not reported for 721 s. Tokens may be blind." },
    ]);
    expect(db.select().from(alertChannels).all()).toHaveLength(1);
  });

  it("a gateway that reports after an API restart raises nothing", async () => {
    const s = await setup();
    s.monitor.report(rep());
    const restart = T0 + 30 * 60_000;
    s.clock.t = restart;
    const monitor = new GatewayMonitor(s.db, { maxAgeHours: 24, now: () => s.clock.t });
    monitor.check(restart + 1_000);
    s.clock.t = restart + 30_000;
    monitor.report(rep());
    monitor.check(restart + GATEWAY_SILENT_MS + 1_000);
    expect(s.systemAlerts()).toHaveLength(0);
  });

  it("status carries the gateway part", async () => {
    const s = await setup();
    s.monitor.report(rep({ queued: 4, dropped: 1 }));
    expect(s.monitor.status()).toEqual({
      state: "ok",
      lastSeenAt: new Date(T0).toISOString(),
      queued: 4,
      dropped: 1,
    });
    const res = await s.app.inject({ method: "GET", url: "/api/v1/status" });
    // The server's own monitor reads the same stored state.
    expect(res.json().pipeline.gateway).toMatchObject({ state: "ok", queued: 4, dropped: 1 });
  });
});

describe("POST /api/v1/internal/gateway-status", () => {
  it("the route needs the internal secret", async () => {
    process.env["F0_ADMIN_TOKEN"] = "admin-token-gw-test";
    process.env["F0_INTERNAL_SECRET"] = "internal-secret-gw-test";
    const { app } = buildServer({ dbPath: ":memory:" });
    await app.ready();
    cleanup.push(() => app.close());
    const post = (headers: Record<string, string>, payload: unknown = rep()) =>
      app.inject({ method: "POST", url: "/api/v1/internal/gateway-status", headers, payload: payload as object });
    expect((await post({})).statusCode).toBe(401);
    expect((await post({ authorization: "Bearer wrong" })).statusCode).toBe(401);
    const ok = await post({ authorization: "Bearer internal-secret-gw-test" });
    expect(ok.statusCode).toBe(204);
    expect(ok.body).toBe("");
    expect((await post({ authorization: "Bearer internal-secret-gw-test" }, { queued: -1 })).statusCode).toBe(400);
    // A gateway-only route: the admin token is a console credential, not the gateway's.
    const asAdmin = await post({ authorization: "Bearer admin-token-gw-test" });
    expect(asAdmin.statusCode).toBe(403);
    expect(asAdmin.json()).toEqual({ error: "forbidden", permission: null });
    const st = await app.inject({
      method: "GET",
      url: "/api/v1/status",
      headers: { authorization: "Bearer admin-token-gw-test" },
    });
    expect(st.json().pipeline.gateway).toMatchObject({ state: "ok", queued: 0 });
  });

  it("rejects an enrolled agent's credential and leaves the state unchanged", async () => {
    process.env["F0_INTERNAL_SECRET"] = "internal-secret-gw-test";
    process.env["F0_ADMIN_TOKEN"] = "admin-token-gw-test";
    process.env["F0_ENROLLMENT_TOKEN"] = "enroll-me";
    cleanup.push(() => void delete process.env["F0_ENROLLMENT_TOKEN"]);
    const { app, db } = buildServer({ dbPath: ":memory:" });
    await app.ready();
    cleanup.push(() => app.close());
    const enrolled = await app.inject({
      method: "POST",
      url: "/api/v1/agent/enroll",
      payload: { enrollment_token: "enroll-me", hostname: "h", platform: "linux/amd64", version: "test" },
    });
    expect(enrolled.statusCode).toBe(201);
    const { agent_id, agent_key } = enrolled.json() as { agent_id: string; agent_key: string };
    const headers = { authorization: `Bearer ${agent_key}`, "x-agent-id": agent_id };

    const res = await app.inject({
      method: "POST",
      url: "/api/v1/internal/gateway-status",
      headers,
      payload: rep({ queued: 99 }),
    });
    expect(res.statusCode).toBe(401);
    expect(new GatewayMonitor(db, { maxAgeHours: 24 }).status().state).toBe("unknown");

    // Incident reporting keeps accepting the agent credential (not 401).
    const inc = await app.inject({
      method: "POST",
      url: "/api/v1/incidents",
      headers,
      payload: { tokenId: "abcdefghjkmn", severity: "low", event: {} },
    });
    expect(inc.statusCode).not.toBe(401);
  });

  it("is not rate limited for the gateway", async () => {
    process.env["F0_INTERNAL_SECRET"] = "internal-secret-gw-test";
    delete process.env["F0_ADMIN_TOKEN"];
    const { app } = buildServer({ dbPath: ":memory:" });
    await app.ready();
    cleanup.push(() => app.close());
    for (let i = 0; i < 400; i++) {
      const res = await app.inject({
        method: "POST",
        url: "/api/v1/internal/gateway-status",
        remoteAddress: "10.9.9.9",
        headers: { authorization: "Bearer internal-secret-gw-test" },
        payload: rep(),
      });
      expect(res.statusCode).toBe(204);
    }
  });

  it("is open when no secret or key is configured", async () => {
    for (const v of ENV) delete process.env[v];
    const { app } = buildServer({ dbPath: ":memory:" });
    await app.ready();
    cleanup.push(() => app.close());
    const res = await app.inject({ method: "POST", url: "/api/v1/internal/gateway-status", payload: rep() });
    expect(res.statusCode).toBe(204);
  });
});
