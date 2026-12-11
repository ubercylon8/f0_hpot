/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect, afterEach } from "vitest";
import { buildServer } from "./server.js";
import { parseTrustedProxies } from "./rate-limit.js";

const ENV = [
  "F0_ADMIN_TOKEN",
  "F0_INTERNAL_SECRET",
  "F0_ENROLLMENT_TOKEN",
  "F0_TRUSTED_PROXIES",
] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

const ADMIN = "admin-token-for-rate-limit-test";
const SECRET = "internal-secret-for-rate-limit-test";

async function server(trusted?: string) {
  process.env["F0_ADMIN_TOKEN"] = ADMIN;
  process.env["F0_INTERNAL_SECRET"] = SECRET;
  process.env["F0_ENROLLMENT_TOKEN"] = "enroll-token-for-rate-limit-test";
  if (trusted === undefined) delete process.env["F0_TRUSTED_PROXIES"];
  else process.env["F0_TRUSTED_PROXIES"] = trusted;
  const { app } = buildServer({ dbPath: ":memory:" });
  await app.ready();
  return app;
}

type App = Awaited<ReturnType<typeof server>>;

function post(
  app: App,
  headers: Record<string, string>,
  remoteAddress = "10.9.9.9",
) {
  return app.inject({
    method: "POST",
    url: "/api/v1/incidents",
    remoteAddress,
    headers,
    payload: {
      tokenId: "nonexistent",
      severity: "high",
      event: { kind: "agent", detail: { sensor: "ssh" } },
    },
  });
}

async function enroll(app: App) {
  const res = await app.inject({
    method: "POST",
    url: "/api/v1/agent/enroll",
    payload: {
      enrollment_token: "enroll-token-for-rate-limit-test",
      hostname: "rl-host",
      platform: "linux",
      version: "1.0.0",
    },
  });
  return res.json() as { agent_id: string; agent_key: string };
}

describe("incident rate limits", () => {
  afterEach(() => {
    for (const v of ENV) {
      if (saved[v] === undefined) delete process.env[v];
      else process.env[v] = saved[v];
    }
  });

  it("parses a proxy list", () => {
    expect(parseTrustedProxies(" 10.0.0.5, 10.0.0.6 ")).toEqual(["10.0.0.5", "10.0.0.6"]);
    expect(parseTrustedProxies(undefined)).toBe(false);
    expect(parseTrustedProxies(" , ")).toBe(false);
  });

  it("never rate-limits the gateway", async () => {
    const app = await server();
    try {
      for (let i = 0; i < 400; i++) {
        const res = await post(app, { authorization: `Bearer ${SECRET}` });
        expect(res.statusCode).toBe(404);
      }
    } finally {
      await app.close();
    }
  });

  it("gives each agent its own bucket of 600", async () => {
    const app = await server();
    try {
      const { agent_id, agent_key } = await enroll(app);
      const headers = { authorization: `Bearer ${agent_key}`, "x-agent-id": agent_id };
      // "nonexistent" was never assigned to this agent: each report is
      // refused (422), and the refusals are audited once, not 600 times.
      for (let i = 0; i < 600; i++) {
        const res = await post(app, headers);
        expect(res.statusCode).toBe(422);
      }
      const over = await post(app, headers);
      expect(over.statusCode).toBe(429);
      expect(over.headers["retry-after"]).toBeDefined();
      const audit = await app.inject({
        method: "GET",
        url: "/api/v1/audit?action=agent.report_refused",
        headers: { authorization: `Bearer ${ADMIN}` },
      });
      expect(audit.json<{ entries: unknown[] }>().entries).toHaveLength(1);

      // The exhausted agent bucket does not consume the IP bucket.
      const status = await app.inject({
        method: "GET",
        url: "/api/v1/status",
        remoteAddress: "10.9.9.9",
        headers: { authorization: `Bearer ${ADMIN}` },
      });
      expect(status.statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  it("a forged x-agent-id does not get an agent bucket", async () => {
    const app = await server();
    try {
      const { agent_id } = await enroll(app);
      const headers = { authorization: "Bearer not-the-key", "x-agent-id": agent_id };
      for (let i = 0; i < 300; i++) {
        const res = await post(app, headers);
        expect(res.statusCode).not.toBe(429);
      }
      const over = await post(app, headers);
      expect(over.statusCode).toBe(429);
    } finally {
      await app.close();
    }
  });

  it("buckets clients behind a trusted proxy separately", async () => {
    const app = await server("127.0.0.1");
    try {
      const hdr = (ip: string) => ({
        authorization: "Bearer nope",
        "x-forwarded-for": ip,
      });
      for (let i = 0; i < 300; i++) {
        await post(app, hdr("198.51.100.1"), "127.0.0.1");
      }
      const blocked = await post(app, hdr("198.51.100.1"), "127.0.0.1");
      expect(blocked.statusCode).toBe(429);
      const other = await post(app, hdr("198.51.100.2"), "127.0.0.1");
      expect(other.statusCode).not.toBe(429);
    } finally {
      await app.close();
    }
  });

  it("ignores x-forwarded-for when no proxy is trusted", async () => {
    const app = await server();
    try {
      const hdr = (ip: string) => ({
        authorization: "Bearer nope",
        "x-forwarded-for": ip,
      });
      for (let i = 0; i < 300; i++) {
        await post(app, hdr("198.51.100.1"), "127.0.0.1");
      }
      const other = await post(app, hdr("198.51.100.2"), "127.0.0.1");
      expect(other.statusCode).toBe(429);
    } finally {
      await app.close();
    }
  });

  it("exempts the gateway from internal lookups, but not callers without the secret", async () => {
    const app = await server();
    try {
      const url = "/api/v1/tokens/abc234/internal-config";
      for (let i = 0; i < 400; i++) {
        const res = await app.inject({
          method: "GET",
          url,
          remoteAddress: "10.9.9.9",
          headers: { authorization: `Bearer ${SECRET}` },
        });
        expect(res.statusCode).not.toBe(429);
      }
      let limited = false;
      for (let i = 0; i < 400; i++) {
        const res = await app.inject({
          method: "GET",
          url,
          remoteAddress: "10.9.9.8",
          headers: { authorization: "Bearer nope" },
        });
        if (res.statusCode === 429) limited = true;
      }
      expect(limited).toBe(true);
    } finally {
      await app.close();
    }
  });

  it("a route that starts a build or a signing has its own limit of 10 a minute, counted before authentication", async () => {
    const app = await server();
    try {
      const routes = [
        "/api/v1/agent-releases/build",
        "/api/v1/agent-releases/sign",
        "/api/v1/agent-releases/codesign",
        "/api/v1/codesign-certs",
      ];
      for (const [i, url] of routes.entries()) {
        const ip = `198.51.100.${10 + i}`;
        const send = (headers: Record<string, string> = {}) =>
          app.inject({ method: "POST", url, payload: {}, remoteAddress: ip, headers });
        // No credential: refused by authentication, and counted all the same.
        for (let n = 0; n < 10; n++) {
          const res = await send();
          expect(res.statusCode, url).toBe(401);
          expect(res.headers["x-ratelimit-limit"], url).toBe("10");
          expect(res.headers["x-ratelimit-remaining"], url).toBe(String(9 - n));
        }
        const over = await send({ authorization: `Bearer ${ADMIN}` });
        expect(over.statusCode, url).toBe(429);
        expect(over.headers["x-ratelimit-limit"], url).toBe("10");
        expect(over.headers["x-ratelimit-remaining"], url).toBe("0");
        expect(over.headers["retry-after"], url).toBeDefined();
        // Its own bucket: the address's global budget is untouched.
        const status = await app.inject({
          method: "GET",
          url: "/api/v1/status",
          remoteAddress: ip,
          headers: { authorization: `Bearer ${ADMIN}` },
        });
        expect(status.statusCode, url).toBe(200);
        expect(status.headers["x-ratelimit-limit"], url).toBe("300");
        expect(status.headers["x-ratelimit-remaining"], url).toBe("299");
      }
      // Each route counts apart: one exhausted does not limit another.
      const other = await app.inject({
        method: "POST",
        url: "/api/v1/agent-releases/sign",
        payload: {},
        remoteAddress: "198.51.100.10",
      });
      expect(other.statusCode).toBe(401);
    } finally {
      await app.close();
    }
  });

  it("the routes that read or serve release files, and the heartbeat, have their own 300 a minute", async () => {
    const app = await server();
    try {
      const routes: { method: "GET" | "POST" | "DELETE"; url: string }[] = [
        { method: "GET", url: "/api/v1/agent-releases" },
        { method: "GET", url: "/api/v1/agent-releases/f0-deception-agent-linux-amd64" },
        { method: "DELETE", url: "/api/v1/agent-releases/f0-deception-agent-linux-amd64" },
        { method: "POST", url: "/api/v1/agent/heartbeat" },
      ];
      for (const [i, { method, url }] of routes.entries()) {
        const ip = `198.51.100.${20 + i}`;
        const send = (headers: Record<string, string> = {}) =>
          app.inject({ method, url, remoteAddress: ip, headers, ...(method === "POST" ? { payload: {} } : {}) });
        for (let n = 0; n < 300; n++) {
          const res = await send();
          expect(res.statusCode, url).toBe(401);
        }
        const over = await send({ authorization: `Bearer ${ADMIN}` });
        expect(over.statusCode, url).toBe(429);
        expect(over.headers["x-ratelimit-limit"], url).toBe("300");
        expect(over.headers["retry-after"], url).toBeDefined();
        const status = await app.inject({
          method: "GET",
          url: "/api/v1/status",
          remoteAddress: ip,
          headers: { authorization: `Bearer ${ADMIN}` },
        });
        expect(status.statusCode, url).toBe(200);
        expect(status.headers["x-ratelimit-remaining"], url).toBe("299");
      }
    } finally {
      await app.close();
    }
  });

  it("a GET route and its automatic HEAD route share one budget", async () => {
    const app = await server();
    try {
      for (const [i, url] of ["/api/v1/agent-releases", "/api/v1/agent-releases/f0-deception-agent-linux-amd64"].entries()) {
        const ip = `198.51.100.${30 + i}`;
        for (let n = 0; n < 300; n++) {
          const res = await app.inject({ method: n % 2 === 0 ? "GET" : "HEAD", url, remoteAddress: ip });
          expect(res.statusCode, url).toBe(401);
        }
        for (const method of ["GET", "HEAD"] as const) {
          const over = await app.inject({ method, url, remoteAddress: ip });
          expect(over.statusCode, `${method} ${url}`).toBe(429);
        }
      }
    } finally {
      await app.close();
    }
  });

  it("enforces 10/min on enroll and login per client address", async () => {
    const app = await server();
    try {
      const calls: [string, unknown][] = [
        ["/api/v1/agent/enroll", { enrollment_token: "wrong", hostname: "h", platform: "linux" }],
        ["/api/v1/auth/login", { key: "wrong" }],
      ];
      for (const [url, payload] of calls) {
        const send = (ip: string) =>
          app.inject({ method: "POST", url, payload: payload as object, remoteAddress: ip });
        for (let i = 0; i < 10; i++) {
          expect((await send("10.1.1.1")).statusCode).not.toBe(429);
        }
        expect((await send("10.1.1.1")).statusCode).toBe(429);
        expect((await send("10.1.1.2")).statusCode).not.toBe(429);
      }
    } finally {
      await app.close();
    }
  });
});
