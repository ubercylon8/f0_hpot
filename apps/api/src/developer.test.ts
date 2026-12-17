// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { randomBytes } from "node:crypto";
import { Writable } from "node:stream";
import { afterEach, expect, it, vi } from "vitest";
import { buildServer } from "./server.js";
import { bearer } from "./test-helpers.js";

afterEach(() => vi.unstubAllEnvs());
const server = () => buildServer({
  dbPath: ":memory:", logStream: new Writable({ write(_, __, done) { done(); } }),
}).app;

it("refuses unusable developer configs before storing a token", async () => {
  vi.stubEnv("F0_ADMIN_TOKEN", undefined);
  vi.stubEnv("F0_INTERNAL_SECRET", undefined);
  vi.stubEnv("F0_OPEN_MODE", "1");
  const app = server();
  try {
    for (const type of ["api_bearer", "mcp_config"]) {
      const res = await app.inject({ method: "POST", url: "/api/v1/tokens", payload: { type } });
      expect(res.statusCode).toBe(400);
      expect(res.body).toContain("F0_INTERNAL_SECRET");
    }
  } finally {
    await app.close();
  }
});

it("requires a base domain and never trusts a console marker report", async () => {
  const admin = randomBytes(24).toString("hex");
  const internal = randomBytes(24).toString("hex");
  vi.stubEnv("F0_ADMIN_TOKEN", admin);
  vi.stubEnv("F0_INTERNAL_SECRET", internal);
  vi.stubEnv("F0_OPEN_MODE", undefined);
  vi.stubEnv("F0_TOKEN_DOMAINS", "tokens.example.test");
  vi.stubEnv("F0_GATEWAY_ORIGIN", "https://other.example.test");
  const app = server();
  const make = () => app.inject({ method: "POST", url: "/api/v1/tokens", headers: bearer(admin), payload: { type: "api_bearer" } });
  try {
    expect((await make()).statusCode).toBe(400);
    vi.stubEnv("F0_GATEWAY_ORIGIN", "https://tokens.example.test/");
    const created = await make();
    expect(created.statusCode).toBe(201);
    const { id, config, artifacts } = created.json();
    expect(artifacts[0].value).toBe(`https://tokens.example.test/${id}/bearer`);
    const report = (key: string, markerDigest?: string) => app.inject({
      method: "POST", url: "/api/v1/incidents", headers: bearer(key),
      payload: { tokenId: id, severity: "high", event: {
        kind: "http", timestamp: new Date().toISOString(), tokenHint: id, sourceIp: "192.0.2.7",
        http: { method: "GET", host: "tokens.example.test", path: `/${id}/bearer` },
        detail: { event: "marker_presented", markerDigest },
      } },
    });
    expect((await report(admin, config.markerDigest)).statusCode).toBeGreaterThanOrEqual(400);
    for (const digest of [undefined, "0".repeat(64)]) {
      expect((await report(internal, digest)).statusCode).toBeLessThan(300);
    }
    const rows = (await app.inject({ url: "/api/v1/incidents", headers: bearer(admin) })).json();
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(row.severity).toBe("low");
      expect(row.event.detail).toEqual({ event: "probe" });
    }
  } finally {
    await app.close();
  }
});
