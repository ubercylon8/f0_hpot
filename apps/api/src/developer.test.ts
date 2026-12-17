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

it("matches scoped operator imports, deduplicates, binds check evidence and caps history", async () => {
  const admin = randomBytes(24).toString("hex");
  const gateway = randomBytes(24).toString("hex");
  vi.stubEnv("F0_ADMIN_TOKEN", admin);
  vi.stubEnv("F0_INTERNAL_SECRET", gateway);
  vi.stubEnv("F0_OPEN_MODE", undefined);
  const app = server();
  const post = (path: string, payload: object, key = admin) => app.inject({
    method: "POST", url: "/api/v1" + path, payload, headers: bearer(key),
  });
  const get = (path: string) => app.inject({ url: "/api/v1" + path, headers: bearer(admin) });
  try {
    const config = { source: "s3", scope: "test", resource: "inventory" };
    const made = await post("/tokens", { type: "audit_watch", config });
    expect(made.statusCode).toBe(201);
    const id = made.json().id;
    const event = { kind: "audit", timestamp: new Date().toISOString(), tokenHint: id, detail: config };
    const payload = { tokenId: id, event };
    expect((await post("/incidents", payload, gateway)).statusCode).toBe(404);
    expect((await post("/incidents", { ...payload, event: { ...event, detail: { ...config, scope: "other" } } })).statusCode).toBe(404);
    expect((await post("/incidents", { ...payload, event: { ...event, raw: "private" } })).statusCode).toBe(404);
    const hit = await post("/incidents", payload);
    expect(hit.statusCode).toBe(201);
    expect((await post("/incidents", payload)).json().duplicate).toBe(true);
    const path = "/tokens/" + id;
    const check = { client: "Fixture 1", outcome: "fixture", incidentId: hit.json().id };
    const other = (await post("/tokens", { type: "web_bug" })).json().id;
    expect((await post("/tokens/" + other + "/checks", check)).statusCode).toBe(400);
    expect((await post(path + "/checks", check)).statusCode).toBe(200);
    expect((await get("/coverage")).json().validation).toMatchObject({ active: 2, fixture: 1, observed: 0, unchecked: 1 });
    for (let n = 0; n < 21; n++) {
      const result = await post(path + "/checks", { client: "Client " + n, outcome: "blocked", incidentId: null });
      expect(result.statusCode).toBe(200);
    }
    const history = (await get(path)).json().checks;
    expect(history).toHaveLength(20);
    expect(history[0].client).toBe("Client 20");
    expect((await get("/coverage")).json().validation).toMatchObject({ blocked: 1, fixture: 0 });
  } finally {
    await app.close();
  }
});

it("requires HTTPS for standalone kubeconfig and separates MCP discovery from calls", async () => {
  const admin = randomBytes(24).toString("hex");
  const gateway = randomBytes(24).toString("hex");
  vi.stubEnv("F0_ADMIN_TOKEN", admin);
  vi.stubEnv("F0_INTERNAL_SECRET", gateway);
  vi.stubEnv("F0_OPEN_MODE", undefined);
  vi.stubEnv("F0_TOKEN_DOMAINS", "tokens.example.test");
  vi.stubEnv("F0_GATEWAY_ORIGIN", "http://tokens.example.test");
  const app = server();
  const post = (path: string, payload: object, key = admin) => app.inject({
    method: "POST", url: "/api/v1" + path, payload, headers: bearer(key),
  });
  try {
    expect((await post("/tokens", { type: "kubeconfig" })).statusCode).toBe(400);
    vi.stubEnv("F0_GATEWAY_ORIGIN", "https://tokens.example.test");
    const kube = (await post("/tokens", { type: "kubeconfig" })).json();
    const file = JSON.parse(Buffer.from(kube.artifacts[1].file.bodyBase64, "base64").toString());
    expect(file.clusters[0].cluster).toEqual({ server: "https://tokens.example.test/" + kube.id + "/kube" });
    expect(file.users[0].user.token).toMatch(/^f0_fixture_[0-9a-f]{48}$/);
    const mcp = (await post("/tokens", { type: "mcp_config", config: { discovery: "low" } })).json();
    for (const event of ["initialize", "tools_list", "tool_call"]) {
      const result = await post("/incidents", { tokenId: mcp.id, event: {
        kind: "http", tokenHint: mcp.id, timestamp: new Date().toISOString(), sourceIp: "192.0.2.42",
        http: { method: "POST", host: "tokens.example.test", path: "/" + mcp.id + "/mcp" }, detail: { event },
      } }, gateway);
      expect(result.statusCode).toBe(201);
    }
    const hits = (await app.inject({ url: "/api/v1/incidents", headers: bearer(admin) })).json();
    expect(hits.map((hit: {severity:string}) => hit.severity).sort()).toEqual(["high", "low", "low"]);
  } finally {
    await app.close();
  }
});
