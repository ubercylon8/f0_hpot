/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { afterAll, afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { startFakeProvider } from "../../../../scripts/lib/fake-oidc-provider.mjs";
import { auditLog } from "../db/schema.js";
import { buildServer } from "../server.js";
import { bearer, makeKey, quietLog } from "../test-helpers.js";
import { listUsers } from "../users/store.js";

const base = "/api/v1/auth";
const admin = "a".repeat(32);
let server: ReturnType<typeof buildServer>;
let provider: Awaited<ReturnType<typeof startFakeProvider>>;
beforeAll(async () => { provider = await startFakeProvider(); });
afterAll(async () => { await provider.close(); });
beforeEach(() => {
  vi.stubEnv("F0_OPEN_MODE", undefined);
  vi.stubEnv("F0_ADMIN_TOKEN", admin);
  vi.stubEnv("F0_OIDC_ISSUER", provider.issuer);
  vi.stubEnv("F0_OIDC_CLIENT_ID", "client");
  vi.stubEnv("F0_OIDC_CLIENT_SECRET", "fixture");
  vi.stubEnv("F0_OIDC_ROLE_MAP", "admin=admin");
  vi.stubEnv("F0_CONSOLE_URL", "http://127.0.0.1");
  server = buildServer({ dbPath: ":memory:", logStream: quietLog() });
});
afterEach(async () => {
  vi.unstubAllEnvs();
  await server.app.close();
});

async function login() {
  const start = await server.app.inject({ url: base + "/oidc/login" });
  const res = await fetch(String(start.headers.location), { redirect: "manual" });
  const url = new URL(res.headers.get("location")!);
  const result = await server.app.inject({ url: url.pathname + url.search,
    cookies: { f0_oidc_tx: start.cookies[0]!.value } });
  return result.cookies.find(c => c.name === "f0_session")?.value ?? result.headers.location;
}

const change = (id: string, operation: string, headers: Record<string, string> = bearer(admin)) =>
  server.app.inject({ method: "POST", url: base + "/users/" + id + "/" + operation, headers });

it("lists public fields, ends sessions and disables until explicitly enabled", async () => {
  const cookie = "f0_session=" + await login();
  const id = listUsers(server.db)[0]!.id;
  const list = await server.app.inject({ url: base + "/users", headers: bearer(admin) });
  expect(list.statusCode).toBe(200);
  expect(list.json().users).toMatchObject([{ id, role: "admin", disabledAt: null }]);
  expect(list.json().users[0]).not.toHaveProperty("issuer");
  expect(list.json().users[0]).not.toHaveProperty("subject");
  const self = await change(id, "disable", { cookie, "sec-fetch-site": "same-origin" });
  expect(self.statusCode).toBe(409);
  expect(self.json()).toEqual({ error: "cannot_disable_self" });
  const me = (cookie: string) => server.app.inject({ url: base + "/me", headers: { cookie } });
  expect((await change(id, "sessions/end")).json()).toEqual({ ended: 1 });
  expect((await me(cookie)).statusCode).toBe(401);
  const next = "f0_session=" + await login();
  expect((await change(id, "disable")).statusCode).toBe(204);
  expect((await me(next)).statusCode).toBe(401);
  expect(await login()).toBe("http://127.0.0.1/?sign_in_error=disabled");
  expect((await change(id, "enable")).statusCode).toBe(204);
  expect((await me("f0_session=" + await login())).statusCode).toBe(200);
  const rows = server.db.select().from(auditLog).all();
  for (const action of ["user.disable", "user.enable", "user.sessions_end"]) {
    expect(rows).toContainEqual(expect.objectContaining({ action, targetType: "user", targetId: id, outcome: "ok" }));
  }
  expect(rows).toContainEqual(expect.objectContaining({ action: "user.list", outcome: "ok" }));
});

it("requires keys:manage and returns 404 for unknown people", async () => {
  const headers = bearer(makeKey(server.db, "operator").key);
  expect((await server.app.inject({ url: base + "/users", headers })).statusCode).toBe(403);
  for (const op of ["disable", "enable", "sessions/end"]) {
    expect((await change("usr_23456789abcd", op, headers)).statusCode).toBe(403);
    expect((await change("usr_23456789abcd", op)).statusCode).toBe(404);
  }
});
