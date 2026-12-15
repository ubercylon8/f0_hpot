/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { Writable } from "node:stream";
import { afterAll, afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { startFakeProvider } from "../../../../scripts/lib/fake-oidc-provider.mjs";
import { buildServer } from "../server.js";
import { auditLog } from "../db/schema.js";
import { listUsers, setDisabled } from "../users/store.js";
import { findSession, parseCookies } from "../sessions.js";

const base = "/api/v1/auth/";
const origin = "http://127.0.0.1";
let provider: Awaited<ReturnType<typeof startFakeProvider>>;
let server: ReturnType<typeof buildServer>;
let logs: string;
let now: number;
beforeAll(async () => { provider = await startFakeProvider(); });
afterAll(async () => { await provider.close(); });
beforeEach(() => {
  provider.fail(null);
  provider.setUser({ sub: "1", name: "Example", roles: ["v", "a"] });
  now = Math.floor(Date.now() / 1000) * 1000;
  logs = "";
  vi.stubEnv("F0_OPEN_MODE", undefined);
  vi.stubEnv("F0_ADMIN_TOKEN", "a".repeat(32));
  vi.stubEnv("F0_OIDC_ISSUER", provider.issuer);
  vi.stubEnv("F0_CONSOLE_URL", origin);
  vi.stubEnv("F0_OIDC_CLIENT_ID", "client");
  vi.stubEnv("F0_OIDC_CLIENT_SECRET", "fixture");
  vi.stubEnv("F0_OIDC_ROLE_MAP", "viewer=v,admin=a");
  server = buildServer({ dbPath: ":memory:", now: () => now,
    logStream: new Writable({ write(chunk, _, done) { logs += chunk; done(); } }) });
});
afterEach(async () => {
  vi.unstubAllEnvs();
  await server.app.close();
});

function get(path: string, cookie = "") {
  return server.app.inject({ url: path, headers: { cookie, host: "evil.example.com" } });
}
async function begin(session = "", path = "/incidents?x=1#y") {
  const res = await get(base + "oidc/" + (session ? "step-up" : "login") + "?returnTo=" + encodeURIComponent(path), session);
  expect(res.statusCode).toBe(302);
  expect(res.headers["set-cookie"]).toMatch(/^f0_oidc_tx=[\w-]{43}\.[\w-]+; HttpOnly; SameSite=Lax; Path=\/api\/v1\/auth\/oidc; Max-Age=600$/);
  const redirect = await fetch(String(res.headers.location), { redirect: "manual" });
  const url = new URL(redirect.headers.get("location")!);
  expect(url.origin).toBe(origin);
  return { path: url.pathname + url.search, cookie: String(res.headers["set-cookie"]).split(";")[0]! };
}
async function complete(session = "", path?: string) {
  const tx = await begin(session, path);
  const res = await get(tx.path, tx.cookie);
  expect(res.cookies.find(c => c.name === "f0_oidc_tx")?.maxAge).toBe(0);
  expect(logs).not.toContain(new URL(tx.path, origin).searchParams.get("code")!);
  expect(logs).not.toContain(tx.cookie);
  return res;
}
async function login() {
  const res = await complete();
  expect(res.statusCode).toBe(302);
  expect(res.headers.location).toBe(origin + "/incidents?x=1#y");
  const cookie = res.cookies.find(c => c.name === "f0_session")!;
  expect(cookie).toMatchObject({ httpOnly: true, sameSite: "Strict", path: "/api" });
  return "f0_session=" + cookie.value;
}
function failure(res: Awaited<ReturnType<typeof complete>>, reason: string) {
  expect(res.statusCode).toBe(302);
  expect(res.headers.location).toBe(origin + "/?sign_in_error=" + reason);
  expect(res.cookies.some(c => c.name === "f0_session")).toBe(false);
}

it("opens a session, audits the person and updates the same identity on another login", async () => {
  expect((await get(base + "config")).json()).toEqual({
    oidc: { enabled: true, providerName: "your organization" }, keySignIn: false,
  });
  const cookie = await login();
  const user = listUsers(server.db)[0]!;
  expect(user.role).toBe("admin");
  expect((await get(base + "me", cookie)).json()).toMatchObject({ kind: "user", id: user.id });
  expect(server.db.select().from(auditLog).all()).toContainEqual(expect.objectContaining({
    action: "auth.login", actorKind: "user", actorId: user.id,
  }));
  provider.setUser({ sub: "1", roles: "v", name: "Changed" });
  await login();
  expect(listUsers(server.db)).toMatchObject([{ id: user.id, name: "Changed", role: "viewer" }]);
});

it("rejects replay, missing cookies and a different browser's transaction", async () => {
  const tx = await begin();
  failure(await get(tx.path), "expired");
  failure(await get(tx.path, (await begin()).cookie), "expired");
  expect((await get(tx.path, tx.cookie)).cookies.some(c => c.name === "f0_session")).toBe(true);
  failure(await get(tx.path, tx.cookie), "expired");
});

it("ends sessions on role loss and refuses a disabled person without updating them", async () => {
  const session = await login();
  provider.setUser({ sub: "1", roles: [] });
  failure(await complete(), "no_role");
  const denial = server.db.select().from(auditLog).all().find(row => row.action === "auth.login_failed");
  expect(denial?.detail).toEqual({ reason: "no_role", issuer: provider.issuer, subject: "1" });
  const audit = await server.app.inject({ url: "/api/v1/audit?action=auth.login_failed",
    headers: { authorization: "Bearer " + process.env.F0_ADMIN_TOKEN } });
  expect(audit.json().entries[0].detail).toEqual({ reason: "no_role" });
  expect((await get(base + "me", session)).statusCode).toBe(401);
  setDisabled(server.db, listUsers(server.db)[0]!.id, true, now);
  provider.setUser({ sub: "1", roles: "a", name: "Changed" });
  failure(await complete(), "disabled");
  expect(listUsers(server.db)[0]?.name).toBe("Example");
});

it.each(["discovery", "bad_signature", "token", "hang"] as const)("contains provider failure %s", async at => {
  provider.fail(at);
  const start = Date.now();
  failure(at === "discovery" ? await get(base + "oidc/login") : await complete(), "provider_error");
  expect(Date.now() - start).toBeLessThan(11000);
  expect((await get(base + "config")).statusCode).toBe(200);
});

it("does not forward provider error descriptions or external return paths", async () => {
  const tx = await begin();
  const url = new URL(tx.path, origin);
  url.searchParams.delete("code");
  url.searchParams.set("error", "access_denied");
  url.searchParams.set("error_description", "private-marker");
  failure(await get(url.pathname + url.search, tx.cookie), "provider_error");
  expect(logs).not.toContain("private-marker");
  expect((await complete("", "//evil.example.com")).headers.location).toBe(origin + "/");
});

it("binds step-up to a live session and requires matching, fresh authentication", async () => {
  expect((await get(base + "oidc/step-up")).statusCode).toBe(401);
  const session = await login();
  const confirmed = () => findSession(server.db, parseCookies(session).f0_session!, now)?.confirmedAt;
  const original = confirmed();
  now += 301000;
  for (const authTime of [null, now / 1000 - 301, now / 1000 + 61]) {
    provider.setUser({ sub: "1", roles: "a", authTime });
    failure(await complete(session), "step_up_stale");
  }
  provider.setUser({ sub: "2", roles: "a", authTime: now / 1000 });
  failure(await complete(session), "step_up_mismatch");
  expect(confirmed()).toBe(original);
  provider.setUser({ sub: "1", roles: "a", authTime: now / 1000 });
  expect((await complete(session)).headers.location).toBe(origin + "/incidents?x=1&step_up=ok#y");
  expect(confirmed()).toBe(new Date(now).toISOString());
  const tx = await begin(session);
  setDisabled(server.db, listUsers(server.db)[0]!.id, true, now);
  failure(await get(tx.path, tx.cookie), "step_up_mismatch");
});

it("returns 404 with OIDC off", async () => {
  await server.app.close();
  vi.stubEnv("F0_OIDC_ISSUER", undefined);
  server = buildServer({ dbPath: ":memory:" });
  for (const route of ["login", "callback", "step-up"]) {
    const res = await get(base + "oidc/" + route);
    expect(res.statusCode).toBe(404);
    expect(res.json()).toEqual({ error: "oidc_disabled" });
  }
});

it.each(["login", "callback", "step-up"])("limits %s per address", async route => {
  for (let i = 1; i <= 61; i++) {
    const response = await get(base + "oidc/" + route);
    if (route === "callback") expect(response.cookies.find(c => c.name === "f0_oidc_tx")?.maxAge).toBe(0);
    expect(response.statusCode).toBe(i === 61 ? 429 : route === "step-up" ? 401 : 302);
  }
});

it("cannot reopen a disabled user with a corrupt stored role", async () => {
  await login();
  setDisabled(server.db, listUsers(server.db)[0]!.id, true, now);
  server.db.run("UPDATE users SET role='invalid'");
  failure(await complete(), "disabled");
});

it.each([null, -8 * 3600, -301, 61, -300, 60, "default"] as const)(
  "checks provider freshness at sign-in with offset %s", async offset => {
    if (offset !== "default") provider.setUser({ sub: "1", roles: "a", authTime: offset === null ? null : now / 1000 + offset });
    const cookie = await login();
    const create = () => server.app.inject({
      method: "POST", url: base + "keys", headers: { cookie, "sec-fetch-site": "same-origin" },
      payload: { label: "automation", role: "viewer" },
    });
    expect((await get(base + "me", cookie)).statusCode).toBe(200);
    if (offset !== "default" && (offset === null || offset < -300 || offset > 60)) {
      const denied = await create();
      expect(denied.statusCode).toBe(401);
      expect(denied.json()).toMatchObject({ error: "step_up_required", message: expect.stringContaining("identity provider") });
      expect(findSession(server.db, parseCookies(cookie).f0_session!, now)?.confirmedAt).toBeNull();
      provider.setUser({ sub: "1", roles: "a", authTime: now / 1000 });
      expect((await complete(cookie)).headers.location).toContain("step_up=ok");
    }
    expect((await create()).statusCode).toBe(201);
  },
);

it("rate limits even a valid callback before creating a session", async () => {
  const tx = await begin();
  for (let i = 0; i < 60; i++) expect((await get(base + "oidc/callback")).statusCode).toBe(302);
  const response = await get(tx.path, tx.cookie);
  expect(response.statusCode).toBe(429);
  expect(response.cookies.find(c => c.name === "f0_oidc_tx")?.maxAge).toBe(0);
  expect(listUsers(server.db)).toHaveLength(0);
});
