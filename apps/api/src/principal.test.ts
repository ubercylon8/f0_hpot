/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { apiKeys, auditLog } from "./db/schema.js";
import { buildServer } from "./server.js";
import { openSession } from "./sessions.js";
import { bearer, makeKey, quietLog } from "./test-helpers.js";
import { recordSignIn, setDisabled } from "./users/store.js";

describe("user principals", () => {
  const admin = "a".repeat(32);
  const identity = { issuer: "https://example.com", subject: "1", name: "Example", email: null };
  const payload = { label: "automation", role: "viewer" };
  let time = 0;
  function setup() {
    time = Date.now();
    vi.stubEnv("F0_ADMIN_TOKEN", admin);
    vi.stubEnv("F0_CONSOLE_KEY_SIGN_IN", "off");
    vi.stubEnv("F0_ACHILLES_URL", "https://example.com");
    const { app, db } = buildServer({ dbPath: ":memory:", now: () => time, logStream: quietLog() });
    const user = recordSignIn(db, { ...identity, role: "admin" }, time);
    const { value } = openSession(db, { userId: user.id }, { ip: "127.0.0.1", userAgent: undefined }, time);
    const cookie = "f0_session=" + value;
    const headers = { cookie, "sec-fetch-site": "same-origin" };
    const me = () => app.inject({ url: "/api/v1/auth/me", headers });
    const mint = () => app.inject({ method: "POST", url: "/api/v1/auth/keys", headers, payload });
    return { app, db, user, headers, value, me, mint };
  }
  afterEach(() => { vi.unstubAllEnvs(); });

  it("checks the current role and disabled state on each request", async () => {
    const { app, db, user, me, mint, headers, value } = setup();
    expect((await me()).json()).toMatchObject({ kind: "user", id: user.id, label: user.name, expiresAt: null });
    expect((await app.inject({ url: "/api/v1/status", headers })).json().achillesUrl).toBe("https://example.com");
    expect((await app.inject({ url: "/api/v1/auth/me", headers: bearer(value) })).statusCode).toBe(401);
    recordSignIn(db, { ...identity, role: "viewer" }, time);
    expect((await mint()).statusCode).toBe(403);
    setDisabled(db, user.id, true, time);
    expect((await me()).statusCode).toBe(401);
    await app.close();
  });

  it("rejects an invalid stored role", async () => {
    const { app, db, me } = setup();
    db.run("UPDATE users SET role='bad'");
    expect((await me()).statusCode).toBe(401);
    await app.close();
  });

  it("checks origin, audits the user, and keeps provider labels out of key listings", async () => {
    const { app, db, user, headers, mint } = setup();
    const response = await app.inject({ method: "POST", url: "/api/v1/auth/keys", headers: { cookie: headers.cookie }, payload });
    expect(response.statusCode).toBe(403);
    expect(response.json()).toEqual({ error: "cross_site" });
    expect((await mint()).statusCode).toBe(201);
    expect(db.select().from(apiKeys).get()?.createdBy).toBe(user.id);
    expect(db.select().from(auditLog).all()).toContainEqual(expect.objectContaining({
      action: "key.create", actorKind: "user", actorId: user.id, actorLabel: user.name, role: "admin",
    }));
    await app.close();
  });

  it("requires provider step-up and refuses key confirmation", async () => {
    const { app, headers, mint } = setup();
    time += 301_000;
    const response = await app.inject({ method: "POST", url: "/api/v1/auth/step-up", headers, payload: { key: admin } });
    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({ error: "step_up_via_provider" });
    const refused = await mint();
    expect(refused.statusCode).toBe(401);
    expect(refused.json()).toEqual({ error: "step_up_required",
      message: "Confirm with your identity provider to continue: this session last confirmed it more than 5 minutes ago." });
    await app.close();
  });

  it("refuses all non-admin keys identically without recording key use", async () => {
    const { app, db } = setup();
    const login = (key: string) => app.inject({ method: "POST", url: "/api/v1/auth/login", payload: { key } });
    const valid = makeKey(db, "admin").key;
    for (const key of [valid, makeKey(db, "viewer", { expiresAt: new Date(0).toISOString() }).key, "invalid"]) {
      const result = await login(key);
      expect(result.statusCode).toBe(403);
      expect(result.body).toBe('{"error":"key_sign_in_disabled"}');
    }
    expect(db.select().from(apiKeys).all().every(row => row.lastUsedAt === null)).toBe(true);
    expect(db.select().from(auditLog).all().filter(row => row.action === "auth.login_failed").map(row => row.detail?.reason)).toEqual(Array(3).fill("key_sign_in_disabled"));
    expect((await login(admin)).statusCode).toBe(204);
    expect((await app.inject({ url: "/api/v1/auth/me", headers: bearer(valid) })).statusCode).toBe(200);
    await app.close();
  });
});
