import { describe, it, expect, afterEach } from "vitest";
import { hashApiKey, newApiKey } from "./auth.js";
import { buildServer } from "./server.js";
import { bearer, makeKey } from "./test-helpers.js";

it("issues 30 random bytes and preserves the existing API key lookup format", () => {
  const key = newApiKey();
  expect(key).toMatch(/^f0k_[A-Za-z0-9_-]{40}$/);
  expect(newApiKey()).not.toBe(key);
  // A deterministic all-zero payload, hashed by the original streaming implementation.
  expect(hashApiKey("f0k_" + "A".repeat(40))).toBe(
    "7c33d25b73dac0c5ceebdd92ed15056ca8ef1f84f44997faec3f201ffde6af95",
  );
});

const ENV_VARS = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN"] as const;

function savedEnv() {
  const saved: Record<string, string | undefined> = {};
  for (const v of ENV_VARS) saved[v] = process.env[v];
  return saved;
}

function restoreEnv(saved: Record<string, string | undefined>) {
  for (const v of ENV_VARS) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
}

describe("API auth", () => {
  const saved = savedEnv();
  afterEach(() => restoreEnv(saved));

  it("open mode: console routes are open while no keys/tokens exist, and close once a key is created", async () => {
    delete process.env.F0_ADMIN_TOKEN;
    delete process.env.F0_INTERNAL_SECRET;
    const { app } = buildServer({ dbPath: ":memory:" });
    await app.ready();

    // Open mode: no credentials needed.
    let res = await app.inject({ method: "GET", url: "/api/v1/tokens" });
    expect(res.statusCode).toBe(200);

    // Bootstrap the first persistent key in open mode.
    res = await app.inject({
      method: "POST",
      url: "/api/v1/auth/keys",
      payload: { label: "console", role: "admin" },
    });
    expect(res.statusCode).toBe(201);
    const { key } = res.json() as { key: string };
    expect(key.startsWith("f0k_")).toBe(true);

    // Open mode is closed now — unauthenticated requests are rejected.
    res = await app.inject({ method: "GET", url: "/api/v1/tokens" });
    expect(res.statusCode).toBe(401);

    // The new key works, including the login probe.
    res = await app.inject({
      method: "GET",
      url: "/api/v1/tokens",
      headers: { authorization: `Bearer ${key}` },
    });
    expect(res.statusCode).toBe(200);
    res = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      payload: { key },
    });
    expect(res.statusCode).toBe(204);

    // Key management: list + revoke.
    res = await app.inject({
      method: "GET",
      url: "/api/v1/auth/keys",
      headers: { authorization: `Bearer ${key}` },
    });
    expect(res.statusCode).toBe(200);
    const keys = res.json() as { id: string; label: string }[];
    expect(keys).toHaveLength(1);
    expect(keys[0]!.label).toBe("console");
    // The last key cannot be revoked: with F0_OPEN_MODE=1 (vitest.config.ts)
    // and no tokens, that would open the API to anyone again.
    res = await app.inject({
      method: "DELETE",
      url: `/api/v1/auth/keys/${keys[0]!.id}`,
      headers: { authorization: `Bearer ${key}` },
    });
    expect(res.statusCode).toBe(409);
    expect((res.json() as { error: string }).error).toBe("last_admin_key");
    res = await app.inject({ method: "GET", url: "/api/v1/tokens" });
    expect(res.statusCode).toBe(401);
    res = await app.inject({
      method: "GET",
      url: "/api/v1/tokens",
      headers: { authorization: `Bearer ${key}` },
    });
    expect(res.statusCode).toBe(200);

    await app.close();
  });

  it("the last usable admin key cannot be revoked while no admin token is set", async () => {
    delete process.env.F0_ADMIN_TOKEN;
    process.env.F0_INTERNAL_SECRET = "i".repeat(24);
    const { app, db } = buildServer({ dbPath: ":memory:" });
    await app.ready();
    const admin = makeKey(db, "admin");
    const del = (id: string, key = admin.key) =>
      app.inject({ method: "DELETE", url: `/api/v1/auth/keys/${id}`, headers: bearer(key) });

    let res = await del(admin.id);
    expect(res.statusCode).toBe(409);
    expect(res.json()).toEqual({
      error: "last_admin_key",
      message:
        "This is the last usable admin key: without it nobody could manage keys. " +
        "Create another admin key first, or set F0_ADMIN_TOKEN, then revoke this one.",
    });

    // Keys of other roles, and an admin key that has expired, do not count.
    const operator = makeKey(db, "operator");
    const expired = makeKey(db, "admin", { expiresAt: new Date(Date.now() - 60_000).toISOString() });
    expect((await del(admin.id)).statusCode).toBe(409);
    expect((await del(operator.id)).statusCode).toBe(200);
    expect((await del(expired.id)).statusCode).toBe(200);
    expect((await del("key_none")).statusCode).toBe(404);

    // With a second admin key either may go, and then the other is the last.
    const second = makeKey(db, "admin");
    expect((await del(admin.id)).statusCode).toBe(200);
    res = await del(second.id, second.key);
    expect(res.statusCode).toBe(409);
    res = await app.inject({ method: "GET", url: "/api/v1/auth/keys", headers: bearer(second.key) });
    expect((res.json() as unknown[]).length).toBe(1);

    await app.close();
  });

  it("with an admin token set, the last admin key can be revoked", async () => {
    process.env.F0_ADMIN_TOKEN = "t".repeat(24);
    delete process.env.F0_INTERNAL_SECRET;
    const { app, db } = buildServer({ dbPath: ":memory:" });
    await app.ready();
    const admin = makeKey(db, "admin");
    const res = await app.inject({ method: "DELETE", url: `/api/v1/auth/keys/${admin.id}`, headers: bearer(admin.key) });
    expect(res.statusCode).toBe(200);
    await app.close();
  });

  it("open mode: the first key must be an admin key; a refused one leaves open mode on", async () => {
    delete process.env.F0_ADMIN_TOKEN;
    delete process.env.F0_INTERNAL_SECRET;
    const { app } = buildServer({ dbPath: ":memory:" });
    await app.ready();

    let res = await app.inject({
      method: "POST",
      url: "/api/v1/auth/keys",
      payload: { label: "reader", role: "viewer" },
    });
    expect(res.statusCode).toBe(400);
    expect(res.json()).toEqual({
      error: "first_key_must_be_admin",
      message: "The first access key must have the admin role, or nobody could manage keys afterwards.",
    });
    // Nothing was created: open mode still lets anyone in.
    res = await app.inject({ method: "GET", url: "/api/v1/auth/keys" });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual([]);

    res = await app.inject({
      method: "POST",
      url: "/api/v1/auth/keys",
      payload: { label: "console", role: "admin" },
    });
    expect(res.statusCode).toBe(201);
    const { key } = res.json() as { key: string };
    // Open mode is over.
    res = await app.inject({ method: "GET", url: "/api/v1/auth/keys" });
    expect(res.statusCode).toBe(401);

    // An authenticated admin creates keys of any role, as before.
    res = await app.inject({
      method: "POST",
      url: "/api/v1/auth/keys",
      payload: { label: "reader", role: "viewer" },
      headers: { authorization: `Bearer ${key}` },
    });
    expect(res.statusCode).toBe(201);

    await app.close();
  });

  it("admin token grants console scope; wrong keys are rejected", async () => {
    process.env.F0_ADMIN_TOKEN = "test-admin-token";
    delete process.env.F0_INTERNAL_SECRET;
    const { app } = buildServer({ dbPath: ":memory:" });
    await app.ready();

    let res = await app.inject({ method: "GET", url: "/api/v1/tokens" });
    expect(res.statusCode).toBe(401);
    res = await app.inject({
      method: "GET",
      url: "/api/v1/tokens",
      headers: { authorization: "Bearer wrong" },
    });
    expect(res.statusCode).toBe(401);
    res = await app.inject({
      method: "GET",
      url: "/api/v1/tokens",
      headers: { authorization: "Bearer test-admin-token" },
    });
    expect(res.statusCode).toBe(200);
    res = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      payload: { key: "test-admin-token" },
    });
    expect(res.statusCode).toBe(204);
    res = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      payload: { key: "nope" },
    });
    expect(res.statusCode).toBe(401);

    await app.close();
  });

  it("internal scope: gateway secret authorizes incident forwarding, console keys do not leak out", async () => {
    process.env.F0_ADMIN_TOKEN = "test-admin-token";
    process.env.F0_INTERNAL_SECRET = "test-internal-secret";
    const { app } = buildServer({ dbPath: ":memory:" });
    await app.ready();

    const incident = {
      tokenId: "nonexistent",
      severity: "low",
      event: { kind: "http" },
    };
    // No credentials: rejected.
    let res = await app.inject({
      method: "POST",
      url: "/api/v1/incidents",
      payload: incident,
    });
    expect(res.statusCode).toBe(401);
    // Internal secret: auth passes (404 = unknown token id, as designed).
    res = await app.inject({
      method: "POST",
      url: "/api/v1/incidents",
      headers: { authorization: "Bearer test-internal-secret" },
      payload: incident,
    });
    expect(res.statusCode).toBe(404);
    // The internal secret must NOT work for console routes.
    res = await app.inject({
      method: "GET",
      url: "/api/v1/tokens",
      headers: { authorization: "Bearer test-internal-secret" },
    });
    expect(res.statusCode).toBe(401);
    // internal-config also accepts the secret (404 = unknown token).
    res = await app.inject({
      method: "GET",
      url: "/api/v1/tokens/nonexistent/internal-config",
      headers: { authorization: "Bearer test-internal-secret" },
    });
    expect(res.statusCode).toBe(404);

    await app.close();
  });

  it("agent enroll/heartbeat stay exempt from console auth", async () => {
    process.env.F0_ADMIN_TOKEN = "test-admin-token";
    delete process.env.F0_INTERNAL_SECRET;
    process.env.F0_ENROLLMENT_TOKEN = "enroll-token";
    const { app } = buildServer({ dbPath: ":memory:" });
    await app.ready();
    try {
      const res = await app.inject({
        method: "POST",
        url: "/api/v1/agent/enroll",
        payload: {
          enrollment_token: "enroll-token",
          hostname: "testhost",
          platform: "linux/amd64",
        },
      });
      expect(res.statusCode).toBe(201);
      const { agent_id, agent_key } = res.json() as {
        agent_id: string;
        agent_key: string;
      };
      const hb = await app.inject({
        method: "POST",
        url: "/api/v1/agent/heartbeat",
        headers: { authorization: `Bearer ${agent_key}` },
        payload: { agent_id },
      });
      expect(hb.statusCode).toBe(200);

      // Agent key + x-agent-id authorizes incident reporting (internal route).
      const inc = await app.inject({
        method: "POST",
        url: "/api/v1/incidents",
        headers: {
          authorization: `Bearer ${agent_key}`,
          "x-agent-id": agent_id,
        },
        payload: {
          tokenId: "nonexistent",
          severity: "high",
          event: { kind: "agent", detail: { sensor: "ssh" } },
        },
      });
      // Auth passed; the token is not one this agent was given.
      expect(inc.statusCode).toBe(422);
      expect(inc.json()).toEqual({ error: "token_not_assigned" });
    } finally {
      delete process.env.F0_ENROLLMENT_TOKEN;
      await app.close();
    }
  });

  it("release download accepts enrollment credentials; release management does not", async () => {
    process.env.F0_ADMIN_TOKEN = "admin-secret";
    process.env.F0_ENROLLMENT_TOKEN = "bootstrap-enroll";
    delete process.env.F0_INTERNAL_SECRET;
    const { app } = buildServer({ dbPath: ":memory:" });
    await app.ready();
    try {
      const dl = (auth?: string) =>
        app.inject({
          method: "GET",
          url: "/api/v1/agent-releases/f0-deception-agent-linux-amd64",
          headers: auth ? { authorization: `Bearer ${auth}` } : {},
        });

      // No credential → 401; junk credential → 401.
      expect((await dl()).statusCode).toBe(401);
      expect((await dl("nonsense")).statusCode).toBe(401);

      // Bootstrap enrollment token passes auth (404 = no binary on disk,
      // which means the auth hook let the request through).
      expect((await dl("bootstrap-enroll")).statusCode).toBe(404);

      // A managed f0et_ token passes too, without recording a use.
      const created = await app.inject({
        method: "POST",
        url: "/api/v1/enrollment-tokens",
        headers: { authorization: "Bearer admin-secret" },
        payload: { label: "dl-test" },
      });
      expect(created.statusCode).toBe(201);
      const { token } = created.json() as { token: string };
      expect((await dl(token)).statusCode).toBe(404);
      const listed = await app.inject({
        method: "GET",
        url: "/api/v1/enrollment-tokens",
        headers: { authorization: "Bearer admin-secret" },
      });
      const row = (listed.json() as { label: string; uses: number }[]).find(
        (t) => t.label === "dl-test",
      );
      expect(row?.uses).toBe(0);

      // Console credentials still work on the download route.
      expect((await dl("admin-secret")).statusCode).toBe(404);

      // Enrollment credentials do NOT reach release management or listing.
      const build = await app.inject({
        method: "POST",
        url: "/api/v1/agent-releases/build",
        headers: { authorization: "Bearer bootstrap-enroll" },
        payload: { version: "v0.0.0" },
      });
      expect(build.statusCode).toBe(401);
      const list = await app.inject({
        method: "GET",
        url: "/api/v1/agent-releases",
        headers: { authorization: `Bearer ${token}` },
      });
      expect(list.statusCode).toBe(401);
    } finally {
      await app.close();
    }
  });
});
