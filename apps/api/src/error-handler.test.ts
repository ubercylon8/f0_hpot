/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { afterEach, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import { buildServer } from "./server.js";

/**
 * A 5xx answer says nothing about what failed: the error's own text (a
 * database's, a library's) goes to the log with the request id, and the
 * caller gets a fixed body carrying that id. A 4xx answer is unchanged.
 */

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

const open: FastifyInstance[] = [];

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const PRIVATE = "SQLITE_CONSTRAINT: UNIQUE constraint failed: api_keys.key_hash at /var/lib/f0/api.db";

/** Thrown values that are not Errors; each must be a 500 with the fixed body. */
const THROWN: Record<string, unknown> = {
  null: null,
  undefined: undefined,
  string: PRIVATE,
  number: 400,
  // Looks like an HTTP error, but is no Error: not trusted for its status or its words.
  object: { statusCode: 400, message: PRIVATE },
  "object-200": { statusCode: 200, message: PRIVATE },
};

interface LogLine {
  level: number;
  reqId?: string;
  msg?: string;
  err?: { message?: string };
}

async function setup(mode: "open" | "closed" = "open") {
  delete process.env.F0_INTERNAL_SECRET;
  if (mode === "open") {
    process.env.F0_OPEN_MODE = "1";
    delete process.env.F0_ADMIN_TOKEN;
  } else {
    delete process.env.F0_OPEN_MODE;
    process.env.F0_ADMIN_TOKEN = "a".repeat(24);
  }
  const built = buildServer({ dbPath: ":memory:" });
  const { app } = built;
  open.push(app);
  const lines: LogLine[] = [];
  // Every request logs through a child of the app's logger.
  app.addHook("onRequest", async (request) => {
    const error = request.log.error.bind(request.log);
    request.log.error = ((obj: unknown, msg?: string) => {
      const o = (typeof obj === "object" && obj !== null ? obj : {}) as { err?: Error; reqId?: string };
      lines.push({
        level: 50,
        ...(o.reqId !== undefined ? { reqId: o.reqId } : {}),
        ...(msg !== undefined ? { msg } : {}),
        ...(o.err ? { err: { message: o.err.message } } : {}),
      });
      return error(obj as object, msg);
    }) as typeof request.log.error;
  });
  app.get("/api/v1/throws-plain", { config: { permission: "read" } }, async () => {
    throw new Error(PRIVATE);
  });
  app.get("/api/v1/throws-503", { config: { permission: "read" } }, async () => {
    throw Object.assign(new Error(PRIVATE), { statusCode: 503 });
  });
  app.get("/api/v1/throws-odd", { config: { permission: "read" } }, async () => {
    throw Object.assign(new Error(PRIVATE), { statusCode: 200 });
  });
  app.get("/api/v1/throws-409", { config: { permission: "read" } }, async (_request, reply) => {
    return reply.conflict("already there");
  });
  // Values that are not an Error, as a library or a careless handler may throw them.
  for (const [name, value] of Object.entries(THROWN)) {
    app.get(`/api/v1/throws-${name}`, { config: { permission: "read" } }, async () => {
      throw value;
    });
  }
  app.log.level = "silent";
  await app.ready();
  return { app, lines };
}

describe("a 5xx answer", () => {
  it("is the fixed body with the request id, and the thrown text is only in the log", async () => {
    const { app, lines } = await setup();
    for (const [url, status] of [
      ["/api/v1/throws-plain", 500],
      ["/api/v1/throws-503", 503],
      ["/api/v1/throws-odd", 500],
    ] as const) {
      lines.length = 0;
      const res = await app.inject({ method: "GET", url });
      expect(res.statusCode, url).toBe(status);
      const body = res.json() as Record<string, unknown>;
      expect(Object.keys(body).sort(), url).toEqual(["error", "message", "requestId"]);
      expect(body["error"]).toBe("internal_error");
      expect(body["message"]).toBe("Internal server error");
      expect(typeof body["requestId"]).toBe("string");
      expect(String(body["requestId"]).length).toBeGreaterThan(0);
      for (const part of ["SQLITE", "constraint", "api_keys", "/var/lib"]) expect(res.body, url).not.toContain(part);
      // One error line, carrying the same id and the real message.
      expect(lines, url).toHaveLength(1);
      expect(lines[0]?.reqId).toBe(body["requestId"]);
      expect(lines[0]?.err?.message).toBe(PRIVATE);
    }
  });

  it("a thrown value that is not an Error is a 500 with the fixed body, and is logged", async () => {
    const { app, lines } = await setup();
    for (const name of Object.keys(THROWN)) {
      const url = `/api/v1/throws-${name}`;
      lines.length = 0;
      const res = await app.inject({ method: "GET", url });
      expect(res.statusCode, url).toBe(500);
      const body = res.json() as Record<string, unknown>;
      expect(body, url).toEqual({ error: "internal_error", message: "Internal server error", requestId: body["requestId"] });
      expect(typeof body["requestId"], url).toBe("string");
      expect(res.body, url).not.toContain("SQLITE");
      expect(res.body, url).not.toContain("TypeError");
      expect(lines, url).toHaveLength(1);
      expect(lines[0]?.reqId, url).toBe(body["requestId"]);
    }
  });

  it("an error thrown by a hook is answered the same way", async () => {
    process.env.F0_OPEN_MODE = "1";
    delete process.env.F0_ADMIN_TOKEN;
    delete process.env.F0_INTERNAL_SECRET;
    const { app } = buildServer({ dbPath: ":memory:" });
    open.push(app);
    app.log.level = "silent";
    app.addHook("onRequest", async (req) => {
      if (req.url === "/api/v1/tokens?boom=1") throw new Error(PRIVATE);
    });
    await app.ready();
    const res = await app.inject({ method: "GET", url: "/api/v1/tokens?boom=1" });
    expect(res.statusCode).toBe(500);
    expect(res.json()).toMatchObject({ error: "internal_error", message: "Internal server error" });
    expect(res.body).not.toContain("SQLITE");
  });
});

describe("a 4xx answer keeps its shape and words", () => {
  it("a handler's own refusal", async () => {
    const { app, lines } = await setup();
    const res = await app.inject({ method: "GET", url: "/api/v1/throws-409" });
    expect(res.statusCode).toBe(409);
    expect(res.json()).toEqual({ statusCode: 409, error: "Conflict", message: "already there" });
    expect(lines).toHaveLength(0);
  });

  it("a validation error, an unknown route, a bad JSON body and a body too large", async () => {
    const { app } = await setup();
    const invalid = await app.inject({ method: "POST", url: "/api/v1/tokens", payload: { type: "no_such_type" } });
    expect(invalid.statusCode).toBe(400);
    expect(invalid.json()).toMatchObject({ statusCode: 400, error: "Bad Request" });
    expect(typeof (invalid.json() as { message: unknown }).message).toBe("string");

    const missing = await app.inject({ method: "GET", url: "/api/v1/nope" });
    expect(missing.statusCode).toBe(404);
    expect(missing.json()).toEqual({
      message: "Route GET:/api/v1/nope not found",
      error: "Not Found",
      statusCode: 404,
    });

    const badJson = await app.inject({
      method: "POST",
      url: "/api/v1/tokens",
      headers: { "content-type": "application/json" },
      payload: "{not json",
    });
    expect(badJson.statusCode).toBe(400);
    expect(badJson.json()).toMatchObject({ statusCode: 400, code: "FST_ERR_CTP_INVALID_JSON_BODY", error: "Bad Request" });

    const large = await app.inject({
      method: "POST",
      url: "/api/v1/tokens",
      headers: { "content-type": "application/json" },
      payload: JSON.stringify({ type: "web_bug", memo: "x".repeat(2 * 1024 * 1024) }),
    });
    expect(large.statusCode).toBe(413);
    expect(large.json()).toEqual({
      statusCode: 413,
      code: "FST_ERR_CTP_BODY_TOO_LARGE",
      error: "Payload Too Large",
      message: "Request body is too large",
    });
  });

  it("the rate limiter's 429, with its headers", async () => {
    const { app } = await setup("closed");
    let res = await app.inject({ method: "POST", url: "/api/v1/auth/login", payload: {} });
    for (let i = 0; i < 10 && res.statusCode !== 429; i++) {
      res = await app.inject({ method: "POST", url: "/api/v1/auth/login", payload: {} });
    }
    expect(res.statusCode).toBe(429);
    expect(res.json()).toMatchObject({ statusCode: 429, error: "Too Many Requests" });
    expect((res.json() as { message: string }).message).toMatch(/^Rate limit exceeded/);
    expect(res.headers["retry-after"]).toBeDefined();
    expect(res.headers["x-ratelimit-limit"]).toBeDefined();
    expect(res.headers["x-ratelimit-remaining"]).toBe("0");
  });

  it("a refusal for want of a credential or a permission", async () => {
    const { app } = await setup("closed");
    const res = await app.inject({ method: "GET", url: "/api/v1/tokens" });
    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual({ statusCode: 401, error: "Unauthorized", message: "authentication required" });
  });
});
