/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net, { type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import { buildServer } from "./server.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_AGENT_RELEASE_DIR"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
};

const open: FastifyInstance[] = [];
const dirs: string[] = [];

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  while (dirs.length > 0) rmSync(dirs.pop() ?? "", { recursive: true, force: true });
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

/** A server with no credentials configured: open (F0_OPEN_MODE=1) or closed (an admin token). */
async function setup(mode: "open" | "closed", beforeReady?: (app: FastifyInstance) => void) {
  delete process.env.F0_INTERNAL_SECRET;
  if (mode === "open") {
    process.env.F0_OPEN_MODE = "1";
    delete process.env.F0_ADMIN_TOKEN;
  } else {
    delete process.env.F0_OPEN_MODE;
    // Built at run time: the repository is scanned for secret-looking literals.
    process.env.F0_ADMIN_TOKEN = "a".repeat(24);
  }
  const built = buildServer({ dbPath: ":memory:" });
  open.push(built.app);
  beforeReady?.(built.app);
  await built.app.ready();
  return built.app;
}

describe("security headers", () => {
  it.each([
    ["a read", "open", "GET", "/api/v1/tokens", 200],
    ["a refusal", "closed", "GET", "/api/v1/tokens", 401],
    ["an unknown path", "open", "GET", "/api/v1/nope", 404],
    ["a file download", "open", "GET", "/api/v1/agent-releases/f0-deception-agent-none", 404],
    ["a bad file name", "open", "GET", "/api/v1/agent-releases/none", 400],
  ] as const)("%s carries the four headers", async (_n, mode, method, url, status) => {
    const app = await setup(mode);
    const res = await app.inject({ method, url });
    expect(res.statusCode).toBe(status);
    expect(res.headers).toMatchObject(SECURITY_HEADERS);
  });

  it("a validation error carries them", async () => {
    const app = await setup("open");
    const res = await app.inject({ method: "POST", url: "/api/v1/tokens", payload: { type: "no_such_type" } });
    expect(res.statusCode).toBe(400);
    expect(res.headers).toMatchObject(SECURITY_HEADERS);
  });

  it("an oversized body (413) carries them", async () => {
    const app = await setup("open");
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/tokens",
      headers: { "content-type": "application/json" },
      payload: JSON.stringify({ type: "web_bug", memo: "x".repeat(2 * 1024 * 1024) }),
    });
    expect(res.statusCode).toBe(413);
    expect(res.headers).toMatchObject(SECURITY_HEADERS);
  });

  it("the rate limiter's 429 carries them", async () => {
    const app = await setup("closed");
    let res = await app.inject({ method: "POST", url: "/api/v1/auth/login", payload: {} });
    for (let i = 0; i < 10 && res.statusCode !== 429; i++) {
      res = await app.inject({ method: "POST", url: "/api/v1/auth/login", payload: {} });
    }
    expect(res.statusCode).toBe(429);
    expect(res.headers).toMatchObject(SECURITY_HEADERS);
  });

  it("an error thrown before routing carries them", async () => {
    const app = await setup("open", (a) =>
      a.addHook("onRequest", async (req) => {
        if (req.url === "/api/v1/tokens?boom=1") throw new Error("boom");
      }),
    );
    const res = await app.inject({ method: "GET", url: "/api/v1/tokens?boom=1" });
    expect(res.statusCode).toBe(500);
    expect(res.headers).toMatchObject(SECURITY_HEADERS);
  });

  it("a streamed file download carries them", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "f0-headers-test-"));
    dirs.push(dir);
    writeFileSync(path.join(dir, "f0-deception-agent-linux-amd64"), "binary");
    process.env.F0_AGENT_RELEASE_DIR = dir;
    const app = await setup("open");
    const res = await app.inject({ method: "GET", url: "/api/v1/agent-releases/f0-deception-agent-linux-amd64" });
    expect(res.statusCode).toBe(200);
    expect(res.body).toBe("binary");
    expect(res.headers).toMatchObject(SECURITY_HEADERS);
  });

  it("cache-control no-store overrides what a handler set", async () => {
    const app = await setup("open", (a) =>
      a.get("/api/v1/test-cached", { config: { permission: "read" } }, async (_req, reply) => {
        reply.header("cache-control", "public, max-age=3600");
        return { ok: true };
      }),
    );
    const res = await app.inject({ method: "GET", url: "/api/v1/test-cached" });
    expect(res.statusCode).toBe(200);
    expect(res.headers).toMatchObject(SECURITY_HEADERS);
  });

  it("a response Fastify writes without its hooks (a malformed URL) carries them", async () => {
    const app = await setup("open");
    await app.listen({ port: 0, host: "127.0.0.1" });
    const { port } = app.server.address() as AddressInfo;
    const res = await new Promise<http.IncomingMessage>((resolve, reject) => {
      const req = http.get({ host: "127.0.0.1", port, path: "/api/v1/tokens/%zz" }, (r) => {
        r.resume();
        resolve(r);
      });
      req.on("error", reject);
    });
    expect(res.statusCode).toBe(400);
    expect(res.headers).toMatchObject(SECURITY_HEADERS);
  });

  /** Send `bytes` on a raw socket and return everything the server wrote before closing it. */
  async function rawExchange(port: number, bytes: string): Promise<string> {
    return new Promise((resolve, reject) => {
      const s = net.connect({ host: "127.0.0.1", port });
      let out = "";
      s.setEncoding("utf8");
      s.on("data", (c: string) => (out += c));
      s.on("close", () => resolve(out));
      s.on("error", (err: NodeJS.ErrnoException) => (err.code === "ECONNRESET" || err.code === "EPIPE" ? resolve(out) : reject(err)));
      s.write(bytes);
    });
  }

  function parseRaw(raw: string) {
    const [head = "", body = ""] = raw.split("\r\n\r\n");
    const [statusLine = "", ...lines] = head.split("\r\n");
    const headers: Record<string, string> = {};
    for (const line of lines) {
      const i = line.indexOf(":");
      if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
    }
    return { statusLine, headers, body };
  }

  it.each([
    [
      "a request line that is not HTTP",
      () => "NOT-HTTP marker-in-request\r\n\r\n",
      "HTTP/1.1 400 Bad Request",
      '{"error":"Bad Request","message":"Client Error","statusCode":400}',
    ],
    [
      "a header block over the size limit",
      () => `GET /api/v1/tokens HTTP/1.1\r\nHost: api.test\r\nx-marker-in-request: ${"h".repeat(64 * 1024)}\r\n\r\n`,
      "HTTP/1.1 431 Request Header Fields Too Large",
      '{"error":"Request Header Fields Too Large","message":"Exceeded maximum allowed HTTP header size","statusCode":431}',
    ],
  ])("a socket-level client error (%s) carries them", async (_n, request, statusLine, body) => {
    const app = await setup("open");
    await app.listen({ port: 0, host: "127.0.0.1" });
    const { port } = app.server.address() as AddressInfo;
    const res = parseRaw(await rawExchange(port, request()));
    expect(res.statusLine).toBe(statusLine);
    expect(res.headers).toMatchObject({ ...SECURITY_HEADERS, connection: "close", "content-type": "application/json" });
    expect(res.headers["content-length"]).toBe(String(Buffer.byteLength(body)));
    expect(res.body).toBe(body);
    expect(res.body).not.toContain("marker-in-request");
  });
});
