/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { MAX_BODY_BYTES, listenOptionsFromEnv, startHttp } from "./http.js";

const KEY = `k${randomBytes(24).toString("hex")}`;
const OTHER = `o${randomBytes(24).toString("hex")}`;

let stub: http.Server;
let apiBase: string;
let seen: string[];
let writeStatus: number;
const open: http.Server[] = [];

// An incident as GET /incidents/:id answers it (incidentDetailSchema).
const incident = {
  id: "inc_1",
  tokenId: "tok1",
  tokenType: "web_bug",
  severity: "medium",
  seenAt: new Date().toISOString(),
  acknowledged: false,
  event: { captured: { username: "alice", password_present: true } },
  receivedAt: null,
  sourceIp: null,
  geo: null,
  notes: null,
  throttled: false,
  alerts: [],
};

beforeEach(async () => {
  seen = [];
  writeStatus = 200;
  stub = http.createServer((req, res) => {
    const auth = req.headers.authorization ?? "";
    seen.push(auth);
    const json = (code: number, body: unknown) => {
      res.writeHead(code, { "content-type": "application/json" }).end(JSON.stringify(body));
    };
    if (req.url === "/api/v1/auth/me") {
      return auth === `Bearer ${KEY}` ? json(200, { kind: "key", role: "viewer" }) : json(401, { error: "no" });
    }
    if (auth !== `Bearer ${KEY}`) return json(401, {});
    if (req.method === "GET" && req.url === "/api/v1/tokens") return json(200, []);
    if (req.method === "GET" && req.url?.startsWith("/api/v1/incidents/inc_1")) return json(200, incident);
    if (req.method === "PATCH") return json(writeStatus, { error: "forbidden", permission: "incidents:triage" });
    json(404, {});
  });
  await new Promise<void>((r) => stub.listen(0, "127.0.0.1", r));
  apiBase = `http://127.0.0.1:${(stub.address() as AddressInfo).port}`;
});

afterEach(async () => {
  for (const s of open.splice(0)) s.close();
  stub.close();
  stub.closeAllConnections();
});

async function start(base = apiBase): Promise<{ s: http.Server; url: string }> {
  const s = await startHttp({ host: "127.0.0.1", port: 0, apiBase: base });
  open.push(s);
  return { s, url: `http://127.0.0.1:${(s.address() as AddressInfo).port}/` };
}

const accept = { "content-type": "application/json", accept: "application/json, text/event-stream" };

function rpc(url: string, key: string | null, body: unknown): Promise<Response> {
  return fetch(url, {
    method: "POST",
    headers: { ...accept, ...(key ? { authorization: `Bearer ${key}` } : {}) },
    body: JSON.stringify(body),
  });
}

async function callTool(url: string, key: string, name: string, args: object): Promise<{ isError?: boolean; text: string }> {
  const res = await rpc(url, key, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } });
  const raw = await res.text();
  const data = raw.split("\n").find((l) => l.startsWith("data:"))?.slice(5) ?? raw;
  const r = (JSON.parse(data) as { result: { isError?: boolean; content: { text: string }[] } }).result;
  return { isError: r.isError, text: r.content.map((c) => c.text).join("") };
}

/** Raw request so the body framing is under test control. */
function raw(url: string, headers: Record<string, string>, write: (r: http.ClientRequest) => void): Promise<number | "reset"> {
  return new Promise((resolve) => {
    const r = http.request(url, { method: "POST", headers }, (res) => {
      res.resume();
      resolve(res.statusCode ?? 0);
    });
    r.on("error", () => resolve("reset"));
    write(r);
  });
}

describe("MCP over HTTP", () => {
  it("binds loopback unless told otherwise", async () => {
    const { s } = await start();
    expect((s.address() as AddressInfo).address).toBe("127.0.0.1");
  });

  it("refuses a request with no bearer before reading the body", async () => {
    const { url } = await start();
    const res = await rpc(url, null, { jsonrpc: "2.0", id: 1, method: "tools/list" });
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toBe("Bearer");
    expect(seen).toEqual([]);
    // Headers only, body never sent: the answer still arrives.
    const status = await raw(url, { "content-length": "100" }, (r) => r.flushHeaders());
    expect(status).toBe(401);
  });

  it("refuses a key the API does not accept", async () => {
    const { url } = await start();
    const res = await rpc(url, OTHER, { jsonrpc: "2.0", id: 1, method: "tools/list" });
    expect(res.status).toBe(401);
    expect(await res.text()).not.toContain(OTHER);
  });

  it("answers 503 when the API cannot be reached", async () => {
    const dead = http.createServer();
    await new Promise<void>((r) => dead.listen(0, "127.0.0.1", r));
    const port = (dead.address() as AddressInfo).port;
    await new Promise((r) => dead.close(r));
    const { url } = await start(`http://127.0.0.1:${port}`);
    const res = await rpc(url, KEY, { jsonrpc: "2.0", id: 1, method: "tools/list" });
    expect(res.status).toBe(503);
  });

  it("refuses a body over 1 MiB", async () => {
    const { url } = await start();
    const auth = { authorization: `Bearer ${KEY}`, ...accept };
    const declared = await raw(url, { ...auth, "content-length": String(MAX_BODY_BYTES + 1) }, (r) => r.write("{"));
    expect(declared).toBe(413);
    // No content-length, chunked, passing the limit.
    const chunked = await raw(url, auth, (r) => {
      const piece = Buffer.alloc(64 * 1024, 0x20);
      for (let i = 0; i < 17; i++) r.write(piece);
      r.end();
    });
    expect(chunked === 413 || chunked === "reset").toBe(true);
    expect(seen).toEqual([]);
  });

  it("calls the API with the caller's key, never its own", async () => {
    const own = "t".repeat(30);
    process.env.F0_API_TOKEN = own;
    try {
      const { url } = await start();
      const out = await callTool(url, KEY, "list_tokens", {});
      expect(out.isError).toBeFalsy();
      expect(seen.length).toBeGreaterThan(1);
      expect(seen.every((h) => h === `Bearer ${KEY}`)).toBe(true);
    } finally {
      delete process.env.F0_API_TOKEN;
    }
  });

  it("a tool result is what the API returned for that key", async () => {
    const { url } = await start();
    const out = await callTool(url, KEY, "get_incident_detail", { incidentId: "inc_1" });
    expect(JSON.parse(out.text)).toEqual(incident);
    expect(out.text).not.toMatch(/"password"/);
  });

  it("the role of the key applies", async () => {
    writeStatus = 403;
    const { url } = await start();
    const out = await callTool(url, KEY, "acknowledge_incident", { incidentId: "inc_1" });
    expect(out.isError).toBe(true);
    expect(out.text).toContain("403");
    expect(out.text).not.toContain(KEY);
  });

  it("answers 405 and closes for a method other than POST", async () => {
    const { url } = await start();
    const res = await fetch(url, { method: "GET", headers: { authorization: `Bearer ${KEY}` } });
    expect(res.status).toBe(405);
    expect(res.headers.get("connection")).toBe("close");
  });

  it("logs one line when the API is unreachable, without the key", async () => {
    const dead = http.createServer();
    await new Promise<void>((r) => dead.listen(0, "127.0.0.1", r));
    const port = (dead.address() as AddressInfo).port;
    await new Promise((r) => dead.close(r));
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const { url } = await start(`http://127.0.0.1:${port}`);
      expect((await rpc(url, KEY, { jsonrpc: "2.0", id: 1, method: "tools/list" })).status).toBe(503);
      expect(err).toHaveBeenCalledTimes(1);
      expect(String(err.mock.calls[0]?.[0])).not.toContain(KEY);
    } finally {
      err.mockRestore();
    }
  });

  it("logs one line when the API answers 500, without the key", async () => {
    const broken = http.createServer((_q, res) => res.writeHead(500).end("boom"));
    await new Promise<void>((r) => broken.listen(0, "127.0.0.1", r));
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const { url } = await start(`http://127.0.0.1:${(broken.address() as AddressInfo).port}`);
      expect((await rpc(url, KEY, { jsonrpc: "2.0", id: 1, method: "tools/list" })).status).toBe(503);
      expect(err).toHaveBeenCalledTimes(1);
      const line = String(err.mock.calls[0]?.[0]);
      expect(line).toContain("500");
      expect(line).not.toContain(KEY);
    } finally {
      err.mockRestore();
      broken.close();
    }
  });

  describe("redirects", () => {
    let target: http.Server;
    let targetHits: number;
    let redirecting: http.Server;
    beforeEach(async () => {
      targetHits = 0;
      target = http.createServer((_q, res) => {
        targetHits++;
        res.writeHead(200, { "content-type": "application/json" }).end("{}");
      });
      await new Promise<void>((r) => target.listen(0, "127.0.0.1", r));
      const to = `http://127.0.0.1:${(target.address() as AddressInfo).port}/api/v1/auth/me`;
      redirecting = http.createServer((_q, res) => res.writeHead(302, { location: to }).end());
      await new Promise<void>((r) => redirecting.listen(0, "127.0.0.1", r));
    });
    afterEach(() => {
      target.close();
      redirecting.close();
    });

    it("does not follow a redirect from the auth check", async () => {
      const err = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const { url } = await start(`http://127.0.0.1:${(redirecting.address() as AddressInfo).port}`);
        expect((await rpc(url, KEY, { jsonrpc: "2.0", id: 1, method: "tools/list" })).status).toBe(503);
        expect(targetHits).toBe(0);
      } finally {
        err.mockRestore();
      }
    });

    it("does not follow a redirect from a tool's API call", async () => {
      // Accepts the key at /auth/me, redirects everything else.
      const mixed = http.createServer((q, res) => {
        if (q.url === "/api/v1/auth/me") return void res.writeHead(200, { "content-type": "application/json" }).end("{}");
        const to = `http://127.0.0.1:${(target.address() as AddressInfo).port}/x`;
        res.writeHead(302, { location: to }).end();
      });
      await new Promise<void>((r) => mixed.listen(0, "127.0.0.1", r));
      try {
        const { url } = await start(`http://127.0.0.1:${(mixed.address() as AddressInfo).port}`);
        const out = await callTool(url, KEY, "list_tokens", {});
        expect(out.isError).toBe(true);
        expect(out.text).toContain("302");
        expect(targetHits).toBe(0);
      } finally {
        mixed.close();
      }
    });
  });

  it("keeps two concurrent callers apart", async () => {
    // Accept both keys; record (path, bearer) per call.
    const calls: { url: string; auth: string }[] = [];
    const both = http.createServer((q, res) => {
      calls.push({ url: q.url ?? "", auth: q.headers.authorization ?? "" });
      const body =
        q.url === "/api/v1/auth/me"
          ? "{}"
          : (q.url ?? "").startsWith("/api/v1/tokens?")
            ? JSON.stringify({ tokens: [], nextCursor: null, total: 0 })
            : "[]";
      res.writeHead(200, { "content-type": "application/json" }).end(body);
    });
    await new Promise<void>((r) => both.listen(0, "127.0.0.1", r));
    try {
      const { url } = await start(`http://127.0.0.1:${(both.address() as AddressInfo).port}`);
      const keys = [KEY, OTHER];
      const outs = await Promise.all(
        Array.from({ length: 20 }, (_, i) => callTool(url, keys[i % 2] as string, "get_platform_stats", {})),
      );
      expect(outs.every((o) => !o.isError)).toBe(true);
      const per = (k: string) => calls.filter((c) => c.auth === `Bearer ${k}`).length;
      expect(per(KEY)).toBe(per(OTHER));
      expect(per(KEY) + per(OTHER)).toBe(calls.length);
      // The auth check, the two token counts, the incidents and the agents.
      expect(calls.length).toBe(20 * 5);
    } finally {
      both.close();
    }
  });
});

describe("listenOptionsFromEnv", () => {
  it("defaults to loopback and 8444 when unset or empty", () => {
    expect(listenOptionsFromEnv({})).toEqual({ host: "127.0.0.1", port: 8444 });
    expect(listenOptionsFromEnv({ F0_MCP_HOST: "", F0_MCP_PORT: "" })).toEqual({ host: "127.0.0.1", port: 8444 });
  });
  it("uses set values", () => {
    expect(listenOptionsFromEnv({ F0_MCP_HOST: "192.0.2.7", F0_MCP_PORT: "9000" })).toEqual({ host: "192.0.2.7", port: 9000 });
  });
});
