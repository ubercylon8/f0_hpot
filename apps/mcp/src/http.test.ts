/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { MAX_BODY_BYTES, startHttp } from "./http.js";

const KEY = `k${randomBytes(24).toString("hex")}`;
const OTHER = `o${randomBytes(24).toString("hex")}`;

let stub: http.Server;
let apiBase: string;
let seen: string[];
let writeStatus: number;
const open: http.Server[] = [];

const incident = {
  id: "inc1",
  tokenId: "tok1",
  seenAt: new Date().toISOString(),
  acknowledged: false,
  event: { captured: { username: "alice", password_present: true } },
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
    if (req.method === "GET" && req.url?.startsWith("/api/v1/incidents/inc1")) return json(200, incident);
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
    const out = await callTool(url, KEY, "get_incident_detail", { incidentId: "inc1" });
    expect(JSON.parse(out.text)).toEqual(incident);
    expect(out.text).not.toMatch(/"password"/);
  });

  it("the role of the key applies", async () => {
    writeStatus = 403;
    const { url } = await start();
    const out = await callTool(url, KEY, "acknowledge_incident", { incidentId: "inc1" });
    expect(out.isError).toBe(true);
    expect(out.text).toContain("403");
    expect(out.text).not.toContain(KEY);
  });
});
