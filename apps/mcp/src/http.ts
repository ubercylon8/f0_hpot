/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/**
 * MCP over streamable HTTP. The caller's own access key is checked against
 * the API and used for every API call of that request; F0_API_TOKEN is never
 * used here, so the caller's role limits what the tools can do. Nothing is
 * shared between requests: each gets its own server and transport, and the
 * key lives only in that request's closure.
 */
import http from "node:http";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { createServer } from "./tools.js";

export const MAX_BODY_BYTES = 1_048_576;
export const REQUEST_TIMEOUT_MS = 30_000;
export const HEADERS_TIMEOUT_MS = 10_000;
export const MAX_CONNECTIONS = 64;
const AUTH_CHECK_TIMEOUT_MS = 10_000;
const BEARER = /^Bearer[ \t]+(\S+)$/i;

/** Bind address and port from the environment; empty counts as unset. */
export function listenOptionsFromEnv(env: NodeJS.ProcessEnv): { host: string; port: number } {
  return { host: env.F0_MCP_HOST || "127.0.0.1", port: Number(env.F0_MCP_PORT || 8444) };
}

/** One line per failure; names, messages and statuses only, never the key or a body. */
function logFailure(what: string, detail: string): void {
  console.error(`f0 mcp: ${what}: ${detail}`);
}

function bearerOf(req: http.IncomingMessage): string | null {
  const h = req.headers.authorization;
  const m = typeof h === "string" ? BEARER.exec(h) : null;
  return m?.[1] ?? null;
}

function refuse(res: http.ServerResponse, status: number, headers: Record<string, string> = {}): void {
  res.writeHead(status, { "content-length": "0", ...headers }).end();
}

function tooLarge(req: http.IncomingMessage, res: http.ServerResponse): void {
  const socket = req.socket ?? res.socket;
  res.writeHead(413, { "content-length": "0", connection: "close" });
  res.end(() => socket?.destroy());
}

/** Reads the body, counting bytes as they arrive; null when it exceeds the cap. */
async function readBody(req: http.IncomingMessage): Promise<Buffer | null> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = chunk as Buffer;
    size += buf.length;
    if (size > MAX_BODY_BYTES) return null;
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

/** The API's verdict on the key: 200 accepted, 401 refused, 503 anything else. */
async function checkKey(apiBase: string, key: string): Promise<200 | 401 | 503> {
  try {
    const res = await fetch(`${apiBase}/api/v1/auth/me`, {
      headers: { authorization: `Bearer ${key}` },
      redirect: "manual",
      signal: AbortSignal.timeout(AUTH_CHECK_TIMEOUT_MS),
    });
    await res.body?.cancel();
    if (res.status === 200) return 200;
    if (res.status === 401 || res.status === 403) return 401;
    logFailure("auth check", `API answered ${res.status}`);
    return 503;
  } catch (err) {
    const e = err instanceof Error ? err : new Error("unknown");
    const cause = e.cause instanceof Error ? ` (${e.cause.name}: ${e.cause.message})` : "";
    logFailure("auth check", `${e.name}: ${e.message}${cause}`);
    return 503;
  }
}

export function startHttp(opts: { host: string; port: number; apiBase: string }): Promise<http.Server> {
  const { apiBase } = opts;
  const server = http.createServer((req, res) => {
    handle(req, res, apiBase).catch((err) => {
      logFailure("request", err instanceof Error ? `${err.name}: ${err.message}` : "unknown error");
      if (!res.headersSent) refuse(res, 500);
      else res.destroy();
    });
  });
  server.requestTimeout = REQUEST_TIMEOUT_MS;
  server.headersTimeout = HEADERS_TIMEOUT_MS;
  server.maxConnections = MAX_CONNECTIONS;
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.port, opts.host, () => {
      server.off("error", reject);
      resolve(server);
    });
  });
}

async function handle(req: http.IncomingMessage, res: http.ServerResponse, apiBase: string): Promise<void> {
  const key = bearerOf(req);
  if (key === null) return refuse(res, 401, { "www-authenticate": "Bearer", connection: "close" });
  if (req.method !== "POST") return refuse(res, 405, { allow: "POST", connection: "close" });

  const declared = Number(req.headers["content-length"] ?? 0);
  if (declared > MAX_BODY_BYTES) return tooLarge(req, res);
  const raw = await readBody(req);
  if (raw === null) return tooLarge(req, res);

  const verdict = await checkKey(apiBase, key);
  if (verdict === 401) return refuse(res, 401, { "www-authenticate": "Bearer" });
  if (verdict === 503) return refuse(res, 503);

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.toString("utf8"));
  } catch {
    return refuse(res, 400);
  }
  // Stateless: a fresh server and transport per request, bound to this key.
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => {
    void transport.close();
  });
  await createServer({ apiBase, apiToken: key }).connect(transport);
  await transport.handleRequest(req, res, parsed);
}
