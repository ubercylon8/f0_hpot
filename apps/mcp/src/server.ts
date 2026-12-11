/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/**
 * f0_deception MCP server: management + triage tools for LLM clients.
 *
 * Scope is deliberately limited (no destructive operations beyond token
 * revocation): create/list/get/revoke tokens, list/get incidents, list
 * agents, platform stats.
 *
 * Transport: stdio by default, acting with F0_API_TOKEN. Set F0_MCP_HTTP=1
 * for streamable HTTP on F0_MCP_HOST (default 127.0.0.1) : F0_MCP_PORT
 * (default 8444); there each caller's own bearer key is checked against the
 * API and used for that request, and F0_API_TOKEN is not used.
 */
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createServer } from "./tools.js";
import { startHttp } from "./http.js";

const API_BASE = process.env.F0_API_BASE_URL || "http://127.0.0.1:8443";

async function main(): Promise<void> {
  if (process.env.F0_MCP_HTTP === "1") {
    const host = process.env.F0_MCP_HOST || "127.0.0.1";
    const port = Number(process.env.F0_MCP_PORT || 8444);
    await startHttp({ host, port, apiBase: API_BASE });
    console.log(`f0_deception MCP (streamable HTTP) listening on ${host}:${port}`);
  } else {
    const server = createServer({ apiBase: API_BASE, apiToken: process.env.F0_API_TOKEN ?? "" });
    await server.connect(new StdioServerTransport());
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
