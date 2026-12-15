/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/**
 * f0_deception MCP server: management + triage tools for LLM clients.
 *
 * Scope is deliberately limited: create, list and tag tokens; list, read
 * and acknowledge incidents and incident groups; read agents, agent groups,
 * breadcrumbs, suppressions, coverage and platform stats. Nothing that
 * reduces detection: no tool revokes or deletes a token, changes a sensor or
 * a suppression, reveals a secret or decides an agent's approval.
 *
 * Transport: stdio by default, acting with F0_API_TOKEN. Set F0_MCP_HTTP=1
 * for streamable HTTP on F0_MCP_HOST (default 127.0.0.1) : F0_MCP_PORT
 * (default 8444); there each caller's own bearer key is checked against the
 * API and used for that request, and F0_API_TOKEN is not used.
 */
import { placeholderSecretRefusal } from "@f0/deception-shared";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createServer } from "./tools.js";
import { listenOptionsFromEnv, startHttp } from "./http.js";

const API_BASE = process.env.F0_API_BASE_URL || "http://127.0.0.1:8443";

async function main(): Promise<void> {
  if (process.env.F0_MCP_HTTP === "1") {
    const { host, port } = listenOptionsFromEnv(process.env);
    await startHttp({ host, port, apiBase: API_BASE });
    console.log(`f0_deception MCP (streamable HTTP) listening on ${host}:${port}`);
  } else {
    // The one credential this transport reads: never a published placeholder.
    const refusal = placeholderSecretRefusal(process.env, ["F0_API_TOKEN"]);
    if (refusal) throw new Error(refusal);
    const server = createServer({ apiBase: API_BASE, apiToken: process.env.F0_API_TOKEN ?? "" });
    await server.connect(new StdioServerTransport());
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
