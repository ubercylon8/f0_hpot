/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/**
 * The MCP tool definitions. The API token is a parameter: stdio mode passes
 * F0_API_TOKEN, HTTP mode passes the caller's own key, one server per request.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { breadcrumbListSchema, incidentIdSchema, tokenIdSchema, tokenTypeSchema } from "@f0/deception-shared";

type Api = <T>(path: string, init?: RequestInit) => Promise<T>;

/*
 * Ids come from a model that reads attacker-written incident data, so an id
 * must never choose the API route a tool calls: `x?hard=true` would turn a
 * revoke into a hard delete, `../agents/<id>` a token revoke into an agent
 * retirement. Each id argument is checked against the shared id schema
 * before the handler runs (a refused id is a tool error and no request is
 * made). As a second layer, every value put into a path goes through
 * `pathSegment`, which percent-encodes it and throws on an empty value, `.`
 * and `..`: encoding leaves dots alone, and a URL parser resolves those
 * segments against the path, so encoding alone does not keep a value inside
 * its segment.
 */
export function pathSegment(value: string): string {
  if (value === "" || value === "." || value === "..") {
    throw new Error("refused: a path segment must not be empty, '.' or '..'");
  }
  return encodeURIComponent(value);
}
const seg = pathSegment;

function makeApi(apiBase: string, apiToken: string): Api {
  return async function api<T>(path: string, init?: RequestInit): Promise<T> {
    const res = await fetch(`${apiBase}/api/v1${path}`, {
      ...init,
      redirect: "manual",
      headers: {
        "content-type": "application/json",
        ...(apiToken ? { authorization: `Bearer ${apiToken}` } : {}),
        ...init?.headers,
      },
    });
    if (res.status >= 300 && res.status < 400) throw new Error(`API ${res.status}: redirect not followed`);
    const text = await res.text();
    if (!res.ok) throw new Error(`API ${res.status}: ${text.slice(0, 300)}`);
    return (text ? JSON.parse(text) : {}) as T;
  };
}

export function createServer(opts: { apiBase: string; apiToken: string }): McpServer {
  const s = new McpServer(
    { name: "f0-deception", version: "0.1.0" },
    { instructions:
      "Management and triage tools for the f0_deception canarytoken/deception platform. " +
      "Use create_token to plant canaries, list_incidents/get_incident to triage alerts, " +
      "list_agents for honeypot fleet status, list_breadcrumbs for the decoy credentials planted on hosts " +
      "(read only: planting, retiring and revealing a breadcrumb are the console's alone, and no tool returns its password)." },
  );
  registerTools(s, makeApi(opts.apiBase, opts.apiToken));
  return s;
}

function registerTools(s: McpServer, api: Api): void {
s.tool(
  "create_token",
  "Create a new canarytoken. Returns the artifacts to deploy (URLs, hostnames, or file downloads).",
  {
    // Derived from packages/shared rather than restated here. A
    // hand-written copy had already lost pdf_doc and cloned_website, so
    // neither could be created through MCP while every document promised
    // all 16. packages/tokens-core guards the schema against the registry.
    type: tokenTypeSchema.describe("Token type"),
    memo: z.string().max(500).optional().describe("What this token is for / where it's planted"),
    config: z.record(z.string(), z.unknown()).optional()
      .describe("Type-specific config, e.g. {target_url} for fast_redirect, {cmd_name} for sensitive_cmd"),
  },
  async ({ type, memo, config }) => {
    const out = await api("/tokens", {
      method: "POST",
      body: JSON.stringify({ type, memo, config: config ?? {} }),
    });
    return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
  },
);

s.tool(
  "list_tokens",
  "List all canarytokens with status.",
  {},
  async () => ({
    content: [{ type: "text", text: JSON.stringify(await api("/tokens"), null, 2) }],
  }),
);

s.tool(
  "revoke_token",
  "Revoke a canarytoken (stops alerting; keeps history). Prefer revoking over deleting.",
  { tokenId: tokenIdSchema.describe("Token id") },
  async ({ tokenId }) => ({
    content: [{
      type: "text",
      text: JSON.stringify(await api(`/tokens/${seg(tokenId)}`, { method: "DELETE" })),
    }],
  }),
);

s.tool(
  "list_incidents",
  "List triggered-token incidents, newest first.",
  {
    limit: z.number().int().min(1).max(500).default(50),
    unacknowledged_only: z.boolean().default(false),
  },
  async ({ limit, unacknowledged_only }) => ({
    content: [{
      type: "text",
      text: JSON.stringify(
        await api(`/incidents?limit=${seg(String(limit))}${unacknowledged_only ? "&acknowledged=false" : ""}`),
        null,
        2,
      ),
    }],
  }),
);

s.tool(
  "get_incident_detail",
  "Full evidence for one incident: raw request/DNS data, source IP, geo, notes.",
  { incidentId: incidentIdSchema.describe("Incident id (inc_…)") },
  async ({ incidentId }) => ({
    content: [{
      type: "text",
      text: JSON.stringify(await api(`/incidents/${seg(incidentId)}`), null, 2),
    }],
  }),
);

s.tool(
  "acknowledge_incident",
  "Mark an incident as acknowledged after triage.",
  { incidentId: incidentIdSchema.describe("Incident id (inc_…)") },
  async ({ incidentId }) => ({
    content: [{
      type: "text",
      text: JSON.stringify(await api(`/incidents/${seg(incidentId)}/ack`, { method: "PATCH" })),
    }],
  }),
);

s.tool(
  "list_agents",
  "List enrolled endpoint agents (honeypot hosts) with sensor configs.",
  {},
  async () => ({
    content: [{ type: "text", text: JSON.stringify(await api("/agents"), null, 2) }],
  }),
);

// Read only, and deliberately the only breadcrumb tool: planting, retiring
// and revealing stay in the console, where they are audited under a
// person's role. The answer is parsed with the shared schema, so a field it
// does not name (a password, a file) never reaches the model.
s.tool(
  "list_breadcrumbs",
  "List breadcrumbs (planted decoy credentials) with their state; never their passwords.",
  {
    // The form enrollment makes (apps/api routes/agents.ts).
    agentId: z.string().regex(/^agt_[0-9a-f]{16}$/, "not a valid agent id").optional()
      .describe("Only the breadcrumbs this agent planted (agt_…)"),
  },
  async ({ agentId }) => {
    const answer = await api<unknown>(agentId === undefined ? "/breadcrumbs" : `/breadcrumbs?agent=${seg(agentId)}`);
    return { content: [{ type: "text", text: JSON.stringify(breadcrumbListSchema.parse(answer)) }] };
  },
);

s.tool(
  "get_platform_stats",
  "Summary counts: active tokens, recent incidents, agents online.",
  {},
  async () => {
    const [tokens, incidents, agents] = await Promise.all([
      api<{ status: string }[]>("/tokens"),
      api<{ seenAt: string; acknowledged: boolean }[]>("/incidents?limit=500"),
      api<{ status: string; lastSeenAt: string | null }[]>("/agents"),
    ]);
    const now = Date.now();
    return {
      content: [{
        type: "text",
        text: JSON.stringify({
          active_tokens: tokens.filter((t) => t.status === "active").length,
          total_tokens: tokens.length,
          incidents_24h: incidents.filter((i) => now - Date.parse(i.seenAt) < 86_400_000).length,
          unacknowledged_incidents: incidents.filter((i) => !i.acknowledged).length,
          agents_online: agents.filter(
            (a) =>
              a.status === "online" &&
              a.lastSeenAt !== null &&
              now - Date.parse(a.lastSeenAt) < 180_000,
          ).length,
          total_agents: agents.length,
        }, null, 2),
      }],
    };
  },
);

}

