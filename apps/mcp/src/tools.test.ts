/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import http from "node:http";
import type { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createServer, pathSegment } from "./tools.js";

/**
 * Ids in tool arguments come from a model that reads attacker-written
 * incident data, so an id must never be able to change which API route a
 * tool calls. Every request the tools make reaches this stub and is recorded.
 */
let stub: http.Server;
let apiBase: string;
let requests: { method: string; url: string }[];
/** What the stub answers every request with, and the headers it adds. */
let answer: string;
let answerHeaders: Record<string, string>;
/** When set, what the stub answers a request for this URL with (else `answer`). */
let answerFor: ((url: string) => string | undefined) | null;

beforeEach(async () => {
  requests = [];
  answer = "{}";
  answerHeaders = {};
  answerFor = null;
  stub = http.createServer((req, res) => {
    requests.push({ method: req.method ?? "", url: req.url ?? "" });
    res.writeHead(200, { "content-type": "application/json", ...answerHeaders }).end(answerFor?.(req.url ?? "") ?? answer);
  });
  await new Promise<void>((r) => stub.listen(0, "127.0.0.1", r));
  apiBase = `http://127.0.0.1:${(stub.address() as AddressInfo).port}`;
});

afterEach(() => {
  stub.close();
  stub.closeAllConnections();
});

async function call(name: string, args: Record<string, unknown>): Promise<{ isError: boolean; text: string }> {
  const server = createServer({ apiBase, apiToken: "test-key" });
  const client = new Client({ name: "test", version: "0" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(b)]);
  try {
    const r = (await client.callTool({ name, arguments: args })) as {
      isError?: boolean;
      content: { type: string; text?: string }[];
    };
    return { isError: r.isError === true, text: r.content.map((c) => c.text ?? "").join("") };
  } finally {
    await client.close();
    await server.close();
  }
}

const HOSTILE = [
  "x?hard=true",
  "../agents/agt_x",
  "a/b",
  "a%2fb",
  "a#b",
  "",
  "a".repeat(5000),
];

const TOOLS = [
  { name: "revoke_token", arg: "tokenId", valid: "abcdefabcdef", upper: "Abcdefabcdef", method: "DELETE", path: "/api/v1/tokens/abcdefabcdef" },
  { name: "get_incident_detail", arg: "incidentId", valid: "inc_abc123", upper: "inc_Abc123", method: "GET", path: "/api/v1/incidents/inc_abc123" },
  { name: "acknowledge_incident", arg: "incidentId", valid: "inc_abc123", upper: "INC_abc123", method: "PATCH", path: "/api/v1/incidents/inc_abc123/ack" },
] as const;

describe("ids in tool arguments", () => {
  for (const tool of TOOLS) {
    describe(tool.name, () => {
      for (const id of [...HOSTILE, tool.upper]) {
        it(`refuses ${JSON.stringify(id.length > 40 ? `${id.slice(0, 10)}… (${id.length} chars)` : id)} without calling the API`, async () => {
          const out = await call(tool.name, { [tool.arg]: id });
          expect(out.isError).toBe(true);
          expect(requests).toEqual([]);
        });
      }

      it("calls exactly the expected route for a valid id", async () => {
        const out = await call(tool.name, { [tool.arg]: tool.valid });
        expect(out.isError).toBe(false);
        expect(requests).toEqual([{ method: tool.method, url: tool.path }]);
      });
    });
  }

  it("says the id is not valid", async () => {
    const out = await call("revoke_token", { tokenId: "x?hard=true" });
    expect(out.text).toMatch(/not a valid token id/);
    const inc = await call("acknowledge_incident", { incidentId: "../agents/agt_x" });
    expect(inc.text).toMatch(/not a valid incident id/);
  });
});

describe("list_breadcrumbs", () => {
  const AGENT = "agt_0123456789abcdef";
  const at = "2026-12-12T10:00:00.000Z";
  // A breadcrumb as the API lists it, plus what a list must never carry:
  // were the API ever to send a password or a file, the tool drops it.
  const row = {
    id: "brc_abc123",
    agentId: AGENT,
    hostname: "ws01",
    kind: "credentials_note",
    path: "/home/alice/notes/access.txt",
    tokenId: "abcdefabcdef",
    tokenStatus: "active",
    username: "svc_backup",
    target: { agentId: "agt_fedcba9876543210", hostname: "srv02", tokenId: "ghjkmnpqrstu", kind: "ssh", host: "srv02", port: 2222, present: true },
    cloud: null,
    state: "planted",
    stateError: null,
    stateAt: at,
    plantedAt: at,
    retiredAt: null,
    lastAccessAt: null,
  };
  const leaked = { ...row, password: "x", content: "the whole file", passwordHmac: "h", seed: "s" };

  it("list_breadcrumbs calls GET /api/v1/breadcrumbs and passes no field the schema does not name", async () => {
    answer = JSON.stringify([leaked]);
    answerHeaders = { "x-total-count": "1" };
    const out = await call("list_breadcrumbs", {});
    expect(out.isError).toBe(false);
    expect(requests).toEqual([{ method: "GET", url: "/api/v1/breadcrumbs" }]);
    expect(JSON.parse(out.text)).toEqual({ breadcrumbs: [row], total: 1, cut: false });
    for (const word of ["password", "content", "the whole file", "passwordHmac", "seed"]) expect(out.text).not.toContain(word);
  });

  it("asks for one agent's breadcrumbs with its id", async () => {
    answer = "[]";
    answerHeaders = { "x-total-count": "0" };
    const out = await call("list_breadcrumbs", { agentId: AGENT });
    expect(out.isError).toBe(false);
    expect(requests).toEqual([{ method: "GET", url: `/api/v1/breadcrumbs?agent=${AGENT}` }]);
    expect(JSON.parse(out.text)).toEqual({ breadcrumbs: [], total: 0, cut: false });
  });

  it("filters by state, one or several, with the agent", async () => {
    answer = "[]";
    answerHeaders = { "x-total-count": "0" };
    await call("list_breadcrumbs", { state: ["orphaned", "abandoned"] });
    await call("list_breadcrumbs", { agentId: AGENT, state: ["retire_refused"] });
    expect(requests).toEqual([
      { method: "GET", url: "/api/v1/breadcrumbs?state=orphaned%2Cabandoned" },
      { method: "GET", url: `/api/v1/breadcrumbs?agent=${AGENT}&state=retire_refused` },
    ]);
    for (const state of [["gone"], [], ["planted&agent=x"], "planted"]) {
      requests = [];
      const out = await call("list_breadcrumbs", { state });
      expect(out.isError, JSON.stringify(state)).toBe(true);
      expect(requests).toEqual([]);
    }
  });

  it("says when the list was cut, and how many there are", async () => {
    answer = JSON.stringify([row, row]);
    answerHeaders = { "x-total-count": "567" };
    const out = await call("list_breadcrumbs", {});
    expect(out.isError).toBe(false);
    const parsed = JSON.parse(out.text) as { breadcrumbs: unknown[]; total: number; cut: boolean; note?: string };
    expect(parsed).toMatchObject({ total: 567, cut: true });
    expect(parsed.breadcrumbs).toHaveLength(2);
    expect(parsed.note).toMatch(/2 of 567, newest first.*state or agentId/);
  });

  it("an API that does not say how many there are is reported, not guessed", async () => {
    answer = JSON.stringify([row]);
    const out = await call("list_breadcrumbs", {});
    expect(JSON.parse(out.text)).toMatchObject({ breadcrumbs: [row], total: null, cut: null });
  });

  it("list_breadcrumbs keeps a hostile agent id out of the path", async () => {
    for (const agentId of [...HOSTILE, "agt_0123456789ABCDEF", "agt_0123456789abcdef&agent=x", `${AGENT}/../tokens`]) {
      requests = [];
      const out = await call("list_breadcrumbs", { agentId });
      expect(out.isError, agentId.slice(0, 40)).toBe(true);
      expect(requests).toEqual([]);
    }
  });

  it("an answer that is not a list of breadcrumbs is an error, not passed on", async () => {
    answer = JSON.stringify([{ password: "x" }]);
    const out = await call("list_breadcrumbs", {});
    expect(out.isError).toBe(true);
    expect(out.text).not.toContain('"x"');
  });

  it("list_breadcrumbs parses a cloud row", async () => {
    // A cloud breadcrumb (aws_profile): no honeypot, its cloud token's status and key id; never its key's secret.
    const cloudRow = {
      ...row,
      id: "brc_cloud1",
      kind: "aws_profile",
      path: "/home/alice/.aws/credentials",
      username: "reports",
      target: null,
      cloud: { tokenId: "ghjkmnpqrstu", provider: "aws", status: "missing", armed: false, keyId: null },
    };
    answer = JSON.stringify([{ ...cloudRow, cloud: { ...cloudRow.cloud, keySecret: "e2e-key-secret", ingestSecret: "e2e-ingest" } }]);
    answerHeaders = { "x-total-count": "1" };
    const out = await call("list_breadcrumbs", {});
    expect(out.isError).toBe(false);
    expect(JSON.parse(out.text)).toEqual({ breadcrumbs: [cloudRow], total: 1, cut: false });
    for (const word of ["e2e-key-secret", "e2e-ingest", "keySecret", "ingestSecret"]) expect(out.text).not.toContain(word);
  });

  it("there is no tool to plant, retire or reveal a breadcrumb", async () => {
    const server = createServer({ apiBase, apiToken: "test-key" });
    const client = new Client({ name: "test", version: "0" });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(a), client.connect(b)]);
    try {
      const names = (await client.listTools()).tools.map((t) => t.name);
      expect(names).toContain("list_breadcrumbs");
      expect(names.filter((n) => /breadcrumb/.test(n))).toEqual(["list_breadcrumbs"]);
    } finally {
      await client.close();
      await server.close();
    }
  });
});

describe("pathSegment", () => {
  it.each([".", "..", ""])("refuses %j before any request", (value) => {
    expect(() => pathSegment(value)).toThrow(/must not be empty, '\.' or '\.\.'/);
  });

  it("percent-encodes everything else, dots inside a value included", () => {
    expect(pathSegment("a/b?c#d")).toBe("a%2Fb%3Fc%23d");
    expect(pathSegment("...")).toBe("...");
    expect(pathSegment("inc_abc123")).toBe("inc_abc123");
  });
});

describe("cloud decoys", () => {
  const status = { provider: "aws", state: "armed", keyId: "AKIAIOSFODNN7EXAMPLE", armedAt: "2026-12-12T10:00:00.000Z", breadcrumbId: null };
  const tokenRow = { id: "abcdefabcdef", type: "aws_keys", memo: null, status: "active", config: {}, createdAt: "2026-12-12T10:00:00.000Z", hitCount: 0 };

  it("list_tokens gives a cloud token's status only, and null for another type", async () => {
    answer = JSON.stringify([
      { ...tokenRow, cloud: { ...status, keySecret: "e2e-key-secret", ingestSecret: "e2e-ingest" } },
      { ...tokenRow, id: "ghjkmnpqrstu", type: "web_bug", cloud: null },
      { ...tokenRow, id: "mnpqrstuvwxy", type: "azure_config", cloud: "not a status" },
    ]);
    const out = await call("list_tokens", {});
    expect(out.isError).toBe(false);
    const rows = JSON.parse(out.text) as { id: string; cloud: unknown }[];
    expect(rows.map((r) => r.cloud)).toEqual([status, null, null]);
    for (const word of ["e2e-key-secret", "e2e-ingest", "keySecret", "ingestSecret"]) expect(out.text).not.toContain(word);
  });

  it("create_token's answer gives a cloud decoy's status only: a key, a secret or a module in it does not come out", async () => {
    answer = JSON.stringify({
      ...tokenRow,
      cloud: { ...status, keySecret: "e2e-key-secret", ingestSecret: "e2e-ingest", module: "resource \"aws_iam_user\" {}" },
    });
    const out = await call("create_token", { type: "aws_keys", memo: "e2e" });
    expect(out.isError).toBe(false);
    expect(JSON.parse(out.text)).toEqual({ ...tokenRow, cloud: status });
    for (const word of ["e2e-key-secret", "e2e-ingest", "aws_iam_user", "keySecret", "ingestSecret", "module"]) expect(out.text).not.toContain(word);
  });

  it("the server instructions say a probe's cloud fields are claimed, and a matched key_used was presented with the ingest secret, not proved the provider's", async () => {
    const server = createServer({ apiBase, apiToken: "test-key" });
    const client = new Client({ name: "test", version: "0" });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(a), client.connect(b)]);
    try {
      const text = client.getInstructions() ?? "";
      expect(text).toContain("a probe's detail.cloud fields are what the sender claims");
      expect(text).toContain(
        "only event: key_used with secret: matched on a cloud token (aws_keys, azure_config) was presented with the token's ingest secret: " +
          "the provider's event, or a forgery by whoever holds that secret",
      );
      expect(text).not.toContain("provider's own event");
    } finally {
      await client.close();
      await server.close();
    }
  });

  it("the server instructions say what an ad_account hit means and that the product never contacts the domain; create_token takes ad_account", async () => {
    const server = createServer({ apiBase, apiToken: "test-key" });
    const client = new Client({ name: "test", version: "0" });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(a), client.connect(b)]);
    try {
      const text = client.getInstructions() ?? "";
      expect(text).toContain("An ad_account token is a decoy Active Directory account");
      expect(text).toContain("The product never contacts the domain");
      const create = (await client.listTools()).tools.find((t) => t.name === "create_token");
      expect(JSON.stringify(create?.inputSchema)).toContain("ad_account");
      expect(JSON.stringify(create?.inputSchema)).toContain("sam_account_name");
    } finally {
      await client.close();
      await server.close();
    }
  });

  it("no tool arms a cloud decoy, fetches its module, downloads its credentials or reveals its key", async () => {
    const server = createServer({ apiBase, apiToken: "test-key" });
    const client = new Client({ name: "test", version: "0" });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(a), client.connect(b)]);
    try {
      const tools = (await client.listTools()).tools;
      for (const t of tools) {
        expect(t.name).not.toMatch(/arm|module|credential|reveal|cloud|secret/i);
      }
    } finally {
      await client.close();
      await server.close();
    }
    // And no tool reaches a cloud route, whatever it is asked.
    for (const name of ["list_tokens", "list_incidents", "list_agents", "get_platform_stats", "list_breadcrumbs"]) {
      answer = "[]";
      await call(name, {});
    }
    expect(requests.some((r) => /\/cloud\/|\/reveal/.test(r.url))).toBe(false);
  });
});

describe("get_platform_stats", () => {
  it("counts tokens by the filtered list's total, not the rows of the capped list", async () => {
    const recent = new Date().toISOString();
    answerFor = (url) => {
      if (url === "/api/v1/tokens?limit=1") return JSON.stringify({ tokens: [], nextCursor: "x", total: 7200 });
      if (url === "/api/v1/tokens?status=active&limit=1") return JSON.stringify({ tokens: [], nextCursor: "x", total: 6100 });
      if (url.startsWith("/api/v1/incidents")) return JSON.stringify([{ seenAt: recent, acknowledged: false }]);
      if (url === "/api/v1/agents") return JSON.stringify([]);
      return undefined;
    };
    const out = await call("get_platform_stats", {});
    expect(out.isError).toBe(false);
    expect(JSON.parse(out.text)).toMatchObject({ active_tokens: 6100, total_tokens: 7200, incidents_24h: 1 });
    // The parameterless list (at most 5000 rows) is never read for a count.
    expect(requests.some((r) => r.url === "/api/v1/tokens")).toBe(false);
  });

  it("is an error when the token list does not say its total", async () => {
    answerFor = (url) => (url.startsWith("/api/v1/tokens") ? "[]" : "[]");
    const out = await call("get_platform_stats", {});
    expect(out.isError).toBe(true);
    expect(out.text).toContain("the API's token list did not say how many tokens match");
  });
});
