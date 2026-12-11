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

beforeEach(async () => {
  requests = [];
  stub = http.createServer((req, res) => {
    requests.push({ method: req.method ?? "", url: req.url ?? "" });
    res.writeHead(200, { "content-type": "application/json" }).end("{}");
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
