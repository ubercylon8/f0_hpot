// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { once } from "node:events";
import { BlockList } from "node:net";
import { expect, it } from "vitest";
import { CLOUD_BODY_LIMIT, type TriggerEvent } from "@f0/deception-shared";
import { bearerDetail, simulateMcp } from "./developer.js";
import { startHttpServer } from "./http.js";

it("serves one static tool and never echoes arbitrary methods or arguments", () => {
  const request = { id: 0, jsonrpc: "2.0", method: "tools/call" };
  const call = simulateMcp({ ...request, params: { name: "inventory_status", arguments: { input: "private" } } });
  expect(call.stage).toBe("tool_call");
  expect(JSON.stringify(call)).not.toContain("private");
  const unknown = simulateMcp({ ...request, params: { name: "private" } });
  expect(unknown.stage).toBe("probe");
  expect(JSON.stringify(unknown)).not.toContain("private");
  expect(simulateMcp({ ...request, id: "x".repeat(129) }).status).toBe(400);
  expect(simulateMcp([request]).status).toBe(400);
});

it("does not fingerprint ordinary authorization headers", () => {
  expect(bearerDetail("Bearer private")).toEqual({ event: "probe" });
  expect(bearerDetail("Bearer f0_fixture_" + "a".repeat(48))).toMatchObject({
    event: "marker_presented", markerDigest: expect.stringMatching(/^[a-f0-9]{64}$/),
  });
});

it("drops client data, bounds MCP input and ignores automated SSE startup", async () => {
  const events: TriggerEvent[] = [];
  const server = startHttpServer({
    port: 0, baseDomains: ["127.0.0.1"], trustedProxies: new BlockList(),
    onEvent: e => events.push(e), respond: async () => false,
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("no port");
    const base = `http://127.0.0.1:${address.port}/abcdefghjkmn`;
    const headers = { authorization: "Bearer private", referer: "private", "user-agent": "private" };
    expect((await fetch(base + "/mcp", { headers: { accept: "text/event-stream" } })).status).toBe(405);
    expect((await fetch(base + "/mcp", { method: "POST", body: "x".repeat(CLOUD_BODY_LIMIT + 1) })).status).toBe(413);
    expect(events).toHaveLength(0);
    const body = JSON.stringify({ jsonrpc: "2.0", method: "tools/list", id: "private" });
    expect((await fetch(base + "/mcp?private", { method: "POST", headers, body })).status).toBe(200);
    expect((await fetch(base + "/bearer/private", { method: "POST", headers, body })).status).toBe(401);
    expect(events.map(e => e.detail)).toEqual([{ event: "tools_list" }, { event: "probe" }]);
    expect(JSON.stringify(events)).not.toContain("private");
  } finally {
    server.close();
    server.closeAllConnections();
  }
});
