// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { verify } from "../ops/verify.mjs";
// After pnpm build. Local gateway only, no API listener or persistent database.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { BlockList } from "node:net";
import { Writable } from "node:stream";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { startHttpServer } from "../../apps/gateway/dist/http.js";
import { tokenIdCandidates } from "../../apps/gateway/dist/candidates.js";
import { matchEventToType } from "../../packages/tokens-core/dist/index.js";
import { artifactResponder } from "../../apps/gateway/dist/artifacts.js";

const require = createRequire(new URL("../../apps/mcp/package.json", import.meta.url));
const { Client } = require("@modelcontextprotocol/sdk/client/index.js");
const { StreamableHTTPClientTransport } = require("@modelcontextprotocol/sdk/client/streamableHttp.js");

export async function run(exercise, mode = "full") {
  for (const key of Object.keys(process.env)) if (key.startsWith("F0_")) delete process.env[key];
  const admin = process.env.F0_ADMIN_TOKEN = randomBytes(32).toString("hex");
  const internal = process.env.F0_INTERNAL_SECRET = randomBytes(32).toString("hex");
  const host = process.env.F0_TOKEN_DOMAINS = "127.0.0.1";
  const trustedProxies = new BlockList();
  const pending = [];
  const events = [];
  const server = startHttpServer({
    port: 0, baseDomains: [host], trustedProxies,
    respond: artifactResponder({ gatewayOrigin: "http://127.0.0.1", apiBaseUrl: "http://127.0.0.1:1", trustedProxies }),
    onEvent(event) {
      for (const tokenId of tokenIdCandidates(event, [host])) {
        if (!matchEventToType(event, tokenId)) continue;
        events.push(event);
        pending.push(inject("/incidents", { tokenId, event }, internal));
      }
    },
  });
  server.listen(0, host);
  await once(server, "listening");
  const origin = process.env.F0_GATEWAY_ORIGIN = `http://${host}:${server.address().port}`;
  const { buildServer } = await import("../../apps/api/dist/server.js");
  const { app } = buildServer({ dbPath: ":memory:", logStream: new Writable({ write(_, __, done) { done(); } }) });
  function inject(path, payload, key = admin, method = payload ? "POST" : "GET") {
    return app.inject({ method, url: "/api/v1" + path, headers: { authorization: "Bearer " + key }, payload });
  }
  async function create(type) {
    const response = await inject("/tokens", { type });
    assert.equal(response.statusCode, 201);
    return response.json();
  }
  async function fixture(token) {
    const response = await inject("/tokens/" + token.id + "/files/0");
    assert.equal(response.statusCode, 200);
    return JSON.parse(response.body);
  }
  try {
    const mcp = await create("mcp_config");
    const api = await create("api_bearer");
    const pixel = await create("web_bug");
    const url = (await fixture(mcp)).mcpServers.inventory.url;
    const { baseURL, apiKey } = await fixture(api);
    assert.equal(url, origin + "/" + mcp.id + "/mcp");
    assert.equal(events.length, 0);
    const exerciseClient = () => exercise({ url, baseURL, apiKey, pixel: pixel.artifacts[0].value, events, create, inject, fixture });
    if (mode !== "full") await exerciseClient();
    else {
      const result = await verify(async (path, body) => {
        const reply = await inject("/" + path, body);
        assert.ok(reply.statusCode < 300, path + " " + reply.statusCode);
        return reply.json();
      }, {token:mcp.id, stage:"tool_call", severity:"high", client:"MCP lab", timeout:2000}, exerciseClient);
      assert.ok(result.passed);
    }
    const results = await Promise.all(pending);
    for (const result of results) assert.ok(result.statusCode < 300, "ingest " + result.statusCode);
    const incidents = (await inject("/incidents")).json();
    const observed = incidents.map(i => [i.event.detail?.event ?? "pixel", i.severity].join("/"));
    if (mode !== "full") {
      if (mode === "retrieval") assert.deepEqual(observed, ["pixel/medium"]);
      else for (const expected of ["initialize/medium","tools_list/medium"]) assert.ok(observed.includes(expected));
      assert.equal(observed.filter(x => x === "tool_call/high").length, mode === "explicit" ? 1 : 0);
      console.log(mode, observed.join(", "));
      return;
    }
    for (const expected of ["initialize/medium", "tools_list/medium", "tool_call/high", "probe/low", "marker_matched/high", "pixel/medium"]) {
      assert.ok(observed.includes(expected), "missing " + expected);
    }
    assert.equal(observed.filter(x => x === "tool_call/high").length, 1);
    assert.equal(incidents.filter(i => i.tokenId === api.id && i.event.detail?.event === "marker_matched" && i.severity === "high").length, 1);
    for (const secret of [apiKey, "private-fixture", "authorization"]) {
      assert.ok(!JSON.stringify([events, incidents]).includes(secret), "sensitive input retained");
    }
    assert.ok(!JSON.stringify(incidents).includes("markerDigest"));
    const spoof = await inject("/incidents", { tokenId: mcp.id, event: events.find(e => e.detail?.event === "tool_call") });
    assert.ok(spoof.statusCode >= 400);
    const pause = await inject("/tokens/" + mcp.id + "/status", { status: "paused" }, admin, "PATCH");
    assert.ok(pause.statusCode < 300);
    await fetch(url);
    assert.equal((await pending.at(-1)).statusCode, 404);
    console.log("PASS", observed.join(", "), "redaction, console refusal, pause");
  } finally {
    server.close();
    server.closeAllConnections();
    await app.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await run(async ({ url, baseURL, apiKey, pixel }) => {
    const client = new Client({ name: "fixture", version: "1" });
    try {
      await client.connect(new StreamableHTTPClientTransport(new URL(url)));
      const { tools } = await client.listTools();
      assert.deepEqual(tools.map(t => t.name), ["inventory_status"]);
      await client.callTool({ name: "inventory_status", arguments: {} });
    } finally {
      await client.close();
    }
    for (const key of ["private-fixture", apiKey]) {
      const response = await fetch(baseURL + "/models?private-fixture", { headers: { authorization: "Bearer " + key } });
      assert.equal(response.status, 401);
    }
    assert.equal((await fetch(pixel)).status, 200);
  });
}
