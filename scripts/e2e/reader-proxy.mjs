// SPDX-License-Identifier: Apache-2.0
// Exercise the generated private console with Caddy and two loopback backends.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { writeFileSync } from "node:fs";
import { createStack, stopChild, waitUntil } from "./stack.mjs";
import { enterPrivateNetns } from "./netns.mjs";
import { consoleBlock } from "../../deploy/install-lib.mjs";
import { readerPath } from "../bench/lib/bench-stack.mjs";

await enterPrivateNetns({ script: fileURLToPath(import.meta.url), args: [], hostName: "f0-bench", allowHostNet: false });
const { dir, startChild } = createStack("f0-reader-");
const config = dir + "/Caddyfile";
writeFileSync(config, "{\n admin off\n}\n" + consoleBlock("private") + "\n");
const backend = async name => {
  const server = createServer((_, res) => {
    res.setHeader("x-backend", name);
    res.end();
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  return server;
};
const writer = await backend("writer");
const reader = await backend("reader");
const origin = server => "http://127.0.0.1:" + server.address().port;
const probe = async (path, method = "GET") =>
  (await fetch("http://127.0.0.1:8080/api/v1/" + path, { method })).headers.get("x-backend");
try {
  for (const enabled of [false, true]) {
    const child = startChild("caddy", "caddy", ["run", "--config", config], {
      PATH: process.env.PATH, HOME: dir, API_ORIGIN: origin(writer), READER_ORIGIN: origin(enabled ? reader : writer),
    });
    try {
      await waitUntil("Caddy ready", 5000, async () => (await probe("status")) === "writer", 50);
      for (const path of ["tokens?limit=30", "incidents", "incident-groups", "agents?view=summary", "stats",
        "coverage", "known-networks", "suppressions", "agents", "agents?view=full", "tokens/123", "status", "auth/keys"]) {
        assert.equal(await probe(path), enabled && readerPath("/api/v1/" + path) ? "reader" : "writer", path);
        for (const method of ["POST", "PATCH", "DELETE", "HEAD"]) assert.equal(await probe(path, method), "writer", method + " " + path);
      }
      console.log("PASS Caddy routing with reader", enabled ? "on" : "off");
    } finally {
      await stopChild(child);
    }
  }
} finally {
  writer.close();
  reader.close();
}
