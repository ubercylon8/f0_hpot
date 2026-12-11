/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect, vi, afterEach } from "vitest";
import net from "node:net";
import http from "node:http";
import { BoundedCache } from "./bounded-cache.js";
import { artifactResponder } from "./artifacts.js";

afterEach(() => vi.unstubAllGlobals());

describe("BoundedCache", () => {
  it("keeps at most 1 000 entries, oldest out", () => {
    const c = new BoundedCache<number>();
    for (let i = 0; i <= 1000; i++) c.set(`k${i}`, i);
    expect(c.size).toBe(1000);
    expect(c.get("k0")).toBeUndefined();
    expect(c.get("k1000")).toBe(1000);
  });

  it("setting an existing key keeps it from being the next one out", () => {
    const c = new BoundedCache<number>(3);
    c.set("a", 1);
    c.set("b", 2);
    c.set("c", 3);
    c.set("a", 10);
    c.set("d", 4);
    expect(c.get("a")).toBe(10);
    expect(c.get("b")).toBeUndefined();
    expect(c.size).toBe(3);
  });
});

describe("artifact responder caches", () => {
  it("stop growing: 1 200 distinct token ids leave the first one evicted", async () => {
    let lookups = 0;
    vi.stubGlobal("fetch", async () => {
      lookups += 1;
      return new Response(JSON.stringify({ type: "fast_redirect", config: { target_url: "http://x.test/" } }), {
        status: 200,
      });
    });
    const respond = artifactResponder({
      gatewayOrigin: "http://gw.test",
      apiBaseUrl: "http://api.test",
      trustedProxies: new net.BlockList(),
    });
    const hit = async (id: string) => {
      const req = { url: `/${id}/r`, headers: {}, socket: { remoteAddress: "192.0.2.1" } } as unknown as http.IncomingMessage;
      const res = { writeHead: () => res, end: () => res } as unknown as http.ServerResponse;
      await respond(req, res);
    };
    // Distinct ids in the id alphabet (it has no 0 or 1): the responder
    // looks nothing else up.
    const id = (i: number) => `t${[...String(i)].map((d) => "abcdefghjk"[Number(d)]).join("")}`;
    for (let i = 0; i < 1200; i++) await hit(id(i));
    expect(lookups).toBe(1200);
    await hit(id(1199)); // still cached
    expect(lookups).toBe(1200);
    await hit(id(0)); // evicted, fetched again
    expect(lookups).toBe(1201);
  });
});
