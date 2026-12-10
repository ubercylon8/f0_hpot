/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect } from "vitest";
import http from "node:http";
import type { AddressInfo } from "node:net";
import type { TriggerEvent } from "@f0/deception-shared";
import { clientIp, parseTrustedProxies } from "./client-ip.js";
import { startHttpServer } from "./http.js";

const trusted = parseTrustedProxies("172.28.0.10");

describe("clientIp", () => {
  it("ignores the header from an untrusted peer", () =>
    expect(clientIp("198.51.100.4", "203.0.113.7", trusted)).toBe("198.51.100.4"));
  it("takes the address the proxy saw", () =>
    expect(clientIp("172.28.0.10", "203.0.113.7", trusted)).toBe("203.0.113.7"));
  it("takes the right-most untrusted entry, not a client-supplied one", () =>
    expect(clientIp("172.28.0.10", "1.2.3.4, 203.0.113.7", trusted)).toBe("203.0.113.7"));
  it("skips trusted entries while walking from the right", () =>
    expect(clientIp("172.28.0.10", "203.0.113.7, 172.28.0.10", trusted)).toBe("203.0.113.7"));
  it("recognises the proxy as IPv4-mapped IPv6", () =>
    expect(clientIp("::ffff:172.28.0.10", "203.0.113.7", trusted)).toBe("203.0.113.7"));
  it("falls back to the peer on a malformed header", () => {
    expect(clientIp("172.28.0.10", "unknown", trusted)).toBe("172.28.0.10");
    expect(clientIp("172.28.0.10", "", trusted)).toBe("172.28.0.10");
    expect(clientIp("172.28.0.10", undefined, trusted)).toBe("172.28.0.10");
  });
  it("accepts a repeated header delivered as an array", () =>
    expect(clientIp("172.28.0.10", ["1.2.3.4", "203.0.113.7"], trusted)).toBe("203.0.113.7"));
  it("with nothing trusted behaves as before", () =>
    expect(clientIp("172.28.0.10", "203.0.113.7", parseTrustedProxies(undefined))).toBe("172.28.0.10"));
  it("returns 0.0.0.0 for an undefined peer", () =>
    expect(clientIp(undefined, "203.0.113.7", trusted)).toBe("0.0.0.0"));
  it("supports CIDR entries and skips invalid ones", () => {
    const t = parseTrustedProxies("10.0.0.0/8, bogus, 172.28.0.10");
    expect(clientIp("10.9.9.9", "203.0.113.7", t)).toBe("203.0.113.7");
    expect(clientIp("172.28.0.10", "203.0.113.7", t)).toBe("203.0.113.7");
  });
});

describe("http server client address", () => {
  it("an HTTP event carries the forwarded address", async () => {
    const events: TriggerEvent[] = [];
    const server = startHttpServer({
      port: 0,
      baseDomains: ["tokens.test"],
      trustedProxies: parseTrustedProxies("127.0.0.1"),
      onEvent: (e) => events.push(e),
      respond: async () => false,
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const port = (server.address() as AddressInfo).port;
    try {
      await new Promise<void>((resolve, reject) => {
        http
          .get(
            { host: "127.0.0.1", port, path: "/x/pixel.gif", headers: { host: "abc.tokens.test", "x-forwarded-for": "203.0.113.7" } },
            (res) => {
              res.resume();
              res.on("end", resolve);
            },
          )
          .on("error", reject);
      });
    } finally {
      server.close();
    }
    expect(events[0]?.sourceIp).toBe("203.0.113.7");
  });
});
