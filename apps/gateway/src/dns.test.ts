/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect } from "vitest";
import dgram from "node:dgram";
import packet from "dns-packet";
import { startDnsServer } from "./dns.js";

function query(port: number, id: number, timeoutMs: number): Promise<boolean> {
  return new Promise((resolve) => {
    const client = dgram.createSocket("udp4");
    const timer = setTimeout(() => {
      client.close();
      resolve(false);
    }, timeoutMs);
    client.once("message", () => {
      clearTimeout(timer);
      client.close();
      resolve(true);
    });
    const buf = packet.encode({ type: "query", id, questions: [{ type: "A", name: "abc.tokens.example.com" }] });
    client.send(buf, port, "127.0.0.1");
  });
}

describe("dns server", () => {
  it("an encode failure drops one query and the responder keeps answering", async () => {
    let calls = 0;
    const sock = startDnsServer({
      port: 0,
      host: "192.0.2.1",
      baseDomains: ["tokens.example.com"],
      onEvent: () => {},
      encode: ((p: packet.Packet) => {
        calls += 1;
        if (calls === 1) throw new Error("boom");
        return packet.encode(p);
      }) as typeof packet.encode,
    });
    await new Promise((r) => sock.once("listening", r));
    const port = sock.address().port;
    expect(await query(port, 1, 400)).toBe(false);
    expect(await query(port, 2, 2000)).toBe(true);
    sock.close();
  });
});
