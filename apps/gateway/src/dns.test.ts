/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect } from "vitest";
import dgram from "node:dgram";
import packet from "dns-packet";
import { startDnsServer } from "./dns.js";
import type { TriggerEvent } from "@f0/deception-shared";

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

  function setup() {
    const events: TriggerEvent[] = [];
    const sock = startDnsServer({
      port: 0,
      host: "192.0.2.1",
      baseDomains: ["tokens.example.com"],
      onEvent: (e) => events.push(e),
    });
    return { events, sock };
  }

  /** Send raw bytes, resolve with the response size or null on silence. */
  function send(port: number, buf: Buffer, timeoutMs: number): Promise<number | null> {
    return new Promise((resolve) => {
      const client = dgram.createSocket("udp4");
      const timer = setTimeout(() => (client.close(), resolve(null)), timeoutMs);
      client.once("message", (m) => (clearTimeout(timer), client.close(), resolve(m.length)));
      client.send(buf, port, "127.0.0.1");
    });
  }

  it("answers nothing and reports nothing for a query with 200 questions", async () => {
    const { events, sock } = setup();
    await new Promise((r) => sock.once("listening", r));
    const port = sock.address().port;
    const questions = Array.from({ length: 200 }, (_, i) => ({
      type: "A" as const,
      name: `q${i}.abc.tokens.example.com`,
    }));
    const buf = packet.encode({ type: "query", id: 7, questions });
    expect(await send(port, buf, 400)).toBeNull();
    expect(events).toHaveLength(0);
    sock.close();
  });

  it("still answers and reports a normal query, and the response stays small", async () => {
    const { events, sock } = setup();
    await new Promise((r) => sock.once("listening", r));
    const port = sock.address().port;
    // Bound: a response at most 3x the query. A token answer adds one A
    // record (16 bytes) to the echoed question; REFUSED adds nothing.
    for (const name of ["abc.tokens.example.com", "abc.elsewhere.test"]) {
      const buf = packet.encode({ type: "query", id: 9, questions: [{ type: "A", name }] });
      const size = await send(port, buf, 2000);
      expect(size).not.toBeNull();
      expect(size!).toBeLessThanOrEqual(buf.length * 3);
    }
    expect(events).toHaveLength(1);
    expect(events[0]!.dns!.queryName).toBe("abc.tokens.example.com");
    sock.close();
  });
});

it("answers the installer's nonrecursive probe authoritatively only inside the token zone", async () => {
  const sock = startDnsServer({ port: 0, host: "203.0.113.10", baseDomains: ["tokens.example.com"], onEvent: () => {} });
  await new Promise(r => sock.once("listening", r));
  const client = dgram.createSocket("udp4");
  try {
    for (const [name, ours] of [["probe.tokens.example.com", true], ["probe.example.com", false]] as const) {
      const wire = packet.encode({ type: "query", id: 1, questions: [{ type: "A", name }] });
      const response = new Promise<Buffer>(resolve => client.once("message", resolve));
      client.send(wire, sock.address().port, "127.0.0.1");
      const reply = packet.decode(await response);
      expect(reply.flag_aa).toBe(ours);
      expect(reply.flag_ra).toBe(false);
      expect(reply.flag_rd).toBe(false);
    }
  } finally {
    client.close();
    sock.close();
  }
});
