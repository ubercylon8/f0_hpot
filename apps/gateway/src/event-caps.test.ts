/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect } from "vitest";
import http from "node:http";
import net from "node:net";
import { reportedEventSchema, type TriggerEvent } from "@f0/deception-shared";
import { cap, capHeaders, MAX_HEADER_BYTES } from "./event-caps.js";
import { startHttpServer } from "./http.js";
import { startSmtpServer } from "./smtp.js";
import { startDnsServer } from "./dns.js";
import dgram from "node:dgram";
import packet from "dns-packet";

describe("capHeaders", () => {
  it("caps header values that arrive as arrays", () => {
    const out = capHeaders({ "set-cookie": ["a=1", "b=" + "x".repeat(2000)] });
    expect(typeof out["set-cookie"]).toBe("string");
    expect(out["set-cookie"]!.startsWith("a=1, b=")).toBe(true);
    expect(out["set-cookie"]).toHaveLength(1024);
  });
  it("keeps the first 32 headers and skips undefined values", () => {
    const h: http.IncomingHttpHeaders = { gone: undefined };
    for (let i = 0; i < 40; i++) h[`h${i}`] = "v";
    expect(Object.keys(capHeaders(h))).toHaveLength(32);
  });
  it("cap leaves undefined alone", () => {
    expect(cap(undefined, 5)).toBeUndefined();
    expect(cap("abcdefg", 5)).toBe("abcde");
  });
});

function listening(server: http.Server | net.Server): Promise<number> {
  return new Promise((resolve) => {
    if (server.listening) return resolve((server.address() as net.AddressInfo).port);
    server.once("listening", () => resolve((server.address() as net.AddressInfo).port));
  });
}

describe("events built from hostile input pass the API schema", () => {
  it("an oversized HTTP request still makes an event the API accepts", async () => {
    const events: TriggerEvent[] = [];
    const server = startHttpServer({
      port: 0,
      baseDomains: ["tokens.example.com"],
      trustedProxies: new net.BlockList(),
      onEvent: (e) => events.push(e),
      respond: async () => false,
    });
    server.listen(0, "127.0.0.1");
    const port = await listening(server);
    const headers: Record<string, string | string[]> = { host: "abc.tokens.example.com" };
    headers["x-big"] = "b".repeat(5000);
    headers["user-agent"] = "u".repeat(3000);
    headers["cookie"] = ["a=1", "b=2"];
    for (let i = 0; i < 40; i++) headers[`x-h${i}`] = "v";
    await new Promise<void>((resolve, reject) => {
      const req = http.request(
        { port, host: "127.0.0.1", path: "/" + "p".repeat(4000), headers },
        (res) => {
          res.resume();
          res.on("end", resolve);
        },
      );
      req.on("error", reject);
      req.end();
    });
    server.close();
    server.closeAllConnections();
    const event = events[0]!;
    expect(reportedEventSchema.safeParse(event).success).toBe(true);
    expect(Object.keys(event.http!.headers!)).toHaveLength(32);
    expect(Math.max(...Object.values(event.http!.headers!).map((v) => v.length))).toBe(1024);
    expect(event.http!.path).toHaveLength(2048);
    expect(event.http!.userAgent).toHaveLength(1024);
  });

  it("an oversized SMTP sender and recipient are cut to 320", async () => {
    const events: TriggerEvent[] = [];
    const server = startSmtpServer({
      port: 0,
      mailDomains: ["tokens.example.com"],
      onEvent: (e) => events.push(e),
    });
    const port = await listening(server);
    const from = "f".repeat(400) + "@evil.test";
    const to = "r".repeat(400) + "@tokens.example.com";
    await new Promise<void>((resolve, reject) => {
      const sock = net.connect(port, "127.0.0.1");
      sock.on("data", (d) => d.toString().includes("221") && (sock.end(), resolve()));
      sock.on("error", reject);
      sock.write(`MAIL FROM:<${from}>\r\nRCPT TO:<${to}>\r\nDATA\r\nSubject: ${"s".repeat(500)}\r\n\r\nbody\r\n.\r\nQUIT\r\n`);
    });
    server.close();
    expect(events).toHaveLength(1);
    expect(events[0]!.smtp!.from).toHaveLength(320);
    expect(events[0]!.smtp!.to).toHaveLength(320);
    expect(reportedEventSchema.safeParse(events[0]).success).toBe(true);
  });

  it("a maximum-length DNS name passes", async () => {
    const events: TriggerEvent[] = [];
    const sock = startDnsServer({
      port: 0,
      host: "192.0.2.1",
      baseDomains: ["tokens.example.com"],
      onEvent: (e) => events.push(e),
    });
    await new Promise((r) => sock.once("listening", r));
    const port = sock.address().port;
    // The longest name DNS can carry (253 characters in text form).
    const base = ".tokens.example.com";
    const name = (("a".repeat(63) + ".").repeat(3) + "b".repeat(63)).slice(0, 253 - base.length) + base;
    expect(name).toHaveLength(253);
    const client = dgram.createSocket("udp4");
    const buf = packet.encode({ type: "query", id: 1, questions: [{ type: "A", name }] });
    await new Promise<void>((resolve) => {
      client.once("message", () => resolve());
      client.send(buf, port, "127.0.0.1");
    });
    client.close();
    sock.close();
    expect(events[0]!.dns!.queryName.length).toBeLessThanOrEqual(255);
    expect(reportedEventSchema.safeParse(events[0]).success).toBe(true);
  });
});

describe("header size", () => {
  /** Sends `request` raw and resolves with everything the server wrote before it closed. */
  function raw(port: number, request: string): Promise<string> {
    return new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      const socket = net.connect(port, "127.0.0.1", () => socket.end(request));
      socket.on("data", (c: Buffer) => chunks.push(c));
      socket.on("error", reject);
      socket.on("close", () => resolve(Buffer.concat(chunks).toString("latin1")));
    });
  }
  const request = (headerBytes: number) =>
    `GET /p HTTP/1.1\r\nHost: abc.tokens.example.com\r\nConnection: close\r\nX-Pad: ${"a".repeat(headerBytes)}\r\n\r\n`;

  it("is 16 KiB", () => {
    expect(MAX_HEADER_BYTES).toBe(16 * 1024);
  });

  it("closes the connection itself after the 431, though the peer never closes", async () => {
    const server = startHttpServer({
      port: 0,
      baseDomains: ["tokens.example.com"],
      trustedProxies: new net.BlockList(),
      onEvent: () => undefined,
      respond: async () => false,
    });
    server.listen(0, "127.0.0.1");
    try {
      const port = await listening(server);
      // A peer that keeps its side open: it never ends, and does not close when the server ends.
      const socket = net.connect({ port, host: "127.0.0.1", allowHalfOpen: true });
      const chunks: Buffer[] = [];
      socket.on("data", (c: Buffer) => chunks.push(c));
      socket.on("error", () => undefined);
      const answered = new Promise<void>((resolve) => socket.on("end", () => resolve()));
      socket.write(request(MAX_HEADER_BYTES + 1024));
      await answered;
      expect(Buffer.concat(chunks).toString("latin1").startsWith("HTTP/1.1 431 ")).toBe(true);
      // The server holds the connection no longer, though the peer's side is still open.
      const open = () => new Promise<number>((r) => server.getConnections((_e, n) => r(n)));
      const started = Date.now();
      while ((await open()) > 0 && Date.now() - started < 2000) await new Promise((r) => setTimeout(r, 20));
      const held = await open();
      socket.destroy();
      expect(held).toBe(0);
      expect(Date.now() - started).toBeLessThan(2000);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("serves a request under the limit and refuses one over it with 431", async () => {
    const events: TriggerEvent[] = [];
    const server = startHttpServer({
      port: 0,
      baseDomains: ["tokens.example.com"],
      trustedProxies: new net.BlockList(),
      onEvent: (e) => events.push(e),
      respond: async () => false,
    });
    server.listen(0, "127.0.0.1");
    try {
      const port = await listening(server);
      // Set on the server itself, not left to the default of the Node it runs on.
      expect((server as unknown as { maxHeaderSize?: number }).maxHeaderSize).toBe(MAX_HEADER_BYTES);
      const under = await raw(port, request(MAX_HEADER_BYTES - 1024));
      expect(under.startsWith("HTTP/1.1 404 ")).toBe(true);
      expect(events).toHaveLength(1);
      const over = await raw(port, request(MAX_HEADER_BYTES + 1024));
      expect(over.startsWith("HTTP/1.1 431 ")).toBe(true);
      expect(events).toHaveLength(1);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});
