/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect } from "vitest";
import dgram from "node:dgram";
import http from "node:http";
import net from "node:net";
import { closeListeners } from "./shutdown.js";

async function start() {
  const h = http.createServer((_q, r) => r.end("ok"));
  const s = net.createServer();
  const d = dgram.createSocket("udp4");
  await Promise.all([
    new Promise<void>((r) => h.listen(0, "127.0.0.1", r)),
    new Promise<void>((r) => s.listen(0, "127.0.0.1", r)),
    new Promise<void>((r) => d.bind(0, "127.0.0.1", r)),
  ]);
  return { h, s, d };
}

const refused = (port: number) =>
  new Promise<boolean>((resolve) => {
    const c = net.connect(port, "127.0.0.1");
    c.on("connect", () => (c.destroy(), resolve(false)));
    c.on("error", () => resolve(true));
  });

describe("closeListeners", () => {
  it("closes all three listeners", async () => {
    const { h, s, d } = await start();
    const hp = (h.address() as net.AddressInfo).port;
    const sp = (s.address() as net.AddressInfo).port;
    await closeListeners({ http: h, dns: d, smtp: s }, 3000);
    expect(await refused(hp)).toBe(true);
    expect(await refused(sp)).toBe(true);
    expect(() => d.address()).toThrow();
  });

  it("gives up waiting after the timeout", async () => {
    const { h, s, d } = await start();
    const hp = (h.address() as net.AddressInfo).port;
    // A connection that never finishes its request keeps the server open.
    const held = net.connect(hp, "127.0.0.1");
    await new Promise((r) => held.once("connect", r));
    held.write("GET / HTTP/1.1\r\nHost: x\r\n");
    held.on("error", () => {});
    const t0 = Date.now();
    await closeListeners({ http: h, dns: d, smtp: s }, 300);
    expect(Date.now() - t0).toBeLessThan(800);
    held.destroy();
  });
});
