/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect } from "vitest";
import dgram from "node:dgram";
import http from "node:http";
import net from "node:net";
import { closeListeners, runShutdown } from "./shutdown.js";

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

describe("runShutdown", () => {
  it("forwards an event enqueued by a request that finishes while the listeners close", async () => {
    const { h, s, d } = await start();
    const queued: string[] = [];
    const delivered: string[] = [];
    let stopped = false;
    const queue = {
      enqueue(id: string): boolean {
        if (stopped) return false;
        queued.push(id);
        return true;
      },
      async flush(): Promise<void> {
        delivered.push(...queued.splice(0));
      },
      stats: () => ({ queued: queued.length }),
      stop: () => {
        stopped = true;
      },
    };
    // A handler that finishes only after shutdown has begun.
    let finish: () => void = () => {};
    const slow = http.createServer((_q, r) => {
      finish = () => {
        queue.enqueue("late");
        r.end("ok");
      };
    });
    await new Promise<void>((r) => slow.listen(0, "127.0.0.1", r));
    const port = (slow.address() as net.AddressInfo).port;
    const pending = new Promise<void>((resolve) => {
      http.get({ port, host: "127.0.0.1" }, (res) => (res.resume(), res.on("end", resolve))).on("error", () => resolve());
    });
    await new Promise((r) => setTimeout(r, 50));
    const logs: string[] = [];
    const done = runShutdown("SIGTERM", {
      listeners: { http: slow, dns: d, smtp: s },
      queue,
      stopBeacon: () => {},
      closeMs: 2000,
      flushMs: 1000,
      log: (m) => logs.push(m),
    });
    await new Promise((r) => setTimeout(r, 100));
    finish();
    await done;
    await pending;
    h.close();
    expect(delivered).toEqual(["late"]);
    expect(stopped).toBe(true);
    expect(logs).toEqual([]);
  });
});
