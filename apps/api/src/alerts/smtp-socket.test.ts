/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createServer, type AddressInfo, type Server } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { guardedSmtpSocket, SMTP_READ_MAX_BYTES } from "./smtp-socket.js";

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise<void>((r) => s.close(() => r()))));
});

/** A loopback server that writes `reply` to every connection, then waits. */
async function replying(reply: string | Buffer): Promise<number> {
  const server = createServer((socket) => {
    socket.on("error", () => undefined);
    socket.write(reply);
  });
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return (server.address() as AddressInfo).port;
}

describe("the SMTP client's socket", () => {
  it("an exception thrown while a chunk is handled fails the session instead of escaping", async () => {
    const port = await replying("220 smtp.example.com\r\n");
    const guard = guardedSmtpSocket();
    try {
      guard.socket.on("data", () => {
        throw new TypeError("a handler fault");
      });
      guard.socket.connect(port, "127.0.0.1");
      await expect(guard.failed).rejects.toThrow("the SMTP client failed on the server's answer (TypeError)");
      expect(guard.socket.destroyed).toBe(true);
    } finally {
      guard.dispose();
    }
  });

  it("a chunk past the read limit reaches no handler", async () => {
    const port = await replying(Buffer.alloc(SMTP_READ_MAX_BYTES + 1, 0x61));
    const guard = guardedSmtpSocket();
    let handled = 0;
    try {
      guard.socket.on("data", (c: Buffer) => (handled += c.length));
      guard.socket.connect(port, "127.0.0.1");
      await expect(guard.failed).rejects.toThrow(`the SMTP server sent more than ${SMTP_READ_MAX_BYTES / 1024} KiB`);
      expect(handled).toBeLessThanOrEqual(SMTP_READ_MAX_BYTES);
      expect(guard.socket.destroyed).toBe(true);
    } finally {
      guard.dispose();
    }
  });

  it("a session ended normally does not fail later", async () => {
    const port = await replying("220 smtp.example.com\r\n");
    const guard = guardedSmtpSocket();
    let settled = false;
    guard.failed.catch(() => (settled = true));
    guard.socket.connect(port, "127.0.0.1");
    await new Promise((r) => guard.socket.once("data", r));
    guard.dispose();
    await new Promise((r) => setTimeout(r, 50));
    expect(settled).toBe(false);
    expect(guard.socket.destroyed).toBe(true);
  });
});
