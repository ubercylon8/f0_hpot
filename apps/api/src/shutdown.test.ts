/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, rmSync, statSync } from "node:fs";
import http from "node:http";
import net, { type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { PassThrough, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import type { FastifyInstance } from "fastify";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createDb } from "./db/index.js";
import { buildServer, startServer } from "./server.js";
import { installShutdown, SHUTDOWN_TIMEOUT_MS, sqliteOf } from "./shutdown.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

const open: FastifyInstance[] = [];
const dirs: string[] = [];

afterEach(async () => {
  vi.useRealTimers();
  while (open.length > 0) await open.pop()?.close();
  while (dirs.length > 0) rmSync(dirs.pop() ?? "", { recursive: true, force: true });
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

function tempDbPath(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "f0-shutdown-test-"));
  dirs.push(dir);
  return path.join(dir, "api.db");
}

/** An open-mode server on a temp-file database. */
function build(beforeReady?: (app: FastifyInstance) => void) {
  process.env.F0_OPEN_MODE = "1";
  delete process.env.F0_ADMIN_TOKEN;
  delete process.env.F0_INTERNAL_SECRET;
  const dbPath = tempDbPath();
  const built = buildServer({ dbPath });
  open.push(built.app);
  beforeReady?.(built.app);
  return { ...built, dbPath };
}

const walSize = (dbPath: string) => (existsSync(`${dbPath}-wal`) ? statSync(`${dbPath}-wal`).size : 0);

/** A stand-in for the Fastify instance, for the cases a real one cannot produce. */
function fakeApp(close: () => Promise<void>) {
  const log = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };
  const server = { listening: true, closeIdleConnections: vi.fn() };
  const app = { server, close: vi.fn(close), log } as unknown as FastifyInstance;
  return { app, log, close: app.close as unknown as ReturnType<typeof vi.fn> };
}

function deferred(): { promise: Promise<void>; resolve: () => void } {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => (resolve = r));
  return { promise, resolve };
}

describe("startServer", () => {
  it("resolves to the address the server listens on", async () => {
    const built = build();
    const address = await startServer(built, { port: 0, host: "127.0.0.1" });
    const { port } = built.app.server.address() as AddressInfo;
    expect(address).toBe(`http://127.0.0.1:${port}`);
  });

  it("names the bound address when Fastify names none", async () => {
    // Bound to every address on a host with no interface up, Fastify's
    // listen() has no address to name and resolves to undefined.
    const built = build();
    const listen = built.app.listen.bind(built.app);
    vi.spyOn(built.app, "listen").mockImplementation((async (at: { port: number; host: string }) => {
      await listen(at);
      return undefined;
    }) as unknown as typeof built.app.listen);
    const address = await startServer(built, { port: 0, host: "127.0.0.1" });
    const { port } = built.app.server.address() as AddressInfo;
    expect(address).toBe(`http://127.0.0.1:${port}`);
  });
});

describe("startServer's warm-up", () => {
  it("computes the dashboard's figures once before it listens, and logs it", async () => {
    process.env.F0_OPEN_MODE = "1";
    delete process.env.F0_ADMIN_TOKEN;
    delete process.env.F0_INTERNAL_SECRET;
    const lines: string[] = [];
    const logStream = new Writable({
      write(chunk, _enc, cb) {
        lines.push(String(chunk));
        cb();
      },
    });
    const built = buildServer({ dbPath: tempDbPath(), logStream });
    open.push(built.app);
    const get = built.statsCache.get.bind(built.statsCache);
    const listeningAtCompute: boolean[] = [];
    vi.spyOn(built.statsCache, "get").mockImplementation((key, compute) =>
      get(key, () => {
        listeningAtCompute.push(built.app.server.listening);
        return compute();
      }),
    );
    await startServer(built, { port: 0, host: "127.0.0.1" });
    expect(listeningAtCompute).toEqual([false]);
    expect(lines.filter((l) => l.includes("dashboard's figures"))).toHaveLength(1);
  });
});

describe("installShutdown", () => {
  it("stops the server, checkpoints and closes the database, and exits 0", async () => {
    const built = build();
    const { app, db, worker, dbPath } = built;
    await startServer(built, { port: 0, host: "127.0.0.1" });
    for (let i = 0; i < 5; i++) {
      const res = await app.inject({ method: "POST", url: "/api/v1/tokens", payload: { type: "web_bug" } });
      expect(res.statusCode).toBeLessThan(300);
    }
    expect(walSize(dbPath)).toBeGreaterThan(0);
    const workerStop = vi.spyOn(worker, "stop");
    const exit = vi.fn();
    const stop = installShutdown({ app, db }, { exit, on: false });
    await stop("SIGTERM");
    expect(exit).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(0);
    expect(workerStop).toHaveBeenCalledTimes(1);
    expect(app.server.listening).toBe(false);
    expect(sqliteOf(db).open).toBe(false);
    expect(walSize(dbPath)).toBe(0);
    const check = new Database(dbPath, { readonly: true });
    try {
      expect(check.pragma("integrity_check", { simple: true })).toBe("ok");
      expect(check.prepare("SELECT count(*) AS n FROM tokens").get()).toEqual({ n: 5 });
    } finally {
      check.close();
    }
  });

  it("exits 1 after 10 seconds if closing hangs", async () => {
    expect(SHUTDOWN_TIMEOUT_MS).toBe(10_000);
    vi.useFakeTimers();
    const closing = deferred();
    const { app, log } = fakeApp(() => closing.promise);
    const db = createDb(":memory:");
    const exit = vi.fn();
    const stop = installShutdown({ app, db }, { exit, on: false });
    const done = stop("SIGTERM");
    await vi.advanceTimersByTimeAsync(9_999);
    expect(exit).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(exit).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(1);
    expect(log.error).toHaveBeenCalledTimes(1);
    // A close that finishes after the deadline does not exit a second time.
    closing.resolve();
    await done;
    expect(exit).toHaveBeenCalledTimes(1);
    expect(sqliteOf(db).open).toBe(false);
  });

  it("ignores a second signal", async () => {
    const { app } = fakeApp(async () => {});
    const db = createDb(":memory:");
    const exit = vi.fn();
    const stop = installShutdown({ app, db }, { exit, on: false });
    await Promise.all([stop("SIGTERM"), stop("SIGINT")]);
    await stop("SIGTERM");
    expect(app.close).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(0);
    expect(stop.stopping).toBe(true);
  });

  it("a failing close exits 1 with one log line, and still closes the database", async () => {
    const { app, log } = fakeApp(async () => {
      throw new Error("close failed");
    });
    const db = createDb(":memory:");
    const exit = vi.fn();
    const stop = installShutdown({ app, db }, { exit, on: false });
    await expect(stop("SIGTERM")).resolves.toBeUndefined();
    expect(exit).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(1);
    expect(log.error).toHaveBeenCalledTimes(1);
    expect(sqliteOf(db).open).toBe(false);
  });

  it("a checkpoint that throws is logged and the exit is still 0", async () => {
    const { app, log } = fakeApp(async () => {});
    const db = createDb(":memory:");
    vi.spyOn(sqliteOf(db), "pragma").mockImplementation(() => {
      throw new Error("disk I/O error");
    });
    const exit = vi.fn();
    await installShutdown({ app, db }, { exit, on: false })("SIGTERM");
    expect(exit).toHaveBeenCalledWith(0);
    expect(log.warn).toHaveBeenCalledTimes(1);
    expect(sqliteOf(db).open).toBe(false);
  });

  it("a busy checkpoint is logged and the exit is still 0", async () => {
    const { app, log } = fakeApp(async () => {});
    const db = createDb(":memory:");
    vi.spyOn(sqliteOf(db), "pragma").mockReturnValue([{ busy: 1, log: 4, checkpointed: 2 }]);
    const exit = vi.fn();
    await installShutdown({ app, db }, { exit, on: false })("SIGTERM");
    expect(exit).toHaveBeenCalledWith(0);
    expect(log.warn).toHaveBeenCalledTimes(1);
    expect(sqliteOf(db).open).toBe(false);
  });

  it("a database that is already closed does not make it throw", async () => {
    const { app, log } = fakeApp(async () => {});
    const db = createDb(":memory:");
    sqliteOf(db).close();
    const exit = vi.fn();
    await expect(installShutdown({ app, db }, { exit, on: false })("SIGTERM")).resolves.toBeUndefined();
    expect(exit).toHaveBeenCalledWith(0);
    expect(log.warn).not.toHaveBeenCalled();
    expect(log.error).not.toHaveBeenCalled();
  });

  it("an error anywhere in the sequence still ends in exit 1", async () => {
    const { app } = fakeApp(async () => {});
    const db = createDb(":memory:");
    // The logger itself throws: nothing may escape as an unhandled rejection.
    (app.log as unknown as { info: () => void }).info = () => {
      throw new Error("logger broken");
    };
    const exit = vi.fn();
    await expect(installShutdown({ app, db }, { exit, on: false })("SIGTERM")).resolves.toBeUndefined();
    expect(exit).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(1);
    sqliteOf(db).close();
  });

  it("registers SIGTERM and SIGINT handlers unless on is false", async () => {
    const { app } = fakeApp(async () => {});
    const db = createDb(":memory:");
    const before = { term: process.listenerCount("SIGTERM"), int: process.listenerCount("SIGINT") };
    installShutdown({ app, db }, { exit: vi.fn(), on: false });
    expect(process.listenerCount("SIGTERM")).toBe(before.term);
    const termBefore = process.listeners("SIGTERM");
    const intBefore = process.listeners("SIGINT");
    installShutdown({ app, db }, { exit: vi.fn() });
    const added = [
      ...process.listeners("SIGTERM").filter((l) => !termBefore.includes(l)).map((l) => ["SIGTERM", l] as const),
      ...process.listeners("SIGINT").filter((l) => !intBefore.includes(l)).map((l) => ["SIGINT", l] as const),
    ];
    try {
      expect(added.map(([s]) => s)).toEqual(["SIGTERM", "SIGINT"]);
    } finally {
      for (const [s, l] of added) process.removeListener(s, l);
      sqliteOf(db).close();
    }
  });

  it("a signal during start-up ends cleanly, and the worker never starts", async () => {
    const inHook = deferred();
    const gate = deferred();
    const built = build((app) =>
      app.addHook("onReady", async () => {
        inHook.resolve();
        await gate.promise;
      }),
    );
    const { app, db, worker } = built;
    const workerStart = vi.spyOn(worker, "start");
    const exit = vi.fn();
    const stop = installShutdown({ app, db }, { exit, on: false });
    const starting = startServer(built, { port: 0, host: "127.0.0.1" }, { stopping: () => stop.stopping });
    await inHook.promise;
    // The start-up is still waiting on the gate: shutdown must not wait for it.
    await stop("SIGTERM");
    expect(exit).toHaveBeenCalledWith(0);
    expect(sqliteOf(db).open).toBe(false);
    gate.resolve();
    await expect(starting).rejects.toThrow(/shut down during start-up/);
    expect(workerStart).not.toHaveBeenCalled();
    expect(app.server.listening).toBe(false);
  });

  /** A server with a route that waits for `gate`; `entered` resolves once it is inside. */
  async function slowServer() {
    const entered = deferred();
    const gate = deferred();
    const built = build((app) =>
      app.get("/api/v1/test-slow", { config: { permission: "read" } }, async () => {
        entered.resolve();
        await gate.promise;
        return { done: true };
      }),
    );
    await startServer(built, { port: 0, host: "127.0.0.1" });
    const { port } = built.app.server.address() as AddressInfo;
    return { ...built, port, entered, gate };
  }

  /** GET over a keep-alive connection with node:http, or with fetch (undici, as the gateway and MCP use). */
  function keepAliveGet(client: "node:http" | "fetch", port: number, agent: http.Agent) {
    const url = `http://127.0.0.1:${port}/api/v1/test-slow`;
    if (client === "fetch") {
      return fetch(url).then(async (r) => ({ status: r.status, body: await r.text(), connection: r.headers.get("connection") }));
    }
    return new Promise<{ status: number; body: string; connection: string | null }>((resolve, reject) => {
      const req = http.get(url, { agent }, (res) => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (c: string) => (body += c));
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, body, connection: res.headers.connection ?? null }),
        );
      });
      req.on("error", reject);
    });
  }

  it.each(["node:http", "fetch"] as const)(
    "a keep-alive request (%s) in flight when the signal arrives gets its response, and the exit follows at once",
    async (client) => {
      const { app, db, port, entered, gate } = await slowServer();
      const agent = new http.Agent({ keepAlive: true });
      try {
        const response = keepAliveGet(client, port, agent);
        await entered.promise;
        const exits: { code: number; at: number }[] = [];
        const stopping = installShutdown(
          { app, db },
          { exit: (code) => exits.push({ code, at: Date.now() }), on: false },
        )("SIGTERM");
        // New connections are refused while the request in flight finishes.
        await vi.waitFor(() => expect(app.server.listening).toBe(false));
        await expect(
          new Promise((resolve, reject) => {
            const s = net.connect({ host: "127.0.0.1", port }, () => {
              s.destroy();
              resolve("connected");
            });
            s.on("error", reject);
          }),
        ).rejects.toMatchObject({ code: "ECONNREFUSED" });
        expect(exits).toEqual([]);
        const released = Date.now();
        gate.resolve();
        await expect(response).resolves.toEqual({
          status: 200,
          body: JSON.stringify({ done: true }),
          connection: "close",
        });
        // Not the 10 s deadline: the connection is closed with the response.
        await vi.waitFor(() => expect(exits.length).toBe(1), { timeout: 3_000 });
        expect(exits[0]?.code).toBe(0);
        expect((exits[0]?.at ?? Infinity) - released).toBeLessThan(2_000);
        await stopping;
        expect(sqliteOf(db).open).toBe(false);
      } finally {
        agent.destroy();
      }
    },
  );

  it("a keep-alive response already streaming at the signal does not hold the shutdown", async () => {
    // Its headers (keep-alive) went out before the signal, so only the
    // repeated idle sweep can close the connection once the body ends.
    const gate = deferred();
    const streaming = deferred();
    const built = build((app) =>
      app.get("/api/v1/test-stream", { config: { permission: "read" } }, async (_req, reply) => {
        const body = new PassThrough();
        body.write("first,");
        void gate.promise.then(() => body.end("last"));
        return reply.send(body);
      }),
    );
    const { app, db } = built;
    await startServer(built, { port: 0, host: "127.0.0.1" });
    const { port } = app.server.address() as AddressInfo;
    const agent = new http.Agent({ keepAlive: true });
    try {
      const response = new Promise<{ body: string; connection: string | undefined }>((resolve, reject) => {
        const req = http.get(`http://127.0.0.1:${port}/api/v1/test-stream`, { agent }, (res) => {
          let body = "";
          res.setEncoding("utf8");
          res.on("data", (c: string) => {
            body += c;
            streaming.resolve();
          });
          res.on("end", () => resolve({ body, connection: res.headers.connection }));
        });
        req.on("error", reject);
      });
      await streaming.promise;
      const exits: number[] = [];
      const stopping = installShutdown({ app, db }, { exit: (c) => exits.push(c), on: false })("SIGTERM");
      await vi.waitFor(() => expect(app.server.listening).toBe(false));
      const released = Date.now();
      gate.resolve();
      await expect(response).resolves.toEqual({ body: "first,last", connection: "keep-alive" });
      await vi.waitFor(() => expect(exits).toEqual([0]), { timeout: 3_000 });
      expect(Date.now() - released).toBeLessThan(2_000);
      await stopping;
      expect(sqliteOf(db).open).toBe(false);
    } finally {
      agent.destroy();
    }
  });

  it("an idle keep-alive connection does not hold the shutdown", async () => {
    const { app, db, port, gate } = await slowServer();
    gate.resolve();
    const agent = new http.Agent({ keepAlive: true });
    try {
      // Leaves one idle keep-alive socket in the agent's pool.
      await expect(keepAliveGet("node:http", port, agent)).resolves.toMatchObject({ status: 200 });
      const exit = vi.fn();
      const t0 = Date.now();
      await installShutdown({ app, db }, { exit, on: false })("SIGTERM");
      expect(exit).toHaveBeenCalledWith(0);
      expect(Date.now() - t0).toBeLessThan(2_000);
    } finally {
      agent.destroy();
    }
  });

  it("a delivered SIGINT runs the sequence through the registered handler", async () => {
    const { app } = fakeApp(async () => {});
    const db = createDb(":memory:");
    // The runner's own signal listeners are detached while signals are
    // emitted here, so only the handlers under test see them.
    const signals = ["SIGINT", "SIGTERM"] as const;
    const others = new Map(signals.map((s) => [s, process.listeners(s)]));
    const exit = vi.fn();
    installShutdown({ app, db }, { exit });
    const ours = new Map(signals.map((s) => [s, process.listeners(s).filter((l) => !others.get(s)?.includes(l))]));
    for (const s of signals) for (const l of others.get(s) ?? []) process.removeListener(s, l);
    try {
      expect(ours.get("SIGINT")).toHaveLength(1);
      process.emit("SIGINT");
      await vi.waitFor(() => expect(exit).toHaveBeenCalledWith(0));
      expect(app.close).toHaveBeenCalledTimes(1);
      expect(sqliteOf(db).open).toBe(false);
      // A second signal, of either kind, does nothing.
      process.emit("SIGINT");
      process.emit("SIGTERM");
      await new Promise((r) => setImmediate(r));
      expect(exit).toHaveBeenCalledTimes(1);
      expect(app.close).toHaveBeenCalledTimes(1);
    } finally {
      for (const s of signals) {
        for (const l of ours.get(s) ?? []) process.removeListener(s, l);
        for (const l of others.get(s) ?? []) process.on(s, l);
      }
    }
  });
});

/** A port that was free a moment ago (the kernel picked it). */
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address() as AddressInfo;
      s.close(() => resolve(port));
    });
  });
}

describe("the entry point", () => {
  it("SIGTERM ends the process within 10 seconds and leaves a clean database", async () => {
    const apiDir = fileURLToPath(new URL("..", import.meta.url));
    const dbPath = tempDbPath();
    const port = await freePort();
    // Built at run time: the repository is scanned for secret-looking literals.
    const admin = randomBytes(24).toString("hex");
    const env: NodeJS.ProcessEnv = {};
    for (const [k, v] of Object.entries(process.env)) if (!k.startsWith("F0_")) env[k] = v;
    Object.assign(env, {
      F0_DB_PATH: dbPath,
      F0_API_PORT: String(port),
      F0_ADMIN_TOKEN: admin,
      F0_INTERNAL_SECRET: randomBytes(24).toString("hex"),
      F0_MASTER_KEY: randomBytes(32).toString("base64"),
    });
    // node --import tsx (not npx): the child's PID is the server itself.
    const child = spawn(process.execPath, ["--import", "tsx", "src/server.ts"], {
      cwd: apiDir,
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let output = "";
    child.stdout.on("data", (c: Buffer) => (output += c.toString()));
    child.stderr.on("data", (c: Buffer) => (output += c.toString()));
    const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) =>
      child.once("exit", (code, signal) => resolve({ code, signal })),
    );
    const base = `http://127.0.0.1:${port}`;
    const auth = { authorization: `Bearer ${admin}` };
    try {
      await vi.waitFor(
        async () => {
          const res = await fetch(`${base}/api/v1/status`, { headers: auth });
          expect(res.status).toBe(200);
        },
        { timeout: 20_000, interval: 200 },
      );
      const created = await fetch(`${base}/api/v1/tokens`, {
        method: "POST",
        headers: { ...auth, "content-type": "application/json" },
        body: JSON.stringify({ type: "web_bug", memo: "shutdown test" }),
      });
      expect(created.status, output).toBeLessThan(300);
      const { id } = (await created.json()) as { id: string };

      // A request in flight on a keep-alive connection at the signal: its
      // headers and half its body are sent, the rest only after the signal.
      const body = JSON.stringify({ type: "web_bug", memo: "in flight at the signal" });
      const half = Math.floor(body.length / 2);
      const socket = net.connect({ host: "127.0.0.1", port });
      let raw = "";
      socket.setEncoding("utf8");
      socket.on("data", (c: string) => (raw += c));
      const socketClosed = new Promise<void>((resolve) => socket.once("close", () => resolve()));
      socket.on("error", () => {});
      await new Promise<void>((resolve) => socket.once("connect", () => resolve()));
      socket.write(
        "POST /api/v1/tokens HTTP/1.1\r\nHost: api.test\r\nConnection: keep-alive\r\n" +
          `Authorization: Bearer ${admin}\r\nContent-Type: application/json\r\n` +
          `Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body.slice(0, half)}`,
      );
      await new Promise((r) => setTimeout(r, 300));

      const t0 = Date.now();
      child.kill("SIGTERM");
      await new Promise((r) => setTimeout(r, 300));
      socket.write(body.slice(half));
      const result = await exited;
      const elapsed = Date.now() - t0;
      expect(result, output).toEqual({ code: 0, signal: null });
      expect(elapsed).toBeLessThan(3_000);
      // The request finished with its response, and the server closed the connection.
      await socketClosed;
      expect(raw).toMatch(/^HTTP\/1\.1 20\d /);
      expect(raw.toLowerCase()).toContain("connection: close");

      expect(walSize(dbPath)).toBe(0);
      const check = new Database(dbPath, { readonly: true });
      try {
        expect(check.pragma("integrity_check", { simple: true })).toBe("ok");
        expect(check.prepare("SELECT id FROM tokens WHERE id = ?").get(id)).toEqual({ id });
        expect(check.prepare("SELECT count(*) AS n FROM tokens WHERE memo = ?").get("in flight at the signal")).toEqual({
          n: 1,
        });
      } finally {
        check.close();
      }
    } finally {
      if (child.exitCode === null && child.signalCode === null && child.pid !== undefined) {
        process.kill(child.pid, "SIGKILL");
        await exited;
      }
    }
  }, 40_000);
});
