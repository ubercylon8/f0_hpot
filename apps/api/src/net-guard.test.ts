/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer as createHttpServer, type IncomingHttpHeaders, type Server } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TLSSocket } from "node:tls";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { CLONE_MAX_REDIRECTS, CloneRefusedError, guardedGet, isBlockedAddress } from "./net-guard.js";
import { buildServer } from "./server.js";

const BLOCKED = [
  "127.0.0.1",
  "127.255.255.254",
  "10.1.2.3",
  "172.16.0.1",
  "172.31.255.255",
  "192.168.1.1",
  "169.254.169.254",
  "0.0.0.0",
  "0.1.2.3",
  "::1",
  "::",
  "fe80::1",
  "fe80::1%eth0",
  "FE80::1",
  "fc00::1",
  "fd00:ec2::254",
  "FD00:EC2::254",
  "fec0::1",
  "::ffff:127.0.0.1",
  "::ffff:10.0.0.1",
  "::FFFF:7F00:1",
  "0:0:0:0:0:ffff:a9fe:a9fe",
  "0000:0000:0000:0000:0000:0000:0000:0001",
  "[::1]",
  // IPv4-compatible
  "::127.0.0.1",
  "::10.0.0.1",
  "::a9fe:a9fe",
  // NAT64 well-known prefix
  "64:ff9b::127.0.0.1",
  "64:ff9b::a9fe:a9fe",
  "64:FF9B:0:0:0:0:a00:1",
  // 6to4
  "2002:7f00:1::",
  "2002:a9fe:a9fe::1",
  "2002:c0a8:101::1",
  // carrier-grade NAT, first and last
  "100.64.0.0",
  "100.127.255.255",
  // IETF protocol assignments, first and last
  "192.0.0.0",
  "192.0.0.255",
  // benchmarking, first and last
  "198.18.0.0",
  "198.19.255.255",
  "::ffff:198.18.0.1",
  // NAT64 local-use prefix, whatever it embeds
  "64:ff9b:1::",
  "64:ff9b:1::cb00:710a",
  "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
  "64:FF9B:1:0:0:0:c633:6407",
  // multicast and above
  "224.0.0.1",
  "239.255.255.250",
  "240.0.0.1",
  "255.255.255.255",
  "ff02::1",
  // not an address: blocked
  "",
  "not-an-ip",
  "localhost",
  "127.1",
  "0x7f.1",
  "2130706433",
  "1.2.3",
  "203.0.113.10%eth0",
  "::ffff:999.0.0.1",
  "fe80::1::2",
];

const ALLOWED = [
  "203.0.113.10",
  "198.51.100.7",
  "192.0.2.1",
  "2001:db8::1",
  "2001:DB8::1",
  "2001:0db8:0000:0000:0000:0000:0000:0001",
  "100.63.255.255",
  "100.128.0.0",
  "172.32.0.0",
  "172.15.255.255",
  "::ffff:203.0.113.10",
  "::203.0.113.10",
  "64:ff9b::203.0.113.10",
  "64:ff9b::cb00:710a",
  "2002:cb00:710a::1",
  "2002:c633:6407::",
  // just outside the IETF protocol-assignments block
  "191.255.255.255",
  "192.0.1.0",
  // just outside the benchmarking range
  "198.17.255.255",
  "198.20.0.0",
  // just outside the NAT64 local-use prefix
  "64:ff9b:0:ffff:ffff:ffff:ffff:ffff",
  "64:ff9b:2::",
  // Teredo: allowed (it needs a relay to reach anything)
  "2001:0:cb00:710a:8000:63bf:3fff:fdd2",
];

describe("isBlockedAddress", () => {
  it.each(BLOCKED)("blocks %s", (ip) => {
    expect(isBlockedAddress(ip)).toBe(true);
  });
  it.each(ALLOWED)("allows %s", (ip) => {
    expect(isBlockedAddress(ip)).toBe(false);
  });
});

// ---------------------------------------------------------------------------

interface Seen {
  url: string;
  headers: IncomingHttpHeaders;
  servername?: string | false;
}

type Handler = (req: { url: string; headers: IncomingHttpHeaders }, res: import("node:http").ServerResponse) => void;

const servers: Server[] = [];

async function listen(server: Server, host = "127.0.0.1"): Promise<number> {
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, host, resolve));
  return (server.address() as AddressInfo).port;
}

/** A local HTTP server; every request it sees is recorded. */
async function httpServer(handler: Handler, host = "127.0.0.1") {
  const seen: Seen[] = [];
  const server = createHttpServer((req, res) => {
    seen.push({ url: req.url ?? "", headers: req.headers });
    handler({ url: req.url ?? "", headers: req.headers }, res);
  });
  const port = await listen(server, host);
  return { seen, port };
}

const ok: Handler = (_req, res) => {
  res.writeHead(200, { "content-type": "text/html" });
  res.end("<html><body>hello</body></html>");
};

/** /hop/<k>/<n> redirects to /hop/<k+1>/<n> until k = n, which answers 200. */
const hops: Handler = (req, res) => {
  const m = /^\/hop\/(\d+)\/(\d+)$/.exec(req.url);
  const k = Number(m?.[1] ?? 0);
  const n = Number(m?.[2] ?? 0);
  if (k < n) {
    res.writeHead(302, { location: `/hop/${k + 1}/${n}`, "set-cookie": "session=abc" });
    res.end();
    return;
  }
  ok(req, res);
};

async function refusal(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (err) {
    if (err instanceof CloneRefusedError) return err.reason;
    throw err;
  }
  throw new Error("expected a refusal");
}

const pinnedTo =
  (address: string, calls?: string[]) =>
  async (host: string): Promise<string[]> => {
    calls?.push(host);
    return [address];
  };

afterAll(async () => {
  await Promise.all(servers.map((s) => new Promise<void>((r) => s.close(() => r()))));
});

describe("guardedGet", () => {
  it("refuses a host that resolves to a blocked address before connecting", async () => {
    const { seen, port } = await httpServer(ok);
    const reason = await refusal(
      guardedGet(`http://evil.test:${port}/`, { allowPrivate: false, timeoutMs: 2000, resolve: pinnedTo("127.0.0.1") }),
    );
    expect(reason).toBe("private_address");
    expect(seen).toHaveLength(0);
  });

  it("refuses when any one of several addresses is blocked", async () => {
    const { seen, port } = await httpServer(ok);
    for (const list of [
      ["203.0.113.10", "127.0.0.1"],
      ["127.0.0.1", "203.0.113.10"],
      ["198.51.100.7", "203.0.113.10", "fd00:ec2::254"],
    ]) {
      const reason = await refusal(
        guardedGet(`http://multi.test:${port}/`, { allowPrivate: false, timeoutMs: 2000, resolve: async () => list }),
      );
      expect(reason, list.join(",")).toBe("private_address");
    }
    expect(seen).toHaveLength(0);
  });

  it("refuses literal and disguised loopback URLs", async () => {
    const { seen, port } = await httpServer(ok);
    for (const url of [
      `http://127.0.0.1:${port}/`,
      `http://[::1]:${port}/`,
      `http://2130706433:${port}/`,
      `http://0x7f.1:${port}/`,
      `http://0177.0.0.1:${port}/`,
      `http://127.1:${port}/`,
      `http://[::ffff:127.0.0.1]:${port}/`,
      `http://[::ffff:7f00:1]:${port}/`,
      `http://localhost:${port}/`,
      `http://0.0.0.0:${port}/`,
    ]) {
      expect(await refusal(guardedGet(url, { allowPrivate: false, timeoutMs: 2000 })), url).toBe("private_address");
    }
    expect(seen).toHaveLength(0);
  });

  it("connects to the address it checked", async () => {
    const { seen, port } = await httpServer(hops);
    const calls: string[] = [];
    const res = await guardedGet(`http://pinned.test:${port}/hop/0/1`, {
      allowPrivate: true,
      timeoutMs: 2000,
      resolve: pinnedTo("127.0.0.1", calls),
    });
    // The name does not exist; the fetch reached the checked address anyway.
    expect(res.status).toBe(200);
    expect(res.body.toString()).toContain("hello");
    expect(res.url).toBe(`http://pinned.test:${port}/hop/1/1`);
    // Resolved once per hop, by the guard.
    expect(calls).toEqual(["pinned.test", "pinned.test"]);
    expect(seen.map((s) => s.headers.host)).toEqual([`pinned.test:${port}`, `pinned.test:${port}`]);
  });

  it("connects to the first address and never falls back to another", async () => {
    const { seen, port } = await httpServer(ok);
    // Nothing listens on the first address; the second is the live server.
    await expect(
      guardedGet(`http://first.test:${port}/`, {
        allowPrivate: true,
        timeoutMs: 2000,
        resolve: async () => ["127.0.0.3", "127.0.0.1"],
      }),
    ).rejects.toMatchObject({ code: "ECONNREFUSED" });
    expect(seen).toHaveLength(0);
  });

  it("re-checks every redirect hop", async () => {
    const second = await httpServer(ok, "127.0.0.2");
    const first = await httpServer((_req, res) => {
      res.writeHead(302, { location: `http://inner.test:${second.port}/` });
      res.end();
    });
    const resolve = async (host: string) => (host === "inner.test" ? ["127.0.0.2"] : ["127.0.0.1"]);
    const reason = await refusal(
      guardedGet(`http://outer.test:${first.port}/`, {
        allowPrivate: false,
        timeoutMs: 2000,
        resolve,
        blocked: (ip) => ip === "127.0.0.2",
      }),
    );
    expect(reason).toBe("private_address");
    expect(first.seen).toHaveLength(1);
    expect(second.seen).toHaveLength(0);
  });

  it("follows 5 redirects and refuses the 6th", async () => {
    expect(CLONE_MAX_REDIRECTS).toBe(5);
    const { seen, port } = await httpServer(hops);
    const opts = { allowPrivate: true, timeoutMs: 5000 };
    const res = await guardedGet(`http://127.0.0.1:${port}/hop/0/5`, opts);
    expect(res.status).toBe(200);
    expect(seen).toHaveLength(6);
    seen.length = 0;
    expect(await refusal(guardedGet(`http://127.0.0.1:${port}/hop/0/6`, opts))).toBe("too_many_redirects");
    // The 6th redirect is not followed.
    expect(seen).toHaveLength(6);
  });

  it("refuses other schemes, user information and port 0", async () => {
    for (const url of [
      "file:///etc/passwd",
      "ftp://example.com/",
      "gopher://example.com/",
      "data:text/html,hello",
      "javascript:alert(1)",
      "not a url",
      "http://user:pass@example.com/",
      "http://user@example.com/",
      "http://example.com:0/",
    ]) {
      expect(await refusal(guardedGet(url, { allowPrivate: true, timeoutMs: 2000 })), url).toBe("bad_scheme");
    }
  });

  it("refuses a redirect to another scheme or to a URL with user information", async () => {
    for (const location of ["file:///etc/passwd", "gopher://example.com/", "http://u:p@example.com/"]) {
      const { port } = await httpServer((_req, res) => {
        res.writeHead(301, { location });
        res.end();
      });
      expect(await refusal(guardedGet(`http://127.0.0.1:${port}/`, { allowPrivate: true, timeoutMs: 2000 })), location).toBe(
        "bad_scheme",
      );
    }
  });

  it("refuses a name that does not resolve", async () => {
    for (const resolve of [async () => [], async () => Promise.reject(new Error("ENOTFOUND")), async () => ["no.such"]]) {
      expect(
        await refusal(guardedGet("http://nowhere.test/", { allowPrivate: true, timeoutMs: 2000, resolve })),
      ).toBe("unresolvable");
    }
  });

  it("sends no cookie, credential or Referer to a redirect target", async () => {
    const { seen, port } = await httpServer(hops);
    await guardedGet(`http://127.0.0.1:${port}/hop/0/2`, { allowPrivate: true, timeoutMs: 2000 });
    expect(seen).toHaveLength(3);
    for (const s of seen) {
      expect(s.headers.cookie).toBeUndefined();
      expect(s.headers.authorization).toBeUndefined();
      expect(s.headers.referer).toBeUndefined();
    }
  });

  it("stops reading past the body cap and closes the connection", async () => {
    let closed!: () => void;
    const serverClosed = new Promise<void>((r) => (closed = r));
    const { port } = await httpServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/html" });
      const chunk = Buffer.alloc(16 * 1024, 0x61);
      const timer = setInterval(() => res.write(chunk), 1);
      res.on("close", () => {
        clearInterval(timer);
        closed();
      });
    });
    await expect(
      guardedGet(`http://127.0.0.1:${port}/`, { allowPrivate: true, timeoutMs: 5000, maxBytes: 64 * 1024 }),
    ).rejects.toThrow(/exceeds 65536 bytes/);
    await serverClosed;
  });

  it("refuses a declared length over the cap without reading it", async () => {
    const { port } = await httpServer((_req, res) => {
      res.writeHead(200, { "content-length": String(10 * 1024 * 1024) });
      res.write("x");
    });
    await expect(guardedGet(`http://127.0.0.1:${port}/`, { allowPrivate: true, timeoutMs: 2000 })).rejects.toThrow(
      /exceeds 5242880 bytes/,
    );
  });

  it("bounds the total time across hops, not each hop", async () => {
    const { seen, port } = await httpServer((req, res) => {
      setTimeout(() => hops(req, res), 150);
    });
    const started = Date.now();
    await expect(
      guardedGet(`http://127.0.0.1:${port}/hop/0/5`, { allowPrivate: true, timeoutMs: 400 }),
    ).rejects.toThrow(/timed out after 400 ms/);
    expect(Date.now() - started).toBeLessThan(1500);
    expect(seen.length).toBeLessThan(5);
  });
});

// ---------------------------------------------------------------------------

describe("guardedGet over TLS", () => {
  let dir: string;
  const cert = (name: string) => {
    execFileSync(
      "openssl",
      [
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", join(dir, `${name}.key`), "-out", join(dir, `${name}.crt`), "-days", "2",
        "-subj", `/CN=${name}`, "-addext", `subjectAltName=DNS:${name}`,
      ],
      { stdio: "ignore" },
    );
    return { key: readFileSync(join(dir, `${name}.key`)), cert: readFileSync(join(dir, `${name}.crt`)) };
  };
  let pinned: { key: Buffer; cert: Buffer };
  let other: { key: Buffer; cert: Buffer };

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "f0-net-guard-"));
    pinned = cert("pinned.test");
    other = cert("other.test");
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  async function httpsServer(creds: { key: Buffer; cert: Buffer }, handler: Handler = ok) {
    const seen: Seen[] = [];
    const server = createHttpsServer(creds, (req, res) => {
      seen.push({ url: req.url ?? "", headers: req.headers, servername: (req.socket as TLSSocket).servername ?? undefined });
      handler({ url: req.url ?? "", headers: req.headers }, res);
    });
    const port = await listen(server as unknown as Server);
    return { seen, port };
  }

  it("verifies the certificate against the host name, on the pinned address", async () => {
    const { seen, port } = await httpsServer(pinned);
    const base = { allowPrivate: true, timeoutMs: 3000, resolve: pinnedTo("127.0.0.1") };
    // A self-signed certificate is refused: verification is on.
    await expect(guardedGet(`https://pinned.test:${port}/`, base)).rejects.toMatchObject({
      code: "DEPTH_ZERO_SELF_SIGNED_CERT",
    });
    // Trusted, it is accepted for the name it was issued to, sent as SNI.
    const res = await guardedGet(`https://pinned.test:${port}/`, { ...base, ca: pinned.cert });
    expect(res.status).toBe(200);
    expect(seen.at(-1)?.servername).toBe("pinned.test");
  });

  it("refuses a trusted certificate issued to another name", async () => {
    const { port } = await httpsServer(other);
    await expect(
      guardedGet(`https://pinned.test:${port}/`, {
        allowPrivate: true,
        timeoutMs: 3000,
        resolve: pinnedTo("127.0.0.1"),
        ca: other.cert,
      }),
    ).rejects.toMatchObject({ code: "ERR_TLS_CERT_ALTNAME_INVALID" });
  });

  it("refuses a redirect from https: to http:", async () => {
    const plain = await httpServer(ok);
    const { port } = await httpsServer(pinned, (_req, res) => {
      res.writeHead(302, { location: `http://pinned.test:${plain.port}/` });
      res.end();
    });
    const reason = await refusal(
      guardedGet(`https://pinned.test:${port}/`, {
        allowPrivate: true,
        timeoutMs: 3000,
        resolve: pinnedTo("127.0.0.1"),
        ca: pinned.cert,
      }),
    );
    expect(reason).toBe("bad_scheme");
    expect(plain.seen).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------

describe("website clone", () => {
  const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_CLONE_ALLOW_PRIVATE"] as const;
  const saved: Record<string, string | undefined> = {};
  for (const v of ENV) saved[v] = process.env[v];
  afterEach(() => {
    for (const v of ENV) {
      if (saved[v] === undefined) delete process.env[v];
      else process.env[v] = saved[v];
    }
  });

  async function openServer() {
    delete process.env.F0_ADMIN_TOKEN;
    delete process.env.F0_INTERNAL_SECRET;
    const { app } = buildServer({ dbPath: ":memory:" });
    await app.ready();
    return app;
  }

  const create = (app: Awaited<ReturnType<typeof openServer>>, target: string) =>
    app.inject({ method: "POST", url: "/api/v1/tokens", payload: { type: "cloned_website", config: { target_url: target } } });

  it("the clone route answers 400 clone_refused", async () => {
    delete process.env.F0_CLONE_ALLOW_PRIVATE;
    const { seen, port } = await httpServer(ok);
    const app = await openServer();
    try {
      const res = await create(app, `http://127.0.0.1:${port}/`);
      expect(res.statusCode).toBe(400);
      expect(res.json()).toEqual({ error: "clone_refused", reason: "private_address" });
      // Nothing was created, and the target saw nothing.
      expect((await app.inject({ method: "GET", url: "/api/v1/tokens" })).json()).toEqual([]);
      expect(seen).toHaveLength(0);

      // A token cloned while allowed is refused on re-clone once it is not.
      process.env.F0_CLONE_ALLOW_PRIVATE = "1";
      const made = await create(app, `http://127.0.0.1:${port}/`);
      expect(made.statusCode).toBe(201);
      const { id } = made.json() as { id: string };
      delete process.env.F0_CLONE_ALLOW_PRIVATE;
      const rc = await app.inject({ method: "POST", url: `/api/v1/tokens/${id}/reclone` });
      expect(rc.statusCode).toBe(400);
      expect(rc.json()).toEqual({ error: "clone_refused", reason: "private_address" });
      const detail = (await app.inject({ method: "GET", url: `/api/v1/tokens/${id}` })).json() as {
        config: Record<string, unknown>;
      };
      expect(detail.config["clone_status"]).toBe("failed");
    } finally {
      await app.close();
    }
  });

  it("refuses a clone target over 2048 characters before fetching it", async () => {
    process.env.F0_CLONE_ALLOW_PRIVATE = "1";
    const { seen, port } = await httpServer(ok);
    const app = await openServer();
    try {
      const prefix = `http://127.0.0.1:${port}/`;
      const at = (n: number) => `${prefix}${"c".repeat(n - prefix.length)}`;
      const over = await create(app, at(2049));
      expect(over.statusCode).toBe(400);
      expect(seen).toHaveLength(0);
      const at2048 = await create(app, at(2048));
      expect(at2048.statusCode).toBe(201);
      expect(seen).toHaveLength(1);
    } finally {
      await app.close();
    }
  });

  it("F0_CLONE_ALLOW_PRIVATE=1 lifts the address check only", async () => {
    process.env.F0_CLONE_ALLOW_PRIVATE = "1";
    const { port } = await httpServer(hops);
    const app = await openServer();
    try {
      const res = await create(app, `http://127.0.0.1:${port}/hop/0/1`);
      expect(res.statusCode).toBe(201);
      const { id } = res.json() as { id: string };
      const file = await app.inject({ method: "GET", url: `/api/v1/tokens/${id}/files/0` });
      expect(file.body).toContain("hello");
      expect(file.body).toContain("pixel.gif");

      const tooMany = await create(app, `http://127.0.0.1:${port}/hop/0/6`);
      expect(tooMany.statusCode).toBe(400);
      expect(tooMany.json()).toEqual({ error: "clone_refused", reason: "too_many_redirects" });

      for (const target of ["file:///etc/passwd", "ftp://example.com/", "http://user:pass@example.com/", `http://127.0.0.1:0/`]) {
        const refused = await create(app, target);
        expect(refused.statusCode, target).toBe(400);
        expect(refused.json(), target).toEqual({ error: "clone_refused", reason: "bad_scheme" });
      }
    } finally {
      await app.close();
    }
  });
});
