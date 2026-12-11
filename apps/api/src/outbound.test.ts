/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { execFileSync } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import fs from "node:fs";
import { createServer, type IncomingHttpHeaders, type Server } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { eq } from "drizzle-orm";
import { buildServer } from "./server.js";
import { alertChannels, alertDeliveries, alerts, auditLog } from "./db/schema.js";
import { REPLY_WITHHELD, scrubbedReply } from "./alerts/http.js";
import { enqueueAlert } from "./alerts/outbox.js";
import { failureClass, SendError, type AlertPayload } from "./alerts/types.js";
import { webhookSender } from "./alerts/webhook.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_MASTER_KEY", "F0_MASTER_KEY_FILE", "F0_MASTER_KEY_OLD"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

/** Longer than any retry delay up to the third attempt (2 min + 20 %). */
const STEP = 3 * 60_000;

afterEach(() => {
  vi.restoreAllMocks();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

interface Request {
  url: string;
  headers: IncomingHttpHeaders;
  body: string;
}

const servers: Server[] = [];
afterAll(async () => {
  await Promise.all(servers.map((s) => new Promise<void>((r) => s.close(() => r()))));
});

/** A local receiver on 127.0.0.1; `answer` decides each reply. */
async function receiver(answer: (req: Request) => { status: number; body?: string; headers?: Record<string, string> }) {
  const seen: Request[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const r = { url: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString("utf8") };
      seen.push(r);
      const a = answer(r);
      res.writeHead(a.status, a.headers ?? {});
      res.end(a.body ?? "");
    });
  });
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as AddressInfo).port;
  return { seen, port, url: `http://127.0.0.1:${port}` };
}

/** A local HTTPS server with a self-signed certificate: every fetch to it is a TLS failure. */
async function selfSignedServer(): Promise<number> {
  const dir = fs.mkdtempSync(join(tmpdir(), "f0-outbound-"));
  try {
    execFileSync(
      "openssl",
      [
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem"), "-days", "2", "-subj", "/CN=self.test",
      ],
      { stdio: "ignore" },
    );
    const server = createHttpsServer(
      { key: fs.readFileSync(join(dir, "k.pem")), cert: fs.readFileSync(join(dir, "c.pem")) },
      (_req, res) => res.writeHead(200).end("{}"),
    );
    servers.push(server as unknown as Server);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    return (server.address() as AddressInfo).port;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** A port nothing listens on. */
async function closedPort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  const port = (s.address() as AddressInfo).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

/** An open-mode API with an injected clock (plaintext secrets unless `sealed`). */
async function setup(opts: { sealed?: boolean } = {}) {
  delete process.env.F0_ADMIN_TOKEN;
  delete process.env.F0_INTERNAL_SECRET;
  delete process.env.F0_MASTER_KEY_FILE;
  delete process.env.F0_MASTER_KEY_OLD;
  if (opts.sealed) process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
  else delete process.env.F0_MASTER_KEY;
  const clock = { t: Date.now() };
  const built = buildServer({ dbPath: ":memory:", now: () => clock.t });
  await built.app.ready();
  const { app, db, worker } = built;

  const channel = async (kind: string, config: Record<string, unknown>, label = kind) => {
    const res = await app.inject({ method: "POST", url: "/api/v1/alert-channels", payload: { kind, label, config } });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const enqueue = (channelIds: string[]) => {
    const iso = new Date(clock.t).toISOString();
    const id = enqueueAlert(
      db,
      {
        kind: "incident",
        incidentId: "inc_1",
        tokenId: "tok1",
        severity: "high",
        payload: {
          kind: "incident",
          incidentId: "inc_1",
          tokenId: "tok1",
          tokenType: "web_bug",
          severity: "high",
          seenAt: iso,
          receivedAt: iso,
          event: {
            kind: "http",
            tokenHint: "tok1",
            timestamp: iso,
            sourceIp: "203.0.113.9",
            http: { method: "GET", host: "tok1.t.example.invalid", path: "/tok1/pixel.gif" },
          },
        },
      },
      channelIds,
      new Date(clock.t),
      24,
    );
    if (!id) throw new Error("enqueue wrote nothing");
    clock.t += 1;
    return id;
  };
  const tickAfter = async (ms: number) => {
    clock.t += ms;
    await worker.tick();
  };
  const listed = async () =>
    (await app.inject({ method: "GET", url: "/api/v1/alert-channels" })).json() as {
      id: string;
      config: Record<string, unknown>;
      health: { lastError: string | null; state: string };
    }[];
  const listedOne = async (id: string) => {
    const c = (await listed()).find((x) => x.id === id);
    if (!c) throw new Error(`channel ${id} not listed`);
    return c;
  };
  const deliveries = async (id: string) =>
    (await app.inject({ method: "GET", url: `/api/v1/alert-channels/${id}/deliveries` })).json() as {
      status: string;
      lastError: string | null;
    }[];
  const systemAlerts = () =>
    db
      .select({ payload: alerts.payload })
      .from(alerts)
      .where(eq(alerts.kind, "system"))
      .all()
      .map((a) => a.payload as AlertPayload);
  return { app, db, worker, clock, channel, enqueue, tickAfter, listed, listedOne, deliveries, systemAlerts };
}

// ---------------------------------------------------------------------------

describe("no redirects for senders", () => {
  it("a redirect is a failed delivery and is not followed", async () => {
    const b = await receiver(() => ({ status: 200, body: "{}" }));
    const a = await receiver(() => ({ status: 302, headers: { location: `${b.url}/landed` } }));
    const s = await setup();
    try {
      for (const kind of ["webhook", "elasticsearch", "loki"]) {
        const id = await s.channel(kind, { url: `${a.url}/in` });
        s.enqueue([id]);
        await s.tickAfter(0);
        const [attempt] = await s.deliveries(id);
        expect(attempt?.status, kind).toBe("pending");
        expect(attempt?.lastError, kind).toMatch(/refused redirect \(HTTP 302\)/);
        const row = s.db.select().from(alertChannels).where(eq(alertChannels.id, id)).get();
        expect(row?.lastErrorClass, kind).toBe("refused redirect");
        await s.app.inject({ method: "PATCH", url: `/api/v1/alert-channels/${id}`, payload: { enabled: false } });
      }
      expect(a.seen).toHaveLength(3);
      expect(b.seen).toHaveLength(0);
    } finally {
      await s.app.close();
    }
  });
});

// ---------------------------------------------------------------------------

describe("webhook signing", () => {
  const secret = () => randomBytes(24).toString("hex");
  const verify = (seen: Request, key: string) => {
    const m = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(String(seen.headers["x-f0-signature-256"]));
    expect(m, String(seen.headers["x-f0-signature-256"])).not.toBeNull();
    const [, t, v1] = m as RegExpExecArray;
    expect(v1).toBe(createHmac("sha256", key).update(`${t}.${seen.body}`).digest("hex"));
    return Number(t);
  };

  it("an hmac webhook signs the body and does not send the secret", async () => {
    const r = await receiver(() => ({ status: 200 }));
    const key = secret();
    const s = await setup({ sealed: true });
    try {
      const id = await s.channel("webhook", { url: `${r.url}/hook`, secret: key });
      s.enqueue([id]);
      await s.tickAfter(0);
      const [seen] = r.seen;
      if (!seen) throw new Error("nothing received");
      const t = verify(seen, key);
      expect(Math.abs(t - Math.floor(Date.now() / 1000))).toBeLessThanOrEqual(5);
      expect(seen.headers["x-f0-signature"]).toBeUndefined();
      expect(JSON.stringify(seen.headers)).not.toContain(key);
      expect(JSON.parse(seen.body)).toMatchObject({ tokenId: "tok1" });
    } finally {
      await s.app.close();
    }
  });

  it("each attempt is signed afresh with its own timestamp", async () => {
    const r = await receiver(() => ({ status: 200 }));
    const key = secret();
    const config = { url: `${r.url}/hook`, secret: key, signing: "hmac" };
    const alert = {
      alertId: "a1",
      kind: "incident",
      incidentId: "inc_1",
      tokenId: "tok1",
      tokenType: "web_bug",
      severity: "low",
      seenAt: "2026-12-11T00:00:00.000Z",
      receivedAt: "2026-12-11T00:00:00.000Z",
      event: { kind: "http", tokenHint: "tok1", timestamp: "2026-12-11T00:00:00.000Z", sourceIp: "203.0.113.9" },
    } as AlertPayload;
    const now = vi.spyOn(Date, "now");
    const base = Date.now();
    now.mockReturnValue(base);
    await webhookSender.send(config, alert);
    now.mockReturnValue(base + 120_000);
    await webhookSender.send(config, alert);
    now.mockRestore();
    const [first, second] = r.seen.map((seen) => verify(seen, key));
    expect((second ?? 0) - (first ?? 0)).toBe(120);
  });

  it("a new webhook channel is hmac; a stored one without the field is legacy and still sends the old header", async () => {
    const r = await receiver(() => ({ status: 200 }));
    const key = secret();
    const s = await setup();
    try {
      const id = await s.channel("webhook", { url: `${r.url}/hook`, secret: key });
      expect((await s.listedOne(id)).config["signing"]).toBe("hmac");
      // As stored before the field existed.
      const row = s.db.select().from(alertChannels).where(eq(alertChannels.id, id)).get();
      const { signing: _dropped, ...old } = row?.config as Record<string, unknown>;
      s.db.update(alertChannels).set({ config: old }).where(eq(alertChannels.id, id)).run();
      expect((await s.listedOne(id)).config["signing"]).toBe("legacy");

      s.enqueue([id]);
      await s.tickAfter(0);
      expect(r.seen[0]?.headers["x-f0-signature"]).toBe(key);
      expect(r.seen[0]?.headers["x-f0-signature-256"]).toBeUndefined();
    } finally {
      await s.app.close();
    }
  });

  it("an operator can switch a legacy channel to hmac, and the read says which is in use", async () => {
    const r = await receiver(() => ({ status: 200 }));
    const key = secret();
    const s = await setup({ sealed: true });
    try {
      const id = await s.channel("webhook", { url: `${r.url}/hook`, secret: key, signing: "legacy" });
      expect((await s.listedOne(id)).config["signing"]).toBe("legacy");
      const sealedBefore = s.db.select().from(alertChannels).where(eq(alertChannels.id, id)).get()?.config as Record<
        string,
        unknown
      >;
      expect(String(sealedBefore["secret"])).toMatch(/^f0enc:v1:/);

      // A PATCH carrying only the signing: the sealed fields stay exactly as stored.
      let res = await s.app.inject({ method: "PATCH", url: `/api/v1/alert-channels/${id}`, payload: { config: { signing: "hmac" } } });
      expect(res.statusCode, res.body).toBe(200);
      const after = s.db.select().from(alertChannels).where(eq(alertChannels.id, id)).get()?.config as Record<string, unknown>;
      expect(after).toEqual({ ...sealedBefore, signing: "hmac" });
      expect((await s.listedOne(id)).config).toMatchObject({ signing: "hmac", url: `${r.url}/hook`, secret: "•••" });

      s.enqueue([id]);
      await s.tickAfter(0);
      verify(r.seen[0] as Request, key);
      expect(r.seen[0]?.headers["x-f0-signature"]).toBeUndefined();

      // An edit form that does not know the field keeps the stored signing.
      res = await s.app.inject({
        method: "PATCH",
        url: `/api/v1/alert-channels/${id}`,
        payload: { config: { url: `${r.url}/hook2`, secret: "•••" } },
      });
      expect(res.statusCode, res.body).toBe(200);
      expect((await s.listedOne(id)).config["signing"]).toBe("hmac");

      // And back: an operator can undo it.
      res = await s.app.inject({ method: "PATCH", url: `/api/v1/alert-channels/${id}`, payload: { config: { signing: "legacy" } } });
      expect(res.statusCode, res.body).toBe(200);
      expect((await s.listedOne(id)).config["signing"]).toBe("legacy");
      s.enqueue([id]);
      await s.tickAfter(0);
      expect(r.seen[1]?.headers["x-f0-signature"]).toBe(key);
      expect(r.seen[1]?.url).toBe("/hook2");

      // Both switches are audited with the old and new value, never the secret.
      const rows = s.db
        .select()
        .from(auditLog)
        .where(eq(auditLog.action, "channel.update"))
        .all();
      const details = rows.map((row) => row.detail);
      expect(details).toContainEqual({ signing: { from: "legacy", to: "hmac" } });
      expect(details).toContainEqual({ signing: { from: "hmac", to: "legacy" } });
      expect(JSON.stringify(rows)).not.toContain(key);

      // Signing is for webhooks alone; and it is one of the two values.
      res = await s.app.inject({ method: "PATCH", url: `/api/v1/alert-channels/${id}`, payload: { config: { signing: "none" } } });
      expect(res.statusCode).toBe(400);
      const loki = await s.channel("loki", { url: `${r.url}/loki` });
      res = await s.app.inject({ method: "PATCH", url: `/api/v1/alert-channels/${loki}`, payload: { config: { signing: "hmac" } } });
      expect(res.statusCode).toBe(400);
      expect((await s.listedOne(loki)).config["signing"]).toBeUndefined();
    } finally {
      await s.app.close();
    }
  });

  it("a webhook without a secret sends neither header", async () => {
    const r = await receiver(() => ({ status: 200 }));
    const s = await setup();
    try {
      const id = await s.channel("webhook", { url: `${r.url}/hook` });
      expect((await s.listedOne(id)).config["signing"]).toBe("hmac");
      s.enqueue([id]);
      await s.tickAfter(0);
      expect(r.seen).toHaveLength(1);
      expect(r.seen[0]?.headers["x-f0-signature-256"]).toBeUndefined();
      expect(r.seen[0]?.headers["x-f0-signature"]).toBeUndefined();
    } finally {
      await s.app.close();
    }
  });
});

// ---------------------------------------------------------------------------

describe("failure class", () => {
  it("classifies failures", () => {
    expect(failureClass(new SendError("x", 503))).toBe("HTTP 503");
    expect(failureClass(new SendError("x", 302))).toBe("refused redirect");
    expect(failureClass(Object.assign(new Error("x"), { name: "AbortError" }))).toBe("timeout");
    expect(failureClass(Object.assign(new Error("x"), { name: "TimeoutError" }))).toBe("timeout");
    expect(failureClass(new TypeError("fetch failed", { cause: { code: "ECONNREFUSED" } }))).toBe("connection refused");
    expect(failureClass(new TypeError("fetch failed", { cause: { code: "DEPTH_ZERO_SELF_SIGNED_CERT" } }))).toBe("TLS error");
    expect(failureClass(new TypeError("fetch failed", { cause: { code: "ERR_TLS_CERT_ALTNAME_INVALID" } }))).toBe("TLS error");
    expect(failureClass(new TypeError("fetch failed", { cause: { code: "CERT_HAS_EXPIRED" } }))).toBe("TLS error");
    expect(failureClass(new Error("boom"))).toBe("other");
    expect(failureClass("boom")).toBe("other");
  });

  it("channel_failing carries the class, not the receiver's words", async () => {
    let down = true;
    const failing = await receiver(() =>
      down ? { status: 503, body: "RECEIVER-BODY-MARKER", headers: { "x-reply": "RECEIVER-HEADER-MARKER" } } : { status: 200 },
    );
    const observer = await receiver(() => ({ status: 200 }));
    const s = await setup();
    try {
      const es = await s.channel("elasticsearch", { url: failing.url }, "es");
      const watch = await s.channel("webhook", { url: `${observer.url}/hook` }, "watch");
      s.enqueue([es]);
      await s.tickAfter(0);
      await s.tickAfter(STEP);
      await s.tickAfter(STEP);
      await s.tickAfter(0); // the observer delivers the system alert
      const failingAlert = s.systemAlerts().find((a) => a.system?.code === "channel_failing");
      expect(failingAlert?.system?.message).toContain("HTTP 503");
      expect(s.db.select().from(alertChannels).where(eq(alertChannels.id, es)).get()?.lastErrorClass).toBe("HTTP 503");

      down = false;
      await s.tickAfter(STEP);
      await s.tickAfter(0);
      expect(s.systemAlerts().some((a) => a.system?.code === "channel_recovered")).toBe(true);

      const everything = JSON.stringify(s.systemAlerts()) + observer.seen.map((r) => r.body).join("");
      expect(everything).not.toContain("RECEIVER-BODY-MARKER");
      expect(everything).not.toContain("RECEIVER-HEADER-MARKER");
      expect(observer.seen.length).toBeGreaterThanOrEqual(2);
      // The console still shows it.
      expect((await s.app.inject({ method: "GET", url: "/api/v1/alert-channels" })).body).toContain("RECEIVER-BODY-MARKER");
      expect(watch).toBeTruthy();
    } finally {
      await s.app.close();
    }
  });
});

// ---------------------------------------------------------------------------

describe("no channel URL in any error", () => {
  const MARKER = "PATHMARKER7q";
  const QMARKER = "QUERYMARKER9z";

  /** Everything written to stdout/stderr, through pino or the console. */
  function captureLogs(): string[] {
    const out: string[] = [];
    const record = (args: unknown[]) => out.push(args.map((a) => (Buffer.isBuffer(a) ? a.toString() : String(a))).join(" "));
    for (const m of ["log", "info", "warn", "error", "debug"] as const) {
      vi.spyOn(console, m).mockImplementation((...args: unknown[]) => record(args));
    }
    const write = fs.write;
    const writeSync = fs.writeSync;
    vi.spyOn(fs, "writeSync").mockImplementation(((fd: number, data: unknown, ...rest: unknown[]) => {
      record([data]);
      return (writeSync as (...a: unknown[]) => number)(fd, data, ...rest);
    }) as typeof fs.writeSync);
    vi.spyOn(fs, "write").mockImplementation(((fd: number, data: unknown, ...rest: unknown[]) => {
      record([data]);
      return (write as (...a: unknown[]) => void)(fd, data, ...rest);
    }) as typeof fs.write);
    vi.spyOn(process.stdout, "write").mockImplementation((chunk: unknown) => {
      record([chunk]);
      return true;
    });
    vi.spyOn(process.stderr, "write").mockImplementation((chunk: unknown) => {
      record([chunk]);
      return true;
    });
    return out;
  }

  it("no failure puts the channel URL in errors, alerts, responses, the audit log or logs", async () => {
    const dead = await closedPort();
    const tlsPort = await selfSignedServer();
    const redirecting = await receiver(() => ({
      status: 302,
      headers: { location: `http://elsewhere.test/${MARKER}?k=${QMARKER}` },
    }));
    // Echoes the request line and body in a 500, as some proxies do.
    const echoing = await receiver((req) => ({ status: 500, body: `bad request to ${req.url}: ${req.body}` }));
    const observer = await receiver(() => ({ status: 200 }));
    const logs = captureLogs();
    const s = await setup();
    try {
      const watch = await s.channel("webhook", { url: `${observer.url}/hook` }, "watch");
      const urls = [
        // Unparsable: a space in the host.
        `http://exa mple.test/${MARKER}?k=${QMARKER}`,
        `http://[bad/${MARKER}?k=${QMARKER}`,
        // Fails to connect.
        `http://127.0.0.1:${dead}/${MARKER}?k=${QMARKER}`,
        // fetch refuses user information, quoting the URL in its own error.
        `http://user:${QMARKER}@127.0.0.1:${dead}/${MARKER}`,
      ];
      const ids: string[] = [];
      for (const kind of ["webhook", "elasticsearch", "loki"]) {
        for (const [n, url] of urls.entries()) {
          const id = await s.channel(kind, { url: "https://placeholder.example.com/x" }, `${kind}-${n}`);
          // Stored as such a URL would be by an older version, past validation.
          s.db.update(alertChannels).set({ config: { url } }).where(eq(alertChannels.id, id)).run();
          ids.push(id);
        }
        // Valid URLs, created through the API (and so through its audit log).
        ids.push(await s.channel(kind, { url: `https://127.0.0.1:${tlsPort}/${MARKER}?k=${QMARKER}` }, `${kind}-tls`));
        ids.push(await s.channel(kind, { url: `${redirecting.url}/in` }, `${kind}-redirect`));
      }
      const echoId = await s.channel("elasticsearch", { url: `${echoing.url}/${MARKER}?k=${QMARKER}` }, "es-echo");
      ids.push(echoId);
      s.enqueue(ids);
      await s.tickAfter(0);
      await s.tickAfter(STEP);
      await s.tickAfter(STEP);
      await s.tickAfter(0);

      const tests: string[] = [];
      for (const id of ids) {
        const res = await s.app.inject({ method: "POST", url: `/api/v1/alert-channels/${id}/test` });
        expect(res.statusCode).toBe(400);
        tests.push(res.body);
      }
      // The failures were recorded, in fixed words.
      const errors = s.db.select({ e: alertDeliveries.lastError }).from(alertDeliveries).all().map((r) => r.e);
      expect(errors.filter((e) => e !== null).length).toBeGreaterThanOrEqual(ids.length);
      expect(errors.join("\n")).toMatch(/url is not a valid http\(s\) url/);
      expect(errors.join("\n")).toMatch(/request failed: connection refused/);
      expect(errors.join("\n")).toMatch(/request failed: TLS error/);
      expect(errors.join("\n")).toMatch(/refused redirect \(HTTP 302\)/);
      // The echo is quoted, without the URL's parts.
      expect(errors.join("\n")).toMatch(/elasticsearch responded 500: bad request to \[url\]/);
      expect(echoing.seen.length).toBeGreaterThanOrEqual(1);
      expect(tests.join("\n")).toMatch(/request failed: other \(ERR_INVALID_URL|request failed: other/);
      expect(s.systemAlerts().filter((a) => a.system?.code === "channel_failing")).toHaveLength(ids.length);

      const channels = (await s.listed()).map(({ config: { url: _shown, ...config }, ...rest }) => ({ ...rest, config }));
      const deliveries = await Promise.all(ids.map((id) => s.deliveries(id)));
      const stored = s.db.select().from(alertChannels).all().map(({ config: _c, ...rest }) => rest);
      const places = {
        lastErrors: errors,
        stored,
        channels,
        deliveries,
        systemAlerts: s.systemAlerts(),
        observer: observer.seen.map((r) => r.body),
        tests,
        audit: s.db.select().from(auditLog).all(),
        logs,
      };
      // The audit search is live: the channels created above are in it.
      expect(places.audit.some((r) => r.action === "channel.create")).toBe(true);
      for (const [where, value] of Object.entries(places)) {
        const text = JSON.stringify(value);
        expect(text, where).not.toContain(MARKER);
        expect(text, where).not.toContain(QMARKER);
      }
      // The capture is live: the server's own request log is in it.
      expect(logs.join("\n")).toContain("/api/v1/alert-channels");
      expect(watch).toBeTruthy();
    } finally {
      await s.app.close();
    }
  });

  it("a receiver that echoes the URL in its reply has it removed from last_error", async () => {
    const echo = await receiver((req) => ({ status: 400, body: `no route for ${req.url} here` }));
    const s = await setup();
    try {
      const id = await s.channel("loki", { url: `${echo.url}/${MARKER}?k=${QMARKER}` });
      s.enqueue([id]);
      await s.tickAfter(0);
      const [attempt] = await s.deliveries(id);
      expect(attempt?.lastError).toMatch(/^loki responded 400: no route for /);
      expect(attempt?.lastError).not.toContain(MARKER);
      expect(attempt?.lastError).not.toContain(QMARKER);
    } finally {
      await s.app.close();
    }
  });
});

describe("reply scrub", () => {
  const base = "https://hooks.example.com";

  it("removes a raw percent-encoded query value, and its decoded form", () => {
    const url = `${base}/in?sig=ab%2Bcd%2Fef&mode=full`;
    expect(scrubbedReply("bad sig ab%2Bcd%2Fef given", url)).toBe("bad sig [url] given");
    expect(scrubbedReply("bad sig ab+cd/ef given", url)).toBe("bad sig [url] given");
    // A query name is scrubbed too.
    expect(scrubbedReply("unknown parameter MODE", url)).toBe("unknown parameter [url]");
  });

  it("removes a path segment echoed in another case", () => {
    const url = `${base}/services/AbCdEfGhIjKlMnOp`;
    expect(scrubbedReply("no hook ABCDEFGHIJKLMNOP", url)).toBe("no hook [url]");
    expect(scrubbedReply("no hook abcdefghijklmnop", url)).toBe("no hook [url]");
    expect(scrubbedReply("route /SERVICES/abcdefghijklmnop", url)).toBe("route [url]");
  });

  it("withholds a reply that echoes part of a segment", () => {
    const url = `${base}/services/AbCdEfGhIjKlMnOp`;
    expect(scrubbedReply("no hook starting abcdefghij…", url)).toBe(REPLY_WITHHELD);
    expect(scrubbedReply("tail …ijklmnop", url)).toBe(REPLY_WITHHELD);
    // So does a cut query value or password.
    expect(scrubbedReply("sig=zyxwvutsrq…", `${base}/in?sig=zyxwvutsrqponmlk`)).toBe(REPLY_WITHHELD);
    expect(scrubbedReply("user pw passw0rdlong…", "https://u:passw0rdlongvalue@hooks.example.com/")).toBe(REPLY_WITHHELD);
  });

  it("removes the user information and the host", () => {
    const url = "https://Operator:hunter-two@es.example.com:9200";
    expect(scrubbedReply("denied for operator at ES.EXAMPLE.COM", url)).toBe("denied for [url] at [url]");
  });

  it("leaves short segments and an ordinary reply alone, and keeps 200 characters", () => {
    const url = `${base}/v1/en/api`;
    const reply = "mapper_parsing_exception: failed to parse field [event.http.path] of type [keyword] in document";
    expect(scrubbedReply(reply, url)).toBe(reply);
    expect(scrubbedReply("x".repeat(500), url)).toHaveLength(200);
  });
});
