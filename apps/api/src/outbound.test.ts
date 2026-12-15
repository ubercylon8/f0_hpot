/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { execFileSync } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import fs from "node:fs";
import { createServer, type IncomingHttpHeaders, type Server } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { createServer as createTcpServer, type AddressInfo, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { eq } from "drizzle-orm";
import { buildServer } from "./server.js";
import { alertChannels, alertDeliveries, alerts, auditLog } from "./db/schema.js";
import { quotedReply, REPLY_READ_MAX_BYTES, REPLY_WITHHELD, scrubbedReply } from "./alerts/http.js";
import { enqueueAlert } from "./alerts/outbox.js";
import { SMTP_SESSION_MAX_MS } from "./alerts/smtp-socket.js";
import { failureClass, SendError, unexpectedFailure, type AlertPayload, type AlertSender } from "./alerts/types.js";
import { senders } from "./alerts/senders.js";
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
async function receiver(
  answer: (req: Request) => { status: number; body?: string; headers?: Record<string, string> },
  opts: { maxHeaderSize?: number } = {},
) {
  const seen: Request[] = [];
  const server = createServer({ maxHeaderSize: opts.maxHeaderSize ?? 16 * 1024 }, (req, res) => {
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
async function setup(opts: { sealed?: boolean; senders?: Record<string, AlertSender> } = {}) {
  delete process.env.F0_ADMIN_TOKEN;
  delete process.env.F0_INTERNAL_SECRET;
  delete process.env.F0_MASTER_KEY_FILE;
  delete process.env.F0_MASTER_KEY_OLD;
  if (opts.sealed) process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
  else delete process.env.F0_MASTER_KEY;
  const clock = { t: Date.now() };
  const built = buildServer({
    dbPath: ":memory:",
    now: () => clock.t,
    ...(opts.senders ? { senders: { ...senders, ...opts.senders } } : {}),
  });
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
        payload: { config: { url: `${r.url}/hook?v=2`, secret: "•••" } },
      });
      expect(res.statusCode, res.body).toBe(200);
      expect((await s.listedOne(id)).config["signing"]).toBe("hmac");

      // Back to legacy sends the secret itself, so it takes the secret again.
      res = await s.app.inject({ method: "PATCH", url: `/api/v1/alert-channels/${id}`, payload: { config: { signing: "legacy" } } });
      expect(res.statusCode, res.body).toBe(400);
      expect((await s.listedOne(id)).config["signing"]).toBe("hmac");
      res = await s.app.inject({
        method: "PATCH",
        url: `/api/v1/alert-channels/${id}`,
        payload: { config: { url: `${r.url}/hook?v=2`, secret: key, signing: "legacy" } },
      });
      expect(res.statusCode, res.body).toBe(200);
      expect((await s.listedOne(id)).config["signing"]).toBe("legacy");
      s.enqueue([id]);
      await s.tickAfter(0);
      expect(r.seen[1]?.headers["x-f0-signature"]).toBe(key);
      expect(r.seen[1]?.url).toBe("/hook?v=2");

      // Both switches are audited with the old and new value, never the secret.
      const rows = s.db
        .select()
        .from(auditLog)
        .where(eq(auditLog.action, "channel.update"))
        .all();
      const details = rows.map((row) => row.detail);
      expect(details).toContainEqual({
        changed: ["signing"],
        destinationChanged: false,
        signing: { from: "legacy", to: "hmac" },
      });
      expect(details).toContainEqual({
        changed: ["secret", "signing"],
        destinationChanged: false,
        signing: { from: "hmac", to: "legacy" },
      });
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

  it("a URL too long to scrub withholds the reply, and never throws its parts into an error", async () => {
    // 5000 segments, about 80 KB: past the scrub's caps (and once past the
    // regular-expression engine's size limit, which threw the URL back).
    const segments = Array.from({ length: 5000 }, (_, i) => `${MARKER}${i}`).join("/");
    const echo = await receiver((req) => ({ status: 400, body: `no index at ${req.url}` }), { maxHeaderSize: 1024 * 1024 });
    const logs = captureLogs();
    const s = await setup();
    try {
      const id = await s.channel("elasticsearch", { url: "https://placeholder.example.com/x" }, "long");
      // Stored as one past the length cap would have been before it existed.
      s.db.update(alertChannels).set({ config: { url: `${echo.url}/${segments}` } }).where(eq(alertChannels.id, id)).run();
      s.enqueue([id]);
      await s.tickAfter(0);
      const test = await s.app.inject({ method: "POST", url: `/api/v1/alert-channels/${id}/test` });
      expect(echo.seen.length).toBe(2);

      const [attempt] = await s.deliveries(id);
      expect(attempt?.lastError).toBe("elasticsearch responded 400: reply withheld");
      const row = s.db.select().from(alertChannels).where(eq(alertChannels.id, id)).get();
      expect(row?.lastError).toBe("elasticsearch responded 400: reply withheld");
      expect(row?.lastErrorClass).toBe("HTTP 400");
      expect(test.statusCode).toBe(400);
      expect(test.json()).toMatchObject({ message: "test delivery failed: elasticsearch responded 400: reply withheld" });
      const { config: _c, ...stored } = row ?? {};
      for (const [where, value] of Object.entries({ attempt, stored, test: test.body, logs })) {
        expect(JSON.stringify(value), where).not.toContain(MARKER);
      }
    } finally {
      await s.app.close();
    }
  });

  it("an exception a sender did not expect is stored and returned as a fixed text", async () => {
    const thrower: AlertSender = {
      async send() {
        throw new SyntaxError(`Invalid regular expression: /${MARKER}|${QMARKER}/: too large`);
      },
    };
    const logs = captureLogs();
    const s = await setup({ senders: { webhook: thrower } });
    try {
      const id = await s.channel("webhook", { url: "https://hooks.example.com/in" });
      s.enqueue([id]);
      await s.tickAfter(0);
      const test = await s.app.inject({ method: "POST", url: `/api/v1/alert-channels/${id}/test` });

      const fixed = "webhook sender failed unexpectedly (SyntaxError)";
      const [attempt] = await s.deliveries(id);
      expect(attempt?.lastError).toBe(fixed);
      const row = s.db.select().from(alertChannels).where(eq(alertChannels.id, id)).get();
      expect(row?.lastError).toBe(fixed);
      expect(row?.lastErrorClass).toBe("other");
      expect(test.statusCode).toBe(400);
      expect(test.json()).toMatchObject({ message: `test delivery failed: ${fixed}` });
      // Logged server-side, by name and stack frames only.
      expect(logs.join("\n")).toContain(fixed);
      for (const [where, value] of Object.entries({ attempt, row, test: test.body, logs, list: await s.listed() })) {
        expect(JSON.stringify(value), where).not.toContain(MARKER);
        expect(JSON.stringify(value), where).not.toContain(QMARKER);
      }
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

describe("credentials in a quoted reply", () => {
  // Built at run time: the repository is scanned for secret-looking literals.
  const password = () => `pw-${randomBytes(12).toString("hex")}`;

  /** Every way a credential of `cfg` could reach the reply, for the checks below. */
  const forms = (user: string, pass: string) => {
    const pair = `${user}:${pass}`;
    return { pass, pair, basic: Buffer.from(pair).toString("base64") };
  };

  it("an elasticsearch receiver echoing the Authorization header does not put the credential in last_error", async () => {
    // Echoes the request's headers, as some proxies' error pages do.
    const echo = await receiver((req) => ({
      status: 401,
      body: `denied: authorization=${String(req.headers.authorization)} user=${req.body.length > 0 ? "x" : ""}`,
    }));
    const s = await setup({ sealed: true });
    try {
      const pass = password();
      const f = forms("elastic", pass);
      const id = await s.channel("elasticsearch", { url: echo.url, username: "elastic", password: pass }, "es");
      s.enqueue([id]);
      await s.tickAfter(0);
      const [attempt] = await s.deliveries(id);
      const row = s.db.select().from(alertChannels).where(eq(alertChannels.id, id)).get();
      expect(echo.seen[0]?.headers.authorization).toBe(`Basic ${f.basic}`);
      expect(attempt?.lastError).toBe("elasticsearch responded 401: denied: authorization=Basic [redacted] user=x");
      for (const text of [attempt?.lastError, row?.lastError]) {
        for (const value of Object.values(f)) expect(text ?? "").not.toContain(value);
      }
    } finally {
      await s.app.close();
    }
  });

  it("removes the password and the Basic value before cutting the reply; the user name stays", () => {
    const pass = password();
    const f = forms("elastic", pass);
    const url = "https://es.example.com:9200";
    const secrets = { secrets: [f.basic, f.pass] };
    // Each form is replaced, the longest first, wherever it stands; a
    // user:password pair keeps the user name.
    expect(scrubbedReply(`a ${f.basic} b ${f.pair} c ${f.pass} d`, url, secrets)).toBe(
      "a [redacted] b elastic:[redacted] c [redacted] d",
    );
    // Removed before the 200 characters are cut, so a credential across the cut leaves nothing behind.
    const padded = `${"x".repeat(190)}${f.basic}`;
    expect(scrubbedReply(padded, url, secrets)).toBe(`${"x".repeat(190)}[redacted]`);
    // A cut echo of a secret withholds the reply.
    expect(scrubbedReply(`auth ${f.basic.slice(0, 12)}…`, url, secrets)).toBe(REPLY_WITHHELD);
    // As an escaped JSON string, too.
    const quoted = 'p"w\\x-long-enough';
    expect(scrubbedReply(`{"password":${JSON.stringify(quoted)}}`, url, { secrets: [quoted] })).toBe('{"password":"[redacted]"}');
    // A value sent beside a secret is replaced whole, and a part of it withholds nothing.
    const user64 = Buffer.from("alerts-sender").toString("base64");
    expect(scrubbedReply(`login ${user64} refused`, url, { sent: [user64] })).toBe("login [redacted] refused");
    expect(scrubbedReply(`login ${user64.slice(0, 10)} refused`, url, { sent: [user64] })).toBe(
      `login ${user64.slice(0, 10)} refused`,
    );
  });

  it("a reply that names the user is quoted whole", async () => {
    const user = "elastic-writer";
    const reply = `action [indices:data/write/index] is unauthorized for user [${user}] with roles [viewer]`;
    expect(scrubbedReply(reply, "https://es.example.com:9200", { secrets: [forms(user, password()).basic, password()] })).toBe(reply);
    const echo = await receiver(() => ({ status: 403, body: reply }));
    const s = await setup({ sealed: true });
    try {
      const id = await s.channel("elasticsearch", { url: echo.url, username: user, password: password() }, "es-403");
      s.enqueue([id]);
      await s.tickAfter(0);
      const [attempt] = await s.deliveries(id);
      expect(attempt?.lastError).toBe(`elasticsearch responded 403: ${reply}`);
    } finally {
      await s.app.close();
    }
  });

  it("a credential shorter than four characters withholds the reply instead of being replaced", async () => {
    const reply = "index_not_found_exception: no such index [f0_deception]";
    for (const short of ["x", "pw", "abc"]) {
      expect(scrubbedReply(reply, "https://es.example.com:9200", { secrets: [short] }), short).toBe(REPLY_WITHHELD);
    }
    expect(scrubbedReply(reply, "https://es.example.com:9200", { secrets: ["abcd"] })).toBe(reply);
    const echo = await receiver(() => ({ status: 404, body: reply }));
    const s = await setup({ sealed: true });
    try {
      const id = await s.channel("elasticsearch", { url: echo.url, username: "elastic", password: "x" }, "es-short");
      s.enqueue([id]);
      await s.tickAfter(0);
      const [attempt] = await s.deliveries(id);
      expect(attempt?.lastError).toBe("elasticsearch responded 404: reply withheld");
      const row = s.db.select().from(alertChannels).where(eq(alertChannels.id, id)).get();
      expect(row?.lastErrorClass).toBe("HTTP 404");
    } finally {
      await s.app.close();
    }
  });

  it("a webhook's secret and signature never reach last_error, whatever the receiver echoes", async () => {
    const echo = await receiver((req) => ({ status: 400, body: `bad: ${JSON.stringify(req.headers)}` }));
    const s = await setup({ sealed: true });
    try {
      for (const signing of ["legacy", "hmac"]) {
        const key = randomBytes(24).toString("hex");
        const id = await s.channel("webhook", { url: `${echo.url}/hook`, secret: key, signing }, `hook-${signing}`);
        s.enqueue([id]);
        await s.tickAfter(0);
        const [attempt] = await s.deliveries(id);
        const seen = echo.seen.at(-1);
        const sent = String(seen?.headers["x-f0-signature"] ?? seen?.headers["x-f0-signature-256"]);
        expect(attempt?.lastError, signing).toMatch(/^webhook responded 400/);
        expect(attempt?.lastError ?? "", signing).not.toContain(key);
        expect(attempt?.lastError ?? "", signing).not.toContain(sent);
      }
    } finally {
      await s.app.close();
    }
  });
});

describe("credentials in an SMTP server's reply", () => {
  /**
   * A loopback SMTP server offering one AUTH method, without STARTTLS, that
   * refuses the login and quotes what the client sent, as some servers do.
   */
  async function echoingSmtp(method: "PLAIN" | "LOGIN") {
    const server = createTcpServer((socket) => {
      let buffer = "";
      let login: string[] | null = null;
      socket.write("220 smtp.example.com ESMTP\r\n");
      socket.on("data", (chunk: Buffer) => {
        buffer += chunk.toString("latin1");
        let at: number;
        while ((at = buffer.indexOf("\r\n")) !== -1) {
          const line = buffer.slice(0, at);
          buffer = buffer.slice(at + 2);
          if (login !== null) {
            login.push(line);
            if (login.length === 1) socket.write("334 UGFzc3dvcmQ6\r\n");
            else {
              socket.write(`535 5.7.8 Authentication failed for ${login.join(" ")}\r\n`);
              login = null;
            }
          } else if (/^(EHLO|HELO)/i.test(line)) {
            socket.write(`250-smtp.example.com\r\n250 AUTH ${method}\r\n`);
          } else if (/^AUTH PLAIN /i.test(line)) {
            socket.write(`535 5.7.8 Authentication failed for ${line.slice(11)}\r\n`);
          } else if (/^AUTH LOGIN/i.test(line)) {
            login = [];
            socket.write("334 VXNlcm5hbWU6\r\n");
          } else if (/^QUIT/i.test(line)) {
            socket.end("221 bye\r\n");
          } else {
            socket.write("502 not here\r\n");
          }
        }
      });
      socket.on("error", () => undefined);
    });
    servers.push(server as unknown as Server);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    return (server.address() as AddressInfo).port;
  }

  it("an AUTH argument quoted in pieces across a multi-line reply withholds the reply", async () => {
    const user = "alerts-sender";
    const pass = `pw-${randomBytes(12).toString("hex")}`;
    const plain = Buffer.from(`\0${user}\0${pass}`).toString("base64");
    const pieces = plain.match(/.{1,7}/g) ?? [];
    const secrets = { secrets: [pass, Buffer.from(pass).toString("base64"), plain] };
    // As nodemailer reports it: continuation lines joined with "\n".
    const split = (prefix: (i: number) => string) =>
      `Invalid login: 535-5.7.8 failed for\n${pieces.map((p, i) => `${prefix(i)}${p}`).join("\n")}\n535 5.7.8 end`;
    expect(scrubbedReply(split(() => "535-"), "", secrets)).toBe(REPLY_WITHHELD);
    expect(scrubbedReply(split(() => "535 "), "", secrets)).toBe(REPLY_WITHHELD);
    // With an enhanced status code on every line, too.
    expect(scrubbedReply(split(() => "535-5.7.8 "), "", secrets)).toBe(REPLY_WITHHELD);
    // An ordinary multi-line refusal is still quoted.
    const ordinary = "Invalid login: 535-5.7.8 Username and Password not accepted.\n535 5.7.8 Learn more at the help page";
    expect(scrubbedReply(ordinary, "", secrets)).toBe(ordinary);

    // And through the sender: the server quotes the argument seven characters a line.
    const server = createTcpServer((socket) => {
      let buffer = "";
      socket.write("220 smtp.example.com ESMTP\r\n");
      socket.on("data", (chunk: Buffer) => {
        buffer += chunk.toString("latin1");
        let at: number;
        while ((at = buffer.indexOf("\r\n")) !== -1) {
          const line = buffer.slice(0, at);
          buffer = buffer.slice(at + 2);
          if (/^EHLO/i.test(line)) socket.write("250-smtp.example.com\r\n250 AUTH PLAIN\r\n");
          else if (/^AUTH PLAIN /i.test(line)) {
            const arg = (line.slice(11).match(/.{1,7}/g) ?? []).map((p) => `535-${p}\r\n`).join("");
            socket.write(`535-5.7.8 failed for\r\n${arg}535 5.7.8 end\r\n`);
          } else if (/^QUIT/i.test(line)) socket.end("221 bye\r\n");
          else socket.write("502 not here\r\n");
        }
      });
      socket.on("error", () => undefined);
    });
    servers.push(server as unknown as Server);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const port = (server.address() as AddressInfo).port;
    const s = await setup({ sealed: true });
    try {
      const id = await s.channel(
        "email",
        { smtp_host: "127.0.0.1", smtp_port: port, smtp_user: user, smtp_pass: pass, from: "f0@example.com", to: "soc@example.com" },
        "mail-split",
      );
      s.enqueue([id]);
      await s.tickAfter(0);
      const [attempt] = await s.deliveries(id);
      expect(attempt?.lastError).toBe("email delivery failed: reply withheld");
    } finally {
      await s.app.close();
    }
  });

  for (const method of ["PLAIN", "LOGIN"] as const) {
    it(`AUTH ${method}: no form of the password reaches last_error`, async () => {
      const port = await echoingSmtp(method);
      const s = await setup({ sealed: true });
      try {
        const user = "alerts-sender";
        const pass = `pw-${randomBytes(12).toString("hex")}`;
        const b64 = (v: string) => Buffer.from(v).toString("base64");
        const forms = [pass, b64(pass), b64(`\0${user}\0${pass}`), b64(user)];
        const id = await s.channel(
          "email",
          { smtp_host: "127.0.0.1", smtp_port: port, smtp_user: user, smtp_pass: pass, from: "f0@example.com", to: "soc@example.com" },
          `mail-${method}`,
        );
        s.enqueue([id]);
        await s.tickAfter(0);
        const [attempt] = await s.deliveries(id);
        const row = s.db.select().from(alertChannels).where(eq(alertChannels.id, id)).get();
        // The refusal is quoted, its credential replaced.
        expect(attempt?.lastError).toMatch(/^email delivery failed: .*535 5\.7\.8 Authentication failed for \[redacted\]/);
        for (const text of [attempt?.lastError, row?.lastError]) {
          for (const form of forms) expect(text ?? "", form).not.toContain(form);
        }
      } finally {
        await s.app.close();
      }
    });
  }
});

describe("an SMTP server's answer cannot stop the API", () => {
  interface Hostile {
    /** The answer to EHLO, CRLF-terminated lines; or a function writing it. */
    ehlo: string | ((socket: Socket) => void);
    /** The answer to AUTH (default: refused). */
    auth?: string;
    /** Say nothing after the greeting. */
    silent?: boolean;
  }

  /** A loopback SMTP server answering as `h` says, counting connections and recording commands. */
  async function hostileSmtp(h: Hostile) {
    const seen = { connections: 0, closed: 0, commands: [] as string[] };
    const server = createTcpServer((socket) => {
      seen.connections += 1;
      socket.on("close", () => (seen.closed += 1));
      socket.on("error", () => undefined);
      socket.write("220 smtp.example.com ESMTP\r\n");
      // A silent server still reads (and ignores) what it is sent, so it sees the close.
      if (h.silent) {
        socket.resume();
        return;
      }
      let buffer = "";
      socket.on("data", (chunk: Buffer) => {
        buffer += chunk.toString("latin1");
        let at: number;
        while ((at = buffer.indexOf("\r\n")) !== -1) {
          const line = buffer.slice(0, at);
          buffer = buffer.slice(at + 2);
          seen.commands.push(line.split(" ").slice(0, 2).join(" "));
          if (/^EHLO/i.test(line)) {
            if (typeof h.ehlo === "string") socket.write(h.ehlo);
            else h.ehlo(socket);
          } else if (/^HELO/i.test(line)) socket.write("250 smtp.example.com\r\n");
          else if (/^AUTH/i.test(line)) socket.write(h.auth ?? "504 5.5.4 unrecognized authentication type\r\n");
          else if (/^(MAIL|RCPT)/i.test(line)) socket.write("250 ok\r\n");
          else if (/^DATA/i.test(line)) socket.write("354 go ahead\r\n");
          else if (line === ".") socket.write("250 queued\r\n");
          else if (/^QUIT/i.test(line)) socket.end("221 bye\r\n");
        }
      });
    });
    servers.push(server as unknown as Server);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    return { port: (server.address() as AddressInfo).port, seen };
  }

  const mailConfig = (port: number) => ({
    smtp_host: "127.0.0.1",
    smtp_port: port,
    smtp_user: "alerts-sender",
    smtp_pass: `pw-${randomBytes(12).toString("hex")}`,
    from: "f0@example.com",
    to: "soc@example.com",
  });

  for (const [name, ehlo] of [
    ["AUTH XOAUTH2", "250-smtp.example.com\r\n250 AUTH XOAUTH2\r\n"],
    ["AUTH=XOAUTH2", "250-smtp.example.com\r\n250 AUTH=XOAUTH2\r\n"],
    ["a malformed answer naming XOAUTH2", "2x0 AUTH XOAUTH2\r\n"],
  ] as const) {
    it(`a server offering only XOAUTH2 (${name}) is a failed delivery, retried at the ordinary pace`, async () => {
      const smtp = await hostileSmtp({ ehlo });
      const s = await setup({ sealed: true });
      try {
        const id = await s.channel("email", mailConfig(smtp.port), "mail-xoauth2");
        s.enqueue([id]);
        await s.tickAfter(0);
        const [attempt] = await s.deliveries(id);
        expect(attempt?.status).toBe("pending");
        const reason = ehlo.startsWith("2x0") ? /malformed SMTP reply code/ : /no sign-in method/;
        expect(attempt?.lastError).toMatch(/^email delivery failed: /);
        expect(attempt?.lastError).toMatch(reason);
        const row = s.db.select().from(alertChannels).where(eq(alertChannels.id, id)).get();
        expect(row?.lastErrorClass).toBe("other");
        // No sign-in was attempted.
        expect(smtp.seen.commands.filter((c) => /^AUTH/i.test(c))).toEqual([]);
        expect(smtp.seen.connections).toBe(1);
        // The first retry waits 5 s ± 20 %: nothing at 3 s, one more attempt by 6.1 s.
        await s.tickAfter(3_000);
        expect(smtp.seen.connections).toBe(1);
        await s.tickAfter(3_100);
        expect(smtp.seen.connections).toBe(2);
        // The send-test route gets the same failure as an answer.
        const test = await s.app.inject({ method: "POST", url: `/api/v1/alert-channels/${id}/test` });
        expect(test.statusCode).toBe(400);
        const message = (test.json() as { message: string }).message;
        expect(message).toMatch(/^test delivery failed: email delivery failed: /);
        expect(message).toMatch(reason);
      } finally {
        await s.app.close();
      }
    });
  }

  it("other advertisements: none, an unknown mechanism, XOAUTH2 beside PLAIN, garbage", async () => {
    const cases: { ehlo: string; auth?: string; status: string; error?: RegExp; auths: string[] }[] = [
      // Nothing to sign in with: the message goes without, as before.
      { ehlo: "250-smtp.example.com\r\n250 SIZE 1000000\r\n", status: "sent", auths: [] },
      // A mechanism nodemailer does not know: it tries PLAIN, which is refused.
      { ehlo: "250-smtp.example.com\r\n250 AUTH FOO-BAR\r\n", status: "pending", error: /Invalid login: 504/, auths: ["AUTH PLAIN"] },
      // XOAUTH2 beside a mechanism the sender can perform: that one is used.
      { ehlo: "250-smtp.example.com\r\n250 AUTH XOAUTH2 PLAIN\r\n", auth: "235 ok\r\n", status: "sent", auths: ["AUTH PLAIN"] },
      { ehlo: "garbage \u0000ÿ\r\n", status: "pending", error: /malformed SMTP reply code/, auths: [] },
    ];
    for (const c of cases) {
      const smtp = await hostileSmtp({ ehlo: c.ehlo, ...(c.auth ? { auth: c.auth } : {}) });
      const s = await setup({ sealed: true });
      try {
        const id = await s.channel("email", mailConfig(smtp.port), "mail-adv");
        s.enqueue([id]);
        await s.tickAfter(0);
        const [attempt] = await s.deliveries(id);
        expect(attempt?.status, JSON.stringify(c.ehlo)).toBe(c.status);
        if (c.error) expect(attempt?.lastError, JSON.stringify(c.ehlo)).toMatch(c.error);
        expect(smtp.seen.commands.filter((x) => /^AUTH/i.test(x)), JSON.stringify(c.ehlo)).toEqual(c.auths);
      } finally {
        await s.app.close();
      }
    }
  });

  it("a flood of reply lines is cut at the read limit, without stalling the API", async () => {
    const flood = (socket: Socket) => socket.write(`${"250-x\r\n".repeat(40_000)}250 AUTH PLAIN\r\n`);
    const smtp = await hostileSmtp({ ehlo: flood });
    const s = await setup({ sealed: true });
    try {
      const id = await s.channel("email", mailConfig(smtp.port), "mail-flood");
      s.enqueue([id]);
      const started = Date.now();
      await s.tickAfter(0);
      expect(Date.now() - started).toBeLessThan(2_000);
      const [attempt] = await s.deliveries(id);
      expect(attempt?.lastError).toBe("email delivery failed: the SMTP server sent more than 32 KiB");
    } finally {
      await s.app.close();
    }
  });

  it("one endless line is cut at the read limit", async () => {
    const endless = (socket: Socket) => {
      const chunk = "a".repeat(1 << 20);
      for (let i = 0; i < 8; i++) socket.write(chunk);
    };
    const smtp = await hostileSmtp({ ehlo: endless });
    const s = await setup({ sealed: true });
    try {
      const id = await s.channel("email", mailConfig(smtp.port), "mail-endless");
      s.enqueue([id]);
      await s.tickAfter(0);
      const [attempt] = await s.deliveries(id);
      expect(attempt?.lastError).toBe("email delivery failed: the SMTP server sent more than 32 KiB");
    } finally {
      await s.app.close();
    }
  });

  it("a server that stops answering is given up within the session limit, by the send-test route too", async () => {
    const smtp = await hostileSmtp({ ehlo: "", silent: true });
    const s = await setup({ sealed: true });
    try {
      const id = await s.channel("email", mailConfig(smtp.port), "mail-silent");
      const started = Date.now();
      const test = await s.app.inject({ method: "POST", url: `/api/v1/alert-channels/${id}/test` });
      const took = Date.now() - started;
      expect(test.statusCode).toBe(400);
      expect((test.json() as { message: string }).message).toBe(
        `test delivery failed: email delivery failed: the SMTP session took longer than ${SMTP_SESSION_MAX_MS / 1000} s`,
      );
      expect(took).toBeGreaterThanOrEqual(SMTP_SESSION_MAX_MS - 100);
      expect(took).toBeLessThan(SMTP_SESSION_MAX_MS + 2_000);
      // The connection is closed, not left to nodemailer's ten-minute idle timeout.
      await new Promise((r) => setTimeout(r, 200));
      expect(smtp.seen.closed).toBe(1);
    } finally {
      await s.app.close();
    }
  }, 30_000);
});

describe("unexpected failures", () => {
  it("names the error by its constructor, or Error when the name is not an identifier", () => {
    expect(unexpectedFailure("loki", new TypeError("x"))).toBe("loki sender failed unexpectedly (TypeError)");
    class Odd extends Error {}
    Object.defineProperty(Odd, "name", { value: "odd name: with spaces" });
    expect(unexpectedFailure("loki", new Odd("x"))).toBe("loki sender failed unexpectedly (Error)");
    expect(unexpectedFailure("loki", "a string")).toBe("loki sender failed unexpectedly (Error)");
    expect(unexpectedFailure("loki", null)).toBe("loki sender failed unexpectedly (Error)");
  });
});

describe("url length cap", () => {
  const long = (n: number) => `https://hooks.example.com/${"a".repeat(n - "https://hooks.example.com/".length)}`;

  it("refuses a channel URL over 2048 characters on create and update", async () => {
    const s = await setup();
    try {
      for (const kind of ["webhook", "elasticsearch", "loki"]) {
        const res = await s.app.inject({
          method: "POST",
          url: "/api/v1/alert-channels",
          payload: { kind, label: kind, config: { url: long(2049) } },
        });
        expect(res.statusCode, kind).toBe(400);
        const id = await s.channel(kind, { url: long(2048) });
        const patched = await s.app.inject({
          method: "PATCH",
          url: `/api/v1/alert-channels/${id}`,
          payload: { config: { url: long(2049) } },
        });
        expect(patched.statusCode, kind).toBe(400);
      }
    } finally {
      await s.app.close();
    }
  });

  it("a longer URL stored before the cap keeps reading and sending", async () => {
    const r = await receiver(() => ({ status: 200 }));
    const s = await setup();
    try {
      const id = await s.channel("webhook", { url: `${r.url}/hook` });
      const stored = `${r.url}/${"b".repeat(3000)}`;
      s.db.update(alertChannels).set({ config: { url: stored, signing: "hmac" } }).where(eq(alertChannels.id, id)).run();
      expect((await s.listedOne(id)).config["url"]).toBe(stored);
      // A signing-only edit does not re-check the stored URL.
      const res = await s.app.inject({ method: "PATCH", url: `/api/v1/alert-channels/${id}`, payload: { config: { signing: "legacy" } } });
      expect(res.statusCode, res.body).toBe(200);
      s.enqueue([id]);
      await s.tickAfter(0);
      expect(r.seen).toHaveLength(1);
      expect(r.seen[0]?.url).toBe(`/${"b".repeat(3000)}`);
      expect((await s.deliveries(id))[0]?.status).toBe("sent");
    } finally {
      await s.app.close();
    }
  });
});

describe("bounded reply read", () => {
  it("reads at most REPLY_READ_MAX_BYTES of a reply and cancels the rest", async () => {
    let pulled = 0;
    let cancelled = false;
    const chunk = new Uint8Array(16 * 1024).fill(0x61);
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += chunk.length;
        controller.enqueue(chunk);
      },
      cancel() {
        cancelled = true;
      },
    });
    const quoted = await quotedReply(new Response(body, { status: 500 }), "https://hooks.example.com/in");
    expect(quoted).toBe("a".repeat(200));
    expect(pulled).toBeLessThanOrEqual(REPLY_READ_MAX_BYTES + 2 * chunk.length);
    expect(cancelled).toBe(true);
  });

  it("a receiver streaming megabytes does not hold the sender", async () => {
    // Per request: bytes written, whether all were, and when the connection closed.
    let written = 0;
    let finished = false;
    let closed: () => void = () => undefined;
    const total = 32 * 1024 * 1024;
    const server = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        res.writeHead(500, { "content-type": "text/plain" });
        const chunk = Buffer.alloc(64 * 1024, 0x62);
        const pump = () => {
          while (written < total) {
            written += chunk.length;
            if (!res.write(chunk)) return void res.once("drain", pump);
          }
          finished = true;
          res.end();
        };
        res.on("close", () => closed());
        pump();
      });
    });
    servers.push(server);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const port = (server.address() as AddressInfo).port;
    const s = await setup();
    try {
      for (const kind of ["elasticsearch", "loki", "webhook"]) {
        written = 0;
        finished = false;
        const serverClosed = new Promise<void>((r) => (closed = r));
        const id = await s.channel(kind, { url: `http://127.0.0.1:${port}` }, kind);
        s.enqueue([id]);
        const started = Date.now();
        await s.tickAfter(0);
        expect(Date.now() - started, kind).toBeLessThan(5000);
        const [attempt] = await s.deliveries(id);
        expect(attempt?.lastError, kind).toMatch(new RegExp(`^${kind} responded 500`));
        expect((attempt?.lastError ?? "").length, kind).toBeLessThanOrEqual(240);
        await s.app.inject({ method: "PATCH", url: `/api/v1/alert-channels/${id}`, payload: { enabled: false } });
        await serverClosed;
        // The connection was closed long before the 32 MiB were written.
        expect(finished, kind).toBe(false);
        expect(written, kind).toBeLessThan(total);
      }
    } finally {
      await s.app.close();
    }
  });
});
