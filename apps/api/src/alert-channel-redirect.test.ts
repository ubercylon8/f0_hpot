/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { createServer, type IncomingHttpHeaders, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import { CHANNEL_SECRET_REQUIRED, type Role } from "@f0/deception-shared";
import { buildServer } from "./server.js";
import { alertChannels, auditLog } from "./db/schema.js";
import { bearer, makeKey } from "./test-helpers.js";

/**
 * A stored channel secret is write-only: it cannot be read back, and it
 * cannot be sent somewhere new by an edit that keeps it.
 */

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_MASTER_KEY", "F0_MASTER_KEY_FILE", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

afterEach(() => {
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const MASK = "•••";
const secret = (name: string) => `${name}-${randomBytes(9).toString("hex")}`;

interface Seen {
  url: string;
  headers: IncomingHttpHeaders;
}

const servers: Server[] = [];
afterAll(async () => {
  await Promise.all(servers.map((s) => new Promise<void>((r) => s.close(() => r()))));
});

/** A local receiver that answers 200 and records what it was sent. */
async function receiver() {
  const seen: Seen[] = [];
  const server = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      seen.push({ url: req.url ?? "", headers: req.headers });
      res.writeHead(200, { "content-type": "application/json" }).end("{}");
    });
  });
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return { seen, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}` };
}

async function setup(opts: { sealed?: boolean } = {}) {
  const adminToken = randomBytes(18).toString("hex");
  process.env.F0_ADMIN_TOKEN = adminToken;
  process.env.F0_INTERNAL_SECRET = randomBytes(18).toString("hex");
  delete process.env.F0_OPEN_MODE;
  delete process.env.F0_MASTER_KEY_FILE;
  if (opts.sealed === false) delete process.env.F0_MASTER_KEY;
  else process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
  const built = buildServer({ dbPath: ":memory:" });
  built.app.log.level = "silent";
  await built.app.ready();
  const { app, db } = built;
  const admin = bearer(adminToken);
  const as = (role: Role) => bearer(makeKey(db, role).key);
  const operator = as("operator");
  const create = async (kind: string, config: Record<string, unknown>) => {
    const res = await app.inject({
      method: "POST",
      url: "/api/v1/alert-channels",
      headers: admin,
      payload: { kind, label: kind, config },
    });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const patch = (id: string, payload: Record<string, unknown>, headers = operator) =>
    app.inject({ method: "PATCH", url: `/api/v1/alert-channels/${id}`, headers, payload });
  const test = (id: string, headers = operator) =>
    app.inject({ method: "POST", url: `/api/v1/alert-channels/${id}/test`, headers });
  const stored = (id: string) =>
    db.select().from(alertChannels).where(eq(alertChannels.id, id)).get()?.config as Record<string, unknown>;
  const list = async (headers: Record<string, string>) =>
    (await app.inject({ method: "GET", url: "/api/v1/alert-channels", headers })).json() as {
      id: string;
      config: Record<string, unknown>;
    }[];
  const updates = () =>
    db
      .select()
      .from(auditLog)
      .where(eq(auditLog.action, "channel.update"))
      .all()
      .map((row) => ({ outcome: row.outcome, detail: row.detail }));
  return { app, db, admin, operator, as, create, patch, test, stored, list, updates };
}

function expectSecretRequired(res: { statusCode: number; body: string; json(): unknown }): void {
  expect(res.statusCode, res.body).toBe(400);
  const body = res.json() as { error: string; message: string };
  expect(body.error).toBe(CHANNEL_SECRET_REQUIRED);
  expect(body.message).toMatch(/re-enter the secret/);
}

describe("a kept channel secret cannot be sent somewhere new", () => {
  it("an Elasticsearch channel: a new url with the password kept is refused and nothing is sent there", async () => {
    const home = await receiver();
    const other = await receiver();
    const s = await setup();
    try {
      const password = secret("es");
      const id = await s.create("elasticsearch", { url: home.url, username: "f0", password });
      const before = s.stored(id);

      for (const kept of [{ password: MASK }, { password: "" }, {}]) {
        expectSecretRequired(await s.patch(id, { config: { url: other.url, username: "f0", ...kept } }));
      }
      expect(s.stored(id)).toEqual(before);
      expect((await s.test(id)).statusCode).toBe(200);
      expect(other.seen).toHaveLength(0);
      expect(home.seen).toHaveLength(1);

      // With the password given again the channel moves, and sends it there.
      const moved = await s.patch(id, { config: { url: other.url, username: "f0", password } });
      expect(moved.statusCode, moved.body).toBe(200);
      expect((await s.test(id)).statusCode).toBe(200);
      expect(other.seen).toHaveLength(1);
      expect(other.seen[0]?.headers.authorization).toBe(`Basic ${Buffer.from(`f0:${password}`).toString("base64")}`);
    } finally {
      await s.app.close();
    }
  });

  it("an HMAC webhook: switching to legacy and then moving the url sends the secret nowhere", async () => {
    const home = await receiver();
    const other = await receiver();
    const s = await setup();
    try {
      const key = secret("hook");
      const id = await s.create("webhook", { url: `${home.url}/x`, secret: key });
      const before = s.stored(id);

      // Legacy sends the secret itself: asking for it needs the secret again.
      expectSecretRequired(await s.patch(id, { config: { signing: "legacy" } }));
      expectSecretRequired(await s.patch(id, { config: { url: `${home.url}/x`, secret: MASK, signing: "legacy" } }));
      expectSecretRequired(await s.patch(id, { config: { url: `${other.url}/h` } }));
      expectSecretRequired(await s.patch(id, { config: { url: `${home.url}/elsewhere`, secret: MASK } }));
      expect(s.stored(id)).toEqual(before);

      expect((await s.test(id)).statusCode).toBe(200);
      expect(other.seen).toHaveLength(0);
      expect(home.seen).toHaveLength(1);
      expect(home.seen[0]?.headers["x-f0-signature"]).toBeUndefined();
      expect(String(home.seen[0]?.headers["x-f0-signature-256"])).toMatch(/^t=\d+,v1=[0-9a-f]{64}$/);

      // Given the secret again, both changes are allowed.
      const res = await s.patch(id, { config: { url: `${other.url}/h`, secret: key, signing: "legacy" } });
      expect(res.statusCode, res.body).toBe(200);
      expect((await s.test(id)).statusCode).toBe(200);
      expect(other.seen[0]?.headers["x-f0-signature"]).toBe(key);
    } finally {
      await s.app.close();
    }
  });

  it("an email channel: a new SMTP host or port with the password kept is refused", async () => {
    const s = await setup();
    try {
      const pass = secret("smtp");
      const base = { smtp_host: "smtp.example.com", smtp_user: "f0", from: "f0@example.com", to: "soc@example.com" };
      const id = await s.create("email", { ...base, smtp_pass: pass });
      const before = s.stored(id);

      expectSecretRequired(await s.patch(id, { config: { ...base, smtp_host: "smtp.other.example", smtp_pass: MASK } }));
      expectSecretRequired(await s.patch(id, { config: { ...base, smtp_host: "smtp.other.example" } }));
      expectSecretRequired(await s.patch(id, { config: { ...base, smtp_port: 2525 } }));
      expect(s.stored(id)).toEqual(before);

      // The default port written out is the same destination; other fields may change.
      const same = await s.patch(id, { config: { ...base, smtp_port: 587, to: "team@example.com" } });
      expect(same.statusCode, same.body).toBe(200);
      expect(s.stored(id)["smtp_pass"]).toBe(before["smtp_pass"]);

      const moved = await s.patch(id, { config: { ...base, smtp_host: "smtp.other.example", smtp_pass: pass } });
      expect(moved.statusCode, moved.body).toBe(200);
    } finally {
      await s.app.close();
    }
  });

  it("a rewrite of the same url is not a move, and a channel without a secret moves freely", async () => {
    const s = await setup();
    try {
      const id = await s.create("elasticsearch", { url: "https://siem.example.com", username: "f0", password: secret("es") });
      for (const url of ["https://siem.example.com/", "HTTPS://SIEM.example.com:443", "https://siem.example.com/?pretty=1"]) {
        const res = await s.patch(id, { config: { url, username: "f0" } });
        expect(res.statusCode, `${url}: ${res.body}`).toBe(200);
      }
      for (const url of ["http://siem.example.com/", "https://siem.example.com:9200/", "https://siem.example.com/other"]) {
        expectSecretRequired(await s.patch(id, { config: { url, username: "f0" } }));
      }

      for (const [kind, config, next] of [
        ["webhook", { url: "https://hooks.example.com/a" }, { url: "https://hooks.example.net/b" }],
        ["loki", { url: "https://loki.example.com" }, { url: "https://loki.example.net" }],
        ["syslog", { host: "siem.example.com" }, { host: "siem.example.net", port: 6514 }],
        ["elasticsearch", { url: "https://es.example.com" }, { url: "https://es.example.net" }],
      ] as const) {
        const bare = await s.create(kind, config);
        const res = await s.patch(bare, { config: next });
        expect(res.statusCode, `${kind}: ${res.body}`).toBe(200);
      }
    } finally {
      await s.app.close();
    }
  });

  it("label, filter, throttle and enabled change without the secret", async () => {
    const s = await setup();
    try {
      const id = await s.create("webhook", { url: "https://hooks.example.com/a", secret: secret("hook") });
      const before = s.stored(id);
      for (const payload of [
        { label: "renamed" },
        { filter: { minSeverity: "high" } },
        { throttle: false },
        { enabled: false },
        { config: { signing: "hmac" } },
        { label: "again", config: { url: "https://hooks.example.com/a" } },
      ]) {
        const res = await s.patch(id, payload);
        expect(res.statusCode, `${JSON.stringify(payload)}: ${res.body}`).toBe(200);
      }
      expect(s.stored(id)["secret"]).toBe(before["secret"]);
    } finally {
      await s.app.close();
    }
  });

  it("works the same without a master key", async () => {
    const s = await setup({ sealed: false });
    try {
      const key = secret("hook");
      const id = await s.create("webhook", { url: "https://hooks.example.com/a", secret: key });
      expectSecretRequired(await s.patch(id, { config: { url: "https://hooks.example.net/a" } }));
      expectSecretRequired(await s.patch(id, { config: { signing: "legacy" } }));
      const res = await s.patch(id, { config: { url: "https://hooks.example.net/a", secret: key } });
      expect(res.statusCode, res.body).toBe(200);
    } finally {
      await s.app.close();
    }
  });

  it("the audit row names the config fields that changed and whether the destination did, never a value", async () => {
    const s = await setup();
    try {
      const key = secret("hook");
      const next = secret("hook");
      const id = await s.create("webhook", { url: "https://hooks.example.com/a", secret: key });
      expect((await s.patch(id, { config: { url: "https://hooks.example.net/b", secret: next } })).statusCode).toBe(200);
      expect((await s.patch(id, { config: { url: "https://hooks.example.net/b?x=1" } })).statusCode).toBe(200);
      expect((await s.patch(id, { config: { url: "https://hooks.example.net/b?x=1", secret: next, signing: "legacy" } })).statusCode).toBe(200);
      expect((await s.patch(id, { label: "renamed" })).statusCode).toBe(200);
      expectSecretRequired(await s.patch(id, { config: { url: "https://hooks.example.org/c" } }));

      const rows = s.updates();
      expect(rows.map((r) => r.detail)).toEqual([
        { changed: ["secret", "url"], destinationChanged: true },
        { changed: ["url"], destinationChanged: false },
        { changed: ["secret", "signing"], destinationChanged: false, signing: { from: "hmac", to: "legacy" } },
        null,
        { status: 400 },
      ]);
      expect(rows.at(-1)?.outcome).toBe("error");
      const audit = JSON.stringify(s.db.select().from(auditLog).all());
      for (const value of [key, next, "hooks.example"]) expect(audit).not.toContain(value);
    } finally {
      await s.app.close();
    }
  });
});

describe("a channel url as each role reads it", () => {
  it("is whole for a role that may edit channels and cut to its origin for one that may not", async () => {
    const s = await setup();
    try {
      const hook = "https://user:pw@hooks.example.com:8443/services/T000/B000/abcdef?token=xyz#frag";
      const webhook = await s.create("webhook", { url: hook, secret: secret("hook") });
      const es = await s.create("elasticsearch", { url: "https://siem.example.com/prefix", username: "f0", password: secret("es") });
      const loki = await s.create("loki", { url: "http://loki.example.com:3100" });
      const email = await s.create("email", { smtp_host: "smtp.example.com", from: "f0@example.com", to: "soc@example.com" });

      for (const role of ["operator", "admin"] as const) {
        const rows = Object.fromEntries((await s.list(s.as(role))).map((c) => [c.id, c.config]));
        expect(rows[webhook]?.["url"], role).toBe(hook);
        expect(rows[es]?.["url"], role).toBe("https://siem.example.com/prefix");
        expect(rows[loki]?.["url"], role).toBe("http://loki.example.com:3100");
      }
      expect(Object.fromEntries((await s.list(s.admin)).map((c) => [c.id, c.config]))[webhook]?.["url"]).toBe(hook);

      for (const role of ["viewer", "analyst"] as const) {
        const listed = await s.list(s.as(role));
        const rows = Object.fromEntries(listed.map((c) => [c.id, c.config]));
        expect(rows[webhook]?.["url"], role).toBe("https://hooks.example.com:8443/…");
        expect(rows[es]?.["url"], role).toBe("https://siem.example.com/…");
        expect(rows[loki]?.["url"], role).toBe("http://loki.example.com:3100/…");
        // Hosts that are not credentials stay, and secrets stay masked.
        expect(rows[email]?.["smtp_host"], role).toBe("smtp.example.com");
        expect(rows[webhook]?.["secret"], role).toBe(MASK);
        const body = JSON.stringify(listed);
        for (const part of ["T000", "abcdef", "token=xyz", "user:pw", "frag", "prefix"]) {
          expect(body, `${role}: ${part}`).not.toContain(part);
        }
      }
    } finally {
      await s.app.close();
    }
  });

  it("a stored url that does not parse is not shown to a reader", async () => {
    const s = await setup({ sealed: false });
    try {
      const id = await s.create("webhook", { url: "https://hooks.example.com/a" });
      s.db.update(alertChannels).set({ config: { url: "not a url /private-part", signing: "hmac" } }).where(eq(alertChannels.id, id)).run();
      const viewer = (await s.list(s.as("viewer")))[0];
      expect(viewer?.config["url"]).toBe("…");
      const operator = (await s.list(s.operator))[0];
      expect(operator?.config["url"]).toBe("not a url /private-part");
    } finally {
      await s.app.close();
    }
  });
});
