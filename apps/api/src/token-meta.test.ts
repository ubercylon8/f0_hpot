/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createServer as createHttpServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Writable } from "node:stream";
import { afterEach, describe, expect, it } from "vitest";
import { desc, eq } from "drizzle-orm";
import type { LightMyRequestResponse } from "fastify";
import { TOKEN_ID_ALPHABET } from "@f0/deception-shared";
import { buildServer } from "./server.js";
import { alerts, auditLog, tokenFiles, tokens } from "./db/schema.js";
import type { AlertSender } from "./alerts/types.js";
import { bearer } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_CLONE_ALLOW_PRIVATE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const INTERNAL = "i".repeat(24);

const T0 = Date.parse("2026-12-12T12:00:00.000Z");

const closers: (() => Promise<void>)[] = [];

/** The server log, dropped: refused requests are expected here. */
const quiet = () => new Writable({ write: (_chunk, _enc, done) => done() });

afterEach(async () => {
  while (closers.length > 0) await closers.pop()?.();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

async function setup() {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = INTERNAL;
  delete process.env.F0_OPEN_MODE;
  const clock = { t: T0 };
  const sender: AlertSender = { async send() {} };
  const built = buildServer({ dbPath: ":memory:", senders: { webhook: sender }, now: () => clock.t, logStream: quiet() });
  closers.push(() => built.app.close());
  await built.app.ready();
  const { app, db } = built;
  const admin = bearer(ADMIN);
  const gw = bearer(INTERNAL);
  const call = (
    method: "GET" | "POST" | "PATCH",
    url: string,
    payload?: unknown,
    headers: Record<string, string> = admin,
  ): Promise<LightMyRequestResponse> =>
    app.inject({
      method,
      url,
      headers,
      ...(payload !== undefined ? { payload: payload as Record<string, unknown> } : {}),
    });
  const create = async (body: Record<string, unknown>) => {
    const res = await call("POST", "/api/v1/tokens", body);
    expect(res.statusCode, res.body).toBe(201);
    return res.json() as Record<string, unknown> & { id: string };
  };
  const detail = async (id: string) => {
    const res = await call("GET", `/api/v1/tokens/${id}`);
    expect(res.statusCode).toBe(200);
    return res.json() as Record<string, unknown>;
  };
  const lastAudit = (action: string) =>
    db.select().from(auditLog).where(eq(auditLog.action, action)).orderBy(desc(auditLog.id)).get();
  const tagsOf = (id: string) => db.select({ tags: tokens.tags }).from(tokens).where(eq(tokens.id, id)).get()?.tags;
  return { app, db, clock, call, create, detail, lastAudit, tagsOf, gw };
}

/** A token id no token has (the alphabet's last letters, so newTokenId's 12 characters never collide). */
function unknownId(n: number): string {
  const a = TOKEN_ID_ALPHABET;
  let s = "";
  let v = n;
  do {
    s += a[v % a.length];
    v = Math.floor(v / a.length);
  } while (v > 0);
  return `zz${s}`;
}

describe("token metadata on create", () => {
  it("stores tags folded, sorted and unique, with owner, placement and review date, and answers them", async () => {
    const s = await setup();
    const reviewAt = "2027-01-01T09:00:00+02:00";
    const created = await s.create({
      type: "web_bug",
      memo: "m",
      tags: ["Finance", "db", "finance"],
      owner: " Alice ",
      placement: "share \\\\fs01\\finance",
      reviewAt,
    });
    expect(created).toMatchObject({
      tags: ["db", "finance"],
      owner: "Alice",
      placement: "share \\\\fs01\\finance",
      reviewAt: "2027-01-01T07:00:00.000Z",
      reviewDue: false,
    });
    expect(s.tagsOf(created.id)).toEqual(["db", "finance"]);
    expect(await s.detail(created.id)).toMatchObject({
      tags: ["db", "finance"],
      owner: "Alice",
      placement: "share \\\\fs01\\finance",
      reviewAt: "2027-01-01T07:00:00.000Z",
      reviewDue: false,
    });
    expect(s.lastAudit("token.create")?.detail).toEqual({ type: "web_bug", tags: ["db", "finance"] });
  });

  it("defaults to no tags, no owner, no placement, no review date", async () => {
    const s = await setup();
    const created = await s.create({ type: "web_bug" });
    expect(created).toMatchObject({ tags: [], owner: null, placement: null, reviewAt: null, reviewDue: false });
    const d = await s.detail(created.id);
    expect(d).toMatchObject({ tags: [], owner: null, placement: null, reviewAt: null, reviewDue: false });
    expect(d).not.toHaveProperty("reviewAlertedFor");
  });

  it("refuses a bad tag, more than 16 tags, an owner over 120 and a placement over 500", async () => {
    const s = await setup();
    for (const extra of [
      { tags: ["-bad"] },
      { tags: Array.from({ length: 17 }, (_, i) => `t${i}`) },
      { owner: "o".repeat(121) },
      { placement: "p".repeat(501) },
      { reviewAt: "tomorrow" },
    ]) {
      const res = await s.call("POST", "/api/v1/tokens", { type: "web_bug", ...extra });
      expect(res.statusCode, JSON.stringify(extra)).toBe(400);
    }
    expect(s.db.select().from(tokens).all()).toHaveLength(0);
  });

  it("marks a token whose review date has passed as due", async () => {
    const s = await setup();
    const created = await s.create({ type: "web_bug", reviewAt: new Date(T0 - 1).toISOString() });
    expect(created["reviewDue"]).toBe(true);
    expect((await s.detail(created.id))["reviewDue"]).toBe(true);
  });
});

describe("PATCH /api/v1/tokens/:id", () => {
  it("edits each field alone and keeps the others", async () => {
    const s = await setup();
    const { id } = await s.create({
      type: "web_bug",
      memo: "start",
      tags: ["a"],
      owner: "Alice",
      placement: "desk",
      reviewAt: "2027-01-01T00:00:00.000Z",
    });
    const steps: [Record<string, unknown>, Record<string, unknown>][] = [
      [{ tags: ["B", "c"] }, { tags: ["b", "c"] }],
      [{ owner: "Bob" }, { owner: "Bob" }],
      [{ placement: "drawer" }, { placement: "drawer" }],
      [{ reviewAt: "2027-06-01T00:00:00.000Z" }, { reviewAt: "2027-06-01T00:00:00.000Z" }],
      [{ memo: "m" }, { memo: "m" }],
    ];
    let expected: Record<string, unknown> = {
      memo: "start",
      tags: ["a"],
      owner: "Alice",
      placement: "desk",
      reviewAt: "2027-01-01T00:00:00.000Z",
    };
    for (const [body, change] of steps) {
      const res = await s.call("PATCH", `/api/v1/tokens/${id}`, body);
      expect(res.statusCode, res.body).toBe(200);
      expect(res.json()).toEqual({ ok: true });
      expected = { ...expected, ...change };
      expect(await s.detail(id)).toMatchObject(expected);
    }
  });

  it("clears a review date, an owner and a placement", async () => {
    const s = await setup();
    const { id } = await s.create({ type: "web_bug", owner: "Alice", placement: "desk", reviewAt: "2027-01-01T00:00:00Z" });
    expect((await s.call("PATCH", `/api/v1/tokens/${id}`, { reviewAt: null })).statusCode).toBe(200);
    expect((await s.call("PATCH", `/api/v1/tokens/${id}`, { owner: "", placement: null })).statusCode).toBe(200);
    expect(await s.detail(id)).toMatchObject({ reviewAt: null, reviewDue: false, owner: null, placement: null });
  });

  it("refuses an empty body, an unknown field and an owner of 121 characters; 404 for no token", async () => {
    const s = await setup();
    const { id } = await s.create({ type: "web_bug", owner: "Alice" });
    expect((await s.call("PATCH", `/api/v1/tokens/${id}`, {})).statusCode).toBe(400);
    expect((await s.call("PATCH", `/api/v1/tokens/${id}`, { colour: "red" })).statusCode).toBe(400);
    expect((await s.call("PATCH", `/api/v1/tokens/${id}`, { owner: "o".repeat(121) })).statusCode).toBe(400);
    expect((await s.detail(id))["owner"]).toBe("Alice");
    expect((await s.call("PATCH", `/api/v1/tokens/${unknownId(1)}`, { memo: "x" })).statusCode).toBe(404);
  });

  it("audits the changed field names and the tag diff, never the owner or placement text", async () => {
    const s = await setup();
    const { id } = await s.create({ type: "web_bug", tags: ["keep", "old"], owner: "OWNER-before" });
    const res = await s.call("PATCH", `/api/v1/tokens/${id}`, {
      tags: ["keep", "new"],
      owner: "OWNER-audit-zz",
      placement: "PLACEMENT-audit-zz",
      memo: null,
    });
    expect(res.statusCode).toBe(200);
    const row = s.lastAudit("token.update");
    expect(row).toMatchObject({ targetType: "token", targetId: id, outcome: "ok" });
    expect(row?.detail).toEqual({
      fields: ["tags", "owner", "placement"],
      tagsAdded: ["new"],
      tagsRemoved: ["old"],
    });
    const text = JSON.stringify(row);
    expect(text).not.toContain("OWNER-");
    expect(text).not.toContain("PLACEMENT-");
  });
});

describe("POST /api/v1/tokens/bulk-tags", () => {
  it("adds to three tokens and removes from two in one call; updated counts only tokens that changed", async () => {
    const s = await setup();
    const a = (await s.create({ type: "web_bug", tags: ["old"] })).id;
    const b = (await s.create({ type: "web_bug", tags: ["old", "prod"] })).id;
    const c = (await s.create({ type: "web_bug", tags: ["prod"] })).id;
    const res = await s.call("POST", "/api/v1/tokens/bulk-tags", { ids: [a, b, c], add: ["Prod"], remove: ["old"] });
    expect(res.statusCode, res.body).toBe(200);
    // a: +prod -old; b: -old; c: unchanged.
    expect(res.json()).toEqual({ ok: true, updated: 2 });
    expect(s.tagsOf(a)).toEqual(["prod"]);
    expect(s.tagsOf(b)).toEqual(["prod"]);
    expect(s.tagsOf(c)).toEqual(["prod"]);
    expect(s.lastAudit("token.bulk_tags")?.detail).toEqual({ count: 3, add: ["prod"], remove: ["old"], updated: 2, tokens: [a, b] });
  });

  it("skips an id that names no token", async () => {
    const s = await setup();
    const a = (await s.create({ type: "web_bug" })).id;
    const res = await s.call("POST", "/api/v1/tokens/bulk-tags", { ids: [a, unknownId(7)], add: ["x"] });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ ok: true, updated: 1 });
    expect(s.tagsOf(a)).toEqual(["x"]);
  });

  it("takes 1000 ids and refuses 1001", async () => {
    const s = await setup();
    const a = (await s.create({ type: "web_bug" })).id;
    const ids = [a, ...Array.from({ length: 999 }, (_, i) => unknownId(i))];
    const ok = await s.call("POST", "/api/v1/tokens/bulk-tags", { ids, add: ["fleet"] });
    expect(ok.statusCode, ok.body).toBe(200);
    expect(ok.json()).toEqual({ ok: true, updated: 1 });
    const over = await s.call("POST", "/api/v1/tokens/bulk-tags", { ids: [...ids, unknownId(5000)], add: ["more"] });
    expect(over.statusCode).toBe(400);
    expect(s.tagsOf(a)).toEqual(["fleet"]);
  });

  it("changes nothing when one token would end with 17 tags, and names it", async () => {
    const s = await setup();
    const full = (await s.create({ type: "web_bug", tags: Array.from({ length: 15 }, (_, i) => `t${i}`) })).id;
    const other = (await s.create({ type: "web_bug" })).id;
    const res = await s.call("POST", "/api/v1/tokens/bulk-tags", { ids: [other, full], add: ["x", "y"] });
    expect(res.statusCode).toBe(400);
    expect(res.json()).toEqual({
      error: "too_many_tags",
      message: `1 token(s) would have more than 16 tags (${full}); nothing was changed`,
      tokens: [full],
    });
    expect(s.tagsOf(other)).toEqual([]);
    expect(s.tagsOf(full)).toHaveLength(15);
  });

  it("refuses a body with no tag, a tag both added and removed, and a bad id", async () => {
    const s = await setup();
    const a = (await s.create({ type: "web_bug" })).id;
    for (const body of [{ ids: [a] }, { ids: [a], add: ["x"], remove: ["x"] }, { ids: ["NOT-AN-ID"], add: ["x"] }, { ids: [], add: ["x"] }]) {
      expect((await s.call("POST", "/api/v1/tokens/bulk-tags", body)).statusCode, JSON.stringify(body)).toBe(400);
    }
  });
});

describe("a hand-edited tags value", () => {
  it("that is not JSON still lets its token trigger, list and show, as no tags", async () => {
    const s = await setup();
    const { id } = await s.create({ type: "web_bug", tags: ["a"] });
    const client = (s.db as unknown as { $client: { prepare(q: string): { run(...a: unknown[]): unknown } } }).$client;
    client.prepare("UPDATE tokens SET tags = 'not json' WHERE id = ?").run(id);
    const hit = await s.call(
      "POST",
      "/api/v1/incidents",
      {
        tokenId: id,
        event: {
          kind: "http",
          tokenHint: id,
          timestamp: new Date(T0).toISOString(),
          sourceIp: "198.51.100.8",
          http: { method: "GET", host: `${id}.tokens.example.com`, path: `/${id}/pixel.gif` },
        },
      },
      s.gw,
    );
    expect(hit.statusCode, hit.body).toBe(201);
    expect(await s.detail(id)).toMatchObject({ tags: [], hitCount: 1 });
    const list = await s.call("GET", "/api/v1/tokens");
    expect(list.statusCode).toBe(200);
    expect(list.json()).toMatchObject([{ id, tags: [], hitCount: 1 }]);
    const page = await s.call("GET", "/api/v1/tokens?limit=5");
    expect(page.statusCode).toBe(200);
    expect(page.json()).toMatchObject({ tokens: [{ id, tags: [] }], total: 1 });
    // Tagging it again writes a clean value.
    const tagged = await s.call("POST", "/api/v1/tokens/bulk-tags", { ids: [id], add: ["b"] });
    expect(tagged.json()).toEqual({ ok: true, updated: 1 });
    expect(s.tagsOf(id)).toEqual(["b"]);
  });
});

describe("placement and owner never leave the console", () => {
  it("reach no artifact, stored file, gateway route or alert payload", async () => {
    process.env.F0_CLONE_ALLOW_PRIVATE = "1";
    const site = createHttpServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/html" });
      res.end("<html><body><h1>sign in</h1></body></html>");
    });
    await new Promise<void>((resolve) => site.listen(0, "127.0.0.1", resolve));
    closers.push(() => new Promise<void>((resolve) => site.close(() => resolve())));
    const sitePort = (site.address() as AddressInfo).port;

    const s = await setup();
    const channel = await s.call("POST", "/api/v1/alert-channels", {
      kind: "webhook",
      label: "hook",
      config: { url: "https://hook.example.test/in" },
    });
    expect(channel.statusCode, channel.body).toBe(201);

    const meta = { placement: "PLACEMENT-e2e-zz", owner: "OWNER-e2e-zz" };
    const bug = (await s.create({ type: "web_bug", ...meta })).id;
    const doc = (await s.create({ type: "word_doc", ...meta })).id;
    const clone = (
      await s.create({ type: "cloned_website", config: { target_url: `http://127.0.0.1:${sitePort}/` }, ...meta })
    ).id;

    const leaks = (text: string) => text.includes("PLACEMENT-e2e-zz") || text.includes("OWNER-e2e-zz");

    for (const id of [bug, doc, clone]) {
      const d = await s.detail(id);
      expect(d["placement"]).toBe("PLACEMENT-e2e-zz");
      expect(leaks(JSON.stringify(d["artifacts"])), id).toBe(false);
      const config = await s.call("GET", `/api/v1/tokens/${id}/internal-config`, undefined, s.gw);
      expect(config.statusCode).toBe(200);
      expect(leaks(config.body)).toBe(false);
    }
    const files = s.db.select({ data: tokenFiles.data }).from(tokenFiles).all();
    expect(files.length).toBeGreaterThanOrEqual(2);
    for (const f of files) {
      expect(leaks(f.data)).toBe(false);
      expect(leaks(Buffer.from(f.data, "base64").toString("latin1"))).toBe(false);
    }
    const page = await s.call("GET", `/api/v1/tokens/${clone}/internal-page`, undefined, s.gw);
    expect(page.statusCode).toBe(200);
    expect(page.body).toContain("sign in");
    expect(leaks(page.body)).toBe(false);

    const hit = await s.call(
      "POST",
      "/api/v1/incidents",
      {
        tokenId: bug,
        event: {
          kind: "http",
          tokenHint: bug,
          timestamp: new Date(T0).toISOString(),
          sourceIp: "198.51.100.7",
          http: { method: "GET", host: `${bug}.tokens.example.com`, path: `/${bug}/pixel.gif` },
        },
      },
      s.gw,
    );
    expect(hit.statusCode, hit.body).toBe(201);
    const payloads = s.db.select({ payload: alerts.payload }).from(alerts).where(eq(alerts.tokenId, bug)).all();
    expect(payloads).toHaveLength(1);
    expect(leaks(JSON.stringify(payloads))).toBe(false);
  });
});
