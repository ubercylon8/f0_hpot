/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * GET /api/v1/incidents, paged by its cursor (Phase 5, Task 5): keyset on
 * (seen_at DESC, id DESC), the filters unchanged and combinable with the
 * cursor, `q` a full search as before (Ruling E) that reads at most
 * SEARCH_SCAN_ROWS incidents a request and says where to go on, and the
 * bare array older clients read when they ask for no page.
 */
import { request as httpRequest, type ClientRequest } from "node:http";
import type Database from "better-sqlite3";
import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { incidentListPageSchema } from "@f0/deception-shared";
import { SEARCH_SCAN_ROWS } from "./paging.js";
import { buildServer } from "./server.js";
import { quietLog } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

const servers: FastifyInstance[] = [];

beforeEach(() => {
  // Open mode: no key on any request.
  delete process.env.F0_ADMIN_TOKEN;
  delete process.env.F0_INTERNAL_SECRET;
  process.env.F0_OPEN_MODE = "1";
});

afterEach(async () => {
  while (servers.length > 0) await servers.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

interface Row {
  id: string;
  seenAt: string;
  severity: string;
  tokenId: string;
}

const HOUR = 3_600_000;

/** `beforeReady`: hooks a test adds to the app before it is ready. */
async function setup(beforeReady: (app: FastifyInstance) => void = () => {}) {
  const built = buildServer({ dbPath: ":memory:", logStream: quietLog() });
  const { app } = built;
  servers.push(app);
  beforeReady(app);
  await app.ready();
  const client = (built.db as unknown as { $client: Database.Database }).$client;
  const token = async (type: "web_bug" | "dns" = "web_bug"): Promise<string> => {
    const res = await app.inject({ method: "POST", url: "/api/v1/tokens", payload: { type, memo: "paging" } });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  /** One hit on `tokenId` seen at `at` (the event's own time, within the trusted window). */
  const hit = async (tokenId: string, at: number, opts: { dns?: boolean; userAgent?: string } = {}): Promise<string> => {
    const timestamp = new Date(at).toISOString();
    const event = opts.dns
      ? { kind: "dns", tokenHint: tokenId, timestamp, sourceIp: "198.51.100.23", dns: { queryName: `${tokenId}.tokens.example.com`, queryType: "A" } }
      : {
          kind: "http",
          tokenHint: tokenId,
          timestamp,
          sourceIp: "203.0.113.7",
          http: { method: "GET", host: `${tokenId}.tokens.example.com`, path: `/${tokenId}/pixel.gif`, userAgent: opts.userAgent ?? "pager" },
        };
    const res = await app.inject({ method: "POST", url: "/api/v1/incidents", payload: { tokenId, event } });
    expect(res.statusCode, res.body).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const get = (url: string) => app.inject({ method: "GET", url });
  /** One page: the answer checked against the shared schema. */
  const page = async (qs: string): Promise<{ incidents: Row[]; nextCursor?: string; raw: Record<string, unknown> }> => {
    const res = await get(`/api/v1/incidents?${qs}`);
    expect(res.statusCode, res.body).toBe(200);
    const raw = res.json() as Record<string, unknown>;
    const parsed = incidentListPageSchema.parse(raw);
    return { incidents: parsed.incidents as Row[], ...(parsed.nextCursor !== undefined ? { nextCursor: parsed.nextCursor } : {}), raw };
  };
  /** Every page under `qs`, `between` run after each page but the last, given that page's last row. */
  const walk = async (qs: string, between: (last: Row) => Promise<void> = async () => {}): Promise<Row[][]> => {
    const pages: Row[][] = [];
    let cursor: string | undefined;
    for (let n = 0; n < 100; n++) {
      const p = await page(`${qs}&paged=true${cursor !== undefined ? `&cursor=${encodeURIComponent(cursor)}` : ""}`);
      pages.push(p.incidents);
      if (p.nextCursor === undefined) {
        // The last page names no cursor at all (not null, not empty).
        expect(Object.keys(p.raw)).not.toContain("nextCursor");
        return pages;
      }
      cursor = p.nextCursor;
      const last = p.incidents.at(-1);
      // Only a search's page may name a cursor and hold no row (it read its budget).
      if (last === undefined) {
        if (!qs.includes("q=")) throw new Error("a page with a cursor held no row");
        continue;
      }
      await between(last);
    }
    throw new Error("the list never ended");
  };
  /**
   * `n` copies of incident `templateId`, each its own id and no event id,
   * seen at `newestAt` and a millisecond older each: rows for a search to
   * walk through, written straight to the table.
   */
  const copies = (templateId: string, n: number, newestAt: number): void => {
    const cols = (client.prepare("PRAGMA table_info(incidents)").all() as { name: string }[]).map((c) => c.name);
    const pick = cols.map((c) =>
      c === "id" ? "printf('inc_fill%07d', k)" : c === "event_id" ? "NULL" : c === "seen_at" ? "strftime('%Y-%m-%dT%H:%M:%fZ', (? - k) / 1000.0, 'unixepoch')" : c,
    );
    client
      .prepare(
        `WITH RECURSIVE n(k) AS (SELECT 1 UNION ALL SELECT k + 1 FROM n WHERE k < ?)
         INSERT INTO incidents (${cols.join(", ")}) SELECT ${pick.join(", ")} FROM n, (SELECT * FROM incidents WHERE id = ?)`,
      )
      .run(n, newestAt, templateId);
  };
  return { app, client, token, hit, get, page, walk, copies };
}

/** (seenAt DESC, id DESC): the list's order. */
const newestFirst = (a: Row, b: Row) => (a.seenAt === b.seenAt ? (a.id < b.id ? 1 : -1) : a.seenAt < b.seenAt ? 1 : -1);

describe("GET /incidents, paged", () => {
  it("walks every incident once, newest first, rows sharing a time ordered by id across page edges", async () => {
    const s = await setup();
    const tok = await s.token();
    const base = Date.now() - 6 * HOUR;
    // Five times, five incidents at each: a page edge falls inside a tie.
    for (let t = 0; t < 5; t++) for (let k = 0; k < 5; k++) await s.hit(tok, base + t * 60_000);
    const pages = await s.walk("limit=7");
    expect(pages.map((p) => p.length)).toEqual([7, 7, 7, 4]);
    const rows = pages.flat();
    expect(rows).toEqual([...rows].sort(newestFirst));
    expect(new Set(rows.map((r) => r.id)).size).toBe(25);
  });

  it("incidents recorded while paging are neither skipped nor repeated, and the rows before keep their order", async () => {
    const s = await setup();
    const tok = await s.token();
    const base = Date.now() - 12 * HOUR;
    const before: string[] = [];
    for (let i = 0; i < 30; i++) before.push(await s.hit(tok, base + Math.floor(i / 3) * 60_000));
    const pages = await s.walk("limit=8", async (last) => {
      // Between two pages: one newer than every row, one at the last row's
      // own time (a tie on the edge), one older than it (an event arriving
      // late, within the trusted window).
      const edge = Date.parse(last.seenAt);
      await s.hit(tok, Date.now() - 1_000);
      await s.hit(tok, edge);
      await s.hit(tok, edge - 30_000);
    });
    const rows = pages.flat();
    const ids = rows.map((r) => r.id);
    // No repeat at all, and each incident that existed before the walk exactly once.
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of before) expect(ids.filter((x) => x === id)).toHaveLength(1);
    // The walk never goes back up the list.
    for (let i = 1; i < rows.length; i++) expect(newestFirst(rows[i - 1]!, rows[i]!)).toBeLessThan(0);
  });

  it("the filters are unchanged and combine with the cursor: severity, token, and q as a full search", async () => {
    const s = await setup();
    const web = await s.token("web_bug");
    const dns = await s.token("dns");
    const base = Date.now() - 3 * HOUR;
    for (let i = 0; i < 9; i++) {
      await s.hit(web, base + i * 1_000, { userAgent: i % 3 === 0 ? "needle-agent" : "hay" }); // medium
      await s.hit(dns, base + i * 1_000, { dns: true }); // high
    }
    const high = (await s.walk("limit=4&severity=high")).flat();
    expect(high).toHaveLength(9);
    expect(high.every((r) => r.severity === "high" && r.tokenId === dns)).toBe(true);
    const byToken = (await s.walk(`limit=2&token_id=${web}`)).flat();
    expect(byToken).toHaveLength(9);
    expect(byToken.every((r) => r.tokenId === web)).toBe(true);
    // Ruling E: q keeps its meaning (a substring of the event, every row); it only gains the cursor.
    const found = (await s.walk("limit=2&q=needle-agent")).flat();
    expect(found).toHaveLength(3);
    expect(found).toEqual([...found].sort(newestFirst));
  });

  it(`q reads at most ${SEARCH_SCAN_ROWS} incidents a request: a match past them is reached by the cursor, through a page with none`, async () => {
    const s = await setup();
    const tok = await s.token();
    const base = Date.now() - 6 * HOUR;
    const needle = await s.hit(tok, base, { userAgent: "needle-far" });
    const hay = await s.hit(tok, base + HOUR, { userAgent: "hay" });
    // Newer than the needle: more rows than one request reads, none a match.
    s.copies(hay, SEARCH_SCAN_ROWS + 10, base + 2 * HOUR);
    const first = await s.page("limit=50&q=needle-far&paged=true");
    expect(first.incidents).toEqual([]);
    expect(first.nextCursor).toEqual(expect.any(String));
    const second = await s.page(`limit=50&q=needle-far&cursor=${encodeURIComponent(first.nextCursor ?? "")}`);
    expect(second.incidents.map((r) => r.id)).toEqual([needle]);
    expect(second.nextCursor).toBeUndefined();
    // The walk reaches every match; so does the bare array older clients
    // read, which goes on step by step itself.
    expect((await s.walk("limit=50&q=needle-far")).flat().map((r) => r.id)).toEqual([needle]);
    const bare = await s.get("/api/v1/incidents?q=needle-far");
    expect(bare.statusCode).toBe(200);
    expect((bare.json() as Row[]).map((r) => r.id)).toEqual([needle]);
  });

  it("the bare array's search reads at most one more step once its client has gone, then stops", async () => {
    // Each step of the search begins with its edge: the one read of
    // incidents alone with an OFFSET (searchEdge). Counted on the
    // statements' shared prototype, as test-helpers' countOn does.
    let edges = 0;
    let edgesAtClose: number | null = null;
    let caller: ClientRequest | undefined;
    let handled!: () => void;
    const done = new Promise<void>((resolve) => {
      handled = resolve;
    });
    const s = await setup((app) => {
      app.addHook("onRequest", async (request, reply) => {
        if (!request.url.includes("q=gone-needle")) return;
        // The client goes as its request arrives; the server learns it
        // (the socket's end, or the response's close, whichever is first)
        // once its thread is free, between two steps.
        const gone = () => {
          edgesAtClose ??= edges;
        };
        request.raw.socket.once("end", gone);
        reply.raw.once("close", gone);
        caller?.destroy();
      });
      // The handler has answered (to no one).
      app.addHook("onSend", async (request) => {
        if (request.url.includes("q=gone-needle")) handled();
      });
    });
    const tok = await s.token();
    const base = Date.now() - 6 * HOUR;
    const hay = await s.hit(tok, base, { userAgent: "hay" });
    // Five steps for the whole table, none of it a match.
    s.copies(hay, 4 * SEARCH_SCAN_ROWS + 10, base + HOUR);
    const address = await s.app.listen({ port: 0, host: "127.0.0.1" });
    const proto = Object.getPrototypeOf(s.client.prepare("SELECT 1")) as { get: (...args: unknown[]) => unknown };
    const get = proto.get;
    const client = s.client;
    proto.get = function (this: Database.Statement, ...args: unknown[]) {
      if (this.database === client && /\boffset\b/i.test(this.source)) edges++;
      return get.apply(this, args);
    };
    try {
      caller = httpRequest(`${address}/api/v1/incidents?q=gone-needle`, { agent: false });
      caller.on("error", () => {});
      caller.end();
      await done;
    } finally {
      proto.get = get;
    }
    // Once the client has gone the search reads at most the step it was
    // about to begin; the whole table would have been five.
    expect(edgesAtClose).not.toBeNull();
    expect(edges - (edgesAtClose ?? 0)).toBeLessThanOrEqual(1);
    expect(edges).toBeLessThan(5);
  });

  it("q: a page full of matches goes on from its last row; one that ran out of incidents names no cursor", async () => {
    const s = await setup();
    const tok = await s.token();
    const base = Date.now() - 6 * HOUR;
    const ids: string[] = [];
    for (let i = 0; i < 5; i++) ids.push(await s.hit(tok, base + i * 1_000, { userAgent: "needle" }));
    const first = await s.page("limit=3&q=needle&paged=true");
    expect(first.incidents.map((r) => r.id)).toEqual(ids.slice(2).reverse());
    const second = await s.page(`limit=3&q=needle&cursor=${encodeURIComponent(first.nextCursor ?? "")}`);
    expect(second.incidents.map((r) => r.id)).toEqual(ids.slice(0, 2).reverse());
    expect(second.nextCursor).toBeUndefined();
  });

  it("a cursor the API did not give is a 400 bad_cursor, in the API's error shape", async () => {
    const s = await setup();
    const tok = await s.token();
    await s.hit(tok, Date.now() - HOUR);
    for (const cursor of ["!!", Buffer.from("not a position").toString("base64url"), Buffer.from("2026-01-01T00:00:00.000Z\nNOT-AN-ID").toString("base64url")]) {
      const res = await s.get(`/api/v1/incidents?paged=true&cursor=${encodeURIComponent(cursor)}`);
      expect(res.statusCode, cursor).toBe(400);
      expect(res.json()).toMatchObject({ error: "bad_cursor", message: expect.any(String) });
    }
  });

  it("asks for a page with paged=true or a cursor; without either, the bare array older clients read", async () => {
    const s = await setup();
    const tok = await s.token();
    for (let i = 0; i < 5; i++) await s.hit(tok, Date.now() - HOUR + i);
    const bare = await s.get("/api/v1/incidents?limit=3");
    expect(bare.statusCode).toBe(200);
    expect(Array.isArray(bare.json())).toBe(true);
    expect(bare.json()).toHaveLength(3);
    expect(Array.isArray((await s.get("/api/v1/incidents")).json())).toBe(true);
    const first = await s.page("limit=3&paged=true");
    expect(first.incidents).toHaveLength(3);
    expect(first.nextCursor).toEqual(expect.any(String));
    // The bare array is the first page's rows, in the same order.
    expect((bare.json() as Row[]).map((r) => r.id)).toEqual(first.incidents.map((r) => r.id));
    const second = await s.page(`limit=3&cursor=${encodeURIComponent(first.nextCursor ?? "")}`);
    expect(second.incidents).toHaveLength(2);
    expect(second.nextCursor).toBeUndefined();
    // limit stays 1..500, default 200; paged takes "true" only.
    expect((await s.get("/api/v1/incidents?paged=true&limit=501")).statusCode).toBe(400);
    expect((await s.get("/api/v1/incidents?paged=yes")).statusCode).toBe(400);
  });
});
