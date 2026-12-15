/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type Database from "better-sqlite3";
import { sql } from "drizzle-orm";
import { Writable } from "node:stream";
import { afterEach, describe, expect, it, vi } from "vitest";
import { tokenListPageSchema, tokenListRowSchema, type TokenListPage } from "@f0/deception-shared";
import { buildServer } from "./server.js";
import type { Db } from "./db/index.js";
import { incidents, tokens } from "./db/schema.js";
import { decodeCursor, encodeCursor } from "./paging.js";
import { storedTags, tokenMetaOf } from "./token-list.js";
import { bearer } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);

const T0 = Date.parse("2026-12-12T12:00:00.000Z");

const closers: (() => Promise<void>)[] = [];

/** The server log, dropped: refused requests are expected here. */
const quiet = () => new Writable({ write: (_chunk, _enc, done) => done() });

afterEach(async () => {
  vi.restoreAllMocks();
  while (closers.length > 0) await closers.pop()?.();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const clientOf = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

async function setup() {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  delete process.env.F0_INTERNAL_SECRET;
  delete process.env.F0_OPEN_MODE;
  const built = buildServer({ dbPath: ":memory:", now: () => T0, logStream: quiet() });
  closers.push(() => built.app.close());
  await built.app.ready();
  const { app, db } = built;
  const get = (url: string) => app.inject({ method: "GET", url, headers: bearer(ADMIN) });
  const page = async (query: string): Promise<TokenListPage> => {
    const res = await get(`/api/v1/tokens?${query}`);
    expect(res.statusCode, res.body).toBe(200);
    return tokenListPageSchema.parse(res.json());
  };
  /** A token row written directly, its creation time `minutesAgo` before T0. */
  const put = (id: string, minutesAgo: number, extra: Partial<typeof tokens.$inferInsert> = {}) =>
    db
      .insert(tokens)
      .values({
        id,
        type: "web_bug",
        status: "active",
        config: {},
        createdAt: new Date(T0 - minutesAgo * 60_000).toISOString(),
        ...extra,
      })
      .run();
  const hits = (tokenId: string, n: number) => {
    for (let i = 0; i < n; i += 1) {
      db.insert(incidents)
        .values({ id: `inc_${tokenId}${i}`, tokenId, severity: "medium", event: { kind: "http" }, seenAt: new Date(T0).toISOString() })
        .run();
    }
  };
  return { app, db, get, page, put, hits };
}

describe("paging cursor", () => {
  it("round-trips and refuses what the API did not give", () => {
    const c = encodeCursor("2026-12-12T12:00:00.000Z", "abc_123");
    expect(c).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(decodeCursor(c)).toEqual({ at: "2026-12-12T12:00:00.000Z", id: "abc_123" });
    expect(decodeCursor("zzz")).toBeNull();
    expect(decodeCursor(encodeCursor("not a date", "abc"))).toBeNull();
    expect(decodeCursor(encodeCursor("2026-12-12T12:00:00.000Z", "ABC"))).toBeNull();
    expect(decodeCursor(encodeCursor("2026-12-12T12:00:00.000Z", ""))).toBeNull();
    expect(decodeCursor(encodeCursor("2026-12-12T12:00:00.000Z", "a".repeat(65)))).toBeNull();
    expect(decodeCursor("not base64!")).toBeNull();
  });
});

describe("stored metadata", () => {
  it("reads a stored value that is not an array of valid tags as no tags", () => {
    expect(storedTags(["b", "a"])).toEqual(["a", "b"]);
    expect(storedTags('["x"]')).toEqual(["x"]);
    for (const bad of [null, undefined, 3, "nope", "{", { a: 1 }, ["ok", 3], ["Bad Tag"], ["-x"]]) {
      expect(storedTags(bad), JSON.stringify(bad)).toEqual([]);
    }
  });

  it("is due only for an active token whose review date has been reached", () => {
    const row = {
      id: "t",
      type: "web_bug",
      memo: null,
      status: "active",
      config: {},
      createdAt: new Date(T0).toISOString(),
      tags: ["a"],
      owner: "o",
      placement: "p",
      reviewAt: new Date(T0).toISOString(),
      reviewAlertedFor: null,
    };
    expect(tokenMetaOf(row, T0)).toEqual({ tags: ["a"], owner: "o", placement: "p", reviewAt: row.reviewAt, reviewDue: true });
    expect(tokenMetaOf(row, T0 - 1).reviewDue).toBe(false);
    expect(tokenMetaOf({ ...row, status: "paused" }, T0).reviewDue).toBe(false);
    expect(tokenMetaOf({ ...row, reviewAt: null }, T0).reviewDue).toBe(false);
  });
});

describe("GET /api/v1/tokens with parameters", () => {
  it("pages 7 tokens 3 at a time: each once, newest first, nextCursor null on the last page", async () => {
    const s = await setup();
    const ids = ["t1", "t2", "t3", "t4", "t5", "t6", "t7"];
    // Every token a distinct, non-zero hit count, so a count lost or moved
    // anywhere on a page (its first row included) shows.
    ids.forEach((id, i) => {
      s.put(id, i);
      s.hits(id, i + 1);
    });
    const seen: string[] = [];
    const counts: number[] = [];
    let cursor: string | null = null;
    let pages = 0;
    do {
      const p: TokenListPage = await s.page(`limit=3${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`);
      expect(p.total).toBe(7);
      seen.push(...p.tokens.map((t) => t.id));
      counts.push(...p.tokens.map((t) => t.hitCount));
      cursor = p.nextCursor;
      pages += 1;
    } while (cursor !== null && pages < 10);
    expect(pages).toBe(3);
    expect(seen).toEqual(ids);
    expect(counts).toEqual([1, 2, 3, 4, 5, 6, 7]);
  });

  it("returns both of two tokens created in the same millisecond across a page edge", async () => {
    const s = await setup();
    s.put("aaa", 0);
    s.put("bbb", 1);
    s.put("ccc", 1);
    s.put("ddd", 2);
    const one = await s.page("limit=2");
    expect(one.tokens.map((t) => t.id)).toEqual(["aaa", "ccc"]);
    const two = await s.page(`limit=2&cursor=${one.nextCursor}`);
    expect(two.tokens.map((t) => t.id)).toEqual(["bbb", "ddd"]);
    expect(two.nextCursor).toBeNull();
  });

  it("filters by type, status, every tag, owner ignoring case and text in id, memo, owner or placement", async () => {
    const s = await setup();
    s.put("both", 0, { tags: ["a", "b", "c"], owner: "alice" });
    s.put("onlya", 1, { tags: ["a"], owner: "ALICE" });
    s.put("onlyb", 2, { tags: ["b"], owner: "bob", type: "dns" });
    s.put("revoked", 3, { tags: ["a", "b"], status: "revoked", owner: "Alicia" });
    s.put("pct", 4, { memo: "50% off" });
    s.put("plain", 5, { memo: "500 units" });
    s.put("under", 6, { placement: "a_b drawer" });
    s.put("nounder", 7, { placement: "axb drawer" });
    const ids = async (q: string) => (await s.page(q)).tokens.map((t) => t.id);
    expect(await ids("tag=a&tag=b")).toEqual(["both", "revoked"]);
    expect(await ids("tag=a&tag=b&status=active")).toEqual(["both"]);
    expect(await ids("tag=A")).toEqual(["both", "onlya", "revoked"]);
    expect(await ids("type=dns")).toEqual(["onlyb"]);
    expect(await ids("owner=Alice")).toEqual(["both", "onlya"]);
    expect(await ids("q=50%25")).toEqual(["pct"]);
    expect(await ids("q=a_b")).toEqual(["under"]);
    expect(await ids("q=LICI")).toEqual(["revoked"]);
    expect(await ids("q=nly")).toEqual(["onlya", "onlyb"]);
    const filtered = await s.page("tag=a&limit=1");
    expect(filtered.total).toBe(3);
    expect(filtered.tokens).toHaveLength(1);
  });

  it("q finds an ad_account token by its account name (wildcards as text), never another type by a config value", async () => {
    const s = await setup();
    s.put("svcbackup", 0, { type: "ad_account", config: { sam_account_name: "svc_backup", kind: "user" } });
    s.put("svcxbackup", 1, { type: "ad_account", config: { sam_account_name: "svcxbackup", kind: "user" } });
    s.put("pctacct", 2, { type: "ad_account", config: { sam_account_name: "ops50%", kind: "user" } });
    s.put("otherdns", 3, { type: "dns", config: { sam_account_name: "svc_backup" } });
    s.put("badconfig", 4, { type: "ad_account" });
    s.db.run(sql`UPDATE tokens SET config = '{svc_backup' WHERE id = 'badconfig'`);
    const ids = async (q: string) => (await s.page(q)).tokens.map((t) => t.id);
    expect(await ids("q=SVC_BACK")).toEqual(["svcbackup"]);
    expect(await ids("q=50%25")).toEqual(["pctacct"]);
    expect(await ids("q=backup&type=ad_account")).toEqual(["svcbackup", "svcxbackup"]);
  });

  it("type may repeat: a token of any of the types named; one type as before", async () => {
    const s = await setup();
    s.put("doc", 0, { type: "word_doc" });
    s.put("pdf", 1, { type: "pdf_doc" });
    s.put("dnsone", 2, { type: "dns" });
    const ids = async (q: string) => (await s.page(q)).tokens.map((t) => t.id);
    expect(await ids("type=word_doc&type=pdf_doc")).toEqual(["doc", "pdf"]);
    expect(await ids("type=dns")).toEqual(["dnsone"]);
    const both = await s.page("type=word_doc&type=dns&limit=1");
    expect(both.total).toBe(2);
    expect((await s.get(`/api/v1/tokens?${Array.from({ length: 17 }, () => "type=dns").join("&")}`)).statusCode).toBe(400);
  });

  it("review=due: the active token 1 ms past its date, not the revoked one nor the one 1 ms ahead", async () => {
    const s = await setup();
    const past = new Date(T0 - 1).toISOString();
    s.put("due", 0, { reviewAt: past });
    s.put("revoked", 1, { reviewAt: past, status: "revoked" });
    s.put("ahead", 2, { reviewAt: new Date(T0 + 1).toISOString() });
    s.put("none", 3);
    const p = await s.page("review=due");
    expect(p.tokens.map((t) => t.id)).toEqual(["due"]);
    expect(p.total).toBe(1);
    expect(p.tokens[0]).toMatchObject({ reviewAt: past, reviewDue: true });
  });

  it("refuses a cursor it did not give, a limit over 500 and an unknown filter value", async () => {
    const s = await setup();
    const bad = await s.get("/api/v1/tokens?cursor=zzz");
    expect(bad.statusCode).toBe(400);
    expect(bad.json()).toEqual({
      error: "bad_cursor",
      message: "this list position is not one the API gave; start from the first page",
    });
    expect((await s.get("/api/v1/tokens?limit=501")).statusCode).toBe(400);
    expect((await s.get("/api/v1/tokens?review=soon")).statusCode).toBe(400);
    expect((await s.get("/api/v1/tokens?tag=-x")).statusCode).toBe(400);
  });

  it("reads a stored tags value that is not an array of tags as no tags, and still filters", async () => {
    const s = await setup();
    s.put("good", 0, { tags: ["a"] });
    s.put("object", 1);
    s.put("numbers", 2);
    s.put("broken", 3);
    const client = clientOf(s.db);
    client.prepare(`UPDATE tokens SET tags = '{"a":"a"}' WHERE id = 'object'`).run();
    client.prepare("UPDATE tokens SET tags = '[1]' WHERE id = 'numbers'").run();
    // Not JSON at all: neither the tag filter's json_each nor reading the row may throw.
    client.prepare("UPDATE tokens SET tags = '[1,' WHERE id = 'broken'").run();
    expect((await s.page("tag=a")).tokens.map((t) => t.id)).toEqual(["good"]);
    const expected = [
      ["good", ["a"]],
      ["object", []],
      ["numbers", []],
      ["broken", []],
    ];
    const all = await s.page("limit=10");
    expect(all.tokens.map((t) => [t.id, t.tags])).toEqual(expected);
    const legacy = await s.get("/api/v1/tokens");
    expect(legacy.statusCode).toBe(200);
    expect((legacy.json() as { id: string; tags: string[] }[]).map((t) => [t.id, t.tags])).toEqual(expected);
  });
});

describe("GET /api/v1/tokens without parameters", () => {
  it("answers the bare array with the new fields and x-total-count", async () => {
    const s = await setup();
    s.put("new", 0, { tags: ["x"], owner: "o" });
    s.put("old", 1);
    s.hits("old", 2);
    const res = await s.get("/api/v1/tokens");
    expect(res.statusCode).toBe(200);
    expect(res.headers["x-total-count"]).toBe("2");
    const rows = res.json() as unknown[];
    expect(Array.isArray(rows)).toBe(true);
    const parsed = rows.map((r) => tokenListRowSchema.parse(r));
    expect(parsed.map((r) => r.id)).toEqual(["new", "old"]);
    expect(parsed[0]).toMatchObject({ tags: ["x"], owner: "o", placement: null, reviewAt: null, reviewDue: false, hitCount: 0 });
    expect(parsed[1]?.hitCount).toBe(2);
    expect(rows[0]).not.toHaveProperty("reviewAlertedFor");
  });

  it("answers at most the 5000 newest of 5001 tokens, counting them all", async () => {
    const s = await setup();
    const client = clientOf(s.db);
    const insert = client.prepare(
      "INSERT INTO tokens (id, type, status, config, created_at) VALUES (?, 'web_bug', 'active', '{}', ?)",
    );
    client.transaction(() => {
      for (let i = 0; i < 5001; i += 1) {
        insert.run(`t${String(i).padStart(5, "0")}`, new Date(T0 - (5001 - i) * 1000).toISOString());
      }
    })();
    const res = await s.get("/api/v1/tokens");
    expect(res.statusCode).toBe(200);
    expect(res.headers["x-total-count"]).toBe("5001");
    const rows = res.json() as { id: string }[];
    expect(rows).toHaveLength(5000);
    expect(rows[0]?.id).toBe("t05000");
    expect(rows.some((r) => r.id === "t00000")).toBe(false);
  });
});

describe("hit counts", () => {
  it("come from one statement over incidents per list request, paged or not", async () => {
    const s = await setup();
    for (let i = 0; i < 6; i += 1) {
      s.put(`t${i}`, i);
      s.hits(`t${i}`, i + 1);
    }
    const spy = vi.spyOn(clientOf(s.db), "prepare");
    const incidentStatements = () => spy.mock.calls.filter(([text]) => String(text).includes('"incidents"')).length;

    const paged = await s.page("limit=4&status=active");
    expect(paged.tokens.map((t) => t.hitCount)).toEqual([1, 2, 3, 4]);
    expect(incidentStatements()).toBe(1);

    spy.mockClear();
    const legacy = await s.get("/api/v1/tokens");
    expect((legacy.json() as { hitCount: number }[]).map((t) => t.hitCount)).toEqual([1, 2, 3, 4, 5, 6]);
    expect(incidentStatements()).toBe(1);
  });
});
