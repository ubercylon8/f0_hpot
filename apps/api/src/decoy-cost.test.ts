// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { FastifyInstance } from "fastify";
import type Database from "better-sqlite3";
import { eq } from "drizzle-orm";
import { clearDecoyHashes, DECOY_WARM_BYTES, DECOY_WARM_CHUNK, DecoyHashWarmUp, hasCachedDecoyHash } from "./decoy-files.js";
import { agentSensors, agents } from "./db/schema.js";
import { newId } from "./ids.js";
import type { Db } from "./db/index.js";
import type { Sealer } from "./sealing.js";
import { buildServer } from "./server.js";
import { agentFixture, bearer, putSensors } from "./test-helpers.js";

// What GET /agents and a heartbeat cost in queries when many agents share
// the same decoy token files: each token is looked up once per listing or
// heartbeat, and no file's content is read to measure it.

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];
const ADMIN = "a".repeat(24);
const open: FastifyInstance[] = [];

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const AGENTS = 200;
const FILES = 16;

describe("decoy token files shared by many agents", () => {
  it("are looked up once a token per listing and heartbeat, without reading their content", async () => {
    process.env.F0_ADMIN_TOKEN = ADMIN;
    process.env.F0_INTERNAL_SECRET = "i".repeat(24);
    process.env.F0_ENROLLMENT_TOKEN = "e".repeat(24);
    delete process.env.F0_OPEN_MODE;
    const { app, db } = buildServer({ dbPath: ":memory:" });
    open.push(app);
    await app.ready();
    const admin = bearer(ADMIN);

    const tokens: string[] = [];
    for (let i = 0; i < FILES; i++) {
      const made = await app.inject({ method: "POST", url: "/api/v1/tokens", headers: admin, payload: { type: "custom_image", memo: "t" } });
      expect(made.statusCode).toBe(201);
      const id = made.json<{ id: string }>().id;
      const res = await app.inject({
        method: "POST",
        url: `/api/v1/tokens/${id}/image`,
        headers: admin,
        payload: { data: randomBytes(64 << 10).toString("base64"), contentType: "image/png", filename: "p.png" },
      });
      expect(res.statusCode).toBe(200);
      tokens.push(id);
    }
    const files = tokens.map((token_id, i) => ({ name: `p${i}.png`, token_id }));
    // One agent enrolled and saved as the console does; the others (the
    // enrollment rate limit would refuse them) as copies of its rows.
    const agent = await agentFixture(app, { admin });
    const res = await putSensors(app, admin, agent.agentId, [{ kind: "smb", enabled: true, config: { share: "Finance", files } }]);
    expect(res.statusCode).toBe(200);
    const row = db.select().from(agents).where(eq(agents.id, agent.agentId)).get()!;
    const sensor = db.select().from(agentSensors).where(eq(agentSensors.agentId, agent.agentId)).get()!;
    for (let i = 1; i < AGENTS; i++) {
      const id = newId("agt");
      db.insert(agents).values({ ...row, id, hostname: `host-${i}` }).run();
      db.insert(agentSensors).values({ ...sensor, id: newId("sns"), agentId: id }).run();
    }

    // Every statement run, as prepared: drizzle prepares each query it runs.
    const client = (db as unknown as { $client: Database.Database }).$client;
    const prepare = client.prepare.bind(client);
    let statements: string[] = [];
    client.prepare = ((sql: string) => {
      statements.push(sql);
      return prepare(sql);
    }) as typeof client.prepare;
    /** Statements that read a token file's content (not only its length or id). */
    const readsContent = () =>
      statements.filter((s) => s.includes('"token_files"') && /"data"/.test(s.replace(/octet_length\(("token_files"\.)?"data"\)/g, "")));

    const list = async () => {
      statements = [];
      const res = await app.inject({ method: "GET", url: "/api/v1/agents", headers: admin });
      expect(res.statusCode).toBe(200);
      const listed = res.json<{ sensors: { undelivered: unknown[] }[] }[]>();
      expect(listed).toHaveLength(AGENTS);
      for (const a of listed) expect(a.sensors[0]?.undelivered).toEqual([]);
      return statements.length;
    };
    // The first listing after a start measures each file once; the rest
    // read no content at all.
    await list();
    const listing = await list();
    // The agents, then each agent's sensors, then one lookup a token.
    expect(listing).toBeLessThanOrEqual(1 + AGENTS + 2 * FILES);
    expect(readsContent()).toEqual([]);

    // A heartbeat from an agent that holds every file: one lookup a token,
    // no content read.
    const beat = async (have: string[]) => {
      statements = [];
      const res = await app.inject({
        method: "POST",
        url: "/api/v1/agent/heartbeat",
        headers: bearer(agent.agentKey),
        payload: { agent_id: agent.agentId, decoy_have: have },
      });
      expect(res.statusCode).toBe(200);
      return res.json<{ sensors: { config: { files: { sha256: string; data?: string }[] } }[] }>().sensors[0]!.config.files;
    };
    const first = await beat([]);
    const have = first.map((f) => f.sha256);
    const steady = await beat(have);
    expect(steady.every((f) => f.data === undefined)).toBe(true);
    expect(readsContent()).toEqual([]);
    expect(statements.filter((s) => /"token_files"/.test(s)).length).toBeLessThanOrEqual(FILES);
  }, 120_000);

  it("are measured after a start by a background pass, 50 tokens a pass, before a listing or a heartbeat asks", async () => {
    process.env.F0_ADMIN_TOKEN = ADMIN;
    process.env.F0_INTERNAL_SECRET = "i".repeat(24);
    process.env.F0_ENROLLMENT_TOKEN = "e".repeat(24);
    delete process.env.F0_OPEN_MODE;
    const { app, db, scheduler } = buildServer({ dbPath: ":memory:" });
    open.push(app);
    await app.ready();
    const admin = bearer(ADMIN);

    // 120 tokens with a file, named by eight agents' shares of 15 files.
    const TOKENS = 120;
    const PER_AGENT = 15;
    const tokens: string[] = [];
    for (let i = 0; i < TOKENS; i++) {
      const made = await app.inject({ method: "POST", url: "/api/v1/tokens", headers: admin, payload: { type: "custom_image", memo: "t" } });
      expect(made.statusCode).toBe(201);
      const id = made.json<{ id: string }>().id;
      const res = await app.inject({
        method: "POST",
        url: `/api/v1/tokens/${id}/image`,
        headers: admin,
        payload: { data: randomBytes(512).toString("base64"), contentType: "image/png", filename: "p.png" },
      });
      expect(res.statusCode).toBe(200);
      tokens.push(id);
    }
    const agentsMade: { agentId: string; agentKey: string }[] = [];
    for (let a = 0; a < TOKENS / PER_AGENT; a++) {
      const agent = await agentFixture(app, { admin });
      const files = tokens.slice(a * PER_AGENT, (a + 1) * PER_AGENT).map((token_id, i) => ({ name: `p${i}.png`, token_id }));
      const res = await putSensors(app, admin, agent.agentId, [{ kind: "smb", enabled: true, config: { share: "Finance", files } }]);
      expect(res.statusCode).toBe(200);
      agentsMade.push(agent);
    }

    // A start: nothing is kept (saving the sensors measured every file).
    clearDecoyHashes();
    expect(tokens.filter(hasCachedDecoyHash)).toEqual([]);

    const client = (db as unknown as { $client: Database.Database }).$client;
    const prepare = client.prepare.bind(client);
    let statements: string[] = [];
    client.prepare = ((sql: string) => {
      statements.push(sql);
      return prepare(sql);
    }) as typeof client.prepare;
    const readsContent = () =>
      statements.filter((s) => s.includes('"token_files"') && /"data"/.test(s.replace(/octet_length\(("token_files"\.)?"data"\)/g, "")));

    // Each worker tick's pass measures the next 50 tokens, then stops.
    const warm = "decoy hash warm-up";
    const passes = Math.ceil(TOKENS / DECOY_WARM_CHUNK);
    for (let pass = 1; pass <= passes; pass++) {
      expect(scheduler.run(Date.now())).toContain(warm);
      expect(tokens.filter(hasCachedDecoyHash)).toHaveLength(Math.min(TOKENS, pass * DECOY_WARM_CHUNK));
    }
    expect(scheduler.run(Date.now())).not.toContain(warm);

    // A listing then reads no file's content, nor does a heartbeat from an
    // agent that holds its files.
    statements = [];
    const listed = await app.inject({ method: "GET", url: "/api/v1/agents", headers: admin });
    expect(listed.statusCode).toBe(200);
    expect(listed.json<unknown[]>()).toHaveLength(agentsMade.length);
    expect(statements.filter((s) => s.includes('"token_files"')).length).toBeGreaterThan(0);
    expect(readsContent()).toEqual([]);

    const agent = agentsMade[0]!;
    const holdsNone = await app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(agent.agentKey),
      payload: { agent_id: agent.agentId, decoy_have: [] },
    });
    expect(holdsNone.statusCode).toBe(200);
    const have = holdsNone.json<{ sensors: { config: { files: { sha256: string }[] } }[] }>().sensors[0]!.config.files.map((f) => f.sha256);
    expect(have).toHaveLength(PER_AGENT);
    statements = [];
    const beat = await app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(agent.agentKey),
      payload: { agent_id: agent.agentId, decoy_have: have },
    });
    expect(beat.statusCode).toBe(200);
    expect(readsContent()).toEqual([]);
  }, 120_000);

  it("a warm-up pass stops once about 4 MiB of file is measured, and takes the rest at the next", async () => {
    process.env.F0_ADMIN_TOKEN = ADMIN;
    process.env.F0_INTERNAL_SECRET = "i".repeat(24);
    process.env.F0_ENROLLMENT_TOKEN = "e".repeat(24);
    delete process.env.F0_OPEN_MODE;
    const { app, scheduler } = buildServer({ dbPath: ":memory:" });
    open.push(app);
    await app.ready();
    const admin = bearer(ADMIN);

    // 20 files of 240 KiB, named by two agents' shares of 10.
    const SIZE = 240 << 10;
    const tokens: string[] = [];
    for (let i = 0; i < 20; i++) {
      const made = await app.inject({ method: "POST", url: "/api/v1/tokens", headers: admin, payload: { type: "custom_image", memo: "t" } });
      const id = made.json<{ id: string }>().id;
      const res = await app.inject({
        method: "POST",
        url: `/api/v1/tokens/${id}/image`,
        headers: admin,
        payload: { data: randomBytes(SIZE).toString("base64"), contentType: "image/png", filename: "p.png" },
      });
      expect(res.statusCode).toBe(200);
      tokens.push(id);
    }
    for (let a = 0; a < 2; a++) {
      const agent = await agentFixture(app, { admin });
      const files = tokens.slice(a * 10, (a + 1) * 10).map((token_id, i) => ({ name: `p${i}.png`, token_id }));
      const res = await putSensors(app, admin, agent.agentId, [{ kind: "smb", enabled: true, config: { share: "Finance", files } }]);
      expect(res.statusCode).toBe(200);
    }
    clearDecoyHashes();

    // The pass that measures the file taking it to 4 MiB or past it stops there.
    const first = Math.ceil(DECOY_WARM_BYTES / SIZE);
    expect(first).toBeLessThan(DECOY_WARM_CHUNK);
    const warm = "decoy hash warm-up";
    expect(scheduler.run(Date.now())).toContain(warm);
    expect(tokens.filter(hasCachedDecoyHash)).toHaveLength(first);
    expect(scheduler.run(Date.now())).toContain(warm);
    expect(tokens.filter(hasCachedDecoyHash)).toHaveLength(tokens.length);
    expect(scheduler.run(Date.now())).not.toContain(warm);
  }, 120_000);

  it("a warm-up that cannot list the tokens says so once and is done", () => {
    const db = {
      all: () => {
        throw new Error("disk I/O error");
      },
    } as unknown as Db;
    const error = vi.fn();
    const warmUp = new DecoyHashWarmUp(db, {} as Sealer, { error });
    expect(() => warmUp.pass()).not.toThrow();
    expect(warmUp.done).toBe(true);
    warmUp.pass();
    expect(error).toHaveBeenCalledTimes(1);
    expect(error.mock.calls[0]?.[1]).toMatch(/could not list/);
  });
});
