/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { Writable } from "node:stream";
import { afterEach, describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { tokens } from "./db/schema.js";
import { buildServer } from "./server.js";

const open: FastifyInstance[] = [];
afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
});

async function setup() {
  const silent = new Writable({ write: (_chunk, _encoding, done) => done() });
  const built = buildServer({ dbPath: ":memory:", logStream: silent });
  open.push(built.app);
  await built.app.ready();
  const create = async (): Promise<string> => {
    const res = await built.app.inject({ method: "POST", url: "/api/v1/tokens", payload: { type: "web_bug" } });
    expect(res.statusCode).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const row = (id: string) => built.db.select({ status: tokens.status }).from(tokens).where(eq(tokens.id, id)).get();
  return { app: built.app, create, row };
}

describe("DELETE /api/v1/tokens/:id and its hard parameter", () => {
  it("hard-deletes only for hard=true, given once", async () => {
    const s = await setup();
    const id = await s.create();
    const res = await s.app.inject({ method: "DELETE", url: `/api/v1/tokens/${id}?hard=true` });
    expect(res.statusCode).toBe(200);
    expect(s.row(id)).toBeUndefined();
  });

  it("revokes and keeps the token for no hard, any other value, or a repeated hard", async () => {
    const s = await setup();
    for (const query of ["", "?hard=false", "?hard=1", "?hard=TRUE", "?hard=", "?hard=true&hard=true", "?other=x"]) {
      const id = await s.create();
      const res = await s.app.inject({ method: "DELETE", url: `/api/v1/tokens/${id}${query}` });
      expect(res.statusCode, query).toBe(200);
      expect(s.row(id), query).toEqual({ status: "revoked" });
    }
  });
});
