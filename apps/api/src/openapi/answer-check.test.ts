/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import Fastify, { type FastifyInstance } from "fastify";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";
import { buildServer } from "../server.js";
import { eq } from "drizzle-orm";
import { apiKeys } from "../db/schema.js";
import { bearer, makeKey } from "../test-helpers.js";
import { registerAnswerCheck } from "./answer-check.js";
import { API_ROUTES, type ApiRoute } from "./registry.js";

/** A log sink the test reads: one JSON object a line. */
function logSink(): { stream: Writable; lines: () => Record<string, unknown>[] } {
  const chunks: string[] = [];
  return {
    stream: new Writable({
      write: (chunk, _encoding, done) => {
        chunks.push(String(chunk));
        done();
      },
    }),
    lines: () =>
      chunks
        .join("")
        .split("\n")
        .filter((l) => l.length > 0)
        .map((l) => JSON.parse(l) as Record<string, unknown>),
  };
}

const thing = z.object({ id: z.string(), count: z.number().int() });
const TEST_ROUTES: ApiRoute[] = [
  { method: "GET", path: "/t/thing", tag: "t", summary: "a thing", answers: { 200: thing } },
  { method: "POST", path: "/t/thing", tag: "t", summary: "make a thing", answers: { 201: thing } },
  { method: "GET", path: "/t/none", tag: "t", summary: "documented without a JSON body", answers: { 200: null } },
  { method: "POST", path: "/t/empty", tag: "t", summary: "no body", answers: { 204: null } },
  { method: "GET", path: "/t/file", tag: "t", summary: "a file", answers: { 200: null } },
];

const apps: FastifyInstance[] = [];
afterEach(async () => {
  for (const a of apps.splice(0)) await a.close();
});

/** A bare server with the answer check over TEST_ROUTES; `answer` is what GET /t/thing sends. */
async function bare(answer: unknown, sink = logSink()) {
  const app = Fastify({ logger: { stream: sink.stream } });
  apps.push(app);
  registerAnswerCheck(app, TEST_ROUTES);
  app.get("/t/thing", async () => answer);
  app.post("/t/thing", async (_request, reply) => reply.code(201).send(answer));
  app.get("/t/none", async () => ({ id: "x" }));
  app.post("/t/empty", async (_request, reply) => reply.code(204).send());
  app.get("/t/file", async (_request, reply) => reply.type("application/octet-stream").send(Buffer.from("bytes")));
  app.get("/t/unlisted", async () => ({ id: "x" }));
  app.get("/t/text", async () => "plain text");
  app.get("/t/refused", async (_request, reply) => reply.code(409).send({ error: "conflict" }));
  await app.ready();
  return { app, sink };
}

describe("the answer check", () => {
  it("turns a 2xx JSON answer that lacks a documented field into 500 answer_undocumented, and logs why", async () => {
    const { app, sink } = await bare({ id: "x" });
    for (const method of ["GET", "POST"] as const) {
      const res = await app.inject({ method, url: "/t/thing" });
      expect(res.statusCode, method).toBe(500);
      expect(res.json()).toEqual({ error: "answer_undocumented" });
    }
    const logged = sink.lines().filter((l) => l["msg"] === "an answer does not match its documented schema");
    expect(logged).toHaveLength(2);
    expect(logged[0]).toMatchObject({ route: "GET /t/thing", status: 200 });
    expect(logged[0]?.["issues"]).toEqual([expect.objectContaining({ path: ["count"], code: "invalid_type" })]);
  });

  it("logs where an answer is wrong, never the value it holds", async () => {
    const { app, sink } = await bare({ id: 7, count: 1 });
    expect((await app.inject({ method: "GET", url: "/t/thing" })).statusCode).toBe(500);
    const logged = JSON.stringify(sink.lines());
    expect(logged).toContain('"path":["id"]');
    expect(logged).not.toContain('"input"');
  });

  it("passes a conforming answer, and one with a field the schema does not name", async () => {
    for (const answer of [{ id: "x", count: 2 }, { id: "x", count: 2, later: true }]) {
      const { app } = await bare(answer);
      const res = await app.inject({ method: "GET", url: "/t/thing" });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual(answer);
    }
  });

  it("refuses a JSON answer under a status that documents none, or documents no JSON", async () => {
    const { app } = await bare({ id: "x", count: 1 });
    const res = await app.inject({ method: "GET", url: "/t/none" });
    expect(res.statusCode).toBe(500);
    expect(res.json()).toEqual({ error: "answer_undocumented" });
  });

  it("refuses a 2xx JSON answer the registry gives no such status", async () => {
    const sink = logSink();
    const app = Fastify({ logger: { stream: sink.stream } });
    apps.push(app);
    registerAnswerCheck(app, TEST_ROUTES);
    app.get("/t/thing", async (_request, reply) => reply.code(202).send({ id: "x", count: 1 }));
    const res = await app.inject({ method: "GET", url: "/t/thing" });
    expect([res.statusCode, res.json()]).toEqual([500, { error: "answer_undocumented" }]);
    expect(sink.lines().find((l) => l["route"] === "GET /t/thing")?.["reason"]).toBe("the registry documents no 202 answer for it");
  });

  it("checks a HEAD request against its GET route", async () => {
    const { app } = await bare({ id: "x" });
    expect((await app.inject({ method: "HEAD", url: "/t/thing" })).statusCode).toBe(500);
  });

  it("leaves alone what is no 2xx JSON answer (204, a file, text, a refusal) and a route the registry does not list", async () => {
    const { app } = await bare({ id: "x", count: 1 });
    expect((await app.inject({ method: "GET", url: "/t/unlisted" })).json()).toEqual({ id: "x" });
    expect((await app.inject({ method: "POST", url: "/t/empty" })).statusCode).toBe(204);
    const file = await app.inject({ method: "GET", url: "/t/file" });
    expect([file.statusCode, file.body]).toEqual([200, "bytes"]);
    expect((await app.inject({ method: "GET", url: "/t/text" })).body).toBe("plain text");
    const refused = await app.inject({ method: "GET", url: "/t/refused" });
    expect([refused.statusCode, refused.json()]).toEqual([409, { error: "conflict" }]);
  });
});

describe("buildServer's checkAnswers", () => {
  const ADMIN = "b".repeat(24);

  /**
   * The API with an access key whose stored role is none the shared
   * roleSchema names, so GET /api/v1/auth/keys answers what its schema
   * (accessKeyRowSchema) refuses.
   */
  async function api(opts: { checkAnswers?: boolean }) {
    const saved = { admin: process.env.F0_ADMIN_TOKEN, open: process.env.F0_OPEN_MODE };
    process.env.F0_ADMIN_TOKEN = ADMIN;
    delete process.env.F0_OPEN_MODE;
    try {
      const built = buildServer({ dbPath: ":memory:", logStream: logSink().stream, ...opts });
      apps.push(built.app);
      await built.app.ready();
      const { id } = makeKey(built.db, "viewer");
      built.db.update(apiKeys).set({ role: "auditor" }).where(eq(apiKeys.id, id)).run();
      return built.app;
    } finally {
      if (saved.admin === undefined) delete process.env.F0_ADMIN_TOKEN;
      else process.env.F0_ADMIN_TOKEN = saved.admin;
      if (saved.open !== undefined) process.env.F0_OPEN_MODE = saved.open;
    }
  }
  const probe = async (app: FastifyInstance) =>
    (await app.inject({ method: "GET", url: "/api/v1/auth/keys", headers: bearer(ADMIN) })).statusCode;

  it("checks when asked to", async () => {
    expect(await probe(await api({ checkAnswers: true }))).toBe(500);
  });

  it("checks nothing when told not to", async () => {
    expect(await probe(await api({ checkAnswers: false }))).toBe(200);
  });

  it("checks by default under vitest only: production never sets VITEST", async () => {
    expect(process.env.VITEST).toBe("true");
    expect(await probe(await api({}))).toBe(500);
    delete process.env.VITEST;
    try {
      expect(await probe(await api({}))).toBe(200);
    } finally {
      process.env.VITEST = "true";
    }
  });

  it("is switched off by the API's own start-up, whatever the environment says", () => {
    const source = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "server.ts"), "utf8");
    const main = source.slice(source.indexOf("if (process.argv[1]"));
    expect(main.length).toBeLessThan(source.length);
    // Every call that builds the server for real names the switch, so VITEST in production's
    // environment cannot turn the check on.
    const calls = main.match(/\bbuildServer\([^)]*\)/g) ?? [];
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatch(/^buildServer\(\{\s*checkAnswers: false,/);
  });
});

/**
 * The routes whose 2xx answer is no JSON, each with why. Every other route
 * must name a schema for each 2xx status it answers.
 */
const NO_JSON_ANSWER: Record<string, string> = {
  "GET /api/v1/auth/oidc/login": "302",
  "GET /api/v1/auth/oidc/callback": "302",
  "GET /api/v1/auth/oidc/step-up": "302",
  "GET /api/v1/reports/executive.pdf": "200",
  "POST /api/v1/auth/users/:id/disable": "204",
  "POST /api/v1/auth/users/:id/enable": "204",
  "POST /api/v1/auth/login": "204",
  "POST /api/v1/auth/logout": "204",
  "POST /api/v1/auth/step-up": "204",
  "POST /api/v1/internal/gateway-status": "204",
  "GET /api/v1/tokens/:id/files/:idx": "a file",
  "GET /api/v1/tokens/:id/internal-page": "a file (the cloned page)",
  "GET /api/v1/tokens/:id/internal-image": "a file (the uploaded picture)",
  "GET /api/v1/tokens/:id/cloud/module": "a file (main.tf)",
  "GET /api/v1/tokens/:id/cloud/credentials": "a file (the credentials file)",
  "GET /api/v1/agent-releases/:file": "a file (a release binary or the manifest)",
};

describe("the registry's answers", () => {
  it("name a schema for every 2xx answer but those that are no JSON", () => {
    const undescribed = API_ROUTES.filter((r) => Object.values(r.answers).some((a) => a === null))
      .map((r) => `${r.method} ${r.path}`)
      .sort();
    expect(undescribed).toEqual(Object.keys(NO_JSON_ANSWER).sort());
  });

  it("give every route at least one 2xx answer", () => {
    expect(API_ROUTES.filter((r) => Object.keys(r.answers).length === 0).map((r) => `${r.method} ${r.path}`)).toEqual([]);
  });
});
