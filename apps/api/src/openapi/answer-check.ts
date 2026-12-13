/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { FastifyInstance } from "fastify";
import type { z } from "zod";
import { ANSWER_STATUSES, type AnswerStatus, type ApiRoute } from "./registry.js";

/** The error code of an answer the check refused. */
export const ANSWER_UNDOCUMENTED = "answer_undocumented";

const isAnswerStatus = (status: number): status is AnswerStatus => (ANSWER_STATUSES as readonly number[]).includes(status);

/** Where an answer breaks its schema: path, code and zod's words, never the value; a union's, each option's. */
type Issue = { path: PropertyKey[]; code: string; message: string; options?: Issue[][] };

function issueOf(i: z.core.$ZodIssue): Issue {
  return {
    path: i.path,
    code: i.code,
    message: i.message,
    ...(i.code === "invalid_union" && i.errors.length > 0 ? { options: i.errors.map((option) => option.map(issueOf)) } : {}),
  };
}

/**
 * Why `text`, a 2xx JSON answer of `route` under `status`, is not what the
 * route documents, or null when it is: a status it documents no JSON body
 * for, a body that is no JSON, or one its schema refuses (the issues).
 * Extra fields pass: answers are open.
 */
function mismatch(route: ApiRoute, status: number, text: string): { reason: string; issues?: Issue[] } | null {
  const schema: z.ZodType | null | undefined = isAnswerStatus(status) ? route.answers[status] : undefined;
  if (schema === undefined) return { reason: `the registry documents no ${status} answer for it` };
  if (schema === null) return { reason: `the registry documents its ${status} answer as no JSON` };
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return { reason: "the answer is no JSON" };
  }
  const parsed = schema.safeParse(body);
  if (parsed.success) return null;
  return {
    reason: "its schema refuses the answer",
    issues: parsed.error.issues.map(issueOf),
  };
}

/**
 * Checks every 2xx `application/json` answer against the schema `routes`
 * registers for its route and status (registry.ts). One that does not
 * match is logged (route, status, the zod issues without the values) and
 * replaced by `500 {error: "answer_undocumented"}`, so a test that reads it
 * fails. A HEAD request is checked as its GET route. Answers with no JSON
 * (204, a file, text), every status outside 2xx and routes the registry
 * does not list (a test's own) pass untouched.
 *
 * Tests only: buildServer adds it when `checkAnswers` is set, which by
 * default it is under vitest alone. It parses every answer again, and an
 * answer a later release adds a field to must not become a 500 in
 * production.
 */
export function registerAnswerCheck(app: FastifyInstance, routes: readonly ApiRoute[]): void {
  const byRoute = new Map(routes.map((r) => [`${r.method} ${r.path}`, r]));
  app.addHook("onSend", async (request, reply, payload) => {
    const status = reply.statusCode;
    if (status < 200 || status > 299) return payload;
    const type = reply.getHeader("content-type");
    if (typeof type !== "string" || !/^application\/json\b/i.test(type)) return payload;
    const method = request.method === "HEAD" ? "GET" : request.method;
    const name = `${method} ${request.routeOptions.url ?? ""}`;
    // A route the registry does not list is a test's own (the parity test,
    // openapi.test.ts, holds every route the API serves to the registry).
    const route = byRoute.get(name);
    if (route === undefined) return payload;
    const text = typeof payload === "string" ? payload : Buffer.isBuffer(payload) ? payload.toString("utf8") : null;
    const problem = text === null ? { reason: "the answer is a stream, which cannot be checked" } : mismatch(route, status, text);
    if (problem === null) return payload;
    request.log.error({ route: name, status, ...problem }, "an answer does not match its documented schema");
    reply.code(500).type("application/json; charset=utf-8");
    return JSON.stringify({ error: ANSWER_UNDOCUMENTED });
  });
}
