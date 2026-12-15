/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { FastifyInstance } from "fastify";
import { userIdParamsSchema, userListResponseSchema } from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import { endUserSessions, findUser, listUsers, setDisabled } from "../users/store.js";

export function registerUserRoutes(app: FastifyInstance, db: Db, now: () => number): void {
  const permission = "keys:manage";
  app.get("/api/v1/auth/users", { config: { permission, audit: "user.list" } }, async (_request, reply) => {
    reply.header("cache-control", "no-store");
    // The shared response schema strips the private issuer and subject.
    return userListResponseSchema.parse({ users: listUsers(db) });
  });

  for (const [path, audit] of [
    ["disable", "user.disable"],
    ["enable", "user.enable"],
    ["sessions/end", "user.sessions_end"],
  ] as const) {
    app.post("/api/v1/auth/users/:id/" + path, { config: { permission, audit } }, async (request, reply) => {
      const params = userIdParamsSchema.safeParse(request.params);
      if (!params.success) return reply.notFound();
      const { id } = params.data;
      if (path === "sessions/end") {
        if (!findUser(db, id)) return reply.notFound();
        return { ended: endUserSessions(db, id) };
      }
      if (path === "disable" && request.principal?.kind === "user" && request.principal.id === id) {
        return reply.code(409).send({ error: "cannot_disable_self" });
      }
      if (!setDisabled(db, id, path === "disable", now())) return reply.notFound();
      return reply.code(204).send();
    });
  }
}
