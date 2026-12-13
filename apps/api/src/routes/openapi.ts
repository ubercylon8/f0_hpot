/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { FastifyInstance } from "fastify";
import { apiVersion, buildOpenApi, serializeOpenApi } from "../openapi/build.js";
import { API_ROUTES } from "../openapi/registry.js";
import type { RouteInfo } from "../route-access.js";

/**
 * GET /api/v1/openapi.json: the API's OpenAPI document, the same bytes as
 * the committed docs/openapi.json. Needs `read`, like every other console
 * read. `routes` is the server's collectRoutes list, complete once the
 * server is ready: the document is built at the first request and kept.
 */
export function registerOpenApiRoutes(app: FastifyInstance, routes: readonly RouteInfo[]): void {
  let document: string | null = null;
  app.get("/api/v1/openapi.json", { config: { permission: "read" } }, async (_request, reply) => {
    document ??= serializeOpenApi(buildOpenApi(API_ROUTES, routes, apiVersion()));
    return reply.type("application/json; charset=utf-8").send(document);
  });
}
