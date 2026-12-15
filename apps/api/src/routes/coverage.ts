/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { FastifyInstance } from "fastify";
import type { Coverage } from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import { buildCoverage } from "../coverage.js";

/** GET /api/v1/coverage: which techniques, hosts and networks have a decoy (coverage.ts). */
export function registerCoverageRoutes(app: FastifyInstance, db: Db, now: () => number): void {
  app.get("/api/v1/coverage", { config: { permission: "read" } }, async (): Promise<Coverage> => buildCoverage(db, now()));
}
