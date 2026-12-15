/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { FastifyInstance } from "fastify";
import { REVEALS_PER_MINUTE } from "./vault.js";

type Limiter = ReturnType<FastifyInstance["createRateLimit"]>;

const limiters = new WeakMap<FastifyInstance, Limiter>();

/**
 * The one limiter of every reveal route (a captured credential, a
 * breadcrumb's password): REVEALS_PER_MINUTE a minute per principal, all
 * reveals together, on top of the global per-address limit. One per app:
 * each createRateLimit call has its own store, so routes that made their own
 * would each have the whole budget.
 */
export function revealLimiter(app: FastifyInstance): Limiter {
  let limit = limiters.get(app);
  if (limit === undefined) {
    limit = app.createRateLimit({
      max: REVEALS_PER_MINUTE,
      timeWindow: "1 minute",
      keyGenerator: (req) => `reveal:${req.principal ? `${req.principal.kind}:${req.principal.id}` : req.ip}`,
    });
    limiters.set(app, limit);
  }
  return limit;
}
