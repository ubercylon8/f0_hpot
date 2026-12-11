/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, desc, eq, gte, inArray, isNull, min, sql } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import {
  channelFailureClassSchema,
  gatewayStatusReportSchema,
  type ChannelHealth,
  type PipelineStatus,
} from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import { alertChannels, alertDeliveries, alerts } from "../db/schema.js";
import type { DeliveryWorker } from "../alerts/worker.js";
import type { GatewayMonitor } from "../alerts/gateway-monitor.js";

const HOUR_MS = 3_600_000;

const limitSchema = z.coerce.number().int().min(1).max(200).default(50);

/** Deliveries still waiting to go out: not parked behind a backlog summary. */
const unparkedOpen = (channelId?: string) =>
  and(
    inArray(alertDeliveries.status, ["pending", "sending"]),
    isNull(alertDeliveries.summaryDeliveryId),
    channelId === undefined ? undefined : eq(alertDeliveries.channelId, channelId),
  );

/** Health of one channel, read from the markers the health code maintains. */
export function channelHealth(
  db: Db,
  channel: {
    id: string;
    failingSince: string | null;
    lastSuccessAt: string | null;
    lastError: string | null;
    lastErrorClass: string | null;
  },
): ChannelHealth {
  const queued =
    db
      .select({ n: sql<number>`count(*)` })
      .from(alertDeliveries)
      .where(unparkedOpen(channel.id))
      .get()?.n ?? 0;
  const next = db
    .select({ at: min(alertDeliveries.nextAttemptAt) })
    .from(alertDeliveries)
    .where(
      and(
        eq(alertDeliveries.channelId, channel.id),
        eq(alertDeliveries.status, "pending"),
        isNull(alertDeliveries.summaryDeliveryId),
      ),
    )
    .get();
  return {
    state: channel.failingSince ? "failing" : "healthy",
    failingSince: channel.failingSince,
    lastSuccessAt: channel.lastSuccessAt,
    lastError: channel.lastError,
    // A stored value in other words (none is written today) reads as other.
    lastErrorClass:
      channel.lastErrorClass === null
        ? null
        : channelFailureClassSchema.safeParse(channel.lastErrorClass).success
          ? channel.lastErrorClass
          : "other",
    queued,
    nextAttemptAt: next?.at ?? null,
  };
}

/** The outbox part of the pipeline status, computed from the tables. */
export function outboxStatus(db: Db, now: number): PipelineStatus["outbox"] {
  const open = db
    .select({ n: sql<number>`count(*)`, oldest: min(alertDeliveries.createdAt) })
    .from(alertDeliveries)
    .where(unparkedOpen())
    .get();
  const dead24h =
    db
      .select({ n: sql<number>`count(*)` })
      .from(alertDeliveries)
      .where(
        and(
          eq(alertDeliveries.status, "dead"),
          gte(alertDeliveries.updatedAt, new Date(now - 24 * HOUR_MS).toISOString()),
        ),
      )
      .get()?.n ?? 0;
  const oldestMs = open?.oldest ? Date.parse(open.oldest) : NaN;
  return {
    pending: open?.n ?? 0,
    oldestPendingAgeSec: Number.isNaN(oldestMs) ? 0 : Math.max(0, Math.floor((now - oldestMs) / 1000)),
    dead24h,
  };
}

/** Delivery state for the console: per-channel list and manual retry. */
export function registerPipelineRoutes(
  app: FastifyInstance,
  db: Db,
  deps: { worker: DeliveryWorker; gatewayMonitor: GatewayMonitor; now?: () => number },
): void {
  const now = deps.now ?? Date.now;

  // Scope `internal`: the gateway's 30 s heartbeat.
  app.post("/api/v1/internal/gateway-status", { config: { scope: "internal" } }, async (request, reply) => {
    const parsed = gatewayStatusReportSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    deps.gatewayMonitor.report(parsed.data);
    return reply.code(204).send();
  });

  app.get("/api/v1/alert-channels/:id/deliveries", { config: { permission: "read" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const parsed = z
      .object({ limit: limitSchema })
      .safeParse(request.query);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const channel = db.select({ id: alertChannels.id }).from(alertChannels).where(eq(alertChannels.id, id)).get();
    if (!channel) return reply.notFound("channel not found");
    // Only the fields the console shows: never the alert payload.
    return db
      .select({
        id: alertDeliveries.id,
        alertId: alertDeliveries.alertId,
        kind: alerts.kind,
        severity: alerts.severity,
        status: alertDeliveries.status,
        attempts: alertDeliveries.attempts,
        lastError: alertDeliveries.lastError,
        createdAt: alertDeliveries.createdAt,
        sentAt: alertDeliveries.sentAt,
        nextAttemptAt: alertDeliveries.nextAttemptAt,
      })
      .from(alertDeliveries)
      .innerJoin(alerts, eq(alerts.id, alertDeliveries.alertId))
      .where(eq(alertDeliveries.channelId, id))
      .orderBy(desc(alertDeliveries.createdAt), desc(alertDeliveries.id))
      .limit(parsed.data.limit)
      .all();
  });

  app.post("/api/v1/alert-deliveries/:id/retry", { config: { permission: "channels:write", audit: "delivery.retry" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const row = db
      .select({
        status: alertDeliveries.status,
        enabled: alertChannels.enabled,
      })
      .from(alertDeliveries)
      .innerJoin(alertChannels, eq(alertChannels.id, alertDeliveries.channelId))
      .where(eq(alertDeliveries.id, id))
      .get();
    if (!row) return reply.notFound("delivery not found");
    if (row.status !== "pending" && row.status !== "dead") {
      return reply.conflict(`delivery is ${row.status}; only pending or dead deliveries can be retried`);
    }
    if (!row.enabled) return reply.conflict("channel is disabled; enable it first");
    const t = now();
    // At least an hour from now, and never less than it had: a retry pressed
    // during an outage must not shorten the life of the alert it aims at.
    const hourFromNow = new Date(t + HOUR_MS).toISOString();
    db.update(alertDeliveries)
      .set({
        status: "pending",
        blocking: 0,
        summaryDeliveryId: null,
        nextAttemptAt: new Date(t).toISOString(),
        expiresAt: sql`max(${alertDeliveries.expiresAt}, ${hourFromNow})`,
        updatedAt: new Date(t).toISOString(),
      })
      .where(eq(alertDeliveries.id, id))
      .run();
    deps.worker.nudge();
    return reply.send({ ok: true });
  });
}
