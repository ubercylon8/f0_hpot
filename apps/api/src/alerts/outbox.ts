/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { AlertKind } from "@f0/deception-shared";
import { and, eq, inArray, lt, notExists, sql } from "drizzle-orm";
import type { Db } from "../db/index.js";
import { alertDeliveries, alerts } from "../db/schema.js";
import { newId } from "../ids.js";
import type { AlertPayload } from "./types.js";

/** The database, or a transaction on it (ingest enqueues inside one). */
export type DbOrTx = Db | Parameters<Parameters<Db["transaction"]>[0]>[0];

const DAY_MS = 24 * 3_600_000;
const SENT_RETENTION_MS = 7 * DAY_MS;
const TERMINAL_RETENTION_MS = 30 * DAY_MS;
/** Terminal states other than `sent`, kept longer for the operator to inspect. */
const OTHER_TERMINAL = ["dead", "cancelled", "summarized"] as const;

/**
 * Writes an alert and one pending delivery per channel, due now and expiring
 * `maxAgeHours` from now. Returns the alert id (`alert.id` when given), or
 * `null` (writing nothing) when there is no channel to deliver to. Call it
 * inside the transaction that records what the alert is about.
 */
export function enqueueAlert(
  tx: DbOrTx,
  alert: {
    id?: string;
    kind: AlertKind;
    incidentId?: string;
    tokenId?: string;
    severity: string;
    payload: Omit<AlertPayload, "alertId">;
  },
  channelIds: string[],
  now: Date,
  maxAgeHours: number,
): string | null {
  if (channelIds.length === 0) return null;
  const alertId = alert.id ?? newId("alr");
  const createdAt = now.toISOString();
  const expiresAt = new Date(now.getTime() + maxAgeHours * 3_600_000).toISOString();
  const payload: AlertPayload = { ...alert.payload, alertId };
  tx.insert(alerts)
    .values({
      id: alertId,
      kind: alert.kind,
      incidentId: alert.incidentId ?? null,
      tokenId: alert.tokenId ?? null,
      severity: alert.severity,
      payload,
      createdAt,
    })
    .run();
  tx.insert(alertDeliveries)
    .values(
      channelIds.map((channelId) => ({
        id: newId("dlv"),
        alertId,
        channelId,
        status: "pending",
        attempts: 0,
        blocking: 0,
        nextAttemptAt: createdAt,
        expiresAt,
        createdAt,
        updatedAt: createdAt,
      })),
    )
    .run();
  return alertId;
}

/**
 * Removes `sent` deliveries last updated more than 7 days ago and other
 * terminal ones more than 30 days ago, then every alert left with no
 * delivery.
 */
export function sweepRetention(db: Db, now: Date): void {
  const sentCutoff = new Date(now.getTime() - SENT_RETENTION_MS).toISOString();
  const terminalCutoff = new Date(now.getTime() - TERMINAL_RETENTION_MS).toISOString();
  db.transaction((tx) => {
    tx.delete(alertDeliveries)
      .where(and(eq(alertDeliveries.status, "sent"), lt(alertDeliveries.updatedAt, sentCutoff)))
      .run();
    tx.delete(alertDeliveries)
      .where(
        and(
          inArray(alertDeliveries.status, [...OTHER_TERMINAL]),
          lt(alertDeliveries.updatedAt, terminalCutoff),
        ),
      )
      .run();
    tx.delete(alerts)
      .where(
        notExists(
          tx
            .select({ one: sql`1` })
            .from(alertDeliveries)
            .where(eq(alertDeliveries.alertId, alerts.id)),
        ),
      )
      .run();
  });
}
