// SPDX-License-Identifier: Apache-2.0
import type { AuditEvent } from "../audit.js";
import type { Db } from "../db/index.js";
import type { Role } from "@f0/deception-shared";

export type ReaderWrite =
  | { kind: "key"; id: string; now: number; bearer: boolean }
  | { kind: "admin"; now: number }
  | { kind: "expired"; key: { id: string; label: string; role: Role; expiresAt: string | null }; now: number; sourceIp: string | null }
  | { kind: "audit"; event: AuditEvent; now: number };

// Only the worker installs this sink. Auth checks still read live rows on every request.
export const readerWrites = new WeakMap<Db, (write: ReaderWrite) => void>();
export type ToReader =
  | { kind: "limit"; id: number; key: string; window: number; max: number }
  | { kind: "ack" }
  | { kind: "close" };
export type ToWriter =
  | { kind: "ready" }
  | { kind: "limited"; id: number; current: number; ttl: number }
  | { kind: "write"; write: ReaderWrite };

export const MAX_PENDING = 2048;
export interface ReaderConfig {
  dbPath: string;
  port: number;
  host: string;
}

export interface ReaderData extends ReaderConfig { dirty: Int32Array }
