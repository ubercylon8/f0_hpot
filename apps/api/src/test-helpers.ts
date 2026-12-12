/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import type { Role } from "@f0/deception-shared";
import { hashApiKey, newApiKey } from "./auth.js";
import type { Db } from "./db/index.js";
import { apiKeys } from "./db/schema.js";
import { newId } from "./ids.js";

/** Test fixtures shared by the API's test files. Not imported by the server. */

/**
 * Store a console key with `role` (and `expiresAt`, null = never); the raw
 * key comes from newApiKey() and only its hash is kept.
 */
export function makeKey(
  db: Db,
  role: Role,
  opts: { label?: string; expiresAt?: string | null } = {},
): { id: string; key: string } {
  const id = newId("key");
  const key = newApiKey();
  db.insert(apiKeys)
    .values({
      id,
      keyHash: hashApiKey(key),
      label: opts.label ?? `${role} key`,
      role,
      createdAt: new Date().toISOString(),
      expiresAt: opts.expiresAt ?? null,
    })
    .run();
  return { id, key };
}

export const bearer = (key: string) => ({ authorization: `Bearer ${key}` });

/** An agent-reported detection (detail.sensor marks it as one). */
export function agentEvent(
  tokenId: string,
  detail: Record<string, unknown> = {},
  timestamp: string = new Date().toISOString(),
  ip = "203.0.113.9",
): Record<string, unknown> {
  return {
    kind: "agent",
    tokenHint: tokenId,
    timestamp,
    sourceIp: ip,
    detail: { sensor: "ssh", source_ip: ip, ...detail },
  };
}

export interface AgentFixture {
  agentId: string;
  agentKey: string;
  /** bearer + x-agent-id */
  headers: Record<string, string>;
  /** PUT /agents/:id/sensors with one ssh sensor per token assigned so far (a token already assigned is a no-op). */
  assign(tokenId: string): Promise<void>;
  /** A honeypot token minted by saving an ssh sensor with no token_id. */
  sensorToken(): Promise<string>;
  report(body: {
    tokenId: string;
    severity?: string;
    eventId?: string;
    event: unknown;
  }): Promise<LightMyRequestResponse>;
}

/**
 * Enroll an agent through POST /api/v1/agent/enroll. Sets
 * F0_ENROLLMENT_TOKEN to a run-time value when it is unset (callers restore
 * their environment), and sends `opts.admin` headers on the console calls
 * it makes (sensor saves, agent listing). The agent reports `opts.platform`
 * (default `linux/amd64`).
 */
export async function agentFixture(
  app: FastifyInstance,
  opts: { hostname?: string; platform?: string; admin?: Record<string, string> } = {},
): Promise<AgentFixture> {
  if (!process.env.F0_ENROLLMENT_TOKEN) {
    process.env.F0_ENROLLMENT_TOKEN = randomBytes(18).toString("hex");
  }
  const admin = opts.admin ?? {};
  const enrolled = await app.inject({
    method: "POST",
    url: "/api/v1/agent/enroll",
    payload: {
      enrollment_token: process.env.F0_ENROLLMENT_TOKEN,
      hostname: opts.hostname ?? `host-${randomBytes(4).toString("hex")}`,
      platform: opts.platform ?? "linux/amd64",
    },
  });
  if (enrolled.statusCode !== 200 && enrolled.statusCode !== 201) {
    throw new Error(`agentFixture: enroll answered ${enrolled.statusCode}: ${enrolled.body}`);
  }
  const { agent_id: agentId, agent_key: agentKey } = enrolled.json() as {
    agent_id: string;
    agent_key: string;
  };
  const headers = { ...bearer(agentKey), "x-agent-id": agentId };
  const assigned: string[] = [];

  const saveSensors = async (configs: Record<string, unknown>[]): Promise<void> => {
    const res = await app.inject({
      method: "PUT",
      url: `/api/v1/agents/${agentId}/sensors`,
      headers: admin,
      payload: { sensors: configs.map((config) => ({ kind: "ssh", enabled: true, config })) },
    });
    if (res.statusCode !== 200) {
      throw new Error(`agentFixture: sensor save answered ${res.statusCode}: ${res.body}`);
    }
  };
  const assignedConfigs = () => assigned.map((tokenId) => ({ token_id: tokenId }));

  return {
    agentId,
    agentKey,
    headers,
    async assign(tokenId) {
      if (assigned.includes(tokenId)) return;
      assigned.push(tokenId);
      await saveSensors(assignedConfigs());
    },
    async sensorToken() {
      await saveSensors([...assignedConfigs(), {}]);
      const res = await app.inject({ method: "GET", url: "/api/v1/agents", headers: admin });
      if (res.statusCode !== 200) {
        throw new Error(`agentFixture: agent list answered ${res.statusCode}: ${res.body}`);
      }
      const agent = (res.json() as { id: string; sensors: { config: { token_id?: unknown } }[] }[]).find(
        (a) => a.id === agentId,
      );
      const minted = agent?.sensors
        .map((s) => s.config.token_id)
        .find((t): t is string => typeof t === "string" && !assigned.includes(t));
      if (!minted) throw new Error("agentFixture: no token was minted for the new sensor");
      assigned.push(minted);
      return minted;
    },
    report(body) {
      return app.inject({ method: "POST", url: "/api/v1/incidents", headers, payload: body });
    },
  };
}
