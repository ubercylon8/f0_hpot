/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import { incidentCreateInputSchema, incidentSchema } from "./incident.js";

const at = "2026-12-12T10:00:00.000Z";

/**
 * A `key_used` as the API stores it when the cloud event stated no usable
 * caller address (apps/api/src/cloud/ingest.ts): `sourceIp` and
 * `sourcePort` are removed, the gateway's address is in `detail.cloud.forwarder`.
 */
const keyUsedWithoutSource = {
  id: "inc_abc123",
  tokenId: "abcdefabcdef",
  tokenType: "aws_keys",
  severity: "critical",
  acknowledged: false,
  event: {
    kind: "http",
    tokenHint: "ingest",
    timestamp: at,
    http: { method: "POST", host: "ingest.example.com", path: "/abcdefabcdef/aws" },
    detail: {
      event: "key_used",
      secret: "matched",
      cloud: { provider: "aws", body: "too_large", keyMatches: null, forwarder: "192.0.2.1" },
    },
  },
  seenAt: at,
  agentId: null,
  breadcrumb: null,
};

describe("incidentSchema", () => {
  it("reads a stored event that states no source address (a key_used whose caller is unknown)", () => {
    const parsed = incidentSchema.safeParse(keyUsedWithoutSource);
    expect(parsed.success).toBe(true);
    if (parsed.success) expect("sourceIp" in parsed.data.event).toBe(false);
  });

  it("still reads an event with a source address, and an agent's event", () => {
    const withSource = { ...keyUsedWithoutSource, event: { ...keyUsedWithoutSource.event, sourceIp: "203.0.113.10" } };
    expect(incidentSchema.parse(withSource).event).toMatchObject({ sourceIp: "203.0.113.10" });
    const agent = { ...keyUsedWithoutSource, event: { kind: "agent", tokenHint: "abcdefabcdef", timestamp: at, detail: { sensor: "ssh" } } };
    expect(incidentSchema.safeParse(agent).success).toBe(true);
  });

  it("refuses a source address that is not text", () => {
    const bad = { ...keyUsedWithoutSource, event: { ...keyUsedWithoutSource.event, sourceIp: 7 } };
    expect(incidentSchema.safeParse(bad).success).toBe(false);
  });
});

describe("incidentCreateInputSchema", () => {
  it("still asks a reported event for its source address", () => {
    const { detail: _detail, ...event } = keyUsedWithoutSource.event;
    expect(incidentCreateInputSchema.safeParse({ tokenId: "abcdefabcdef", event }).success).toBe(false);
    expect(incidentCreateInputSchema.safeParse({ tokenId: "abcdefabcdef", event: { ...event, sourceIp: "198.51.100.9" } }).success).toBe(true);
  });
});
