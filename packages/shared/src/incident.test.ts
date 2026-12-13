/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import { incidentReportSchema } from "./api.js";
import { incidentSchema, storedTriggerEventSchema } from "./incident.js";
import { TOKEN_ID_MAX_LENGTH } from "./token.js";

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

  it("takes no event with a source address that is not text for a gateway event", () => {
    const bad = { ...keyUsedWithoutSource.event, sourceIp: 7 };
    expect(storedTriggerEventSchema.safeParse(bad).success).toBe(false);
  });

  it("still answers an event of any other shape, as a plain object (an agent's report, an older row)", () => {
    for (const event of [{}, { ...keyUsedWithoutSource.event, sourceIp: 7 }, { http: { headers: ["x-a", "b"] } }]) {
      expect(incidentSchema.safeParse({ ...keyUsedWithoutSource, event }).success).toBe(true);
    }
    expect(incidentSchema.safeParse({ ...keyUsedWithoutSource, event: "text" }).success).toBe(false);
  });
});

describe("incidentReportSchema (the body POST /api/v1/incidents parses)", () => {
  const { detail: _detail, ...event } = keyUsedWithoutSource.event;

  it("takes an event that states no source address, its severity medium unless given", () => {
    const parsed = incidentReportSchema.parse({ tokenId: "abcdefabcdef", event });
    expect(parsed.severity).toBe("medium");
    expect(parsed.event.sourceIp).toBeUndefined();
    expect(incidentReportSchema.parse({ tokenId: "abcdefabcdef", severity: "high", event: { ...event, sourceIp: "198.51.100.9" } }).severity).toBe(
      "high",
    );
  });

  it("refuses a token id longer than any, an eventId of another shape, and a detail that is no object", () => {
    expect(incidentReportSchema.safeParse({ tokenId: "a".repeat(TOKEN_ID_MAX_LENGTH + 1), event }).success).toBe(false);
    expect(incidentReportSchema.safeParse({ tokenId: "abcdefabcdef", eventId: "Not-An-Id", event }).success).toBe(false);
    expect(incidentReportSchema.safeParse({ tokenId: "abcdefabcdef", event: { ...event, detail: null } }).success).toBe(false);
  });
});
