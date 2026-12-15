/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect } from "vitest";
import {
  configUrlSchema,
  eventIdSchema,
  MAX_CONFIG_URL_CHARS,
  alertChannelFilterSchema,
  alertPayloadSchema,
  CHANNEL_FILTER_TAGS_MAX,
  channelFailureClassSchema,
  channelHealthSchema,
  gatewayStatusReportSchema,
  pipelineStatusSchema,
  systemAlertCodeSchema,
} from "./index.js";

const basePayload = {
  alertId: "a1",
  kind: "incident" as const,
  tokenId: "abc23456",
  tokenType: "web-bug",
  severity: "high" as const,
  incidentId: "inc1",
  seenAt: "2026-12-10T10:00:00.000Z",
  receivedAt: "2026-12-10T10:00:01.000Z",
  event: { kind: "http" },
};

describe("config url", () => {
  it("takes a URL up to MAX_CONFIG_URL_CHARS and refuses a longer one", () => {
    const at = (n: number) => `https://hooks.example.com/${"a".repeat(n - "https://hooks.example.com/".length)}`;
    expect(at(MAX_CONFIG_URL_CHARS)).toHaveLength(MAX_CONFIG_URL_CHARS);
    expect(configUrlSchema.safeParse(at(MAX_CONFIG_URL_CHARS)).success).toBe(true);
    expect(configUrlSchema.safeParse(at(MAX_CONFIG_URL_CHARS + 1)).success).toBe(false);
    expect(configUrlSchema.safeParse("not a url").success).toBe(false);
  });
});

describe("alert shapes", () => {
  it("accepts a 32-char hex event id and rejects uppercase or short ones", () => {
    expect(eventIdSchema.safeParse("0123456789abcdef0123456789abcdef").success).toBe(true);
    expect(eventIdSchema.safeParse("ABCDEF0123456789").success).toBe(false);
    expect(eventIdSchema.safeParse("abc").success).toBe(false);
  });
  it("rejects unknown filter keys", () => {
    expect(alertChannelFilterSchema.safeParse({ minSeverity: "high" }).success).toBe(true);
    expect(alertChannelFilterSchema.safeParse({ severity: "high" }).success).toBe(false);
  });
  it("routes by at most 32 token tags, folded like a token's", () => {
    const tags = (n: number) => Array.from({ length: n }, (_, i) => `t${i}`);
    expect(alertChannelFilterSchema.safeParse({ tags: tags(32) }).success).toBe(true);
    expect(alertChannelFilterSchema.safeParse({ tags: tags(33) }).success).toBe(false);
    // The console counts against the same number.
    expect(CHANNEL_FILTER_TAGS_MAX).toBe(32);
    expect(alertChannelFilterSchema.parse({ tags: ["Prod"] })).toEqual({ tags: ["prod"] });
    expect(alertChannelFilterSchema.safeParse({ tags: ["-x"] }).success).toBe(false);
  });
  it("ends the system alert codes with the review, suppression, channel, tag-change, pending-approval and group codes", () => {
    expect(systemAlertCodeSchema.options.slice(-6)).toEqual([
      "token_review_due",
      "suppression_changed",
      "channel_changed",
      "token_tags_changed",
      "agent_pending_approval",
      "group_sensors_reduced",
    ]);
  });
  it("accepts an agent event in a payload", () => {
    expect(
      alertPayloadSchema.safeParse({ ...basePayload, event: { kind: "agent", detail: { sensor: "ssh" } } }).success,
    ).toBe(true);
  });
  it("carries the reporting agent, optional so alerts stored before it still parse", () => {
    const withAgent = alertPayloadSchema.safeParse({ ...basePayload, agent: { id: "agt_1", hostname: "host-a" } });
    expect(withAgent.success && withAgent.data.agent).toEqual({ id: "agt_1", hostname: "host-a" });
    expect(alertPayloadSchema.safeParse(basePayload).success).toBe(true);
    expect(alertPayloadSchema.safeParse({ ...basePayload, agent: { id: "agt_1" } }).success).toBe(false);
  });
  it("requires the legacy fields on every kind", () => {
    const { tokenId: _t, ...noToken } = { ...basePayload, kind: "system" as const };
    expect(alertPayloadSchema.safeParse(noToken).success).toBe(false);
  });
  it("accepts digest and system payload parts", () => {
    expect(
      alertPayloadSchema.safeParse({
        ...basePayload,
        kind: "digest",
        digest: { suppressedCount: 3, firstAt: basePayload.seenAt, lastAt: basePayload.receivedAt, sources: { distinct: 1, top: [{ ip: "203.0.113.9", count: 3 }] } },
      }).success,
    ).toBe(true);
    expect(
      alertPayloadSchema.safeParse({ ...basePayload, kind: "system", system: { code: "channel_failing", message: "x" } }).success,
    ).toBe(true);
    expect(
      alertPayloadSchema.safeParse({ ...basePayload, kind: "system", system: { code: "bogus", message: "x" } }).success,
    ).toBe(false);
  });
  it("takes a channel failure class only in the API's own words", () => {
    for (const ok of ["refused redirect", "timeout", "connection refused", "TLS error", "other", "HTTP 503", "HTTP 404"])
      expect(channelFailureClassSchema.safeParse(ok).success).toBe(true);
    for (const bad of ["", "HTTP", "HTTP 5033", "HTTP 99", "http 503", "receiver down", "timeout "])
      expect(channelFailureClassSchema.safeParse(bad).success).toBe(false);
  });
    it("validates health, gateway report and pipeline status", () => {
    expect(
      channelHealthSchema.safeParse({ state: "healthy", failingSince: null, lastSuccessAt: null, lastError: null, lastErrorClass: null, queued: 0, nextAttemptAt: null }).success,
    ).toBe(true);
    expect(
      channelHealthSchema.safeParse({ state: "healthy", failingSince: null, lastSuccessAt: null, lastError: null, queued: 0, nextAttemptAt: null }).success,
    ).toBe(false);
    expect(
      gatewayStatusReportSchema.safeParse({ queued: 0, oldestAgeSec: 0, dropped: 0, startedAt: basePayload.seenAt, version: "1" }).success,
    ).toBe(true);
    expect(
      gatewayStatusReportSchema.safeParse({ queued: -1, oldestAgeSec: 0, dropped: 0, startedAt: basePayload.seenAt, version: "1" }).success,
    ).toBe(false);
    expect(
      pipelineStatusSchema.safeParse({
        outbox: { pending: 0, oldestPendingAgeSec: null, dead24h: 0 },
        gateway: { state: "unknown", lastSeenAt: null, queued: 0, dropped: 0 },
      }).success,
    ).toBe(true);
  });
});
