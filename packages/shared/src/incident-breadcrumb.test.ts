/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import { alertPayloadSchema, incidentBreadcrumbSchema, incidentSchema } from "./index.js";

const confirmed = {
  id: "brc_0123456789abcdef",
  kind: "ssh_config",
  plantedOn: { agentId: "agt_0123456789abcdef", hostname: "ws01" },
  match: "password",
  proof: "password",
  confidence: "confirmed",
  ambiguous: false,
  state: "planted",
  onTarget: true,
} as const;
const likely = { ...confirmed, match: "username", proof: "username", confidence: "likely" } as const;

describe("incidentBreadcrumbSchema", () => {
  it("takes a password proof, clear or NTLM, on or off its target, and a user-name link on its target", () => {
    for (const b of [
      confirmed,
      { ...confirmed, proof: "ntlm" },
      { ...confirmed, onTarget: false, state: "retired" },
      likely,
      { ...likely, ambiguous: true, state: "abandoned" },
    ]) {
      expect(incidentBreadcrumbSchema.safeParse(b).success, JSON.stringify(b)).toBe(true);
    }
  });

  it("refuses a link whose match, proof and confidence disagree", () => {
    for (const b of [
      { ...confirmed, proof: "username" },
      { ...confirmed, confidence: "likely" },
      { ...confirmed, ambiguous: true },
      { ...likely, proof: "ntlm" },
      { ...likely, confidence: "confirmed" },
      // A user name alone links only on the breadcrumb's own target.
      { ...likely, onTarget: false },
      { ...confirmed, state: "gone" },
    ]) {
      expect(incidentBreadcrumbSchema.safeParse(b).success, JSON.stringify(b)).toBe(false);
    }
  });

  it("drops a key it does not name: a password never passes through the schema", () => {
    const parsed = incidentBreadcrumbSchema.parse({ ...confirmed, password: "x".repeat(16), hashcat: "y" });
    expect(parsed).not.toHaveProperty("password");
    expect(parsed).not.toHaveProperty("hashcat");
  });

  it("is carried, optional and nullable, by the incident and the alert", () => {
    const incident = {
      id: "inc_1",
      tokenId: "abcdefghjkmn",
      tokenType: "honeypot",
      severity: "critical",
      acknowledged: false,
      event: { kind: "http", tokenHint: "abcdefghjkmn", timestamp: "2026-12-12T00:00:00.000Z", sourceIp: "203.0.113.9" },
      seenAt: "2026-12-12T00:00:00.000Z",
    };
    expect(incidentSchema.parse({ ...incident, breadcrumb: confirmed }).breadcrumb).toEqual(confirmed);
    expect(incidentSchema.parse({ ...incident, breadcrumb: null }).breadcrumb).toBeNull();
    expect(incidentSchema.parse(incident).breadcrumb).toBeUndefined();
    const alert = {
      alertId: "alr_1",
      kind: "incident",
      tokenId: "abcdefghjkmn",
      tokenType: "honeypot",
      severity: "critical",
      incidentId: "inc_1",
      seenAt: "2026-12-12T00:00:00.000Z",
      receivedAt: "2026-12-12T00:00:00.000Z",
      event: {},
    };
    expect(alertPayloadSchema.parse({ ...alert, breadcrumb: likely }).breadcrumb).toEqual(likely);
    expect(alertPayloadSchema.parse(alert).breadcrumb).toBeUndefined();
  });
});
