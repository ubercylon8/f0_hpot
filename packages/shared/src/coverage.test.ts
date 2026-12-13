/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import {
  agentIdSchema,
  alertPayloadSchema,
  COVERAGE_AGENTS_MAX,
  COVERAGE_HOST_SAMPLE_MAX,
  COVERAGE_NETWORKS_MAX,
  COVERAGE_REVIEW_DUE_MAX,
  COVERAGE_STALE_MS,
  coverageSchema,
  incidentGroupSchema,
  incidentSchema,
  MAX_KNOWN_NETWORKS,
} from "./index.js";

const agent = { agentId: "agt_0123456789abcdef", hostname: "web-01" };

function coverage(): Record<string, unknown> {
  return {
    generatedAt: "2026-12-13T00:00:00.000Z",
    techniques: [
      {
        id: "T1021.004",
        name: "Remote Services: SSH",
        tactics: ["lateral-movement"],
        tokens: 0,
        sensors: 1,
        hosts: 1,
        hostSample: [agent],
      },
    ],
    hosts: {
      total: 2,
      withDecoy: 1,
      without: [{ ...agent, lastSeenAt: "2026-12-12T00:00:00.000Z", stale: false }],
      withoutTotal: 1,
    },
    agentsWithoutEnabledSensor: [agent],
    agentsWithoutEnabledSensorTotal: 1,
    pendingAgents: 3,
    staleAgents: 0,
    networks: [{ id: "net_1", cidr: "192.0.2.0/24", label: "lab", agents: 2, agentsWithDecoy: 1 }],
    reviewDue: {
      total: 1,
      tokens: [{ id: "abcdefghjkmn", type: "word_doc", memo: null, owner: null, reviewAt: "2026-12-01T00:00:00.000Z" }],
    },
  };
}

const many = <T>(n: number, item: T): T[] => Array.from({ length: n }, () => item);

describe("coverageSchema", () => {
  it("takes a coverage answer", () => {
    expect(coverageSchema.safeParse(coverage()).success).toBe(true);
  });

  it("takes an agent never seen (no last heartbeat)", () => {
    const value = coverage();
    value.hosts = { total: 1, withDecoy: 0, without: [{ ...agent, lastSeenAt: null, stale: true }], withoutTotal: 1 };
    expect(coverageSchema.safeParse(value).success).toBe(true);
  });

  it("refuses a technique that is not an ATT&CK id or a tactic that is not Enterprise's", () => {
    const badId = coverage();
    badId.techniques = [{ ...(coverage().techniques as object[])[0], id: "TA0006" }];
    expect(coverageSchema.safeParse(badId).success).toBe(false);
    const badTactic = coverage();
    badTactic.techniques = [{ ...(coverage().techniques as object[])[0], tactics: ["defense-evasion"] }];
    expect(coverageSchema.safeParse(badTactic).success).toBe(false);
  });

  it("refuses a negative or fractional count", () => {
    for (const bad of [-1, 1.5]) {
      const value = coverage();
      value.pendingAgents = bad;
      expect(coverageSchema.safeParse(value).success).toBe(false);
      const stale = coverage();
      stale.staleAgents = bad;
      expect(coverageSchema.safeParse(stale).success).toBe(false);
    }
  });

  it("requires every host without a decoy to say whether it is stale", () => {
    const value = coverage();
    value.hosts = { total: 1, withDecoy: 0, without: [{ ...agent, lastSeenAt: null }], withoutTotal: 1 };
    expect(coverageSchema.safeParse(value).success).toBe(false);
    expect(COVERAGE_STALE_MS).toBe(24 * 60 * 60 * 1000);
  });

  it("caps every list", () => {
    expect(COVERAGE_NETWORKS_MAX).toBe(MAX_KNOWN_NETWORKS);
    const cases: [string, (v: Record<string, unknown>, n: number) => void, number][] = [
      [
        "hostSample",
        (v, n) => {
          v.techniques = [{ ...(coverage().techniques as object[])[0], hostSample: many(n, agent) }];
        },
        COVERAGE_HOST_SAMPLE_MAX,
      ],
      [
        "hosts.without",
        (v, n) => {
          v.hosts = { total: n, withDecoy: 0, without: many(n, { ...agent, lastSeenAt: null, stale: false }), withoutTotal: n };
        },
        COVERAGE_AGENTS_MAX,
      ],
      [
        "agentsWithoutEnabledSensor",
        (v, n) => {
          v.agentsWithoutEnabledSensor = many(n, agent);
        },
        COVERAGE_AGENTS_MAX,
      ],
      [
        "networks",
        (v, n) => {
          v.networks = many(n, (coverage().networks as object[])[0]);
        },
        COVERAGE_NETWORKS_MAX,
      ],
      [
        "reviewDue.tokens",
        (v, n) => {
          v.reviewDue = { total: n, tokens: many(n, (coverage().reviewDue as { tokens: object[] }).tokens[0]) };
        },
        COVERAGE_REVIEW_DUE_MAX,
      ],
    ];
    for (const [name, set, cap] of cases) {
      const atCap = coverage();
      set(atCap, cap);
      expect(coverageSchema.safeParse(atCap).success, `${name} at its cap`).toBe(true);
      const over = coverage();
      set(over, cap + 1);
      expect(coverageSchema.safeParse(over).success, `${name} over its cap`).toBe(false);
    }
  });
});

describe("agentIdSchema", () => {
  it("takes an agent id and refuses anything else", () => {
    expect(agentIdSchema.safeParse("agt_0123456789abcdef").success).toBe(true);
    for (const bad of ["agt_0123456789ABCDEF", "agt_0123456789abcde", "agt_0123456789abcdef0", "0123456789abcdef", "agt_0123456789abcdeg", ""]) {
      expect(agentIdSchema.safeParse(bad).success, bad).toBe(false);
    }
  });
});

describe("attack on incidents, incident groups and alerts", () => {
  const attack = { techniques: [{ id: "T1021.004", name: "Remote Services: SSH", tactics: ["lateral-movement"] }] };

  it("is optional on an alert payload, as older stored payloads lack it", () => {
    const payload = {
      alertId: "alt_1",
      kind: "incident",
      tokenId: "abcdefghjkmn",
      tokenType: "honeypot",
      severity: "high",
      incidentId: "inc_1",
      seenAt: "2026-12-13T00:00:00.000Z",
      receivedAt: "2026-12-13T00:00:00.000Z",
      event: {},
    };
    expect(alertPayloadSchema.parse(payload)).not.toHaveProperty("attack");
    expect(alertPayloadSchema.parse({ ...payload, attack }).attack).toEqual(attack);
    expect(alertPayloadSchema.safeParse({ ...payload, attack: { techniques: [{ id: "x" }] } }).success).toBe(false);
  });

  it("is optional on an incident and an incident group", () => {
    expect(incidentSchema.shape.attack.safeParse(undefined).success).toBe(true);
    expect(incidentSchema.shape.attack.safeParse(attack).success).toBe(true);
    expect(incidentGroupSchema.shape.attack.safeParse(undefined).success).toBe(true);
    expect(incidentGroupSchema.shape.attack.safeParse(attack).success).toBe(true);
    expect(incidentGroupSchema.shape.attack.safeParse({ techniques: [{ id: "T1" }] }).success).toBe(false);
  });
});
