/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect } from "vitest";
import { parseCidr, type Cidr } from "./cidr.js";
import {
  INCIDENT_GROUP_BULK_ACK_MAX,
  INCIDENT_GROUP_NOTES_MAX,
  SUPPRESSION_MAX_LEAD_MS,
  SUPPRESSION_MAX_MS,
  SUPPRESSION_REFUSAL_MESSAGES,
  cidrTooBroad,
  incidentGroupAckSchema,
  incidentGroupBulkAckSchema,
  incidentGroupIdSchema,
  incidentGroupNotesSchema,
  incidentGroupsQuerySchema,
  knownNetworkInputSchema,
  knownNetworkPatchSchema,
  suppressionInputSchema,
  suppressionPatchSchema,
  suppressionStateOf,
  suppressionWindowError,
} from "./triage.js";

const iso = (ms: number) => new Date(ms).toISOString();
const T0 = Date.parse("2027-01-01T00:00:00.000Z");

function cidr(text: string): Cidr {
  const r = parseCidr(text);
  if (!r.ok) throw new Error(r.message);
  return r.cidr;
}

describe("suppressionWindowError", () => {
  it("allows exactly 90 days and no more", () => {
    expect(SUPPRESSION_MAX_MS).toBe(90 * 86_400_000);
    expect(suppressionWindowError(iso(T0), iso(T0 + SUPPRESSION_MAX_MS), T0)).toBeNull();
    expect(suppressionWindowError(iso(T0), iso(T0 + SUPPRESSION_MAX_MS + 1), T0)).toBe("window_too_long");
  });

  it("refuses a window that ends at its start or in the past", () => {
    expect(suppressionWindowError(iso(T0), iso(T0), T0 - 1000)).toBe("window_invalid");
    expect(suppressionWindowError(iso(T0), iso(T0 - 1), T0 - 1000)).toBe("window_invalid");
    expect(suppressionWindowError(iso(T0 - 2000), iso(T0 - 1000), T0)).toBe("window_invalid");
    expect(suppressionWindowError(iso(T0 - 2000), iso(T0), T0)).toBe("window_invalid");
    expect(suppressionWindowError(iso(T0 - 2000), iso(T0 + 1), T0)).toBeNull();
    expect(suppressionWindowError("never", iso(T0 + 1), T0)).toBe("window_invalid");
  });

  it("starts at most 30 days ahead, in words the API and the console share", () => {
    expect(SUPPRESSION_MAX_LEAD_MS).toBe(30 * 86_400_000);
    expect(SUPPRESSION_REFUSAL_MESSAGES).toEqual({
      cidr_too_broad: "a suppression covers at most a /16 (IPv4) or a /48 (IPv6)",
      window_invalid: "the end must be after the start and in the future",
      window_too_long: "a suppression lasts at most 90 days from its start",
      start_too_late: "a suppression starts at most 30 days from now",
    });
  });
});

describe("cidrTooBroad", () => {
  it("covers at most a /16 (IPv4) or a /48 (IPv6)", () => {
    expect(cidrTooBroad(cidr("10.0.0.0/15"))).toBe(true);
    expect(cidrTooBroad(cidr("10.0.0.0/16"))).toBe(false);
    expect(cidrTooBroad(cidr("2001:db8::/47"))).toBe(true);
    expect(cidrTooBroad(cidr("2001:db8::/48"))).toBe(false);
    expect(cidrTooBroad(cidr("0.0.0.0/0"))).toBe(true);
    expect(cidrTooBroad(cidr("198.51.100.7"))).toBe(false);
  });
});

describe("suppressionStateOf", () => {
  const s = { startsAt: iso(T0), endsAt: iso(T0 + 1000), endedAt: null };

  it("is scheduled before its start, active from its start, expired from its end", () => {
    expect(suppressionStateOf(s, T0 - 1)).toBe("scheduled");
    expect(suppressionStateOf(s, T0)).toBe("active");
    expect(suppressionStateOf(s, T0 + 999)).toBe("active");
    expect(suppressionStateOf(s, T0 + 1000)).toBe("expired");
  });

  it("is expired when a time does not parse (fail closed)", () => {
    expect(suppressionStateOf({ ...s, startsAt: "never" }, T0)).toBe("expired");
    expect(suppressionStateOf({ ...s, endsAt: "never" }, T0)).toBe("expired");
    expect(suppressionStateOf({ ...s, endsAt: "never" }, T0 - 1)).toBe("expired");
    expect(suppressionStateOf(s, Number.NaN)).toBe("expired");
  });

  it("is ended once ended, whatever the time", () => {
    for (const now of [T0 - 1, T0, T0 + 1000]) {
      expect(suppressionStateOf({ ...s, endedAt: iso(T0) }, now)).toBe("ended");
    }
  });
});

describe("suppression input", () => {
  const base = { cidr: "198.51.100.0/24", endsAt: "2027-01-02T00:00:00Z", reason: " scanner " };

  it("defaults the scope, sorts types and keeps times as UTC", () => {
    expect(suppressionInputSchema.parse(base)).toEqual({
      cidr: "198.51.100.0/24",
      tokenTags: [],
      tokenTypes: [],
      endsAt: "2027-01-02T00:00:00.000Z",
      reason: "scanner",
    });
    const scoped = suppressionInputSchema.parse({
      ...base,
      tokenTags: ["Lab", "lab"],
      tokenTypes: ["web_bug", "dns", "web_bug"],
      startsAt: "2027-01-01T01:00:00+01:00",
    });
    expect(scoped).toMatchObject({ tokenTags: ["lab"], tokenTypes: ["dns", "web_bug"], startsAt: "2027-01-01T00:00:00.000Z" });
  });

  it("needs a network, an end and a reason, and nothing else", () => {
    expect(suppressionInputSchema.safeParse({ ...base, reason: "  " }).success).toBe(false);
    expect(suppressionInputSchema.safeParse({ ...base, reason: "r".repeat(501) }).success).toBe(false);
    const { endsAt: _e, ...noEnd } = base;
    expect(suppressionInputSchema.safeParse(noEnd).success).toBe(false);
    expect(suppressionInputSchema.safeParse({ ...base, cidr: "198.51.100.1/24" }).success).toBe(false);
    expect(suppressionInputSchema.safeParse({ ...base, extra: 1 }).success).toBe(false);
    expect(suppressionInputSchema.safeParse({ ...base, tokenTypes: ["gopher"] }).success).toBe(false);
  });

  it("an edit changes at least one field", () => {
    expect(suppressionPatchSchema.safeParse({}).success).toBe(false);
    expect(suppressionPatchSchema.parse({ endsAt: "2027-01-03T00:00:00Z" })).toEqual({ endsAt: "2027-01-03T00:00:00.000Z" });
    expect(suppressionPatchSchema.safeParse({ endedAt: "2027-01-03T00:00:00Z" }).success).toBe(false);
  });
});

describe("incident groups", () => {
  it("takes both id forms", () => {
    expect(incidentGroupIdSchema.safeParse("grp_abc123def456").success).toBe(true);
    expect(incidentGroupIdSchema.safeParse("grp_0123456789abcdef").success).toBe(true);
    for (const bad of ["grp_abc", "grp_0123456789abcdef0", "grp_ABC123DEF456", "inc_abc123def456", "grp_abc123def45/"]) {
      expect(incidentGroupIdSchema.safeParse(bad).success, bad).toBe(false);
    }
  });

  it("bounds the query and the bodies", () => {
    expect(incidentGroupsQuerySchema.parse({})).toEqual({ limit: 50 });
    expect(incidentGroupsQuerySchema.safeParse({ limit: "201" }).success).toBe(false);
    expect(incidentGroupsQuerySchema.safeParse({ suppressed: "all" }).success).toBe(false);
    expect(incidentGroupsQuerySchema.safeParse({ acknowledged: "yes" }).success).toBe(false);
    expect(incidentGroupAckSchema.parse({})).toEqual({});
    expect(incidentGroupAckSchema.safeParse({ through: "2027-01-01T00:00:00+01:00" }).success).toBe(true);
    expect(incidentGroupAckSchema.safeParse({ through: "now" }).success).toBe(false);
    expect(incidentGroupAckSchema.parse({ through: "2027-01-01T05:00:00+05:00" })).toEqual({ through: "2027-01-01T00:00:00.000Z" });
    expect(incidentGroupAckSchema.safeParse({ through: "9999-12-31T23:59:59-01:00" }).success).toBe(false);
    expect(
      incidentGroupBulkAckSchema.parse({ ids: ["grp_abc123def456"], through: "2027-01-01T05:00:00+05:00" }).through,
    ).toBe("2027-01-01T00:00:00.000Z");
    expect(incidentGroupNotesSchema.safeParse({ notes: "n", extra: 1 }).success).toBe(false);
    expect(incidentGroupBulkAckSchema.safeParse({ ids: [] }).success).toBe(false);
    expect(incidentGroupBulkAckSchema.safeParse({ ids: Array(201).fill("grp_abc123def456") }).success).toBe(false);
    expect(incidentGroupBulkAckSchema.safeParse({ ids: ["grp_abc123def456"], all: true }).success).toBe(false);
    expect(incidentGroupNotesSchema.safeParse({ notes: null }).success).toBe(true);
    expect(incidentGroupNotesSchema.safeParse({ notes: "n".repeat(4001) }).success).toBe(false);
    // The console's limits are these same numbers.
    expect(INCIDENT_GROUP_BULK_ACK_MAX).toBe(200);
    expect(INCIDENT_GROUP_NOTES_MAX).toBe(4000);
    expect(incidentGroupNotesSchema.safeParse({ notes: "n".repeat(INCIDENT_GROUP_NOTES_MAX) }).success).toBe(true);
  });
});

describe("known networks", () => {
  it("takes a network, a label and an optional note", () => {
    expect(knownNetworkInputSchema.parse({ cidr: " 10.0.0.0/8 ", label: " office " })).toEqual({
      cidr: "10.0.0.0/8",
      label: "office",
    });
    expect(knownNetworkInputSchema.parse({ cidr: "10.0.0.0/8", label: "x", note: "" }).note).toBeNull();
    expect(knownNetworkInputSchema.safeParse({ cidr: "10.1.2.3/8", label: "x" }).success).toBe(false);
    expect(knownNetworkInputSchema.safeParse({ cidr: "10.0.0.0/8", label: "" }).success).toBe(false);
    expect(knownNetworkInputSchema.safeParse({ cidr: "10.0.0.0/8", label: "l".repeat(81) }).success).toBe(false);
    expect(knownNetworkInputSchema.safeParse({ cidr: "10.0.0.0/8", label: "x", note: "n".repeat(501) }).success).toBe(false);
    expect(knownNetworkPatchSchema.safeParse({}).success).toBe(false);
    expect(knownNetworkPatchSchema.parse({ note: null })).toEqual({ note: null });
  });
});
