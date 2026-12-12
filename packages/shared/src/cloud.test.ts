/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  awsArmSchema,
  awsCloudFieldsSchema,
  CLOUD_EVENT_ID_PATTERN,
  azureArmSchema,
  azureCloudFieldsSchema,
  CLOUD_AUDIT_ACTIONS,
  CLOUD_BODY_LIMIT,
  CLOUD_FIELD_CAPS,
  CLOUD_SECRET_HEADER,
  CLOUD_SECRET_MAX,
  CLOUD_TOKEN_PROVIDER,
  cloudDecoyStatusSchema,
  cloudEventDetailSchema,
  cloudProviderSchema,
  cloudRefusalSchema,
  DISCARDED_DETAIL_FIELDS,
  SOURCE_IP_MAX_LENGTH,
  tokenResponseSchema,
  tokenTypeSchema,
  undeliveredReasonSchema,
} from "./index.js";

const FIXTURES = ["aws-cloudtrail-api-call.json", "azure-log-alert-v2.json"] as const;
const fixture = (name: string) => readFileSync(new URL(`../test-vectors/cloud-events/${name}`, import.meta.url), "utf8");

// An access key id and a secret of the right shapes, built at run time (no literal a scanner reads as a credential).
const pastedId = () => "AK" + "IA" + "IOSFODNN7" + "EXAMPLE";
const pastedProof = (n = 40) => "Ab0/+".repeat(Math.ceil(n / 5)).slice(0, n);

describe("the provider fixtures", () => {
  it("each fixture parses as JSON and names only documentation addresses", () => {
    const documentation = /^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$/;
    for (const name of FIXTURES) {
      const text = fixture(name);
      expect(() => JSON.parse(text), name).not.toThrow();
      expect(Buffer.byteLength(text), name).toBeLessThan(CLOUD_BODY_LIMIT);
      const addresses = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
      expect(addresses.length, name).toBeGreaterThan(0);
      for (const a of addresses) expect(a, `${name}: ${a}`).toMatch(documentation);
    }
    const aws = JSON.parse(fixture(FIXTURES[0])) as Record<string, unknown> & { detail: Record<string, unknown> };
    expect(aws["detail-type"]).toBe("AWS API Call via CloudTrail");
    expect(aws.account).toBe("123456789012");
    expect(aws.detail.eventSource).toBe("sts.amazonaws.com");
    expect(aws.detail.eventName).toBe("GetCallerIdentity");
    expect(aws.detail.sourceIPAddress).toBe("203.0.113.10");
    expect(aws.detail.userIdentity).toMatchObject({ type: "IAMUser", accessKeyId: expect.stringMatching(/EXAMPLE$/) });
    const azure = JSON.parse(fixture(FIXTURES[1])) as {
      data: { essentials: { monitoringService: string }; alertContext: { condition: { allOf: { dimensions: { name: string; value: string }[] }[] } } };
    };
    expect(azure.data.essentials.monitoringService).toBe("Log Alerts V2");
    const dimensions = Object.fromEntries((azure.data.alertContext.condition.allOf[0]?.dimensions ?? []).map((d) => [d.name, d.value]));
    expect(dimensions).toMatchObject({
      AppId: "00000000-0000-0000-0000-000000000000",
      IPAddress: "198.51.100.7",
      ResultType: "0",
    });
    expect(Object.keys(dimensions).sort()).toEqual(["AppId", "CreatedDateTime", "IPAddress", "ResourceDisplayName", "ResultType"]);
  });
});

describe("cloud constants", () => {
  it("maps the two cloud token types, both registered, to their providers", () => {
    expect(CLOUD_TOKEN_PROVIDER).toEqual({ aws_keys: "aws", azure_config: "azure" });
    for (const [type, provider] of Object.entries(CLOUD_TOKEN_PROVIDER)) {
      expect(tokenTypeSchema.options).toContain(type);
      expect(cloudProviderSchema.options).toContain(provider);
    }
    // EventBridge's own largest event: no genuine AWS event is over it.
    expect(CLOUD_BODY_LIMIT).toBe(256 * 1024);
    expect(CLOUD_SECRET_HEADER).toBe("x-api-key");
    expect(CLOUD_SECRET_MAX).toBe(256);
    expect(CLOUD_FIELD_CAPS).toEqual({ short: 64, name: 128, text: 256, userAgent: 1024 });
    expect([...DISCARDED_DETAIL_FIELDS]).toEqual(["cloud_secret"]);
    expect([...CLOUD_AUDIT_ACTIONS]).toEqual(["token.cloud_module", "token.cloud_arm", "token.cloud_credentials"]);
    expect(cloudRefusalSchema.options).toEqual([
      "not_cloud_token",
      "invalid_key",
      "key_in_use",
      "not_armed",
      "cloud_token_not_deployable",
      "cloud_token_invalid",
      "cloud_not_armed",
      "cloud_token_in_use",
      "cloud_token_planted",
      "token_inactive",
      "gateway_origin_not_https",
      "gateway_origin_not_token_domain",
    ]);
  });
});

describe("arming", () => {
  it("awsArmSchema refuses a lower-case id, a 39-character secret, extra keys", () => {
    const ok = { accessKeyId: pastedId(), secretAccessKey: pastedProof() };
    expect(awsArmSchema.safeParse(ok).success).toBe(true);
    expect(awsArmSchema.safeParse({ ...ok, accessKeyId: pastedId().toLowerCase() }).success).toBe(false);
    expect(awsArmSchema.safeParse({ ...ok, accessKeyId: "AS" + pastedId().slice(2) }).success).toBe(false);
    expect(awsArmSchema.safeParse({ ...ok, accessKeyId: pastedId() + "A" }).success).toBe(false);
    expect(awsArmSchema.safeParse({ ...ok, secretAccessKey: pastedProof(39) }).success).toBe(false);
    expect(awsArmSchema.safeParse({ ...ok, secretAccessKey: pastedProof(41) }).success).toBe(false);
    expect(awsArmSchema.safeParse({ ...ok, secretAccessKey: pastedProof(39) + "=" }).success).toBe(false);
    expect(awsArmSchema.safeParse({ ...ok, region: "us-east-1" }).success).toBe(false);
    expect(awsArmSchema.safeParse({ accessKeyId: pastedId() }).success).toBe(false);
  });

  it("azureArmSchema takes two GUIDs and a client secret of 16 to 256 allowed characters, nothing else", () => {
    const zero = "00000000-0000-0000-0000-000000000000";
    const ok = { tenantId: zero, clientId: zero, clientSecret: "Ab0~._+/=-".repeat(2) };
    expect(azureArmSchema.safeParse(ok).success).toBe(true);
    expect(azureArmSchema.safeParse({ ...ok, clientSecret: "a".repeat(256) }).success).toBe(true);
    for (const bad of ["a".repeat(15), "a".repeat(257), "a".repeat(15) + " ", "a".repeat(15) + "\n", "a".repeat(15) + '"']) {
      expect(azureArmSchema.safeParse({ ...ok, clientSecret: bad }).success, JSON.stringify(bad)).toBe(false);
    }
    expect(azureArmSchema.safeParse({ ...ok, tenantId: "not-a-guid" }).success).toBe(false);
    expect(azureArmSchema.safeParse({ ...ok, subscriptionId: zero }).success).toBe(false);
  });

  it("the status of a cloud decoy: not armed, or armed with a key id since a time", () => {
    const notArmed = { provider: "aws", state: "not_armed", keyId: null, armedAt: null, breadcrumbId: null };
    expect(cloudDecoyStatusSchema.parse(notArmed)).toEqual(notArmed);
    const armed = { provider: "azure", state: "armed", keyId: "k", armedAt: "2026-12-12T00:00:00.000Z", breadcrumbId: "brc_1" };
    expect(cloudDecoyStatusSchema.parse(armed)).toEqual(armed);
    expect(cloudDecoyStatusSchema.safeParse({ ...armed, state: "used" }).success).toBe(false);
    expect(cloudDecoyStatusSchema.safeParse({ ...armed, provider: "gcp" }).success).toBe(false);
  });
});

describe("cloudEventDetailSchema", () => {
  const AWS_CAPS = {
    eventName: CLOUD_FIELD_CAPS.name,
    eventSource: CLOUD_FIELD_CAPS.name,
    sourceIPAddress: CLOUD_FIELD_CAPS.short,
    userAgent: CLOUD_FIELD_CAPS.userAgent,
    awsRegion: CLOUD_FIELD_CAPS.short,
    eventTime: CLOUD_FIELD_CAPS.short,
    errorCode: CLOUD_FIELD_CAPS.name,
    accessKeyId: CLOUD_FIELD_CAPS.short,
    eventId: CLOUD_FIELD_CAPS.short,
  } as const;
  const AZURE_CAPS = {
    appId: CLOUD_FIELD_CAPS.short,
    ipAddress: CLOUD_FIELD_CAPS.short,
    resultType: CLOUD_FIELD_CAPS.short,
    resourceDisplayName: CLOUD_FIELD_CAPS.name,
    createdDateTime: CLOUD_FIELD_CAPS.short,
    alertId: CLOUD_FIELD_CAPS.text,
    alertRule: CLOUD_FIELD_CAPS.text,
    severity: CLOUD_FIELD_CAPS.short,
    signalType: CLOUD_FIELD_CAPS.short,
    monitorCondition: CLOUD_FIELD_CAPS.short,
    firedDateTime: CLOUD_FIELD_CAPS.short,
  } as const;
  const full = (caps: Record<string, number>) => Object.fromEntries(Object.entries(caps).map(([k, n]) => [k, "x".repeat(n)]));

  it("names every field, each optional and capped", () => {
    expect(Object.keys(awsCloudFieldsSchema.shape).sort()).toEqual(Object.keys(AWS_CAPS).sort());
    expect(Object.keys(azureCloudFieldsSchema.shape).sort()).toEqual(Object.keys(AZURE_CAPS).sort());
    expect(cloudEventDetailSchema.safeParse({ provider: "aws", body: "none" }).success).toBe(true);
    const detail = {
      provider: "aws",
      body: "read",
      aws: full(AWS_CAPS),
      azure: full(AZURE_CAPS),
      keyMatches: null,
      forwarder: "x".repeat(SOURCE_IP_MAX_LENGTH),
    };
    expect(cloudEventDetailSchema.parse(detail)).toEqual(detail);
    for (const keyMatches of [true, false, null, undefined]) {
      expect(cloudEventDetailSchema.safeParse({ provider: "azure", body: "too_large", keyMatches }).success).toBe(true);
    }
  });

  it("an AWS event id is a CloudTrail eventID: 1 to 64 letters, digits and hyphens", () => {
    const base = { provider: "aws", body: "read" } as const;
    for (const ok of ["e755e09c-42f9-4c5c-9064-EXAMPLE228c7", "6a7e8feb-b491-4cf7-a9f1-bf3703467718", "a", "A-".repeat(32)]) {
      expect(CLOUD_EVENT_ID_PATTERN.test(ok), ok).toBe(true);
      expect(cloudEventDetailSchema.safeParse({ ...base, aws: { eventId: ok } }).success, ok).toBe(true);
    }
    for (const bad of ["", "a".repeat(65), "e755e09c 42f9", "e755e09c_42f9", "id\n", "id/x", "{}", "é", "a.b"]) {
      expect(CLOUD_EVENT_ID_PATTERN.test(bad), bad).toBe(false);
      expect(cloudEventDetailSchema.safeParse({ ...base, aws: { eventId: bad } }).success, bad).toBe(false);
    }
    expect(cloudEventDetailSchema.safeParse({ ...base, aws: { eventId: 7 } }).success).toBe(false);
  });

  it("cloudEventDetailSchema refuses a field over its cap and an unknown key", () => {
    const base = { provider: "aws", body: "read" } as const;
    for (const [field, cap] of Object.entries(AWS_CAPS)) {
      expect(cloudEventDetailSchema.safeParse({ ...base, aws: { [field]: "x".repeat(cap + 1) } }).success, field).toBe(false);
    }
    for (const [field, cap] of Object.entries(AZURE_CAPS)) {
      expect(cloudEventDetailSchema.safeParse({ ...base, azure: { [field]: "x".repeat(cap + 1) } }).success, field).toBe(false);
    }
    expect(cloudEventDetailSchema.safeParse({ ...base, forwarder: "x".repeat(SOURCE_IP_MAX_LENGTH + 1) }).success).toBe(false);
    // Unknown keys, at each level: nothing else of a body passes, and never the presented secret.
    expect(cloudEventDetailSchema.safeParse({ ...base, cloud_secret: "s" }).success).toBe(false);
    expect(cloudEventDetailSchema.safeParse({ ...base, raw: {} }).success).toBe(false);
    expect(cloudEventDetailSchema.safeParse({ ...base, aws: { requestParameters: "x" } }).success).toBe(false);
    // zod's strict check does not refuse an own `__proto__` key; it drops it, and the prototype stays Object's.
    const proto = cloudEventDetailSchema.parse({ ...base, azure: JSON.parse('{"__proto__":{"polluted":1},"appId":"a"}') as unknown });
    expect(Object.getOwnPropertyNames(proto.azure)).toEqual(["appId"]);
    expect(Object.getPrototypeOf(proto.azure)).toBe(Object.prototype);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(cloudEventDetailSchema.safeParse({ ...base, azure: { searchQuery: "x" } }).success).toBe(false);
    // Wrong types and values.
    expect(cloudEventDetailSchema.safeParse({ ...base, aws: { eventName: 1 } }).success).toBe(false);
    expect(cloudEventDetailSchema.safeParse({ ...base, provider: "gcp" }).success).toBe(false);
    expect(cloudEventDetailSchema.safeParse({ ...base, body: "partial" }).success).toBe(false);
    expect(cloudEventDetailSchema.safeParse({ ...base, keyMatches: "yes" }).success).toBe(false);
    expect(cloudEventDetailSchema.safeParse({ body: "read" }).success).toBe(false);
  });
});

describe("cloud decoys in other shapes", () => {
  it("a token answer carries its cloud status, null for another type, absent from an older API", () => {
    const token = {
      id: "abcdefghjkmn",
      type: "aws_keys",
      memo: null,
      status: "active",
      config: {},
      artifacts: [],
      createdAt: "2026-12-12T00:00:00.000Z",
      hitCount: 0,
    };
    const cloud = { provider: "aws", state: "not_armed", keyId: null, armedAt: null, breadcrumbId: null };
    expect(tokenResponseSchema.parse({ ...token, cloud }).cloud).toEqual(cloud);
    expect(tokenResponseSchema.parse({ ...token, type: "web_bug", cloud: null }).cloud).toBeNull();
    expect(tokenResponseSchema.parse(token).cloud).toBeUndefined();
    expect(tokenResponseSchema.safeParse({ ...token, cloud: { ...cloud, state: "used" } }).success).toBe(false);
  });

  it("a decoy file of a cloud token not armed is left out as not_armed", () => {
    expect(undeliveredReasonSchema.options).toContain("not_armed");
  });
});
