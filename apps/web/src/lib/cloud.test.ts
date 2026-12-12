// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import {
  CLOUD_BODY_LIMIT,
  breadcrumbTokenStatusSchema,
  cloudBodyStateSchema,
  cloudDecoyStateSchema,
  cloudRefusalSchema,
  cloudSecretVerdictSchema,
  type CloudDecoyStatus,
  type Permission,
} from "@f0/deception-shared";
import { ApiError, ForbiddenError } from "../api.js";
import {
  CLOUD_BODY_WORDS,
  CLOUD_KEY_MATCH_WORDS,
  CLOUD_REFUSAL_WORDS,
  CLOUD_SECRET_WORDS,
  CLOUD_STATE_WORDS,
  CLOUD_TOKEN_STATUS_WORDS,
  CLOUD_USE_SEEN,
  cloudControls,
  cloudKeyMatchWords,
  cloudFailureWords,
  cloudHeldLine,
  cloudRefusalWords,
  cloudStateLine,
  cloudTokenOptions,
  takeArmBody,
} from "./cloud.js";

// A key id of the AWS shape, built from parts as the API's cloud tests build theirs (nothing in the
// repository looks like a credential).
const KEY_ID = "AK" + "IA" + "IOSFODNN7EXAMPLE";

const armed: CloudDecoyStatus = {
  provider: "aws",
  state: "armed",
  keyId: KEY_ID,
  armedAt: "2026-12-12T10:00:00.000Z",
  breadcrumbId: null,
};
const notArmed: CloudDecoyStatus = { provider: "aws", state: "not_armed", keyId: null, armedAt: null, breadcrumbId: null };

/** Words that would state a cause the product cannot know. */
const CAUSES = /\b(because|attacker|forg|spoof|scan|bot|guess|probably|likely|must have|so that|due to|mistake|tamper)/i;

describe("the word lists", () => {
  it("every cloudRefusalSchema code has words", () => {
    for (const code of cloudRefusalSchema.options) {
      const words = CLOUD_REFUSAL_WORDS[code];
      expect(words, code).toMatch(/\S/);
      expect(cloudRefusalWords(code), code).toBe(words);
      // Words, not the code repeated back.
      expect(words, code).not.toContain(code);
    }
    expect(Object.keys(CLOUD_REFUSAL_WORDS).sort()).toEqual([...cloudRefusalSchema.options].sort());
  });

  it("an unknown code is named as it is, never blank", () => {
    expect(cloudRefusalWords("e2e_new_code")).toBe("The API refused this (e2e_new_code).");
    expect(cloudRefusalWords("e2e_new_code", "a reason")).toBe("The API refused this (e2e_new_code): a reason");
    expect(cloudRefusalWords("")).toMatch(/\S/);
    // An inherited name is no code of the table.
    expect(cloudRefusalWords("toString")).toBe("The API refused this (toString).");
  });

  it("the API's own sentence is added only where it says what the words cannot", () => {
    // invalid_key names each field and its shape (never the value).
    expect(cloudRefusalWords("invalid_key", "accessKeyId: 20 characters, AKIA then 16 of A-Z and 2-7")).toBe(
      "The pasted key does not have the shape expected, and nothing was stored (accessKeyId: 20 characters, AKIA then 16 of A-Z and 2-7).",
    );
    // A bulk delete names the token ids it refused; a single delete names none.
    expect(cloudRefusalWords("cloud_token_planted", "a breadcrumb … it); nothing was deleted (abcdefabcdef, ghjkmnpqrstu)")).toBe(
      `${CLOUD_REFUSAL_WORDS.cloud_token_planted.replace(/\.$/, "")} (tokens abcdefabcdef, ghjkmnpqrstu).`,
    );
    expect(cloudRefusalWords("cloud_token_planted", "a breadcrumb … (deleting it now would leave the key planted with nothing watching it)")).toBe(
      CLOUD_REFUSAL_WORDS.cloud_token_planted,
    );
    // gateway_origin_not_https says what the origin is now, and nothing else of the API's sentence.
    expect(cloudRefusalWords("gateway_origin_not_https", "the module needs …; it is now http://localhost:18080")).toBe(
      `${CLOUD_REFUSAL_WORDS.gateway_origin_not_https.replace(/\.$/, "")} (it is now http://localhost:18080).`,
    );
    // Elsewhere the words stand alone.
    expect(cloudRefusalWords("key_in_use", "anything")).toBe(CLOUD_REFUSAL_WORDS.key_in_use);
  });

  it("the words of a held token say what the API's do: carried now or once its file was written; retire, or abandon a refused retirement", () => {
    // routes/cloud.ts CLOUD_REFUSAL_MESSAGES and routes/breadcrumbs.ts CLOUD_PLANT_MESSAGES at HEAD.
    expect(CLOUD_REFUSAL_WORDS.key_in_use).toContain("or carried it once its file was written");
    expect(CLOUD_REFUSAL_WORDS.key_in_use).toContain("make a new cloud token");
    expect(CLOUD_REFUSAL_WORDS.cloud_token_planted).toContain("not retired, orphaned or abandoned");
    expect(CLOUD_REFUSAL_WORDS.cloud_token_planted).toContain("retire it (or abandon its refused retirement) first");
    expect(cloudHeldLine("brc_abc123")).toBe(
      "Breadcrumb brc_abc123 carries this key, or carried it once its file was written: the key cannot be replaced.",
    );
    for (const words of [...Object.values(CLOUD_REFUSAL_WORDS), cloudHeldLine("brc_abc123")]) {
      expect(words).not.toMatch(/retired or not|\bever\b|for ever/);
    }
  });

  it("cloud_token_in_use states no one cause: the API's sentence says which holds the key", () => {
    // Two causes since 79142b0's round: a breadcrumb carries the key, or a sensor's decoy file serves it.
    expect(CLOUD_REFUSAL_WORDS.cloud_token_in_use).not.toMatch(/breadcrumb|decoy file|sensor/i);
    const byCrumb = "a breadcrumb already carries this cloud token's key (planted now, or at some time before): a key is planted in one place only; make a new cloud token for another host";
    const byFile =
      "a sensor's decoy file (on a share or in a honeypot's files) already carries this cloud token's key: a key is planted in one place only; remove that file from its sensor, or make a new cloud token for this breadcrumb";
    for (const said of [byCrumb, byFile]) {
      expect(cloudRefusalWords("cloud_token_in_use", said)).toBe(`${CLOUD_REFUSAL_WORDS.cloud_token_in_use.replace(/\.$/, "")} (${said}).`);
    }
    // A sensor save's own sentence names the sensor and the file.
    const save = 'sensor "smb" file "plan.docx": a breadcrumb already carries the key of cloud token abcdefabcdef (planted now, or at some time before): a key is planted in one place only; make a new cloud token for this file';
    expect(cloudRefusalWords("cloud_token_in_use", save)).toContain(save);
  });

  it("a gateway origin that is no token domain has words, with the API's sentence naming the domains", () => {
    const said =
      "the gateway answers a cloud event only on a token domain (F0_TOKEN_DOMAINS: tokens.example.com), and the origin the cloud would post to is https://gw.example.net: set F0_GATEWAY_ORIGIN on the API to https:// and one of them";
    expect(CLOUD_REFUSAL_WORDS.gateway_origin_not_token_domain).toMatch(/token domain/);
    expect(cloudRefusalWords("gateway_origin_not_token_domain", said)).toContain("F0_TOKEN_DOMAINS: tokens.example.com");
  });

  it("the body words take the cap from shared and name no cause the gateway does not know", () => {
    expect(CLOUD_BODY_WORDS.too_large).toBe(`the body was over ${CLOUD_BODY_LIMIT / 1024} KiB and was not read`);
    expect(CLOUD_BODY_WORDS.incomplete).toBe("the body did not arrive whole in time, or was not read (the gateway was busy)");
  });

  it("another key id is said as the API says it, with the STS example for AWS only", () => {
    expect(cloudKeyMatchWords("azure", false)).toBe("made as the decoy's identity with another key id (for example a temporary one)");
    expect(cloudKeyMatchWords("aws", false)).toBe("made as the decoy's identity with another key id (for example a temporary one from sts:GetSessionToken)");
    expect(cloudKeyMatchWords("azure", true)).toBe(CLOUD_KEY_MATCH_WORDS.true);
    expect(cloudKeyMatchWords("aws", null)).toBe(CLOUD_KEY_MATCH_WORDS.null);
  });

  it("where a use of the key is seen is said as it is, and a paused token records nothing then or later", () => {
    expect(CLOUD_USE_SEEN.aws).toMatch(/CloudTrail/);
    expect(CLOUD_USE_SEEN.aws).toMatch(/module's region/);
    expect(CLOUD_USE_SEEN.aws).toMatch(/us-east-1/);
    expect(CLOUD_USE_SEEN.azure).toMatch(/sign-in/);
    expect(CLOUD_USE_SEEN.azure).toMatch(/Entra ID P1 or P2/);
    expect(CLOUD_TOKEN_STATUS_WORDS.paused).not.toMatch(/until it is resumed/);
    expect(CLOUD_TOKEN_STATUS_WORDS.paused).toMatch(/while it is paused is not recorded, then or later/);
  });

  it("every verdict and body state has words", () => {
    for (const v of cloudSecretVerdictSchema.options) expect(CLOUD_SECRET_WORDS[v], v).toMatch(/\S/);
    for (const b of cloudBodyStateSchema.options) expect(CLOUD_BODY_WORDS[b], b).toMatch(/\S/);
    for (const s of cloudDecoyStateSchema.options) expect(CLOUD_STATE_WORDS[s], s).toMatch(/\S/);
    for (const s of breadcrumbTokenStatusSchema.options) expect(CLOUD_TOKEN_STATUS_WORDS[s], s).toMatch(/\S/);
    expect(CLOUD_SECRET_WORDS.wrong).toBe("a secret was presented and it is not this token's");
    expect(CLOUD_SECRET_WORDS.absent).toBe("no secret was presented");
    expect(CLOUD_SECRET_WORDS.not_checked).toBe("not checked: only the gateway's own events are checked");
    expect(CLOUD_KEY_MATCH_WORDS.null).toBe("the event did not state a key");
    expect(CLOUD_KEY_MATCH_WORDS.false).toBe("made as the decoy's identity with another key id (for example a temporary one)");
    expect(CLOUD_KEY_MATCH_WORDS.false).not.toMatch(/not (our|the decoy's|this) key|another key\b(?! id)/i);
  });

  it("no word list claims a cause for absent or not_checked", () => {
    for (const words of [CLOUD_SECRET_WORDS.absent, CLOUD_SECRET_WORDS.not_checked, CLOUD_KEY_MATCH_WORDS.null]) {
      expect(words).not.toMatch(CAUSES);
    }
    // Nor does any body state the gateway did not read.
    for (const b of cloudBodyStateSchema.options) expect(CLOUD_BODY_WORDS[b], b).not.toMatch(CAUSES);
  });
});

describe("the state line", () => {
  it("says the table's words, with the key id and time when armed", () => {
    expect(cloudStateLine(notArmed)).toBe("Not armed: apply the module and paste the key back. Until then nothing can use this decoy.");
    expect(cloudStateLine(armed, () => "Dec 12, 2026, 10:00 AM")).toBe(`Armed with key ${KEY_ID} since Dec 12, 2026, 10:00 AM.`);
    expect(cloudStateLine({ ...armed, keyId: null, armedAt: null }, () => "x")).toBe("Armed with key not stated since a time not stated.");
  });
});

/** A role's permissions, as can() answers them. */
const role = (...p: Permission[]) => (x: Permission) => p.includes(x);
const viewer = role("read");
const analyst = role("read", "incidents:triage", "credentials:reveal");
const operator = role("read", "incidents:triage", "tokens:write", "agents:write", "channels:write");
const admin = role("read", "incidents:triage", "credentials:reveal", "tokens:write", "agents:write", "channels:write");

describe("cloudControls: who may do what", () => {
  it("a viewer and an analyst see the state only", () => {
    for (const can of [viewer, analyst]) {
      expect(cloudControls(can, "active", armed)).toEqual({ module: false, arm: false, credentials: false, notes: [] });
    }
  });

  it("an operator arms, and is told the downloads also need credentials:reveal", () => {
    const c = cloudControls(operator, "active", notArmed);
    expect(c).toMatchObject({ module: false, arm: true, credentials: false });
    expect(c.notes.join(" ")).toMatch(/credentials:reveal/);
  });

  it("an admin downloads the module, arms, and downloads credentials once armed", () => {
    expect(cloudControls(admin, "active", notArmed)).toEqual({ module: true, arm: true, credentials: false, notes: [] });
    expect(cloudControls(admin, "active", armed)).toEqual({ module: true, arm: true, credentials: true, notes: [] });
    // A paused token may still be set up (the API refuses only a revoked one).
    expect(cloudControls(admin, "paused", armed)).toMatchObject({ module: true, arm: true, credentials: true });
  });

  it("a key a breadcrumb carries is never re-armed: the words say to make a new cloud token", () => {
    const c = cloudControls(admin, "active", { ...armed, breadcrumbId: "brc_abc123" });
    expect(c).toMatchObject({ module: true, arm: false, credentials: true });
    expect(c.notes).toContain(CLOUD_REFUSAL_WORDS.key_in_use);
    expect(CLOUD_REFUSAL_WORDS.key_in_use).toMatch(/new cloud token/);
  });

  it("a revoked token offers nothing, and says why", () => {
    expect(cloudControls(admin, "revoked", armed)).toEqual({
      module: false,
      arm: false,
      credentials: false,
      notes: [CLOUD_REFUSAL_WORDS.token_inactive],
    });
  });
});

describe("takeArmBody", () => {
  /** A form's fields as the console reads them: an object per input, with its value. */
  function fields(values: Record<string, string>) {
    const inputs = new Map(Object.entries(values).map(([k, v]) => [k, { value: v }]));
    return { get: (name: string) => inputs.get(name) ?? null, inputs };
  }

  it("reads the AWS fields, trimmed, and empties the secret field at once", () => {
    const f = fields({ accessKeyId: ` ${KEY_ID}\n`, secretAccessKey: "pasted-value-of-forty-characters-xxxxxxx\n" });
    expect(takeArmBody("aws", f.get)).toEqual({
      accessKeyId: KEY_ID,
      secretAccessKey: "pasted-value-of-forty-characters-xxxxxxx",
    });
    expect(f.inputs.get("secretAccessKey")?.value).toBe("");
    // The key id is no secret: it stays, so a refused shape can be corrected.
    expect(f.inputs.get("accessKeyId")?.value).toBe(` ${KEY_ID}\n`);
  });

  it("reads the Azure fields and empties the client secret", () => {
    const f = fields({ tenantId: "00000000-0000-0000-0000-000000000000", clientId: "11111111-1111-4111-8111-111111111111", clientSecret: "pasted~value.of_sixteen" });
    expect(Object.keys(takeArmBody("azure", f.get))).toEqual(["tenantId", "clientId", "clientSecret"]);
    expect(f.inputs.get("clientSecret")?.value).toBe("");
    expect(f.inputs.get("tenantId")?.value).not.toBe("");
  });

  it("a missing field reads as empty, and nothing else is sent", () => {
    expect(takeArmBody("aws", fields({}).get)).toEqual({ accessKeyId: "", secretAccessKey: "" });
  });
});

describe("cloudTokenOptions: the breadcrumb form's cloud tokens", () => {
  const token = (id: string, type: string, status: string, cloud: CloudDecoyStatus | null | undefined) => ({
    id,
    type,
    status,
    memo: null,
    config: {},
    createdAt: "2026-12-12T10:00:00.000Z",
    cloud,
  });
  const tokens = [
    token("armedfree222", "aws_keys", "active", armed),
    token("notarmed2222", "aws_keys", "active", notArmed),
    token("planted22222", "aws_keys", "active", { ...armed, breadcrumbId: "brc_abc123" }),
    token("paused222222", "aws_keys", "paused", armed),
    token("revoked22222", "aws_keys", "revoked", armed),
    token("azurearmed22", "azure_config", "active", { ...armed, provider: "azure", keyId: "11111111-1111-4111-8111-111111111111" }),
    token("nocloud22222", "aws_keys", "active", undefined),
    token("webbug222222", "web_bug", "active", null),
  ];

  it("lists only an armed, active token of the kind's provider that backs no breadcrumb", () => {
    expect(cloudTokenOptions(tokens, "aws_profile").map((o) => o.id)).toEqual(["armedfree222"]);
    expect(cloudTokenOptions(tokens, "azure_profile").map((o) => o.id)).toEqual(["azurearmed22"]);
    expect(cloudTokenOptions(tokens, "aws_profile")[0]?.keyId).toBe(KEY_ID);
  });
});

describe("cloudFailureWords", () => {
  it("a 403 says which permission is missing", () => {
    expect(cloudFailureWords(new ForbiddenError("credentials:reveal"))).toBe(
      "This download carries a secret: it needs permission to reveal credentials (credentials:reveal).",
    );
    expect(cloudFailureWords(new ForbiddenError("tokens:write"))).toBe("This needs permission to manage tokens (tokens:write).");
  });

  it("a refusal in the shared list is said in its words, an unknown one as itself", () => {
    expect(cloudFailureWords(new ApiError(409, "x", "not_armed"))).toBe(CLOUD_REFUSAL_WORDS.not_armed);
    expect(cloudFailureWords(new ApiError(409, "<b>x</b>", "e2e_unknown"))).toBe("The API refused this (e2e_unknown): <b>x</b>");
    expect(cloudFailureWords(new ApiError(429, "", "rate_limited"))).toMatch(/at most 30 a minute/);
    // Another 429 (the API's request limit) is said as the API says it, without the reveal limit's number.
    const other = cloudFailureWords(new ApiError(429, "Rate limit exceeded, retry in 1 minute", "Too Many Requests"));
    expect(other).not.toMatch(/30/);
    expect(other).toContain("Rate limit exceeded, retry in 1 minute");
    expect(cloudFailureWords(new ApiError(500, "", "audit_unavailable"))).toMatch(/^Nothing was downloaded/);
  });
});
