/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import {
  agentEventSchema,
  alertPayloadSchema,
  incidentBreadcrumbLink,
  incidentBreadcrumbSchema,
  incidentBreadcrumbSentence,
  incidentSchema,
  storedTriggerEventSchema,
} from "./index.js";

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

describe("incidentBreadcrumbLink", () => {
  const { match: _m, confidence: _c, ...fields } = confirmed;
  it("derives match and confidence from the proof", () => {
    expect(incidentBreadcrumbLink(fields)).toEqual(confirmed);
    expect(incidentBreadcrumbLink({ ...fields, proof: "ntlm" })).toEqual({ ...confirmed, proof: "ntlm" });
    expect(incidentBreadcrumbLink({ ...fields, proof: "username", ambiguous: true })).toEqual({ ...likely, ambiguous: true });
  });
  it("a password proof is never ambiguous; a user name links only on its target", () => {
    expect(incidentBreadcrumbLink({ ...fields, ambiguous: true }).ambiguous).toBe(false);
    expect(() => incidentBreadcrumbLink({ ...fields, proof: "username", onTarget: false })).toThrow();
  });
});

describe("an agent's stored event", () => {
  const base = {
    id: "inc_1",
    tokenId: "abcdefghjkmn",
    tokenType: "honeypot",
    severity: "high",
    acknowledged: false,
    seenAt: "2026-12-12T00:00:00.000Z",
  };
  const agentEvent = (detail: Record<string, unknown>, captured?: unknown) => ({
    kind: "agent",
    tokenHint: "abcdefghjkmn",
    timestamp: "2026-12-12T00:00:00Z",
    sourceIp: "203.0.113.9",
    detail,
    ...(captured === undefined ? {} : { captured }),
  });
  it("is an incident's event, with what the vault took out", () => {
    for (const event of [
      agentEvent({ sensor: "ssh", event: "credential_attempt", user: "root", auth: "password" }, [{ name: "password", length: 9 }]),
      agentEvent({ sensor: "smb", event: "ntlm_credentials", username: "u", domain: "D", host: "h" }, [{ name: "hashcat", length: 300 }]),
      agentEvent({ sensor: "http_login", username: "u", password_len: 9 }),
      // The spool's own report: no source address.
      { ...agentEvent({ sensor: "agent", event: "spool_overflow" }), sourceIp: "" },
    ]) {
      const parsed = incidentSchema.parse({ ...base, event, breadcrumb: likely });
      expect(parsed.event).toMatchObject(event);
      expect(parsed.breadcrumb).toEqual(likely);
    }
  });
  it("is not taken for a gateway event, nor a gateway event for one", () => {
    expect(agentEventSchema.safeParse({ ...agentEvent({}), kind: "http" }).success).toBe(false);
    expect(agentEventSchema.safeParse({ ...agentEvent({}), detail: "x" }).success).toBe(false);
    expect(agentEventSchema.safeParse({ ...agentEvent({}), captured: [{ name: "password" }] }).success).toBe(false);
    expect(storedTriggerEventSchema.safeParse({ ...agentEvent({}), kind: "ssh" }).success).toBe(false);
  });
});

describe("the password check's outcome on a link", () => {
  it("is carried by a user name link, never by a proof; an older link has none", () => {
    for (const check of ["no_match", "nothing_captured", "not_checkable"] as const) {
      expect(incidentBreadcrumbSchema.parse({ ...likely, passwordCheck: check }).passwordCheck).toBe(check);
      expect(incidentBreadcrumbSchema.safeParse({ ...confirmed, passwordCheck: check }).success).toBe(false);
    }
    expect(incidentBreadcrumbSchema.safeParse({ ...likely, passwordCheck: "maybe" }).success).toBe(false);
    expect(incidentBreadcrumbSchema.parse(likely).passwordCheck).toBeUndefined();
  });
  it("incidentBreadcrumbLink keeps it for a name and drops it for a proof", () => {
    const { match: _m, confidence: _c, ...fields } = likely;
    expect(incidentBreadcrumbLink({ ...fields, passwordCheck: "no_match" }).passwordCheck).toBe("no_match");
    expect(incidentBreadcrumbLink({ ...fields, proof: "ntlm", passwordCheck: "no_match" })).not.toHaveProperty("passwordCheck");
  });
});

describe("incidentBreadcrumbSentence", () => {
  const text = (b: Parameters<typeof incidentBreadcrumbSentence>[0]) => {
    const s = incidentBreadcrumbSentence(b);
    return [s.subject, s.outcome, ...s.notes].join("; ");
  };
  const NAME = "The user name of breadcrumb ssh_config brc_0123456789abcdef (planted on ws01, agt_0123456789abcdef) was tried";
  it("a proof: where the credential came from, and that the password matched", () => {
    expect(incidentBreadcrumbSentence(confirmed)).toEqual({
      subject: "Credential from breadcrumb ssh_config brc_0123456789abcdef planted on ws01 (agt_0123456789abcdef)",
      outcome: "the password matched",
      notes: [],
    });
    expect(incidentBreadcrumbSentence({ ...confirmed, proof: "ntlm" }).outcome).toBe("the password matched (NTLM response)");
  });
  it("a user name: what the check did, and no more", () => {
    expect(text({ ...likely, passwordCheck: "no_match" })).toBe(`${NAME}; the password did not match the planted one`);
    expect(text({ ...likely, passwordCheck: "nothing_captured" })).toBe(`${NAME}; no password was captured to check`);
    const unchecked = `${NAME}; the password could not be checked against the planted one (treat as possibly the planted credential)`;
    expect(text({ ...likely, passwordCheck: "not_checkable" })).toBe(unchecked);
    // A link stored before the check was recorded: the weakest claim.
    expect(text(likely)).toBe(unchecked);
  });
  it("then the notes: ambiguity, another honeypot, a state other than planted", () => {
    expect(incidentBreadcrumbSentence({ ...likely, passwordCheck: "no_match", ambiguous: true, state: "abandoned" }).notes).toEqual([
      "more than one breadcrumb had that user name on this target: the live one, else the newest, is named",
      "breadcrumb abandoned",
    ]);
    expect(incidentBreadcrumbSentence({ ...confirmed, onTarget: false, state: "retired" }).notes).toEqual([
      "used on another honeypot than its target",
      "breadcrumb retired",
    ]);
  });
  it("plain text, never markup; the values as given", () => {
    const s = incidentBreadcrumbSentence({ ...confirmed, plantedOn: { agentId: "agt_1", hostname: "<b>x</b>" } });
    expect(s.subject).toContain("planted on <b>x</b> (agt_1)");
  });
});

describe("a cloud key link", () => {
  const key = {
    ...confirmed,
    kind: "aws_profile",
    match: "key",
    proof: "cloud_key",
  } as const;

  it("a key link is confirmed, never ambiguous, on target", () => {
    expect(incidentBreadcrumbSchema.parse(key)).toEqual(key);
    expect(incidentBreadcrumbSchema.safeParse({ ...key, kind: "azure_profile", state: "retired" }).success).toBe(true);
    for (const b of [
      { ...key, confidence: "likely" },
      { ...key, ambiguous: true },
      { ...key, onTarget: false },
      { ...key, passwordCheck: "no_match" },
      // Only a cloud breadcrumb carries a cloud key, and a cloud breadcrumb is linked only by its key.
      { ...key, kind: "ssh_config" },
      { ...confirmed, kind: "aws_profile" },
      { ...likely, kind: "azure_profile" },
    ]) {
      expect(incidentBreadcrumbSchema.safeParse(b).success, JSON.stringify(b)).toBe(false);
    }
    const { match: _m, confidence: _c, ...fields } = key;
    expect(incidentBreadcrumbLink(fields)).toEqual(key);
    // Derived, whatever was given: confirmed, not ambiguous, no password check.
    expect(incidentBreadcrumbLink({ ...fields, ambiguous: true, passwordCheck: "no_match" })).toEqual(key);
    expect(() => incidentBreadcrumbLink({ ...fields, onTarget: false })).toThrow();
  });

  it("match key with proof password is refused", () => {
    for (const proof of ["password", "ntlm", "username"]) {
      expect(incidentBreadcrumbSchema.safeParse({ ...key, proof }).success, proof).toBe(false);
    }
    for (const match of ["password", "username"]) {
      expect(incidentBreadcrumbSchema.safeParse({ ...key, match }).success, match).toBe(false);
    }
  });

  it("the sentence for a key link names the provider and never a secret", () => {
    expect(incidentBreadcrumbSentence(key)).toEqual({
      subject: "Key from breadcrumb aws_profile brc_0123456789abcdef planted on ws01 (agt_0123456789abcdef)",
      outcome: "the cloud key was used (AWS)",
      notes: [],
    });
    expect(incidentBreadcrumbSentence({ ...key, kind: "azure_profile" }).outcome).toBe("the cloud key was used (Azure)");
    expect(incidentBreadcrumbSentence({ ...key, state: "retired" }).notes).toEqual(["breadcrumb retired"]);
    // The link has no field that could hold a secret, and the schema drops any it is given.
    const parsed = incidentBreadcrumbSchema.parse({ ...key, secretAccessKey: "s".repeat(40), cloud_secret: "t" });
    const words = JSON.stringify(incidentBreadcrumbSentence(parsed));
    expect(words).not.toContain("s".repeat(40));
    expect(words).not.toMatch(/secret|password/i);
  });

  it("is carried by the incident and the alert", () => {
    const incident = {
      id: "inc_2",
      tokenId: "abcdefghjkmn",
      tokenType: "aws_keys",
      severity: "critical",
      acknowledged: false,
      event: {
        kind: "http",
        tokenHint: "abcdefghjkmn",
        timestamp: "2026-12-12T00:00:00.000Z",
        sourceIp: "203.0.113.10",
        detail: { event: "key_used", secret: "matched", cloud: { provider: "aws", body: "read", forwarder: "192.0.2.1" } },
      },
      seenAt: "2026-12-12T00:00:00.000Z",
      breadcrumb: key,
    };
    const parsed = incidentSchema.parse(incident);
    expect(parsed.breadcrumb).toEqual(key);
    // The gateway event's detail is kept, not dropped.
    expect(parsed.event).toHaveProperty("detail", incident.event.detail);
  });
});
