// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { WINLOG_EVENTS } from "@f0/deception-shared";
import { ApiError, type Incident } from "../api.js";
import { incidentSummary } from "./incident.js";
import {
  AD_KINDS,
  WINLOG_EVENT_NAMES,
  adAccountConfigOf,
  adBlockedReason,
  adFormIssues,
  tokenActionFailure,
  watchedBy,
  winlogIncidentWords,
  winlogOffered,
  type AdForm,
} from "./directory.js";

const win = (detail: Record<string, unknown>): Incident =>
  ({
    id: "i",
    tokenId: "abcdefabcdef",
    severity: "high",
    acknowledged: false,
    event: { kind: "agent", sourceIp: "198.51.100.7", detail: { sensor: "winlog", ...detail } },
    seenAt: "2026-01-01T00:00:00Z",
    receivedAt: "2026-01-01T00:00:00Z",
  }) as unknown as Incident;

describe("winlog incident words", () => {
  it("has words for every name of the shared list, and for no other", () => {
    expect([...WINLOG_EVENT_NAMES].sort()).toEqual([...WINLOG_EVENTS].sort());
    for (const event of WINLOG_EVENTS) {
      const s = incidentSummary(win({ event, account: "svc-sql", count: 3 }));
      expect(s.label.length, event).toBeGreaterThan(10);
      expect(s.label.toLowerCase(), event).not.toContain("critical");
      expect(s.label, event).not.toMatch(/^winlog: winlog/);
    }
  });

  it("says the AS-REP roast, the service ticket and the NTLM failure in the plan's words", () => {
    expect(incidentSummary(win({ event: "asrep_roast", account: "svc-a" })).label).toBe(
      "AS-REP roast: a ticket was requested for svc-a without pre-authentication",
    );
    expect(incidentSummary(win({ event: "service_ticket_requested", account: "svc-sql", requester: "alice@EXAMPLE.TEST", weak_etype: true })).label).toBe(
      "Service ticket requested for svc-sql by alice@EXAMPLE.TEST (RC4 or DES: a sign of Kerberoasting)",
    );
    expect(incidentSummary(win({ event: "service_ticket_requested", account: "svc-sql", requester: "alice@EXAMPLE.TEST", weak_etype: false })).label).toBe(
      "Service ticket requested for svc-sql by alice@EXAMPLE.TEST",
    );
    expect(incidentSummary(win({ event: "ntlm_validation_failed", account: "svc-a", workstation: "WS01" })).label).toBe(
      "NTLM credentials for svc-a were refused, from workstation WS01",
    );
    expect(incidentSummary(win({ event: "ntlm_validation_succeeded", account: "svc-a" })).label).toBe("NTLM credentials for svc-a validated");
    expect(incidentSummary(win({ event: "bookmark_lost" })).label).toBe(
      "The event log position was lost (the stored position could not be used, or the log was cleared): events may have been missed",
    );
  });

  it("clamps a long value, shows what was typed, and ignores a value of the wrong type", () => {
    const long = "x".repeat(5000);
    const s = incidentSummary(win({ event: "logon_failed", account: "svc-a", account_as_typed: long, source_ip: 7, workstation: { a: 1 } }));
    expect(s.label).toBe("Logon as svc-a failed");
    expect(s.detail.length).toBeLessThan(400);
    expect(s.detail).toContain("typed as xxx");
    expect(s.detail).not.toContain("[object");
  });

  it("falls back to the generic words for an unknown event or another sensor", () => {
    expect(winlogIncidentWords({ event: "nope" })).toBeNull();
    expect(incidentSummary(win({ event: "nope" })).label).toBe("winlog: nope");
  });

  it("counts the truncated events", () => {
    expect(winlogIncidentWords({ event: "events_truncated", count: 1 })?.label).toBe(
      "The agent's rate limit was reached: 1 further event naming a watched account was not reported",
    );
    expect(winlogIncidentWords({ event: "events_truncated" })?.label).toBe(
      "The agent's rate limit was reached: further events naming a watched account were not reported",
    );
    expect(winlogIncidentWords({ event: "events_truncated", count: 40, event_ids: [4769, 4625] })?.detail).toBe("event ids 4769, 4625");
  });

  it("names up to five accounts that had events dropped, clamped, and ignores what is not a name", () => {
    const long = "y".repeat(500);
    const d = { event: "events_truncated", count: 40, event_ids: [4769], accounts: ["svc-a", 7, long, "b", "c", "d", "e", "f"] };
    const detail = winlogIncidentWords(d)!.detail;
    expect(detail.startsWith("accounts svc-a, " + "y".repeat(200) + "…, b, c, d · event ids 4769")).toBe(true);
    expect(detail).not.toContain(", e");
    expect(winlogIncidentWords({ event: "events_truncated", count: 2, accounts: "svc-a" })!.detail).toBe("");
  });

  it("says skipped records may have named a watched account", () => {
    expect(winlogIncidentWords({ event: "events_skipped", count: 3 })?.label).toBe(
      "3 event log records could not be read (too large or unreadable) and were skipped: one of them may have named a watched account",
    );
    expect(winlogIncidentWords({ event: "events_skipped", count: 1 })?.label).toBe(
      "1 event log record could not be read (too large or unreadable) and was skipped: it may have named a watched account",
    );
    expect(winlogIncidentWords({ event: "events_skipped" })?.label).toBe(
      "Event log records could not be read (too large or unreadable) and were skipped: one of them may have named a watched account",
    );
  });
});

describe("the ad_account form", () => {
  const base: AdForm = { kind: "kerberoast", sam: "svc-sql", spn: "MSSQLSvc/db1.example.test:1433", dnsHostName: "", description: "" };

  it("sends only the keys of the chosen kind", () => {
    expect(adAccountConfigOf({ ...base, dnsHostName: "x.example.test", description: "" })).toEqual({
      sam_account_name: "svc-sql",
      kind: "kerberoast",
      spn: "MSSQLSvc/db1.example.test:1433",
    });
    expect(adAccountConfigOf({ ...base, kind: "asrep", description: "Old service" })).toEqual({
      sam_account_name: "svc-sql",
      kind: "asrep",
      description: "Old service",
    });
    expect(adAccountConfigOf({ ...base, kind: "computer", dnsHostName: "fs9.example.test" })).toEqual({
      sam_account_name: "svc-sql",
      kind: "computer",
      dns_host_name: "fs9.example.test",
    });
  });

  it("is valid for every kind with its fields, and refuses with the schema's words", () => {
    expect(adFormIssues(base)).toEqual({});
    expect(adFormIssues({ ...base, kind: "asrep", spn: "" })).toEqual({});
    expect(adFormIssues({ ...base, kind: "admin_lookalike", spn: "" })).toEqual({});
    expect(adFormIssues({ ...base, kind: "computer", sam: "fs9", dnsHostName: "fs9.example.test" })).toEqual({});
    expect(AD_KINDS).toHaveLength(4);
    expect(adFormIssues({ ...base, sam: "" }).sam).toBe("enter a name");
    expect(adFormIssues({ ...base, spn: " " }).spn).toBe("enter a service principal name");
    expect(adFormIssues({ ...base, kind: "computer", sam: "fs9", dnsHostName: "" }).dnsHostName).toBe("enter a DNS host name");
    expect(adFormIssues({ ...base, sam: "a'b" }).sam).toBe("not a valid account name");
    expect(adFormIssues({ ...base, spn: "" }).spn).toBeDefined();
    expect(adFormIssues({ ...base, kind: "computer", sam: "abcdefghijklmnop", dnsHostName: "x.example.test" }).sam).toMatch(/at most 15/);
    expect(adFormIssues({ ...base, kind: "asrep", description: "a$(b)`" }).description).toBeDefined();
    expect(adFormIssues({ ...base, kind: "computer", sam: "fs9", dnsHostName: "" }).dnsHostName).toBeDefined();
  });
});

describe("winlog sensor placement", () => {
  it("is offered for a Windows agent only", () => {
    expect(winlogOffered("windows/amd64")).toBe(true);
    expect(winlogOffered("linux/amd64")).toBe(false);
    expect(winlogOffered("darwin/arm64")).toBe(false);
  });

  it("names the agents whose enabled winlog sensor lists the token", () => {
    const agent = (id: string, enabled: boolean, tokens: unknown) => ({ id, sensors: [{ kind: "winlog", enabled, config: { tokens } }] });
    const agents = [agent("a", true, ["t1", "t2"]), agent("b", false, ["t1"]), agent("c", true, ["t3"]), agent("d", true, "t1")];
    expect(watchedBy("t1", agents).map((a) => a.id)).toEqual(["a"]);
    expect(watchedBy("t9", agents)).toEqual([]);
  });
});

describe("a token action's failure", () => {
  it("shows the API's sentence for a delete refused while a winlog sensor lists the token", () => {
    const sentence =
      "this token is listed by the winlog sensor of agent dc01 (agt_1), which still watches its account: " +
      "remove it from the sensor first, then delete it; nothing was deleted (k7m3q9x2a4)";
    expect(tokenActionFailure(new ApiError(409, sentence, "directory_token_watched"))).toBe(sentence);
  });
  it("keeps the cloud words and the API's message for anything else", () => {
    expect(tokenActionFailure(new ApiError(409, "a breadcrumb …", "cloud_token_planted"))).toMatch(/^A breadcrumb that is not retired/);
    expect(tokenActionFailure(new ApiError(404, "token not found", "Not Found"))).toBe("404: token not found");
    expect(tokenActionFailure(new ApiError(409, "", "directory_token_watched"))).toBe("409: ");
  });
});

describe("why Create is not available", () => {
  const base: AdForm = { kind: "kerberoast", sam: "", spn: "", dnsHostName: "", description: "" };
  it("names every field that blocks it, empty ones included, and is null when the form is valid", () => {
    expect(adBlockedReason(base)).toBe("Create is not available yet: account name: enter a name; service principal name: enter a service principal name.");
    expect(adBlockedReason({ ...base, kind: "computer" })).toBe(
      "Create is not available yet: computer name: enter a name; DNS host name: enter a DNS host name.",
    );
    expect(adBlockedReason({ ...base, kind: "asrep", sam: "a'b" })).toBe("Create is not available yet: account name: not a valid account name.");
    expect(adBlockedReason({ ...base, kind: "asrep", sam: "svc-old" })).toBeNull();
  });
});
