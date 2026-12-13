/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import {
  adAccountConfigSchema,
  adDescriptionSchema,
  adDnsHostNameSchema,
  adSamAccountNameSchema,
  adSpnSchema,
  isDirectoryTokenType,
  sensorKindSchema,
  tokenTypeSchema,
  winlogConfigInputSchema,
  winlogConfigStoredSchema,
  WINLOG_EVENT_IDS,
  WINLOG_EVENTS,
  WINLOG_MAX_ACCOUNTS,
} from "./index.js";

describe("adSamAccountNameSchema", () => {
  it("takes ordinary names", () => {
    for (const s of ["svc-sql01", "a", "b.backup_1", "A".repeat(20)]) expect(adSamAccountNameSchema.safeParse(s).success, s).toBe(true);
  });
  it("refuses quotes, spaces, expansions, length and a trailing dot", () => {
    for (const s of ["a'b", "a b", "a$(x)", "a".repeat(21), "", "-a", "a.", "a`b", 'a"b', "a\nb"]) {
      expect(adSamAccountNameSchema.safeParse(s).success, JSON.stringify(s)).toBe(false);
    }
  });
});

describe("adSpnSchema", () => {
  it("takes service/host[:port]", () => {
    for (const s of ["MSSQLSvc/db01.corp.example.test:1433", "HTTP/web01", "cifs/files.example.test"]) expect(adSpnSchema.safeParse(s).success, s).toBe(true);
  });
  it("refuses a space, a quote and other shapes", () => {
    for (const s of ["MSSQLSvc/db 01", "HTTP/a'b", 'HTTP/a"b', "HTTP", "/host", "HTTP/host-", "HTTP/$(x)", "HTTP/a`b"]) {
      expect(adSpnSchema.safeParse(s).success, s).toBe(false);
    }
  });
});

describe("adDescriptionSchema", () => {
  it("takes plain text and the empty string", () => {
    for (const s of ["", "SQL service (legacy), tier 2/3: old-app_1."]) expect(adDescriptionSchema.safeParse(s).success, s).toBe(true);
  });
  it("refuses quotes, a backtick, a dollar sign, a newline and over 200 characters", () => {
    for (const s of ["a'b", 'a"b', "a`b", "a$b", "a\nb", "a\rb", "a".repeat(201)]) expect(adDescriptionSchema.safeParse(s).success, JSON.stringify(s)).toBe(false);
  });
});

describe("adDnsHostNameSchema", () => {
  it("takes a DNS name and refuses anything else", () => {
    expect(adDnsHostNameSchema.safeParse("ws01.corp.example.test").success).toBe(true);
    for (const s of ["a b", "a'b", "a..b", ".a", "a-", `${"a".repeat(64)}.test`, "a$b"]) expect(adDnsHostNameSchema.safeParse(s).success, s).toBe(false);
  });
});

describe("adAccountConfigSchema", () => {
  const spn = "MSSQLSvc/db01.example.test:1433";
  it("takes each kind with the fields it needs", () => {
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "svc-sql", kind: "kerberoast", spn }).success).toBe(true);
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "svc-old", kind: "asrep", description: "legacy" }).success).toBe(true);
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "adm-backup", kind: "admin_lookalike" }).success).toBe(true);
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "FS-OLD01", kind: "computer", dns_host_name: "fs-old01.example.test" }).success).toBe(true);
  });
  it("requires spn for kerberoast and refuses it elsewhere", () => {
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "svc", kind: "kerberoast" }).success).toBe(false);
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "svc", kind: "asrep", spn }).success).toBe(false);
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "svc", kind: "admin_lookalike", spn }).success).toBe(false);
  });
  it("requires dns_host_name for computer and refuses it elsewhere", () => {
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "ws01", kind: "computer" }).success).toBe(false);
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "svc", kind: "asrep", dns_host_name: "a.example.test" }).success).toBe(false);
  });
  it("limits a computer name to 15 characters", () => {
    const dns_host_name = "a.example.test";
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "a".repeat(15), kind: "computer", dns_host_name }).success).toBe(true);
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "a".repeat(16), kind: "computer", dns_host_name }).success).toBe(false);
  });
  it("holds a computer name to letters, digits and inner hyphens with a letter", () => {
    const dns_host_name = "a.example.test";
    for (const n of ["FS-OLD01", "a", "a-1"]) expect(adAccountConfigSchema.safeParse({ sam_account_name: n, kind: "computer", dns_host_name }).success, n).toBe(true);
    for (const n of ["FS.OLD", "12345", "-a", "a-", "a_b"]) expect(adAccountConfigSchema.safeParse({ sam_account_name: n, kind: "computer", dns_host_name }).success, n).toBe(false);
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "a.b_c", kind: "asrep" }).success).toBe(true);
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "12345", kind: "asrep" }).success).toBe(true);
  });
  // A `$` would make a user name look like a computer's (whose `$` the script
  // adds), and in a double-quoted context would start an expansion.
  it("refuses a dollar sign in the name of every kind, as a bare `$` or anywhere in it", () => {
    for (const n of ["svc$", "svc$backup", "$svc", "FS-OLD01$"]) {
      expect(adSamAccountNameSchema.safeParse(n).success, n).toBe(false);
      for (const kind of ["kerberoast", "asrep", "admin_lookalike"] as const) {
        const config = { sam_account_name: n, kind, ...(kind === "kerberoast" ? { spn } : {}) };
        expect(adAccountConfigSchema.safeParse(config).success, `${kind} ${n}`).toBe(false);
      }
      expect(adAccountConfigSchema.safeParse({ sam_account_name: n, kind: "computer", dns_host_name: "a.example.test" }).success, n).toBe(false);
    }
  });
  it("refuses an unknown field and an unknown kind", () => {
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "svc", kind: "asrep", extra: 1 }).success).toBe(false);
    expect(adAccountConfigSchema.safeParse({ sam_account_name: "svc", kind: "other" }).success).toBe(false);
  });
});

describe("winlog shapes", () => {
  it("lists the event ids and the account cap", () => {
    expect(WINLOG_EVENT_IDS).toEqual([4768, 4769, 4771, 4625, 4624, 4776]);
    expect(WINLOG_MAX_ACCOUNTS).toBe(64);
  });
  it("names every event the sensor reports, the NTLM validations last", () => {
    expect(WINLOG_EVENTS).toEqual([
      "asrep_roast",
      "tgt_requested",
      "tgt_request_failed",
      "service_ticket_requested",
      "preauth_failed",
      "logon_failed",
      "logon_succeeded",
      "events_truncated",
      "events_skipped",
      "bookmark_lost",
      "ntlm_validation_succeeded",
      "ntlm_validation_failed",
    ]);
  });
  it("takes 1 to 64 token ids as input and refuses the rest", () => {
    expect(winlogConfigInputSchema.safeParse({ tokens: ["abc23"] }).success).toBe(true);
    expect(winlogConfigInputSchema.safeParse({ tokens: [] }).success).toBe(false);
    expect(winlogConfigInputSchema.safeParse({ tokens: ["ABC"] }).success).toBe(false);
    expect(winlogConfigInputSchema.safeParse({ tokens: Array.from({ length: 65 }, () => "abc23") }).success).toBe(false);
  });
  it("stored form carries the accounts", () => {
    const ok = { tokens: ["abc23"], accounts: [{ token_id: "abc23", sam: "svc", kind: "asrep" }] };
    expect(winlogConfigStoredSchema.safeParse(ok).success).toBe(true);
    expect(winlogConfigStoredSchema.safeParse({ tokens: ["abc23"] }).success).toBe(false);
  });
});

describe("registration in the shared lists", () => {
  it("puts ad_account before honeypot and winlog last", () => {
    const o = tokenTypeSchema.options;
    expect(o.indexOf("ad_account")).toBe(o.indexOf("honeypot") - 1);
    expect(sensorKindSchema.options.at(-1)).toBe("winlog");
    expect(isDirectoryTokenType("ad_account")).toBe(true);
    expect(isDirectoryTokenType("honeypot")).toBe(false);
  });
});
