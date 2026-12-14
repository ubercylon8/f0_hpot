// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// The console's first label tests: the cloud decoy outcomes (key_used,
// probe) and the bait file whose metadata changed.

import { describe, expect, it, vi } from "vitest";
import type { Incident } from "../api.js";
import { CLOUD_BODY_WORDS, CLOUD_KEY_MATCH_WORDS, CLOUD_SECRET_WORDS } from "./cloud.js";
import {
  alertStatusLines,
  capturedEntryState,
  capturedLine,
  incidentPageQuery,
  incidentSummary,
  readIncidentPages,
  appendIncidentPage,
  mergeFirstIncidentPage,
  readFirstIncidentPage,
  revealableEntries,
} from "./incident.js";

const at = "2026-12-12T10:00:00.000Z";

function incident(tokenType: string, event: Incident["event"], sourceIp: string | null = null): Incident {
  return {
    id: "inc_abc123",
    tokenId: "abcdefabcdef",
    tokenType,
    severity: "critical",
    acknowledged: false,
    event,
    seenAt: at,
    receivedAt: at,
    sourceIp,
  };
}

/** The gateway's event on the AWS path, as the API stores a verified one (cloud/ingest.ts). */
function awsKeyUsed(fields: Record<string, unknown>, extra: Record<string, unknown> = {}, sourceIp?: string): Incident["event"] {
  return {
    kind: "http",
    ...(sourceIp !== undefined ? { sourceIp } : {}),
    http: { method: "POST", host: "ingest.example.com", path: "/abcdefabcdef/aws" },
    detail: {
      event: "key_used",
      secret: "matched",
      cloud: { provider: "aws", body: "read", aws: fields, keyMatches: true, forwarder: "192.0.2.1", ...extra },
    },
  };
}

const CALL = {
  eventName: "GetCallerIdentity",
  eventSource: "sts.amazonaws.com",
  awsRegion: "us-east-1",
  sourceIPAddress: "203.0.113.10",
  accessKeyId: "AKIAIOSFODNN7EXAMPLE",
  errorCode: "AccessDenied",
  userAgent: "aws-cli/2.15.0",
};

describe("key_used", () => {
  it("an AWS key used names the call, the service and the region, with the source the event stated", () => {
    const s = incidentSummary(incident("aws_keys", awsKeyUsed(CALL, {}, "203.0.113.10"), "203.0.113.10"));
    expect(s.label).toBe("AWS key used: GetCallerIdentity on sts.amazonaws.com in us-east-1");
    expect(s.sourceIp).toBe("203.0.113.10");
    expect(s.detail).toContain(CLOUD_SECRET_WORDS.matched);
    expect(s.detail).toContain(CLOUD_KEY_MATCH_WORDS.true);
    expect(s.detail).toContain("error code AccessDenied");
    expect(s.detail).toContain("forwarded by 192.0.2.1");
    // Presented with the token's ingest secret: stated as the event says it, not "claimed".
    expect(s.detail).not.toMatch(/claim/);
  });

  it("a key_used whose event stated no usable source reads source not stated, never a hint from the detail", () => {
    const event = awsKeyUsed(CALL);
    (event.detail as Record<string, unknown>)["source_ip"] = "198.51.100.66";
    const s = incidentSummary(incident("aws_keys", event, null));
    expect(s.sourceIp).toBe("source not stated");
  });

  it("another key id is said as made with another key id, never as not our key", () => {
    const s = incidentSummary(incident("aws_keys", awsKeyUsed({ ...CALL, accessKeyId: "ASIAIOSFODNN7EXAMPLE" }, { keyMatches: false })));
    expect(s.detail).toContain(
      "made as the decoy's identity with another key id (for example a temporary one from sts:GetSessionToken)",
    );
    expect(s.detail).not.toMatch(/not (our|the decoy's|this) key/i);
  });

  it("an unread body says so, and a missing key reads as not stated", () => {
    const event: Incident["event"] = {
      kind: "http",
      http: { method: "POST", host: "ingest.example.com", path: "/abcdefabcdef/aws" },
      detail: { event: "key_used", secret: "matched", cloud: { provider: "aws", body: "too_large", keyMatches: null, forwarder: "192.0.2.1" } },
    };
    const s = incidentSummary(incident("aws_keys", event));
    expect(s.label).toBe("AWS key used");
    expect(s.detail).toContain(CLOUD_BODY_WORDS.too_large);
    expect(s.detail).toContain("the event did not state a key");
    expect(s.sourceIp).toBe("source not stated");
  });

  it("an Azure sign-in names the resource", () => {
    const event: Incident["event"] = {
      kind: "http",
      sourceIp: "198.51.100.7",
      http: { method: "POST", host: "ingest.example.com", path: "/abcdefabcdef/azure" },
      detail: {
        event: "key_used",
        secret: "matched",
        cloud: {
          provider: "azure",
          body: "read",
          azure: { appId: "11111111-1111-4111-8111-111111111111", ipAddress: "198.51.100.7", resultType: "0", resourceDisplayName: "Microsoft Graph" },
          keyMatches: true,
          forwarder: "192.0.2.1",
        },
      },
    };
    const s = incidentSummary(incident("azure_config", event, "198.51.100.7"));
    expect(s.label).toBe("Azure sign-in by the decoy app to Microsoft Graph");
    expect(s.detail).toContain("result code 0");
    expect(s.sourceIp).toBe("198.51.100.7");
    // Another key id on Azure: the API's words, no STS example.
    const other = { ...event, detail: { ...event.detail, cloud: { ...(event.detail?.["cloud"] as object), keyMatches: false } } };
    const o = incidentSummary(incident("azure_config", other, "198.51.100.7"));
    expect(o.detail).toContain("made as the decoy's identity with another key id (for example a temporary one)");
    expect(o.detail).not.toContain("sts:");
  });

  it("is said only for a cloud token: an agent or a console key that stores key_used elsewhere does not read as a used key", () => {
    const claimed = { event: "key_used", secret: "matched", cloud: { provider: "aws", body: "read", aws: CALL, keyMatches: true } };
    // An agent's event on a token of another type.
    const agent = incidentSummary(
      incident("honeypot", { kind: "agent", sourceIp: "198.51.100.9", detail: { sensor: "ssh", ...claimed } }),
    );
    expect(agent.label).not.toMatch(/AWS|Azure|key used|sign-in/i);
    // A console key's HTTP event on a web bug.
    const web = incidentSummary(
      incident("web_bug", { kind: "http", sourceIp: "198.51.100.9", http: { method: "GET", host: "x.example.com", path: "/p" }, detail: claimed }),
    );
    expect(web.label).toBe("GET x.example.com/p");
    // An agent's event on a cloud token (the API records it as a probe, not_checked): still the agent's.
    const onCloud = incidentSummary(
      incident("aws_keys", { kind: "agent", sourceIp: "198.51.100.9", detail: { sensor: "planted_credential", ...claimed } }),
    );
    expect(onCloud.label).not.toMatch(/AWS key used/);
    // An outcome of key_used without the matched verdict is no proven use.
    const unproven = { ...awsKeyUsed(CALL), detail: { ...claimed, secret: "wrong" } };
    expect(incidentSummary(incident("aws_keys", unproven)).label).toBe("Probe of the AWS decoy URL");
  });
});

describe("probe", () => {
  it("a probe's fields are what the request claims, never established", () => {
    const event: Incident["event"] = {
      kind: "http",
      sourceIp: "198.51.100.9",
      http: { method: "POST", host: "ingest.example.com", path: "/abcdefabcdef/aws" },
      detail: { event: "probe", secret: "absent", cloud: { provider: "aws", body: "read", aws: CALL } },
    };
    const s = incidentSummary(incident("aws_keys", event, "198.51.100.9"));
    expect(s.label).toBe("Probe of the AWS decoy URL");
    expect(s.sourceIp).toBe("198.51.100.9");
    expect(s.detail).toContain(CLOUD_SECRET_WORDS.absent);
    expect(s.detail).toContain(
      'the request claims: "GetCallerIdentity" on "sts.amazonaws.com" in "us-east-1", from "203.0.113.10", key "AKIAIOSFODNN7EXAMPLE", error code "AccessDenied"',
    );
    // Every field it shows is inside the claim, quoted.
    const claim = s.detail.slice(s.detail.indexOf("the request claims"));
    for (const v of Object.values(CALL).filter((v) => v !== CALL.userAgent)) {
      expect(s.detail.indexOf(v), v).toBeGreaterThanOrEqual(s.detail.indexOf("the request claims"));
      expect(claim).toContain(JSON.stringify(v));
    }
    expect(s.label).not.toMatch(/used|sign-in/);
  });

  it("an Azure probe, a wrong secret and a console key's are each a probe, said in their words", () => {
    const azure: Incident["event"] = {
      kind: "http",
      sourceIp: "198.51.100.9",
      http: { method: "POST", host: "ingest.example.com", path: "/abcdefabcdef/azure" },
      detail: {
        event: "probe",
        secret: "wrong",
        cloud: { provider: "azure", body: "read", azure: { appId: "app-claimed", ipAddress: "203.0.113.5", resourceDisplayName: "Claimed Resource", resultType: "0" } },
      },
    };
    const s = incidentSummary(incident("azure_config", azure, "198.51.100.9"));
    expect(s.label).toBe("Probe of the Azure decoy URL");
    expect(s.detail).toContain(CLOUD_SECRET_WORDS.wrong);
    expect(s.detail).toContain('the request claims: a sign-in by app "app-claimed" to "Claimed Resource", from "203.0.113.5", result code "0"');
    const consoleKey = { ...azure, detail: { event: "probe", secret: "not_checked", cloud: { provider: "azure", body: "none" } } };
    const c = incidentSummary(incident("azure_config", consoleKey));
    expect(c.detail).toContain(CLOUD_SECRET_WORDS.not_checked);
    expect(c.detail).toContain("the request had no body");
    expect(c.detail).not.toMatch(/claims/);
  });

  it("a claimed value cannot imitate the facts beside it: each is quoted, separators and quotes included", () => {
    const forged = `GetCallerIdentity · ${CLOUD_SECRET_WORDS.matched} · "x`;
    const event: Incident["event"] = {
      kind: "http",
      sourceIp: "198.51.100.9",
      http: { method: "POST", host: "ingest.example.com", path: "/abcdefabcdef/aws" },
      detail: { event: "probe", secret: "absent", cloud: { provider: "aws", body: "read", aws: { eventName: forged } } },
    };
    const s = incidentSummary(incident("aws_keys", event, "198.51.100.9"));
    expect(s.detail).toContain(`the request claims: ${JSON.stringify(forged)} on a service not stated in a region not stated`);
    // Split on the separator, no fact outside the quotes says the secret matched.
    const outside = s.detail.replace(JSON.stringify(forged), "");
    expect(outside).not.toContain(CLOUD_SECRET_WORDS.matched);
    // A key_used's user agent is the key holder's own text: quoted too.
    const used = incidentSummary(incident("aws_keys", awsKeyUsed({ ...CALL, userAgent: `aws-cli · ${CLOUD_KEY_MATCH_WORDS.false}` })));
    expect(used.detail).toContain(`user agent ${JSON.stringify(`aws-cli · ${CLOUD_KEY_MATCH_WORDS.false}`)}`);
  });

  it("a cloud block of the other provider, or one that does not parse, gives no fields", () => {
    const other: Incident["event"] = {
      kind: "http",
      sourceIp: "198.51.100.9",
      http: { method: "POST", host: "ingest.example.com", path: "/abcdefabcdef/aws" },
      detail: { event: "probe", secret: "absent", cloud: { provider: "azure", body: "read", azure: { appId: "x" } } },
    };
    expect(incidentSummary(incident("aws_keys", other)).detail).not.toMatch(/claims/);
    const broken = { ...other, detail: { event: "probe", secret: "absent", cloud: "text" } };
    expect(incidentSummary(incident("aws_keys", broken)).label).toBe("Probe of the AWS decoy URL");
  });
});

describe("bait_file_metadata_changed", () => {
  it("says the metadata changed and the content did not, by label, else by path", () => {
    const event = (d: Record<string, unknown>): Incident["event"] => ({ kind: "agent", sourceIp: "", detail: { sensor: "file_watch", event: "bait_file_metadata_changed", ...d } });
    expect(incidentSummary(incident("honeypot", event({ label: "payroll", path: "/srv/payroll.xlsx" }))).label).toBe(
      "file_watch: payroll metadata changed (content unchanged)",
    );
    expect(incidentSummary(incident("honeypot", event({ path: "/srv/payroll.xlsx" }))).label).toBe(
      "file_watch: /srv/payroll.xlsx metadata changed (content unchanged)",
    );
  });
});

describe("a captured value the agent lost", () => {
  const ssh = (captured: unknown[], d: Record<string, unknown> = {}): Incident["event"] => ({
    kind: "agent",
    sourceIp: "",
    detail: { sensor: "ssh", event: "credential_attempt", user: "root", ...d },
    captured,
  });
  it("reads not received, with no length and no word of a value held", () => {
    const lost = { name: "password", length: 11, lost: true };
    expect(capturedLine(lost)).toBe("password: not received (the agent restarted or could not hold it)");
    expect(incidentSummary(incident("honeypot", ssh([lost]))).label).toBe(
      'ssh: credential attempt user="root" · password: not received (the agent restarted or could not hold it)',
    );
    expect(capturedLine({ name: "password", length: 11 })).toBe("password captured (11 characters)");
  });
  it("has no value slot and is never revealed, whatever else it is marked", () => {
    const lost = { name: "password", length: 11, lost: true };
    const live = { name: "hashcat", length: 40 };
    const expired = { name: "other", length: 3, expired: true };
    expect(capturedEntryState(lost)).toBe("lost");
    expect(capturedEntryState({ ...lost, expired: true })).toBe("lost");
    expect(capturedEntryState(lost, new Set(["password"]))).toBe("lost");
    expect(capturedEntryState(live)).toBe("revealable");
    expect(capturedEntryState({ ...live, lost: false })).toBe("revealable");
    expect(capturedEntryState(expired)).toBe("expired");
    expect(capturedEntryState(live, new Set(["hashcat"]))).toBe("expired");
    expect(revealableEntries([lost, live, expired])).toEqual([live]);
    expect(revealableEntries([lost])).toEqual([]);
    expect(revealableEntries([lost, live], new Set(["hashcat"]))).toEqual([]);
  });
  it("a masked shell command whose password was lost does not say the vault holds it", () => {
    const event: Incident["event"] = {
      kind: "agent",
      sourceIp: "",
      detail: { sensor: "ssh", event: "command", command: "mysql -p***", masked: true },
      captured: [{ name: "password", length: 6, lost: true }],
    };
    const { detail } = incidentSummary(incident("honeypot", event));
    expect(detail).toContain("part of it is masked; password: not received (the agent restarted or could not hold it)");
    expect(detail).not.toContain("held in the vault");
  });
});

describe("alertStatusLines", () => {
  it("tells a throttled, a suppressed and an unalerted incident apart", () => {
    expect(alertStatusLines({ throttled: true, suppression: null }, 0)).toEqual([
      "held back by the throttle on throttled channels · counted in a digest",
    ]);
    expect(alertStatusLines({ throttled: false, suppression: { id: "sup_1", reason: "weekly scan" } }, 0)).toEqual([
      "held back by suppression: weekly scan",
    ]);
    expect(alertStatusLines({ throttled: false, suppression: null }, 0)).toEqual([
      "no alert on record: no channel took it, or its delivery records were swept",
    ]);
    // An incident from before either field: no alert on record.
    expect(alertStatusLines({}, 0)).toEqual([
      "no alert on record: no channel took it, or its delivery records were swept",
    ]);
    // Its alerts are listed: nothing more to say, unless the throttle held some back.
    expect(alertStatusLines({ throttled: false, suppression: null }, 2)).toEqual([]);
    expect(alertStatusLines({ throttled: true, suppression: null }, 1)).toEqual([
      "held back by the throttle on throttled channels · counted in a digest",
    ]);
  });
});

describe("the incident list, read a page at a time by its cursor", () => {
  const filters = { severity: "high", type: "all", acked: "false", sourceIp: "", q: "needle" };

  it("asks for a page under the filters as the API names them ('all' and empty left out), and the cursor once there is one", () => {
    expect(incidentPageQuery(filters, 100, null)).toEqual({ paged: "true", limit: "100", severity: "high", acknowledged: "false", q: "needle" });
    expect(incidentPageQuery({ severity: "all", type: "dns", acked: "all", sourceIp: "203.0.113.7", q: "" }, 50, "abc")).toEqual({
      paged: "true",
      limit: "50",
      type: "dns",
      source_ip: "203.0.113.7",
      cursor: "abc",
    });
  });

  /** 250 incidents served as the API does: `limit` after the cursor, no cursor on the last page. */
  function server(n = 250) {
    const rows = Array.from({ length: n }, (_, i) => ({ id: `inc_${i}` }) as unknown as Incident);
    return vi.fn(async (query: Record<string, string>) => {
      const from = query.cursor === undefined ? 0 : Number(query.cursor);
      const limit = Number(query.limit);
      const incidents = rows.slice(from, from + limit);
      return from + limit < rows.length ? { incidents, nextCursor: String(from + limit) } : { incidents, nextCursor: null };
    });
  }

  it("reads again from the start as far as was shown, with the same filters on every page, and goes on from the last cursor", async () => {
    const fetchPage = server();
    const r = await readIncidentPages(fetchPage, filters, 230, 100);
    expect(fetchPage.mock.calls.map(([q]) => [q.limit, q.cursor, q.severity, q.q, q.paged])).toEqual([
      ["100", undefined, "high", "needle", "true"],
      ["100", "100", "high", "needle", "true"],
      ["30", "200", "high", "needle", "true"],
    ]);
    expect(r.incidents).toHaveLength(230);
    expect(r.nextCursor).toBe("230");
    const more = await readIncidentPages(fetchPage, filters, 600);
    // At most INCIDENT_PAGE_MAX a page, and the list's end stops it early.
    expect(fetchPage.mock.calls.slice(3).map(([q]) => [q.limit, q.cursor])).toEqual([["500", undefined]]);
    expect(more.incidents.map((i) => i.id)).toEqual(Array.from({ length: 250 }, (_, i) => `inc_${i}`));
    expect(more.nextCursor).toBeNull();
  });
});

describe("the list's refresh and its load more", () => {
  /** Incident `n`: the higher, the newer (seenAt), newest first in a list. */
  const inc = (n: number, acknowledged = false) =>
    ({ id: `inc_${String(n).padStart(4, "0")}`, seenAt: new Date(Date.UTC(2026, 0, 1) + n * 1000).toISOString(), acknowledged }) as unknown as Incident;
  const range = (hi: number, lo: number) => Array.from({ length: hi - lo + 1 }, (_, i) => inc(hi - i));
  const ids = (p: { incidents: Incident[] }) => p.incidents.map((i) => i.id);

  it("a load more answered during a refresh is not lost, in either order", () => {
    // Shown: 300..201, cursor after 201. A refresh reads the first page
    // again (two new incidents on top), a load more reads 200..101.
    const shown = { incidents: range(300, 201), nextCursor: "c201" };
    const first = { incidents: range(302, 203), nextCursor: "c203" };
    const more = { incidents: range(200, 101), nextCursor: "c101" };
    const want = range(302, 101).map((i) => i.id);
    const refreshThenMore = appendIncidentPage(mergeFirstIncidentPage(shown, first), more, "c201");
    const moreThenRefresh = mergeFirstIncidentPage(appendIncidentPage(shown, more, "c201"), first);
    for (const r of [refreshThenMore, moreThenRefresh]) {
      expect(ids(r)).toEqual(want);
      expect(r.nextCursor).toBe("c101");
    }
  });

  it("a refresh replaces the rows its page covers and keeps the older ones shown", () => {
    const shown = { incidents: range(300, 101), nextCursor: "c101" };
    // 299 was acknowledged meanwhile; the refreshed page says so.
    const first = { incidents: range(300, 201).map((i) => (i.id === "inc_0299" ? inc(299, true) : i)), nextCursor: "c201" };
    const r = mergeFirstIncidentPage(shown, first);
    expect(ids(r)).toEqual(range(300, 101).map((i) => i.id));
    expect(r.incidents[1]?.acknowledged).toBe(true);
    expect(r.nextCursor).toBe("c101");
    // A first page that is the whole list leaves nothing after it.
    expect(mergeFirstIncidentPage(shown, { incidents: range(300, 290), nextCursor: null })).toEqual({ incidents: range(300, 290), nextCursor: null });
  });

  it("a load more whose rows are already shown changes nothing", () => {
    const shown = { incidents: range(300, 101), nextCursor: "c101" };
    expect(appendIncidentPage(shown, { incidents: range(200, 101), nextCursor: "c101" }, "c101")).toBe(shown);
  });

  /** The API's pages over incidents `newest`..1: 100 after cursor `cN` (after incident N), newest first. */
  const server = (newest: number) => (cursor: string | null) => {
    const from = cursor === null ? newest : Number(cursor.slice(1)) - 1;
    const lo = Math.max(1, from - 99);
    return { incidents: range(from, lo), nextCursor: lo > 1 ? `c${lo}` : null };
  };
  /** What the list shows once "load more" is clicked until there is no more. */
  const loadAll = (list: { incidents: Incident[]; nextCursor: string | null }, page: (c: string | null) => { incidents: Incident[]; nextCursor: string | null }) => {
    let l = list;
    for (let i = 0; i < 100 && l.nextCursor !== null; i++) l = appendIncidentPage(l, page(l.nextCursor), l.nextCursor);
    return ids(l);
  };

  it("more than a page arriving between two refreshes leaves no gap: the list starts again from the refreshed page", () => {
    // Shown: 300..201 (cursor after 201); 150 incidents arrive before the
    // next refresh, whose page is 450..351 and does not reach 300.
    const shown = server(300)(null);
    const now = server(450);
    const r = mergeFirstIncidentPage(shown, now(null));
    expect(ids(r)).toEqual(range(450, 351).map((i) => i.id));
    expect(r.nextCursor).toBe("c351");
    expect(loadAll(r, now)).toEqual(range(450, 1).map((i) => i.id));
  });

  it("more than a page arriving with a load more in flight leaves no gap, in either order", () => {
    const shown = server(300)(null);
    const more = server(300)("c201"); // 200..101, sent from the cursor after 201
    const now = server(450);
    const first = now(null);
    // The refresh's answer, then the load more's (from a cursor the list no longer has: dropped).
    const refreshThenMore = appendIncidentPage(mergeFirstIncidentPage(shown, first), more, "c201");
    // The load more's answer, then the refresh's.
    const moreThenRefresh = mergeFirstIncidentPage(appendIncidentPage(shown, more, "c201"), first);
    for (const r of [refreshThenMore, moreThenRefresh]) {
      expect(ids(r)).toEqual(range(450, 351).map((i) => i.id));
      expect(loadAll(r, now)).toEqual(range(450, 1).map((i) => i.id));
    }
  });

  it("a load more answered after another one already went on from the same cursor changes nothing", () => {
    const shown = server(300)(null);
    const once = appendIncidentPage(shown, server(300)("c201"), "c201");
    expect(appendIncidentPage(once, server(300)("c201"), "c201")).toBe(once);
  });

  it("the refresh reads one page, however many are shown", async () => {
    const fetchPage = vi.fn(async (_q: Record<string, string>) => ({ incidents: range(300, 201), nextCursor: "c201" }));
    const filters = { severity: "all", type: "all", acked: "all", sourceIp: "", q: "" };
    await readFirstIncidentPage(fetchPage, filters, 100);
    expect(fetchPage.mock.calls.map(([q]) => q)).toEqual([{ paged: "true", limit: "100" }]);
  });
});
