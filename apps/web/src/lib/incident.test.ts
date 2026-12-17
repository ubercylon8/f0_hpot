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
  refreshIncidentList,
  appendIncidentPage,
  REFRESH_STEPS_MAX,
  revealableEntries,
  type IncidentList,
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

  /** Incident `n`: the higher, the newer (seenAt), newest first in a list. */
  const inc = (n: number, acknowledged = false) =>
    ({ id: `inc_${String(n).padStart(4, "0")}`, seenAt: new Date(Date.UTC(2026, 0, 1) + n * 1000).toISOString(), acknowledged }) as unknown as Incident;
  const range = (hi: number, lo: number) => Array.from({ length: hi - lo + 1 }, (_, i) => inc(hi - i));
  const ids = (p: { incidents: Incident[] }) => p.incidents.map((i) => i.id);
  const none = { severity: "all", type: "all", acked: "all", sourceIp: "", q: "" };

  /**
   * The API over incidents `newest`..1 (newest first): `limit` after the
   * cursor `cN` (after incident N); `acked` are acknowledged. With `scan`, a
   * search: each request reads at most `scan` incidents and keeps those
   * `match` takes, naming the cursor after the last one it read.
   */
  function api(newest: number, opts: { acked?: Set<number>; scan?: number; match?: (n: number) => boolean } = {}) {
    return vi.fn(async (query: Record<string, string>) => {
      const from = query.cursor === undefined ? newest : Number(query.cursor.slice(1)) - 1;
      const limit = Number(query.limit);
      const rows: Incident[] = [];
      let n = from;
      for (; n >= 1 && rows.length < limit && (opts.scan === undefined || from - n < opts.scan); n--) {
        if (opts.match === undefined || opts.match(n)) rows.push(inc(n, opts.acked?.has(n) ?? false));
      }
      const lastRead = n + 1;
      return { incidents: rows, nextCursor: n >= 1 ? `c${lastRead}` : null };
    });
  }

  it("reads the first page alone, then the span shown on every refresh: a row past the first 100 acknowledged elsewhere shows so", async () => {
    let fetchPage = api(300);
    const first = await refreshIncidentList(fetchPage, filters, null, 100);
    expect(fetchPage.mock.calls.map(([q]) => [q.limit, q.cursor, q.severity, q.q, q.paged])).toEqual([["100", undefined, "high", "needle", "true"]]);
    expect(ids(first)).toEqual(ids({ incidents: range(300, 201) }));
    // Load more twice: 300 shown.
    let list: IncidentList = first;
    for (const from of ["c201", "c101"]) list = appendIncidentPage(list, await fetchPage({ ...filters, limit: "100", cursor: from }), from, 100);
    expect(list.incidents).toHaveLength(300);
    expect(list.steps).toBe(3);
    // 150 was acknowledged in another console: one refresh, one request, every row read again.
    fetchPage = api(300, { acked: new Set([150]) });
    const refreshed = await refreshIncidentList(fetchPage, none, list, 100);
    expect(fetchPage.mock.calls.map(([q]) => [q.limit, q.cursor])).toEqual([["300", undefined]]);
    expect(refreshed.incidents.find((i) => i.id === "inc_0150")?.acknowledged).toBe(true);
    expect(ids(refreshed)).toEqual(ids(list));
    expect(refreshed.nextCursor).toBeNull();
  });

  it("cuts a list of more than 500 back to 500 on refresh, its cursor going on from there", async () => {
    const fetchPage = api(800);
    const shown: IncidentList = { incidents: range(800, 101), nextCursor: "c101", steps: 7, searchStopped: false };
    const r = await refreshIncidentList(fetchPage, none, shown, 100);
    expect(fetchPage.mock.calls.map(([q]) => q.limit)).toEqual(["500"]);
    expect(ids(r)).toEqual(ids({ incidents: range(800, 301) }));
    expect(r.nextCursor).toBe("c301");
    // And load more reaches the rest again.
    const more = appendIncidentPage(r, await fetchPage({ limit: "100", cursor: "c301" }), "c301", 100);
    expect(ids(more).at(-1)).toBe("inc_0201");
  });

  it("new incidents on top: the refreshed span is the newest rows shown, no gap below it", async () => {
    const shown: IncidentList = { incidents: range(300, 101), nextCursor: "c101", steps: 2, searchStopped: false };
    const r = await refreshIncidentList(api(450), none, shown, 100);
    expect(ids(r)).toEqual(ids({ incidents: range(450, 251) }));
    expect(r.nextCursor).toBe("c251");
  });

  it("a search's page that read its budget with no match still goes on; load more continues the search", async () => {
    // Matches every 70th incident: a request reads 50 incidents at most.
    const fetchPage = api(300, { scan: 50, match: (n) => n % 70 === 0 });
    const searching = { ...none, q: "needle" };
    const first = await refreshIncidentList(fetchPage, searching, null, 100);
    expect(first).toEqual({ incidents: [inc(280)], nextCursor: "c251", steps: 1, searchStopped: true });
    let list = first;
    for (let k = 0; k < 10 && list.nextCursor !== null; k++) {
      const from = list.nextCursor;
      list = appendIncidentPage(list, await fetchPage({ ...searching, limit: "100", cursor: from }), from, 100);
    }
    expect(ids(list)).toEqual(["inc_0280", "inc_0210", "inc_0140", "inc_0070"]);
    expect(list.nextCursor).toBeNull();
    expect(list.searchStopped).toBe(false);
    // A refresh follows the search as far as the requests that built it, at most REFRESH_STEPS_MAX.
    fetchPage.mockClear();
    const refreshed = await refreshIncidentList(fetchPage, searching, list, 100);
    expect(fetchPage.mock.calls).toHaveLength(Math.min(list.steps, REFRESH_STEPS_MAX));
    expect(ids(refreshed)).toEqual(["inc_0280", "inc_0210", "inc_0140", "inc_0070"]);
  });

  it("a search deeper than the refresh may follow keeps what it found, and its cursor, through a refresh", async () => {
    // 1,000 incidents, a request reads 50: matches every 70th.
    const match = (n: number) => n % 70 === 0;
    const searching = { ...none, q: "needle" };
    let fetchPage = api(1000, { scan: 50, match });
    let list = await refreshIncidentList(fetchPage, searching, null, 100);
    for (let k = 0; k < 12; k++) {
      const from = list.nextCursor as string;
      list = appendIncidentPage(list, await fetchPage({ ...searching, limit: "100", cursor: from }), from, 100);
    }
    expect(list.steps).toBe(13);
    expect(list.nextCursor).toBe("c351");
    const deep = ids(list);
    expect(deep).toEqual(["inc_0980", "inc_0910", "inc_0840", "inc_0770", "inc_0700", "inc_0630", "inc_0560", "inc_0490", "inc_0420"]);
    // Then: a new match on top (1,050), and 910 acknowledged elsewhere.
    fetchPage = api(1050, { scan: 50, match, acked: new Set([910]) });
    const refreshed = await refreshIncidentList(fetchPage, searching, list, 100);
    expect(fetchPage.mock.calls).toHaveLength(REFRESH_STEPS_MAX);
    expect(ids(refreshed)).toEqual(["inc_1050", ...deep]);
    expect(refreshed.incidents.find((i) => i.id === "inc_0910")?.acknowledged).toBe(true);
    expect(refreshed.nextCursor).toBe("c351");
    expect(refreshed.steps).toBe(list.steps);
    expect(refreshed.searchStopped).toBe(list.searchStopped);
  });
});

describe("the list's refresh and its load more", () => {
  /** Incident `n`: the higher, the newer (seenAt), newest first in a list. */
  const inc = (n: number) => ({ id: `inc_${String(n).padStart(4, "0")}`, seenAt: new Date(Date.UTC(2026, 0, 1) + n * 1000).toISOString() }) as unknown as Incident;
  const range = (hi: number, lo: number) => Array.from({ length: hi - lo + 1 }, (_, i) => inc(hi - i));
  const ids = (p: { incidents: Incident[] }) => p.incidents.map((i) => i.id);
  const list = (incidents: Incident[], nextCursor: string | null): IncidentList => ({ incidents, nextCursor, steps: 1, searchStopped: false });

  it("a load more whose rows are already shown changes nothing", () => {
    const shown = list(range(300, 101), "c101");
    expect(appendIncidentPage(shown, { incidents: range(200, 101), nextCursor: "c101" }, "c101", 100)).toBe(shown);
  });

  it("a load more sent from a cursor the list no longer has is dropped: no hole", () => {
    // A refresh moved the list on (new rows on top) while the load more was in flight.
    const refreshed = list(range(450, 351), "c351");
    expect(appendIncidentPage(refreshed, { incidents: range(200, 101), nextCursor: "c101" }, "c201", 100)).toBe(refreshed);
  });

  it("a load more answered after another one already went on from the same cursor changes nothing", () => {
    const shown = list(range(300, 201), "c201");
    const once = appendIncidentPage(shown, { incidents: range(200, 101), nextCursor: "c101" }, "c201", 100);
    expect(ids(once)).toEqual(ids({ incidents: range(300, 101) }));
    expect(once.steps).toBe(2);
    expect(appendIncidentPage(once, { incidents: range(200, 101), nextCursor: "c101" }, "c201", 100)).toBe(once);
  });
});

it("distinguishes MCP startup from a simulated call and a synthetic marker match", () => {
  const label = (type: string, event: string) => incidentSummary(incident(type, {
    kind: "http", detail: { event },
  } as Incident["event"])).label;
  expect(label("mcp_config", "initialize")).toBe("MCP initialization requested");
  expect(label("mcp_config", "tool_call")).toBe("MCP inventory tool call requested");
  expect(label("api_bearer", "marker_matched")).toBe("Synthetic API marker matched");
  expect(label("web_bug", "tool_call")).not.toContain("MCP");
});
