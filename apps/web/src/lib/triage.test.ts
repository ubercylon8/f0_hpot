// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it, vi } from "vitest";
import { SUPPRESSION_REFUSAL_MESSAGES, type IncidentGroup, type SourceLabels } from "@f0/deception-shared";
import { localDateTime } from "./time.js";
import {
  ackShownGroup,
  ackShownGroups,
  bulkAckThrough,
  fromLocalInput,
  groupCountLine,
  groupLatestIncident,
  groupQuietLine,
  groupSourceText,
  GROUP_REFRESH_MAX,
  localInputValue,
  refreshGroupList,
  sourceLabelAgentLines,
  sourceLabelText,
  suppressionChangeNotice,
  suppressionFormError,
  suppressionFormStart,
  suppressionScopeLine,
  suppressionStateLabel,
} from "./triage.js";

const DAY = 86_400_000;
const T0 = Date.parse("2027-03-01T12:00:00.000Z");
const iso = (ms: number) => new Date(ms).toISOString();

function group(over: Partial<IncidentGroup> = {}): IncidentGroup {
  return {
    id: "grp_aaaaaaaaaaaa",
    tokenId: "abcdefabcdef",
    tokenType: "web_bug",
    tokenTags: [],
    sourceKey: "203.0.113.5",
    sourceIp: "203.0.113.5",
    agentId: null,
    firstSeenAt: iso(T0 - 3_600_000),
    lastSeenAt: iso(T0),
    firstReceivedAt: iso(T0 - 3_600_000),
    lastReceivedAt: iso(T0),
    count: 12,
    maxSeverity: "medium",
    unacknowledgedCount: 3,
    suppressedCount: 12,
    notes: null,
    open: true,
    latest: { id: "inc_1", severity: "medium", seenAt: iso(T0), event: { kind: "http", sourceIp: "203.0.113.5" } },
    suppressions: [],
    sourceLabels: null,
    ...over,
  };
}

const agent = (hostname: string) => ({ id: `agt_${hostname}`, hostname, lastSeenAt: iso(T0) });

describe("sourceLabelText", () => {
  it("names the network and its range", () => {
    const labels: SourceLabels = { network: { id: "net_1", cidr: "10.20.0.0/16", label: "scanners" }, agents: [], agentsMore: 0 };
    expect(sourceLabelText(labels)).toBe("scanners (10.20.0.0/16)");
  });

  it("names one agent, or five and how many more", () => {
    expect(sourceLabelText({ network: null, agents: [agent("ws01")], agentsMore: 0 })).toBe("agent ws01");
    expect(sourceLabelText({ network: null, agents: [agent("a"), agent("b")], agentsMore: 0 })).toBe("agents a, b");
    expect(
      sourceLabelText({ network: null, agents: ["a", "b", "c", "d", "e"].map(agent), agentsMore: 2 }),
    ).toBe("agents a, b, c, d, e and 2 more");
  });

  it("joins both, and is null when there is nothing to say", () => {
    expect(
      sourceLabelText({
        network: { id: "net_1", cidr: "10.0.0.0/8", label: "corp" },
        agents: [agent("ws01")],
        agentsMore: 0,
      }),
    ).toBe("corp (10.0.0.0/8) · agent ws01");
    expect(sourceLabelText({ network: null, agents: [], agentsMore: 0 })).toBeNull();
    expect(sourceLabelText(null)).toBeNull();
    expect(sourceLabelText(undefined)).toBeNull();
  });

  it("says when each named agent last beat from the address", () => {
    expect(sourceLabelAgentLines({ network: null, agents: [agent("ws01")], agentsMore: 0 })).toEqual([
      `agent ws01: last heartbeat from this address ${localDateTime(iso(T0))}`,
    ]);
    expect(sourceLabelAgentLines(null)).toEqual([]);
  });
});

describe("group lines", () => {
  it("counts hits, unacknowledged and suppressed", () => {
    expect(groupCountLine(group())).toBe("12 hits, 3 unacknowledged, 12 suppressed");
    expect(groupCountLine(group({ count: 1, unacknowledgedCount: 0, suppressedCount: 0 }))).toBe("1 hit, 0 unacknowledged");
  });

  it("is active while a hit would still join it, quiet after", () => {
    const g = group();
    expect(groupQuietLine(g, T0 + DAY - 1)).toBe("active");
    expect(groupQuietLine(g, T0 + DAY)).toBe(`quiet since ${localDateTime(g.lastReceivedAt)}`);
    expect(groupQuietLine(group({ open: false }), T0 + 1000)).toBe(`quiet since ${localDateTime(g.lastReceivedAt)}`);
  });

  it("names its source: the address, else the agent, else none", () => {
    expect(groupSourceText(group())).toBe("203.0.113.5");
    expect(groupSourceText(group({ sourceIp: null, agentId: "agt_x", sourceKey: "agent:agt_x" }))).toBe("agent agt_x");
    expect(groupSourceText(group({ sourceIp: null, agentId: null, sourceKey: "-" }))).toBe("no source address");
  });

  it("reads its latest incident as an incident for the summary", () => {
    const i = groupLatestIncident(group());
    expect(i).toMatchObject({ id: "inc_1", tokenId: "abcdefabcdef", tokenType: "web_bug", severity: "medium" });
    expect(i?.event.kind).toBe("http");
    expect(groupLatestIncident(group({ latest: null }))).toBeNull();
    // An event without a kind still reads.
    expect(groupLatestIncident(group({ latest: { id: "inc_2", severity: "low", seenAt: iso(T0), event: {} } }))?.event.kind).toBe("unknown");
  });

  it("acknowledges a selection up to its newest shown hit, by the server's clock", () => {
    const shown = [
      group({ id: "grp_a", lastReceivedAt: iso(T0 - 5000) }),
      group({ id: "grp_b", lastReceivedAt: iso(T0) }),
      group({ id: "grp_c", lastReceivedAt: iso(T0 + 9000) }),
    ];
    expect(bulkAckThrough(shown, ["grp_a", "grp_b"])).toBe(iso(T0));
    // A group not selected does not raise it; an id no longer shown adds nothing.
    expect(bulkAckThrough(shown, ["grp_a", "grp_gone"])).toBe(iso(T0 - 5000));
    expect(bulkAckThrough(shown, ["grp_gone"])).toBeNull();
    expect(bulkAckThrough(shown, [])).toBeNull();
  });

  it("acknowledges one shown group up to its own newest hit", async () => {
    const calls: [string, string][] = [];
    const client = {
      ackIncidentGroup: async (id: string, through: string) => {
        calls.push([id, through]);
        return { acknowledged: 3, unacknowledgedCount: 0 };
      },
    };
    await expect(ackShownGroup(client, group({ id: "grp_a", lastReceivedAt: iso(T0 - 5000) }))).resolves.toEqual({
      acknowledged: 3,
      unacknowledgedCount: 0,
    });
    expect(calls).toEqual([["grp_a", iso(T0 - 5000)]]);
  });

  it("acknowledges a shown selection 200 at a time, every request bounded by the newest shown hit", async () => {
    const calls: { ids: string[]; through: string }[] = [];
    const client = {
      bulkAckIncidentGroups: async (ids: string[], through: string) => {
        calls.push({ ids, through });
        return { acknowledged: ids.length };
      },
    };
    const id = (n: number) => `grp_${String(n).padStart(12, "0")}`;
    const shown = Array.from({ length: 250 }, (_, n) => group({ id: id(n), lastReceivedAt: iso(T0 - n * 1000) }));
    const selected = [...shown.map((g) => g.id).reverse(), "grp_gone"];
    await expect(ackShownGroups(client, shown, selected)).resolves.toBe(250);
    expect(calls.map((c) => c.ids.length)).toEqual([200, 50]);
    expect(calls.every((c) => c.through === iso(T0))).toBe(true);
    // An id no longer shown is not sent.
    expect(calls.flatMap((c) => c.ids)).not.toContain("grp_gone");
    // Nothing shown is selected: nothing is sent.
    calls.length = 0;
    await expect(ackShownGroups(client, shown, ["grp_gone"])).resolves.toBeNull();
    expect(calls).toEqual([]);
  });
});

describe("suppressions", () => {
  it("names the states", () => {
    expect(["scheduled", "active", "expired", "ended"].map((s) => suppressionStateLabel(s as "active"))).toEqual([
      "scheduled",
      "active",
      "expired",
      "ended",
    ]);
  });

  it("names the scope", () => {
    expect(suppressionScopeLine({ tokenTags: [], tokenTypes: [] })).toBe("all tokens");
    expect(suppressionScopeLine({ tokenTags: ["a", "b"], tokenTypes: ["dns"] })).toBe("tokens tagged a, b of type dns");
    expect(suppressionScopeLine({ tokenTags: ["a"], tokenTypes: [] })).toBe("tokens tagged a");
    expect(suppressionScopeLine({ tokenTags: [], tokenTypes: ["dns", "web_bug"] })).toBe("tokens of types dns, web_bug");
  });

  const ok = { cidr: "198.51.100.0/24", tags: "", startsAt: null, endsAt: iso(T0 + 7 * DAY), reason: "weekly scan" };

  it("accepts a good form", () => {
    expect(suppressionFormError(ok, T0)).toBeNull();
    expect(suppressionFormError({ ...ok, cidr: "10.1.0.0/16" }, T0)).toBeNull();
    expect(suppressionFormError({ ...ok, cidr: "2001:db8::/48" }, T0)).toBeNull();
  });

  it("refuses a network wider than a /16 in the API's words", () => {
    expect(suppressionFormError({ ...ok, cidr: "10.0.0.0/15" }, T0)).toBe(
      "a suppression covers at most a /16 (IPv4) or a /48 (IPv6)",
    );
    expect(suppressionFormError({ ...ok, cidr: "2001:db8::/47" }, T0)).toBe(
      "a suppression covers at most a /16 (IPv4) or a /48 (IPv6)",
    );
  });

  it("says what is wrong with the network as typed", () => {
    expect(suppressionFormError({ ...ok, cidr: "198.51.100.7/24" }, T0)).toBe("host bits are set: did you mean 198.51.100.0/24?");
    expect(suppressionFormError({ ...ok, cidr: "" }, T0)).toBe("enter the network to suppress, as 198.51.100.0/24 or one address");
  });

  it("refuses more than 90 days in the API's words, and exactly 90 is fine", () => {
    expect(suppressionFormError({ ...ok, endsAt: iso(T0 + 90 * DAY) }, T0)).toBeNull();
    expect(suppressionFormError({ ...ok, endsAt: iso(T0 + 91 * DAY) }, T0)).toBe(
      "a suppression lasts at most 90 days from its start",
    );
    // Counted from its own start.
    expect(
      suppressionFormError({ ...ok, startsAt: iso(T0 + 10 * DAY), endsAt: iso(T0 + 95 * DAY) }, T0),
    ).toBeNull();
  });

  it("refuses an end in the past or before its start in the API's words", () => {
    expect(suppressionFormError({ ...ok, endsAt: iso(T0 - 1) }, T0)).toBe("the end must be after the start and in the future");
    expect(suppressionFormError({ ...ok, endsAt: iso(T0) }, T0)).toBe("the end must be after the start and in the future");
    expect(
      suppressionFormError({ ...ok, startsAt: iso(T0 + 2 * DAY), endsAt: iso(T0 + DAY) }, T0),
    ).toBe("the end must be after the start and in the future");
  });

  it("refuses a start more than 30 days ahead in the API's words", () => {
    expect(suppressionFormError({ ...ok, startsAt: iso(T0 + 30 * DAY), endsAt: iso(T0 + 31 * DAY) }, T0)).toBeNull();
    expect(suppressionFormError({ ...ok, startsAt: iso(T0 + 30 * DAY + 1), endsAt: iso(T0 + 31 * DAY) }, T0)).toBe(
      "a suppression starts at most 30 days from now",
    );
  });

  it("needs an end, a reason and good tags", () => {
    expect(suppressionFormError({ ...ok, endsAt: null }, T0)).toBe("choose when it ends: a suppression always ends");
    expect(suppressionFormError({ ...ok, reason: "  " }, T0)).toBe("give a reason: it is shown beside every incident it covers");
    expect(suppressionFormError({ ...ok, reason: "x".repeat(501) }, T0)).toBe("a reason is at most 500 characters");
    expect(suppressionFormError({ ...ok, tags: "lab -bad" }, T0)).toBe(
      "a tag is 1 to 32 of a-z 0-9 . _ -, starting with a letter or a digit",
    );
  });

  it("reads and writes the browser's local date-time field", () => {
    const local = new Date(2027, 2, 1, 9, 5, 0, 0).getTime();
    expect(localInputValue(local)).toBe("2027-03-01T09:05");
    expect(fromLocalInput("2027-03-01T09:05")).toBe(new Date(local).toISOString());
    expect(fromLocalInput("")).toBeNull();
    expect(fromLocalInput("soon")).toBeNull();
  });

  // The API keeps a start it is not sent: the check and the body must both
  // read a cleared field on an edit as the stored start, never as "now".
  it("reads the start field: a cleared or untouched one on an edit is the stored start", () => {
    const stored = { startsAt: new Date(2027, 2, 10, 9, 5, 30, 123).toISOString() };
    const storedField = localInputValue(Date.parse(stored.startsAt));
    expect(suppressionFormStart("", stored)).toBe(stored.startsAt);
    // Untouched: to the millisecond, not the field's whole minute.
    expect(suppressionFormStart(storedField, stored)).toBe(stored.startsAt);
    expect(suppressionFormStart("2027-03-12T10:00", stored)).toBe(fromLocalInput("2027-03-12T10:00"));
    expect(suppressionFormStart("not a time", stored)).toBe(stored.startsAt);
    // A new one: empty is "now" (null), else the field's time.
    expect(suppressionFormStart("", null)).toBeNull();
    expect(suppressionFormStart("2027-03-12T10:00", null)).toBe(fromLocalInput("2027-03-12T10:00"));
  });

  it("checks an edit's window from the stored start when the start field is cleared", () => {
    // Scheduled 20 days ahead, ending 100 days ahead: 80 days long, a valid edit.
    const stored = { startsAt: iso(T0 + 20 * DAY) };
    const form = { cidr: "198.51.100.0/24", tags: "", endsAt: iso(T0 + 100 * DAY), reason: "scan" };
    expect(suppressionFormError({ ...form, startsAt: suppressionFormStart("", stored) }, T0)).toBeNull();
    // Read as "now" it would be 100 days long: refused for a window the API would accept.
    expect(suppressionFormError({ ...form, startsAt: null }, T0)).toBe(SUPPRESSION_REFUSAL_MESSAGES.window_too_long);
  });
});

describe("suppressionChangeNotice", () => {
  const sup = { id: "sup_1" } as never;
  it("an announced change is done; one nobody was told of says so; one that changed nothing says that", () => {
    expect(suppressionChangeNotice({ suppression: sup, announced: true }, "suppression saved")).toEqual({
      tone: "success",
      text: "suppression saved",
      nobodyTold: false,
    });
    expect(suppressionChangeNotice({ suppression: sup, announced: false }, "suppression saved")).toEqual({
      tone: "warning",
      text: "No channel receives system alerts: nobody was told about this change.",
      nobodyTold: true,
    });
    // Nothing changed, nothing to tell: not the warning.
    expect(suppressionChangeNotice({ suppression: sup, announced: false, unchanged: true }, "suppression saved")).toEqual({
      tone: "success",
      text: "nothing changed",
      nobodyTold: false,
    });
  });
});

describe("refreshGroupList", () => {
  // A table of 2,000 groups, read by limit and cursor (the index past the last row read).
  const table = Array.from({ length: 2000 }, (_, i) => `grp_${String(i).padStart(4, "0")}`);
  const fetchPage = vi.fn(async (limit: number, cursor: string | null) => {
    const from = cursor === null ? 0 : Number(cursor);
    const rows = table.slice(from, from + limit);
    const next = from + rows.length;
    return { groups: rows, nextCursor: next < table.length ? String(next) : null };
  });

  it("re-reads at most 500 shown groups, in pages of at most 200, and trims the list beyond that", async () => {
    fetchPage.mockClear();
    const r = await refreshGroupList(fetchPage, 900);
    expect(GROUP_REFRESH_MAX).toBe(500);
    expect(r.items).toHaveLength(500);
    expect(r.items.at(-1)).toBe("grp_0499");
    // "load more" goes on from the 500th.
    expect(r.nextCursor).toBe("500");
    expect(fetchPage.mock.calls.map(([limit]) => limit)).toEqual([200, 200, 100]);
  });

  it("reads the shown span, at least a first page", async () => {
    fetchPage.mockClear();
    expect((await refreshGroupList(fetchPage, 0)).items).toHaveLength(50);
    expect((await refreshGroupList(fetchPage, 120)).items).toHaveLength(120);
    expect(fetchPage.mock.calls.map(([limit]) => limit)).toEqual([50, 120]);
  });
});
