import { describe, it, expect } from "vitest";
import {
  sensorKindSchema,
  triggerEventSchema,
  incidentCreateInputSchema,
  tokenCreateInputSchema,
  reportedEventSchema,
  SOURCE_IP_MAX_LENGTH,
  tokenIdSchema,
  incidentIdSchema,
  incidentSeveritySchema,
  SEVERITY_RANK,
  dashboardStatsSchema,
  alertChannelFilterSchema,
  alertPayloadSchema,
  tokenTagsSchema,
  tokenPatchSchema,
  tokenBulkTagsSchema,
  tokenListQuerySchema,
  tokenListPageSchema,
  isReviewDue,
  TOKEN_LIST_LEGACY_CAP,
  parseCidr,
  parseAddress,
  canonicalAddress,
  cidrContains,
  cidrSchema,
  sourceLabelsSchema,
  SOURCE_LABEL_AGENT_MAX_AGE_MS,
  incidentSchema,
  incidentGroupSchema,
  incidentGroupsQuerySchema,
  knownNetworkInputSchema,
  suppressionInputSchema,
  suppressionStateOf,
  suppressionWindowError,
  cidrTooBroad,
  INCIDENT_GROUP_WINDOW_MS,
  STEP_UP_WINDOW_MS,
  GROUP_SENSOR_KINDS,
  groupSensorKindSchema,
  SENSOR_DEFAULT_PORTS,
  sensorPort,
  portClashes,
  PERSONA_OS,
  DEFAULT_PERSONA,
  personaConflict,
  enrollApprovalSchema,
  agentApprovalSchema,
  MAX_AGENT_GROUPS,
  AGENT_GROUP_MEMBERS_PER_CALL,
  AGENT_GROUP_NAME_MAX,
  AGENT_GROUP_DESCRIPTION_MAX,
  agentSensorInputSchema,
  agentSensorsSaveSchema,
  groupSensorInputSchema,
  agentGroupInputSchema,
  agentGroupSaveSchema,
  agentGroupMembersSchema,
  memberRefusalSchema,
  agentGroupSchema,
  agentSummarySchema,
  agentListViewSchema,
  type GroupSensorKind,
  type PersonaConflict,
  type EnrollApproval,
  type AgentApproval,
  type AgentSensorsSave,
  type AgentGroupInput,
  type AgentGroupSave,
  type AgentGroup,
  type MemberRefusal,
  type AgentSummary,
} from "./index.js";

describe("triggerEventSchema", () => {
  it("accepts a valid http event", () => {
    const result = triggerEventSchema.safeParse({
      kind: "http",
      tokenHint: "abc123",
      timestamp: new Date().toISOString(),
      sourceIp: "203.0.113.9",
      http: { method: "GET", host: "abc123.t.example.com", path: "/" },
    });
    expect(result.success).toBe(true);
  });

  it("rejects an unknown kind", () => {
    const result = triggerEventSchema.safeParse({
      kind: "gopher",
      tokenHint: "x",
      timestamp: new Date().toISOString(),
      sourceIp: "203.0.113.9",
    });
    expect(result.success).toBe(false);
  });
});

describe("reportedEventSchema", () => {
  const ok = (event: unknown) => reportedEventSchema.safeParse(event).success;

  it("accepts what the agent's sensors send", () => {
    const agent = (sourceIp: string) => ({
      kind: "agent",
      tokenHint: "abc234def567",
      timestamp: new Date().toISOString(),
      sourceIp,
      detail: { sensor: "ssh", source_ip: sourceIp, user: "root" },
    });
    // A file sensor has no peer; the agent sends an empty string.
    expect(ok(agent(""))).toBe(true);
    expect(ok(agent("203.0.113.9"))).toBe(true);
    // The longest IPv6 text form, and a link-local address with a zone.
    expect(ok(agent("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"))).toBe(true);
    expect(ok(agent("fe80::1%enp0s31f6"))).toBe(true);
    expect(ok({ ...agent(""), sourceIp: undefined })).toBe(true);
  });

  it("accepts a gateway event", () => {
    expect(
      ok({
        kind: "http",
        tokenHint: "abc123",
        timestamp: new Date().toISOString(),
        sourceIp: "203.0.113.9",
        http: { method: "GET", host: "abc123.t.example.com", path: "/" },
      }),
    ).toBe(true);
  });

  it("refuses a source address that is not a short string", () => {
    for (const sourceIp of [12345, {}, ["x"], true, null, "x".repeat(SOURCE_IP_MAX_LENGTH + 1)]) {
      expect(ok({ kind: "agent", sourceIp })).toBe(false);
    }
    expect(ok({ kind: "agent", sourceIp: "x".repeat(SOURCE_IP_MAX_LENGTH) })).toBe(true);
  });

  it("refuses http, dns or smtp parts that are not objects", () => {
    for (const part of ["http", "dns", "smtp"]) {
      for (const v of ["x", 1, ["x"], null]) expect(ok({ kind: "agent", [part]: v })).toBe(false);
    }
  });

  it("refuses event fields over the caps", () => {
    const base = { kind: "http", tokenHint: "abc123", sourceIp: "203.0.113.9" };
    const http = (over: object) => ({ ...base, http: { method: "GET", host: "abc123.t.example.com", path: "/", ...over } });
    const dns = (over: object) => ({ ...base, kind: "dns", dns: { queryName: "a.test", queryType: "A", ...over } });
    const smtp = (over: object) => ({ ...base, kind: "smtp", smtp: { from: "a@example.com", to: "b@example.com", ...over } });
    expect(ok(http({ path: "/" + "a".repeat(2047) }))).toBe(true);
    expect(ok(http({ path: "/" + "a".repeat(2048) }))).toBe(false);
    expect(ok(http({ host: "h".repeat(256) }))).toBe(false);
    expect(ok(http({ headers: { a: "v".repeat(1024) } }))).toBe(true);
    expect(ok(http({ headers: { a: "v".repeat(1025) } }))).toBe(false);
    expect(ok(http({ headers: Object.fromEntries(Array.from({ length: 32 }, (_, i) => [`h${i}`, "v"])) }))).toBe(true);
    expect(ok(http({ headers: Object.fromEntries(Array.from({ length: 33 }, (_, i) => [`h${i}`, "v"])) }))).toBe(false);
    expect(ok(http({ userAgent: "u".repeat(1025) }))).toBe(false);
    expect(ok(http({ referer: "r".repeat(1025) }))).toBe(false);
    expect(ok(http({ acceptLanguage: "l".repeat(1025) }))).toBe(false);
    expect(ok(dns({ queryName: "a".repeat(255) }))).toBe(true);
    expect(ok(dns({ queryName: "a".repeat(256) }))).toBe(false);
    expect(ok(smtp({ from: "a".repeat(321) }))).toBe(false);
    expect(ok(smtp({ to: "a".repeat(321) }))).toBe(false);
    expect(ok(smtp({ subject: "s".repeat(201) }))).toBe(false);
    expect(ok(smtp({ subject: "s".repeat(200) }))).toBe(true);
  });

  it("keeps every other field", () => {
    const parsed = reportedEventSchema.parse({ kind: "agent", detail: { sensor: "ssh" }, extra: 1 });
    expect(parsed).toEqual({ kind: "agent", detail: { sensor: "ssh" }, extra: 1 });
  });

  it("takes a detail only as an object", () => {
    expect(ok({ kind: "agent" })).toBe(true);
    expect(ok({ kind: "agent", detail: {} })).toBe(true);
    expect(ok({ kind: "agent", detail: { sensor: "ssh", nested: [1, { a: null }] } })).toBe(true);
    for (const detail of [[], [{ password: "x" }], "password=x", "", 42, 0, true, false, null]) {
      const r = reportedEventSchema.safeParse({ kind: "agent", detail });
      expect(r.success, JSON.stringify(detail)).toBe(false);
      expect(r.error?.issues.map((i) => i.message).join("; ")).toBe("detail must be an object");
    }
  });
});

describe("tokenCreateInputSchema", () => {
  it("defaults config to empty object", () => {
    const parsed = tokenCreateInputSchema.parse({ type: "dns" });
    expect(parsed.config).toEqual({});
  });

  it("rejects memo over 500 chars", () => {
    const result = tokenCreateInputSchema.safeParse({
      type: "web_bug",
      memo: "a".repeat(501),
    });
    expect(result.success).toBe(false);
  });
});

describe("id schemas", () => {
  it("accepts ids as the API makes them", () => {
    expect(tokenIdSchema.safeParse("abcdefabcdef").success).toBe(true);
    expect(incidentIdSchema.safeParse(`inc_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`).success).toBe(true);
  });

  it("refuses anything that could change a URL", () => {
    for (const id of ["x?hard=true", "../agents/agt_x", "a/b", "a%2fb", "a#b", "", "a".repeat(65), "Abcdef", "abc.def"]) {
      expect(tokenIdSchema.safeParse(id).success, id).toBe(false);
    }
    for (const id of ["inc_x?hard=true", "inc_../x", "inc_a/b", "inc_a%2fb", "inc_a#b", "inc_", "", `inc_${"a".repeat(33)}`, "inc_Abc", "INC_abc", "abc"]) {
      expect(incidentIdSchema.safeParse(id).success, id).toBe(false);
    }
  });
});

describe("sensorKindSchema", () => {
  it("holds the kinds the agent runs, by the names it reports", () => {
    expect(sensorKindSchema.options).toEqual(["ssh", "http_login", "smb", "rdp", "planted_credential", "file_watch", "winlog"]);
  });
});

describe("incident severities", () => {
  it("takes critical", () => expect(incidentSeveritySchema.parse("critical")).toBe("critical"));

  it("lists the four levels lowest first, and ranks them in that order", () => {
    expect(incidentSeveritySchema.options).toEqual(["low", "medium", "high", "critical"]);
    expect(SEVERITY_RANK).toEqual({ low: 0, medium: 1, high: 2, critical: 3 });
    const ranks = incidentSeveritySchema.options.map((s) => SEVERITY_RANK[s]);
    expect(ranks).toEqual([...ranks].sort((a, b) => a - b));
  });

  it("refuses a level it does not know, in any case", () => {
    for (const s of ["CRITICAL", "Critical", "urgent", "", "info"]) {
      expect(incidentSeveritySchema.safeParse(s).success, s).toBe(false);
    }
  });

  it("a channel filter and an alert payload take critical", () => {
    expect(alertChannelFilterSchema.parse({ minSeverity: "critical" })).toEqual({ minSeverity: "critical" });
    expect(alertPayloadSchema.shape.severity.parse("critical")).toBe("critical");
  });

  it("the dashboard counts critical, in both severity rollups", () => {
    expect(Object.keys(dashboardStatsSchema.shape.bySeverity.shape).sort()).toEqual(
      [...incidentSeveritySchema.options].sort(),
    );
    expect(Object.keys(dashboardStatsSchema.shape.unackedBySeverity.shape).sort()).toEqual(
      [...incidentSeveritySchema.options].sort(),
    );
  });
});

describe("organisation and triage exports", () => {
  it("are reachable from the package root", () => {
    for (const schema of [
      tokenTagsSchema,
      tokenPatchSchema,
      tokenBulkTagsSchema,
      tokenListQuerySchema,
      tokenListPageSchema,
      cidrSchema,
      sourceLabelsSchema,
      incidentGroupSchema,
      incidentGroupsQuerySchema,
      knownNetworkInputSchema,
      suppressionInputSchema,
    ]) {
      expect(typeof schema.safeParse).toBe("function");
    }
    for (const fn of [isReviewDue, parseCidr, parseAddress, canonicalAddress, cidrContains, suppressionStateOf, suppressionWindowError, cidrTooBroad]) {
      expect(typeof fn).toBe("function");
    }
    expect([TOKEN_LIST_LEGACY_CAP, INCIDENT_GROUP_WINDOW_MS, STEP_UP_WINDOW_MS]).toEqual([5000, 86_400_000, 300_000]);
  });

  it("an incident takes its group, suppression and source labels, each optional", () => {
    const incident = {
      id: "inc_1",
      tokenId: "abcdefabcdef",
      tokenType: "web_bug",
      severity: "low",
      acknowledged: false,
      event: { kind: "http", tokenHint: "abcdefabcdef", timestamp: "2026-12-12T00:00:00.000Z", sourceIp: "198.51.100.7" },
      seenAt: "2026-12-12T00:00:00.000Z",
    };
    expect(incidentSchema.safeParse(incident).success).toBe(true);
    expect(
      incidentSchema.safeParse({
        ...incident,
        groupId: "grp_abc123def456",
        suppressedBy: "sup_1",
        suppression: { id: "sup_1", reason: "scanner" },
        sourceLabels: { network: { id: "net_1", cidr: "198.51.100.0/24", label: "scanner" }, agents: [], agentsMore: 0 },
      }).success,
    ).toBe(true);
    const seen = "2026-12-12T00:00:00.000Z";
    const six = Array.from({ length: 6 }, (_, i) => ({ id: `agt_${i}`, hostname: `h${i}`, lastSeenAt: seen }));
    expect(sourceLabelsSchema.safeParse({ network: null, agents: six.slice(0, 5), agentsMore: 1 }).success).toBe(true);
    expect(sourceLabelsSchema.safeParse({ network: null, agents: six, agentsMore: 0 }).success).toBe(false);
    // An agent is named with the time of its last heartbeat.
    expect(
      sourceLabelsSchema.safeParse({ network: null, agents: [{ id: "agt_1", hostname: "h1" }], agentsMore: 0 }).success,
    ).toBe(false);
    expect(SOURCE_LABEL_AGENT_MAX_AGE_MS).toBe(7 * 86_400_000);
  });
});

describe("fleet policy exports", () => {
  it("are reachable from the package root", () => {
    for (const schema of [
      groupSensorKindSchema,
      enrollApprovalSchema,
      agentApprovalSchema,
      agentSensorInputSchema,
      agentSensorsSaveSchema,
      groupSensorInputSchema,
      agentGroupInputSchema,
      agentGroupSaveSchema,
      agentGroupMembersSchema,
      memberRefusalSchema,
      agentGroupSchema,
      agentSummarySchema,
      agentListViewSchema,
    ]) {
      expect(typeof schema.safeParse).toBe("function");
    }
    for (const fn of [sensorPort, portClashes, personaConflict]) expect(typeof fn).toBe("function");
    expect([MAX_AGENT_GROUPS, AGENT_GROUP_MEMBERS_PER_CALL, AGENT_GROUP_NAME_MAX, AGENT_GROUP_DESCRIPTION_MAX]).toEqual([200, 200, 80, 500]);
    expect(GROUP_SENSOR_KINDS).toHaveLength(5);
    expect(Object.keys(SENSOR_DEFAULT_PORTS)).toHaveLength(4);
    expect(PERSONA_OS[DEFAULT_PERSONA]).toBe("windows");
    // The exported types, as the API and console will name them.
    const kind: GroupSensorKind = "ssh";
    const conflict: PersonaConflict = { linux: [kind], windows: ["rdp"] };
    const modes: [EnrollApproval, AgentApproval] = ["required", "pending"];
    const save: AgentSensorsSave = { sensors: [], sensorsVersion: 0 };
    const input: AgentGroupInput = { name: "g", sensors: [] };
    const groupSave: AgentGroupSave = { version: 1 };
    const refusal: MemberRefusal = { agentId: "agt_1", hostname: "h", error: "platform_unknown", message: "m" };
    const group: AgentGroup | null = null;
    const summary: AgentSummary | null = null;
    expect([conflict, modes, save, input, groupSave, refusal, group, summary]).toHaveLength(8);
  });

  it("the dashboard stats may carry the most-hit tokens, at most 6", () => {
    const top = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `tok${i}`, type: "web_bug", hitCount: 10 - i }));
    const topTokens = dashboardStatsSchema.shape.topTokens;
    expect(topTokens.safeParse(undefined).success).toBe(true);
    expect(topTokens.safeParse(top(6)).success).toBe(true);
    expect(topTokens.safeParse(top(7)).success).toBe(false);
    expect(topTokens.safeParse([{ id: "tok", type: "web_bug" }]).success).toBe(false);
  });
});
