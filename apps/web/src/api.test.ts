// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// downloadCloudFile: a cloud decoy's module or credentials file goes from a
// no-store fetch to a Blob, a link clicked once, and an object URL revoked
// at once, so nothing of it stays reachable from the page.

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  api,
  getAuthConfig, listUsers, disableUser, enableUser, endUserSessions, oidcLoginUrl, oidcStepUpUrl,
  ApiError,
  downloadCloudFile,
  errorText,
  MemberRefusedError,
  SensorsChangedError,
  setUnauthorizedHandler,
  StepUpRequiredError,
  UnauthorizedError,
} from "./api.js";

interface FakeLink {
  href: string;
  download: string;
  click: ReturnType<typeof vi.fn>;
}

function stubPage(disposition: string | null) {
  const link: FakeLink = { href: "", download: "", click: vi.fn() };
  vi.stubGlobal("document", { createElement: vi.fn(() => link) });
  const fetch = vi.fn(
    async () => new Response("file body", { status: 200, headers: disposition !== null ? { "content-disposition": disposition } : {} }),
  );
  vi.stubGlobal("fetch", fetch);
  const create = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:e2e-object-url");
  const revoke = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
  return { link, fetch, create, revoke };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  setUnauthorizedHandler(null);
});

/** `fetch` answering every request with `status` and `body` (JSON when an object). */
function stubAnswer(status: number, body: unknown = null) {
  const fetch = vi.fn(async () =>
    body === null
      ? new Response(null, { status })
      : new Response(typeof body === "string" ? body : JSON.stringify(body), {
          status,
          headers: { "content-type": "application/json" },
        }),
  );
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

// A reveal refused for a step-up must not send the console to the sign-in
// screen: the page asks for the key and tries again (lib/step-up.ts).
describe("a 401 from the API", () => {
  it("step_up_required throws StepUpRequiredError, without the unauthorized handler", async () => {
    const onUnauthorized = vi.fn();
    setUnauthorizedHandler(onUnauthorized);
    stubAnswer(401, { error: "step_up_required", message: "Confirm your access key to continue." });
    const refused = api.revealIncident("inc_abc");
    await expect(refused).rejects.toBeInstanceOf(StepUpRequiredError);
    await expect(refused).rejects.toThrow("Confirm your access key to continue.");
    stubAnswer(401, { error: "step_up_required" });
    await expect(downloadCloudFile("abcdefabcdef", "module")).rejects.toBeInstanceOf(StepUpRequiredError);
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it("any other 401 calls the unauthorized handler, as before", async () => {
    const onUnauthorized = vi.fn();
    setUnauthorizedHandler(onUnauthorized);
    for (const body of [{ statusCode: 401, error: "Unauthorized", message: "authentication required" }, null, "not json"]) {
      stubAnswer(401, body);
      await expect(api.revealIncident("inc_abc")).rejects.toBeInstanceOf(UnauthorizedError);
    }
    expect(onUnauthorized).toHaveBeenCalledTimes(3);
  });
});

describe("stepUp", () => {
  it("posts the key once, in the body, and resolves on 204", async () => {
    const fetch = stubAnswer(204);
    await expect(api.stepUp("f0k_typed")).resolves.toBeUndefined();
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/auth/step-up");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ key: "f0k_typed" });
    expect(url).not.toContain("f0k_typed");
  });

  it("says a wrong key and too many attempts in words, and a lost session goes to sign-in", async () => {
    const onUnauthorized = vi.fn();
    setUnauthorizedHandler(onUnauthorized);
    stubAnswer(401, { error: "step_up_failed", message: "from the server" });
    await expect(api.stepUp("f0k_wrong")).rejects.toThrow("That is not the key this session was signed in with.");
    stubAnswer(429, { error: "Too Many Requests" });
    await expect(api.stepUp("f0k_wrong")).rejects.toThrow("Too many attempts. Wait a minute and try again.");
    expect(onUnauthorized).not.toHaveBeenCalled();
    stubAnswer(401, { error: "Unauthorized", message: "authentication required" });
    await expect(api.stepUp("f0k_any")).rejects.toBeInstanceOf(UnauthorizedError);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });
});

describe("downloadCloudFile", () => {
  it("fetches no-store, clicks one link to the object URL, and revokes that URL", async () => {
    const { link, fetch, create, revoke } = stubPage('attachment; filename="main.tf"');
    await expect(downloadCloudFile("abcdefabcdef", "module")).resolves.toBe("main.tf");
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/tokens/abcdefabcdef/cloud/module");
    expect(init.cache).toBe("no-store");
    expect(create).toHaveBeenCalledTimes(1);
    expect(link.href).toBe("blob:e2e-object-url");
    expect(link.download).toBe("main.tf");
    expect(link.click).toHaveBeenCalledTimes(1);
    expect(revoke).toHaveBeenCalledWith("blob:e2e-object-url");
  });

  it("a name the API did not give plainly is replaced by the file's own", async () => {
    const { link, revoke } = stubPage('attachment; filename="../x y"');
    await expect(downloadCloudFile("abcdefabcdef", "credentials")).resolves.toBe("credentials");
    expect(link.download).toBe("credentials");
    expect(revoke).toHaveBeenCalledWith("blob:e2e-object-url");
  });
});

describe("organisation and triage reads", () => {
  /** A row of GET /incidents as the API answers it (incidentRowSchema), a gateway event with a capture listed. */
  const incidentRow = {
    id: "inc_1",
    tokenId: "abcdefghjkmn",
    tokenType: "web_bug",
    severity: "medium",
    acknowledged: false,
    event: { kind: "http", tokenHint: "abcdefghjkmn", timestamp: "2026-01-01T00:00:00.000Z", sourceIp: "192.0.2.1", eventId: "e1", captured: [{ name: "password", length: 8 }] },
    seenAt: "2026-01-01T00:00:00.000Z",
    receivedAt: "2026-01-01T00:00:00.100Z",
    sourceIp: "192.0.2.1",
    geo: null,
    notes: null,
  };

  it("reads a page of incidents against the shared schema, every row checked and kept as sent", async () => {
    const fetch = stubAnswer(200, { incidents: [incidentRow], nextCursor: "cur-1" });
    const page = await api.listIncidentsPage({ paged: "true", limit: "100" });
    expect(page).toEqual({ incidents: [incidentRow], nextCursor: "cur-1" });
    expect((fetch.mock.calls[0] as unknown as [string])[0]).toBe("/api/v1/incidents?paged=true&limit=100");
    stubAnswer(200, { incidents: [incidentRow] });
    await expect(api.listIncidentsPage({ paged: "true" })).resolves.toEqual({ incidents: [incidentRow], nextCursor: null });
  });

  it("refuses a page of incidents whose row is malformed", async () => {
    stubAnswer(200, { incidents: [incidentRow, { ...incidentRow, severity: "apocalyptic" }], nextCursor: "cur-1" });
    await expect(api.listIncidentsPage({ paged: "true" })).rejects.toThrow("The server's answer was not understood.");
    stubAnswer(200, { incidents: [{ id: "inc_2" }] });
    await expect(api.listIncidentsPage({ paged: "true" })).rejects.toThrow("The server's answer was not understood.");
  });

  it("asks for a token page with every tag repeated, and reads only the shape it knows", async () => {
    const fetch = stubAnswer(200, { tokens: [], nextCursor: null, total: 0, extra: "dropped" });
    await expect(api.listTokensPage({ tag: ["db", "prod"], q: "vault", limit: "100" })).resolves.toEqual({
      tokens: [],
      nextCursor: null,
      total: 0,
    });
    const [url] = fetch.mock.calls[0] as unknown as [string];
    expect(url).toBe("/api/v1/tokens?tag=db&tag=prod&q=vault&limit=100");
    stubAnswer(200, [{ id: "abcdefabcdef" }]);
    await expect(api.listTokensPage({ limit: "100" })).rejects.toThrow("The server's answer was not understood.");
  });

  it("leaves empty filters out of the incident group query", async () => {
    const fetch = stubAnswer(200, { groups: [], nextCursor: null });
    await api.listIncidentGroups({ severity: undefined, q: "", suppressed: "exclude", limit: "50" });
    const [url] = fetch.mock.calls[0] as unknown as [string];
    expect(url).toBe("/api/v1/incident-groups?suppressed=exclude&limit=50");
  });

  // An ack without `through` acknowledges every hit of the group, unseen ones
  // included: the bound must reach the body.
  it("acknowledges a group only up to the time it is given", async () => {
    const through = "2027-03-01T12:00:00.000Z";
    let fetch = stubAnswer(200, { ok: true, acknowledged: 2, unacknowledgedCount: 0 });
    await api.ackIncidentGroup("grp_abc123def456", through);
    let [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/incident-groups/grp_abc123def456/ack");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ through });

    fetch = stubAnswer(200, { ok: true, acknowledged: 5 });
    await api.bulkAckIncidentGroups(["grp_abc123def456", "grp_def456abc123"], through);
    [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/incident-groups/bulk-ack");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ ids: ["grp_abc123def456", "grp_def456abc123"], through });
  });

  it("words any failure as the API said it, without the status", async () => {
    stubAnswer(400, { error: "Bad Request", message: "notes: Too big: expected string to have <=4000 characters" });
    const err = await api.setIncidentGroupNotes("grp_abc123def456", "n").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).message).toMatch(/^400: /);
    expect(errorText(err)).toBe("notes: Too big: expected string to have <=4000 characters");
    expect(errorText(new Error("network down"))).toBe("network down");
    expect(errorText("odd")).toBe("odd");
  });

  it("shows a refusal in the API's own words", async () => {
    stubAnswer(400, { error: "too_many_tags", message: "1 token(s) would have more than 16 tags (abcdefabcdef); nothing was changed" });
    await expect(api.bulkTagTokens(["abcdefabcdef"], ["x"], [])).rejects.toMatchObject({
      status: 400,
      code: "too_many_tags",
      detail: "1 token(s) would have more than 16 tags (abcdefabcdef); nothing was changed",
    });
  });
});

describe("setAgentSensors", () => {
  it("sends each kept sensor's id and the version the edit started from", async () => {
    const fetch = stubAnswer(200, { ok: true, sensorsVersion: 4 });
    const sensors = [
      { id: "sns_abcdefabcdef", kind: "ssh", enabled: true, config: { port: 2222 } },
      { kind: "rdp", enabled: false, config: {} },
    ];
    await expect(api.setAgentSensors("agt_1", sensors, 3)).resolves.toEqual({ sensorsVersion: 4 });
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/agents/agt_1/sensors");
    expect(init.method).toBe("PUT");
    expect(JSON.parse(String(init.body))).toEqual({ sensors, sensorsVersion: 3 });
  });

  it("throws SensorsChangedError with the current version on 409 sensors_changed", async () => {
    stubAnswer(409, {
      error: "sensors_changed",
      message: "These sensors were changed since you loaded them (version 3, now 5): load them again, then make your change.",
      sensorsVersion: 5,
    });
    const err = await api.setAgentSensors("agt_1", [], 3).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SensorsChangedError);
    expect((err as SensorsChangedError).current).toBe(5);
    expect(errorText(err)).toBe(
      "These sensors were changed since you loaded them (version 3, now 5): load them again, then make your change.",
    );
  });

  it("any other refusal stays an ApiError in the API's words", async () => {
    stubAnswer(400, { error: "port_invalid", message: "sensors.0.config.port: a port is a whole number from 1 to 65535 (or leave it out for the sensor's default)" });
    const err = await api.setAgentSensors("agt_1", [], 0).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).not.toBeInstanceOf(SensorsChangedError);
    expect((err as ApiError).code).toBe("port_invalid");
    // A sensors_changed without a version to load is not one the page can answer.
    stubAnswer(409, { error: "sensors_changed", message: "changed" });
    const bare = await api.setAgentSensors("agt_1", [], 0).catch((e: unknown) => e);
    expect(bare).toBeInstanceOf(ApiError);
    expect(bare).not.toBeInstanceOf(SensorsChangedError);
  });

  it("a 409 of another code is not a SensorsChangedError, even with a sensorsVersion", async () => {
    stubAnswer(409, { error: "sensor_group_owned", message: "sensors.0 belongs to group web tier", sensorsVersion: 5 });
    const err = await api.setAgentSensors("agt_1", [], 3).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).not.toBeInstanceOf(SensorsChangedError);
    expect((err as ApiError).code).toBe("sensor_group_owned");
    expect(errorText(err)).toBe("sensors.0 belongs to group web tier");
  });

  it.each([-1, 2.5, "5"])("a sensors_changed whose version is %j (no version to load) is not a SensorsChangedError", async (v) => {
    stubAnswer(409, { error: "sensors_changed", message: "changed", sensorsVersion: v });
    const err = await api.setAgentSensors("agt_1", [], 3).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).not.toBeInstanceOf(SensorsChangedError);
  });
});

describe("approval and enrolment tokens", () => {
  it("approves and rejects through their own routes", async () => {
    let fetch = stubAnswer(200, { ok: true, approval: "approved" });
    await api.approveAgent("agt_1");
    let [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/agents/agt_1/approve");
    expect(init.method).toBe("POST");
    fetch = stubAnswer(200, { ok: true, breadcrumbsOrphaned: 2 });
    await expect(api.rejectAgent("agt_1")).resolves.toEqual({ breadcrumbsOrphaned: 2 });
    [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/agents/agt_1/reject");
    expect(init.method).toBe("POST");
  });

  it("an approve refused for a step-up is told apart, so withStepUp can ask", async () => {
    stubAnswer(401, { error: "step_up_required", message: "Confirm your access key to continue." });
    await expect(api.approveAgent("agt_1")).rejects.toBeInstanceOf(StepUpRequiredError);
  });

  it("creates a token with its approval, and switches one", async () => {
    let fetch = stubAnswer(201, { id: "enr_1", label: "lab", token: "x", expiresAt: null, approval: "auto" });
    await api.createEnrollmentToken("lab", 24, "auto");
    let [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/enrollment-tokens");
    expect(JSON.parse(String(init.body))).toEqual({ label: "lab", expires_in_hours: 24, approval: "auto" });
    fetch = stubAnswer(201, { id: "enr_2", label: "lab", token: "x", expiresAt: null, approval: "required" });
    await api.createEnrollmentToken("lab", undefined, "required");
    [, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(JSON.parse(String(init.body))).toEqual({ label: "lab", approval: "required" });
    fetch = stubAnswer(200, { ok: true, approval: "required" });
    await api.setEnrollmentTokenApproval("enr_1", "required");
    [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/enrollment-tokens/enr_1");
    expect(init.method).toBe("PATCH");
    expect(JSON.parse(String(init.body))).toEqual({ approval: "required" });
  });
});

describe("listAgentSummaries", () => {
  const summary = {
    id: "agt_1",
    hostname: "ws01",
    platform: "linux/amd64",
    version: "1.0.0",
    memo: null,
    status: "online",
    lastSeenAt: "2026-12-13T08:00:00.000Z",
    reenrollUntil: null,
    lastSourceIp: "192.0.2.10",
    hostWrites: null,
    approval: "pending",
    groupId: null,
    sensorsVersion: 2,
    sensorCounts: { total: 3, enabled: 2, failed: 1 },
  };

  it("asks for the summary view and reads its shape", async () => {
    const fetch = stubAnswer(200, [{ ...summary, sensors: [{ config: { secret: "dropped" } }] }]);
    const rows = await api.listAgentSummaries();
    expect(rows).toEqual([summary]);
    expect((fetch.mock.calls[0] as unknown as [string])[0]).toBe("/api/v1/agents?view=summary");
  });

  it("refuses an answer of another shape", async () => {
    stubAnswer(200, [{ ...summary, approval: "maybe" }]);
    await expect(api.listAgentSummaries()).rejects.toThrow("The server's answer was not understood.");
  });
});

describe("agent groups", () => {
  const group = {
    id: "agg_abcdefabcdef",
    name: "web tier",
    description: null,
    version: 3,
    sensors: [{ id: "ags_abcdefabcdef", kind: "ssh", enabled: true, config: { port: 2222 } }],
    memberCount: 2,
    createdAt: "2026-12-13T08:00:00.000Z",
    updatedAt: "2026-12-13T08:00:00.000Z",
  };
  const refused = (i: number) => ({
    agentId: `agt_${i}`,
    hostname: `host-${i}.example.test`,
    error: "port_clash",
    message: `sensors.0 and sensors.0 of group web tier both listen on port 2222`,
  });

  it("reads, creates, saves and deletes a group through its routes", async () => {
    let fetch = stubAnswer(200, { group, members: [], personaWarnings: [], extra: "dropped" });
    await expect(api.getAgentGroup("agg_abcdefabcdef")).resolves.toEqual({ group, members: [], personaWarnings: [] });
    let [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit | undefined];
    expect(url).toBe("/api/v1/agent-groups/agg_abcdefabcdef");

    fetch = stubAnswer(201, { group });
    await expect(api.createAgentGroup({ name: "web tier", description: "dmz", sensors: [] })).resolves.toEqual(group);
    [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/agent-groups");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ name: "web tier", description: "dmz", sensors: [] });

    fetch = stubAnswer(200, { group: { ...group, version: 4 }, changedMembers: ["agt_1"] });
    const sensors = [{ id: "ags_abcdefabcdef", kind: "ssh", enabled: true, config: { port: 2200 } }];
    await expect(api.saveAgentGroup("agg_abcdefabcdef", { name: "web", sensors, version: 3 })).resolves.toEqual({
      group: { ...group, version: 4 },
      changedMembers: ["agt_1"],
    });
    [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/agent-groups/agg_abcdefabcdef");
    expect(init.method).toBe("PUT");
    expect(JSON.parse(String(init.body))).toEqual({ name: "web", sensors, version: 3 });

    fetch = stubAnswer(200, { ok: true });
    await api.deleteAgentGroup("agg_abcdefabcdef");
    [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/agent-groups/agg_abcdefabcdef");
    expect(init.method).toBe("DELETE");
  });

  it("adds members and removes one", async () => {
    let fetch = stubAnswer(200, { ok: true, added: ["agt_1"] });
    await expect(api.addGroupMembers("agg_abcdefabcdef", ["agt_1", "agt_2"])).resolves.toEqual({ added: ["agt_1"] });
    let [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/agent-groups/agg_abcdefabcdef/members");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ agentIds: ["agt_1", "agt_2"] });

    fetch = stubAnswer(200, { ok: true });
    await api.removeGroupMember("agg_abcdefabcdef", "agt_1");
    [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/agent-groups/agg_abcdefabcdef/members/agt_1");
    expect(init.method).toBe("DELETE");
  });

  it("a member add refused on its members throws MemberRefusedError with them", async () => {
    stubAnswer(409, {
      error: "member_refused",
      message: "2 member(s) would break a rule; nothing was changed",
      members: [refused(1), refused(2)],
    });
    const err = await api.addGroupMembers("agg_abcdefabcdef", ["agt_1", "agt_2"]).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(MemberRefusedError);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as MemberRefusedError).members).toEqual([refused(1), refused(2)]);
    expect(errorText(err)).toBe("2 member(s) would break a rule; nothing was changed");
  });

  it("a group save refused on its members, or because it changed, is told apart", async () => {
    stubAnswer(409, { error: "member_refused", message: "1 member(s) would break a rule; nothing was changed", members: [refused(1)] });
    const members = await api.saveAgentGroup("agg_abcdefabcdef", { sensors: [], version: 3 }).catch((e: unknown) => e);
    expect(members).toBeInstanceOf(MemberRefusedError);
    expect((members as MemberRefusedError).members).toEqual([refused(1)]);

    stubAnswer(409, {
      error: "sensors_changed",
      message: "This group was changed since you loaded it (version 3, now 5): load it again, then make your change.",
      version: 5,
    });
    const changed = await api.saveAgentGroup("agg_abcdefabcdef", { sensors: [], version: 3 }).catch((e: unknown) => e);
    expect(changed).toBeInstanceOf(SensorsChangedError);
    expect((changed as SensorsChangedError).current).toBe(5);
  });

  it("keeps the refused members it can read, and any other refusal stays an ApiError", async () => {
    stubAnswer(409, {
      error: "member_refused",
      message: "2 member(s) would break a rule; nothing was changed",
      members: [refused(1), { agentId: 7 }],
    });
    const err = await api.addGroupMembers("agg_abcdefabcdef", ["agt_1"]).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(MemberRefusedError);
    expect((err as MemberRefusedError).members).toEqual([refused(1)]);

    // A member refused for a reason a newer API adds is still listed, in the API's words.
    const newer = { ...refused(2), error: "a_newer_rule", message: "a reason this console has no code for" };
    stubAnswer(409, { error: "member_refused", message: "2 member(s) would break a rule; nothing was changed", members: [refused(1), newer] });
    const later = await api.addGroupMembers("agg_abcdefabcdef", ["agt_1", "agt_2"]).catch((e: unknown) => e);
    expect((later as MemberRefusedError).members).toEqual([refused(1), newer]);

    stubAnswer(409, { error: "agent_in_group", message: "1 agent(s) are in another group", agents: ["agt_1"] });
    const other = await api.addGroupMembers("agg_abcdefabcdef", ["agt_1"]).catch((e: unknown) => e);
    expect(other).toBeInstanceOf(ApiError);
    expect(other).not.toBeInstanceOf(MemberRefusedError);
    expect((other as ApiError).code).toBe("agent_in_group");
  });
});

describe("coverage and one agent", () => {
  const coverage = {
    generatedAt: "2026-12-13T08:00:00.000Z",
    techniques: [
      {
        id: "T1021.004",
        name: "Remote Services: SSH",
        tactics: ["lateral-movement"],
        tokens: 0,
        sensors: 1,
        hosts: 1,
        hostSample: [{ agentId: "agt_1", hostname: "ws01" }],
      },
    ],
    hosts: { total: 1, withDecoy: 1, without: [], withoutTotal: 0 },
    agentsWithoutEnabledSensor: [],
    agentsWithoutEnabledSensorTotal: 0,
    pendingAgents: 0,
    staleAgents: 0,
    networks: [],
    reviewDue: { total: 0, tokens: [] },
  };

  it("reads the coverage view's shape, dropping what it does not list", async () => {
    const fetch = stubAnswer(200, { ...coverage, extra: "dropped" });
    expect(await api.getCoverage()).toEqual(coverage);
    expect((fetch.mock.calls[0] as unknown as [string])[0]).toBe("/api/v1/coverage");
  });

  it("refuses a coverage answer of another shape", async () => {
    stubAnswer(200, { ...coverage, techniques: [{ ...coverage.techniques[0], id: "x" }] });
    await expect(api.getCoverage()).rejects.toThrow("The server's answer was not understood.");
  });

  it("asks for one agent by its id, encoded, and reads it through the shared shape", async () => {
    const agent = {
      id: "agt_1",
      hostname: "ws01",
      platform: "linux/amd64",
      version: "1.0.0",
      status: "online",
      lastSeenAt: "2026-12-13T08:00:00.000Z",
      hostWrites: null,
      sensors: [],
    };
    const fetch = stubAnswer(200, { ...agent, extra: "dropped" });
    expect(await api.getAgent("agt_1/../x")).toEqual(agent);
    expect((fetch.mock.calls[0] as unknown as [string])[0]).toBe("/api/v1/agents/agt_1%2F..%2Fx");
    stubAnswer(200, { id: "agt_1" });
    await expect(api.getAgent("agt_1")).rejects.toThrow("The server's answer was not understood.");
  });
});

describe("OIDC and people", () => {
  const id = "usr_23456789abcd";
  it("validates public choices, people and session counts", async () => {
    const config = { oidc: { enabled: true, providerName: "Example" }, keySignIn: false };
    const fetch = stubAnswer(200, { ...config, extra: "ignore" });
    expect(await getAuthConfig()).toEqual(config);
    expect(fetch).toHaveBeenCalledWith("/api/v1/auth/config", expect.anything());
    const row = { id, name: null, email: null, role: "admin", disabledAt: null, createdAt: "now", lastSignInAt: null };
    stubAnswer(200, { users: [{ ...row, subject: "omit" }] });
    expect(await listUsers()).toEqual([row]);
    const end = stubAnswer(200, { ended: 2 });
    expect(await endUserSessions(id)).toBe(2);
    expect(end).toHaveBeenCalledWith("/api/v1/auth/users/" + id + "/sessions/end", expect.objectContaining({ method: "POST" }));
    stubAnswer(200, { users: [null], ended: -1 });
    for (const read of [getAuthConfig, listUsers, () => endUserSessions(id)]) {
      await expect(read()).rejects.toThrow("not understood");
    }
  });

  it("posts enable and disable without parsing empty responses", async () => {
    const fetch = stubAnswer(204);
    await disableUser(id);
    await enableUser(id);
    for (const action of ["disable", "enable"]) {
      expect(fetch).toHaveBeenCalledWith("/api/v1/auth/users/" + id + "/" + action, expect.objectContaining({ method: "POST" }));
    }
  });

  it("encodes the whole return path as a single parameter", () => {
    const path = "/incidents?q=a&b=2";
    expect(oidcLoginUrl(path)).toBe("/api/v1/auth/oidc/login?returnTo=" + encodeURIComponent(path));
    expect(oidcStepUpUrl(path)).toBe("/api/v1/auth/oidc/step-up?returnTo=" + encodeURIComponent(path));
  });
});

it("bounds a slow config request without signing a live session out on failure", async () => {
  const signOut = vi.fn();
  setUnauthorizedHandler(signOut);
  const timeout = vi.spyOn(AbortSignal, "timeout");
  stubAnswer(401, {});
  await expect(getAuthConfig()).rejects.toThrow();
  expect(timeout).toHaveBeenCalledWith(5000);
  expect(signOut).not.toHaveBeenCalled();
});
