// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// The fleet's words: the persona warning, a port two sensors would both
// bind, an agent waiting for approval, a save refused because someone else
// saved first, and a group change refused on its members.

import { afterEach, describe, expect, it, vi } from "vitest";
import { GROUP_SENSOR_KINDS, personaConflict, sensorKindSchema, type MemberRefusal } from "@f0/deception-shared";
import { localDateTime } from "./time.js";
import {
  BOOTSTRAP_LABEL,
  MEMBER_REFUSAL_LINES_MAX,
  PORT_INVALID,
  approvalLabel,
  bootstrapApprovalText,
  clashIssues,
  editorCurrent,
  editorKinds,
  liveBreadcrumbCounts,
  REFUSED_AGENTS_NAMED_MAX,
  refusedAgentIds,
  refusedAgentsText,
  enrolledWithLabel,
  groupSensorsSummary,
  memberRefusalLines,
  orphanWarning,
  personaWarningText,
  portToSend,
  rejectOrphanWarning,
  portClashText,
  portFieldIssue,
  sensorsChangedText,
} from "./fleet.js";

describe("personaWarningText", () => {
  it("names each side's sensors in the pinned words", () => {
    expect(personaWarningText({ linux: ["ssh"], windows: ["rdp", "smb (windows-server-2019)"] })).toBe(
      "This host would answer as Linux (ssh) and as Windows (rdp, smb (windows-server-2019)): an attacker who sees both knows it is a decoy.",
    );
  });

  it("reads the shared conflict as it comes", () => {
    const c = personaConflict([
      { kind: "ssh", enabled: true, config: {} },
      { kind: "rdp", enabled: true, config: {} },
      { kind: "smb", enabled: true, config: {} },
    ]);
    expect(c).not.toBeNull();
    expect(personaWarningText(c!)).toBe(
      "This host would answer as Linux (ssh) and as Windows (rdp, smb (windows-server-2019)): an attacker who sees both knows it is a decoy.",
    );
  });
});

describe("portClashText", () => {
  it("names two own sensors by their place in the editor", () => {
    expect(portClashText({ port: 2222, first: 0, second: 2 }, [{ kind: "ssh" }, { kind: "rdp" }, { kind: "ssh" }])).toBe(
      "sensor 1 (ssh) and sensor 3 (ssh) both listen on port 2222: give one of them another port.",
    );
  });

  it("names a group's sensor by its group, and asks to move the own one", () => {
    expect(
      portClashText({ port: 445, first: 0, second: 1 }, [{ kind: "http_login" }, { kind: "smb", group: "web tier" }]),
    ).toBe("sensor 1 (http_login) and the smb sensor of group web tier both listen on port 445: give sensor 1 another port.");
  });
});

describe("clashIssues", () => {
  it("puts each clash on the own row that can be changed, enabled sensors only", () => {
    const issues = clashIssues(
      [
        { kind: "ssh", enabled: true, config: {} },
        { kind: "ssh", enabled: true, config: { port: "2222" } },
        { kind: "ssh", enabled: false, config: {} },
        { kind: "http_login", enabled: true, config: { port: 445 } },
      ],
      [{ kind: "smb", enabled: true, config: {}, group: "files" }],
    );
    expect(issues).toEqual([
      null,
      "sensor 1 (ssh) and sensor 2 (ssh) both listen on port 2222: give one of them another port.",
      null,
      "sensor 4 (http_login) and the smb sensor of group files both listen on port 445: give sensor 4 another port.",
    ]);
  });

  it("finds nothing when every port is its own", () => {
    expect(
      clashIssues([{ kind: "ssh", enabled: true, config: { port: 2200 } }], [{ kind: "ssh", enabled: true, config: {}, group: "g" }]),
    ).toEqual([null]);
  });
});

describe("portFieldIssue", () => {
  it("takes a whole number from 1 to 65535, or nothing for the default", () => {
    for (const ok of ["", "1", "2222", "65535", " 8080 "]) expect(portFieldIssue("ssh", ok)).toBeNull();
    for (const bad of ["0", "65536", "22x", "-1", "2222.5", "abc"]) expect(portFieldIssue("rdp", bad)).toBe(PORT_INVALID);
  });

  it("checks no port on a kind that listens on none", () => {
    expect(portFieldIssue("file_watch", "abc")).toBeNull();
  });

  it("is the API's sentence", () => {
    expect(PORT_INVALID).toBe("a port is a whole number from 1 to 65535 (or leave it out for the sensor's default)");
  });
});

describe("approvalLabel", () => {
  it("says since when an agent waits, and nothing for an approved one", () => {
    const since = "2026-12-13T08:30:00.000Z";
    expect(approvalLabel({ approval: "pending", pendingSince: since })).toBe(
      `waiting for approval since ${localDateTime(since)}`,
    );
    expect(approvalLabel({ approval: "pending", pendingSince: null })).toBe("waiting for approval");
    expect(approvalLabel({ approval: "approved", pendingSince: null })).toBeNull();
    // An older API says nothing of approval.
    expect(approvalLabel({})).toBeNull();
  });
});

describe("editorCurrent", () => {
  it("opens an editor again only once the page has read the version a save answered", () => {
    // Saved at 5, the page still holds 4: its rows are those the save replaced.
    expect(editorCurrent(4, 5)).toBe(false);
    expect(editorCurrent(5, 5)).toBe(true);
    // Someone saved again since: the page holds a later version still.
    expect(editorCurrent(6, 5)).toBe(true);
    // No save to wait for, or an older API that keeps no version.
    expect(editorCurrent(4, null)).toBe(true);
    expect(editorCurrent(undefined, 5)).toBe(true);
  });
});

describe("sensorsChangedText", () => {
  it("is the pinned sentence", () => {
    expect(sensorsChangedText(4)).toBe(
      "Someone changed this agent's sensors since you opened them. Your edit is kept here: load the current sensors to start again from them.",
    );
  });
});

describe("enrolledWithLabel", () => {
  it("names the token an agent enrolled with", () => {
    const tokens = [{ id: "enr_abc", label: "dmz install" }];
    expect(enrolledWithLabel("bootstrap", tokens)).toBe(BOOTSTRAP_LABEL);
    expect(enrolledWithLabel("enr_abc", tokens)).toBe("dmz install");
    // A token deleted since: its id.
    expect(enrolledWithLabel("enr_gone", tokens)).toBe("enr_gone");
    expect(enrolledWithLabel(null, tokens)).toBe("not recorded");
    expect(enrolledWithLabel(undefined, tokens)).toBe("not recorded");
  });
});

describe("bootstrapApprovalText", () => {
  it("says whether the bootstrap token approves automatically", () => {
    expect(bootstrapApprovalText("auto")).toBe("Agents it enrolls are approved automatically (F0_ENROLL_APPROVAL=auto).");
    expect(bootstrapApprovalText("required")).toBe(
      "Agents it enrolls wait for approval on this page (F0_ENROLL_APPROVAL=required).",
    );
  });
});

describe("refused agents of a member add", () => {
  it("reads the ids a 404 agent_not_found or 409 agent_in_group names, strings only", () => {
    expect(refusedAgentIds({ error: "agent_in_group", agents: ["agt_1", 7, null, "agt_2"] })).toEqual(["agt_1", "agt_2"]);
    expect(refusedAgentIds({ error: "agent_not_found" })).toEqual([]);
    expect(refusedAgentIds({ agents: "agt_1" })).toEqual([]);
  });

  it("names each by host name when known, else by id, at most 5, then how many more", () => {
    const hosts = new Map([
      ["agt_1", "host-1"],
      ["agt_2", "h".repeat(70)],
    ]);
    expect(refusedAgentsText(["agt_1", "agt_gone"], hosts)).toBe("host-1, agt_gone");
    expect(refusedAgentsText(["agt_2"], hosts)).toBe(`${"h".repeat(64)}…`);
    expect(REFUSED_AGENTS_NAMED_MAX).toBe(5);
    const many = Array.from({ length: 8 }, (_, i) => `agt_x${i}`);
    expect(refusedAgentsText(many, hosts)).toBe("agt_x0, agt_x1, agt_x2, agt_x3, agt_x4 and 3 more");
  });
});

describe("memberRefusalLines", () => {
  const refusal = (i: number): MemberRefusal => ({
    agentId: `agt_${i}`,
    hostname: `host-${i}`,
    error: "port_clash",
    message: `sensors.0 and sensors.0 of group g both listen on port ${2000 + i}`,
  });

  it("names each refused member and its reason", () => {
    expect(memberRefusalLines([refusal(1), { ...refusal(2), error: "too_many_sensors", message: "too many" }])).toEqual([
      "host-1: sensors.0 and sensors.0 of group g both listen on port 2001",
      "host-2: too many",
    ]);
  });

  it("names at most 20, then how many more", () => {
    const lines = memberRefusalLines(Array.from({ length: 25 }, (_, i) => refusal(i)));
    expect(MEMBER_REFUSAL_LINES_MAX).toBe(20);
    expect(lines).toHaveLength(21);
    expect(lines[19]).toBe("host-19: sensors.0 and sensors.0 of group g both listen on port 2019");
    expect(lines[20]).toBe("and 5 more");
  });

  it("cuts a long host name", () => {
    const [line] = memberRefusalLines([{ ...refusal(1), hostname: "h".repeat(300) }]);
    expect(line).toBe(`${"h".repeat(64)}…: sensors.0 and sensors.0 of group g both listen on port 2001`);
  });
});

describe("editorKinds", () => {
  // A group carries sensors only: planted files and winlog stay on each agent.
  it("offers a group the kinds that listen or watch, never planted_credential or winlog", () => {
    const kinds = editorKinds("group");
    expect(kinds).not.toContain("planted_credential");
    expect(kinds).not.toContain("winlog");
    expect(kinds).toEqual([...GROUP_SENSOR_KINDS]);
  });

  it("offers an agent every kind", () => {
    expect(editorKinds("agent")).toEqual(sensorKindSchema.options);
  });
});

describe("groupSensorsSummary", () => {
  it("names a profile's kinds in order, a disabled one as off", () => {
    expect(
      groupSensorsSummary([
        { kind: "ssh", enabled: true },
        { kind: "smb", enabled: false },
        { kind: "rdp", enabled: true },
      ]),
    ).toBe("ssh · smb (off) · rdp");
    expect(groupSensorsSummary([])).toBe("no sensors");
  });
});

describe("the breadcrumbs retiring or rejecting an agent leaves on its host", () => {
  const counted = (n: number, cut = false) => ({ counts: new Map(n > 0 ? [["agt_1", n]] : []), cut });

  it("Retire's words are unchanged", () => {
    expect(orphanWarning(undefined)).toBe("Counting the breadcrumbs this would leave on hosts…");
    expect(orphanWarning(counted(0))).toBe("No breadcrumb is left behind: none is planted or pending.");
    expect(orphanWarning(counted(2))).toBe(
      "2 breadcrumbs not yet retired: their files stay on the host and can no longer be removed from the console once the agent is retired. Retire them first (Breadcrumbs, in the agent's drawer).",
    );
  });

  it("a reject names the count, and does not advise retiring them first (a pending agent is sent no removal)", () => {
    expect(rejectOrphanWarning(counted(1))).toBe(
      "1 breadcrumb not yet retired: rejecting leaves its file on the host, and a pending agent is sent no removal, so it can then be removed only there, by hand.",
    );
    expect(rejectOrphanWarning(counted(3))).toBe(
      "3 breadcrumbs not yet retired: rejecting leaves their files on the host, and a pending agent is sent no removal, so they can then be removed only there, by hand.",
    );
    expect(rejectOrphanWarning(counted(3, true))).toMatch(/^At least 3 breadcrumbs not yet retired: /);
    expect(rejectOrphanWarning(counted(0, true))).toMatch(/^At least 0 breadcrumbs not yet retired: /);
    expect(rejectOrphanWarning(counted(0))).toBe("No breadcrumb is left behind: none is planted or pending.");
    expect(rejectOrphanWarning(undefined)).toBe("Counting the breadcrumbs this would leave on the host…");
    expect(rejectOrphanWarning(null)).toBe(
      "Its breadcrumbs could not be counted: any not yet retired stay on the host when it is rejected, and can then be removed only there, by hand.",
    );
    for (const found of [counted(2), null]) expect(rejectOrphanWarning(found)).not.toMatch(/Retire them first/);
  });
});

describe("portToSend", () => {
  it("sends a port as the API reads it: trimmed, and empty (or only spaces) is the sensor's default", () => {
    expect(portToSend("")).toBeUndefined();
    expect(portToSend(" ")).toBeUndefined();
    expect(portToSend("   ")).toBeUndefined();
    expect(portToSend(" 2222 ")).toBe(2222);
    expect(portToSend("8080")).toBe(8080);
  });
});

describe("liveBreadcrumbCounts", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });
  const agent = (n: number) => `agt_${n.toString(16).padStart(16, "0")}`;

  it("counts the breadcrumbs not yet final of any number of agents in one request", async () => {
    const fleet = Array.from({ length: 1000 }, (_, i) => ({ agentId: agent(i), count: (i % 3) + 1 }));
    const fetch = vi.fn(async (_url: string) => new Response(JSON.stringify(fleet), { status: 200 }));
    vi.stubGlobal("fetch", fetch);
    const chosen = fleet.slice(0, 600).map((r) => r.agentId);
    const found = await liveBreadcrumbCounts(chosen);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch.mock.calls[0]?.[0]).toBe("/api/v1/breadcrumbs/counts?state=pending%2Cplanted%2Crefused%2Cretiring%2Cretire_refused");
    expect(found?.cut).toBe(false);
    expect(found?.counts.size).toBe(600);
    expect(found?.counts.get(agent(0))).toBe(1);
    expect(found?.counts.get(agent(599))).toBe(3);
    expect(found?.counts.has(agent(600))).toBe(false);
  });

  it("is null when the counts cannot be read or are not understood", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("down", { status: 503 })));
    expect(await liveBreadcrumbCounts([agent(1)])).toBeNull();
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ rows: [] }), { status: 200 })));
    expect(await liveBreadcrumbCounts([agent(1)])).toBeNull();
  });
});
