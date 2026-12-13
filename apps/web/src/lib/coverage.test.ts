// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// The Coverage page's words and order: which techniques come first, how a
// clamped list says what it leaves out, where a technique's page is, and
// host names (an agent's own words) made inert before they reach a title.

import { describe, expect, it } from "vitest";
import { attackTacticSchema, type CoverageTechnique } from "@f0/deception-shared";
import {
  clampRows,
  hostSampleTitle,
  hostsLine,
  isCovered,
  moreText,
  sortTechniques,
  staleMark,
  TACTIC_LABELS,
  tacticsText,
  techniqueUrl,
  techniquesOf,
} from "./coverage.js";

function technique(over: Partial<CoverageTechnique> & { id: string }): CoverageTechnique {
  return { name: `name of ${over.id}`, tactics: ["discovery"], tokens: 0, sensors: 0, hosts: 0, hostSample: [], ...over };
}

describe("sortTechniques", () => {
  it("lists covered techniques by their decoys, most first, then the uncovered ones by id", () => {
    const sorted = sortTechniques([
      technique({ id: "T1110" }),
      technique({ id: "T1005", tokens: 1 }),
      technique({ id: "T1018" }),
      technique({ id: "T1021.004", sensors: 3, hosts: 2 }),
      technique({ id: "T1083", tokens: 2, sensors: 0 }),
    ]);
    expect(sorted.map((t) => t.id)).toEqual(["T1021.004", "T1083", "T1005", "T1018", "T1110"]);
  });

  it("breaks a tie on decoys by hosts, then by id", () => {
    const sorted = sortTechniques([
      technique({ id: "T1558", tokens: 1, hosts: 0 }),
      technique({ id: "T1039", tokens: 1, hosts: 0 }),
      technique({ id: "T1110", sensors: 1, hosts: 1 }),
    ]);
    expect(sorted.map((t) => t.id)).toEqual(["T1110", "T1039", "T1558"]);
  });

  it("leaves the answer it was given as it was", () => {
    const given = [technique({ id: "T1110" }), technique({ id: "T1005", tokens: 1 })];
    sortTechniques(given);
    expect(given.map((t) => t.id)).toEqual(["T1110", "T1005"]);
  });

  it("calls a technique covered only when a token or a sensor maps to it", () => {
    expect(isCovered(technique({ id: "T1110" }))).toBe(false);
    expect(isCovered(technique({ id: "T1110", tokens: 1 }))).toBe(true);
    expect(isCovered(technique({ id: "T1110", sensors: 1 }))).toBe(true);
  });
});

describe("moreText and clampRows", () => {
  it('says "N more" from the total, and nothing when all are shown', () => {
    expect(moreText(10, 25)).toBe("15 more");
    expect(moreText(10, 11)).toBe("1 more");
    expect(moreText(10, 10)).toBeNull();
    expect(moreText(10, 3)).toBeNull();
  });

  it("shows the first rows closed, counting the rest and those the answer did not name", () => {
    const rows = Array.from({ length: 30 }, (_, i) => i);
    const closed = clampRows(rows, 250, 10, false);
    expect(closed.shown).toEqual(rows.slice(0, 10));
    expect(closed.more).toBe("240 more");
    expect(closed.canOpen).toBe(true);

    const open = clampRows(rows, 250, 10, true);
    expect(open.shown).toEqual(rows);
    expect(open.more).toBe("220 more");
    expect(open.canOpen).toBe(false);
  });

  it("offers nothing to open when every named row is shown", () => {
    const rows = [1, 2, 3];
    expect(clampRows(rows, 3, 10, false)).toEqual({ shown: rows, more: null, canOpen: false });
    // The answer named three of seven: the four are counted, not offered.
    expect(clampRows(rows, 7, 10, false)).toEqual({ shown: rows, more: "4 more", canOpen: false });
  });
});

describe("techniqueUrl", () => {
  it("builds MITRE's page for a technique and a sub-technique", () => {
    expect(techniqueUrl("T1110")).toBe("https://attack.mitre.org/techniques/T1110/");
    expect(techniqueUrl("T1558.003")).toBe("https://attack.mitre.org/techniques/T1558/003/");
  });

  it("builds nothing from an id that is not one", () => {
    for (const bad of ["", "t1110", "T110", "T1110.03", "T1110/../x", "javascript:alert(1)", "T1110.003.001"]) {
      expect(techniqueUrl(bad)).toBeNull();
    }
  });
});

describe("techniquesOf", () => {
  const attack = { techniques: [{ id: "T1021.004", name: "Remote Services: SSH", tactics: ["lateral-movement"] }] };

  it("reads an answer's techniques", () => {
    expect(techniquesOf(attack)).toEqual(attack.techniques);
  });

  it("reads none from an older API, or from an answer that does not fit", () => {
    expect(techniquesOf(undefined)).toEqual([]);
    expect(techniquesOf(null)).toEqual([]);
    expect(techniquesOf({ techniques: [{ id: "x", name: "n", tactics: [] }] })).toEqual([]);
    expect(techniquesOf({ techniques: "T1110" })).toEqual([]);
  });
});

describe("tactics", () => {
  it("names every tactic as MITRE writes it", () => {
    for (const t of attackTacticSchema.options) expect(TACTIC_LABELS[t]).toMatch(/^[A-Z]/);
    expect(TACTIC_LABELS["command-and-control"]).toBe("Command and Control");
    expect(TACTIC_LABELS["defense-impairment"]).toBe("Defense Impairment");
    expect(tacticsText(["initial-access", "privilege-escalation"])).toBe("Initial Access, Privilege Escalation");
  });
});

describe("hostSampleTitle", () => {
  it("passes host names through inertString", () => {
    const t = technique({
      id: "T1021.004",
      sensors: 1,
      hosts: 2,
      hostSample: [
        { agentId: "a1", hostname: "db‮gpj.exe" },
        { agentId: "a2", hostname: "web​01" },
      ],
    });
    expect(hostSampleTitle(t)).toBe("db[U+202E]gpj.exe\nweb[U+200B]01");
  });

  it("counts the hosts the sample leaves out, and names none when there are none", () => {
    const t = technique({ id: "T1110", sensors: 3, hosts: 3, hostSample: [{ agentId: "a1", hostname: "h1" }] });
    expect(hostSampleTitle(t)).toBe("h1\n2 more");
    expect(hostSampleTitle(technique({ id: "T1110" }))).toBeUndefined();
  });
});

describe("hostsLine", () => {
  it("says how many hosts have a decoy, which are stale, and who waits for approval", () => {
    expect(hostsLine({ total: 5, withDecoy: 3, without: [], withoutTotal: 2 }, 0, 0)).toBe("3 of 5 hosts have a decoy.");
    expect(hostsLine({ total: 1, withDecoy: 1, without: [], withoutTotal: 0 }, 2, 0)).toBe(
      "1 of 1 host has a decoy. 2 agents wait for approval and are not counted.",
    );
    expect(hostsLine({ total: 0, withDecoy: 0, without: [], withoutTotal: 0 }, 1, 0)).toBe(
      "No approved agent yet. 1 agent waits for approval and is not counted.",
    );
    expect(hostsLine({ total: 5, withDecoy: 3, without: [], withoutTotal: 2 }, 0, 1)).toBe(
      "3 of 5 hosts have a decoy. 1 host has not been seen for over a day, so its decoys count for nothing.",
    );
    expect(hostsLine({ total: 5, withDecoy: 2, without: [], withoutTotal: 3 }, 1, 2)).toBe(
      "2 of 5 hosts have a decoy. 2 hosts have not been seen for over a day, so their decoys count for nothing. " +
        "1 agent waits for approval and is not counted.",
    );
  });
});

describe("staleMark", () => {
  it("marks a host not seen for over a day, and no other", () => {
    expect(staleMark({ stale: true })).toEqual({ label: "stale", title: expect.stringContaining("Not seen for over a day") });
    expect(staleMark({ stale: false })).toBeNull();
  });
});
