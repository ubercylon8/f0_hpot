/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import {
  AD_ACCOUNT_KIND_TECHNIQUES,
  adAccountKindSchema,
  ATTACK_PARENT_TECHNIQUE_NAMES,
  ATTACK_TACTIC_NAMES,
  ATTACK_TECHNIQUES,
  ATTACK_TECHNIQUES_PER_HIT_MAX,
  attackSchema,
  attackTacticSchema,
  attackTechniqueIdSchema,
  SENSOR_KIND_TECHNIQUES,
  sensorKindSchema,
  techniquesFor,
  WATCH_TECHNIQUES,
  TOKEN_TYPE_TECHNIQUES,
  tokenTypeSchema,
} from "./index.js";

const ids = (list: { id: string }[]) => list.map((t) => t.id);

describe("ATT&CK technique table", () => {
  it("names only techniques it describes, in every map", () => {
    const known = new Set(Object.keys(ATTACK_TECHNIQUES));
    for (const map of [WATCH_TECHNIQUES, TOKEN_TYPE_TECHNIQUES, AD_ACCOUNT_KIND_TECHNIQUES, SENSOR_KIND_TECHNIQUES]) {
      for (const list of Object.values(map) as (readonly string[])[]) {
        for (const id of list) expect(known.has(id), id).toBe(true);
      }
    }
  });

  it("describes no technique that no map names (it would read as a gap forever)", () => {
    const named = new Set(
      [WATCH_TECHNIQUES, TOKEN_TYPE_TECHNIQUES, AD_ACCOUNT_KIND_TECHNIQUES, SENSOR_KIND_TECHNIQUES].flatMap((map) =>
        (Object.values(map) as (readonly string[])[]).flat(),
      ),
    );
    expect(Object.keys(ATTACK_TECHNIQUES).filter((id) => !named.has(id))).toEqual([]);
  });

  it("keys every technique by a valid id, with a name and a known tactic", () => {
    for (const [id, technique] of Object.entries(ATTACK_TECHNIQUES)) {
      expect(attackTechniqueIdSchema.safeParse(id).success, id).toBe(true);
      expect(technique.name.length).toBeGreaterThan(0);
      expect(technique.tactics.length).toBeGreaterThan(0);
      for (const tactic of technique.tactics) expect(attackTacticSchema.safeParse(tactic).success).toBe(true);
    }
  });

  it("names the parent of every sub-technique, and only those; a sub-technique's name starts with its parent's", () => {
    const subs = Object.keys(ATTACK_TECHNIQUES).filter((id) => id.includes("."));
    const parents = new Set(subs.map((id) => id.slice(0, 5)));
    expect(Object.keys(ATTACK_PARENT_TECHNIQUE_NAMES).sort()).toEqual([...parents].sort());
    for (const id of Object.keys(ATTACK_PARENT_TECHNIQUE_NAMES)) expect(id).toMatch(/^T\d{4}$/);
    for (const id of subs) {
      const parent = ATTACK_PARENT_TECHNIQUE_NAMES[id.slice(0, 5)];
      expect(ATTACK_TECHNIQUES[id as keyof typeof ATTACK_TECHNIQUES].name.startsWith(`${parent}: `), id).toBe(true);
    }
    // A parent the table also maps has the same name in both.
    expect(ATTACK_PARENT_TECHNIQUE_NAMES["T1558"]).toBe(ATTACK_TECHNIQUES["T1558"].name);
  });

  it("names every tactic as MITRE writes it", () => {
    expect(Object.keys(ATTACK_TACTIC_NAMES).sort()).toEqual([...attackTacticSchema.options].sort());
    for (const t of attackTacticSchema.options) expect(ATTACK_TACTIC_NAMES[t]).toMatch(/^[A-Z][A-Za-z ]+$/);
    expect(ATTACK_TACTIC_NAMES["command-and-control"]).toBe("Command and Control");
    expect(ATTACK_TACTIC_NAMES["defense-impairment"]).toBe("Defense Impairment");
  });

  it("refuses an id that is not a technique or sub-technique id", () => {
    for (const bad of ["T100", "T10055", "T1005.01", "T1005.0011", "t1005", "TA0006", " T1005", "T1005."]) {
      expect(attackTechniqueIdSchema.safeParse(bad).success, bad).toBe(false);
    }
    for (const good of ["T1005", "T1558.003"]) expect(attackTechniqueIdSchema.safeParse(good).success).toBe(true);
  });

  it("maps every token type and sensor kind, except sensor and source dependent types", () => {
    for (const type of tokenTypeSchema.options) {
      if (type === "honeypot" || type === "audit_watch") expect(TOKEN_TYPE_TECHNIQUES[type]).toEqual([]);
      else expect(TOKEN_TYPE_TECHNIQUES[type].length, type).toBeGreaterThan(0);
    }
    for (const kind of sensorKindSchema.options) expect(SENSOR_KIND_TECHNIQUES[kind].length, kind).toBeGreaterThan(0);
    for (const kind of adAccountKindSchema.options) {
      expect(AD_ACCOUNT_KIND_TECHNIQUES[kind].length, kind).toBeGreaterThan(0);
    }
  });
});

describe("techniquesFor", () => {
  it("adds an ad_account token's kind", () => {
    const got = techniquesFor({ tokenType: "ad_account", adAccountKind: "kerberoast" });
    expect(ids(got)).toContain("T1558.003");
    expect(ids(got)).toContain("T1087.002");
  });

  it("adds a honeypot's sensor kind", () => {
    expect(ids(techniquesFor({ tokenType: "honeypot", sensorKind: "ssh" }))).toContain("T1021.004");
    expect(techniquesFor({ tokenType: "honeypot" })).toEqual([]);
  });

  it("gives each technique its id, name and tactics", () => {
    const got = techniquesFor({ tokenType: "ad_account", adAccountKind: "kerberoast" });
    expect(got).toContainEqual({
      id: "T1558.003",
      name: "Steal or Forge Kerberos Tickets: Kerberoasting",
      tactics: ["credential-access"],
    });
    expect(attackSchema.safeParse({ techniques: got }).success).toBe(true);
  });

  it("caps an attack at a fixed number of techniques", () => {
    expect(ATTACK_TECHNIQUES_PER_HIT_MAX).toBe(64);
    const one = techniquesFor({ tokenType: "dns" })[0];
    expect(attackSchema.safeParse({ techniques: Array.from({ length: 64 }, () => one) }).success).toBe(true);
    expect(attackSchema.safeParse({ techniques: Array.from({ length: 65 }, () => one) }).success).toBe(false);
  });

  it("adds nothing for an unknown type, kind or sensor kind, and never throws", () => {
    expect(techniquesFor({ tokenType: "no_such", sensorKind: "nope" })).toEqual([]);
    expect(techniquesFor({ tokenType: null, adAccountKind: null, sensorKind: null })).toEqual([]);
    expect(techniquesFor({ tokenType: "ad_account", adAccountKind: "nope" }).map((t) => t.id)).toEqual(["T1087.002"]);
    for (const hostile of ["__proto__", "constructor", "toString", "hasOwnProperty", ""]) {
      expect(techniquesFor({ tokenType: hostile, adAccountKind: hostile, sensorKind: hostile })).toEqual([]);
    }
    // An agent event's sensor is the agent's own text: a non-string reaches here at run time.
    expect(techniquesFor({ tokenType: "honeypot", sensorKind: 7 as unknown as string })).toEqual([]);
  });

  it("ignores an ad_account kind unless the token is an ad_account", () => {
    expect(techniquesFor({ tokenType: "dns", adAccountKind: "kerberoast" })).toEqual(
      techniquesFor({ tokenType: "dns" }),
    );
    expect(techniquesFor({ tokenType: "honeypot", adAccountKind: "kerberoast" })).toEqual([]);
  });

  it("answers sorted by id with no duplicates, for every combination", () => {
    const types: (string | null)[] = [...tokenTypeSchema.options, null];
    const kinds: (string | undefined)[] = [...adAccountKindSchema.options, undefined];
    const sensors: (string | undefined)[] = [...sensorKindSchema.options, undefined];
    for (const tokenType of types) {
      for (const adAccountKind of kinds) {
        for (const sensorKind of sensors) {
          const got = ids(techniquesFor({ tokenType, adAccountKind, sensorKind }));
          expect(new Set(got).size).toBe(got.length);
          expect(got).toEqual([...got].sort());
        }
      }
    }
    // windows_folder (T1039) and an smb sensor (T1039) share one.
    const shared = ids(techniquesFor({ tokenType: "windows_folder", sensorKind: "smb" }));
    expect(shared.filter((id) => id === "T1039")).toHaveLength(1);
  });

  it("hands out copies: changing an answer does not change the table", () => {
    const before = structuredClone(techniquesFor({ tokenType: "aws_keys" }));
    for (const technique of techniquesFor({ tokenType: "aws_keys" })) {
      technique.name = "changed";
      technique.tactics.push("impact");
    }
    expect(techniquesFor({ tokenType: "aws_keys" })).toEqual(before);
  });
});
