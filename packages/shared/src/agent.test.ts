/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { readdirSync, readFileSync } from "node:fs";
import { describe, it, expect } from "vitest";
import {
  DECOY_FILE_LIMITS,
  HOST_WRITE_MAX_ENTRIES,
  MAX_REMOVALS,
  agentInfoSchema,
  hostPathRefusalSchema,
  hostWriteRefusalSchema,
  hostWriteStatusSchema,
  removalResultSchema,
  MAX_DECOY_HAVE,
  MAX_HEARTBEAT_ANSWER_BYTES,
  decoyFilesSchema,
  decoyHaveSchema,
  deliveredDecoyFileSchema,
  mergeSensorConfig,
  sensorBannerSchema,
  sensorConfigSchema,
  smbShareNameSchema,
} from "./index.js";

const ok = (v: unknown) => decoyFilesSchema.safeParse(v).success;
const file = (name: string) => ({ name, text: "x" });

describe("decoy files", () => {
  it("has the limits the agent enforces", () => {
    expect(DECOY_FILE_LIMITS).toEqual({
      maxFiles: 16,
      maxInlineBytes: 8192,
      maxNameLength: 64,
      maxArtifactBytes: 262144,
      maxAgentArtifactBytes: 4194304,
    });
    expect(DECOY_FILE_LIMITS.maxAgentArtifactBytes).toBe(DECOY_FILE_LIMITS.maxFiles * DECOY_FILE_LIMITS.maxArtifactBytes);
  });

  it("bounds a heartbeat answer at 6 MiB, under the 8 MiB the agent reads, above the base64 of the agent's budget", () => {
    expect(MAX_HEARTBEAT_ANSWER_BYTES).toBe(6 * 1024 * 1024);
    expect(MAX_HEARTBEAT_ANSWER_BYTES).toBeLessThan(8 * 1024 * 1024);
    expect(MAX_HEARTBEAT_ANSWER_BYTES).toBeGreaterThan((DECOY_FILE_LIMITS.maxAgentArtifactBytes * 4) / 3);
  });

  it("takes 16 files and refuses 17", () => {
    expect(ok(Array.from({ length: 16 }, (_, i) => file(`f${i}.txt`)))).toBe(true);
    expect(ok(Array.from({ length: 17 }, (_, i) => file(`f${i}.txt`)))).toBe(false);
  });

  it("counts inline text in UTF-8 bytes: 8192 pass, 8193 do not", () => {
    expect(ok([{ name: "a.txt", text: "é".repeat(4096) }])).toBe(true);
    expect(ok([{ name: "a.txt", text: "é".repeat(4096) + "a" }])).toBe(false);
  });

  it("wants exactly one of text and token_id, and no other key", () => {
    expect(ok([{ name: "a.txt", text: "x" }])).toBe(true);
    expect(ok([{ name: "a.docx", token_id: "abc23456" }])).toBe(true);
    expect(ok([{ name: "a.txt", text: "x", modified: "2025-03-04T05:06:07Z" }])).toBe(true);
    expect(ok([{ name: "a.txt", text: "x", token_id: "abc23456" }])).toBe(false);
    expect(ok([{ name: "a.txt" }])).toBe(false);
    expect(ok([{ name: "a.txt", text: "x", size: 5 }])).toBe(false);
    expect(ok([{ name: "a.docx", token_id: "ABC" }])).toBe(false);
    expect(ok([{ name: "a.txt", text: "x", modified: "yesterday" }])).toBe(false);
    expect(ok([{ name: "a.txt", text: "x", modified: "2025-03-04T05:06:07.5+02:00" }])).toBe(true);
    expect(ok([{ name: "a.txt", text: "x", modified: "2025-03-04T05:06Z" }])).toBe(false);
  });

  it("refuses names an SMB client or a shell could not show", () => {
    for (const name of [
      "",
      ".",
      "..",
      "a/b",
      "a\\b",
      "c:x",
      "a*",
      "a?",
      " a",
      "a ",
      "a.",
      "é.txt",
      "a\u0000b",
      "n".repeat(65),
    ])
      expect(ok([file(name)]), JSON.stringify(name)).toBe(false);
    expect(ok([file("Q3 forecast (final).docx")])).toBe(true);
    expect(ok([file("n".repeat(64))])).toBe(true);
  });

  it("refuses Windows device names, with or without an extension, in any case", () => {
    for (const name of ["con", "PRN", "Aux.txt", "nul.tar.gz", "com1", "COM9.log", "lpt1", "Lpt9.doc", "con .txt"])
      expect(ok([file(name)]), name).toBe(false);
    for (const name of ["console.txt", "com10", "lpt0", "com", "nul_backup.txt", "acon.txt"])
      expect(ok([file(name)]), name).toBe(true);
  });

  it("takes a modified time from 1980 to 2099 only", () => {
    const at = (modified: string) => ok([{ name: "a.txt", text: "x", modified }]);
    expect(at("1980-01-01T00:00:00Z")).toBe(true);
    expect(at("2099-12-31T23:59:59Z")).toBe(true);
    expect(at("1979-12-31T23:59:59Z")).toBe(false);
    expect(at("2100-01-01T00:00:00Z")).toBe(false);
    // The year is the UTC one, as the agent reads it.
    expect(at("2100-01-01T00:30:00+01:00")).toBe(true);
    expect(at("1980-01-01T00:30:00+01:00")).toBe(false);
  });

  it("refuses two names that differ only in case", () =>
    expect(ok([file("Notes.txt"), file("notes.TXT")])).toBe(false));
});

describe("delivered decoy files", () => {
  const ok = (v: unknown) => deliveredDecoyFileSchema.safeParse(v).success;
  const modified = "2025-03-04T05:06:07Z";

  // Built at run time: the repository is scanned for secret-looking literals.
  const sha256 = "ab".repeat(32);
  const art = { name: "a.docx", modified, artifact_of: "abc23456", sha256 };

  it("carries text, or a token's file with its sha256 and maybe its data", () => {
    expect(ok({ name: "a.txt", modified, text: "x" })).toBe(true);
    expect(ok({ ...art, data: "eA==" })).toBe(true);
    expect(ok(art)).toBe(true);
    expect(ok({ ...art, data: "eA==", artifact_of: "Abc23456" })).toBe(false);
    expect(ok({ ...art, data: "eA==", artifact_of: "" })).toBe(false);
    expect(ok({ ...art, data: "eA==", artifact_of: "a".repeat(65) })).toBe(false);
    expect(ok({ name: "a.txt", modified: "2100-01-01T00:00:00Z", text: "x" })).toBe(false);
    expect(ok({ name: "nul", modified, text: "x" })).toBe(false);
    expect(ok({ name: "a.txt", modified, text: "x", data: "eA==" })).toBe(false);
    expect(ok({ name: "a.txt", modified })).toBe(false);
    expect(ok({ name: "a.txt", text: "x" })).toBe(false);
  });

  it("names a token for a token's file only, and a token's file always has its sha256", () => {
    expect(ok({ name: "a.txt", modified, text: "x", artifact_of: "abc23456" })).toBe(false);
    expect(ok({ name: "a.txt", modified, text: "x", sha256 })).toBe(false);
    expect(ok({ name: "a.docx", modified, data: "eA==" })).toBe(false);
    expect(ok({ name: "a.docx", modified, data: "eA==", sha256 })).toBe(false);
    expect(ok({ name: "a.docx", modified, data: "eA==", artifact_of: "abc23456" })).toBe(false);
  });

  it("wants sha256 as 64 lowercase hex characters", () => {
    expect(ok({ ...art, sha256: "AB".repeat(32) })).toBe(false);
    expect(ok({ ...art, sha256: "ab".repeat(31) })).toBe(false);
    expect(ok({ ...art, sha256: "ab".repeat(33) })).toBe(false);
    expect(ok({ ...art, sha256: "zz".repeat(32) })).toBe(false);
  });

  it("wants data in standard base64, at most 256 KiB decoded", () => {
    expect(ok({ ...art, data: "not base64!" })).toBe(false);
    // n zero bytes in base64: "AAAA" per three, then the padded remainder.
    const zeros = (n: number) => "AAAA".repeat(Math.floor(n / 3)) + ["", "AA==", "AAA="][n % 3];
    const max = zeros(DECOY_FILE_LIMITS.maxArtifactBytes);
    const over = zeros(DECOY_FILE_LIMITS.maxArtifactBytes + 1);
    expect(ok({ ...art, data: zeros(3) + "=" })).toBe(false);
    expect(ok({ ...art, data: max })).toBe(true);
    expect(ok({ ...art, data: over })).toBe(false);
  });
});

describe("the decoy files an agent holds", () => {
  const ok = (v: unknown) => decoyHaveSchema.safeParse(v).success;
  const hash = (i: number) => i.toString(16).padStart(64, "0");

  it("takes up to 1024 lowercase hex sha256 strings", () => {
    expect(MAX_DECOY_HAVE).toBe(1024);
    expect(ok([])).toBe(true);
    expect(ok(Array.from({ length: 1024 }, (_, i) => hash(i)))).toBe(true);
    expect(ok(Array.from({ length: 1025 }, (_, i) => hash(i)))).toBe(false);
  });

  it("refuses a malformed hash without quoting it", () => {
    for (const bad of ["AB".repeat(32), "ab".repeat(31), "ab".repeat(33), "g".repeat(64), "", 7]) {
      const res = decoyHaveSchema.safeParse([bad]);
      expect(res.success, String(bad)).toBe(false);
      if (typeof bad === "string" && bad.length > 0)
        expect(JSON.stringify(res.error?.issues.map((i) => i.message))).not.toContain(bad);
    }
  });
});

describe("sensor config", () => {
  it("share names", () => {
    for (const name of ["Finance", "IT_Backup-2", "a".repeat(32)])
      expect(smbShareNameSchema.safeParse(name).success, name).toBe(true);
    for (const name of ["", "IPC$", "a b", "-x", "a".repeat(33)])
      expect(smbShareNameSchema.safeParse(name).success, name).toBe(false);
  });

  it("banner: 1 to 200 printable ASCII", () => {
    for (const banner of ["SSH-2.0-OpenSSH_9.6", "a".repeat(200)])
      expect(sensorBannerSchema.safeParse(banner).success, banner).toBe(true);
    for (const banner of ["", "a".repeat(201), "a\r\nb", "é"])
      expect(sensorBannerSchema.safeParse(banner).success, JSON.stringify(banner)).toBe(false);
  });

  it("sensorConfigSchema keeps keys it does not know", () =>
    expect(sensorConfigSchema.parse({ port: 445, alert_on_get: true })).toEqual({
      port: 445,
      alert_on_get: true,
    }));

  it("sensorConfigSchema checks the keys it knows", () => {
    expect(sensorConfigSchema.safeParse({ share: "Finance", files: [file("a.txt")] }).success).toBe(true);
    expect(sensorConfigSchema.safeParse({ share: "IPC$" }).success).toBe(false);
    expect(sensorConfigSchema.safeParse({ files: [file("a/b")] }).success).toBe(false);
    expect(sensorConfigSchema.safeParse({ banner: "" }).success).toBe(false);
  });
});

describe("mergeSensorConfig", () => {
  it("keeps the keys the form does not show", () =>
    expect(
      mergeSensorConfig({ port: 2222, banner: "SSH-2.0-OpenSSH_9.6", token_id: "t" }, { port: 2200, token_id: "t" }),
    ).toEqual({ port: 2200, banner: "SSH-2.0-OpenSSH_9.6", token_id: "t" }));

  it("drops a key the form cleared", () => {
    expect(
      mergeSensorConfig({ port: 445, share: "Finance", domain: "CORP" }, { port: 445, share: "", domain: undefined }),
    ).toEqual({ port: 445 });
  });

  it("does not change its arguments", () => {
    const stored = { port: 445, share: "Finance", content: { a: 1 }, files: [file("a.txt")] };
    const shown = { port: 446, share: "", files: undefined };
    const storedCopy = JSON.parse(JSON.stringify(stored)) as typeof stored;
    const shownCopy = { ...shown };
    const merged = mergeSensorConfig(stored, shown);
    expect(stored).toEqual(storedCopy);
    expect(shown).toEqual(shownCopy);
    expect(merged).not.toBe(stored);
    expect(merged).toEqual({ port: 446, content: { a: 1 } });
  });

  it("sets a key the stored config did not have, and keeps a false or zero value", () =>
    expect(mergeSensorConfig({ alert_on_get: false }, { port: 0, share: "Finance" })).toEqual({
      alert_on_get: false,
      port: 0,
      share: "Finance",
    }));
});

describe("host writes", () => {
  it("bounds the writer's state as the agent reports it", () => {
    const ok = (v: unknown) => hostWriteStatusSchema.safeParse(v).success;
    expect(HOST_WRITE_MAX_ENTRIES).toBe(256);
    expect(ok({ state: "ok", entries: 0 })).toBe(true);
    expect(ok({ state: "unreadable", entries: 256, error: "e".repeat(500) })).toBe(true);
    for (const state of ["ok", "full", "unreadable", "unavailable"]) expect(ok({ state, entries: 1 })).toBe(true);
    expect(ok({ state: "broken", entries: 0 })).toBe(false);
    expect(ok({ state: "ok", entries: 257 })).toBe(false);
    expect(ok({ state: "ok", entries: -1 })).toBe(false);
    expect(ok({ state: "ok", entries: 0.5 })).toBe(false);
    expect(ok({ state: "ok" })).toBe(false);
    expect(ok({ state: "ok", entries: 0, error: "e".repeat(501) })).toBe(false);
  });

  it("bounds a removal result", () => {
    const ok = (v: unknown) => removalResultSchema.safeParse(v).success;
    expect(MAX_REMOVALS).toBe(64);
    for (const outcome of ["removed", "missing", "changed", "not_ours", "refused"]) {
      expect(ok({ id: "brc_1", outcome })).toBe(true);
    }
    expect(ok({ id: "x".repeat(64), outcome: "removed", error: "e".repeat(500) })).toBe(true);
    expect(ok({ id: "", outcome: "removed" })).toBe(false);
    expect(ok({ id: "x".repeat(65), outcome: "removed" })).toBe(false);
    expect(ok({ id: "x", outcome: "deleted" })).toBe(false);
    expect(ok({ id: "x", outcome: "refused", error: "e".repeat(501) })).toBe(false);
  });

  it("lists every refusal reason the agent's writer gives, and no other", () => {
    // The Go writer names each reason as a literal; this reads them from its
    // source so that a reason added on one side only fails here.
    const dir = new URL("../../../agent/internal/hostwrite/", import.meta.url);
    const go = readdirSync(dir)
      .filter((f) => f.endsWith(".go") && !f.endsWith("_test.go"))
      .map((f) => readFileSync(new URL(f, dir), "utf8"))
      .join("\n");
    const found = new Set([...go.matchAll(/(?:Reason: *|refuse\()"([a-z_]+)"/g)].map((m) => m[1]));
    expect([...found].sort()).toEqual([...hostWriteRefusalSchema.options].sort());
    expect(hostWriteRefusalSchema.options).toContain("in_use");
    for (const r of hostPathRefusalSchema.options) expect(hostWriteRefusalSchema.options).toContain(r);
  });

  it("a listed agent's host-write state is null until it reports one", () => {
    const agent = {
      id: "agt_1",
      hostname: "host-a",
      platform: "linux/amd64",
      version: "0.1.0",
      status: "online",
      lastSeenAt: "2026-12-10T10:00:00.000Z",
      sensors: [],
    };
    expect(agentInfoSchema.parse(agent).hostWrites).toBeNull();
    const reported = { state: "full", entries: 256 };
    expect(agentInfoSchema.parse({ ...agent, hostWrites: reported }).hostWrites).toEqual(reported);
    expect(agentInfoSchema.safeParse({ ...agent, hostWrites: { state: "full" } }).success).toBe(false);
  });
});
