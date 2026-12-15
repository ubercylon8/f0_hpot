/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHmac, randomBytes } from "node:crypto";
import Database from "better-sqlite3";
import { afterEach, describe, expect, it } from "vitest";
import { createDb, migrate, type Db } from "../db/index.js";
import { ntowfV2, parseHashcatLine, verifyNtlmResponse, type HashcatCapture } from "../ntlm-verify.js";
import { initSealing, type Sealer } from "../sealing.js";
import { loadBreadcrumbKey, type BreadcrumbKey } from "./keys.js";
import {
  abandonBreadcrumb,
  beginRetire,
  breadcrumbPassword,
  breadcrumbsByTargetUser,
  findBreadcrumbByNtlmResponse,
  insertBreadcrumb,
  MAX_PASSWORD_CANDIDATES,
  settleRemoval,
  type NewBreadcrumb,
} from "./store.js";

// Unit tests of the store's side of attribution. The route's side, through
// POST /api/v1/incidents, is in ../attribution.test.ts.

const dbs: Db[] = [];
afterEach(() => {
  for (const db of dbs.splice(0)) clientOf(db).close();
});
const clientOf = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

function memory(): { db: Db; sealer: Sealer; key: BreadcrumbKey } {
  const master = randomBytes(32);
  const db = createDb(":memory:");
  dbs.push(db);
  migrate(db);
  const sealer = initSealing(db, { F0_MASTER_KEY: master.toString("base64") }, new Date());
  return { db, sealer, key: loadBreadcrumbKey(db, master, new Date()) };
}

// Built at run time: the repository is scanned for secret-looking literals.
const drawn = () => `Pw-${randomBytes(12).toString("hex")}`;

let seq = 0;
function crumb(over: Partial<NewBreadcrumb> = {}): NewBreadcrumb {
  seq += 1;
  return {
    agentId: "agt_a",
    hostname: "ws01",
    platform: "unix",
    kind: "credentials_note",
    path: `/home/alice/notes/access${seq}.txt`,
    tokenId: `reftoken${seq}`,
    targetAgentId: "agt_b",
    targetTokenId: "targettokenb",
    targetKind: "smb",
    targetHost: "srv02",
    targetPort: 445,
    targetShare: "files",
    username: `svc_user${seq}`,
    domain: null,
    seed: randomBytes(16).toString("hex"),
    ...over,
  };
}

/** Plant `over` with a password drawn here; returns the row id and the password. */
function plant(m: ReturnType<typeof memory>, over: Partial<NewBreadcrumb> = {}, at = new Date()): { id: string; pw: string } {
  const pw = drawn();
  const row = insertBreadcrumb(m.db, m.sealer, m.key, crumb(over), at, () => pw);
  return { id: row.id, pw };
}

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

/** An NTLMv2 line as the agent writes it: a random challenge and blob, the proof from ntowfV2. */
function v2Line(phrase: string, user: string, domain = "WORKGROUP", challenge = randomBytes(8)): string {
  const blob = Buffer.concat([Buffer.from("0101000000000000", "hex"), randomBytes(40)]);
  const proof = createHmac("md5", ntowfV2(phrase, user, domain)).update(challenge).update(blob).digest();
  return `${user}::${domain}:${hex(challenge)}:${hex(proof)}:${hex(blob)}`;
}

function capture(line: string): HashcatCapture {
  const c = parseHashcatLine(line);
  if (c === null) throw new Error("the test's line does not parse");
  return c;
}

/** verifyNtlmResponse, counting its calls and the candidates it was given. */
function counting() {
  const seen: string[] = [];
  return {
    seen,
    verify: (c: HashcatCapture, p: string) => {
      seen.push(p);
      return verifyNtlmResponse(c, p);
    },
  };
}

const quiet = () => {};

describe("findBreadcrumbByNtlmResponse", () => {
  it("finds the breadcrumb whose password computes the response, and returns no secret", () => {
    const m = memory();
    const { id, pw } = plant(m, { username: "svc_files" });
    const found = findBreadcrumbByNtlmResponse(m.db, m.sealer, m.key, capture(v2Line(pw, "SVC_Files")), "targettokenb", verifyNtlmResponse, quiet);
    expect(found?.id).toBe(id);
    for (const f of ["password", "passwordHmac", "hmacKeyId", "content", "sealed"]) expect(found).not.toHaveProperty(f);
    expect(JSON.stringify(found)).not.toContain(pw);
  });

  it("a wrong password, or a right one under another user name, matches nothing", () => {
    const m = memory();
    const { pw } = plant(m, { username: "svc_files" });
    plant(m, { username: "svc_other" });
    expect(findBreadcrumbByNtlmResponse(m.db, m.sealer, m.key, capture(v2Line(drawn(), "svc_files")), "targettokenb", verifyNtlmResponse, quiet)).toBeNull();
    // The user name selects the candidates: the right password typed with
    // another planted name is not tried against the breadcrumb it belongs to.
    expect(findBreadcrumbByNtlmResponse(m.db, m.sealer, m.key, capture(v2Line(pw, "svc_other")), "targettokenb", verifyNtlmResponse, quiet)).toBeNull();
  });

  it("runs the verifier exactly 16 times whatever the number of candidates, and nothing for a name no breadcrumb can hold", () => {
    const m = memory();
    const none = counting();
    expect(findBreadcrumbByNtlmResponse(m.db, m.sealer, m.key, capture(v2Line(drawn(), "nobody")), "t", none.verify, quiet)).toBeNull();
    expect(none.seen).toHaveLength(MAX_PASSWORD_CANDIDATES);

    for (let i = 0; i < 17; i++) plant(m, { username: "shared", targetTokenId: `target${i}` });
    const many = counting();
    expect(findBreadcrumbByNtlmResponse(m.db, m.sealer, m.key, capture(v2Line(drawn(), "shared")), "target0", many.verify, quiet)).toBeNull();
    expect(many.seen).toHaveLength(MAX_PASSWORD_CANDIDATES);

    // A 4 KiB user name cannot be a breadcrumb's: no query, no verification.
    const long = counting();
    const c = { ...capture(v2Line(drawn(), "x")), user: "a".repeat(4096) };
    expect(findBreadcrumbByNtlmResponse(m.db, m.sealer, m.key, c, "t", long.verify, quiet)).toBeNull();
    expect(long.seen).toHaveLength(0);
  });

  it("tries the target's breadcrumbs first, so a name shared by more than 16 still finds the one on this target", () => {
    const m = memory();
    const t0 = new Date("2026-01-01T00:00:00.000Z");
    const onTarget = plant(m, { username: "shared", targetTokenId: "thetarget" }, t0);
    for (let i = 0; i < 20; i++) plant(m, { username: "shared", targetTokenId: `elsewhere${i}` }, new Date(t0.getTime() + (i + 1) * 1000));
    const found = findBreadcrumbByNtlmResponse(m.db, m.sealer, m.key, capture(v2Line(onTarget.pw, "shared")), "thetarget", verifyNtlmResponse, quiet);
    expect(found?.id).toBe(onTarget.id);
    // Off its target, the oldest of 21 is past the 16 newest: not tried.
    expect(findBreadcrumbByNtlmResponse(m.db, m.sealer, m.key, capture(v2Line(onTarget.pw, "shared")), "another", verifyNtlmResponse, quiet)).toBeNull();
  });

  it("tries live breadcrumbs before final ones, so 17 newer retired ones sharing a name do not hide a live one", () => {
    const m = memory();
    const t0 = new Date("2026-01-01T00:00:00.000Z");
    const live = plant(m, { username: "shared", targetTokenId: "livetarget" }, t0);
    for (let i = 0; i < MAX_PASSWORD_CANDIDATES + 1; i++) {
      const at = new Date(t0.getTime() + (i + 1) * 1000);
      const old = plant(m, { username: "shared", targetTokenId: `gone${i}` }, at);
      const removal = beginRetire(m.db, old.id, at, { agentId: "agt_a" });
      expect(settleRemoval(m.db, "agt_a", removal!, { state: "retired", at })).toBe(old.id);
    }
    // Off every target: the live one, the oldest, is still among the 16 tried.
    const found = findBreadcrumbByNtlmResponse(m.db, m.sealer, m.key, capture(v2Line(live.pw, "shared")), "another", verifyNtlmResponse, quiet);
    expect(found?.id).toBe(live.id);
  });

  it("matches a breadcrumb in any state, retired and abandoned included", () => {
    const m = memory();
    const retired = plant(m, { username: "svc_old", targetTokenId: "t1" });
    const removal = beginRetire(m.db, retired.id, new Date(), { agentId: "agt_a" });
    expect(removal).not.toBeNull();
    expect(settleRemoval(m.db, "agt_a", removal!, { state: "retired", at: new Date() })).toBe(retired.id);
    const abandoned = plant(m, { username: "svc_old2", targetTokenId: "t1" });
    const r2 = beginRetire(m.db, abandoned.id, new Date(), { agentId: "agt_a" });
    settleRemoval(m.db, "agt_a", r2!, { state: "retire_refused", error: "changed", at: new Date() });
    expect(abandonBreadcrumb(m.db, abandoned.id, new Date(), { agentId: "agt_a" })).toBe(true);
    for (const b of [retired, abandoned]) {
      const user = b === retired ? "svc_old" : "svc_old2";
      const found = findBreadcrumbByNtlmResponse(m.db, m.sealer, m.key, capture(v2Line(b.pw, user)), "t1", verifyNtlmResponse, quiet);
      expect(found?.id).toBe(b.id);
    }
  });

  it("skips a row marked unusable and one whose password does not open, naming it without a value, and still verifies 16 times", () => {
    const m = memory();
    const marked = plant(m, { username: "svc_x", targetTokenId: "t1" });
    const broken = plant(m, { username: "svc_x", targetTokenId: "t2" });
    clientOf(m.db).prepare("UPDATE breadcrumbs SET password_unusable = 'hmac_mismatch' WHERE id = ?").run(marked.id);
    // Another row's sealed value: it does not open under this row's id.
    const other = plant(m, { username: "svc_y" });
    clientOf(m.db)
      .prepare("UPDATE breadcrumbs SET password = (SELECT password FROM breadcrumbs WHERE id = ?) WHERE id = ?")
      .run(other.id, broken.id);
    const warned: string[] = [];
    const count = counting();
    for (const b of [marked, broken]) {
      expect(findBreadcrumbByNtlmResponse(m.db, m.sealer, m.key, capture(v2Line(b.pw, "svc_x")), "t1", count.verify, (w) => warned.push(w))).toBeNull();
    }
    expect(count.seen).toHaveLength(2 * MAX_PASSWORD_CANDIDATES);
    expect(warned.length).toBeGreaterThan(0);
    expect(warned.join("\n")).toContain(broken.id);
    for (const p of [marked.pw, broken.pw, other.pw]) expect(warned.join("\n")).not.toContain(p);
    // The opener used for the reveal still refuses the broken row.
    expect(() => breadcrumbPassword(m.db, m.sealer, broken.id)).toThrow();
  });

  it("a replayed response, verified against another challenge, matches nothing", () => {
    const m = memory();
    const { pw } = plant(m, { username: "svc_files" });
    // Computed for the challenge another host gave; the honeypot records its own.
    const there = capture(v2Line(pw, "svc_files"));
    const here: HashcatCapture = { ...there, serverChallenge: randomBytes(8) } as HashcatCapture;
    expect(findBreadcrumbByNtlmResponse(m.db, m.sealer, m.key, here, "targettokenb", verifyNtlmResponse, quiet)).toBeNull();
    expect(findBreadcrumbByNtlmResponse(m.db, m.sealer, m.key, there, "targettokenb", verifyNtlmResponse, quiet)).not.toBeNull();
  });
});

describe("breadcrumbsByTargetUser", () => {
  it("the live row first, then the newest final ones; one row is unambiguous", () => {
    const m = memory();
    const t0 = new Date("2026-01-01T00:00:00.000Z");
    const first = plant(m, { username: "svc_ops", targetTokenId: "t1" }, t0);
    expect(breadcrumbsByTargetUser(m.db, "t1", "SVC_OPS").map((r) => r.id)).toEqual([first.id]);
    const removal = beginRetire(m.db, first.id, t0, { agentId: "agt_a" });
    settleRemoval(m.db, "agt_a", removal!, { state: "retire_refused", error: "changed", at: t0 });
    abandonBreadcrumb(m.db, first.id, t0, { agentId: "agt_a" });
    // The name is free again: a newer breadcrumb on the same target takes it.
    const second = plant(m, { username: "svc_ops", targetTokenId: "t1" }, new Date(t0.getTime() - 1000));
    expect(breadcrumbsByTargetUser(m.db, "t1", "svc_ops").map((r) => r.id)).toEqual([second.id, first.id]);
    expect(breadcrumbsByTargetUser(m.db, "t2", "svc_ops")).toEqual([]);
    expect(breadcrumbsByTargetUser(m.db, "t1", "svc_ops", 1)).toHaveLength(1);
  });
});
