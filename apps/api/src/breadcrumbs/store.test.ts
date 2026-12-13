/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import { Column, getTableName, is, SQL, Table } from "drizzle-orm";
import { afterEach, describe, expect, it } from "vitest";
import { createDb, migrate, type Db } from "../db/index.js";
import * as schema from "../db/schema.js";
import { initSealing, SealError, SEALED_PREFIX, type Sealer } from "../sealing.js";
import { buildServer } from "../server.js";
import { agentFixture, stripComments } from "../test-helpers.js";
import { loadBreadcrumbKey, passwordHmac, type BreadcrumbKey } from "./keys.js";
import * as store from "./store.js";
import {
  abandonBreadcrumb,
  ABANDONABLE_STATES,
  beginRetire,
  BREADCRUMB_STATES,
  FINAL_STATES,
  RETIRABLE_STATES,
  statesInto,
  usernameTaken,
  BREADCRUMB_TRANSITIONS,
  breadcrumbFilesForAgent,
  BreadcrumbPasswordCollisionError,
  breadcrumbPassword,
  BreadcrumbUsernameInUseError,
  BreadcrumbCloudTokenInUseError,
  cloudBreadcrumbIds,
  cloudTokenBacked,
  countBreadcrumbs,
  findBreadcrumbByPassword,
  findBreadcrumbByTargetUser,
  foldUsername,
  getBreadcrumb,
  insertBreadcrumb,
  KEY_DRIFT_CHECK_MS,
  listBreadcrumbs,
  MAX_PASSWORD_CANDIDATES,
  MAX_STATE_ERROR,
  listRemovals,
  orphanBreadcrumbsOfAgent,
  PASSWORD_DRAWS,
  passwordCandidatesByUsername,
  passwordLookupSql,
  pathsInUse,
  rekeyBreadcrumbs,
  setBreadcrumbState,
  settleRemoval,
  type BreadcrumbRecord,
  type NewBreadcrumb,
} from "./store.js";

/** The opened file of breadcrumb `id` as breadcrumbFilesForAgent gives it to `agentId` (null: not given, or none stored); a SealError is thrown. */
function contentFor(db: Db, sealer: Sealer, agentId: string, id: string): string | null {
  const found = breadcrumbFilesForAgent(db, sealer, agentId, store.BREADCRUMB_STATES).find((f) => f.row.id === id);
  if (found === undefined || found.file === null) return null;
  if (typeof found.file !== "string") throw found.file;
  return found.file;
}

const testPassword = () => `Pw-${randomBytes(12).toString("hex")}`;
const masterKey = () => randomBytes(32).toString("base64");
const quiet = { warn: () => {} };

const dbs: Db[] = [];
afterEach(() => {
  for (const db of dbs.splice(0)) clientOf(db).close();
});

const clientOf = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

function memory(env: Record<string, string> = { F0_MASTER_KEY: masterKey() }): { db: Db; sealer: Sealer; key: BreadcrumbKey } {
  const db = createDb(":memory:");
  dbs.push(db);
  migrate(db);
  const sealer = initSealing(db, env, new Date());
  const master = env["F0_MASTER_KEY"] ? Buffer.from(env["F0_MASTER_KEY"], "base64") : null;
  return { db, sealer, key: loadBreadcrumbKey(db, master, new Date()) };
}

let seq = 0;
function crumb(over: Partial<NewBreadcrumb> = {}): NewBreadcrumb {
  seq += 1;
  return {
    agentId: "agt_a",
    hostname: "ws01",
    platform: "unix",
    kind: "ssh_config",
    path: `/home/alice/.ssh/config.old${seq}`,
    tokenId: `reftoken${seq}`,
    targetAgentId: "agt_b",
    targetTokenId: "targettokenb",
    targetKind: "ssh",
    targetHost: "srv02",
    targetPort: 22,
    targetShare: null,
    username: `svc_user${seq}`,
    domain: null,
    seed: randomBytes(16).toString("hex"),
    ...over,
  };
}

/** A generator handing out `values` in order, recording each draw. */
function drawing(values: string[]): { generate: () => string; draws: string[] } {
  const draws: string[] = [];
  return {
    draws,
    generate: () => {
      const v = values[draws.length] ?? values[values.length - 1]!;
      draws.push(v);
      return v;
    },
  };
}

// Stored rows as they are, secret columns included: tests only, through SQL
// (the store does not export its table).
type RawRow = Record<string, unknown> & { id: string; password: string; password_hmac: string; hmac_key_id: string };
const rowOf = (db: Db, id: string) => clientOf(db).prepare("SELECT * FROM breadcrumbs WHERE id = ?").get(id) as RawRow;
const count = (db: Db) => (clientOf(db).prepare("SELECT count(*) AS n FROM breadcrumbs").get() as { n: number }).n;
function setRow(db: Db, id: string, sets: Record<string, string | null>): void {
  const assignments = Object.keys(sets).map((c) => `${c} = @${c}`).join(", ");
  clientOf(db).prepare(`UPDATE breadcrumbs SET ${assignments} WHERE id = @id`).run({ ...sets, id });
}
function insertRaw(db: Db, row: Record<string, unknown>): void {
  const cols = Object.keys(row);
  clientOf(db)
    .prepare(`INSERT INTO breadcrumbs (${cols.join(", ")}) VALUES (${cols.map((c) => `@${c}`).join(", ")})`)
    .run(row);
}

const SECRET_FIELDS = ["password", "passwordHmac", "hmacKeyId"];
function expectNoSecrets(records: (BreadcrumbRecord | null)[]): void {
  for (const r of records) for (const f of SECRET_FIELDS) expect(r ?? {}).not.toHaveProperty(f);
}

describe("storing a breadcrumb", () => {
  it("stores the password sealed and returns no password, HMAC or key id; only breadcrumbPassword opens it", () => {
    const { db, sealer, key } = memory();
    const pw = testPassword();
    const record = insertBreadcrumb(db, sealer, key, crumb({ username: "svc_backup" }), new Date(), () => pw);
    expect(record.id).toMatch(/^brc_[23456789abcdefghjkmnpqrstuvwxyz]{12}$/);
    expectNoSecrets([record]);
    expect(JSON.stringify(record)).not.toContain(pw);
    expect(record).toMatchObject({ username: "svc_backup", usernameFolded: "svc_backup", state: "pending", passwordUnusable: null });
    const row = rowOf(db, record.id);
    expect(row.password.startsWith(SEALED_PREFIX)).toBe(true);
    expect(row.password).not.toContain(pw);
    expect(row.password_hmac).toBe(passwordHmac(key, pw));
    expect(row.hmac_key_id).toBe(key.id);
    expect(breadcrumbPassword(db, sealer, record.id)).toBe(pw);
    expect(breadcrumbPassword(db, sealer, "brc_unknown")).toBeNull();
  });

  it("in plaintext mode the password is stored as it is, and still opens through the one function", () => {
    const { db, sealer, key } = memory({});
    const pw = testPassword();
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => pw);
    expect(rowOf(db, id).password).toBe(pw);
    expect(breadcrumbPassword(db, sealer, id)).toBe(pw);
  });

  it("refuses a generated value that looks sealed or is not a plausible password, and stores nothing", () => {
    const { db, sealer, key } = memory();
    for (const bad of [`f0enc:v1:${testPassword()}`, "short", "x".repeat(129), `with space ${testPassword()}`]) {
      expect(() => insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => bad)).toThrow(/generated password/);
    }
    expect(count(db)).toBe(0);
  });

  it("refuses a seed that is not 32 hex characters", () => {
    const { db, sealer, key } = memory();
    expect(() => insertBreadcrumb(db, sealer, key, crumb({ seed: "abc" }), new Date(), testPassword)).toThrow(/seed/);
    expect(count(db)).toBe(0);
  });

  it("takes user names of 3 to 32 of a-z 0-9 . _ - only: no capital, no non-ASCII letter", () => {
    const { db, sealer, key } = memory();
    for (const bad of ["SVC_Backup", "ünal", "Ünal", "ab", "x".repeat(33), "svc backup", "svc@corp", "svc\\b"]) {
      expect(() => insertBreadcrumb(db, sealer, key, crumb({ username: bad }), new Date(), testPassword)).toThrow(/user name/);
    }
    expect(count(db)).toBe(0);
    for (const good of ["abc", "svc.backup-01_x", "x".repeat(32)]) {
      insertBreadcrumb(db, sealer, key, crumb({ username: good }), new Date(), testPassword);
    }
    expect(count(db)).toBe(3);
  });
});

describe("a cloud breadcrumb (aws_profile, azure_profile)", () => {
  /** The row convention: the cloud token is the target, no agent, host or port; the profile is the user name. */
  const cloudCrumb = (cloudTokenId: string, over: Partial<NewBreadcrumb> = {}): NewBreadcrumb =>
    crumb({
      kind: "aws_profile",
      path: `/home/alice/.aws/credentials.bak${seq}`,
      targetAgentId: "",
      targetTokenId: cloudTokenId,
      targetKind: "aws",
      targetHost: "",
      targetPort: 0,
      targetShare: null,
      username: "ops",
      domain: null,
      ...over,
    });
  const file = (text: string) => ({ version: 1, render: () => text });

  it("is stored by the row convention, its file sealed, its password generated and in no file", () => {
    const { db, sealer, key } = memory();
    const text = "[ops]\naws_access_key_id = x\n";
    const pw = testPassword();
    const row = insertBreadcrumb(db, sealer, key, cloudCrumb("cloudtokena"), new Date(), () => pw, file(text));
    expect(row).toMatchObject({ kind: "aws_profile", targetTokenId: "cloudtokena", targetAgentId: "", targetHost: "", targetPort: 0, targetKind: "aws" });
    expect(contentFor(db, sealer, "agt_a", row.id)).toBe(text);
    expect(rowOf(db, row.id).content).not.toContain(text);
    expect(breadcrumbPassword(db, sealer, row.id)).toBe(pw);
    expect(text).not.toContain(pw);
    // A cloud kind takes the convention and no other: a port, an agent, a host, a share or another provider is refused.
    for (const bad of [
      { targetPort: 22 },
      { targetAgentId: "agt_b" },
      { targetHost: "srv02" },
      { targetShare: "files" },
      { domain: "CORP" },
      { targetKind: "azure" },
      { kind: "azure_profile" },
    ] as Partial<NewBreadcrumb>[]) {
      expect(() => insertBreadcrumb(db, sealer, key, cloudCrumb("cloudtokenb", bad), new Date(), testPassword, file(text)), JSON.stringify(bad)).toThrow(
        /cloud breadcrumb/,
      );
    }
    // A sensor kind keeps its port rule.
    expect(() => insertBreadcrumb(db, sealer, key, crumb({ targetPort: 0 }), new Date(), testPassword)).toThrow(/port/);
    expect(count(db)).toBe(1);
  });

  it("cloud rows named like a captured user take no NTLM or candidate slot from a real breadcrumb", () => {
    const { db, sealer, key } = memory();
    const pw = testPassword();
    const real = insertBreadcrumb(
      db,
      sealer,
      key,
      crumb({ username: "svc_files", targetKind: "smb", targetPort: 445, targetTokenId: "smbtokena" }),
      new Date(Date.now() - 60_000),
      () => pw,
    );
    // 16 newer cloud rows whose profile is the captured name.
    for (let i = 0; i < MAX_PASSWORD_CANDIDATES; i++) {
      insertBreadcrumb(db, sealer, key, cloudCrumb(`cloudtok${i}`, { username: "svc_files" }), new Date(), testPassword, file("x\n"));
    }
    expect(passwordCandidatesByUsername(db, key, "SVC_FILES").map((r) => r.id)).toEqual([real.id]);
    // Captured on another honeypot (no row targets it), so only age orders the candidates.
    const offered: string[] = [];
    const found = store.findBreadcrumbByNtlmResponse(
      db,
      sealer,
      key,
      { user: "svc_files" },
      "othertokenx",
      (_c, candidate) => (offered.push(candidate), candidate === pw),
      quiet.warn,
    );
    expect(found?.id).toBe(real.id);
    // Still 16 verifications: the empty slots are padded, never filled by a cloud row.
    expect(offered).toHaveLength(MAX_PASSWORD_CANDIDATES);
  });

  it("one cloud token backs one breadcrumb, in any state: cloudTokenBacked, and the index settles a race", () => {
    const { db, sealer, key } = memory();
    expect(cloudTokenBacked(db, "cloudtokena")).toBe(false);
    const first = insertBreadcrumb(db, sealer, key, cloudCrumb("cloudtokena"), new Date(), testPassword, file("x\n"));
    expect(cloudTokenBacked(db, "cloudtokena")).toBe(true);
    expect(cloudTokenBacked(db, "cloudtokenb")).toBe(false);
    // A sensor breadcrumb whose target token has the id is not a cloud one.
    insertBreadcrumb(db, sealer, key, crumb({ targetTokenId: "cloudtokenb" }), new Date(), testPassword);
    expect(cloudTokenBacked(db, "cloudtokenb")).toBe(false);
    // The insert, past every check (a race), is refused by the index: another profile, or the same one.
    for (const username of ["ops", "deploy"]) {
      expect(() =>
        insertBreadcrumb(db, sealer, key, cloudCrumb("cloudtokena", { username, agentId: "agt_c" }), new Date(), testPassword, file("y\n")),
      ).toThrow(BreadcrumbCloudTokenInUseError);
    }
    // In every state, final ones too.
    for (const state of BREADCRUMB_STATES) {
      setRow(db, first.id, { state });
      expect(cloudTokenBacked(db, "cloudtokena"), state).toBe(true);
      expect(() =>
        insertBreadcrumb(db, sealer, key, cloudCrumb("cloudtokena", { username: "deploy" }), new Date(), testPassword, file("y\n")),
      ).toThrow(BreadcrumbCloudTokenInUseError);
    }
    // Whichever index SQLite names, a cloud insert refused on its target is the token in use:
    // here only the user-name index holds (a live row of another kind on that target and name).
    insertBreadcrumb(db, sealer, key, crumb({ targetTokenId: "cloudtokenc", username: "ops" }), new Date(), testPassword);
    expect(() =>
      insertBreadcrumb(db, sealer, key, cloudCrumb("cloudtokenc", { username: "ops" }), new Date(), testPassword, file("z\n")),
    ).toThrow(BreadcrumbCloudTokenInUseError);
    expect(cloudBreadcrumbIds(db)).toEqual(new Map([["cloudtokena", first.id]]));
    expect(cloudBreadcrumbIds(db, ["cloudtokena", "cloudtokenb"])).toEqual(new Map([["cloudtokena", first.id]]));
    expect(cloudBreadcrumbIds(db, [])).toEqual(new Map());
    // A write around the code is refused too.
    expect(() =>
      clientOf(db)
        .prepare("UPDATE breadcrumbs SET kind = 'azure_profile', target_token_id = 'cloudtokena' WHERE id != ?")
        .run(first.id),
    ).toThrow(/UNIQUE/);
  });

  describe("its cloud token is held while its file was ever written, or may have been", () => {
    const AT = new Date("2026-12-12T10:00:00.000Z");
    // The agent's text for a plant its host writer refused before writing (hostwrite.Refusal.Error()).
    const NOT_OURS =
      "path refused (exists_not_ours): a file is at /home/alice/.aws/credentials that this agent did not create; it is used only while its bytes are exactly what was asked for";
    const plantOn = (db: Db, sealer: Sealer, key: BreadcrumbKey, token: string, agentId = "agt_a") =>
      insertBreadcrumb(db, sealer, key, cloudCrumb(token, { agentId }), AT, testPassword, file("[ops]\n"));
    const report = (db: Db, id: string, error: string | null, agentId = "agt_a") => {
      const to = error === null ? "planted" : "refused";
      const from = store.DELIVERED_STATES.filter((f) => BREADCRUMB_TRANSITIONS[f].includes(to));
      return setBreadcrumbState(db, id, { state: to, error, at: AT }, { agentId, from });
    };
    /** Retire, then abandon a retirement never confirmed. */
    const endUnconfirmed = (db: Db, id: string, agentId = "agt_a") => {
      expect(beginRetire(db, id, AT, { agentId })).not.toBeNull();
      expect(abandonBreadcrumb(db, id, AT, { agentId })).toBe(true);
    };
    const taken = (db: Db, sealer: Sealer, key: BreadcrumbKey, token: string) => {
      expect(cloudTokenBacked(db, token)).toBe(true);
      expect(() => plantOn(db, sealer, key, token, "agt_b")).toThrow(BreadcrumbCloudTokenInUseError);
    };

    it("refused by the agent before any write, then ended: the token is free, on any agent; the new row is the token's", () => {
      const { db, sealer, key } = memory();
      const first = plantOn(db, sealer, key, "cloudtokena");
      expect(rowOf(db, first.id)).toMatchObject({ write_state: "none", released_at: null });
      store.noteBreadcrumbsDelivered(db, [first.id]);
      expect(rowOf(db, first.id).write_state).toBe("delivered");
      expect(report(db, first.id, NOT_OURS)).toBe(true);
      expect(rowOf(db, first.id).write_state).toBe("refused");
      // While it is live the token stays reserved: retiring too.
      taken(db, sealer, key, "cloudtokena");
      expect(beginRetire(db, first.id, AT, { agentId: "agt_a" })).not.toBeNull();
      taken(db, sealer, key, "cloudtokena");
      expect(abandonBreadcrumb(db, first.id, AT, { agentId: "agt_a" })).toBe(true);
      expect(rowOf(db, first.id)).toMatchObject({ state: "abandoned", released_at: AT.toISOString() });
      expect(cloudTokenBacked(db, "cloudtokena")).toBe(false);
      // A released row carried no key: nothing is linked to it, and the token's status names none.
      expect(store.findCloudBreadcrumb(db, "cloudtokena")).toBeNull();
      expect(cloudBreadcrumbIds(db, ["cloudtokena"])).toEqual(new Map());
      const second = plantOn(db, sealer, key, "cloudtokena", "agt_b");
      taken(db, sealer, key, "cloudtokena");
      expect(store.findCloudBreadcrumb(db, "cloudtokena")?.id).toBe(second.id);
      expect(cloudBreadcrumbIds(db)).toEqual(new Map([["cloudtokena", second.id]]));
      expect(cloudBreadcrumbIds(db, ["cloudtokena"])).toEqual(new Map([["cloudtokena", second.id]]));
      // Both are listed, each as it is.
      const listed = listBreadcrumbs(db).filter((r) => r.targetTokenId === "cloudtokena");
      expect(listed.map((r) => [r.id, r.state, r.releasedAt]).sort()).toEqual(
        [
          [first.id, "abandoned", AT.toISOString()],
          [second.id, "pending", null],
        ].sort(),
      );
      // A proof of a write that comes late is kept, and frees nothing back: the release stands.
      expect(store.noteBreadcrumbTriggered(db, first.tokenId, "agt_a")).toBe(1);
      expect(rowOf(db, first.id)).toMatchObject({ write_state: "written", released_at: AT.toISOString() });
      expect(store.findCloudBreadcrumb(db, "cloudtokena")?.id).toBe(second.id);
    });

    it("never delivered, then orphaned or retired with nothing there: free", () => {
      const { db, sealer, key } = memory();
      const a = plantOn(db, sealer, key, "cloudtokena");
      expect(orphanBreadcrumbsOfAgent(db, "agt_a", AT)).toEqual([a.id]);
      expect(cloudTokenBacked(db, "cloudtokena")).toBe(false);
      const b = plantOn(db, sealer, key, "cloudtokenb");
      const removal = beginRetire(db, b.id, AT, { agentId: "agt_a" });
      expect(settleRemoval(db, "agt_a", removal!, { state: "retired", at: AT })).toBe(b.id);
      expect(cloudTokenBacked(db, "cloudtokenb")).toBe(false);
    });

    it("once written, held for ever: confirmed, then refused, retired, abandoned", () => {
      const { db, sealer, key } = memory();
      const r = plantOn(db, sealer, key, "cloudtokena");
      store.noteBreadcrumbsDelivered(db, [r.id]);
      expect(report(db, r.id, null)).toBe(true);
      expect(rowOf(db, r.id).write_state).toBe("written");
      // A later start refused (the file was replaced): the write happened all the same.
      expect(report(db, r.id, NOT_OURS)).toBe(true);
      expect(rowOf(db, r.id).write_state).toBe("written");
      const removal = beginRetire(db, r.id, AT, { agentId: "agt_a" });
      expect(settleRemoval(db, "agt_a", removal!, { state: "retired", at: AT })).toBe(r.id);
      expect(rowOf(db, r.id).released_at).toBeNull();
      taken(db, sealer, key, "cloudtokena");
    });

    it("a lost confirmation counts as a write: delivered, neither confirmed nor refused, then ended", () => {
      const { db, sealer, key } = memory();
      const r = plantOn(db, sealer, key, "cloudtokena");
      store.noteBreadcrumbsDelivered(db, [r.id]);
      endUnconfirmed(db, r.id);
      expect(rowOf(db, r.id)).toMatchObject({ state: "abandoned", write_state: "delivered", released_at: null });
      taken(db, sealer, key, "cloudtokena");
      const o = plantOn(db, sealer, key, "cloudtokenb");
      store.noteBreadcrumbsDelivered(db, [o.id]);
      orphanBreadcrumbsOfAgent(db, "agt_a", AT);
      taken(db, sealer, key, "cloudtokenb");
    });

    it("a failure that says the file was written, or is no refusal of the host writer, proves no refusal", () => {
      const written = [
        "path refused (changed_since_written): /home/alice/.aws/credentials was written by this agent and has changed since; it is left as it is",
        "path refused (not_regular): /home/alice/.aws/credentials was written by this agent but is no longer a regular file with one link",
        "path refused (in_use): /home/alice/.aws/credentials was written by this agent but could not be read now (the sensor tries again every 5s)",
        "path refused (denied): /home/alice/.aws is now a refused location (under /etc); the file this agent wrote there is left where it is",
        "cannot watch /home/alice/.aws/credentials: permission denied",
        "/home/alice/.aws/credentials was deleted; the sensor stopped: change the sensor, or disable and enable it, to plant it again",
        "panic: runtime error",
        "the agent reported a failure",
      ];
      for (const error of written) {
        const { db, sealer, key } = memory();
        const r = plantOn(db, sealer, key, "cloudtokena");
        store.noteBreadcrumbsDelivered(db, [r.id]);
        report(db, r.id, error);
        expect(rowOf(db, r.id).write_state, error).toBe("delivered");
        endUnconfirmed(db, r.id);
        expect(cloudTokenBacked(db, "cloudtokena"), error).toBe(true);
      }
      // A refusal before the write followed by another failure: the last word is not a refusal.
      const { db, sealer, key } = memory();
      const r = plantOn(db, sealer, key, "cloudtokena");
      store.noteBreadcrumbsDelivered(db, [r.id]);
      report(db, r.id, NOT_OURS);
      report(db, r.id, "panic: runtime error");
      endUnconfirmed(db, r.id);
      taken(db, sealer, key, "cloudtokena");
    });

    it("preWriteRefusal: the host writer's refusals that come before any write, and nothing else", () => {
      for (const reason of ["exists_not_ours", "denied", "parent_outside_home", "not_absolute", "manifest_full", "unavailable", "bad_segment"]) {
        expect(store.preWriteRefusal(`path refused (${reason}): /home/alice/.aws/credentials is refused`), reason).toBe(true);
      }
      expect(store.preWriteRefusal(NOT_OURS)).toBe(true);
      for (const text of [
        "path refused (changed_since_written): x",
        "path refused (not_regular): x",
        "path refused (in_use): x",
        "path refused (denied): /a is now a refused location (x); the file this agent wrote there is left where it is",
        "path refused (exists_not_ours): x was written by this agent",
        " path refused (denied): x",
        "path refused (DENIED): x",
        "error: path refused (denied): x",
        "",
      ]) {
        expect(store.preWriteRefusal(text), text).toBe(false);
      }
      expect(store.preWriteRefusal(null)).toBe(false);
    });

    it("preWriteRefusal: a text as long as the agent's cut may have lost its words of a write, so it proves no refusal", () => {
      // The agent cuts a state error to 500 bytes (agent/internal/sensors/guard.go, maxStateError = 500, truncateUTF8),
      // backing off up to 3 bytes so as not to split a character: 497 bytes or more may have been cut.
      expect(store.AGENT_STATE_ERROR_MAX_BYTES).toBe(500);
      const head = "path refused (denied): ";
      const longPath = `/home/alice/${"d".repeat(600)}/credentials`;
      const full = `${head}${longPath} is now a refused location (under /etc); the file this agent wrote there is left where it is`;
      const cut = Buffer.from(full).subarray(0, 500).toString();
      expect(cut).not.toMatch(/this agent wrote/);
      expect(store.preWriteRefusal(cut)).toBe(false);
      const pad = (bytes: number) => `${head}/home/alice/.aws/${"x".repeat(bytes - Buffer.byteLength(head) - 17)}`;
      expect(Buffer.byteLength(pad(496))).toBe(496);
      expect(store.preWriteRefusal(pad(496))).toBe(true);
      expect(store.preWriteRefusal(pad(497))).toBe(false);
      expect(store.preWriteRefusal(pad(500))).toBe(false);
      // Counted in bytes: 165 three-byte characters are 495 bytes.
      const wide = `${head}${"é".repeat(1)}${"€".repeat(158)}`;
      expect(Buffer.byteLength(wide)).toBe(23 + 2 + 474);
      expect(store.preWriteRefusal(wide)).toBe(false);
    });

    it("a removal that found the file, or a trigger from it, proves the write", () => {
      const { db, sealer, key } = memory();
      // removed: the agent took away the file it wrote.
      const a = plantOn(db, sealer, key, "cloudtokena");
      store.noteBreadcrumbsDelivered(db, [a.id]);
      report(db, a.id, NOT_OURS);
      const ra = beginRetire(db, a.id, AT, { agentId: "agt_a" });
      expect(settleRemoval(db, "agt_a", ra!, { state: "retired", at: AT, wrote: true })).toBe(a.id);
      expect(rowOf(db, a.id).write_state).toBe("written");
      taken(db, sealer, key, "cloudtokena");
      // changed: it was there and changed; abandoned after.
      const b = plantOn(db, sealer, key, "cloudtokenb");
      store.noteBreadcrumbsDelivered(db, [b.id]);
      report(db, b.id, NOT_OURS);
      const rb = beginRetire(db, b.id, AT, { agentId: "agt_a" });
      expect(settleRemoval(db, "agt_a", rb!, { state: "retire_refused", error: "changed: x", at: AT, wrote: true })).toBe(b.id);
      expect(abandonBreadcrumb(db, b.id, AT, { agentId: "agt_a" })).toBe(true);
      taken(db, sealer, key, "cloudtokenb");
      // A trigger on its reference token from its agent; another agent's is nothing.
      const c = plantOn(db, sealer, key, "cloudtokenc");
      store.noteBreadcrumbsDelivered(db, [c.id]);
      report(db, c.id, NOT_OURS);
      expect(store.noteBreadcrumbTriggered(db, c.tokenId, "agt_b")).toBe(0);
      expect(store.noteBreadcrumbTriggered(db, "othertoken", "agt_a")).toBe(0);
      expect(rowOf(db, c.id).write_state).toBe("refused");
      expect(store.noteBreadcrumbTriggered(db, c.tokenId, "agt_a")).toBe(1);
      expect(store.noteBreadcrumbTriggered(db, c.tokenId, "agt_a")).toBe(0); // once
      endUnconfirmed(db, c.id);
      taken(db, sealer, key, "cloudtokenc");
    });

    it("a refusal by the API itself (nothing sent) leaves what is known of the write as it was", () => {
      const { db, sealer, key } = memory();
      const apiRefuses = (id: string) =>
        setBreadcrumbState(
          db,
          id,
          { state: "refused", error: "refused by the host path rules: under /etc", at: AT, by: "api" },
          { agentId: "agt_a", from: store.DELIVERED_STATES.filter((f) => BREADCRUMB_TRANSITIONS[f].includes("refused")) },
        );
      // Never sent: still none, and it frees its token when it ends.
      const a = plantOn(db, sealer, key, "cloudtokena");
      expect(apiRefuses(a.id)).toBe(true);
      expect(rowOf(db, a.id)).toMatchObject({ state: "refused", write_state: "none" });
      endUnconfirmed(db, a.id);
      expect(cloudTokenBacked(db, "cloudtokena")).toBe(false);
      // Sent before: still delivered (it may have been written), held.
      const b = plantOn(db, sealer, key, "cloudtokenb");
      store.noteBreadcrumbsDelivered(db, [b.id]);
      expect(apiRefuses(b.id)).toBe(true);
      expect(rowOf(db, b.id).write_state).toBe("delivered");
      endUnconfirmed(db, b.id);
      taken(db, sealer, key, "cloudtokenb");
      // Refused by the agent before a write, then by the API: still refused, free at its end.
      const c = plantOn(db, sealer, key, "cloudtokenc");
      store.noteBreadcrumbsDelivered(db, [c.id]);
      report(db, c.id, NOT_OURS);
      expect(apiRefuses(c.id)).toBe(true);
      expect(rowOf(db, c.id).write_state).toBe("refused");
      endUnconfirmed(db, c.id);
      expect(cloudTokenBacked(db, "cloudtokenc")).toBe(false);
      // Confirmed before: still written.
      const d = plantOn(db, sealer, key, "cloudtokend");
      store.noteBreadcrumbsDelivered(db, [d.id]);
      report(db, d.id, null);
      expect(apiRefuses(d.id)).toBe(true);
      expect(rowOf(db, d.id).write_state).toBe("written");
    });

    it("a sensor breadcrumb's row is never released", () => {
      const { db, sealer, key } = memory();
      const r = insertBreadcrumb(db, sealer, key, crumb(), AT, testPassword);
      store.noteBreadcrumbsDelivered(db, [r.id]);
      report(db, r.id, NOT_OURS);
      endUnconfirmed(db, r.id);
      expect(rowOf(db, r.id).released_at).toBeNull();
    });
  });
});

describe("two breadcrumbs never share a password", () => {
  it("a draw that repeats a stored password is drawn again", () => {
    const { db, sealer, key } = memory();
    const p1 = testPassword();
    const p2 = testPassword();
    insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => p1);
    const second = drawing([p1, p2]);
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), second.generate);
    expect(second.draws).toEqual([p1, p2]);
    expect(breadcrumbPassword(db, sealer, id)).toBe(p2);
  });

  it(`gives up after ${PASSWORD_DRAWS} draws that all repeat, and stores nothing`, () => {
    const { db, sealer, key } = memory();
    const p1 = testPassword();
    insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => p1);
    const stuck = drawing([p1]);
    expect(() => insertBreadcrumb(db, sealer, key, crumb(), new Date(), stuck.generate)).toThrow(
      BreadcrumbPasswordCollisionError,
    );
    expect(stuck.draws).toHaveLength(PASSWORD_DRAWS);
    expect(count(db)).toBe(1);
  });

  it("the database refuses a second row with the same HMAC, whatever the code does", () => {
    const { db, sealer, key } = memory();
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    const row = rowOf(db, id);
    expect(() =>
      insertRaw(db, { ...row, id: "brc_copy", token_id: "othertoken2", username: "other", username_folded: "other" }),
    ).toThrow(/UNIQUE constraint failed: breadcrumbs\.password_hmac/);
  });
});

describe("one user name per target", () => {
  it("is refused for the same target and allowed for another", () => {
    const { db, sealer, key } = memory();
    insertBreadcrumb(db, sealer, key, crumb({ username: "svc_backup", targetTokenId: "targettokena" }), new Date(), testPassword);
    expect(() =>
      insertBreadcrumb(db, sealer, key, crumb({ username: "svc_backup", targetTokenId: "targettokena" }), new Date(), testPassword),
    ).toThrow(BreadcrumbUsernameInUseError);
    insertBreadcrumb(db, sealer, key, crumb({ username: "svc_backup", targetTokenId: "targettokenb" }), new Date(), testPassword);
    expect(count(db)).toBe(2);
  });

  it("a write around the code is refused too: the unique index, and the user-name check", () => {
    const { db, sealer, key } = memory();
    const { id } = insertBreadcrumb(db, sealer, key, crumb({ username: "svc_backup" }), new Date(), testPassword);
    const fresh = { ...rowOf(db, id), id: "brc_other", token_id: "othertoken2", password_hmac: "0".repeat(64) };
    expect(() => insertRaw(db, fresh)).toThrow(
      /UNIQUE constraint failed: breadcrumbs\.target_token_id, breadcrumbs\.username_folded/,
    );
    for (const [username, folded] of [
      ["Svc_backup", "svc_backup"],
      ["Svc_backup", "Svc_backup"],
      ["ünal", "ünal"],
      ["Ünal", "ünal"],
      ["ab", "ab"],
      ["svc_other", "svc_backup"],
    ] as const) {
      expect(() => insertRaw(db, { ...fresh, username, username_folded: folded })).toThrow(/CHECK constraint failed/);
    }
    expect(() => insertRaw(db, { ...fresh, username: "svc_other", username_folded: "svc_other", password_hmac: "abc" })).toThrow(
      /CHECK constraint failed/,
    );
  });

  it("folds a captured user name's ASCII letters, so it is compared with the stored name", () => {
    expect(foldUsername("SVC_Backup-01.X")).toBe("svc_backup-01.x");
    expect(foldUsername("ÜNAL")).toBe("Ünal");
  });
});

describe("finding a breadcrumb by password", () => {
  it("is one equality query on the password_hmac index", () => {
    const { db, sealer, key } = memory();
    for (let i = 0; i < 50; i++) insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    clientOf(db).exec("ANALYZE");
    const query = passwordLookupSql(db, key, passwordHmac(key, testPassword()));
    const plan = clientOf(db)
      .prepare(`EXPLAIN QUERY PLAN ${query.sql}`)
      .all(...(query.params as unknown[])) as { detail: string }[];
    expect(plan.map((p) => p.detail)).toEqual([
      "SEARCH breadcrumbs USING INDEX breadcrumbs_password_hmac_idx (password_hmac=?)",
    ]);
  });

  it("computes the HMAC once whether or not the password is planted", () => {
    const { db, sealer, key } = memory();
    let calls = 0;
    const hmac = (k: BreadcrumbKey, p: string) => ((calls += 1), passwordHmac(k, p));
    expect(findBreadcrumbByPassword(db, key, testPassword(), { hmac, ...quiet })).toBeNull(); // empty table
    expect(calls).toBe(1);
    const pw = testPassword();
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => pw);
    expect(findBreadcrumbByPassword(db, key, pw, { hmac, ...quiet })?.id).toBe(id);
    expect(findBreadcrumbByPassword(db, key, testPassword(), { hmac, ...quiet })).toBeNull();
    expect(calls).toBe(3);
  });

  it("returns no secret column; a row under another key, or marked unusable, never matches", () => {
    const { db, sealer, key } = memory();
    const pw = testPassword();
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => pw);
    const found = findBreadcrumbByPassword(db, key, pw, quiet);
    expect(found?.id).toBe(id);
    expectNoSecrets([found]);
    setRow(db, id, { password_unusable: "does_not_open" });
    expect(findBreadcrumbByPassword(db, key, pw, quiet)).toBeNull();
    setRow(db, id, { password_unusable: null, hmac_key_id: "m:0000000000000000" });
    expect(findBreadcrumbByPassword(db, key, pw, quiet)).toBeNull();
  });

  it("notices rows under another API process's key, checks at most once a minute, and says so once", () => {
    const { db, sealer, key } = memory();
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    // This process holds another key: another process with another master key wrote the rows.
    const mine = loadBreadcrumbKey(db, randomBytes(32), new Date());
    let t = 1_000_000;
    const warnings: string[] = [];
    const opts = { warn: (m: string) => warnings.push(m), now: () => t };
    const pw = testPassword();

    expect(findBreadcrumbByPassword(db, mine, pw, opts)).toBeNull();
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain(id);
    expect(warnings[0]).toContain("one API process per database");
    t += KEY_DRIFT_CHECK_MS + 1;
    findBreadcrumbByPassword(db, mine, pw, opts);
    expect(warnings).toHaveLength(1); // still so, already said

    // This process's start moves the rows to its key: the next check finds nothing.
    rekeyBreadcrumbs(db, sealer, mine, new Date(), quiet);
    t += KEY_DRIFT_CHECK_MS + 1;
    findBreadcrumbByPassword(db, mine, pw, opts);
    expect(warnings).toHaveLength(1);

    // The other process moves them back: not seen until the minute is up, then said again.
    setRow(db, id, { hmac_key_id: key.id });
    t += 1000;
    findBreadcrumbByPassword(db, mine, pw, opts);
    expect(warnings).toHaveLength(1);
    t += KEY_DRIFT_CHECK_MS;
    findBreadcrumbByPassword(db, mine, pw, opts);
    expect(warnings).toHaveLength(2);
    expect(warnings.join("\n")).not.toContain(pw);
  });
});

describe("what the store exports", () => {
  it("exports no query builder, table or column: the lookup's SQL only as plain data", () => {
    const { db, key } = memory();
    const isBuilder = (v: unknown) =>
      typeof v === "object" && v !== null && (typeof (v as { toSQL?: unknown }).toSQL === "function" || "config" in v);
    for (const [name, value] of Object.entries(store)) {
      expect(is(value, Table), name).toBe(false);
      expect(is(value, Column), name).toBe(false);
      expect(is(value, SQL), name).toBe(false);
      expect(isBuilder(value), name).toBe(false);
    }
    expect(Object.keys(store)).not.toContain("passwordLookup");
    const q = passwordLookupSql(db, key, "0".repeat(64));
    expect(Object.keys(q).sort()).toEqual(["params", "sql"]);
    expect(typeof q.sql).toBe("string");
    expect(isBuilder(q)).toBe(false);
  });
});

describe("the two-process check inside transactions", () => {
  it("scans and warns at most once a minute per key, whatever handle each lookup is given", () => {
    const { db, sealer, key } = memory();
    insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    const mine = loadBreadcrumbKey(db, randomBytes(32), new Date());
    let t = 5_000_000;
    const warnings: string[] = [];
    const opts = { warn: (m: string) => warnings.push(m), now: () => t };
    for (let i = 0; i < 200; i++) {
      // Every transaction hands the callback a new handle.
      db.transaction((tx) => findBreadcrumbByPassword(tx, mine, testPassword(), opts));
      t += 10;
    }
    expect(warnings).toHaveLength(1);
    t += KEY_DRIFT_CHECK_MS;
    db.transaction((tx) => findBreadcrumbByPassword(tx, mine, testPassword(), opts));
    findBreadcrumbByPassword(db, mine, testPassword(), opts);
    expect(warnings).toHaveLength(1); // still so: said once
  });
});

describe("the migration from a table without stored files (4e57f48)", () => {
  it("adds content, template_version and removal_id, twice without harm, and keeps the rows as they were", () => {
    const { db, sealer, key } = memory();
    const pw = testPassword();
    const r = insertBreadcrumb(db, sealer, key, crumb({ agentId: "agt_a" }), new Date(), () => pw);
    const client = clientOf(db);
    // The table as 4e57f48 made it: none of the three columns.
    for (const c of ["content", "template_version", "removal_id"]) client.exec(`ALTER TABLE breadcrumbs DROP COLUMN ${c}`);
    // And its user-name index over every row.
    client.exec("DROP INDEX breadcrumbs_target_username_live_idx");
    client.exec("CREATE UNIQUE INDEX breadcrumbs_target_username_idx ON breadcrumbs (target_token_id, username_folded)");
    const old = rowOf(db, r.id);
    expect(old).not.toHaveProperty("content");
    migrate(db);
    migrate(db);
    const cols = (client.prepare("PRAGMA table_info(breadcrumbs)").all() as { name: string }[]).map((c) => c.name);
    for (const c of ["content", "template_version", "removal_id"]) expect(cols.filter((n) => n === c)).toHaveLength(1);
    const indexNames = (client.pragma("index_list(breadcrumbs)") as { name: string }[]).map((i) => i.name);
    expect(indexNames).toContain("breadcrumbs_target_username_live_idx");
    expect(indexNames).not.toContain("breadcrumbs_target_username_idx");
    expect(rowOf(db, r.id)).toEqual({ ...old, content: null, template_version: null, removal_id: null });
    // Such a row has no file to deliver, and its password still opens.
    expect(contentFor(db, sealer, "agt_a", r.id)).toBeNull();
    expect(breadcrumbPassword(db, sealer, r.id)).toBe(pw);
    expect(listRemovals(db, "agt_a", 64)).toEqual([]);
  });
});

describe("the migration to a cloud token's release (write_state, released_at)", () => {
  it("adds both columns and the new index, twice without harm; a row from before counts as written", () => {
    const { db, sealer, key } = memory();
    const at = new Date("2026-12-12T10:00:00.000Z");
    const cloud = (token: string) =>
      crumb({ kind: "aws_profile", targetAgentId: "", targetTokenId: token, targetKind: "aws", targetHost: "", targetPort: 0, username: "ops" });
    const r = insertBreadcrumb(db, sealer, key, cloud("cloudtokena"), at, testPassword, { version: 1, render: () => "[ops]\n" });
    const client = clientOf(db);
    // The table as the build before made it: neither column, and the index over every cloud row.
    client.exec("DROP INDEX breadcrumbs_cloud_token_reserved_idx");
    client.exec("DROP INDEX breadcrumbs_token_idx");
    for (const c of ["write_state", "released_at"]) client.exec(`ALTER TABLE breadcrumbs DROP COLUMN ${c}`);
    client.exec("CREATE UNIQUE INDEX breadcrumbs_cloud_token_idx ON breadcrumbs (target_token_id) WHERE kind IN ('aws_profile','azure_profile')");
    const old = rowOf(db, r.id);
    expect(old).not.toHaveProperty("write_state");
    migrate(db);
    migrate(db);
    const cols = (client.prepare("PRAGMA table_info(breadcrumbs)").all() as { name: string }[]).map((c) => c.name);
    for (const c of ["write_state", "released_at"]) expect(cols.filter((n) => n === c)).toHaveLength(1);
    const indexNames = (client.pragma("index_list(breadcrumbs)") as { name: string }[]).map((i) => i.name);
    expect(indexNames).toContain("breadcrumbs_cloud_token_reserved_idx");
    expect(indexNames).toContain("breadcrumbs_token_idx");
    expect(indexNames).not.toContain("breadcrumbs_cloud_token_idx");
    expect(rowOf(db, r.id)).toEqual({ ...old, write_state: null, released_at: null });
    // Whatever its agent says now, an older row is held as written: refused, retired, abandoned, still the token's.
    setBreadcrumbState(
      db,
      r.id,
      { state: "refused", error: "path refused (exists_not_ours): x", at },
      { agentId: "agt_a", from: store.DELIVERED_STATES },
    );
    expect(beginRetire(db, r.id, at, { agentId: "agt_a" })).not.toBeNull();
    expect(abandonBreadcrumb(db, r.id, at, { agentId: "agt_a" })).toBe(true);
    expect(rowOf(db, r.id)).toMatchObject({ write_state: null, released_at: null });
    expect(cloudTokenBacked(db, "cloudtokena")).toBe(true);
    expect(() =>
      insertBreadcrumb(db, sealer, key, cloud("cloudtokena"), at, testPassword, { version: 1, render: () => "[ops]\n" }),
    ).toThrow(BreadcrumbCloudTokenInUseError);
  });
});

describe("the rendered file", () => {
  const renderer = (version = 1) => ({ version, render: (pw: string) => `Host srv02\n  User svc\n# ${pw}\n` });

  it("is stored sealed with its template version, and opened only for the agent that plants it", () => {
    const { db, sealer, key } = memory();
    const pw = testPassword();
    const r = insertBreadcrumb(db, sealer, key, crumb({ agentId: "agt_a" }), new Date(), () => pw, renderer(3));
    const raw = rowOf(db, r.id) as RawRow & { content: string; template_version: number };
    expect(raw.content.startsWith(SEALED_PREFIX)).toBe(true);
    expect(raw.content).not.toContain(pw);
    expect(raw.template_version).toBe(3);
    expect(r.templateVersion).toBe(3);
    expect(r).not.toHaveProperty("content");
    expect(contentFor(db, sealer, "agt_a", r.id)).toBe(`Host srv02\n  User svc\n# ${pw}\n`);
    expect(contentFor(db, sealer, "agt_b", r.id)).toBeNull();
    expect(contentFor(db, sealer, "agt_a", "brc_unknown")).toBeNull();
    // A row stored without a file has none to deliver.
    const bare = insertBreadcrumb(db, sealer, key, crumb({ agentId: "agt_a" }), new Date(), testPassword);
    expect(contentFor(db, sealer, "agt_a", bare.id)).toBeNull();
  });

  it("is rendered with each drawn password, and a file that is empty, too large or looks sealed is refused", () => {
    const { db, sealer, key } = memory();
    const taken = testPassword();
    insertBreadcrumb(db, sealer, key, crumb(), new Date(), () => taken);
    const fresh = testPassword();
    const seen: string[] = [];
    const { generate } = drawing([taken, fresh]);
    const r = insertBreadcrumb(db, sealer, key, crumb({ agentId: "agt_a" }), new Date(), generate, {
      version: 1,
      render: (p) => (seen.push(p), `pw ${p}\n`),
    });
    expect(seen).toEqual([taken, fresh]);
    expect(contentFor(db, sealer, "agt_a", r.id)).toBe(`pw ${fresh}\n`);
    const before = count(db);
    for (const render of [() => "", () => "x".repeat(8193), () => `${SEALED_PREFIX}abc`]) {
      expect(() => insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword, { version: 1, render })).toThrow();
    }
    expect(() => insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword, { version: 0, render: () => "x" })).toThrow();
    expect(count(db)).toBe(before);
  });

  it("a stored file that does not open is named at start, in a warning and the audit row", () => {
    const { db, sealer, key } = memory();
    const a = insertBreadcrumb(db, sealer, key, crumb({ agentId: "agt_a" }), new Date(), testPassword, renderer());
    const b = insertBreadcrumb(db, sealer, key, crumb({ agentId: "agt_a" }), new Date(), testPassword, renderer());
    setRow(db, b.id, { content: (rowOf(db, a.id) as RawRow & { content: string }).content });
    const warnings: string[] = [];
    const result = rekeyBreadcrumbs(db, sealer, key, new Date(), { warn: (m) => warnings.push(m) });
    expect(result.contentUnreadable).toEqual([b.id]);
    expect(result.unreadable).toEqual([]);
    expect(warnings.join("\n")).toContain(b.id);
    expect(() => contentFor(db, sealer, "agt_a", b.id)).toThrow(SealError);
  });
});

describe("reading and changing rows without the secret columns", () => {
  function planted() {
    const { db, sealer, key } = memory();
    const at = (n: number) => new Date(Date.UTC(2026, 11, 1, 0, 0, n));
    const a1 = insertBreadcrumb(db, sealer, key, crumb({ agentId: "agt_a", targetTokenId: "tgt1", username: "svc_one" }), at(1), testPassword);
    const a2 = insertBreadcrumb(db, sealer, key, crumb({ agentId: "agt_a", targetTokenId: "tgt2", username: "svc_one" }), at(2), testPassword);
    const c1 = insertBreadcrumb(db, sealer, key, crumb({ agentId: "agt_c", targetTokenId: "tgt1", username: "svc_two" }), at(3), testPassword);
    return { db, sealer, key, a1, a2, c1 };
  }

  it("get, list (newest first, by agent, by state, bounded) and count", () => {
    const { db, a1, a2, c1 } = planted();
    expect(getBreadcrumb(db, a1.id)?.id).toBe(a1.id);
    expect(getBreadcrumb(db, "brc_unknown")).toBeNull();
    expect(listBreadcrumbs(db).map((r) => r.id)).toEqual([c1.id, a2.id, a1.id]);
    expect(listBreadcrumbs(db, { agentId: "agt_a" }).map((r) => r.id)).toEqual([a2.id, a1.id]);
    expect(listBreadcrumbs(db, { limit: 1 }).map((r) => r.id)).toEqual([c1.id]);
    expect(listBreadcrumbs(db, { states: ["planted"] })).toEqual([]);
    expect(countBreadcrumbs(db, "agt_a")).toBe(2);
    expect(countBreadcrumbs(db, "agt_a", ["pending"])).toBe(2);
    expect(countBreadcrumbs(db, "agt_a", ["planted"])).toBe(0);
    expectNoSecrets([getBreadcrumb(db, a1.id), ...listBreadcrumbs(db)]);
  });

  it("sets a reported state with its error and time; the agent and from-state guards hold", () => {
    const { db, a1, c1 } = planted();
    const at = new Date(Date.UTC(2026, 11, 2));
    expect(setBreadcrumbState(db, a1.id, { state: "refused", error: "e".repeat(MAX_STATE_ERROR + 50), at }, { agentId: "agt_a", from: ["pending"] })).toBe(true);
    expect(getBreadcrumb(db, a1.id)).toMatchObject({ state: "refused", stateError: "e".repeat(MAX_STATE_ERROR), stateAt: at.toISOString() });
    // Another agent's report does not move it; nor does a change from a state it is not in.
    expect(setBreadcrumbState(db, a1.id, { state: "planted", at }, { agentId: "agt_c", from: ["refused"] })).toBe(false);
    expect(setBreadcrumbState(db, a1.id, { state: "planted", at }, { agentId: "agt_a", from: ["pending"] })).toBe(false);
    expect(setBreadcrumbState(db, a1.id, { state: "planted", error: null, at }, { agentId: "agt_a", from: ["pending", "refused"] })).toBe(true);
    expect(getBreadcrumb(db, a1.id)).toMatchObject({ state: "planted", stateError: null, retiredAt: null });
    expect(getBreadcrumb(db, c1.id)?.state).toBe("pending");
  });

  it("allows only the transitions of its table, and every change names its agent and its from-states", () => {
    const { db, a1 } = planted();
    const at = new Date();
    expect(BREADCRUMB_TRANSITIONS.retired).toEqual([]);
    expect(BREADCRUMB_TRANSITIONS.orphaned).toEqual([]);
    // A change the table does not allow is a programming error, refused before any write.
    expect(() => setBreadcrumbState(db, a1.id, { state: "planted", at }, { agentId: "agt_a", from: ["retired"] })).toThrow(/retired to planted/);
    expect(() => setBreadcrumbState(db, a1.id, { state: "refused", at }, { agentId: "agt_a", from: ["retiring"] })).toThrow();
    expect(() => setBreadcrumbState(db, a1.id, { state: "planted", at }, { agentId: "agt_a", from: [] })).toThrow();
    // States the route cannot set directly: retiring goes through beginRetire, retired through settleRemoval.
    expect(() =>
      setBreadcrumbState(db, a1.id, { state: "retired" as "planted", at }, { agentId: "agt_a", from: ["pending"] }),
    ).toThrow();
    expect(getBreadcrumb(db, a1.id)?.state).toBe("pending");
  });

  it("takes every function's from-states from the table: retire, settle, orphan and abandon act on those and no others", () => {
    const { db, key, sealer } = memory();
    const at = new Date(Date.UTC(2026, 11, 3));
    expect([...RETIRABLE_STATES]).toEqual(statesInto("retiring"));
    expect([...ABANDONABLE_STATES]).toEqual(statesInto("abandoned"));
    expect([...FINAL_STATES]).toEqual(BREADCRUMB_STATES.filter((st) => BREADCRUMB_TRANSITIONS[st].length === 0));
    // One row in each state, for each function; which rows changed is exactly statesInto(to).
    const oneOfEach = (agentId: string) =>
      Object.fromEntries(
        BREADCRUMB_STATES.map((st) => {
          const r = insertBreadcrumb(db, sealer, key, crumb({ agentId }), at, testPassword);
          setRow(db, r.id, { state: st, removal_id: `rmv_${agentId}_${st}` });
          return [st, r.id] as const;
        }),
      ) as Record<(typeof BREADCRUMB_STATES)[number], string>;
    const changed = (rows: Record<string, string>, to: string) =>
      Object.entries(rows)
        .filter(([, id]) => getBreadcrumb(db, id)?.state === to)
        .map(([st]) => st)
        .filter((st) => st !== to)
        .sort();
    const retire = oneOfEach("agt_r");
    for (const id of Object.values(retire)) beginRetire(db, id, at, { agentId: "agt_r" });
    expect(changed(retire, "retiring")).toEqual(statesInto("retiring").filter((st) => st !== "retiring").sort());
    const orphan = oneOfEach("agt_o");
    orphanBreadcrumbsOfAgent(db, "agt_o", at);
    expect(changed(orphan, "orphaned")).toEqual(statesInto("orphaned").sort());
    expect(getBreadcrumb(db, orphan.abandoned)?.state).toBe("abandoned");
    const abandon = oneOfEach("agt_x");
    for (const id of Object.values(abandon)) abandonBreadcrumb(db, id, at, { agentId: "agt_x" });
    expect(changed(abandon, "abandoned")).toEqual(["retire_refused", "retiring"]);
    expect(abandonBreadcrumb(db, abandon.retire_refused, at, { agentId: "agt_x" })).toBe(false);
    expect(abandonBreadcrumb(db, abandon.retiring, at, { agentId: "agt_x" })).toBe(false);
    const settle = oneOfEach("agt_s");
    for (const st of BREADCRUMB_STATES) settleRemoval(db, "agt_s", `rmv_agt_s_${st}`, { state: "retired", at });
    expect(changed(settle, "retired")).toEqual(["retiring"]);
    // Final rows keep no path and no user name.
    expect(pathsInUse(db, "agt_x").map((p) => p.id)).not.toContain(abandon.retired);
    expect(pathsInUse(db, "agt_x").map((p) => p.id)).not.toContain(abandon.retire_refused);
    expect(pathsInUse(db, "agt_x").map((p) => p.id)).not.toContain(abandon.retiring);
  });

  it("frees a final breadcrumb's user name on its target; one that is not final keeps it", () => {
    const { db, key, sealer } = memory();
    const at = new Date();
    const first = insertBreadcrumb(db, sealer, key, crumb({ username: "svc_again", targetTokenId: "targetfree" }), at, testPassword);
    expect(usernameTaken(db, "targetfree", "svc_again")).toBe(true);
    expect(() => insertBreadcrumb(db, sealer, key, crumb({ username: "svc_again", targetTokenId: "targetfree" }), at, testPassword)).toThrow(
      BreadcrumbUsernameInUseError,
    );
    for (const st of ["retire_refused", "abandoned"]) setRow(db, first.id, { state: st });
    expect(usernameTaken(db, "targetfree", "svc_again")).toBe(false);
    const second = insertBreadcrumb(db, sealer, key, crumb({ username: "svc_again", targetTokenId: "targetfree" }), at, testPassword);
    expect(findBreadcrumbByTargetUser(db, "targetfree", "svc_again")?.id).toBe(second.id);
    expect(() => insertBreadcrumb(db, sealer, key, crumb({ username: "svc_again", targetTokenId: "targetfree" }), at, testPassword)).toThrow(
      BreadcrumbUsernameInUseError,
    );
  });

  it("retires through a removal id: only that agent's result for that attempt settles it, once", () => {
    const { db, a1, a2 } = planted();
    const at = new Date(Date.UTC(2026, 11, 2));
    expect(beginRetire(db, a1.id, at, { agentId: "agt_c" })).toBeNull();
    const first = beginRetire(db, a1.id, at, { agentId: "agt_a" });
    expect(first).toMatch(/^rmv_/);
    expect(beginRetire(db, a1.id, at, { agentId: "agt_a" })).toBeNull(); // retiring already
    expect(listRemovals(db, "agt_a", 64)).toEqual([{ id: first, breadcrumbId: a1.id, path: a1.path }]);
    expect(listRemovals(db, "agt_c", 64)).toEqual([]);
    // Another agent naming the id, or a made-up id, settles nothing.
    expect(settleRemoval(db, "agt_c", first!, { state: "retired", at })).toBeNull();
    expect(settleRemoval(db, "agt_a", "rmv_forged", { state: "retired", at })).toBeNull();
    expect(settleRemoval(db, "agt_a", first!, { state: "retire_refused", error: "not_ours: left in place", at })).toBe(a1.id);
    expect(getBreadcrumb(db, a1.id)).toMatchObject({ state: "retire_refused", stateError: "not_ours: left in place", retiredAt: null });
    // Retired again: a new id; the first attempt's result, repeated, changes nothing.
    const second = beginRetire(db, a1.id, at, { agentId: "agt_a" });
    expect(second).not.toBe(first);
    expect(settleRemoval(db, "agt_a", first!, { state: "retired", at })).toBeNull();
    expect(getBreadcrumb(db, a1.id)?.state).toBe("retiring");
    expect(settleRemoval(db, "agt_a", second!, { state: "retired", at })).toBe(a1.id);
    expect(getBreadcrumb(db, a1.id)).toMatchObject({ state: "retired", stateError: null, retiredAt: at.toISOString() });
    expect(settleRemoval(db, "agt_a", second!, { state: "retire_refused", at })).toBeNull();
    expect(getBreadcrumb(db, a1.id)?.state).toBe("retired");
    expect(pathsInUse(db, "agt_a")).toEqual([{ id: a2.id, path: a2.path }]);
  });

  it("orphans by planting agent, sparing what is retired, and keeps the rows", () => {
    const { db, a1, a2, c1 } = planted();
    const at = new Date();
    const removal = beginRetire(db, a1.id, at, { agentId: "agt_a" });
    settleRemoval(db, "agt_a", removal!, { state: "retired", at });
    expect(orphanBreadcrumbsOfAgent(db, "agt_a", at)).toEqual([a2.id]);
    expect(getBreadcrumb(db, a1.id)?.state).toBe("retired");
    expect(getBreadcrumb(db, a2.id)?.state).toBe("orphaned");
    expect(getBreadcrumb(db, c1.id)?.state).toBe("pending");
    expect(orphanBreadcrumbsOfAgent(db, "agt_a", at)).toEqual([]);
    expect(count(db)).toBe(3);
  });

  it("finds by target and captured user name, and lists password candidates by user name, bounded", () => {
    const { db, sealer, key, a1 } = planted();
    expect(findBreadcrumbByTargetUser(db, "tgt1", "SVC_ONE")?.id).toBe(a1.id);
    expect(findBreadcrumbByTargetUser(db, "tgt3", "svc_one")).toBeNull();
    for (let i = 0; i < 20; i++) {
      insertBreadcrumb(db, sealer, key, crumb({ targetTokenId: `many${i}`, username: "svc_many" }), new Date(Date.UTC(2026, 11, 3, 0, 0, i)), testPassword);
    }
    const candidates = passwordCandidatesByUsername(db, key, "SVC_MANY", 100);
    expect(candidates).toHaveLength(MAX_PASSWORD_CANDIDATES);
    expect(candidates[0]?.targetTokenId).toBe("many19");
    expectNoSecrets(candidates);
    // A marked row, or one under another key, is no candidate.
    setRow(db, candidates[0]!.id, { password_unusable: "hmac_mismatch" });
    setRow(db, candidates[1]!.id, { hmac_key_id: "m:0000000000000000" });
    const after = passwordCandidatesByUsername(db, key, "svc_many");
    expect(after.map((r) => r.id)).not.toContain(candidates[0]!.id);
    expect(after.map((r) => r.id)).not.toContain(candidates[1]!.id);
  });
});

describe("the table", () => {
  it("has the indexes the lookups need, and no foreign key", () => {
    const { db } = memory();
    const client = clientOf(db);
    const indexes = (client.pragma("index_list(breadcrumbs)") as { name: string; unique: number; origin: string }[])
      .filter((i) => i.origin === "c")
      .map((i) => {
        const cols = (client.pragma(`index_info(${i.name})`) as { name: string }[]).map((c) => c.name);
        return `${i.name} ${i.unique ? "unique " : ""}(${cols.join(", ")})`;
      })
      .sort();
    expect(indexes).toEqual([
      "breadcrumbs_agent_idx (agent_id)",
      "breadcrumbs_cloud_token_reserved_idx unique (target_token_id)",
      "breadcrumbs_password_hmac_idx unique (password_hmac)",
      "breadcrumbs_target_username_live_idx unique (target_token_id, username_folded)",
      "breadcrumbs_token_idx (token_id)",
      "breadcrumbs_username_idx (username_folded)",
    ]);
    expect(client.pragma("foreign_key_list(breadcrumbs)")).toEqual([]);
    expect(client.pragma("foreign_keys", { simple: true })).toBe(1);
  });

  it("migrate is idempotent on a populated database", () => {
    const { db, sealer, key } = memory();
    const { id } = insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    const before = rowOf(db, id);
    const ddl = () => clientOf(db).prepare("SELECT name, sql FROM sqlite_master WHERE tbl_name = 'breadcrumbs' ORDER BY name").all();
    const schemaBefore = ddl();
    migrate(db);
    migrate(db);
    expect(ddl()).toEqual(schemaBefore);
    expect(rowOf(db, id)).toEqual(before);
  });

  it("is in no schema drizzle's relational query is built from, and no module exports it", () => {
    const { db } = memory();
    const tableNames = (mod: Record<string, unknown>) =>
      Object.values(mod)
        .filter((v) => is(v, Table))
        .map((t) => getTableName(t as Table));
    expect(tableNames(schema)).not.toContain("breadcrumbs");
    expect(tableNames(schema).length).toBeGreaterThan(5);
    expect(tableNames(store)).toEqual([]);
    expect((db as unknown as { query: Record<string, unknown> }).query["breadcrumbs"]).toBeUndefined();
  });

  it("removing the planting agent orphans the breadcrumb; the target agent or the tokens it names leave it as it is", async () => {
    const saved = process.env.F0_ENROLLMENT_TOKEN;
    const { app, db, sealer } = buildServer({ dbPath: ":memory:" });
    try {
      await app.ready();
      const planter = await agentFixture(app, { hostname: "ws01" });
      const target = await agentFixture(app, { hostname: "srv02" });
      const targetToken = await target.sensorToken();
      const refToken = await planter.sensorToken();
      const key = loadBreadcrumbKey(db, null, new Date());
      const { id } = insertBreadcrumb(
        db,
        sealer,
        key,
        crumb({ agentId: planter.agentId, tokenId: refToken, targetAgentId: target.agentId, targetTokenId: targetToken }),
        new Date(),
        testPassword,
      );
      const before = rowOf(db, id);
      // The planting agent's removal orphans it (Task 9): the row stays, its state says so.
      expect((await app.inject({ method: "DELETE", url: `/api/v1/agents/${planter.agentId}` })).statusCode).toBe(200);
      const orphaned = rowOf(db, id);
      expect(orphaned).toEqual({ ...before, state: "orphaned", state_at: orphaned["state_at"] });
      expect(typeof orphaned["state_at"]).toBe("string");
      for (const url of [
        `/api/v1/agents/${target.agentId}`,
        `/api/v1/tokens/${targetToken}?hard=true`,
        `/api/v1/tokens/${refToken}?hard=true`,
      ]) {
        expect((await app.inject({ method: "DELETE", url })).statusCode).toBe(200);
      }
      expect(rowOf(db, id)).toEqual(orphaned);
    } finally {
      await app.close();
      if (saved === undefined) delete process.env.F0_ENROLLMENT_TOKEN;
      else process.env.F0_ENROLLMENT_TOKEN = saved;
    }
  });
});

// ---------------------------------------------------------------------------
// The guard: no API source but the store names the table.
//
// A guard against accidents, not a sandbox: it reads source text for the
// ways a change would ordinarily reach the table, and a name built from
// string parts (or any other indirection) defeats it, as it defeats any such
// pattern. Review covers what it cannot see, as for the Semgrep rules
// AGENTS.md describes.

/**
 * Sources that may name the table, and only on these lines: the migration's
 * DDL, and the sealing pass's column list. The store itself is exempt.
 */
const GUARD_ALLOWED_LINES: Record<string, RegExp[]> = {
  "db/index.ts": [
    /^\s*CREATE TABLE IF NOT EXISTS breadcrumbs \($/,
    /^\s*CREATE (?:UNIQUE )?INDEX IF NOT EXISTS breadcrumbs_\w+ ON breadcrumbs \([\w, ]+\)(?: WHERE state NOT IN \('retired', 'orphaned', 'abandoned'\))?;$/,
    /^\s*addColumnIfMissing\(client, "breadcrumbs", "\w+", "[\w ]+"\);$/,
  ],
  "sealed-columns.ts": [/^\s*textColumn\("breadcrumbs", "(?:password|content)"\),$/],
};
const GUARD_EXEMPT = new Set(["breadcrumbs/store.ts"]);

const GUARD_RULES: [string, RegExp][] = [
  ["imports breadcrumbs from the schema", /\bimport\b[^;]*?\{[^}]*\bbreadcrumbs\b[^}]*\}[^;]*?\bfrom\s*["'`][^"'`]*schema(?:\.[jt]s)?["'`]/],
  ["schema.breadcrumbs", /\bschema\s*\??\.\s*breadcrumbs\b/],
  ["query.breadcrumbs", /\bquery\s*\??\.\s*breadcrumbs\b/],
  ['["breadcrumbs"]', /\[\s*["'`]breadcrumbs["'`]\s*\]/],
  ["a breadcrumbs table definition", /\bsqliteTable\s*\(\s*["'`]breadcrumbs["'`]/],
  ["a query builder on breadcrumbs", /\b(?:from|update|insert|delete|into|join|leftJoin|innerJoin|rightJoin|fullJoin)\s*\(\s*breadcrumbs\b/],
  [
    "SQL naming the table",
    /\b(?:from|into|update|join|table)(?:\s|\/\*(?:[^*]|\*(?!\/))*\*\/)+(?:["'`[]?\w+["'`\]]?\s*\.\s*)?["'`[]?breadcrumbs\b/i,
  ],
  ["a secret column's additional data", /["'`]breadcrumbs["'`]\s*,\s*["'`](?:password|content)["'`]/],
];

/**
 * The rules a source breaks, read two ways, `allowed` lines left out of
 * each: with its comments blanked by a lexer that leaves string and template
 * literals whole (stripComments: a comment marker in a string hides
 * nothing), and with every block comment and whole-line comment removed
 * (what a lexer misled by a regular expression literal could miss).
 */
function guardFindings(text: string, allowed: RegExp[] = []): string[] {
  const keep = (code: string) =>
    code
      .split("\n")
      .filter((line) => !allowed.some((re) => re.test(line)))
      .join("\n");
  const readings = [
    keep(stripComments(text)),
    keep(text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "")),
  ];
  return GUARD_RULES.filter(([, re]) => readings.some((code) => re.test(code))).map(([name]) => name);
}

/** Every non-test API source, by its path under src. */
function apiSources(): [string, string][] {
  const src = join(dirname(fileURLToPath(import.meta.url)), "..");
  const out: [string, string][] = [];
  const walk = (d: string) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      if (statSync(p).isDirectory()) walk(p);
      else if (p.endsWith(".ts") && !p.endsWith(".test.ts")) out.push([relative(src, p), readFileSync(p, "utf8")]);
    }
  };
  walk(src);
  return out;
}

describe("the password, its HMAC and its key id are reachable only through the store", () => {
  it("no other non-test API source names the table", () => {
    const offenders: string[] = [];
    for (const [rel, text] of apiSources()) {
      if (GUARD_EXEMPT.has(rel)) continue;
      const found = guardFindings(text, GUARD_ALLOWED_LINES[rel]);
      if (found.length > 0) offenders.push(`${rel}: ${found.join(", ")}`);
    }
    expect(offenders).toEqual([]);
  });

  it("the migration and the sealing list are allowed their own lines only", () => {
    const ddl = GUARD_ALLOWED_LINES["db/index.ts"];
    expect(guardFindings('    CREATE TABLE IF NOT EXISTS breadcrumbs (\n      id TEXT PRIMARY KEY', ddl)).toEqual([]);
    expect(guardFindings('  client.prepare("SELECT password FROM breadcrumbs").all();', ddl)).not.toEqual([]);
    const sealing = GUARD_ALLOWED_LINES["sealed-columns.ts"];
    expect(guardFindings('  textColumn("breadcrumbs", "content"),', sealing)).toEqual([]);
    expect(guardFindings('  sealer.open(v, aadFor("breadcrumbs", "content", id));', sealing)).not.toEqual([]);
  });

  it("opens the password in the reveal route alone, and the file in the heartbeat delivery alone", () => {
    const callers = (fn: string) =>
      apiSources()
        .filter(([rel, text]) => rel !== "breadcrumbs/store.ts" && new RegExp(`\\b${fn}\\b`).test(text))
        .map(([rel]) => rel)
        .sort();
    expect(callers("breadcrumbPassword")).toEqual(["routes/breadcrumbs.ts"]);
    expect(callers("breadcrumbFilesForAgent")).toEqual(["breadcrumbs/deliver.ts"]);
    // The NTLM check at ingest opens candidates inside the store and gets a
    // record back; its one caller is attribution.
    expect(callers("findBreadcrumbByNtlmResponse")).toEqual(["breadcrumbs/attribute.ts"]);
  });

  it.each([
    ["a renamed import from the schema", 'import { breadcrumbs as bc } from "../db/schema.js";\nexport const all = (db) => db.select().from(bc).all();'],
    ["a multi-line renamed import", 'import {\n  agents,\n  breadcrumbs as crumbs,\n} from "./db/schema.js";'],
    ["the schema namespace", 'import * as schema from "../db/schema.js";\nconst t = schema.breadcrumbs;'],
    ["the relational query", "export const all = (db) => db.query.breadcrumbs.findMany();"],
    ["the relational query by key", 'export const all = (db) => db["query"]["breadcrumbs"].findMany();'],
    ["lower-case raw SQL", 'const rows = client.prepare("select password from breadcrumbs").all();'],
    ["raw SQL in a template", "const rows = db.all(sql`SELECT password_hmac FROM \"breadcrumbs\" WHERE id = ${id}`);"],
    ["an update returning every column", 'const rows = db.update(breadcrumbs).set({ state: "retired" }).where(eq(breadcrumbs.id, id)).returning().all();'],
    ["an insert with a chosen password", 'db.insert(breadcrumbs).values({ id, password: "chosen", passwordHmac: mac }).run();'],
    ["a second definition of the table", 'const t = sqliteTable("breadcrumbs", { password: text("password") });'],
    ["opening the password directly", 'sealer.open(value, aadFor("breadcrumbs", "password", id));'],
    ["opening the file directly", "sealer.open(value, aadFor('breadcrumbs', 'content', id));"],
    ["a single-quoted name in SQL", "const rows = client.prepare(\"SELECT content FROM 'breadcrumbs'\").all();"],
    ["a schema-qualified name", 'const rows = client.prepare("SELECT password FROM main.breadcrumbs").all();'],
    ["a quoted schema-qualified name", 'db.run(sql`UPDATE "main"."breadcrumbs" SET state = ${s}`);'],
    ["an SQL comment between the keyword and the name", 'const rows = client.prepare("select password from/**/breadcrumbs").all();'],
    [
      "code between a comment opener and closer held in strings",
      'const a = "/*";\nconst rows = client.prepare("select password from breadcrumbs").all();\nconst b = "*/";',
    ],
  ])("refuses %s", (_name, probe) => {
    expect(guardFindings(probe)).not.toEqual([]);
  });

  it.each([
    ["the store's functions", 'import { breadcrumbPassword, listBreadcrumbs } from "./breadcrumbs/store.js";\nconst rows = listBreadcrumbs(db);'],
    ["a comment that names the table", "// Values read from breadcrumbs are shown without the password.\nconst x = 1;"],
    ["an incident's link", "const link = incident.breadcrumb ?? null;"],
  ])("lets %s through", (_name, text) => {
    expect(guardFindings(text)).toEqual([]);
  });

  it("an unreadable sealed password is a SealError, never another row's value", () => {
    const { db, sealer, key } = memory();
    const a = insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    const b = insertBreadcrumb(db, sealer, key, crumb(), new Date(), testPassword);
    setRow(db, b.id, { password: rowOf(db, a.id).password });
    expect(() => breadcrumbPassword(db, sealer, b.id)).toThrow(SealError);
  });
});
