/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import {
  ABANDONABLE_BREADCRUMB_STATES,
  CLOUD_PROFILE_NOT_DEFAULT,
  cloudProfileSchema,
  BREADCRUMB_CLOUD_PROVIDER,
  BREADCRUMB_FILE_NAMES,
  BREADCRUMB_TARGET_KINDS,
  breadcrumbAbandonSchema,
  breadcrumbKindSchema,
  breadcrumbPlantSchema,
  breadcrumbSchema,
  breadcrumbStateSchema,
  checkHostPath,
  DELIVERED_BREADCRUMB_STATES,
  FINAL_BREADCRUMB_STATES,
  hostPlatformSchema,
  isCloudBreadcrumbKind,
  RETIRABLE_BREADCRUMB_STATES,
  suggestBreadcrumbPath,
} from "./index.js";

const body = (over: Record<string, unknown> = {}) => ({
  kind: "ssh_config",
  path: "/home/alice/.ssh/config.old",
  target: { agentId: "agt_b", tokenId: "abcdefghjkmn" },
  ...over,
});

describe("the breadcrumb plant request", () => {
  it("takes no password, and no key it does not name", () => {
    expect(breadcrumbPlantSchema.safeParse(body()).success).toBe(true);
    expect(breadcrumbPlantSchema.safeParse(body({ password: "x".repeat(16) })).success).toBe(false);
    expect(breadcrumbPlantSchema.safeParse(body({ target: { agentId: "agt_b", tokenId: "abcdefghjkmn", port: 22 } })).success).toBe(false);
  });

  it("holds a given user name to the stored rule: 3 to 32 of a-z 0-9 . _ -", () => {
    for (const ok of ["svc_backup", "j.smith", "abc"]) expect(breadcrumbPlantSchema.safeParse(body({ username: ok })).success, ok).toBe(true);
    for (const bad of ["Svc_Backup", "ab", "a".repeat(33), "jöe", "svc backup"]) {
      expect(breadcrumbPlantSchema.safeParse(body({ username: bad })).success, bad).toBe(false);
    }
  });

  it("takes a host name or a bracketed IPv6 address as the target host, nothing that needs quoting", () => {
    for (const ok of ["srv02", "files01.example.com", "[2001:db8::1]", "192.0.2.7"]) {
      expect(breadcrumbPlantSchema.safeParse(body({ targetHost: ok })).success, ok).toBe(true);
    }
    for (const bad of ["srv02;id", "$(id)", "srv 02", "srv02\n", "a".repeat(254)]) {
      expect(breadcrumbPlantSchema.safeParse(body({ targetHost: bad })).success, bad).toBe(false);
    }
  });
});

describe("the breadcrumb row", () => {
  it("drops any key it does not name when parsed", () => {
    const row = {
      id: "brc_x",
      agentId: "agt_a",
      hostname: "ws01",
      kind: "ssh_config",
      path: "/home/alice/.ssh/config.old",
      tokenId: "abcdefghjkmn",
      tokenStatus: "revoked",
      username: "svc_backup",
      target: { agentId: "agt_b", hostname: null, tokenId: "abcdefghjkmn", kind: "ssh", host: "srv02", port: 2222, present: false },
      state: "planted",
      stateError: null,
      stateAt: null,
      plantedAt: "2026-12-12T00:00:00.000Z",
      retiredAt: null,
      lastAccessAt: null,
      cloud: null,
      password: "x".repeat(16),
    };
    expect(breadcrumbSchema.parse(row)).not.toHaveProperty("password");
    expect(breadcrumbSchema.parse(row).tokenStatus).toBe("revoked");
    expect(breadcrumbSchema.safeParse({ ...row, tokenStatus: "gone" }).success).toBe(false);
    expect(breadcrumbAbandonSchema.parse({ breadcrumb: { ...row, state: "abandoned" }, note: "left" }).breadcrumb.state).toBe("abandoned");
  });

  it("is delivered while pending, planted or refused; retired from those and retire_refused", () => {
    expect([...DELIVERED_BREADCRUMB_STATES]).toEqual(["pending", "planted", "refused"]);
    expect([...RETIRABLE_BREADCRUMB_STATES]).toEqual(["pending", "planted", "refused", "retire_refused"]);
  });

  it("ends in retired, orphaned or abandoned; abandoned only from a retirement refused or not confirmed", () => {
    expect([...FINAL_BREADCRUMB_STATES]).toEqual(["retired", "orphaned", "abandoned"]);
    expect([...ABANDONABLE_BREADCRUMB_STATES]).toEqual(["retiring", "retire_refused"]);
    expect(breadcrumbStateSchema.options).toContain("abandoned");
  });
});

describe("the cloud breadcrumb kinds", () => {
  const cloud = (over: Record<string, unknown> = {}) => ({
    kind: "aws_profile",
    path: "/home/alice/.aws/credentials.bak",
    cloudTokenId: "abcdefghjkmn",
    ...over,
  });

  it("are aws_profile and azure_profile, point at no sensor and name their provider", () => {
    expect(breadcrumbKindSchema.options).toContain("aws_profile");
    expect(breadcrumbKindSchema.options).toContain("azure_profile");
    expect(BREADCRUMB_TARGET_KINDS.aws_profile).toEqual([]);
    expect(BREADCRUMB_TARGET_KINDS.azure_profile).toEqual([]);
    expect(BREADCRUMB_CLOUD_PROVIDER).toEqual({ aws_profile: "aws", azure_profile: "azure" });
    for (const kind of breadcrumbKindSchema.options) {
      expect(isCloudBreadcrumbKind(kind), kind).toBe(kind === "aws_profile" || kind === "azure_profile");
      // A sensor kind points at a sensor; a cloud kind at none.
      expect(BREADCRUMB_TARGET_KINDS[kind].length > 0, kind).toBe(!isCloudBreadcrumbKind(kind));
    }
    expect(BREADCRUMB_FILE_NAMES.aws_profile).toEqual([
      "credentials",
      "credentials.bak",
      "credentials.old",
      "credentials.backup",
      "credentials.prev",
      "credentials-old",
      "credentials.save",
      "credentials.orig",
      "credentials.1",
    ]);
    expect(BREADCRUMB_FILE_NAMES.azure_profile).toEqual([
      "sp.json",
      "sp-old.json",
      "deploy-sp.json",
      "ci-sp.json",
      "app-creds.json",
      "service-principal.json",
      "sp.env",
      "deploy.env",
    ]);
  });

  it("a cloud plant needs cloudTokenId and takes no target", () => {
    expect(breadcrumbPlantSchema.safeParse(cloud()).success).toBe(true);
    expect(breadcrumbPlantSchema.safeParse(cloud({ kind: "azure_profile", path: "/home/alice/.azure/sp.json" })).success).toBe(true);
    expect(breadcrumbPlantSchema.safeParse(cloud({ profile: "deploy-ci" })).success).toBe(true);
    const { cloudTokenId: _id, ...noToken } = cloud();
    expect(breadcrumbPlantSchema.safeParse(noToken).success).toBe(false);
    expect(breadcrumbPlantSchema.safeParse(cloud({ cloudTokenId: "ABCDEFGHJKMN" })).success).toBe(false);
    expect(breadcrumbPlantSchema.safeParse(cloud({ target: { agentId: "agt_b", tokenId: "abcdefghjkmn" } })).success).toBe(false);
    expect(breadcrumbPlantSchema.safeParse(cloud({ targetHost: "srv02" })).success).toBe(false);
    expect(breadcrumbPlantSchema.safeParse(cloud({ username: "svc_backup" })).success).toBe(false);
    expect(breadcrumbPlantSchema.safeParse(cloud({ password: "x".repeat(16) })).success).toBe(false);
    for (const bad of ["Default", "ab", "a".repeat(33), "deploy ci", "deploy]ci"]) {
      expect(breadcrumbPlantSchema.safeParse(cloud({ profile: bad })).success, bad).toBe(false);
    }
  });

  it("a sensor plant with kind aws_profile is refused", () => {
    for (const kind of ["aws_profile", "azure_profile"]) {
      expect(breadcrumbPlantSchema.safeParse(body({ kind })).success, kind).toBe(false);
      expect(breadcrumbPlantSchema.safeParse(body({ kind, cloudTokenId: "abcdefghjkmn" })).success, kind).toBe(false);
    }
    // And a sensor kind never takes a cloud token.
    expect(breadcrumbPlantSchema.safeParse(cloud({ kind: "ssh_config" })).success).toBe(false);
  });

  it("every suggested cloud path passes checkHostPath on each platform", () => {
    for (const platform of hostPlatformSchema.options) {
      for (const kind of ["aws_profile", "azure_profile"] as const) {
        const names = BREADCRUMB_FILE_NAMES[kind];
        for (let choice = 0; choice < names.length; choice++) {
          const path = suggestBreadcrumbPath(platform, kind, choice);
          expect(path).toContain("<user>");
          expect(path.endsWith(names[choice] ?? "?"), path).toBe(true);
          const filled = path.replace("<user>", "alice");
          expect(checkHostPath(platform, filled), filled).toEqual({ ok: true, path: filled });
        }
      }
    }
    // The first AWS suggestion is the file the CLI and SDKs read (the host
    // writer is create-only: where one exists, the plant is refused).
    const canonical = { unix: "/home/<user>/.aws/credentials", darwin: "/Users/<user>/.aws/credentials", windows: "C:\\Users\\<user>\\.aws\\credentials" };
    for (const platform of hostPlatformSchema.options) {
      expect(suggestBreadcrumbPath(platform, "aws_profile")).toBe(canonical[platform]);
      const filled = canonical[platform].replace("<user>", "alice");
      expect(checkHostPath(platform, filled), filled).toEqual({ ok: true, path: filled });
    }
    expect(suggestBreadcrumbPath("unix", "aws_profile", 1)).toBe("/home/<user>/.aws/credentials.bak");
    expect(suggestBreadcrumbPath("darwin", "azure_profile")).toBe("/Users/<user>/.azure/sp.json");
    expect(suggestBreadcrumbPath("windows", "aws_profile", 2)).toBe("C:\\Users\\<user>\\.aws\\credentials.old");
    expect(suggestBreadcrumbPath("windows", "azure_profile")).toBe("C:\\Users\\<user>\\.azure\\sp.json");
  });

  it("a cloud row parses with target null", () => {
    const row = {
      id: "brc_y",
      agentId: "agt_a",
      hostname: "ws01",
      kind: "aws_profile",
      path: "/home/alice/.aws/credentials.bak",
      tokenId: "abcdefghjkmn",
      tokenStatus: "active",
      username: "deploy-ci",
      target: null,
      cloud: { tokenId: "bcdefghjkmnp", provider: "aws", status: "active", armed: true, keyId: "AK" + "IA" + "IOSFODNN7EXAMPLE" },
      state: "planted",
      stateError: null,
      stateAt: null,
      plantedAt: "2026-12-12T00:00:00.000Z",
      retiredAt: null,
      lastAccessAt: null,
    };
    const parsed = breadcrumbSchema.parse(row);
    expect(parsed.target).toBeNull();
    expect(parsed.cloud).toEqual(row.cloud);
    // The cloud token deleted: its status is missing, and the key id is gone with it.
    expect(breadcrumbSchema.parse({ ...row, cloud: { ...row.cloud, status: "missing", armed: false, keyId: null } }).cloud?.status).toBe("missing");
    expect(breadcrumbSchema.safeParse({ ...row, cloud: { ...row.cloud, provider: "gcp" } }).success).toBe(false);
    expect(breadcrumbSchema.safeParse({ ...row, cloud: { ...row.cloud, status: "gone" } }).success).toBe(false);
    // A sensor kind's row has no cloud.
    expect(breadcrumbSchema.parse({ ...row, kind: "ssh_config", cloud: null }).cloud).toBeNull();
  });
});

describe("a cloud breadcrumb's profile", () => {
  it("is never default, in any letter case, for either cloud kind, and says why", () => {
    for (const kind of ["aws_profile", "azure_profile"] as const) {
      for (const profile of ["default", "DEFAULT", "Default", "dEfAuLt"]) {
        const parsed = breadcrumbPlantSchema.safeParse({ kind, path: "/home/alice/.aws/credentials", cloudTokenId: "abcdefabcdef", profile });
        expect(parsed.success, `${kind} ${profile}`).toBe(false);
        expect(parsed.error?.issues.map((i) => i.message), `${kind} ${profile}`).toContain(CLOUD_PROFILE_NOT_DEFAULT);
      }
      for (const profile of ["default-prod", "defaults", "prod-default", "ops"]) {
        expect(breadcrumbPlantSchema.safeParse({ kind, path: "/home/alice/.aws/credentials", cloudTokenId: "abcdefabcdef", profile }).success, profile).toBe(true);
      }
    }
    // Every other rule of a profile still holds, with its own words.
    const upper = cloudProfileSchema.safeParse("Ops");
    expect(upper.success).toBe(false);
    expect(upper.error?.issues.map((i) => i.message)).not.toContain(CLOUD_PROFILE_NOT_DEFAULT);
    expect(cloudProfileSchema.safeParse("x").success).toBe(false);
    expect(CLOUD_PROFILE_NOT_DEFAULT).toBe(
      "a decoy profile is never named default: an AWS or Azure CLI or SDK on that host would use it without being asked, " +
        "and a real user's own calls would raise false alerts",
    );
  });
});

describe("the AWS config file", () => {
  it("is offered by no suggestion and refused by the host path rule on every platform", () => {
    for (const names of Object.values(BREADCRUMB_FILE_NAMES)) {
      expect(names.map((n) => n.toLowerCase())).not.toContain("config");
    }
    for (const platform of hostPlatformSchema.options) {
      const home = platform === "windows" ? "C:\\Users\\alice\\.aws\\" : platform === "darwin" ? "/Users/alice/.aws/" : "/home/alice/.aws/";
      expect(checkHostPath(platform, `${home}config`), platform).toMatchObject({ ok: false, reason: "denied" });
      expect(checkHostPath(platform, `${home}credentials`), platform).toMatchObject({ ok: true });
    }
  });
});
