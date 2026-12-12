/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHash, randomBytes } from "node:crypto";
import type Database from "better-sqlite3";
import { afterEach, describe, expect, it } from "vitest";
import {
  BREADCRUMB_FILE_NAMES,
  breadcrumbUsernameSchema,
  checkHostPath,
  hostPlatformSchema,
  suggestBreadcrumbPath,
  type HostPlatform,
} from "@f0/deception-shared";
import { armCloudDecoy, cloudCredentialsFile, ensureCloudDecoy } from "../cloud/store.js";
import { createDb, migrate, type Db } from "../db/index.js";
import { initSealing, type Sealer } from "../sealing.js";
import { BREADCRUMB_MAX_BYTES } from "./render.js";
import { cloudFormFor, renderCloudBreadcrumb, type CloudCredentials } from "./render-cloud.js";
import { cloudNames, FORBIDDEN_WORDS } from "./wording.js";

// Keys are built at run time: the repository is scanned for secret-looking literals.
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const draw = (alphabet: string, n: number) => [...randomBytes(n)].map((b) => alphabet[b % alphabet.length]).join("");
const awsKey = () => ({ accessKeyId: "AK" + "IA" + draw(B32, 16), secretAccessKey: draw(B64, 40) });
const guid = () => {
  const h = randomBytes(16).toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
};
const azureKey = () => ({ tenantId: guid(), clientId: guid(), clientSecret: draw(B64, 40) });

const PLATFORMS = hostPlatformSchema.options;
const NOW = new Date("2026-12-12T10:00:00.000Z");
const seedOf = (i: number): string => createHash("sha256").update(`cloud-seed-${i}`).digest("hex").slice(0, 32);
const idOf = (i: number): string => {
  const alphabet = "23456789abcdefghjkmnpqrstuvwxyz";
  return [...createHash("sha256").update(`cloud-token-${i}`).digest()].slice(0, 12).map((b) => alphabet[b % alphabet.length]).join("");
};

const dbs: Db[] = [];
afterEach(() => {
  for (const db of dbs.splice(0)) (db as unknown as { $client: Database.Database }).$client.close();
});

interface Armed {
  file: CloudCredentials;
  /** Every value of the key the file carries. */
  values: string[];
}

/** An armed decoy of `provider` in a fresh database, and the store's renderer of its file. */
function armed(provider: "aws" | "azure", n = 1): Armed {
  const db = createDb(":memory:");
  dbs.push(db);
  migrate(db);
  const sealer: Sealer = initSealing(db, { F0_MASTER_KEY: randomBytes(32).toString("base64") }, NOW);
  const id = idOf(n);
  ensureCloudDecoy(db, sealer, id, provider, NOW);
  const key = provider === "aws" ? awsKey() : azureKey();
  armCloudDecoy(db, sealer, id, key, NOW);
  return { file: (opts) => cloudCredentialsFile(db, sealer, id, opts), values: Object.values(key) };
}

/** An INI file as the AWS CLI reads its credentials file: sections of `key = value`. */
function parseIni(text: string): Map<string, Map<string, string>> {
  const out = new Map<string, Map<string, string>>();
  let section: Map<string, string> | null = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue;
    const head = /^\[([^\]]+)\]$/.exec(line);
    if (head) {
      section = new Map();
      out.set(head[1] ?? "", section);
      continue;
    }
    const eq = line.indexOf("=");
    if (section === null || eq < 1) throw new Error(`not INI: ${line}`);
    section.set(line.slice(0, eq).trim(), line.slice(eq + 1).trim());
  }
  return out;
}

const homeOf = (platform: HostPlatform, dir: string, name: string) =>
  platform === "windows" ? `C:\\Users\\alice\\${dir}\\${name}` : `${platform === "darwin" ? "/Users" : "/home"}/alice/${dir}/${name}`;

describe("renderCloudBreadcrumb", () => {
  it("an aws_profile parses as INI with the armed key under the profile", () => {
    const { file, values } = armed("aws");
    const [accessKeyId, secretAccessKey] = values;
    for (const platform of PLATFORMS) {
      for (let i = 0; i < 20; i++) {
        const seed = seedOf(i);
        const profile = cloudNames(seed, "aws").profile;
        const text = renderCloudBreadcrumb({ kind: "aws_profile", platform, seed, profile, path: homeOf(platform, ".aws", "credentials.bak"), file });
        const ini = parseIni(text);
        expect([...ini.keys()]).toEqual([profile]);
        const section = ini.get(profile)!;
        expect(section.get("aws_access_key_id")).toBe(accessKeyId);
        expect(section.get("aws_secret_access_key")).toBe(secretAccessKey);
        const region = section.get("region");
        if (region !== undefined) expect(region).toMatch(/^[a-z]{2}-[a-z]+-\d$/);
        expect([...section.keys()].sort()).toEqual(
          ["aws_access_key_id", "aws_secret_access_key", ...(region === undefined ? [] : ["region"])].sort(),
        );
      }
    }
    // A profile the section cannot hold, or a seed that is not one, is refused.
    expect(() =>
      renderCloudBreadcrumb({ kind: "aws_profile", platform: "unix", seed: seedOf(1), profile: "a b", path: "/home/alice/.aws/c", file }),
    ).toThrow();
    expect(() =>
      renderCloudBreadcrumb({ kind: "aws_profile", platform: "unix", seed: "XYZ", profile: "ops", path: "/home/alice/.aws/c", file }),
    ).toThrow();
  });

  it("an aws_profile is a credentials-file section [<name>] whatever the file's name (the AWS config file is never written)", () => {
    const { file, values } = armed("aws");
    for (const platform of PLATFORMS) {
      for (const [dir, name] of [
        [".aws", "credentials"],
        [".aws", "config.bak"],
        [".aws", "credentials.config"],
        [".aws", "my-config"],
        ["aws-old", "config"],
      ] as const) {
        const header = "ops";
        const path = homeOf(platform, dir, name);
        const text = renderCloudBreadcrumb({ kind: "aws_profile", platform, seed: seedOf(3), profile: "ops", path, file });
        const ini = parseIni(text);
        expect([...ini.keys()], path).toEqual([header]);
        expect(ini.get(header)?.get("aws_access_key_id")).toBe(values[0]);
        expect(text.startsWith(`[${header}]${platform === "windows" ? "\r\n" : "\n"}`), path).toBe(true);
      }
    }
  });

  it("an azure_profile json parses and env has three lines", () => {
    const { file, values } = armed("azure");
    const [tenantId, clientId, clientSecret] = values;
    for (const platform of PLATFORMS) {
      const json = renderCloudBreadcrumb({
        kind: "azure_profile",
        platform,
        seed: seedOf(3),
        profile: "deploy",
        path: homeOf(platform, ".azure", "sp.json"),
        file,
      });
      const parsed = JSON.parse(json) as Record<string, unknown>;
      expect(Object.keys(parsed).sort()).toEqual(["appId", "displayName", "password", "tenant"]);
      expect(parsed).toMatchObject({ appId: clientId, password: clientSecret, tenant: tenantId });
      const env = renderCloudBreadcrumb({
        kind: "azure_profile",
        platform,
        seed: seedOf(3),
        profile: "deploy",
        path: homeOf(platform, ".azure", "sp.env"),
        file,
      });
      const lines = env.split(platform === "windows" ? "\r\n" : "\n");
      expect(lines.pop()).toBe("");
      expect(lines).toEqual([`AZURE_TENANT_ID=${tenantId}`, `AZURE_CLIENT_ID=${clientId}`, `AZURE_CLIENT_SECRET=${clientSecret}`]);
    }
  });

  it("the form follows the file's name: .json is JSON, .env and a dotenv name are env lines; any other name is the seed's choice", () => {
    expect(cloudFormFor("/home/alice/.azure/sp.json", seedOf(1))).toBe("json");
    expect(cloudFormFor("C:\\Users\\alice\\.azure\\DEPLOY-SP.JSON", seedOf(1))).toBe("json");
    expect(cloudFormFor("/home/alice/.azure/sp.env", seedOf(1))).toBe("env");
    expect(cloudFormFor("/home/alice/project/.env", seedOf(1))).toBe("env");
    expect(cloudFormFor("/home/alice/project/.env.prod", seedOf(1))).toBe("env");
    const chosen = new Set(Array.from({ length: 40 }, (_, i) => cloudFormFor("/home/alice/.azure/creds", seedOf(i))));
    expect([...chosen].sort()).toEqual(["env", "json"]);
    // The seed's choice is the same each time for the same seed.
    expect(cloudFormFor("/home/alice/.azure/creds", seedOf(7))).toBe(cloudFormFor("/home/alice/.azure/creds", seedOf(7)));
  });

  it("two seeds give different files (profile, region line or form)", () => {
    const aws = armed("aws");
    const awsFiles = new Set<string>();
    const regionLines = new Set<boolean>();
    for (let i = 0; i < 40; i++) {
      const seed = seedOf(100 + i);
      const text = renderCloudBreadcrumb({
        kind: "aws_profile",
        platform: "unix",
        seed,
        profile: cloudNames(seed, "aws").profile,
        path: "/home/alice/.aws/credentials.bak",
        file: aws.file,
      });
      awsFiles.add(text);
      regionLines.add(/^region = /m.test(text));
    }
    expect(awsFiles.size).toBeGreaterThan(20);
    expect([...regionLines].sort()).toEqual([false, true]);
    // The same seed and profile give the same bytes: the file is rendered once and stored.
    const again = (seed: string) =>
      renderCloudBreadcrumb({ kind: "aws_profile", platform: "unix", seed, profile: "ops", path: "/home/alice/.aws/c", file: aws.file });
    expect(again(seedOf(5))).toBe(again(seedOf(5)));

    const azure = armed("azure", 2);
    const forms = new Set<string>();
    for (let i = 0; i < 40; i++) {
      const text = renderCloudBreadcrumb({
        kind: "azure_profile",
        platform: "unix",
        seed: seedOf(200 + i),
        profile: "deploy",
        path: "/home/alice/.azure/creds",
        file: azure.file,
      });
      forms.add(text.startsWith("{") ? "json" : "env");
    }
    expect([...forms].sort()).toEqual(["env", "json"]);
  });

  it("no file names the product", () => {
    let n = 0;
    for (const provider of ["aws", "azure"] as const) {
      const kind = provider === "aws" ? "aws_profile" : "azure_profile";
      for (let k = 0; k < 4; k++) {
        const { file, values } = armed(provider, 10 + k);
        for (const platform of PLATFORMS) {
          for (const name of BREADCRUMB_FILE_NAMES[kind]) {
            for (let i = 0; i < 5; i++) {
              const seed = seedOf(1000 + n++);
              const text = renderCloudBreadcrumb({
                kind,
                platform,
                seed,
                profile: cloudNames(seed, provider).profile,
                path: homeOf(platform, provider === "aws" ? ".aws" : ".azure", name),
                file,
              });
              // The key's own values are the operator's (random): left out of the check.
              let rest = text;
              for (const v of values) rest = rest.split(v).join(" ");
              expect(rest).not.toMatch(FORBIDDEN_WORDS);
            }
          }
        }
      }
    }
  });

  it("Windows files end lines with CRLF", () => {
    for (const provider of ["aws", "azure"] as const) {
      const kind = provider === "aws" ? "aws_profile" : "azure_profile";
      const { file } = armed(provider, provider === "aws" ? 20 : 21);
      for (const name of BREADCRUMB_FILE_NAMES[kind]) {
        for (let i = 0; i < 4; i++) {
          const seed = seedOf(3000 + i);
          const input = { kind, seed, profile: "ops", file } as const;
          const win = renderCloudBreadcrumb({ ...input, platform: "windows", path: homeOf("windows", ".x", name) });
          expect(win.endsWith("\r\n")).toBe(true);
          expect(win.replace(/\r\n/g, "")).not.toMatch(/[\r\n]/);
          for (const platform of ["unix", "darwin"] as const) {
            const text = renderCloudBreadcrumb({ ...input, platform, path: homeOf(platform, ".x", name) });
            expect(text.endsWith("\n")).toBe(true);
            expect(text).not.toContain("\r");
            expect(text).toBe(win.replace(/\r\n/g, "\n"));
          }
        }
      }
    }
  });

  it("a file over the size limit, or none (not armed), is refused", () => {
    const big: CloudCredentials = () => ({ filename: "credentials", body: "x".repeat(BREADCRUMB_MAX_BYTES + 1) });
    const none: CloudCredentials = () => null;
    for (const file of [big, none]) {
      expect(() =>
        renderCloudBreadcrumb({ kind: "aws_profile", platform: "unix", seed: seedOf(1), profile: "ops", path: "/home/alice/.aws/c", file }),
      ).toThrow();
    }
  });

  it("offers at least 8 plausible file names per cloud kind, each in the tool's own directory and passing the host path rule", () => {
    for (const kind of ["aws_profile", "azure_profile"] as const) {
      const names = BREADCRUMB_FILE_NAMES[kind];
      expect(names.length).toBeGreaterThanOrEqual(8);
      expect(new Set(names).size).toBe(names.length);
      for (const w of names) expect(w).not.toMatch(FORBIDDEN_WORDS);
      for (const platform of PLATFORMS) {
        for (let choice = 0; choice < names.length; choice++) {
          const path = suggestBreadcrumbPath(platform, kind, choice);
          expect(path).toMatch(kind === "aws_profile" ? /[\\/]\.aws[\\/]/ : /[\\/]\.azure[\\/]/);
          const filled = path.replace("<user>", "alice");
          expect(checkHostPath(platform, filled), filled).toEqual({ ok: true, path: filled });
        }
      }
    }
    // An Azure name says its form: each is .json or a dotenv name, so no file's text contradicts its name.
    for (const name of BREADCRUMB_FILE_NAMES.azure_profile) expect(name).toMatch(/\.json$|\.env$/);
    // The fixed paths the tools themselves read pass the rule too (an operator may plant there when nothing is).
    for (const platform of PLATFORMS) {
      for (const p of [homeOf(platform, ".aws", "credentials"), homeOf(platform, ".azure", "sp.json")]) {
        expect(checkHostPath(platform, p).ok, p).toBe(true);
      }
    }
    // Every drawn profile is a breadcrumb user name.
    for (let i = 0; i < 200; i++) expect(breadcrumbUsernameSchema.safeParse(cloudNames(seedOf(i), "aws").profile).success).toBe(true);
  });
});
