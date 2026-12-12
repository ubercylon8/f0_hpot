/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import type { SensorKind } from "./agent.js";
import type { CloudProvider } from "./cloud.js";
import type { HostPlatform } from "./host-path.js";

/**
 * A breadcrumb: a file planted on an enrolled host that names a honeypot and
 * carries a credential made for that breadcrumb alone. The API renders the
 * file (apps/api/src/breadcrumbs/render.ts); the agent plants it as a
 * `planted_credential` file.
 *
 * Two kinds point at no honeypot: `aws_profile` and `azure_profile` carry a
 * cloud decoy's key (an `aws_keys` or `azure_config` token's), and their
 * use is seen by the cloud, not by a sensor.
 */
export const breadcrumbKindSchema = z.enum([
  "ssh_config",
  "rdp_file",
  "credentials_note",
  "script",
  "aws_profile",
  "azure_profile",
]);
export type BreadcrumbKind = z.infer<typeof breadcrumbKindSchema>;

/** The breadcrumb kinds that point at a honeypot sensor. */
export const sensorBreadcrumbKindSchema = breadcrumbKindSchema.exclude(["aws_profile", "azure_profile"]);
export type SensorBreadcrumbKind = z.infer<typeof sensorBreadcrumbKindSchema>;

/** The breadcrumb kinds that carry a cloud decoy's key. */
export const cloudBreadcrumbKindSchema = breadcrumbKindSchema.extract(["aws_profile", "azure_profile"]);
export type CloudBreadcrumbKind = z.infer<typeof cloudBreadcrumbKindSchema>;

/** The honeypot sensor kinds each breadcrumb kind can point at: none for a cloud kind. */
export const BREADCRUMB_TARGET_KINDS: Record<BreadcrumbKind, readonly SensorKind[]> = {
  ssh_config: ["ssh"],
  rdp_file: ["rdp"],
  credentials_note: ["ssh", "rdp", "smb", "http_login"],
  script: ["ssh", "rdp", "smb"],
  aws_profile: [],
  azure_profile: [],
};

/** The cloud provider of each cloud breadcrumb kind; no entry for a sensor kind. */
export const BREADCRUMB_CLOUD_PROVIDER: Partial<Record<BreadcrumbKind, CloudProvider>> = {
  aws_profile: "aws",
  azure_profile: "azure",
};

/** Whether a breadcrumb of `kind` carries a cloud key (and points at no sensor). */
export function isCloudBreadcrumbKind(kind: BreadcrumbKind): kind is CloudBreadcrumbKind {
  return BREADCRUMB_CLOUD_PROVIDER[kind] !== undefined;
}

/**
 * A user name a breadcrumb carries: 3 to 32 of `a-z 0-9 . _ -`, the first a
 * letter or digit, the last not a dot (Windows refuses one). Lower case only,
 * so the name an NTLM client sends (in any case) folds to it; within what
 * Windows, OpenSSH and Samba all take as one name, and within the store's
 * own rule.
 */
export const breadcrumbUsernameSchema = z.string().regex(/^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9_-]$/);

/** Why a cloud breadcrumb's profile is never `default` (cloudProfileSchema). */
export const CLOUD_PROFILE_NOT_DEFAULT =
  "a decoy profile is never named default: an AWS or Azure CLI or SDK on that host would use it without being asked, " +
  "and a real user's own calls would raise false alerts";

/**
 * The profile a cloud breadcrumb (`aws_profile`, `azure_profile`) names in
 * its file: a breadcrumb user name (breadcrumbUsernameSchema) that is not
 * `default` in any letter case (CLOUD_PROFILE_NOT_DEFAULT, said first).
 * The console, the API and every other caller parse it here.
 */
export const cloudProfileSchema = z.string().superRefine((profile, ctx) => {
  if (profile.toLowerCase() === "default") {
    ctx.addIssue({ code: "custom", message: CLOUD_PROFILE_NOT_DEFAULT });
    return;
  }
  const parsed = breadcrumbUsernameSchema.safeParse(profile);
  for (const issue of parsed.error?.issues ?? []) ctx.addIssue({ code: "custom", message: issue.message });
});

/**
 * The file names the console draws from for each kind (it picks one at
 * random; the operator can type any other): ordinary names an administrator
 * gives such a file, so that a planted file's name is not one of a few.
 */
export const BREADCRUMB_FILE_NAMES: Record<BreadcrumbKind, readonly string[]> = {
  ssh_config: ["config.old", "config.bak", "config.orig", "config.save", "config.prev", "config-old", "config.backup", "config.1"],
  rdp_file: ["jump", "servers", "remote", "admin", "prod", "lab", "office", "support", "dc", "terminal"],
  credentials_note: ["access", "logins", "passwords", "creds", "accounts", "servers", "todo", "it-notes", "handover", "pw"],
  script: ["check", "connect", "backup-check", "sync", "status", "nightly", "mount", "report", "health", "uptime-check"],
  // The file the AWS CLI and SDKs read comes first: a tool or a stealer
  // reads that fixed path. The host writer only creates, so on a host that
  // has one the plant is refused and nothing is overwritten.
  aws_profile: [
    "credentials", "credentials.bak", "credentials.old", "credentials.backup", "credentials.prev", "credentials-old", "credentials.save",
    "credentials.orig", "credentials.1",
  ],
  // Each says its form (render-cloud.ts writes JSON in a .json file, .env lines in a .env one).
  azure_profile: [
    "sp.json", "sp-old.json", "deploy-sp.json", "ci-sp.json", "app-creds.json", "service-principal.json", "sp.env", "deploy.env",
  ],
};

const EXTENSION: Record<BreadcrumbKind, Record<HostPlatform, string>> = {
  ssh_config: { unix: "", darwin: "", windows: "" },
  rdp_file: { unix: ".rdp", darwin: ".rdp", windows: ".rdp" },
  credentials_note: { unix: ".txt", darwin: ".txt", windows: ".txt" },
  script: { unix: ".sh", darwin: ".sh", windows: ".ps1" },
  aws_profile: { unix: "", darwin: "", windows: "" },
  azure_profile: { unix: "", darwin: "", windows: "" },
};

/**
 * Where a breadcrumb of `kind` would sit on a host of `platform`: a path
 * under the home of a user the console asks the operator to name, written
 * as the literal `<user>`. `choice` picks the file name from
 * BREADCRUMB_FILE_NAMES[kind] (an index, reduced modulo its length). With `<user>` filled in, every suggestion passes
 * checkHostPath (a test holds it to that). Unix scripts go to `~/scripts`,
 * not `~/bin`: a `bin` directory is on the deny list at any depth. Cloud
 * kinds go where their tools keep credentials: `~/.aws` and `~/.azure`.
 */
export function suggestBreadcrumbPath(platform: HostPlatform, kind: BreadcrumbKind, choice = 0): string {
  const names = BREADCRUMB_FILE_NAMES[kind];
  const index = ((Math.trunc(choice) % names.length) + names.length) % names.length;
  const name = (names[Number.isFinite(index) ? index : 0] ?? "config.old") + EXTENSION[kind][platform];
  if (platform === "windows") {
    const home = "C:\\Users\\<user>";
    switch (kind) {
      case "ssh_config":
        return `${home}\\.ssh\\${name}`;
      case "rdp_file":
        return `${home}\\Documents\\${name}`;
      case "credentials_note":
        return `${home}\\Desktop\\${name}`;
      case "script":
        return `${home}\\Documents\\Scripts\\${name}`;
      case "aws_profile":
        return `${home}\\.aws\\${name}`;
      case "azure_profile":
        return `${home}\\.azure\\${name}`;
    }
  }
  const home = platform === "darwin" ? "/Users/<user>" : "/home/<user>";
  switch (kind) {
    case "ssh_config":
      return `${home}/.ssh/${name}`;
    case "rdp_file":
      return `${home}/Documents/${name}`;
    case "credentials_note":
      return `${home}/notes/${name}`;
    case "script":
      return `${home}/scripts/${name}`;
    case "aws_profile":
      return `${home}/.aws/${name}`;
    case "azure_profile":
      return `${home}/.azure/${name}`;
  }
}
