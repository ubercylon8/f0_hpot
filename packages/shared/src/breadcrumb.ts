/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import type { SensorKind } from "./agent.js";
import type { HostPlatform } from "./host-path.js";

/**
 * A breadcrumb: a file planted on an enrolled host that names a honeypot and
 * carries a credential made for that breadcrumb alone. The API renders the
 * file (apps/api/src/breadcrumbs/render.ts); the agent plants it as a
 * `planted_credential` file.
 */
export const breadcrumbKindSchema = z.enum(["ssh_config", "rdp_file", "credentials_note", "script"]);
export type BreadcrumbKind = z.infer<typeof breadcrumbKindSchema>;

/** The honeypot sensor kinds each breadcrumb kind can point at. */
export const BREADCRUMB_TARGET_KINDS: Record<BreadcrumbKind, readonly SensorKind[]> = {
  ssh_config: ["ssh"],
  rdp_file: ["rdp"],
  credentials_note: ["ssh", "rdp", "smb", "http_login"],
  script: ["ssh", "rdp", "smb"],
};

/** A user name a breadcrumb carries: what Windows, OpenSSH and Samba all take as one name. */
export const breadcrumbUsernameSchema = z.string().regex(/^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/);

/**
 * The file names the console offers for each kind, three each, the first the
 * default. Ordinary names an administrator gives such a file; the operator
 * can type any other.
 */
export const BREADCRUMB_FILE_NAMES: Record<BreadcrumbKind, readonly [string, string, string]> = {
  ssh_config: ["config.old", "config.bak", "config.orig"],
  rdp_file: ["jump", "servers", "remote"],
  credentials_note: ["access", "logins", "passwords"],
  script: ["check", "connect", "backup-check"],
};

const EXTENSION: Record<BreadcrumbKind, Record<HostPlatform, string>> = {
  ssh_config: { unix: "", darwin: "", windows: "" },
  rdp_file: { unix: ".rdp", darwin: ".rdp", windows: ".rdp" },
  credentials_note: { unix: ".txt", darwin: ".txt", windows: ".txt" },
  script: { unix: ".sh", darwin: ".sh", windows: ".ps1" },
};

/**
 * Where a breadcrumb of `kind` would sit on a host of `platform`: a path
 * under the home of a user the console asks the operator to name, written
 * as the literal `<user>`. `choice` (0 to 2) picks the file name from
 * BREADCRUMB_FILE_NAMES. With `<user>` filled in, every suggestion passes
 * checkHostPath (a test holds it to that). Unix scripts go to `~/scripts`,
 * not `~/bin`: a `bin` directory is on the deny list at any depth.
 */
export function suggestBreadcrumbPath(platform: HostPlatform, kind: BreadcrumbKind, choice = 0): string {
  const names = BREADCRUMB_FILE_NAMES[kind];
  const name = (names[Math.min(Math.max(Math.trunc(choice), 0), names.length - 1)] ?? names[0]) + EXTENSION[kind][platform];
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
  }
}
