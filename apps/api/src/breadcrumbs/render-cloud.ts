/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { CloudBreadcrumbKind, HostPlatform } from "@f0/deception-shared";
import type { CloudCredentialsOptions } from "../cloud/store.js";
import { BREADCRUMB_MAX_BYTES } from "./render.js";
import { BREADCRUMB_USERNAME } from "./store.js";
import { assertSeed, chooser } from "./wording.js";

/**
 * The file an `aws_profile` or `azure_profile` breadcrumb plants: the armed
 * cloud key's credentials file, rendered by the cloud store (cloud/store.ts,
 * which alone opens the key) in a form chosen here.
 *
 * - AWS: an INI section `[<name>]` named after the profile with the key, as
 *   in the credentials file, and always a `region` line (files differ by
 *   their profile and file names, not by this line). The AWS config file (`.aws/config`) is never written:
 *   the host path rule refuses it (a `credential_process` line there names
 *   a command the CLI and SDKs run).
 * - Azure: the `.env` lines the SDKs read, or the JSON `az ad sp
 *   create-for-rbac` prints. The file's name decides when it says which
 *   (`.json`; `.env`, or a name that starts `.env`), so that no file's text
 *   contradicts its name; otherwise the seed chooses.
 * - Lines end with CRLF on a Windows host, LF elsewhere.
 *
 * Nothing here holds or logs the key: `file` renders it and the text is
 * returned, to be sealed with the breadcrumb (insertBreadcrumb).
 */

/** Renders the armed key's file with the options given (the cloud store's renderer, bound to its token); null when not armed. */
export type CloudCredentials = (opts: CloudCredentialsOptions & { eol: "\n" | "\r\n" }) => { filename: string; body: string } | null;

export interface CloudRenderInput {
  kind: CloudBreadcrumbKind;
  platform: HostPlatform;
  /** The breadcrumb's seed (16 random bytes, hex): chooses the form, never a secret. */
  seed: string;
  /** The profile name (the breadcrumb's user name): the AWS section's name. */
  profile: string;
  /** Where the file is planted: its name decides the Azure form when it says one. */
  path: string;
  file: CloudCredentials;
}

/** The file name at the end of a host path, either separator, lower case. */
const baseName = (path: string): string => (path.split(/[\\/]/).pop() ?? "").toLowerCase();

/** The Azure form a file at `path` is written in: by its name when it says one, else by the seed. */
export function cloudFormFor(path: string, seed: string): "env" | "json" {
  const name = baseName(path);
  if (name.endsWith(".json")) return "json";
  if (name.endsWith(".env") || name.startsWith(".env")) return "env";
  return chooser(seed, "cloud-file-form").pick(["env", "json"] as const);
}

/**
 * The breadcrumb's file: the same bytes for the same input, at most
 * BREADCRUMB_MAX_BYTES. Throws on a seed or profile that is not one, when
 * the key is not armed (`file` gives null), or on a file over the limit.
 */
export function renderCloudBreadcrumb(i: CloudRenderInput): string {
  // The seed chooses an Azure file's form; one that is no seed is refused for either kind.
  assertSeed(i.seed);
  if (!BREADCRUMB_USERNAME.test(i.profile)) throw new Error("cloud breadcrumb not rendered: the profile is not a breadcrumb user name");
  const eol = i.platform === "windows" ? "\r\n" : "\n";
  const opts: CloudCredentialsOptions & { eol: "\n" | "\r\n" } =
    i.kind === "aws_profile"
      ? { eol, profile: i.profile, region: true }
      : { eol, form: cloudFormFor(i.path, i.seed) };
  const rendered = i.file(opts);
  if (rendered === null) throw new Error("cloud breadcrumb not rendered: the cloud decoy is not armed");
  const body = rendered.body;
  if (Buffer.byteLength(body, "utf8") > BREADCRUMB_MAX_BYTES) throw new Error("cloud breadcrumb over its size limit");
  return body;
}
