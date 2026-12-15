// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * What the console says about files an agent writes on its host
 * (deployments, breadcrumbs): the host path rule's refusals and the host
 * writer's own, in words an operator can act on, and the rule checked here
 * with the same shared functions the API uses (packages/shared
 * host-path.ts), so the form and the server cannot disagree. The check
 * here is a convenience: the API's answer is the authority, and the agent
 * checks again on the host.
 */
import {
  HOST_PATH_MAX_CHARS,
  HOST_WRITE_MAX_ENTRIES,
  checkHostPath,
  hostPlatformOf,
  joinHostPath,
  type HostPathRefusal,
  type HostPlatform,
  type HostWriteRefusal,
} from "@f0/deception-shared";

/** Why the host path rule refuses a path, by its reason. */
export const HOST_PATH_REFUSAL_WORDS: Readonly<Record<HostPathRefusal, string>> = {
  empty: "Enter a path.",
  too_long: `The path is longer than the ${HOST_PATH_MAX_CHARS} characters a host path may have.`,
  unc: "A network share or device path cannot be written: start with a drive letter.",
  bad_character:
    "The path holds a character no file name may have here (a control or invisible character, or on Windows one of < > \" | ? *).",
  not_absolute: "The path must be absolute: start with / (on Windows with a drive letter, as in C:\\).",
  bad_segment: "The path may not end with a separator or hold a . or .. component.",
  stream: "A colon after the drive letter names an alternate data stream: remove it.",
  trailing_dot_or_space: "A component ends with a dot or a space, which Windows drops: remove it.",
  device_name: "A component is a reserved Windows device name (CON, NUL, COM1, …): rename it.",
  short_name: "A component looks like a short 8.3 name (such as PROGRA~1): write the full name.",
  denied:
    "This location is never written: system directories, shell and session start-up files, bin directories, configuration a tool runs code from (such as .ssh/config, .gitconfig, .aws/config, .aws/cli, .azure/config and .azure/cliextensions) and the agent's own files are refused. Choose a place under a user's home.",
};

/**
 * Why the agent's host writer refused a write or a removal, by its reason:
 * what the agent means by it (agent/internal/hostwrite; the Agent Guide's
 * "Files the agent writes", Refusals) and what to do. Partial: a reason a
 * newer agent or a newer shared enum adds reads as `hostWriteRefusalWords`
 * says, never blank.
 */
export const HOST_WRITE_REFUSAL_WORDS: Readonly<Partial<Record<HostWriteRefusal, string>>> = {
  ...HOST_PATH_REFUSAL_WORDS,
  denied:
    "The agent will not write or look at this path: it is on a deny list (system, start-up or bin directories, a directory on the host's program search path, configuration a tool runs code from such as .ssh/config, .gitconfig, .aws/config, .aws/cli, .azure/config and .azure/cliextensions, the agent's own files), resolves into one on the host, passes through a link or junction the agent does not follow, or the system does not let the agent look at it. Choose another path.",
  exists_not_ours:
    "A file this agent did not create is at this path: the agent never overwrites or removes it. Delete it on the host, or choose another path.",
  changed_since_written:
    "The file the agent wrote has changed since: nothing is written over it and the agent does not remove it. Delete it on the host to have it written again.",
  not_regular:
    "The file the agent wrote is no longer a regular file with one link (a link, a directory or a second hard link is in its place): it is left as it is; look at it on the host.",
  in_use:
    "Another program has the file open or locked, or access to it is denied: it is left as it is; ask again once it is free.",
  parent_outside_home:
    "The directory does not exist and is outside every home directory, where the agent creates none: make it on the host, or choose a path in a home.",
  manifest_full: `The agent's record of the files it wrote is full (${HOST_WRITE_MAX_ENTRIES} files): retire breadcrumbs, or delete files it wrote on the host, before it writes more.`,
  manifest_unreadable:
    "The agent cannot read its record of the files it wrote, so it writes and removes nothing: see the Agent Guide, \"Files the agent writes\".",
  unavailable:
    "The agent has no usable state directory, so it writes and removes nothing: fix the state directory on the host and restart the agent.",
};

/** The words for a host writer's reason; one the console does not know is named as it is. */
export function hostWriteRefusalWords(reason: string): string {
  return (
    (HOST_WRITE_REFUSAL_WORDS as Readonly<Record<string, string | undefined>>)[reason] ??
    `The agent refused it (${reason}): see the agent's message below.`
  );
}

/**
 * The reason inside an agent's error text, when it names one the console
 * knows: `path refused (<reason>): …` as the writer words it, or a removal
 * result's outcome prefix (`not_ours: …`, `changed: …`) as the API stores
 * it. Null otherwise: the text is then shown as it is.
 */
export function writeRefusalIn(text: string): string | null {
  // At the start only (after the outcome the API puts before a removal's
  // text, `refused: `): the writer's sentence begins so, and a reason named
  // later in the agent's text (a path that spells one) is not its reason.
  const named = /^(?:(?:refused|not_ours|changed): )?path refused \(([a-z_]{1,40})\)/.exec(text)?.[1];
  // A reason the shared enum does not name yet (a newer agent's) is kept:
  // hostWriteRefusalWords names it as it is.
  if (named !== undefined) return named;
  if (text.startsWith("not_ours:")) return "exists_not_ours";
  if (text.startsWith("changed:")) return "changed_since_written";
  return null;
}

/**
 * Whether a refused breadcrumb's text is the API's own refusal of its
 * delivery (breadcrumbs/deliver.ts: nothing was sent to the agent), not
 * the agent's: a paused or revoked cloud token, the host path rules, a
 * stored file missing or unreadable.
 */
export function breadcrumbRefusedByApi(text: string): boolean {
  return /^(its cloud token is [a-z]+: |refused by the host path rules: |no file is stored for this breadcrumb|the stored file does not open)/.test(
    text,
  );
}

/** The literal a suggested path holds where the operator names a user. */
export const USER_PLACEHOLDER = "<user>";

/** A directory to show as an example in an empty field, for the agent's platform. */
export function exampleDirectory(platform: HostPlatform | null): string {
  switch (platform) {
    case "windows":
      return "C:\\Users\\<user>\\Documents";
    case "darwin":
      return "/Users/<user>/Documents";
    default:
      return "/home/<user>/Documents";
  }
}

/** What every create-only write promises, in one sentence. */
export const CREATE_ONLY_HINT =
  "The agent never overwrites a file that exists; it creates directories only inside a home directory, and writes files with mode 0600.";

/**
 * Why the host path rule refuses `path` on an agent reporting `agentPlatform`
 * (`linux/amd64`), in words with the rule's detail; null when it may be asked
 * for. A path still holding `<user>` is refused first.
 */
export function hostPathIssue(agentPlatform: string, path: string): string | null {
  if (path.includes(USER_PLACEHOLDER)) return `Replace ${USER_PLACEHOLDER} with the name of a user on this host.`;
  const platform = hostPlatformOf(agentPlatform);
  if (platform === null) return PLATFORM_UNKNOWN;
  const checked = checkHostPath(platform, path);
  return checked.ok ? null : `${HOST_PATH_REFUSAL_WORDS[checked.reason]} (${checked.detail})`;
}

/**
 * hostPathIssue for a deployment into `dir`. The file's name is chosen by
 * the API when the deployment is made, so the directory is checked joined
 * with a stand-in name, as the agent joins it (joinHostPath): what the rule
 * refuses in the directory is refused here; the name is the API's to check.
 */
export function deployDirIssue(agentPlatform: string, dir: string): string | null {
  if (dir.trim() === "") return null;
  const platform = hostPlatformOf(agentPlatform);
  if (platform === null) return PLATFORM_UNKNOWN;
  return hostPathIssue(agentPlatform, joinHostPath(platform, dir, "file"));
}

/**
 * An agent that has reported no host-write record (`hostWrites` null): a
 * release before the create-only writer, or one enrolled (or re-enrolled)
 * that has not sent a heartbeat yet. The API sends it no deployment, no new
 * planted file and no breadcrumb, and refuses them with `409 agent_too_old`.
 */
export const NO_HOST_WRITE_RECORD =
  "This agent has not reported a host-write record: it is of an earlier release, or has not sent a heartbeat since it was enrolled. Nothing new is written on it until it does.";

export const PLATFORM_UNKNOWN =
  "This agent reports a platform the host path rules do not cover, so the console has it write nothing.";
