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
  checkHostPath,
  hostPlatformOf,
  hostWriteRefusalSchema,
  joinHostPath,
  type HostPathRefusal,
  type HostPlatform,
  type HostWriteRefusal,
} from "@f0/deception-shared";

/** Why the host path rule refuses a path, by its reason. */
export const HOST_PATH_REFUSAL_WORDS: Readonly<Record<HostPathRefusal, string>> = {
  empty: "Enter a path.",
  too_long: "The path is longer than the 400 characters a host path may have.",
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
    "This location is never written: system directories, shell and session start-up files, bin directories and the agent's own files are refused. Choose a place under a user's home.",
};

/** Why the agent's host writer refused a write or a removal, by its reason. */
export const HOST_WRITE_REFUSAL_WORDS: Readonly<Record<HostWriteRefusal, string>> = {
  ...HOST_PATH_REFUSAL_WORDS,
  denied:
    "The path is on the deny list, or resolves on the host (through a link) to a place that is: choose a place under a user's home.",
  exists_not_ours:
    "A file this agent did not create is at this path: the agent never overwrites or removes it. Delete it on the host, or choose another path.",
  changed_since_written: "The file changed after the agent wrote it, so the agent leaves it in place: remove it on the host.",
  not_regular: "Something other than a regular file (a link, a directory) is at this path: the agent leaves it alone.",
  in_use: "A sensor of this agent still uses this file, so it was not removed.",
  parent_outside_home:
    "The directory does not exist and is outside a home directory, where the agent creates none: create it on the host or choose another place.",
  manifest_full:
    "The agent's record of the files it wrote is full (256): retire breadcrumbs or remove planted files before writing more.",
  manifest_unreadable:
    "The agent cannot read its record of the files it wrote, so it writes and removes nothing: see the Agent Guide, \"Files the agent writes\".",
  unavailable: "The agent has no usable state directory, so it writes nothing.",
};

/**
 * The reason inside an agent's error text, when it names one the console
 * knows: `path refused (<reason>): …` as the writer words it, or a removal
 * result's outcome prefix (`not_ours: …`, `changed: …`) as the API stores
 * it. Null otherwise: the text is then shown as it is.
 */
export function writeRefusalIn(text: string): HostWriteRefusal | null {
  // At the start only (after the outcome the API puts before a removal's
  // text, `refused: `): the writer's sentence begins so, and a reason named
  // later in the agent's text (a path that spells one) is not its reason.
  const named = /^(?:(?:refused|not_ours|changed): )?path refused \(([a-z_]{1,40})\)/.exec(text)?.[1];
  if (named !== undefined) {
    const parsed = hostWriteRefusalSchema.safeParse(named);
    if (parsed.success) return parsed.data;
  }
  if (text.startsWith("not_ours:")) return "exists_not_ours";
  if (text.startsWith("changed:")) return "changed_since_written";
  return null;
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

export const PLATFORM_UNKNOWN =
  "This agent reports a platform the host path rules do not cover, so the console has it write nothing.";
