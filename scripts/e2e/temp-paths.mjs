/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The temporary paths the e2e scripts create and may remove: one rule,
 * shared by stack.mjs (which refuses to register anything else) and
 * watchdog.mjs (which ignores anything else it is told).
 */
import { realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, resolve, sep } from "node:path";

/** The system temp directory, symlinks resolved; every script's temp path is made under it. */
export const TEMP_ROOT = realpathSync(tmpdir());

/** The name prefixes of the scripts' own temp directories (each made with mkdtemp). */
export const TEMP_PREFIXES = [
  "f0-security-", // security.mjs
  "f0-pipeline-", // pipeline.mjs
  "f0-agent-home-", // agents-ui.mjs: the live agent's HOME
  "f0-deploy-", // agents-ui.mjs: where the live agent plants a token
  "f0-sig-", // agents-ui.mjs: an extracted Authenticode signature
  "f0-settings-", // settings-ui.mjs: part B's database and logs
];

const named = (segment) =>
  segment !== undefined && TEMP_PREFIXES.some((p) => segment.startsWith(p) && segment.length > p.length);

/**
 * Why `path` may not be removed, or null when it may: it must be absolute,
 * in normal form (no `..`, no doubled or trailing separator), strictly
 * inside TEMP_ROOT, and its last or last-but-one segment must carry one of
 * TEMP_PREFIXES.
 */
export function tempPathProblem(path) {
  if (typeof path !== "string" || !isAbsolute(path)) return "not an absolute path";
  if (resolve(path) !== path) return "not in normal form";
  if (!path.startsWith(TEMP_ROOT + sep)) return `not strictly inside ${TEMP_ROOT}`;
  const segments = path.slice(TEMP_ROOT.length + 1).split(sep);
  if (!named(segments.at(-1)) && !named(segments.at(-2))) {
    return `neither its last nor its last-but-one segment starts with ${TEMP_PREFIXES.join(", ")}`;
  }
  return null;
}
