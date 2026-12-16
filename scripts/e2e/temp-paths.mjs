/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The temporary paths the e2e scripts create and may remove: one rule,
 * used by stack.mjs (which refuses to register anything else, and removes
 * through `removeTempPath`) and watchdog.mjs (which ignores anything else
 * it is told). Every such path is one `mkdtemp` directory directly under
 * the system temp directory.
 */
import { lstatSync, realpathSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, sep } from "node:path";

/** The name prefixes of the scripts' own temp directories (each made with mkdtemp). */
export const TEMP_PREFIXES = [
  "f0-security-", // security.mjs
  "f0-pipeline-", // pipeline.mjs
  "f0-agent-home-", // agents-ui.mjs: the live agent's HOME
  "f0-deploy-", // agents-ui.mjs: where the live agent plants a token
  "f0-sig-", // agents-ui.mjs: an extracted Authenticode signature
  "f0-settings-", // settings-ui.mjs: part B's database and logs
  "f0-breadcrumbs-", // breadcrumbs.mjs
  "f0-cloud-", // cloud.mjs
  "f0-oidc-", // oidc.mjs
  "f0-reader-", // reader.mjs
  "f0-bench-", // scripts/bench/run.mjs: its logs
];

const CONTROL = /[\x00-\x1f\x7f]/;

/** Why `dir` cannot be the temp root, or null. */
function rootProblem(dir) {
  if (typeof dir !== "string" || dir === "") return "it is empty";
  if (CONTROL.test(dir)) return "it contains a control character";
  if (!isAbsolute(dir)) return "it is not an absolute path";
  let real;
  try {
    if (!statSync(dir).isDirectory()) return "it is not a directory";
    real = realpathSync(dir);
  } catch (err) {
    return `it cannot be read (${err.code ?? err.message})`;
  }
  if (CONTROL.test(real)) return "its real path contains a control character";
  if (real === sep) return "it is the root directory";
  return null;
}

const rawRoot = tmpdir();
const ROOT_PROBLEM = rootProblem(rawRoot);
const ROOT = ROOT_PROBLEM ? null : realpathSync(rawRoot);

/**
 * The system temp directory, symlinks resolved. Throws, naming the
 * problem, when it is not a usable directory (for example a TMPDIR with a
 * control character in it): nothing may be made or removed under it then.
 */
export function tempRoot() {
  if (ROOT_PROBLEM) throw new Error(`the temp directory ${JSON.stringify(rawRoot)} cannot be used: ${ROOT_PROBLEM}`);
  return ROOT;
}

/**
 * Why `path` may not be registered or removed, or null when it may: it is
 * exactly `<temp root>/<segment>`, the segment starts with one of
 * TEMP_PREFIXES (and has more after it), nothing in it is a control
 * character, and `lstat` says it is a real directory or a regular file,
 * not a symbolic link. Checked at registration and again at removal.
 */
export function tempPathProblem(path) {
  if (typeof path !== "string") return "not a string";
  if (CONTROL.test(path)) return "contains a control character";
  if (ROOT_PROBLEM) return `the temp directory cannot be used: ${ROOT_PROBLEM}`;
  if (!path.startsWith(ROOT + sep)) return `not directly under ${ROOT}`;
  const segment = path.slice(ROOT.length + 1);
  if (segment.includes("/") || segment.includes(sep)) return `not directly under ${ROOT}`;
  if (!TEMP_PREFIXES.some((p) => segment.startsWith(p) && segment.length > p.length)) {
    return `its name does not start with one of ${TEMP_PREFIXES.join(", ")}`;
  }
  let stat;
  try {
    stat = lstatSync(path);
  } catch (err) {
    return err.code === "ENOENT" ? "it does not exist" : `it cannot be read (${err.code ?? err.message})`;
  }
  if (stat.isSymbolicLink()) return "it is a symbolic link";
  if (!stat.isDirectory() && !stat.isFile()) return "it is neither a directory nor a regular file";
  return null;
}

/**
 * Removes a registered path after checking it again: answers null when it
 * was removed or is already gone, else why it was left (a symbolic link is
 * never followed or removed). Never throws.
 */
export function removeTempPath(path) {
  const problem = tempPathProblem(path);
  if (problem === "it does not exist") return null;
  if (problem) return problem;
  try {
    rmSync(path, { recursive: true, force: true, maxRetries: 3 });
    return null;
  } catch (err) {
    return `removing it failed (${err.code ?? err.message})`;
  }
}
