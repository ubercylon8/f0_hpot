/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The private network namespace the self-contained e2e scripts run in
 * (honeypots.mjs, breadcrumbs.mjs), and the names of this machine they
 * search their output for.
 *
 * enterPrivateNetns starts the calling script again under `unshare -rnu` (a
 * user, network and UTS namespace), brings `lo` up and names the
 * namespace's host. The script's servers then listen on that namespace
 * alone, which has only its own loopback: nothing outside it can reach
 * them, and they reach nothing outside it. It needs util-linux `unshare`,
 * iproute2 `ip`, `hostname` and unprivileged user namespaces. Where those
 * are not available it refuses (exit 2) unless F0_E2E_ALLOW_HOST_NET=1 is
 * set (for a disposable CI runner): the script then runs on the host's
 * network.
 *
 * Each script has its own variables, named from its file name
 * (honeypots.mjs: F0_E2E_HONEYPOTS_*): `_NS=1` inside the namespace,
 * `_NAMES` this machine's host and login names as seen outside it (JSON),
 * `_PARENT` the process id of the process that started the namespace.
 */
import { spawn, spawnSync } from "node:child_process";
import { accessSync, constants, readFileSync, statSync } from "node:fs";
import { constants as osConstants, hostname, networkInterfaces, userInfo } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";

/** Where `unshare`, `ip` and `hostname` are looked for besides PATH. */
export const SBIN = ["/usr/sbin", "/sbin", "/usr/bin", "/bin"];

/** The first executable called `name` in PATH (then in `extra`), or null. */
export function onPath(name, extra = []) {
  for (const dir of [...(process.env.PATH ?? "").split(":"), ...extra]) {
    if (!dir) continue;
    const p = join(dir, name);
    try {
      accessSync(p, constants.X_OK);
      if (statSync(p).isFile()) return p;
    } catch {
      // not here
    }
  }
  return null;
}

/** This machine's host and login names, as seen from this process. */
export function localNames() {
  const names = [hostname(), process.env.USER, process.env.LOGNAME];
  try {
    names.push(userInfo().username);
  } catch {
    // no passwd entry
  }
  if (process.env.HOME) names.push(basename(process.env.HOME));
  return names;
}

/** The variable prefix of `script` (a path or a file: URL): F0_E2E_<FILE NAME>_. */
function prefixOf(script) {
  const path = String(script).startsWith("file:") ? fileURLToPath(script) : String(script);
  return { path, prefix: `F0_E2E_${basename(path, ".mjs").toUpperCase().replace(/[^A-Z0-9]/g, "_")}_` };
}

/**
 * Runs the rest of `script` inside a private network namespace whose host is
 * named `hostName`. Outside one, it starts `script` again (with `args`)
 * under `unshare -rnu` and never returns: this process exits with that
 * one's code, and passes SIGINT, SIGTERM and SIGHUP on to it. Inside, it
 * checks the isolation (only `lo`, the host name `hostName`; exit 2
 * otherwise), arranges to exit once the process that started the namespace
 * is gone (even killed with SIGKILL, so its own hooks never ran; the exit
 * hooks of stack.mjs then stop what this run started), and returns
 * `{ inside: true, outerNames }`, the names localNames() gave outside.
 * Where no namespace can be made it exits 2, or with
 * F0_E2E_ALLOW_HOST_NET=1 returns `{ inside: false, outerNames: [] }`.
 */
export async function enterPrivateNetns({ script, args, hostName }) {
  const { path, prefix } = prefixOf(script);
  const inside = process.env[`${prefix}NS`] === "1";
  if (!inside) {
    const unshare = onPath("unshare", SBIN);
    const sh = onPath("sh", SBIN);
    const usable =
      unshare && sh && spawnSync(unshare, ["-rnu", sh, "-c", ":"], { stdio: "ignore" }).status === 0 && onPath("ip", SBIN) && onPath("hostname", SBIN);
    if (usable) {
      // hostname and ip are looked up with the sbin directories added for them alone, so a
      // PATH stripped of a client (to see its check skipped) still finds them.
      const setUp = `P="$PATH:${SBIN.join(":")}"; PATH="$P" hostname ${hostName} && PATH="$P" ip link set lo up && exec "$@"`;
      const child = spawn(unshare, ["-rnu", sh, "-c", setUp, "sh", process.execPath, path, ...args], {
        stdio: "inherit",
        env: {
          ...process.env,
          [`${prefix}NS`]: "1",
          [`${prefix}NAMES`]: JSON.stringify(localNames()),
          [`${prefix}PARENT`]: String(process.pid),
        },
      });
      for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(signal, () => child.kill(signal));
      child.on("exit", (code, signal) => process.exit(code ?? 128 + (osConstants.signals[signal] ?? 0)));
      await new Promise(() => {}); // the child's exit ends this process
    }
    if (process.env.F0_E2E_ALLOW_HOST_NET !== "1") {
      console.error(
        `${basename(path)} runs in a private network namespace (unshare -rnu) and cannot make one here ` +
          "(it needs unshare, ip, hostname and unprivileged user namespaces); " +
          "set F0_E2E_ALLOW_HOST_NET=1 to run on this host's network instead (a disposable runner only)",
      );
      process.exit(2);
    }
    return { inside: false, outerNames: [] };
  }

  const others = Object.keys(networkInterfaces()).filter((n) => n !== "lo");
  if (others.length > 0 || hostname() !== hostName) {
    console.error(`not isolated: interfaces besides lo: ${others.length}, host name is ${hostname() === hostName ? "" : "not "}${hostName}`);
    process.exit(2);
  }
  // unshare and sh exec in place, so the process that started this one is
  // this one's parent. Once it is gone (killed, even with SIGKILL, so its
  // own hooks never ran) this one is reparented: it exits, and its exit hook
  // stops the stack and removes the temp directory (stack.mjs).
  const parent = Number(process.env[`${prefix}PARENT`]);
  if (Number.isInteger(parent) && parent > 0) {
    setInterval(() => {
      if (process.ppid !== parent) {
        console.error("the process that started this run is gone: stopping");
        process.exit(1);
      }
    }, 500).unref();
  }
  let outerNames = [];
  try {
    const parsed = JSON.parse(process.env[`${prefix}NAMES`] ?? "[]");
    if (Array.isArray(parsed)) outerNames = parsed;
  } catch {
    // none passed
  }
  return { inside: true, outerNames };
}

/** Names shorter than this are not searched for (too likely to match by chance); how many is printed. */
export const MIN_NAME = 4;

/**
 * The names a run's output must not hold, as given (base64 and hex depend
 * on case): `outerNames`, localNames() and /etc/hostname, each also cut at
 * its first dot; at least MIN_NAME characters, not "root" and none of
 * `allowed` (the host names the run gives its namespaces). SHORT_NAMES
 * counts those left out for their length (case folded).
 */
export function namesToSearch(outerNames, allowed) {
  const names = [...outerNames, ...localNames()];
  try {
    names.push(readFileSync("/etc/hostname", "utf8").trim());
  } catch {
    // no such file
  }
  const skip = new Set(["root", ...allowed.map((a) => a.toLowerCase())]);
  const all = [...new Set(names.flatMap((n) => (typeof n === "string" ? [n, n.split(".")[0]] : [])))].filter(
    (n) => n !== "" && !skip.has(n.toLowerCase()),
  );
  const folded = (list) => new Set(list.map((n) => n.toLowerCase())).size;
  return { NAMES: all.filter((n) => n.length >= MIN_NAME), SHORT_NAMES: folded(all.filter((n) => n.length < MIN_NAME)) };
}

/**
 * The byte forms a name is searched for. Each [needle, folded]: a folded
 * needle is lowercase and is looked for in the source with ASCII letters
 * lowercased (the name as text, in UTF-8 and UTF-16LE, and its hex); base64
 * is looked for as it is, from the name as given and in lowercase.
 */
export function nameForms(name) {
  const lower = name.toLowerCase();
  const forms = [
    [Buffer.from(lower, "utf8"), true],
    [Buffer.from(lower, "utf16le"), true],
    [Buffer.from(Buffer.from(name).toString("hex")), true],
    [Buffer.from(Buffer.from(lower).toString("hex")), true],
  ];
  for (const n of new Set([name, lower])) forms.push([Buffer.from(Buffer.from(n).toString("base64").replace(/=+$/, "")), false]);
  return forms;
}

/** `buf` with ASCII capitals lowercased. */
export function foldAscii(buf) {
  const out = Buffer.from(buf);
  for (let i = 0; i < out.length; i++) if (out[i] >= 0x41 && out[i] <= 0x5a) out[i] += 0x20;
  return out;
}
