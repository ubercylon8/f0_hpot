// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * What the Add agent dialog shows for an install from a package: the enrol
 * file a deb, rpm or MSI enrols from, and the commands that install the
 * package. The file is the agent's KEY=VALUE format (agent/enrollfile.go):
 * no shell reads it, and the agent takes each value as written, refusing a
 * quote, $, backtick, backslash, whitespace, a control or a non-ASCII
 * character rather than unquoting it. The server rule is the agent's own
 * (agent/enrollserver.go); the agent decides, this only warns first.
 */

/** Where the deb and rpm postinstall look for the enrol file. */
export const ENROLL_FILE_PATH = "/etc/f0-deception-agent/enroll.env";

/** The enrol file for this server and token: two lines, the values as they are. */
export function enrollFileText(server: string, token: string): string {
  return `F0_AGENT_SERVER=${server}\nF0_AGENT_ENROLL_TOKEN=${token}\n`;
}

/** Whether the agent's parser would refuse v as an enrol file's value. */
function refusedValue(v: string): boolean {
  if (v === "") return true;
  for (const c of v) {
    const code = c.codePointAt(0) ?? 0;
    if (code <= 0x20 || code > 0x7e || "\"'$`\\".includes(c)) return true;
  }
  return false;
}

/** Why the agent would refuse this enrol file, or null. */
export function enrollFileProblem(server: string, token: string): string | null {
  if (refusedValue(token)) {
    return (
      "This token holds a character the enrol file refuses (a quote, $, backtick, backslash, space or " +
      "non-ASCII character): create a managed token below."
    );
  }
  if (refusedValue(server)) return "The console's address holds a character the enrol file refuses.";
  return null;
}

/** Whether host, a URL's host name, is the loopback address the agent allows http to. */
function loopbackHost(host: string): boolean {
  return host === "localhost" || host === "[::1]" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

/**
 * Why an agent would refuse to enrol with server, or null: it enrols over
 * https, or over http only to its own loopback address, so the token and
 * its key never cross a network in clear.
 */
export function enrollServerProblem(server: string): string | null {
  let u: URL;
  try {
    u = new URL(server);
  } catch {
    u = new URL("invalid:");
  }
  if (u.protocol === "https:" || (u.protocol === "http:" && loopbackHost(u.hostname))) return null;
  return (
    "This console is not reached over https: an agent enrols only over https, or over http to its own " +
    "loopback address. Open the console over https to enrol another host."
  );
}

/** The install commands of an OS option's package; a release publishes the files they name. */
export type PackageCommands =
  | { kind: "linux"; deb: string; rpm: string }
  | { kind: "windows"; msi: string }
  | { kind: "none" };

/**
 * The commands that install the package for osId (an Add agent OS option),
 * run where the package file is. The MSI runs from an elevated PowerShell,
 * enrols with server and the token file (paths quoted: a path may hold a
 * space), and the file is deleted only when
 * msiexec succeeds: 0, or 3010 and 1641, success with a reboot required or
 * started (the MSI never deletes it; after a failure the install is rolled
 * back and the file kept for a retry). macOS has no package.
 */
export function packageCommands(osId: string, server: string): PackageCommands {
  const linux = /^linux-(amd64|arm64)$/.exec(osId);
  if (linux) {
    const file = `f0-deception-agent-<version>-linux-${linux[1]}`;
    return { kind: "linux", deb: `sudo apt install ./${file}.deb`, rpm: `sudo dnf install ./${file}.rpm` };
  }
  if (osId === "windows-amd64") {
    const tokenFile = "<path>\\enroll.env";
    return {
      kind: "windows",
      msi:
        "$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList " +
        `'/i "f0-deception-agent-<version>-windows-amd64.msi" /qn SERVER=${server} ENROLL_TOKEN_FILE="${tokenFile}"'; ` +
        `if (0, 3010, 1641 -contains $p.ExitCode) { Remove-Item -LiteralPath '${tokenFile}' } else { "msiexec exited $($p.ExitCode)" }`,
    };
  }
  return { kind: "none" };
}
