/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";

// Which host paths the console may cause an agent to write. The same rule is
// written in Go (agent/internal/hostwrite/paths.go); both are held to the deny
// lists and vectors in packages/shared/test-vectors/host-paths.json, so a change
// here without the same change there fails a test on one side.
//
// The rule is lexical: it sees the text of the path, never the host. A link in
// a parent directory (a symbolic link, a junction, a mount) is the agent's to
// resolve and check again before it writes. The path is attacker-shaped, so it
// is walked character by character and component by component (no regular
// expression), and no refusal's detail repeats any of its text.

export const HOST_PATH_MAX_CHARS = 400; // Unicode code points: [...p].length

export const hostPlatformSchema = z.enum(["unix", "darwin", "windows"]);
export type HostPlatform = z.infer<typeof hostPlatformSchema>;

export const hostPathRefusalSchema = z.enum([
  "empty",
  "too_long",
  "unc",
  "bad_character",
  "not_absolute",
  "bad_segment",
  "stream",
  "trailing_dot_or_space",
  "device_name",
  "short_name",
  "denied",
]);
export type HostPathRefusal = z.infer<typeof hostPathRefusalSchema>;

export interface HostDenyList {
  prefixes: readonly string[];
  sequences: readonly string[];
}

const UNIX_PREFIXES = [
  "/etc", "/bin", "/sbin", "/usr", "/boot", "/lib*", "/proc", "/sys", "/dev", "/run", "/var/run",
  "/var/spool/cron", "/var/spool/anacron", "/var/spool/at", "/opt/f0-deception", "/var/lib/polkit-1",
] as const;
const UNIX_SEQUENCES = [
  ".f0-deception",
  ".ssh/authorized_keys", ".ssh/authorized_keys2", ".ssh/config", ".ssh/rc", ".ssh/environment",
  ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zshenv", ".zprofile",
  ".zlogin", ".zlogout", ".cshrc", ".tcshrc", ".login", ".logout", ".xinitrc", ".xsession", ".xsessionrc",
  ".xprofile", ".pam_environment", ".forward",
  ".config/autostart", ".config/systemd", ".config/environment.d", ".local/share/systemd",
  ".bash_aliases", ".bashrc.d", ".bash_completion", ".local/share/bash-completion", ".kshrc", ".config/fish",
  ".config/plasma-workspace", ".gitconfig", ".config/git", ".aws/config", ".aws/cli", ".azure/cliextensions", ".azure/config", ".local/lib", ".local/bin", "bin",
  ".Xclients", ".config/autostart-scripts", ".config/i3", ".i3", ".config/sway", ".config/hypr", ".config/awesome",
  ".config/openbox", ".config/bspwm", ".config/qtile", ".xmonad", ".config/xmonad", ".config/river", ".config/labwc",
  ".config/niri", ".fluxbox", ".config/herbstluftwm",
] as const;

// A prefix matches whole components from the root, a final `*` the rest of
// its last component; a sequence matches the same components consecutively
// anywhere. Sequences are written with `/` and match either separator on
// Windows. Darwin repeats every unix entry: nothing is inherited.
//
// The lists are a best-effort floor: system directories, the agent's own, and
// every start-up location known to run a file a user did not run (shell
// start-up files, autostart, systemd and launchd, polkit's local authority,
// window managers' configurations, git's configuration, the AWS config file
// (a credential_process line in it names a command the CLI and SDKs run) and
// the AWS CLI's directory (a `!` alias runs a shell command; plugins load
// code), the Azure CLI's extensions (Python it loads) and its config file
// (`[extension] dev_sources` names more directories it loads them from),
// Python's .pth files,
// bin directories at any depth on every platform, PowerShell profiles and
// Office start-up folders wherever they are). The directories on a host's
// PATH are not in them (the console cannot know them): the agent's writer
// refuses those at run time. Every comparison folds both sides (foldHostPathName), on every
// platform: APFS and NTFS ignore case, and so does an ext4 casefold
// directory. Windows' sequences also
// carry the legacy link names every install has (`All Users` is
// C:\ProgramData, a profile's `Start Menu` its AppData\…\Start Menu): the
// rule cannot see where a link leads, so the name is refused.
export const HOST_PATH_DENY: Record<HostPlatform, HostDenyList> = {
  unix: { prefixes: [...UNIX_PREFIXES], sequences: [...UNIX_SEQUENCES] },
  darwin: {
    prefixes: [...UNIX_PREFIXES, "/System", "/Library", "/private/etc", "/private/var/run", "/private/var/at"],
    sequences: [...UNIX_SEQUENCES, "Library/LaunchAgents", "Library/LaunchDaemons"],
  },
  windows: {
    prefixes: [
      "C:\\Windows",
      "C:\\Program Files*",
      "C:\\ProgramData\\f0-deception",
      "C:\\ProgramData\\ssh",
      "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp",
    ],
    sequences: [
      "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup",
      "WindowsPowerShell",
      "PowerShell",
      ".ssh/authorized_keys",
      ".ssh/config",
      "AppData/Local/Microsoft/WindowsApps",
      ".gitconfig",
      ".config/git",
      ".aws/config",
      ".aws/cli",
      ".azure/cliextensions",
      ".azure/config",
      "Documents and Settings",
      "All Users",
      "Default User",
      "Application Data",
      "Local Settings",
      "My Documents",
      "Start Menu",
      ".f0-deception",
      "Word/STARTUP",
      "Excel/XLSTART",
      "Microsoft/Templates",
      "bin",
    ],
  },
};

// Reserved device names: the stem before the first dot, trailing spaces
// dropped, folded. COM0, LPT0 and the superscript digits ¹ ² ³ are reserved
// on current Windows too.
const WINDOWS_DEVICES: ReadonlySet<string> = new Set([
  "con", "prn", "aux", "nul", "conin$", "conout$", "clock$",
  ...["com", "lpt"].flatMap((d) => [..."0123456789\u00b9\u00b2\u00b3"].map((n) => d + n)),
]);

// On a Mac /etc, /var and /tmp are links to /private/etc, /private/var and
// /private/tmp: a path is matched in both spellings.
const DARWIN_PRIVATE: readonly string[] = ["etc", "var", "tmp"];

const WINDOWS_BAD_CHARACTERS = "<>\"|?*";

function badCodePoint(cp: number): boolean {
  return (
    cp <= 0x1f ||
    (cp >= 0x7f && cp <= 0x9f) || // DEL and the C1 controls
    (cp >= 0xd800 && cp <= 0xdfff) || // a lone surrogate
    (cp >= 0x200b && cp <= 0x200f) || // zero-width characters and direction marks
    (cp >= 0x2028 && cp <= 0x202e) || // line and paragraph separators, direction embeddings and overrides
    (cp >= 0x2060 && cp <= 0x206f) || // invisible operators, direction isolates
    cp === 0xfeff || // zero-width no-break space
    cp === 0xfffd // what a decoder makes of bytes that are not text (Go's reading of a lone surrogate)
  );
}

// What a name folds to beyond ASCII case: every code point that full case
// folding (APFS, an ext4 casefold directory), the NTFS upcase table or NFC
// turns into ASCII. Deny entries and device names are ASCII (but for the
// superscript digits, which nothing folds onto), so this is the whole of NFC
// and case folding as far as a match can tell: NFC never drops a character
// and no composition yields ASCII. A test checks it against the runtime's
// Unicode tables, one code point at a time.
export const HOST_PATH_FOLDS: Readonly<Record<string, string>> = {
  "\u00df": "ss", // LATIN SMALL LETTER SHARP S
  "\u1e9e": "ss", // LATIN CAPITAL LETTER SHARP S
  "\ufb00": "ff", // the Latin ligatures
  "\ufb01": "fi",
  "\ufb02": "fl",
  "\ufb03": "ffi",
  "\ufb04": "ffl",
  "\ufb05": "st",
  "\ufb06": "st",
  "\u212a": "k", // KELVIN SIGN
  "\u017f": "s", // LATIN SMALL LETTER LONG S
  "\u0130": "i", // LATIN CAPITAL LETTER I WITH DOT ABOVE
  "\u0131": "i", // LATIN SMALL LETTER DOTLESS I
  "\u037e": ";", // GREEK QUESTION MARK (NFC)
  "\u1fef": "`", // GREEK VARIA (NFC)
};

// Folds a name for comparison with a deny entry or a device name: ASCII
// letters to lower case, HOST_PATH_FOLDS, everything else as it is.
export function foldHostPathName(s: string): string {
  let out = "";
  for (const c of s) {
    const cp = c.codePointAt(0) ?? 0;
    if (cp >= 0x41 && cp <= 0x5a) out += String.fromCharCode(cp + 0x20);
    else out += HOST_PATH_FOLDS[c] ?? c;
  }
  return out;
}

const fold = foldHostPathName;

function hex(cp: number): string {
  return "U+" + cp.toString(16).toUpperCase().padStart(4, "0");
}

// Splits on the platform's separators; empty components (repeated separators) are dropped.
function components(s: string, windows: boolean): string[] {
  const out: string[] = [];
  let cur = "";
  for (const c of s) {
    if (c === "/" || (windows && c === "\\")) {
      if (cur !== "") out.push(cur);
      cur = "";
    } else {
      cur += c;
    }
  }
  if (cur !== "") out.push(cur);
  return out;
}

// A deny entry's components below the root (a Windows prefix's drive is dropped: any drive matches).
function entryComponents(entry: string, windows: boolean): string[] {
  const parts = components(entry, windows);
  const first = parts[0];
  if (windows && first !== undefined && first.length === 2 && first[1] === ":") return parts.slice(1);
  return parts;
}

function matchesPrefix(path: readonly string[], prefix: readonly string[], key: (s: string) => string): boolean {
  if (prefix.length === 0 || path.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    const want = key(prefix[i] ?? "");
    const have = key(path[i] ?? "");
    if (i === prefix.length - 1 && want.endsWith("*")) {
      if (!have.startsWith(want.slice(0, -1))) return false;
    } else if (have !== want) {
      return false;
    }
  }
  return true;
}

function matchesSequence(path: readonly string[], seq: readonly string[], key: (s: string) => string): boolean {
  if (seq.length === 0) return false;
  for (let start = 0; start + seq.length <= path.length; start++) {
    let all = true;
    for (let j = 0; j < seq.length && all; j++) all = key(path[start + j] ?? "") === key(seq[j] ?? "");
    if (all) return true;
  }
  return false;
}

export function hostPlatformOf(agentPlatform: string): HostPlatform | null {
  const slash = agentPlatform.indexOf("/");
  if (slash <= 0 || slash === agentPlatform.length - 1) return null;
  switch (agentPlatform.slice(0, slash)) {
    case "windows":
      return "windows";
    case "darwin":
      return "darwin";
    case "linux":
    case "freebsd":
    case "openbsd":
    case "netbsd":
      return "unix";
    default:
      return null;
  }
}

export type HostPathCheck = { ok: true; path: string } | { ok: false; reason: HostPathRefusal; detail: string };

function refuse(reason: HostPathRefusal, detail: string): HostPathCheck {
  return { ok: false, reason, detail };
}

export function checkHostPath(platform: HostPlatform, path: string): HostPathCheck {
  if (platform !== "unix" && platform !== "darwin" && platform !== "windows") {
    return refuse("denied", "unknown platform");
  }
  const windows = platform === "windows";
  const isSep = (c: string | undefined) => c === "/" || (windows && c === "\\");

  if (path.length === 0) return refuse("empty", "the path is empty");
  const chars = [...path];
  if (chars.length > HOST_PATH_MAX_CHARS) {
    return refuse("too_long", `${chars.length} characters, at most ${HOST_PATH_MAX_CHARS}`);
  }
  if (windows && isSep(chars[0]) && isSep(chars[1])) {
    return refuse("unc", "two leading separators (a network share or a device path)");
  }
  for (let i = 0; i < chars.length; i++) {
    const c = chars[i] ?? "";
    const cp = c.codePointAt(0) ?? 0;
    if (badCodePoint(cp) || (windows && WINDOWS_BAD_CHARACTERS.includes(c))) {
      return refuse("bad_character", `character ${i + 1} is ${hex(cp)}`);
    }
  }

  let drive = "";
  let rest: string;
  if (windows) {
    const letter = chars[0] ?? "";
    const isLetter = (letter >= "A" && letter <= "Z") || (letter >= "a" && letter <= "z");
    if (!isLetter || chars[1] !== ":" || !isSep(chars[2])) {
      return refuse("not_absolute", "the path does not start with a drive letter, a colon and a separator");
    }
    drive = letter.toUpperCase() + ":";
    rest = chars.slice(3).join("");
  } else {
    if (chars[0] !== "/") return refuse("not_absolute", "the path does not start with /");
    rest = chars.slice(1).join("");
  }

  if (isSep(chars[chars.length - 1])) return refuse("bad_segment", "a trailing separator");
  const parts = components(rest, windows);
  for (let i = 0; i < parts.length; i++) {
    if (parts[i] === "." || parts[i] === "..") return refuse("bad_segment", `component ${i + 1} is . or ..`);
  }

  if (windows) {
    // Each check runs over every component before the next one starts.
    for (let i = 0; i < parts.length; i++) {
      if ((parts[i] ?? "").includes(":")) {
        return refuse("stream", `component ${i + 1} has a colon (an alternate data stream)`);
      }
    }
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i] ?? "";
      if (p.endsWith(".") || p.endsWith(" ")) {
        return refuse("trailing_dot_or_space", `component ${i + 1} ends with a dot or a space`);
      }
    }
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i] ?? "";
      const dot = p.indexOf(".");
      let stem = dot < 0 ? p : p.slice(0, dot);
      while (stem.endsWith(" ")) stem = stem.slice(0, -1);
      const device = fold(stem);
      if (WINDOWS_DEVICES.has(device)) {
        return refuse("device_name", `component ${i + 1} names the device ${device}`);
      }
    }
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i] ?? "";
      for (let j = 0; j + 1 < p.length; j++) {
        const next = p[j + 1] ?? "";
        if (p[j] === "~" && next >= "0" && next <= "9") {
          return refuse("short_name", `component ${i + 1} looks like a short (8.3) name`);
        }
      }
    }
  }

  const key = fold;
  const forms: string[][] = [parts];
  if (platform === "darwin") {
    const first = fold(parts[0] ?? "");
    const second = fold(parts[1] ?? "");
    if (first === "private" && DARWIN_PRIVATE.includes(second)) forms.push(parts.slice(1));
    else if (DARWIN_PRIVATE.includes(first)) forms.push(["private", ...parts]);
  }
  const deny = HOST_PATH_DENY[platform];
  for (const form of forms) {
    for (const prefix of deny.prefixes) {
      if (matchesPrefix(form, entryComponents(prefix, windows), key)) return refuse("denied", `under ${prefix}`);
    }
  }
  for (const seq of deny.sequences) {
    if (matchesSequence(parts, components(seq, windows), key)) return refuse("denied", `contains ${seq}`);
  }

  const sep = windows ? "\\" : "/";
  return { ok: true, path: (windows ? drive : "") + sep + parts.join(sep) };
}

// The form two paths are compared in to tell whether they name one file:
// checkHostPath's normal form, or, for an absolute path the rule refuses (a
// trailing separator, a `.` or `..` component, a denied place), the path
// cleaned as Go's filepath.Clean does (repeated separators, `.` and `..`
// resolved, no trailing separator), with these same component rules;
// folded (foldHostPathName, then lower case) on the platforms whose file
// systems ignore case. Null for a path that is not absolute, a Windows
// network share (\\host\share) included.
//
// It is close to the agent's pathForms (agent main.go), not the same: the
// agent lower-cases only (it does not fold ß, the ligatures or the other
// HOST_PATH_FOLDS), cleans a network share instead of leaving it out, and
// also compares the form with the parent's links resolved and, for a path
// that exists, asks the host whether two paths are one file. Where they
// differ the agent decides, on the host; a key here that takes two
// spellings for one file only refuses more.
export function hostPathKey(platform: HostPlatform, path: string): string | null {
  const windows = platform === "windows";
  const checked = checkHostPath(platform, path);
  let normal: string;
  if (checked.ok) {
    normal = checked.path;
  } else {
    const isSep = (c: string | undefined) => c === "/" || (windows && c === "\\");
    let drive = "";
    let rest: string;
    if (windows) {
      const letter = path[0] ?? "";
      const isLetter = (letter >= "A" && letter <= "Z") || (letter >= "a" && letter <= "z");
      if (!isLetter || path[1] !== ":" || !isSep(path[2])) return null;
      drive = letter.toUpperCase() + ":";
      rest = path.slice(3);
    } else {
      if (path[0] !== "/") return null;
      rest = path.slice(1);
    }
    const parts: string[] = [];
    for (const part of components(rest, windows)) {
      if (part === ".") continue;
      if (part === "..") parts.pop();
      else parts.push(part);
    }
    const sep = windows ? "\\" : "/";
    normal = drive + sep + parts.join(sep);
  }
  return platform === "unix" ? normal : fold(normal).toLowerCase();
}

// hostPathKey of the directory the file at `path` is in (the root's is the root).
export function hostPathDirKey(platform: HostPlatform, path: string): string | null {
  const key = hostPathKey(platform, path);
  if (key === null) return null;
  const sep = platform === "windows" ? "\\" : "/";
  const root = platform === "windows" ? 3 : 1;
  const cut = key.lastIndexOf(sep);
  return cut < root ? key.slice(0, root) : key.slice(0, cut);
}

// Joins a directory and a name as the agent's filepath.Join(dir, name) does,
// so that the path checked here is the one the agent writes. Go then cleans
// the result: repeated separators go (checkHostPath's components skip them
// too) and . and .. are resolved (checkHostPath refuses them), so where the
// two could still differ this side refuses. As Go does:
// - an empty directory gives the name alone (relative: refused);
// - on Windows, a directory ending in a colon (a bare drive, `C:`) is joined
//   with no separator: `C:name` is relative to drive C's current directory,
//   refused as not absolute; a drive's root (`C:\`) is absolute;
// - otherwise one separator, the directory's trailing separators and the
//   name's leading ones dropped (Clean collapses them).
export function joinHostPath(platform: HostPlatform, dir: string, name: string): string {
  const windows = platform === "windows";
  const isSep = (c: string | undefined) => c === "/" || (windows && c === "\\");
  if (dir === "") return name;
  let end = dir.length;
  while (end > 0 && isSep(dir[end - 1])) end--;
  const head = dir.slice(0, end);
  if (windows && end === dir.length && head.endsWith(":")) return head + name;
  let start = 0;
  while (start < name.length && isSep(name[start])) start++;
  return head + (windows ? "\\" : "/") + name.slice(start);
}
