/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { readFileSync } from "node:fs";
import { describe, it, expect } from "vitest";
import {
  HOST_PATH_DENY,
  HOST_PATH_FOLDS,
  HOST_PATH_MAX_CHARS,
  foldHostPathName,
  checkHostPath,
  hostPathDirKey,
  hostPathKey,
  hostPathRefusalSchema,
  hostPlatformOf,
  hostPlatformSchema,
  joinHostPath,
  type HostPlatform,
} from "./index.js";

// The one table both rule implementations are held to: agent/internal/hostwrite/paths_test.go reads it too.
interface Vector {
  platform: HostPlatform;
  path: string;
  ok: boolean;
  reason?: string;
  normalized?: string;
  note?: string;
}
const table = JSON.parse(readFileSync(new URL("../test-vectors/host-paths.json", import.meta.url), "utf8")) as {
  deny: unknown;
  folds: Record<string, string>;
  vectors: Vector[];
};

const slashes = (p: HostPlatform, s: string) => (p === "windows" ? s.split("\\").join("/") : s);
const isAscii = (s: string) => [...s].every((c) => c.charCodeAt(0) < 0x80);

describe("checkHostPath", () => {
  it("agrees with every vector", () => {
    expect(table.vectors.length).toBeGreaterThan(200);
    for (const v of table.vectors) {
      const r = checkHostPath(v.platform, v.path);
      const label = `${v.platform} ${JSON.stringify(v.path)}`;
      expect(r.ok, label).toBe(v.ok);
      if (!r.ok) expect(r.reason, label).toBe(v.reason);
      if (r.ok && v.normalized !== undefined) expect(r.path, label).toBe(v.normalized);
    }
  });

  it("its deny lists are the table's", () => expect(HOST_PATH_DENY).toEqual(table.deny));

  it("every deny entry is refused by at least one vector", () => {
    for (const platform of hostPlatformSchema.options) {
      const { prefixes, sequences } = HOST_PATH_DENY[platform];
      for (const entry of [...prefixes, ...sequences]) {
        const bare = entry.endsWith("*") ? entry.slice(0, -1) : entry;
        const want = slashes(platform, bare.toLowerCase());
        const hit = table.vectors.some((v) => {
          if (v.platform !== platform || v.reason !== "denied") return false;
          const have = slashes(platform, v.path.toLowerCase());
          return have.includes(want);
        });
        expect(hit, `${platform} ${entry}`).toBe(true);
      }
    }
  });

  it("folds the way the table says", () => {
    expect(HOST_PATH_FOLDS).toEqual(table.folds);
    for (const [from, to] of Object.entries(table.folds)) expect(foldHostPathName(from), from).toBe(to);
    expect(foldHostPathName("ABCXYZ\u00e9")).toBe("abcxyz\u00e9");
  });

  it("folds every code point that NFC or a case mapping turns into ASCII", () => {
    // Deny entries are ASCII, so NFC (before comparing) and case folding matter only where they reach ASCII.
    // Proven here against the runtime's own Unicode tables: one code point at a time, since NFC never drops a
    // character and no composition yields ASCII.
    const reached = new Set<string>();
    for (let cp = 0x80; cp <= 0x10ffff; cp++) {
      if (cp >= 0xd800 && cp <= 0xdfff) continue;
      const c = String.fromCodePoint(cp);
      for (const mapped of [c.normalize("NFC"), c.toLowerCase(), c.toUpperCase()]) {
        if (!isAscii(mapped)) continue;
        expect(HOST_PATH_FOLDS[c], `U+${cp.toString(16)} maps to ${JSON.stringify(mapped)}`).toBe(mapped.toLowerCase());
        reached.add(c);
      }
    }
    // The walk is not vacuous: these are reached through the runtime's tables, not through ours.
    for (const c of ["\u00df", "\ufb00", "\ufb06", "\u212a", "\u017f", "\u0131", "\u037e", "\u1fef"]) {
      expect(reached.has(c), c).toBe(true);
    }
  });

  it("every refusal has a vector on every platform it applies to", () => {
    const windowsOnly = new Set(["unc", "stream", "trailing_dot_or_space", "device_name", "short_name"]);
    for (const platform of hostPlatformSchema.options) {
      for (const reason of hostPathRefusalSchema.options) {
        if (reason === "too_long") continue; // built below, not stored
        if (platform !== "windows" && windowsOnly.has(reason)) continue;
        const hit = table.vectors.some((v) => v.platform === platform && v.reason === reason);
        expect(hit, `${platform} ${reason}`).toBe(true);
      }
    }
  });

  it("counts code points: 400 pass, 401 do not", () => {
    expect(HOST_PATH_MAX_CHARS).toBe(400);
    const head = "/home/a/";
    const fill = (n: number) => head + "\u{1F600}".repeat(n - head.length);
    expect(checkHostPath("unix", fill(400)).ok).toBe(true);
    expect(checkHostPath("unix", fill(401))).toMatchObject({ ok: false, reason: "too_long" });
    const win = (n: number) => "C:\\a\\" + "\u{1F600}".repeat(n - 5);
    expect(checkHostPath("windows", win(400)).ok).toBe(true);
    expect(checkHostPath("windows", win(401))).toMatchObject({ ok: false, reason: "too_long" });
  });

  it("checks the length before anything else", () => {
    expect(checkHostPath("windows", "\\\\" + "a".repeat(HOST_PATH_MAX_CHARS))).toMatchObject({ reason: "too_long" });
  });

  it("names no attacker-supplied text in a refusal's detail", () => {
    const hostile = "\u202eEVIL\n";
    for (const [platform, path] of [
      ["unix", `/home/alice/${hostile}`],
      ["windows", `C:\\Users\\${hostile.trim()}:x`],
      ["windows", `C:\\Users\\EVIL~1`],
      ["unix", `/etc/EVIL`],
    ] as const) {
      const r = checkHostPath(platform, path);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.detail).not.toContain("EVIL");
    }
  });

  it("refuses a platform it does not know", () => {
    expect(checkHostPath("plan9" as HostPlatform, "/x")).toMatchObject({ ok: false, reason: "denied" });
  });
});

describe("hostPlatformOf", () => {
  it("names the platform of an agent", () => {
    expect(hostPlatformOf("linux/amd64")).toBe("unix");
    expect(hostPlatformOf("darwin/arm64")).toBe("darwin");
    expect(hostPlatformOf("windows/amd64")).toBe("windows");
    expect(hostPlatformOf("freebsd/amd64")).toBe("unix");
    expect(hostPlatformOf("openbsd/arm64")).toBe("unix");
    expect(hostPlatformOf("netbsd/386")).toBe("unix");
    expect(hostPlatformOf("unknown")).toBeNull();
    expect(hostPlatformOf("")).toBeNull();
    expect(hostPlatformOf("linux")).toBeNull();
    expect(hostPlatformOf("Windows/amd64")).toBeNull();
    expect(hostPlatformOf("plan9/amd64")).toBeNull();
  });
});

describe("joinHostPath", () => {
  it("joins a directory and a name", () => {
    expect(joinHostPath("unix", "/home/a/", "n")).toBe("/home/a/n");
    expect(joinHostPath("unix", "/home/a", "n")).toBe("/home/a/n");
    expect(joinHostPath("darwin", "/Users/a//", "n")).toBe("/Users/a/n");
    expect(joinHostPath("windows", "C:\\Users\\a\\", "n")).toBe("C:\\Users\\a\\n");
    expect(joinHostPath("windows", "C:/Users/a/", "n")).toBe("C:/Users/a\\n");
    expect(joinHostPath("unix", "/home/a\\", "n")).toBe("/home/a\\/n");
  });

  // What the agent's filepath.Join(dir, name) makes, before its Clean
  // (which drops repeated separators, as checkHostPath's components do, and
  // resolves . and .., which checkHostPath refuses). From Go's source:
  // path/filepath join on Windows (path_windows.go) and on Unix.
  it("joins as the agent's filepath.Join does, so that a path both read the same way is checked", () => {
    const cases: [HostPlatform, string, string, string][] = [
      // A bare drive: Go writes no separator after a colon, so `C:n` is
      // relative to drive C's current directory.
      ["windows", "C:", "n", "C:n"],
      ["windows", "c:", "n", "c:n"],
      // A drive's root is absolute.
      ["windows", "C:\\", "n", "C:\\n"],
      ["windows", "C:/", "n", "C:\\n"],
      ["windows", "C:\\\\", "n", "C:\\n"],
      // A colon ending another component: Go writes no separator either.
      ["windows", "C:\\Users\\a:", "n", "C:\\Users\\a:n"],
      // Mixed separators, trailing separators.
      ["windows", "C:\\Users/a\\/", "n", "C:\\Users/a\\n"],
      // Only separators; empty.
      ["windows", "\\", "n", "\\n"],
      ["windows", "\\\\\\", "n", "\\n"],
      ["windows", "", "n", "n"],
      ["unix", "", "n", "n"],
      ["unix", "/", "n", "/n"],
      ["unix", "///", "n", "/n"],
      ["darwin", "", "n", "n"],
      // A share's root (UNC).
      ["windows", "\\\\srv02\\share", "n", "\\\\srv02\\share\\n"],
      ["windows", "//srv02/share/", "n", "//srv02/share\\n"],
      // A name with leading separators (never sent: the API's file names
      // have none) is joined without them, as Clean would collapse them.
      ["windows", "C:\\Users\\a", "\\n", "C:\\Users\\a\\n"],
      ["windows", "C:", "\\n", "C:\\n"],
      ["unix", "/home/a", "//n", "/home/a/n"],
    ];
    for (const [platform, dir, name, joined] of cases) {
      expect(joinHostPath(platform, dir, name), `${platform} ${dir} ${name}`).toBe(joined);
    }
  });

  it("refuses every odd directory whose join the agent would read differently or not as absolute", () => {
    const refusal = (platform: HostPlatform, dir: string) => {
      const r = checkHostPath(platform, joinHostPath(platform, dir, "n"));
      return r.ok ? "ok" : r.reason;
    };
    expect(refusal("windows", "C:")).toBe("not_absolute");
    expect(refusal("windows", "c:")).toBe("not_absolute");
    expect(refusal("windows", "C:\\")).toBe("ok");
    expect(refusal("windows", "C:\\Users\\a:")).toBe("stream");
    expect(refusal("windows", "\\")).toBe("not_absolute");
    expect(refusal("windows", "\\\\\\")).toBe("not_absolute");
    expect(refusal("windows", "")).toBe("not_absolute");
    expect(refusal("unix", "")).toBe("not_absolute");
    expect(refusal("darwin", "")).toBe("not_absolute");
    expect(refusal("windows", "\\\\srv02\\share")).toBe("unc");
    expect(refusal("windows", "//srv02/share/")).toBe("unc");
    expect(refusal("windows", "\\\\?\\C:\\Users")).toBe("unc");
    expect(refusal("windows", "C:\\Users\\a\\.")).toBe("bad_segment");
    expect(refusal("unix", "/home/a/..")).toBe("bad_segment");
    expect(refusal("unix", "/")).toBe("ok");
  });
});

describe("hostPathKey: two spellings of one file", () => {
  // [platform, a, b, same file?]
  const table: [HostPlatform, string, string, boolean][] = [
    ["unix", "/home/alice/notes/vpn.txt", "/home/alice//notes/vpn.txt", true],
    ["unix", "/home/alice/notes/vpn.txt", "/home/alice/./notes/vpn.txt", true],
    ["unix", "/home/alice/notes/vpn.txt", "/home/alice/notes/../notes/vpn.txt", true],
    ["unix", "/home/alice/notes", "/home/alice/notes/", true],
    ["unix", "/home/alice/notes", "/home/alice/notes//", true],
    ["unix", "/home/alice/notes", "/home/alice/notes/.", true],
    ["unix", "/home/alice/notes/vpn.txt", "/home/Alice/notes/VPN.txt", false],
    ["unix", "/etc/cron.d", "/etc//cron.d/", true],
    ["darwin", "/Users/alice/notes/vpn.txt", "/Users/Alice/Notes//VPN.txt", true],
    ["darwin", "/Users/alice/notes", "/users/ALICE/./notes/", true],
    ["darwin", "/Users/alice/notes/vpn.txt", "/Users/alice/notes/vpn.txt2", false],
    ["windows", "C:\\Users\\alice\\notes\\vpn.txt", "c:/users/ALICE/notes//vpn.txt", true],
    ["windows", "C:\\Users\\alice\\notes\\vpn.txt", "C:\\Users\\alice\\.\\notes\\VPN.TXT", true],
    ["windows", "C:\\Users\\alice\\notes", "c:\\users\\alice\\notes\\", true],
    ["windows", "C:\\Users\\alice\\notes", "D:\\Users\\alice\\notes", false],
  ];
  it.each(table)("%s: %s and %s", (platform, a, b, same) => {
    const ka = hostPathKey(platform, a);
    const kb = hostPathKey(platform, b);
    expect(ka).not.toBeNull();
    expect(kb).not.toBeNull();
    expect(ka === kb).toBe(same);
  });

  it("is the rule's normal form for a path the rule takes, and null for a relative one", () => {
    expect(hostPathKey("unix", "/home/alice//x.txt")).toBe("/home/alice/x.txt");
    expect(hostPathKey("windows", "c:/Users/x.txt")).toBe(foldHostPathName("C:\\Users\\x.txt"));
    expect(hostPathKey("unix", "notes/x.txt")).toBeNull();
    expect(hostPathKey("windows", "\\Users\\x.txt")).toBeNull();
    expect(hostPathKey("unix", "/")).toBe("/");
    expect(hostPathKey("unix", "/..")).toBe("/");
  });

  it("gives the directory a file is in, in the same form", () => {
    expect(hostPathDirKey("unix", "/home/alice//notes/vpn.txt")).toBe(hostPathKey("unix", "/home/alice/notes/"));
    expect(hostPathDirKey("windows", "C:\\a.txt")).toBe(hostPathKey("windows", "c:\\"));
    expect(hostPathDirKey("unix", "/a.txt")).toBe("/");
    expect(hostPathDirKey("unix", "x")).toBeNull();
  });
});
