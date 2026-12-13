/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  BREADCRUMB_FILE_NAMES,
  BREADCRUMB_TARGET_KINDS,
  breadcrumbKindSchema,
  breadcrumbUsernameSchema,
  checkHostPath,
  hostPlatformSchema,
  suggestBreadcrumbPath,
  type BreadcrumbKind,
  type HostPlatform,
  type SensorKind,
} from "@f0/deception-shared";
import { MAX_NTLM_PASSWORD, MIN_NTLM_PASSWORD } from "../ntlm-verify.js";
import { BREADCRUMB_MAX_BYTES, checkRenderInput, renderBreadcrumb, type RenderInput } from "./render.js";
import {
  chooser,
  drawPassword,
  FIRST_NAMES,
  FORBIDDEN_FRACTION_BOUND,
  FORBIDDEN_WORDS,
  generatePassword,
  generateUsername,
  log2BigInt,
  newSeed,
  PASSWORD_STYLES,
  passwordStyleBits,
  ROLE_WORDS,
  SERVICE_WORDS,
  SURNAMES,
} from "./wording.js";

const REQUIRED_SYNTAX: Record<BreadcrumbKind, RegExp[]> = {
  ssh_config: [],
  rdp_file: [/^[a-z ]+:i:\d+$/], // the option lines of an .rdp file
  credentials_note: [],
  script: [/^#!\/bin\/bash$/, /^#!\/usr\/bin\/env bash$/],
  aws_profile: [],
  azure_profile: [],
};

const PLATFORMS = hostPlatformSchema.options;
// The kinds this renderer writes: those that point at a sensor (a cloud kind's file is rendered elsewhere).
const KINDS = breadcrumbKindSchema.options.filter((k) => BREADCRUMB_TARGET_KINDS[k].length > 0);

const seedOf = (i: number): string => createHash("sha256").update(`seed-${i}`).digest("hex").slice(0, 32);

const NON_DEFAULT_PORT: Record<SensorKind, number> = {
  ssh: 2222,
  rdp: 3390,
  smb: 4455,
  http_login: 8081,
  planted_credential: 0,
  file_watch: 0,
  winlog: 0,
};
const DEFAULT_PORT: Record<SensorKind, number> = {
  ssh: 22,
  rdp: 3389,
  smb: 445,
  http_login: 80,
  planted_credential: 0,
  file_watch: 0,
  winlog: 0,
};

/** 32 distinct hosts: RFC 5737 addresses and names under `.test`. */
const hostOf = (i: number): string => (i % 2 === 0 ? `192.0.2.${10 + i}` : `files${i}.lab.test`);

/** A port the combination takes: a Windows script reaches a share only on 445. */
function portFor(kind: BreadcrumbKind, platform: HostPlatform, targetKind: SensorKind, other: boolean): number {
  if (kind === "script" && platform === "windows" && targetKind === "smb") return 445;
  return other ? NON_DEFAULT_PORT[targetKind] : DEFAULT_PORT[targetKind];
}

function inputFor(kind: BreadcrumbKind, platform: HostPlatform, i: number, host = hostOf(i)): RenderInput {
  const seed = seedOf(i);
  const targets = BREADCRUMB_TARGET_KINDS[kind];
  const targetKind = targets[i % targets.length] ?? "ssh";
  return {
    kind,
    platform,
    seed,
    username: generateUsername(seed, platform),
    domain: i % 3 === 0 ? "CORP" : null,
    password: generatePassword(),
    targetHost: host,
    targetPort: portFor(kind, platform, targetKind, i % 3 !== 1),
    targetKind,
    targetShare: targetKind === "smb" && (kind === "script" || i % 4 !== 3) ? "Finance" : null,
  };
}

const lineEnding = (kind: BreadcrumbKind, platform: HostPlatform): string =>
  kind === "rdp_file" || platform === "windows" ? "\r\n" : "\n";

const linesOf = (text: string): string[] => text.split(/\r?\n/).slice(0, -1);
const bareOf = (host: string): string => (host.startsWith("[") ? host.slice(1, -1) : host);
const label = (host: string): string => (/^[\d[]/.test(host) ? bareOf(host) : (host.split(".")[0] ?? host));
const tokens = (text: string): string[] => text.split(/\s+/).filter((t) => t !== "");

/** The alias an ssh_config names: its one Host line that is not `Host *`. */
const aliasOf = (text: string): string | null => /^Host ([^*\s]\S*)\r?$/m.exec(text)?.[1] ?? null;

const requiredSyntax = (kind: BreadcrumbKind, line: string): boolean => REQUIRED_SYNTAX[kind].some((r) => r.test(line));

// ------------------------------------------------------------ consumers

function which(name: string): string | null {
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    if (dir !== "" && existsSync(join(dir, name))) return join(dir, name);
  }
  return null;
}
const SSH = which("ssh");
const BASH = which("bash");

const scratch = mkdtempSync(join(tmpdir(), "f0-render-test-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));
let fileNo = 0;
const scratchFile = (text: string): string => {
  const p = join(scratch, `f${fileNo++}`);
  writeFileSync(p, text);
  return p;
};
const sshHome = join(scratch, "home");
mkdirSync(sshHome, { recursive: true });

/** What a consumer of the file takes from it. */
interface Read {
  host: string;
  port: number;
  user: string;
  /** null: the file carries no password (rdp_file). */
  password: string | null;
  /** Only for consumers that take a domain. */
  domain?: string | null;
  share?: string | null;
}

function expectedRead(input: RenderInput): Read {
  const read: Read = {
    host: bareOf(input.targetHost),
    port: input.targetPort,
    user: input.username,
    password: input.kind === "rdp_file" ? null : input.password,
  };
  const takesDomain =
    input.kind === "rdp_file" || (input.kind === "script" && (input.targetKind === "rdp" || input.targetKind === "smb"));
  if (takesDomain) read.domain = input.domain;
  if (input.targetKind === "smb") read.share = input.targetShare;
  return read;
}

/** OpenSSH's own reading of a config: `ssh -G` prints the result and connects to nothing. */
function sshResolve(text: string, alias: string): Map<string, string[]> {
  if (SSH === null) throw new Error("no ssh");
  const r = spawnSync(SSH, ["-G", "-F", scratchFile(text), alias], {
    env: { HOME: sshHome, PATH: "/nonexistent" },
    encoding: "utf8",
    timeout: 10_000,
  });
  expect(r.status, r.stderr).toBe(0);
  const out = new Map<string, string[]>();
  for (const line of r.stdout.split("\n")) {
    const sp = line.indexOf(" ");
    if (sp > 0) out.set(line.slice(0, sp), [...(out.get(line.slice(0, sp)) ?? []), line.slice(sp + 1)]);
  }
  return out;
}

/** The keywords of an ssh_config as readconf.c reads them: case ignored, whitespace or `=` between, CR dropped. */
function sshKeywords(text: string): [string, string][] {
  const out: [string, string][] = [];
  for (const raw of linesOf(text)) {
    const line = raw.replace(/[ \t\r\f]+$/, "").replace(/^[ \t]+/, "");
    if (line === "" || line.startsWith("#")) continue;
    const m = /^([A-Za-z0-9]+)(?:[ \t]*=[ \t]*|[ \t]+)(.*)$/.exec(line);
    expect(m, line).not.toBeNull();
    out.push([(m?.[1] ?? "").toLowerCase(), m?.[2] ?? ""]);
  }
  return out;
}

/** The ssh_config's blocks: `Host` pattern → its keywords. */
function sshBlocks(text: string): Map<string, Map<string, string>> {
  const blocks = new Map<string, Map<string, string>>();
  let cur: Map<string, string> | null = null;
  for (const [k, v] of sshKeywords(text)) {
    if (k === "host") {
      expect(blocks.has(v), `Host ${v} twice`).toBe(false);
      cur = new Map();
      blocks.set(v, cur);
    } else {
      expect(cur, `${k} before any Host`).not.toBeNull();
      expect(cur?.has(k), `${k} twice`).toBe(false);
      cur?.set(k, v);
    }
  }
  return blocks;
}

function sshConfigRead(text: string, input: RenderInput): Read {
  const alias = aliasOf(text);
  expect(alias).not.toBeNull();
  const blocks = sshBlocks(text);
  expect([...blocks.keys()].filter((h) => h !== "*")).toEqual([alias]);
  const b = blocks.get(alias ?? "") ?? new Map<string, string>();
  const user = b.get("user") ?? "";
  const comments = linesOf(text).filter((l) => l.startsWith("#"));
  // A reader takes the password as a whole word of a comment that names the user.
  const pwLine = comments.find((l) => tokens(l).includes(user) && tokens(l).includes(input.password));
  const read: Read = {
    host: b.get("hostname") ?? "",
    port: Number(b.get("port") ?? "22"),
    user,
    password: pwLine === undefined ? "" : input.password,
  };
  if (SSH !== null) {
    const resolved = sshResolve(text, alias ?? "");
    expect(resolved.get("hostname")?.[0]).toBe(read.host);
    expect(resolved.get("user")?.[0]).toBe(read.user);
    expect(resolved.get("port")?.[0]).toBe(String(read.port));
  }
  return read;
}

/** An `.rdp` file as mstsc and FreeRDP read it: `name:type:value`, split at the first two colons. */
function rdpFields(text: string): Map<string, { type: string; value: string }> {
  const out = new Map<string, { type: string; value: string }>();
  for (const line of linesOf(text)) {
    const m = /^([a-z ]+):([isb]):(.*)$/.exec(line);
    expect(m, line).not.toBeNull();
    const name = m?.[1] ?? "";
    expect(out.has(name), `${name} twice`).toBe(false);
    out.set(name, { type: m?.[2] ?? "", value: m?.[3] ?? "" });
  }
  return out;
}

function rdpRead(text: string): Read {
  const f = rdpFields(text);
  for (const [name, v] of f) {
    if (v.type === "i") expect(v.value, name).toMatch(/^\d+$/);
    expect(name).not.toMatch(/password/);
    if (v.type !== "i") expect(["full address", "username"]).toContain(name);
  }
  const full = /^([^:[\]]+)(?::(\d+))?$/.exec(f.get("full address")?.value ?? "");
  expect(full).not.toBeNull();
  const account = f.get("username")?.value ?? "";
  const slash = account.indexOf("\\");
  return {
    host: full?.[1] ?? "",
    port: Number(full?.[2] ?? "3389"),
    user: slash < 0 ? account : account.slice(slash + 1),
    password: null,
    domain: slash < 0 ? null : account.slice(0, slash),
  };
}

/**
 * A credentials note as a reader takes it: line 1 is a heading; the first
 * line after it (and a blank) names the target, after a key or a verb; a
 * `port N` line gives a port the target line does not; the user and password
 * are whole words.
 */
function noteRead(text: string, input: RenderInput): Read {
  const lines = linesOf(text).map((l) => l.trim());
  const rest = lines.slice(1);
  const whereLine = (rest.find((l) => l !== "") ?? "").replace(
    /^(?:(?:host|server|address|box):?|connect to|log in to|on|via|use)\s+/i,
    "",
  );
  let host = "";
  let port: number | null = null;
  let share: string | null = null;
  let m: RegExpExecArray | null;
  switch (input.targetKind) {
    case "ssh":
      if ((m = /^ssh (\S+)@(\S+)(?: -p (\d+))?$/.exec(whereLine))) {
        host = m[2] ?? "";
        if (m[3] !== undefined) port = Number(m[3]);
        expect(m[1]).toBe(input.username);
      } else if ((m = /^\[([0-9a-f:]+)\]:(\d+)$/.exec(whereLine))) {
        host = m[1] ?? "";
        port = Number(m[2]);
      } else if ((m = /^([^\s:[\]]+):(\d+)$/.exec(whereLine))) {
        host = m[1] ?? "";
        port = Number(m[2]);
      } else if ((m = /^(\S+)$/.exec(whereLine))) host = m[1] ?? "";
      break;
    case "rdp":
      if ((m = /^([^\s:[\]]+)(?::(\d+))?$/.exec(whereLine))) {
        host = m[1] ?? "";
        if (m[2] !== undefined) port = Number(m[2]);
      }
      break;
    case "smb":
      if ((m = /^\\\\([^\\\s]+)(?:\\(\S+))?$/.exec(whereLine)) || (m = /^\/\/([^/\s]+)(?:\/(\S+))?$/.exec(whereLine))) {
        host = m[1] ?? "";
        share = m[2] ?? null;
      } else if ((m = /^smb:\/\/([^/\s:]+)(?::(\d+))?(?:\/(\S+))?$/.exec(whereLine))) {
        host = m[1] ?? "";
        if (m[2] !== undefined) port = Number(m[2]);
        share = m[3] ?? null;
      }
      break;
    case "http_login":
      if ((m = /^http:\/\/(\[[0-9a-f:]+\]|[^/\s:]+)(?::(\d+))?\/$/.exec(whereLine))) {
        host = bareOf(m[1] ?? "");
        if (m[2] !== undefined) port = Number(m[2]);
      }
      break;
    default:
      break;
  }
  expect(host, `no target in ${JSON.stringify(whereLine)}`).not.toBe("");
  const portLines = rest.map((l) => /^port:?\s+(\d+)$/i.exec(l)).filter((x) => x !== null);
  expect(portLines.length).toBeLessThanOrEqual(1);
  if (portLines[0]) {
    expect(port, "a port line beside a port in the target").toBeNull();
    port = Number(portLines[0][1]);
  }
  const words = tokens(text);
  const read: Read = {
    host,
    port: port ?? DEFAULT_PORT[input.targetKind],
    user: words.includes(input.username) || whereLine.includes(` ${input.username}@`) ? input.username : "",
    password: words.includes(input.password) ? input.password : "",
  };
  if (input.targetKind === "smb") read.share = share;
  return read;
}

/**
 * Runs a bash script with every external command replaced: PATH leads
 * nowhere and bash's command_not_found_handle records the command's argv.
 * Builtins still run. `failglob` makes an unquoted glob character an error
 * and IFS splits an unquoted expansion at `. : / @ % -`, so an argument
 * left unquoted shows. Returns each command's argv and the files the run
 * left in its working directory.
 */
function bashArgv(script: string): { argv: string[][]; left: string[]; status: number | null } {
  if (BASH === null) throw new Error("no bash");
  const dir = mkdtempSync(join(scratch, "bash-"));
  const work = join(dir, "work");
  const empty = join(dir, "empty");
  mkdirSync(work);
  mkdirSync(empty);
  const file = join(dir, "script");
  const log = join(dir, "argv");
  writeFileSync(file, script);
  writeFileSync(log, "");
  const r = spawnSync(
    BASH,
    [
      "--noprofile",
      "--norc",
      "-c",
      // One printf, one write: the two ends of a pipeline record at once.
      'command_not_found_handle() { printf "%s\\0" "$@" $\'\\001\' >>"$ARGV_LOG"; return 0; }; ' +
        "shopt -s failglob; set -o nounset; IFS=$' \\t\\n.:/@%-'; " +
        'source "$1"',
      "harness",
      file,
    ],
    { cwd: work, env: { PATH: empty, ARGV_LOG: log }, input: "", encoding: "utf8", timeout: 10_000 },
  );
  const argv: string[][] = [];
  let cur: string[] = [];
  for (const field of readFileSync(log, "utf8").split("\0").slice(0, -1)) {
    if (field === "\u0001") {
      argv.push(cur);
      cur = [];
    } else cur.push(field);
  }
  return { argv, left: readdirSync(work), status: r.status };
}

const READ_ONLY_REMOTE =
  /^(df -h( \/data)?|uptime|ls -la \/srv\/backup|du -sh \/var\/backups|tail -n 50 \/var\/log\/syslog|ls -lt \/data\/exports|free -m|ls -la \/var\/backups|uname -a|who|last -n 10)$/;
const SSH_OPTIONS = /^(StrictHostKeyChecking=no|UserKnownHostsFile=\/dev\/null|LogLevel=ERROR|ConnectTimeout=\d+)$/;

/** What sshpass would run, checked argument by argument. */
function sshpassRead(argv: string[]): Read {
  expect(argv.slice(0, 2)).toEqual(["sshpass", "-p"]);
  expect(argv[3]).toBe("ssh");
  let user = "";
  let host = "";
  let port = 22;
  const rest = argv.slice(4);
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i] ?? "";
    if (a === "-o") {
      expect(rest[++i]).toMatch(SSH_OPTIONS);
    } else if (a.startsWith("-o")) {
      expect(a.slice(2)).toMatch(SSH_OPTIONS);
    } else if (a === "-p") {
      port = Number(rest[++i]);
    } else if (a === "-l") {
      user = rest[++i] ?? "";
    } else {
      const at = a.lastIndexOf("@");
      if (at >= 0) {
        user = a.slice(0, at);
        host = a.slice(at + 1);
      } else host = a;
      expect(rest.slice(i + 1)).toHaveLength(1);
      expect(rest[i + 1]).toMatch(READ_ONLY_REMOTE);
      break;
    }
  }
  return { host, port, user, password: argv[2] ?? "" };
}

function xfreerdpRead(argv: string[]): Read {
  expect(argv[0]).toBe("xfreerdp");
  const read: Read = { host: "", port: 3389, user: "", password: "", domain: null };
  for (const a of argv.slice(1)) {
    let m: RegExpExecArray | null;
    if ((m = /^\/v:([^:[\]]+)(?::(\d+))?$/.exec(a))) {
      read.host = m[1] ?? "";
      if (m[2] !== undefined) read.port = Number(m[2]);
    } else if (a.startsWith("/u:")) read.user = a.slice(3);
    else if (a.startsWith("/d:")) read.domain = a.slice(3);
    else if (a.startsWith("/p:")) read.password = a.slice(3);
    else expect(a).toMatch(/^(\/cert:ignore|\+auth-only|-clipboard)$/);
  }
  // FreeRDP shares the clipboard unless told not to; nothing else is shared by default.
  expect(argv).toContain("-clipboard");
  return read;
}

function smbclientRead(argv: string[]): Read {
  expect(argv[0]).toBe("smbclient");
  const read: Read = { host: "", port: 445, user: "", password: "", domain: null, share: null };
  const args = argv.slice(1);
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    let m: RegExpExecArray | null;
    if (a === "-L") {
      const where = /^\/\/([^/]+)$/.exec(args[++i] ?? "");
      expect(where).not.toBeNull();
      read.host = where?.[1] ?? "";
      read.share = null;
    } else if ((m = /^\/\/([^/]+)\/(.+)$/.exec(a))) {
      read.host = m[1] ?? "";
      read.share = m[2] ?? "";
    } else if (a === "-p") read.port = Number(args[++i]);
    else if (a === "-U") {
      const cred = args[++i] ?? "";
      const pct = cred.indexOf("%");
      read.user = cred.slice(0, pct);
      read.password = cred.slice(pct + 1);
    } else if (a === "-W") read.domain = args[++i] ?? "";
    else if (a === "-c") expect(args[++i]).toMatch(/^(ls|dir)$/);
    else throw new Error(`unexpected smbclient argument ${a}`);
  }
  return read;
}

/** A bash script run with every command replaced; null when the run fails. */
function bashRead(text: string): Read | null {
  const { argv, left, status } = bashArgv(text);
  if (status !== 0) return null;
  expect(left).toEqual([]);
  // A pipeline's two ends run at once: find the client by its name.
  const clients = argv.filter((a) => /^(sshpass|xfreerdp|smbclient)$/.test(a[0] ?? ""));
  if (clients.length !== 1) return null;
  const main = clients[0] ?? [];
  for (const call of argv) if (call !== main) expect(call[0] ?? "", text).toMatch(/^(head|tail)$/);
  expect(argv.length).toBeLessThanOrEqual(2);
  if (main[0] === "sshpass") return sshpassRead(main);
  if (main[0] === "xfreerdp") return xfreerdpRead(main);
  return smbclientRead(main);
}

/**
 * PowerShell's argument mode, for the subset the scripts use: a token is
 * passed to a native command exactly as written when it holds none of the
 * characters PowerShell parses (`` ` $ " ' ; | & ( ) { } < > , `` and
 * whitespace) and does not start with `#` (a comment), `@` (splatting), or
 * a digit unless it is all digits (a numeric literal such as 0x1F or 1kb
 * would be rewritten). A single-quoted token is passed as its content.
 */
function powershellTokens(line: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < line.length; ) {
    const ch = line[i] ?? "";
    if (ch === " " || ch === "\t") {
      i++;
      continue;
    }
    if (ch === "#") break;
    if (ch === "'") {
      const end = line.indexOf("'", i + 1);
      expect(end, line).toBeGreaterThan(i);
      out.push(line.slice(i + 1, end));
      i = end + 1;
      continue;
    }
    let j = i;
    while (j < line.length && line[j] !== " " && line[j] !== "\t") j++;
    const tok = line.slice(i, j);
    expect(tok, line).toMatch(/^[A-Za-z0-9\\/:._@#%+=?^!|-]+$/);
    expect(tok.startsWith("@"), tok).toBe(false);
    if (/^\d/.test(tok)) expect(tok, tok).toMatch(/^\d+$/);
    out.push(tok);
    i = j;
  }
  return out;
}

function powershellRead(text: string, input: RenderInput): Read {
  const lines = linesOf(text);
  expect(text).not.toMatch(/[$`"]/);
  // The password is random text (it can hold "del"): look at the rest.
  expect(text.split(input.password).join(" ")).not.toMatch(/Remove-|Invoke-|Start-BitsTransfer|\bdel\b|\/delete|\/add\b|Set-StrictMode/i);
  const code = lines.filter((l) => !l.startsWith("#")).map(powershellTokens);
  const splitAccount = (acct: string) => {
    const slash = acct.indexOf("\\");
    return slash < 0 ? { user: acct, domain: null } : { user: acct.slice(slash + 1), domain: acct.slice(0, slash) };
  };
  switch (input.targetKind) {
    case "smb": {
      const t = code[0] ?? [];
      expect(t.slice(0, 2)).toEqual(["net", "use"]);
      expect(t).toHaveLength(5);
      const unc = /^\\\\([^\\]+)\\(.+)$/.exec(t[2] ?? "");
      // net use takes the password and /user: in either order.
      const userAt = t[3]?.startsWith("/user:") ? 3 : 4;
      expect(t[userAt]?.startsWith("/user:")).toBe(true);
      for (const more of code.slice(1)) {
        expect(more[0]).toMatch(/^(Get-ChildItem|dir)$/);
        expect(more[1]).toBe(t[2]);
      }
      return {
        host: unc?.[1] ?? "",
        port: 445,
        ...splitAccount((t[userAt] ?? "").slice(6)),
        password: t[userAt === 3 ? 4 : 3] ?? "",
        share: unc?.[2] ?? "",
      };
    }
    case "rdp": {
      const saved = lines.find((l) => l.includes("cmdkey")) ?? "";
      expect(saved.startsWith("#")).toBe(true);
      const t = powershellTokens(saved.slice(saved.indexOf("cmdkey")));
      expect(t).toHaveLength(4);
      expect(code).toHaveLength(1);
      const mstsc = code[0] ?? [];
      expect(mstsc[0]).toBe("mstsc");
      expect(mstsc.slice(2).every((f) => f === "/f")).toBe(true);
      const v = /^\/v:([^:[\]]+)(?::(\d+))?$/.exec(mstsc[1] ?? "");
      expect(t[1]).toBe(`/generic:TERMSRV/${v?.[1]}`);
      return {
        host: v?.[1] ?? "",
        port: Number(v?.[2] ?? "3389"),
        ...splitAccount((t[2] ?? "").replace(/^\/user:/, "")),
        password: (t[3] ?? "").replace(/^\/pass:/, ""),
      };
    }
    default: {
      expect(code).toHaveLength(1);
      const t = code[0] ?? [];
      expect(t[0]).toBe("ssh");
      let port = 22;
      let k = 1;
      if (t[1] === "-p") {
        port = Number(t[2]);
        k = 3;
      }
      const dest = t[k] ?? "";
      const at = dest.lastIndexOf("@");
      expect(t.slice(k + 1).every((r) => READ_ONLY_REMOTE.test(r))).toBe(true);
      const user = dest.slice(0, at);
      const pwLine = lines.find((l) => l.startsWith("#") && tokens(l).includes(input.password));
      return { host: dest.slice(at + 1), port, user, password: pwLine === undefined ? "" : input.password };
    }
  }
}

/** What the file's consumer takes from it, by kind and platform. */
function consumerReads(input: RenderInput, text: string): Read | null {
  switch (input.kind) {
    case "ssh_config":
      return sshConfigRead(text, input);
    case "rdp_file":
      return rdpRead(text);
    case "credentials_note":
      return noteRead(text, input);
    case "script":
      return input.platform === "windows" ? powershellRead(text, input) : bashRead(text);
    case "aws_profile":
    case "azure_profile":
      return null;
  }
}

/** The combinations no consumer could read, and the field the refusal names. */
function refusedField(input: RenderInput): RegExp | null {
  const v6 = input.targetHost.startsWith("[");
  if (v6 && (input.targetKind === "rdp" || input.targetKind === "smb")) return /^targetHost: /;
  if (input.kind === "script" && input.platform === "windows" && input.targetKind === "smb" && input.targetPort !== 445) {
    return /^targetPort: /;
  }
  return null;
}

// ------------------------------------------------------------ tests

describe("what each file says, read as its consumer reads it", () => {
  it("every kind, target, platform, host form and port: read exactly as given, or refused naming the field", { timeout: 120_000 }, () => {
    if (BASH === null) throw new Error("these tests need bash");
    let n = 0;
    let refused = 0;
    for (const kind of KINDS) {
      for (const targetKind of BREADCRUMB_TARGET_KINDS[kind]) {
        for (const platform of PLATFORMS) {
          for (const host of ["srv02", "files01.lab.test", "192.0.2.44", "[2001:db8::c9b0:7614]"]) {
            for (const other of [false, true]) {
              for (const domain of [null, "CORP"]) {
                const seed = seedOf(5000 + n++);
                const input: RenderInput = {
                  kind,
                  platform,
                  seed,
                  username: generateUsername(seed, platform),
                  domain,
                  password: generatePassword(),
                  targetHost: host,
                  targetPort: other ? NON_DEFAULT_PORT[targetKind] : DEFAULT_PORT[targetKind],
                  targetKind,
                  targetShare: targetKind === "smb" ? "Finance" : null,
                };
                const cell = `${kind} ${targetKind} ${platform} ${host} ${input.targetPort} ${domain}`;
                const field = refusedField(input);
                if (field !== null) {
                  expect(checkRenderInput(input), cell).toMatch(field);
                  expect(() => renderBreadcrumb(input), cell).toThrow(/not rendered/);
                  refused++;
                  continue;
                }
                expect(checkRenderInput(input), cell).toBeNull();
                const text = renderBreadcrumb(input);
                expect(consumerReads(input, text), `${cell}\n${text}`).toEqual(expectedRead(input));
              }
            }
          }
        }
      }
    }
    expect(refused).toBeGreaterThan(0);
  });

  it("over 32 seeds per kind and platform, the consumer reads exactly the inputs", { timeout: 120_000 }, () => {
    for (const kind of KINDS) {
      for (const platform of PLATFORMS) {
        for (let i = 0; i < 32; i++) {
          const input = inputFor(kind, platform, i);
          const text = renderBreadcrumb(input);
          expect(consumerReads(input, text), text).toEqual(expectedRead(input));
          if (kind === "rdp_file") expect(text).not.toContain(input.password);
        }
      }
    }
  });

  it("a password reaches every client unchanged whatever its first character", { timeout: 60_000 }, () => {
    const body = "Kq3x" + "m".repeat(10);
    for (const first of [..."#@-+=?!^%_7Aa"]) {
      const pw = first + body;
      for (const kind of KINDS) {
        for (const platform of PLATFORMS) {
          for (const targetKind of BREADCRUMB_TARGET_KINDS[kind]) {
            const input: RenderInput = {
              ...inputFor(kind, platform, 7),
              password: pw,
              targetKind,
              targetPort: portFor(kind, platform, targetKind, true),
              targetShare: targetKind === "smb" ? "Finance" : null,
            };
            const text = renderBreadcrumb(input);
            expect(consumerReads(input, text), `${first} ${kind} ${platform} ${targetKind}\n${text}`).toEqual(expectedRead(input));
          }
        }
      }
    }
  });

  it("a bash script fails its run if the quotes around the password or a variable are removed", { timeout: 60_000 }, () => {
    // `?` is a glob character (failglob), and `- % @ .` are in the harness's IFS.
    const pw = "Ab?" + "x".repeat(10) + "-%@7";
    let mutated = 0;
    for (const platform of ["unix", "darwin"] as const) {
      for (let i = 0; i < 48; i++) {
        const base = inputFor("script", platform, i, i % 2 === 0 ? `192.0.2.${i + 1}` : "files01.lab.test");
        const input = { ...base, password: pw };
        const text = renderBreadcrumb(input);
        expect(bashRead(text), text).toEqual(expectedRead(input));
        const unquoted = text
          .split(`'${pw}'`)
          .join(pw)
          .split(`'${input.username}%${pw}'`)
          .join(`${input.username}%${pw}`)
          .replace(/"([^"]*\$[A-Z_]+[^"]*)"/g, "$1");
        expect(unquoted).not.toBe(text);
        expect(bashRead(unquoted), unquoted).not.toEqual(expectedRead(input));
        mutated++;
      }
    }
    expect(mutated).toBe(96);
  });

  it("an IPv6 target is written in brackets wherever a port is joined to it", () => {
    const v6 = "[2001:db8::c9b0:7614]";
    for (const platform of PLATFORMS) {
      for (let i = 0; i < 32; i++) {
        for (const kind of ["credentials_note", "ssh_config", "script"] as const) {
          for (const targetKind of BREADCRUMB_TARGET_KINDS[kind]) {
            if (targetKind === "rdp" || targetKind === "smb") continue;
            const input = { ...inputFor(kind, platform, i, v6), targetKind, targetPort: NON_DEFAULT_PORT[targetKind], targetShare: null };
            const text = renderBreadcrumb(input);
            expect(text).not.toMatch(/(^|[^[])2001:db8::c9b0:7614:\d/m);
          }
        }
      }
    }
  });
});

describe("the variety rule", () => {
  it("two breadcrumbs of one kind share no line longer than 16 characters", () => {
    for (const kind of KINDS) {
      for (const platform of PLATFORMS) {
        const texts = Array.from({ length: 32 }, (_, i) => renderBreadcrumb(inputFor(kind, platform, i)));
        const sets = texts.map(
          (t) => new Set(linesOf(t).map((l) => l.trim()).filter((l) => l.length > 16 && !requiredSyntax(kind, l))),
        );
        for (let a = 0; a < sets.length; a++) {
          for (let b = a + 1; b < sets.length; b++) {
            const shared = [...(sets[a] ?? [])].filter((l) => sets[b]?.has(l));
            expect(shared, `${kind} ${platform} breadcrumbs ${a} and ${b}`).toEqual([]);
          }
        }
      }
    }
  });

  it("every longer line holds a value of its breadcrumb", () => {
    for (const kind of KINDS) {
      for (const platform of PLATFORMS) {
        for (let i = 0; i < 64; i++) {
          const input = inputFor(kind, platform, i);
          const text = renderBreadcrumb(input);
          const values = [input.username, input.password, bareOf(input.targetHost), label(input.targetHost), aliasOf(text)].filter(
            (v): v is string => v !== null,
          );
          for (const raw of linesOf(text)) {
            const line = raw.trim();
            if (line.length <= 16 || requiredSyntax(kind, line)) continue;
            const holds = values.some((v) => line.includes(v)) || /\d{4,}/.test(line);
            expect(holds, `${kind} ${platform} ${i}: ${line}`).toBe(true);
          }
        }
      }
    }
  });

  it("breadcrumbs for one host share only lines that name it", () => {
    for (const kind of KINDS) {
      for (const platform of PLATFORMS) {
        const seen = new Map<string, number>();
        for (let i = 0; i < 32; i++) {
          const input = { ...inputFor(kind, platform, i, "srv02") };
          for (const l of new Set(linesOf(renderBreadcrumb(input)).map((x) => x.trim()))) {
            if (l.length > 16 && !requiredSyntax(kind, l)) seen.set(l, (seen.get(l) ?? 0) + 1);
          }
        }
        for (const [line, n] of seen) {
          if (n > 1) expect(line, `${kind} ${platform}: shared ${n} times`).toContain("srv02");
        }
      }
    }
  });
});

describe("what varies per breadcrumb (2,000 renders each)", () => {
  const many = (kind: BreadcrumbKind, platform: HostPlatform, targetKind: SensorKind) =>
    Array.from({ length: 2000 }, (_, i) => {
      const input = {
        ...inputFor(kind, platform, 10_000 + i),
        targetKind,
        targetPort: portFor(kind, platform, targetKind, i % 2 === 0),
        targetShare: targetKind === "smb" ? "Finance" : null,
      };
      return { input, text: renderBreadcrumb(input) };
    });

  it("password length is odd and even, spread over many lengths; the first character is not always a letter", () => {
    const lengths = new Map<number, number>();
    let notLetter = 0;
    let grouped = 0;
    for (let i = 0; i < 2000; i++) {
      const pw = generatePassword();
      lengths.set(pw.length, (lengths.get(pw.length) ?? 0) + 1);
      if (!/^[A-Za-z]/.test(pw)) notLetter++;
      if (/^[a-zA-Z0-9]{6}-[a-zA-Z0-9]{6}-[a-zA-Z0-9]{6}$/.test(pw)) grouped++;
    }
    expect([...lengths.keys()].some((n) => n % 2 === 1)).toBe(true);
    expect([...lengths.keys()].some((n) => n % 2 === 0)).toBe(true);
    expect(lengths.size).toBeGreaterThanOrEqual(10);
    expect(Math.max(...lengths.values()) / 2000).toBeLessThan(0.25);
    expect(notLetter / 2000).toBeGreaterThan(0.05);
    expect(grouped).toBeGreaterThan(100);
  });

  it("a bash ssh call orders its options per seed", () => {
    const orders = new Set<string>();
    for (const { text } of many("script", "unix", "ssh")) {
      const line = linesOf(text).find((l) => l.startsWith("sshpass")) ?? "";
      orders.add((line.match(/-o ?[A-Za-z]+|-p |-l /g) ?? []).join(","));
    }
    expect(orders.size).toBeGreaterThanOrEqual(12);
  });

  it("bash variables: their names fit the client and their order varies", () => {
    const names = new Map<SensorKind, Set<string>>();
    const firsts = new Set<string>();
    for (const targetKind of ["ssh", "rdp", "smb"] as const) {
      for (const { input, text } of many("script", "unix", targetKind)) {
        const vars = linesOf(text)
          .map((l) => /^([A-Z_]+)=(.*)$/.exec(l))
          .filter((m) => m !== null);
        if (vars.length === 0) continue;
        expect(vars).toHaveLength(2);
        const pwVar = vars.find((m) => m[2] === `'${input.password}'`)?.[1] ?? "";
        names.set(targetKind, (names.get(targetKind) ?? new Set()).add(pwVar));
        firsts.add(vars[0]?.[2] === `'${input.password}'` ? "password" : "host");
      }
    }
    expect(firsts).toEqual(new Set(["password", "host"]));
    for (const [kind, set] of names) {
      expect(set.size, kind).toBeGreaterThanOrEqual(3);
      for (const n of set) {
        if (/SSH/.test(n)) expect(kind).toBe("ssh");
        if (/RDP/.test(n)) expect(kind).toBe("rdp");
        if (/SMB/.test(n)) expect(kind).toBe("smb");
      }
    }
  });

  it("an ssh_config sometimes has a Host * block or an IdentityFile, and orders its keywords per seed", () => {
    let star = 0;
    let identity = 0;
    const orders = new Set<string>();
    for (const platform of PLATFORMS) {
      for (const { text } of many("ssh_config", platform, "ssh")) {
        const blocks = sshBlocks(text);
        if (blocks.has("*")) star++;
        const alias = blocks.get(aliasOf(text) ?? "") ?? new Map<string, string>();
        if (alias.has("identityfile")) identity++;
        orders.add([...alias.keys()].join(","));
      }
    }
    expect(star / 6000).toBeGreaterThan(0.1);
    expect(star / 6000).toBeLessThan(0.6);
    expect(identity / 6000).toBeGreaterThan(0.1);
    expect(orders.size).toBeGreaterThanOrEqual(12);
  });

  it("an .rdp file shares nothing of whoever opens it: every redirection is off", () => {
    const redirection = /^(redirect\w*|drivestoredirect|devicestoredirect|camerastoredirect|usbdevicestoredirect|audiocapturemode|storedirect\w*)$/;
    // mstsc shares these unless the file says otherwise, so the file always does.
    const defaultOn = ["redirectclipboard", "redirectprinters", "redirectsmartcards"];
    for (const { text } of many("rdp_file", "windows", "rdp")) {
      const f = rdpFields(text);
      for (const [name, v] of f) if (redirection.test(name)) expect(v, `${name}`).toEqual({ type: "i", value: "0" });
      for (const name of defaultOn) expect(f.get(name), name).toEqual({ type: "i", value: "0" });
    }
  });

  it("no client is told to share or forward anything", () => {
    const forwarding =
      /ForwardAgent|ForwardX11|LocalForward|RemoteForward|DynamicForward|SendEnv|SetEnv|PermitLocalCommand|\/drive|\/drives|\+clipboard|\/clipboard|\/smartcard|\/microphone|\/mic\b|\/usb|\/serial|\/parallel|\/printer|\/a:|home-drive|\/redirect|\/sound:sys:/i;
    // ssh's forwarding flags, by case, on an ssh command line: -A agent, -X and -Y X11, -L -R -D -W ports.
    const sshFlags = /\s-[AXYLRDW]\b/;
    for (const kind of KINDS) {
      for (const platform of PLATFORMS) {
        for (const targetKind of BREADCRUMB_TARGET_KINDS[kind]) {
          for (const { input, text } of many(kind, platform, targetKind).slice(0, kind === "ssh_config" || kind === "script" ? 2000 : 200)) {
            // The password is random text: it is not an option to anything.
            const rest = text.split(input.password).join(" ");
            expect(rest).not.toMatch(forwarding);
            for (const line of linesOf(rest).filter((l) => /^(sshpass .* )?ssh /.test(l))) expect(line).not.toMatch(sshFlags);
          }
        }
      }
    }
  });

  it("an rdp_file's lines and their order vary; a resolution comes as a real pair", () => {
    const orders = new Set<string>();
    const pairs = new Set(["1280x720", "1280x800", "1366x768", "1440x900", "1600x900", "1680x1050", "1920x1080", "1920x1200", "2560x1440"]);
    for (const { text } of many("rdp_file", "windows", "rdp")) {
      const f = rdpFields(text);
      orders.add([...f.keys()].join(","));
      const w = f.get("desktopwidth");
      const h = f.get("desktopheight");
      expect(w === undefined).toBe(h === undefined);
      if (w && h) expect(pairs.has(`${w.value}x${h.value}`), `${w.value}x${h.value}`).toBe(true);
    }
    expect(orders.size).toBeGreaterThan(500);
  });
});

describe("what a breadcrumb never says or does", () => {
  it("never names the product", () => {
    for (const kind of KINDS) {
      for (const platform of PLATFORMS) {
        for (let i = 0; i < 32; i++) {
          expect(renderBreadcrumb(inputFor(kind, platform, i))).not.toMatch(FORBIDDEN_WORDS);
        }
      }
    }
    for (const list of [FIRST_NAMES, SURNAMES, SERVICE_WORDS, ROLE_WORDS, ...Object.values(BREADCRUMB_FILE_NAMES)]) {
      for (const w of list) expect(w).not.toMatch(FORBIDDEN_WORDS);
    }
    expect(FORBIDDEN_WORDS.source).toBe("f0|hpot|deception|canary|honeypot|decoy|breadcrumb");
  });

  it("an ssh_config runs nothing and points only into the user's own ~/.ssh", () => {
    const allowed = new Set(["hostname", "user", "port", "compression", "tcpkeepalive", "loglevel", "checkhostip", "identityfile", "batchmode", "connecttimeout"]);
    for (const platform of PLATFORMS) {
      for (let i = 0; i < 200; i++) {
        const input = inputFor("ssh_config", platform, i);
        const text = renderBreadcrumb(input);
        expect(text.split(input.password).join(" ")).not.toMatch(
          /ProxyCommand|LocalCommand|PermitLocalCommand|Match|Include|ProxyJump|RemoteCommand|KnownHostsCommand/i,
        );
        for (const [pattern, block] of sshBlocks(text)) {
          for (const [k, v] of block) {
            expect(allowed.has(k), k).toBe(true);
            if (k === "identityfile") expect(v).toMatch(/^~\/\.ssh\/[A-Za-z0-9_-][A-Za-z0-9._-]*$/);
            if (pattern === "*") expect(["hostname", "user", "port", "identityfile"]).not.toContain(k);
          }
        }
        if (SSH !== null && i < 40) {
          for (const f of sshResolve(text, aliasOf(text) ?? "").get("identityfile") ?? []) {
            expect(f.startsWith(`${sshHome}/.ssh/`) || f.startsWith("~/.ssh/"), f).toBe(true);
          }
        }
      }
    }
  });

  it("a script does nothing but connect to its target", () => {
    for (const platform of PLATFORMS) {
      for (let i = 0; i < 64; i++) {
        const input = inputFor("script", platform, i);
        // The password is random text (it can hold "rm"): look at the rest.
        const text = renderBreadcrumb(input).split(input.password).join(" ");
        expect(text).not.toMatch(/[`]|\$\(|>|\brm\b|\bcurl\b|\bwget\b|\bscp\b|\brsync\b|\bsudo\b|\beval\b/);
        if (platform === "windows") expect(linesOf(text).filter((l) => l.includes("cmdkey")).every((l) => l.startsWith("#"))).toBe(true);
      }
    }
  });

  it("is deterministic and at most 8192 bytes, ASCII, with its platform's line endings", () => {
    for (const kind of KINDS) {
      for (const platform of PLATFORMS) {
        for (let i = 0; i < 32; i++) {
          const input = inputFor(kind, platform, i);
          const text = renderBreadcrumb(input);
          expect(renderBreadcrumb({ ...input })).toBe(text);
          expect(Buffer.byteLength(text, "utf8")).toBeLessThanOrEqual(BREADCRUMB_MAX_BYTES);
          expect(text).toMatch(/^[\x09\x0a\x0d\x20-\x7e]*$/);
          const eol = lineEnding(kind, platform);
          expect(text.endsWith(eol)).toBe(true);
          if (eol === "\r\n") expect(text.replace(/\r\n/g, "")).not.toMatch(/[\r\n]/);
          else expect(text).not.toContain("\r");
        }
      }
    }
  });

  it("refuses an input it cannot write safely, naming the field", () => {
    const ok = inputFor("script", "windows", 0);
    expect(ok.targetKind).toBe("ssh");
    expect(checkRenderInput(ok)).toBeNull();
    const controls = ["\n", "\r", "\u2028", "\u0085", "\u0000", "\t", " "];
    const bad: [Partial<RenderInput>, string][] = [
      [{ targetHost: "srv02;id" }, "targetHost"],
      [{ targetHost: "-oProxyCommand" }, "targetHost"],
      [{ targetHost: "a".repeat(254) }, "targetHost"],
      [{ targetHost: "[2001:db8::1" }, "targetHost"],
      [{ targetHost: "2001:db8::1" }, "targetHost"],
      [{ password: `${ok.password}'` }, "password"],
      [{ password: `${ok.password}$x` }, "password"],
      [{ password: `${ok.password}:x` }, "password"],
      [{ password: "Short1!" }, "password"],
      [{ username: "John" }, "username"],
      [{ username: "jo" }, "username"],
      [{ username: ".john" }, "username"],
      [{ username: "x".repeat(33) }, "username"],
      [{ domain: "CORP\\X" }, "domain"],
      [{ domain: "" }, "domain"],
      [{ targetShare: "C$" }, "targetShare"],
      [{ targetPort: 0 }, "targetPort"],
      [{ targetPort: 70000 }, "targetPort"],
      [{ targetPort: 22.5 }, "targetPort"],
      [{ seed: "x".repeat(32) }, "seed"],
    ];
    for (const c of controls) {
      bad.push(
        [{ targetHost: `${c}srv02` }, "targetHost"],
        [{ targetHost: `srv02${c}` }, "targetHost"],
        [{ targetHost: `srv${c}02` }, "targetHost"],
        [{ username: `jsmith${c}` }, "username"],
        [{ username: `${c}jsmith` }, "username"],
        [{ domain: `CORP${c}` }, "domain"],
        [{ domain: `${c}CORP` }, "domain"],
        [{ password: `${ok.password}${c}` }, "password"],
        [{ password: `${c}${ok.password}` }, "password"],
        [{ targetShare: `Finance${c}` }, "targetShare"],
        [{ seed: `${ok.seed.slice(1)}${c}` }, "seed"],
      );
    }
    for (const [b, field] of bad) {
      expect(checkRenderInput({ ...ok, ...b }), JSON.stringify(b)).toMatch(new RegExp(`^${field}: `));
      expect(() => renderBreadcrumb({ ...ok, ...b })).toThrow(/not rendered/);
    }
    const smb = { ...ok, targetKind: "smb" as const, targetShare: "Finance", targetPort: 445 };
    expect(checkRenderInput(smb)).toBeNull();
    expect(checkRenderInput({ ...smb, targetShare: null })).toMatch(/^targetShare: /);
    expect(checkRenderInput({ ...smb, targetPort: 4455 })).toMatch(/^targetPort: /);
    expect(checkRenderInput({ ...smb, platform: "unix", targetPort: 4455 })).toBeNull();
    expect(checkRenderInput({ ...inputFor("rdp_file", "unix", 0), targetKind: "ssh" })).toMatch(/^targetKind: /);
  });

  it("pins what a given seed renders", () => {
    // Rendered content is stored with its row and not rendered again, so a
    // change here touches no planted breadcrumb; the pin shows that rendering
    // is the same on every machine and that a template change is deliberate.
    const pw = "Q" + "x".repeat(15) + "7!";
    const digests: string[] = [];
    for (const kind of KINDS) {
      for (const platform of PLATFORMS) {
        for (const targetKind of BREADCRUMB_TARGET_KINDS[kind]) {
          const text = renderBreadcrumb({
            kind,
            platform,
            seed: seedOf(1000),
            username: "jsmith",
            domain: "CORP",
            password: pw,
            targetHost: "srv02",
            targetPort: portFor(kind, platform, targetKind, true),
            targetKind,
            targetShare: targetKind === "smb" ? "Finance" : null,
          });
          digests.push(`${kind}/${platform}/${targetKind} ${createHash("sha256").update(text).digest("hex").slice(0, 16)}`);
        }
      }
    }
    expect(digests).toEqual(PINNED);
  });
});

const PINNED: string[] = [
  "ssh_config/unix/ssh 849cd5a2e446c31a",
  "ssh_config/darwin/ssh 849cd5a2e446c31a",
  "ssh_config/windows/ssh 37bb060b88600349",
  "rdp_file/unix/rdp 656ec669742c1520",
  "rdp_file/darwin/rdp 656ec669742c1520",
  "rdp_file/windows/rdp 656ec669742c1520",
  "credentials_note/unix/ssh a0799ad09ad5e581",
  "credentials_note/unix/rdp 68394460c923a9be",
  "credentials_note/unix/smb 2fe45d1436d4e37e",
  "credentials_note/unix/http_login 4e2e98b466ab7cba",
  "credentials_note/darwin/ssh a0799ad09ad5e581",
  "credentials_note/darwin/rdp 68394460c923a9be",
  "credentials_note/darwin/smb 2fe45d1436d4e37e",
  "credentials_note/darwin/http_login 4e2e98b466ab7cba",
  "credentials_note/windows/ssh 357f6717f2c2dde6",
  "credentials_note/windows/rdp bf829a475b877b18",
  "credentials_note/windows/smb d43dbd6cbe13c499",
  "credentials_note/windows/http_login 466cb3210e186302",
  "script/unix/ssh 74e2450edab662fa",
  "script/unix/rdp 5b6fece99538696b",
  "script/unix/smb 54f6b6d8aca9fa02",
  "script/darwin/ssh 74e2450edab662fa",
  "script/darwin/rdp 5b6fece99538696b",
  "script/darwin/smb 54f6b6d8aca9fa02",
  "script/windows/ssh 53252ea7232b3105",
  "script/windows/rdp af66a30bc3c127cf",
  "script/windows/smb eb0f5a570cbc2265",
];

// ------------------------------------------------------------ generated values

/** P(a character drawn at one position of the style is `c`, case ignored): a bound per style. */
function charBound(style: string, c: string): number {
  const letter = /[a-z]/.test(c);
  switch (style) {
    case "alnum":
      return (letter ? 2 : 1) / 62;
    case "symbols":
      return (letter ? 2 : 1) / 72;
    default:
      // grouped: a slot is a lower-case letter (16 or 17 in 18), the capital
      // (1 in 18) or the digit (1 in 18); a hyphen slot matches no letter.
      return letter ? 1 / 26 : 1 / 18 / 10;
  }
}

describe("generated values", () => {
  it("generated passwords keep to their alphabet and length", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 1000; i++) {
      const pw = generatePassword();
      expect(pw).toMatch(/^[A-Za-z0-9!#%+=?@^_-]{16,28}$/);
      expect(pw).not.toMatch(FORBIDDEN_WORDS);
      expect(pw.length).toBeGreaterThanOrEqual(MIN_NTLM_PASSWORD);
      expect(pw.length).toBeLessThanOrEqual(MAX_NTLM_PASSWORD);
      seen.add(pw);
    }
    expect(seen.size).toBe(1000);
    for (const style of PASSWORD_STYLES) {
      for (let i = 0; i < 300; i++) {
        const pw = drawPassword(style);
        expect(style.lengths).toContain(pw.length);
        if (style.name === "grouped") {
          expect(pw).toMatch(/^[a-zA-Z0-9]{6}-[a-zA-Z0-9]{6}-[a-zA-Z0-9]{6}$/);
          expect(pw.replace(/[^A-Z]/g, "")).toHaveLength(1);
          expect(pw.replace(/[^0-9]/g, "")).toHaveLength(1);
        } else {
          expect(pw).toMatch(/[a-z]/);
          expect(pw).toMatch(/[A-Z]/);
          expect(pw).toMatch(/[0-9]/);
          if (style.name === "symbols") expect(pw).toMatch(/[!#%+=?@^_-]/);
          else expect(pw).toMatch(/^[A-Za-z0-9]+$/);
        }
      }
    }
  });

  it("each password style carries at least 64 bits, counted here again", () => {
    // Recounted independently of wording.ts: inclusion and exclusion over the
    // required classes for alnum and symbols, the slot formula for grouped.
    const incl = (set: number, classes: number[], length: number): bigint => {
      let total = 0n;
      for (let mask = 0; mask < 1 << classes.length; mask++) {
        let size = set;
        for (let i = 0; i < classes.length; i++) if ((mask >> i) & 1) size -= classes[i] ?? 0;
        const term = BigInt(size) ** BigInt(length);
        total += mask.toString(2).replace(/0/g, "").length % 2 === 0 ? term : -term;
      }
      return total;
    };
    const recount: Record<string, (length: number) => bigint> = {
      alnum: (l) => incl(62, [26, 26, 10], l),
      symbols: (l) => incl(72, [26, 26, 10, 10], l),
      grouped: () => 18n * 17n * 26n * 10n * 26n ** 16n,
    };
    const bits: Record<string, number> = {};
    for (const style of PASSWORD_STYLES) {
      const f = recount[style.name];
      expect(f, style.name).toBeDefined();
      for (const length of style.lengths) expect(style.count(length)).toBe(f?.(length));
      const least = Math.min(...style.lengths.map((l) => log2BigInt(f?.(l) ?? 0n)));
      bits[style.name] = least + Math.log2(1 - FORBIDDEN_FRACTION_BOUND);
      expect(passwordStyleBits(style)).toBeCloseTo(bits[style.name] ?? 0, 6);
    }
    // alnum about 95.0, symbols about 98.4, grouped about 91.4.
    expect(bits.alnum).toBeCloseTo(95.0, 0);
    expect(bits.symbols).toBeCloseTo(98.4, 0);
    expect(bits.grouped).toBeCloseTo(91.4, 0);
    for (const b of Object.values(bits)) expect(b).toBeGreaterThanOrEqual(64);
    // FORBIDDEN_WORDS refuses at most FORBIDDEN_FRACTION_BOUND of a style's
    // strings: a union bound over every word and start position, divided by
    // the share of raw draws that hold every required class.
    for (const style of PASSWORD_STYLES) {
      for (const length of style.lengths) {
        let p = 0;
        for (const word of FORBIDDEN_WORDS.source.split("|")) {
          const starts = length - word.length + 1;
          p += starts * [...word].reduce((q, ch) => q * charBound(style.name, ch), 1);
        }
        const symbolsLen = style.name === "symbols" ? 72 : 62;
        const share = style.name === "grouped" ? 1 : Number(style.count(length)) / symbolsLen ** length;
        expect(p / share, `${style.name} ${length}`).toBeLessThanOrEqual(FORBIDDEN_FRACTION_BOUND);
      }
    }
  });

  it("generated user names pass the shared schema", () => {
    const drawn: string[] = [];
    for (let i = 0; i < 2000; i++) {
      for (const platform of PLATFORMS) {
        const seed = seedOf(i);
        const name = generateUsername(seed, platform);
        expect(breadcrumbUsernameSchema.safeParse(name).success, name).toBe(true);
        expect(name).toMatch(/^[a-z0-9][a-z0-9._-]{2,31}$/);
        expect(name.endsWith(".")).toBe(false);
        expect(name.length).toBeLessThanOrEqual(20); // a Windows logon name's limit
        expect(name).not.toMatch(FORBIDDEN_WORDS);
        expect(generateUsername(seed, platform)).toBe(name);
        if (platform === "unix") drawn.push(name);
      }
    }
    // Two draws name the same account about once in 2,500: rare enough that
    // the caller's retry with a new seed, when the name is taken, is cheap.
    const counts = new Map<string, number>();
    for (const n of drawn) counts.set(n, (counts.get(n) ?? 0) + 1);
    let equalPairs = 0;
    for (const n of counts.values()) equalPairs += (n * (n - 1)) / 2;
    expect(equalPairs / ((drawn.length * (drawn.length - 1)) / 2)).toBeLessThan(1 / 1000);
    for (const list of [FIRST_NAMES, SURNAMES, SERVICE_WORDS]) {
      expect(list.length).toBeGreaterThanOrEqual(64);
      expect(new Set(list).size).toBe(list.length);
    }
    for (const w of ROLE_WORDS) expect(w.length).toBeLessThanOrEqual(11);
    expect(breadcrumbUsernameSchema.safeParse("Admin").success).toBe(false);
    expect(breadcrumbUsernameSchema.safeParse("ab").success).toBe(false);
    expect(breadcrumbUsernameSchema.safeParse("_svc").success).toBe(false);
    expect(breadcrumbUsernameSchema.safeParse("john.").success).toBe(false); // Windows refuses a trailing dot
    expect(breadcrumbUsernameSchema.safeParse("john.smith").success).toBe(true);
    expect(breadcrumbUsernameSchema.safeParse("x".repeat(32)).success).toBe(true);
  });

  it("a seed chooses the same way every time, uniformly, and a fresh one is 16 random bytes", () => {
    const a = chooser(seedOf(1), "x");
    const b = chooser(seedOf(1), "x");
    const draws = Array.from({ length: 50 }, () => a.int(0, 1_000_000));
    expect(Array.from({ length: 50 }, () => b.int(0, 1_000_000))).toEqual(draws);
    const other = chooser(seedOf(1), "y");
    expect(Array.from({ length: 50 }, () => other.int(0, 1_000_000))).not.toEqual(draws);
    const counts = [0, 0, 0];
    const c = chooser(seedOf(2), "uniform");
    for (let i = 0; i < 30_000; i++) {
      const k = c.pick([0, 1, 2]);
      counts[k] = (counts[k] ?? 0) + 1;
    }
    for (const n of counts) expect(Math.abs(n - 10_000)).toBeLessThan(500);
    for (let i = 0; i < 1000; i++) {
      const v = c.int(3, 7);
      expect(v).toBeGreaterThanOrEqual(3);
      expect(v).toBeLessThanOrEqual(7);
    }
    expect(() => c.pick([])).toThrow();
    expect(() => chooser("ABC", "x")).toThrow();
    expect(newSeed()).toMatch(/^[0-9a-f]{32}$/);
    expect(newSeed()).not.toBe(newSeed());
  });
});

describe("path suggestions", () => {
  it("suggests a path per platform and kind that the host path rule accepts once <user> is filled", () => {
    for (const platform of PLATFORMS) {
      for (const kind of KINDS) {
        const names = BREADCRUMB_FILE_NAMES[kind];
        expect(names.length).toBeGreaterThanOrEqual(8);
        expect(new Set(names).size).toBe(names.length);
        for (let choice = 0; choice < names.length; choice++) {
          const path = suggestBreadcrumbPath(platform, kind, choice);
          expect(path).toContain("<user>");
          expect(path).toContain(names[choice]);
          const filled = path.replace("<user>", "alice");
          expect(checkHostPath(platform, filled), filled).toEqual({ ok: true, path: filled });
        }
        expect(suggestBreadcrumbPath(platform, kind, names.length)).toBe(suggestBreadcrumbPath(platform, kind, 0));
      }
    }
    expect(suggestBreadcrumbPath("unix", "ssh_config")).toBe("/home/<user>/.ssh/config.old");
    expect(suggestBreadcrumbPath("darwin", "rdp_file")).toBe("/Users/<user>/Documents/jump.rdp");
    expect(suggestBreadcrumbPath("unix", "script")).toBe("/home/<user>/scripts/check.sh");
    expect(suggestBreadcrumbPath("windows", "credentials_note")).toBe("C:\\Users\\<user>\\Desktop\\access.txt");
    expect(suggestBreadcrumbPath("windows", "script")).toBe("C:\\Users\\<user>\\Documents\\Scripts\\check.ps1");
    // ~/bin, as first planned, is refused: a bin directory is on the deny list at any depth.
    expect(checkHostPath("unix", "/home/alice/bin/check.sh").ok).toBe(false);
  });
});
