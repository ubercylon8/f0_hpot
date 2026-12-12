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
  FORBIDDEN_WORDS,
  generatePassword,
  generateUsername,
  newSeed,
  PASSWORD_STYLES,
  passwordStyleBits,
  ROLE_WORDS,
  SERVICE_WORDS,
  SURNAMES,
  type PasswordStyle,
} from "./wording.js";

const REQUIRED_SYNTAX: Record<BreadcrumbKind, RegExp[]> = {
  ssh_config: [],
  rdp_file: [/^[a-z ]+:i:\d+$/], // mstsc option lines
  credentials_note: [],
  script: [/^#!\/bin\/bash$/, /^#!\/usr\/bin\/env bash$/, /^Set-StrictMode -Version Latest$/],
};

const PLATFORMS = hostPlatformSchema.options;
const KINDS = breadcrumbKindSchema.options;

const seedOf = (i: number): string => createHash("sha256").update(`seed-${i}`).digest("hex").slice(0, 32);

const NON_DEFAULT_PORT: Record<SensorKind, number> = {
  ssh: 2222,
  rdp: 3390,
  smb: 4455,
  http_login: 8081,
  planted_credential: 0,
  file_watch: 0,
};
const DEFAULT_PORT: Record<SensorKind, number> = {
  ssh: 22,
  rdp: 3389,
  smb: 445,
  http_login: 80,
  planted_credential: 0,
  file_watch: 0,
};

/** 32 distinct hosts: RFC 5737 addresses and names under `.test`. */
const hostOf = (i: number): string => (i % 2 === 0 ? `192.0.2.${10 + i}` : `files${i}.lab.test`);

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
    targetPort: i % 3 === 1 ? DEFAULT_PORT[targetKind] : NON_DEFAULT_PORT[targetKind],
    targetKind,
    targetShare: targetKind === "smb" && (kind === "script" || i % 4 !== 3) ? "Finance" : null,
  };
}

const lineEnding = (kind: BreadcrumbKind, platform: HostPlatform): string =>
  kind === "rdp_file" || platform === "windows" ? "\r\n" : "\n";

const linesOf = (text: string): string[] => text.split(/\r?\n/).slice(0, -1);

const label = (host: string): string => (/^\d/.test(host) ? host : (host.split(".")[0] ?? host));

/** The alias an ssh_config names, from its Host line. */
const aliasOf = (text: string): string | null => /^Host (\S+)\r?$/m.exec(text)?.[1] ?? null;

function requiredSyntax(kind: BreadcrumbKind, line: string): boolean {
  return REQUIRED_SYNTAX[kind].some((r) => r.test(line));
}

describe("the variety rule", () => {
  it("two breadcrumbs of one kind share no line longer than 16 characters", () => {
    for (const kind of KINDS) {
      for (const platform of ["unix", "windows", "darwin"] as const) {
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
        for (let i = 0; i < 32; i++) {
          const input = inputFor(kind, platform, i);
          const text = renderBreadcrumb(input);
          const values = [input.username, input.password, input.targetHost, label(input.targetHost), aliasOf(text)].filter(
            (v): v is string => v !== null,
          );
          for (const raw of linesOf(text)) {
            const line = raw.trim();
            if (line.length <= 16 || requiredSyntax(kind, line)) continue;
            const holds = values.some((v) => line.includes(v)) || /\d{5}/.test(line);
            expect(holds, `${kind} ${platform} ${i}: ${line}`).toBe(true);
          }
        }
      }
    }
  });

  it("breadcrumbs for one host share only lines that name it", () => {
    for (const kind of KINDS) {
      for (const platform of PLATFORMS) {
        const inputs = Array.from({ length: 32 }, (_, i) => ({ ...inputFor(kind, platform, i, "srv02"), targetPort: 2222 }));
        const seen = new Map<string, number>();
        for (const input of inputs) {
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

// ------------------------------------------------------------ parsing each kind as its consumer does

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

/** OpenSSH's own reading of a config: `ssh -G` prints the result and connects to nothing. */
function sshResolve(text: string, alias: string): Map<string, string> {
  if (SSH === null) throw new Error("no ssh");
  const home = join(scratch, "home");
  mkdirSync(home, { recursive: true });
  const r = spawnSync(SSH, ["-G", "-F", scratchFile(text), alias], {
    env: { HOME: home, PATH: "/nonexistent" },
    encoding: "utf8",
    timeout: 10_000,
  });
  expect(r.status, r.stderr).toBe(0);
  const out = new Map<string, string>();
  for (const line of r.stdout.split("\n")) {
    const sp = line.indexOf(" ");
    if (sp > 0 && !out.has(line.slice(0, sp))) out.set(line.slice(0, sp), line.slice(sp + 1));
  }
  return out;
}

/** The keywords of an ssh_config as readconf.c reads them: case ignored, whitespace or `=` between. */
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

const tokens = (text: string): string[] => text.split(/\s+/).filter((t) => t !== "");

/**
 * Runs a bash script with every external command replaced: PATH leads
 * nowhere and bash's command_not_found_handle records the command's argv
 * instead. Builtins still run. Returns each command's argv, in order, and
 * the files the run left in its working directory.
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
      'command_not_found_handle() { printf "%s\\0" "$@" $\'\\001\' >>"$ARGV_LOG"; return 0; }; source "$1"',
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

const READ_ONLY_REMOTE = /^(df -h( \/data)?|uptime|ls -la \/srv\/backup|du -sh \/var\/backups|tail -n 50 \/var\/log\/syslog|ls -lt \/data\/exports|free -m|ls -la \/var\/backups|uname -a|who|last -n 10)$/;

/** What sshpass would run: checks every argument and returns the account, host and port it connects with. */
function sshpassCall(argv: string[]): { password: string; user: string; host: string; port: string } {
  expect(argv.slice(0, 2)).toEqual(["sshpass", "-p"]);
  expect(argv[3]).toBe("ssh");
  let user = "";
  let host = "";
  let port = "22";
  const rest = argv.slice(4);
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i] ?? "";
    if (a === "-o") {
      expect(rest[i + 1]).toMatch(/^(StrictHostKeyChecking=no|UserKnownHostsFile=\/dev\/null|LogLevel=ERROR|ConnectTimeout=10)$/);
      i++;
    } else if (a === "-p") {
      port = rest[++i] ?? "";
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
  return { password: argv[2] ?? "", user, host, port };
}

/**
 * PowerShell's argument mode, for the subset the scripts use: a token is
 * passed to a native command exactly as written when it holds none of the
 * characters PowerShell parses (`` ` $ " ' ; | & ( ) { } < > , `` and
 * whitespace) and does not start with `#` (a comment), `@` (splatting), or
 * a digit unless it is all digits (a numeric literal such as 0x1F or 1kb
 * would be rewritten). Returns the tokens of a line, failing on any other.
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

describe("what each file says, read as its consumer reads it", () => {
  it("names the target and the user; carries the password except in rdp_file", () => {
    for (const kind of KINDS) {
      for (const platform of PLATFORMS) {
        for (let i = 0; i < 32; i++) {
          const input = inputFor(kind, platform, i);
          const text = renderBreadcrumb(input);
          const bare = input.targetHost;
          const nonDefault = input.targetPort !== DEFAULT_PORT[input.targetKind];
          if (kind === "rdp_file") {
            expect(text).not.toContain(input.password);
          } else if (kind !== "script") {
            expect(tokens(text), `${kind} ${platform} ${i}`).toContain(input.password);
          }
          if (kind !== "script" && kind !== "rdp_file") expect(tokens(text)).toContain(input.username);
          expect(text).toContain(bare);
          if (nonDefault) expect(text).toContain(String(input.targetPort));
        }
      }
    }
  });

  it("an ssh_config resolves, as OpenSSH reads it, to the target, its port and the user", () => {
    for (const platform of PLATFORMS) {
      for (let i = 0; i < 32; i++) {
        const input = inputFor("ssh_config", platform, i);
        const text = renderBreadcrumb(input);
        const alias = aliasOf(text);
        expect(alias).not.toBeNull();
        const kw = new Map(sshKeywords(text));
        expect(kw.get("host")).toBe(alias);
        expect(kw.get("hostname")).toBe(input.targetHost);
        expect(kw.get("user")).toBe(input.username);
        expect(kw.get("port") ?? "22").toBe(String(input.targetPort));
        const comments = linesOf(text).filter((l) => l.startsWith("#"));
        expect(comments.some((l) => tokens(l).includes(input.password) && tokens(l).includes(input.username))).toBe(true);
        if (SSH !== null) {
          const resolved = sshResolve(text, alias ?? "");
          expect(resolved.get("hostname")).toBe(input.targetHost);
          expect(resolved.get("user")).toBe(input.username);
          expect(resolved.get("port")).toBe(String(input.targetPort));
        }
      }
    }
  });

  it.runIf(SSH !== null)("OpenSSH reads a CRLF config (Windows) as it reads an LF one", () => {
    const input = inputFor("ssh_config", "windows", 4);
    const text = renderBreadcrumb(input);
    expect(text).toContain("\r\n");
    const resolved = sshResolve(text, aliasOf(text) ?? "");
    expect(resolved.get("user")).toBe(input.username);
  });

  it("an rdp_file gives mstsc and FreeRDP the address, the port and the account, and no password", () => {
    for (const platform of PLATFORMS) {
      for (let i = 0; i < 32; i++) {
        const input = inputFor("rdp_file", platform, i);
        const text = renderBreadcrumb(input);
        const f = rdpFields(text);
        const port = input.targetPort === 3389 ? "" : `:${input.targetPort}`;
        expect(f.get("full address")).toEqual({ type: "s", value: `${input.targetHost}${port}` });
        const account = `${input.domain === null ? "" : `${input.domain}\\`}${input.username}`;
        expect(f.get("username")).toEqual({ type: "s", value: account });
        for (const [name, v] of f) {
          if (v.type === "i") expect(v.value, name).toMatch(/^\d+$/);
          expect(name).not.toMatch(/password/);
          if (v.type === "s") expect(["full address", "username", "kdcproxyname"]).toContain(name);
        }
      }
    }
  });

  it("a bash script, run with every command replaced, connects with the user and password and nothing else", { timeout: 60_000 }, () => {
    if (BASH === null) return;
    for (const platform of ["unix", "darwin"] as const) {
      for (let i = 0; i < 32; i++) {
        const input = inputFor("script", platform, i);
        const text = renderBreadcrumb(input);
        expect(text).not.toMatch(/[>`$]\(|>|\brm\b|\bcurl\b|\bwget\b|\bscp\b|\brsync\b|\bsudo\b|\beval\b/);
        const { argv, left, status } = bashArgv(text);
        expect(status, text).toBe(0);
        expect(left).toEqual([]);
        // A pipeline's two ends run at once: find the client by its name.
        const clients = argv.filter((a) => /^(sshpass|xfreerdp|smbclient)$/.test(a[0] ?? ""));
        expect(clients, text).toHaveLength(1);
        const main = clients[0] ?? [];
        for (const call of argv) if (call !== main) expect(call[0] ?? "", text).toMatch(/^(head|tail)$/);
        expect(argv.length).toBeLessThanOrEqual(2);
        const port = String(input.targetPort);
        if (input.targetKind === "ssh") {
          const s = sshpassCall(main);
          expect(s).toEqual({ password: input.password, user: input.username, host: input.targetHost, port });
        } else if (input.targetKind === "rdp") {
          expect(main[0]).toBe("xfreerdp");
          const v = `/v:${input.targetHost}${input.targetPort === 3389 ? "" : `:${port}`}`;
          const expected = [v, `/u:${input.username}`];
          if (input.domain !== null) expected.push(`/d:${input.domain}`);
          expected.push(`/p:${input.password}`);
          expect(main.slice(1, expected.length + 1)).toEqual(expected);
          expect([...main.slice(expected.length + 1)].sort()).toEqual(
            main.length - expected.length - 1 === 2 ? ["+auth-only", "/cert:ignore"] : ["/cert:ignore"],
          );
        } else {
          expect(main[0]).toBe("smbclient");
          const args = main.slice(1);
          const list = args[0] === "-L";
          const where = list ? args[1] : args[0];
          expect(where).toBe(list ? `//${input.targetHost}` : `//${input.targetHost}/${input.targetShare}`);
          const rest = args.slice(list ? 2 : 1);
          const expected: string[] = [];
          if (input.targetPort !== 445) expected.push("-p", port);
          expected.push("-U", `${input.username}%${input.password}`);
          if (input.domain !== null) expected.push("-W", input.domain);
          if (!list) expected.push("-c", rest[rest.length - 1] ?? "");
          expect(rest).toEqual(expected);
          if (!list) expect(rest[rest.length - 1]).toMatch(/^(ls|dir)$/);
        }
      }
    }
  });

  it("a PowerShell script passes the user and password to its client unchanged", () => {
    for (let i = 0; i < 32; i++) {
      const input = inputFor("script", "windows", i);
      const text = renderBreadcrumb(input);
      const lines = linesOf(text);
      expect(text).not.toMatch(/[$`"]/);
      expect(text).not.toMatch(/Remove-|Invoke-WebRequest|Invoke-Expression|Start-BitsTransfer|\bdel\b|\/delete|\/add\b/i);
      const account = `${input.domain === null ? "" : `${input.domain}\\`}${input.username}`;
      const code = lines.filter((l) => !l.startsWith("#") && l !== "Set-StrictMode -Version Latest").map(powershellTokens);
      const port = String(input.targetPort);
      if (input.targetKind === "smb") {
        const unc = `\\\\${input.targetHost}\\${input.targetShare}`;
        const want = ["net", "use", unc];
        if (input.targetPort !== 445) want.push(`/TCPPORT:${port}`);
        want.push(`/user:${account}`, input.password);
        expect(code[0]).toEqual(want);
        for (const more of code.slice(1)) expect(more[0]).toMatch(/^(Get-ChildItem|dir)$/);
      } else if (input.targetKind === "rdp") {
        const saved = lines.find((l) => l.includes("cmdkey")) ?? "";
        expect(saved.startsWith("#")).toBe(true);
        const t = powershellTokens(saved.replace(/^#( (once|saved with|first time):)? /, ""));
        expect(t).toEqual(["cmdkey", `/generic:TERMSRV/${input.targetHost}`, `/user:${account}`, `/pass:${input.password}`]);
        expect(code).toEqual([["mstsc", `/v:${input.targetHost}${input.targetPort === 3389 ? "" : `:${port}`}`]]);
      } else {
        expect(lines.some((l) => l.startsWith("#") && tokens(l).includes(input.password))).toBe(true);
        expect(code).toHaveLength(1);
        const t = code[0] ?? [];
        expect(t[0]).toBe("ssh");
        const dest = `${input.username}@${input.targetHost}`;
        const want = input.targetPort === 22 && t[1] !== "-p" ? ["ssh", dest] : ["ssh", "-p", port, dest];
        expect(t.slice(0, want.length)).toEqual(want);
        expect(t.slice(want.length).every((r) => READ_ONLY_REMOTE.test(r))).toBe(true);
      }
    }
  });

  it("a credentials_note names the port only when it is not the protocol's", () => {
    for (const platform of PLATFORMS) {
      for (let i = 0; i < 32; i++) {
        const input = inputFor("credentials_note", platform, i);
        const text = renderBreadcrumb(input);
        const nonDefault = input.targetPort !== DEFAULT_PORT[input.targetKind];
        // The password (random) and the host (an address) may hold the same digits.
        const rest = text.split(input.password).join(" ").split(input.targetHost).join(" ");
        expect(new RegExp(`(^|[^0-9])${input.targetPort}([^0-9]|$)`).test(rest)).toBe(nonDefault);
        if (input.targetKind === "http_login") expect(text).toContain(`http://${input.targetHost}`);
        if (input.targetKind === "smb" && platform === "windows") expect(text).toContain(`\\\\${input.targetHost}`);
      }
    }
  });

  it("an IPv6 target is written as each client takes it", () => {
    const v6 = "[2001:db8::5]";
    const base = (kind: BreadcrumbKind, targetKind: SensorKind, platform: HostPlatform): RenderInput => ({
      ...inputFor(kind, platform, 5),
      targetHost: v6,
      targetKind,
      targetPort: NON_DEFAULT_PORT[targetKind],
      targetShare: targetKind === "smb" ? "Finance" : null,
    });
    const ssh = renderBreadcrumb(base("ssh_config", "ssh", "unix"));
    expect(new Map(sshKeywords(ssh)).get("hostname")).toBe("2001:db8::5");
    const rdp = rdpFields(renderBreadcrumb(base("rdp_file", "rdp", "windows")));
    expect(rdp.get("full address")?.value).toBe("[2001:db8::5]:3390");
    expect(checkRenderInput(base("script", "smb", "windows"))).toMatch(/IPv6/);
    expect(checkRenderInput(base("script", "smb", "unix"))).toMatch(/IPv6/);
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
    for (const list of [FIRST_NAMES, SURNAMES, SERVICE_WORDS, ROLE_WORDS]) {
      for (const w of list) expect(w).not.toMatch(FORBIDDEN_WORDS);
    }
    expect(FORBIDDEN_WORDS.source).toBe("f0|hpot|deception|canary|honeypot|decoy|breadcrumb");
  });

  it("an ssh_config runs nothing", () => {
    const allowed = new Set(["host", "hostname", "user", "port", "compression", "forwardagent", "forwardx11", "tcpkeepalive", "loglevel", "checkhostip"]);
    for (const platform of PLATFORMS) {
      for (let i = 0; i < 32; i++) {
        const text = renderBreadcrumb(inputFor("ssh_config", platform, i));
        expect(text).not.toMatch(/ProxyCommand|LocalCommand|PermitLocalCommand|Match|Include|ProxyJump|RemoteCommand|KnownHostsCommand/i);
        for (const [k, v] of sshKeywords(text)) {
          expect(allowed.has(k), k).toBe(true);
          if (k === "forwardagent" || k === "forwardx11") expect(v).toBe("no");
        }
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

  it("refuses an input it cannot write safely", () => {
    const ok = inputFor("script", "unix", 0);
    expect(checkRenderInput(ok)).toBeNull();
    const bad: Partial<RenderInput>[] = [
      { targetHost: "srv02;id" },
      { targetHost: "srv02 x" },
      { targetHost: "-oProxyCommand" },
      { targetHost: "a".repeat(254) },
      { password: `${ok.password}'` },
      { password: `${ok.password}$x` },
      { password: `1${ok.password}` },
      { password: "Short1!" },
      { username: "jo hn" },
      { username: "x".repeat(33) },
      { domain: "CORP\\X" },
      { domain: "CORP X" },
      { targetShare: "C$" },
      { targetPort: 0 },
      { targetPort: 70000 },
      { seed: "x".repeat(32) },
    ];
    for (const b of bad) {
      expect(checkRenderInput({ ...ok, ...b }), JSON.stringify(b)).not.toBeNull();
      expect(() => renderBreadcrumb({ ...ok, ...b })).toThrow(/not rendered/);
    }
    const smb = inputFor("script", "windows", 2);
    expect(smb.targetKind).toBe("smb");
    expect(checkRenderInput({ ...smb, targetShare: null })).toMatch(/share/);
    expect(checkRenderInput({ ...inputFor("rdp_file", "unix", 0), targetKind: "ssh" })).toMatch(/cannot point/);
  });

  it("pins what a given seed renders: the agent compares bytes, so a template or list change must be seen", () => {
    // A change here changes every planted breadcrumb's file; the agent then
    // refuses to re-create it as not its own. Change these digests only with
    // a migration for breadcrumbs already planted.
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
            targetPort: NON_DEFAULT_PORT[targetKind],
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
  "ssh_config/unix/ssh e8a65d4ec1aa4514",
  "ssh_config/darwin/ssh e8a65d4ec1aa4514",
  "ssh_config/windows/ssh 3b9c2edfd7ab2cbb",
  "rdp_file/unix/rdp 64cc0ba029aba0d0",
  "rdp_file/darwin/rdp 64cc0ba029aba0d0",
  "rdp_file/windows/rdp 64cc0ba029aba0d0",
  "credentials_note/unix/ssh bcd1102337b806dc",
  "credentials_note/unix/rdp a6b2bbbf823470aa",
  "credentials_note/unix/smb 746774a725314bfe",
  "credentials_note/unix/http_login b9e23b1d10f03574",
  "credentials_note/darwin/ssh bcd1102337b806dc",
  "credentials_note/darwin/rdp a6b2bbbf823470aa",
  "credentials_note/darwin/smb 746774a725314bfe",
  "credentials_note/darwin/http_login b9e23b1d10f03574",
  "credentials_note/windows/ssh 6f3aaf584baeae99",
  "credentials_note/windows/rdp 776f6a051408d1c2",
  "credentials_note/windows/smb 45f40a0872244a57",
  "credentials_note/windows/http_login c57e89887d692d59",
  "script/unix/ssh adcf96b8043d5c50",
  "script/unix/rdp 776ce2065e8a8198",
  "script/unix/smb 8d70dd1c4137c1fe",
  "script/darwin/ssh adcf96b8043d5c50",
  "script/darwin/rdp 776ce2065e8a8198",
  "script/darwin/smb 8d70dd1c4137c1fe",
  "script/windows/ssh 129336822b965886",
  "script/windows/rdp af66a30bc3c127cf",
  "script/windows/smb 76c1a67768e47058",
];

// ------------------------------------------------------------ generated values

/** The probability, over the style's raw draws, that FORBIDDEN_WORDS matches (a union bound). */
function forbiddenBound(style: PasswordStyle, length: number): number {
  let p = 0;
  for (const word of FORBIDDEN_WORDS.source.split("|")) {
    for (let s = 0; s + word.length <= length; s++) {
      let q = 1;
      for (let j = 0; j < word.length; j++) {
        const set = style.position(length, s + j);
        const want = word[j] ?? "";
        q *= [...set].filter((ch) => ch.toLowerCase() === want).length / set.length;
      }
      p += q;
    }
  }
  return p;
}

/** The share of raw draws that hold every required class. */
function requiredShare(style: PasswordStyle, length: number): number {
  let share = 0;
  const classes = style.required;
  for (let mask = 0; mask < 1 << classes.length; mask++) {
    const excluded = classes.filter((_, i) => (mask >> i) & 1).join("");
    let q = 1;
    for (let i = 0; i < length; i++) {
      const set = style.position(length, i);
      q *= [...set].filter((ch) => !excluded.includes(ch)).length / set.length;
    }
    share += (mask.toString(2).replace(/0/g, "").length % 2 === 0 ? 1 : -1) * q;
  }
  return share;
}

describe("generated values", () => {
  it("generated passwords keep to their alphabet and length", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 1000; i++) {
      const pw = generatePassword();
      expect(pw).toMatch(/^[A-Za-z0-9!#%+=?@^_-]{16,28}$/);
      expect(pw).toMatch(/^[A-Za-z]/);
      expect(pw).not.toMatch(FORBIDDEN_WORDS);
      expect(pw.length).toBeGreaterThanOrEqual(MIN_NTLM_PASSWORD);
      expect(pw.length).toBeLessThanOrEqual(MAX_NTLM_PASSWORD);
      seen.add(pw);
    }
    expect(seen.size).toBe(1000);
    for (const style of PASSWORD_STYLES) {
      for (let i = 0; i < 200; i++) {
        const pw = drawPassword(style);
        expect(style.lengths).toContain(pw.length);
        [...pw].forEach((ch, j) => expect(style.position(pw.length, j)).toContain(ch));
        for (const cls of style.required) expect([...pw].some((ch) => cls.includes(ch))).toBe(true);
      }
    }
  });

  it("each password style carries at least 64 bits", () => {
    // log2 of the strings a style makes at its shortest length, less the
    // share refused for FORBIDDEN_WORDS (bounded below): alnum about 95,
    // symbols about 98, grouped about 92.
    const bits = Object.fromEntries(PASSWORD_STYLES.map((s) => [s.name, passwordStyleBits(s)]));
    expect(Object.keys(bits)).toEqual(["alnum", "symbols", "grouped"]);
    for (const [name, b] of Object.entries(bits)) expect(b, name).toBeGreaterThanOrEqual(64);
    expect(bits.alnum).toBeCloseTo(94.6, 0);
    expect(bits.symbols).toBeCloseTo(97.8, 0);
    expect(bits.grouped).toBeCloseTo(92.5, 0);
    // The FORBIDDEN_WORDS refusal takes at most 5% of the accepted draws.
    for (const style of PASSWORD_STYLES) {
      for (const length of style.lengths) {
        expect(forbiddenBound(style, length) / requiredShare(style, length), style.name).toBeLessThanOrEqual(0.05);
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
        expect(name.length).toBeLessThanOrEqual(20); // a Windows logon name's limit
        expect(name).not.toMatch(FORBIDDEN_WORDS);
        expect(generateUsername(seed, platform)).toBe(name);
        expect(name).toMatch(/^[a-z0-9._-]{3,32}$/); // what the store accepts
        if (platform === "unix") drawn.push(name);
      }
    }
    // Two draws name the same account about once in 2,500 (the service-word
    // shapes are the narrow ones): rare enough that the caller's retry with
    // a new seed, when the name is taken on the target, is cheap.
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
    for (let i = 0; i < 30_000; i++) counts[c.pick([0, 1, 2])]! += 1;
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
        for (const choice of [0, 1, 2]) {
          const path = suggestBreadcrumbPath(platform, kind, choice);
          expect(path).toContain("<user>");
          expect(path).toContain(BREADCRUMB_FILE_NAMES[kind][choice]);
          const filled = path.replace("<user>", "alice");
          expect(checkHostPath(platform, filled), filled).toEqual({ ok: true, path: filled });
        }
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
