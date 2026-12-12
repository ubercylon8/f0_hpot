/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import {
  BREADCRUMB_TARGET_KINDS,
  breadcrumbKindSchema,
  breadcrumbUsernameSchema,
  hostPlatformSchema,
  sensorKindSchema,
  smbShareNameSchema,
  type BreadcrumbKind,
  type HostPlatform,
  type SensorKind,
} from "@f0/deception-shared";
import { chooser, FIRST_NAMES, PASSWORD_SYMBOLS, ROLE_WORDS, type Chooser } from "./wording.js";

/**
 * What a breadcrumb file says. Deterministic: the same input renders the same
 * bytes every time. Every choice of wording comes from the seed.
 *
 * The variety rule: every line longer than 16 characters holds at least one
 * value of this breadcrumb (its user name, password, alias, host, or a
 * seeded number of four or more digits such as a ticket or a date), except
 * the lines a format requires verbatim (an `.rdp` file's `name:i:number`
 * options, a shebang). So two breadcrumbs share no longer line, and nothing
 * in this file is a fixed phrase that marks a breadcrumb.
 *
 * Line endings and encoding: ASCII only (so UTF-8 and every legacy code page
 * give the same bytes). An `.rdp` file has CRLF on every platform, written
 * the way an administrator or a script writes one (mstsc's own saves are
 * UTF-16 with every option line, which this does not imitate). Every other
 * kind has CRLF on Windows (what Notepad, PowerShell and OpenSSH for Windows
 * write; OpenSSH's config reader drops the CR) and LF elsewhere (bash
 * refuses a CR). Every file ends with a line ending.
 *
 * What runs: an ssh_config sets nothing that runs a command and points only
 * into the user's own ~/.ssh. A script, if run, only connects to the target
 * with the credential, read-only: bash lists or reads something over ssh
 * with host keys sent to /dev/null, lists the share with smbclient, or
 * authenticates with xfreerdp; PowerShell opens a session to the share and
 * lists it, starts mstsc, or starts ssh. No script deletes, downloads,
 * stores a credential or writes a file.
 */

export interface RenderInput {
  kind: BreadcrumbKind;
  platform: HostPlatform;
  seed: string;
  username: string;
  domain: string | null;
  password: string;
  targetHost: string;
  targetPort: number;
  targetKind: SensorKind;
  targetShare: string | null;
}

export const BREADCRUMB_MAX_BYTES = 8192;

const SEED = /^[0-9a-f]{32}$/;
/** The generated alphabet (wording.ts, PASSWORD_SYMBOLS); any of it may come first. */
const PASSWORD = new RegExp(`^[A-Za-z0-9${PASSWORD_SYMBOLS.replace(/[-\\^\]]/g, "\\$&")}]{12,128}$`);
const HOST_NAME = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const HOST_IPV6 = /^\[[0-9A-Fa-f:.]{2,45}\]$/;
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const DOMAIN = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$/;

/**
 * The sensor kinds a breadcrumb can point at. A winlog sensor has no port
 * and no login, so the tables below have no entry for it to fill with a
 * placeholder: checkRenderInput refuses it, and a render asked for one anyway
 * throws rather than write a file about nothing.
 */
export type BreadcrumbTargetKind = Exclude<SensorKind, "winlog">;

export function isBreadcrumbTargetKind(kind: string): kind is BreadcrumbTargetKind {
  return kind !== "winlog" && (sensorKindSchema.options as readonly string[]).includes(kind);
}

/** The input's target kind as one a breadcrumb can point at; a winlog sensor never is. */
function targetKindOf(input: RenderInput): BreadcrumbTargetKind {
  if (!isBreadcrumbTargetKind(input.targetKind)) {
    throw new Error(`a breadcrumb cannot point at a ${input.targetKind} sensor`);
  }
  return input.targetKind;
}

const DEFAULT_PORT: Record<BreadcrumbTargetKind, number> = {
  ssh: 22,
  rdp: 3389,
  smb: 445,
  http_login: 80,
  planted_credential: 0,
  file_watch: 0,
};

/**
 * Why `input` cannot be rendered, as `<field>: <reason>`, or null when it
 * can. Every value is written into a file a root agent plants and someone
 * may run, so each is held to a shape that needs no quoting; and a
 * combination whose client could not take the target as written is refused
 * rather than planted unusable: an IPv6 address for an rdp target (FreeRDP
 * takes `[addr]` in an `.rdp` file for a name) or for a share (no UNC path
 * or smbclient argument takes one without a transcription), and a Windows
 * script for a share on a port other than 445 (`net use` reaches another
 * port only on Windows 11 24H2 and later, with a drive letter).
 */
export function checkRenderInput(input: RenderInput): string | null {
  if (!breadcrumbKindSchema.safeParse(input.kind).success) return "kind: unknown breadcrumb kind";
  if (!hostPlatformSchema.safeParse(input.platform).success) return "platform: unknown platform";
  if (typeof input.seed !== "string" || !SEED.test(input.seed)) return "seed: not 32 lower-case hex characters";
  if (!breadcrumbUsernameSchema.safeParse(input.username).success) {
    return "username: not 3 to 32 of a-z 0-9 . _ - starting with a letter or digit";
  }
  if (input.domain !== null && (typeof input.domain !== "string" || !DOMAIN.test(input.domain))) {
    return "domain: not a plain domain name";
  }
  if (typeof input.password !== "string" || !PASSWORD.test(input.password)) {
    return "password: not one the generator makes";
  }
  if (typeof input.targetHost !== "string" || input.targetHost.length > 253 || !(HOST_NAME.test(input.targetHost) || HOST_IPV6.test(input.targetHost))) {
    return "targetHost: not a host name, an IPv4 address or a bracketed IPv6 address";
  }
  if (!Number.isInteger(input.targetPort) || input.targetPort < 1 || input.targetPort > 65535) {
    return "targetPort: not 1 to 65535";
  }
  if (!BREADCRUMB_TARGET_KINDS[input.kind].includes(input.targetKind)) {
    return "targetKind: this kind of breadcrumb cannot point at that sensor";
  }
  if (input.targetShare !== null && !smbShareNameSchema.safeParse(input.targetShare).success) {
    return "targetShare: not a plain share name";
  }
  const v6 = HOST_IPV6.test(input.targetHost);
  if (v6 && input.targetKind === "rdp") return "targetHost: an rdp target cannot be written as an IPv6 address";
  if (v6 && input.targetKind === "smb") return "targetHost: a share cannot be named by an IPv6 address";
  if (input.kind === "script" && input.targetKind === "smb") {
    if (input.targetShare === null) return "targetShare: a script for a share needs the share's name";
    if (input.platform === "windows" && input.targetPort !== 445) {
      return "targetPort: a Windows script reaches a share on port 445 only";
    }
  }
  return null;
}

/** The target host in the forms the clients take. */
interface Target {
  /** As given: a name, an IPv4 address or a bracketed IPv6 address. */
  host: string;
  /** Without brackets (OpenSSH, sshpass, a UNC path). */
  bare: string;
  /** The first label of a name; the whole of an address. */
  label: string;
  isAddress: boolean;
  port: number;
  defaultPort: boolean;
  /** `host:port`, brackets kept, or the host alone on the default port. */
  hostPort: string;
}

function targetOf(input: RenderInput): Target {
  const v6 = HOST_IPV6.test(input.targetHost);
  const bare = v6 ? input.targetHost.slice(1, -1) : input.targetHost;
  const isAddress = v6 || IPV4.test(bare);
  const defaultPort = input.targetPort === DEFAULT_PORT[targetKindOf(input)];
  return {
    host: input.targetHost,
    bare,
    label: isAddress ? bare : (bare.split(".")[0] ?? bare),
    isAddress,
    port: input.targetPort,
    defaultPort,
    hostPort: defaultPort ? input.targetHost : `${input.targetHost}:${input.targetPort}`,
  };
}

function shuffle<T>(c: Chooser, list: readonly T[]): T[] {
  const out = [...list];
  for (let i = out.length - 1; i > 0; i--) {
    const j = c.int(0, i);
    const a = out[i] as T;
    out[i] = out[j] as T;
    out[j] = a;
  }
  return out;
}

const chance = (c: Chooser, inFour: number): boolean => c.int(1, 4) <= inFour;

/** A change or issue reference in the forms ticketing tools give them. */
function ticketRef(c: Chooser): string {
  const project = c.pick(["OPS", "INFRA", "IT", "NET", "SYS", "SEC"]);
  const sevenDigits = () => String(c.int(10000, 999999)).padStart(7, "0");
  return c.pick([
    () => `${project}-${c.int(1000, 9999)}`,
    () => `${project}-${c.int(1000, 9999)}`,
    () => `CHG${sevenDigits()}`,
    () => `INC${sevenDigits()}`,
    () => `RITM${sevenDigits()}`,
  ])();
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** A date between 2022 and late 2026, as a note gives one. */
function dateRef(c: Chooser): string {
  const day = new Date(Date.UTC(2022, 0, 1) + c.int(0, 1794) * 86_400_000);
  return c.pick([
    () => day.toISOString().slice(0, 10),
    () => day.toISOString().slice(0, 10),
    () => `${MONTHS[day.getUTCMonth()]} ${day.getUTCFullYear()}`,
  ])();
}

// ---------------------------------------------------------------- ssh_config

/**
 * Options that change nothing about what ssh runs, reads or forwards: all at
 * most 16 characters. No forwarding option appears at all, not even set to
 * no (a test holds every kind to that).
 */
const SSH_OPTIONS: readonly string[] = [
  "Compression yes",
  "TCPKeepAlive yes",
  "LogLevel ERROR",
  "CheckHostIP no",
  "BatchMode no",
  "ConnectTimeout 5",
];

function sshConfig(input: RenderInput, t: Target): string[] {
  const c = chooser(input.seed, "ssh_config");
  const u = input.username;
  const p = input.password;
  const role = c.pick(ROLE_WORDS);
  const alias = t.isAddress ? role : c.pick([t.label, t.label, role, `${role}-${t.label}`]);

  const passwordLine = c.pick([
    `# ${u} / ${p}`,
    `# login ${u} / ${p}`,
    `# ${u}  pw ${p}`,
    `# user ${u} pass ${p}`,
    `# creds ${u} ${p}`,
    `# password for ${u} is ${p}`,
    `# ${u} -- ${p}`,
    `# ${u} : ${p}`,
    `# pw ${p} for ${u}`,
    `#   ${u}   ${p}`,
  ]);
  const notes: readonly (() => string)[] = [
    () => `# ${t.label} - see ${ticketRef(c)}`,
    () => `# ${t.label}, ${dateRef(c)}`,
    () => `# old entry for ${t.label}, keep for now`,
    () => `# ${u} is the shared login`,
    () => `# ${t.label} until the migration (${ticketRef(c)})`,
    () => `# per ${c.pick(FIRST_NAMES)}, ${dateRef(c)}`,
    () => `# ${ticketRef(c)}`,
    () => `# added ${dateRef(c)}`,
    () => `# ask ${c.pick(FIRST_NAMES)} before changing ${t.label}`,
    () => "# keep",
    () => "# temp",
    () => "# old",
    () => "# do not remove",
    () => "# legacy",
    () => "# lab only",
  ];
  const comments = shuffle(c, notes)
    .slice(0, c.int(0, 2))
    .map((f) => f());
  comments.splice(c.int(0, comments.length), 0, passwordLine);

  const indent = c.pick(["    ", "  ", "\t", "    ", ""]);
  const body: string[] = [`${c.pick(["HostName", "HostName", "Hostname"])} ${t.bare}`, `User ${u}`];
  if (!t.defaultPort) body.push(`Port ${t.port}`);
  if (chance(c, 1)) {
    const key = t.isAddress
      ? c.pick([`${u}_rsa`, `id_rsa_${u}`, `id_ed25519_${u}`, `${u}.key`])
      : c.pick([`id_${t.label}`, `${t.label}_ed25519`, `${t.label}.key`, `id_ed25519_${t.label}`, `${u}_rsa`]);
    body.push(`IdentityFile ~/.ssh/${key}`);
  }
  const options = shuffle(c, SSH_OPTIONS);
  const own = options.slice(0, c.int(0, 2));
  // The host's own lines in any order, then its options, as people write them.
  const ordered = [...(chance(c, 2) ? body : shuffle(c, body)), ...own];

  const lines = [...comments];
  if (chance(c, 2)) lines.push("");
  const block = [`Host ${alias}`, ...ordered.map((l) => indent + l)];
  if (chance(c, 1)) {
    // A defaults block, as most configs have: options only, never a host,
    // a user, a port or a file, and none the alias block sets too.
    const star = ["Host *", ...options.slice(own.length, own.length + c.int(1, 2)).map((l) => indent + l)];
    if (chance(c, 2)) lines.push(...star, "", ...block);
    else lines.push(...block, "", ...star);
  } else {
    lines.push(...block);
  }
  return lines;
}

// ---------------------------------------------------------------- rdp_file

/**
 * Option lines an administrator or a script puts in an `.rdp` file, with the
 * values they take. Nothing that shares a resource of whoever opens the file
 * (drives, clipboard, printers, smart cards, ports, devices, microphone,
 * camera, location, security keys) is ever on: those mstsc shares by default
 * (clipboard, printers, smart cards) are always written off, the others only
 * ever off.
 */
const RDP_ALWAYS_OFF: readonly string[] = ["redirectclipboard:i:0", "redirectprinters:i:0", "redirectsmartcards:i:0"];
const RDP_OPTIONS: readonly (readonly [string, readonly number[]])[] = [
  ["prompt for credentials", [0, 1]],
  ["administrative session", [0, 1]],
  ["screen mode id", [1, 2]],
  ["use multimon", [0, 1]],
  ["authentication level", [0, 2]],
  ["redirectdrives", [0]],
  ["redirectcomports", [0]],
  ["audiocapturemode", [0]],
  ["audiomode", [0, 2]],
  ["smart sizing", [0, 1]],
  ["autoreconnection enabled", [1]],
  ["session bpp", [16, 24, 32]],
  ["connection type", [2, 6, 7]],
  ["enablecredsspsupport", [1]],
  ["negotiate security layer", [1]],
];

/** Screen sizes as real displays have them. */
const RESOLUTIONS: readonly (readonly [number, number])[] = [
  [1280, 720], [1280, 800], [1366, 768], [1440, 900], [1600, 900], [1680, 1050], [1920, 1080], [1920, 1200], [2560, 1440],
];

function rdpFile(input: RenderInput, t: Target): string[] {
  const c = chooser(input.seed, "rdp_file");
  const full = `full address:s:${t.hostPort}`;
  const user = `username:s:${input.domain === null ? "" : `${input.domain}\\`}${input.username}`;
  const picked = shuffle(c, RDP_OPTIONS)
    .slice(0, c.int(0, 5))
    .map(([name, values]) => `${name}:i:${c.pick(values)}`);
  const options: string[][] = shuffle(c, [...RDP_ALWAYS_OFF, ...picked]).map((l) => [l]);
  if (chance(c, 1)) {
    const [w, h] = c.pick(RESOLUTIONS);
    options.splice(c.int(0, options.length), 0, [`desktopwidth:i:${w}`, `desktopheight:i:${h}`]);
  }
  const head = chance(c, 3) ? [full, user] : [user, full];
  const rest = options.flat();
  if (chance(c, 1)) return [head[0] ?? full, ...rest, head[1] ?? user];
  return [...head, ...rest];
}

// ---------------------------------------------------------------- credentials_note

const SHORT_HEADINGS: readonly string[] = [
  "servers", "access", "logins", "creds", "accounts", "misc", "do not share", "temp access",
  "lab access", "old logins", "notes", "admin stuff", "keep safe", "infra", "work", "passwords",
];

const KIND_WORDS: Record<BreadcrumbTargetKind, readonly string[]> = {
  ssh: ["ssh", "SSH", "shell"],
  rdp: ["RDP", "rdp", "remote desktop"],
  smb: ["share", "SMB", "file share"],
  http_login: ["web", "portal", "admin page", "web login"],
  planted_credential: [""],
  file_watch: [""],
};

/** Where the target is, as its client takes it; `portShown` says whether the port is in it. */
function whereOf(c: Chooser, input: RenderInput, t: Target, withUser: boolean): { where: string; portShown: boolean } {
  const u = input.username;
  switch (input.targetKind) {
    case "ssh": {
      const forms: { where: string; portShown: boolean }[] = [
        { where: t.bare, portShown: t.defaultPort },
        { where: t.defaultPort ? t.bare : t.hostPort, portShown: true },
      ];
      if (withUser) forms.push({ where: `ssh ${u}@${t.bare}${t.defaultPort ? "" : ` -p ${t.port}`}`, portShown: true });
      return c.pick(forms);
    }
    case "rdp":
      return { where: t.hostPort, portShown: true };
    case "smb": {
      const share = input.targetShare;
      const unc = `\\\\${t.bare}${share === null ? "" : `\\${share}`}`;
      if (input.platform === "windows") return { where: unc, portShown: t.defaultPort };
      return c.pick([
        { where: `//${t.bare}${share === null ? "" : `/${share}`}`, portShown: t.defaultPort },
        { where: `smb://${t.hostPort}${share === null ? "" : `/${share}`}`, portShown: true },
        { where: unc, portShown: t.defaultPort },
      ]);
    }
    case "http_login":
      return { where: `http://${t.hostPort}/`, portShown: true };
    default:
      return { where: t.bare, portShown: t.defaultPort };
  }
}

function credentialsNote(input: RenderInput, t: Target): string[] {
  const c = chooser(input.seed, "credentials_note");
  const u = input.username;
  const p = input.password;
  const kw = c.pick(KIND_WORDS[targetKindOf(input)]);
  const heading = c.pick([
    t.label,
    `${kw} ${t.label}`,
    `${t.label} (${kw})`,
    `== ${t.label} ==`,
    `[${t.label}]`,
    `# ${t.label}`,
    c.pick(SHORT_HEADINGS),
    c.pick(SHORT_HEADINGS),
    `${c.pick(SHORT_HEADINGS)}:`,
  ]);
  const note = c.pick<(() => string) | null>([
    null,
    null,
    () => `ticket ${ticketRef(c)}`,
    () => `rotated ${dateRef(c)}`,
    () => `reset for ${u} on ${dateRef(c)}`,
    () => `ask before using ${t.label}`,
    () => `${u} is shared`,
    () => "temp, remove",
    () => "old",
    () => `see ${ticketRef(c)}`,
    () => `from ${c.pick(FIRST_NAMES)}, ${dateRef(c)}`,
    () => `expires ${dateRef(c)}`,
  ]);
  const portLine = (key: string) => `${key} ${t.port}`;
  const lines: string[] = [heading];
  if (chance(c, 2)) lines.push("");
  const layout = c.int(1, 3);
  if (layout === 1) {
    const { where, portShown } = whereOf(c, input, t, false);
    const keys = [
      c.pick(["host:", "server:", "Host:", "Server:", "address:", "box:"]),
      c.pick(["port:", "Port:", "port"]),
      c.pick(["user:", "login:", "username:", "User:", "Login:", "u:", "account:"]),
      c.pick(["pass:", "pw:", "password:", "Password:", "pwd:", "p:", "pass ="]),
    ] as const;
    const width = chance(c, 2) ? Math.max(...keys.map((k) => k.length)) : 0;
    const k = (s: string) => s.padEnd(width, " ");
    lines.push(`${k(keys[0])} ${where}`);
    if (!portShown) lines.push(`${k(keys[1])} ${t.port}`);
    lines.push(`${k(keys[2])} ${u}`, `${k(keys[3])} ${p}`);
  } else if (layout === 2) {
    const { where, portShown } = whereOf(c, input, t, true);
    lines.push(where);
    if (!portShown) lines.push(portLine(c.pick(["port", "port:", "Port"])));
    const sep = c.pick([" / ", "  ", " | ", " -- ", "   "]);
    lines.push(`${u}${sep}${p}`);
  } else {
    const { where, portShown } = whereOf(c, input, t, false);
    lines.push(`${c.pick(["connect to", "log in to", "on", "via", "use"])} ${where}`);
    if (!portShown) lines.push(portLine(c.pick(["port", "port:"])));
    lines.push(`${c.pick(["user", "login", "as"])} ${u}`, `${c.pick(["password", "pass", "pw"])} ${p}`);
  }
  if (note !== null) {
    if (chance(c, 2)) lines.push("");
    lines.push(note());
  }
  return lines;
}

// ---------------------------------------------------------------- script

const REMOTE_READS: readonly string[] = [
  "df -h", "uptime", "ls -la /srv/backup", "du -sh /var/backups", "tail -n 50 /var/log/syslog", "ls -lt /data/exports",
  "free -m", "df -h /data", "ls -la /var/backups", "uname -a", "who", "last -n 10",
];

/** A bash word: as it is when bash would leave it so, else single-quoted (no value holds a quote). */
const shellWord = (s: string): string => (/^[A-Za-z0-9@%+=:,./_-]+$/.test(s) ? s : `'${s}'`);

const PASSWORD_VARS: Record<"ssh" | "rdp" | "smb", readonly string[]> = {
  ssh: ["PW", "PASS", "PASSWD", "SSHPASS", "SSH_PW"],
  rdp: ["PW", "PASS", "PASSWD", "RDP_PW", "RDPPASS"],
  smb: ["PW", "PASS", "PASSWD", "SMB_PW", "SMBPASS"],
};
const HOST_VARS: readonly string[] = ["HOST", "SRV", "TARGET", "BOX", "SERVER"];

function bashScript(input: RenderInput, t: Target): string[] {
  const c = chooser(input.seed, "script");
  const u = input.username;
  const p = input.password;
  const client = input.targetKind === "ssh" || input.targetKind === "rdp" || input.targetKind === "smb" ? input.targetKind : null;
  if (client === null) throw new Error("a script points at ssh, rdp or smb");
  const lines: string[] = [c.pick(["#!/bin/bash", "#!/usr/bin/env bash"])];
  const comment = c.pick<(() => string) | null>([
    null,
    () => `# check ${t.label} before the nightly sync`,
    () => `# ${u} on ${t.label}, ${ticketRef(c)}`,
    () => `# quick look at ${t.label}`,
    () => `# ${t.label} - ${ticketRef(c)}`,
    () => `# run by hand, ${dateRef(c)}`,
    () => "# temp",
    () => "# check only",
    () => "# by hand",
    () => `# copy check for ${t.label}`,
  ]);
  if (comment !== null) lines.push(comment());
  const set = c.pick([null, "set -e", "set -u", "set -eu"]);
  if (set !== null) lines.push(set);
  const vars = chance(c, 1);
  const pwVar = c.pick(PASSWORD_VARS[client]);
  const hostVar = c.pick(HOST_VARS);
  const pwArg = vars ? `"$${pwVar}"` : `'${p}'`;
  const hostArg = vars ? `"$${hostVar}"` : shellWord(t.bare);
  if (vars) {
    const assigns = [`${hostVar}=${shellWord(t.bare)}`, `${pwVar}='${p}'`];
    lines.push(...(chance(c, 2) ? assigns : assigns.reverse()));
  }
  switch (client) {
    case "ssh": {
      const joined = chance(c, 1);
      const opt = (o: string) => (joined ? `-o${o}` : `-o ${o}`);
      const options = ["StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null"];
      if (chance(c, 1)) options.push("LogLevel=ERROR");
      if (chance(c, 1)) options.push(`ConnectTimeout=${c.pick([5, 10, 15, 20, 30])}`);
      const args = shuffle(c, options).map(opt);
      if (!t.defaultPort || chance(c, 2)) args.splice(c.int(0, args.length), 0, `-p ${t.port}`);
      const who = c.pick([`${shellWord(u)}@${hostArg}`, `${shellWord(u)}@${hostArg}`, `-l ${shellWord(u)} ${hostArg}`]);
      const remote = c.pick(REMOTE_READS);
      const pipe = c.pick(["", "", " | head -n 40", " | tail -n 20"]);
      lines.push(`sshpass -p ${pwArg} ssh ${args.join(" ")} ${who} '${remote}'${pipe}`);
      break;
    }
    case "rdp": {
      const v = `/v:${shellWord(t.hostPort)}`;
      const pw = vars ? `/p:"$${pwVar}"` : `/p:'${p}'`;
      const account = [`/u:${shellWord(u)}`];
      if (input.domain !== null) account.push(`/d:${shellWord(input.domain)}`);
      // FreeRDP shares the clipboard unless told not to; it shares no drive, card or device unless asked.
      const flags = shuffle(c, chance(c, 2) ? ["/cert:ignore", "+auth-only", "-clipboard"] : ["/cert:ignore", "-clipboard"]);
      lines.push(`xfreerdp ${v} ${account.join(" ")} ${pw} ${flags.join(" ")}`);
      break;
    }
    case "smb": {
      const port = t.defaultPort ? "" : ` -p ${t.port}`;
      const w = input.domain === null ? "" : ` -W ${shellWord(input.domain)}`;
      const cred = vars ? `"${u}%$${pwVar}"` : `'${u}%${p}'`;
      const share = shellWord(input.targetShare ?? "");
      lines.push(
        c.pick([
          `smbclient //${hostArg}/${share}${port} -U ${cred}${w} -c 'ls'`,
          `smbclient //${hostArg}/${share}${port} -U ${cred}${w} -c 'dir'`,
        ]),
      );
      break;
    }
  }
  return lines;
}

function powershellScript(input: RenderInput, t: Target): string[] {
  const c = chooser(input.seed, "script");
  const u = input.username;
  const p = input.password;
  const account = `${input.domain === null ? "" : `${input.domain}\\`}${u}`;
  const lines: string[] = [];
  const comment = c.pick<(() => string) | null>([
    null,
    () => `# ${t.label} access for ${u}`,
    () => `# ${u} on ${t.label}, ${ticketRef(c)}`,
    () => `# run by hand, ${dateRef(c)}`,
    () => `# ${t.label} - ${ticketRef(c)}`,
    () => "# temp",
    () => "# by hand",
    () => `# monthly check of ${t.label}`,
  ]);
  if (comment !== null) lines.push(comment());
  switch (input.targetKind) {
    case "smb": {
      const unc = `\\\\${t.bare}\\${input.targetShare ?? ""}`;
      // Quoted when its first character would be read (#, @, a digit) and sometimes otherwise.
      const pw = /^[A-Za-z]/.test(p) && !chance(c, 1) ? p : `'${p}'`;
      const user = `/user:${account}`;
      lines.push(`net use ${unc} ${chance(c, 2) ? `${user} ${pw}` : `${pw} ${user}`}`);
      const list = c.pick([null, `Get-ChildItem ${unc}`, `dir ${unc}`, `Get-ChildItem ${unc} | Select-Object -First 20`]);
      if (list !== null) lines.push(list);
      break;
    }
    case "rdp": {
      const lead = c.pick(["# once: ", "# saved with: ", "# first time: ", "# "]);
      lines.push(`${lead}cmdkey /generic:TERMSRV/${t.bare} /user:${account} /pass:${p}`);
      lines.push(`mstsc /v:${t.hostPort}${chance(c, 1) ? " /f" : ""}`);
      break;
    }
    case "ssh": {
      lines.push(
        c.pick([`# ${u} / ${p}`, `# pw ${p}`, `# password ${p}`, `# ${u}  ${p}`, `# login ${u} pass ${p}`]),
      );
      const port = t.defaultPort && chance(c, 2) ? "" : `-p ${t.port} `;
      const remote = c.pick(["", "", ` '${c.pick(REMOTE_READS)}'`]);
      lines.push(`ssh ${port}${u}@${t.bare}${remote}`);
      break;
    }
    default:
      throw new Error("a script points at ssh, rdp or smb");
  }
  return lines;
}

// ---------------------------------------------------------------- render

/**
 * The file a breadcrumb plants: the same bytes for the same input, at most
 * BREADCRUMB_MAX_BYTES of UTF-8 (ASCII in fact). Throws on an input
 * checkRenderInput refuses.
 */
export function renderBreadcrumb(input: RenderInput): string {
  const refused = checkRenderInput(input);
  if (refused !== null) throw new Error(`breadcrumb not rendered: ${refused}`);
  const t = targetOf(input);
  let lines: string[];
  let eol = input.platform === "windows" ? "\r\n" : "\n";
  switch (input.kind) {
    case "ssh_config":
      lines = sshConfig(input, t);
      break;
    case "rdp_file":
      lines = rdpFile(input, t);
      eol = "\r\n";
      break;
    case "credentials_note":
      lines = credentialsNote(input, t);
      break;
    case "script":
      lines = input.platform === "windows" ? powershellScript(input, t) : bashScript(input, t);
      break;
    case "aws_profile":
    case "azure_profile":
      // Unreachable: checkRenderInput refuses a kind that points at no sensor.
      throw new Error("breadcrumb not rendered: a cloud kind is not rendered here");
  }
  const text = lines.map((l) => l + eol).join("");
  if (Buffer.byteLength(text, "utf8") > BREADCRUMB_MAX_BYTES) throw new Error("breadcrumb over its size limit");
  return text;
}
