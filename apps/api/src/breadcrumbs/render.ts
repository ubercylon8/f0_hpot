/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import {
  BREADCRUMB_TARGET_KINDS,
  breadcrumbKindSchema,
  breadcrumbUsernameSchema,
  hostPlatformSchema,
  smbShareNameSchema,
  type BreadcrumbKind,
  type HostPlatform,
  type SensorKind,
} from "@f0/deception-shared";
import { chooser, FIRST_NAMES, PASSWORD_SYMBOLS, ROLE_WORDS, type Chooser } from "./wording.js";

/**
 * What a breadcrumb file says. Deterministic: the same input renders the same
 * bytes every time (the agent compares bytes; see wording.ts on why the
 * templates are frozen). Every choice of wording comes from the seed.
 *
 * The variety rule: every line longer than 16 characters holds at least one
 * value of this breadcrumb (its user name, password, alias, host, or a
 * seeded number of five digits), except the lines a format requires
 * verbatim (an `.rdp` file's `name:i:number` options, a shebang,
 * `Set-StrictMode -Version Latest`). So two breadcrumbs share no longer line,
 * and nothing in this file is a fixed phrase that marks a breadcrumb.
 *
 * Line endings and encoding: ASCII only (so UTF-8 and every legacy code page
 * give the same bytes). An `.rdp` file has CRLF on every platform, as mstsc
 * writes it. Every other kind has CRLF on Windows (what Notepad, PowerShell
 * and OpenSSH for Windows write; OpenSSH's config reader drops the CR) and
 * LF elsewhere (bash refuses a CR). Every file ends with a line ending.
 *
 * What runs: an ssh_config sets nothing that runs a command. A script, if
 * run, only connects to the target with the credential, read-only: bash
 * lists or reads something over ssh with host keys sent to /dev/null, lists a
 * share with smbclient, or authenticates with xfreerdp and stops; PowerShell
 * opens a session to the share and lists it, starts mstsc, or starts ssh. No
 * script deletes, downloads, stores a credential or writes a file.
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
/** The generated alphabet (wording.ts, PASSWORD_SYMBOLS), first character a letter: safe unquoted in every template. */
const PASSWORD = new RegExp(`^[A-Za-z][A-Za-z0-9${PASSWORD_SYMBOLS.replace(/[-\\^\]]/g, "\\$&")}]{11,127}$`);
const HOST_NAME = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const HOST_IPV6 = /^\[[0-9A-Fa-f:.]{2,45}\]$/;
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const DOMAIN = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$/;

const DEFAULT_PORT: Record<SensorKind, number> = {
  ssh: 22,
  rdp: 3389,
  smb: 445,
  http_login: 80,
  planted_credential: 0,
  file_watch: 0,
};

/**
 * Why `input` cannot be rendered, or null when it can. Every value is
 * written into a file a root agent plants and someone may run, so each is
 * held to a shape that needs no quoting: the caller refuses the plant with
 * this reason rather than render.
 */
export function checkRenderInput(input: RenderInput): string | null {
  if (!breadcrumbKindSchema.safeParse(input.kind).success) return "unknown breadcrumb kind";
  if (!hostPlatformSchema.safeParse(input.platform).success) return "unknown platform";
  if (!SEED.test(input.seed)) return "the seed is not 32 lower-case hex characters";
  if (!breadcrumbUsernameSchema.safeParse(input.username).success) return "the user name is not a plain account name";
  if (input.domain !== null && !DOMAIN.test(input.domain)) return "the domain is not a plain domain name";
  if (!PASSWORD.test(input.password)) return "the password is not one the generator makes";
  if (input.targetHost.length > 253 || !(HOST_NAME.test(input.targetHost) || HOST_IPV6.test(input.targetHost))) {
    return "the target host is not a host name or an address";
  }
  if (!Number.isInteger(input.targetPort) || input.targetPort < 1 || input.targetPort > 65535) {
    return "the target port is not 1 to 65535";
  }
  if (!BREADCRUMB_TARGET_KINDS[input.kind].includes(input.targetKind)) return "this kind cannot point at that sensor";
  if (input.targetShare !== null && !smbShareNameSchema.safeParse(input.targetShare).success) {
    return "the share is not a plain share name";
  }
  if (input.kind === "script" && input.targetKind === "smb") {
    if (input.targetShare === null) return "a script for a share needs the share's name";
    if (HOST_IPV6.test(input.targetHost)) return "a script cannot name a share by an IPv6 address";
  }
  return null;
}

/** The target host in the forms the clients take. */
interface Target {
  /** As given: a name, an IPv4 address or a bracketed IPv6 address (mstsc, xfreerdp, URLs). */
  host: string;
  /** Without brackets (OpenSSH, sshpass, smbclient). */
  bare: string;
  /** The first label of a name; the whole of an address. */
  label: string;
  isAddress: boolean;
  port: number;
  defaultPort: boolean;
}

function targetOf(input: RenderInput): Target {
  const v6 = HOST_IPV6.test(input.targetHost);
  const bare = v6 ? input.targetHost.slice(1, -1) : input.targetHost;
  const isAddress = v6 || IPV4.test(bare);
  return {
    host: input.targetHost,
    bare,
    label: isAddress ? bare : (bare.split(".")[0] ?? bare),
    isAddress,
    port: input.targetPort,
    defaultPort: input.targetPort === DEFAULT_PORT[input.targetKind],
  };
}

/** A five-digit number such as a ticket, from the seed. */
const ticket = (c: Chooser): string => String(c.int(10000, 99999));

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

// ---------------------------------------------------------------- ssh_config

const SSH_OPTIONS: readonly string[] = [
  "Compression yes",
  "ForwardAgent no",
  "ForwardX11 no",
  "TCPKeepAlive yes",
  "LogLevel ERROR",
  "CheckHostIP no",
];

function sshConfig(input: RenderInput, t: Target): string[] {
  const c = chooser(input.seed, "ssh_config");
  const u = input.username;
  const p = input.password;
  const tk = ticket(c);
  const role = c.pick(ROLE_WORDS);
  const alias = t.isAddress
    ? role
    : c.pick([t.label, t.label, role, `${role}-${t.label}`]);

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
  const notes: readonly string[] = [
    `# ${t.bare} - ticket ${tk}`,
    `# old entry for ${t.bare}, keep for now`,
    `# added ${tk} for ${u}`,
    `# ${u} is the shared login`,
    `# ${t.label} moved, see ${tk}`,
    `# INC${tk}`,
    `# from ${c.pick(FIRST_NAMES)}, ${tk}`,
    `# ${t.label} until the move`,
    "# keep",
    "# temp",
    "# old",
    "# do not remove",
    "# legacy",
    `# ${t.label} (${tk})`,
  ];
  const noteCount = c.int(0, 2);
  const comments = shuffle(c, notes).slice(0, noteCount);
  comments.splice(c.int(0, comments.length), 0, passwordLine);

  const indent = c.pick(["    ", "  ", "\t", "    ", ""]);
  const hostNameKey = c.pick(["HostName", "HostName", "Hostname"]);
  const body: string[] = [`${hostNameKey} ${t.bare}`, `User ${u}`];
  if (!t.defaultPort) body.push(`Port ${t.port}`);
  const ordered = chance(c, 3) ? body : shuffle(c, body);
  const options = shuffle(c, SSH_OPTIONS).slice(0, c.int(0, 2));

  const lines = [...comments];
  if (chance(c, 2)) lines.push("");
  lines.push(`Host ${alias}`);
  for (const l of [...ordered, ...options]) lines.push(indent + l);
  return lines;
}

// ---------------------------------------------------------------- rdp_file

/** mstsc's option lines, in the order mstsc saves them; values to draw from. */
const MSTSC_OPTIONS: readonly (readonly [string, readonly number[]])[] = [
  ["screen mode id", [1, 2, 2]],
  ["use multimon", [0, 0, 1]],
  ["desktopwidth", [1280, 1366, 1440, 1600, 1680, 1920, 2560]],
  ["desktopheight", [720, 768, 900, 1024, 1050, 1080, 1200, 1440]],
  ["session bpp", [16, 24, 32, 32]],
  ["compression", [1]],
  ["keyboardhook", [0, 1, 2, 2]],
  ["audiocapturemode", [0, 0, 1]],
  ["videoplaybackmode", [1]],
  ["connection type", [2, 6, 7, 7]],
  ["networkautodetect", [0, 1, 1]],
  ["bandwidthautodetect", [1]],
  ["displayconnectionbar", [1]],
  ["enableworkspacereconnect", [0]],
  ["disable wallpaper", [0, 1]],
  ["allow font smoothing", [0, 1]],
  ["allow desktop composition", [0, 1]],
  ["disable full window drag", [0, 1, 1]],
  ["disable menu anims", [0, 1, 1]],
  ["disable themes", [0]],
  ["disable cursor setting", [0]],
  ["bitmapcachepersistenable", [1]],
  // full address goes here
  ["audiomode", [0, 0, 2]],
  ["redirectprinters", [0, 1, 1]],
  ["redirectcomports", [0]],
  ["redirectsmartcards", [0, 1, 1]],
  ["redirectclipboard", [0, 1, 1, 1]],
  ["redirectposdevices", [0]],
  ["autoreconnection enabled", [1]],
  ["authentication level", [0, 2, 2]],
  ["prompt for credentials", [0, 0, 1]],
  ["negotiate security layer", [1]],
  ["remoteapplicationmode", [0]],
  ["gatewayusagemethod", [0, 4, 4]],
  ["gatewaycredentialssource", [0, 4, 4]],
  ["gatewayprofileusagemethod", [0, 0, 1]],
  ["promptcredentialonce", [0, 1]],
  ["use redirection server name", [0]],
  ["rdgiskdcproxy", [0]],
];
const FULL_ADDRESS_AFTER = "bitmapcachepersistenable";

/** Lines a hand-made or portal-made file carries. */
const SHORT_OPTIONS: readonly (readonly [string, readonly number[]])[] = [
  ["prompt for credentials", [0, 1]],
  ["administrative session", [0, 1]],
  ["screen mode id", [1, 2]],
  ["use multimon", [0, 1]],
  ["authentication level", [0, 2]],
  ["redirectclipboard", [0, 1]],
  ["audiomode", [0, 2]],
  ["smart sizing", [0, 1]],
  ["autoreconnection enabled", [1]],
];

function rdpFile(input: RenderInput, t: Target): string[] {
  const c = chooser(input.seed, "rdp_file");
  const full = `full address:s:${t.host}${t.defaultPort ? "" : `:${t.port}`}`;
  const user = `username:s:${input.domain === null ? "" : `${input.domain}\\`}${input.username}`;
  const option = ([name, values]: readonly [string, readonly number[]]): string => `${name}:i:${c.pick(values)}`;
  if (chance(c, 2)) {
    // As mstsc saves it: its order, most of its lines.
    const lines: string[] = [];
    for (const entry of MSTSC_OPTIONS) {
      if (c.int(1, 5) > 1) lines.push(option(entry));
      if (entry[0] === FULL_ADDRESS_AFTER) lines.push(full);
    }
    if (chance(c, 1)) lines.push("kdcproxyname:s:");
    lines.push(user);
    return lines;
  }
  // Written by hand or by a portal: the address first, a few options in any order.
  const options = shuffle(c, SHORT_OPTIONS).slice(0, c.int(2, 6)).map(option);
  const rest = [user, ...options];
  const head = shuffle(c, rest.slice(0, 2));
  return [full, ...head, ...rest.slice(2)];
}

// ---------------------------------------------------------------- credentials_note

const SHORT_HEADINGS: readonly string[] = [
  "servers", "access", "logins", "creds", "accounts", "misc", "do not share", "temp access",
  "lab access", "old logins", "notes", "admin stuff", "keep safe", "infra", "work", "passwords",
];

const KIND_WORDS: Record<SensorKind, readonly string[]> = {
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
        { where: t.defaultPort ? t.bare : `${t.bare}:${t.port}`, portShown: true },
      ];
      if (withUser) forms.push({ where: `ssh ${u}@${t.bare}${t.defaultPort ? "" : ` -p ${t.port}`}`, portShown: true });
      return c.pick(forms);
    }
    case "rdp":
      return { where: `${t.host}${t.defaultPort ? "" : `:${t.port}`}`, portShown: true };
    case "smb": {
      const share = input.targetShare;
      const unc = `\\\\${t.bare}${share === null ? "" : `\\${share}`}`;
      if (input.platform === "windows") return { where: unc, portShown: t.defaultPort };
      return c.pick([
        { where: `//${t.bare}${share === null ? "" : `/${share}`}`, portShown: t.defaultPort },
        { where: `smb://${t.host}${t.defaultPort ? "" : `:${t.port}`}${share === null ? "" : `/${share}`}`, portShown: true },
        { where: unc, portShown: t.defaultPort },
      ]);
    }
    case "http_login":
      return { where: `http://${t.host}${t.defaultPort ? "" : `:${t.port}`}/`, portShown: true };
    default:
      return { where: t.bare, portShown: t.defaultPort };
  }
}

function credentialsNote(input: RenderInput, t: Target): string[] {
  const c = chooser(input.seed, "credentials_note");
  const u = input.username;
  const p = input.password;
  const tk = ticket(c);
  const kw = c.pick(KIND_WORDS[input.targetKind]);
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
  const note = c.pick([
    null,
    null,
    `ticket ${tk}`,
    `rotated, see ${tk}`,
    `reset for ${u} in ${tk}`,
    `ask before using ${t.label}`,
    `${u} is shared`,
    "temp, remove",
    "old",
    `INC${tk}`,
    `from ${c.pick(FIRST_NAMES)} (${tk})`,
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
    lines.push(note);
  }
  return lines;
}

// ---------------------------------------------------------------- script

const REMOTE_READS: readonly string[] = [
  "df -h", "uptime", "ls -la /srv/backup", "du -sh /var/backups", "tail -n 50 /var/log/syslog", "ls -lt /data/exports",
  "free -m", "df -h /data", "ls -la /var/backups", "uname -a", "who", "last -n 10",
];

function bashScript(input: RenderInput, t: Target): string[] {
  const c = chooser(input.seed, "script");
  const u = input.username;
  const p = input.password;
  const tk = ticket(c);
  const lines: string[] = [c.pick(["#!/bin/bash", "#!/usr/bin/env bash"])];
  const comment = c.pick([
    null,
    `# check ${t.label} before the nightly sync`,
    `# ${u} on ${t.label}, ticket ${tk}`,
    `# quick look at ${t.label}`,
    `# ${t.label} - ${tk}`,
    `# run by hand (${tk})`,
    "# temp",
    "# check only",
    "# by hand",
    `# copy check for ${t.label}`,
  ]);
  if (comment !== null) lines.push(comment);
  const set = c.pick([null, "set -e", "set -u", "set -eu"]);
  if (set !== null) lines.push(set);
  const vars = chance(c, 1);
  const pwVar = c.pick(["PW", "PASS", "SSHPW", "PASSWD"]);
  const hostVar = c.pick(["HOST", "SRV", "TARGET", "BOX"]);
  const pwArg = vars ? `"$${pwVar}"` : `'${p}'`;
  const hostArg = vars ? `"$${hostVar}"` : t.bare;
  if (vars) lines.push(`${hostVar}=${t.bare}`, `${pwVar}='${p}'`);
  switch (input.targetKind) {
    case "ssh": {
      const opts = c.pick([
        "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null",
        "-o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no",
        "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR",
        "-o ConnectTimeout=10 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null",
      ]);
      const port = t.defaultPort && chance(c, 2) ? "" : ` -p ${t.port}`;
      const who = c.pick([`${u}@${hostArg}`, `${u}@${hostArg}`, `-l ${u} ${hostArg}`]);
      const remote = c.pick(REMOTE_READS);
      const pipe = c.pick(["", "", " | head -n 40", " | tail -n 20"]);
      lines.push(`sshpass -p ${pwArg} ssh ${opts}${port} ${who} '${remote}'${pipe}`);
      break;
    }
    case "rdp": {
      const v = `/v:${t.host}${t.defaultPort ? "" : `:${t.port}`}`;
      const d = input.domain === null ? "" : ` /d:${input.domain}`;
      const pw = vars ? `/p:"$${pwVar}"` : `/p:'${p}'`;
      const tail = c.pick([" /cert:ignore +auth-only", " /cert:ignore", " +auth-only /cert:ignore"]);
      lines.push(`xfreerdp ${v} /u:${u}${d} ${pw}${tail}`);
      break;
    }
    case "smb": {
      const port = t.defaultPort ? "" : ` -p ${t.port}`;
      const w = input.domain === null ? "" : ` -W ${input.domain}`;
      const cred = vars ? `"${u}%$${pwVar}"` : `'${u}%${p}'`;
      const share = input.targetShare ?? "";
      lines.push(
        c.pick([
          `smbclient //${hostArg}/${share}${port} -U ${cred}${w} -c 'ls'`,
          `smbclient //${hostArg}/${share}${port} -U ${cred}${w} -c 'dir'`,
          `smbclient -L //${hostArg}${port} -U ${cred}${w}`,
        ]),
      );
      break;
    }
    default:
      throw new Error("a script points at ssh, rdp or smb");
  }
  return lines;
}

function powershellScript(input: RenderInput, t: Target): string[] {
  const c = chooser(input.seed, "script");
  const u = input.username;
  const p = input.password;
  const tk = ticket(c);
  const account = `${input.domain === null ? "" : `${input.domain}\\`}${u}`;
  const lines: string[] = [];
  if (chance(c, 2)) lines.push("Set-StrictMode -Version Latest");
  const comment = c.pick([
    null,
    `# ${t.label} access for ${u}`,
    `# ${u} on ${t.label}, ticket ${tk}`,
    `# run by hand (${tk})`,
    `# ${t.label} - ${tk}`,
    "# temp",
    "# by hand",
    `# monthly check of ${t.label}`,
  ]);
  if (comment !== null) lines.push(comment);
  switch (input.targetKind) {
    case "smb": {
      const unc = `\\\\${t.bare}\\${input.targetShare ?? ""}`;
      const port = t.defaultPort ? "" : ` /TCPPORT:${t.port}`;
      lines.push(`net use ${unc}${port} /user:${account} ${p}`);
      const list = c.pick([null, `Get-ChildItem ${unc}`, `dir ${unc}`, `Get-ChildItem ${unc} | Select-Object -First 20`]);
      if (list !== null) lines.push(list);
      break;
    }
    case "rdp": {
      const lead = c.pick(["# once: ", "# saved with: ", "# first time: ", "# "]);
      lines.push(`${lead}cmdkey /generic:TERMSRV/${t.host} /user:${account} /pass:${p}`);
      lines.push(`mstsc /v:${t.host}${t.defaultPort ? "" : `:${t.port}`}`);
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
  }
  const text = lines.map((l) => l + eol).join("");
  if (Buffer.byteLength(text, "utf8") > BREADCRUMB_MAX_BYTES) throw new Error("breadcrumb over its size limit");
  return text;
}
