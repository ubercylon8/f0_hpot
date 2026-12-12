/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHmac, randomBytes, randomInt } from "node:crypto";
import type { HostPlatform } from "@f0/deception-shared";

/**
 * The values a breadcrumb is made of, and the seeded choices its wording is
 * made with.
 *
 * - The seed (16 random bytes, stored with the row) decides every choice of
 *   wording and the user name, through `chooser`: the same seed gives the
 *   same choices on every call, on every machine. The agent compares a
 *   planted file's bytes with what it is asked to write, so a re-render must
 *   be byte-identical: these lists and the templates in render.ts are frozen
 *   once a breadcrumb has been planted with them. Reordering, adding to or
 *   removing from a list changes the content of breadcrumbs already planted
 *   (render.test.ts pins digests so that a change cannot pass unnoticed).
 * - The password never comes from the seed: `generatePassword` draws from
 *   `crypto.randomInt` alone, and each style carries at least 64 bits
 *   (PASSWORD_STYLES, computed by passwordStyleBits, held to that in a test).
 *
 * Every list is ordinary English words and common first and last names; none
 * names this product or a real organisation, host or domain.
 */

const SEED = /^[0-9a-f]{32}$/;

export interface Chooser {
  /** One element of `list`, uniformly. Throws on an empty list. */
  pick<T>(list: readonly T[]): T;
  /** An integer from `min` to `max`, both included, uniformly. */
  int(min: number, max: number): number;
}

/**
 * Seeded choices: a stream of HMAC-SHA256(seed, `${purpose}/${counter}`)
 * blocks read four bytes at a time, each draw rejection-sampled so that every
 * outcome is equally likely. Two purposes give independent streams, so a
 * template that draws one more value for one section leaves the others as
 * they were.
 */
export function chooser(seed: string, purpose: string): Chooser {
  if (!SEED.test(seed)) throw new Error("a breadcrumb's seed is 32 lower-case hex characters");
  const key = Buffer.from(seed, "hex");
  let counter = 0;
  let block = Buffer.alloc(0);
  let offset = 0;
  const u32 = (): number => {
    if (offset + 4 > block.length) {
      block = createHmac("sha256", key).update(`${purpose}/${counter}`).digest();
      counter++;
      offset = 0;
    }
    const v = block.readUInt32BE(offset);
    offset += 4;
    return v;
  };
  const below = (n: number): number => {
    if (!Number.isInteger(n) || n < 1 || n > 0x1_0000_0000) throw new Error("a choice among 1 to 2^32 outcomes");
    const limit = Math.floor(0x1_0000_0000 / n) * n;
    for (;;) {
      const v = u32();
      if (v < limit) return v % n;
    }
  };
  return {
    pick<T>(list: readonly T[]): T {
      if (list.length === 0) throw new Error("a choice from an empty list");
      return list[below(list.length)] as T;
    },
    int(min: number, max: number): number {
      if (!Number.isInteger(min) || !Number.isInteger(max) || max < min) throw new Error("an integer range min..max");
      return min + below(max - min + 1);
    },
  };
}

/** A fresh seed: 16 random bytes, hex. */
export function newSeed(): string {
  return randomBytes(16).toString("hex");
}

// ---------------------------------------------------------------- passwords

/**
 * Characters a generated password may hold. Excluded, and why (each would be
 * altered, or need escaping that the templates do not apply, by one of the
 * consumers: bash, PowerShell, an `.rdp` file, OpenSSH, cmdkey, net use,
 * smbclient):
 * - space, tab: split words in every shell and in `net use`;
 * - `'` `"` `` ` `` `\` `$`: quoting, escaping and expansion in bash and
 *   PowerShell (`\` is also the DOMAIN\user separator);
 * - `:`: the field separator of an `.rdp` line and of `/pass:` style switches;
 * - `;` `&` `|` `<` `>` `(` `)` `{` `}`: command separators, redirection and
 *   script blocks in bash and PowerShell;
 * - `*` `[` `]` `~`: globbing and tilde expansion in bash (`*` alone is
 *   "prompt for the password" to `net use`);
 * - `,`: the array operator of PowerShell's argument mode;
 * - `/`: a switch to `net use` and cmdkey when it leads a token;
 * - `.` and every non-ASCII character: kept out so that a password is one
 *   UTF-16 code unit per byte and nothing a keyboard layout or a client's
 *   encoding could change reaches the NTLM hash.
 * What remains: letters, digits and `! # % + = ? @ ^ _ -`. In addition the
 * first character is always a letter: a token that starts with `#` is a
 * comment in bash and PowerShell, `@` splats in PowerShell, `-` and `+` read
 * as options or numbers, and a token that starts with a digit can be a
 * numeric literal to PowerShell (`0x1F`, `1kb`), which it would rewrite.
 */
export const PASSWORD_SYMBOLS = "!#%+=?@^_-";
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS = "0123456789";
const LETTERS = LOWER + UPPER;
const ALNUM = LETTERS + DIGITS;

/** Strings no generated value may contain (case ignored); a draw that does is drawn again. */
export const FORBIDDEN_WORDS = /f0|hpot|deception|canary|honeypot|decoy|breadcrumb/i;

/**
 * A password style: for each length it can have, the set each position
 * draws from, and character classes of which at least one character must
 * appear. A draw picks the length, then each position uniformly from its set,
 * and is drawn again when a class is missing or FORBIDDEN_WORDS matches, so
 * every accepted string of a length is equally likely.
 */
export interface PasswordStyle {
  name: string;
  /** What it looks like, for the reader of the code. */
  looksLike: string;
  lengths: readonly number[];
  position(length: number, index: number): string;
  required: readonly string[];
}

export const PASSWORD_STYLES: readonly PasswordStyle[] = [
  {
    name: "alnum",
    looksLike: "pwgen -s, or a password manager with symbols off: 16 to 20 letters and digits",
    lengths: [16, 18, 20],
    position: (_length, i) => (i === 0 ? LETTERS : ALNUM),
    required: [LOWER, UPPER, DIGITS],
  },
  {
    name: "symbols",
    looksLike: "a password manager's default with symbols: 16 to 24 characters",
    lengths: [16, 18, 20, 22, 24],
    position: (_length, i) => (i === 0 ? LETTERS : ALNUM + PASSWORD_SYMBOLS),
    required: [LOWER, UPPER, DIGITS, PASSWORD_SYMBOLS],
  },
  {
    name: "grouped",
    looksLike: "three groups of six joined by hyphens, as browsers and phones suggest",
    lengths: [20],
    position: (_length, i) => (i === 6 || i === 13 ? "-" : i === 0 ? LOWER : LOWER + DIGITS),
    required: [DIGITS],
  },
];

/** At most this fraction of draws is refused for FORBIDDEN_WORDS (bounded in passwordStyleBits). */
const FORBIDDEN_FRACTION_BOUND = 0.05;

/**
 * The entropy of a style in bits: log2 of the number of strings it can
 * produce at its shortest length (the length drawn adds none in this count),
 * counted by inclusion and exclusion over its required classes, less what
 * refusing FORBIDDEN_WORDS can take away (at most FORBIDDEN_FRACTION_BOUND
 * of the strings; render.test.ts checks the bound). Every accepted string of
 * a length is equally likely, so this is also its min-entropy.
 */
export function passwordStyleBits(style: PasswordStyle): number {
  let least: bigint | null = null;
  for (const length of style.lengths) {
    const classes = style.required;
    let total = 0n;
    for (let mask = 0; mask < 1 << classes.length; mask++) {
      const excluded = classes.filter((_, i) => (mask >> i) & 1).join("");
      let product = 1n;
      for (let i = 0; i < length; i++) {
        const set = [...style.position(length, i)].filter((c) => !excluded.includes(c));
        product *= BigInt(set.length);
      }
      const bits = mask.toString(2).replace(/0/g, "").length;
      total += bits % 2 === 0 ? product : -product;
    }
    if (least === null || total < least) least = total;
  }
  if (least === null || least <= 0n) return 0;
  return log2BigInt(least) + Math.log2(1 - FORBIDDEN_FRACTION_BOUND);
}

function log2BigInt(n: bigint): number {
  const s = n.toString(2);
  const head = Number.parseInt(s.slice(0, 53), 2);
  return Math.log2(head) + Math.max(0, s.length - 53);
}

export function drawPassword(style: PasswordStyle): string {
  const length = style.lengths[randomInt(style.lengths.length)] ?? style.lengths[0] ?? 16;
  for (;;) {
    let out = "";
    for (let i = 0; i < length; i++) {
      const set = style.position(length, i);
      out += set[randomInt(set.length)];
    }
    if (!style.required.every((cls) => [...out].some((c) => cls.includes(c)))) continue;
    if (FORBIDDEN_WORDS.test(out)) continue;
    return out;
  }
}

/**
 * A fresh password from cryptographic randomness alone (never the seed): one
 * of PASSWORD_STYLES, chosen with randomInt, then drawn. 16 to 24 characters
 * of letters, digits and PASSWORD_SYMBOLS, the first a letter.
 */
export function generatePassword(): string {
  const style = PASSWORD_STYLES[randomInt(PASSWORD_STYLES.length)];
  if (!style) throw new Error("unreachable: no password style");
  return drawPassword(style);
}

// ---------------------------------------------------------------- user names

export const FIRST_NAMES: readonly string[] = [
  "adam", "alan", "alex", "alice", "amy", "andrew", "anna", "ben", "beth", "brian", "carl", "carol",
  "chris", "claire", "colin", "dan", "dave", "diane", "ed", "ella", "emma", "eric", "frank", "gary",
  "grace", "greg", "hannah", "helen", "ian", "jack", "james", "jane", "jason", "jeff", "jenny", "jill",
  "joe", "john", "jon", "julia", "karen", "kate", "keith", "kevin", "laura", "leo", "linda", "lisa",
  "luke", "mark", "mary", "matt", "mike", "nancy", "neil", "nick", "nina", "paul", "pete", "rachel",
  "ray", "rob", "rose", "ruth", "ryan", "sam", "sara", "scott", "sean", "simon", "sue", "tim",
  "tom", "tony", "vera", "will",
];

export const SURNAMES: readonly string[] = [
  "abbott", "adams", "allen", "archer", "bailey", "baker", "barnes", "bell", "bennett", "berry", "bishop", "black",
  "brooks", "brown", "bryant", "burke", "butler", "campbell", "carter", "chapman", "clark", "cole", "collins", "cook",
  "cooper", "cox", "davies", "dixon", "doyle", "duncan", "edwards", "ellis", "evans", "fisher", "fleming", "ford",
  "foster", "fox", "garcia", "gibson", "gordon", "graham", "grant", "gray", "green", "hall", "hamilton", "harper",
  "harris", "hayes", "henderson", "hill", "holmes", "howard", "hughes", "hunt", "jackson", "james", "jensen", "johnson",
  "jones", "kelly", "kennedy", "king", "knight", "lane", "lawson", "lee", "lewis", "lloyd", "long", "lopez",
  "marsh", "martin", "mason", "miller", "mills", "mitchell", "moore", "morgan", "morris", "murphy", "murray", "nash",
  "nelson", "newman", "owen", "palmer", "parker", "patel", "pearson", "perry", "phillips", "porter", "price", "quinn",
  "reed", "reid", "reyes", "richards", "riley", "roberts", "robinson", "rogers", "ross", "russell", "ryan", "scott",
  "shaw", "simpson", "smith", "spencer", "stewart", "stone", "sullivan", "taylor", "thomas", "turner", "walker", "wallace",
  "ward", "watson", "webb", "wells", "west", "white", "wilson", "wood", "wright", "young",
];

/** What a service or shared account is for. */
export const SERVICE_WORDS: readonly string[] = [
  "backup", "backups", "sync", "deploy", "build", "report", "reports", "monitor", "scan", "archive", "export", "import",
  "batch", "jobs", "cron", "etl", "ftp", "sftp", "files", "share", "print", "scanner", "nas", "storage",
  "db", "sql", "dba", "web", "app", "api", "mail", "smtp", "ops", "infra", "net", "vpn",
  "helpdesk", "support", "audit", "payroll", "finance", "hr", "sales", "crm", "erp", "billing", "invoice", "ledger",
  "data", "dwh", "bi", "stats", "logs", "metrics", "test", "qa", "stage", "dev", "media", "docs",
  "repo", "git", "ci", "release", "transfer", "upload", "vault", "keys", "ldap", "dns", "proxy", "gateway",
];

/** Short names for what a host does: ssh_config aliases, headings. All at most 11 characters. */
export const ROLE_WORDS: readonly string[] = [
  "backup", "bastion", "build", "db", "dbhost", "files", "fileserver", "gateway", "jump", "jumpbox", "lab", "legacy",
  "logs", "mgmt", "monitor", "nas", "old-nas", "oldbox", "ops", "prod", "reports", "sandbox", "scratch", "stage",
  "staging", "storage", "sync", "test", "tools", "utility", "vault", "web",
];

/**
 * A user name for a new breadcrumb, from its seed: a service account, an
 * admin account or a person's login, in the shapes each platform's
 * administrators use. Always 3 to 20 characters of `a-z 0-9 . _ -` (what
 * the store accepts, within breadcrumbUsernameSchema, and within a Windows
 * logon name's 20). Not unique by itself (two draws agree about once in
 * 2,500): the caller draws a new seed while the name is taken on the target.
 */
export function generateUsername(seed: string, platform: HostPlatform): string {
  const c = chooser(seed, "username");
  const first = c.pick(FIRST_NAMES);
  const surname = c.pick(SURNAMES);
  const word = c.pick(SERVICE_WORDS);
  const initial = first.slice(0, 1);
  const shapes: readonly (() => string)[] =
    platform === "windows"
      ? [
          () => `svc_${word}`,
          () => `svc-${word}`,
          () => `${initial}${surname}`,
          () => `${initial}${surname}`,
          () => `${first}.${surname}`,
          () => `${first}.${surname}`,
          () => `adm-${initial}${surname}`,
          () => `adm_${surname}`,
          () => `${word}admin`,
          () => `${word}_admin`,
          () => `a-${initial}${surname}`,
          () => `${surname}${initial}`,
        ]
      : [
          () => `svc_${word}`,
          () => `svc-${word}`,
          () => `${first}${surname}`,
          () => `${initial}${surname}`,
          () => `${initial}${surname}`,
          () => `${surname}.${initial}`,
          () => `${first}.${surname}`,
          () => `${first}_${surname}`,
          () => `${word}admin`,
          () => `${word}-admin`,
          () => `${word}_ops`,
          () => `${surname}${initial}`,
        ];
  const shape = c.pick(shapes);
  return shape().slice(0, 32);
}
