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

/** Throws unless `seed` is a breadcrumb's seed (32 lower-case hex characters). */
export function assertSeed(seed: string): void {
  if (!SEED.test(seed)) throw new Error("a breadcrumb's seed is 32 lower-case hex characters");
}

/**
 * Seeded choices: a stream of HMAC-SHA256(seed, `${purpose}/${counter}`)
 * blocks read four bytes at a time, each draw rejection-sampled so that every
 * outcome is equally likely. Two purposes give independent streams, so a
 * template that draws one more value for one section leaves the others as
 * they were.
 */
export function chooser(seed: string, purpose: string): Chooser {
  assertSeed(seed);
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
 * What remains: letters, digits and `! # % + = ? @ ^ _ -`, and any of them
 * may come first. Where a leading character would be read (a token that
 * starts with `#` is a comment in PowerShell, `@` splats, a digit can make a
 * numeric literal such as `0x1F` or `1kb`, which PowerShell rewrites), the
 * template quotes the password: render.ts single-quotes it in PowerShell
 * whenever it does not start with a letter, and always in bash.
 */
export const PASSWORD_SYMBOLS = "!#%+=?@^_-";
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS = "0123456789";
const ALNUM = LOWER + UPPER + DIGITS;

/** Strings no generated value may contain (case ignored); a draw that does is drawn again. */
export const FORBIDDEN_WORDS = /f0|hpot|deception|canary|honeypot|decoy|breadcrumb/i;

/**
 * A password style. `draw` gives one string of a length, uniformly among the
 * `count(length)` strings the style can make at that length; drawPassword
 * draws again while FORBIDDEN_WORDS matches.
 */
export interface PasswordStyle {
  name: string;
  /** What it looks like, for the reader of the code. */
  looksLike: string;
  /** How often generatePassword picks it, out of PASSWORD_STYLE_WEIGHT_TOTAL. */
  weight: number;
  lengths: readonly number[];
  draw(length: number): string;
  count(length: number): bigint;
}

/** Strings of `length` characters from `set` holding at least one character of each class: inclusion and exclusion. */
export function countWithClasses(set: string, required: readonly string[], length: number): bigint {
  let total = 0n;
  for (let mask = 0; mask < 1 << required.length; mask++) {
    const excluded = required.filter((_, i) => (mask >> i) & 1).join("");
    const size = BigInt([...set].filter((c) => !excluded.includes(c)).length);
    const term = size ** BigInt(length);
    total += mask.toString(2).replace(/0/g, "").length % 2 === 0 ? term : -term;
  }
  return total;
}

function uniformWithClasses(set: string, required: readonly string[], length: number): string {
  for (;;) {
    let out = "";
    for (let i = 0; i < length; i++) out += set[randomInt(set.length)];
    if (required.every((cls) => [...out].some((c) => cls.includes(c)))) return out;
  }
}

const range = (from: number, to: number): number[] => Array.from({ length: to - from + 1 }, (_, i) => from + i);

export const PASSWORD_STYLES: readonly PasswordStyle[] = [
  {
    name: "alnum",
    looksLike: "pwgen -s, or a password manager with symbols off: 16 to 24 letters and digits",
    weight: 9,
    lengths: range(16, 24),
    draw: (length) => uniformWithClasses(ALNUM, [LOWER, UPPER, DIGITS], length),
    count: (length) => countWithClasses(ALNUM, [LOWER, UPPER, DIGITS], length),
  },
  {
    name: "symbols",
    looksLike: "a password manager with symbols on: 16 to 26 characters",
    weight: 9,
    lengths: range(16, 26),
    draw: (length) => uniformWithClasses(ALNUM + PASSWORD_SYMBOLS, [LOWER, UPPER, DIGITS, PASSWORD_SYMBOLS], length),
    count: (length) => countWithClasses(ALNUM + PASSWORD_SYMBOLS, [LOWER, UPPER, DIGITS, PASSWORD_SYMBOLS], length),
  },
  {
    // Three groups of six lower-case letters joined by hyphens, one of the
    // 18 letters a capital and another a digit: the format browsers and
    // phones suggest.
    name: "grouped",
    looksLike: "xxxxxx-xxxxxx-xxxxxx with one capital and one digit, as browsers and phones suggest",
    weight: 2,
    lengths: [20],
    draw: () => {
      const chars = Array.from({ length: 18 }, () => LOWER[randomInt(26)] ?? "a");
      const upper = randomInt(18);
      let digit = randomInt(17);
      if (digit >= upper) digit++;
      chars[upper] = UPPER[randomInt(26)] ?? "A";
      chars[digit] = DIGITS[randomInt(10)] ?? "0";
      return [chars.slice(0, 6), chars.slice(6, 12), chars.slice(12)].map((g) => g.join("")).join("-");
    },
    // The capital's slot, the digit's slot, the capital, the digit, the 16 other letters.
    count: () => 18n * 17n * 26n * 10n * 26n ** 16n,
  },
];

export const PASSWORD_STYLE_WEIGHT_TOTAL = PASSWORD_STYLES.reduce((n, s) => n + s.weight, 0);

/** At most this fraction of draws is refused for FORBIDDEN_WORDS (render.test.ts bounds it). */
export const FORBIDDEN_FRACTION_BOUND = 0.05;

/**
 * The entropy of a style in bits: log2 of the number of strings it makes at
 * its least numerous length (the length drawn adds none in this count), less
 * what refusing FORBIDDEN_WORDS can take away. Every accepted string of a
 * length is equally likely, so this is also its min-entropy given the length.
 */
export function passwordStyleBits(style: PasswordStyle): number {
  let least: bigint | null = null;
  for (const length of style.lengths) {
    const n = style.count(length);
    if (least === null || n < least) least = n;
  }
  if (least === null || least <= 0n) return 0;
  return log2BigInt(least) + Math.log2(1 - FORBIDDEN_FRACTION_BOUND);
}

export function log2BigInt(n: bigint): number {
  const s = n.toString(2);
  const head = Number.parseInt(s.slice(0, 53), 2);
  return Math.log2(head) + Math.max(0, s.length - 53);
}

export function drawPassword(style: PasswordStyle): string {
  const length = style.lengths[randomInt(style.lengths.length)] ?? style.lengths[0] ?? 16;
  for (;;) {
    const out = style.draw(length);
    if (!FORBIDDEN_WORDS.test(out)) return out;
  }
}

/**
 * A fresh password from cryptographic randomness alone (never the seed): a
 * style picked by weight with randomInt, then drawn. 16 to 26 characters of
 * letters, digits and PASSWORD_SYMBOLS.
 */
export function generatePassword(): string {
  let pick = randomInt(PASSWORD_STYLE_WEIGHT_TOTAL);
  for (const style of PASSWORD_STYLES) {
    if (pick < style.weight) return drawPassword(style);
    pick -= style.weight;
  }
  throw new Error("unreachable: no password style");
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

// ---------------------------------------------------------------- cloud names

/*
 * The names a cloud decoy is given in the operator's cloud (cloud/store.ts):
 * the IAM user or Entra ID application (`identity`), the credentials file's
 * profile, and the region or location its module watches. Drawn from the
 * decoy's own seed, so the same token always renders the same module, and
 * frozen like the lists above once a module has been applied: a change
 * renames what an operator's next `terraform apply` would make.
 *
 * The lists and shapes are exported so that a test can try every name they
 * can make (store.test.ts): each identity against tokens-core's
 * CLOUD_IDENTITY_PATTERN (3 to 41 letters, digits and hyphens: the module
 * derives longer names from it), each profile against the breadcrumb user
 * name schema, each region against CLOUD_REGION_PATTERN, and every word
 * against FORBIDDEN_WORDS.
 */
export const CLOUD_NAME_LISTS = {
  /** What a machine identity is, as its name starts. */
  prefixes: ["svc", "ci", "app", "sa", "ops", "build", "job", "etl", "data", "automation"],
  /** What it serves. */
  areas: [
    "reports", "billing", "deploy", "backup", "analytics", "inventory", "payments", "orders", "search", "media",
    "audit", "crm", "finance", "logs", "metrics", "assets", "catalog", "support", "mail", "payroll",
    "invoices", "ledger", "storage", "archive",
  ],
  /** What it does there. */
  tasks: [
    "sync", "export", "import", "backup", "reader", "writer", "upload", "archive", "publisher", "worker",
    "runner", "loader", "collector", "scheduler",
  ],
  /** The environment a profile is for. */
  environments: ["prod", "production", "staging", "stage", "dev", "ops", "admin", "legacy", "shared"],
  /** AWS regions an operator commonly works in. */
  awsRegions: [
    "us-east-1", "us-east-2", "us-west-1", "us-west-2", "ca-central-1", "eu-west-1", "eu-west-2", "eu-central-1",
    "eu-north-1", "ap-southeast-1", "ap-southeast-2", "ap-northeast-1",
  ],
  /** Azure locations an operator commonly works in. */
  azureLocations: [
    "eastus", "eastus2", "westus2", "centralus", "canadacentral", "northeurope", "westeurope", "uksouth",
    "germanywestcentral", "australiaeast", "southeastasia", "japaneast",
  ],
} as const satisfies Record<string, readonly string[]>;

/** The words one draw takes, one from each of the first four lists. */
export interface CloudWords {
  prefix: string;
  area: string;
  task: string;
  environment: string;
}

/** How an identity is made of the words: `svc-reports-sync`, `ci-deploy-backup`, `reports-sync`. Order is frozen. */
export const CLOUD_IDENTITY_SHAPES: readonly ((w: CloudWords) => string)[] = [
  (w) => `${w.prefix}-${w.area}-${w.task}`,
  (w) => `${w.prefix}-${w.area}-${w.task}`,
  (w) => `${w.area}-${w.task}`,
  (w) => `${w.prefix}-${w.area}`,
  (w) => `${w.area}-${w.task}-${w.environment}`,
];

/** How a profile is made of the words: `reports`, `billing-prod`, `ci-deploy`. Order is frozen. */
export const CLOUD_PROFILE_SHAPES: readonly ((w: CloudWords) => string)[] = [
  (w) => w.area,
  (w) => `${w.area}-${w.environment}`,
  (w) => `${w.prefix}-${w.area}`,
  (w) => `${w.area}-${w.task}`,
  (w) => w.environment,
];

/**
 * A cloud decoy's names, from its seed (16 random bytes, hex): `identity`,
 * as a machine identity is named; `profile`, a credentials-file section
 * that is also a breadcrumb's user name (breadcrumbUsernameSchema);
 * `region`, an AWS region or an Azure location.
 */
export function cloudNames(seed: string, provider: "aws" | "azure"): { identity: string; profile: string; region: string } {
  const c = chooser(seed, "cloud-names");
  const words: CloudWords = {
    prefix: c.pick(CLOUD_NAME_LISTS.prefixes),
    area: c.pick(CLOUD_NAME_LISTS.areas),
    task: c.pick(CLOUD_NAME_LISTS.tasks),
    environment: c.pick(CLOUD_NAME_LISTS.environments),
  };
  const identity = c.pick(CLOUD_IDENTITY_SHAPES)(words);
  const profile = c.pick(CLOUD_PROFILE_SHAPES)(words);
  const region = c.pick(provider === "aws" ? CLOUD_NAME_LISTS.awsRegions : CLOUD_NAME_LISTS.azureLocations);
  return { identity, profile, region };
}
