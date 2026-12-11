/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { lookup as dnsLookup } from "node:dns/promises";
import http, { type IncomingMessage } from "node:http";
import https from "node:https";
import { isIP, type LookupFunction } from "node:net";

/**
 * Outbound requests to an address an operator typed (website clone): the
 * guard against server-side request forgery. The host is resolved here, every
 * address it resolves to is checked, and the connection goes to the address
 * that was checked; each redirect hop is checked the same way.
 */

/** Redirects followed before a clone is refused. */
export const CLONE_MAX_REDIRECTS = 5;
/** The most response body read from the final hop; past it the socket is destroyed. */
export const CLONE_MAX_BODY_BYTES = 5 * 1024 * 1024;

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const USER_AGENT = "Mozilla/5.0 (compatible; f0_deception)";

export type CloneRefusal = "private_address" | "too_many_redirects" | "bad_scheme" | "unresolvable";

/**
 * A fetch the guard would not make. `bad_scheme` also covers a URL that is
 * not one at all, one with user information, port 0, and a redirect from
 * `https:` to `http:`.
 *
 * Trade-off, accepted: the reasons are told to the caller (clone route,
 * `tokens:write`), so `unresolvable` versus `private_address` reveals
 * whether an internal name exists and resolves to a private address. No
 * address is ever revealed.
 */
export class CloneRefusedError extends Error {
  constructor(public readonly reason: CloneRefusal) {
    super(`clone refused: ${reason}`);
    this.name = "CloneRefusedError";
  }
}

// ---------------------------------------------------------------------------
// Addresses

/** Four octets of an address `isIP` accepted as IPv4. */
function ipv4Octets(s: string): number[] {
  return s.split(".").map(Number);
}

/** Eight 16-bit groups of an address `isIP` accepted as IPv6 (zone id removed). */
function ipv6Groups(s: string): number[] | null {
  let text = s;
  // A trailing dotted IPv4 part stands for the last two groups.
  const lastColon = text.lastIndexOf(":");
  const tail = text.slice(lastColon + 1);
  if (tail.includes(".")) {
    if (isIP(tail) !== 4) return null;
    const [a = 0, b = 0, c = 0, d = 0] = ipv4Octets(tail);
    text = `${text.slice(0, lastColon + 1)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const side = (h: string | undefined) => (h === undefined || h === "" ? [] : h.split(":"));
  const left = side(halves[0]);
  const right = side(halves[1]);
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...left, ...Array<string>(halves.length === 1 ? 0 : missing).fill("0"), ...right].map((g) =>
    /^[0-9a-f]{1,4}$/i.test(g) ? parseInt(g, 16) : NaN,
  );
  return groups.length === 8 && groups.every((g) => Number.isInteger(g)) ? groups : null;
}

/**
 * Loopback, "this network" (first octet 0, which holds the unspecified
 * address), the three private ranges, link-local (first two octets 169 and
 * 254, which holds the cloud metadata address), carrier-grade NAT (first
 * octet 100, second 64 to 127), the IETF protocol-assignments block (first
 * three octets 192, 0, 0), benchmarking (first octet 198, second 18 or 19),
 * and multicast and everything above it (first octet 224 or more).
 */
function ipv4Blocked([a = 0, b = 0, c = 0]: number[]): boolean {
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224
  );
}

/** The IPv4 address held in two 16-bit groups. */
function embedded(hi: number, lo: number): number[] {
  return [hi >> 8, hi & 0xff, lo >> 8, lo & 0xff];
}

function ipv6Blocked(g: number[]): boolean {
  const [g0 = 0, g1 = 0, g2 = 0, g3 = 0, g4 = 0, g5 = 0, g6 = 0, g7 = 0] = g;
  const zeroTo = (n: number) => g.slice(0, n).every((x) => x === 0);
  // IPv4-compatible (::a.b.c.d), which includes :: and ::1: the IPv4 rules decide.
  if (zeroTo(6)) return ipv4Blocked(embedded(g6, g7));
  // IPv4-mapped (::ffff:a.b.c.d) and IPv4-translated (::ffff:0:a.b.c.d).
  if (zeroTo(5) && g5 === 0xffff) return ipv4Blocked(embedded(g6, g7));
  if (zeroTo(4) && g4 === 0xffff && g5 === 0) return ipv4Blocked(embedded(g6, g7));
  // NAT64 well-known prefix 64:ff9b::/96.
  if (g0 === 0x64 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return ipv4Blocked(embedded(g6, g7));
  }
  // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215): only local
  // translators use it, so it is never a public address, whatever it embeds.
  if (g0 === 0x64 && g1 === 0xff9b && g2 === 1) return true;
  // Not recognised, by design: a NAT64 prefix the network operator chose
  // (any /32 to /96 of their own) looks like any public address and cannot
  // be told apart; and Teredo (2001::/32), which is left allowed because it
  // reaches nothing without a Teredo relay on the path, and the API host is
  // not expected to have one.
  // 6to4 (2002::/16): the IPv4 address is the next 32 bits.
  if (g0 === 0x2002) return ipv4Blocked(embedded(g1, g2));
  return (
    (g0 & 0xffc0) === 0xfe80 || // link-local fe80::/10
    (g0 & 0xffc0) === 0xfec0 || // site-local fec0::/10 (deprecated, never public)
    (g0 & 0xfe00) === 0xfc00 || // unique-local fc00::/7
    (g0 & 0xff00) === 0xff00 // multicast ff00::/8
  );
}

/**
 * Whether website clone must not connect to `ip`. Parsed with `isIP` and by
 * octet or group, never by matching the text; anything that does not parse
 * as an address is blocked. Accepts brackets, a zone id on an IPv6 address
 * (`fe80::1%eth0`), either case, and compressed or expanded forms.
 */
export function isBlockedAddress(ip: string): boolean {
  let s = ip.trim();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  switch (isIP(s)) {
    case 4:
      return ipv4Blocked(ipv4Octets(s));
    case 6: {
      const zone = s.indexOf("%");
      const groups = ipv6Groups(zone === -1 ? s : s.slice(0, zone));
      return groups === null || ipv6Blocked(groups);
    }
    default:
      return true;
  }
}

// ---------------------------------------------------------------------------
// The guarded fetch

export interface GuardedGetOptions {
  /** Skips the address check, and nothing else (labs: F0_CLONE_ALLOW_PRIVATE=1). */
  allowPrivate: boolean;
  /** For every hop together: resolving, connecting and reading. */
  timeoutMs: number;
  /** Resolves a host name to its addresses; the system resolver by default. */
  resolve?: (host: string) => Promise<string[]>;
  /** The address check; `isBlockedAddress` by default. */
  blocked?: (ip: string) => boolean;
  /** Response body cap; CLONE_MAX_BODY_BYTES by default. */
  maxBytes?: number;
  /**
   * Trust anchors for `https:` in place of the system's (tests with a local
   * CA). Certificates are always verified against the host name.
   */
  ca?: string | Buffer;
}

export interface GuardedResponse {
  status: number;
  contentType: string | null;
  body: Buffer;
  /** The URL of the hop that answered. */
  url: string;
}

class GuardTimeoutError extends Error {
  constructor(ms: number) {
    super(`timed out after ${ms} ms`);
    this.name = "TimeoutError";
  }
}

async function systemResolve(host: string): Promise<string[]> {
  return (await dnsLookup(host, { all: true })).map((a) => a.address);
}

/** `raw` as a URL the guard will fetch, or a bad_scheme refusal. */
function target(raw: string | URL, base?: URL): URL {
  let u: URL;
  try {
    u = new URL(raw, base);
  } catch {
    throw new CloneRefusedError("bad_scheme");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new CloneRefusedError("bad_scheme");
  if (u.username !== "" || u.password !== "") throw new CloneRefusedError("bad_scheme");
  if (u.port === "0" || u.hostname === "") throw new CloneRefusedError("bad_scheme");
  return u;
}

/** The URL's host without IPv6 brackets. */
function bareHost(u: URL): string {
  const h = u.hostname;
  return h.startsWith("[") && h.endsWith("]") ? h.slice(1, -1) : h;
}

function untilDeadline<T>(p: Promise<T>, deadline: number, total: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new GuardTimeoutError(total)), Math.max(0, deadline - Date.now()));
  });
  return Promise.race([p, timeout]).finally(() => clearTimeout(timer));
}

/**
 * The address to connect to for `host`: a literal is taken as it is, a name
 * is resolved. Unless `allowPrivate`, every address must pass the check;
 * the first is used, and no other is ever tried.
 */
async function checkedAddress(host: string, opts: GuardedGetOptions, deadline: number): Promise<string> {
  let addresses: string[];
  if (isIP(host) !== 0) {
    addresses = [host];
  } else {
    try {
      addresses = await untilDeadline((opts.resolve ?? systemResolve)(host), deadline, opts.timeoutMs);
    } catch (err) {
      if (err instanceof GuardTimeoutError) throw err;
      throw new CloneRefusedError("unresolvable");
    }
  }
  if (addresses.length === 0 || addresses.some((a) => isIP(a) === 0)) throw new CloneRefusedError("unresolvable");
  const blocked = opts.blocked ?? isBlockedAddress;
  if (!opts.allowPrivate && addresses.some((a) => blocked(a))) throw new CloneRefusedError("private_address");
  // Non-empty: checked above.
  return addresses[0] as string;
}

type Hop = { kind: "redirect"; location: string } | { kind: "answer"; response: GuardedResponse };

/** One GET to `u`, connected to `address` whatever the name resolves to now. */
function getOnce(u: URL, address: string, opts: GuardedGetOptions, deadline: number): Promise<Hop> {
  const maxBytes = opts.maxBytes ?? CLONE_MAX_BODY_BYTES;
  const host = bareHost(u);
  const family = isIP(address);
  // Every lookup the socket makes answers with the checked address.
  const pinned: LookupFunction = (_hostname, options, callback) => {
    if (options.all) callback(null, [{ address, family }]);
    else callback(null, address, family);
  };
  const secure = u.protocol === "https:";
  const options: https.RequestOptions = {
    method: "GET",
    host,
    port: u.port === "" ? (secure ? 443 : 80) : Number(u.port),
    path: `${u.pathname}${u.search}`,
    // Nothing but these: no cookie, no credential, no Referer.
    headers: { "user-agent": USER_AGENT, accept: "text/html,*/*;q=0.8" },
    // A fresh connection per hop: no pooled socket to another address.
    agent: false,
    lookup: pinned,
    ...(secure && isIP(host) === 0 ? { servername: host } : {}),
    ...(secure && opts.ca !== undefined ? { ca: opts.ca } : {}),
  };

  return new Promise<Hop>((resolve, reject) => {
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn();
    };
    const fail = (err: Error) => finish(() => reject(err));

    const onResponse = (res: IncomingMessage) => {
      const status = res.statusCode ?? 0;
      const location = res.headers.location;
      if (REDIRECT_STATUSES.has(status) && typeof location === "string" && location !== "") {
        finish(() => resolve({ kind: "redirect", location }));
        res.destroy();
        return;
      }
      const declared = Number(res.headers["content-length"]);
      if (Number.isFinite(declared) && declared > maxBytes) {
        fail(new Error(`response body exceeds ${maxBytes} bytes`));
        res.destroy();
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      res.on("data", (chunk: Buffer) => {
        total += chunk.length;
        if (total > maxBytes) {
          fail(new Error(`response body exceeds ${maxBytes} bytes`));
          res.destroy();
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => {
        const type = res.headers["content-type"];
        finish(() =>
          resolve({
            kind: "answer",
            response: { status, contentType: typeof type === "string" ? type : null, body: Buffer.concat(chunks), url: u.href },
          }),
        );
      });
      res.on("error", (err) => fail(err));
      res.on("close", () => fail(new Error("connection closed before the response ended")));
    };

    const req = (secure ? https : http).request(options, onResponse);
    const timer = setTimeout(() => {
      fail(new GuardTimeoutError(opts.timeoutMs));
      req.destroy();
    }, Math.max(0, deadline - Date.now()));
    req.on("error", (err) => fail(err));
    req.end();
  });
}

/**
 * GET `url` without letting it reach a blocked address. `http:` and `https:`
 * only. Each hop: the host is resolved here (an IP literal is not, but is
 * still checked), every address must pass `blocked` unless `allowPrivate`,
 * and the connection goes to the first, with TLS verified against the host
 * name. At most CLONE_MAX_REDIRECTS redirects, never from `https:` to
 * `http:`. The body is capped (maxBytes) and `timeoutMs` bounds all hops
 * together. Throws CloneRefusedError for a refusal, and an Error for a
 * failed fetch.
 */
export async function guardedGet(url: string, opts: GuardedGetOptions): Promise<GuardedResponse> {
  const deadline = Date.now() + opts.timeoutMs;
  let current = target(url);
  for (let redirects = 0; ; redirects += 1) {
    if (Date.now() >= deadline) throw new GuardTimeoutError(opts.timeoutMs);
    const address = await checkedAddress(bareHost(current), opts, deadline);
    const hop = await getOnce(current, address, opts, deadline);
    if (hop.kind === "answer") return hop.response;
    if (redirects >= CLONE_MAX_REDIRECTS) throw new CloneRefusedError("too_many_redirects");
    const next = target(hop.location, current);
    if (current.protocol === "https:" && next.protocol === "http:") throw new CloneRefusedError("bad_scheme");
    current = next;
  }
}
