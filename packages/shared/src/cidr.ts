/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";

/*
 * IP addresses and networks, parsed without Node's `net` (the console uses
 * this too). Strict on what an operator types, and never a throw on what a
 * client sends: anything that is not an address is null.
 */

export type IpFamily = 4 | 6;

export interface ParsedAddress {
  family: IpFamily;
  /** 4 bytes for IPv4, 16 for IPv6. */
  bytes: Uint8Array;
}

export interface Cidr {
  family: IpFamily;
  /** The network address: host bits all zero. */
  bytes: Uint8Array;
  prefix: number;
  /** Canonical text: `10.0.0.0/8`, `2001:db8::/32`. */
  text: string;
}

/** The longest text form of an IPv6 address (with a dotted IPv4 tail). */
const MAX_ADDRESS_TEXT = 45;

const IPV4_PART = /^(0|[1-9]\d{0,2})$/;
const IPV6_GROUP = /^[0-9a-f]{1,4}$/;

function parseIpv4(text: string): Uint8Array | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const bytes = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const p = parts[i] ?? "";
    if (!IPV4_PART.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    bytes[i] = n;
  }
  return bytes;
}

function parseGroups(text: string): number[] | null {
  if (text === "") return [];
  const groups: number[] = [];
  for (const g of text.split(":")) {
    if (!IPV6_GROUP.test(g)) return null;
    groups.push(parseInt(g, 16));
  }
  return groups;
}

/** The 16 bytes of an IPv6 address in any letter case, with `::` and a dotted IPv4 tail; null otherwise. */
function parseIpv6(text: string): Uint8Array | null {
  let s = text.toLowerCase();
  if (!/^[0-9a-f:.]+$/.test(s)) return null;
  const tail: number[] = [];
  const lastColon = s.lastIndexOf(":");
  if (lastColon < 0) return null;
  const last = s.slice(lastColon + 1);
  if (last.includes(".")) {
    const v4 = parseIpv4(last);
    if (v4 === null) return null;
    tail.push(((v4[0] ?? 0) << 8) | (v4[1] ?? 0), ((v4[2] ?? 0) << 8) | (v4[3] ?? 0));
    s = s.slice(0, lastColon + 1);
    // `::ffff:a.b.c.d` leaves `::ffff:`; `::a.b.c.d` leaves `::`, which is kept.
    if (!s.endsWith("::")) s = s.slice(0, -1);
  }
  if (s.includes(".")) return null;
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = parseGroups(halves[0] ?? "");
  const rest = halves.length === 2 ? parseGroups(halves[1] ?? "") : [];
  if (head === null || rest === null) return null;
  const restAll = [...rest, ...tail];
  const fill = 8 - head.length - restAll.length;
  if (halves.length === 1 ? fill !== 0 : fill < 1) return null;
  const groups = [...head, ...new Array<number>(fill).fill(0), ...restAll];
  const bytes = new Uint8Array(16);
  groups.forEach((g, i) => {
    bytes[i * 2] = g >> 8;
    bytes[i * 2 + 1] = g & 0xff;
  });
  return bytes;
}

/** Whether 16 bytes are an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`). */
function isMapped(bytes: Uint8Array): boolean {
  for (let i = 0; i < 10; i++) if (bytes[i] !== 0) return false;
  return bytes[10] === 0xff && bytes[11] === 0xff;
}

/** An address as typed or received: IPv4 or IPv6, and whether it was IPv4 written as IPv6. */
function parseAny(text: string): { address: ParsedAddress; mapped: boolean } | null {
  if (text.length === 0 || text.length > MAX_ADDRESS_TEXT) return null;
  if (!text.includes(":")) {
    const v4 = parseIpv4(text);
    return v4 === null ? null : { address: { family: 4, bytes: v4 }, mapped: false };
  }
  const v6 = parseIpv6(text);
  if (v6 === null) return null;
  if (isMapped(v6)) return { address: { family: 4, bytes: v6.slice(12) }, mapped: true };
  return { address: { family: 6, bytes: v6 }, mapped: false };
}

/**
 * An IP address: dotted IPv4 (four decimal parts 0 to 255, no leading
 * zeros), or IPv6 in any letter case with `::` and a dotted IPv4 tail. An
 * IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is the IPv4 address. A zone
 * id (`%eth0`), brackets, a port, a host name or anything else is null.
 */
export function parseAddress(text: string): ParsedAddress | null {
  return parseAny(text)?.address ?? null;
}

function formatAddress(family: IpFamily, bytes: Uint8Array): string {
  if (family === 4) return Array.from(bytes).join(".");
  const groups: number[] = [];
  for (let i = 0; i < 16; i += 2) groups.push(((bytes[i] ?? 0) << 8) | (bytes[i + 1] ?? 0));
  // RFC 5952: the longest run of two or more zero groups (the first on a tie) is `::`.
  let bestStart = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = (gs: number[]) => gs.map((g) => g.toString(16)).join(":");
  if (bestStart < 0) return hex(groups);
  return `${hex(groups.slice(0, bestStart))}::${hex(groups.slice(bestStart + bestLen))}`;
}

/** An address in its canonical text: IPv4 dotted, IPv6 per RFC 5952 (lower case, longest zero run as `::`); null when not one. */
export function canonicalAddress(text: string): string | null {
  const a = parseAddress(text);
  return a === null ? null : formatAddress(a.family, a.bytes);
}

const NOT_A_NETWORK = "not an IP network: give an address or an address/prefix, such as 192.0.2.0/24 or 2001:db8::/32";

/**
 * A network as an operator types it: surrounding spaces are dropped, a bare
 * address is a /32 (IPv4) or /128 (IPv6), the prefix is 0 to 32 or 0 to
 * 128, and the address must be the network's own (no host bits set). An
 * IPv4-mapped address takes a prefix of 96 to 128 and is the IPv4 network.
 */
export function parseCidr(
  text: string,
): { ok: true; cidr: Cidr } | { ok: false; reason: "not_a_network" | "host_bits_set"; message: string } {
  const s = text.trim();
  const parts = s.split("/");
  if (parts.length > 2) return { ok: false, reason: "not_a_network", message: NOT_A_NETWORK };
  const parsed = parseAny(parts[0] ?? "");
  if (parsed === null) return { ok: false, reason: "not_a_network", message: NOT_A_NETWORK };
  const { family, bytes } = parsed.address;
  const max = family === 4 ? 32 : 128;
  let prefix = max;
  if (parts.length === 2) {
    const p = parts[1] ?? "";
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return { ok: false, reason: "not_a_network", message: NOT_A_NETWORK };
    prefix = Number(p);
    if (parsed.mapped) {
      if (prefix < 96 || prefix > 128) {
        return { ok: false, reason: "not_a_network", message: "the prefix of an IPv4-mapped network is 96 to 128" };
      }
      prefix -= 96;
    } else if (prefix > max) {
      return { ok: false, reason: "not_a_network", message: `the prefix of an IPv${family} network is 0 to ${max}` };
    }
  }
  const network = maskBytes(bytes, prefix);
  const canonical = `${formatAddress(family, network)}/${prefix}`;
  if (!network.every((b, i) => b === bytes[i])) {
    return { ok: false, reason: "host_bits_set", message: `host bits are set: did you mean ${canonical}?` };
  }
  return { ok: true, cidr: { family, bytes: network, prefix, text: canonical } };
}

function maskBytes(bytes: Uint8Array, prefix: number): Uint8Array {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    const bits = Math.max(0, Math.min(8, prefix - i * 8));
    const mask = bits === 0 ? 0 : (0xff << (8 - bits)) & 0xff;
    out[i] = (bytes[i] ?? 0) & mask;
  }
  return out;
}

/** Whether `address` is inside `cidr`; false across families. */
export function cidrContains(cidr: Cidr, address: ParsedAddress): boolean {
  if (cidr.family !== address.family) return false;
  const masked = maskBytes(address.bytes, cidr.prefix);
  return masked.every((b, i) => b === cidr.bytes[i]);
}

/**
 * Of `items`, the one whose network (`networkOf`) contains `address` most
 * specifically: the longest prefix (only a network of the address's family
 * can contain it); on an equal prefix the one whose canonical text sorts
 * first, then the first given. Null when none contains it. One pass, in any
 * order; a list already sorted by prefix, longest first, skips the
 * containment check of every network after the first match.
 */
export function mostSpecificNetwork<T>(
  items: Iterable<T>,
  networkOf: (item: T) => Cidr,
  address: ParsedAddress,
): T | null {
  let best: T | null = null;
  let bestNet: Cidr | null = null;
  for (const item of items) {
    const net = networkOf(item);
    if (bestNet !== null && (net.prefix < bestNet.prefix || (net.prefix === bestNet.prefix && net.text >= bestNet.text))) {
      continue;
    }
    if (!cidrContains(net, address)) continue;
    best = item;
    bestNet = net;
  }
  return best;
}

/** A network as typed (create and edit input), parsed to its canonical text; the parser's words on failure. */
export const cidrSchema = z
  .string()
  .max(64)
  .transform((v, ctx) => {
    const r = parseCidr(v);
    if (!r.ok) {
      ctx.addIssue({ code: "custom", message: r.message });
      return z.NEVER;
    }
    return r.cidr.text;
  });
