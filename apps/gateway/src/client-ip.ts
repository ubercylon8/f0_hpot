/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import net from "node:net";

function strip(addr: string): string {
  const a = addr.trim();
  return a.toLowerCase().startsWith("::ffff:") ? a.slice(7) : a;
}

function isTrusted(addr: string, trusted: net.BlockList): boolean {
  const family = net.isIP(addr);
  if (family === 0) return false;
  return trusted.check(addr, family === 4 ? "ipv4" : "ipv6");
}

/**
 * Parse F0_TRUSTED_PROXIES (comma-separated addresses or CIDRs). Invalid
 * entries are skipped, reported once.
 */
export function parseTrustedProxies(raw: string | undefined): net.BlockList {
  const list = new net.BlockList();
  const bad: string[] = [];
  for (const part of (raw ?? "").split(",")) {
    const entry = part.trim();
    if (!entry) continue;
    const [addr, prefix, ...extra] = entry.split("/");
    const a = strip(addr ?? "");
    const family = net.isIP(a);
    const max = family === 4 ? 32 : 128;
    const p = prefix === undefined ? undefined : Number(prefix);
    if (
      family === 0 ||
      extra.length > 0 ||
      (p !== undefined && (!Number.isInteger(p) || p < 0 || p > max))
    ) {
      bad.push(entry);
      continue;
    }
    const type = family === 4 ? "ipv4" : "ipv6";
    if (p === undefined) list.addAddress(a, type);
    else list.addSubnet(a, p, type);
  }
  if (bad.length > 0) {
    console.error(`F0_TRUSTED_PROXIES: ignoring invalid entries: ${bad.join(", ")}`);
  }
  return list;
}

/**
 * The client address of a request. X-Forwarded-For is attacker-controlled
 * unless the TCP peer is a trusted proxy, so it is read only then, and from
 * the right: the right-most entry not itself a trusted proxy is the address
 * the nearest trusted proxy saw. Anything unparsable falls back to the peer.
 * The walk is bounded by the header size Node already caps.
 */
export function resolveClient(
  peer: string | undefined,
  xff: string | string[] | undefined,
  trusted: net.BlockList,
): { ip: string; forwarded: boolean } {
  if (peer === undefined) return { ip: "0.0.0.0", forwarded: false };
  const p = strip(peer);
  if (!isTrusted(p, trusted)) return { ip: p, forwarded: false };
  const joined = Array.isArray(xff) ? xff.join(",") : (xff ?? "");
  const entries = joined.split(",").map(strip).filter((e) => e !== "");
  for (let i = entries.length - 1; i >= 0; i--) {
    const e = entries[i]!;
    if (isTrusted(e, trusted)) continue;
    return net.isIP(e) !== 0 ? { ip: e, forwarded: true } : { ip: p, forwarded: false };
  }
  return { ip: p, forwarded: false };
}

export function clientIp(
  peer: string | undefined,
  xff: string | string[] | undefined,
  trusted: net.BlockList,
): string {
  return resolveClient(peer, xff, trusted).ip;
}
