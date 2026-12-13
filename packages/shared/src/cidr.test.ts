/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect } from "vitest";
import {
  canonicalAddress,
  cidrContains,
  cidrSchema,
  mostSpecificNetwork,
  parseAddress,
  parseCidr,
  type Cidr,
} from "./cidr.js";

function cidr(text: string): Cidr {
  const r = parseCidr(text);
  if (!r.ok) throw new Error(`${text}: ${r.message}`);
  return r.cidr;
}

function addr(text: string) {
  const a = parseAddress(text);
  if (a === null) throw new Error(`${text}: not an address`);
  return a;
}

describe("parseCidr", () => {
  it("refuses host bits and names the network meant", () => {
    const r = parseCidr("10.1.2.3/8");
    expect(r).toEqual({ ok: false, reason: "host_bits_set", message: "host bits are set: did you mean 10.0.0.0/8?" });
    const v6 = parseCidr("2001:db8::1/64");
    expect(v6.ok === false && v6.message).toBe("host bits are set: did you mean 2001:db8::/64?");
  });

  it("gives canonical text", () => {
    expect(cidr(" 10.0.0.0/8 ").text).toBe("10.0.0.0/8");
    expect(cidr("198.51.100.7").text).toBe("198.51.100.7/32");
    expect(cidr("2001:DB8:0:0::/64").text).toBe("2001:db8::/64");
    expect(cidr("2001:db8::1").text).toBe("2001:db8::1/128");
    expect(cidr("0.0.0.0/0").text).toBe("0.0.0.0/0");
    expect(cidr("::/0").text).toBe("::/0");
    expect(cidr("2001:db8::/32")).toMatchObject({ family: 6, prefix: 32 });
  });

  it("reads an IPv4-mapped network as the IPv4 one", () => {
    expect(cidr("::ffff:10.0.0.0/104").text).toBe("10.0.0.0/8");
    expect(cidr("::ffff:10.1.2.3").text).toBe("10.1.2.3/32");
    expect(parseCidr("::ffff:10.0.0.0/8")).toEqual({
      ok: false,
      reason: "not_a_network",
      message: "the prefix of an IPv4-mapped network is 96 to 128",
    });
    expect(parseCidr("::ffff:10.0.0.0/129")).toMatchObject({ ok: false, reason: "not_a_network" });
  });

  it("refuses what is no network", () => {
    for (const bad of [
      "fe80::1%eth0",
      "[2001:db8::1]",
      "1.2.3.4:80",
      "01.2.3.4",
      "256.1.1.1",
      "1.2.3",
      "2001:db8::1::2",
      "unknown",
      "host.example.test",
      "",
      "10.0.0.0/",
      "10.0.0.0/8/8",
      "10.0.0.0/08",
      "10.0.0.0/-1",
      "10.0.0.0/33",
      "2001:db8::/129",
    ]) {
      const r = parseCidr(bad);
      expect(r.ok, bad).toBe(false);
      expect(r.ok === false && r.reason, bad).toBe("not_a_network");
    }
    expect(parseCidr("10.0.0.0/32").ok).toBe(true);
    expect(parseCidr("2001:db8::/128").ok).toBe(true);
  });
});

describe("parseAddress", () => {
  it("reads IPv4 and IPv6 in any case", () => {
    expect(addr("203.0.113.9")).toEqual({ family: 4, bytes: new Uint8Array([203, 0, 113, 9]) });
    expect(addr("2001:DB8::1").family).toBe(6);
    expect(addr("::").bytes).toEqual(new Uint8Array(16));
    expect(addr("::1.2.3.4").family).toBe(6);
    expect(addr("1:2:3:4:5:6:1.2.3.4").family).toBe(6);
    // Not IPv4-mapped: only ::ffff:0:0/96 is.
    expect(addr("::fe:ffff:1.2.3.4").family).toBe(6);
    expect(addr("0:0:0:0:ff00:ffff:1.2.3.4").family).toBe(6);
    expect(addr("::ffff:0:1.2.3.4").family).toBe(6);
  });

  it("reads an IPv4-mapped address as IPv4", () => {
    expect(addr("::ffff:10.1.2.3")).toEqual({ family: 4, bytes: new Uint8Array([10, 1, 2, 3]) });
    const longest = "0000:0000:0000:0000:0000:ffff:255.255.255.255";
    expect(longest).toHaveLength(45);
    expect(addr(longest)).toEqual({ family: 4, bytes: new Uint8Array([255, 255, 255, 255]) });
    expect(parseAddress(`0${longest}`)).toBeNull();
    expect(addr("::FFFF:a01:203")).toEqual({ family: 4, bytes: new Uint8Array([10, 1, 2, 3]) });
  });

  it("is null for anything else, and never throws", () => {
    for (const bad of [
      "fe80::1%eth0",
      "[2001:db8::1]",
      "1.2.3.4:80",
      "01.2.3.4",
      "256.1.1.1",
      "1.2.3",
      "1.2.3.4.5",
      "2001:db8::1::2",
      "1:2:3:4:5:6:7",
      "1:2:3:4:5:6:7:8:9",
      "::1:2:3:4:5:6:7:8",
      "1:2:3:4::5:6:7:8",
      ":1::",
      "1:::2",
      "12345::",
      "::1.2.3",
      "::1.2.3.4:5",
      "unknown",
      "host.example.test",
      "",
      " 1.2.3.4",
      "1".repeat(1000),
    ]) {
      expect(parseAddress(bad), bad).toBeNull();
    }
  });
});

describe("canonicalAddress", () => {
  it("writes IPv6 per RFC 5952", () => {
    expect(canonicalAddress("2001:0DB8:0000:0000:0000:0000:0000:0001")).toBe("2001:db8::1");
    expect(canonicalAddress("2001:db8:0:1:0:0:0:1")).toBe("2001:db8:0:1::1");
    expect(canonicalAddress("2001:db8:0:0:1:0:0:1")).toBe("2001:db8::1:0:0:1");
    expect(canonicalAddress("2001:db8:0:1:1:1:1:1")).toBe("2001:db8:0:1:1:1:1:1");
    expect(canonicalAddress("0:0:0:0:0:0:0:0")).toBe("::");
    expect(canonicalAddress("0:0:0:0:0:0:0:1")).toBe("::1");
    expect(canonicalAddress("1:0:0:0:0:0:0:0")).toBe("1::");
  });

  it("writes IPv4 dotted, an IPv4-mapped address too, and null for no address", () => {
    expect(canonicalAddress("198.51.100.7")).toBe("198.51.100.7");
    expect(canonicalAddress("::ffff:198.51.100.7")).toBe("198.51.100.7");
    expect(canonicalAddress("unknown")).toBeNull();
  });
});

describe("cidrContains", () => {
  it("matches within the family only", () => {
    expect(cidrContains(cidr("0.0.0.0/0"), addr("203.0.113.9"))).toBe(true);
    expect(cidrContains(cidr("0.0.0.0/0"), addr("2001:db8::1"))).toBe(false);
    expect(cidrContains(cidr("::/0"), addr("203.0.113.9"))).toBe(false);
    expect(cidrContains(cidr("::/0"), addr("2001:db8::1"))).toBe(true);
    expect(cidrContains(cidr("10.0.0.0/8"), addr("::ffff:10.1.2.3"))).toBe(true);
    expect(cidrContains(cidr("10.0.0.0/8"), addr("11.0.0.0"))).toBe(false);
    expect(cidrContains(cidr("198.51.100.0/25"), addr("198.51.100.127"))).toBe(true);
    expect(cidrContains(cidr("198.51.100.0/25"), addr("198.51.100.128"))).toBe(false);
    expect(cidrContains(cidr("2001:db8::/32"), addr("2001:DB8:ffff::1"))).toBe(true);
    expect(cidrContains(cidr("2001:db8::/32"), addr("2001:db9::1"))).toBe(false);
    expect(cidrContains(cidr("198.51.100.7"), addr("198.51.100.7"))).toBe(true);
  });
});

describe("cidrSchema", () => {
  it("parses to canonical text and says why not", () => {
    expect(cidrSchema.parse(" 2001:DB8::/32 ")).toBe("2001:db8::/32");
    const r = cidrSchema.safeParse("10.1.2.3/8");
    expect(r.error?.issues[0]?.message).toBe("host bits are set: did you mean 10.0.0.0/8?");
    expect(cidrSchema.safeParse("x".repeat(65)).success).toBe(false);
  });
});

describe("mostSpecificNetwork", () => {
  const nets = (...texts: string[]) => texts.map((t, i) => ({ name: `${t}#${i}`, net: cidr(t) }));
  const pick = (items: { name: string; net: Cidr }[], a: string) =>
    mostSpecificNetwork(items, (n) => n.net, addr(a))?.name ?? null;

  it("takes the longest containing prefix, in whatever order the networks come", () => {
    const items = nets("10.0.0.0/8", "10.20.0.0/16", "0.0.0.0/0", "10.20.1.0/24", "10.30.0.0/16");
    expect(pick(items, "10.20.1.5")).toBe("10.20.1.0/24#3");
    expect(pick([...items].reverse(), "10.20.1.5")).toBe("10.20.1.0/24#3");
    expect(pick(items, "10.20.9.9")).toBe("10.20.0.0/16#1");
    expect(pick(items, "10.9.9.9")).toBe("10.0.0.0/8#0");
    expect(pick(items, "192.0.2.1")).toBe("0.0.0.0/0#2");
    expect(pick(items, "::ffff:10.20.1.5")).toBe("10.20.1.0/24#3");
  });

  it("matches within the address's family only, and is null when nothing contains it", () => {
    const items = nets("10.0.0.0/8", "::/0", "2001:db8::/32");
    expect(pick(items, "2001:db8::1")).toBe("2001:db8::/32#2");
    expect(pick(items, "2001:db9::1")).toBe("::/0#1");
    expect(pick(nets("10.0.0.0/8"), "2001:db8::1")).toBeNull();
    expect(pick(nets("::/0"), "198.51.100.7")).toBeNull();
    expect(pick([], "198.51.100.7")).toBeNull();
  });

  it("on the same network twice, takes the first given", () => {
    expect(pick(nets("198.51.100.0/24", "198.51.100.0/24"), "198.51.100.7")).toBe("198.51.100.0/24#0");
  });
});
