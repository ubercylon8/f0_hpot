/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createCipheriv, createHash, createHmac } from "node:crypto";
import { hashEquals } from "./secret-compare.js";

/**
 * Does a captured NTLM response prove a given password? The RDP and SMB
 * honeypots capture no clear password, only the client's NTLM response to
 * the sensor's challenge, as a hashcat line (HashcatLine in
 * agent/internal/sensors/ntlm.go). Given a candidate password, these pure
 * functions recompute the response and compare. No I/O, no dependency.
 *
 * Cost of one verification, the line being at most MAX_HASHCAT_LINE
 * characters, each name at most MAX_NTLM_NAME and the password at most
 * MAX_NTLM_PASSWORD:
 * - v2: one MD4 over at most 512 bytes; per spelling of the upper-cased
 *   user name (one, or two when the tables below disagree on it) the
 *   upper-casing of at most 512 code units, one HMAC-MD5 over at most 2 KB
 *   of UTF-16LE names and one over the challenge and blob (at most 8.5 KB);
 *   about 60 µs at worst, 1 ms for 16 candidates (Node 26, a laptop);
 * - v1: one MD4, at most one MD5 of 16 bytes, three DES blocks; about 25 µs.
 * A line over MAX_HASHCAT_LINE is refused before any of it is read.
 *
 * A candidate shorter than MIN_NTLM_PASSWORD never verifies, the empty
 * password included: a weak planted value must not turn guesses into
 * matches.
 *
 * Nothing here logs or throws with a password, a hash or a response in the
 * message: parsing returns null and verification false.
 */

/** The longest line accepted: the agent's longest is about 8 700 characters. */
export const MAX_HASHCAT_LINE = 17_000;

/** The longest password verified, in UTF-16 code units (Windows' own limit). */
export const MAX_NTLM_PASSWORD = 256;

/** The shortest candidate password verified, in UTF-16 code units. */
export const MIN_NTLM_PASSWORD = 12;

/**
 * The longest user or domain name accepted, in UTF-16 code units. The agent
 * writes no line with a name over 256 bytes of UTF-8.
 */
export const MAX_NTLM_NAME = 512;

export type HashcatCapture =
  | { version: 2; user: string; domain: string; serverChallenge: Buffer; proof: Buffer; blob: Buffer }
  | { version: 1; user: string; domain: string; lmResponse: Buffer; ntResponse: Buffer; serverChallenge: Buffer };

// ---------------------------------------------------------------------------
// MD4 (RFC 1320). Node's default OpenSSL 3 provider has none.

const rotl = (v: number, s: number): number => (v << s) | (v >>> (32 - s));

export function md4(data: Uint8Array): Buffer {
  const length = data.length;
  // The message, 0x80, zeros to 56 mod 64, then the length in bits (64-bit LE).
  const padded = Buffer.alloc((Math.floor((length + 8) / 64) + 1) * 64);
  padded.set(data);
  padded.writeUInt8(0x80, length);
  const bits = length * 8;
  padded.writeUInt32LE(bits >>> 0, padded.length - 8);
  padded.writeUInt32LE(Math.floor(bits / 0x1_0000_0000) >>> 0, padded.length - 4);

  let a = 0x67452301;
  let b = 0xefcdab89;
  let c = 0x98badcfe;
  let d = 0x10325476;
  for (let block = 0; block < padded.length; block += 64) {
    const x = (k: number): number => padded.readUInt32LE(block + 4 * k);
    const aa = a;
    const bb = b;
    const cc = c;
    const dd = d;
    const f = (p: number, q: number, r: number) => (p & q) | (~p & r);
    const g = (p: number, q: number, r: number) => (p & q) | (p & r) | (q & r);
    const h = (p: number, q: number, r: number) => p ^ q ^ r;
    // Round 1: words in order, shifts 3 7 11 19.
    for (let i = 0; i < 16; i += 4) {
      a = rotl((a + f(b, c, d) + x(i)) | 0, 3);
      d = rotl((d + f(a, b, c) + x(i + 1)) | 0, 7);
      c = rotl((c + f(d, a, b) + x(i + 2)) | 0, 11);
      b = rotl((b + f(c, d, a) + x(i + 3)) | 0, 19);
    }
    // Round 2: words by column, shifts 3 5 9 13.
    for (let i = 0; i < 4; i++) {
      a = rotl((a + g(b, c, d) + x(i) + 0x5a827999) | 0, 3);
      d = rotl((d + g(a, b, c) + x(i + 4) + 0x5a827999) | 0, 5);
      c = rotl((c + g(d, a, b) + x(i + 8) + 0x5a827999) | 0, 9);
      b = rotl((b + g(c, d, a) + x(i + 12) + 0x5a827999) | 0, 13);
    }
    // Round 3: columns 0 2 1 3, rows 0 8 4 12, shifts 3 9 11 15.
    for (let j = 0; j < 4; j++) {
      const i = ((j & 1) << 1) | ((j & 2) >> 1);
      a = rotl((a + h(b, c, d) + x(i) + 0x6ed9eba1) | 0, 3);
      d = rotl((d + h(a, b, c) + x(i + 8) + 0x6ed9eba1) | 0, 9);
      c = rotl((c + h(d, a, b) + x(i + 4) + 0x6ed9eba1) | 0, 11);
      b = rotl((b + h(c, d, a) + x(i + 12) + 0x6ed9eba1) | 0, 15);
    }
    a = (a + aa) | 0;
    b = (b + bb) | 0;
    c = (c + cc) | 0;
    d = (d + dd) | 0;
  }
  const out = Buffer.alloc(16);
  out.writeInt32LE(a, 0);
  out.writeInt32LE(b, 4);
  out.writeInt32LE(c, 8);
  out.writeInt32LE(d, 12);
  return out;
}

// ---------------------------------------------------------------------------
// NTOWF (MS-NLMP 3.3.1 and 3.3.2).

const utf16le = (s: string): Buffer => Buffer.from(s, "utf16le");

/** MD4 of the password in UTF-16LE; a character outside the BMP is its surrogate pair. */
export function ntowfV1(password: string): Buffer {
  return md4(utf16le(password));
}

/**
 * The code points Samba's NTLMv2 upper-casing leaves as they are although
 * Unicode gives them a one-character upper case: its table is older than
 * those letters' case pairs. Found by running smbclient against a local
 * server with every BMP letter whose simple upper case differs from it, and
 * checking each response (none was mapped to anything else). Inside a range
 * no code point is one that Samba does map.
 */
const SAMBA_LEAVES: readonly (readonly [number, number])[] = [
  [0x00b5, 0x00b5], [0x0131, 0x0131], [0x017f, 0x0180], [0x0195, 0x0195], [0x019a, 0x019e],
  [0x01bf, 0x01c5], [0x01c8, 0x01c8], [0x01cb, 0x01cb], [0x01f2, 0x01f2], [0x01f9, 0x01f9],
  [0x0219, 0x0252], [0x025c, 0x025c], [0x0261, 0x0261], [0x0264, 0x0266], [0x026a, 0x026c],
  [0x0271, 0x0271], [0x027d, 0x0282], [0x0287, 0x0287], [0x0289, 0x0289], [0x028c, 0x028c],
  [0x029d, 0x037d], [0x03d0, 0x03e1], [0x03f0, 0x03fb], [0x0450, 0x0450], [0x045d, 0x045d],
  [0x048b, 0x048f], [0x04c6, 0x04c6], [0x04ca, 0x04ca], [0x04ce, 0x04cf], [0x04ed, 0x04ed],
  [0x04f7, 0x04f7], [0x04fb, 0x052f], [0x10d0, 0x1d8e], [0x1e9b, 0x1e9b], [0x1efb, 0x1eff],
  [0x1fbe, 0x1fbe], [0x214e, 0x214e], [0x2184, 0x2184], [0x2c30, 0xabbf],
];

const sambaLeaves = (unit: number): boolean => SAMBA_LEAVES.some(([lo, hi]) => unit >= lo && unit <= hi);

/**
 * Upper case the way NTLMv2 clients compute it: one UTF-16 code unit at a
 * time, to a single code unit or not at all. A surrogate stays as it is, so
 * a character outside the BMP is never upper-cased (Windows and Samba
 * alike), nor is one whose upper case is longer ("ß"). With `samba`, the
 * letters of SAMBA_LEAVES stay too.
 *
 * JavaScript has only the full case mapping. Where it gives two units and
 * Unicode's simple mapping one, the letter is left as it is here: the small
 * Greek letters with ypogegrammeni (U+1F80-U+1F87, U+1F90-U+1F97,
 * U+1FA0-U+1FA7, U+1FB3, U+1FC3, U+1FF3; "ᾳ" is "ΑΙ" in full, "ᾼ" in
 * simple). Samba leaves them too (smbclient, measured with "ᾳ"), so its
 * responses verify; a client whose table applies the simple mapping (newer
 * Windows may) computes over "ᾼ", and a user name holding one of these
 * letters may then not match.
 */
function upperUnits(s: string, samba: boolean): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const unit = s.charCodeAt(i);
    const ch = String.fromCharCode(unit);
    if ((unit >= 0xd800 && unit <= 0xdfff) || (samba && sambaLeaves(unit))) {
      out += ch;
      continue;
    }
    const upper = ch.toUpperCase();
    out += upper.length === 1 ? upper : ch;
  }
  return out;
}

const ntowfV2From = (v1: Buffer, upperUser: string, domain: string): Buffer =>
  createHmac("md5", v1).update(utf16le(upperUser + domain)).digest();

/**
 * HMAC-MD5 keyed with NTOWFv1 over UTF-16LE(upper(user) + domain): the user
 * name is upper-cased (as Samba's client does, see upperUnits), the domain
 * is used as given.
 */
export function ntowfV2(password: string, user: string, domain: string): Buffer {
  return ntowfV2From(ntowfV1(password), upperUnits(user, true), domain);
}

// ---------------------------------------------------------------------------
// The agent's lines.

const HEX = /^(?:[0-9a-f]{2})+$/;
const CONTROL = /[\u0000-\u001f\u007f]/;

/**
 * Reads one of the agent's lines (agent/internal/sensors/ntlm.go,
 * HashcatLine), and only those:
 * - v2: `user::domain:<challenge 16 hex>:<NTProofStr 32 hex>:<blob hex, at least 56>`
 * - v1: `user::domain:<LM response 48 hex>:<NT response 48 hex>:<challenge 16 hex>`
 *   (the agent's order, not hashcat's).
 * Hex is lowercase, as the agent writes it. The user is not empty; neither
 * name is over MAX_NTLM_NAME code units or holds a control character (the
 * agent writes no line for either). Any
 * other input, a line over MAX_HASHCAT_LINE included, is null. Never throws.
 */
export function parseHashcatLine(line: string): HashcatCapture | null {
  if (typeof line !== "string" || line.length === 0 || line.length > MAX_HASHCAT_LINE) return null;
  const fields = line.split(":");
  if (fields.length !== 6) return null;
  const [user, separator, domain, first, second, third] = fields;
  if (user === undefined || separator !== "" || domain === undefined) return null;
  if (first === undefined || second === undefined || third === undefined) return null;
  if (user.length === 0 || user.length > MAX_NTLM_NAME || domain.length > MAX_NTLM_NAME) return null;
  if (CONTROL.test(user) || CONTROL.test(domain)) return null;
  if (!HEX.test(first) || !HEX.test(second) || !HEX.test(third)) return null;
  const bytes = (h: string) => Buffer.from(h, "hex");
  if (first.length === 16 && second.length === 32 && third.length >= 56) {
    return { version: 2, user, domain, serverChallenge: bytes(first), proof: bytes(second), blob: bytes(third) };
  }
  if (first.length === 48 && second.length === 48 && third.length === 16) {
    return { version: 1, user, domain, lmResponse: bytes(first), ntResponse: bytes(second), serverChallenge: bytes(third) };
  }
  return null;
}

// ---------------------------------------------------------------------------
// Verification.

const isBuffer = (v: unknown, length: number): v is Buffer => Buffer.isBuffer(v) && v.length === length;

/** Spreads 56 key bits over 8 bytes, 7 to a byte, with odd parity in the low bit. */
function desKey(k7: Buffer): Buffer {
  const k = (i: number) => k7.readUInt8(i);
  const out = Buffer.from([
    k(0) >> 1,
    ((k(0) & 0x01) << 6) | (k(1) >> 2),
    ((k(1) & 0x03) << 5) | (k(2) >> 3),
    ((k(2) & 0x07) << 4) | (k(3) >> 4),
    ((k(3) & 0x0f) << 3) | (k(4) >> 5),
    ((k(4) & 0x1f) << 2) | (k(5) >> 6),
    ((k(5) & 0x3f) << 1) | (k(6) >> 7),
    k(6) & 0x7f,
  ]);
  for (let i = 0; i < 8; i++) {
    let b = out.readUInt8(i) << 1;
    let ones = 0;
    for (let v = b; v !== 0; v >>= 1) ones += v & 1;
    if (ones % 2 === 0) b |= 1;
    out.writeUInt8(b, i);
  }
  return out;
}

/**
 * Single DES of one block. OpenSSL 3's default provider has no single DES
 * but has DES-EDE3; with three equal keys it is single DES (E·D·E = E).
 */
function desBlock(k7: Buffer, block: Buffer): Buffer {
  const k = desKey(k7);
  const cipher = createCipheriv("des-ede3-ecb", Buffer.concat([k, k, k]), null);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(block), cipher.final()]);
}

const warned = { v1: false, v2: false };
function unavailable(version: "v1" | "v2"): false {
  if (!warned[version]) {
    warned[version] = true;
    console.warn(
      version === "v1"
        ? "NTLMv1 responses cannot be verified: this runtime's crypto offers no des-ede3-ecb"
        : "NTLMv2 responses cannot be verified: this runtime's crypto refuses HMAC-MD5",
    );
  }
  return false;
}

function verifyV2(c: Extract<HashcatCapture, { version: 2 }>, password: string): boolean {
  if (!isBuffer(c.serverChallenge, 8) || !isBuffer(c.proof, 16) || !Buffer.isBuffer(c.blob)) return false;
  if (c.blob.length < 28 || c.blob.length > MAX_HASHCAT_LINE / 2) return false;
  // Samba's table, and the current Unicode one that newer clients may use:
  // both are tried when they differ, and both are compared.
  const spellings = [upperUnits(c.user, true), upperUnits(c.user, false)];
  if (spellings[0] === spellings[1]) spellings.pop();
  const proof = c.proof.toString("hex");
  let match = false;
  try {
    const v1 = ntowfV1(password);
    for (const upperUser of spellings) {
      const expected = createHmac("md5", ntowfV2From(v1, upperUser, c.domain))
        .update(c.serverChallenge)
        .update(c.blob)
        .digest();
      match = hashEquals(expected.toString("hex"), proof) || match;
    }
  } catch {
    return unavailable("v2");
  }
  return match;
}

/**
 * The NTLMv1 response (24 bytes) of `password` to `serverChallenge`: DES of
 * the challenge under each 7-byte third of NTOWFv1 ‖ 00×5. With extended
 * session security (the client puts its own 8-byte challenge in the LM
 * field, zeros after it) the challenge is MD5(server challenge ‖ client
 * challenge)[0..8]. A computation only, with no minimum length: deciding
 * whether a capture proves a candidate is verifyNtlmResponse's. Throws when
 * the runtime has no des-ede3-ecb.
 */
export function ntlmV1Response(password: string, serverChallenge: Buffer, lmResponse: Buffer): Buffer {
  const ess = lmResponse.length === 24 && lmResponse.subarray(8, 24).every((byte) => byte === 0);
  const challenge = ess
    ? createHash("md5").update(serverChallenge).update(lmResponse.subarray(0, 8)).digest().subarray(0, 8)
    : serverChallenge;
  const k21 = Buffer.concat([ntowfV1(password), Buffer.alloc(5)]);
  return Buffer.concat([0, 7, 14].map((at) => desBlock(k21.subarray(at, at + 7), challenge)));
}

function verifyV1(c: Extract<HashcatCapture, { version: 1 }>, password: string): boolean {
  if (!isBuffer(c.lmResponse, 24) || !isBuffer(c.ntResponse, 24) || !isBuffer(c.serverChallenge, 8)) return false;
  try {
    const expected = ntlmV1Response(password, c.serverChallenge, c.lmResponse);
    return hashEquals(expected.toString("hex"), c.ntResponse.toString("hex"));
  } catch {
    return unavailable("v1");
  }
}

/**
 * Whether `capture` is a response computed with `password`: v2 recomputes
 * NTProofStr = HMAC-MD5(NTOWFv2, challenge ‖ blob), v1 the DES response of
 * the challenge (or the ESS challenge) under NTOWFv1. The user and domain
 * are the line's: they are what the client computed with. Compared in
 * constant time (hashEquals) on digests of fixed length. A capture of the
 * wrong shape, or a password that is not a string, is shorter than
 * MIN_NTLM_PASSWORD (the empty one included) or longer than
 * MAX_NTLM_PASSWORD, is false. Never throws.
 */
export function verifyNtlmResponse(capture: HashcatCapture, password: string): boolean {
  if (typeof password !== "string") return false;
  if (password.length < MIN_NTLM_PASSWORD || password.length > MAX_NTLM_PASSWORD) return false;
  if (typeof capture !== "object" || capture === null) return false;
  if (typeof capture.user !== "string" || typeof capture.domain !== "string" || capture.user.length === 0) return false;
  if (capture.user.length > MAX_NTLM_NAME || capture.domain.length > MAX_NTLM_NAME) return false;
  if (capture.version === 2) return verifyV2(capture, password);
  if (capture.version === 1) return verifyV1(capture, password);
  return false;
}
