/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createCipheriv, createHmac, randomBytes, randomInt } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { hashEquals } from "./secret-compare.js";
import {
  MAX_HASHCAT_LINE,
  MAX_NTLM_PASSWORD,
  md4,
  ntowfV1,
  ntowfV2,
  parseHashcatLine,
  verifyNtlmResponse,
  type HashcatCapture,
} from "./ntlm-verify.js";

// The comparison goes through secret-compare's hashEquals, the one place in
// apps/api that calls timingSafeEqual; the spy records what it is given.
vi.mock("./secret-compare.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./secret-compare.js")>();
  return { ...actual, hashEquals: vi.fn(actual.hashEquals) };
});

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

function parsed(line: string): HashcatCapture {
  const capture = parseHashcatLine(line);
  if (capture === null) throw new Error("the line did not parse");
  return capture;
}

// The MS-NLMP example (MS-NLMP 4.2.1): user "User", domain "Domain", server
// challenge 0123456789abcdef, client challenge aa..aa, time zero, and the
// example's obviously fake word below. Every value here was recomputed with
// OpenSSL's MD4 and DES and Python's hmac before it was written down.
const nlmpPhrase = "Pass" + "word";
const nlmpChallengeHex = "0123456789abcdef";
const nlmpV1Line =
  "User::Domain:98def7b87f88aa5dafe2df779688a172def11c7d5ccdef13:" +
  "67c43011f30298a2ad35ece64f16331c44bdbed927841f94:" +
  nlmpChallengeHex;
const nlmpEssLine =
  "User::Domain:aaaaaaaaaaaaaaaa00000000000000000000000000000000:" +
  "7537f803ae367128ca458204bde7caf81e97ed2683267232:" +
  nlmpChallengeHex;
// The blob is "temp" of (MS-NLMP 4.2.4.1.3) with the AV pairs NbDomainName
// "Domain" and NbComputerName "Server".
const nlmpBlobHex =
  "0101000000000000" + "0000000000000000" + "aaaaaaaaaaaaaaaa" + "00000000" +
  "02000c0044006f006d00610069006e00" + "01000c005300650072007600650072000000" + "0000" + "00000000";
const nlmpProofHex = "68cd0ab851e51c96aabc927bebef6a1c";
const nlmpV2Line = (user: string, domain: string) =>
  `${user}::${domain}:${nlmpChallengeHex}:${nlmpProofHex}:${nlmpBlobHex}`;

// Lines made by real clients, in the agent's format (HashcatLine in
// agent/internal/sensors/ntlm.go). smbclient (Samba 4) ran against a scratch
// SMB1 server on 127.0.0.1 that answered the negotiate without extended
// security, as the agent's legacy path does, with a fresh challenge per
// connection; wget ran against a scratch HTTP NTLM server. Each line was
// also checked with an independent Python and OpenSSL computation. The users
// and domains are the fake ones the agent's own tests use.
const astral = "\u{1D49C}"; // MATHEMATICAL SCRIPT CAPITAL A, two UTF-16 units
const deseretSmallH = "\u{10428}"; // has an uppercase form; Samba leaves it
const realClients: { name: string; line: string; phrase: () => string }[] = [
  {
    name: "smbclient NTLMv2",
    line: "alice::WORKGROUP:2eb3734c33bb191a:d6971183500d3ae32ecc66703f7283f0:010100000000000096c174cef689dd01c04b627ab2007d2b000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: () => "x",
  },
  {
    name: "smbclient NTLMv2, user Alice and domain Corp given on the command line (the client sent CORP)",
    line: "Alice::CORP:36ac606100b0bd99:2d9ee5554bf638078b86806542d2cf9a:0101000000000000148b78cef689dd01cd9f8335a7b6179e000000000200080043004f005200500000000000",
    phrase: () => "x",
  },
  {
    name: "smbclient NTLMv2, a Latin-1 user name",
    line: "josé::WORKGROUP:a67dd41d5e886bce:9b8233e4f08517aff650b8f3c3820704:010100000000000068c658d2f689dd0155068fe8a053c464000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: () => "x",
  },
  {
    name: "smbclient NTLMv2, an empty password",
    line: "alice::WORKGROUP:9abd07927c01a578:4a014c4a78adbbab7f702220e46bed52:01010000000000005c8a69d2f689dd01a430c40febd80a1a000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: () => "",
  },
  {
    name: "smbclient NTLMv2, a non-ASCII password",
    line: "alice::WORKGROUP:95c26344c1fd9cbd:3b1529306945fc50b8d5073ee97d6f6e:010100000000000030c578d2f689dd01d5d7bd4d5abfbccc000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: () => "pässwörd€",
  },
  {
    name: "smbclient NTLMv2, a password with a character outside the BMP",
    line: "alice::WORKGROUP:6309d83791aab739:1366090932429307e1e9dbb42383d2da:01010000000000007ae77fd2f689dd01f19754d1023f325b000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: () => `p${astral}ss`,
  },
  {
    name: "smbclient NTLMv2, a password of 20 characters",
    line: "alice::WORKGROUP:d391bf2670409fe2:c9ef20e7bc0076ab1dc19efced9d7665:01010000000000003e01865cf789dd01f0a75dbe6ba44ab2000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: () => "x".repeat(20),
  },
  {
    name: "smbclient NTLMv2, a digraph letter in the user name",
    line: "ǆanko::WORKGROUP:aa3f74f6d7cdbd9a:260f39ab2d641a97deaa127a37b788d6:0101000000000000ce5b85d2f689dd01ee8670a07fc1ee7a000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: () => "x",
  },
  {
    name: "smbclient NTLMv2, ß in the user name (no one-character uppercase)",
    line: "ßtraße::WORKGROUP:df520c5c59fac5ab:bb2f1224a6fb32a072ead17557fb555a:0101000000000000b02569e8f689dd01654cf3210ed81868000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: () => "x",
  },
  {
    name: "smbclient NTLMv2, a dotless i in the user name (Samba leaves it)",
    line: "ıvan::WORKGROUP:6d4793efbad41c15:b1d285976a678d8c9f993ef385a54997:010100000000000038db6ce8f689dd018714b30c8c73809e000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: () => "x",
  },
  {
    name: "smbclient NTLMv2, a Cyrillic letter Samba's table predates",
    line: "ѐlena::WORKGROUP:5d3b7cbcacd58f6c:c214ae91a0f04a9c4d283e1d787003e9:0101000000000000b454945cf789dd0168682bc52f6998ca000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: () => "x",
  },
  {
    name: "smbclient NTLMv2, a user name outside the BMP (surrogate pair, not upper-cased)",
    line: `${deseretSmallH}lice::WORKGROUP:5888ff06c62b17eb:62c00ec414f0ca2f0d4a310a52a19757:0101000000000000605665e8f689dd0189425328700cb091000000000200120057004f0052004b00470052004f005500500000000000`,
    phrase: () => "x",
  },
  {
    name: "smbclient NTLMv2, user and password both outside the BMP",
    line: `${deseretSmallH}lice::WORKGROUP:57d0670109843427:583ac14f8925edf08966f86a91d8ec30:0101000000000000caa1905cf789dd01fc9b52683d225823000000000200120057004f0052004b00470052004f005500500000000000`,
    phrase: () => `p${astral}ss`,
  },
  {
    name: "smbclient NTLMv1 (client ntlmv2 auth = no; the LM field repeats the NT response)",
    line: "alice::WORKGROUP:ee42a0e7a95fb58c826c0cda2db05d67871e7a11da243ef9:ee42a0e7a95fb58c826c0cda2db05d67871e7a11da243ef9:827cbd3892a6657e",
    phrase: () => "x",
  },
  {
    name: "smbclient NTLMv1 with an LM response (client lanman auth = yes)",
    line: "alice::WORKGROUP:e54c63b3aebc25d62923b72536a8087eeee4a7ecda006d25:0b19423fccc6ab8e44d0aa0627d4b9a5cd9c393a6e7b5da6:dab542cb9c957173",
    phrase: () => "x",
  },
  {
    name: "smbclient NTLMv1, a password of 20 characters",
    line: "alice::WORKGROUP:a2e21bdb5041ad4c0847a533c6886bbfeb6e084a30d2e0b2:a2e21bdb5041ad4c0847a533c6886bbfeb6e084a30d2e0b2:f22633de33e568c1",
    phrase: () => "x".repeat(20),
  },
  {
    name: "wget NTLMv1",
    line: "alice::CORP:77df6cb7d0fc18d16fb8399852813ec5c5ccf5c5db2e25bc:9c4c46553fd2c154a51b2873302726c1cec21925186e25b1:31b5044382743fc6",
    phrase: () => "x",
  },
  {
    name: "wget NTLMv1, a second challenge",
    line: "alice::CORP:f0ea3901bca53c9623fb784908d0366598b8748cc2c9ac4e:e88d987c7c03650b94edd3a4964f3aa50256eb08d68c30a7:f0ff8af5e4c2dddd",
    phrase: () => "x",
  },
];

/** A v2 line made here: a random challenge and blob, the proof from ntowfV2. */
function makeV2Line(phrase: string, user: string, domain: string, blobBytes = 28 + randomInt(0, 200)) {
  const challenge = randomBytes(8);
  const blob = Buffer.concat([Buffer.from("0101000000000000", "hex"), randomBytes(blobBytes - 8)]);
  const proof = createHmac("md5", ntowfV2(phrase, user, domain)).update(challenge).update(blob).digest();
  return `${user}::${domain}:${hex(challenge)}:${hex(proof)}:${hex(blob)}`;
}

function wellFormed(c: HashcatCapture): boolean {
  if (c.user.length === 0) return false;
  if (c.version === 2) return c.serverChallenge.length === 8 && c.proof.length === 16 && c.blob.length >= 28;
  return c.lmResponse.length === 24 && c.ntResponse.length === 24 && c.serverChallenge.length === 8;
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.mocked(hashEquals).mockClear();
});

describe("md4", () => {
  it("md4: RFC 1320", () => {
    expect(md4(Buffer.from("")).toString("hex")).toBe("31d6cfe0d16ae931b73c59d7e0c089c0");
    expect(md4(Buffer.from("abc")).toString("hex")).toBe("a448017aaf21d8525fc10ae87aa6729d");
    expect(md4(Buffer.from("message digest")).toString("hex")).toBe("d9130a8164549fe818874806e1c7014b");
  });

  it("gives the rest of the RFC 1320 test suite", () => {
    expect(hex(md4(Buffer.from("a")))).toBe("bde52cb31de33e46245e05fbdbd6fb24");
    expect(hex(md4(Buffer.from("abcdefghijklmnopqrstuvwxyz")))).toBe("d79e1c308aa5bbcdeea8ed63df412da9");
    expect(hex(md4(Buffer.from("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")))).toBe(
      "043f8582f241db351ce627e153e7f0e4",
    );
    expect(hex(md4(Buffer.from("1234567890".repeat(8))))).toBe("e33b4ddc9c38f2199c3e7b164fcc0536");
  });

  it("pads correctly at every block boundary (values from openssl dgst -md4 -provider legacy)", () => {
    const bytes = (n: number) => Uint8Array.from({ length: n }, (_, i) => i);
    const expected: Record<number, string> = {
      55: "cc8a7f2bd608e3eeecb7f121d13bea55",
      56: "b8e94b6408bbfa6ec9805bf21bc05cbd",
      57: "6aec85410412ff54078a9fc72a55ace5",
      63: "54ba4472fcd03e99cf28f90eed9f2ae0",
      64: "2de6578f0e7898fa17acd84b79685d3a",
      65: "3a4f2ca37eebdf6dc99a6155517b74fc",
      119: "9c1067170940ce8f8e4745d362675fab",
      120: "c5bb35660e3d0a286a96ea3aa4922b3c",
      128: "e1275970eb67d2d996e6e658270aa149",
    };
    for (const [n, digest] of Object.entries(expected)) expect(hex(md4(bytes(Number(n)))), `length ${n}`).toBe(digest);
  });

  it("reads a view into a larger buffer from its own offset", () => {
    const whole = Buffer.from("xxabcxx");
    expect(hex(md4(whole.subarray(2, 5)))).toBe("a448017aaf21d8525fc10ae87aa6729d");
  });
});

describe("NTOWF", () => {
  it("NTOWFv1 and NTOWFv2: (MS-NLMP 4.2.2.1) and (MS-NLMP 4.2.4.1.1)", () => {
    expect(ntowfV1(nlmpPhrase).toString("hex")).toBe("a4f49c406510bdcab6824ee7c30fd852");
    expect(ntowfV2(nlmpPhrase, "User", "Domain").toString("hex")).toBe("0c868a403bfd7a93a3001ef22ef02e3f");
  });

  it("hashes UTF-16LE: Unicode, surrogate pairs, an empty and a long phrase (values from OpenSSL MD4)", () => {
    const ntowfHex: [string, string][] = [
      ["", "31d6cfe0d16ae931b73c59d7e0c089c0"],
      ["x", "a9f0dd57e1edab5bb55a9ac0a99c15ec"],
      ["x".repeat(15), "8e0e0b4b02e2836b4119080091bc2646"],
      ["pässwörd€", "7f20bf6e69d97371914a8807579cab5c"],
      [`p${astral}ss`, "67d707e653075316c4ba3fd0df7f5b35"],
    ];
    for (const [phrase, digest] of ntowfHex) expect(hex(ntowfV1(phrase)), JSON.stringify(phrase)).toBe(digest);
  });

  it("NTOWFv2 upper-cases the user name and not the domain", () => {
    const base = hex(ntowfV2(nlmpPhrase, "User", "Domain"));
    expect(hex(ntowfV2(nlmpPhrase, "user", "Domain"))).toBe(base);
    expect(hex(ntowfV2(nlmpPhrase, "USER", "Domain"))).toBe(base);
    expect(hex(ntowfV2(nlmpPhrase, "User", "DOMAIN"))).not.toBe(base);
  });
});

describe("verifyNtlmResponse: the MS-NLMP examples", () => {
  it("verifies the NTLMv1 response of MS-NLMP 4.2.2", () => {
    const capture = parsed(nlmpV1Line);
    expect(capture.version).toBe(1);
    expect(verifyNtlmResponse(capture, nlmpPhrase)).toBe(true);
    expect(verifyNtlmResponse(capture, nlmpPhrase.toLowerCase())).toBe(false);
  });

  it("verifies the NTLMv1 response with ESS of MS-NLMP 4.2.3", () => {
    const capture = parsed(nlmpEssLine);
    expect(verifyNtlmResponse(capture, nlmpPhrase)).toBe(true);
    expect(verifyNtlmResponse(capture, nlmpPhrase.toLowerCase())).toBe(false);
    // Read without ESS, the same response does not verify: the challenge
    // really is MD5(server challenge ‖ client challenge)[0..8].
    const lmNotZero = nlmpEssLine.replace("aaaaaaaaaaaaaaaa0000", "aaaaaaaaaaaaaaaa0001");
    expect(verifyNtlmResponse(parsed(lmNotZero), nlmpPhrase)).toBe(false);
  });

  it("verifies the NTLMv2 response of MS-NLMP 4.2.4", () => {
    const capture = parsed(nlmpV2Line("User", "Domain"));
    expect(capture.version).toBe(2);
    expect(verifyNtlmResponse(capture, nlmpPhrase)).toBe(true);
    expect(verifyNtlmResponse(capture, "Passw0rd")).toBe(false);
    // The user name's case does not matter (it is upper-cased); the domain's does.
    expect(verifyNtlmResponse(parsed(nlmpV2Line("user", "Domain")), nlmpPhrase)).toBe(true);
    expect(verifyNtlmResponse(parsed(nlmpV2Line("User", "DOMAIN")), nlmpPhrase)).toBe(false);
    expect(verifyNtlmResponse(parsed(nlmpV2Line("Other", "Domain")), nlmpPhrase)).toBe(false);
  });

  it("single DES from des-ede3-ecb with three equal keys gives the published DES vector", () => {
    // FIPS 81 / the classic "Now is t" example, key 0123456789abcdef. Proves
    // the runtime offers what the v1 path needs without the legacy provider.
    const k = Buffer.from("0123456789abcdef", "hex");
    const cipher = createCipheriv("des-ede3-ecb", Buffer.concat([k, k, k]), null);
    cipher.setAutoPadding(false);
    const out = Buffer.concat([cipher.update(Buffer.from("Now is t")), cipher.final()]);
    expect(hex(out)).toBe("3fa40e8a984d4815");
  });
});

describe("verifyNtlmResponse: lines made by real clients", () => {
  for (const c of realClients) {
    it(c.name, () => {
      const capture = parsed(c.line);
      expect(verifyNtlmResponse(capture, c.phrase())).toBe(true);
      expect(verifyNtlmResponse(capture, c.phrase() + "y")).toBe(false);
      expect(verifyNtlmResponse(capture, c.phrase().toUpperCase() + "Z")).toBe(false);
    });
  }

  it("a v2 line whose challenge was changed no longer verifies", () => {
    const first = realClients[0];
    if (first === undefined) throw new Error("no fixture");
    const tampered = first.line.replace(":2eb3734c33bb191a:", ":2eb3734c33bb191b:");
    expect(verifyNtlmResponse(parsed(tampered), "x")).toBe(false);
  });
});

describe("verifyNtlmResponse: made here", () => {
  it("round-trips a capture made in the test", () => {
    const users = ["svc_backup", "Alice", "josé", `${deseretSmallH}lice`, "ǆanko", "ıvan"];
    for (let i = 0; i < 50; i++) {
      const phrase = randomBytes(1 + randomInt(0, 30)).toString("base64url");
      const user = users[i % users.length] ?? "alice";
      const line = makeV2Line(phrase, user, i % 2 === 0 ? "CORP" : "ws01");
      const capture = parsed(line);
      expect(verifyNtlmResponse(capture, phrase)).toBe(true);
      expect(verifyNtlmResponse(capture, phrase + "y")).toBe(false);
    }
  });

  it("also accepts the current Unicode upper case of the user name, where Samba's older table differs", () => {
    // Samba leaves U+0450 alone; a client with a newer table sends a proof
    // over U+0400. The proof here is made with that newer table by hand.
    const phrase = randomBytes(12).toString("base64url");
    const challenge = randomBytes(8);
    const blob = randomBytes(40);
    const nt2 = createHmac("md5", ntowfV1(phrase)).update(Buffer.from("ЀLENA" + "CORP", "utf16le")).digest();
    const proof = createHmac("md5", nt2).update(challenge).update(blob).digest();
    const capture = parsed(`ѐlena::CORP:${hex(challenge)}:${hex(proof)}:${hex(blob)}`);
    expect(verifyNtlmResponse(capture, phrase)).toBe(true);
    expect(verifyNtlmResponse(capture, phrase + "y")).toBe(false);
  });

  it("verifies a line of exactly MAX_HASHCAT_LINE characters, and refuses one character more", () => {
    const phrase = randomBytes(9).toString("base64url");
    const prefix = "alice::CORP:".length + 16 + 1 + 32 + 1;
    const blobBytes = (MAX_HASHCAT_LINE - prefix) / 2;
    expect(Number.isInteger(blobBytes)).toBe(true);
    const line = makeV2Line(phrase, "alice", "CORP", blobBytes);
    expect(line.length).toBe(MAX_HASHCAT_LINE);
    expect(verifyNtlmResponse(parsed(line), phrase)).toBe(true);
    expect(parseHashcatLine("a" + line)).toBeNull();
  });

  it("refuses a password over MAX_NTLM_PASSWORD characters, and verifies one of exactly that many", () => {
    const longest = "x".repeat(MAX_NTLM_PASSWORD);
    expect(verifyNtlmResponse(parsed(makeV2Line(longest, "alice", "CORP")), longest)).toBe(true);
    const over = longest + "x";
    expect(verifyNtlmResponse(parsed(makeV2Line(over, "alice", "CORP")), over)).toBe(false);
  });
});

describe("parseHashcatLine", () => {
  it("reads the agent's v2 and v1 lines into their fields", () => {
    const v2 = parsed(nlmpV2Line("User", "Domain"));
    expect(v2).toEqual({
      version: 2,
      user: "User",
      domain: "Domain",
      serverChallenge: Buffer.from(nlmpChallengeHex, "hex"),
      proof: Buffer.from(nlmpProofHex, "hex"),
      blob: Buffer.from(nlmpBlobHex, "hex"),
    });
    const v1 = parsed(nlmpV1Line);
    expect(v1.version).toBe(1);
    if (v1.version !== 1) return;
    expect(hex(v1.lmResponse)).toBe("98def7b87f88aa5dafe2df779688a172def11c7d5ccdef13");
    expect(hex(v1.ntResponse)).toBe("67c43011f30298a2ad35ece64f16331c44bdbed927841f94");
    expect(hex(v1.serverChallenge)).toBe(nlmpChallengeHex);
    // An empty domain is what a client sends when it names none.
    expect(parsed(nlmpV2Line("User", "")).domain).toBe("");
  });

  it("refuses what is not one of the agent's lines, without throwing", () => {
    const v2 = nlmpV2Line("User", "Domain");
    const refused: [string, string][] = [
      ["empty", ""],
      ["too few fields", "a::b:c"],
      ["five fields", "User::Domain:0123456789abcdef:" + nlmpProofHex],
      ["seven fields", v2 + ":00"],
      ["a colon in the user", "Us:er::Domain" + v2.slice("User::Domain".length)],
      ["a second field that is not empty", v2.replace("User::Domain", "User:x:Domain")],
      ["an empty user", v2.replace("User::", "::")],
      ["a control character in the user", v2.replace("User", "Us\ter")],
      ["a control character in the domain", v2.replace("Domain", "Dom\u007fain")],
      ["over MAX_HASHCAT_LINE", nlmpV2Line("u".repeat(MAX_HASHCAT_LINE), "Domain")],
      ["odd-length blob", v2 + "0"],
      ["non-hex digit in the blob", v2.slice(0, -1) + "g"],
      ["non-hex digit in the challenge", v2.replace(nlmpChallengeHex, "0123456789abcdeg")],
      ["uppercase hex (the agent writes lowercase)", v2.replace(nlmpProofHex, nlmpProofHex.toUpperCase())],
      ["a blob shorter than 28 bytes", nlmpV2Line("User", "Domain").slice(0, -nlmpBlobHex.length) + "00".repeat(27)],
      ["a v2 challenge of 7 bytes", v2.replace(nlmpChallengeHex, "0123456789abcd")],
      ["a v2 proof of 15 bytes", v2.replace(nlmpProofHex, nlmpProofHex.slice(2))],
      ["a v1 LM response of 23 bytes", nlmpV1Line.replace("98def7", "98de")],
      ["a v1 NT response of 25 bytes", nlmpV1Line.replace("67c430", "0067c430")],
      ["a v1 challenge of 9 bytes", nlmpV1Line + "00"],
      ["hashcat's own v1 order (challenge third)", nlmpV1Line.replace(/:([0-9a-f]+):([0-9a-f]+):([0-9a-f]+)$/, ":$3:$1:$2")],
      ["spaces around a field", v2.replace(`:${nlmpProofHex}:`, `: ${nlmpProofHex}:`)],
      ["a trailing newline", v2 + "\n"],
    ];
    for (const [name, line] of refused) expect(parseHashcatLine(line), name).toBeNull();
    // 28 bytes, the shortest blob the agent writes, is accepted.
    expect(parseHashcatLine(nlmpV2Line("User", "Domain").slice(0, -nlmpBlobHex.length) + "00".repeat(28))).not.toBeNull();
  });

  it("refuses values that are not strings, without throwing", () => {
    for (const value of [undefined, null, 42, {}, [], Buffer.from(nlmpV1Line), Symbol("x")]) {
      expect(parseHashcatLine(value as unknown as string)).toBeNull();
    }
  });

  it("refuses a 10 MB line at once", () => {
    const huge = nlmpV2Line("User", "Domain") + "00".repeat(5_000_000);
    const started = process.hrtime.bigint();
    expect(parseHashcatLine(huge)).toBeNull();
    // The length check comes first: nothing of the line is read.
    expect(Number(process.hrtime.bigint() - started) / 1e6).toBeLessThan(50);
  });

  it("never throws on 10 000 random strings and mutated lines", () => {
    const alphabet = "0123456789abcdefABCDEFg:: \u0000é𝒜\ud800";
    const seeds = [nlmpV1Line, nlmpEssLine, nlmpV2Line("User", "Domain"), ...realClients.map((c) => c.line)];
    for (let i = 0; i < 10_000; i++) {
      let line: string;
      switch (i % 4) {
        case 0:
          line = randomBytes(randomInt(0, 400)).toString("latin1");
          break;
        case 1:
          line = randomBytes(randomInt(0, 400)).toString("utf8");
          break;
        case 2:
          line = Array.from({ length: randomInt(0, 300) }, () => alphabet[randomInt(0, alphabet.length)]).join("");
          break;
        default: {
          const seed = seeds[randomInt(0, seeds.length)] ?? "";
          const at = randomInt(0, seed.length + 1);
          const ch = alphabet[randomInt(0, alphabet.length)] ?? "";
          const op = randomInt(0, 3);
          line =
            op === 0 ? seed.slice(0, at) + ch + seed.slice(at) : op === 1 ? seed.slice(0, at) + seed.slice(at + 1) : seed.slice(0, at) + ch + seed.slice(at + 1);
        }
      }
      const capture = parseHashcatLine(line);
      if (capture !== null) {
        expect(wellFormed(capture)).toBe(true);
        verifyNtlmResponse(capture, "x");
      }
    }
  });
});

describe("verifyNtlmResponse: hostile input, comparison and logging", () => {
  it("returns false, without throwing, for a capture of the wrong shape or a password that is not a string", () => {
    const v2 = parsed(nlmpV2Line("User", "Domain"));
    const v1 = parsed(nlmpV1Line);
    const bad: unknown[] = [
      { ...v2, proof: Buffer.alloc(15) },
      { ...v2, serverChallenge: Buffer.alloc(9) },
      { ...v2, blob: Buffer.alloc(27) },
      { ...v2, blob: Buffer.alloc(MAX_HASHCAT_LINE) },
      { ...v2, user: "" },
      { ...v2, user: 7 },
      { ...v2, proof: "68cd0ab851e51c96aabc927bebef6a1c" },
      { ...v1, ntResponse: Buffer.alloc(23) },
      { ...v1, lmResponse: Buffer.alloc(25) },
      { ...v1, version: 3 },
      null,
      undefined,
      {},
    ];
    for (const capture of bad) {
      expect(verifyNtlmResponse(capture as HashcatCapture, nlmpPhrase)).toBe(false);
    }
    expect(verifyNtlmResponse(v2, 12 as unknown as string)).toBe(false);
    expect(verifyNtlmResponse(v1, undefined as unknown as string)).toBe(false);
  });

  it("compares through hashEquals, on equal-length digests, with no early answer", () => {
    const spy = vi.mocked(hashEquals);
    // A proof wrong in its first byte and one wrong in its last both reach the
    // full-length comparison.
    const first = nlmpV2Line("User", "Domain").replace(`:${nlmpProofHex}:`, `:00${nlmpProofHex.slice(2)}:`);
    const last = nlmpV2Line("User", "Domain").replace(`:${nlmpProofHex}:`, `:${nlmpProofHex.slice(0, -2)}00:`);
    for (const line of [first, last, nlmpV2Line("User", "Domain")]) {
      spy.mockClear();
      verifyNtlmResponse(parsed(line), nlmpPhrase);
      expect(spy.mock.calls.length).toBeGreaterThan(0);
      for (const [a, b] of spy.mock.calls) {
        expect(a.length).toBe(32);
        expect(b.length).toBe(32);
      }
    }
    spy.mockClear();
    verifyNtlmResponse(parsed(nlmpV1Line), "wrong");
    expect(spy.mock.calls.map(([a, b]) => [a.length, b.length])).toEqual([[48, 48]]);
    // A user name both tables upper-case alike is computed once; one they
    // differ on is computed both ways, and both are compared whatever the first says.
    spy.mockClear();
    verifyNtlmResponse(parsed(realClients[10]?.line ?? ""), "x");
    expect(spy.mock.calls.length).toBe(2);
  });

  it("logs nothing, and no thrown or logged text holds the password or the hash", () => {
    const sinks = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m));
    const phrase = randomBytes(12).toString("base64url");
    const line = makeV2Line(phrase, "alice", "CORP");
    verifyNtlmResponse(parsed(line), phrase);
    verifyNtlmResponse(parsed(line), phrase + "y");
    verifyNtlmResponse(parsed(nlmpV1Line), phrase);
    verifyNtlmResponse(parsed(nlmpEssLine), phrase);
    parseHashcatLine(line + "g");
    for (const sink of sinks) expect(sink).not.toHaveBeenCalled();
  });

  it("when the runtime has no des-ede3-ecb, v1 returns false and logs once, without the password or the hash; v2 still works", async () => {
    vi.resetModules();
    vi.doMock("node:crypto", async (importOriginal) => {
      const actual = await importOriginal<typeof import("node:crypto")>();
      return {
        ...actual,
        createCipheriv: () => {
          throw Object.assign(new Error("error:0308010C:digital envelope routines::unsupported"), { code: "ERR_OSSL_EVP_UNSUPPORTED" });
        },
      };
    });
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const fresh = await import("./ntlm-verify.js");
      const v1 = fresh.parseHashcatLine(nlmpV1Line);
      const ess = fresh.parseHashcatLine(nlmpEssLine);
      if (v1 === null || ess === null) throw new Error("did not parse");
      expect(fresh.verifyNtlmResponse(v1, nlmpPhrase)).toBe(false);
      expect(fresh.verifyNtlmResponse(ess, nlmpPhrase)).toBe(false);
      expect(warn).toHaveBeenCalledTimes(1);
      const said = warn.mock.calls.flat().map(String).join(" ");
      expect(said).not.toContain(nlmpPhrase);
      expect(said).not.toContain("a4f49c40");
      expect(said).not.toContain("67c43011");
      const v2 = fresh.parseHashcatLine(nlmpV2Line("User", "Domain"));
      if (v2 === null) throw new Error("did not parse");
      expect(fresh.verifyNtlmResponse(v2, nlmpPhrase)).toBe(true);
    } finally {
      vi.doUnmock("node:crypto");
      vi.resetModules();
    }
  });
});
