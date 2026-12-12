/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createCipheriv, createHmac, randomBytes, randomInt } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { hashEquals } from "./secret-compare.js";
import {
  MAX_HASHCAT_LINE,
  MAX_NTLM_NAME,
  MAX_NTLM_PASSWORD,
  MIN_NTLM_PASSWORD,
  md4,
  ntlmV1Response,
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
// OpenSSL's MD4 and DES and Python's hmac before it was written down. The
// word has 8 characters: the computations are checked against it, and the
// verifier refuses it as a candidate (MIN_NTLM_PASSWORD).
const nlmpPhrase = "Pass" + "word";
const nlmpChallengeHex = "0123456789abcdef";
const nlmpLmHex = "98def7b87f88aa5dafe2df779688a172def11c7d5ccdef13";
const nlmpNtHex = "67c43011f30298a2ad35ece64f16331c44bdbed927841f94";
const nlmpV1Line = `User::Domain:${nlmpLmHex}:${nlmpNtHex}:${nlmpChallengeHex}`;
const nlmpEssLmHex = "aaaaaaaaaaaaaaaa00000000000000000000000000000000";
const nlmpEssNtHex = "7537f803ae367128ca458204bde7caf81e97ed2683267232";
const nlmpEssLine = `User::Domain:${nlmpEssLmHex}:${nlmpEssNtHex}:${nlmpChallengeHex}`;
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
// and domains are the fake ones the agent's own tests use; every phrase has
// at least MIN_NTLM_PASSWORD characters and is built at run time.
const astral = "\u{1D49C}"; // MATHEMATICAL SCRIPT CAPITAL A, two UTF-16 units
const deseretSmallH = "\u{10428}"; // has an uppercase form; Samba leaves it
const twelve = () => "x".repeat(12);
const realClients: { name: string; line: string; phrase: () => string }[] = [
  {
    name: "smbclient NTLMv2",
    line: "alice::WORKGROUP:9c089c003b6d40a9:de7ed8931ffdc19e04814fac63d08e5c:0101000000000000ccf38a6bf989dd01b1f628230929340a000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: twelve,
  },
  {
    name: "smbclient NTLMv2, user Alice and domain Corp given on the command line (the client sent CORP)",
    line: "Alice::CORP:8f696ddf43743ca5:682e36e096c9863c77619442a90e2c62:01010000000000000e538f6bf989dd01e4a099e9b420a529000000000200080043004f005200500000000000",
    phrase: twelve,
  },
  {
    name: "smbclient NTLMv2, a Latin-1 user name",
    line: "josé::WORKGROUP:4db296e17ea82330:c14a847e9694945458ef777c0cc17d26:01010000000000006278936bf989dd0137430fdbab98a562000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: twelve,
  },
  {
    name: "smbclient NTLMv2, a non-ASCII password",
    line: "alice::WORKGROUP:6a3e5f0c3488b8ce:d97b89ddbba4b27993cf0841d4cde90c:01010000000000007ed1966bf989dd0189be20513dc9623e000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: () => "pässwörd€".repeat(2),
  },
  {
    name: "smbclient NTLMv2, a password with characters outside the BMP",
    line: "alice::WORKGROUP:53b18826eed9956b:f935d770d63b7225537c121f424bb668:0101000000000000809e9a6bf989dd017d3824a0d379ea1e000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: () => `p${astral}ss`.repeat(3),
  },
  {
    name: "smbclient NTLMv2, a password of 20 characters",
    line: "alice::WORKGROUP:d391bf2670409fe2:c9ef20e7bc0076ab1dc19efced9d7665:01010000000000003e01865cf789dd01f0a75dbe6ba44ab2000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: () => "x".repeat(20),
  },
  {
    name: "smbclient NTLMv2, a digraph letter in the user name",
    line: "ǆanko::WORKGROUP:490e68db70e44221:7c6793bcfcc7746f3b9f5639f2027340:0101000000000000003e9e6bf989dd01b4163b8ff6b4a427000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: twelve,
  },
  {
    name: "smbclient NTLMv2, ß in the user name (no one-character uppercase)",
    line: "ßtraße::WORKGROUP:ca02f2e012dc8d0c:6f73382598828ea0964713d0d48bc9ba:01010000000000002ceba16bf989dd0135ef368c11dd692d000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: twelve,
  },
  {
    name: "smbclient NTLMv2, a dotless i in the user name (Samba leaves it)",
    line: "ıvan::WORKGROUP:9145c21b73c76aa6:3b4e14b0df19d03de7203163c04e4cdc:01010000000000007283a56bf989dd018bef1fac55848cd8000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: twelve,
  },
  {
    name: "smbclient NTLMv2, a Cyrillic letter Samba's table predates",
    line: "ѐlena::WORKGROUP:b49eec8baa9b4708:b9efb88d98f4f7e24808d4fbe6028c2d:01010000000000002068a96bf989dd0153ee31683813e661000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: twelve,
  },
  {
    name: "smbclient NTLMv2, a user name outside the BMP (surrogate pair, not upper-cased)",
    line: `${deseretSmallH}lice::WORKGROUP:6428271bcb8a34d7:4d85f6c60d189de3a6739a46f80567c0:010100000000000052e7ac6bf989dd01fb0d1e2e490e73a4000000000200120057004f0052004b00470052004f005500500000000000`,
    phrase: twelve,
  },
  {
    name: "smbclient NTLMv2, user and password both outside the BMP",
    line: `${deseretSmallH}lice::WORKGROUP:3fda1e6b4c37779b:6cb05adfc1d0d8468948b5b6bf238319:01010000000000002a25b06bf989dd015413b3e0b1b161fa000000000200120057004f0052004b00470052004f005500500000000000`,
    phrase: () => `p${astral}ss`.repeat(3),
  },
  {
    name: "smbclient NTLMv2, a Greek letter with ypogegrammeni (Samba leaves it)",
    line: "ᾳlice::WORKGROUP:d99834f21b9679c0:d21c18b3688e1afc82832c4562b3cef4:0101000000000000b697bb6bf989dd0193bf00a407128875000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: twelve,
  },
  {
    name: "smbclient NTLMv2, ŉ in the user name (no simple uppercase)",
    line: "ŉalice::WORKGROUP:0ee852bbcb68e6c9:fdb51185f1f047f8fd6c783f987d77da:01010000000000008e4dbf6bf989dd01791c62b9e6efe355000000000200120057004f0052004b00470052004f005500500000000000",
    phrase: twelve,
  },
  {
    name: "smbclient NTLMv1 (client ntlmv2 auth = no; the LM field repeats the NT response)",
    line: "alice::WORKGROUP:5ebf073106196db6efa113f776b2bcc79e4efbcb98634aff:5ebf073106196db6efa113f776b2bcc79e4efbcb98634aff:c00d8ad83544b6ed",
    phrase: twelve,
  },
  {
    name: "smbclient NTLMv1 with an LM response (client lanman auth = yes)",
    line: "alice::WORKGROUP:fc8ea80e4ec04d0bdcbe9338e172c293e7a9729e1b76c568:d5b161c7536e0bfea601473a3976b19832467c18c6a82013:b16d0548f42d7a17",
    phrase: twelve,
  },
  {
    name: "smbclient NTLMv1, a password of 20 characters",
    line: "alice::WORKGROUP:a2e21bdb5041ad4c0847a533c6886bbfeb6e084a30d2e0b2:a2e21bdb5041ad4c0847a533c6886bbfeb6e084a30d2e0b2:f22633de33e568c1",
    phrase: () => "x".repeat(20),
  },
  {
    name: "wget NTLMv1",
    line: "alice::CORP:83068c6339fb4283bd6a6c908c35ad37fba8170612aa6974:6c9eb492fc81e339ca7361d0695651ab388a3a02e83be6a2:9936cfe453af918f",
    phrase: twelve,
  },
  {
    name: "wget NTLMv1, a second challenge",
    line: "alice::CORP:c1ecd1c885aacad7d35bb990edaac6d4c7d4b85bc46b2271:4e2ea3cf90068599aa43793e88b427aebadf3b592cb71931:e03d0765298a65b2",
    phrase: twelve,
  },
];

// smbclient with an empty password: a real NTLMv2 response to "".
const emptyPhraseLine =
  "alice::WORKGROUP:9abd07927c01a578:4a014c4a78adbbab7f702220e46bed52:01010000000000005c8a69d2f689dd01a430c40febd80a1a000000000200120057004f0052004b00470052004f005500500000000000";
// smbclient with the one-character password "x", NTLMv2 and NTLMv1.
const shortPhraseV2Line =
  "alice::WORKGROUP:2eb3734c33bb191a:d6971183500d3ae32ecc66703f7283f0:010100000000000096c174cef689dd01c04b627ab2007d2b000000000200120057004f0052004b00470052004f005500500000000000";
const shortPhraseV1Line =
  "alice::WORKGROUP:ee42a0e7a95fb58c826c0cda2db05d67871e7a11da243ef9:ee42a0e7a95fb58c826c0cda2db05d67871e7a11da243ef9:827cbd3892a6657e";

const phrase16 = () => randomBytes(12).toString("base64url");

/** A v2 line made here: a random challenge and blob, the proof from ntowfV2. */
function makeV2Line(phrase: string, user: string, domain: string, blobBytes = 28 + randomInt(0, 200)) {
  const challenge = randomBytes(8);
  const blob = Buffer.concat([Buffer.from("0101000000000000", "hex"), randomBytes(blobBytes - 8)]);
  const proof = createHmac("md5", ntowfV2(phrase, user, domain)).update(challenge).update(blob).digest();
  return `${user}::${domain}:${hex(challenge)}:${hex(proof)}:${hex(blob)}`;
}

/** A v1 line made here, with or without ESS, the response from ntlmV1Response. */
function makeV1Line(phrase: string, ess: boolean) {
  const challenge = randomBytes(8);
  const lm = ess ? Buffer.concat([randomBytes(8), Buffer.alloc(16)]) : randomBytes(24);
  return `alice::CORP:${hex(lm)}:${hex(ntlmV1Response(phrase, challenge, lm))}:${hex(challenge)}`;
}

function wellFormed(c: HashcatCapture): boolean {
  if (c.user.length === 0 || c.user.length > MAX_NTLM_NAME || c.domain.length > MAX_NTLM_NAME) return false;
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

describe("the MS-NLMP examples", () => {
  it("computes the NTLMv1 response of MS-NLMP 4.2.2", () => {
    const challenge = Buffer.from(nlmpChallengeHex, "hex");
    expect(hex(ntlmV1Response(nlmpPhrase, challenge, Buffer.from(nlmpLmHex, "hex")))).toBe(nlmpNtHex);
    expect(hex(ntlmV1Response("password", challenge, Buffer.from(nlmpLmHex, "hex")))).not.toBe(nlmpNtHex);
  });

  it("computes the NTLMv1 response with ESS of MS-NLMP 4.2.3", () => {
    const challenge = Buffer.from(nlmpChallengeHex, "hex");
    expect(hex(ntlmV1Response(nlmpPhrase, challenge, Buffer.from(nlmpEssLmHex, "hex")))).toBe(nlmpEssNtHex);
    // Read without ESS, the same response is not this one: the challenge
    // really is MD5(server challenge ‖ client challenge)[0..8].
    const lmNotZero = Buffer.from(nlmpEssLmHex.replace(/0$/, "1"), "hex");
    expect(hex(ntlmV1Response(nlmpPhrase, challenge, lmNotZero))).not.toBe(nlmpEssNtHex);
  });

  it("computes the NTProofStr of MS-NLMP 4.2.4", () => {
    const proof = createHmac("md5", ntowfV2(nlmpPhrase, "User", "Domain"))
      .update(Buffer.from(nlmpChallengeHex + nlmpBlobHex, "hex"))
      .digest("hex");
    expect(proof).toBe(nlmpProofHex);
  });

  it("refuses the examples' 8-character word as a candidate, though the responses are its own", () => {
    for (const line of [nlmpV1Line, nlmpEssLine, nlmpV2Line("User", "Domain")]) {
      expect(verifyNtlmResponse(parsed(line), nlmpPhrase)).toBe(false);
    }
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

  // The agent's own line for a user and a domain both outside the BMP, as
  // it decodes them from the AUTHENTICATE message (made and checked by
  // TestANameOutsideTheBMPReachesTheLineWhole in
  // agent/internal/sensors/ntlm_nonbmp_test.go).
  it("the agent's line for a user and a domain outside the BMP", () => {
    const capture = parsed(
      `${deseretSmallH}lice::C${astral}RP:6b1f520e93c427a8:c4ca1537ce965562ca64a18f7aed5c8b:010100000000000000803ed5deb19d0121436587a9cbed0f0000000000000000`,
    );
    expect(verifyNtlmResponse(capture, twelve())).toBe(true);
    expect(verifyNtlmResponse(capture, twelve() + "y")).toBe(false);
  });

  it("a v2 line whose challenge was changed no longer verifies", () => {
    const first = realClients[0];
    if (first === undefined) throw new Error("no fixture");
    const tampered = first.line.replace(":9c089c003b6d40a9:", ":9c089c003b6d40a8:");
    expect(verifyNtlmResponse(parsed(tampered), first.phrase())).toBe(false);
  });

  it("an empty password never verifies, though the client really answered with it", () => {
    const capture = parsed(emptyPhraseLine);
    if (capture.version !== 2) throw new Error("premise");
    // The premise: the proof is the empty password's.
    const proofFromEmpty = createHmac("md5", ntowfV2("", "alice", "WORKGROUP"))
      .update(capture.serverChallenge)
      .update(capture.blob)
      .digest();
    expect(hex(proofFromEmpty)).toBe(hex(capture.proof));
    expect(verifyNtlmResponse(capture, "")).toBe(false);
  });

  it("a candidate under MIN_NTLM_PASSWORD never verifies, though the client really answered with it", () => {
    expect(MIN_NTLM_PASSWORD).toBe(12);
    const v2 = parsed(shortPhraseV2Line);
    const v1 = parsed(shortPhraseV1Line);
    if (v1.version !== 1) throw new Error("premise");
    expect(hex(ntlmV1Response("x", v1.serverChallenge, v1.lmResponse))).toBe(hex(v1.ntResponse)); // the premise
    expect(verifyNtlmResponse(v2, "x")).toBe(false);
    expect(verifyNtlmResponse(v1, "x")).toBe(false);
  });
});

describe("verifyNtlmResponse: made here", () => {
  it("round-trips a capture made in the test", () => {
    const users = ["svc_backup", "Alice", "josé", `${deseretSmallH}lice`, "ǆanko", "ıvan"];
    for (let i = 0; i < 50; i++) {
      const phrase = randomBytes(9 + randomInt(0, 24)).toString("base64url");
      const user = users[i % users.length] ?? "alice";
      const capture = parsed(makeV2Line(phrase, user, i % 2 === 0 ? "CORP" : "ws01"));
      expect(verifyNtlmResponse(capture, phrase)).toBe(true);
      expect(verifyNtlmResponse(capture, phrase + "y")).toBe(false);
    }
  });

  it("verifies NTLMv1 with and without ESS for a candidate of the minimum length", () => {
    for (const ess of [true, false]) {
      const phrase = "x".repeat(MIN_NTLM_PASSWORD);
      const capture = parsed(makeV1Line(phrase, ess));
      expect(verifyNtlmResponse(capture, phrase)).toBe(true);
      expect(verifyNtlmResponse(capture, phrase + "y")).toBe(false);
    }
  });

  it("refuses a candidate one character under MIN_NTLM_PASSWORD, and verifies one of exactly that many", () => {
    const exactly = "x".repeat(MIN_NTLM_PASSWORD);
    const under = "x".repeat(MIN_NTLM_PASSWORD - 1);
    expect(verifyNtlmResponse(parsed(makeV2Line(exactly, "alice", "CORP")), exactly)).toBe(true);
    expect(verifyNtlmResponse(parsed(makeV2Line(under, "alice", "CORP")), under)).toBe(false);
    expect(verifyNtlmResponse(parsed(makeV1Line(under, true)), under)).toBe(false);
  });

  it("also accepts the current Unicode upper case of the user name, where Samba's older table differs", () => {
    // Samba leaves U+0450 alone; a client with a newer table sends a proof
    // over U+0400. The proof here is made with that newer table by hand.
    const phrase = phrase16();
    const challenge = randomBytes(8);
    const blob = randomBytes(40);
    const nt2 = createHmac("md5", ntowfV1(phrase)).update(Buffer.from("ЀLENA" + "CORP", "utf16le")).digest();
    const proof = createHmac("md5", nt2).update(challenge).update(blob).digest();
    const capture = parsed(`ѐlena::CORP:${hex(challenge)}:${hex(proof)}:${hex(blob)}`);
    expect(verifyNtlmResponse(capture, phrase)).toBe(true);
    expect(verifyNtlmResponse(capture, phrase + "y")).toBe(false);
  });

  it("verifies a line of exactly MAX_HASHCAT_LINE characters, and refuses one character more", () => {
    const phrase = phrase16();
    const prefix = "alice::CORP:".length + 16 + 1 + 32 + 1;
    const blobBytes = (MAX_HASHCAT_LINE - prefix) / 2;
    expect(Number.isInteger(blobBytes)).toBe(true);
    const line = makeV2Line(phrase, "alice", "CORP", blobBytes);
    expect(line.length).toBe(MAX_HASHCAT_LINE);
    expect(verifyNtlmResponse(parsed(line), phrase)).toBe(true);
    expect(parseHashcatLine("a" + line)).toBeNull();
  });

  it("verifies user and domain names of MAX_NTLM_NAME code units, and refuses one unit more", () => {
    const phrase = phrase16();
    const longest = "ı".repeat(MAX_NTLM_NAME);
    const line = makeV2Line(phrase, longest, longest);
    expect(verifyNtlmResponse(parsed(line), phrase)).toBe(true);
    expect(parseHashcatLine(makeV2Line(phrase, longest + "a", "CORP"))).toBeNull();
    expect(parseHashcatLine(makeV2Line(phrase, "alice", longest + "a"))).toBeNull();
    // A surrogate pair is two units.
    expect(parseHashcatLine(makeV2Line(phrase, "a".repeat(MAX_NTLM_NAME - 1) + deseretSmallH, "CORP"))).toBeNull();
    // A capture built by hand, past the parser, with a proof that is right
    // for its over-long name: still false.
    const right = parsed(makeV2Line(phrase, "alice", "CORP"));
    if (right.version !== 2) throw new Error("premise");
    for (const [user, domain] of [[longest + "a", "CORP"], ["alice", longest + "a"]] as const) {
      const proof = createHmac("md5", ntowfV2(phrase, user, domain)).update(right.serverChallenge).update(right.blob).digest();
      expect(verifyNtlmResponse({ ...right, user, domain, proof }, phrase)).toBe(false);
      expect(verifyNtlmResponse({ ...right, user: "alice", domain: "CORP", proof }, phrase)).toBe(false);
    }
  });

  it("refuses a password over MAX_NTLM_PASSWORD characters, and verifies one of exactly that many", () => {
    const longest = "x".repeat(MAX_NTLM_PASSWORD);
    expect(verifyNtlmResponse(parsed(makeV2Line(longest, "alice", "CORP")), longest)).toBe(true);
    const over = longest + "x";
    expect(verifyNtlmResponse(parsed(makeV2Line(over, "alice", "CORP")), over)).toBe(false);
  });

  it("verifies 16 candidates against the costliest accepted line in a few milliseconds", () => {
    // The bound Task 10 relies on: names of MAX_NTLM_NAME units that the two
    // tables spell differently, the rest of the line blob, the longest
    // password. Measured at about 1 ms on a development machine; the bound
    // here is loose so that a busy CI runner does not fail it.
    const phrase = "x".repeat(MAX_NTLM_PASSWORD);
    const name = "ı".repeat(MAX_NTLM_NAME);
    const prefix = name.length * 2 + 3 + 1 + 16 + 1 + 32 + 1;
    const capture = parsed(makeV2Line(phrase, name, name, Math.floor((MAX_HASHCAT_LINE - prefix) / 2)));
    const started = process.hrtime.bigint();
    for (let i = 0; i < 16; i++) verifyNtlmResponse(capture, phrase + String(i));
    expect(Number(process.hrtime.bigint() - started) / 1e6).toBeLessThan(100);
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
    expect(hex(v1.lmResponse)).toBe(nlmpLmHex);
    expect(hex(v1.ntResponse)).toBe(nlmpNtHex);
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
      ["a blob shorter than 28 bytes", v2.slice(0, -nlmpBlobHex.length) + "00".repeat(27)],
      ["a v2 challenge of 7 bytes", v2.replace(nlmpChallengeHex, "0123456789abcd")],
      ["a v2 proof of 15 bytes", v2.replace(nlmpProofHex, nlmpProofHex.slice(2))],
      ["a v1 LM response of 23 bytes", nlmpV1Line.replace("98def7", "98de")],
      ["a v1 NT response of 25 bytes", nlmpV1Line.replace("67c430", "0067c430")],
      ["a v1 challenge of 9 bytes", nlmpV1Line + "00"],
      ["hashcat's own v1 order (challenge third)", nlmpV1Line.replace(/:([0-9a-f]+):([0-9a-f]+):([0-9a-f]+)$/, ":$3:$1:$2")],
      ["spaces around a field", v2.replace(`:${nlmpProofHex}:`, `: ${nlmpProofHex}:`)],
      ["a trailing newline", v2 + "\n"],
      ["a user over MAX_NTLM_NAME", nlmpV2Line("u".repeat(MAX_NTLM_NAME + 1), "Domain")],
      ["a domain over MAX_NTLM_NAME", nlmpV2Line("User", "d".repeat(MAX_NTLM_NAME + 1))],
    ];
    for (const [name, line] of refused) expect(parseHashcatLine(line), name).toBeNull();
    // 28 bytes, the shortest blob the agent writes, is accepted.
    expect(parseHashcatLine(v2.slice(0, -nlmpBlobHex.length) + "00".repeat(28))).not.toBeNull();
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
    const candidate = "x".repeat(MIN_NTLM_PASSWORD);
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
        verifyNtlmResponse(capture, candidate);
      }
    }
  });
});

describe("verifyNtlmResponse: hostile input, comparison and logging", () => {
  it("returns false, without throwing, for a capture of the wrong shape or a password that is not a string", () => {
    const v2Client = realClients[0];
    const v1Client = realClients.find((c) => c.name === "wget NTLMv1");
    if (v2Client === undefined || v1Client === undefined) throw new Error("no fixture");
    const v2 = parsed(v2Client.line);
    const v1 = parsed(v1Client.line);
    // The premise: unchanged, both verify.
    expect(verifyNtlmResponse(v2, v2Client.phrase())).toBe(true);
    expect(verifyNtlmResponse(v1, v1Client.phrase())).toBe(true);
    const bad: [unknown, string][] = [
      [{ ...v2, proof: Buffer.alloc(15) }, v2Client.phrase()],
      [{ ...v2, serverChallenge: Buffer.alloc(9) }, v2Client.phrase()],
      [{ ...v2, blob: Buffer.alloc(27) }, v2Client.phrase()],
      [{ ...v2, blob: Buffer.alloc(MAX_HASHCAT_LINE) }, v2Client.phrase()],
      [{ ...v2, user: "" }, v2Client.phrase()],
      [{ ...v2, user: "a".repeat(MAX_NTLM_NAME + 1) }, v2Client.phrase()],
      [{ ...v2, domain: "d".repeat(MAX_NTLM_NAME + 1) }, v2Client.phrase()],
      [{ ...v2, user: 7 }, v2Client.phrase()],
      [{ ...v2, proof: v2Client.line.split(":")[4] }, v2Client.phrase()],
      [{ ...v1, ntResponse: Buffer.alloc(23) }, v1Client.phrase()],
      [{ ...v1, lmResponse: Buffer.alloc(25) }, v1Client.phrase()],
      [{ ...v1, version: 3 }, v1Client.phrase()],
      [null, v1Client.phrase()],
      [undefined, v1Client.phrase()],
      [{}, v1Client.phrase()],
    ];
    for (const [capture, phrase] of bad) {
      expect(verifyNtlmResponse(capture as HashcatCapture, phrase)).toBe(false);
    }
    expect(verifyNtlmResponse(v2, 123456789012 as unknown as string)).toBe(false);
    expect(verifyNtlmResponse(v1, undefined as unknown as string)).toBe(false);
  });

  it("compares through hashEquals, on equal-length digests, with no early answer", () => {
    const spy = vi.mocked(hashEquals);
    const phrase = phrase16();
    const line = makeV2Line(phrase, "alice", "CORP");
    const proofHex = line.split(":")[4] ?? "";
    // A proof wrong in its first byte and one wrong in its last both reach the
    // full-length comparison.
    const first = line.replace(`:${proofHex}:`, `:${proofHex.startsWith("00") ? "11" : "00"}${proofHex.slice(2)}:`);
    const last = line.replace(`:${proofHex}:`, `:${proofHex.slice(0, -2)}${proofHex.endsWith("00") ? "11" : "00"}:`);
    for (const l of [first, last, line]) {
      spy.mockClear();
      verifyNtlmResponse(parsed(l), phrase);
      expect(spy.mock.calls.length).toBeGreaterThan(0);
      for (const [a, b] of spy.mock.calls) {
        expect(a.length).toBe(32);
        expect(b.length).toBe(32);
      }
    }
    spy.mockClear();
    verifyNtlmResponse(parsed(makeV1Line(phrase, false)), phrase + "y");
    expect(spy.mock.calls.map(([a, b]) => [a.length, b.length])).toEqual([[48, 48]]);
    // A user name both tables upper-case alike is computed once; one they
    // differ on is computed both ways, and both are compared whatever the first says.
    spy.mockClear();
    verifyNtlmResponse(parsed(makeV2Line(phrase, "ѐlena", "CORP")), phrase);
    expect(spy.mock.calls.length).toBe(2);
  });

  it("logs nothing, and no thrown or logged text holds the password or the hash", () => {
    const sinks = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m));
    const phrase = phrase16();
    const line = makeV2Line(phrase, "alice", "CORP");
    verifyNtlmResponse(parsed(line), phrase);
    verifyNtlmResponse(parsed(line), phrase + "y");
    verifyNtlmResponse(parsed(makeV1Line(phrase, false)), phrase);
    verifyNtlmResponse(parsed(makeV1Line(phrase, true)), phrase);
    verifyNtlmResponse(parsed(nlmpV1Line), phrase);
    parseHashcatLine(line + "g");
    for (const sink of sinks) expect(sink).not.toHaveBeenCalled();
  });

  it("when the runtime has no des-ede3-ecb, v1 returns false and logs once, without the password or the hash; v2 still works", async () => {
    const v1Line = makeV1Line("x".repeat(MIN_NTLM_PASSWORD), false);
    const essLine = makeV1Line("x".repeat(MIN_NTLM_PASSWORD), true);
    const phrase = phrase16();
    const v2Line = makeV2Line(phrase, "alice", "CORP");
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
      const v1 = fresh.parseHashcatLine(v1Line);
      const ess = fresh.parseHashcatLine(essLine);
      const v2 = fresh.parseHashcatLine(v2Line);
      if (v1 === null || ess === null || v2 === null) throw new Error("did not parse");
      expect(fresh.verifyNtlmResponse(v1, "x".repeat(MIN_NTLM_PASSWORD))).toBe(false);
      expect(fresh.verifyNtlmResponse(ess, "x".repeat(MIN_NTLM_PASSWORD))).toBe(false);
      expect(warn).toHaveBeenCalledTimes(1);
      const said = warn.mock.calls.flat().map(String).join(" ");
      expect(said).not.toContain("xxxx");
      expect(said).not.toContain(hex(ntowfV1("x".repeat(MIN_NTLM_PASSWORD))).slice(0, 8));
      expect(said).not.toContain(v1Line.split(":")[4]?.slice(0, 8));
      expect(fresh.verifyNtlmResponse(v2, phrase)).toBe(true);
    } finally {
      vi.doUnmock("node:crypto");
      vi.resetModules();
    }
  });
});
