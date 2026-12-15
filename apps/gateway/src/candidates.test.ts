/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import net from "node:net";
import type http from "node:http";
import { TOKEN_ID_MAX_LENGTH, type TriggerEvent } from "@f0/deception-shared";
import { artifactResponder } from "./artifacts.js";
import { isTokenId, tokenIdCandidates } from "./candidates.js";

const BASE = ["tokens.example.com"];
const ID = "abc234defghj";

const base = { tokenHint: "x", timestamp: "2026-12-11T00:00:00.000Z", sourceIp: "192.0.2.1" };
const httpEvent = (host: string, path: string): TriggerEvent => ({
  ...base,
  kind: "http",
  http: { method: "GET", host, path },
});
const dnsEvent = (queryName: string): TriggerEvent => ({ ...base, kind: "dns", dns: { queryName, queryType: "A" } });
const smtpEvent = (to: string): TriggerEvent => ({ ...base, kind: "smtp", smtp: { from: "a@example.com", to } });

afterEach(() => vi.unstubAllGlobals());

describe("isTokenId", () => {
  it("takes only the id alphabet, up to the id length", () => {
    expect(isTokenId(ID)).toBe(true);
    expect(isTokenId("a".repeat(TOKEN_ID_MAX_LENGTH))).toBe(true);
    for (const bad of ["", ".", "..", "a".repeat(TOKEN_ID_MAX_LENGTH + 1), "ABC234", "abc.def", "abc/def", "a%2fb", "mail", "t0", "a b"]) {
      expect(isTokenId(bad), JSON.stringify(bad)).toBe(false);
    }
  });
});

describe("tokenIdCandidates", () => {
  it("answers the labels of an HTTP host that have the id shape, and no other", () => {
    expect(tokenIdCandidates(httpEvent(`${ID}.tokens.example.com`, "/"), BASE)).toEqual([ID]);
    // `mail`, `cdn-1` and `x_y` cannot be ids (the alphabet has no i, l, o,
    // 0 or 1, and no punctuation): never forwarded, never looked up.
    expect(tokenIdCandidates(httpEvent(`mail.cdn-1.x_y.${ID}.tokens.example.com`, "/"), BASE)).toEqual([ID]);
    expect(tokenIdCandidates(httpEvent("tokens.example.com", "/"), BASE)).toEqual([]);
    expect(tokenIdCandidates(httpEvent("other.example.net", `/${ID}/pixel.gif`), BASE)).toEqual([]);
  });

  it("takes the first path segment on a base domain only when it has the id shape", () => {
    expect(tokenIdCandidates(httpEvent("tokens.example.com", `/${ID}/pixel.gif?x=1`), BASE)).toEqual([ID]);
    for (const path of ["/../site", "/./site", "/%2e%2e/site", "/..%2f/site", `/${"a".repeat(TOKEN_ID_MAX_LENGTH + 1)}/r`, "/ABC234/r", "/a.b/r", "//", "/"]) {
      expect(tokenIdCandidates(httpEvent("tokens.example.com", path), BASE), path).toEqual([]);
    }
  });

  it("an upper-case host reaches it lowercased, as the listeners deliver it, and is a candidate", () => {
    // The HTTP and DNS listeners lowercase the name before any event exists.
    const host = `${ID.toUpperCase()}.TOKENS.EXAMPLE.COM`.toLowerCase();
    expect(tokenIdCandidates(httpEvent(host, "/"), BASE)).toEqual([ID]);
    expect(tokenIdCandidates(dnsEvent(host), BASE)).toEqual([ID]);
    // An id that was not lowercased is not an id.
    expect(tokenIdCandidates(dnsEvent(`${ID.toUpperCase()}.tokens.example.com`), BASE)).toEqual([]);
  });

  it("a DNS name of 127 labels gives only the labels with the id shape, each once", () => {
    // 122 one-character labels that cannot be ids (0 and 1 are not in the
    // alphabet), one id twice, then the three labels of the base domain.
    const junk = Array.from({ length: 122 }, (_, i) => (i % 2 === 0 ? "0" : "1"));
    const labels = [...junk.slice(0, 60), ID, ...junk.slice(60), ID, "tokens", "example", "com"];
    expect(labels.length).toBe(127);
    expect(tokenIdCandidates(dnsEvent(labels.join(".")), BASE)).toEqual([ID]);
    // Labels that do have the shape are all candidates: the API decides.
    expect(tokenIdCandidates(dnsEvent(`aa.bb.${ID}.tokens.example.com`), BASE)).toEqual(["aa", "bb", ID]);
  });

  it("drops an over-long label, a dot-only name and an empty label", () => {
    const long = "a".repeat(TOKEN_ID_MAX_LENGTH + 1);
    expect(tokenIdCandidates(dnsEvent(`${long}.tokens.example.com`), BASE)).toEqual([]);
    expect(tokenIdCandidates(dnsEvent("..tokens.example.com"), BASE)).toEqual([]);
    expect(tokenIdCandidates(dnsEvent(`.${ID}..tokens.example.com`), BASE)).toEqual([ID]);
  });

  it("takes an SMTP recipient's local part only when it has the id shape", () => {
    expect(tokenIdCandidates(smtpEvent(`${ID}@mail.example.com`), BASE)).toEqual([ID]);
    for (const to of ["..@mail.example.com", "a.b@mail.example.com", "postmaster@mail.example.com", "@mail.example.com", "a/b@mail.example.com"]) {
      expect(tokenIdCandidates(smtpEvent(to), BASE), to).toEqual([]);
    }
  });
});

describe("artifact responder", () => {
  function responder() {
    const urls: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      urls.push(String(url));
      return new Response("nothing", { status: 404 });
    });
    const respond = artifactResponder({
      gatewayOrigin: "http://gw.test",
      apiBaseUrl: "http://api.test",
      apiInternalSecret: "s".repeat(24),
      trustedProxies: new net.BlockList(),
    });
    const hit = async (url: string) => {
      const answer: { body?: string; status?: number; headers?: Record<string, string> } = {};
      const req = { url, headers: {}, socket: { remoteAddress: "192.0.2.1" } } as unknown as http.IncomingMessage;
      const res = {
        writeHead: (status: number, headers: Record<string, string>) => {
          answer.status = status;
          answer.headers = headers;
          return res;
        },
        end: (body: string) => {
          answer.body = body;
          return res;
        },
      } as unknown as http.ServerResponse;
      const handled = await respond(req, res);
      return { handled, ...answer };
    };
    return { urls, hit };
  }

  it("renders only supported command names, including the default", async () => {
    const { hit, urls } = responder();
    const cmd = `/${ID}/cmd`;
    const defaultBody = (await hit(cmd)).body;
    expect(defaultBody).toContain("eth0:");
    expect((await hit(`${cmd}/ifconfig`)).body).toBe(defaultBody);
    expect((await hit(`${cmd}/ipconfig`)).body).toContain("Ethernet adapter");
    expect((await hit(`${cmd}/cat_etc_shadow`)).body).toContain("root:*:");
    const whoami = (await hit(`${cmd}/whoami`)).body;
    expect(whoami).toContain("svc_backup");
    expect(whoami).toContain("&lt;!-- request from 192.0.2.1 --&gt;");
    for (const name of ["unknown", "constructor", "toString", "__proto__"]) {
      expect((await hit(`${cmd}/${name}`)).body, name).toContain("command not found");
    }
    expect(urls).toEqual([]);
  });

  it("asks the API nothing for a first segment that is not a token id", async () => {
    const { urls, hit } = responder();
    for (const first of ["..", ".", "%2e%2e", "ABC234", "a".repeat(TOKEN_ID_MAX_LENGTH + 1), "a.b", "t0"]) {
      // What a caller sees is what an unknown token id gives: no page, no
      // image, and the neutral redirect.
      expect(await hit(`/${first}/site`), first).toEqual({ handled: false });
      expect(await hit(`/${first}/image`), first).toEqual({ handled: false });
      const redirect = await hit(`/${first}/r`);
      expect(redirect.status, first).toBe(302);
      expect(redirect.headers?.["location"], first).toBe("http://gw.test/landed");
    }
    expect(urls).toEqual([]);
  });

  it("asks the API for a token id, with the id as one path segment", async () => {
    const { urls, hit } = responder();
    expect(await hit(`/${ID}/site`)).toEqual({ handled: false });
    expect(await hit(`/${ID}/image`)).toEqual({ handled: false });
    expect((await hit(`/${ID}/r`)).headers?.["location"]).toBe("http://gw.test/landed");
    expect(urls).toEqual([
      `http://api.test/api/v1/tokens/${ID}/internal-page`,
      `http://api.test/api/v1/tokens/${ID}/internal-image`,
      `http://api.test/api/v1/tokens/${ID}/internal-config`,
    ]);
  });
});
