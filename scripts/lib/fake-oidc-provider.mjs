/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createServer } from "node:http";
import { createHash, randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

const requireApi = createRequire(new URL("../../apps/api/package.json", import.meta.url));
const { SignJWT, generateKeyPair, exportJWK } = await import(pathToFileURL(requireApi.resolve("jose")).href);

export async function startFakeProvider({ clientId = "client", clientSecret = "fixture" } = {}) {
  const alg = "RS256";
  const { publicKey, privateKey } = await generateKeyPair(alg);
  const jwk = { ...await exportJWK(publicKey), alg, kid: "test" };
  const authorizeRequests = [];
  const codes = new Map();
  let user = { sub: "1", roles: ["admin"] };
  let failure = null;
  let issuer;

  const server = createServer(async (req, res) => {
    const { pathname, searchParams } = new URL(req.url, issuer);
    const send = (status, data) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(data));
    };
    if (pathname === "/.well-known/openid-configuration") {
      if (failure === "discovery") return send(503, {});
      return send(200, { issuer, authorization_endpoint: issuer + "/authorize",
        token_endpoint: issuer + "/token", jwks_uri: issuer + "/jwks",
        response_types_supported: ["code"], subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: [alg] });
    }
    if (pathname === "/jwks") return send(200, { keys: [jwk] });
    if (pathname === "/authorize") {
      authorizeRequests.push(searchParams);
      const params = Object.fromEntries(searchParams);
      if (params.client_id !== clientId || params.code_challenge_method !== "S256" ||
          !params.code_challenge || !URL.canParse(params.redirect_uri)) return send(400, {});
      const target = new URL(params.redirect_uri);
      const code = randomBytes(32).toString("base64url");
      codes.set(code, { params, user });
      target.searchParams.set("state", params.state);
      target.searchParams.set("code", code);
      res.writeHead(302, { location: target.href });
      return res.end();
    }
    if (pathname !== "/token" || req.method !== "POST") return send(404, {});
    if (failure === "hang") return;
    if (failure === "token") return send(400, { error: "invalid_grant" });
    let body = "";
    for await (const chunk of req) body += chunk;
    const form = Object.fromEntries(new URLSearchParams(body));
    const basic = "Basic " + Buffer.from(clientId + ":" + clientSecret).toString("base64");
    if (req.headers.authorization !== basic && (form.client_id !== clientId || form.client_secret !== clientSecret)) {
      return send(401, { error: "invalid_client" });
    }
    const grant = codes.get(form.code);
    codes.delete(form.code);
    if (!grant || form.redirect_uri !== grant.params.redirect_uri || !form.code_verifier ||
        createHash("sha256").update(form.code_verifier).digest("base64url") !== grant.params.code_challenge) {
      return send(400, { error: "invalid_grant" });
    }
    const { authTime = Math.floor(Date.now() / 1000), ...claims } = grant.user;
    const key = failure === "bad_signature" ? (await generateKeyPair(alg)).privateKey : privateKey;
    const token = await new SignJWT({ ...claims, nonce: grant.params.nonce, auth_time: authTime ?? undefined })
      .setProtectedHeader({ alg, kid: jwk.kid }).setIssuer(issuer).setAudience(clientId)
      .setIssuedAt().setExpirationTime("5m").sign(key);
    return send(200, { id_token: token, token_type: "Bearer", access_token: "fixture" });
  });
  await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
  issuer = "http://127.0.0.1:" + server.address().port;
  return {
    issuer, authorizeRequests,
    setUser(next) { user = next; },
    fail(at) { failure = at; },
    close() {
      return new Promise(resolve => {
        server.close(resolve);
        server.closeAllConnections();
      });
    },
  };
}
