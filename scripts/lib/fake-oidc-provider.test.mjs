/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import test from "node:test";
import assert from "node:assert/strict";
import { startFakeProvider } from "./fake-oidc-provider.mjs";

test("the loopback provider enforces client authentication and PKCE", async t => {
  const provider = await startFakeProvider({ clientId: "client", clientSecret: "fixture" });
  t.after(() => provider.close());
  for (const secret of ["wrong", "fixture"]) {
    const url = new URL("/authorize", provider.issuer);
    url.search = new URLSearchParams({
      client_id: "client", redirect_uri: "http://127.0.0.1/callback", state: "s", nonce: "n",
      code_challenge: "incorrect", code_challenge_method: "S256",
    });
    const redirect = await fetch(url, { redirect: "manual" });
    const params = new URL(redirect.headers.get("location")).searchParams;
    assert.equal(params.get("state"), "s");
    const response = await fetch(provider.issuer + "/token", {
      method: "POST", body: new URLSearchParams({
        client_id: "client", client_secret: secret, code: params.get("code"),
        redirect_uri: "http://127.0.0.1/callback", code_verifier: "verifier",
      }),
    });
    assert.equal(response.status, secret === "wrong" ? 401 : 400);
  }
});
