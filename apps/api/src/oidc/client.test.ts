/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import Fastify from "fastify";
import { afterAll, beforeAll, expect, it } from "vitest";
import { startFakeProvider } from "../../../../scripts/lib/fake-oidc-provider.mjs";
import { loadConsoleSettings } from "./config.js";
import { createOidcClient, ProviderError } from "./client.js";

let provider: Awaited<ReturnType<typeof startFakeProvider>>;
beforeAll(async () => { provider = await startFakeProvider(); });
afterAll(async () => { await provider?.close(); });
function client(method = "basic") {
  provider.fail(null);
  return createOidcClient(loadConsoleSettings({
    F0_OIDC_ISSUER: provider.issuer, F0_OIDC_CLIENT_ID: "client", F0_OIDC_CLIENT_SECRET: "fixture",
    F0_OIDC_TOKEN_AUTH_METHOD: method, F0_CONSOLE_URL: "http://127.0.0.1", F0_OIDC_ROLE_MAP: "admin=a",
  }).oidc!, Fastify().log);
}

async function begin(c: ReturnType<typeof client>, stepUp = false) {
  const tx = await c.begin({ stepUp });
  const res = await fetch(tx.url, { redirect: "manual" });
  return { tx, url: new URL(res.headers.get("location")!) };
}

it.each(["basic", "post"])("verifies a %s sign-in and bounds display fields", async method => {
  provider.setUser({ sub: "1", roles: ["a"], name: "x".repeat(300), authTime: 123 });
  const c = client(method);
  const { tx, url } = await begin(c, true);
  expect(Object.fromEntries(provider.authorizeRequests.at(-1)!)).toMatchObject({
    prompt: "login", max_age: "0", code_challenge_method: "S256",
  });
  expect(await c.complete(url, tx)).toEqual({ issuer: provider.issuer, subject: "1", email: null,
    name: "x".repeat(256), roleClaim: ["a"], authTime: 123 });
});

it.each(["state", "nonce", "bad_signature", "token"] as const)("rejects %s", async failure => {
  const c = client();
  const { url, tx } = await begin(c);
  if (failure === "state" || failure === "nonce") tx[failure] = "wrong";
  else provider.fail(failure);
  await expect(c.complete(url, tx)).rejects.toThrow(ProviderError);
});

it("retries failed discovery", async () => {
  const c = client();
  provider.fail("discovery");
  await expect(c.begin({ stepUp: false })).rejects.toThrow(ProviderError);
  provider.fail(null);
  await expect(c.begin({ stepUp: false })).resolves.toHaveProperty("url");
});

it("times out a hung token request", async () => {
  const c = client();
  const { url, tx } = await begin(c);
  provider.fail("hang");
  const start = Date.now();
  await expect(c.complete(url, tx)).rejects.toThrow(ProviderError);
  expect(Date.now() - start).toBeLessThan(11000);
});
