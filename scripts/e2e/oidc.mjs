/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { startFakeProvider } from "../lib/fake-oidc-provider.mjs";
import { enterPrivateNetns } from "./netns.mjs";
import { createStack, freeTcpPort, ROOT, stopChild, waitUntil } from "./stack.mjs";

await enterPrivateNetns({ script: import.meta.url, hostName: "ws01", args: process.argv.slice(2) });
const stack = createStack("f0-oidc-");
const port = await freeTcpPort();
const origin = "http://127.0.0.1:" + port;
const admin = randomBytes(32).toString("hex");
const clientSecret = randomBytes(32).toString("hex");
const provider = await startFakeProvider({ clientId: "console", clientSecret });
const api = stack.startChild("api", process.execPath, [join(ROOT, "apps/api/dist/server.js")], {
  PATH: process.env.PATH, HOME: stack.dir, F0_DB_PATH: join(stack.dir, "api.db"),
  F0_API_PORT: String(port), F0_ADMIN_TOKEN: admin, F0_CONSOLE_URL: origin,
  F0_OIDC_ISSUER: provider.issuer, F0_OIDC_CLIENT_ID: "console",
  F0_OIDC_CLIENT_SECRET: clientSecret, F0_OIDC_ROLE_MAP: "viewer=read,admin=manage",
});

const jar = new Map();
async function request(path, status, body, asAdmin = false) {
  const headers = { "sec-fetch-site": "same-origin" };
  if (asAdmin) headers.authorization = "Bearer " + admin;
  else if (path.startsWith("/api/v1/auth/oidc/callback")) {
    // The cross-site navigation sends the Lax transaction cookie only.
    headers.cookie = "f0_oidc_tx=" + jar.get("f0_oidc_tx");
  } else if (jar.has("f0_session")) headers.cookie = "f0_session=" + jar.get("f0_session");
  if (body) headers["content-type"] = "application/json";
  const res = await fetch(origin + path, {
    method: body ? "POST" : "GET", headers, redirect: "manual", body: JSON.stringify(body),
  });
  assert.equal(res.status, status, path.split("?")[0] + " answered " + res.status);
  for (const value of res.headers.getSetCookie()) {
    const [name, data] = value.split(";")[0].split("=");
    if (data) jar.set(name, data);
    else jar.delete(name);
  }
  return res;
}

async function flow(user, expected, stepUp = false) {
  provider.setUser(user);
  const start = await request("/api/v1/auth/oidc/" + (stepUp ? "step-up" : "login"), 302);
  const target = new URL(start.headers.get("location"));
  assert.equal(target.origin, provider.issuer);
  const response = await fetch(target, { redirect: "manual" });
  const callback = new URL(response.headers.get("location"));
  assert.equal(callback.origin, origin);
  const end = await request(callback.pathname + callback.search, 302);
  assert.equal(end.headers.get("location"), origin + "/" + expected);
  assert(!jar.has("f0_oidc_tx"));
  assert(!stack.readLog("api").includes(callback.searchParams.get("code")));
}

try {
  await waitUntil("API", 20000, async () => (await fetch(origin + "/api/v1/auth/config")).ok);
  const viewer = { sub: "1", roles: ["read"] };
  await flow(viewer, "");
  const me = async () => (await request("/api/v1/auth/me", 200)).json();
  const person = await me();
  assert.equal(person.kind, "user");
  assert.equal(person.role, "viewer");
  const keyBody = { label: "automation", role: "viewer" };
  await request("/api/v1/auth/keys", 403, keyBody);
  await flow({ sub: "1", roles: [] }, "?sign_in_error=no_role");
  await request("/api/v1/auth/me", 401);
  await request("/api/v1/auth/users/" + person.id + "/disable", 204, {}, true);
  await flow(viewer, "?sign_in_error=disabled");

  const manager = { sub: "2", roles: ["manage"] };
  await flow({ ...manager, authTime: Math.floor(Date.now() / 1000) - 600 }, "");
  await request("/api/v1/auth/keys", 401, keyBody);
  await flow({ ...manager, authTime: Math.floor(Date.now() / 1000) - 600 }, "?sign_in_error=step_up_stale", true);
  await flow(manager, "?step_up=ok", true);
  const { key } = await (await request("/api/v1/auth/keys", 201, keyBody)).json();
  await request("/api/v1/auth/logout", 204, {});
  await request("/api/v1/auth/login", 403, { key });
  await request("/api/v1/auth/login", 204, { key: admin });
  assert.equal((await me()).kind, "env_admin");
  console.log("PASS OIDC sign-in, role enforcement, revocation, step-up and emergency access");
} finally {
  await provider.close();
  await stopChild(api);
}
