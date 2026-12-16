// SPDX-License-Identifier: Apache-2.0
// After pnpm build and node scripts/bench/seed.mjs --size small.
// Only a private copy is opened by the API.
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { copyFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { createServer } from "node:net";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { enterPrivateNetns } from "./netns.mjs";
import { createStack, freeTcpPort, stopChild, waitUntil, waitExit } from "./stack.mjs";
import { API_JS, loadApi } from "../bench/lib/api-modules.mjs";

await enterPrivateNetns({ script: fileURLToPath(import.meta.url), args: [], hostName: "f0-bench", allowHostNet: false });
const api = await loadApi();
const { openSession, SESSION_COOKIE } = await import("../../apps/api/dist/sessions.js");
const { dir, startChild } = createStack("f0-reader-");
const fixture = resolve(dir, "small.db");
copyFileSync(resolve(".bench/small.db"), fixture);
const key = api.newApiKey();
const hash = api.hashApiKey(key);
const db = api.createDb(fixture);
const sql = db.$client;
db.insert(api.schema.apiKeys).values({ id: "key_reader_test", label: "test", keyHash: hash, role: "admin" }).run();
db.update(api.schema.alertChannels).set({ enabled: false }).run();
const blocker = createServer().listen(0, "127.0.0.1");
await once(blocker, "listening");
const reader = blocker.address().port;
const writer = await freeTcpPort();
const env = {
  PATH: process.env.PATH, HOME: dir, NODE_ENV: "production", F0_DB_PATH: fixture,
  F0_API_PORT: String(writer), F0_READER_PORT: String(reader),
  F0_ADMIN_TOKEN: randomBytes(24).toString("hex"), F0_INTERNAL_SECRET: randomBytes(24).toString("hex"),
  F0_MASTER_KEY: randomBytes(32).toString("base64"),
};
const start = () => startChild("api", process.execPath, [API_JS], env);
const failed = start();
assert.equal((await waitExit(failed, 15000))?.code, 1, "occupied reader must fail startup");
blocker.close();
await once(blocker, "close");
const child = start();
const apiUrl = "http://127.0.0.1:" + writer;
const readerUrl = "http://127.0.0.1:" + reader;
const get = (origin, path, headers = { authorization: "Bearer " + key }, method = "GET") =>
  fetch(origin + "/api/v1/" + path, { headers, method });
const read = (path, ...args) => get(readerUrl, path, ...args);
const used = sql.prepare("SELECT last_used_at FROM api_keys WHERE key_hash=?");
try {
  await waitUntil("sealed API ready", 15000, async () => (await get(apiUrl, "status")).ok, 100);
  const before = await get(apiUrl, "status");
  const denied = await read("tokens", {});
  assert.equal(denied.status, 401);
  assert.equal(Number(denied.headers.get("x-ratelimit-remaining")), Number(before.headers.get("x-ratelimit-remaining")) - 1);
  assert.equal((await read("status")).status, 404);
  assert.equal((await read("tokens", undefined, "POST")).status, 404);
  assert.equal((await read("agents")).status, 404);
  for (const path of ["tokens?limit=100", "incidents", "incident-groups", "agents?view=summary", "stats", "coverage", "known-networks", "suppressions"]) {
    const original = await get(apiUrl, path);
    const actual = await read(path);
    assert.equal(original.status, 200, path);
    assert.equal(actual.status, 200, path);
    assert.equal(actual.headers.get("cache-control"), "no-store");
    const data = await actual.json();
    const expected = await original.json();
    delete data.generatedAt;
    delete expected.generatedAt;
    assert.deepEqual(data, expected, path);
    console.log("PASS", path);
  }
  const admin = { authorization: "Bearer " + env.F0_ADMIN_TOKEN };
  assert.equal((await read("stats", admin)).status, 200);
  await waitUntil("admin last use", 3000, async () =>
    !!sql.prepare("SELECT 1 FROM pipeline_state WHERE key='env_admin:last_used'").get(), 20);
  assert.equal((await read("stats", { authorization: "Bearer " + env.F0_INTERNAL_SECRET })).status, 401);
  const now = new Date().toISOString();
  const userId = "user_reader_test";
  db.insert(api.schema.users).values({ id: userId, issuer: "https://test.invalid", subject: "local",
    role: "viewer", createdAt: now }).run();
  const user = openSession(db, { userId }, { ip: "127.0.0.1", userAgent: "test" }, Date.now());
  const viewer = { cookie: SESSION_COOKIE + "=" + user.value };
  assert.equal((await read("stats", viewer)).status, 200);
  sql.prepare("UPDATE users SET disabled_at=? WHERE id=?").run(now, userId);
  assert.equal((await read("stats", viewer)).status, 401);
  const { id } = sql.prepare("SELECT id FROM incidents WHERE acknowledged=0 LIMIT 1").get();
  const unacked = async () => (await (await read("stats")).json()).incidents.unacked;
  const previous = await unacked();
  assert.ok((await get(apiUrl, "incidents/" + id + "/ack", undefined, "PATCH")).ok);
  await waitUntil("stats invalidation", 1500, async () => (await unacked()) === previous - 1, 20);
  console.log("PASS sealed startup, occupied port, service credential rejected, admin use, disabled OIDC user and stats invalidation");
  const keyId = sql.prepare("SELECT id FROM api_keys WHERE key_hash=?").get(hash).id;
  const session = openSession(db, { keyId }, { ip: "127.0.0.1", userAgent: "test" }, Date.now());
  const cookie = () => read("tokens?limit=1", { cookie: SESSION_COOKIE + "=" + session.value });
  assert.equal((await cookie()).status, 200);
  sql.prepare("UPDATE api_keys SET last_used_at=NULL WHERE key_hash=?").run(hash);
  // A write transaction held by a second connection must not stall the
  // reader, or let it see a key deletion that has not committed.
  sql.exec("BEGIN IMMEDIATE");
  try {
    sql.prepare("DELETE FROM api_keys WHERE key_hash=?").run(hash);
    const response = await fetch(readerUrl + "/api/v1/tokens?limit=1", {
      headers: { authorization: "Bearer " + key }, signal: AbortSignal.timeout(1500),
    });
    assert.equal(response.status, 200);
  } finally {
    sql.exec("ROLLBACK");
  }
  await waitUntil("last use recorded", 3000, async () => !!used.get(hash).last_used_at, 20);
  const audits = () => sql.prepare("SELECT count(*) n FROM audit_log WHERE action='key.expired_use'").get().n;
  const n = audits();
  sql.prepare("UPDATE api_keys SET expires_at=? WHERE key_hash=?").run(new Date(Date.now() - 60000).toISOString(), hash);
  assert.equal((await read("tokens")).status, 401);
  await waitUntil("expiry audit", 3000, async () => audits() === n + 1, 20);
  sql.prepare("UPDATE api_keys SET expires_at=NULL WHERE key_hash=?").run(hash);
  assert.equal((await cookie()).status, 200);
  sql.prepare("DELETE FROM api_keys WHERE key_hash=?").run(hash);
  assert.equal((await cookie()).status, 401);
  assert.equal((await read("tokens")).status, 401);
  console.log("PASS shared IP limit, route restrictions, key usage, expiry audit and session revocation");
} finally {
  sql.close();
  await stopChild(child);
}
assert.equal(child.exitCode, 0, "clean shutdown");

// Force a real worker exit without adding a failure switch to the API.
// The process supervisor owns restart, which we simulate with a fresh child.
const { ReaderHost } = await import("../../apps/api/dist/reader/host.js");
const reopened = api.createDb(fixture);
let failures = 0;
const host = new ReaderHost({ dbPath: fixture, host: "127.0.0.1", port: reader }, reopened, console, () => failures++);
try {
  process.env.F0_ADMIN_TOKEN = env.F0_ADMIN_TOKEN;
  await host.start();
  await host.worker.terminate();
  assert.equal(failures, 1);
  const store = new host.store({});
  store.incr("127.0.0.1", error => assert.ok(error), 60000, 300);
} finally {
  await host.close();
  reopened.$client.close();
}
const restarted = start();
try {
  await waitUntil("API restart", 15000, async () =>
    (await get(apiUrl, "status", { authorization: "Bearer " + env.F0_ADMIN_TOKEN })).ok, 100);
  assert.equal((await read("tokens")).status, 401, "revocation survived restart");
  assert.equal((await read("stats", { authorization: "Bearer " + env.F0_ADMIN_TOKEN })).status, 200);
  console.log("PASS writer contention, worker exit, fail-closed limit and sealed database restart");
} finally {
  await stopChild(restarted);
}
assert.equal(restarted.exitCode, 0);
