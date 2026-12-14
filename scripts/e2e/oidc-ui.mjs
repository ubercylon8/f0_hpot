/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * F0_E2E_OIDC=1 node scripts/e2e/run-ui.mjs oidc
 * A separate API and console, so the seeded demo keeps its key sign-in.
 */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { join } from "node:path";
import { startFakeProvider } from "../lib/fake-oidc-provider.mjs";
import { enterPrivateNetns } from "./netns.mjs";
import { createStack, freeTcpPort, ROOT, stopChild, waitUntil } from "./stack.mjs";

if (process.env.F0_E2E_OIDC !== "1") throw new Error("Set F0_E2E_OIDC=1 for this suite");
await enterPrivateNetns({ script: import.meta.url, hostName: "ws01", allowHostNet: false, args: process.argv.slice(2) });

const stack = createStack("f0-oidc-");
const secret = () => randomBytes(32).toString("hex");
const providerName = "<img src=x onerror=alert(1)>";
const achilles = "https://achilles.example.com";
const clientSecret = secret();
const provider = await startFakeProvider({ clientId: "console", clientSecret });
const port = await freeTcpPort();
const webPort = await freeTcpPort();
// lib.mjs reads these once, at import. Keep the fixtures in this suite's database.
process.env.F0_E2E_API = "http://127.0.0.1:" + port;
process.env.F0_E2E_CONSOLE = "http://localhost:" + webPort;
process.env.F0_E2E_KEY = secret();
const { API, CONSOLE, KEY, enrollAgent, assignSensor, agentReport, launchBrowser } = await import("./lib.mjs");
const dbPath = join(stack.dir, "api.db");
const env = { PATH: process.env.PATH, HOME: stack.dir, F0_API_PORT: String(port) };
const api = stack.startChild("api", process.execPath, [join(ROOT, "apps/api/dist/server.js")], {
  ...env, F0_DB_PATH: dbPath, F0_ADMIN_TOKEN: KEY, F0_ENROLLMENT_TOKEN: secret(),
  F0_CONSOLE_URL: CONSOLE, F0_ACHILLES_URL: achilles, F0_CONSOLE_KEY_SIGN_IN: "off",
  F0_OIDC_PROVIDER_NAME: providerName, F0_OIDC_ISSUER: provider.issuer,
  F0_OIDC_CLIENT_ID: "console", F0_OIDC_CLIENT_SECRET: clientSecret,
  F0_OIDC_ROLE_MAP: "viewer=read,admin=manage",
});
const web = stack.startChild("web", process.execPath,
  ["node_modules/vite/bin/vite.js", "--port", String(webPort), "--strictPort"],
  env, { cwd: join(ROOT, "apps/web") });

let browser;
let dialogs = 0;
let passed = 0;
function pass(label) {
  assert.equal(dialogs, 0);
  console.log("PASS " + label);
  passed++;
}
async function newPage() {
  const context = await browser.newContext();
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  page.on("dialog", async (dialog) => { dialogs++; await dialog.dismiss(); });
  return page;
}

try {
  await waitUntil("API", 20000, async () => (await fetch(API + "/api/v1/auth/config")).ok);
  await waitUntil("console", 20000, async () => (await fetch(CONSOLE)).ok);
  const agent = await enrollAgent("ws01");
  const token = await assignSensor(agent.agentId, "ssh");
  const password = secret();
  await agentReport(agent, token, { sensor: "ssh", event: "credential_attempt", user: "fixture", password });

  browser = await launchBrowser();
  const page = await newPage();
  await page.goto(CONSOLE + "/?sign_in_error=no_role");
  await page.getByTestId("sign-in-error").waitFor();
  assert.equal(await page.getByTestId("sign-in-error").textContent(),
    "Your account has no role in f0_hpot. Ask an administrator to grant one at the identity provider.");
  assert(!new URL(page.url()).searchParams.has("sign_in_error"));
  pass("sign-in error consumed");

  const login = page.getByTestId("oidc-sign-in");
  await login.waitFor();
  assert.equal(await login.textContent(), "Sign in with " + providerName);
  assert.equal(await login.locator("img").count(), 0);
  pass("inert provider name");
  assert.equal(await page.locator("input").count(), 0);
  await page.getByTestId("admin-token-toggle").click();
  await page.getByLabel("Admin token").waitFor();
  pass("emergency form hidden until requested");

  provider.setUser({ sub: "1", name: "Example One", roles: ["manage"] });
  await login.click();
  await page.getByText("Security Dashboard", { exact: true }).waitFor();
  const identity = page.getByTestId("signed-in-as");
  await identity.getByText("Example One", { exact: true }).waitFor();
  await identity.getByText("admin", { exact: true }).waitFor();
  pass("dashboard and identity");
  assert.equal(await page.getByTestId("suite-link").getAttribute("href"), achilles);
  pass("suite link without following it");

  // Age only the fixture's confirmation, leaving the real provider and API to refresh it.
  const Database = createRequire(new URL("../../apps/api/package.json", import.meta.url))("better-sqlite3");
  const db = new Database(dbPath);
  try {
    assert.equal(db.prepare("UPDATE sessions SET confirmed_at = ?").run(new Date(Date.now() - 360000).toISOString()).changes, 1);
  } finally {
    db.close();
  }
  const incidents = CONSOLE + "/incidents?view=incidents&q=fixture";
  await page.goto(incidents);
  const row = page.locator("div.rounded-lg.border", { hasText: "fixture" }).first();
  async function reveal() {
    await row.locator("span.font-mono").first().click();
    await row.getByRole("button", { name: "Reveal", exact: true }).click();
  }
  await reveal();
  await page.getByTestId("step-up-provider").click();
  await page.getByText("Confirmed. You can repeat the action for the next 5 minutes.", { exact: true }).waitFor();
  assert.equal(page.url(), incidents);
  await reveal();
  // Keep the value out of Playwright's locator descriptions and failure reports.
  await page.waitForFunction(value => document.body.textContent.includes(value), password);
  pass("provider confirmation and repeated reveal");

  provider.setUser({ sub: "2", name: "Example Two", roles: ["read"] });
  const second = await newPage();
  await second.goto(CONSOLE);
  await second.getByTestId("oidc-sign-in").click();
  await second.getByTestId("signed-in-as").getByText("Example Two").waitFor();
  await page.goto(CONSOLE + "/settings");
  const people = page.getByTestId("people-card");
  await people.locator("tr", { hasText: "Example One" }).getByText("you", { exact: true }).waitFor();
  const other = people.locator("tr", { hasText: "Example Two" });
  await other.getByText("Disable", { exact: true }).click();
  await other.getByText("confirm Disable", { exact: true }).click();
  await other.getByText(/disabled since/).waitFor();
  await second.goto(CONSOLE + "/incidents");
  await second.getByTestId("oidc-sign-in").click();
  await second.getByTestId("sign-in-error").waitFor();
  assert.equal(await second.getByTestId("sign-in-error").textContent(),
    "Your account is disabled in f0_hpot. Ask an administrator.");
  pass("disable ends another person's session and blocks sign-in");
  console.log(`${passed}/7 OIDC checks passed`);
} finally {
  await browser?.close();
  await provider.close();
  await Promise.all([stopChild(web), stopChild(api)]);
}
