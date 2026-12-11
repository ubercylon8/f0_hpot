/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * f0_hpot e2e: the Audit page.
 *
 * Who sees it (the link and the page follow `audit:read`), what it shows
 * after a named operator key changes something, the action filter, a
 * refused request recorded as denied, and "Load more". The last check
 * serves the BUILT console (`vite preview` of apps/web/dist, started here
 * on a free loopback port) under the deployment's Content-Security-Policy
 * and expects the Settings and Audit pages to load without one violation.
 *
 *   pnpm --filter @f0/deception-web build      # for the CSP check
 *   F0_E2E_KEY=<admin console key> node scripts/e2e/audit-ui.mjs
 */
import { spawn } from "node:child_process";
import { existsSync, readdirSync, statSync } from "node:fs";
import { createServer } from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { CONSOLE_CSP } from "../../deploy/install-lib.mjs";
import {
  API,
  CONSOLE,
  apiJson,
  createKey,
  launchBrowser,
  makeReporter,
  requireKey,
  settle,
  waitForRateBudget,
} from "./lib.mjs";

requireKey();
await waitForRateBudget();
const { report, summarize } = makeReporter();
const RUN = Date.now().toString(36);
const MARK = `e2e-audit-${RUN}`;
const PAGE_SIZE = 50;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function check(name, fn) {
  try {
    await fn();
    report(name, true);
  } catch (err) {
    report(name, false, err instanceof Error ? err.message : String(err));
  }
}

/** A request with another key than the suite's; answers `{ status, body }`. */
async function asKey(key, apiPath, init = {}) {
  const res = await fetch(`${API}${apiPath}`, {
    ...init,
    headers: {
      ...(init.body ? { "content-type": "application/json" } : {}),
      authorization: `Bearer ${key}`,
    },
  });
  return { status: res.status, body: await res.json().catch(() => null) };
}

/**
 * A context signed in with `key` through POST /auth/login. Sign-in is
 * limited to 10 a minute per address and every suite signs in from
 * 127.0.0.1, so a 429 waits out Retry-After and tries again.
 */
async function signedIn(browser, key) {
  const ctx = await browser.newContext();
  for (let attempt = 0; ; attempt++) {
    const res = await ctx.request.post(`${CONSOLE}/api/v1/auth/login`, { data: { key } });
    if (res.status() === 204) break;
    if (res.status() === 429 && attempt < 3) {
      await sleep((Number(res.headers()["retry-after"]) || 10) * 1000 + 250);
      continue;
    }
    throw new Error(`sign-in: ${res.status()}`);
  }
  const page = await ctx.newPage();
  page.setDefaultTimeout(10_000);
  return { ctx, page };
}

/** The audit table's rows as `{ id, time, actor, action, target, outcome, source }`. */
async function auditRows(page) {
  return page.locator("[data-testid=audit-row]").evaluateAll((rows) =>
    rows.map((r) => {
      const cell = (name) => r.querySelector(`[data-col=${name}]`)?.textContent?.trim() ?? "";
      return {
        id: Number(r.getAttribute("data-audit-id")),
        time: cell("time"),
        actor: cell("actor"),
        action: cell("action"),
        target: cell("target"),
        outcome: cell("outcome"),
        source: cell("source"),
      };
    }),
  );
}

const isAuditRead = (res) => res.request().method() === "GET" && new URL(res.url()).pathname === "/api/v1/audit";

/** The page shows a result (rows, empty or refused) and is not loading. */
async function settled(page) {
  await page
    .locator("[data-testid=audit-row], [data-testid=audit-empty], [data-testid=audit-forbidden]")
    .first()
    .waitFor();
  await page.getByTestId("audit-loading").waitFor({ state: "detached" });
}

/**
 * Opens /audit and waits until every request of the load is answered: in
 * development React mounts twice and reads the log twice, and each read
 * writes an audit.view row. Rows written after this are newer than both.
 */
async function openAudit(page) {
  await page.goto(`${CONSOLE}/audit`);
  await settled(page);
  await page.waitForLoadState("networkidle");
}

/** Runs `act` (which makes the page read the log again) and waits for the new result. */
async function refetch(page, act) {
  await Promise.all([page.waitForResponse(isAuditRead), act()]);
  await settled(page);
}

async function pickAction(page, action) {
  await page.getByRole("combobox", { name: "Action" }).click();
  await refetch(page, () => page.getByRole("option", { name: action, exact: true }).click());
}

const refresh = (page) => refetch(page, () => page.getByRole("button", { name: "Refresh", exact: true }).click());

// ---------------------------------------------------------------- fixtures
const me = await apiJson("/api/v1/auth/me");
if (me.role !== "admin") {
  console.error(`F0_E2E_KEY must be an admin key (it is ${me.role})`);
  process.exit(2);
}
const operator = await createKey("operator", `${MARK}-operator`);
const viewer = await createKey("viewer", `${MARK}-viewer`);
const created = [];

const browser = await launchBrowser();
let admin = null;
let preview = null;
try {
  admin = await signedIn(browser, process.env.F0_E2E_KEY);
  const viewerSession = await signedIn(browser, viewer.key);

  await check("1. an admin sees the Audit link and a viewer does not", async () => {
    await admin.page.goto(CONSOLE);
    await admin.page.getByRole("navigation").getByRole("link", { name: "Audit", exact: true }).waitFor();
    const v = viewerSession.page;
    await v.goto(CONSOLE);
    await v.getByTestId("signed-in-as").getByText("viewer", { exact: true }).waitFor();
    await v.getByRole("navigation").getByRole("link", { name: "Settings", exact: true }).waitFor();
    const n = await v.getByRole("navigation").getByRole("link", { name: "Audit" }).count();
    if (n !== 0) throw new Error("the viewer has an Audit link");
  });

  await check("2. /audit typed into the address bar as a viewer shows no rows, and says why", async () => {
    const v = viewerSession.page;
    await v.goto(`${CONSOLE}/audit`);
    await v.getByTestId("audit-forbidden").waitFor();
    if ((await v.getByTestId("audit-row").count()) !== 0) throw new Error("rows shown to a viewer");
    if ((await v.getByTestId("audit-empty").count()) !== 0) throw new Error("a refusal shown as an empty result");
  });
  await viewerSession.ctx.close();

  const page = admin.page;
  await check("3. after a named operator key creates and deletes a token, the first rows are token.delete and token.create with its label", async () => {
    await openAudit(page);
    const tok = await asKey(operator.key, "/api/v1/tokens", {
      method: "POST",
      body: JSON.stringify({ type: "web_bug", memo: `${MARK} fixture` }),
    });
    if (tok.status !== 201 && tok.status !== 200) throw new Error(`token create answered ${tok.status}`);
    const del = await asKey(operator.key, `/api/v1/tokens/${tok.body.id}?hard=true`, { method: "DELETE" });
    if (del.status !== 200) throw new Error(`token delete answered ${del.status}`);
    await refresh(page);
    const [first, second] = await auditRows(page);
    const label = `${MARK}-operator`;
    for (const [row, action] of [[first, "token.delete"], [second, "token.create"]]) {
      if (!row) throw new Error("fewer than two rows");
      if (row.action !== action) throw new Error(`expected ${action}, got ${row.action}`);
      if (!row.actor.includes(label) || !row.actor.includes("operator")) throw new Error(`actor "${row.actor}"`);
      if (row.outcome !== "ok") throw new Error(`outcome ${row.outcome}`);
    }
    if (!first.target.includes(tok.body.id)) throw new Error(`target "${first.target}"`);
  });

  await check("4. filtering by action token.create leaves only such rows; no match is an empty result, not a refusal", async () => {
    await pickAction(page, "token.create");
    const rows = await auditRows(page);
    if (rows.length === 0) throw new Error("no rows");
    const other = rows.filter((r) => r.action !== "token.create");
    if (other.length > 0) throw new Error(`other actions: ${other.map((r) => r.action).join(", ")}`);
    await page.getByPlaceholder("actor id or label").fill(`${MARK}-nobody`);
    await refetch(page, () => page.getByPlaceholder("actor id or label").press("Enter"));
    await page.getByTestId("audit-empty").waitFor();
    if ((await page.getByTestId("audit-forbidden").count()) !== 0) throw new Error("empty shown as forbidden");
    await openAudit(page);
  });

  await check("5. a forced 403 shows up with outcome denied", async () => {
    const res = await asKey(viewer.key, "/api/v1/tokens", {
      method: "POST",
      body: JSON.stringify({ type: "web_bug", memo: `${MARK} must not exist` }),
    });
    if (res.status !== 403) throw new Error(`the viewer's write answered ${res.status}`);
    await refresh(page);
    const [first] = await auditRows(page);
    if (!first) throw new Error("no rows");
    if (first.outcome !== "denied") throw new Error(`outcome ${first.outcome}`);
    if (first.action !== "token.create") throw new Error(`action ${first.action}`);
    if (!first.actor.includes(`${MARK}-viewer`)) throw new Error(`actor "${first.actor}"`);
  });

  await check("6. Load more appends older rows and keeps the ones shown", async () => {
    // At least one more page than the first: each create and delete adds two rows.
    const total = (await apiJson("/api/v1/audit?limit=200")).entries.length;
    for (let n = total; n < PAGE_SIZE + 10; n += 2) {
      const t = await asKey(operator.key, "/api/v1/tokens", {
        method: "POST",
        body: JSON.stringify({ type: "web_bug", memo: `${MARK} filler` }),
      });
      if (!t.body?.id) throw new Error(`filler token create answered ${t.status}`);
      const d = await asKey(operator.key, `/api/v1/tokens/${t.body.id}?hard=true`, { method: "DELETE" });
      if (d.status !== 200) created.push(t.body.id);
    }
    await openAudit(page);
    const firstPage = await auditRows(page);
    if (firstPage.length !== PAGE_SIZE) throw new Error(`first page has ${firstPage.length} rows`);
    await refetch(page, () => page.getByRole("button", { name: "Load more", exact: true }).click());
    const both = await auditRows(page);
    if (both.length <= PAGE_SIZE) throw new Error(`still ${both.length} rows`);
    const kept = both.slice(0, PAGE_SIZE).map((r) => r.id).join(",");
    if (kept !== firstPage.map((r) => r.id).join(",")) throw new Error("the first page changed");
    const lastShown = firstPage[firstPage.length - 1].id;
    if (!both.slice(PAGE_SIZE).every((r) => r.id < lastShown)) throw new Error("appended rows are not older");
  });

  await check("7. the built console under the deployment CSP: Settings and Audit load with no violation", async () => {
    const web = fileURLToPath(new URL("../../apps/web/", import.meta.url));
    const built = path.join(web, "dist/index.html");
    if (!existsSync(built)) throw new Error("no apps/web/dist: run pnpm --filter @f0/deception-web build");
    const stale = newerThan(statSync(built).mtimeMs, [
      path.join(web, "src"),
      fileURLToPath(new URL("../../packages/shared/dist/", import.meta.url)),
    ]);
    if (stale) throw new Error(`the build is older than ${stale}: run pnpm --filter @f0/deception-web build`);
    const port = await freePort();
    preview = spawn(
      process.execPath,
      [path.join(web, "node_modules/vite/bin/vite.js"), "preview", "--port", String(port), "--strictPort"],
      { cwd: web, env: { ...process.env, F0_API_PORT: new URL(API).port }, stdio: "ignore" },
    );
    // Same host as the dev console, so the admin's session cookie (Path=/api) goes along.
    const origin = `${new URL(CONSOLE).protocol}//${new URL(CONSOLE).hostname}:${port}`;
    await waitForHttp(`${origin}/`);

    const violations = [];
    const ctx = admin.ctx;
    await ctx.exposeFunction("__cspViolation", (v) => violations.push(v));
    await ctx.addInitScript(() => {
      document.addEventListener("securitypolicyviolation", (e) =>
        window.__cspViolation(`${e.violatedDirective} ${e.blockedURI} ${e.sourceFile}:${e.lineNumber}`),
      );
    });
    // Only the document: a routed API request would lose Sec-Fetch-Site
    // and be refused as cross-site.
    await ctx.route(`${origin}/**`, async (route) => {
      if (route.request().resourceType() !== "document") return route.continue();
      const res = await route.fetch();
      await route.fulfill({ response: res, headers: { ...res.headers(), "content-security-policy": CONSOLE_CSP } });
    });
    const p = await ctx.newPage();
    p.setDefaultTimeout(15_000);
    p.on("console", (m) => {
      if (/Content.Security.Policy|Refused to/i.test(m.text())) violations.push(`console: ${m.text()}`);
    });
    await p.goto(`${origin}/settings`);
    await card(p, "Access keys").locator("tbody tr").first().waitFor();
    await card(p, "Security").waitFor();
    await p.waitForTimeout(1000);
    await p.goto(`${origin}/audit`);
    await p.getByTestId("audit-row").first().waitFor();
    await p.waitForTimeout(1000);
    if (violations.length > 0) throw new Error(violations.slice(0, 5).join(" | "));
  });
} finally {
  await browser.close();
  if (preview) preview.kill();
  for (const id of created) {
    await apiJson(`/api/v1/tokens/${id}?hard=true`, { method: "DELETE" }).catch(() => {});
  }
  for (const k of [operator, viewer]) {
    await apiJson(`/api/v1/auth/keys/${k.id}`, { method: "DELETE" }).catch(() => {});
  }
}

function card(page, title) {
  return page
    .locator("div.rounded-lg.border", { has: page.getByRole("heading", { name: title, exact: true }) })
    .first();
}

/** The first file under `dirs` modified after `mtimeMs`, or null. */
function newerThan(mtimeMs, dirs) {
  for (const dir of dirs) {
    for (const name of readdirSync(dir, { recursive: true })) {
      const file = path.join(dir, String(name));
      const st = statSync(file);
      if (st.isFile() && st.mtimeMs > mtimeMs) return path.relative(process.cwd(), file);
    }
  }
  return null;
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function waitForHttp(url, ms = 30_000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    try {
      if ((await fetch(url)).ok) return;
    } catch {}
    await sleep(300);
  }
  throw new Error(`timeout waiting for ${url}`);
}

if (summarize("audit UI checks") > 0) process.exit(1);
