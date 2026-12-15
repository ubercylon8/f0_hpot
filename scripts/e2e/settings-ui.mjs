/**
 * f0_hpot e2e: systematic UI test of the Settings section.
 *
 * Part A (demo API, authenticated, in plaintext mode: no F0_MASTER_KEY):
 * server status card, the access-key list (last use), an analyst key with
 * an expiry (shown once, signs in, revoked, no longer signs in), the
 * Security card, and the standing plaintext banner (admin yes, viewer no).
 *
 * Part B (fresh keyless API on :18444 + vite on :5174): open-mode banner,
 * the first key closes open mode and signs the console in with it; that
 * key, the last one, cannot be revoked (the console shows why); then, on a
 * second fresh API, a first key whose sign-in fails stays on screen.
 *
 *   F0_E2E_KEY=f0k_... node scripts/e2e/settings-ui.mjs
 */
import { spawn } from "node:child_process";
import { guard, killTree, makeTempDir, waitExit } from "./stack.mjs";
import { openSync, readFileSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  CONSOLE,
  apiJson,
  createKey,
  launchBrowser,
  loginPage,
  makeReporter,
  requireKey,
  settle,
  signedInContext,
  waitForRateBudget,
} from "./lib.mjs";

requireKey();
await waitForRateBudget();
const { report, summarize } = makeReporter();
const RUN = Date.now().toString(36);

let failures = 0;
async function check(name, fn) {
  try {
    await fn();
    report(name, true);
  } catch (err) {
    failures++;
    report(name, false, err instanceof Error ? err.message : String(err));
  }
}

function card(page, title) {
  // Scope by the card's heading, not free text — the banners also
  // mention keys and open mode.
  return page
    .locator("div.rounded-lg.border", {
      has: page.getByRole("heading", { name: title, exact: true }),
    })
    .first();
}

/** The row of the access-key table whose label (first) cell is `label`. */
function keyRow(page, label) {
  return card(page, "Access keys")
    .locator("tbody tr")
    .filter({ has: page.locator("td:first-child").getByText(label, { exact: true }) });
}

/** "<n> days", or "kept indefinitely" for 0, as the Security card writes a retention setting. */
const retentionText = (days) => (days === 0 ? "kept indefinitely" : `${days} day${days === 1 ? "" : "s"}`);

/**
 * Opens the create dialog, fills it and submits; returns the key the
 * show-once dialog reveals. `role` null leaves the picker as it is.
 */
async function createThroughDialog(page, { label, role, days }) {
  await page.getByRole("button", { name: "create key", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "New access key" });
  await dialog.getByLabel("Label").fill(label);
  if (role) {
    await dialog.getByRole("combobox", { name: "Role" }).click();
    await page.getByRole("option", { name: role, exact: true }).click();
  }
  if (days !== undefined) await dialog.getByLabel("Expires in (days)").fill(String(days));
  await dialog.getByRole("button", { name: "Create", exact: true }).click();
  const reveal = page.getByRole("dialog", { name: "Copy your new access key" });
  await reveal.getByText("never be shown again").waitFor();
  const key = await reveal.getByLabel("new access key", { exact: true }).inputValue();
  if (!key.startsWith("f0k_")) throw new Error(`no key in the show-once dialog (${key.slice(0, 4)}…)`);
  return { reveal, key };
}

/** Where the page could have kept a value: storage, URL, title. */
async function pageHolds(page, value) {
  return page.evaluate((v) => {
    const places = [];
    for (const [name, s] of [["localStorage", localStorage], ["sessionStorage", sessionStorage]]) {
      for (let i = 0; i < s.length; i++) {
        const k = s.key(i);
        if (k !== null && `${k}=${s.getItem(k) ?? ""}`.includes(v)) places.push(name);
      }
    }
    if (location.href.includes(v)) places.push("URL");
    if (document.title.includes(v)) places.push("title");
    return places;
  }, value);
}

// ---------------------------------------------------------------- Part A
const status = await apiJson("/api/v1/status");
const viewer = await createKey("viewer", `e2e-settings-viewer-${RUN}`);
const browser = await launchBrowser();
const page = await loginPage(browser);
try {
  await page.goto(`${CONSOLE}/settings`);
  await page.waitForSelector("text=Access control and server configuration");

  await check("server status card shows geoip/enrollment/throttle state", async () => {
    const serverStatus = card(page, "Server status");
    await serverStatus.locator("text=GeoIP enrichment").waitFor();
    // badge mirrors the live F0_GEOIP_DB state
    await serverStatus.locator(`text=${status.geoipEnabled ? "enabled" : "disabled"}`).first().waitFor();
    await serverStatus.locator("text=Agent enrollment").waitFor();
    await serverStatus.locator("text=configured").waitFor();
    await serverStatus.locator("text=Alert throttle").waitFor();
    await serverStatus.locator("text=/min per token+IP").waitFor();
  });

  await check("open-mode banner is hidden while auth is enforced", async () => {
    await card(page, "Security").waitFor();
    const n = await page.getByTestId("banner-open-mode").count();
    if (n !== 0) throw new Error("banner visible despite closed auth");
  });

  await check("access key list shows the current key with role and a last-used time", async () => {
    const row = keyRow(page, "demo-console");
    await row.waitFor();
    await row.getByText("admin", { exact: true }).waitFor();
    const lastUsed = (await row.getByTestId("key-last-used").textContent())?.trim();
    if (!lastUsed || lastUsed === "never") {
      throw new Error("demo key shows never-used despite driving the console");
    }
  });

  const label = `e2e-${RUN}`;
  let analystKey = "";
  await check("create an analyst key expiring in 7 days: shown once, row shows analyst and the expiry date", async () => {
    const before = Date.now();
    const { reveal, key } = await createThroughDialog(page, { label, role: "analyst", days: 7 });
    analystKey = key;
    await reveal.getByRole("button", { name: "copy new access key" }).waitFor();
    const held = await pageHolds(page, key);
    if (held.length > 0) throw new Error(`the key is in ${held.join(", ")}`);
    await reveal.getByRole("button", { name: "Done", exact: true }).click();
    await settle(page);
    if ((await page.content()).includes(key)) throw new Error("the key is still in the page after the dialog closed");
    // The dialog hands focus back one tick after it closes.
    await page
      .waitForFunction(() => document.activeElement?.id === "create-access-key", null, { timeout: 2000 })
      .catch(async () => {
        const at = await page.evaluate(() => document.activeElement?.tagName ?? "nothing");
        throw new Error(`focus went to ${at}, not the create key button`);
      });
    const row = keyRow(page, label);
    await row.waitFor();
    await row.getByText("analyst", { exact: true }).waitFor();
    const listed = (await apiJson("/api/v1/auth/keys")).find((k) => k.label === label);
    if (!listed?.expiresAt) throw new Error("the API stored no expiry");
    const days = (Date.parse(listed.expiresAt) - before) / 86_400_000;
    if (days < 6.99 || days > 7.01) throw new Error(`expiry ${listed.expiresAt} is not 7 days out`);
    const shown = await page.evaluate((iso) => new Date(iso).toLocaleDateString(), listed.expiresAt);
    await row.getByTestId("key-expires").getByText(shown).waitFor();
  });

  await check("signing in with the new analyst key works", async () => {
    if (!analystKey) throw new Error("no key from the previous check");
    const p = await loginPage(browser, analystKey);
    try {
      await p.getByTestId("signed-in-as").getByText("analyst", { exact: true }).waitFor();
    } finally {
      await p.context().close();
    }
  });

  await check("revoke asks for confirmation and removes the key; it no longer signs in", async () => {
    const row = keyRow(page, label);
    await row.getByRole("button", { name: "revoke", exact: true }).click();
    await row.getByRole("button", { name: "confirm revoke" }).click();
    await page.waitForSelector(`text=key "${label}" revoked`);
    await page.waitForTimeout(600);
    if ((await keyRow(page, label).count()) !== 0) throw new Error("key still listed after revoke");
    const ctx = await browser.newContext();
    try {
      const p = await ctx.newPage();
      p.setDefaultTimeout(10_000);
      await p.goto(CONSOLE);
      await p.getByPlaceholder("access key").fill(analystKey);
      await p.getByRole("button", { name: "sign in" }).click();
      await p.getByText("Invalid key").waitFor();
      if ((await p.getByRole("button", { name: "Sign out" }).count()) !== 0) throw new Error("signed in");
    } finally {
      await ctx.close();
    }
  });

  await check("a key label with hidden characters shows them as code points: show-once dialog, signed-in label, revoke toast", async () => {
    const hostile = `e2e-\u202Einert\u200B-${RUN}`;
    const inert = (where, text, ...cps) => {
      for (const cp of cps) if (!text.includes(cp)) throw new Error(`${where}: ${cp} not shown in "${text}"`);
      if (/[\u202E\u200B]/.test(text)) throw new Error(`${where}: a hidden character is on the page as itself`);
    };
    const { reveal, key } = await createThroughDialog(page, { label: hostile, role: "viewer" });
    inert("show-once dialog", (await reveal.getByText("never be shown again").textContent()) ?? "", "U+202E", "U+200B");
    await reveal.getByRole("button", { name: "Done", exact: true }).click();
    await settle(page);
    const p = await loginPage(browser, key);
    try {
      const who = p.getByTestId("signed-in-as");
      await who.getByText("viewer", { exact: true }).waitFor();
      inert("signed-in label", (await who.textContent()) ?? "", "U+202E", "U+200B");
      inert("signed-in label title", (await who.locator("[title]").first().getAttribute("title")) ?? "", "[U+202E]", "[U+200B]");
    } finally {
      await p.context().close();
    }
    const row = card(page, "Access keys").locator("tbody tr", { hasText: `inert` }).filter({ hasText: RUN }).first();
    await row.getByRole("button", { name: "revoke", exact: true }).click();
    await row.getByRole("button", { name: "confirm revoke" }).click();
    // This key's toast: an earlier check's may still be on screen.
    const toast = page.locator("[data-sonner-toast]", { hasText: "revoked" }).filter({ hasText: "inert" }).first();
    await toast.waitFor();
    const toastText = (await toast.textContent()) ?? "";
    inert("revoke toast", toastText, "[U+202E]", "[U+200B]");
  });

  await check("the sign-in form tells too many attempts, an unreachable server and a failed one from a wrong key", async () => {
    const ctx = await browser.newContext();
    try {
      const p = await ctx.newPage();
      p.setDefaultTimeout(10_000);
      await p.goto(CONSOLE);
      // Answered here, not by the API: no real attempt is spent.
      const cases = [
        [(route) => route.fulfill({ status: 429, json: { error: "Too Many Requests" } }), "Too many sign-in attempts"],
        [(route) => route.fulfill({ status: 502, body: "bad gateway" }), "The server could not be reached (HTTP 502)"],
        [(route) => route.fulfill({ status: 503, body: "unavailable" }), "The server could not be reached (HTTP 503)"],
        [(route) => route.fulfill({ status: 500, json: { error: "Internal Server Error" } }), "The server failed (HTTP 500)"],
        [(route) => route.abort("failed"), "The server could not be reached. Check the connection"],
      ];
      for (const [answer, text] of cases) {
        await p.route("**/api/v1/auth/login", answer);
        await p.getByPlaceholder("access key").fill("not-a-key");
        await p.getByRole("button", { name: "sign in" }).click();
        await p.getByText(text).waitFor();
        if ((await p.getByText("Invalid key").count()) !== 0) throw new Error(`"${text}" also says invalid key`);
        await p.unroute("**/api/v1/auth/login");
      }
    } finally {
      await ctx.close();
    }
  });

  await check("Security card shows the stack's encryption state and the three retention values", async () => {
    const sec = card(page, "Security");
    if (status.secretsAtRest === "plaintext") {
      await sec.getByText("Plaintext", { exact: true }).waitFor();
      await sec.getByText("openssl rand -base64 32").waitFor();
      await sec.getByText("F0_MASTER_KEY", { exact: true }).first().waitFor();
    } else {
      await sec.getByText("Encrypted", { exact: true }).waitFor();
    }
    await sec.getByTestId("open-mode").getByText(status.authOpenMode ? "on" : "off", { exact: true }).waitFor();
    const r = status.retention;
    for (const [id, days] of [
      ["retention-credentials", r.credentialDays],
      ["retention-incidents", r.incidentDays],
      ["retention-audit", r.auditDays],
    ]) {
      await sec.getByTestId(id).getByText(retentionText(days), { exact: true }).waitFor();
    }
  });

  // States a running stack cannot be put in on demand, from stubbed answers
  // (as the sign-in check stubs /auth/login).
  const daysAgo = (n) => new Date(Date.now() - n * 86_400_000).toISOString();

  await check("Security card, stubbed status: the admin token's last use (40 days ago, never, today) and a pending plaintext scrub", async () => {
    const today = new Date().toISOString();
    const shownToday = await page.evaluate(
      (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }),
      today,
    );
    for (const [lastUsed, expected, absent] of [
      [daysAgo(40), "Not used in the last 30 days", "Last used"],
      [null, "Never used", "Last used"],
      [today, `Last used ${shownToday}`, "Not used in the last 30 days"],
    ]) {
      await page.route("**/api/v1/status", (route) =>
        route.fulfill({ json: { ...status, envAdminLastUsedAt: lastUsed, secretsScrubPending: true } }),
      );
      try {
        await page.goto(`${CONSOLE}/settings`);
        const sec = card(page, "Security");
        const envAdmin = sec.getByTestId("env-admin");
        await envAdmin.getByText(expected).waitFor();
        if ((await envAdmin.getByText(absent).count()) !== 0) throw new Error(`"${absent}" shown for ${lastUsed}`);
        const advice = await envAdmin.getByText("Replace it with named access keys").count();
        if ((advice > 0) !== (lastUsed === today)) throw new Error(`replacement advice ${advice > 0 ? "shown" : "missing"} for ${lastUsed}`);
        await sec
          .getByTestId("secrets-scrub-pending")
          .getByText("Old plaintext copies are still being removed from the database file")
          .waitFor();
      } finally {
        await page.unroute("**/api/v1/status");
      }
    }
  });

  await check("access keys, stubbed list: a key that expired yesterday reads expired, looks different, and revoke sends the request", async () => {
    const fake = {
      id: `key_e2eexpired${RUN}`,
      label: `e2e-expired-${RUN}`,
      role: "viewer",
      createdAt: daysAgo(10),
      lastUsedAt: null,
      expiresAt: daysAgo(1),
      createdBy: "demo-console",
    };
    const listed = await apiJson("/api/v1/auth/keys");
    const sent = [];
    await page.route("**/api/v1/auth/keys", (route) =>
      route.request().method() === "GET" ? route.fulfill({ json: [...listed, fake] }) : route.continue(),
    );
    await page.route(`**/api/v1/auth/keys/${fake.id}`, (route) => {
      sent.push(route.request().method());
      return route.fulfill({ json: { ok: true } });
    });
    try {
      await page.goto(`${CONSOLE}/settings`);
      const row = keyRow(page, fake.label);
      await row.getByText("expired", { exact: true }).waitFor();
      if ((await row.getAttribute("data-expired")) !== "true") throw new Error("the row is not marked expired");
      const background = (r) => r.evaluate((el) => getComputedStyle(el).backgroundColor);
      const [mine, other] = [await background(row), await background(keyRow(page, "demo-console"))];
      if (mine === other) throw new Error(`the expired row looks like any other (${mine})`);
      await row.getByRole("button", { name: "revoke", exact: true }).click();
      await row.getByRole("button", { name: "confirm revoke" }).click();
      await page.getByText(`key "${fake.label}" revoked`).waitFor();
      if (!sent.includes("DELETE")) throw new Error(`requests sent: ${sent.join(", ") || "none"}`);
    } finally {
      await page.unroute("**/api/v1/auth/keys");
      await page.unroute(`**/api/v1/auth/keys/${fake.id}`);
    }
  });

  await check("plaintext mode: the standing banner is shown to an admin and not to a viewer", async () => {
    if (status.secretsAtRest !== "plaintext") {
      throw new Error("run the demo stack without F0_MASTER_KEY: this check needs plaintext mode");
    }
    await page.getByTestId("banner-plaintext").waitFor();
    const ctx = await signedInContext(browser, viewer.key);
    try {
      const v = await ctx.newPage();
      v.setDefaultTimeout(10_000);
      // Count only once the page has its data: the viewer's role is known
      // and the key list has loaded.
      await v.goto(`${CONSOLE}/settings`);
      await v.getByTestId("signed-in-as").getByText("viewer", { exact: true }).waitFor();
      await keyRow(v, "demo-console").waitFor();
      await v.waitForTimeout(500);
      for (const id of ["banner-plaintext", "banner-open-mode"]) {
        if ((await v.getByTestId(id).count()) !== 0) throw new Error(`${id} shown to a viewer`);
      }
      if ((await card(v, "Security").count()) !== 0) throw new Error("Security card shown to a viewer");
    } finally {
      await ctx.close();
    }
  });
} finally {
  await browser.close();
  await apiJson(`/api/v1/auth/keys/${viewer.id}`, { method: "DELETE" }).catch(() => {});
}

// ---------------------------------------------------------------- Part B
// Fresh keyless API (no env tokens + F0_OPEN_MODE=1 => open mode) + a vite proxy for it.
const API_B_PORT = 18444;
const VITE_B_PORT = 5174;
const procs = [];
// Part B's database and logs: an unpredictable directory, removed on any exit
// of the suite. The logs' last lines are printed first when a part B check fails.
const PART_B_DIR = makeTempDir("f0-settings-");
const PART_B_LOGS = {
  "part B API": path.join(PART_B_DIR, "api.log"),
  "part B second API": path.join(PART_B_DIR, "api-2.log"),
  "part B console": path.join(PART_B_DIR, "vite.log"),
};
const failuresBeforeB = failures;

/** Long-running child with output to a log file (execFile pipe buffers
 *  fill up with vite's startup chatter and stall the child). Uses a
 *  shell because pnpm/npx are shims, not real executables. */
function spawnLogged(command, cwd, env, logPath) {
  const fd = openSync(logPath, "w");
  // A group of its own (the shell, pnpm or npx, and the server they start),
  // guarded: killed on any exit of this suite, also one that skips the teardown.
  const p = guard(
    spawn(command, {
      cwd,
      env: { ...process.env, ...env },
      stdio: ["ignore", fd, fd],
      shell: true,
      detached: true,
    }),
    { group: true },
  );
  procs.push(p);
  return p;
}

const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
/** A keyless API on API_B_PORT with a database of its own: open mode until its first key. */
function startApiB(dbName, log) {
  return spawnLogged(
    "npx tsx src/server.ts",
    path.join(repoRoot, "apps/api"),
    {
      F0_DB_PATH: path.join(PART_B_DIR, dbName),
      F0_API_PORT: String(API_B_PORT),
      F0_GATEWAY_ORIGIN: "http://localhost:18080",
      // An API with no credentials refuses to start without it.
      F0_OPEN_MODE: "1",
    },
    log,
  );
}
/** Whether anything answers on API_B_PORT. */
const apiBAnswers = () => fetch(`http://127.0.0.1:${API_B_PORT}/api/v1/status`).then(() => true, () => false);
/** Stops `child` (its whole group) and waits until API_B_PORT is free. */
async function stopApiB(child) {
  killTree(child, "SIGTERM");
  if (!(await waitExit(child, 15_000))) {
    killTree(child, "SIGKILL");
    await waitExit(child, 5_000);
  }
  // The API is a grandchild of its group's leader: also wait until its port is closed.
  for (const until = Date.now() + 10_000; Date.now() < until; ) {
    if (!(await apiBAnswers())) return;
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`port ${API_B_PORT} is still answering after the API was stopped`);
}
let apiB = startApiB("f0.db", PART_B_LOGS["part B API"]);
// Vite itself, not `pnpm dev`: pnpm checks for its own version over the
// network first, and in the private network namespace the e2e suites run
// in it never starts (as lib.mjs starts vite for the built console).
spawnLogged(
  `"${process.execPath}" node_modules/vite/bin/vite.js --port ${VITE_B_PORT} --strictPort`,
  path.join(repoRoot, "apps/web"),
  { F0_API_PORT: String(API_B_PORT) },
  PART_B_LOGS["part B console"],
);

async function waitForHttp(url, ms = 45_000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`timeout waiting for ${url}`);
}

try {
  await waitForHttp(`http://localhost:${VITE_B_PORT}/`);
  // Vite can accept connections before the first keyless API is listening.
  await waitForHttp(`http://127.0.0.1:${API_B_PORT}/api/v1/status`);

  const browserB = await launchBrowser();
  const pageB = await (await browserB.newContext()).newPage();
  pageB.setDefaultTimeout(15_000);
  try {
    const B = `http://localhost:${VITE_B_PORT}`;
    await check("open mode: banner visible and console works without a key", async () => {
      await pageB.goto(`${B}/settings`);
      await pageB.getByTestId("banner-open-mode").getByText("API is running in open mode").waitFor();
      await card(pageB, "Server status").waitFor();
      await card(pageB, "Access keys").getByText("No access keys").waitFor();
    });

    await check("open mode: the API refuses a non-admin first key, and the dialog shows its message", async () => {
      const apiB = `http://127.0.0.1:${API_B_PORT}/api/v1/auth/keys`;
      const res = await fetch(apiB, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ label: `viewer-first-${RUN}`, role: "viewer" }),
      });
      const body = await res.json();
      if (res.status !== 400 || body.error !== "first_key_must_be_admin") {
        throw new Error(`answered ${res.status} ${JSON.stringify(body)}`);
      }
      const after = await fetch(apiB);
      if (after.status !== 200 || (await after.json()).length !== 0) throw new Error("a key exists or open mode ended");
      // The console locks the role to admin, so only a stubbed refusal reaches the dialog.
      await pageB.route("**/api/v1/auth/keys", (route) =>
        route.request().method() === "POST" ? route.fulfill({ status: 400, json: body }) : route.continue(),
      );
      try {
        await pageB.getByRole("button", { name: "create key", exact: true }).click();
        const dialog = pageB.getByRole("dialog", { name: "New access key" });
        await dialog.getByLabel("Label").fill(`refused-${RUN}`);
        await dialog.getByRole("button", { name: "Create", exact: true }).click();
        await dialog.getByTestId("create-key-refusal").getByText(body.message).waitFor();
      } finally {
        await pageB.keyboard.press("Escape");
        await settle(pageB);
        await pageB.unroute("**/api/v1/auth/keys");
      }
    });

    let firstKey = "";
    await check("first key: admin only, shown once, signs the console in, banner clears, session persists", async () => {
      await pageB.getByRole("button", { name: "create key", exact: true }).click();
      const dialog = pageB.getByRole("dialog", { name: "New access key" });
      // The first key ends open mode: anything but admin would lock key management out.
      const role = dialog.getByRole("combobox", { name: "Role" });
      if (!(await role.isDisabled())) throw new Error("the role of the first key can be changed");
      await role.getByText("admin", { exact: true }).waitFor();
      await pageB.keyboard.press("Escape");
      await settle(pageB);
      const { reveal, key } = await createThroughDialog(pageB, { label: `first-${RUN}`, role: null });
      firstKey = key;
      // Signed in with it behind the dialog, which stays until dismissed.
      await pageB.getByTestId("signed-in-as").getByText(`first-${RUN}`, { exact: true }).waitFor();
      await pageB.waitForTimeout(2000);
      if ((await reveal.getByLabel("new access key", { exact: true }).inputValue()) !== key) throw new Error("the key left the screen");
      await reveal.getByRole("button", { name: "Done", exact: true }).click();
      await pageB.reload();
      await pageB.waitForSelector("text=Access control and server configuration");
      if ((await pageB.getByPlaceholder("access key").count()) !== 0) {
        throw new Error("sign-in form appeared after the first key signed the console in");
      }
      if ((await pageB.getByTestId("banner-open-mode").count()) !== 0) {
        throw new Error("banner still visible after first key");
      }
      await keyRow(pageB, `first-${RUN}`).waitFor();
    });

    await check("the last key cannot be revoked: the API answers 409, the console says what to do, open mode stays over", async () => {
      if (!firstKey) throw new Error("no key from the previous check");
      const keysUrl = `http://127.0.0.1:${API_B_PORT}/api/v1/auth/keys`;
      const auth = { authorization: `Bearer ${firstKey}` };
      const keys = await (await fetch(keysUrl, { headers: auth })).json();
      if (keys.length !== 1) throw new Error(`expected the one key, got ${keys.length}`);
      const res = await fetch(`${keysUrl}/${keys[0].id}`, { method: "DELETE", headers: auth });
      const body = await res.json();
      if (res.status !== 409 || body.error !== "last_admin_key") {
        throw new Error(`answered ${res.status} ${JSON.stringify(body)}`);
      }
      if (!/Create another admin key first, or set F0_ADMIN_TOKEN/.test(body.message)) {
        throw new Error(`the message does not say what to do: ${body.message}`);
      }
      // The console shows that message, and the key is still there.
      const row = keyRow(pageB, `first-${RUN}`);
      await row.getByRole("button", { name: "revoke", exact: true }).click();
      await row.getByRole("button", { name: "confirm revoke" }).click();
      await pageB.getByText(body.message).waitFor();
      await settle(pageB);
      await keyRow(pageB, `first-${RUN}`).waitFor();
      // Still closed: no key, no answer.
      const anonymous = await fetch(keysUrl);
      if (anonymous.status !== 401) throw new Error(`an anonymous caller got ${anonymous.status}, not 401`);
    });

    await check("first key whose sign-in fails: the key stays on screen with the failure, then signs in", async () => {
      // Open mode again needs an API that has never had a key: a second
      // one, on a database of its own, behind the same console.
      await stopApiB(apiB);
      apiB = startApiB("f0-second.db", PART_B_LOGS["part B second API"]);
      await waitForHttp(`http://127.0.0.1:${API_B_PORT}/api/v1/status`);
      await pageB.goto(`${B}/settings`);
      await pageB.getByTestId("banner-open-mode").waitFor();
      await pageB.route("**/api/v1/auth/login", (route) => route.abort("failed"));
      try {
        const { reveal, key } = await createThroughDialog(pageB, { label: `second-${RUN}`, role: null });
        await reveal.getByText("Signing in with the new key failed").waitFor();
        // Open mode is over and the console has no session: it is back at
        // the sign-in form, behind the dialog that still shows the key.
        await pageB.getByPlaceholder("access key").waitFor({ state: "attached" });
        await pageB.waitForTimeout(2000);
        if ((await reveal.getByLabel("new access key", { exact: true }).inputValue()) !== key) throw new Error("the key left the screen");
        await reveal.getByRole("button", { name: "Done", exact: true }).click();
        await settle(pageB);
        await pageB.unroute("**/api/v1/auth/login");
        await pageB.getByPlaceholder("access key").fill(key);
        await pageB.getByRole("button", { name: "sign in" }).click();
        await pageB.getByTestId("signed-in-as").getByText(`second-${RUN}`, { exact: true }).waitFor();
      } finally {
        await pageB.unroute("**/api/v1/auth/login").catch(() => {});
      }
    });
  } finally {
    await browserB.close();
  }
} finally {
  // Stop part B and wait for it (bounded) before its directory goes: a file
  // its API writes while the directory is removed would make the removal fail.
  for (const p of procs) killTree(p, "SIGTERM");
  for (const p of procs) {
    if (!(await waitExit(p, 15_000))) {
      killTree(p, "SIGKILL");
      await waitExit(p, 5_000);
    }
  }
  // The API is a grandchild of its group's leader: also wait until its port is closed.
  for (const until = Date.now() + 10_000; Date.now() < until; ) {
    if (!(await apiBAnswers())) break;
    await new Promise((r) => setTimeout(r, 250));
  }
  if (failures > failuresBeforeB) {
    for (const [what, log] of Object.entries(PART_B_LOGS)) {
      let tail = "";
      try {
        tail = readFileSync(log, "utf8").trimEnd().split("\n").slice(-15).join("\n");
      } catch {
        tail = "(no log)";
      }
      console.error(`\n--- last lines of the ${what} log ---\n${tail}`);
    }
  }
  try {
    rmSync(PART_B_DIR, { recursive: true, force: true, maxRetries: 3 });
  } catch (err) {
    console.error(`part B's directory was not removed now (${err.code ?? err}); it is removed on exit`);
  }
}

if (summarize("settings UI checks") > 0) process.exit(1);
