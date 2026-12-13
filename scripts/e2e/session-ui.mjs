/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * f0_hpot e2e: console sessions and role-aware controls.
 *
 * The console signs in by exchanging an access key for an HttpOnly session
 * cookie and keeps the key nowhere; a key an older console left in
 * localStorage is exchanged once and removed; controls the signed-in role
 * cannot use are not rendered, and the API refuses the write anyway.
 *
 *   F0_E2E_KEY=<admin console key> node scripts/e2e/session-ui.mjs
 */
import {
  CONSOLE,
  apiJson,
  createKey,
  forwardIncident,
  httpEvent,
  launchBrowser,
  loginPage,
  makeReporter,
  requireKey,
  settle,
  signedInContext,
  waitForRateBudget,
} from "./lib.mjs";

const KEY = requireKey();
await waitForRateBudget();
const { report, summarize } = makeReporter();
const RUN = Date.now().toString(36);
const MARK = `e2e-session-${RUN}`;

async function check(name, fn) {
  try {
    await fn();
    report(name, true);
  } catch (err) {
    report(name, false, err instanceof Error ? err.message : String(err));
  }
}

// ---------------------------------------------------------------- fixtures
const me = await apiJson("/api/v1/auth/me");
if (me.role !== "admin") {
  console.error(`F0_E2E_KEY must be an admin key (it is ${me.role})`);
  process.exit(2);
}
const token = await apiJson("/api/v1/tokens", {
  method: "POST",
  body: JSON.stringify({ type: "web_bug", memo: `${MARK} fixture` }),
});
const incidentId = await forwardIncident(token.id, httpEvent(token.id, "203.0.113.61", MARK));
const viewer = await createKey("viewer", `${MARK}-viewer`);

/**
 * The write controls of each page, and something on the page that only
 * appears once its data has loaded, so an absent control means hidden,
 * not "not rendered yet". `drawer` opens a row's detail sheet and checks
 * the controls inside it the same way.
 */
const button = (name) => (page) => page.getByRole("button", { name, exact: true });
const checkbox = (page) => page.locator('input[type="checkbox"]');
const PAGES = [
  {
    name: "Tokens",
    path: "/tokens",
    ready: (page) => page.getByText(token.id, { exact: true }),
    controls: { "New token": button("New token"), "row checkboxes": checkbox },
    drawer: {
      open: (page) => page.getByText(token.id, { exact: true }).click(),
      ready: (page) => page.getByRole("dialog").getByText("Incident history"),
      controls: {
        "memo save": button("save"),
        pause: button("pause"),
        revoke: button("revoke"),
        "delete permanently": button("delete permanently…"),
      },
    },
  },
  {
    name: "Incidents",
    path: `/incidents?view=incidents&q=${MARK}`, // the single view: its rows carry ack, checkboxes and the notes panel
    // In main: the viewer key's label in the shell also contains MARK.
    ready: (page) => page.locator("main").getByText(MARK).first(),
    controls: { ack: button("ack"), "row checkboxes": checkbox },
    drawer: {
      open: (page) => page.locator("main").getByText(MARK).first().click(),
      ready: (page) => page.getByTestId("incident-alerts"),
      controls: { "notes editor": (page) => page.getByPlaceholder("triage notes…") },
    },
  },
  {
    name: "Agents",
    path: "/agents",
    ready: (page) => page.getByText("dmz-honeypot-01", { exact: true }),
    controls: {
      "Add agent": button("Add agent"),
      "row checkboxes": checkbox,
      "build binaries": button("build binaries"),
      "generate key": button("generate key"),
      "generate certificate": button("generate"),
    },
    drawer: {
      open: (page) => page.getByText("dmz-honeypot-01", { exact: true }).click(),
      ready: (page) => page.getByRole("dialog").getByText("Sensors", { exact: true }),
      controls: {
        "memo save": button("save"),
        "edit sensors": button("edit sensors"),
        deploy: button("deploy"),
        "retire agent": button("retire agent…"),
      },
    },
  },
  {
    name: "Channels",
    path: "/channels",
    ready: (page) => page.getByText("Slack webhook").first(),
    controls: {
      "Add channel": button("Add channel"),
      test: button("test"),
      edit: button("edit"),
      delete: button("delete"),
      "enable switch": (page) => page.getByRole("switch"),
    },
  },
  {
    name: "Settings",
    path: "/settings",
    // The key list, not the shell's signed-in label.
    ready: (page) => page.locator("main").getByText(me.label, { exact: true }).first(),
    controls: { "create key": button("create key"), revoke: button("revoke") },
  },
];

/** Every write control of every page: `present` true means each must exist, false that none may. */
async function expectControls(page, present) {
  const wrong = [];
  const tally = async (where, controls) => {
    for (const [label, find] of Object.entries(controls)) {
      const n = await find(page).count();
      if (present ? n === 0 : n > 0) wrong.push(`${where}: ${label} (${n})`);
    }
  };
  for (const p of PAGES) {
    await page.goto(`${CONSOLE}${p.path}`);
    await p.ready(page).waitFor();
    await tally(p.name, p.controls);
    if (p.drawer) {
      await p.drawer.open(page);
      await p.drawer.ready(page).waitFor();
      await tally(`${p.name} detail`, p.drawer.controls);
      await page.keyboard.press("Escape");
      await settle(page);
    }
  }
  if (wrong.length > 0) {
    throw new Error(`${present ? "missing" : "shown"}: ${wrong.join("; ")}`);
  }
}

/** A context whose page origin holds `f0_api_key` before the console loads, as an older console left it. */
async function contextWithStoredKey(browser, key) {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  page.setDefaultTimeout(10_000);
  // Any same-origin response that is not the console sets storage without
  // running the app: the API's own 401 through the proxy.
  await page.goto(`${CONSOLE}/api/v1/auth/me`);
  await page.evaluate((k) => localStorage.setItem("f0_api_key", k), key);
  await page.goto(CONSOLE);
  return { ctx, page };
}

const storedKey = (page) => page.evaluate(() => localStorage.getItem("f0_api_key"));

const browser = await launchBrowser();
try {
  // Requests are recorded from the moment the form is submitted.
  const authorized = [];
  let apiRequests = 0;
  const ctxPage = await browser.newContext();
  const page = await ctxPage.newPage();
  page.setDefaultTimeout(10_000);
  await page.goto(CONSOLE);
  page.on("request", (req) => {
    if (req.url().includes("/api/") && !req.url().endsWith("/auth/login")) apiRequests++;
    req
      .allHeaders()
      .then((h) => {
        if (h["authorization"] !== undefined) authorized.push(`${req.method()} ${req.url()}`);
      })
      // A request still in flight when its context closes has no headers to read.
      .catch(() => {});
  });

  await check("1. sign in through the form: the dashboard loads, the shell shows the key's label and role", async () => {
    await page.getByPlaceholder("access key").fill(KEY);
    await page.getByRole("button", { name: "sign in" }).click();
    await page.getByRole("heading", { name: "Security Dashboard" }).waitFor();
    const who = page.getByTestId("signed-in-as");
    await who.getByText(me.label, { exact: true }).waitFor();
    await who.getByText("admin", { exact: true }).waitFor();
    await page.getByRole("button", { name: "Sign out" }).waitFor();
  });

  await check("2. the key is in neither localStorage nor sessionStorage", async () => {
    const stored = await page.evaluate(() => {
      const values = [];
      for (const s of [localStorage, sessionStorage]) {
        for (let i = 0; i < s.length; i++) {
          const k = s.key(i);
          if (k !== null) values.push(`${k}=${s.getItem(k) ?? ""}`);
        }
      }
      return { values, legacy: localStorage.getItem("f0_api_key") };
    });
    if (stored.values.some((v) => v.includes(KEY))) throw new Error("a storage value holds the key");
    if (stored.legacy !== null) throw new Error("localStorage.f0_api_key is set");
  });

  await check("3. f0_session is HttpOnly, SameSite=Strict, Path=/api", async () => {
    const cookie = (await ctxPage.cookies()).find((c) => c.name === "f0_session");
    if (!cookie) throw new Error("no f0_session cookie");
    if (cookie.httpOnly !== true) throw new Error("not httpOnly");
    if (cookie.sameSite !== "Strict") throw new Error(`sameSite ${cookie.sameSite}`);
    if (cookie.path !== "/api") throw new Error(`path ${cookie.path}`);
  });

  await check("7a. as admin, every page shows its create, edit, delete and acknowledge controls", async () => {
    await expectControls(page, true);
  });

  await check("4. no request the page made after sign-in carried an authorization header", async () => {
    await page.waitForTimeout(300);
    if (apiRequests === 0) throw new Error("no /api/ request was seen after sign-in");
    if (authorized.length > 0) throw new Error(authorized.slice(0, 5).join(", "));
  });

  await check("5. a key an older console stored is exchanged for a session and removed", async () => {
    const { ctx, page: p } = await contextWithStoredKey(browser, KEY);
    try {
      await p.getByRole("button", { name: "Sign out" }).waitFor();
      if ((await p.getByPlaceholder("access key").count()) !== 0) throw new Error("sign-in form shown");
      if ((await storedKey(p)) !== null) throw new Error("f0_api_key still in localStorage");
      if (!(await ctx.cookies()).some((c) => c.name === "f0_session")) throw new Error("no session cookie");
    } finally {
      await ctx.close();
    }
  });

  await check("6. a revoked stored key shows the sign-in form and is removed", async () => {
    const revoked = await createKey("viewer", `${MARK}-revoked`);
    await apiJson(`/api/v1/auth/keys/${revoked.id}`, { method: "DELETE" });
    const { ctx, page: p } = await contextWithStoredKey(browser, revoked.key);
    try {
      await p.getByPlaceholder("access key").waitFor();
      if ((await storedKey(p)) !== null) throw new Error("f0_api_key still in localStorage");
    } finally {
      await ctx.close();
    }
  });

  const viewerCtx = await signedInContext(browser, viewer.key);
  const vpage = await viewerCtx.newPage();
  vpage.setDefaultTimeout(10_000);
  try {
    await check("7b. as a viewer, no page shows a create, edit, delete or acknowledge control", async () => {
      await vpage.goto(CONSOLE);
      await vpage.getByTestId("signed-in-as").getByText("viewer", { exact: true }).waitFor();
      await expectControls(vpage, false);
    });

    await check("8. as a viewer, POST /api/v1/tokens is refused 403 and a forced write shows the toast", async () => {
      const res = await vpage.evaluate(async () => {
        const r = await fetch("/api/v1/tokens", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ type: "web_bug", memo: "must not exist" }),
        });
        return { status: r.status, body: await r.json().catch(() => null) };
      });
      if (res.status !== 403 || res.body?.error !== "forbidden") {
        throw new Error(`fetch answered ${res.status} ${JSON.stringify(res.body)}`);
      }
      // Force the write: tell the console the viewer is an admin, so it
      // renders the control; the API still decides.
      const realMe = await vpage.evaluate(() => fetch("/api/v1/auth/me").then((r) => r.json()));
      await vpage.route("**/api/v1/auth/me", (route) =>
        route.fulfill({ json: { ...realMe, role: "admin", permissions: me.permissions } }),
      );
      try {
        await vpage.goto(`${CONSOLE}/tokens`);
        await vpage.getByRole("button", { name: "New token", exact: true }).click();
        await vpage.getByRole("button", { name: "Create token", exact: true }).click();
        await vpage.getByText("Your role does not allow this").waitFor();
      } finally {
        await vpage.unroute("**/api/v1/auth/me");
      }
      const leaked = (await apiJson("/api/v1/tokens")).filter((t) => t.memo === "must not exist");
      if (leaked.length > 0) throw new Error("the viewer's write created a token");
    });
  } finally {
    await viewerCtx.close();
  }

  await check("9a. a sign-out the API never confirms keeps the console signed in and says so", async () => {
    await page.goto(CONSOLE);
    await page.route("**/api/v1/auth/logout", (route) => route.abort("failed"));
    try {
      await page.getByRole("button", { name: "Sign out" }).click();
      await page.getByText("Sign-out failed").waitFor();
      await page.getByRole("button", { name: "Sign out" }).waitFor();
      if ((await page.getByPlaceholder("access key").count()) !== 0) throw new Error("sign-in form shown");
      const status = await page.evaluate(() => fetch("/api/v1/auth/me").then((r) => r.status));
      if (status !== 200) throw new Error(`/auth/me answered ${status}`);
    } finally {
      await page.unroute("**/api/v1/auth/logout");
    }
    // The retry the message asks for: the same button on the same page, no
    // reload, now that the API is reachable again.
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByPlaceholder("access key").waitFor();
  });

  await check("9. sign out: the sign-in form, /auth/me answers 401, the cookie is gone", async () => {
    // 9a's retry signed out; when 9a stopped before it, the session is still
    // open and this signs out. A reload starts from it whatever 9a found.
    await page.goto(CONSOLE);
    const signOut = page.getByRole("button", { name: "Sign out" });
    const form = page.getByPlaceholder("access key");
    await signOut.or(form).waitFor();
    if ((await signOut.count()) > 0) await signOut.click();
    await form.waitFor();
    const status = await page.evaluate(() => fetch("/api/v1/auth/me").then((r) => r.status));
    if (status !== 401) throw new Error(`/auth/me answered ${status}`);
    if ((await ctxPage.cookies()).some((c) => c.name === "f0_session")) throw new Error("cookie still set");
  });
} finally {
  await browser.close();
  await apiJson(`/api/v1/auth/keys/${viewer.id}`, { method: "DELETE" }).catch(() => {});
  await apiJson(`/api/v1/incidents/${incidentId}/ack`, { method: "PATCH" }).catch(() => {});
  await apiJson(`/api/v1/tokens/${token.id}?hard=true`, { method: "DELETE" }).catch(() => {});
}

if (summarize("session UI checks") > 0) process.exit(1);
