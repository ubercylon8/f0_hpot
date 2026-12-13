/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * f0_hpot e2e: the breadcrumbs of the agent drawer, and the changes the
 * create-only host writes brought to it.
 *
 * Covers: planting each kind of breadcrumb through the drawer, against
 * fake agents driven through the API with plain HTTP (enroll, heartbeat
 * with a host-write record, state reports and removal results, as the Go
 * agent sends them); the refusals, each next to the field it concerns,
 * checked in the form and answered by the API; Reveal, whose password is
 * shown only in its dialog and is gone when it closes; Retire, which says
 * "removal requested" until the agent confirms; what each role sees; the
 * sensor editor, which never shows a breadcrumb; the deployment form,
 * which starts empty and checks the host path rule; every text that comes
 * from an agent (host names, errors, notes, the host writer's error) shown
 * inert; the Breadcrumbs page, where an orphaned or abandoned breadcrumb
 * is still found; an incident whose credential came from a breadcrumb,
 * marked in the list and named in its detail; and the built console under
 * the deployment's Content-Security-Policy.
 *
 * Needs the demo stack running and seeded (AGENTS.md, Commands):
 *
 *   F0_E2E_KEY=f0k_... node scripts/e2e/breadcrumbs-ui.mjs
 */
import {
  API,
  CONSOLE,
  KEY,
  agentBeat,
  agentReport,
  answerStepUp,
  apiJson,
  builtConsoleUnderCsp,
  count429,
  createKey,
  enrollAgent,
  fetchPaced,
  launchBrowser,
  loginPage,
  madeCloudKey,
  makeReporter,
  requireKey,
  signedInContext,
  uniqueHostname,
  waitForRateBudget,
} from "./lib.mjs";

requireKey();
await waitForRateBudget();
const { report, summarize } = makeReporter();

const RUN = Date.now().toString(36);

// The API's 429 answers to the console: a check during which the console
// was refused fails, whatever it checks (as in agents-ui.mjs).
const refused = [];
const watch429 = (context) => refused.push(count429(context));
const total429 = () => refused.reduce((sum, n) => sum + n(), 0);

async function check(name, fn) {
  const before = total429();
  let failure = null;
  try {
    await fn();
  } catch (err) {
    failure = err instanceof Error ? err.message : String(err);
  }
  const limited = total429() - before;
  const note = limited > 0 ? `the API answered the console 429 (rate limit) ${limited} time(s) during this check` : "";
  if (failure === null && limited === 0) report(name, true);
  else report(name, false, [failure, note].filter(Boolean).join("; "));
}

// ---------------------------------------------------------------------------
// Fake agents, through the API.

const PLANTER = uniqueHostname("e2e-crumb-ws");
const TARGET = uniqueHostname("e2e-crumb-srv");
// A host name with markup in it: shown as text, and refused by the API as
// a target host to write into a file.
const HOSTILE_HOST = uniqueHostname("e2e-<img/src=x/onerror=window.__pwned=1>");
const OLD = uniqueHostname("e2e-crumb-old");
const BROKEN = uniqueHostname("e2e-crumb-broken");

/** Agent text with markup, a quote that would close an attribute, and length enough to be cut short. */
const HOSTILE = `<img src=x onerror="window.__pwned=1"> "><script>window.__pwned=1</script> ${RUN} ${"z".repeat(140)}`;

/** A heartbeat with the host-write record (lib.mjs, agentBeat). */
const beat = agentBeat;

async function agentRow(agentId) {
  const a = (await apiJson("/api/v1/agents")).find((x) => x.id === agentId);
  if (!a) throw new Error(`agent ${agentId} not listed`);
  return a;
}

async function setSensors(agentId, sensors) {
  await apiJson(`/api/v1/agents/${agentId}/sensors`, { method: "PUT", body: JSON.stringify({ sensors }) });
  const tokenOf = {};
  for (const s of (await agentRow(agentId)).sensors) tokenOf[s.kind] = s.config.token_id;
  return tokenOf;
}

const listCrumbs = (agentId) => apiJson(`/api/v1/agents/${agentId}/breadcrumbs`);

const agents = [];
const tokens = [];
const keys = [];

const planter = await enrollAgent(PLANTER);
agents.push(planter);
await setSensors(planter.agentId, [{ kind: "ssh", enabled: true, config: {} }]);
await beat(planter);

const target = await enrollAgent(TARGET);
agents.push(target);
const targetTokens = await setSensors(target.agentId, [
  { kind: "ssh", enabled: true, config: {} },
  { kind: "rdp", enabled: true, config: {} },
  { kind: "smb", enabled: true, config: { share: "files", port: 445 } },
  { kind: "http_login", enabled: true, config: {} },
]);
await beat(target);

const hostile = await enrollAgent(HOSTILE_HOST);
agents.push(hostile);
const hostileTokens = await setSensors(hostile.agentId, [{ kind: "ssh", enabled: true, config: {} }]);

// Enrolled, no heartbeat: no host-write record (a release before them).
const old = await enrollAgent(OLD);
agents.push(old);

// A host writer that cannot read its manifest, and two deployments whose
// results carry agent text: a refusal and an "already present" note.
const broken = await enrollAgent(BROKEN);
agents.push(broken);
// A record first: an agent that has reported none is sent no deployment (409 agent_too_old).
await beat(broken);
const doc = await apiJson("/api/v1/tokens", { method: "POST", body: JSON.stringify({ type: "word_doc", memo: `e2e-crumb-deploy-${RUN}` }) });
tokens.push(doc.id);
const deployTo = () =>
  apiJson(`/api/v1/agents/${broken.agentId}/deploy`, {
    method: "POST",
    body: JSON.stringify({ token_id: doc.id, target_dir: "/home/alice/Documents" }),
  });
const failedDeploy = await deployTo();
const presentDeploy = await deployTo();
await beat(
  broken,
  {
    deployment_results: [
      { id: failedDeploy.id, ok: false, error: `path refused (exists_not_ours): ${HOSTILE}` },
      { id: presentDeploy.id, ok: true, note: `already_present: <b>e2e-note-${RUN}</b>` },
    ],
  },
  { state: "unreadable", entries: 0, error: HOSTILE },
);

// ---------------------------------------------------------------------------
// The console.

const PLANTS = [
  { kind: "ssh_config", target: "ssh" },
  { kind: "rdp_file", target: "rdp" },
  { kind: "credentials_note", target: "http_login" },
  { kind: "script", target: "smb" },
];

const row = (page, text) => page.locator("tr", { hasText: text }).first();

/** The Agents page with `host`'s drawer open: answers the drawer. */
async function openDrawer(page, host) {
  await page.goto(`${CONSOLE}/agents`);
  await row(page, host).click();
  const drawer = page.getByRole("dialog", { name: host });
  await drawer.getByRole("heading", { name: "Breadcrumbs" }).waitFor();
  return drawer;
}

const crumbRow = (drawer, text) => drawer.getByTestId("breadcrumb-row").filter({ hasText: text }).first();

/** The form's controls in `drawer`. */
function form(drawer) {
  return {
    kind: drawer.getByLabel("Kind", { exact: true }),
    target: drawer.getByLabel("Target honeypot", { exact: true }),
    path: drawer.getByLabel("Path on this host", { exact: true }),
    username: drawer.getByLabel("User name (optional)", { exact: true }),
    targetHost: drawer.getByLabel("Target host (optional)", { exact: true }),
    plant: drawer.getByRole("button", { name: "plant breadcrumb", exact: true }),
  };
}

/** Whether the plant button refuses a click: it is aria-disabled, never disabled, so it keeps focus. */
const inactive = async (locator) => (await locator.getAttribute("aria-disabled")) === "true";

/** Whether the element `locator` finds has focus. */
const focused = (locator) => locator.evaluate((el) => el === document.activeElement);

/** Whether the element `locator` finds has focus within `ms` (a closing dialog gives it back a tick later). */
async function focusedSoon(locator, ms = 2000) {
  const until = Date.now() + ms;
  for (;;) {
    if (await focused(locator)) return true;
    if (Date.now() > until) return false;
    await new Promise((r) => setTimeout(r, 50));
  }
}

/** The page's title, address and storage, where a revealed value must never be. */
function keptValues(p) {
  return p.evaluate(() => {
    const all = [document.title, location.href];
    for (const store of [localStorage, sessionStorage]) {
      for (let n = 0; n < store.length; n++) {
        const k = store.key(n);
        if (k !== null) all.push(k, store.getItem(k) ?? "");
      }
    }
    return all;
  });
}

/** Nothing of an agent's markup became an element or ran. */
async function assertInert(page, where) {
  const elements = await where.locator("img, script, b").count();
  if (elements !== 0) throw new Error(`${elements} element(s) made from agent text`);
  if (await page.evaluate(() => window.__pwned === 1)) throw new Error("agent text ran as script");
}

const browser = await launchBrowser();
const page = await loginPage(browser);
watch429(page.context());
// Every API answer the console receives, but the reveal's: none may carry a password.
const answers = [];
page.on("response", async (res) => {
  const url = new URL(res.url());
  if (!url.pathname.startsWith("/api/") || url.pathname.endsWith("/reveal")) return;
  answers.push({ url: url.pathname, body: await res.text().catch(() => "") });
});
let csp = null;
try {
  await check("each kind of breadcrumb is planted from the drawer and listed pending", async () => {
    const drawer = await openDrawer(page, PLANTER);
    const f = form(drawer);
    for (const p of PLANTS) {
      await f.kind.selectOption(p.kind);
      await f.target.selectOption(`${target.agentId}/${targetTokens[p.target]}`);
      // The path is suggested under <user>, which the operator must name.
      const suggested = await f.path.inputValue();
      if (!suggested.includes("<user>")) throw new Error(`${p.kind}: the suggestion ${suggested} names no <user>`);
      await drawer.getByText("Replace <user> with the name of a user on this host.").waitFor();
      if (!(await inactive(f.plant))) throw new Error(`${p.kind}: plant is enabled with <user> in the path`);
      const path = suggested.replace("<user>", "alice");
      await f.path.fill(path);
      if (p.kind === "rdp_file") await drawer.getByText(/It carries no password, so an incident is tied to this breadcrumb by its user name only/).waitFor();
      await f.plant.click();
      await page.getByText("Breadcrumb stored: the agent plants it on its next heartbeat").first().waitFor();
      if (!(await focusedSoon(f.plant))) throw new Error(`${p.kind}: focus left the plant button`);
      const r = crumbRow(drawer, path);
      await r.waitFor();
      await r.getByText("pending", { exact: true }).waitFor();
    }
    const listed = await listCrumbs(planter.agentId);
    const kinds = listed.map((c) => `${c.kind}>${c.target.kind}`).sort();
    const want = PLANTS.map((p) => `${p.kind}>${p.target}`).sort();
    if (JSON.stringify(kinds) !== JSON.stringify(want)) throw new Error(`the API lists ${kinds.join(", ")}`);
    if (listed.some((c) => c.state !== "pending")) throw new Error("a new breadcrumb is not pending");
  });

  await check("the form refuses, before sending, a path the host rule refuses, <user>, a bad user name, an IPv6 rdp target", async () => {
    const drawer = await openDrawer(page, PLANTER);
    const f = form(drawer);
    await f.kind.selectOption("rdp_file");
    await f.target.selectOption(`${target.agentId}/${targetTokens.rdp}`);
    await f.path.fill("/etc/cron.d/backup");
    await drawer.getByText(/This location is never written/).waitFor();
    if (!(await inactive(f.plant))) throw new Error("plant is enabled for a denied path");
    if ((await f.path.getAttribute("aria-invalid")) !== "true") throw new Error("the path is not marked invalid");
    await f.path.fill("notes/x.txt");
    await drawer.getByText(/The path must be absolute/).waitFor();
    await f.path.fill(`/home/alice/Documents/e2e-${RUN}.rdp`);
    await f.username.fill("AB");
    await drawer.getByText(/A user name is 3 to 32 of a-z/).waitFor();
    await f.username.fill("");
    await f.targetHost.fill("[2001:db8::1]");
    await drawer.getByText("An rdp target cannot be named by an IPv6 address: give a host name or an IPv4 address.").waitFor();
    if (!(await inactive(f.plant))) throw new Error("plant is enabled for an IPv6 rdp target");
    const described = (await f.targetHost.getAttribute("aria-describedby")) ?? "";
    if (described === "") throw new Error("the target host field is not described by its issue");
    await f.targetHost.fill("");
  });

  await check("the API's refusals show at the field they concern, focused, in words", async () => {
    const drawer = await openDrawer(page, PLANTER);
    const f = form(drawer);
    const listed = await listCrumbs(planter.agentId);
    const note = listed.find((c) => c.kind === "credentials_note");
    const ssh = listed.find((c) => c.kind === "ssh_config");
    if (!note || !ssh) throw new Error("the planted breadcrumbs are not listed");

    // A path this agent already uses.
    await f.kind.selectOption("credentials_note");
    await f.target.selectOption(`${target.agentId}/${targetTokens.ssh}`);
    await f.path.fill(note.path);
    await f.plant.click();
    await drawer.getByRole("alert").filter({ hasText: "already uses this path: choose another name" }).waitFor();
    if (!(await focused(f.path))) throw new Error("path_in_use: focus is not on the path");

    // A user name already planted for this target.
    await f.kind.selectOption("ssh_config");
    await f.target.selectOption(`${target.agentId}/${targetTokens.ssh}`);
    await f.path.fill(`/home/alice/.ssh/config.e2e-${RUN}`);
    await f.username.fill(ssh.username);
    await f.plant.click();
    await drawer.getByRole("alert").filter({ hasText: "This user name is already planted for this target" }).waitFor();
    if (!(await focused(f.username))) throw new Error("username_in_use: focus is not on the user name");
    await f.username.fill("");

    // Each target option names its agent's short id beside the host name, as text.
    await f.kind.selectOption("credentials_note");
    const optionText = await f.target.locator(`option[value="${hostile.agentId}/${hostileTokens.ssh}"]`).textContent();
    if (!optionText?.includes(`(${hostile.agentId.slice(0, 12)})`)) throw new Error(`the option reads ${optionText}`);
    if (!optionText.includes("<img/src=x/onerror=window.__pwned=1>")) throw new Error("the option does not show the host name as text");

    // A target whose agent's host name cannot be written into a file.
    await f.target.selectOption(`${hostile.agentId}/${hostileTokens.ssh}`);
    await f.path.fill(`/home/alice/notes/e2e-${RUN}.txt`);
    await f.plant.click();
    await drawer
      .getByRole("alert")
      .filter({ hasText: "The target agent's host name cannot be written into the file: enter a target host." })
      .waitFor();
    if (!(await focused(f.targetHost))) throw new Error("render_refused: focus is not on the target host");
    await f.targetHost.fill("srv03");
    await f.plant.click();
    await crumbRow(drawer, `e2e-${RUN}.txt`).waitFor();
    await assertInert(page, drawer);

    // The API names the reason of a refused path (the form checks the same
    // rule first, so the console gets the API's own answer, replayed).
    const denied = await fetchPaced(`${API}/api/v1/agents/${planter.agentId}/breadcrumbs`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${KEY}` },
      body: JSON.stringify({ kind: "credentials_note", path: "/etc/cron.d/e2e", target: { agentId: target.agentId, tokenId: targetTokens.ssh } }),
    });
    const deniedBody = await denied.json();
    if (denied.status !== 400 || deniedBody.error !== "path_refused" || deniedBody.reason !== "denied") {
      throw new Error(`a denied path answers ${denied.status} ${JSON.stringify(deniedBody)}`);
    }

    // Answers replayed to the console: path_refused, host_writes_unavailable
    // (said once), and a code the console does not know (shown as itself, as text).
    const plantUrl = (url) => url.pathname === `/api/v1/agents/${planter.agentId}/breadcrumbs`;
    let next = null;
    await page.route(plantUrl, (route) =>
      route.request().method() === "POST" && next !== null ? route.fulfill(next) : route.fallback(),
    );
    try {
      await f.path.fill(`/home/alice/notes/e2e-${RUN}-2.txt`);
      await f.targetHost.fill("srv03");
      next = { status: 400, json: deniedBody };
      await f.plant.click();
      await drawer.getByRole("alert").filter({ hasText: /Not planted: This location is never written/ }).waitFor();
      if (!(await focused(f.path))) throw new Error("path_refused: focus is not on the path");
      next = {
        status: 409,
        json: { error: "host_writes_unavailable", message: `this agent's host writer reports "full": it plants nothing until that is resolved` },
      };
      await f.plant.click();
      const writer = drawer.getByRole("alert").filter({ hasText: "host writer" });
      await writer.waitFor();
      const said = (await writer.textContent()) ?? "";
      if (said.split("it plants nothing").length !== 2 || !said.includes('reports "full"')) throw new Error(`the refusal reads: ${said}`);
      next = { status: 409, json: { error: "e2e_unknown_code", message: "<b>bold</b> refused" } };
      await f.plant.click();
      await drawer.getByRole("alert").filter({ hasText: "e2e_unknown_code: <b>bold</b> refused" }).waitFor();
      await assertInert(page, drawer);
    } finally {
      await page.unroute(plantUrl);
    }
  });

  await check("an agent without a host-write record says so in the drawer, cannot plant, and a deploy's refusal shows at the form", async () => {
    const drawer = await openDrawer(page, OLD);
    const NO_RECORD = "This agent has not reported a host-write record: it is of an earlier release, or has not sent a heartbeat since it was enrolled. Nothing new is written on it until it does.";
    const warning = drawer.getByTestId("host-writes-warning");
    await warning.getByText(NO_RECORD, { exact: false }).waitFor();
    if ((await warning.getAttribute("data-state")) !== "none") throw new Error("the drawer's notice is not the no-record one");
    await drawer.getByText(`Planting is off. ${NO_RECORD}`).waitFor();
    if (!(await inactive(form(drawer).plant))) throw new Error("plant is enabled");
    await drawer.getByText("No breadcrumbs yet: plant one above.").waitFor();
    // The API's 409 agent_too_old, at the deploy form (no stub: this agent
    // has no record), with a token that is a file to deploy.
    const deploySection = drawer
      .locator("div.space-y-2")
      .filter({ has: page.getByRole("heading", { name: "Deploy token to host" }) })
      .last();
    await deploySection.getByRole("combobox").click();
    await page.getByRole("option", { name: new RegExp(`e2e-crumb-deploy-${RUN}`) }).click();
    await drawer.getByLabel("Target directory", { exact: true }).fill("/home/alice/Documents");
    await drawer.getByRole("button", { name: "deploy", exact: true }).click();
    await drawer.getByRole("alert").filter({ hasText: `Not deployed: ${NO_RECORD}` }).waitFor();
    const toasts = (await page.locator("[data-sonner-toast]").allTextContents()).join(" ");
    if (/agent_too_old/.test(toasts)) throw new Error(`the refusal went to a toast: ${toasts}`);
    await page.keyboard.press("Escape");
  });

  await check("agent text is shown inert and cut short: the host writer's error, deployment results, a breadcrumb's error", async () => {
    // A breadcrumb the agent could not plant, with an error of its own.
    const listed = await listCrumbs(planter.agentId);
    const script = listed.find((c) => c.kind === "script");
    const rdp = listed.find((c) => c.kind === "rdp_file");
    if (!script || !rdp) throw new Error("the planted breadcrumbs are not listed");
    await beat(planter, {
      sensors: [
        { id: script.id, kind: "planted_credential", state: "failed", error: `path refused (exists_not_ours): ${HOSTILE}`, panics: 0 },
        { id: rdp.id, kind: "planted_credential", state: "running", panics: 0 },
      ],
    });

    let drawer = await openDrawer(page, PLANTER);
    const refusedRow = crumbRow(drawer, script.path);
    await refusedRow.getByText("refused", { exact: true }).waitFor();
    await refusedRow.getByText(/A file this agent did not create is at this path/).waitFor();
    await refusedRow.getByText(HOSTILE, { exact: false }).waitFor();
    const more = refusedRow.getByRole("button", { name: "show all" });
    if ((await more.getAttribute("aria-expanded")) !== "false") throw new Error("a long error is not cut short");
    await more.click();
    await refusedRow.getByRole("button", { name: "show less" }).waitFor();
    await crumbRow(drawer, rdp.path).getByText("planted", { exact: true }).waitFor();
    await assertInert(page, drawer);
    await page.keyboard.press("Escape");

    drawer = await openDrawer(page, BROKEN);
    const warning = drawer.getByTestId("host-writes-warning");
    await warning.getByText(/cannot read its record of the files it wrote/).waitFor();
    await warning.getByText(/Files the agent writes/).waitFor();
    await warning.getByText(HOSTILE, { exact: false }).waitFor();
    const failed = drawer.getByTestId("deployment-row").filter({ hasText: "failed" });
    await failed.getByText(/A file this agent did not create is at this path/).waitFor();
    await failed.getByText(HOSTILE, { exact: false }).waitFor();
    const present = drawer.getByTestId("deployment-row").filter({ hasText: "already present" });
    await present.getByText(`already_present: <b>e2e-note-${RUN}</b>`).waitFor();
    await present.getByText(/nothing was written, and the agent never overwrites or removes it/).waitFor();
    await drawer.getByText(/host writer reports "unreadable"/).waitFor();
    await assertInert(page, drawer);
    await page.keyboard.press("Escape");

    // The hostile host name, as a row of the fleet and as a target.
    const hostileRow = row(page, "e2e-<img/src=x/onerror=window.__pwned=1>");
    await hostileRow.waitFor();
    await assertInert(page, page.locator("table").first());
  });

  // Run after another suite, the one-minute request budget every request
  // from 127.0.0.1 shares can be spent: wait it out before each heavy check.
  await waitForRateBudget();

  await check("Reveal shows the password in its dialog only, by keyboard, and forgets it on close", async () => {
    const listed = await listCrumbs(planter.agentId);
    const note = listed.find((c) => c.kind === "credentials_note");
    if (!note) throw new Error("no credentials_note breadcrumb");
    const drawer = await openDrawer(page, PLANTER);
    const r = crumbRow(drawer, note.path);
    const revealButton = r.getByRole("button", { name: "Reveal", exact: true });
    await revealButton.focus();
    await page.keyboard.press("Enter");
    const dialog = page.getByRole("dialog", { name: "Breadcrumb password" });
    await dialog.getByText(/recorded in the audit log/).waitFor();
    const value = dialog.locator("code");
    await value.waitFor();
    const password = ((await value.textContent()) ?? "").trim();
    if (password.length < 12) throw new Error(`the dialog shows "${password.length}" characters`);
    if (!(await dialog.evaluate((el) => el.contains(document.activeElement)))) throw new Error("focus is not in the dialog");
    // Not inside any live region: a screen reader does not read it out when it arrives.
    const live = await value.evaluate((el) => {
      for (let n = el; n !== null; n = n.parentElement) {
        const role = n.getAttribute("role");
        if (n.hasAttribute("aria-live") || role === "status" || role === "alert" || role === "log") return n.outerHTML.slice(0, 80);
      }
      return null;
    });
    if (live !== null) throw new Error(`the password is inside a live region: ${live}`);
    // Nowhere else: not the title, the address, storage, a toast, or any other answer the console got.
    if ((await keptValues(page)).some((v) => v.includes(password))) throw new Error("the password was kept outside the dialog");
    const toasts = (await page.locator("[data-sonner-toast]").allTextContents()).join(" ");
    if (toasts.includes(password)) throw new Error("a toast holds the password");
    const carrying = answers.filter((a) => a.body.includes(password)).map((a) => a.url);
    if (carrying.length > 0) throw new Error(`answers other than the reveal carry it: ${carrying.join(", ")}`);
    // Copied, then closed: the console says the clipboard still holds it.
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"], { origin: new URL(CONSOLE).origin });
    await dialog.getByRole("button", { name: "copy", exact: true }).click();
    await dialog.getByText("copied", { exact: true }).waitFor();
    if ((await page.evaluate(() => navigator.clipboard.readText())) !== password) throw new Error("copy did not copy the password");
    await dialog.getByRole("button", { name: "close and forget", exact: true }).focus();
    await page.keyboard.press("Escape");
    await dialog.waitFor({ state: "detached" });
    await page.getByText("The copied value is still on your clipboard: forgetting it here does not clear the clipboard.", { exact: false }).first().waitFor();
    if (((await page.locator("[data-sonner-toast]").allTextContents()).join(" ")).includes(password)) throw new Error("a toast holds the password");
    await page.evaluate(() => navigator.clipboard.writeText(""));
    // The drawer is still open, focus is back on Reveal, and the password is gone from the page.
    await drawer.getByRole("heading", { name: "Breadcrumbs" }).waitFor();
    if (!(await focusedSoon(revealButton))) {
      const at = await page.evaluate(() => `${document.activeElement?.tagName} ${document.activeElement?.textContent?.slice(0, 40)}`);
      throw new Error(`focus did not return to Reveal (it is on ${at})`);
    }
    const text = await page.evaluate(() => document.body.innerText);
    if (text.includes(password)) throw new Error("the password is on the page after the dialog closed");

    // An answer that arrives after its dialog was closed is dropped: no dialog
    // opens by itself, and the password is nowhere on the page.
    const revealUrl = (url) => url.pathname === `/api/v1/breadcrumbs/${note.id}/reveal`;
    // Held back before it reaches the API (a replayed request would lose the
    // console's origin headers), so the answer arrives after the close.
    await page.route(revealUrl, async (route) => {
      await new Promise((r) => setTimeout(r, 1500));
      await route.continue();
    });
    try {
      const answered = page.waitForResponse((res) => revealUrl(new URL(res.url())));
      await revealButton.click();
      await dialog.getByText("revealing…").waitFor();
      await page.keyboard.press("Escape");
      await dialog.waitFor({ state: "detached" });
      // Escape closed the reveal only: the drawer stays open, so the list that asked is still there to receive the answer.
      await drawer.getByRole("heading", { name: "Breadcrumbs" }).waitFor();
      const res = await answered;
      const late = res.status() === 200 ? (await res.json()).password : null;
      if (typeof late !== "string" || late.length < 12) throw new Error(`the slow reveal answered ${res.status()}, no password`);
      await page.waitForTimeout(1000);
      if ((await page.getByRole("dialog", { name: "Breadcrumb password" }).count()) !== 0) throw new Error("a late answer opened the dialog");
      // (Checked second: an open dialog hides the drawer from role queries.)
      if ((await drawer.count()) !== 1) throw new Error("the drawer closed: the late answer had no list to reach");
      if ((await page.evaluate(() => document.body.innerText)).includes(late)) throw new Error("a late answer put the password on the page");
    } finally {
      await page.unroute(revealUrl);
    }
    await page.keyboard.press("Escape");
  });

  // Run after another suite, the one-minute request budget every request
  // from 127.0.0.1 shares can be spent: wait it out before each heavy check.
  await waitForRateBudget();

  await check("Retire says removal requested until the agent confirms, then retired; a refused removal can be abandoned; a paused token is named", async () => {
    const listed = await listCrumbs(planter.agentId);
    const ssh = listed.find((c) => c.kind === "ssh_config");
    if (!ssh) throw new Error("no ssh_config breadcrumb");
    let drawer = await openDrawer(page, PLANTER);
    let r = crumbRow(drawer, ssh.path);
    // Its token paused: reads of the file are not recorded, and the row says so.
    await apiJson(`/api/v1/tokens/${ssh.tokenId}/status`, { method: "PATCH", body: JSON.stringify({ status: "paused" }) });
    await drawer.getByTitle("refresh breadcrumbs").click();
    await r.getByText(/reads of this file are not being recorded, because its token is paused: resume the token/).waitFor();
    await apiJson(`/api/v1/tokens/${ssh.tokenId}/status`, { method: "PATCH", body: JSON.stringify({ status: "active" }) });
    await drawer.getByTitle("refresh breadcrumbs").click();
    await r.getByText(/reads of this file are not being recorded/).waitFor({ state: "detached" });
    await r.getByRole("button", { name: "Retire", exact: true }).click();
    await r.getByRole("button", { name: "confirm retire", exact: true }).click();
    await page.getByText("Removal requested: the agent removes the file on its next heartbeat").first().waitFor();
    await r.getByText("removal requested", { exact: true }).waitFor();
    // Retire is gone from the row: focus is on what the row now says.
    if (!(await focusedSoon(r.getByText("removal requested", { exact: true })))) throw new Error("focus did not return to the row after retire");
    await r.getByText(/it is not confirmed gone yet/).waitFor();
    if ((await r.getByText("retired", { exact: true }).count()) !== 0) throw new Error("retired before the agent confirmed");
    // The agent is sent the removal, and confirms it.
    const answer = await beat(planter);
    const removal = (answer.removals ?? []).find((x) => x.path === ssh.path);
    if (!removal) throw new Error("the heartbeat carries no removal of the file");
    await beat(planter, { removal_results: [{ id: removal.id, outcome: "removed" }] });
    await drawer.getByTitle("refresh breadcrumbs").click();
    await r.getByText("retired", { exact: true }).waitFor();
    if ((await r.getByRole("button", { name: "Retire", exact: true }).count()) !== 0) throw new Error("a retired breadcrumb can be retired");
    // A final breadcrumb is not called broken when its token is paused: nothing is watched any more.
    await apiJson(`/api/v1/tokens/${ssh.tokenId}/status`, { method: "PATCH", body: JSON.stringify({ status: "paused" }) });
    await drawer.getByTitle("refresh breadcrumbs").click();
    await page.waitForTimeout(500);
    if ((await r.getByText(/reads of this file are not being recorded/).count()) !== 0) throw new Error("a retired breadcrumb is marked broken");
    await apiJson(`/api/v1/tokens/${ssh.tokenId}/status`, { method: "PATCH", body: JSON.stringify({ status: "active" }) });
    await page.keyboard.press("Escape");

    // A removal the agent refuses: "removal refused" with its reason, then abandoned.
    const script = listed.find((c) => c.kind === "script");
    if (!script) throw new Error("no script breadcrumb");
    drawer = await openDrawer(page, PLANTER);
    r = crumbRow(drawer, script.path);
    await r.getByRole("button", { name: "Retire", exact: true }).click();
    await r.getByRole("button", { name: "confirm retire", exact: true }).click();
    await r.getByText("removal requested", { exact: true }).waitFor();
    const second = (await beat(planter)).removals?.find((x) => x.path === script.path);
    if (!second) throw new Error("the heartbeat carries no removal of the script");
    await beat(planter, {
      removal_results: [{ id: second.id, outcome: "not_ours", error: `path refused (exists_not_ours): ${script.path} was found present; left in place` }],
    });
    await drawer.getByTitle("refresh breadcrumbs").click();
    await r.getByText("removal refused", { exact: true }).waitFor();
    await r.getByText(/A file this agent did not create is at this path/).waitFor();
    // The confirmation says what stays behind; cancel gives focus back.
    const abandonButton = r.getByRole("button", { name: "Abandon…", exact: true });
    await abandonButton.click();
    const confirmGroup = r.getByRole("group", { name: "Confirm abandon" });
    await confirmGroup.getByText(/^The file was left on the host, and it still holds a credential that looks like it works/).waitFor();
    await page.keyboard.press("Enter"); // the focused cancel
    await confirmGroup.waitFor({ state: "detached" });
    if (!(await focusedSoon(abandonButton))) throw new Error("focus did not return to Abandon after cancel");
    await abandonButton.click();
    await r.getByRole("button", { name: "confirm abandon", exact: true }).click();
    await page.getByText(/Abandoned: the file was left on the host, and the agent is no longer asked to remove it/).first().waitFor();
    await r.getByText("abandoned", { exact: true }).waitFor();
    if (!(await focusedSoon(r.getByText("abandoned", { exact: true })))) throw new Error("focus did not return to the row after abandon");
    // The API's note, naming why the file was left.
    await r.getByText(/was left on the host of agent .*its retirement was refused/).waitFor();
    for (const name of ["Retire", "Abandon…"]) {
      if ((await r.getByRole("button", { name, exact: true }).count()) !== 0) throw new Error(`an abandoned breadcrumb offers ${name}`);
    }
    await page.keyboard.press("Escape");

    // A removal never confirmed (the agent does not answer): Abandon is
    // offered while it is requested, and says when it is the right thing.
    const rdp = listed.find((c) => c.kind === "rdp_file");
    if (!rdp) throw new Error("no rdp_file breadcrumb");
    drawer = await openDrawer(page, PLANTER);
    r = crumbRow(drawer, rdp.path);
    await r.getByRole("button", { name: "Retire", exact: true }).click();
    await r.getByRole("button", { name: "confirm retire", exact: true }).click();
    await r.getByText("removal requested", { exact: true }).waitFor();
    await r.getByRole("button", { name: "Abandon…", exact: true }).click();
    const unconfirmed = r.getByTestId("abandon-confirm-text");
    if ((await unconfirmed.getAttribute("data-from")) !== "retiring") throw new Error("the confirmation is not the one for a removal requested");
    await unconfirmed.getByText(/^Do this only when the host is gone or its agent will never answer: an agent that is merely slow removes the file/).waitFor();
    await unconfirmed.getByText(/its agent never confirmed the removal/).waitFor();
    await r.getByRole("button", { name: "confirm abandon", exact: true }).click();
    await page.getByText(/Abandoned: the file may still be on the host, since its agent never confirmed the removal/).first().waitFor();
    await r.getByText("abandoned", { exact: true }).waitFor();
    await r.getByText(/the file may still be on the host, since its agent never confirmed the removal/).first().waitFor();
    // The API's note, with the code it gives such a removal, never a refusal it did not have.
    await r.getByText(/may still be on the host of agent .*never confirmed its removal \(unconfirmed\)/).waitFor();
    // An answer the agent sends later changes nothing.
    const late = (await beat(planter)).removals?.find((x) => x.path === rdp.path);
    if (late) await beat(planter, { removal_results: [{ id: late.id, outcome: "removed" }] });
    await drawer.getByTitle("refresh breadcrumbs").click();
    await page.waitForTimeout(500);
    await r.getByText("abandoned", { exact: true }).waitFor();
    await page.keyboard.press("Escape");
  });

  await check("states in words: an orphaned breadcrumb cannot be retired from here; an absent target says so; refusals as the agent means them; a cut list says what it holds", async () => {
    const crumbsUrl = (url) => url.pathname === `/api/v1/agents/${planter.agentId}/breadcrumbs`;
    await page.route(crumbsUrl, async (route) => {
      if (route.request().method() !== "GET") return route.fallback();
      const res = await route.fetch();
      const rows = await res.json();
      const first = rows[0];
      rows.push({
        ...first,
        id: "brc_e2eabsent",
        path: `/home/alice/notes/absent-${RUN}.txt`,
        state: "planted",
        stateError: null,
        target: { ...first.target, present: false },
      });
      rows.push({
        ...first,
        id: "brc_e2einuse",
        path: `/home/alice/notes/inuse-${RUN}.txt`,
        state: "retire_refused",
        stateError: `refused: path refused (in_use): /home/alice/notes/inuse-${RUN}.txt was written by this agent but could not be removed now`,
      });
      rows.push({
        ...first,
        id: "brc_e2enewreason",
        path: `/home/alice/notes/newreason-${RUN}.txt`,
        state: "refused",
        stateError: "path refused (newer_reason): a reason this console does not know",
      });
      // Last, as the API orders them: the final ones after every live one.
      rows.push({ ...first, id: "brc_e2eorphan", path: `/home/alice/notes/orphan-${RUN}.txt`, state: "orphaned", stateError: null });
      const headers = { ...res.headers(), "x-total-count": String(rows.length + 500) };
      delete headers["content-length"];
      await route.fulfill({ response: res, json: rows, headers });
    });
    try {
      const drawer = await openDrawer(page, PLANTER);
      const orphan = crumbRow(drawer, `orphan-${RUN}`);
      await orphan.getByText("orphaned", { exact: true }).waitFor();
      await orphan.getByText(/the console cannot remove its file/).waitFor();
      if ((await orphan.getByRole("button", { name: "Retire" }).count()) !== 0) throw new Error("an orphaned breadcrumb offers Retire");
      const absent = crumbRow(drawer, `absent-${RUN}`);
      await absent.getByText("absent", { exact: true }).waitFor();
      await crumbRow(drawer, `inuse-${RUN}`)
        .getByText("Another program has the file open or locked, or access to it is denied: it is left as it is; ask again once it is free.")
        .waitFor();
      const unknown = crumbRow(drawer, `newreason-${RUN}`);
      await unknown.getByText("The agent refused it (newer_reason): see the agent's message below.").waitFor();
      await unknown.getByText("a reason this console does not know", { exact: false }).waitFor();
      const cut = drawer.getByTestId("agent-breadcrumbs-cut");
      await cut.getByText(/of this agent's \d+ breadcrumbs are shown: every one not yet retired, then the newest retired, orphaned or abandoned ones/).waitFor();
      await cut.getByRole("link", { name: "See them on the Breadcrumbs page" }).waitFor();
      await page.keyboard.press("Escape");
    } finally {
      await page.unroute(crumbsUrl);
    }
  });

  await waitForRateBudget();

  await check("the sensor editor does not show breadcrumbs", async () => {
    const drawer = await openDrawer(page, PLANTER);
    const crumbs = await listCrumbs(planter.agentId);
    const sensors = (await agentRow(planter.agentId)).sensors;
    if (sensors.some((s) => crumbs.some((c) => c.id === s.id))) throw new Error("GET /agents lists a breadcrumb as a sensor");
    await drawer.getByRole("button", { name: "edit sensors" }).click();
    const kinds = drawer.getByLabel(/^sensor \d+ kind$/);
    await kinds.first().waitFor();
    const n = await kinds.count();
    if (n !== sensors.length) throw new Error(`the editor shows ${n} sensors, GET /agents ${sensors.length}`);
    const values = await drawer.locator("input").evaluateAll((els) => els.map((e) => e.value));
    for (const c of crumbs) if (values.includes(c.path)) throw new Error("a breadcrumb's path is in the editor");
    // A sensor may not use a live breadcrumb's file: the refusal sits at its path, focused.
    const live = crumbs.find((c) => c.kind === "credentials_note");
    if (!live) throw new Error("no live breadcrumb");
    await drawer.getByRole("button", { name: "+ add sensor" }).click();
    const added = `sensor ${sensors.length + 1}`;
    await drawer.getByLabel(`${added} kind`, { exact: true }).selectOption("planted_credential");
    const pathField = drawer.getByLabel(`${added} path`, { exact: true });
    await pathField.fill(live.path);
    await drawer.getByRole("button", { name: "save & deploy" }).click();
    await drawer.getByRole("alert").filter({ hasText: "retire or abandon the breadcrumb first" }).waitFor();
    if (!(await focusedSoon(pathField))) throw new Error("breadcrumb_path: focus is not on the sensor's path");
    if ((await agentRow(planter.agentId)).sensors.length !== sensors.length) throw new Error("the sensor was saved");
    await drawer.getByRole("button", { name: "close editor" }).click();
    await page.keyboard.press("Escape");
  });

  await check("the deployment form starts empty, says what a write does, and checks the host path rule", async () => {
    const drawer = await openDrawer(page, PLANTER);
    const dir = drawer.getByLabel("Target directory", { exact: true });
    if ((await dir.inputValue()) !== "") throw new Error("the directory is filled in");
    if ((await dir.getAttribute("placeholder")) !== "/home/<user>/Documents") throw new Error("not a linux example");
    await drawer.getByText(/never overwrites a file that exists; it creates directories only inside a home directory, and writes files with mode 0600/).first().waitFor();
    const deploy = drawer.getByRole("button", { name: "deploy", exact: true });
    if (!(await deploy.isDisabled())) throw new Error("deploy is enabled with no directory");
    await dir.fill("/etc/f0");
    await drawer.getByText(/This location is never written/).waitFor();
    if (!(await deploy.isDisabled())) throw new Error("deploy is enabled for a denied directory");
    await dir.fill("/home/alice/Documents");
    if ((await drawer.getByText(/This location is never written/).count()) !== 0) throw new Error("a home directory is refused");

    // The API's limit, on the field and in the check.
    if ((await dir.getAttribute("maxlength")) !== "200") throw new Error(`maxlength is ${await dir.getAttribute("maxlength")}`);
    await dir.evaluate((el) => el.removeAttribute("maxlength"));
    await dir.fill(`/home/alice/${"d".repeat(200)}`);
    await drawer.getByText("The directory is longer than the 200 characters a deployment takes.").waitFor();
    if (!(await deploy.isDisabled())) throw new Error("deploy is enabled for a directory over the limit");

    // Two refusals the API answers, at the field in words: a directory over
    // the limit (its own answer, replayed: the field stops it first) and a
    // breadcrumb's file in the way.
    const doc2 = await apiJson("/api/v1/tokens", { method: "POST", body: JSON.stringify({ type: "word_doc", memo: `e2e-crumb-deploy2-${RUN}` }) });
    tokens.push(doc2.id);
    const tooLong = await fetchPaced(`${API}/api/v1/agents/${planter.agentId}/deploy`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${KEY}` },
      body: JSON.stringify({ token_id: doc2.id, target_dir: `/home/alice/${"d".repeat(200)}` }),
    });
    if (tooLong.status !== 400) throw new Error(`a long directory answers ${tooLong.status}`);
    const tooLongBody = await tooLong.text();
    const deployUrl = (url) => url.pathname === `/api/v1/agents/${planter.agentId}/deploy`;
    let next = null;
    await page.route(deployUrl, (route) => (next !== null ? route.fulfill(next) : route.fallback()));
    try {
      // The form chose an active token itself; the answers are replayed whichever it is.
      const d = await openDrawer(page, PLANTER);
      const field = d.getByLabel("Target directory", { exact: true });
      await field.fill("/home/alice/Documents");
      next = { status: 400, contentType: "application/json", body: tooLongBody };
      await d.getByRole("button", { name: "deploy", exact: true }).click();
      await d.getByRole("alert").filter({ hasText: "Not deployed: The directory is longer than the 200 characters a deployment takes." }).waitFor();
      next = {
        status: 409,
        json: {
          error: "breadcrumb_path",
          message: "breadcrumb brc_e2e has its file at /home/alice/Documents/x.docx, which this deployment would write: retire or abandon the breadcrumb first, or deploy to another directory",
        },
      };
      await d.getByRole("button", { name: "deploy", exact: true }).click();
      await d.getByRole("alert").filter({ hasText: /Not deployed: A breadcrumb's file is at the path this deployment would write/ }).waitFor();
      const toasts = (await page.locator("[data-sonner-toast]").allTextContents()).join(" ");
      if (/Too big|breadcrumb_path|brc_e2e/.test(toasts)) throw new Error(`a deploy refusal went to a toast: ${toasts}`);
    } finally {
      await page.unroute(deployUrl);
    }
    await page.keyboard.press("Escape");
  });

  await check("at 375 px wide, a breadcrumb's Retire is reachable without scrolling sideways", async () => {
    const ctx = await signedInContext(browser);
    watch429(ctx);
    const p = await ctx.newPage();
    p.setDefaultTimeout(15_000);
    try {
      await p.setViewportSize({ width: 375, height: 800 });
      await p.goto(`${CONSOLE}/agents?agent=${planter.agentId}`);
      const drawer = p.getByRole("dialog", { name: PLANTER });
      const retireButton = drawer.getByTestId("breadcrumb-row").getByRole("button", { name: "Retire", exact: true }).first();
      await retireButton.waitFor();
      const box = await retireButton.boundingBox();
      if (box === null || box.x < 0 || box.x + box.width > 375) throw new Error(`Retire is at ${JSON.stringify(box)}`);
      const sideways = await drawer.evaluate((el) => {
        const over = [];
        for (const n of [el, ...el.querySelectorAll("*")]) {
          // A field's own text scrolls inside it; that is not the page scrolling.
          if (n.tagName === "INPUT" || n.tagName === "TEXTAREA") continue;
          if (n.scrollWidth > n.clientWidth + 1 && getComputedStyle(n).overflowX !== "visible" && getComputedStyle(n).overflowX !== "hidden") {
            over.push(`${n.tagName}.${String(n.className).slice(0, 40)} ${n.scrollWidth}>${n.clientWidth}`);
          }
        }
        return over;
      });
      if (sideways.length > 0) throw new Error(`scrolls sideways: ${sideways.slice(0, 3).join(" | ")}`);
    } finally {
      await ctx.close();
    }
  });

  await waitForRateBudget();

  await check("the cloud picker lists only an armed, unused token", async () => {
    // Five cloud tokens: an AWS one not armed, one armed and free, one armed
    // whose key a breadcrumb carries, one armed and paused; an Azure one armed.
    const make = async (type, name) => {
      const t = await apiJson("/api/v1/tokens", { method: "POST", body: JSON.stringify({ type, memo: `e2e-crumb-cloud-${name}-${RUN}` }) });
      tokens.push(t.id);
      return t.id;
    };
    /** Arms `id`; false when the stack's gateway origin is one the API refuses a cloud decoy (no https token domain). */
    const arm = async (id, provider) => {
      const res = await fetchPaced(`${API}/api/v1/tokens/${id}/cloud/arm`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${KEY}` },
        body: JSON.stringify(madeCloudKey(provider).body),
      });
      if (res.ok) return true;
      const body = await res.json().catch(() => ({}));
      if (res.status === 409 && /^gateway_origin_not_/.test(body.error ?? "")) return false;
      throw new Error(`arm ${id}: ${res.status} ${body.error ?? ""}`);
    };
    const unarmed = await make("aws_keys", "unarmed");
    const free = await make("aws_keys", "free");
    const used = await make("aws_keys", "used");
    const paused = await make("aws_keys", "paused");
    const azure = await make("azure_config", "azure");
    const armed = await arm(free, "aws");
    if (armed) {
      for (const id of [used, paused]) await arm(id, "aws");
      await arm(azure, "azure");
      await apiJson(`/api/v1/tokens/${paused}/status`, { method: "PATCH", body: JSON.stringify({ status: "paused" }) });
      await apiJson(`/api/v1/agents/${planter.agentId}/breadcrumbs`, {
        method: "POST",
        body: JSON.stringify({ kind: "aws_profile", path: `/home/alice/.aws/e2e-used-${RUN}`, cloudTokenId: used }),
      });
    } else {
      console.log("  note: the stack's gateway origin is no https token domain: no token can be armed, so the picker offers none");
    }

    const drawer = await openDrawer(page, PLANTER);
    const f = form(drawer);
    const picker = drawer.getByLabel("Cloud token", { exact: true });
    const offered = () =>
      picker.locator("option").evaluateAll((els) => els.map((e) => e.value).filter((v) => v !== ""));
    const ours = (ids) => ids.filter((id) => [unarmed, free, used, paused, azure].includes(id));
    await f.kind.selectOption("aws_profile");
    if (armed) await picker.locator(`option[value="${free}"]`).waitFor({ state: "attached" });
    else await picker.locator("option", { hasText: /^no armed AWS decoy token is free/ }).waitFor({ state: "attached" });
    const aws = ours(await offered());
    if (JSON.stringify(aws) !== JSON.stringify(armed ? [free] : [])) throw new Error(`an AWS credentials file offers ${aws.join(", ")}`);
    if ((await drawer.getByLabel("Target honeypot", { exact: true }).count()) !== 0) throw new Error("a cloud kind still offers a honeypot");
    // Its first suggested path is the file the AWS tools read; the help says a present one is never overwritten.
    const suggested = await f.path.inputValue();
    if (!suggested.endsWith("/.aws/credentials")) throw new Error(`the first suggestion is ${suggested}`);
    await drawer.getByText(/refused, and nothing overwritten, where that file already exists/).waitFor();
    // The shared rule (cloudProfileSchema), in any letter case.
    const profile = drawer.getByLabel("Profile name (optional)", { exact: true });
    for (const name of ["default", "Default"]) {
      await profile.fill(name);
      await drawer.getByText(/A decoy profile is never named default/).waitFor();
      if (!(await inactive(f.plant))) throw new Error(`plant is enabled for the profile ${name}`);
    }
    // A profile name left over has no field in an Azure file: it is cleared, and blocks nothing.
    await f.kind.selectOption("azure_profile");
    if ((await drawer.getByLabel("Profile name (optional)", { exact: true }).count()) !== 0) throw new Error("an Azure file offers a profile");
    if ((await drawer.getByText(/A decoy profile is never named default/).count()) !== 0) throw new Error("a hidden profile still blocks the plant");
    if (armed) await picker.locator(`option[value="${azure}"]`).waitFor({ state: "attached" });
    const az = ours(await offered());
    if (JSON.stringify(az) !== JSON.stringify(armed ? [azure] : [])) throw new Error(`an Azure file offers ${az.join(", ")}`);
    if (!armed) return;

    // Planted from the form, the free token shows in its row, and is offered no more.
    await f.kind.selectOption("aws_profile");
    await picker.selectOption(free);
    const path = `/home/alice/.aws/e2e-free-${RUN}`;
    await f.path.fill(path);
    await f.plant.click();
    await page.getByText("Breadcrumb stored: the agent plants it on its next heartbeat").first().waitFor();
    const r = crumbRow(drawer, path);
    await r.getByTestId("breadcrumb-cloud").getByText(free).waitFor();
    await r.getByText("pending", { exact: true }).waitFor();
    await picker.locator(`option[value="${free}"]`).waitFor({ state: "detached" });

    // Its cloud token paused before the agent's next heartbeat: the API holds the file back, and the row says why, as the API words it.
    await apiJson(`/api/v1/tokens/${free}/status`, { method: "PATCH", body: JSON.stringify({ status: "paused" }) });
    await beat(planter);
    const held = await openDrawer(page, PLANTER);
    const heldRow = crumbRow(held, path);
    await heldRow.getByText("refused", { exact: true }).waitFor();
    await heldRow.getByText("Not sent to the agent; the API held it back:").waitFor();
    await heldRow.getByText(/^its cloud token is paused: its key is not planted until the token is active again/).waitFor();
    await apiJson(`/api/v1/tokens/${free}/status`, { method: "PATCH", body: JSON.stringify({ status: "active" }) });
  });

  await check("retiring an agent counts the breadcrumbs it would leave; the Breadcrumbs page still finds them, orphaned or abandoned, inert", async () => {
    const DOOMED = uniqueHostname("e2e-crumb-doomed");
    const doomed = await enrollAgent(DOOMED);
    agents.push(doomed);
    await setSensors(doomed.agentId, [{ kind: "ssh", enabled: true, config: {} }]);
    await beat(doomed);
    const plantOn = (agent, name) =>
      apiJson(`/api/v1/agents/${agent.agentId}/breadcrumbs`, {
        method: "POST",
        body: JSON.stringify({ kind: "credentials_note", path: `/home/alice/notes/${name}-${RUN}.txt`, target: { agentId: target.agentId, tokenId: targetTokens.ssh } }),
      });
    await plantOn(doomed, "doomed");
    // The hostile agent plants one too: its host name shows on the page, as text.
    await beat(hostile);
    await plantOn(hostile, "hostile");

    // The fleet's bulk retire says so too, and is cancelled here.
    await page.goto(`${CONSOLE}/agents`);
    await row(page, PLANTER).locator("input[type=checkbox]").check();
    await page.getByRole("button", { name: "retire permanently…" }).click();
    const counted = await fetchPaced(`${API}/api/v1/breadcrumbs?agent=${planter.agentId}&state=pending,planted,refused,retiring,retire_refused`, {
      headers: { authorization: `Bearer ${KEY}` },
    });
    const live = counted.headers.get("x-total-count");
    if (!counted.ok || live === null) throw new Error(`the live count answers ${counted.status}`);
    await page
      .getByTestId("retire-agents-warning")
      .getByText(new RegExp(`^${live} breadcrumbs? not yet retired: their files stay on the host`))
      .waitFor();
    await page.getByRole("button", { name: "cancel", exact: true }).click();
    await page.getByRole("button", { name: "clear", exact: true }).click();

    const drawer = await openDrawer(page, DOOMED);
    await drawer.getByRole("button", { name: "retire agent…" }).click();
    await drawer
      .getByTestId("retire-agent-breadcrumbs")
      .getByText(/^1 breadcrumb not yet retired: their files stay on the host and can no longer be removed from the console/)
      .waitFor();
    await drawer.getByRole("button", { name: "retire agent", exact: true }).click();
    await page.getByText("agent retired; 1 breadcrumb file left on its host: see Breadcrumbs").first().waitFor();

    await page.getByRole("link", { name: "Breadcrumbs" }).click();
    await page.getByRole("heading", { name: "Breadcrumbs", level: 1 }).waitFor();
    const state = page.getByLabel("State", { exact: true });
    await state.selectOption("left");
    const rows = page.getByTestId("breadcrumb-row");
    const orphan = rows.filter({ hasText: `doomed-${RUN}` });
    await orphan.getByText("orphaned", { exact: true }).waitFor();
    await orphan.getByText(/stays on the host until it is removed there by hand/).waitFor();
    const planted = orphan.getByTestId("breadcrumb-planter");
    await planted.getByText(DOOMED).waitFor();
    await planted.getByText(doomed.agentId, { exact: true }).waitFor();
    await planted.getByText("(agent removed)").waitFor();
    for (const name of ["Retire", "Abandon…"]) {
      if ((await orphan.getByRole("button", { name, exact: true }).count()) !== 0) throw new Error(`an orphaned row offers ${name}`);
    }
    await rows.filter({ hasText: /Its refused removal was given up/ }).first().getByText(/the file was left on the host \(remove it there by hand/).waitFor();
    await rows.filter({ hasText: /before the agent confirmed it/ }).first().getByText(/the file may still be on the host/).waitFor();
    const states = await rows.evaluateAll((els) => els.map((e) => e.querySelector("[id^=breadcrumb-state-]")?.textContent));
    if (states.some((x) => x !== "orphaned" && x !== "abandoned")) throw new Error(`the filter shows ${states.join(", ")}`);

    await state.selectOption("");
    const hostileRow = rows.filter({ hasText: `hostile-${RUN}` });
    await hostileRow.getByTestId("breadcrumb-planter").getByText("e2e-<img/src=x/onerror=window.__pwned=1>", { exact: false }).waitFor();
    await hostileRow.getByRole("button", { name: "Retire", exact: true }).waitFor();
    await assertInert(page, page.locator("table"));
  });

  await check("an incident whose credential came from a breadcrumb is marked in the list and names it in its detail, confirmed or likely, linked to its row", async () => {
    const username = `e2ec${RUN}`;
    const crumb = await apiJson(`/api/v1/agents/${planter.agentId}/breadcrumbs`, {
      method: "POST",
      body: JSON.stringify({ kind: "credentials_note", path: `/home/alice/notes/attr-${RUN}.txt`, username, target: { agentId: target.agentId, tokenId: targetTokens.ssh } }),
    });
    const { password } = await apiJson(`/api/v1/breadcrumbs/${crumb.id}/reveal`, { method: "POST" });
    const attempt = (pw) => ({ sensor: "ssh", source_ip: "203.0.113.200", event: "credential_attempt", user: username, password: pw, auth: "password" });
    await agentReport(target, targetTokens.ssh, attempt(password));
    await agentReport(target, targetTokens.ssh, attempt(`wrong-${RUN}`));

    // The single view: the incidents themselves, not their groups.
    await page.goto(`${CONSOLE}/incidents?view=incidents&q=${username}`);
    const confirmed = page.getByTestId("breadcrumb-mark").and(page.locator('[data-confidence="confirmed"]'));
    const likely = page.getByTestId("breadcrumb-mark").and(page.locator('[data-confidence="likely"]'));
    await confirmed.getByText("breadcrumb: confirmed").waitFor();
    await likely.getByText("breadcrumb: likely").waitFor();

    await confirmed.click();
    const block = page.getByTestId("incident-breadcrumb");
    await block
      .getByText(`Credential from breadcrumb credentials_note ${crumb.id} planted on ${PLANTER} (${planter.agentId}): the password matched.`)
      .waitFor();
    // The incident's own reveal: a copied value is said to stay on the clipboard once hidden.
    const captured = page.getByTestId("incident-captured");
    await captured.getByRole("button", { name: "Reveal", exact: true }).click();
    // This late in the suite the sign-in may be over 5 minutes old: the reveal then asks for the key.
    await answerStepUp(page, KEY, 5000);
    await captured.getByRole("button", { name: "copy", exact: true }).first().click();
    await captured.getByText("copied", { exact: true }).first().waitFor();
    await captured.getByRole("button", { name: "Hide", exact: true }).click();
    await page.getByText("The copied value is still on your clipboard", { exact: false }).first().waitFor();
    await page.evaluate(() => navigator.clipboard.writeText(""));

    await likely.click();
    await block
      .getByText(
        `The user name of breadcrumb credentials_note ${crumb.id} (planted on ${PLANTER}, ${planter.agentId}) was tried: the password did not match the planted one.`,
      )
      .waitFor();
    if ((await page.evaluate(() => document.body.innerText)).includes(password)) throw new Error("the page shows the breadcrumb's password");
    await block.getByRole("link", { name: "show this breadcrumb" }).click();
    await page.waitForURL(/\/breadcrumbs\?/);
    const marked = page.locator('[data-testid="breadcrumb-row"][data-marked="true"]');
    await marked.getByText(`attr-${RUN}`, { exact: false }).first().waitFor();
  });

  /** A fresh page signed in as `role`, on the planter's drawer. */
  async function drawerAs(role) {
    const k = await createKey(role, `e2e-crumb-${role}-${RUN}`);
    keys.push(k.id);
    const p = await loginPage(browser, k.key);
    watch429(p.context());
    const drawer = await openDrawer(p, PLANTER);
    await drawer.getByTestId("breadcrumb-row").first().waitFor().catch(async (err) => {
      throw new Error(`${err.message}; the drawer reads: ${(await drawer.textContent())?.slice(0, 400)}`);
    });
    const count = async (name) => drawer.getByRole("button", { name, exact: true }).count();
    return { p, plant: await count("plant breadcrumb"), reveal: await count("Reveal"), retire: await count("Retire") };
  }

  // Each role signs in and loads the page: the suite has used much of the
  // one-minute budget every request from 127.0.0.1 shares.
  await waitForRateBudget();

  await check("a viewer sees the breadcrumbs, and no plant, retire or reveal", async () => {
    const v = await drawerAs("viewer");
    try {
      if (v.plant + v.reveal + v.retire !== 0) throw new Error(`plant ${v.plant}, reveal ${v.reveal}, retire ${v.retire}`);
    } finally {
      await v.p.context().close();
    }
  });

  await check("an analyst may reveal but not plant or retire; an operator plants and retires but does not reveal, nor open re-enrollment over breadcrumbs", async () => {
    const a = await drawerAs("analyst");
    try {
      if (a.reveal === 0 || a.plant !== 0 || a.retire !== 0) throw new Error(`analyst: plant ${a.plant}, reveal ${a.reveal}, retire ${a.retire}`);
    } finally {
      await a.p.context().close();
    }
    const o = await drawerAs("operator");
    try {
      if (o.reveal !== 0 || o.plant !== 1 || o.retire === 0) throw new Error(`operator: plant ${o.plant}, reveal ${o.reveal}, retire ${o.retire}`);
      // Opening the re-enrollment window would hand the breadcrumb files to a
      // new key: an operator, who may not reveal credentials, is told why not.
      const drawer = o.p.getByRole("dialog", { name: PLANTER });
      await drawer.getByRole("button", { name: "Allow re-enrollment", exact: true }).click();
      await drawer.getByRole("button", { name: "confirm allow re-enrollment", exact: true }).click();
      await drawer.getByRole("alert").filter({ hasText: /^Not allowed: this agent is delivered \d+ breadcrumb file\(s\)/ }).waitFor();
      if ((await agentRow(planter.agentId)).reenrollUntil !== null) throw new Error("the window opened");
    } finally {
      await o.p.context().close();
    }
  });

  await waitForRateBudget();

  await check("the built console under the deployment CSP: breadcrumbs and a reveal, no violation", async () => {
    const ctx = await signedInContext(browser);
    watch429(ctx);
    csp = await builtConsoleUnderCsp(ctx);
    const p = await ctx.newPage();
    p.setDefaultTimeout(15_000);
    await p.goto(`${csp.origin}/agents`);
    await row(p, PLANTER).click();
    const drawer = p.getByRole("dialog", { name: PLANTER });
    const first = drawer.getByTestId("breadcrumb-row").first();
    await first.waitFor();
    await first.getByRole("button", { name: "Reveal", exact: true }).click();
    await p.getByRole("dialog", { name: "Breadcrumb password" }).locator("code").waitFor();
    await p.waitForTimeout(1000);
    await ctx.close();
    if (csp.violations.length > 0) throw new Error(csp.violations.slice(0, 5).join(" | "));
  });
} finally {
  await browser.close();
  if (csp) csp.stop();
  // The incidents this suite raised (a captured breadcrumb password makes
  // one critical) are acknowledged, so a suite run after it (dashboard-ui)
  // finds no unacknowledged one of ours. Before the agents go: an
  // incident names the agent that reported it.
  await check("teardown acknowledges every incident this suite raised", async () => {
    const ours = new Set(agents.map((a) => a.agentId));
    const mine = (i) => ours.has(i.agentId) || tokens.includes(i.tokenId);
    for (let round = 0; round < 5; round++) {
      const open = (await apiJson("/api/v1/incidents?acknowledged=false&limit=500")).filter(mine);
      if (open.length === 0) return;
      await apiJson("/api/v1/incidents/bulk-ack", { method: "POST", body: JSON.stringify({ ids: open.map((i) => i.id) }) });
    }
    throw new Error("incidents of this suite are still unacknowledged");
  });
  for (const a of agents) await apiJson(`/api/v1/agents/${a.agentId}`, { method: "DELETE" }).catch(() => {});
  for (const id of tokens) await apiJson(`/api/v1/tokens/${id}`, { method: "DELETE" }).catch(() => {});
  for (const id of keys) await apiJson(`/api/v1/auth/keys/${id}`, { method: "DELETE" }).catch(() => {});
}

process.exit(summarize("breadcrumbs checks") > 0 ? 1 : 0);
