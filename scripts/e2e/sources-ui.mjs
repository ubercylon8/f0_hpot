/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * f0_hpot e2e: the Sources page (known networks and suppressions).
 *
 * Drives the real console: a known network added and its label edited; a
 * network typed with host bits set shows the "did you mean" words and is
 * not saved; a suppression made with the 7-day pick is listed active with
 * its scope; a /15 and a start more than 30 days ahead are refused in the
 * words the API itself answers for the same suppression; a viewer sees both
 * tables and no control that writes; the suppression ended is listed
 * ended; the network deleted. Every suppression change raises a system
 * alert: a webhook channel of this suite's own, taking system alerts and no
 * incident, must have been sent one for the create and one for the end
 * (read through its deliveries, and what reached the receiver). The
 * suppression's scope is a tag of this run, so it holds back no other
 * suite's alert; the channel, network and viewer key are removed at the end.
 *
 *   F0_E2E_KEY=f0k_... node scripts/e2e/sources-ui.mjs
 */
import { createServer } from "node:http";
import {
  API,
  CONSOLE,
  KEY,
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
const NET = `192.0.2.${1 + Math.floor(Math.random() * 250)}/32`;
const NET_LABEL_PREFIX = "e2e sources lab";
const LABEL = `${NET_LABEL_PREFIX} ${RUN}`;
const LABEL_EDITED = `${NET_LABEL_PREFIX} edited ${RUN}`;
const SUP_CIDR = "198.51.100.0/24";
const SUP_TAG = `e2e-src-${RUN}`;
const REASON = `e2e weekly scan ${RUN}`;
const DAY = 86_400_000;

async function check(name, fn) {
  try {
    await fn();
    report(name, true);
  } catch (err) {
    report(name, false, err instanceof Error ? err.message : String(err));
    try {
      await page.keyboard.press("Escape");
    } catch {}
    await settle(page);
  }
}

/** A request to the API with the suite key, answering status and body whatever the status. */
async function apiAnswer(path, init = {}) {
  const res = await fetch(`${API}${path}`, {
    ...init,
    headers: { "content-type": "application/json", authorization: `Bearer ${KEY}` },
  });
  return { status: res.status, body: await res.json().catch(() => null) };
}

/** Wait until `locator`'s text is `want`; else throw with what it reads. */
async function textIs(locator, want, ms = 10_000) {
  const deadline = Date.now() + ms;
  for (;;) {
    const got = ((await locator.textContent().catch(() => null)) ?? "").trim();
    if (got === want) return;
    if (Date.now() > deadline) throw new Error(`reads "${got}", not "${want}"`);
    await new Promise((r) => setTimeout(r, 250));
  }
}

/** An instant as a local date-time field's value, to the minute. */
function localInput(ms) {
  const d = new Date(ms);
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

const networkRow = (p) => p.getByTestId("known-network").filter({ hasText: NET });
const suppressionRow = (p) => p.getByTestId("suppression").filter({ hasText: REASON });

/** Opens the New suppression dialog and fills its network, tag and reason. */
async function newSuppressionDialog(cidr) {
  await page.getByTestId("suppressions").getByRole("button", { name: "New suppression", exact: true }).click();
  const d = page.getByRole("dialog", { name: "New suppression" });
  await d.waitFor();
  await d.getByLabel("Network", { exact: true }).fill(cidr);
  await d.getByLabel("Only tokens tagged (any of, optional)", { exact: true }).fill(SUP_TAG);
  await d.getByLabel("Reason", { exact: true }).fill(REASON);
  return d;
}

/** A receiver for the system channel: every request body it was sent. */
function startSink() {
  const bodies = [];
  const srv = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      bodies.push(body);
      res.writeHead(200, { "content-type": "application/json" }).end("{}");
    });
  });
  return new Promise((resolve) => srv.listen(0, "127.0.0.1", () => resolve({ srv, port: srv.address().port, bodies })));
}

// Networks an earlier run of this suite left behind (its own label only).
for (const n of await apiJson("/api/v1/known-networks")) {
  if (n.label.startsWith(NET_LABEL_PREFIX)) await apiJson(`/api/v1/known-networks/${n.id}`, { method: "DELETE" });
}

// The channel the system alerts must reach: system alerts, no incident
// (no token id is "none", and critical only).
const sink = await startSink();
const channel = await apiJson("/api/v1/alert-channels", {
  method: "POST",
  body: JSON.stringify({
    kind: "webhook",
    label: `e2e sources system ${RUN}`,
    filter: { system: true, minSeverity: "critical", tokenIds: ["none"] },
    config: { url: `http://127.0.0.1:${sink.port}/sources-${RUN}` },
  }),
});

const browser = await launchBrowser();
const page = await loginPage(browser);
let suppressionId = null;
let viewer = null;
try {
  await page.goto(`${CONSOLE}/sources`);
  await page.getByTestId("known-networks").getByText("Known networks", { exact: true }).waitFor();

  await check("a known network is added, then its label edited", async () => {
    await page.getByTestId("known-networks").getByRole("button", { name: "Add network", exact: true }).click();
    const add = page.getByRole("dialog", { name: "Add known network" });
    await add.getByLabel("Network", { exact: true }).fill(NET);
    await add.getByLabel("Label", { exact: true }).fill(LABEL);
    await add.getByRole("button", { name: "Add network", exact: true }).click();
    await add.waitFor({ state: "hidden" });
    await networkRow(page).getByText(LABEL, { exact: true }).waitFor();
    await networkRow(page).getByRole("button", { name: "edit", exact: true }).click();
    const edit = page.getByRole("dialog", { name: "Edit known network" });
    if ((await edit.getByLabel("Network", { exact: true }).inputValue()) !== NET) throw new Error("the edit dialog does not hold the network");
    await edit.getByLabel("Label", { exact: true }).fill(LABEL_EDITED);
    await edit.getByRole("button", { name: "Save changes", exact: true }).click();
    await edit.waitFor({ state: "hidden" });
    await networkRow(page).getByText(LABEL_EDITED, { exact: true }).waitFor();
    const stored = (await apiJson("/api/v1/known-networks")).filter((n) => n.cidr === NET);
    if (stored.length !== 1 || stored[0].label !== LABEL_EDITED) throw new Error(`stored: ${JSON.stringify(stored)}`);
  });

  await check("a network typed with host bits set shows the did-you-mean words and cannot be saved", async () => {
    await page.getByTestId("known-networks").getByRole("button", { name: "Add network", exact: true }).click();
    const add = page.getByRole("dialog", { name: "Add known network" });
    await add.getByLabel("Network", { exact: true }).fill("192.0.2.77/24");
    const label = `${NET_LABEL_PREFIX} host bits ${RUN}`;
    await add.getByLabel("Label", { exact: true }).fill(label);
    await textIs(add.getByTestId("network-cidr-issue"), "host bits are set: did you mean 192.0.2.0/24?");
    if (!(await add.getByRole("button", { name: "Add network", exact: true }).isDisabled())) throw new Error("Add network is enabled");
    await page.keyboard.press("Escape");
    await settle(page);
    // This check's own label: another suite's or run's network on 192.0.2.0/24 is not this one.
    if ((await apiJson("/api/v1/known-networks")).some((n) => n.label === label)) throw new Error("the network was saved");
  });

  await check("a suppression made with the 7-day pick is listed active, with its scope", async () => {
    const d = await newSuppressionDialog(SUP_CIDR);
    await d.getByRole("button", { name: "7 days", exact: true }).click();
    await d.getByRole("button", { name: "Create suppression", exact: true }).click();
    await d.waitFor({ state: "hidden" });
    const row = suppressionRow(page);
    await textIs(row.getByTestId("suppression-state"), "active");
    await row.getByText(`tokens tagged ${SUP_TAG}`, { exact: true }).waitFor();
    await row.getByText(SUP_CIDR, { exact: true }).waitFor();
    // Told to a channel (this suite's): the page does not say nobody was.
    if ((await page.getByTestId("nobody-told").count()) !== 0) throw new Error("the page says no channel was told");
    const stored = (await apiJson("/api/v1/suppressions")).filter((s) => s.reason === REASON);
    if (stored.length !== 1) throw new Error(`${stored.length} suppressions stored`);
    const s = stored[0];
    suppressionId = s.id;
    const lasts = Date.parse(s.endsAt) - Date.parse(s.startsAt);
    // The pick counts 7 days from the dialog's now, cut to the minute.
    if (s.state !== "active" || s.cidr !== SUP_CIDR || s.tokenTags.join() !== SUP_TAG || lasts > 7 * DAY || lasts < 7 * DAY - 2 * 60_000) {
      throw new Error(`stored: ${JSON.stringify(s)}`);
    }
  });

  await check("a /15 is refused in the API's words (cidr_too_broad), and nothing is sent", async () => {
    const said = await apiAnswer("/api/v1/suppressions", {
      method: "POST",
      body: JSON.stringify({ cidr: "10.0.0.0/15", endsAt: new Date(Date.now() + DAY).toISOString(), reason: REASON }),
    });
    if (said.status !== 400 || said.body?.error !== "cidr_too_broad") throw new Error(`the API answered ${said.status} ${JSON.stringify(said.body)}`);
    let posted = false;
    const watch = (r) => {
      if (r.method() === "POST" && new URL(r.url()).pathname === "/api/v1/suppressions") posted = true;
    };
    page.on("request", watch);
    try {
      const d = await newSuppressionDialog("10.0.0.0/15");
      await d.getByRole("button", { name: "7 days", exact: true }).click();
      await textIs(d.getByTestId("suppression-problem"), said.body.message);
      const create = d.getByRole("button", { name: "Create suppression", exact: true });
      if (!(await create.isDisabled())) throw new Error("Create suppression is enabled");
      await page.keyboard.press("Escape");
      await settle(page);
    } finally {
      page.off("request", watch);
    }
    if (posted) throw new Error("the console sent the /15");
  });

  await check("a start more than 30 days ahead is refused in the API's words", async () => {
    const start = Date.now() + 31 * DAY;
    const said = await apiAnswer("/api/v1/suppressions", {
      method: "POST",
      body: JSON.stringify({
        cidr: SUP_CIDR,
        tokenTags: [SUP_TAG],
        startsAt: new Date(start).toISOString(),
        endsAt: new Date(start + 7 * DAY).toISOString(),
        reason: REASON,
      }),
    });
    if (said.status !== 400 || said.body?.error !== "start_too_late") throw new Error(`the API answered ${said.status} ${JSON.stringify(said.body)}`);
    const d = await newSuppressionDialog(SUP_CIDR);
    await d.getByLabel("Start", { exact: true }).fill(localInput(start));
    await d.getByRole("button", { name: "7 days", exact: true }).click();
    await textIs(d.getByTestId("suppression-problem"), said.body.message);
    if (!(await d.getByRole("button", { name: "Create suppression", exact: true }).isDisabled())) {
      throw new Error("Create suppression is enabled");
    }
    await page.keyboard.press("Escape");
    await settle(page);
    const stored = (await apiJson("/api/v1/suppressions")).filter((s) => s.reason === REASON);
    if (stored.length !== 1) throw new Error(`${stored.length} suppressions stored`);
  });

  await check("a viewer sees both tables and no control that writes", async () => {
    viewer = await createKey("viewer", `e2e-sources-viewer-${RUN}`);
    const ctx = await signedInContext(browser, viewer.key);
    try {
      const v = await ctx.newPage();
      v.setDefaultTimeout(10_000);
      await v.goto(`${CONSOLE}/sources`);
      await networkRow(v).getByText(LABEL_EDITED, { exact: true }).waitFor();
      await textIs(suppressionRow(v).getByTestId("suppression-state"), "active");
      for (const name of ["Add network", "New suppression", "edit", "delete", "end"]) {
        const n = await v.getByRole("button", { name, exact: true }).count();
        if (n !== 0) throw new Error(`a viewer is offered ${n} "${name}" button(s)`);
      }
    } finally {
      await ctx.close();
    }
  });

  await check("the suppression ended is listed ended, with nothing left to change", async () => {
    const row = suppressionRow(page);
    await row.getByRole("button", { name: "end", exact: true }).click();
    await row.getByRole("button", { name: "end now", exact: true }).click();
    await textIs(row.getByTestId("suppression-state"), "ended");
    if ((await row.getByRole("button").count()) !== 0) throw new Error("an ended suppression still offers a control");
    const s = (await apiJson("/api/v1/suppressions")).find((x) => x.id === suppressionId);
    if (s?.state !== "ended" || !s.endedBy || !s.endedAt) throw new Error(`stored: ${JSON.stringify(s)}`);
  });

  await check("the known network is deleted", async () => {
    const row = networkRow(page);
    await row.getByRole("button", { name: "delete", exact: true }).click();
    await row.getByRole("button", { name: "confirm delete", exact: true }).click();
    await row.waitFor({ state: "detached" });
    if ((await apiJson("/api/v1/known-networks")).some((n) => n.cidr === NET)) throw new Error("the network is still stored");
  });

  await check("each suppression change reached a channel that takes system alerts", async () => {
    if (!suppressionId) throw new Error("no suppression was made");
    const created = `Suppression ${suppressionId} was created by`;
    const ended = `Suppression ${suppressionId} of ${SUP_CIDR} was ended by`;
    const deadline = Date.now() + 30_000;
    let deliveries = [];
    for (;;) {
      deliveries = await apiJson(`/api/v1/alert-channels/${channel.id}/deliveries`);
      const sent = deliveries.filter((d) => d.kind === "system" && d.status === "sent").length;
      const heard = [created, ended].every((m) => sink.bodies.some((b) => b.includes(m)));
      if (sent >= 2 && heard) break;
      if (Date.now() > deadline) {
        throw new Error(`deliveries ${JSON.stringify(deliveries.map((d) => [d.kind, d.severity, d.status]))}; received ${sink.bodies.length}`);
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
    if (deliveries.some((d) => d.kind !== "system")) throw new Error("the channel was sent an incident");
    const severities = new Set(deliveries.map((d) => d.severity));
    if (!severities.has("high")) throw new Error(`severities: ${[...severities].join(", ")}`);
  });
} finally {
  await browser.close();
  sink.srv.close();
  if (suppressionId) await apiJson(`/api/v1/suppressions/${suppressionId}/end`, { method: "POST" }).catch(() => {});
  for (const n of await apiJson("/api/v1/known-networks").catch(() => [])) {
    if (n.label.startsWith(NET_LABEL_PREFIX)) await apiJson(`/api/v1/known-networks/${n.id}`, { method: "DELETE" }).catch(() => {});
  }
  await apiJson(`/api/v1/alert-channels/${channel.id}`, { method: "DELETE" }).catch(() => {});
  if (viewer) await apiJson(`/api/v1/auth/keys/${viewer.id}`, { method: "DELETE" }).catch(() => {});
}

if (summarize("Sources UI checks") > 0) process.exit(1);
