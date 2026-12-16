/**
 * f0_hpot e2e: systematic UI test of the Incidents section.
 *
 * Seeds deterministic incidents via the API, then drives the real console:
 * list rendering, severity/type/ack-state/text filters, expand + raw event,
 * notes (save + preview), single ack, checkbox bulk-ack, select-all
 * bulk-ack, and the source-IP tooltip. Then an agent-reported credential:
 * what it captured, its ATT&CK techniques (linked to MITRE) and which host
 * reported it, revealed by an analyst and gone again once the panel closes
 * (and never in the page's storage), no Reveal for an operator, and
 * attacker text whose invisible characters show as code points. Then the
 * BUILT console under the deployment's Content-Security-Policy (see
 * audit-ui.mjs). These open the single view (`?view=incidents`).
 *
 * Then the groups view (the default): three hits from one address on one
 * token are one group, listing the token's ATT&CK techniques, expanded to
 * its three; ack clears it and the next hit brings it back; a suppressed
 * hit shows its reason and "hide suppressed" removes its group; a known
 * network's label shows beside the source. A reveal refused for a step-up asks for the access key in a
 * dialog (never back to sign-in), and the key typed is kept nowhere. Last,
 * two sessions opened at the start and left past the 5-minute step-up
 * window: a reveal asks for the key and shows the password, and creating an
 * access key on Settings asks for it and creates the key. The suite waits
 * for that window, so it runs at least five minutes.
 *
 *   pnpm --filter @f0/deception-web build      # for the CSP check
 *   F0_E2E_KEY=f0k_... node scripts/e2e/incidents-ui.mjs
 */
import { randomBytes } from "node:crypto";
import {
  CONSOLE,
  KEY,
  agentReport,
  answerStepUp,
  apiJson,
  assignSensor,
  builtConsoleUnderCsp,
  createKey,
  dnsEvent,
  enrollAgent,
  forwardIncident,
  httpEvent,
  launchBrowser,
  loginPage,
  makeReporter,
  requireKey,
  signedInContext,
  uniqueHostname,
  waitForRateBudget,
} from "./lib.mjs";

requireKey();
await waitForRateBudget();
const { report, summarize } = makeReporter();

// Run-unique anchors: repeated runs must not collide with leftover
// incidents from previous runs.
const RUN = Date.now().toString(36);
const MARK = `e2e-marker-${RUN}`;
const ACKED_UA = `e2e-acked-${RUN}`;
const MORE_UA = `e2e-more-${RUN}`;
const IPO = 50 + Math.floor(Math.random() * 150);
const IPA = `203.0.113.${IPO}`;
const IPB = `203.0.113.${IPO + 1}`;
const DELAYED_UA = `e2e-delayed-${RUN}`;
const NOTE = `e2e triage note ${RUN}`;
// The groups view: one token of this run (tagged with a tag of this run, the
// only scope the suppression has), hit from IPG (inside a known network of
// this run) and from IPS (inside a suppression of this run).
const GROUP_UA = `e2e-group-${RUN}`;
const GROUP_TAG = `e2e-grp-${RUN}`;
const IPG_O = 10 + Math.floor(Math.random() * 200);
const IPG = `198.51.100.${IPG_O}`;
const IPS = `198.51.100.${IPG_O + 1}`;
const NET_LABEL = `e2e scanners ${RUN}`;
const SUPPRESS_REASON = `e2e lab scan ${RUN}`;
/** How long a session's key confirmation lasts (the API's step-up window). */
const STEP_UP_WINDOW_MS = 5 * 60_000;
const STALE_KEY_LABEL = `e2e-stale-${RUN}`;
// The agent-reported credential: a host of this run, a user only this run
// sends, and a password made at run time (never a literal).
const REPORTER = uniqueHostname("e2e-reporter");
const CRED_USER = `e2e-cred-${RUN}`;
const PASSWORD = `pw-${randomBytes(9).toString("base64url")}`;
// Attacker-chosen text with characters that must show as code points, the
// boundaries around them (tab, line feed, U+0020, U+007E, U+00A0 stay as
// they are) and a carriage return alone (shown) beside one before a line
// feed (left alone).
const HIDDEN_USER = `e2e-hidden-${RUN}`;
const HIDDEN =
  `${HIDDEN_USER}\u{E0041}x\u00ADy\u2028z\u0001a\u0008b\tc\u000Bd\u001Fe f~\u007Fg\u009Fh\u00A0i` +
  `\u115Fj\u1160k\u3164l\uFFA0m\u2800n\u180Bo\u180Dp\u180Fq\rr\r\ns`;
const SHOWN = [
  "U+E0041", "U+00AD", "U+2028", "U+0001", "U+0008", "U+000B", "U+001F", "U+007F", "U+009F",
  "U+115F", "U+1160", "U+3164", "U+FFA0", "U+2800", "U+180B", "U+180D", "U+180F",
];
const NOT_SHOWN = ["U+0009", "U+000A", "U+0020", "U+007E", "U+00A0"];
// A stubbed incident whose hostile data is as wide as it can be: a captured
// entry name of 10 000 characters, a 255-character reporting hostname and a
// revealed value of 10 000 characters, none with a place to break.
const WIDE_ID = `inc_e2ewide${RUN}`;
const WIDE_USER = `e2e-wide-${RUN}`;
const WIDE_NAME = "Z".repeat(10_000);
const WIDE_HOST = "h".repeat(255);
const WIDE_VALUE = "Y".repeat(10_000);
// A stubbed incident whose GeoIP record holds hidden characters (a GeoIP
// database is data from outside: its city and organisation names too).
const GEO_ID = `inc_e2egeo${RUN}`;
const GEO_TOKEN = `e2egeo${RUN}`;
// The ATT&CK techniques of an ssh sensor's hit (the shared table): id and name, in order.
const SSH_TECHNIQUES = [
  ["T1021.004", "Remote Services: SSH"],
  ["T1110", "Brute Force"],
];
// A web bug's hit: its group lists this.
const WEB_BUG_TECHNIQUE = "T1005";

/** Incident row card containing `text` (rows are the only rounded-lg cards). */
function rowCard(page, text) {
  return page.locator("div.rounded-lg.border", { hasText: text }).first();
}

async function ackButtonCount(page, text) {
  return rowCard(page, text)
    .getByRole("button", { name: "ack", exact: true })
    .count();
}

async function selectOption(page, comboboxIndex, name) {
  await page.getByRole("combobox").nth(comboboxIndex).click();
  await page.getByRole("option", { name, exact: true }).click();
  await page.waitForTimeout(400); // filter refetch
}

/** Back to a clean slate after a failed step so failures don't cascade. */
async function resetFilters(page) {
  const search = page.getByPlaceholder("search raw event (path, UA, DNS name)…");
  if (await search.count()) await search.fill("");
  for (const [i, label] of [
    [0, "all severities"],
    [1, "all types"],
    [2, "all states"],
  ]) {
    try {
      await selectOption(page, i, label);
    } catch {}
  }
}

async function seed() {
  const web = await apiJson("/api/v1/tokens", {
    method: "POST",
    body: JSON.stringify({ type: "web_bug", memo: "e2e incidents webbug" }),
  });
  const dns = await apiJson("/api/v1/tokens", {
    method: "POST",
    body: JSON.stringify({ type: "dns", memo: "e2e incidents dns" }),
  });
  await forwardIncident(web.id, httpEvent(web.id, IPA, MARK));
  await forwardIncident(web.id, httpEvent(web.id, IPB, MARK));
  await forwardIncident(dns.id, dnsEvent(dns.id, "198.51.100.77"));
  const acked = await forwardIncident(web.id, httpEvent(web.id, `203.0.113.${IPO + 2}`, ACKED_UA));
  await apiJson(`/api/v1/incidents/${acked}/ack`, { method: "PATCH" });
  // Happened 10 minutes before the console heard of it (a replayed event).
  const late = httpEvent(web.id, `203.0.113.${IPO + 3}`, DELAYED_UA);
  late.timestamp = new Date(Date.now() - 10 * 60_000).toISOString();
  await forwardIncident(web.id, late);
  return { webId: web.id, dnsId: dns.id, acked };
}

/** An enrolled agent of this run reports one credential attempt and one with hidden characters; answers it and its ssh token. */
async function seedAgentCredential() {
  const agent = await enrollAgent(REPORTER);
  const tokenId = await assignSensor(agent.agentId, "ssh");
  await agentReport(agent, tokenId, {
    sensor: "ssh",
    event: "credential_attempt",
    user: CRED_USER,
    password: PASSWORD,
  });
  await agentReport(agent, tokenId, { sensor: "ssh", event: "credential_attempt", user: HIDDEN, password: "x" });
  return { agent, tokenId };
}

/** A page signed in with `key` on the incidents list, filtered to `q`. */
async function incidentsAs(key, q) {
  const ctx = await signedInContext(browser, key);
  const p = await ctx.newPage();
  p.setDefaultTimeout(10_000);
  await p.goto(`${CONSOLE}/incidents?view=incidents&q=${encodeURIComponent(q)}`);
  await p.waitForSelector("text=Trigger events across tokens and sensors");
  return p;
}

/** Open or close a row by its header (the token id), never by the panel's own controls. */
async function toggleRow(p, text) {
  await rowCard(p, text).locator("span.font-mono").first().click();
}

/** The stubbed wide incident, as the list (and, with `agent`, the detail) reads it. */
function wideIncident(withAgent) {
  const at = new Date().toISOString();
  return {
    id: WIDE_ID,
    tokenId: "e2ewidetoken",
    tokenType: "honeypot",
    severity: "high",
    acknowledged: false,
    notes: null,
    event: {
      kind: "agent",
      sourceIp: "203.0.113.9",
      detail: { sensor: "ssh", event: "credential_attempt", user: WIDE_USER },
      captured: [{ name: WIDE_NAME, length: 12 }],
    },
    seenAt: at,
    receivedAt: at,
    sourceIp: "203.0.113.9",
    geo: null,
    agentId: "agt_e2ewide",
    ...(withAgent ? { agent: { id: "agt_e2ewide", hostname: WIDE_HOST }, alerts: [] } : {}),
  };
}

/**
 * The incident list's answer with `incident` first: a page (`paged=true`,
 * as the single view reads it) or the bare array (as the dashboard does).
 */
function withFirst(body, incident) {
  return Array.isArray(body) ? [incident, ...body] : { ...body, incidents: [incident, ...body.incidents] };
}

/** Serve the wide incident on `p`: in the list, as its detail, and as its reveal. */
async function stubWideIncident(p) {
  await p.route(
    (url) => url.pathname === "/api/v1/incidents",
    async (route) => {
      const res = await route.fetch();
      await route.fulfill({ response: res, json: withFirst(await res.json(), wideIncident(false)) });
    },
  );
  await p.route(
    (url) => url.pathname === `/api/v1/incidents/${WIDE_ID}`,
    (route) => route.fulfill({ json: wideIncident(true) }),
  );
  await p.route(
    (url) => url.pathname === `/api/v1/incidents/${WIDE_ID}/reveal`,
    (route) => route.fulfill({ json: { secrets: { [WIDE_NAME]: WIDE_VALUE } } }),
  );
}

/** Whether the page is wider than its window, and by how much. */
function pageWidth(p) {
  return p.evaluate(() => ({ scroll: document.documentElement.scrollWidth, inner: window.innerWidth }));
}

/** Every value the page keeps where it outlives the panel: storage, the URL, the title. */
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

/** Whether `value` is anywhere the page keeps or shows: storage, the URL, the title, its markup or a field. */
function pageHolds(p, value) {
  return p.evaluate((v) => {
    const all = [document.title, location.href, document.documentElement.outerHTML, document.body.innerText];
    for (const el of document.querySelectorAll("input, textarea")) all.push(el.value);
    for (const store of [localStorage, sessionStorage]) {
      for (let n = 0; n < store.length; n++) {
        const k = store.key(n);
        if (k !== null) all.push(k, store.getItem(k) ?? "");
      }
    }
    return all.some((s) => s.includes(v));
  }, value);
}

/** The group card of the source `ip` (each card names its source once). */
function groupCard(p, ip) {
  return p.getByTestId("incident-group").filter({ hasText: ip });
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

/**
 * The groups view's fixtures: a token tagged GROUP_TAG, a known network
 * naming IPG, a suppression of IPS on GROUP_TAG's tokens (both through the
 * API), three hits from IPG and one from IPS. Answers what to remove after.
 */
/** What seedGroups made, filled in as it goes: the finally block removes each one made, even when a later step failed. */
const seededGroups = { tokenId: null, networkId: null, suppressionId: null };

async function seedGroups() {
  const token = await apiJson("/api/v1/tokens", {
    method: "POST",
    body: JSON.stringify({ type: "web_bug", memo: "e2e incidents groups", tags: [GROUP_TAG] }),
  });
  seededGroups.tokenId = token.id;
  const network = await apiJson("/api/v1/known-networks", {
    method: "POST",
    body: JSON.stringify({ cidr: `${IPG}/32`, label: NET_LABEL }),
  });
  seededGroups.networkId = network.id;
  const { suppression } = await apiJson("/api/v1/suppressions", {
    method: "POST",
    body: JSON.stringify({
      cidr: `${IPS}/32`,
      tokenTags: [GROUP_TAG],
      endsAt: new Date(Date.now() + 86_400_000).toISOString(),
      reason: SUPPRESS_REASON,
    }),
  });
  seededGroups.suppressionId = suppression.id;
  for (let i = 0; i < 3; i++) await forwardIncident(token.id, httpEvent(token.id, IPG, GROUP_UA));
  const suppressedId = await forwardIncident(token.id, httpEvent(token.id, IPS, GROUP_UA));
  return { tokenId: token.id, networkId: network.id, suppressionId: suppression.id, suppressedId };
}

async function check(name, fn) {
  try {
    await fn();
    report(name, true);
  } catch (err) {
    report(name, false, err instanceof Error ? err.message : String(err));
    await resetFilters(page);
  }
}

const { webId, dnsId, acked } = await seed();
const { agent: reporter, tokenId: reporterTokenId } = await seedAgentCredential();
const analyst = await createKey("analyst", `e2e-analyst-${RUN}`);
const operator = await createKey("operator", `e2e-operator-${RUN}`);
const browser = await launchBrowser();
// Two sessions left alone from here to the end, past the step-up window:
// an analyst's (to reveal) and the suite key's, an admin (to create a key).
const staleAnalyst = await signedInContext(browser, analyst.key);
const staleAdmin = await signedInContext(browser);
const staleSince = Date.now();
const page = await loginPage(browser);
let csp = null;
let groups = null;
try {
  await check("email link opens a specific incident outside the list", async () => {
    const p = await page.context().newPage();
    try {
      await p.goto(`${CONSOLE}/incidents?expanded=${acked}&acknowledged=false`);
      const linked = p.getByTestId("linked-incident");
      await linked.getByText("Raw event JSON", { exact: true }).click();
      await linked.locator("pre").filter({ hasText: ACKED_UA }).waitFor();
      await linked.getByRole("button", { name: "Close", exact: true }).click();
      await linked.waitFor({ state: "hidden" });
    } finally {
      await p.close();
    }
  });
  await page.goto(`${CONSOLE}/incidents?view=incidents`);
  await page.waitForSelector("text=Trigger events across tokens and sensors");

  await check("list renders seeded incidents (marker UA, dns id, acked row)", async () => {
    await page.waitForSelector(`text=${MARK}`);
    await page.waitForSelector(`text=${dnsId}`);
    await page.waitForSelector(`text=${ACKED_UA}`);
  });

  await check("severity filter (high shows dns, hides medium web_bug rows)", async () => {
    await selectOption(page, 0, "high");
    await page.waitForSelector(`text=${dnsId}`);
    if ((await page.locator(`text=${MARK}`).count()) !== 0) {
      throw new Error("medium rows still visible under severity=high");
    }
    await selectOption(page, 0, "all severities");
  });

  await check("type filter (Web Bug shows marker rows, hides dns)", async () => {
    await selectOption(page, 1, "Web Bug");
    await page.waitForSelector(`text=${MARK}`);
    if ((await page.locator(`text=${dnsId}`).count()) !== 0) {
      throw new Error("dns row still visible under type=web_bug");
    }
    await selectOption(page, 1, "all types");
  });

  await check("ack-state filter (acknowledged vs unacknowledged)", async () => {
    await selectOption(page, 2, "acknowledged");
    await page.waitForSelector(`text=${ACKED_UA}`);
    if ((await page.locator(`text=${MARK}`).count()) !== 0) {
      throw new Error("unacked rows visible under acknowledged filter");
    }
    await selectOption(page, 2, "unacknowledged");
    await page.waitForSelector(`text=${MARK}`);
    if ((await page.locator(`text=${ACKED_UA}`).count()) !== 0) {
      throw new Error("acked row visible under unacknowledged filter");
    }
    await selectOption(page, 2, "all states");
  });

  await check("free-text search matches raw event and clears", async () => {
    await page.getByPlaceholder("search raw event (path, UA, DNS name)…").fill(MARK);
    await page.waitForTimeout(800); // debounce + refetch
    const rows = await page.locator(`text=${MARK}`).count();
    if (rows < 2) throw new Error(`expected >= 2 marker rows, got ${rows}`);
    if ((await page.locator(`text=${dnsId}`).count()) !== 0) {
      throw new Error("unrelated rows visible during search");
    }
    await page.getByPlaceholder("search raw event (path, UA, DNS name)…").fill("");
    await page.waitForTimeout(800);
    await page.waitForSelector(`text=${dnsId}`);
  });

  await check("expand shows raw event JSON and notes editor", async () => {
    await toggleRow(page, IPA);
    await page.getByRole("heading", { name: "Timeline UTC" }).waitFor();
    await page.getByRole("button", { name: "Same decoy" }).click();
    await page.getByText("Raw event JSON", { exact: true }).click();
    await page.waitForSelector(`pre:has-text("${MARK}")`);
    await page.waitForSelector('textarea[placeholder="triage notes…"]');
  });

  await check("expanded row shows the Alerts block with one entry per delivery", async () => {
    const block = page.getByTestId("incident-alerts");
    await block.getByText("Alerts", { exact: true }).waitFor();
    // the seeded channels each hold a delivery row for this incident, or a
    // throttle suppressed it; either way the block must say which.
    await page.waitForFunction(() => {
      const t = document.querySelector('[data-testid="incident-alerts"]')?.textContent ?? "";
      return /\((webhook|syslog|email)\)/.test(t) || /held back by the throttle|held back by suppression|no alert on record/.test(t);
    });
    const text = await block.innerText();
    if (/Happened/.test(text)) throw new Error(`unexpected delay line: ${text}`);
  });

  await check("a replayed incident shows when it happened and how late it arrived", async () => {
    await toggleRow(page, IPA); // collapse
    await toggleRow(page, DELAYED_UA);
    const block = page.getByTestId("incident-alerts");
    await block.getByText(/Happened .* · received .* \(delayed 1\dm( \d+s)?\)/).waitFor();
    await toggleRow(page, DELAYED_UA); // collapse
    await toggleRow(page, IPA); // reopen for the notes check
  });

  await check("notes save shows toast and collapsed preview", async () => {
    await page.getByPlaceholder("triage notes…").fill(NOTE);
    await page.getByRole("button", { name: "save notes" }).click();
    await page.waitForSelector("text=Notes saved");
    await toggleRow(page, IPA); // collapse
    await page.waitForSelector(`text=📝 ${NOTE}`);
  });

  await check("single ack removes the ack button from that row", async () => {
    await rowCard(page, IPB).getByRole("button", { name: "ack", exact: true }).click();
    await page.waitForTimeout(1000);
    if ((await ackButtonCount(page, IPB)) !== 0) throw new Error("ack button still present");
  });

  await check("checkbox bulk-ack acknowledges the selected row", async () => {
    await rowCard(page, IPA).locator('input[type="checkbox"]').click();
    await page.getByRole("button", { name: /ack \d+ selected/ }).click();
    await page.waitForSelector("text=incident(s) acknowledged");
    await page.waitForTimeout(800);
    if ((await ackButtonCount(page, IPA)) !== 0) throw new Error("row still unacked");
  });

  await check("select-all + bulk ack clears every visible ack button", async () => {
    await page.locator('input[type="checkbox"]').first().click();
    await page.getByRole("button", { name: /ack \d+ selected/ }).click();
    await page.waitForSelector("text=incident(s) acknowledged");
    await page.waitForTimeout(1000);
    const left = await page.getByRole("button", { name: "ack", exact: true }).count();
    if (left !== 0) throw new Error(`${left} ack button(s) remain`);
  });

  await check("source-IP hover shows the geo tooltip", async () => {
    // The acknowledged toasts sit bottom-right, by the source-IP cells: a
    // pointer near the stack makes it expand over the cell, and the tooltip
    // closes. Wait until they have gone (away from the stack, which pauses
    // them while hovered).
    await page.mouse.move(0, 0);
    await page.waitForFunction(() => !document.querySelector("[data-sonner-toast]"), null, { timeout: 20_000 });
    await rowCard(page, IPB).locator("span.font-mono").last().hover();
    await page.waitForSelector('[role="tooltip"]');
  });

  // ---- an agent-reported credential --------------------------------------
  let asAnalyst = null;
  await check("an agent's credential report shows what was captured and the reporting host, linked", async () => {
    asAnalyst = await incidentsAs(analyst.key, CRED_USER);
    const row = rowCard(asAnalyst, CRED_USER);
    await row.waitFor();
    await toggleRow(asAnalyst, CRED_USER);
    await row.getByText(`password captured (${PASSWORD.length} characters)`, { exact: true }).waitFor();
    const host = row.getByRole("link", { name: REPORTER });
    await host.waitFor();
    const href = await host.getAttribute("href");
    if (!href?.startsWith("/agents")) throw new Error(`the host links to ${href}`);
    if ((await row.textContent())?.includes(PASSWORD)) throw new Error("the password is on the page before Reveal");
  });

  await check("an agent's ssh incident shows its ATT&CK techniques, as the API gives them, each linked to MITRE", async () => {
    if (!asAnalyst) throw new Error("no analyst page");
    const row = rowCard(asAnalyst, CRED_USER);
    const chips = row.getByTestId("incident-techniques").getByTestId("technique");
    await chips.first().waitFor();
    const shown = (await chips.allTextContents()).map((s) => s.trim());
    if (shown.join(" ") !== SSH_TECHNIQUES.map(([id]) => id).join(" ")) throw new Error(`the panel lists [${shown.join(" ")}]`);
    const incident = (await apiJson(`/api/v1/incidents?token_id=${reporterTokenId}&limit=50`)).find(
      (i) => i.event?.detail?.user === CRED_USER,
    );
    const fromApi = (incident?.attack?.techniques ?? []).map((t) => [t.id, t.name]);
    if (JSON.stringify(fromApi) !== JSON.stringify(SSH_TECHNIQUES)) throw new Error(`the API lists ${JSON.stringify(fromApi)}`);
    for (const [i, [id, name]] of SSH_TECHNIQUES.entries()) {
      const link = chips.nth(i).getByRole("link", { name: id, exact: true });
      const href = await link.getAttribute("href");
      if (href !== `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`) throw new Error(`${id} links to ${href}`);
      if ((await link.getAttribute("title")) !== name) throw new Error(`${id}'s title is "${await link.getAttribute("title")}"`);
      if (!/\bnoopener\b/.test((await link.getAttribute("rel")) ?? "")) throw new Error(`${id}'s link is not noopener`);
    }
  });

  await check("as an analyst, Reveal shows the password and says the reveal is audited", async () => {
    if (!asAnalyst) throw new Error("no analyst page");
    const row = rowCard(asAnalyst, CRED_USER);
    await row.getByText(/recorded in the audit log/).waitFor();
    await row.getByRole("button", { name: "Reveal", exact: true }).click();
    await row.getByText(PASSWORD, { exact: true }).waitFor();
    await row.getByRole("button", { name: "Hide", exact: true }).waitFor();
  });

  await check("copy is announced through a live region that was there, empty, before it", async () => {
    if (!asAnalyst) throw new Error("no analyst page");
    const row = rowCard(asAnalyst, CRED_USER);
    const status = row.getByRole("status");
    if ((await status.getAttribute("aria-live")) !== "polite") throw new Error("no polite live region");
    if (((await status.textContent()) ?? "") !== "") throw new Error("the live region is not empty before copy");
    await row.getByRole("button", { name: "copy", exact: true }).click();
    // "copied" with clipboard access, the selection fallback without it.
    await status.filter({ hasText: /^(copied|selected: .*)$/ }).waitFor();
  });

  await check("closing and reopening the panel hides the password again", async () => {
    if (!asAnalyst) throw new Error("no analyst page");
    const row = rowCard(asAnalyst, CRED_USER);
    await toggleRow(asAnalyst, CRED_USER);
    await row.getByText(PASSWORD).waitFor({ state: "detached" });
    await toggleRow(asAnalyst, CRED_USER);
    await row.getByRole("button", { name: "Reveal", exact: true }).waitFor();
    if ((await asAnalyst.getByText(PASSWORD).count()) !== 0) throw new Error("the password is back without Reveal");
  });

  await check("no storage value, the URL or the title holds the revealed password", async () => {
    if (!asAnalyst) throw new Error("no analyst page");
    const row = rowCard(asAnalyst, CRED_USER);
    await row.getByRole("button", { name: "Reveal", exact: true }).click();
    await row.getByText(PASSWORD, { exact: true }).waitFor();
    const kept = await keptValues(asAnalyst);
    if (kept.some((v) => v.includes(PASSWORD))) throw new Error("the password was kept outside the panel");
    // Another incident opened: the value goes with the panel it was in.
    await asAnalyst.getByPlaceholder("search raw event (path, UA, DNS name)…").fill(RUN);
    await rowCard(asAnalyst, HIDDEN_USER).waitFor();
    await toggleRow(asAnalyst, HIDDEN_USER);
    await asAnalyst.getByText(PASSWORD).waitFor({ state: "detached" });
  });

  await check("as an operator the credential is described but there is no Reveal", async () => {
    const p = await incidentsAs(operator.key, CRED_USER);
    try {
      const row = rowCard(p, CRED_USER);
      await row.waitFor();
      await toggleRow(p, CRED_USER);
      await row.getByText(`password captured (${PASSWORD.length} characters)`, { exact: true }).waitFor();
      const n = await row.getByRole("button", { name: "Reveal" }).count();
      if (n !== 0) throw new Error(`${n} Reveal button(s) for an operator`);
    } finally {
      await p.context().close();
    }
  });

  await check("controls, fillers, selectors, tags and a lone carriage return in attacker text show as code points", async () => {
    if (!asAnalyst) throw new Error("no analyst page");
    // The summary line only (the open panel's raw JSON escapes some of them its own way).
    const label = (await rowCard(asAnalyst, HIDDEN_USER).locator("div.truncate.text-sm").first().textContent()) ?? "";
    const missing = SHOWN.filter((cp) => !label.includes(cp));
    if (missing.length > 0) throw new Error(`${missing.join(", ")} not shown in "${label.slice(0, 300)}"`);
    const extra = NOT_SHOWN.filter((cp) => label.includes(cp));
    if (extra.length > 0) throw new Error(`${extra.join(", ")} shown, but should stay as text`);
    const crs = label.split("U+000D").length - 1;
    if (crs !== 1) throw new Error(`${crs} carriage returns shown: only the one without a line feed should be`);
    if (/[\u{E0041}\u00AD\u2028\u0001\u0008\u000B\u001F\u007F\u009F\u115F\u1160\u3164\uFFA0\u2800\u180B\u180D\u180F]/u.test(label)) {
      throw new Error("a hidden character is on the page as itself");
    }
  });

  await check("a 10 000-character captured name, a 255-character host and a 10 000-character value cannot widen the page", async () => {
    const ctx = await signedInContext(browser, analyst.key);
    try {
      const p = await ctx.newPage();
      p.setDefaultTimeout(10_000);
      await stubWideIncident(p);
      await p.goto(`${CONSOLE}/incidents?view=incidents&q=${encodeURIComponent(WIDE_USER)}`);
      const row = rowCard(p, WIDE_USER);
      await row.waitFor();
      await toggleRow(p, WIDE_USER);
      await row.getByTestId("incident-reporter").getByRole("link").waitFor();
      let w = await pageWidth(p);
      if (w.scroll > w.inner) throw new Error(`open panel: the page is ${w.scroll}px wide in a ${w.inner}px window`);
      await row.getByRole("button", { name: "Reveal", exact: true }).click();
      await row.getByRole("button", { name: "Hide", exact: true }).waitFor();
      w = await pageWidth(p);
      if (w.scroll > w.inner) throw new Error(`revealed: the page is ${w.scroll}px wide in a ${w.inner}px window`);
    } finally {
      await ctx.close();
    }
  });
  if (asAnalyst) await asAnalyst.context().close();

  await check("GeoIP text in the source tooltip shows hidden characters as code points", async () => {
    const ctx = await signedInContext(browser, analyst.key);
    try {
      const p = await ctx.newPage();
      p.setDefaultTimeout(10_000);
      const at = new Date().toISOString();
      const incident = {
        id: GEO_ID,
        tokenId: GEO_TOKEN,
        tokenType: "web_bug",
        severity: "medium",
        acknowledged: false,
        notes: null,
        event: { kind: "http", sourceIp: "203.0.113.10", http: { method: "GET", host: "example.com", path: "/" } },
        seenAt: at,
        receivedAt: at,
        sourceIp: "203.0.113.10",
        geo: { country: "XX", countryName: "Exampleland", city: "\u202Eytic", asn: 64500, org: "Org\u200BName" },
      };
      await p.route(
        (url) => url.pathname === "/api/v1/incidents",
        async (route) => {
          const res = await route.fetch();
          await route.fulfill({ response: res, json: withFirst(await res.json(), incident) });
        },
      );
      await p.goto(`${CONSOLE}/incidents?view=incidents&q=${encodeURIComponent(GEO_TOKEN)}`);
      const row = rowCard(p, GEO_TOKEN);
      await row.waitFor();
      await row.locator("span.inline-block.font-mono").first().hover();
      const tip = p.locator('[role="tooltip"]').first();
      await tip.waitFor();
      const text = (await tip.textContent()) ?? "";
      for (const cp of ["U+202E", "U+200B"]) {
        if (!text.includes(cp)) throw new Error(`${cp} not shown in the tooltip "${text}"`);
      }
      if (/[\u202E\u200B]/.test(text)) throw new Error("a hidden character is in the tooltip as itself");
      if (!text.includes("AS64500")) throw new Error(`the tooltip reads "${text}"`);
    } finally {
      await ctx.close();
    }
  });

  await check("the built console under the deployment CSP: Incidents and a revealed credential, no violation", async () => {
    const ctx = await signedInContext(browser, analyst.key);
    csp = await builtConsoleUnderCsp(ctx);
    const p = await ctx.newPage();
    p.setDefaultTimeout(15_000);
    await p.goto(`${csp.origin}/incidents?view=incidents&q=${encodeURIComponent(CRED_USER)}`);
    const row = rowCard(p, CRED_USER);
    await row.waitFor();
    await toggleRow(p, CRED_USER);
    await row.getByRole("button", { name: "Reveal", exact: true }).click();
    await row.getByText(PASSWORD, { exact: true }).waitFor();
    await p.waitForTimeout(1000);
    if (csp.violations.length > 0) throw new Error(csp.violations.slice(0, 5).join(" | "));
  });
  if (csp) {
    csp.stop();
    csp = null;
  }

  await check("load more reads the list's next page by its cursor: past the first 100, every incident is reached", async () => {
    const more = await apiJson("/api/v1/tokens", { method: "POST", body: JSON.stringify({ type: "web_bug", memo: `e2e-more-${RUN}` }) });
    const n = 105;
    for (let i = 0; i < n; i++) await forwardIncident(more.id, httpEvent(more.id, `198.51.100.${(i % 200) + 1}`, MORE_UA));
    // Its own query: a filter's every match, newest first, 100 at a time.
    await page.goto(`${CONSOLE}/incidents?view=incidents&q=${encodeURIComponent(MORE_UA)}`);
    // One a row: the token id, shown alone in its row's header.
    const rows = page.getByText(more.id, { exact: true });
    await page.getByText("showing the 100 most recent").waitFor();
    if ((await rows.count()) !== 100) throw new Error(`the first page shows ${await rows.count()} rows`);
    const answered = page.waitForResponse((res) => res.url().includes("/api/v1/incidents?") && res.url().includes("cursor="));
    await page.getByRole("button", { name: "load more", exact: true }).click();
    if ((await answered).status() !== 200) throw new Error("the next page was not answered 200");
    await page.getByText("showing the 100 most recent").waitFor({ state: "detached" });
    await page.getByRole("button", { name: "load more", exact: true }).waitFor({ state: "detached" });
    if ((await rows.count()) !== n) throw new Error(`after load more ${await rows.count()} rows, not ${n}`);
  });

  // ---- the groups view (the default) --------------------------------------
  // Seeded only now: the single view's select-all ack above would have
  // acknowledged these hits too.
  groups = await seedGroups();

  await check("three hits from one address on one token show as one group of 3 hits", async () => {
    await page.goto(`${CONSOLE}/incidents?q=${encodeURIComponent(GROUP_UA)}`);
    const card = groupCard(page, IPG);
    await card.waitFor();
    await textIs(card.getByTestId("group-counts"), "3 hits, 3 unacknowledged");
    const n = await page.getByTestId("incident-group").count();
    if (n !== 2) throw new Error(`${n} groups for this run's token: one per source was expected (${IPG}, ${IPS})`);
  });

  await check("a group lists its token's ATT&CK techniques, as the API gives them", async () => {
    const card = groupCard(page, IPG);
    const chips = card.getByTestId("group-techniques").getByTestId("technique");
    await chips.first().waitFor();
    const shown = (await chips.allTextContents()).map((s) => s.trim());
    if (shown.join(" ") !== WEB_BUG_TECHNIQUE) throw new Error(`the group lists [${shown.join(" ")}]`);
    const { groups: listed } = await apiJson(`/api/v1/incident-groups?token_id=${groups.tokenId}`);
    const ids = listed.map((g) => (g.attack?.techniques ?? []).map((t) => t.id).join(" "));
    if (ids.length === 0 || ids.some((s) => s !== WEB_BUG_TECHNIQUE)) throw new Error(`the API's groups list [${ids.join(" | ")}]`);
  });

  await check("expanding the group lists its three incidents", async () => {
    const card = groupCard(page, IPG);
    await card.getByTestId("group-summary").click();
    const rows = card.getByTestId("group-incident");
    await rows.nth(2).waitFor();
    const n = await rows.count();
    if (n !== 3) throw new Error(`${n} incidents listed`);
    for (const text of await rows.allTextContents()) {
      if (!text.includes(IPG)) throw new Error(`a listed incident is not from ${IPG}: ${text}`);
    }
    await card.getByTestId("group-summary").click();
    await card.getByTestId("group-incidents").waitFor({ state: "detached" });
  });

  await check("assign and resolve a group without acknowledging its hits", async () => {
    const card = groupCard(page, IPG);
    await card.getByRole("button", { name: "Expand investigation" }).click();
    await card.getByLabel("Assigned to").fill("Network team");
    await card.getByLabel("Investigation status").selectOption("resolved");
    const save = card.getByRole("button", { name: "Save investigation" });
    if (await save.isEnabled()) throw new Error("allowed resolution without a reason");
    await card.getByLabel("Resolution reason").selectOption("test");
    await card.getByLabel("Analyst notes").fill("Approved maintenance");
    await save.click();
    await card.getByText("Network team", { exact: true }).waitFor();
    await card.getByRole("button", { name: "Collapse investigation" }).click();
    await card.getByText("Authorized test", { exact: true }).waitFor();
    await textIs(card.getByTestId("group-counts"), "3 hits, 3 unacknowledged");
  });

  await check("ack on the group clears its count; one more hit makes it 1 unacknowledged again", async () => {
    const card = groupCard(page, IPG);
    await card.getByRole("button", { name: "ack", exact: true }).click();
    await page.getByText("3 incident(s) acknowledged").first().waitFor();
    await textIs(card.getByTestId("group-counts"), "3 hits, 0 unacknowledged");
    await card.getByRole("button", { name: "ack", exact: true }).waitFor({ state: "detached" });
    await forwardIncident(groups.tokenId, httpEvent(groups.tokenId, IPG, GROUP_UA));
    await page.reload();
    await textIs(groupCard(page, IPG).getByTestId("group-counts"), "4 hits, 1 unacknowledged");
    await card.getByText("Investigating", { exact: true }).waitFor();
    await card.getByText("Network team", { exact: true }).waitFor();
    await card.getByText(/Approved maintenance/).waitFor();
    await groupCard(page, IPG).getByRole("button", { name: "ack", exact: true }).waitFor();
  });

  await check("a suppressed hit shows its reason, and hide suppressed removes its group", async () => {
    const card = groupCard(page, IPS);
    await textIs(card.getByTestId("suppressed-badge"), `suppressed: ${SUPPRESS_REASON}`);
    await textIs(card.getByTestId("group-counts"), "1 hit, 1 unacknowledged, 1 suppressed");
    await page.getByRole("switch", { name: "hide suppressed" }).click();
    await page.waitForURL(/[?&]suppressed=exclude/);
    await card.waitFor({ state: "detached" });
    // The group with hits that were not suppressed stays.
    await groupCard(page, IPG).waitFor();
    await page.getByRole("switch", { name: "hide suppressed" }).click();
    await groupCard(page, IPS).waitFor();
  });

  await check("a known network's label shows beside the source it contains", async () => {
    await textIs(groupCard(page, IPG).getByTestId("source-label"), `${NET_LABEL} (${IPG}/32)`);
    const others = await groupCard(page, IPS).getByTestId("source-label").count();
    if (others !== 0) throw new Error(`${IPS}, outside the network, is labelled`);
  });

  // ---- step-up -------------------------------------------------------------
  await check("a reveal refused for a step-up asks for the key in a dialog, not the sign-in, and keeps the key nowhere", async () => {
    const p = await incidentsAs(analyst.key, CRED_USER);
    try {
      const revealPath = (url) => /^\/api\/v1\/incidents\/[^/]+\/reveal$/.test(url.pathname);
      let refused = 0;
      await p.route(revealPath, async (route) => {
        if (refused > 0) return route.fallback();
        refused++;
        await route.fulfill({ status: 401, json: { error: "step_up_required", message: "confirm your access key first" } });
      });
      const stepUps = [];
      p.on("request", (r) => {
        if (new URL(r.url()).pathname === "/api/v1/auth/step-up") stepUps.push(r.method());
      });
      const row = rowCard(p, CRED_USER);
      await row.waitFor();
      await toggleRow(p, CRED_USER);
      await row.getByRole("button", { name: "Reveal", exact: true }).click();
      const dialog = p.getByTestId("step-up-dialog");
      await dialog.getByText("Confirm your access key", { exact: true }).waitFor();
      // Still the signed-in console behind it, not the sign-in screen (the
      // modal hides the page from the accessibility tree: hidden included).
      await p.getByRole("button", { name: "Sign out", includeHidden: true }).waitFor({ state: "attached" });
      if ((await p.getByRole("button", { name: "sign in", includeHidden: true }).count()) !== 0) {
        throw new Error("the sign-in form is shown");
      }
      await rowCard(p, CRED_USER).waitFor({ state: "attached" });
      const field = dialog.getByLabel("access key", { exact: true });
      if ((await field.getAttribute("type")) !== "password") throw new Error("the key field is not a password input");
      await field.fill(analyst.key);
      const confirmed = p.waitForResponse(
        (r) => new URL(r.url()).pathname === "/api/v1/auth/step-up" && r.request().method() === "POST",
      );
      await dialog.getByRole("button", { name: "Confirm", exact: true }).click();
      const res = await confirmed;
      if (res.status() !== 204) throw new Error(`the step-up was answered ${res.status()}`);
      await row.getByText(PASSWORD, { exact: true }).waitFor();
      await dialog.waitFor({ state: "hidden" });
      if (refused !== 1) throw new Error(`${refused} reveals refused`);
      if (stepUps.join() !== "POST") throw new Error(`step-up requests: ${stepUps.join(", ")}`);
      if (await pageHolds(p, analyst.key)) throw new Error("the key typed is still in the page, a field, the address or storage");
    } finally {
      await p.context().close();
    }
  });

  // ---- sessions past the step-up window ----------------------------------
  const wait = staleSince + STEP_UP_WINDOW_MS + 5_000 - Date.now();
  if (wait > 0) {
    console.log(`  waiting ${Math.ceil(wait / 1000)} s: the two sessions opened at the start must pass the 5-minute step-up window`);
    await new Promise((r) => setTimeout(r, wait));
  }

  await check("a session signed in over 5 minutes ago is asked for its key before a reveal, then shows the password", async () => {
    const p = await staleAnalyst.newPage();
    p.setDefaultTimeout(10_000);
    const reveals = [];
    p.on("response", (r) => {
      if (/^\/api\/v1\/incidents\/[^/]+\/reveal$/.test(new URL(r.url()).pathname)) reveals.push(r.status());
    });
    await p.goto(`${CONSOLE}/incidents?view=incidents&q=${encodeURIComponent(CRED_USER)}`);
    const row = rowCard(p, CRED_USER);
    await row.waitFor();
    await toggleRow(p, CRED_USER);
    await row.getByRole("button", { name: "Reveal", exact: true }).click();
    if (!(await answerStepUp(p, analyst.key, 10_000))) throw new Error("no step-up dialog was shown");
    await row.getByText(PASSWORD, { exact: true }).waitFor();
    if (reveals.join() !== "401,200") throw new Error(`the reveal was answered ${reveals.join(", ")}`);
    if (await pageHolds(p, analyst.key)) throw new Error("the key typed is still in the page, a field, the address or storage");
  });

  await check("creating an access key from a session signed in over 5 minutes ago asks for the key, then creates it", async () => {
    const p = await staleAdmin.newPage();
    p.setDefaultTimeout(10_000);
    const mints = [];
    p.on("response", (r) => {
      if (new URL(r.url()).pathname === "/api/v1/auth/keys" && r.request().method() === "POST") mints.push(r.status());
    });
    await p.goto(`${CONSOLE}/settings`);
    await p.getByRole("button", { name: "create key", exact: true }).click();
    const create = p.getByRole("dialog", { name: "New access key" });
    await create.getByLabel("Label").fill(STALE_KEY_LABEL);
    await create.getByRole("combobox", { name: "Role" }).click();
    await p.getByRole("option", { name: "viewer", exact: true }).click();
    await create.getByRole("button", { name: "Create", exact: true }).click();
    if (!(await answerStepUp(p, KEY, 10_000))) throw new Error("no step-up dialog was shown");
    const shown = p.getByRole("dialog", { name: "Copy your new access key" });
    await shown.getByText("never be shown again").waitFor();
    const made = await shown.getByLabel("new access key", { exact: true }).inputValue();
    if (!made.startsWith("f0k_")) throw new Error("no key in the show-once dialog");
    if (mints.join() !== "401,201") throw new Error(`the key creation was answered ${mints.join(", ")}`);
    const listed = (await apiJson("/api/v1/auth/keys")).filter((k) => k.label === STALE_KEY_LABEL);
    if (listed.length !== 1 || listed[0].role !== "viewer") throw new Error(`keys listed: ${JSON.stringify(listed)}`);
    if (await pageHolds(p, KEY)) throw new Error("the key typed for the step-up is still in the page, a field, the address or storage");
  });
} finally {
  await browser.close();
  if (csp) csp.stop();
  const staleKeys = await apiJson("/api/v1/auth/keys").catch(() => []);
  for (const k of [analyst, operator, ...staleKeys.filter((x) => x.label === STALE_KEY_LABEL)]) {
    await apiJson(`/api/v1/auth/keys/${k.id}`, { method: "DELETE" }).catch(() => {});
  }
  await apiJson(`/api/v1/agents/${reporter.agentId}`, { method: "DELETE" }).catch(() => {});
  if (seededGroups.suppressionId) {
    await apiJson(`/api/v1/suppressions/${seededGroups.suppressionId}/end`, { method: "POST" }).catch(() => {});
  }
  if (seededGroups.networkId) {
    await apiJson(`/api/v1/known-networks/${seededGroups.networkId}`, { method: "DELETE" }).catch(() => {});
  }
  // The groups' token and its incidents, so a later suite starts without them.
  if (seededGroups.tokenId) {
    await apiJson(`/api/v1/tokens/${seededGroups.tokenId}?hard=true`, { method: "DELETE" }).catch(() => {});
  }
}

if (summarize("incident UI checks") > 0) process.exit(1);
