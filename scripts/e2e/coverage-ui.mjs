/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * f0_hpot e2e: the Coverage page, against fake agents driven over HTTP
 * (lib.mjs). A known network of this run holds the loopback address every
 * agent of the suites beats from; then an agent of this run is given an ssh
 * sensor and another none, and both beat. The page must show:
 *   - T1021.004 (SSH) covered, on one more host than before: the ssh agent's;
 *   - the agent with no sensor among the hosts without a decoy and the
 *     agents with no enabled sensor;
 *   - the known network's agent count, up by the two agents, and its agents
 *     with a decoy, up by the one;
 *   - a token of this run due for review, linked to its own drawer, and the
 *     list's link to the Tokens page filtered to review=due;
 *   - the agent's host name, chosen as an attacker would (right-to-left
 *     letters, a Hangul filler and a Braille blank, which the API takes), as
 *     inert text: in its own bidirectional isolate, each invisible character
 *     shown as its code point. A host name with a right-to-left override the
 *     API refuses at enrollment, so none can reach the page.
 * A viewer key sees the same page. Then the ssh agent reports its sensor
 * failed: the technique and the host lose that decoy until it runs again.
 *
 * The coverage view counts the whole estate, and the other suites leave
 * agents and sensors behind: every count is checked as the change this
 * suite made, read from the API before and after, and the page must show
 * the API's own number. The network, the review token and the viewer key
 * are removed at the end; the agents stay, like every suite's.
 *
 * Needs the demo stack running and seeded (AGENTS.md) and F0_E2E_KEY.
 *
 *   F0_E2E_KEY=f0k_... node scripts/e2e/coverage-ui.mjs
 */
import {
  API,
  CONSOLE,
  agentBeat,
  agentHeartbeat,
  apiJson,
  assignSensor,
  createKey,
  enrollAgent,
  fetchPaced,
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

const RUN = Date.now().toString(36);
const NET = "127.0.0.0/8";
const NET_LABEL_PREFIX = "e2e coverage loopback";
const NET_LABEL = `${NET_LABEL_PREFIX} ${RUN}`;
const REVIEW_MEMO = `e2e coverage review ${RUN}`;
// Long past: the review list is oldest first, so this token is near its top.
const REVIEW_AT = "2001-01-01T00:00:00.000Z";
const SSH_TECHNIQUE = "T1021.004";
// What an attacker could name a host: right-to-left letters (Hebrew) that
// reorder the digits after them, then a Hangul filler (U+3164) and a Braille
// blank (U+2800), which show as nothing. The API takes all three in a
// hostname. Each is written by its escape, so this source hides nothing.
const RTL_LETTERS = "\u05D2\u05D9\u05D1\u05D5\u05D9";
const HOSTILE_BASE = `a-e2e-cov-${RUN}-${RTL_LETTERS}-1.2\u3164\u2800`;
const HIDDEN = ["U+3164", "U+2800"];

async function check(name, fn) {
  try {
    await fn();
    report(name, true);
  } catch (err) {
    report(name, false, err instanceof Error ? err.message : String(err));
  }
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

const coverage = () => apiJson("/api/v1/coverage");
const techniqueOf = (c, id) => {
  const t = c.techniques.find((x) => x.id === id);
  if (!t) throw new Error(`${id} is not in the coverage answer`);
  return t;
};
const networkOf = (c, id) => {
  const n = c.networks.find((x) => x.id === id);
  if (!n) throw new Error(`network ${id} is not in the coverage answer`);
  return n;
};

/** Opens every clamped list in `card` (its "N more" buttons), so a row past the first ten is shown. */
async function openLists(card) {
  const more = card.getByTestId("coverage-more").getByRole("button", { name: /^\d+ more$/ });
  // Each click turns its button into "show fewer": at most one per list in the card.
  for (let i = 0; i < 4 && (await more.count()) > 0; i++) await more.first().click();
}

/** The Coverage page on `p`, loaded. */
async function coverageAt(p) {
  await p.goto(`${CONSOLE}/coverage`);
  await p.getByRole("heading", { name: "Coverage", exact: true }).waitFor();
  await p.getByTestId("coverage-techniques").waitFor();
}

const techniqueRow = (p, id) =>
  p.getByTestId("coverage-technique").filter({ has: p.getByRole("link", { name: id, exact: true }) });
const networkRow = (p) => p.getByTestId("coverage-network").filter({ hasText: NET });
const hostileRow = (p) => p.getByTestId("coverage-host").filter({ hasText: `a-e2e-cov-${RUN}` });

// Networks an earlier run of this suite left behind (its own label only).
for (const n of await apiJson("/api/v1/known-networks")) {
  if (n.label.startsWith(NET_LABEL_PREFIX)) await apiJson(`/api/v1/known-networks/${n.id}`, { method: "DELETE" });
}

let network = null;
let reviewToken = null;
let viewer = null;
let browser = null;
try {
  network = await apiJson("/api/v1/known-networks", {
    method: "POST",
    body: JSON.stringify({ cidr: NET, label: NET_LABEL }),
  });
  reviewToken = await apiJson("/api/v1/tokens", {
    method: "POST",
    body: JSON.stringify({ type: "web_bug", memo: REVIEW_MEMO, reviewAt: REVIEW_AT }),
  });

  // The estate before this suite's agents.
  const before = await coverage();

  // An agent with an ssh sensor (its token provisioned by the API), and one with none.
  const sshHost = uniqueHostname(`a-e2e-cov-ssh-${RUN}`);
  const withSensor = await enrollAgent(sshHost);
  const hostile = await enrollAgent(uniqueHostname(HOSTILE_BASE));
  for (const a of [withSensor, hostile]) {
    if (a.approval !== "approved") throw new Error(`an agent of this suite enrolled ${a.approval}, not approved`);
  }
  if (!(await assignSensor(withSensor.agentId, "ssh"))) throw new Error("the ssh sensor was saved without a token");
  // A heartbeat records the address each beats from: inside NET.
  const firstBeat = await agentBeat(withSensor);
  await agentBeat(hostile);
  const hostileName = (await apiJson(`/api/v1/agents/${hostile.agentId}`)).hostname;

  const after = await coverage();
  // The hosts without a decoy are a list capped at 200, by host name. This suite's names sort
  // before every other suite's ("a-…"), so only many earlier runs of it on one database can push
  // this run's host out; then the page cannot show it either, and its row checks are skipped.
  const hostileListed = after.hosts.without.some((h) => h.agentId === hostile.agentId);
  const withoutCapped = after.hosts.without.length < after.hosts.withoutTotal;

  browser = await launchBrowser();
  const page = await loginPage(browser);
  await coverageAt(page);

  await check(`an agent with an ssh sensor makes ${SSH_TECHNIQUE} covered, on one more host: its own`, async () => {
    const was = techniqueOf(before, SSH_TECHNIQUE);
    const now = techniqueOf(after, SSH_TECHNIQUE);
    if (now.hosts !== was.hosts + 1 || now.sensors !== was.sensors + 1) {
      throw new Error(`hosts ${was.hosts} → ${now.hosts}, sensors ${was.sensors} → ${now.sensors}: one more of each was expected`);
    }
    // The sample is the first 20 by host name. This suite's names sort before every other
    // suite's ("a-…"), so only many earlier runs of it on one database can push this one out.
    const sampled = now.hostSample.some((h) => h.agentId === withSensor.agentId);
    if (!sampled && now.hostSample.length === now.hosts) throw new Error("the ssh agent is not in the host sample");
    const row = techniqueRow(page, SSH_TECHNIQUE);
    await row.waitFor();
    if ((await row.getAttribute("data-covered")) !== "true") throw new Error("the row is not marked covered");
    if ((await row.getByTestId("uncovered").count()) !== 0) throw new Error("the row says no decoy");
    const hostsCell = row.locator("td").nth(5);
    await textIs(hostsCell.locator("span.tabular-nums").first(), String(now.hosts));
    if (was.hosts === 0) {
      // A clean estate: exactly 1 host, named and linked to its agent.
      await textIs(hostsCell.locator("span.tabular-nums").first(), "1");
      const link = hostsCell.getByRole("link", { name: sshHost, exact: true });
      const href = await link.getAttribute("href");
      if (href !== `/agents?agent=${encodeURIComponent(withSensor.agentId)}`) throw new Error(`the host links to ${href}`);
    }
    const title = (await hostsCell.locator("[title]").first().getAttribute("title")) ?? "";
    if (sampled && !title.split("\n").includes(sshHost)) throw new Error(`the hosts' title does not name ${sshHost}: "${title.slice(0, 200)}"`);
    const mitre = row.getByRole("link", { name: SSH_TECHNIQUE, exact: true });
    if ((await mitre.getAttribute("href")) !== "https://attack.mitre.org/techniques/T1021/004/") {
      throw new Error(`the technique links to ${await mitre.getAttribute("href")}`);
    }
    if (!/\bnoopener\b/.test((await mitre.getAttribute("rel")) ?? "")) throw new Error("the MITRE link is not noopener");
  });

  await check("a host with no sensor is listed among the hosts without a decoy and the agents with no enabled sensor", async () => {
    if (!hostileListed && !withoutCapped) throw new Error("the API does not list it without a decoy");
    if (after.hosts.without.some((h) => h.agentId === withSensor.agentId)) throw new Error("the API lists the ssh agent without a decoy");
    if (after.hosts.total !== before.hosts.total + 2 || after.hosts.withDecoy !== before.hosts.withDecoy + 1) {
      throw new Error(
        `hosts ${before.hosts.withDecoy}/${before.hosts.total} → ${after.hosts.withDecoy}/${after.hosts.total}: ` +
          "two more hosts, one more with a decoy, were expected",
      );
    }
    const card = page.getByTestId("coverage-hosts");
    await openLists(card);
    if (hostileListed) {
      const row = hostileRow(page);
      await row.waitFor();
      const href = await row.getByRole("link").getAttribute("href");
      if (href !== `/agents?agent=${encodeURIComponent(hostile.agentId)}`) throw new Error(`the host links to ${href}`);
      // Seen a moment ago: not stale.
      if ((await row.getAttribute("data-stale")) !== "false" || (await row.getByTestId("coverage-host-stale").count()) !== 0) {
        throw new Error("a host that just beat is marked stale");
      }
    }
    if ((await page.getByTestId("coverage-host").filter({ hasText: sshHost }).count()) !== 0) {
      throw new Error("the ssh agent is listed without a decoy");
    }
    await card.getByTestId("coverage-no-sensor-agent").filter({ hasText: `a-e2e-cov-${RUN}` }).waitFor();
    if ((await card.getByTestId("coverage-no-sensor-agent").filter({ hasText: sshHost }).count()) !== 0) {
      throw new Error("the ssh agent is listed with no enabled sensor");
    }
    const line = ((await card.getByTestId("coverage-hosts-line").textContent()) ?? "").trim();
    if (!line.startsWith(`${after.hosts.withDecoy} of ${after.hosts.total} hosts have a decoy.`)) throw new Error(`the hosts line reads "${line}"`);
  });

  await check("a known network shows its agent count: two more agents, one more with a decoy", async () => {
    const was = networkOf(before, network.id);
    const now = networkOf(after, network.id);
    if (now.agents !== was.agents + 2 || now.agentsWithDecoy !== was.agentsWithDecoy + 1) {
      throw new Error(
        `agents ${was.agents} → ${now.agents}, with a decoy ${was.agentsWithDecoy} → ${now.agentsWithDecoy}: +2 and +1 were expected`,
      );
    }
    const card = page.getByTestId("coverage-networks");
    await openLists(card);
    const row = networkRow(page);
    await row.getByText(NET_LABEL, { exact: true }).waitFor();
    await textIs(row.getByTestId("coverage-network-agents"), String(now.agents));
    await textIs(row.getByTestId("coverage-network-decoys"), String(now.agentsWithDecoy));
  });

  await check("a token due for review is listed, linked to its drawer, and the list links to the filtered Tokens page", async () => {
    const listed = after.reviewDue.tokens.find((t) => t.id === reviewToken.id);
    if (!listed || listed.reviewAt !== REVIEW_AT) throw new Error(`the API lists it as ${JSON.stringify(listed)}`);
    const card = page.getByTestId("coverage-review");
    await openLists(card);
    const row = card.getByTestId("coverage-review-token").filter({ hasText: reviewToken.id });
    await row.getByText(REVIEW_MEMO, { exact: true }).waitFor();
    const idLink = row.getByRole("link", { name: reviewToken.id, exact: true });
    if ((await idLink.getAttribute("href")) !== `/tokens?id=${reviewToken.id}`) {
      throw new Error(`the token links to ${await idLink.getAttribute("href")}`);
    }
    await idLink.click();
    await page.waitForURL((url) => url.pathname === "/tokens" && url.searchParams.get("id") === reviewToken.id);
    await page.getByRole("dialog").getByText(reviewToken.id).first().waitFor();

    await coverageAt(page);
    await page.getByTestId("coverage-review-link").click();
    await page.waitForURL((url) => url.pathname === "/tokens" && url.searchParams.get("review") === "due");
    if ((await page.getByRole("switch", { name: "review due" }).getAttribute("aria-checked")) !== "true") {
      throw new Error("the Tokens page's review-due switch is off");
    }
    await page.getByTestId("token-row").filter({ hasText: reviewToken.id }).waitFor();
  });

  await check("an attacker-like host name shows inert: isolated, its invisible characters as code points; an override is refused", async () => {
    // The API refuses a right-to-left override in a hostname, so none can reach the page.
    const refused = await fetchPaced(`${API}/api/v1/agent/enroll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        enrollment_token: (await apiJson("/api/v1/agent-bootstrap")).enrollmentToken,
        hostname: uniqueHostname(`e2e-cov-\u202Egpj.exe-${RUN}`),
        platform: "linux/amd64",
        version: "1.4.2",
      }),
    }, 10);
    if (refused.status !== 400) throw new Error(`a hostname with U+202E was answered ${refused.status}, not 400`);
    if (!hostileName.includes("\u3164") || !hostileName.includes(RTL_LETTERS)) throw new Error("the API changed the hostname");

    if (!hostileListed) throw new Error("the host is past the API's capped list of hosts without a decoy: not on the page");
    await coverageAt(page);
    await openLists(page.getByTestId("coverage-hosts"));
    const row = hostileRow(page);
    await row.waitFor();
    const isolate = row.getByRole("link").locator("bdi");
    if ((await isolate.count()) !== 1) throw new Error(`the host name is in ${await isolate.count()} isolates, not 1`);
    const shown = (await isolate.textContent()) ?? "";
    const missing = HIDDEN.filter((cp) => !shown.includes(cp));
    if (missing.length > 0) throw new Error(`${missing.join(", ")} not shown in "${shown}"`);
    if (/[\u3164\u2800]/u.test(shown)) throw new Error("an invisible character is on the page as itself");
    if (!shown.includes(`${RTL_LETTERS}-1.2`)) throw new Error(`the letters are not in their stored order: "${shown}"`);
    const body = await page.locator("body").innerText();
    if (/[\u3164\u2800\u202E]/u.test(body)) throw new Error("an invisible character is on the page as itself");
  });

  await check("a viewer key sees the page", async () => {
    viewer = await createKey("viewer", `e2e-coverage-viewer-${RUN}`);
    const ctx = await signedInContext(browser, viewer.key);
    try {
      const v = await ctx.newPage();
      v.setDefaultTimeout(10_000);
      const refusals = [];
      v.on("response", (r) => {
        if (new URL(r.url()).pathname.startsWith("/api/") && r.status() >= 400) refusals.push(`${r.status()} ${new URL(r.url()).pathname}`);
      });
      await coverageAt(v);
      if ((await techniqueRow(v, SSH_TECHNIQUE).getAttribute("data-covered")) !== "true") throw new Error("T1021.004 is not covered");
      await openLists(v.getByTestId("coverage-hosts"));
      if (hostileListed) await hostileRow(v).waitFor();
      await networkRow(v).getByText(NET_LABEL, { exact: true }).waitFor();
      await openLists(v.getByTestId("coverage-review"));
      await v.getByTestId("coverage-review-token").filter({ hasText: reviewToken.id }).waitFor();
      const error = v.getByRole("alert").filter({ hasText: "Coverage could not be read" });
      if ((await error.count()) !== 0) throw new Error(`the page shows: ${await error.first().textContent()}`);
      if (refusals.length > 0) throw new Error(`the API refused the viewer: ${refusals.join(", ")}`);
    } finally {
      await ctx.close();
    }
  });

  await check("a sensor its agent reports as failed covers nothing: its host loses its decoy until it runs again", async () => {
    const sensor = firstBeat.sensors?.find((x) => x.kind === "ssh");
    if (!sensor) throw new Error("no ssh sensor in the heartbeat answer");
    const reportState = (state) =>
      agentHeartbeat(withSensor, [{ id: sensor.id, kind: "ssh", state, ...(state === "failed" ? { error: `e2e coverage ${RUN}` } : {}), panics: 0 }]);
    await reportState("failed");
    const failed = await coverage();
    const was = techniqueOf(after, SSH_TECHNIQUE);
    const now = techniqueOf(failed, SSH_TECHNIQUE);
    if (now.hosts !== was.hosts - 1 || now.sensors !== was.sensors - 1) {
      throw new Error(`hosts ${was.hosts} → ${now.hosts}, sensors ${was.sensors} → ${now.sensors}: one fewer of each was expected`);
    }
    if (failed.hosts.withDecoy !== after.hosts.withDecoy - 1) {
      throw new Error(`hosts with a decoy ${after.hosts.withDecoy} → ${failed.hosts.withDecoy}: one fewer was expected`);
    }
    // Still an enabled sensor: the agent was told to run it.
    if (failed.agentsWithoutEnabledSensor.some((h) => h.agentId === withSensor.agentId)) throw new Error("the agent is listed with no enabled sensor");
    const listed = failed.hosts.without.find((h) => h.agentId === withSensor.agentId);
    if (listed) {
      if (listed.stale !== false) throw new Error("the API marks the agent stale");
      await coverageAt(page);
      await openLists(page.getByTestId("coverage-hosts"));
      const row = page.getByTestId("coverage-host").filter({ hasText: sshHost });
      await row.waitFor();
      if ((await row.getAttribute("data-stale")) !== "false") throw new Error("the page marks the agent stale");
    } else if (failed.hosts.without.length === failed.hosts.withoutTotal) {
      throw new Error("the API does not list the agent without a decoy");
    }
    await reportState("running");
    const back = techniqueOf(await coverage(), SSH_TECHNIQUE);
    if (back.hosts !== was.hosts) throw new Error(`running again, hosts ${back.hosts}, not ${was.hosts}`);
  });
} catch (err) {
  report("setup", false, err instanceof Error ? err.message : String(err));
} finally {
  await browser?.close();
  if (network) await apiJson(`/api/v1/known-networks/${network.id}`, { method: "DELETE" }).catch(() => {});
  if (reviewToken) await apiJson(`/api/v1/tokens/${reviewToken.id}?hard=true`, { method: "DELETE" }).catch(() => {});
  if (viewer) await apiJson(`/api/v1/auth/keys/${viewer.id}`, { method: "DELETE" }).catch(() => {});
}

if (summarize("Coverage UI checks") > 0) process.exit(1);
