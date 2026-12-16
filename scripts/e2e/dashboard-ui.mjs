/**
 * f0_hpot e2e: dashboard adjustments — attention card, new KPIs, and
 * click-through deep links into the incidents/tokens pages. The fleet is
 * read as a summary only (`GET /agents?view=summary`) and no token list at
 * all: the leaderboard comes from the stats, and an agent held for approval
 * is an attention line.
 *
 *   F0_E2E_KEY=f0k_... node scripts/e2e/dashboard-ui.mjs
 */
import {
  CONSOLE,
  agentBeat,
  apiJson,
  createEnrollmentToken,
  dnsEvent,
  driveChannelToFailing,
  enrollAgent,
  forwardIncident,
  gwFetch,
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
const RUN = Date.now().toString(36);

async function check(name, fn) {
  try {
    await fn();
    report(name, true);
  } catch (err) {
    report(name, false, err instanceof Error ? err.message : String(err));
  }
}

/**
 * GET /stats answers from a cache of up to 5 s (apps/api/src/stats-cache.ts:
 * only a critical incident clears it), so a figure recorded just now can be
 * missing from it for that long: wait until the API's answer shows it.
 */
async function statsShowing(what, test) {
  const deadline = Date.now() + 15_000;
  while (!test(await apiJson("/api/v1/stats"))) {
    if (Date.now() > deadline) throw new Error(`GET /stats did not show ${what} within 15 s`);
    await new Promise((r) => setTimeout(r, 500));
  }
}

const browser = await launchBrowser();
const page = await loginPage(browser);
let target = null;
let holding = null;
let waiting = null;
try {
  // Seed our own attention state (other suites ack incidents and reset
  // failure counters, so leftovers are unreliable):
  // - one pending deployment, against an agent of our own that beats once
  //   (the API sends no deployment to an agent that has reported no
  //   host-write record: 409 agent_too_old) and never again, so the
  //   deployment is never delivered and the agent goes offline
  // - one high-severity unacked incident (dns)
  // - one failing channel (live dispatch failure against a dead port)
  target = await enrollAgent(uniqueHostname("e2e-dash-offline"));
  await agentBeat(target);
  const tok = await apiJson("/api/v1/tokens", {
    method: "POST",
    body: JSON.stringify({ type: "web_bug", memo: `e2e-dash-${RUN}` }),
  });
  await apiJson(`/api/v1/agents/${target.agentId}/deploy`, {
    method: "POST",
    body: JSON.stringify({ token_id: tok.id, target_dir: "/tmp/f0-dash" }),
  });
  const dnsTok = await apiJson("/api/v1/tokens", {
    method: "POST",
    body: JSON.stringify({ type: "dns", memo: `e2e-dash-dns-${RUN}` }),
  });
  await forwardIncident(dnsTok.id, dnsEvent(dnsTok.id, "198.51.100.99"));
  const dead = await apiJson("/api/v1/alert-channels", {
    method: "POST",
    body: JSON.stringify({ kind: "webhook", label: "e2e dead webhook", config: { url: "http://127.0.0.1:9/dead" } }),
  });
  await gwFetch(`/${tok.id}/pixel.gif`);
  // a channel is "failing" only after three failed attempts
  await driveChannelToFailing(dead.id);
  await statsShowing("the pending deployment and the unacknowledged high incident", (st) => st.deployments.pending > 0 && st.unackedBySeverity.high > 0);

  await page.goto(CONSOLE);
  await page.waitForSelector("text=Security Dashboard");

  await check("triage shows deploys and unacknowledged high severity", async () => {
    await page.locator("text=Pending deploys").waitFor();
    await page.locator('.dash-filter a[data-level="high"]').waitFor();
    await page.getByRole("button", {name:"Overview", exact:true}).click();
    await page.getByRole("button", {name:"30D"}).click();
    await page.getByText("Daily totals", {exact:true}).click();
    if (await page.locator(".dash-activity tbody tr").count() !== 30) throw new Error("missing daily totals");
    await page.reload();
    await page.locator('[data-view="overview"] .dash-fleet').waitFor();
    await page.getByRole("button", {name:"Triage", exact:true}).click();
  });

  await check("attention card lists failing channels, offline agents, pending deploys", async () => {
    // The seeded agent never heartbeats, and ours beat once at the start;
    // an agent counts as offline only after two missed beats
    // (2 × F0_AGENT_POLL_INTERVAL), so straight after a beat it is still
    // online. Wait for that instead of assuming it has passed.
    const deadline = Date.now() + 180_000;
    while (!(await apiJson("/api/v1/agents")).some((a) => a.status !== "online")) {
      if (Date.now() > deadline) throw new Error("no agent went offline within 3 min");
      await new Promise((r) => setTimeout(r, 2000));
    }
    await page.reload();
    await page.waitForSelector("text=Security Dashboard");
    const card = page.locator("div.rounded-lg.border", { hasText: "needs attention" }).first();
    await card.getByText(/alert channels? failing/).waitFor();
    await card.getByText(/agents? offline/).waitFor();
    await card.getByText(/token deployments? pending/).waitFor();
  });

  await check("severity count deep-links to severity-filtered incidents", async () => {
    await page.locator('.dash-filter a[data-level="high"]').click();
    await page.waitForSelector("text=Trigger events across tokens and sensors");
    if (!page.url().includes("/incidents?severity=high&acknowledged=false")) {
      throw new Error(`unexpected url: ${page.url()}`);
    }
    // the severity select shows "high" and unacked rows are visible
    const trigger = page.getByRole("combobox").first();
    if (!(await trigger.textContent())?.includes("high")) {
      throw new Error("severity filter not initialized from URL");
    }
  });

  await check("top source IP click-through applies the IP filter with a clearable chip", async () => {
    await page.goto(CONSOLE);
    await page.waitForSelector("text=Top source IPs");
    await page
      .locator("div.rounded-lg.border", { hasText: "Top source IPs" })
      .first()
      .getByRole("link")
      .first()
      .click();
    await page.waitForSelector("text=Trigger events across tokens and sensors");
    if (!page.url().includes("source_ip=")) throw new Error(`unexpected url: ${page.url()}`);
    await page.locator("text=/^ip: /").first().waitFor();
    // clearing the chip removes the filter
    await page.getByTitle("clear IP filter").click();
    await page.waitForTimeout(600);
    if ((await page.locator("text=/^ip: /").count()) !== 0) {
      throw new Error("IP chip did not clear");
    }
  });

  await check("token leaderboard click-through opens the token drawer", async () => {
    await page.goto(CONSOLE);
    await page.waitForSelector("text=Token leaderboard");
    const board = page.locator("div.rounded-lg.border", { hasText: "Token leaderboard" }).first();
    if ((await board.getByRole("link").count()) === 0) {
      throw new Error("leaderboard has no links (no hit tokens?)");
    }
    await board.getByRole("link").first().click();
    await page.waitForSelector("text=Artifacts");
    if (!page.url().includes("/tokens?id=")) throw new Error(`unexpected url: ${page.url()}`);
  });

  await check("the fleet is read as a summary, no token list at all: an agent waiting for approval is an attention line, the leaderboard is the stats' top tokens", async () => {
    // An agent enrolled under a token that holds it: it waits for approval.
    holding = await createEnrollmentToken(`e2e-dash-hold-${RUN}`);
    waiting = await enrollAgent(uniqueHostname("e2e-dash-waiting"), holding.token);
    if (waiting.approval !== "pending") throw new Error(`enrolled ${JSON.stringify(waiting.approval)}, not pending`);
    const pending = (await apiJson("/api/v1/agents?view=summary")).filter((a) => a.approval === "pending").length;
    const p = await page.context().newPage();
    p.setDefaultTimeout(15_000);
    const reads = [];
    p.on("request", (req) => {
      const url = new URL(req.url());
      if (url.pathname === "/api/v1/agents" || url.pathname === "/api/v1/tokens") reads.push(`${url.pathname}${url.search}`);
    });
    try {
      await p.goto(CONSOLE);
      await p.waitForSelector("text=Security Dashboard");
      const card = p.locator("div.rounded-lg.border", { hasText: "needs attention" }).first();
      const line = card.getByRole("link", { name: new RegExp(`^${pending} agents? waiting for approval`) });
      await line.waitFor();
      if ((await line.getAttribute("href")) !== "/agents") throw new Error(`the line links to ${await line.getAttribute("href")}`);
      // The leaderboard: the stats' top tokens with a hit, in their order.
      const stats = await apiJson("/api/v1/stats");
      const want = stats.topTokens.filter((t) => t.hitCount > 0).map((t) => `${t.id} · ${t.type}`);
      if (want.length === 0) throw new Error("the stats name no hit token");
      const board = p.locator("div.rounded-lg.border", { hasText: "Token leaderboard" }).first();
      await board.getByRole("link").first().waitFor();
      const shown = (await board.getByRole("link").allTextContents()).map((t) => t.trim());
      if (JSON.stringify(shown) !== JSON.stringify(want)) throw new Error(`the leaderboard shows ${JSON.stringify(shown)}, the stats ${JSON.stringify(want)}`);
      // One poll more (every 15 s): its reads count too.
      const first = reads.length;
      const deadline = Date.now() + 25_000;
      while (reads.length === first && Date.now() < deadline) await p.waitForTimeout(500);
      await p.waitForTimeout(1_000);
      const summaries = reads.filter((r) => r === "/api/v1/agents?view=summary").length;
      if (summaries < 2) throw new Error(`${summaries} fleet summary read(s) in 25 s: ${JSON.stringify(reads)}`);
      const other = reads.filter((r) => r !== "/api/v1/agents?view=summary");
      if (other.length > 0) throw new Error(`the dashboard read ${JSON.stringify(other)}`);
      await line.click();
      await p.waitForSelector("text=Honeypot fleet, sensors, and releases");
      await p.getByTestId("pending-agent").filter({ hasText: "e2e-dash-waiting" }).first().waitFor();
    } finally {
      await p.close();
    }
  });

  await check("the dashboard reads GET /status from the shell's poll (once per 30 s), and nothing while its tab is hidden", async () => {
    // A context of its own: its clock (installed below) is the context's, and would stop the suite's page.
    const ctx = await signedInContext(browser);
    const p = await ctx.newPage();
    p.setDefaultTimeout(15_000);
    const reads = { status: 0, stats: 0 };
    p.on("request", (req) => {
      const path = new URL(req.url()).pathname;
      if (path === "/api/v1/status") reads.status++;
      if (path === "/api/v1/stats") reads.stats++;
    });
    const expect = (status, stats, when) => {
      if (reads.status !== status || reads.stats !== stats) {
        throw new Error(`${when}: ${reads.status} status and ${reads.stats} stats reads, not ${status} and ${stats}`);
      }
    };
    try {
      // The page's clock, moved by hand: the polls without waiting for them.
      await p.clock.install();
      await p.goto(CONSOLE);
      await p.waitForSelector("text=Security Dashboard");
      await p.locator("div.rounded-lg.border", { hasText: "Token leaderboard" }).first().waitFor();
      await p.clock.pauseAt((await p.evaluate(() => Date.now())) + 1_000);
      await p.waitForTimeout(500);
      // The dev server mounts every effect twice (StrictMode): the dashboard's
      // own first read may be made twice; the status, one request shared, once.
      const loaded = reads.stats;
      expect(1, loaded, "on load");
      if (loaded < 1 || loaded > 2) throw new Error(`${loaded} stats reads on load`);
      // The dashboard every 15 s, the status every 30 s.
      await p.clock.runFor(30_000);
      await p.waitForTimeout(500);
      expect(2, loaded + 2, "after 30 s");
      const shown = (state) =>
        p.evaluate((s) => {
          Object.defineProperty(document, "visibilityState", { configurable: true, get: () => s });
          document.dispatchEvent(new Event("visibilitychange"));
        }, state);
      await shown("hidden");
      await p.clock.runFor(120_000);
      await p.waitForTimeout(500);
      expect(2, loaded + 2, "two minutes hidden");
      // Shown again: one read of each at once, no catch-up.
      await shown("visible");
      await p.waitForTimeout(500);
      expect(3, loaded + 3, "on showing the tab");
    } finally {
      await ctx.close();
    }
  });

  await check("geo map panel renders markers when GeoIP is enabled", async () => {
    const status = await apiJson("/api/v1/status");
    await page.goto(CONSOLE + "/sources");
    await page.getByRole("link", {name:"Show world map"}).click();
    await page.waitForSelector("text=Incident origins");
    if (!status.geoipEnabled) {
      await page.locator("text=No geolocated incidents yet").waitFor();
      return;
    }
    // fire a trigger from a public IP so a marker exists
    const tok2 = await apiJson("/api/v1/tokens", {
      method: "POST",
      body: JSON.stringify({ type: "web_bug", memo: `e2e-geo-${RUN}` }),
    });
    await forwardIncident(tok2.id, httpEvent(tok2.id, "91.242.155.33", "e2e-geo"));
    await page.waitForTimeout(1200);
    await page.reload();
    await page.waitForSelector("text=Incident origins");
    if ((await page.locator("svg path").count()) < 100) {
      throw new Error("world map did not render");
    }
    const markers = await page.locator("svg circle title").count();
    if (markers === 0) throw new Error("no incident markers on the map");
  });
  await check("outside text on the Dashboard is inert, and a source address is one value in its link", async () => {
    // A source address is whatever the reporter sent: here it holds a
    // right-to-left override and the characters that end a URL value.
    const hostileIp = "198.51.100.77\u202E&type=dns#x";
    const inertTok = await apiJson("/api/v1/tokens", {
      method: "POST",
      body: JSON.stringify({ type: "dns", memo: `e2e-dash-inert-${RUN}` }),
    });
    // Enough incidents for the address to be among the seven listed.
    const before = await apiJson("/api/v1/stats");
    const need = (before.topSourceIps[6]?.count ?? 0) + 1;
    if (need > 40) throw new Error(`the seventh source address already has ${need - 1} incidents: too many to outnumber here`);
    for (let i = 0; i < need; i++) {
      await forwardIncident(inertTok.id, {
        ...dnsEvent(inertTok.id, hostileIp),
        dns: { queryName: `\u202Egnp.${inertTok.id}.tokens.example.com`, queryType: "A" },
      });
    }
    await statsShowing("the hostile address among the top sources", (st) => st.topSourceIps.some((x) => x.ip === hostileIp));
    await page.goto(CONSOLE);
    const recent = page.locator("div.rounded-lg.border", { hasText: "Recent incidents" }).first();
    // The override is shown as its code point, in the label and in the address.
    await recent.getByText("U+202E").first().waitFor();
    if ((await recent.getByText("U+202E").count()) < 2) throw new Error("the label or the address is not shown inert");
    const top = page.locator("div.rounded-lg.border", { hasText: "Top source IPs" }).first();
    const link = top.getByRole("link", { name: /198\.51\.100\.77/ });
    await link.waitFor();
    await link.getByText("U+202E").waitFor();
    if ((await page.locator("body").innerText()).includes("\u202E")) throw new Error("a raw right-to-left override is on the page");
    const href = await link.getAttribute("href");
    if (href !== `/incidents?source_ip=${encodeURIComponent(hostileIp)}`) throw new Error(`the link is ${href}`);
    await link.click();
    await page.waitForSelector("text=Trigger events across tokens and sensors");
    const url = new URL(page.url());
    if (url.searchParams.get("source_ip") !== hostileIp) throw new Error(`source_ip is ${JSON.stringify(url.searchParams.get("source_ip"))}`);
    if (url.searchParams.get("type") !== null || url.hash !== "") throw new Error(`the address became more than one value: ${page.url()}`);
    const chip = page.locator("text=/^ip: /").first();
    await chip.getByText("U+202E").waitFor();
    // The filter is that address exactly: its incidents are the ones listed
    // (one by one: the page opens on its groups view, which names no query).
    await page.getByRole("button", { name: "Single incidents", exact: true }).click();
    await page.getByText(`${inertTok.id}.tokens.example.com`).first().waitFor();
  });
  await check("executive report excludes identifiers and disables export on incomplete data", async () => {
    await page.goto(CONSOLE);
    await page.getByRole("link", { name: "Executive report" }).click();
    const sheet = page.getByRole("article", { name: "Executive report" });
    await sheet.waitFor();
    if ((await sheet.innerText()).includes("198.51.100.77")) throw new Error("report includes source address");
    if ((await sheet.locator("svg[role=img] rect").count()) !== 28) throw new Error("expected 28 daily bars");
    const unavailable = route => route.fulfill({ status: 503, body: "{}" });
    await page.route("**/api/v1/coverage", unavailable);
    await page.getByRole("button", { name: "Refresh" }).click();
    await page.getByText(/Could not load a complete snapshot/).waitFor();
    if (await page.getByRole("button", { name: /Print/ }).isEnabled()) throw new Error("incomplete report enabled");
    await page.unroute("**/api/v1/coverage", unavailable);
    await page.getByRole("button", { name: "Refresh" }).click();
    await sheet.waitFor();
  });
} finally {
  await browser.close();
  if (target) await apiJson(`/api/v1/agents/${target.agentId}`, { method: "DELETE" }).catch(() => {});
  if (waiting) await apiJson(`/api/v1/agents/${waiting.agentId}/reject`, { method: "POST" }).catch(() => {});
  if (holding) await apiJson(`/api/v1/enrollment-tokens/${holding.id}`, { method: "DELETE" }).catch(() => {});
}

if (summarize("dashboard UI checks") > 0) process.exit(1);
