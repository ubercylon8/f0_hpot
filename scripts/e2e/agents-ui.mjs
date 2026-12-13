/**
 * f0_hpot e2e: systematic UI test of the Agents section.
 *
 * Covers: fleet table rendering, add-agent one-liner dialog, agent drawer
 * (memo edit, sensor editor incl. enable/disable, retire with confirm),
 * release binaries download, and release-signing-key management
 * (generate, list, sign — with a cryptographic verification of the
 * resulting manifest). Sensor state as heartbeats report it (failed with
 * its error, running with its panics, unknown before any report), "Allow
 * re-enrollment" and the window it opens, and the BUILT console's Agents
 * page under the deployment's Content-Security-Policy (see audit-ui.mjs).
 *
 * Needs the demo stack with F0_AGENT_RELEASE_DIR populated (make -C agent
 * release) and F0_ENROLLMENT_TOKEN set on the API.
 *
 *   F0_E2E_KEY=f0k_... node scripts/e2e/agents-ui.mjs
 */
import { createPublicKey, verify } from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { guard, killTree, makeTempDir } from "./stack.mjs";
import {
  CONSOLE,
  KEY,
  agentHeartbeat,
  answerStepUp,
  apiJson,
  assignSensor,
  builtConsoleUnderCsp,
  count429,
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
const HOST = `e2e-agent-${RUN}`;
const MEMO = `e2e memo ${RUN}`;
const KEY_LABEL = `e2e-${RUN}`;
const SIGN_VERSION = `v-e2e-${RUN}`;
const RELEASE_DIR = process.env.F0_E2E_RELEASE_DIR ?? "agent/bin";
// The stack's own enrollment token, as the console shows it: no setting to keep in step.
const { enrollmentToken: ENROLL } = await apiJson("/api/v1/agent-bootstrap");

const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

// The API's 429 answers to the console, in every browser context the suite
// signs in: a check during which the console was refused fails, whatever
// it checks, rather than pass on a page that did not load as it should.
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

async function seed() {
  const res = await fetchPaced(
    `${process.env.F0_E2E_API ?? "http://127.0.0.1:18443"}/api/v1/agent/enroll`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        enrollment_token: ENROLL,
        hostname: HOST,
        platform: "linux/amd64",
        version: "1.4.2",
      }),
    },
    10,
  );
  if (!res.ok) throw new Error(`enroll failed: ${res.status}`);
  return res.json();
}

function row(page, text) {
  return page.locator("tr", { hasText: text }).first();
}

// Sensor state: one agent reports a failed ssh sensor and an http_login
// sensor running after two panics; another has a sensor and reports nothing.
const STATE_HOST = uniqueHostname("e2e-sensors");
const SILENT_HOST = uniqueHostname("e2e-silent");
const SENSOR_ERROR = `listen tcp :2222: bind: address already in use (${RUN})`;

async function seedSensorStates() {
  const reporting = await enrollAgent(STATE_HOST);
  await assignSensor(reporting.agentId, "ssh");
  await assignSensor(reporting.agentId, "http_login");
  const { sensors } = await agentHeartbeat(reporting);
  const id = (kind) => {
    const s = sensors.find((x) => x.kind === kind);
    if (!s) throw new Error(`no ${kind} sensor in the heartbeat answer`);
    return s.id;
  };
  await agentHeartbeat(reporting, [
    { id: id("ssh"), kind: "ssh", state: "failed", error: SENSOR_ERROR, panics: 0 },
    { id: id("http_login"), kind: "http_login", state: "running", panics: 2 },
  ]);
  const silent = await enrollAgent(SILENT_HOST);
  await assignSensor(silent.agentId, "ssh");
  return { reporting, silent };
}

// The sensor editor's agents: one whose sensors carry keys the form does
// not show, one whose share and files are set through the form.
const KEEP_HOST = uniqueHostname("e2e-keep");
const SHARE_HOST = uniqueHostname("e2e-share");
const extraAgents = [];
const extraTokens = [];

const seeded = await seed();
const states = await seedSensorStates();
const browser = await launchBrowser();
const page = await loginPage(browser);
watch429(page.context());
let csp = null;
try {
  await page.goto(`${CONSOLE}/agents`);
  await page.waitForSelector("text=Honeypot fleet, sensors, and releases");

  await check("fleet table renders agents with platform, sensors, status", async () => {
    await row(page, HOST).waitFor();
    const r = row(page, HOST);
    await r.locator("text=linux/amd64").waitFor();
    await r.locator("text=online").waitFor();
  });

  await check("sensor state: failed with its error, running with 2 panics", async () => {
    const r = row(page, STATE_HOST);
    await r.waitFor();
    await r.getByText("failed", { exact: true }).waitFor();
    await r.getByText("running", { exact: true }).waitFor();
    await r.getByText("2 panics", { exact: true }).waitFor();
    await r.getByText(SENSOR_ERROR).waitFor();
    // The drawer says the same, with when the state was reported.
    await r.click();
    const drawer = page.getByRole("dialog");
    await drawer.getByText(SENSOR_ERROR).waitFor();
    await drawer.getByText("2 panics", { exact: true }).waitFor();
    await drawer.getByText(/reported (just now|\d+m ago)/).first().waitFor();
    await page.keyboard.press("Escape");
  });

  await check("an agent that reported no sensor state shows unknown, explained", async () => {
    const r = row(page, SILENT_HOST);
    await r.waitFor();
    const unknown = r.getByText("unknown", { exact: true });
    await unknown.waitFor();
    await unknown.hover();
    await page.getByRole("tooltip").getByText(/has not reported this sensor's state yet/).first().waitFor();
    for (const word of ["running", "failed"]) {
      if ((await r.getByText(word, { exact: true }).count()) !== 0) throw new Error(`"${word}" on the silent agent`);
    }
  });

  await check("fleet table: report time beside the state, exact time by keyboard, an old report marked, a long error clamped", async () => {
    // Served as stored rows could be: a 10 000-character error with nowhere
    // to break, and a state reported ten minutes before the last heartbeat.
    const LONG = "E".repeat(10_000);
    const agentsUrl = (url) => url.pathname === "/api/v1/agents";
    await page.route(agentsUrl, async (route) => {
      const res = await route.fetch();
      const rows = await res.json();
      for (const a of rows.filter((x) => x.hostname === STATE_HOST)) {
        for (const s of a.sensors) {
          if (s.kind === "ssh") s.stateError = LONG;
          if (s.kind === "http_login") s.stateAt = new Date(Date.parse(a.lastSeenAt) - 10 * 60_000).toISOString();
        }
      }
      await route.fulfill({ response: res, json: rows });
    });
    try {
      await page.reload();
      const r = row(page, STATE_HOST);
      await r.getByText("failed", { exact: true }).waitFor();
      const box = await r.boundingBox();
      if (!box || box.height > 160) throw new Error(`the row is ${box?.height}px tall`);
      const w = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, inner: window.innerWidth }));
      if (w.scroll > w.inner) throw new Error(`the page is ${w.scroll}px wide in a ${w.inner}px window`);
      // The http_login report trails the last heartbeat by ten minutes.
      await r.getByText("old", { exact: true }).waitFor();
      // Each state has its report time beside it; the exact time is one Tab away.
      const when = r.getByRole("button", { name: /^reported / }).first();
      await when.waitFor();
      await when.focus();
      await page.getByRole("tooltip").getByText(/reported .*\d{4}/).first().waitFor();
      if (!(await when.evaluate((el) => el === document.activeElement))) throw new Error("the time is not focusable");
      // The drawer holds the whole error and the exact time as text.
      await r.click();
      const drawer = page.getByRole("dialog");
      const full = drawer.getByText(LONG, { exact: true });
      await full.waitFor();
      await drawer.getByText(/reported .*\(.*\d{4}.*\)/).first().waitFor();
      await page.keyboard.press("Escape");
    } finally {
      await page.unroute(agentsUrl);
      await page.reload();
    }
  });

  await check("Allow re-enrollment on an agent retired meanwhile says so, in a sentence", async () => {
    await page.mouse.move(0, 0);
    await row(page, STATE_HOST).click();
    const drawer = page.getByRole("dialog");
    // The API's answer when the agent is gone (reply.notFound).
    const reenrollUrl = (url) => /^\/api\/v1\/agents\/[^/]+\/reenroll$/.test(url.pathname);
    await page.route(reenrollUrl, (route) =>
      route.fulfill({ status: 404, json: { statusCode: 404, error: "Not Found", message: "agent not found" } }),
    );
    try {
      await drawer.getByRole("button", { name: "Allow re-enrollment", exact: true }).click();
      await drawer.getByRole("button", { name: "confirm allow re-enrollment", exact: true }).click();
      await page.getByText("This agent was retired meanwhile: there is nothing to re-enroll.").waitFor();
      if ((await page.getByText("404: agent not found").count()) !== 0) throw new Error("the raw 404 is shown");
    } finally {
      await page.unroute(reenrollUrl);
      await page.keyboard.press("Escape");
    }
  });

  await check("Allow re-enrollment: the row shows the window, and the hostname enrolls again", async () => {
    await page.mouse.move(0, 0);
    await row(page, STATE_HOST).click();
    const drawer = page.getByRole("dialog");
    // By keyboard: the confirmation takes focus (on cancel), and cancel gives it back.
    const trigger = drawer.getByRole("button", { name: "Allow re-enrollment", exact: true });
    await trigger.focus();
    await page.keyboard.press("Enter");
    const group = drawer.getByRole("group", { name: "Confirm allow re-enrollment" });
    await group.waitFor();
    if (!(await group.evaluate((el) => el.contains(document.activeElement)))) {
      throw new Error("focus did not move into the confirmation");
    }
    await page.keyboard.press("Enter"); // the focused cancel
    await group.waitFor({ state: "detached" });
    if (!(await trigger.evaluate((el) => el === document.activeElement))) throw new Error("focus did not return to the trigger");
    await trigger.click();
    // The confirmation says what it permits and warns against an unexpected request.
    await drawer.getByText(/within one hour/).waitFor();
    await drawer.getByText(/did not expect/).waitFor();
    await drawer.getByRole("button", { name: "confirm allow re-enrollment", exact: true }).click();
    // A session that last confirmed its key over 5 minutes ago is asked for it first.
    const allowed = page.waitForSelector("text=re-enrollment allowed for one hour");
    const asked = await Promise.race([
      page.getByTestId("step-up-dialog").waitFor({ state: "visible" }).then(() => true, () => false),
      allowed.then(() => false),
    ]);
    if (asked) await answerStepUp(page, KEY, 1000);
    await allowed;
    if (!(await trigger.evaluate((el) => el === document.activeElement))) {
      throw new Error("focus did not return to the trigger after success");
    }
    await page.keyboard.press("Escape");
    await row(page, STATE_HOST).getByText(/re-enrollment open until \d{1,2}:\d{2}/).waitFor();
    const again = await enrollAgent(STATE_HOST);
    if (!again.reenrolled || again.agentId !== states.reporting.agentId) {
      throw new Error(`enrolling again answered ${JSON.stringify({ ...again, agentKey: undefined })}`);
    }
    await page.reload();
    await row(page, STATE_HOST).waitFor();
    if ((await row(page, STATE_HOST).getByText(/re-enrollment open/).count()) !== 0) {
      throw new Error("the window still shows after the enrollment used it");
    }
  });

  await check("the built console under the deployment CSP: Agents and its drawer, no violation", async () => {
    const ctx = await signedInContext(browser);
    watch429(ctx);
    csp = await builtConsoleUnderCsp(ctx);
    const p = await ctx.newPage();
    p.setDefaultTimeout(15_000);
    await p.goto(`${csp.origin}/agents`);
    await row(p, STATE_HOST).getByText("failed", { exact: true }).waitFor();
    await row(p, STATE_HOST).click();
    await p.getByRole("dialog").getByText(SENSOR_ERROR).waitFor();
    await p.waitForTimeout(1000);
    await ctx.close();
    if (csp.violations.length > 0) throw new Error(csp.violations.slice(0, 5).join(" | "));
  });

  await check("add-agent dialog shows the install one-liner with enrollment token", async () => {
    await page.getByRole("button", { name: "Add agent" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.waitFor();
    await dialog.locator(`code:has-text("${ENROLL}")`).waitFor();
    await dialog.locator(`code:has-text("--install")`).waitFor();
    await dialog.getByTitle("copy one-liner").waitFor();
    // What happens to a host that is already enrolled: refused, not re-keyed.
    await dialog.getByText("A host that is already enrolled is refused until you choose Allow re-enrollment in its drawer.").waitFor();
    if ((await dialog.getByText(/re-keys/).count()) !== 0) throw new Error("the dialog still says a second run re-keys the agent");
    // create a managed per-install token: the one-liner adopts it
    await dialog.getByPlaceholder("label (e.g. dmz-host-01 install)").fill(`e2e-install-${RUN}`);
    await dialog.getByRole("button", { name: "create token" }).click();
    await page.waitForSelector(`text=enrollment token "e2e-install-${RUN}" created`);
    await dialog.locator('code:has-text("f0et_")').waitFor();
    await dialog.locator(`text=using new token "e2e-install-${RUN}"`).waitFor();
    // delete it from the managed list
    // Destructive controls are two-step now: arm, then confirm.
    const tokRow = dialog.locator("div.flex.items-center.gap-3", {
      hasText: `e2e-install-${RUN}`,
    });
    await tokRow.getByRole("button", { name: "delete", exact: true }).click();
    await tokRow.getByRole("button", { name: "confirm delete" }).click();
    await page.waitForSelector(`text=token "e2e-install-${RUN}" deleted`);
    // OS picker changes the one-liner accordingly
    await dialog.getByRole("combobox").first().click();
    await page.getByRole("option", { name: "Windows · amd64" }).click();
    await dialog.locator('code:has-text("iwr -Uri")').waitFor();
    await dialog.locator('code:has-text("f0-deception-agent-windows-amd64.exe")').waitFor();
    // Windows has a real service installer now, so the one-liner uses
    // --install like every other platform.
    if ((await dialog.locator('code:has-text("--install")').count()) === 0) {
      throw new Error("windows one-liner should use --install (service is implemented)");
    }
    await dialog.getByRole("combobox").first().click();
    await page.getByRole("option", { name: "macOS · Apple Silicon" }).click();
    await dialog.locator('code:has-text("f0-deception-agent-darwin-arm64")').waitFor();
    await dialog.locator('code:has-text("--install")').waitFor();
    await page.keyboard.press("Escape");
  });

  await check("fleet bulk retire: select two agents and retire permanently", async () => {
    const mk = async (h) => {
      const r = await fetchPaced(
        `${process.env.F0_E2E_API ?? "http://127.0.0.1:18443"}/api/v1/agent/enroll`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            enrollment_token: ENROLL,
            hostname: h,
            platform: "linux/amd64",
          }),
        },
        10,
      );
      if (!r.ok) throw new Error(`enroll ${h}: ${r.status}`);
      return r.json();
    };
    const h1 = `e2e-bulk-a-${RUN}`;
    const h2 = `e2e-bulk-b-${RUN}`;
    await mk(h1);
    await mk(h2);
    await page.reload();
    for (const h of [h1, h2]) {
      await row(page, h).locator('input[type="checkbox"]').click();
    }
    await page.waitForSelector("text=2 selected");
    await page.getByText("retire permanently…").click();
    await page.getByRole("button", { name: "confirm retire permanently" }).click();
    await page.waitForSelector("text=2 agent(s) retired");
    await page.waitForTimeout(800);
    for (const h of [h1, h2]) {
      if ((await row(page, h).count()) !== 0) throw new Error(`${h} still in table`);
    }
  });

  // One run sends about 400 requests to the API's 300-a-minute bucket, the
  // console's page loads most of them (each load of this page asks for the
  // agents, the releases, the keys, the certificates and the status three
  // times). Before each section, wait for the window to have room for it.
  await waitForRateBudget();

  await check("drawer: memo edit saves and shows in the fleet table", async () => {
    await row(page, HOST).click();
    await page.waitForSelector("text=Sensors");
    await page.getByPlaceholder("e.g. dmz honeypot, rack 3").fill(MEMO);
    await page.getByRole("button", { name: "save", exact: true }).click();
    await page.waitForSelector("text=memo saved");
    await page.keyboard.press("Escape");
    await row(page, MEMO).waitFor();
  });

  // This check used to paste a hardcoded token id that no fixture ever
  // created — the sensor saved happily and could never have reported a
  // detection. Nothing is pasted now: the API provisions the token.
  await check("drawer: sensor editor adds a sensor and auto-provisions its token", async () => {
    await row(page, HOST).click();
    await page.waitForSelector("text=Sensors");
    await page.getByRole("button", { name: "edit sensors" }).click();
    await page.getByRole("button", { name: "+ add sensor" }).click();
    const editor = page.locator("div.rounded-md.border");
    await editor.locator('input[placeholder="port"]').last().fill("12222");
    // An unsaved row advertises that its token will be created on save.
    await editor.getByRole("button", { name: /token: auto/ }).last().waitFor();
    // disable the new row's switch, then deploy
    await editor.locator('button[role="switch"]').last().click();
    await page.getByRole("button", { name: "save & deploy" }).click();
    await page.waitForSelector("text=Sensor config deployed");
    await page.locator("span.font-mono", { hasText: "http_login" }).first().waitFor();
    // ...and every saved sensor now names a real token, never "no token".
    if (await page.locator("text=→ no token").count()) {
      throw new Error("a saved sensor was left without a reporting token");
    }
    await page.keyboard.press("Escape");
  });

  // The editor saves back what it does not show: a banner, an http_login
  // sensor's content and options, a key set through the API.
  await check("the sensor editor keeps keys it does not show", async () => {
    const agent = await enrollAgent(KEEP_HOST);
    extraAgents.push(agent);
    await apiJson(`/api/v1/agents/${agent.agentId}/sensors`, {
      method: "PUT",
      body: JSON.stringify({
        sensors: [
          { kind: "ssh", enabled: true, config: { port: 12201, banner: "SSH-2.0-OpenSSH_9.6p1" } },
          {
            kind: "http_login",
            enabled: true,
            config: { port: 12202, alert_on_get: true, app_name: "Intranet", content: "<p>sign in</p>", e2e_unknown: RUN },
          },
        ],
      }),
    });
    await page.reload();
    await row(page, KEEP_HOST).click();
    const drawer = page.getByRole("dialog");
    await drawer.getByRole("button", { name: "edit sensors" }).click();
    // Rows are in the saved order: ssh first.
    if ((await drawer.getByRole("combobox", { name: "sensor 1 kind" }).inputValue()) !== "ssh") throw new Error("first row is not ssh");
    // The banner shows, and a bad one blocks the save until corrected.
    const banner = drawer.getByRole("textbox", { name: "sensor 1 banner", exact: true });
    if ((await banner.inputValue()) !== "SSH-2.0-OpenSSH_9.6p1") throw new Error("the stored banner is not shown");
    await banner.fill("SSH-2.0-é");
    await drawer.getByText("banner must be 1 to 200 printable ASCII characters", { exact: true }).waitFor();
    if (!(await drawer.getByRole("button", { name: "save & deploy" }).isDisabled())) throw new Error("save is enabled with a bad banner");
    await banner.fill("SSH-2.0-OpenSSH_9.6p1");
    await drawer.getByRole("textbox", { name: "sensor 1 port", exact: true }).fill("12203");
    await drawer.getByRole("button", { name: "save & deploy" }).click();
    await page.waitForSelector("text=Sensor config deployed");
    await page.keyboard.press("Escape");
    const saved = (await apiJson("/api/v1/agents")).find((a) => a.id === agent.agentId);
    const ssh = saved?.sensors.find((x) => x.kind === "ssh")?.config;
    const http = saved?.sensors.find((x) => x.kind === "http_login")?.config;
    if (ssh?.port !== 12203) throw new Error(`ssh port is ${ssh?.port}`);
    if (ssh?.banner !== "SSH-2.0-OpenSSH_9.6p1") throw new Error(`banner is ${JSON.stringify(ssh?.banner)}`);
    for (const [key, want] of [["alert_on_get", true], ["app_name", "Intranet"], ["content", "<p>sign in</p>"], ["e2e_unknown", RUN], ["port", 12202]]) {
      if (http?.[key] !== want) throw new Error(`http_login ${key} is ${JSON.stringify(http?.[key])}`);
    }
  });

  await check("the sensor editor sets a share and its files", async () => {
    const agent = await enrollAgent(SHARE_HOST);
    extraAgents.push(agent);
    await page.reload();
    await row(page, SHARE_HOST).click();
    const drawer = page.getByRole("dialog");
    await drawer.getByRole("button", { name: "edit sensors" }).click();
    await drawer.getByRole("button", { name: "+ add sensor" }).click();
    // A kind without a share or files shows no file editor.
    if ((await drawer.getByRole("button", { name: "+ add file" }).count()) !== 0) throw new Error("http_login shows the file editor");
    await drawer.getByRole("combobox", { name: "sensor 1 kind" }).selectOption("smb");
    await drawer.getByRole("button", { name: "+ add file" }).click();
    await drawer.getByText("1 of 16 files").waitFor();
    await drawer.getByRole("textbox", { name: "file 1 name" }).fill("notes.txt");
    await drawer.getByRole("textbox", { name: "file 1 text" }).fill("Q3 numbers: é\n");
    // Counted in UTF-8 bytes: é is two.
    await drawer.getByText("15 of 8192 bytes (UTF-8)").waitFor();
    // Files without a share: said, not refused.
    await drawer.getByText("no share name: the files are not served and logons are refused").waitFor();
    await drawer.getByRole("textbox", { name: "sensor 1 share name", exact: true }).fill("Finance");
    await drawer.getByText("no share name").waitFor({ state: "detached" });
    await drawer.getByRole("button", { name: "save & deploy" }).click();
    await page.waitForSelector("text=Sensor config deployed");
    await page.keyboard.press("Escape");
    const saved = (await apiJson("/api/v1/agents")).find((a) => a.id === agent.agentId);
    const smb = saved?.sensors.find((x) => x.kind === "smb")?.config;
    if (smb?.share !== "Finance") throw new Error(`share is ${JSON.stringify(smb?.share)}`);
    const file = smb?.files?.[0];
    if (file?.name !== "notes.txt" || file?.text !== "Q3 numbers: é\n") throw new Error(`files are ${JSON.stringify(smb?.files)}`);
    if (typeof file.modified !== "string") throw new Error("the file has no modified time");
  });

  await check("a seventeenth file cannot be added, and a bad name blocks the save", async () => {
    await page.reload();
    await row(page, SHARE_HOST).click();
    const drawer = page.getByRole("dialog");
    await drawer.getByRole("button", { name: "edit sensors" }).click();
    // The saved file loads back into the editor.
    if ((await drawer.getByRole("textbox", { name: "file 1 name" }).inputValue()) !== "notes.txt") throw new Error("the saved file did not load");
    const add = drawer.getByRole("button", { name: "+ add file" });
    for (let n = 2; n <= 16; n++) {
      await add.click();
      await drawer.getByRole("textbox", { name: `file ${n} name` }).fill(`f${n}.txt`);
    }
    await drawer.getByText("16 of 16 files").waitFor();
    if (!(await add.isDisabled())) throw new Error("+ add file is enabled at 16 files");
    const save = drawer.getByRole("button", { name: "save & deploy" });
    if (await save.isDisabled()) throw new Error("save is disabled with 16 good files");
    const name = drawer.getByRole("textbox", { name: "file 2 name" });
    await name.fill("a/b");
    await drawer.getByText('file 2, name: none of \\ / : * ? " < > |', { exact: true }).waitFor();
    if ((await name.getAttribute("aria-invalid")) !== "true") throw new Error("the name is not marked invalid");
    const describedBy = (await name.getAttribute("aria-describedby")) ?? "";
    const described = await page.evaluate(
      (ids) => ids.split(" ").map((id) => document.getElementById(id)?.textContent ?? "").join(" "),
      describedBy,
    );
    if (!described.includes("none of")) throw new Error(`the name is described by "${described}"`);
    if (!(await save.isDisabled())) throw new Error("save is enabled with a bad name");
    // Why the save is blocked is said below it, reachable by keyboard, and leads to the field.
    const why = drawer.getByRole("button", { name: /^sensor 1 \(smb\): file 2, name: none of/ });
    await why.focus();
    await page.keyboard.press("Enter");
    if (!(await name.evaluate((el) => el === document.activeElement))) throw new Error("the blocked-save note does not lead to the field");
    // Removing a file asks nothing: it is undone by not saving. Its button names the file.
    await drawer.getByRole("button", { name: "remove file a/b", exact: true }).click();
    if (await save.isDisabled()) throw new Error("save stays disabled once the bad file is removed");
    if (await add.isDisabled()) throw new Error("+ add file stays disabled at 15 files");
    await drawer.getByRole("button", { name: "close editor" }).click();
    await page.keyboard.press("Escape");
    const smb = (await apiJson("/api/v1/agents")).find((a) => a.hostname === SHARE_HOST)?.sensors[0]?.config;
    if (smb?.files?.length !== 1) throw new Error("closing the editor saved its files");
  });

  await check("a refused save shows the API's message at the field it names, and focuses it", async () => {
    await page.reload();
    await row(page, SHARE_HOST).click();
    const drawer = page.getByRole("dialog");
    await drawer.getByRole("button", { name: "edit sensors" }).click();
    const sensorsUrl = (url) => /^\/api\/v1\/agents\/[^/]+\/sensors$/.test(url.pathname);
    // A message as the API words a refused field, by its path.
    let message = "sensors.0.config.files.0.text: at most 8192 bytes of UTF-8";
    await page.route(sensorsUrl, (route) =>
      route.request().method() === "PUT"
        ? route.fulfill({ status: 400, json: { statusCode: 400, error: "Bad Request", message } })
        : route.continue(),
    );
    try {
      await drawer.getByRole("button", { name: "save & deploy" }).click();
      await drawer.getByRole("alert").filter({ hasText: "at most 8192 bytes of UTF-8" }).waitFor();
      const focused = await page.evaluate(() => document.activeElement?.getAttribute("aria-label") ?? "");
      if (focused !== "file 1 text") throw new Error(`focus is on "${focused}"`);
      // Shown next to the file it names, not elsewhere.
      const fileBlock = drawer.getByRole("textbox", { name: "file 1 text" }).locator("xpath=../..");
      if ((await fileBlock.getByRole("alert").count()) !== 1) throw new Error("the message is not beside the file");
      // A key the form does not show is named, and said not to be editable here.
      message = "sensors.0.config.content: Invalid input: expected string, received number";
      await drawer.getByRole("button", { name: "save & deploy" }).click();
      await drawer.getByRole("alert").filter({ hasText: "The key content is not editable here" }).waitFor();
    } finally {
      await page.unroute(sensorsUrl);
      await drawer.getByRole("button", { name: "close editor" }).click().catch(() => {});
      await page.keyboard.press("Escape");
    }
  });

  await check("a file's token is chosen from the token list, and a file not sent says why", async () => {
    const memo = `e2e-decoy-${RUN}`;
    const tok = await apiJson("/api/v1/tokens", { method: "POST", body: JSON.stringify({ type: "word_doc", memo }) });
    extraTokens.push(tok.id);
    await page.reload();
    await row(page, SHARE_HOST).click();
    const drawer = page.getByRole("dialog");
    await drawer.getByRole("button", { name: "edit sensors" }).click();
    await drawer.getByRole("button", { name: "+ add file" }).click();
    await drawer.getByRole("textbox", { name: "file 2 name" }).fill("plan.docx");
    await drawer.getByRole("combobox", { name: "file 2 source" }).selectOption("token");
    await drawer.getByText("its bytes are sent to this agent's sensor", { exact: false }).waitFor();
    // Until a token is chosen, the row says so and nothing saves.
    await drawer.getByText("file 2: choose a token", { exact: true }).waitFor();
    await drawer.getByRole("combobox", { name: "file 2 token" }).click();
    await page.getByRole("option", { name: `word_doc · ${memo}` }).click();
    await drawer.getByText("file 2: choose a token", { exact: true }).waitFor({ state: "detached" });
    await drawer.getByRole("button", { name: "save & deploy" }).click();
    await page.waitForSelector("text=Sensor config deployed");
    await page.keyboard.press("Escape");
    const smb = (await apiJson("/api/v1/agents")).find((a) => a.hostname === SHARE_HOST)?.sensors[0]?.config;
    if (smb?.files?.[1]?.token_id !== tok.id) throw new Error(`files are ${JSON.stringify(smb?.files)}`);
    // Revoked, the token's file is no longer sent: the editor says so beside it.
    await apiJson(`/api/v1/tokens/${tok.id}/status`, { method: "PATCH", body: JSON.stringify({ status: "revoked" }) });
    await page.reload();
    await row(page, SHARE_HOST).click();
    await drawer.getByRole("button", { name: "edit sensors" }).click();
    await drawer.getByText("not sent to the agent: its token is paused or revoked: only an active token's file is sent").waitFor();
    await drawer.getByRole("button", { name: "close editor" }).click();
    await page.keyboard.press("Escape");
  });

  await check("the winlog kind is listed disabled with its reason on a Linux agent, and no winlog sensor is saved", async () => {
    await page.reload();
    await row(page, SHARE_HOST).click();
    const drawer = page.getByRole("dialog");
    try {
      await drawer.getByRole("button", { name: "edit sensors" }).click();
      await drawer.getByRole("button", { name: "+ add sensor" }).click();
      const option = drawer.getByRole("combobox", { name: /sensor \d+ kind/ }).last().locator("option", { hasText: "winlog" });
      if ((await option.count()) !== 1) throw new Error("winlog is not listed");
      if (!(await option.isDisabled())) throw new Error("winlog is not disabled on a Linux agent");
      if (!(await option.textContent())?.includes("Windows agents only")) throw new Error("the option does not say why");
      if (!(await option.getAttribute("title"))?.includes("runs on a Windows agent only")) throw new Error("the option has no reason");
    } finally {
      await drawer.getByRole("button", { name: "close editor" }).click({ timeout: 2000 }).catch(() => {});
      await page.keyboard.press("Escape");
    }
    const agent = (await apiJson("/api/v1/agents")).find((a) => a.hostname === SHARE_HOST);
    if (agent?.sensors.some((x) => x.kind === "winlog")) throw new Error("a winlog sensor was saved");
  });

  await check("a cloud decoy not armed is saved as a file's token, and the editor says it is not sent until armed", async () => {
    const memo = `e2e-decoy-cloud-${RUN}`;
    const tok = await apiJson("/api/v1/tokens", { method: "POST", body: JSON.stringify({ type: "aws_keys", memo }) });
    extraTokens.push(tok.id);
    await page.reload();
    await row(page, SHARE_HOST).click();
    const drawer = page.getByRole("dialog");
    try {
      await drawer.getByRole("button", { name: "edit sensors" }).click();
      // File 2's token was revoked by the check before, which a save refuses: it takes the cloud token instead.
      await drawer.getByRole("combobox", { name: "file 2 token" }).click();
      await page.getByRole("option", { name: `aws_keys · ${memo}` }).click();
      await drawer.getByText("This cloud decoy is not armed: the file is saved, but not sent to the agent until the token is armed on the Tokens page.").waitFor();
      await drawer.getByRole("button", { name: "save & deploy" }).click();
      await page.waitForSelector("text=Sensor config deployed");
      await page.keyboard.press("Escape");
      const smb = (await apiJson("/api/v1/agents")).find((a) => a.hostname === SHARE_HOST)?.sensors[0]?.config;
      if (smb?.files?.[1]?.token_id !== tok.id) throw new Error(`files are ${JSON.stringify(smb?.files)}`);
      await page.reload();
      await row(page, SHARE_HOST).click();
      await drawer.getByRole("button", { name: "edit sensors" }).click();
      await drawer
        .getByText("not sent to the agent: its cloud decoy is not armed yet: the file is sent once the token is armed on the Tokens page")
        .waitFor();
      // The saved state says it: the hint is not said twice.
      if ((await drawer.getByText("This cloud decoy is not armed: the file is saved").count()) !== 0) throw new Error("the hint and the note both show");
    } finally {
      await drawer.getByRole("button", { name: "close editor" }).click({ timeout: 2000 }).catch(() => {});
      await page.keyboard.press("Escape");
    }
  });

  await waitForRateBudget();

  await check("releases card lists all 5 platform binaries", async () => {
    for (const f of ["linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64", "windows-amd64.exe"]) {
      await page.locator(`text=f0-deception-agent-${f}`).first().waitFor();
    }
  });

  await check("release binary downloads with the right name and size", async () => {
    const row = page
      .locator("span.font-mono", { hasText: "f0-deception-agent-linux-amd64" })
      .locator("..");
    await row.getByRole("button", { name: "download" }).waitFor();
    const dlPromise = page.waitForEvent("download");
    await row.getByRole("button", { name: "download" }).click();
    const dl = await dlPromise;
    if (dl.suggestedFilename() !== "f0-deception-agent-linux-amd64") {
      throw new Error(`unexpected filename: ${dl.suggestedFilename()}`);
    }
    const { statSync } = await import("node:fs");
    const size = statSync(await dl.path()).size;
    if (size < 1_000_000) throw new Error(`suspiciously small binary: ${size}`);
  });

  await check("build with version + delete binaries from the UI", async () => {
    const row = page
      .locator("span.font-mono", { hasText: "f0-deception-agent-darwin-arm64" })
      .locator("..");
    await row.getByTitle(/delete /).click();
    await row.getByRole("button", { name: "confirm delete" }).click();
    await page.waitForSelector("text=deleted f0-deception-agent-darwin-arm64");
    // span.font-mono scopes out the toast text itself
    if ((await page.locator("span.font-mono", { hasText: "f0-deception-agent-darwin-arm64" }).count()) !== 0) {
      throw new Error("file row still visible after delete");
    }
    await page.getByPlaceholder("v1.0.0").fill(`v-e2e-${RUN}`);
    await page.getByRole("button", { name: "build binaries" }).click();
    await page.waitForSelector("text=built 5 binaries", { timeout: 180_000 });
    await page.locator("span.font-mono", { hasText: "f0-deception-agent-darwin-arm64" }).first().waitFor();
    // the stale manifest must be cleared by the rebuild
    if ((await page.locator("text=signed release manifest present").count()) !== 0) {
      throw new Error("manifest badge still visible after rebuild");
    }
  });

  await check("signing keys: generate, list, and sign the release dir", async () => {
    await page.getByPlaceholder("key label (e.g. prod-2026)").fill(KEY_LABEL);
    await page.getByRole("button", { name: "generate key" }).click();
    await page.waitForSelector("text=generated");
    await page.getByText(KEY_LABEL, { exact: true }).first().waitFor();
    // sign with the new key
    await page.locator("div.border-t").getByRole("combobox").click();
    await page.getByRole("option", { name: new RegExp(KEY_LABEL) }).click();
    await page.getByPlaceholder("version (default: dev-<date>)").fill(SIGN_VERSION);
    await page.getByRole("button", { name: "sign release dir" }).click();
    await page.waitForSelector(`text=signed manifest ${SIGN_VERSION} covering 5 file(s)`);
    // Asserted here, after this run signed, not in the listing check: on a
    // fresh stack no manifest exists until a run has signed one. The
    // releases card reads it when the page loads.
    await page.reload();
    await page.locator("text=signed release manifest present").waitFor();
  });

  await check("signed manifest verifies cryptographically against the new key", async () => {
    const keys = await apiJson("/api/v1/release-keys");
    const k = keys.find((x) => x.label === KEY_LABEL);
    if (!k) throw new Error("generated key not listed by API");
    const manifest = JSON.parse(readFileSync(`${RELEASE_DIR}/release-manifest.json`, "utf8"));
    if (manifest.version !== SIGN_VERSION) {
      throw new Error(`manifest version ${manifest.version} != ${SIGN_VERSION}`);
    }
    const spki = Buffer.concat([SPKI_PREFIX, Buffer.from(k.publicKey, "base64")]);
    const pub = createPublicKey({ key: spki, format: "der", type: "spki" });
    const { canonicalManifestBytes } = await import(
      "../../apps/api/dist/release-signing.js"
    );
    const canonical = canonicalManifestBytes(manifest.version, manifest.files);
    const ok = verify(null, Buffer.from(canonical, "utf8"), pub, Buffer.from(manifest.signature, "base64"));
    if (!ok) throw new Error("signature invalid");
  });

  await check("code signing: generate cert via UI and Authenticode-sign the exe", async () => {
    const certLabel = `e2e-cert-${RUN}`;
    const card = page.locator("div.rounded-lg.border.bg-surface", {
      hasText: "Code signing (Authenticode)",
    });
    await card.getByPlaceholder("label").first().fill(certLabel);
    await card.getByPlaceholder("passphrase").first().fill("e2e-pass");
    await card.getByRole("button", { name: "generate", exact: true }).click();
    await page.waitForSelector(`text=certificate "${certLabel}" generated`);
    const certRow = card.locator("div.flex.items-center.gap-3", { hasText: certLabel });
    await certRow.getByRole("button", { name: "sign binaries" }).click();
    await page.waitForSelector("text=signed 3 binary(ies)", { timeout: 60_000 });
    // The PE must now carry an extractable Authenticode signature.
    const exe = path.join(RELEASE_DIR, "f0-deception-agent-windows-amd64.exe");
    const sigDir = makeTempDir("f0-sig-");
    try {
      const out = path.join(sigDir, "sig.der");
      execFileSync("osslsigncode", ["extract-signature", "-in", exe, "-out", out]);
      if (!existsSync(out) || statSync(out).size < 100) {
        throw new Error("no signature found in the signed exe");
      }
      // Both Mach-O binaries must verify under rcodesign.
      const rc = process.env.F0_RCODESIGN ?? `${process.env.HOME}/.cargo/bin/rcodesign`;
      for (const f of ["f0-deception-agent-darwin-amd64", "f0-deception-agent-darwin-arm64"]) {
        execFileSync(rc, ["verify", path.join(RELEASE_DIR, f)]);
      }
    } finally {
      rmSync(sigDir, { recursive: true, force: true });
    }
  });

  await waitForRateBudget();

  await check("live agent deploys a token to disk via the console (full loop)", async () => {
    // Removed on any exit of the suite, too (the home holds the agent's key).
    const home = makeTempDir("f0-agent-home-");
    // An unpredictable name, made here: the agent plants into it (it accepts an existing directory).
    const targetDir = makeTempDir("f0-deploy-");
    const bin = path.join(RELEASE_DIR, "f0-deception-agent");
    const api = process.env.F0_E2E_API ?? "http://127.0.0.1:18443";
    // a file-bearing token to deploy
    const tok = await apiJson("/api/v1/tokens", {
      method: "POST",
      body: JSON.stringify({ type: "word_doc", memo: `e2e-deploy-${RUN}` }),
    });
    // The real binary enrolls under this machine's hostname, which an
    // earlier run that stopped before its clean-up may have left enrolled:
    // enrolling it again is refused (409) until its window is opened.
    const host = os.hostname();
    const stale = (await apiJson("/api/v1/agents")).find((a) => a.hostname === host);
    if (stale) await apiJson(`/api/v1/agents/${stale.id}/reenroll`, { method: "POST" });
    // spawn the real agent binary in an isolated HOME
    // Guarded: killed on any exit of this suite, also one that skips the finally.
    const child = guard(
      spawn(bin, ["--server", api, "--enroll", ENROLL], {
        env: { ...process.env, HOME: home },
        stdio: ["ignore", "ignore", "ignore"],
        detached: true,
      }),
      { group: true },
    );
    let spawnError = null;
    child.on("error", (err) => (spawnError = err));
    try {
      // Wait for the agent to appear in the fleet with this host's name and
      // report its host-write record (its first heartbeat): the API sends
      // no deployment to an agent that has reported none (409 agent_too_old).
      let agentRow;
      for (let i = 0; i < 60; i++) {
        const agents = await apiJson("/api/v1/agents");
        agentRow = agents.find((a) => a.hostname === host);
        if (agentRow?.hostWrites?.state === "ok") break;
        await new Promise((r) => setTimeout(r, 500));
      }
      if (!agentRow) throw new Error(spawnError ? `the agent did not start: ${spawnError.message}` : "live agent did not enroll");
      if (agentRow.hostWrites?.state !== "ok") {
        throw new Error(`live agent reported no ok host-write record within 30 s (${JSON.stringify(agentRow.hostWrites ?? null)})`);
      }

      // drive the console: drawer -> deploy token to host
      await page.reload();
      await row(page, host).first().click();
      await page.waitForSelector("text=Deploy token to host");
      const drawer = page.getByRole("dialog");
      await drawer.getByRole("combobox").first().click();
      await page.getByRole("option", { name: new RegExp(`e2e-deploy-${RUN}`) }).click();
      // No directory is filled in for the operator (create-only host writes).
      await drawer.getByLabel("Target directory", { exact: true }).fill(targetDir);
      await drawer.getByRole("button", { name: "deploy", exact: true }).click();
      await page.waitForSelector("text=queued");

      // the agent plants the file within a couple of heartbeats
      const planted = path.join(targetDir, "quarterly_report.docx");
      let found = false;
      for (let i = 0; i < 30; i++) {
        if (existsSync(planted)) {
          found = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 1000));
      }
      if (!found) throw new Error("artifact never landed on disk");
      const magic = readFileSync(planted).subarray(0, 2).toString("latin1");
      if (magic !== "PK") throw new Error(`planted file is not a docx (magic ${magic})`);

      // and the drawer reports the completed deployment
      let done = false;
      for (let i = 0; i < 20; i++) {
        await drawer.getByTitle("refresh deployments").click();
        if ((await drawer.getByText("done", { exact: true }).count()) > 0) {
          done = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 1000));
      }
      if (!done) throw new Error("deployment never marked done in the UI");
      await page.keyboard.press("Escape");

      // clean up: retire the live agent + wipe the planted dir
      await apiJson(`/api/v1/agents/${agentRow.id}`, { method: "DELETE" });
      rmSync(targetDir, { recursive: true, force: true });
    } finally {
      killTree(child, "SIGTERM");
      rmSync(home, { recursive: true, force: true });
    }
  });

  await check("operator-typed labels and a certificate subject show hidden characters as code points", async () => {
    // Stubbed lists: an enrollment token, a release key and a certificate
    // whose label (and subject) hold a right-to-left override and a
    // zero-width space; deleting the key is stubbed too, for its toast.
    const label = `e2e-\u202Elbl\u200B-${RUN}`;
    const subject = `CN=e2e\u202Esubj-${RUN}`;
    const at = new Date().toISOString();
    const ctx = await signedInContext(browser);
    watch429(ctx);
    try {
      const p = await ctx.newPage();
      p.setDefaultTimeout(10_000);
      await p.route(
        (url) => url.pathname === "/api/v1/enrollment-tokens",
        (route) =>
          route.request().method() === "GET"
            ? route.fulfill({ json: [{ id: "etk_e2einert", label, expiresAt: null, lastUsedAt: null, uses: 0, createdAt: at }] })
            : route.fallback(),
      );
      await p.route(
        (url) => url.pathname === "/api/v1/release-keys",
        (route) =>
          route.request().method() === "GET"
            ? route.fulfill({ json: [{ id: "rk_e2einert", label, publicKey: "e2e-public-key", createdAt: at }] })
            : route.fallback(),
      );
      await p.route(
        (url) => url.pathname === "/api/v1/release-keys/rk_e2einert",
        (route) => route.fulfill({ json: { ok: true } }),
      );
      await p.route(
        (url) => url.pathname === "/api/v1/codesign-certs",
        (route) =>
          route.request().method() === "GET"
            ? route.fulfill({ json: [{ id: "csc_e2einert", label, subject, issuer: subject, notAfter: at, createdAt: at }] })
            : route.fallback(),
      );
      const inert = (where, text, ...cps) => {
        for (const cp of cps) if (!text.includes(cp)) throw new Error(`${where}: ${cp} not shown in "${text}"`);
        if (/[\u202E\u200B]/.test(text)) throw new Error(`${where}: a hidden character is on the page as itself`);
      };
      await p.goto(`${CONSOLE}/agents`);
      await p.getByText(`subj-${RUN}`).first().waitFor();

      // The release key: its badge, and its entry in the signing menu.
      const keyRow = p.locator("div.flex.items-center.gap-3", { hasText: "rk_e2einert" }).first();
      inert("release key badge", (await keyRow.locator("div,span").first().textContent()) ?? "", "U+202E", "U+200B");
      await p.locator("div.border-t").getByRole("combobox").click();
      const option = p.getByRole("option", { name: /rk_e2einert/ });
      inert("signing menu", (await option.textContent()) ?? "", "U+202E", "U+200B");
      await p.keyboard.press("Escape");

      // The certificate: label and subject, as text and in the subject's title.
      const certRow = p.locator("div.flex.items-center.gap-3", { hasText: `subj-${RUN}` }).first();
      const certText = (await certRow.textContent()) ?? "";
      inert("certificate row", certText, "U+202E", "U+200B");
      const title = (await certRow.locator("span[title]").first().getAttribute("title")) ?? "";
      inert("certificate subject title", title, "[U+202E]");

      // The deleted key's toast.
      await keyRow.getByRole("button", { name: "delete", exact: true }).click();
      await keyRow.getByRole("button", { name: "confirm delete" }).click();
      const toast = p.locator("[data-sonner-toast]", { hasText: "deleted" }).filter({ hasText: "lbl" }).first();
      await toast.waitFor();
      const toastText = (await toast.textContent()) ?? "";
      inert("key deleted toast", toastText, "[U+202E]", "[U+200B]");

      // The enrollment token, in the Add agent dialog's managed list.
      await p.getByRole("button", { name: "Add agent" }).click();
      const dialog = p.getByRole("dialog");
      const tokRow = dialog.locator("div.flex.items-center.gap-3", { hasText: "use(s)" }).first();
      await tokRow.waitFor();
      inert("enrollment token badge", (await tokRow.textContent()) ?? "", "U+202E", "U+200B");
    } finally {
      await ctx.close();
    }
  });

  await check("suite cleans up its generated keys and certs", async () => {
    const keys = await apiJson("/api/v1/release-keys");
    for (const k of keys.filter((x) => x.label === KEY_LABEL)) {
      await apiJson(`/api/v1/release-keys/${k.id}`, { method: "DELETE" });
    }
    const certs = await apiJson("/api/v1/codesign-certs");
    for (const c of certs.filter((x) => x.label === `e2e-cert-${RUN}`)) {
      await apiJson(`/api/v1/codesign-certs/${c.id}`, { method: "DELETE" });
    }
    const keysAfter = await apiJson("/api/v1/release-keys");
    if (keysAfter.some((x) => x.label === KEY_LABEL)) throw new Error("release key not deleted");
    const certsAfter = await apiJson("/api/v1/codesign-certs");
    if (certsAfter.some((x) => x.label === `e2e-cert-${RUN}`)) throw new Error("cert not deleted");
  });

  await check("retire removes the agent after the danger confirm", async () => {
    await row(page, HOST).click();
    await page.waitForSelector("text=Danger zone");
    await page.getByText("retire agent…").click();
    await page.getByRole("button", { name: "retire agent", exact: true }).click();
    await page.waitForSelector("text=agent retired");
    await page.waitForTimeout(800);
    if ((await row(page, HOST).count()) !== 0) throw new Error("agent still in table");
    // Its key must be dead now: a retired agent is told so definitively (410
    // Gone, so it stops its sensors), not 401 as for a wrong key.
    const hb = await fetchPaced(`${process.env.F0_E2E_API ?? "http://127.0.0.1:18443"}/api/v1/agent/heartbeat`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${seeded.agent_key}` },
      body: JSON.stringify({ agent_id: seeded.agent_id }),
    });
    if (hb.status !== 410) throw new Error(`heartbeat after retire: ${hb.status} != 410`);
  });
} finally {
  await browser.close();
  if (csp) csp.stop();
  for (const a of [states.reporting, states.silent, ...extraAgents]) {
    await apiJson(`/api/v1/agents/${a.agentId}`, { method: "DELETE" }).catch(() => {});
  }
  for (const id of extraTokens) {
    await apiJson(`/api/v1/tokens/${id}`, { method: "DELETE" }).catch(() => {});
  }
}

if (summarize("agent UI checks") > 0) process.exit(1);
