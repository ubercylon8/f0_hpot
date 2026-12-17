/**
 * f0_hpot e2e: systematic UI test of every token type.
 *
 * Drives the real console (Playwright) through creation, per-type
 * configuration, and artifact download — from BOTH the create dialog and
 * the detail drawer — then fires the attacker-facing gateway URL and
 * confirms an incident was recorded (for HTTP-triggerable types). A cloud
 * decoy (aws_keys, azure_config) is also armed through its form, which
 * must keep the pasted secret nowhere once it is sent, and its credentials
 * file downloaded.
 *
 * Then the list's organisation: a token made with tags, an owner, a
 * placement and a past review date shows them and is "review due"; the
 * review-due switch, a two-tag filter (every one must match) and a search
 * by placement find it; tags added to and removed from a selection; a bulk
 * add past 16 tags refused in the API's words with nothing changed; and
 * "load more" past the first 100 rows.
 *
 * Prerequisites: demo stack running (api + gateway + vite console) and a
 * console API key.
 *
 *   F0_E2E_KEY=f0k_... pnpm e2e
 *
 * Env overrides: F0_E2E_CONSOLE (http://localhost:5173),
 * F0_E2E_API (http://127.0.0.1:18443), F0_E2E_GATEWAY
 * (http://localhost:18080), F0_E2E_CHROMIUM (/usr/bin/chromium).
 */
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import {
  API,
  CONSOLE,
  KEY,
  answerStepUp,
  apiJson,
  agentBeat, enrollAgent,
  gwFetch,
  launchBrowser,
  loginPage,
  madeCloudKey,
  makeReporter,
  requireKey,
  settle,
  waitForIncident,
  waitForRateBudget,
} from "./lib.mjs";

requireKey();
await waitForRateBudget();
const { report, summarize } = makeReporter();

/** Chrome mutates suggested filenames: leading dots are stripped from
 *  dotfiles and ".txt" is appended to extension-less text/plain files. */
function nameMatches(expected, actual) {
  return (
    expected === actual ||
    actual === expected.replace(/^\./, "") ||
    actual === `${expected}.txt` ||
    actual === `${expected.replace(/^\./, "")}.txt`
  );
}

function downloadNamesMatch(expected, actual) {
  return (
    expected.length === actual.length &&
    expected.every((e, i) => nameMatches(e, actual[i] ?? ""))
  );
}

/** Tiny static site used as the cloned_website target. */
function startCloneSite() {
  const srv = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/html" });
    res.end("<html><head><title>Corp SSO</title></head><body><h1>Sign in</h1></body></html>");
  });
  return new Promise((resolve) => {
    srv.listen(0, "127.0.0.1", () => resolve({ srv, port: srv.address().port }));
  });
}

const PNG_1PX = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
  "base64",
);

/** Per-type matrix. downloads = expected filenames in artifact order. */
const TYPES = [
  { id: "web_bug", label: "Web Bug", downloads: [], trigger: (id) => [`/${id}/pixel.gif`, 200] },
  { id: "mcp_config", label: "MCP Configuration", downloads: ["inventory.mcp.json"], trigger: (id) => [`/${id}/mcp`, 405] },
  { id: "audit_watch", label: "Audit watch", downloads: [] },
  { id: "api_bearer", label: "API Bearer", downloads: ["inventory-api.json"], trigger: (id) => [`/${id}/bearer`, 401] },
  { id: "custom_image", label: "Custom Image", downloads: [], upload: true, trigger: (id) => [`/${id}/image`, 200] },
  { id: "dns", label: "DNS Token", downloads: [] },
  { id: "email", label: "Unique Email", downloads: [] },
  { id: "qr_code", label: "QR Code", filename: "e2e-wifi-qr.png", downloads: ["e2e-wifi-qr.png"], trigger: (id) => [`/${id}/qr`, 200] },
  { id: "word_doc", label: "Word Document", filename: "e2e-board-pack.docx", downloads: ["e2e-board-pack.docx"], trigger: (id) => [`/${id}/pixel.gif`, 200] },
  { id: "excel_doc", label: "Excel Workbook Link", filename: "e2e-figures.xlsx", downloads: ["e2e-figures.xlsx"], trigger: (id) => [`/${id}/pixel.gif`, 200] },
  { id: "pdf_doc", label: "PDF Document", filename: "e2e-confidential.pdf", downloads: ["e2e-confidential.pdf"], trigger: (id) => [`/${id}/pixel.gif`, 200] },
  { id: "windows_folder", label: "Windows Folder", downloads: [] },
  { id: "cloned_website", label: "Decoy Website", clone: true, downloads: [], trigger: (id) => [`/${id}/site`, 200, "pixel.gif"] },
  { id: "sql_injection", label: "SQL Injection Canary", filename: "e2e-rules.conf", serverKind: "apache", decoyPath: "/e2e-search.php", downloads: ["e2e-rules.conf"], trigger: (id) => [`/${id}/sqli`, 200] },
  { id: "sensitive_cmd", label: "Decoy Command Output", cmdName: "cat /etc/shadow", downloads: [], trigger: (id) => [`/${id}/cmd/cat_etc_shadow`, 200, "root:"] },
  { id: "fast_redirect", label: "Fast Redirect", targetUrl: "https://example.com/landing", downloads: [], trigger: (id) => [`/${id}/r`, 302] },
  // A cloud decoy's only stored file is its readme: the module and the
  // credentials file come from the cloud section (cloudCheck), not artifacts.
  { id: "aws_keys", label: "AWS Key Decoy", downloads: ["aws_decoy_readme.txt"], cloud: "aws", trigger: (id) => [`/${id}/aws`, 200] },
  { id: "azure_config", label: "Azure SP Decoy", downloads: ["azure_decoy_readme.txt"], cloud: "azure", trigger: (id) => [`/${id}/azure`, 200] },
  // A directory account: made by the script the operator runs, never by the product; no gateway trigger.
  { id: "ad_account", label: "AD Account", ad: true, downloads: ["create-account.ps1", "remove-account.ps1"] },
  { id: "honeypot", label: "Honeypot Link", downloads: [] },
];

const RUN_AD = Date.now().toString(36).slice(-6);

async function createViaUi(page, t, clonePort) {
  // Defensive: a previous iteration may have left a dialog/drawer open
  // (radix overlays can swallow the "New token" click mid-animation).
  if (await page.getByRole("dialog").count()) {
    await page.keyboard.press("Escape");
    await settle(page);
  }
  await page.getByRole("button", { name: "New token" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.waitFor();
  const guided = t.id === "word_doc";
  if (guided) await dialog.getByRole("button", { name: "Guided setup" }).click();
  const typeSelect = dialog.getByRole("combobox").first();
  if (t.id === "audit_watch") {
    await dialog.getByRole("button", { name: "Guided setup" }).click();
    await dialog.getByRole("searchbox", { name: "Search token catalog" }).fill("S3");
    await dialog.getByRole("button", { name: "S3 bucket" }).click();
    await dialog.getByLabel("AWS account ID").fill("test-account");
    await dialog.getByLabel("CloudTrail bucket name").fill("sample-decoy");
    await dialog.getByPlaceholder("a short note").fill("e2e audit_watch");
    await dialog.getByRole("button", { name: "Review artifact" }).click();
    await dialog.getByRole("button", { name: "Create token" }).click();
    await page.waitForSelector("text=ready", { timeout: 15000 });
    return;
  }
  await typeSelect.click();
  await page.getByRole("option", { name: t.label, exact: true }).click();
  if (guided) await dialog.getByRole("button", { name: "Configure token" }).click();
  if (t.targetUrl) await dialog.getByPlaceholder("https://target.example.com/").fill(t.targetUrl);
  if (t.clone) await dialog.getByPlaceholder("https://target.example.com/").fill(`http://127.0.0.1:${clonePort}/`);
  if (t.decoyPath) await dialog.getByPlaceholder("/search.php").fill(t.decoyPath);
  if (t.serverKind) {
    await dialog.getByRole("combobox").nth(1).click();
    await page.getByRole("option", { name: t.serverKind, exact: true }).click();
  }
  if (t.cmdName) {
    await dialog.getByRole("combobox").nth(1).click();
    await page.getByRole("option", { name: t.cmdName, exact: true }).click();
  }
  if (t.ad) {
    // Only the kind's own fields show: a Kerberoastable account asks for an SPN, not a DNS host name.
    if ((await dialog.getByLabel("DNS host name").count()) !== 0) throw new Error("the DNS host name shows for a kerberoast account");
    await dialog.getByLabel("Account name").fill(`svc-e2e${RUN_AD}`);
    await dialog.getByLabel("Service principal name").fill("MSSQLSvc/db1.example.test:1433");
  }
  if (t.filename) await dialog.getByPlaceholder("e.g. Q4-board-pack.docx").fill(t.filename);
  await dialog.getByPlaceholder("a short note").fill(`e2e ${t.id}`);
  if (guided) {
    await dialog.getByRole("button", { name: "Review artifact" }).click();
    await dialog.getByText(t.filename, { exact: true }).waitFor();
    await dialog.getByRole("button", { name: "Back", exact: true }).click();
    if ((await dialog.getByPlaceholder("e.g. Q4-board-pack.docx").inputValue()) !== t.filename) throw new Error("lost filename");
    await dialog.getByRole("button", { name: "Review artifact" }).click();
  }
  await dialog.getByRole("button", { name: "Create token" }).click();
  await page.waitForSelector("text=ready", { timeout: 15_000 });
}

/** Download every file artifact visible in the current dialog/drawer. */
async function downloadAll(page, expected) {
  const got = [];
  for (let i = 0; i < expected.length; i++) {
    const dlPromise = page.waitForEvent("download", { timeout: 10_000 });
    await page.getByTitle("download").nth(i).click();
    const dl = await dlPromise;
    got.push(dl.suggestedFilename());
  }
  return got;
}

/** The console's words for a gateway origin a cloud event cannot reach (lib/cloud.ts). */
const ORIGIN_REFUSED = /The module needs the gateway's public https origin|need a gateway origin on one of the token domains/;

/**
 * The cloud section of the drawer: the state line; the module, downloaded
 * when the stack's gateway origin is an https token domain, else refused in
 * words; the arm form, which empties its secret field when it is sent and
 * keeps the secret nowhere after (not in a field, the page, the address,
 * storage or any API answer but the credentials file's). On an origin the
 * API refuses (the demo stack's http://localhost:18080), the arm is refused
 * in the same words and nothing more can run: the check says so. Else the
 * key is armed, focus moves to the state line, and the credentials file
 * carries the key.
 */
async function cloudCheck(page, provider) {
  const section = page.getByTestId("cloud-decoy");
  const state = section.getByTestId("cloud-state");
  const result = section.getByTestId("cloud-result");
  await state.getByText("Not armed: apply the module and paste the key back. Until then nothing can use this decoy.").waitFor();
  if ((await section.getByRole("button", { name: "Download credentials file" }).count()) !== 0) {
    throw new Error("the credentials file is offered before arming");
  }
  await section.getByRole("button", { name: "Download Terraform module" }).click();
  // A download is a reveal: asked for the key when the sign-in is over 5 minutes old.
  await answerStepUp(page, KEY, 5000);
  const moduleSaid = result.getByText(/^Downloaded main\.tf\.$/).or(result.getByRole("alert").filter({ hasText: ORIGIN_REFUSED }));
  await moduleSaid.first().waitFor();
  const originRefused = ORIGIN_REFUSED.test((await result.textContent()) ?? "");

  const key = madeCloudKey(provider);
  const answers = [];
  const onAnswer = async (res) => {
    const url = new URL(res.url());
    if (url.pathname.startsWith("/api/") && !url.pathname.endsWith("/cloud/credentials")) {
      answers.push(await res.text().catch(() => ""));
    }
  };
  /** Whether the secret is anywhere the page keeps: its markup, a field, the title, the address or storage. */
  const kept = () =>
    page.evaluate((secret) => {
      const all = [document.documentElement.outerHTML, document.title, location.href];
      for (const el of document.querySelectorAll("input, textarea")) all.push(el.value);
      for (const store of [localStorage, sessionStorage]) {
        for (let n = 0; n < store.length; n++) all.push(store.key(n) ?? "", store.getItem(store.key(n) ?? "") ?? "");
      }
      return all.join("\n").includes(secret);
    }, key.pasted);
  page.on("response", onAnswer);
  try {
    for (const [label, value] of key.fields) await section.getByLabel(label, { exact: true }).fill(value);
    const secretField = section.getByLabel(key.fields.at(-1)[0], { exact: true });
    if ((await secretField.getAttribute("type")) !== "password") throw new Error("the secret field is not a password input");
    if ((await secretField.getAttribute("autocomplete")) !== "off") throw new Error("the secret field may be saved by the browser");
    await section.getByRole("button", { name: "Arm", exact: true }).click();
    if (originRefused) {
      // The arm is refused in the module's words, marks no field, and keeps the secret nowhere.
      await result.getByRole("alert").filter({ hasText: ORIGIN_REFUSED }).waitFor();
      if ((await secretField.inputValue()) !== "") throw new Error("the secret field still holds the secret");
      if ((await secretField.getAttribute("aria-invalid")) === "true") throw new Error("an origin refusal marks the secret field invalid");
      if (await kept()) throw new Error("the secret is still in the page, a field, the address or storage");
      await state.getByText(/^Not armed/).waitFor();
      if ((await section.getByRole("button", { name: "Download credentials file" }).count()) !== 0) {
        throw new Error("the credentials file is offered after a refused arm");
      }
      if (answers.some((a) => a.includes(key.pasted))) throw new Error("an API answer carried the secret");
      console.log(`  note: ${provider}: the stack's gateway origin is no https token domain, so the armed path (credentials file) was not run`);
      return;
    }
    await state.getByText(`Armed with key ${key.keyId} since`).waitFor();
    await result.getByText("Armed: the key is stored, and the state line names its key id.").waitFor();
    if ((await secretField.inputValue()) !== "") throw new Error("the secret field still holds the secret");
    const focused = await page.evaluate(() => document.activeElement?.getAttribute("data-testid"));
    if (focused !== "cloud-state") throw new Error(`focus is on ${focused}, not the state line`);
    if (await kept()) throw new Error("the secret is still in the page, a field, the address or storage");

    const dl = page.waitForEvent("download", { timeout: 10_000 });
    await section.getByRole("button", { name: "Download credentials file" }).click();
    await answerStepUp(page, KEY, 5000);
    const file = await dl;
    if (!nameMatches(key.file, file.suggestedFilename())) throw new Error(`credentials saved as ${file.suggestedFilename()}`);
    const body = await readFile(await file.path(), "utf8");
    if (!body.includes(key.keyId) || !body.includes(key.pasted)) throw new Error("the credentials file does not carry the armed key");
    await result.getByText(/^Downloaded /).waitFor();
    if (answers.some((a) => a.includes(key.pasted))) throw new Error("an API answer other than the credentials file carried the secret");
  } finally {
    page.off("response", onAnswer);
  }
}

async function findTokenId(memo) {
  const rows = await apiJson("/api/v1/tokens");
  return rows.find((r) => r.memo === memo)?.id;
}

async function testType(page, t, clonePort) {
  const memo = `e2e ${t.id}`;
  try {
    await createViaUi(page, t, clonePort);
    // create dialog downloads
    const dialogNames = await downloadAll(page, t.downloads);
    if (!downloadNamesMatch(t.downloads, dialogNames)) {
      throw new Error(`dialog downloads ${JSON.stringify(dialogNames)} != expected ${JSON.stringify(t.downloads)}`);
    }
    await page.getByRole("button", { name: "done" }).click();
    await settle(page);

    // row in table + drawer downloads
    const tokenId = await findTokenId(memo);
    if (!tokenId) throw new Error("token not found in list after creation");
    await page.getByText(memo).first().click();
    await page.waitForSelector("text=Incident history", { timeout: 10_000 });
    const drawerNames = await downloadAll(page, t.downloads);
    if (!downloadNamesMatch(t.downloads, drawerNames)) {
      throw new Error(`drawer downloads ${JSON.stringify(drawerNames)} != expected`);
    }

    if (t.id === "audit_watch") {
      const record = { recipientAccountId: "test-account", eventSource: "s3.amazonaws.com", eventName: "GetObject",
        requestParameters: { bucketName: "sample-decoy" }, eventTime: new Date().toISOString() };
      await page.getByLabel("Audit record").setInputFiles({
        name: "fixture.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(record)),
      });
      await page.getByRole("button", { name: "Import matching event" }).click();
      await page.getByText("Incident recorded.", { exact: true }).waitFor();
      await page.getByText("Validation history", { exact: false }).first().click();
      await page.getByLabel("Test client and version").fill("Browser fixture");
      await page.getByLabel("Evidence incident").selectOption({ index: 1 });
      await page.getByRole("button", { name: "Record check" }).click();
      await page.getByText("Check recorded.", { exact: true }).waitFor();
      const coverage = await apiJson("/api/v1/coverage");
      if (!coverage.validation.fixture) throw new Error("fixture check missing from coverage");
    }
    if (t.id === "web_bug") {
      const download = page.waitForEvent("download", { timeout: 10000 });
      await page.getByRole("link", { name: "Download AI retrieval test document" }).click();
      const file = await download;
      const text = await readFile(await file.path(), "utf8");
      if (!text.includes(`/${tokenId}/pixel.gif`) || text.includes("![")) throw new Error("unexpected retrieval fixture");
    }
    if (t.upload) {
      await page.locator('input[type="file"]').setInputFiles({
        name: "e2e-logo.png",
        mimeType: "image/png",
        buffer: PNG_1PX,
      });
      await page.waitForSelector("text=image uploaded", { timeout: 10_000 });
      await page.waitForSelector('img[alt="current bait"]', { timeout: 10_000 });
    }
    if (t.clone) {
      await page.waitForSelector("text=clone ok", { timeout: 10_000 });
    }
    if (t.ad) {
      // The drawer's card: both scripts, the GUID note, and no agent watching yet.
      const card = page.getByTestId("ad-account-card");
      await card.getByRole("button", { name: "Download create script" }).waitFor();
      await card.getByRole("button", { name: "Download remove script" }).waitFor();
      await card.getByText("Keep the GUID the create script prints: the remove script asks for it.").waitFor();
      await card.getByText("no agent watches this account yet").waitFor({ timeout: 10_000 });
    }
    if (t.cloud) {
      // Reported on its own line as well as under the type.
      const name = `arm form hides the secret after submit (${t.cloud})`;
      try {
        await cloudCheck(page, t.cloud);
        report(name, true);
      } catch (err) {
        report(name, false, err instanceof Error ? err.message : String(err));
        throw err;
      }
    }
    await page.keyboard.press("Escape");
    await settle(page);

    if (t.trigger) {
      const [path, wantStatus, contains] = t.trigger(tokenId);
      // cloned pages take a moment to be cached/served; retry briefly.
      let res;
      for (let i = 0; i < 5; i++) {
        res = await gwFetch(path);
        if (res.status === wantStatus) break;
        await new Promise((r) => setTimeout(r, 300));
      }
      if (res.status !== wantStatus) throw new Error(`gateway ${path}: ${res.status} != ${wantStatus}`);
      if (contains) {
        const body = await res.text();
        if (!body.includes(contains)) throw new Error(`gateway ${path}: body missing ${contains}`);
      } else {
        await res.arrayBuffer().catch(() => {});
      }
      if (!(await waitForIncident(tokenId))) throw new Error("no incident recorded after trigger");
    }
    report(t.id, true);
  } catch (err) {
    report(t.id, false, err instanceof Error ? err.message : String(err));
    try {
      await page.screenshot({ path: `/tmp/e2e-fail-${t.id}.png`, fullPage: true });
      console.log(`  screenshot: /tmp/e2e-fail-${t.id}.png`);
    } catch {}
    try { await page.keyboard.press("Escape"); } catch {}
    await settle(page);
    await page.goto(`${CONSOLE}/tokens`);
    await page.waitForSelector("text=New token");
  }
}

// ---- organisation: tags, owner, placement, review date; filters; bulk tags; paging

// Run-unique values: every list below is filtered to this run's tokens.
const RUN = Date.now().toString(36);
const TAG_A = `e2e-a-${RUN}`;
const TAG_B = `e2e-b-${RUN}`;
const TAG_UI = `e2e-ui-${RUN}`;
const TAG_BULK = `e2e-bulk-${RUN}`;
const OWNER_UI = `e2e owner ${RUN}`;
const SEED_OWNER = `e2e-seed-${RUN}`;
const PAGE_OWNER = `e2e-page-${RUN}`;
const PLACEMENT = `e2e placement ${RUN}: behind the finance share's Q4 folder`;
const pastDay = new Date(Date.now() - 30 * 86_400_000);
/** A review date 30 days ago, as the date field takes it (local). */
const PAST_DAY = [pastDay.getFullYear(), pastDay.getMonth() + 1, pastDay.getDate()]
  .map((n, i) => String(n).padStart(i === 0 ? 4 : 2, "0"))
  .join("-");
/** Every token the organisation checks made, deleted at the end. */
const made = [];

async function check(page, name, fn) {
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

async function newToken(body) {
  const t = await apiJson("/api/v1/tokens", { method: "POST", body: JSON.stringify({ type: "web_bug", ...body }) });
  made.push(t.id);
  return t.id;
}

const tokenRow = (page, id) => page.getByTestId("token-row").filter({ hasText: id });

/** The token list at `query` (address parameters), once it has loaded. */
async function tokensAt(page, query = "") {
  await page.goto(`${CONSOLE}/tokens${query ? `?${query}` : ""}`);
  await page.getByTestId("token-count").or(page.getByText("No tokens match the filter.")).first().waitFor();
}

/** Wait until the rows shown are exactly the tokens `ids`; else throw naming what is shown. */
async function rowsAre(page, ids, ms = 10_000) {
  const want = [...ids].sort().join(" ");
  const deadline = Date.now() + ms;
  for (;;) {
    const got = (await page.getByTestId("token-row").locator("td.font-mono").allTextContents()).sort().join(" ");
    if (got === want) return;
    if (Date.now() > deadline) throw new Error(`rows shown: [${got}], expected [${want}]`);
    await page.waitForTimeout(250);
  }
}

async function tagsOf(id) {
  return (await apiJson(`/api/v1/tokens/${id}`)).tags;
}

/** Tick the rows of `ids`, open "add tags…" or "remove tags…" and type `tags`; answers the dialog. */
async function bulkTagDialog(page, ids, mode, tags) {
  for (const id of ids) await page.getByRole("checkbox", { name: `select ${id}`, exact: true }).check();
  await page.getByRole("button", { name: `${mode} tags…`, exact: true }).click();
  const dialog = page.getByRole("dialog", { name: mode === "add" ? "Add tags" : "Remove tags" });
  await dialog.waitFor();
  await dialog.getByLabel("Tags", { exact: true }).fill(tags);
  await dialog.getByRole("button", { name: mode === "add" ? "Add tags" : "Remove tags", exact: true }).click();
  return dialog;
}

async function organisationChecks(page) {
  await waitForRateBudget(170);
  await check(page, "first campaign previews, deploys and retires an agent document", async () => {
    const host = "pack-" + Date.now();
    const a = await enrollAgent(host);
    try {
      await agentBeat(a);
      await page.goto(CONSOLE+"/");
      await page.getByText(/First campaign ·/).waitFor();
      await page.goto(CONSOLE+"/campaigns");
      await page.getByLabel("Owner",{exact:true}).fill("Test operations");
      await page.getByLabel("Expires (local time)").fill("2099-01-01T12:00");
      await page.getByRole("checkbox",{name:new RegExp(host)}).check();
      await page.getByLabel("Directory "+a.agentId).fill("/home/lab/fixtures");
      await page.getByRole("button",{name:"Preview deployment"}).click();
      await page.getByRole("button",{name:"Approve and deploy"}).click();
      await page.getByText(/Waiting for agent confirmation/).waitFor({timeout:6000});
      const [file]=(await agentBeat(a)).deployments;
      if (!file.filename.endsWith("inventory.md")) throw Error("Expected Markdown");
      await agentBeat(a,{deployment_results:[{id:file.id,ok:true}]});
      await page.reload();
      const row=page.locator("article").filter({hasText:host});
      await row.getByText(/active · done/).waitFor();
      const result=(await apiJson("/api/v1/campaigns")).find(r=>r.agent===a.agentId);
      made.push(result.token);
      await fetch((process.env.F0_E2E_GATEWAY ?? "http://localhost:18080")+"/"+result.token+"/pixel.gif");
      await page.waitForTimeout(1200);
      await row.getByRole("button",{name:"Review client evidence"}).click();
      await row.getByText("Document link requested · 1",{exact:true}).waitFor();
      await row.getByRole("button",{name:"Close evidence"}).click();
      await row.getByRole("button",{name:"Retire campaign"}).click();
      await row.getByRole("button",{name:"Pause all and request removal"}).click();
      await row.getByText(/paused · retiring/).waitFor();
      const [removal]=(await agentBeat(a)).removals;
      if (removal.id!==file.id) throw Error("wrong removal");
      await agentBeat(a,{removal_results:[{id:file.id,outcome:"removed"}]});
    } finally {
      await apiJson("/api/v1/agents/"+a.agentId,{method:"DELETE"});
    }
  });
  await check(page, "health displays activity and reads local collector snapshots", async () => {
    await page.goto(CONSOLE+"/coverage");
    await page.getByText("Detection health",{exact:true}).waitFor();
    await page.getByText("Check collector snapshots").click();
    const now = Date.now();
    await page.getByLabel("Collector checkpoints").setInputFiles({name:"test.json",mimeType:"application/json",
      buffer:Buffer.from(JSON.stringify({id:"abc23456",lastSuccess:now,through:now-3600000,seen:12,imported:1,duplicates:0}))});
    await page.getByText(/abc23456 · stale/).waitFor();
  });
  await check(page, "AI pack correlates two gateway events and exports evidence", async () => {
    await tokensAt(page);
    await page.getByText("AI packs and investigations",{exact:true}).click();
    await page.getByLabel("Pack owner").fill("lab");
    await page.getByLabel("Pack placement").fill("sandbox");
    await page.getByRole("button",{name:"Create pack"}).click();
    await page.getByText(/Pack created/).waitFor();
    const tag = await page.getByLabel("Investigation tag").inputValue();
    const tokens = (await apiJson("/api/v1/tokens")).filter(t => t.tags?.includes(tag));
    made.push(...tokens.map(t=>t.id));
    if (tokens.length !== 3) throw Error("expected three tokens");
    const url = type => (process.env.F0_E2E_GATEWAY ?? "http://localhost:18080")+"/"+tokens.find(t=>t.type===type).id;
    await fetch(url("mcp_config")+"/mcp",{method:"POST",headers:{"content-type":"application/json"},
      body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"inventory_status",arguments:{}}})});
    await fetch(url("web_bug")+"/pixel.gif");
    await page.waitForTimeout(1200);
    await page.getByRole("button",{name:"Investigate tag"}).click();
    await page.getByText(/Related activity across tokens/).waitFor();
    await page.getByText(/Explicit activity recorded/).waitFor();
    const download = page.waitForEvent("download");
    await page.getByRole("button",{name:"Export evidence"}).click();
    await (await download).delete();
  });
  let uiId = null;
  await check(page, "a token made with tags, an owner, a placement and a past review date shows them and is review due", async () => {
    await tokensAt(page);
    await page.getByRole("button", { name: "New token" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.waitFor();
    await dialog.getByPlaceholder("a short note").fill(`e2e organised ${RUN}`);
    await dialog.getByLabel("Tags", { exact: true }).fill(`${TAG_UI}, ${TAG_A}`);
    await dialog.getByLabel("Owner", { exact: true }).fill(OWNER_UI);
    await dialog.getByLabel("Placement", { exact: true }).fill(PLACEMENT);
    await dialog.getByLabel("Review date", { exact: true }).fill(PAST_DAY);
    await dialog.getByRole("button", { name: "Create token" }).click();
    await dialog.getByText(/ready$/).waitFor({ timeout: 15_000 });
    uiId = ((await dialog.locator("span.font-mono.text-accent").first().textContent()) ?? "").trim();
    if (!uiId) throw new Error("no token id in the ready dialog");
    made.push(uiId);
    await page.getByRole("button", { name: "done" }).click();
    await settle(page);
    const row = tokenRow(page, uiId);
    await row.waitFor();
    const chips = (await row.getByTestId("token-tag").allTextContents()).map((s) => s.trim());
    if (chips.join(" ") !== [TAG_A, TAG_UI].join(" ")) throw new Error(`the row's tags read [${chips.join(" ")}]`);
    await row.getByTestId("token-owner").getByText(OWNER_UI, { exact: true }).waitFor();
    await row.getByTestId("review-due").getByText("review due", { exact: true }).waitFor();
    const stored = await apiJson(`/api/v1/tokens/${uiId}`);
    if (stored.placement !== PLACEMENT || stored.owner !== OWNER_UI || stored.reviewDue !== true) {
      throw new Error(`stored: owner ${stored.owner}, placement ${stored.placement}, reviewDue ${stored.reviewDue}`);
    }
  });

  // Tokens of this run, made through the API: A has both tags, B and C one each, D 15.
  const seedA = await newToken({ memo: `e2e seed a ${RUN}`, owner: SEED_OWNER, tags: [TAG_A, TAG_B] });
  const seedB = await newToken({ memo: `e2e seed b ${RUN}`, owner: SEED_OWNER, tags: [TAG_A] });
  const seedC = await newToken({ memo: `e2e seed c ${RUN}`, owner: SEED_OWNER, tags: [TAG_B] });
  const fifteen = Array.from({ length: 15 }, (_, i) => `e2e-d${i}-${RUN}`);
  const seedD = await newToken({ memo: `e2e seed d ${RUN}`, owner: SEED_OWNER, tags: fifteen });

  await check(page, "the review-due switch lists it, and not a token with no review date", async () => {
    if (!uiId) throw new Error("no token was made through the dialog");
    await tokensAt(page);
    await tokenRow(page, seedA).waitFor();
    await page.getByRole("switch", { name: "review due" }).click();
    await page.waitForURL(/[?&]review=due/);
    await tokenRow(page, uiId).waitFor();
    await tokenRow(page, seedA).waitFor({ state: "detached" });
    const rows = await page.getByTestId("token-row").count();
    const due = await page.getByTestId("token-row").getByTestId("review-due").count();
    if (rows !== due) throw new Error(`${rows} rows under review due, ${due} of them marked due`);
  });

  await check(page, "a filter of two tags lists only the tokens carrying both", async () => {
    await tokensAt(page);
    await page.getByLabel("Tags (every one must match)", { exact: true }).fill(`${TAG_A} ${TAG_B}`);
    await page.waitForURL((url) => url.searchParams.getAll("tag").sort().join(" ") === [TAG_A, TAG_B].join(" "));
    // Not B (TAG_A only), C (TAG_B only) or the dialog's token (TAG_A and another).
    await rowsAre(page, [seedA]);
  });

  await check(page, "the search finds a token by its placement text", async () => {
    if (!uiId) throw new Error("no token was made through the dialog");
    await tokensAt(page);
    await page.getByPlaceholder("search id, memo, owner, placement or AD account name…").fill(`placement ${RUN}: behind`);
    await rowsAre(page, [uiId]);
  });

  await check(page, "tags added to two selected tokens, then removed from them", async () => {
    await tokensAt(page, `owner=${SEED_OWNER}`);
    await rowsAre(page, [seedA, seedB, seedC, seedD]);
    let dialog = await bulkTagDialog(page, [seedB, seedC], "add", TAG_BULK);
    await page.getByText("2 token(s) changed").first().waitFor();
    await dialog.waitFor({ state: "hidden" });
    for (const id of [seedB, seedC]) await tokenRow(page, id).getByTestId("token-tag").getByText(TAG_BULK, { exact: true }).waitFor();
    const after = await Promise.all([seedA, seedB, seedC, seedD].map(tagsOf));
    if (after.map((t) => t.includes(TAG_BULK)).join() !== "false,true,true,false") throw new Error(`tags after the add: ${JSON.stringify(after)}`);
    // The selection is kept: remove from the same two.
    await page.getByRole("button", { name: "remove tags…", exact: true }).click();
    dialog = page.getByRole("dialog", { name: "Remove tags" });
    await dialog.getByLabel("Tags", { exact: true }).fill(TAG_BULK);
    await dialog.getByRole("button", { name: "Remove tags", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    for (const id of [seedB, seedC]) await tokenRow(page, id).getByText(TAG_BULK).waitFor({ state: "detached" });
    const removed = await Promise.all([seedB, seedC].map(tagsOf));
    if (removed.some((t) => t.includes(TAG_BULK))) throw new Error(`tags after the remove: ${JSON.stringify(removed)}`);
  });

  await check(page, "a bulk add past 16 tags is refused in the API's words and changes nothing", async () => {
    await tokensAt(page, `owner=${SEED_OWNER}`);
    await rowsAre(page, [seedA, seedB, seedC, seedD]);
    const before = await Promise.all([seedB, seedD].map(tagsOf));
    const extra = [`e2e-x1-${RUN}`, `e2e-x2-${RUN}`];
    const dialog = await bulkTagDialog(page, [seedB, seedD], "add", extra.join(" "));
    const shown = ((await dialog.getByTestId("bulk-tags-refused").textContent()) ?? "").trim();
    // The same request, sent straight to the API: what it says is what the console must show.
    const res = await fetch(`${API}/api/v1/tokens/bulk-tags`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${KEY}` },
      body: JSON.stringify({ ids: [seedB, seedD], add: extra, remove: [] }),
    });
    const said = await res.json();
    if (res.status !== 400 || said.error !== "too_many_tags") throw new Error(`the API answered ${res.status} ${JSON.stringify(said)}`);
    if (shown !== said.message) throw new Error(`the console shows "${shown}", the API says "${said.message}"`);
    if (!shown.includes(seedD) || shown.includes(seedB)) throw new Error(`the refusal names the wrong tokens: ${shown}`);
    const after = await Promise.all([seedB, seedD].map(tagsOf));
    if (JSON.stringify(after) !== JSON.stringify(before)) throw new Error(`tags changed: ${JSON.stringify(after)}`);
    await page.keyboard.press("Escape");
    await settle(page);
  });

  await check(page, "a list of 105 shows 100, and load more shows the other 5", async () => {
    const paged = [];
    for (let i = 0; i < 105; i++) paged.push(await newToken({ memo: `e2e page ${i} ${RUN}`, owner: PAGE_OWNER }));
    // The seeding spent the shared rate-limit bucket: let the console start on a fresh one.
    await waitForRateBudget(100);
    await tokensAt(page, `owner=${PAGE_OWNER}`);
    await page.getByTestId("token-count").getByText("showing 100 of 105", { exact: true }).waitFor();
    const first = await page.getByTestId("token-row").count();
    if (first !== 100) throw new Error(`${first} rows before load more`);
    await page.getByRole("button", { name: "load more", exact: true }).click();
    await page.getByTestId("token-count").getByText("showing 105 of 105", { exact: true }).waitFor();
    await rowsAre(page, paged);
    if ((await page.getByRole("button", { name: "load more" }).count()) !== 0) throw new Error("load more is still offered");
  });
}

const { srv: cloneSrv, port: clonePort } = await startCloneSite();
const browser = await launchBrowser();
try {
  const page = await loginPage(browser);
  await page.goto(`${CONSOLE}/tokens`);
  await page.waitForSelector("text=New token");

  for (const t of TYPES) {
    await testType(page, t, clonePort);
  }
  await organisationChecks(page);
} finally {
  await browser.close();
  cloneSrv.close();
  if (made.length > 0) {
    await apiJson("/api/v1/tokens/bulk", { method: "POST", body: JSON.stringify({ ids: made, action: "delete" }) }).catch((err) =>
      console.log(`  note: this run's tokens were not deleted: ${err instanceof Error ? err.message : err}`),
    );
  }
}

if (summarize("token types, cloud arm and organisation checks") > 0) process.exit(1);
