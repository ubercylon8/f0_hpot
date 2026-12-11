/**
 * f0_hpot e2e: systematic UI test of the Agents section.
 *
 * Covers: fleet table rendering, add-agent one-liner dialog, agent drawer
 * (memo edit, sensor editor incl. enable/disable, retire with confirm),
 * release binaries download, and release-signing-key management
 * (generate, list, sign — with a cryptographic verification of the
 * resulting manifest).
 *
 * Needs the demo stack with F0_AGENT_RELEASE_DIR populated (make -C agent
 * release) and F0_ENROLLMENT_TOKEN set on the API.
 *
 *   F0_E2E_KEY=f0k_... node scripts/e2e/agents-ui.mjs
 */
import { createPublicKey, verify } from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import os from "node:os";
import path from "node:path";
import {
  CONSOLE,
  apiJson,
  launchBrowser,
  loginPage,
  makeReporter,
  requireKey,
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

const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

async function check(name, fn) {
  try {
    await fn();
    report(name, true);
  } catch (err) {
    report(name, false, err instanceof Error ? err.message : String(err));
  }
}

async function seed() {
  const res = await fetch(`${process.env.F0_E2E_API ?? "http://127.0.0.1:18443"}/api/v1/agent/enroll`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      enrollment_token: process.env.F0_E2E_ENROLL ?? "demo-enroll-token",
      hostname: HOST,
      platform: "linux/amd64",
      version: "1.4.2",
    }),
  });
  if (!res.ok) throw new Error(`enroll failed: ${res.status}`);
  return res.json();
}

function row(page, text) {
  return page.locator("tr", { hasText: text }).first();
}

const seeded = await seed();
const browser = await launchBrowser();
const page = await loginPage(browser);
try {
  await page.goto(`${CONSOLE}/agents`);
  await page.waitForSelector("text=Honeypot fleet, sensors, and releases");

  await check("fleet table renders agents with platform, sensors, status", async () => {
    await row(page, HOST).waitFor();
    const r = row(page, HOST);
    await r.locator("text=linux/amd64").waitFor();
    await r.locator("text=online").waitFor();
  });

  await check("add-agent dialog shows the install one-liner with enrollment token", async () => {
    await page.getByRole("button", { name: "Add agent" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.waitFor();
    const enroll = process.env.F0_E2E_ENROLL ?? "demo-enroll-token";
    await dialog.locator(`code:has-text("${enroll}")`).waitFor();
    await dialog.locator(`code:has-text("--install")`).waitFor();
    await dialog.getByTitle("copy one-liner").waitFor();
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
      const r = await fetch(`${process.env.F0_E2E_API ?? "http://127.0.0.1:18443"}/api/v1/agent/enroll`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          enrollment_token: process.env.F0_E2E_ENROLL ?? "demo-enroll-token",
          hostname: h,
          platform: "linux/amd64",
        }),
      });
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

  await check("releases card lists all 5 platform binaries", async () => {
    for (const f of ["linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64", "windows-amd64.exe"]) {
      await page.locator(`text=f0-deception-agent-${f}`).first().waitFor();
    }
    await page.locator("text=signed release manifest present").waitFor();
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
    const sigDir = mkdtempSync(path.join(tmpdir(), "f0-sig-"));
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

  await check("live agent deploys a token to disk via the console (full loop)", async () => {
    const home = mkdtempSync(path.join(tmpdir(), "f0-agent-home-"));
    const targetDir = `/tmp/f0deploy-${RUN}`;
    const bin = path.join(RELEASE_DIR, "f0-deception-agent");
    const api = process.env.F0_E2E_API ?? "http://127.0.0.1:18443";
    const enroll = process.env.F0_E2E_ENROLL ?? "demo-enroll-token";
    // a file-bearing token to deploy
    const tok = await apiJson("/api/v1/tokens", {
      method: "POST",
      body: JSON.stringify({ type: "word_doc", memo: `e2e-deploy-${RUN}` }),
    });
    // spawn the real agent binary in an isolated HOME
    const child = spawn(bin, ["--server", api, "--enroll", enroll], {
      env: { ...process.env, HOME: home },
      stdio: ["ignore", "ignore", "ignore"],
    });
    try {
      // wait for the agent to appear in the fleet with this host's name
      const host = os.hostname();
      let agentRow;
      for (let i = 0; i < 20; i++) {
        const agents = await apiJson("/api/v1/agents");
        agentRow = agents.find((a) => a.hostname === host);
        if (agentRow) break;
        await new Promise((r) => setTimeout(r, 500));
      }
      if (!agentRow) throw new Error("live agent did not enroll");

      // drive the console: drawer -> deploy token to host
      await page.reload();
      await row(page, host).first().click();
      await page.waitForSelector("text=Deploy token to host");
      const drawer = page.getByRole("dialog");
      await drawer.getByRole("combobox").first().click();
      await page.getByRole("option", { name: new RegExp(`e2e-deploy-${RUN}`) }).click();
      await drawer.getByPlaceholder("/tmp/f0-tokens").fill(targetDir);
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
      child.kill();
      rmSync(home, { recursive: true, force: true });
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
    const hb = await fetch(`${process.env.F0_E2E_API ?? "http://127.0.0.1:18443"}/api/v1/agent/heartbeat`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${seeded.agent_key}` },
      body: JSON.stringify({ agent_id: seeded.agent_id }),
    });
    if (hb.status !== 410) throw new Error(`heartbeat after retire: ${hb.status} != 410`);
  });
} finally {
  await browser.close();
}

if (summarize("agent UI checks") > 0) process.exit(1);
