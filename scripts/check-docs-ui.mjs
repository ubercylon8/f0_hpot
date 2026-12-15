// SPDX-License-Identifier: Apache-2.0
// Serve the built site first. Pass its full base URL, including a subpath if set.
import assert from "node:assert/strict";
import { chromium } from "playwright";

const base = new URL(process.argv[2] || "http://localhost:3000/");
if (!base.pathname.endsWith("/")) base.pathname += "/";
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
try {
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  const visit = async path => {
    const response = await page.goto(new URL(path, base).href);
    assert.ok(response.ok(), path);
    await page.locator("h1").first().waitFor();
  };
  for (const width of [375, 1360]) {
    await page.setViewportSize({ width, height: 860 });
    for (const path of ["", "first-incident", "sensors", "architecture", "how-it-works", "reference"]) {
      await visit(path);
      if (path === "architecture") {
        await page.locator("article svg[aria-roledescription]").nth(2).waitFor();
      }
      if (path === "how-it-works") {
        await page.getByRole("button", { name: "SSH sensor" }).press("Enter");
        await page.getByRole("button", { name: /Validate/ }).press("Enter");
        await page.getByText(/checks the agent’s identity/).waitFor();
      }
      if (path === "reference") {
        await page.getByLabel("Filter operations").fill("getAgentBootstrap");
        await page.locator(".contract summary").first().press("Enter");
        await page.locator(".contract pre").first().waitFor();
      }
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width, path);
    }
    await visit("INSTALL#production-checklist");
    await page.waitForURL(/\/checklist\/?$/);
  }
  assert.deepEqual(errors, []);
} finally {
  await browser.close();
}
