// SPDX-License-Identifier: Apache-2.0
// Use the seeded demo console. Wide tables scroll inside their own viewport.
import { CONSOLE, launchBrowser, makeReporter, requireKey, signedInContext, waitForRateBudget } from "./lib.mjs";

requireKey();
await waitForRateBudget();
const { report, summarize } = makeReporter();
const browser = await launchBrowser();
try {
  const ctx = await signedInContext(browser);
  const page = await ctx.newPage();
  page.setDefaultTimeout(10_000);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(CONSOLE);
  const menu = page.getByRole("button", { name: "Menu", exact: true });
  await menu.click();
  const nav = page.getByRole("dialog", { name: "Console navigation" });
  await nav.getByRole("link", { name: "Tokens", exact: true }).click();
  await page.waitForURL("**/tokens");
  await nav.waitFor({ state: "hidden" });
  report("mobile navigation opens a page and closes the drawer", await menu.isVisible());
  await menu.click();
  await nav.waitFor();
  await page.keyboard.press("Escape");
  await nav.waitFor({ state: "hidden" });
  report("Escape returns focus to the menu", await menu.evaluate(el => el === document.activeElement));

  for (const path of ["", "tokens", "incidents", "sources", "coverage", "agents", "breadcrumbs", "channels", "audit", "settings"]) {
    await page.goto(CONSOLE + "/" + path);
    await page.locator("main h1").first().waitFor();
    await page.waitForLoadState("networkidle");
    report("loaded " + (path || "dashboard"), new URL(page.url()).pathname === "/" + path);
    if (path === "incidents") {
      for (const name of ["Severity", "Token type", "Acknowledgement status"]) {
        report("named filter " + name, await page.getByRole("combobox", { name, exact: true }).isVisible());
      }
    }
    if (path === "agents") {
      report("named agent checkboxes", await page.getByRole("checkbox", { name: /^Select agent / }).count() > 0);
    }
    for (const width of [320, 390, 768, 1280]) {
      await page.setViewportSize({ width, height: 844 });
      const overflow = await page.evaluate(async () => {
        await document.fonts.ready;
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        return document.documentElement.scrollWidth - innerWidth;
      });
      report((path || "dashboard") + " fits " + width + " px", overflow <= 0, overflow > 0 ? overflow + " px overflow" : "");
    }
  }
} finally {
  await browser.close();
}
if (summarize("responsive console checks")) process.exitCode = 1;
