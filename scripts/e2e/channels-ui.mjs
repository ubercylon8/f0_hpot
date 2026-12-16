/**
 * f0_hpot e2e: systematic UI test of the Alert Channels section.
 *
 * Stands up sink receivers (HTTP, UDP/syslog, minimal SMTP) and drives the
 * real console: add-channel forms per kind, test-delivery against the
 * sinks (proving each sender's wire format end-to-end), endpoint summaries,
 * secret masking, enable/disable with failure-counter reset, error toast
 * on unreachable endpoints, delete, and the empty state. Webhook signing:
 * a new webhook signs with HMAC (no choice offered), a legacy one offers
 * "Switch to HMAC". A failing channel shows its reason class next to its
 * last error, the URL field states its length limit, token tags set on a
 * channel are kept and named on its card, and the BUILT
 * console's Channels page loads under the deployment's
 * Content-Security-Policy (see audit-ui.mjs).
 *
 *   F0_E2E_KEY=f0k_... node scripts/e2e/channels-ui.mjs
 */
import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer as httpCreateServer } from "node:http";
import { createServer as netCreateServer } from "node:net";
import { createSocket } from "node:dgram";
import {
  CONSOLE,
  SEEDED_CHANNELS,
  apiJson,
  builtConsoleUnderCsp,
  createKey,
  driveChannelToFailing,
  ensureSeededChannels,
  gwFetch,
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

async function check(name, fn) {
  try {
    await fn();
    report(name, true);
  } catch (err) {
    report(name, false, err instanceof Error ? err.message : String(err));
  }
}

function startHttpSink() {
  const requests = [];
  const srv = httpCreateServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      requests.push({ method: req.method, url: req.url, headers: req.headers, body });
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
    });
  });
  return new Promise((resolve) =>
    srv.listen(0, "127.0.0.1", () =>
      resolve({ srv, port: srv.address().port, requests }),
    ),
  );
}

function startUdpSink() {
  const messages = [];
  const sock = createSocket("udp4");
  sock.on("message", (msg) => messages.push(msg.toString()));
  return new Promise((resolve) =>
    sock.bind(0, "127.0.0.1", () =>
      resolve({ sock, port: sock.address().port, messages }),
    ),
  );
}

/** Minimal SMTP sink: EHLO/MAIL/RCPT/DATA, captures message bodies. */
function startSmtpSink() {
  const mails = [];
  const srv = netCreateServer((conn) => {
    let inData = false;
    let buf = "";
    let mail = "";
    conn.write("220 sink ESMTP ready\r\n");
    conn.on("data", (chunk) => {
      buf += chunk.toString();
      let idx;
      while ((idx = buf.indexOf("\r\n")) !== -1) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 2);
        if (inData) {
          if (line === ".") {
            inData = false;
            mails.push(mail);
            conn.write("250 queued\r\n");
          } else {
            mail += line + "\n";
          }
          continue;
        }
        const verb = line.split(" ")[0].toUpperCase();
        if (verb === "DATA") {
          conn.write("354 go ahead\r\n");
          inData = true;
          mail = "";
        } else if (verb === "QUIT") {
          conn.write("221 bye\r\n");
          conn.end();
        } else {
          conn.write("250 OK\r\n");
        }
      }
    });
  });
  return new Promise((resolve) =>
    srv.listen(0, "127.0.0.1", () =>
      resolve({ srv, port: srv.address().port, mails }),
    ),
  );
}

/** Wait until `fn()` returns a non-empty array (delivery is async). */
async function until(fn, what, ms = 4000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    const got = fn();
    if (got.length > 0) return got;
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`nothing received: ${what}`);
}

function card(page, text) {
  return page.locator("div.rounded-lg.border", { hasText: text }).first();
}

const http = await startHttpSink();
const udp = await startUdpSink();
const smtp = await startSmtpSink();
const browser = await launchBrowser();
const page = await loginPage(browser);

const SECRET = "e2e-secret-123";
let csp = null;

/** Whether `header` is `t=<unix seconds>,v1=<hex HMAC-SHA256(secret, t + "." + body)>`. */
function validSignature(header, secret, body) {
  const m = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(header ?? "");
  if (!m) return false;
  const want = createHmac("sha256", secret).update(`${m[1]}.${body}`).digest();
  return timingSafeEqual(want, Buffer.from(m[2], "hex"));
}

/** n-th kind-specific input of the dialog (the Label input comes first). */
const field = (d, n) => d.locator("input").nth(n + 1);

async function openAddDialog(kindLabel) {
  await page.getByRole("button", { name: "Add channel" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.waitFor();
  await dialog.getByRole("combobox").first().click();
  await page.getByRole("option", { name: kindLabel, exact: true }).click();
  return dialog;
}

async function addChannel(kindLabel, fill) {
  const dialog = await openAddDialog(kindLabel);
  await dialog.locator("#channel-label").fill(`e2e ${kindLabel}`);
  await fill(dialog);
  await dialog.getByRole("button", { name: "Add channel", exact: true }).click();
  await page.waitForSelector("text=channel added");
}

try {
  await page.goto(`${CONSOLE}/channels`);
  await page.waitForSelector("text=Where incident alerts are delivered");

  await check("email previews display both formats without requesting delivery", async () => {
    const sends = [];
    const observe = request => { if (request.method() === "POST") sends.push(request.url()); };
    page.on("request", observe);
    try {
      await page.getByRole("button", { name: "Preview emails" }).click();
      const dialog = page.getByRole("dialog", { name: "Email previews" });
      const pick = dialog.getByLabel("Notification");
      for (const name of ["Incident", "Single-source digest", "Multiple-source digest", "System alert", "Channel test"]) {
        await pick.selectOption({ label: name });
        await dialog.locator("h1").waitFor();
        if (await dialog.locator("a[href]").count()) throw new Error("live link in email preview");
        await dialog.getByRole("button", { name: "Plain text" }).click();
        if (!(await dialog.locator("pre").innerText()).trim()) throw new Error("empty text preview");
        await dialog.getByRole("button", { name: "HTML" }).click();
      }
      if (sends.length) throw new Error("preview posted a request");
    } finally {
      page.off("request", observe);
      await page.keyboard.press("Escape");
    }
  });

  await check("seeded channels render with endpoint summaries and states", async () => {
    // seed.mjs (or this suite's last check, on an earlier run) made them; no
    // other suite's traffic reaches them, so their states hold in any order.
    const webhook = card(page, `https://${SEEDED_CHANNELS.webhook}`);
    const syslog = card(page, SEEDED_CHANNELS.syslog);
    const email = card(page, SEEDED_CHANNELS.email);
    await webhook.waitFor();
    await syslog.waitFor();
    await email.waitFor();
    // seeded: syslog disabled, email failing against a port nothing listens on
    await syslog.locator("text=disabled").waitFor();
    await email.locator("text=failing since").waitFor();
    // The sender's words now lead the error ("email delivery failed: connect …").
    await email.getByText(/last error: .*connect ECONNREFUSED 127\.0\.0\.1:9/).waitFor();
    await webhook.locator("text=never delivered").waitFor();
    await webhook.locator("text=receives: all severities · all token types · throttled").waitFor();
  });

  await check("a failing channel shows its reason class next to its last error", async () => {
    // The class is the API's word for the failure (the email sender's
    // refused connection reads "other"); the card shows whatever it says.
    const seeded = (await apiJson("/api/v1/alert-channels")).find((c) =>
      JSON.stringify(c.config).includes(SEEDED_CHANNELS.email),
    );
    const cls = seeded?.health.lastErrorClass;
    if (!cls) throw new Error(`no reason class in the read: ${JSON.stringify(seeded?.health)}`);
    const email = card(page, SEEDED_CHANNELS.email);
    await email.getByText(cls, { exact: true }).waitFor();
    await email.getByText(/last error: /).waitFor();
  });

  await check("add dialog refuses an empty label and shows the routing controls", async () => {
    const dialog = await openAddDialog("Webhook");
    await field(dialog, 0).fill("http://127.0.0.1:9/never-created");
    await dialog.getByRole("button", { name: "Add channel", exact: true }).click();
    await page.waitForSelector("text=Label is required");
    if (!(await dialog.isVisible())) throw new Error("dialog closed on an empty label");
    for (const t of ["Label", "Minimum severity", "Token types", "Pipeline health alerts", "Send every incident (no throttling)"]) {
      await dialog.getByText(t, { exact: true }).waitFor();
    }
    const system = dialog.locator("#channel-system");
    const every = dialog.locator("#channel-every");
    if ((await system.getAttribute("aria-checked")) !== "true") throw new Error("health alerts not on by default");
    if ((await every.getAttribute("aria-checked")) !== "false") throw new Error("webhook should be throttled by default");
    // loki is an indexing backend: every-incident defaults on
    await dialog.getByRole("combobox").first().click();
    await page.getByRole("option", { name: "Grafana Loki", exact: true }).click();
    if ((await dialog.locator("#channel-every").getAttribute("aria-checked")) !== "true") {
      throw new Error("loki should default to every incident");
    }
    await page.keyboard.press("Escape");
    await settle(page);
    const channels = await apiJson("/api/v1/alert-channels");
    if (channels.some((c) => JSON.stringify(c.config).includes("never-created"))) {
      throw new Error("a channel was created without a label");
    }
  });

  await check("routing controls: high-only, selected types, every incident shown on the card", async () => {
    const url = `http://127.0.0.1:${http.port}/routed`;
    const dialog = await openAddDialog("Webhook");
    await dialog.locator("#channel-label").fill("routed-pager");
    await field(dialog, 0).fill(url);
    await dialog.getByRole("combobox").nth(1).click();
    await page.getByRole("option", { name: "high", exact: true }).click();
    await dialog.getByLabel("dns", { exact: true }).check();
    await dialog.locator("#channel-every").click();
    await dialog.getByRole("button", { name: "Add channel", exact: true }).click();
    await page.waitForSelector("text=channel added");
    const c = card(page, url);
    await c.locator("text=webhook · routed-pager").waitFor();
    await c.locator("text=receives: high and above · 1 token type · every incident").waitFor();
    const made = (await apiJson("/api/v1/alert-channels")).find((x) => x.config.url === url);
    if (made?.throttle !== false || made.filter?.minSeverity !== "high") {
      throw new Error(`stored routing wrong: ${JSON.stringify(made)}`);
    }
  });

  await check("the add dialog offers no signing choice for a webhook: it is HMAC", async () => {
    const dialog = await openAddDialog("Webhook");
    await dialog.getByText(/x-f0-signature-256/).waitFor();
    // Kind and minimum severity: no third select for the signing.
    const selects = await dialog.getByRole("combobox").count();
    if (selects !== 2) throw new Error(`${selects} selects in the webhook dialog`);
    if ((await dialog.getByText(/legacy/i).count()) !== 0) throw new Error("the dialog mentions the legacy mode");
    await page.keyboard.press("Escape");
    await settle(page);
  });

  await check("the URL field states its 2048-character limit before sending, and shows the API's refusal", async () => {
    const dialog = await openAddDialog("Webhook");
    await dialog.locator("#channel-label").fill("e2e too long");
    await field(dialog, 0).fill(`http://127.0.0.1:9/${"a".repeat(2048)}`);
    await dialog.getByText(/at most 2048 characters/).waitFor();
    let posted = false;
    const watch = (r) => {
      if (r.method() === "POST" && new URL(r.url()).pathname === "/api/v1/alert-channels") posted = true;
    };
    page.on("request", watch);
    await dialog.getByRole("button", { name: "Add channel", exact: true }).click();
    await page.waitForTimeout(500);
    page.off("request", watch);
    if (posted) throw new Error("the over-long URL was sent");
    // What the console cannot check, the API refuses: its message shows in the dialog.
    await field(dialog, 0).fill("not a url");
    await dialog.getByRole("button", { name: "Add channel", exact: true }).click();
    await dialog.getByText(/The API refused the channel: .*URL/i).waitFor();
    await page.keyboard.press("Escape");
    await settle(page);
  });

  await check("webhook: form, test delivery, HMAC signature header, labelled HMAC, secret masked", async () => {
    const url = `http://127.0.0.1:${http.port}/webhook`;
    await addChannel("Webhook", async (d) => {
      await field(d, 0).fill(url);
      await field(d, 1).fill(SECRET);
    });
    await card(page, url).waitFor();
    await card(page, url).getByText("HMAC signature", { exact: true }).waitFor();
    if ((await card(page, url).getByRole("button", { name: "Switch to HMAC" }).count()) !== 0) {
      throw new Error("an HMAC webhook offers the switch");
    }
    await card(page, url).getByRole("button", { name: "test" }).click();
    await page.waitForSelector("text=test alert delivered via webhook");
    const [req] = await until(
      () => http.requests.filter((r) => r.url === "/webhook"),
      "webhook request",
    );
    if (req.method !== "POST") throw new Error(`method ${req.method}`);
    if (!validSignature(req.headers["x-f0-signature-256"], SECRET, req.body)) {
      throw new Error(`x-f0-signature-256 missing or wrong: ${req.headers["x-f0-signature-256"]}`);
    }
    if (req.headers["x-f0-signature"] !== undefined) throw new Error("the legacy header was sent too");
    if (!req.body.includes("test00000000")) throw new Error("payload missing test alert");
    // secret is masked server-side in the list endpoint
    const channels = await apiJson("/api/v1/alert-channels");
    const created = channels.find((c) => c.config.url === url);
    if (!created) throw new Error("channel not in list");
    if (created.config.secret !== "•••") {
      throw new Error(`secret not masked: ${JSON.stringify(created.config)}`);
    }
  });

  await check("editing a webhook: a new URL needs the secret again (said at the secret field, nothing sent), the label alone does not", async () => {
    const url = `http://127.0.0.1:${http.port}/webhook`;
    const moved = `http://127.0.0.1:${http.port}/moved`;
    const openEdit = async (text) => {
      await card(page, text).getByRole("button", { name: "edit", exact: true }).click();
      const d = page.getByRole("dialog", { name: "Edit alert channel" });
      await d.waitFor();
      return d;
    };
    // The label alone: saved, the stored secret untouched and not asked for.
    let d = await openEdit(url);
    if ((await field(d, 1).inputValue()) !== "") throw new Error("the secret field is not blank");
    if ((await field(d, 1).getAttribute("placeholder")) !== "unchanged") throw new Error("the secret field is not marked unchanged");
    await d.locator("#channel-label").fill("e2e Webhook renamed");
    await d.getByRole("button", { name: "Save changes", exact: true }).click();
    await page.waitForSelector("text=channel updated");
    await settle(page);
    await card(page, url).getByText("e2e Webhook renamed").waitFor();

    // A new URL with the secret left blank: refused, and the reason is at the secret field.
    d = await openEdit(url);
    await field(d, 0).fill(moved);
    await d.getByRole("button", { name: "Save changes", exact: true }).click();
    const reason = d.getByTestId("channel-secret-required");
    await reason.getByText("re-enter the secret when changing where the channel sends").waitFor();
    const stored = (await apiJson("/api/v1/alert-channels")).find((c) => c.label === "e2e Webhook renamed");
    if (stored?.config.url !== url) throw new Error(`the channel moved: ${stored?.config.url}`);
    if (http.requests.some((r) => r.url === "/moved")) throw new Error("something was sent to the new URL");

    // The secret typed again: saved, and the channel signs to the new URL with it.
    await field(d, 1).fill(SECRET);
    if ((await reason.count()) !== 0) throw new Error("the reason stays after the secret was typed");
    await d.getByRole("button", { name: "Save changes", exact: true }).click();
    await page.waitForSelector("text=channel updated");
    await settle(page);
    await card(page, moved).getByRole("button", { name: "test" }).click();
    const [req] = await until(() => http.requests.filter((r) => r.url === "/moved"), "request to the new URL");
    if (!validSignature(req.headers["x-f0-signature-256"], SECRET, req.body)) throw new Error("not signed with the re-entered secret");
  });

  await check("a viewer sees a channel's scheme, host and port and no more of its URL; an admin the whole URL", async () => {
    const whole = `https://${SEEDED_CHANNELS.webhook}/services/T0/B0/xxx`;
    await card(page, whole).waitFor();
    const viewer = await createKey("viewer", `channels viewer ${Date.now().toString(36)}`);
    const ctx = await signedInContext(browser, viewer.key);
    try {
      const v = await ctx.newPage();
      v.setDefaultTimeout(10_000);
      await v.goto(`${CONSOLE}/channels`);
      const seeded = card(v, `https://${SEEDED_CHANNELS.webhook}/…`);
      await seeded.waitFor();
      const text = await v.locator("body").innerText();
      for (const part of ["/services", "T0/B0", "/webhook", "/moved"]) {
        if (text.includes(part)) throw new Error(`a viewer's Channels page shows ${part}`);
      }
      const listed = await (await ctx.request.get(`${CONSOLE}/api/v1/alert-channels`)).json();
      const urls = listed.map((c) => c.config.url).filter((u) => typeof u === "string");
      if (urls.length === 0) throw new Error("no channel with a URL in the viewer's list");
      for (const u of urls) {
        if (!/^https?:\/\/[^/]+\/…$/.test(u)) throw new Error(`a viewer's list holds ${u}`);
      }
      if ((await seeded.getByRole("button", { name: "edit", exact: true }).count()) !== 0) {
        throw new Error("a viewer is offered edit");
      }
    } finally {
      await ctx.close();
      await apiJson(`/api/v1/auth/keys/${viewer.id}`, { method: "DELETE" }).catch(() => {});
    }
  });

  await check("a legacy webhook offers Switch to HMAC and is labelled HMAC after it", async () => {
    const url = `http://127.0.0.1:${http.port}/legacy`;
    const { id } = await apiJson("/api/v1/alert-channels", {
      method: "POST",
      body: JSON.stringify({ kind: "webhook", label: "e2e legacy", config: { url, secret: SECRET, signing: "legacy" } }),
    });
    await page.reload();
    const c = card(page, url);
    await c.getByText("Legacy secret header", { exact: true }).waitFor();
    // By keyboard: the confirmation takes focus (on cancel), and cancel gives it back.
    const trigger = c.getByRole("button", { name: "Switch to HMAC", exact: true });
    await trigger.focus();
    await page.keyboard.press("Enter");
    const group = c.getByRole("group", { name: "Confirm switch to HMAC" });
    await group.waitFor();
    if (!(await group.evaluate((el) => el.contains(document.activeElement)))) {
      throw new Error("focus did not move into the confirmation");
    }
    await page.keyboard.press("Enter"); // the focused cancel
    await group.waitFor({ state: "detached" });
    if (!(await trigger.evaluate((el) => el === document.activeElement))) throw new Error("focus did not return to the trigger");
    await trigger.click();
    // The confirmation says what the receiver must do first, and that it is one way.
    await c.getByText(/The receiver must already verify x-f0-signature-256/).waitFor();
    await c.getByText(/cannot be undone from the console/).waitFor();
    await c.getByRole("button", { name: "confirm switch to HMAC", exact: true }).click();
    await page.waitForSelector("text=webhook now signs with HMAC");
    await c.getByText("HMAC signature", { exact: true }).waitFor();
    if ((await c.getByRole("button", { name: "Switch to HMAC" }).count()) !== 0) throw new Error("still offers the switch");
    const stored = (await apiJson("/api/v1/alert-channels")).find((x) => x.id === id);
    if (stored?.config.signing !== "hmac") throw new Error(`stored signing ${stored?.config.signing}`);
    if (stored.config.url !== url || stored.config.secret !== "•••") throw new Error("the switch changed the url or secret");
  });

  await check("elasticsearch: form + test delivery to <index>/_doc with basic auth", async () => {
    const url = `http://127.0.0.1:${http.port}/elastic`;
    await addChannel("Elasticsearch", async (d) => {
      await field(d, 0).fill(url);
      await field(d, 1).fill("e2e_idx");
      await field(d, 2).fill("elastic");
      await field(d, 3).fill("e2e-es-pass");
    });
    await card(page, url).getByRole("button", { name: "test" }).click();
    await page.waitForSelector("text=test alert delivered via elasticsearch");
    const [req] = await until(
      () => http.requests.filter((r) => r.url === "/elastic/e2e_idx/_doc"),
      "elastic doc",
    );
    if (!req.headers.authorization?.startsWith("Basic ")) throw new Error("basic auth missing");
    if (!req.body.includes("test00000000")) throw new Error("doc missing test alert");
  });

  await check("loki: form + test delivery to /loki/api/v1/push with tenant header", async () => {
    const url = `http://127.0.0.1:${http.port}/loki`;
    await addChannel("Grafana Loki", async (d) => {
      await field(d, 0).fill(url);
      await field(d, 1).fill("e2e-tenant");
    });
    await card(page, url).getByRole("button", { name: "test" }).click();
    await page.waitForSelector("text=test alert delivered via loki");
    const [req] = await until(
      () => http.requests.filter((r) => r.url === "/loki/loki/api/v1/push"),
      "loki push",
    );
    if (req.headers["x-scope-orgid"] !== "e2e-tenant") throw new Error("tenant header missing");
    if (!req.body.includes("canary_triggered")) throw new Error("loki line missing");
  });

  await check("syslog: form + UDP datagram with RFC5424 content", async () => {
    await addChannel("Syslog (UDP)", async (d) => {
      await field(d, 0).fill("127.0.0.1");
      await field(d, 1).fill(String(udp.port));
      await field(d, 2).fill("e2e-syslog");
    });
    await card(page, `127.0.0.1:${udp.port}`).getByRole("button", { name: "test" }).click();
    // syslog is UDP fire-and-forget; the console no longer claims delivery.
    await page.waitForSelector("text=test datagram sent");
    const msgs = await until(
      () => udp.messages.filter((m) => m.includes("test00000000")),
      "syslog datagram",
    );
    if (!msgs[0].startsWith("<")) throw new Error("missing PRI prefix");
    if (!msgs[0].includes("e2e-syslog")) throw new Error("app_name missing");
  });

  await check("email: form + SMTP delivery with subject prefix", async () => {
    await addChannel("Email (SMTP)", async (d) => {
      await field(d, 0).fill("127.0.0.1");
      await field(d, 1).fill(String(smtp.port));
      // smtp_user / smtp_pass intentionally left blank (optional)
      await field(d, 4).fill("f0_hpot@e2e.local");
      await field(d, 5).fill("soc@e2e.local");
      await field(d, 6).fill("[e2e]");
    });
    await card(page, "f0_hpot@e2e.local").getByRole("button", { name: "test" }).click();
    await page.waitForSelector("text=test alert delivered via email");
    const got = await until(
      () => smtp.mails.filter((m) => m.includes("[e2e] canary triggered")),
      "email",
    );
    if (!got[0].includes("test00000000")) throw new Error("subject missing token id");
  });

  await check("error toast on unreachable endpoint", async () => {
    await card(page, SEEDED_CHANNELS.webhook).getByRole("button", { name: "test" }).click();
    await page.waitForSelector("text=test delivery failed", { timeout: 15_000 });
  });

  await check("failing channel: failing since, deliveries sheet, retry now delivers once the sink is up", async () => {
    // a port nothing listens on: bind to get a free one, then release it
    const probe = httpCreateServer();
    await new Promise((r) => probe.listen(0, "127.0.0.1", r));
    const port = probe.address().port;
    await new Promise((r) => probe.close(r));
    const created = await apiJson("/api/v1/alert-channels", {
      method: "POST",
      body: JSON.stringify({
        kind: "webhook",
        label: "e2e flaky",
        config: { url: `http://127.0.0.1:${port}/flaky` },
      }),
    });
    const tok = await apiJson("/api/v1/tokens", {
      method: "POST",
      body: JSON.stringify({ type: "web_bug", memo: "e2e channel failure" }),
    });
    await gwFetch(`/${tok.id}/pixel.gif`);
    await driveChannelToFailing(created.id);
    await page.reload();
    const flaky = card(page, `127.0.0.1:${port}/flaky`);
    await flaky.locator("text=failing since").waitFor({ timeout: 20_000 });
    await flaky.locator("text=last error:").waitFor();
    // Nothing listens on the port: the API classes that "connection refused".
    await flaky.getByText("connection refused", { exact: true }).waitFor();
    await flaky.locator("text=never delivered").waitFor();

    await flaky.getByRole("button", { name: "deliveries" }).click();
    const sheet = page.getByRole("dialog");
    await sheet.getByText("Deliveries", { exact: true }).waitFor();
    await sheet.getByRole("row", { name: /incident.*pending/ }).waitFor();
    await sheet.getByRole("button", { name: "retry", exact: true }).first().waitFor();
    await page.keyboard.press("Escape");
    await settle(page);

    // bring the sink up, then retry now
    const got = [];
    const sink = httpCreateServer((req, res) => {
      req.on("data", () => {});
      req.on("end", () => {
        got.push(req.url);
        res.writeHead(200).end("{}");
      });
    });
    await new Promise((r) => sink.listen(port, "127.0.0.1", r));
    try {
      await flaky.getByRole("button", { name: "retry now" }).click();
      await until(() => got, "delivery to the revived sink", 15_000);
      await flaky.locator("text=failing since").waitFor({ state: "detached", timeout: 20_000 });
      await flaky.locator("text=last delivered").waitFor();
    } finally {
      sink.close();
    }
  });

  await check("disable then enable a channel", async () => {
    const c = card(page, "/flaky");
    await c.locator('button[role="switch"]').click();
    await page.waitForSelector("text=channel disabled (failure counter reset)");
    await c.locator("text=disabled").first().waitFor();
    await c.locator('button[role="switch"]').click();
    await page.waitForSelector("text=channel enabled");
  });

  await check("token tags set on a channel are kept, named on its card, and cleared", async () => {
    const run = Date.now().toString(36);
    const url = `http://127.0.0.1:${http.port}/tagged-${run}`;
    const tags = [`e2e-ch-${run}`, "prod"];
    const { id } = await apiJson("/api/v1/alert-channels", {
      method: "POST",
      body: JSON.stringify({ kind: "webhook", label: `e2e tagged ${run}`, config: { url, secret: SECRET, signing: "hmac" } }),
    });
    try {
      const openEdit = async () => {
        await card(page, url).getByRole("button", { name: "edit", exact: true }).click();
        const d = page.getByRole("dialog", { name: "Edit alert channel" });
        await d.waitFor();
        return d;
      };
      await page.reload();
      let d = await openEdit();
      // Typed out of order, with a comma and a space: stored sorted.
      await d.locator("#channel-tags").fill(`prod, ${tags[0]}`);
      await d.getByRole("button", { name: "Save changes", exact: true }).click();
      await page.waitForSelector("text=channel updated");
      await settle(page);
      await page.reload();
      await card(page, url).getByText(`tokens tagged ${tags.join(", ")}`).waitFor();
      let stored = (await apiJson("/api/v1/alert-channels")).find((c) => c.id === id);
      if (JSON.stringify(stored?.filter?.tags) !== JSON.stringify(tags)) throw new Error(`stored tags: ${JSON.stringify(stored?.filter)}`);
      d = await openEdit();
      const shown = await d.locator("#channel-tags").inputValue();
      if (shown !== tags.join(", ")) throw new Error(`the edit dialog shows "${shown}"`);
      await d.locator("#channel-tags").fill("");
      await d.getByRole("button", { name: "Save changes", exact: true }).click();
      await page.waitForSelector("text=channel updated");
      await settle(page);
      await page.reload();
      await card(page, url).getByText(/^receives: /).waitFor();
      if ((await card(page, url).getByText("tokens tagged").count()) !== 0) throw new Error("the card still names tags");
      stored = (await apiJson("/api/v1/alert-channels")).find((c) => c.id === id);
      if ((stored?.filter?.tags ?? []).length !== 0) throw new Error(`tags kept after clearing: ${JSON.stringify(stored?.filter)}`);
    } finally {
      await apiJson(`/api/v1/alert-channels/${id}`, { method: "DELETE" }).catch(() => {});
      // The page must not offer the deleted channel's card to the next check,
      // and the list must have loaded again before it counts the cards.
      await page.reload();
      await card(page, SEEDED_CHANNELS.webhook).waitFor();
    }
  });

  await check("delete removes channels; empty state shows; seeded channels restored", async () => {
    // delete every channel card
    for (;;) {
      const del = page.getByRole("button", { name: "delete", exact: true }).first();
      if ((await del.count()) === 0) break;
      // Two-step now: arm, then confirm.
      await del.click();
      await page.getByRole("button", { name: "confirm delete" }).first().click();
      await page.waitForSelector("text=channel deleted");
      await page.waitForTimeout(300);
    }
    await page.waitForSelector("text=No channels yet");
    // restore the demo's seeded channels, in the states the first check asserts
    await ensureSeededChannels(apiJson);
    await page.reload();
    await card(page, SEEDED_CHANNELS.webhook).waitFor({ timeout: 15_000 });
    await card(page, SEEDED_CHANNELS.email).locator("text=failing since").waitFor({ timeout: 15_000 });
  });

  await check("the built console under the deployment CSP: Channels, no violation", async () => {
    const ctx = await signedInContext(browser);
    csp = await builtConsoleUnderCsp(ctx);
    const p = await ctx.newPage();
    p.setDefaultTimeout(15_000);
    await p.goto(`${csp.origin}/channels`);
    await card(p, SEEDED_CHANNELS.webhook).getByText("HMAC signature", { exact: true }).waitFor();
    await card(p, SEEDED_CHANNELS.email).locator("text=failing since").waitFor();
    await p.waitForTimeout(1000);
    await ctx.close();
    if (csp.violations.length > 0) throw new Error(csp.violations.slice(0, 5).join(" | "));
  });
} finally {
  await browser.close();
  if (csp) csp.stop();
  http.srv.close();
  udp.sock.close();
  smtp.srv.close();
}

if (summarize("channel UI checks") > 0) process.exit(1);
