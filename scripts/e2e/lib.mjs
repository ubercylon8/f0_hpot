/**
 * Shared helpers for the f0_hpot e2e suites (see tokens-ui.mjs,
 * incidents-ui.mjs). Run with the demo stack up and F0_E2E_KEY set.
 */
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, readdirSync, statSync } from "node:fs";
import http from "node:http";
import { createServer } from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { CONSOLE_CSP } from "../../deploy/install-lib.mjs";
import { guard, killTree } from "./stack.mjs";

export const CONSOLE = process.env.F0_E2E_CONSOLE ?? "http://localhost:5173";
export const API = process.env.F0_E2E_API ?? "http://127.0.0.1:18443";
export const GATEWAY = process.env.F0_E2E_GATEWAY ?? "http://localhost:18080";
export const KEY = process.env.F0_E2E_KEY;

export function requireKey() {
  if (!KEY) {
    console.error("F0_E2E_KEY (console API key) is required");
    process.exit(2);
  }
  return KEY;
}

export function makeReporter() {
  const results = [];
  return {
    report(name, ok, note = "") {
      results.push({ name, ok });
      console.log(`${ok ? "PASS" : "FAIL"}  ${name}${note ? ` — ${note}` : ""}`);
    },
    summarize(label) {
      const failed = results.filter((r) => !r.ok);
      console.log(`\n${results.length - failed.length}/${results.length} ${label} passed`);
      return failed.length;
    },
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** The longest one 429 is waited out: the API's windows are one minute. */
const MAX_RETRY_AFTER_S = 65;

/**
 * `fetch(url, init)`, and when the API answers 429, wait out its
 * `Retry-After` (at most MAX_RETRY_AFTER_S; `fallbackS` when absent) and
 * send it again, at most twice. A third 429 is returned to the caller,
 * which fails on it: a request the limit keeps refusing is not a pass.
 */
export async function fetchPaced(url, init = {}, fallbackS = 5) {
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(url, init);
    if (res.status !== 429 || attempt >= 2) return res;
    const wait = Math.min(Number(res.headers.get("retry-after")) || fallbackS, MAX_RETRY_AFTER_S);
    await sleep(wait * 1000 + 250);
  }
}

/**
 * Every suite, and the console it drives through the dev proxy, reaches the
 * API from 127.0.0.1, so they all share one 300-a-minute rate-limit bucket
 * (fixed one-minute window). A suite's own call that is answered 429 waits
 * out `Retry-After` and is sent again, at most twice (fetchPaced).
 */
export async function apiJson(path, init = {}) {
  const res = await fetchPaced(`${API}${path}`, {
    ...init,
    headers: {
      ...(init.body ? { "content-type": "application/json" } : {}),
      authorization: `Bearer ${KEY}`,
    },
  });
  if (!res.ok) throw new Error(`${path}: ${res.status}`);
  return res.json();
}

/**
 * Counts the API's 429 answers to the console in a browser context: a
 * check that passes while the console was refused has not shown what it
 * claims. Answers a function that returns the count so far.
 */
export function count429(context) {
  let n = 0;
  context.on("response", (res) => {
    if (res.status() === 429 && new URL(res.url()).pathname.startsWith("/api/")) n++;
  });
  return () => n;
}

/**
 * Starts a suite with the shared bucket at least `min` requests deep: when
 * the suites before it left less, wait for the window to reset. Without it
 * a suite that starts right after a busy one sees its console pages
 * answered 429 and fails checks that have nothing to do with it.
 */
export async function waitForRateBudget(min = 200) {
  for (let i = 0; i < 3; i++) {
    const res = await fetch(`${API}/api/v1/status`, { headers: { authorization: `Bearer ${KEY}` } });
    const remaining = Number(res.headers.get("x-ratelimit-remaining"));
    const reset = Number(res.headers.get("x-ratelimit-reset") ?? res.headers.get("retry-after"));
    if (res.ok && Number.isFinite(remaining) && remaining >= min) return;
    await sleep((Number.isFinite(reset) ? reset : 60) * 1000 + 500);
  }
}

export async function gwFetch(path, redirect = "manual") {
  return fetch(`${GATEWAY}${path}`, { redirect });
}

/**
 * POST `body` to a cloud path of the gateway (`/<id>/aws`,
 * `/<id>/azure/<secret>`), the way a provider's event pipeline does: an
 * object is sent as JSON, a string or Buffer as it is, with its
 * Content-Length; `headers` are added (`x-api-key`, a user agent). Over
 * node:http, because fetch cannot set `Host`, which is `host` (a base domain
 * the gateway serves), and so that the answer to a body the gateway refuses
 * unread (413, 503) is read even though it closes the connection before
 * taking the rest. Options: `gateway` (its origin, GATEWAY by default),
 * `host`, `timeoutMs`. Answers `{ status, text }`; throws when no answer came.
 */
export function postCloudEvent(path, body, headers = {}, { gateway = GATEWAY, host = "tokens.example.com", timeoutMs = 15_000 } = {}) {
  const bytes = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === "string" ? body : JSON.stringify(body));
  const origin = new URL(gateway);
  return new Promise((resolve, reject) => {
    let answered = false;
    const req = http.request(
      {
        host: origin.hostname,
        port: origin.port || 80,
        method: "POST",
        path,
        agent: false,
        headers: { "content-type": "application/json", ...headers, host, "content-length": String(bytes.length) },
      },
      (res) => {
        answered = true;
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        const done = () => resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8") });
        res.on("end", done);
        res.on("error", done);
      },
    );
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`no answer from the gateway within ${timeoutMs / 1000} s`)));
    // A refused body's connection is closed under the write: only an error before any answer counts.
    req.on("error", (err) => {
      if (!answered) reject(err);
    });
    req.end(bytes);
  });
}

/** Incident appears within ~3s (gateway forwards asynchronously). */
export async function waitForIncident(tokenId) {
  for (let i = 0; i < 10; i++) {
    const rows = await apiJson(`/api/v1/tokens/${tokenId}/incidents`);
    if (rows.length > 0) return true;
    await new Promise((r) => setTimeout(r, 300));
  }
  return false;
}

export async function launchBrowser() {
  return chromium.launch({
    ...(process.env.F0_E2E_CHROMIUM !== "bundled"
      ? { executablePath: process.env.F0_E2E_CHROMIUM ?? "/usr/bin/chromium" }
      : {}),
  });
}

/**
 * Sign-in is limited to 10 a minute per address, and every suite signs in
 * from 127.0.0.1: one answered 429 waits out Retry-After and is tried
 * again, at most three times. `attempt()` signs in once and returns the
 * HTTP status of POST /auth/login and its Retry-After.
 */
async function signInPaced(attempt) {
  for (let n = 0; ; n++) {
    const { status, retryAfter } = await attempt();
    if (status !== 429 || n >= 3) return status;
    await sleep((Number(retryAfter) || 10) * 1000 + 250);
  }
}

/**
 * New context+page signed in through the console's own form with `key`.
 * The session lives in the HttpOnly cookie the API sets; nothing is
 * written to the page's storage.
 */
export async function loginPage(browser, key = KEY) {
  const ctx = await browser.newContext({ acceptDownloads: true });
  const page = await ctx.newPage();
  page.setDefaultTimeout(10_000);
  await page.goto(CONSOLE);
  await signInThroughForm(page, key);
  return page;
}

/**
 * Sign `page` (showing the console's sign-in form) in with `key` through
 * the form, paced like every sign-in, and wait for the signed-in console.
 */
export async function signInThroughForm(page, key) {
  await signInPaced(async () => {
    await page.getByPlaceholder("access key").fill(key);
    const [res] = await Promise.all([
      page.waitForResponse((r) => new URL(r.url()).pathname === "/api/v1/auth/login"),
      page.getByRole("button", { name: "sign in" }).click(),
    ]);
    return { status: res.status(), retryAfter: res.headers()["retry-after"] };
  });
  await page.getByRole("button", { name: "Sign out" }).waitFor();
}

/**
 * New context holding a session for `key`, opened through the API's
 * sign-in endpoint (the context's request client shares its cookie jar)
 * rather than the form.
 */
export async function signedInContext(browser, key = KEY) {
  const ctx = await browser.newContext({ acceptDownloads: true });
  const status = await signInPaced(async () => {
    const res = await ctx.request.post(`${CONSOLE}/api/v1/auth/login`, { data: { key } });
    return { status: res.status(), retryAfter: res.headers()["retry-after"] };
  });
  if (status !== 204) throw new Error(`sign-in: ${status}`);
  return ctx;
}

/** A new console access key with `role`, created with the suite key: `{ id, key }`. */
export async function createKey(role, label) {
  const { id, key } = await apiJson("/api/v1/auth/keys", {
    method: "POST",
    body: JSON.stringify({ label, role }),
  });
  return { id, key };
}

/** Wait for radix dialogs/sheets to finish closing before continuing. */
export async function settle(page) {
  await page
    .waitForFunction(() => !document.querySelector('[data-state="open"]'), null, {
      timeout: 3000,
    })
    .catch(() => {});
}

/**
 * A console session that confirmed its key more than 5 minutes ago is asked
 * for it again before a reveal (a credential, a breadcrumb's password, a
 * cloud decoy's files) or a new access key. For a suite whose such action
 * may run that late: when the step-up dialog shows within `ms`, type `key`
 * (the session's own) and confirm, and wait for the API to accept it; else
 * return at once. Answers whether the dialog was shown. Throws when the API
 * refuses the key.
 */
export async function answerStepUp(page, key, ms = 2000) {
  const dialog = page.getByTestId("step-up-dialog");
  try {
    await dialog.waitFor({ state: "visible", timeout: ms });
  } catch {
    return false;
  }
  await dialog.getByLabel("access key", { exact: true }).fill(key);
  const answered = page.waitForResponse(
    (r) => new URL(r.url()).pathname === "/api/v1/auth/step-up" && r.request().method() === "POST",
  );
  await dialog.getByRole("button", { name: "Confirm", exact: true }).click();
  const res = await answered;
  if (res.status() !== 204) throw new Error(`the step-up was answered ${res.status()}`);
  await dialog.waitFor({ state: "hidden" });
  return true;
}

/** Forward a gateway-style incident directly to the API (test seeding). */
export function forwardIncident(tokenId, event, severity) {
  return apiJson("/api/v1/incidents", {
    method: "POST",
    body: JSON.stringify({ tokenId, event, ...(severity ? { severity } : {}) }),
  }).then((r) => r.id);
}

export function httpEvent(tokenId, ip, ua) {
  return {
    kind: "http",
    tokenHint: tokenId,
    timestamp: new Date().toISOString(),
    sourceIp: ip,
    http: {
      method: "GET",
      host: `${tokenId}.tokens.example.com`,
      path: `/${tokenId}/pixel.gif`,
      userAgent: ua,
    },
  };
}

export function dnsEvent(tokenId, ip) {
  return {
    kind: "dns",
    tokenHint: tokenId,
    timestamp: new Date().toISOString(),
    sourceIp: ip,
    dns: { queryName: `${tokenId}.tokens.example.com`, queryType: "A" },
  };
}

/**
 * Push a channel to `failing`: three failed attempts are needed and the
 * retry backoff is 5 s then 30 s, so hurry each pending delivery along.
 * `call` is the authenticated JSON fetch to use (the console key by default).
 */
export async function driveChannelToFailing(channelId, ms = 40_000, call = apiJson) {
  const deadline = Date.now() + ms;
  for (;;) {
    const ch = (await call("/api/v1/alert-channels")).find((c) => c.id === channelId);
    if (ch?.health.state === "failing") return;
    if (Date.now() > deadline) throw new Error(`never failing: ${JSON.stringify(ch?.health)}`);
    const rows = await call(`/api/v1/alert-channels/${channelId}/deliveries`);
    for (const d of rows.filter((r) => r.status === "pending" && r.attempts > 0)) {
      await call(`/api/v1/alert-deliveries/${d.id}/retry`, { method: "POST" }).catch(() => {});
    }
    // Paced: every suite shares the API's per-address rate limit (see apiJson).
    await sleep(2000);
  }
}

// ---------------------------------------------------------------------------
// Agents, as the e2e suites play them: through the API, no binary.

/** Distinguishes this process's hostnames from every earlier run's. */
const RUN_SUFFIX = `${Date.now().toString(36)}${Math.floor(Math.random() * 1296).toString(36)}`;

/**
 * `base` with this run's suffix. An enrolled hostname is refused a second
 * enrollment (409 hostname_enrolled) until an operator opens its
 * re-enrollment window, so every suite names its agents with this.
 */
export function uniqueHostname(base) {
  return `${base}-${RUN_SUFFIX}`;
}

/**
 * Enroll an agent named `hostname` through the API, with `enrollmentToken`,
 * by default the one the console itself shows (GET /agent-bootstrap).
 * Enrollment is limited to 10 a minute per address: a 429 waits out
 * Retry-After, at most twice (fetchPaced). Answers `{ agentId, agentKey,
 * reenrolled, approval }`; `reenrolled` is true when the enrollment replaced
 * an enrolled agent's key (200); `approval` is `pending` under a token that
 * holds its agents for approval, else `approved`.
 */
export async function enrollAgent(hostname, enrollmentToken = null) {
  const token = enrollmentToken ?? (await apiJson("/api/v1/agent-bootstrap")).enrollmentToken;
  if (!token) throw new Error("the API has no F0_ENROLLMENT_TOKEN");
  const res = await fetchPaced(
    `${API}/api/v1/agent/enroll`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ enrollment_token: token, hostname, platform: "linux/amd64", version: "1.4.2" }),
    },
    10,
  );
  if (!res.ok) throw new Error(`enroll ${hostname}: ${res.status} ${await res.text()}`);
  const body = await res.json();
  return { agentId: body.agent_id, agentKey: body.agent_key, reenrolled: res.status === 200, approval: body.approval };
}

/**
 * A managed enrollment token made with the suite key: `approval` is
 * `required` (its agents wait for approval, the API's default) or `auto`.
 * Answers `{ id, token }`; the token is shown only now.
 */
export async function createEnrollmentToken(label, approval = "required") {
  const { id, token } = await apiJson("/api/v1/enrollment-tokens", {
    method: "POST",
    body: JSON.stringify({ label, approval }),
  });
  return { id, token };
}

/** The agent's `sensorsVersion` as the fleet summary gives it (`GET /agents?view=summary`). */
export async function sensorsVersionOf(agentId) {
  const row = (await apiJson("/api/v1/agents?view=summary")).find((a) => a.id === agentId);
  if (!row) throw new Error(`agent ${agentId} not in the fleet summary`);
  return row.sensorsVersion;
}

/**
 * Save the agent's own sensors (PUT /agents/:id/sensors) as a console that
 * loaded them now: from the agent's current `sensorsVersion`. A sensor that
 * names its `id` is kept (and keeps running on the agent when unchanged).
 * Answers the API's reply (`{ ok, sensorsVersion }`).
 */
export async function saveSensors(agentId, sensors) {
  const sensorsVersion = await sensorsVersionOf(agentId);
  return apiJson(`/api/v1/agents/${agentId}/sensors`, {
    method: "PUT",
    body: JSON.stringify({ sensors, sensorsVersion }),
  });
}

/** The port each listening kind binds when its config names none (shared SENSOR_DEFAULT_PORTS). */
const DEFAULT_PORTS = { ssh: 2222, http_login: 8081, smb: 445, rdp: 3389 };

/** The port an enabled sensor binds, or null (a kind that listens on none, a disabled one). */
function boundPort(s) {
  if (!s.enabled || !(s.kind in DEFAULT_PORTS)) return null;
  const p = Number(s.config?.port);
  return Number.isInteger(p) && p >= 1 && p <= 65535 ? p : DEFAULT_PORTS[s.kind];
}

/**
 * Add a sensor of `kind` to the agent, keeping its own (the API replaces
 * the whole set; each kept one names its id), and answer the token id the
 * API provisioned for it. Two enabled sensors never share a port (the API
 * refuses it, 400 port_clash): when the kind's default port is taken, the
 * new one listens on a free port from 20000 up.
 */
export async function assignSensor(agentId, kind) {
  const find = async () => {
    const agent = (await apiJson("/api/v1/agents")).find((a) => a.id === agentId);
    if (!agent) throw new Error(`agent ${agentId} not listed`);
    return agent;
  };
  const before = await find();
  const own = before.sensors.filter((s) => !s.groupId);
  const kept = new Set(before.sensors.map((s) => s.config.token_id));
  const taken = new Set(before.sensors.map(boundPort).filter((p) => p !== null));
  let config = {};
  if (kind in DEFAULT_PORTS && taken.has(DEFAULT_PORTS[kind])) {
    let port = 20000;
    while (taken.has(port)) port++;
    config = { port };
  }
  await apiJson(`/api/v1/agents/${agentId}/sensors`, {
    method: "PUT",
    body: JSON.stringify({
      sensors: [
        ...own.map((s) => ({ id: s.id, kind: s.kind, enabled: s.enabled, config: s.config })),
        { kind, enabled: true, config },
      ],
      sensorsVersion: before.sensorsVersion,
    }),
  });
  const added = (await find()).sensors.find((s) => s.kind === kind && !kept.has(s.config.token_id));
  if (!added) throw new Error(`no ${kind} sensor after saving`);
  return added.config.token_id;
}

/** Headers an agent authenticates with (its key, with its id). */
function agentHeaders(agent) {
  return {
    "content-type": "application/json",
    authorization: `Bearer ${agent.agentKey}`,
    "x-agent-id": agent.agentId,
  };
}

/**
 * Report an incident as `agent` (`{ agentId, agentKey }`) against a token
 * assigned to it, the way the Go agent does; answers the incident id.
 */
export async function agentReport(agent, tokenId, detail, severity = "high") {
  const res = await fetch(`${API}/api/v1/incidents`, {
    method: "POST",
    headers: agentHeaders(agent),
    body: JSON.stringify({
      tokenId,
      severity,
      event: { kind: "agent", timestamp: new Date().toISOString(), sourceIp: "203.0.113.200", detail },
    }),
  });
  if (!res.ok) throw new Error(`agent report: ${res.status} ${await res.text()}`);
  return (await res.json()).id;
}

/** The host-write record of an agent whose writer is ok and has written nothing. */
export const HOST_WRITES_OK = { state: "ok", entries: 0 };

/**
 * A heartbeat from `agent` as an agent with a create-only host writer sends
 * it: every beat carries `host_writes` (`hostWrites`, the ok record unless
 * another is given; null sends none, as a release before them, which clears
 * the record). The API sends no deployment and no new planted file to an
 * agent until it has reported one (409 agent_too_old): an agent a suite
 * writes on beats once before. `extra` is merged into the body
 * (`sensors`, `deployment_results`, `removal_results`, …). Answers the
 * API's reply.
 */
export async function agentBeat(agent, extra = {}, hostWrites = HOST_WRITES_OK) {
  const res = await fetchPaced(`${API}/api/v1/agent/heartbeat`, {
    method: "POST",
    headers: agentHeaders(agent),
    body: JSON.stringify({ agent_id: agent.agentId, ...(hostWrites ? { host_writes: hostWrites } : {}), ...extra }),
  });
  if (!res.ok) throw new Error(`heartbeat: ${res.status} ${await res.text()}`);
  return res.json();
}

/**
 * A heartbeat from `agent`, with the ok host-write record (agentBeat).
 * `sensors`, when given, is the state report:
 * `[{ id, kind, state: "running" | "failed", error?, panics }]`, ids as
 * the heartbeat's answer names them. Answers the API's reply (its
 * `sensors` list carries each sensor's id and kind).
 */
export async function agentHeartbeat(agent, sensors) {
  return agentBeat(agent, sensors ? { sensors } : {});
}

// ---------------------------------------------------------------------------
// The built console under the deployment's Content-Security-Policy.

function freeLoopbackPort() {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

/** The first file under `dirs` modified after `mtimeMs`, or null. */
function newerThan(mtimeMs, dirs) {
  for (const dir of dirs) {
    for (const name of readdirSync(dir, { recursive: true })) {
      const file = path.join(dir, String(name));
      const st = statSync(file);
      if (st.isFile() && st.mtimeMs > mtimeMs) return file;
    }
  }
  return null;
}

/**
 * Serve the BUILT console (`vite preview` of apps/web/dist on a free
 * loopback port, same host as CONSOLE so a session cookie goes along) with
 * the deployment's Content-Security-Policy (CONSOLE_CSP, exactly) on every
 * document `ctx` loads from it, and collect every violation its pages
 * report. Answers `{ origin, violations, stop }`; call `stop()` when done.
 *
 * Violations are seen on two channels: the page's `securitypolicyviolation`
 * events and the browser console's CSP messages. Before it answers, it
 * proves it can see each: a control page under the same policy loads an
 * off-origin image and runs an inline script, and an `img-src` and a
 * `script-src` event, and at least one console message, must all be
 * recorded. The control's violations are then dropped, so `violations`
 * holds only what the caller's own pages report, and an empty list means
 * something. `ctx` must not be used for other pages before this returns.
 * Throws when there is no build, it is older than the console's sources,
 * or a control is not seen.
 *
 * The preview server is killed by `stop()`, and on any exit of this
 * process, also one that skips the caller's `finally` (stack.mjs `guard`).
 */
export async function builtConsoleUnderCsp(ctx) {
  const web = fileURLToPath(new URL("../../apps/web/", import.meta.url));
  const built = path.join(web, "dist/index.html");
  if (!existsSync(built)) throw new Error("no apps/web/dist: run pnpm --filter @f0/deception-web build");
  const stale = newerThan(statSync(built).mtimeMs, [
    path.join(web, "src"),
    fileURLToPath(new URL("../../packages/shared/dist/", import.meta.url)),
  ]);
  if (stale) throw new Error(`the build is older than ${stale}: run pnpm --filter @f0/deception-web build`);
  const port = await freeLoopbackPort();
  const host = new URL(CONSOLE).hostname;
  const preview = spawn(
    process.execPath,
    [path.join(web, "node_modules/vite/bin/vite.js"), "preview", "--host", host, "--port", String(port), "--strictPort"],
    { cwd: web, env: { ...process.env, F0_API_PORT: new URL(API).port }, stdio: "ignore", detached: true },
  );
  guard(preview, { group: true });
  const stop = () => killTree(preview);
  try {
    const origin = `${new URL(CONSOLE).protocol}//${new URL(CONSOLE).hostname}:${port}`;
    const deadline = Date.now() + 30_000;
    for (;;) {
      const ok = await fetch(`${origin}/`).then((r) => r.ok, () => false);
      if (ok) break;
      if (Date.now() > deadline) throw new Error(`vite preview never answered on ${origin}`);
      await sleep(300);
    }
    const violations = [];
    await ctx.exposeFunction("__cspViolation", (v) => violations.push(v));
    await ctx.addInitScript(() => {
      document.addEventListener("securitypolicyviolation", (e) =>
        window.__cspViolation(`${e.violatedDirective} ${e.blockedURI} ${e.sourceFile}:${e.lineNumber}`),
      );
    });
    // Only the document: a routed API request would lose Sec-Fetch-Site
    // and be refused as cross-site.
    await ctx.route(`${origin}/**`, async (route) => {
      if (route.request().resourceType() !== "document") return route.continue();
      const res = await route.fetch();
      await route.fulfill({ response: res, headers: { ...res.headers(), "content-security-policy": CONSOLE_CSP } });
    });
    ctx.on("page", (p) =>
      p.on("console", (m) => {
        if (/Content.Security.Policy|Refused to/i.test(m.text())) violations.push(`console: ${m.text()}`);
      }),
    );
    // The controls: two things the policy must refuse, an off-origin image
    // (img-src 'self') and an inline script (script-src 'self').
    const control = await ctx.newPage();
    try {
      await control.goto(`${origin}/`);
      await control.evaluate(() => {
        const img = document.createElement("img");
        img.src = "https://example.com/csp-control.png";
        document.body.append(img);
        const script = document.createElement("script");
        script.textContent = "window.__cspControlRan = true;";
        document.body.append(script);
      });
      // Event entries start with the directive; console entries with "console:".
      const channels = ["img-src", "script-src", "console:"];
      const seen = (prefix) => violations.some((v) => v.startsWith(prefix));
      const until = Date.now() + 10_000;
      while (!channels.every(seen) && Date.now() < until) await sleep(100);
      for (const prefix of channels) {
        if (!seen(prefix)) {
          throw new Error(`the CSP control saw nothing on "${prefix}": the check cannot see such a violation`);
        }
      }
      if (await control.evaluate(() => window.__cspControlRan === true)) {
        throw new Error("the CSP control's inline script ran: the policy was not applied");
      }
    } finally {
      await control.close();
    }
    await sleep(300); // late reports from the closed control page
    violations.length = 0;
    return { origin, violations, stop };
  } catch (err) {
    stop();
    throw err;
  }
}

/** Text that finds each seeded channel's card (and its config, for lookups). */
export const SEEDED_CHANNELS = {
  webhook: "hooks.slack.example.com",
  syslog: "siem.corp.local",
  email: "soc@corp.local",
};

/** A filter id that can never be a token id (token ids never contain `-` or `0`). */
const NO_TOKEN = "e2e-seeded-0";

/**
 * Creates the three alert channels the channels suite's seeded check
 * asserts, in states nothing else the suites do can change. Safe to run
 * again: a channel that exists is left alone, and the email channel is
 * driven back to failing only if it is not.
 *
 * - "Slack webhook": healthy, never delivered. Its filter names an id that
 *   can never be a token id and turns system alerts off, so it receives
 *   nothing: no real delivery error can change it. (The card's receives
 *   line does not show token ids, so it still reads "all token types".)
 * - "SIEM syslog": disabled.
 * - "SOC email": failing for real. Its SMTP server is 127.0.0.1:9, where
 *   nothing listens, and its filter takes only a fixture token of its own,
 *   so its last error is always a refused connection.
 *
 * `call(path, init)` is an authenticated JSON fetch (admin token or key).
 */
export async function ensureSeededChannels(call) {
  const post = (path, body) => call(path, { method: "POST", body: JSON.stringify(body) });
  const find = async (needle) =>
    (await call("/api/v1/alert-channels")).find((c) => JSON.stringify(c.config).includes(needle));

  if (!(await find(SEEDED_CHANNELS.webhook))) {
    await post("/api/v1/alert-channels", {
      kind: "webhook",
      label: "Slack webhook",
      filter: { tokenIds: [NO_TOKEN], system: false },
      config: { url: `https://${SEEDED_CHANNELS.webhook}/services/T0/B0/xxx`, secret: "shhh" },
    });
  }
  if (!(await find(SEEDED_CHANNELS.syslog))) {
    const { id } = await post("/api/v1/alert-channels", {
      kind: "syslog",
      label: "SIEM syslog",
      config: { host: SEEDED_CHANNELS.syslog, port: 514 },
    });
    await call(`/api/v1/alert-channels/${id}`, { method: "PATCH", body: JSON.stringify({ enabled: false }) });
  }
  let mail = await find(SEEDED_CHANNELS.email);
  if (!mail) {
    const { id } = await post("/api/v1/alert-channels", {
      kind: "email",
      label: "SOC email",
      filter: { tokenIds: [NO_TOKEN], system: false },
      config: { smtp_host: "127.0.0.1", smtp_port: 9, from: "f0@corp.local", to: SEEDED_CHANNELS.email },
    });
    mail = { id, health: { state: "healthy" } };
  }
  if (mail.health.state !== "failing") {
    // One incident on a token only this channel takes, retried until failing.
    const tok = await post("/api/v1/tokens", { type: "web_bug", memo: "e2e seeded email fixture" });
    await call(`/api/v1/alert-channels/${mail.id}`, {
      method: "PATCH",
      body: JSON.stringify({ filter: { tokenIds: [tok.id], system: false } }),
    });
    await post("/api/v1/incidents", { tokenId: tok.id, event: httpEvent(tok.id, "203.0.113.50", "e2e-seed") });
    await driveChannelToFailing(mail.id, 60_000, call);
  }
}

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/**
 * A key of the shape a cloud decoy's module outputs, made at run time
 * (nothing that looks like a credential is stored in the repository):
 * `fields` are the console's arm form labels with their values, `body` the
 * API's arm body, `keyId` the id the state line names, `pasted` the secret,
 * `file` the name the credentials file is saved under.
 */
export function madeCloudKey(provider) {
  if (provider === "aws") {
    const id = "AK" + "IA" + [...randomBytes(16)].map((b) => BASE32[b % 32]).join("");
    const pasted = randomBytes(30).toString("base64"); // 40 of A-Z a-z 0-9 + /
    return {
      keyId: id,
      pasted,
      fields: [["Access key id", id], ["Secret access key", pasted]],
      body: { accessKeyId: id, secretAccessKey: pasted },
      file: "credentials",
    };
  }
  const guid = () => {
    const h = randomBytes(16).toString("hex");
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
  };
  const tenant = guid();
  const client = guid();
  const pasted = randomBytes(24).toString("base64url"); // 32 of A-Z a-z 0-9 - _
  return {
    keyId: client,
    pasted,
    fields: [["Tenant id", tenant], ["Client id", client], ["Client secret", pasted]],
    body: { tenantId: tenant, clientId: client, clientSecret: pasted },
    file: ".env",
  };
}
