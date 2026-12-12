/**
 * Seed a fresh demo stack into the state the e2e suites assume.
 *
 * The suites expect a populated console — a `demo-console` API key, an
 * enrolled agent, and three alert channels in specific states. Nothing in
 * the repo created that, so running the suite against a clean database
 * failed in ways that looked like product regressions but were missing
 * fixtures. Run this once after starting the stack.
 *
 *   F0_E2E_ADMIN=<admin token> node scripts/e2e/seed.mjs
 *
 * It prints the console key to use as F0_E2E_KEY. The email channel is
 * driven to failing through real deliveries, so seeding takes a few seconds.
 */
import { ensureSeededChannels } from "./lib.mjs";

const API = process.env.F0_E2E_API ?? "http://127.0.0.1:18443";
const ADMIN = process.env.F0_E2E_ADMIN;
const ENROLL = process.env.F0_E2E_ENROLL ?? "bootstrap-test-123";

if (!ADMIN) {
  console.error("F0_E2E_ADMIN (the API's F0_ADMIN_TOKEN) is required");
  process.exit(2);
}

async function api(path, init = {}, key = ADMIN) {
  const res = await fetch(`${API}${path}`, {
    ...init,
    headers: {
      ...(init.body ? { "content-type": "application/json" } : {}),
      authorization: `Bearer ${key}`,
    },
  });
  if (!res.ok) throw new Error(`${path}: ${res.status} ${await res.text()}`);
  return res.status === 204 ? null : res.json();
}

const post = (path, body) => api(path, { method: "POST", body: JSON.stringify(body) });

// 1. The console key the suites authenticate with: an admin key, since the
//    suites drive every control. It must be a real key (not the admin env
//    token) so the settings suite can assert it shows a last-used time.
const existingKeys = await api("/api/v1/auth/keys");
let consoleKey = null;
if (!existingKeys.some((k) => k.label === "demo-console")) {
  consoleKey = (await post("/api/v1/auth/keys", { label: "demo-console", role: "admin" })).key;
}

// 2. An enrolled agent that never heartbeats (the fleet lists it; it goes
//    offline). It never reports a host-write record, so nothing is
//    deployed to it: the API refuses that (409 agent_too_old), and a suite
//    that needs a deployment enrolls an agent of its own (dashboard-ui).
const agents = await api("/api/v1/agents");
if (!agents.some((a) => a.hostname === "dmz-honeypot-01")) {
  const res = await fetch(`${API}/api/v1/agent/enroll`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      enrollment_token: ENROLL,
      hostname: "dmz-honeypot-01",
      platform: "linux/amd64",
      version: "1.4.2",
    }),
  });
  if (!res.ok) throw new Error(`enroll: ${res.status} (check F0_E2E_ENROLL)`);
}

// 3. Three channels in the states the channels suite asserts: a healthy
//    webhook, a disabled syslog, and an email channel failing for real. Each
//    is filtered so that no other suite's traffic reaches it (see lib.mjs).
await ensureSeededChannels(api);

console.log("seeded: demo-console key, dmz-honeypot-01 agent, 3 alert channels");
if (consoleKey) console.log(`\nexport F0_E2E_KEY=${consoleKey}`);
else console.log("\n(demo-console key already existed — reuse the F0_E2E_KEY you saved)");
