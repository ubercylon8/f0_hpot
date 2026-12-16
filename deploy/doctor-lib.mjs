// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { failedDnsDomains } from "./operations-lib.mjs";
import { answersFromEnv } from "./answers-lib.mjs";
import { composeEnvValue, guardEnv } from "./install-lib.mjs";

export const report = checks => ({ ok: checks.every(c => c.state !== "fail"), checks });

export async function runChecks(io) {
  // Run independent probes concurrently. Promise.all preserves display order.
  async function check(id, probe, problem, severity = "fail", success = "ok") {
    const controller = new AbortController();
    let timer;
    try {
      const timeout = new Promise(resolve => {
        timer = (io.timer ?? setTimeout)(() => { controller.abort(); resolve(false); }, 10000);
      });
      if (await Promise.race([timeout, probe(controller.signal)])) return { id, state: "pass", detail: success };
    } catch {
      // Never propagate subprocess errors or provider responses to the report.
    } finally {
      (io.cancel ?? clearTimeout)(timer);
    }
    return { id, state: severity, detail: problem };
  }
  let text, answers, problems;
  const present = await check("env.present", async signal => {
    text = await io.read(signal);
    if (!text) return false;
    ({ answers, problems } = answersFromEnv(text));
    if (problems) return false;
    guardEnv(text);
    return true;
  }, "missing or unsafe configuration");
  if (problems) return [{ ...present, detail: problems.join("\n") }];
  const docker = check("host.docker", signal => io.docker(signal), "Docker or Compose unavailable");
  const disk = check("host.disk", async () => await io.disk() >= 2 ** 31, "cannot confirm 2 GiB free", "warn");
  const configured = present.state === "pass";
  function dependent(id, ...args) {
    return configured ? check(id, ...args) : { id, state: "fail", detail: "no configuration" };
  }
  const get = key => composeEnvValue(text, key);
  const issuer = configured && get("F0_OIDC_ISSUER");
  const probe = id => dependent(id, signal => io.probe(id, answers, get("F0_ADMIN_TOKEN"), signal), "probe failed");
  async function dns() {
    let failed;
    const result = await dependent("gateway.dns", async signal => {
      failed = await failedDnsDomains(answers, config =>
        io.probe("gateway.dns", config, get("F0_ADMIN_TOKEN"), signal));
      return failed.length === 0;
    }, "probe failed");
    if (failed?.length && answers.tokenDomains.length > 1) result.detail += ": " + failed.join(", ");
    return result;
  }
  const secrets = ["F0_ADMIN_TOKEN", "F0_ENROLLMENT_TOKEN", "F0_INTERNAL_SECRET", "F0_MASTER_KEY",
    "F0_MASTER_KEY_OLD", "F0_OIDC_CLIENT_SECRET"];
  return Promise.all([
    docker, disk, present,
    dependent("env.mode", async () => await io.mode() === 0o600, "expected mode 0600", "warn"),
    dependent("env.placeholders", () => !secrets.some(k => get(k)?.startsWith("change-me")), "replace placeholder credentials"),
    dependent("env.master_key", () => get("F0_MASTER_KEY") || get("F0_MASTER_KEY_FILE"), "master key missing", "warn"),
    dependent("containers.running", async signal => (await io.services(signal)).running, "services stopped or initialization incomplete"),
    dependent("api.health", async signal => (await io.services(signal)).healthy, "API container unhealthy"),
    probe("api.status"), probe("gateway.http"), ...(answers?.tlsMode === "acme" ? [probe("gateway.https")] : []), dns(),
    dependent("dns.delegation", signal => io.delegation(answers, signal), "delegation incomplete"),
    dependent("oidc.discovery", async signal => !issuer || (await io.discover(issuer, signal)).issuer === issuer,
      "discovery failed or issuer mismatch", "fail", issuer ? "ok" : "not configured"),
    dependent("backup.recent", signal => io.recent(signal), "cannot confirm a backup within seven days", "warn"),
  ]);
}
