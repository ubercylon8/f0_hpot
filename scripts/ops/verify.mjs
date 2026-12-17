// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { setTimeout as wait } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import { tokenIdSchema, tokenCheckSchema } from "../../packages/shared/dist/index.js";
import { consoleClient } from "./api.mjs";

export async function verify(api, { token, stage, severity, client, channel, timeout = 30000 }, trigger = async () => {}) {
  const path = "tokens/" + tokenIdSchema.parse(token);
  tokenCheckSchema.parse({client, outcome:"missed", incidentId:null});
  if (!stage || !["low","medium","high","critical"].includes(severity) ||
      !Number.isInteger(timeout) || timeout < 0 || timeout > 300000 ||
      (channel !== undefined && !/^[\w-]+$/.test(channel))) throw Error("expectation");
  const before = await api(path);
  if (before.status !== "active") throw Error("inactive");
  const seen = new Set((await api(path + "/incidents")).map(i => i.id));
  const start = Date.now();
  await trigger();
  let hit, latencyMs, delivery = channel ? "missing" : "unchecked";
  for (;;) {
    if (!hit) {
      hit = (await api(path + "/incidents")).find(i => i.tokenId === token && !seen.has(i.id) &&
        Date.parse(i.receivedAt) >= start && i.severity === severity && (i.event.detail?.event ?? i.event.kind) === stage);
      if (hit) latencyMs = Date.now() - start;
    }
    if (hit && channel) {
      const rows = await api("alert-channels/" + channel + "/deliveries?limit=100");
      delivery = rows.find(d => d.kind === "incident" && d.incidentId === hit.id)?.status ?? "missing";
    }
    if ((hit && (!channel || delivery === "sent")) || Date.now() - start >= timeout) break;
    await wait(500);
  }
  const outcome = hit ? "fixture" : "missed";
  const previous = before.checks?.find(c => c.client === client);
  await api(path + "/checks", {client, outcome, incidentId:hit?.id ?? null});
  return { token, stage, severity, outcome, latencyMs, delivery, incidentId:hit?.id,
    regression: !hit && ["fixture","observed"].includes(previous?.outcome),
    passed: !!hit && (!channel || delivery === "sent") };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [token, stage, severity, client, channel] = process.argv.slice(2);
    const result = await verify(consoleClient(), {token, stage, severity, client, channel},
      () => console.error("Ready for one controlled trigger"));
    console.log(JSON.stringify(result));
    if (!result.passed) process.exitCode = 1;
  } catch { console.error("Check aborted. Verify arguments, connectivity and permissions."); process.exitCode = 2; }
}
