// SPDX-License-Identifier: Apache-2.0
import { setTimeout as sleep } from "node:timers/promises";

// Recursive resolvers can send multiple A queries for a single client lookup.
export async function verify(api, channelId, row, { dns, domain, path, severity }) {
  const deadline = Date.now() + 60000;
  let stableSince = Date.now();
  let previous = "";
  do {
    const hits = await api("incidents?token_id=" + row.token + "&limit=500");
    if (hits.length >= 500) throw new Error("Incomplete incident list");
    const ids = hits.map(hit => hit.id).sort().join(",");
    if (previous !== ids) {
      previous = ids;
      stableSince = Date.now();
    }
    row.incidents = [];
    for (const hit of hits) {
      const event = hit.event;
      const matches = row.type === "email"
        ? event.kind === "smtp" && event.smtp?.to === row.token + "@" + domain
        : dns
        ? event.kind === "dns" && event.dns?.queryName?.toLowerCase().replace(/\.$/, "") === row.token + "." + domain
        : event.kind === "http" && event.http?.path === path;
      if (!matches || hit.tokenId !== row.token || hit.tokenType !== row.type) throw new Error("Unexpected incident");
      if (hit.severity !== severity) throw new Error("Wrong severity");
      const detail = await api("incidents/" + encodeURIComponent(hit.id));
      const email = detail.alerts.find(a => a.channelId === channelId)?.status;
      row.incidents.push({ id: hit.id, severity: hit.severity, email });
      if (["dead", "cancelled"].includes(email)) throw new Error("Email failed");
    }
    if (hits.length && Date.now() - stableSince >= 3000 && row.incidents.every(i => i.email === "sent")) return;
    await sleep(1500);
  } while (Date.now() < deadline);
  throw new Error(row.incidents.length ? "Email timeout" : "Incident timeout");
}
