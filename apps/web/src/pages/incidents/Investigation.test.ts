// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import type { Incident, IncidentAlert } from "../../api.js";
import { related, timeline } from "./Investigation.js";

const incident: Incident = {
  id: "inc_a", tokenId: "abcdefabcdef", severity: "high", acknowledged: false,
  event: { kind: "http" }, sourceIp: "192.0.2.5",
  seenAt: "2026-12-16T23:59:00.001Z", receivedAt: "2026-12-17T00:02:00.101Z",
};

describe("investigation", () => {
  it("orders sent deliveries across midnight and excludes pending attempts", () => {
    const alert: IncidentAlert = {
      channelId: "ch_a", channelLabel: "Operations", channelKind: "email", kind: "incident",
      status: "sent", sentAt: "2026-12-17T00:03:00.312Z", attempts: 1, lastError: null, nextAttemptAt: null,
    };
    expect(timeline({ ...incident, alerts: [
      alert, { ...alert, status: "pending" }, { ...alert, channelLabel: "Lab", sentAt: incident.receivedAt },
    ] }).map(row => row.label)).toEqual(["Activity observed", "Received by console", "Sent via Lab", "Sent via Operations"]);
  });

  it("keeps exact IP and decoy matches separate and excludes the selected incident", () => {
    const bySource = { ...incident, id: "inc_b", tokenId: "bcdefabcdefa" };
    const byToken = { ...incident, id: "inc_c", sourceIp: "192.0.2.50" };
    const all = [incident, bySource, byToken];
    expect(related(all, incident, "source_ip")).toEqual([bySource]);
    expect(related(all, incident, "token_id")).toEqual([byToken]);
  });

  it("never correlates missing addresses and limits the list to five", () => {
    const missing = { ...incident, sourceIp: null };
    const rows = Array.from({ length: 6 }, (_, n) => ({ ...missing, id: String(n) }));
    expect(related(rows, missing, "source_ip")).toEqual([]);
    expect(related(rows, missing, "token_id")).toEqual(rows.slice(0, 5));
  });
});
