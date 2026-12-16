// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { readFileSync, writeFileSync } from "node:fs";
import { expect, it, vi } from "vitest";
import { renderText } from "./email.js";
import { emailSubject, renderHtml } from "./email-template.js";
import type { AlertPayload } from "./types.js";

// Keep the browser independent of SMTP and the live alert queue. Regenerate
// only from these fixed examples, never from stored channel or incident data.
it("ships the sender's current email formats in the console", () => {
  vi.stubEnv("F0_CONSOLE_URL", "https://console.example.test");
  try {
    const seenAt = "2026-12-10T12:04:59.000Z";
    const incident: AlertPayload = {
      kind: "incident", tokenId: "222222222222", tokenType: "word_doc", severity: "high",
      alertId: "alr_example", incidentId: "inc_example", seenAt, receivedAt: "2026-12-10T12:05:00.000Z",
      event: {
        kind: "http", timestamp: seenAt, tokenHint: "222222222222", sourceIp: "203.0.113.9",
        http: { method: "GET", host: "tokens.example.test", path: "/222222222222/pixel.gif" },
      },
    };
    const digest = { firstAt: "2026-12-10T12:00:00.000Z", lastAt: seenAt, suppressedCount: 6 };
    const examples: [string, AlertPayload][] = [
      ["Incident", incident],
      ["Single-source digest", { ...incident, kind: "digest", digest }],
      ["Multiple-source digest", { ...incident, kind: "digest", digest: { ...digest, sources: {
        distinct: 2, top: [{ ip: "203.0.113.9", count: 4 }, { ip: "192.0.2.41", count: 2 }],
      } } }],
      ["System alert", { ...incident, kind: "system", tokenId: "system", tokenType: "system",
        system: { code: "channel_failing", subject: "webhook", message: "The operations webhook returned HTTP 503. Three alerts are queued." } }],
      ["Channel test", { ...incident, alertId: "test", tokenType: "test", severity: "low" }],
    ];
    const samples = examples.map(([name, alert]) => ({
      name, subject: emailSubject(alert, "[f0_deception]"), html: renderHtml(alert), text: renderText(alert),
    }));
    const file = new URL("../../../web/src/pages/email-samples.json", import.meta.url);
    const json = JSON.stringify(samples, null, 2) + "\n";
    if (process.env.F0_WRITE_EMAIL_SAMPLES === "1") writeFileSync(file, json);
    expect(readFileSync(file, "utf8")).toBe(json);
  } finally {
    vi.unstubAllEnvs();
  }
});
