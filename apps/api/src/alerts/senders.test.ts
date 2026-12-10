/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect } from "vitest";
import { alertChannelKindSchema } from "@f0/deception-shared";
import { senders } from "./senders.js";
import type { AlertPayload } from "./types.js";

function makeAlert(sourceIp: string, tokenId = "tok1"): AlertPayload {
  return {
    alertId: "alr_test",
    kind: "incident",
    receivedAt: new Date().toISOString(),
    tokenId,
    tokenType: "web_bug",
    severity: "medium",
    incidentId: `inc_${Math.random().toString(36).slice(2)}`,
    seenAt: new Date().toISOString(),
    event: {
      kind: "http",
      tokenHint: tokenId,
      timestamp: new Date().toISOString(),
      sourceIp,
      http: { method: "GET", host: `${tokenId}.t.example.com`, path: `/${tokenId}/pixel.gif` },
    },
  };
}

describe("senders registry", () => {
  it("has a sender for every channel kind", () => {
    for (const kind of alertChannelKindSchema.options) {
      expect(senders[kind], kind).toBeDefined();
    }
  });

  it("webhook sender rejects non-http urls", async () => {
    const { webhookSender } = await import("./webhook.js");
    await expect(
      webhookSender.send({ url: "ftp://nope" }, makeAlert("1.1.1.1")),
    ).rejects.toThrow(/http\(s\) url/);
  });

  it("syslog sender rejects missing host", async () => {
    const { syslogSender } = await import("./syslog.js");
    await expect(syslogSender.send({}, makeAlert("1.1.1.1"))).rejects.toThrow(/host/);
  });

  it("email sender rejects incomplete config", async () => {
    const { emailSender } = await import("./email.js");
    await expect(emailSender.send({ smtp_host: "x" }, makeAlert("1.1.1.1"))).rejects.toThrow(
      /requires/,
    );
  });
});
