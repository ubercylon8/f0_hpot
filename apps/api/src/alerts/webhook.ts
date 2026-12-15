/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHmac } from "node:crypto";
import { discard, postToReceiver } from "./http.js";
import { alertAttack, alertBreadcrumb, rendering, reportingAgent } from "./render.js";
import { SendError, type AlertPayload, type AlertSender } from "./types.js";

/**
 * The signature header of a channel with `signing: "hmac"`:
 * `t=<unix seconds>,v1=<hex HMAC-SHA256(secret, t + "." + body)>`, where
 * `body` is the request body exactly as received (its bytes, before any
 * parsing). A receiver recomputes the MAC over `${t}.${raw body}` with the
 * shared secret, compares it with `v1` in constant time (never with `==`
 * on the strings), and refuses a `t` more than a few minutes from its own
 * clock, so a captured request cannot be replayed later. Each attempt is
 * signed afresh with its own `t`.
 */
export const SIGNATURE_HEADER = "x-f0-signature-256";
/** `signing: "legacy"`: the shared secret itself, sent as it is. */
export const LEGACY_SIGNATURE_HEADER = "x-f0-signature";

/** The signature header value for `body` at `t` (unix seconds). */
export function signatureFor(secret: string, t: number, body: Buffer): string {
  const mac = createHmac("sha256", secret).update(`${t}.`).update(body).digest("hex");
  return `t=${t},v1=${mac}`;
}

/**
 * Generic webhook channel. POSTs the alert JSON to an operator-configured
 * URL. Config: { url, secret?, signing? }. With a secret, `signing: "hmac"`
 * adds SIGNATURE_HEADER; `"legacy"` (and a config stored before the field
 * existed) sends the secret in LEGACY_SIGNATURE_HEADER. Without a secret
 * neither header is sent.
 */
export const webhookSender: AlertSender = {
  async send(config, alert: AlertPayload) {
    const url = config["url"];
    if (typeof url !== "string" || !/^https?:\/\//.test(url)) {
      throw new SendError("webhook config requires an http(s) url");
    }
    // The reporting agent's hostname goes out as a hostLabel, as on every channel.
    const agent = reportingAgent(alert);
    // So does the planting host's name of a breadcrumb.
    const breadcrumb = alertBreadcrumb(alert);
    // The techniques as every channel reads them (alertAttack): none on a system alert.
    const { attack: _stored, ...rest } = alert;
    const attack = alertAttack(alert);
    // The exact bytes sent are the bytes signed.
    const body = Buffer.from(
      rendering(() =>
        JSON.stringify({
          ...rest,
          ...(agent ? { agent } : {}),
          ...(breadcrumb ? { breadcrumb } : {}),
          ...(attack !== null ? { attack } : {}),
        }),
      ),
      "utf8",
    );
    const secret = typeof config["secret"] === "string" && config["secret"] !== "" ? config["secret"] : undefined;
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (secret !== undefined) {
      if (config["signing"] === "hmac") {
        headers[SIGNATURE_HEADER] = signatureFor(secret, Math.floor(Date.now() / 1000), body);
      } else {
        headers[LEGACY_SIGNATURE_HEADER] = secret;
      }
    }
    const res = await postToReceiver("webhook", url, { headers, body });
    await discard(res);
    if (!res.ok) {
      throw new SendError(`webhook responded ${res.status}`, res.status);
    }
  },
};
