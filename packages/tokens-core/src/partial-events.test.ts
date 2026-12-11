/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import type { TriggerEvent } from "@f0/deception-shared";
import { listTokenTypes } from "./registry.js";
import { dnsNameOf, eventMentionsToken, httpOf, smtpToOf } from "./network-tokens.js";

const TOKEN = "abcdefghjkmn";

/**
 * Events an API caller may send: the API checks the types of the fields it
 * reads, not that they are present. Before the guards, `dns: {}` threw in
 * the dns and windows_folder rules (queryName.split), an http part without
 * host or path threw in every http rule (eventMentionsToken, path.startsWith),
 * and `smtp: {}` threw in the email rule (to.split).
 */
const partial: { name: string; event: Record<string, unknown> }[] = [
  { name: "dns: {}", event: { kind: "dns", dns: {} } },
  { name: "dns missing", event: { kind: "dns" } },
  { name: "dns: null", event: { kind: "dns", dns: null } },
  { name: "http: {}", event: { kind: "http", http: {} } },
  { name: "http without path", event: { kind: "http", http: { host: `${TOKEN}.tokens.example.com` } } },
  { name: "http without host", event: { kind: "http", http: { path: "/" } } },
  { name: "http missing", event: { kind: "http" } },
  { name: "smtp: {}", event: { kind: "smtp", smtp: {} } },
  { name: "smtp missing", event: { kind: "smtp", tokenHint: TOKEN } },
  { name: "smtp to not a string", event: { kind: "smtp", tokenHint: TOKEN, smtp: { to: 42 } } },
  { name: "agent-style", event: { kind: "agent", detail: { sensor: "ssh" } } },
];

const cases = listTokenTypes().flatMap((def) => partial.map((p) => ({ type: def.id, def, ...p })));

describe("token rules on events with missing fields", () => {
  it.each(cases)("$type: $name does not throw and does not match", ({ def, event }) => {
    let result: ReturnType<typeof def.matchTrigger> | undefined;
    expect(() => {
      result = def.matchTrigger(event as unknown as TriggerEvent, TOKEN);
    }).not.toThrow();
    expect(result?.matched).toBe(false);
  });

  it("a hint alone does not make a pixel rule match a pathless http event", () => {
    const event = { kind: "http", tokenHint: TOKEN, http: { host: `${TOKEN}.tokens.example.com` } };
    for (const def of listTokenTypes()) {
      expect(def.matchTrigger(event as unknown as TriggerEvent, TOKEN).matched, def.id).toBe(false);
    }
  });

  it("the readers give empty text for absent or non-text fields", () => {
    const e = (v: Record<string, unknown>) => v as unknown as TriggerEvent;
    expect(httpOf(e({ kind: "http", http: { host: 1 } }))).toEqual({ host: "", path: "" });
    expect(httpOf(e({ kind: "dns", http: { host: "x" } }))).toBeUndefined();
    expect(dnsNameOf(e({ kind: "dns", dns: { queryName: ["x"] } }))).toBe("");
    expect(smtpToOf(e({ kind: "smtp", smtp: "x" }))).toBe("");
    expect(eventMentionsToken(e({ kind: "dns", dns: {} }), TOKEN)).toBe(false);
  });

  it("complete events still match", () => {
    const byId = new Map(listTokenTypes().map((d) => [d.id, d]));
    const at = new Date().toISOString();
    const dns = { kind: "dns", tokenHint: TOKEN, timestamp: at, sourceIp: "198.51.100.1", dns: { queryName: `${TOKEN}.tokens.example.com`, queryType: "A" } };
    const mail = { kind: "smtp", tokenHint: TOKEN, timestamp: at, sourceIp: "198.51.100.1", smtp: { to: `${TOKEN}@tokens.example.com` } };
    const pixel = {
      kind: "http",
      tokenHint: TOKEN,
      timestamp: at,
      sourceIp: "198.51.100.1",
      http: { method: "GET", host: `${TOKEN}.tokens.example.com`, path: `/${TOKEN}/pixel.gif` },
    };
    expect(byId.get("dns")?.matchTrigger(dns as TriggerEvent, TOKEN).matched).toBe(true);
    expect(byId.get("windows_folder")?.matchTrigger(dns as TriggerEvent, TOKEN).matched).toBe(true);
    expect(byId.get("email")?.matchTrigger(mail as TriggerEvent, TOKEN).matched).toBe(true);
    expect(byId.get("web_bug")?.matchTrigger(pixel as TriggerEvent, TOKEN).matched).toBe(true);
  });
});
