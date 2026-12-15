/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { tokenIdSchema, type TriggerEvent } from "@f0/deception-shared";
import { extractTokenHints as dnsLabels } from "./dns.js";
import { extractTokenHints as hostLabels } from "./http.js";

/**
 * Whether `value` has the shape of a token id: the id alphabet only, at
 * most the id length. Everything the gateway puts in an API path or
 * forwards as a token id passes this first, so `..`, `.`, a `/` or `%`,
 * an upper-case or over-long label never leave the gateway.
 */
export function isTokenId(value: string): boolean {
  return tokenIdSchema.safeParse(value).success;
}

/**
 * The token ids an event may be for, each once: every label under a base
 * domain (an id can sit at any depth), the first path segment of a request
 * to a base domain itself (documents embed
 * `https://base.domain/<tokenId>/pixel.gif`), or the local part of an SMTP
 * recipient. Only values with the id shape are answered. The HTTP and DNS
 * listeners lowercase the name, and the SMTP listener the address, before
 * an event exists; a path is taken as sent, since ids are lowercase only.
 * Whether a candidate is a real token is the API's decision.
 */
export function tokenIdCandidates(event: TriggerEvent, baseDomains: string[]): string[] {
  const found: string[] = [];
  if (event.kind === "dns") {
    found.push(...dnsLabels(event.dns?.queryName ?? "", baseDomains));
  } else if (event.kind === "http" && event.http) {
    found.push(...hostLabels(event.http.host, baseDomains));
    if (baseDomains.includes(event.http.host)) {
      const first = (event.http.path.split("?")[0] ?? "").split("/").filter(Boolean)[0];
      if (first !== undefined) found.push(first);
    }
  } else if (event.kind === "smtp") {
    found.push(event.smtp?.to.split("@")[0] ?? "");
  }
  return [...new Set(found.filter(isTokenId))];
}
