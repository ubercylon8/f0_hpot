/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The two overload scenarios' shapes (run.mjs's ingest flood and scanner
 * suites), and what the scanner hits: kept here so the harness's own checks
 * (bench.test.mjs) hold them.
 */
import { classify } from "./api-tap.mjs";

/**
 * The flood (spec §4): 2,000 events/s on one token, beside 1/s on 20 others
 * and one `critical`, with a console read started every `readEveryMs` (240
 * reads in 60 s; one address stays under the API's 300 a minute).
 */
export const FLOOD = Object.freeze({ rate: 2_000, seconds: 60, quickSeconds: 10, readEveryMs: 250 });

/**
 * The scanner (spec §1: "a scanner hitting thousands of DNS tokens"): DNS
 * and HTTP hits on 5,000 distinct token ids, 4,000 of them unknown and 1,000
 * real, at 1,000/s for 60 s, beside the flood's trickle on 20 other tokens
 * and one `critical`. Before it, `unknownOnlySeconds` of the unknown ids
 * alone, at the same rate: what an unknown id costs the API.
 */
export const SCANNER = Object.freeze({
  rate: 1_000,
  seconds: 60,
  quickSeconds: 15,
  realIds: 1_000,
  unknownIds: 4_000,
  quickRealIds: 100,
  quickUnknownIds: 400,
  /** The share of the ids hit by DNS (the rest by HTTP), as the ingest suite's mix. */
  dnsShare: 0.3,
  /** The scanner's source addresses. */
  sources: 32,
  readEveryMs: 250,
  unknownOnlySeconds: 15,
  quickUnknownOnlySeconds: 5,
});

const TOKEN_ID_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz";
const TOKEN_ID_LENGTH = 12;

/**
 * The scanner's targets, shuffled (with `r`, deterministic): `real` active
 * tokens from `pools` (pixel tokens hit by HTTP, DNS tokens by DNS: each
 * type's own trigger), past the first `reserve.pixel` and `reserve.dns`
 * (the flood token and its trickle), `dnsShare` of them DNS; and `unknown`
 * ids of the token id shape that `known` (every id in the estate, any
 * status) does not hold, `dnsShare` of them hit by DNS. Throws when the
 * pools are too small.
 */
export function scannerPlan({ pools, known, r, reserve, real, unknown, dnsShare }) {
  const realDns = Math.round(real * dnsShare);
  const realHttp = real - realDns;
  const pixel = pools.pixel.slice(reserve.pixel, reserve.pixel + realHttp);
  const dns = pools.dns.slice(reserve.dns, reserve.dns + realDns);
  if (pixel.length < realHttp || dns.length < realDns) {
    throw new Error(
      `the estate holds fewer than ${realHttp} active pixel and ${realDns} active DNS tokens beyond the ${reserve.pixel} and ${reserve.dns} the flood uses ` +
        `(${pools.pixel.length} and ${pools.dns.length} in all): seed the full estate`,
    );
  }
  const targets = [...pixel.map((id) => ({ id, kind: "http", real: true })), ...dns.map((id) => ({ id, kind: "dns", real: true }))];
  const unknownDns = Math.round(unknown * dnsShare);
  const taken = new Set();
  while (taken.size < unknown) {
    const id = r.chars(TOKEN_ID_ALPHABET, TOKEN_ID_LENGTH);
    if (known.has(id) || taken.has(id)) continue;
    taken.add(id);
    targets.push({ id, kind: taken.size <= unknownDns ? "dns" : "http", real: false });
  }
  for (let i = targets.length - 1; i > 0; i--) {
    const j = r.int(i + 1);
    [targets[i], targets[j]] = [targets[j], targets[i]];
  }
  return targets;
}

/**
 * What became of the unknown ids' events (`events`: the Load's [tag, event]
 * pairs), from the tap (api-tap.mjs): answered as unknown by the API (the
 * batch route's `unknown_token`, the single route's 404), refused for
 * another reason (`otherRefusals`, by code), taken by the gateway and never
 * forwarded (dropped, or still queued), forwarded with only retryable
 * answers, not answered to the client, or recorded (which an unknown id
 * must never be).
 */
export function unknownOutcome(events, tap) {
  const { counts, refusals } = classify(events, tap);
  const otherRefusals = {};
  let answeredUnknown = 0;
  for (const [reason, n] of Object.entries(refusals)) {
    if (reason === "api:unknown_token" || reason === "api:status-404") answeredUnknown += n;
    else if (reason.startsWith("api:")) otherRefusals[reason.slice(4)] = n;
  }
  return {
    sent: counts.sent,
    answeredUnknown,
    otherRefusals,
    notForwarded: counts.notForwarded,
    unresolved: counts.unresolved,
    notAccepted: counts.notAccepted,
    recorded: counts.recorded + counts.lost + counts.rowWithoutAnswer,
  };
}
