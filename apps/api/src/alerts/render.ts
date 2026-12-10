/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { AlertPayload } from "./types.js";

/** Replaces line breaks and other control characters so one line stays one line. */
export function oneLine(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/[\u0000-\u001f\u007f\u0085\u2028\u2029]/g, " ");
}

/**
 * The one-line wording of a digest or system alert, shared by every sender.
 * `null` for an incident: each sender keeps its own incident wording.
 *
 * Values that an attacker can influence (source addresses, error text from a
 * remote receiver) have control characters replaced, so the line cannot
 * inject a header into an email subject or a record into syslog.
 */
export function summaryLine(alert: AlertPayload): string | null {
  if (alert.kind === "system") {
    return alert.system ? oneLine(`[pipeline] ${alert.system.message}`) : null;
  }
  if (alert.kind !== "digest" || !alert.digest) return null;
  const d = alert.digest;
  const head = `${d.suppressedCount} more hit(s) on ${alert.tokenType} (${alert.tokenId})`;
  const window = `between ${d.firstAt} and ${d.lastAt}`;
  if (d.sources) {
    const top = d.sources.top.map((s) => `${s.ip} ×${s.count}`).join(", ");
    return oneLine(
      `${head} from ${d.sources.distinct} source(s) ${window}${top ? `; top: ${top}` : ""}`,
    );
  }
  const ip = alert.event.sourceIp;
  return oneLine(`${head} from ${ip ? ip : "an unknown source"} ${window}`);
}
