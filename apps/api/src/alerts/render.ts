/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { RenderError, type AlertPayload } from "./types.js";

/**
 * Replaces line breaks and other control characters so one line stays one
 * line. Total: a value that is not a string (a stored event is only as
 * well-formed as what was posted) is converted first.
 */
export function oneLine(s: unknown): string {
  // eslint-disable-next-line no-control-regex
  return String(s).replace(/[\u0000-\u001f\u007f\u0085\u2028\u2029]/g, " ");
}

/**
 * Runs a sender's formatting step. Anything it throws becomes a
 * `RenderError`: a payload that cannot be rendered must not be taken for an
 * endpoint that is down.
 */
export function rendering<T>(build: () => T): T {
  try {
    return build();
  } catch (err) {
    throw new RenderError(`could not render alert: ${err instanceof Error ? err.message : String(err)}`);
  }
}

/**
 * "Reported by agent <hostname> (<id>)" for an incident that came through
 * the agent path, or `null`. The hostname is the agent's own, so it is kept
 * to one line like any other value a host can influence.
 */
export function reportedByLine(alert: AlertPayload): string | null {
  return alert.agent ? oneLine(`Reported by agent ${alert.agent.hostname} (${alert.agent.id})`) : null;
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
