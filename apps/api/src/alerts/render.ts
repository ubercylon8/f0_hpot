/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHash } from "node:crypto";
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

/** The longest hostname label an alert carries; enrollment accepts names up to 255 characters. */
export const HOST_LABEL_MAX_CHARS = 255;

/**
 * Code points a hostname label shows as an escape: controls, format
 * characters (bidi overrides, zero-width marks, soft hyphen, tags), private
 * use, unassigned, lone surrogates, line and paragraph separators, every
 * space but U+0020, and the backslash itself.
 */
const HOST_UNSAFE = /^[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Cs}\p{Zl}\p{Zp}\p{Zs}\\]$/u;

/** Marks a cut label. Never in an uncut one: there every backslash starts `\u{`. */
const CUT_MARK = "\\~";
const CUT_DIGEST_HEX = 12;

/**
 * A hostname as it may appear in an alert subject, message or field. Each
 * unsafe code point (see HOST_UNSAFE) becomes a visible `\u{XXXX}`; every
 * other character is kept, nothing is trimmed or collapsed. Because the
 * backslash is escaped too, a `\u{…}` in the label can only come from an
 * escape, so two different names never give the same uncut label: a
 * lookalike (`host-a` plus an invisible mark) cannot borrow another host's
 * subject or its hourly alert limit.
 *
 * Past `max` code points the label is cut and ends in `\~` and 12 hex
 * digits of a SHA-256 of the whole label, so names that differ only past
 * the cut still differ; `\~` cannot occur in an uncut label.
 */
export function hostLabel(hostname: string, max: number = HOST_LABEL_MAX_CHARS): string {
  const chars = Array.from(hostname, (c) =>
    HOST_UNSAFE.test(c) && c !== " "
      ? `\\u{${(c.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}}`
      : c,
  );
  const label = chars.join("");
  const codePoints = Array.from(label);
  if (codePoints.length <= max) return label;
  const digest = createHash("sha256").update(label).digest("hex").slice(0, CUT_DIGEST_HEX);
  return codePoints.slice(0, max - CUT_MARK.length - CUT_DIGEST_HEX).join("") + CUT_MARK + digest;
}

/**
 * The reporting agent of an incident alert as channels show it: the id as
 * stored, the hostname as a `hostLabel`. Undefined when no agent reported it.
 */
export function reportingAgent(alert: AlertPayload): { id: string; hostname: string } | undefined {
  return alert.agent ? { id: alert.agent.id, hostname: hostLabel(alert.agent.hostname) } : undefined;
}

/**
 * "Reported by agent <hostname> (<id>)" for an incident that came through
 * the agent path, or `null`. The hostname is shown as a `hostLabel`.
 */
export function reportedByLine(alert: AlertPayload): string | null {
  const agent = reportingAgent(alert);
  return agent ? oneLine(`Reported by agent ${agent.hostname} (${agent.id})`) : null;
}

/**
 * An incident alert's breadcrumb as channels show it: the planting host's
 * name as a `hostLabel`. Undefined when the alert names none.
 */
export function alertBreadcrumb(alert: AlertPayload): NonNullable<AlertPayload["breadcrumb"]> | undefined {
  const b = alert.breadcrumb;
  return b ? { ...b, plantedOn: { agentId: b.plantedOn.agentId, hostname: hostLabel(b.plantedOn.hostname) } } : undefined;
}

/**
 * "Credential from breadcrumb <kind> <id> planted on <host> (<agent id>)",
 * then what matched: "; the password matched" (with "(NTLM response)" when
 * that was the proof) or "; likely: the user name matched on its target"
 * (and, when another breadcrumb held the name there too, that the newest
 * live one is named); then, when they apply, that it was used on another
 * honeypot than its target and the breadcrumb's state when it is not
 * planted. `null` when the alert names no breadcrumb. One line; the host
 * name is a `hostLabel`. Never a password: the payload holds none.
 */
export function breadcrumbLine(alert: AlertPayload): string | null {
  const b = alertBreadcrumb(alert);
  if (!b) return null;
  const what =
    b.match === "password"
      ? `; the password matched${b.proof === "ntlm" ? " (NTLM response)" : ""}`
      : `; likely: the user name matched on its target${
          b.ambiguous ? " (more than one breadcrumb had it there: the live one, else the newest, is named)" : ""
        }`;
  const where = b.onTarget ? "" : "; used on another honeypot than its target";
  const state = b.state === "planted" ? "" : `; breadcrumb ${b.state}`;
  return oneLine(
    `Credential from breadcrumb ${b.kind} ${b.id} planted on ${b.plantedOn.hostname} (${b.plantedOn.agentId})${what}${where}${state}`,
  );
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
