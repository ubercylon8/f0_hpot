/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHash } from "node:crypto";
import {
  developerEventLabel, watchLabel,
  ATTACK_PARENT_TECHNIQUE_NAMES,
  ATTACK_TACTIC_NAMES,
  CLOUD_TOKEN_PROVIDER,
  attackSchema,
  attackTacticSchema,
  type Attack,
  cloudEventDetailSchema,
  cloudOutcomeSchema,
  cloudSecretVerdictSchema,
  incidentBreadcrumbSentence,
} from "@f0/deception-shared";
import { RenderError, type AlertPayload } from "./types.js";

/**
 * Replaces line breaks and other control characters so one line stays one
 * line, and the bidirectional controls (embeddings and overrides
 * U+202A-202E, isolates U+2066-2069, the marks U+200E, U+200F and U+061C)
 * so no value can make a line read in another order than it is. Total: a
 * value that is not a string (a stored event is only as well-formed as what
 * was posted) is converted first.
 */
export function oneLine(s: unknown): string {
  // eslint-disable-next-line no-control-regex
  return String(s).replace(/[\u0000-\u001f\u007f\u0085\u2028\u2029\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]/g, " ");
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
 * What the alert knows of a breadcrumb, in one line: the shared
 * incidentBreadcrumbSentence (the console says it in the same words), its
 * parts joined by "; ", the planting host's name as a `hostLabel`. A
 * password proof: "Credential from breadcrumb <kind> <id> planted on
 * <host> (<agent id>); the password matched"; a user name: "The user name
 * of breadcrumb <kind> <id> (planted on <host>, <agent id>) was tried; "
 * then what the password check did. `null` when the alert names no
 * breadcrumb. Never a password: the payload holds none.
 */
export function breadcrumbLine(alert: AlertPayload): string | null {
  const b = alertBreadcrumb(alert);
  if (!b) return null;
  const said = incidentBreadcrumbSentence(b);
  return oneLine([said.subject, said.outcome, ...said.notes].join("; "));
}

/**
 * What a key_used's `detail.cloud.keyMatches` says, in the console's words
 * (apps/web/src/lib/cloud.ts): another key id is a call made as the
 * decoy's identity, never "not our key".
 */
export const CLOUD_KEY_MATCH_WORDS = {
  true: "made with the armed key id",
  false: "made as the decoy's identity with another key id (for example a temporary one)",
  null: "the event did not state a key",
} as const;

/** The longest cloud line, in code points; its parts are capped already (CLOUD_FIELD_CAPS). */
export const CLOUD_LINE_MAX_CHARS = 600;

/**
 * What a cloud token's event was, in one line without its "Cloud event: "
 * head, or null for any other token or an agent's report. A `key_used`
 * (outcome key_used and the token's secret matched) says the call
 * (`eventName` on `eventSource`, or the Azure resource signed in to), the
 * caller address the event stated (the stored event's, or "not stated")
 * and what its key id was. Only stored fields that pass the shared schema
 * (each capped) are said; a body that was not read says no call. A probe
 * says nothing of its cloud fields: whoever sent it chose them. One line,
 * at most CLOUD_LINE_MAX_CHARS.
 */
export function cloudSummary(alert: AlertPayload): string | null {
  const provider = (CLOUD_TOKEN_PROVIDER as Record<string, "aws" | "azure" | undefined>)[alert.tokenType];
  const e = alert.event as { kind?: unknown; sourceIp?: unknown; detail?: unknown };
  if (provider === undefined || e.kind === "agent") return null;
  const d = (e.detail !== null && typeof e.detail === "object" ? e.detail : {}) as Record<string, unknown>;
  const outcome = cloudOutcomeSchema.safeParse(d["event"]);
  if (!outcome.success) return null;
  const verdict = cloudSecretVerdictSchema.safeParse(d["secret"]);
  const P = provider === "aws" ? "AWS" : "Azure";
  let line: string;
  if (outcome.data === "key_used" && verdict.success && verdict.data === "matched") {
    const parsed = cloudEventDetailSchema.safeParse(d["cloud"]);
    const cloud = parsed.success && parsed.data.provider === provider ? parsed.data : null;
    const read = cloud !== null && cloud.body === "read";
    const call =
      provider === "aws"
        ? `AWS key used: ${(read && cloud.aws?.eventName) || "a call not stated"} on ${(read && cloud.aws?.eventSource) || "a service not stated"}`
        : `Azure sign-in by the decoy app to ${(read && cloud.azure?.resourceDisplayName) || "a resource not stated"}`;
    const caller = typeof e.sourceIp === "string" && e.sourceIp !== "" ? e.sourceIp : "not stated";
    const key = cloud?.keyMatches !== undefined ? `; ${CLOUD_KEY_MATCH_WORDS[String(cloud.keyMatches) as "true" | "false" | "null"]}` : "";
    line = `${call}; caller ${caller}${key}`;
  } else {
    line = `a probe of the ${P} decoy URL: no use of the key is established (what the request carries is its claim, not shown here)`;
  }
  return Array.from(oneLine(line)).slice(0, CLOUD_LINE_MAX_CHARS - "Cloud event: ".length).join("");
}

/** cloudSummary as a text channel's line: "Cloud event: …", or null. */
export function cloudLine(alert: AlertPayload): string | null {
  const summary = cloudSummary(alert);
  return summary === null ? null : `Cloud event: ${summary}`;
}

/**
 * An incident's source address as text channels say it (oneLine), or null
 * when the event stated none (a cloud key_used's may not): the channel then
 * says "not stated", never "undefined".
 */
export function sourceText(alert: AlertPayload): string | null {
  const ip = (alert.event as { sourceIp?: unknown }).sourceIp;
  return ip === undefined || ip === null || ip === "" ? null : oneLine(ip);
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
  if (alert.kind === "incident" && alert.tokenType === "audit_watch" && alert.event.kind === "audit") {
    return watchLabel(alert.event.detail?.source) + " (imported)";
  }
  if (alert.kind === "incident" && alert.event.kind === "http") {
    return developerEventLabel(alert.tokenType, alert.event.detail?.event);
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

/**
 * The ATT&CK techniques the alert's payload holds (found when it was
 * queued, attack.ts), or null: an alert stored before the field existed, a
 * stored value that is not a well-formed `attack`, and a system alert hold
 * none. Each channel renders this and nothing else.
 */
export function alertAttack(alert: AlertPayload): Attack | null {
  if (alert.kind === "system") return null;
  const parsed = attackSchema.safeParse(alert.attack);
  return parsed.success ? parsed.data : null;
}

/** The technique ids, comma-separated (`T1021.004,T1110`), or null when there are none. */
export function techniqueIds(alert: AlertPayload): string | null {
  const techniques = alertAttack(alert)?.techniques ?? [];
  return techniques.length === 0 ? null : techniques.map((t) => t.id).join(",");
}

/** "Techniques: <id> <name>, …" for a text channel (oneLine), or null when there are none. */
export function techniquesLine(alert: AlertPayload): string | null {
  const techniques = alertAttack(alert)?.techniques ?? [];
  if (techniques.length === 0) return null;
  return oneLine(`Techniques: ${techniques.map((t) => `${t.id} ${t.name}`).join(", ")}`);
}

/**
 * ECS `threat.*` for the techniques, or null when there are none. As ECS
 * has it: `technique.id`/`name` list techniques, each once (a
 * sub-technique's parent stands there for it, by the name in
 * ATTACK_PARENT_TECHNIQUE_NAMES), and `technique.subtechnique.id`/`name`
 * the sub-techniques, by their own part of the name (`T1021.004`, "SSH");
 * the tactics once each, in the matrix's order, by MITRE's display names.
 * A stored sub-technique the table no longer names keeps the name it was
 * stored with, split at its ": ".
 */
export function ecsThreat(alert: AlertPayload): Record<string, unknown> | null {
  const techniques = alertAttack(alert)?.techniques ?? [];
  if (techniques.length === 0) return null;
  const parents = new Map<string, string>();
  const subs: { id: string; name: string }[] = [];
  for (const t of techniques) {
    const dot = t.id.indexOf(".");
    if (dot === -1) {
      if (!parents.has(t.id)) parents.set(t.id, t.name);
      continue;
    }
    const parentId = t.id.slice(0, dot);
    const split = t.name.indexOf(": ");
    const parentName =
      (Object.hasOwn(ATTACK_PARENT_TECHNIQUE_NAMES, parentId) ? ATTACK_PARENT_TECHNIQUE_NAMES[parentId] : undefined) ??
      (split === -1 ? t.name : t.name.slice(0, split));
    const own = t.name.startsWith(`${parentName}: `)
      ? t.name.slice(parentName.length + 2)
      : split === -1
        ? t.name
        : t.name.slice(split + 2);
    if (!parents.has(parentId)) parents.set(parentId, parentName);
    subs.push({ id: t.id, name: own });
  }
  const tactics = new Set(techniques.flatMap((t) => t.tactics));
  return {
    framework: "MITRE ATT&CK",
    technique: {
      id: [...parents.keys()],
      name: [...parents.values()],
      ...(subs.length > 0 ? { subtechnique: { id: subs.map((t) => t.id), name: subs.map((t) => t.name) } } : {}),
    },
    tactic: { name: attackTacticSchema.options.filter((t) => tactics.has(t)).map((t) => ATTACK_TACTIC_NAMES[t]) },
  };
}
