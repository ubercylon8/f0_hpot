/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import {
  adAccountKindSchema,
  sensorKindSchema,
  techniquesFor,
  type AttackTactic,
  type AttackTechnique,
} from "@f0/deception-shared";

/*
 * An incident's ATT&CK techniques (packages/shared/src/attack.ts), from what
 * the API stores: its token's type and config, and its event. Incident and
 * group reads find them when they answer, so a corrected table applies to
 * old incidents too; an alert finds them when it is queued and keeps them
 * in its payload, so what was sent is what is stored. A label only, never a
 * reason for a severity.
 */

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * The sensor kind an agent's event names in `detail.sensor`, or null. The
 * agent sets it, so it is text from the host: only a known sensor kind
 * counts. Any other event (the gateway's, a console key's, a stored row of
 * another shape) names none.
 */
function sensorKindOf(event: unknown): string | null {
  if (!isPlainObject(event) || event["kind"] !== "agent") return null;
  const detail = event["detail"];
  if (!isPlainObject(detail)) return null;
  const parsed = sensorKindSchema.safeParse(detail["sensor"]);
  return parsed.success ? parsed.data : null;
}

/** An `ad_account` token's kind (`config.kind`), or null for any other type or a config without a known one. */
function adAccountKindOf(tokenType: string | null, tokenConfig: unknown): string | null {
  if (tokenType !== "ad_account" || !isPlainObject(tokenConfig)) return null;
  const parsed = adAccountKindSchema.safeParse(tokenConfig["kind"]);
  return parsed.success ? parsed.data : null;
}

/**
 * The techniques of one incident: its token type's, its `ad_account`
 * kind's, and, for an agent's event, its sensor kind's. An incident whose
 * token no longer exists (null type) lists none, whatever its event says;
 * an unknown type, kind or sensor adds nothing. Total: it accepts any value
 * for the config and the event.
 */
export function incidentTechniques(input: {
  tokenType: string | null | undefined;
  tokenConfig: unknown;
  event: unknown;
}): AttackTechnique[] {
  const tokenType = input.tokenType ?? null;
  if (tokenType === null) return [];
  return techniquesFor({
    tokenType,
    adAccountKind: adAccountKindOf(tokenType, input.tokenConfig),
    sensorKind: sensorKindOf(input.event),
  });
}

/**
 * MITRE's display name of each tactic (`credential-access` → "Credential
 * Access"), as ECS `threat.tactic.name` holds it.
 */
export const ATTACK_TACTIC_NAMES: Readonly<Record<AttackTactic, string>> = {
  reconnaissance: "Reconnaissance",
  "resource-development": "Resource Development",
  "initial-access": "Initial Access",
  execution: "Execution",
  persistence: "Persistence",
  "privilege-escalation": "Privilege Escalation",
  stealth: "Stealth",
  "defense-impairment": "Defense Impairment",
  "credential-access": "Credential Access",
  discovery: "Discovery",
  "lateral-movement": "Lateral Movement",
  collection: "Collection",
  "command-and-control": "Command and Control",
  exfiltration: "Exfiltration",
  impact: "Impact",
};
