/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import type { SensorKind } from "./agent.js";
import type { AdAccountKind } from "./directory.js";
import type { WatchConfig } from "./watch.js";
import type { TokenType } from "./token.js";

/*
 * MITRE ATT&CK (Enterprise) techniques a decoy's hit points to: what an
 * intruder was doing when they touched it. Each token type, `ad_account`
 * kind and sensor kind maps to the techniques it can witness; an incident's
 * techniques are the union for its token type, its `ad_account` kind and the
 * sensor that reported it. The table is a label, never a reason for a
 * severity.
 *
 * Every id and name was checked by hand against its page on
 * attack.mitre.org (ATT&CK content v20.1). Only types are imported here, so
 * incident.ts, triage.ts and alert.ts can import this file without a cycle.
 */

/**
 * The Enterprise tactics, in the matrix's order, by MITRE's short names
 * (lowercase, hyphenated). TA0005, once Defense Evasion, is now Stealth, and
 * Defense Impairment (TA0112, April 2026) is new, so there are fifteen.
 */
export const attackTacticSchema = z.enum([
  "reconnaissance",
  "resource-development",
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "stealth",
  "defense-impairment",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "command-and-control",
  "exfiltration",
  "impact",
]);
export type AttackTactic = z.infer<typeof attackTacticSchema>;

/** Each tactic as MITRE writes it on the matrix (`credential-access` → "Credential Access"). */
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

/** A technique (`T1110`) or sub-technique (`T1558.003`) id. */
export const attackTechniqueIdSchema = z.string().regex(/^T\d{4}(\.\d{3})?$/, "not an ATT&CK technique id");
export type AttackTechniqueId = z.infer<typeof attackTechniqueIdSchema>;

export const attackTechniqueSchema = z.object({
  id: attackTechniqueIdSchema,
  /** MITRE's name; a sub-technique's is `<technique>: <sub-technique>`. */
  name: z.string(),
  tactics: z.array(attackTacticSchema),
});
export type AttackTechnique = z.infer<typeof attackTechniqueSchema>;

/**
 * The most techniques one `attack` carries: a fixed number, never the
 * table's size, so a reader one release behind an API whose table grew
 * still reads it. A hit's techniques are a few (its token type's, kind's
 * and sensor kind's).
 */
export const ATTACK_TECHNIQUES_PER_HIT_MAX = 64;

/** The `attack` of an incident, an incident group and an alert payload. */
export const attackSchema = z.object({ techniques: z.array(attackTechniqueSchema).max(ATTACK_TECHNIQUES_PER_HIT_MAX) });
export type Attack = z.infer<typeof attackSchema>;

/** Every technique the maps below name, and only those. */
export const ATTACK_TECHNIQUES = {
  "T1005": { name: "Data from Local System", tactics: ["collection"] },
  "T1016": { name: "System Network Configuration Discovery", tactics: ["discovery"] },
  "T1018": { name: "Remote System Discovery", tactics: ["discovery"] },
  "T1021.001": { name: "Remote Services: Remote Desktop Protocol", tactics: ["lateral-movement"] },
  "T1021.002": { name: "Remote Services: SMB/Windows Admin Shares", tactics: ["lateral-movement"] },
  "T1021.004": { name: "Remote Services: SSH", tactics: ["lateral-movement"] },
  "T1033": { name: "System Owner/User Discovery", tactics: ["discovery"] },
  "T1039": { name: "Data from Network Shared Drive", tactics: ["collection"] },
  "T1078.002": {
    name: "Valid Accounts: Domain Accounts",
    tactics: ["initial-access", "persistence", "privilege-escalation", "stealth"],
  },
  "T1078.004": {
    name: "Valid Accounts: Cloud Accounts",
    tactics: ["initial-access", "persistence", "privilege-escalation", "stealth"],
  },
  "T1083": { name: "File and Directory Discovery", tactics: ["discovery"] },
  "T1087.002": { name: "Account Discovery: Domain Account", tactics: ["discovery"] },
  "T1110": { name: "Brute Force", tactics: ["credential-access"] },
  "T1190": { name: "Exploit Public-Facing Application", tactics: ["initial-access"] },
  "T1213": { name: "Data from Information Repositories", tactics: ["collection"] },
  "T1530": { name: "Data from Cloud Storage", tactics: ["collection"] },
  "T1552.001": { name: "Unsecured Credentials: Credentials In Files", tactics: ["credential-access"] },
  "T1558": { name: "Steal or Forge Kerberos Tickets", tactics: ["credential-access"] },
  "T1558.003": { name: "Steal or Forge Kerberos Tickets: Kerberoasting", tactics: ["credential-access"] },
  "T1558.004": { name: "Steal or Forge Kerberos Tickets: AS-REP Roasting", tactics: ["credential-access"] },
  "T1566.002": { name: "Phishing: Spearphishing Link", tactics: ["initial-access"] },
  "T1583.001": { name: "Acquire Infrastructure: Domains", tactics: ["resource-development"] },
  "T1589.002": { name: "Gather Victim Identity Information: Email Addresses", tactics: ["reconnaissance"] },
} as const satisfies Readonly<Record<AttackTechniqueId, { name: string; tactics: readonly AttackTactic[] }>>;

/**
 * The parent technique of every sub-technique in ATTACK_TECHNIQUES, by id,
 * with MITRE's name (each checked on attack.mitre.org): what ECS
 * `threat.technique.*` names beside `threat.technique.subtechnique.*`. A
 * sub-technique's name is its parent's, then ": " and its own.
 */
export const ATTACK_PARENT_TECHNIQUE_NAMES: Readonly<Record<AttackTechniqueId, string>> = {
  "T1021": "Remote Services",
  "T1078": "Valid Accounts",
  "T1087": "Account Discovery",
  "T1552": "Unsecured Credentials",
  "T1558": "Steal or Forge Kerberos Tickets",
  "T1566": "Phishing",
  "T1583": "Acquire Infrastructure",
  "T1589": "Gather Victim Identity Information",
};

/** An id the table describes. */
export type KnownAttackTechniqueId = keyof typeof ATTACK_TECHNIQUES;

type TechniqueList = readonly KnownAttackTechniqueId[];

export const WATCH_TECHNIQUES: Readonly<Record<WatchConfig["source"], TechniqueList>> = {
  s3: ["T1530"], drive: ["T1530"], m365: ["T1213"], slack: ["T1213"],
  entra: ["T1078.004"], saml: ["T1078.004"], smb: ["T1021.002"], mapping: ["T1021.002"],
};

/** Each token type's techniques; `honeypot`'s come only from its sensor. */
export const TOKEN_TYPE_TECHNIQUES: Readonly<Record<TokenType, TechniqueList>> = {
  mcp_config: ["T1005"],
  api_bearer: ["T1552.001"],
  kubeconfig: ["T1552.001"],
  audit_watch: [], // depends on the selected export
  // A pixel URL planted in a file or page: a fetch means someone collected that content and opened it.
  web_bug: ["T1005"],
  // An image URL planted like web_bug: a fetch means the content holding it was collected and opened.
  custom_image: ["T1005"],
  // A hostname planted in hosts files and configs: resolving it is looking for the systems they list.
  dns: ["T1018"],
  // An address planted in dumps and contact fields: mail to it means it was harvested as a target.
  email: ["T1589.002"],
  // desktop.ini fires when the folder is browsed, locally or on a share.
  windows_folder: ["T1083", "T1039"],
  // A fake ifconfig/ipconfig/whoami page behind a "run this command" lure.
  sensitive_cmd: ["T1016", "T1033"],
  // A link planted in documents: following it means the content holding it was collected and read.
  fast_redirect: ["T1005"],
  // A request to the decoy injectable endpoint on an internet-facing web server.
  sql_injection: ["T1190"],
  // A code printed or embedded in a deck or PDF: scanning it means that content was taken up and followed.
  qr_code: ["T1005"],
  // A document opened from the host or from a share it was planted on.
  word_doc: ["T1005", "T1039"],
  // A document opened from the host or from a share it was planted on.
  excel_doc: ["T1005", "T1039"],
  // A document opened from the host or from a share it was planted on.
  pdf_doc: ["T1005", "T1039"],
  // A copy of the page served from another domain: a lookalike domain hosting a phishing clone.
  cloned_website: ["T1583.001", "T1566.002"],
  // A key found in a file and then used against the cloud account.
  aws_keys: ["T1552.001", "T1078.004"],
  // A client secret found in a file and then used to sign in to the tenant.
  azure_config: ["T1552.001", "T1078.004"],
  // A decoy domain account is seen by whoever enumerates the domain's accounts.
  ad_account: ["T1087.002"],
  // Named by the sensor that reports for it (SENSOR_KIND_TECHNIQUES).
  honeypot: [],
};

/** Each `ad_account` kind's techniques, added to `ad_account`'s own. */
export const AD_ACCOUNT_KIND_TECHNIQUES: Readonly<Record<AdAccountKind, TechniqueList>> = {
  // An account with an SPN: a service ticket requested for it is Kerberoasting.
  kerberoast: ["T1558.003"],
  // An account without pre-authentication: a TGT requested for it is AS-REP roasting.
  asrep: ["T1558.004"],
  // An account that looks privileged: logons with it are guesses or use of a domain account.
  admin_lookalike: ["T1078.002", "T1110"],
  // A computer account: it is found by listing the domain's systems.
  computer: ["T1018"],
};

/** Each sensor kind's techniques, for an incident an agent reports. */
export const SENSOR_KIND_TECHNIQUES: Readonly<Record<SensorKind, TechniqueList>> = {
  // Logons to the SSH honeypot: SSH lateral movement and password guessing.
  ssh: ["T1021.004", "T1110"],
  // Logins posted to the decoy login page.
  http_login: ["T1110"],
  // NTLM logons and share reads on the SMB honeypot.
  smb: ["T1021.002", "T1039"],
  // Connections and NLA logons to the RDP honeypot.
  rdp: ["T1021.001", "T1110"],
  // A read of the bait credential file; the credential's use is its target honeypot's incident.
  planted_credential: ["T1552.001"],
  // A read of a watched sensitive file, or a listing of where it lies.
  file_watch: ["T1005", "T1083"],
  // The domain controller's events: ticket requests and failed logons naming a decoy account.
  winlog: ["T1558", "T1110"],
};

function own(map: Readonly<Record<string, TechniqueList>>, key: unknown): TechniqueList {
  if (typeof key !== "string" || !Object.hasOwn(map, key)) return [];
  return map[key] ?? [];
}

/**
 * The techniques of a hit: its token type's, its `ad_account` kind's (only
 * for an `ad_account` token) and its sensor kind's, once each, sorted by id.
 * An unknown type, kind or sensor kind (an agent's event names its own
 * sensor) adds nothing; it never throws. Each answer is a fresh copy.
 */
export function techniquesFor(input: {
  tokenType: string | null;
  watchSource?: string | null;
  adAccountKind?: string | null;
  sensorKind?: string | null;
}): AttackTechnique[] {
  const ids = new Set<KnownAttackTechniqueId>([
    ...own(TOKEN_TYPE_TECHNIQUES, input.tokenType),
    ...(input.tokenType === "audit_watch" ? own(WATCH_TECHNIQUES, input.watchSource) : []),
    ...(input.tokenType === "ad_account" ? own(AD_ACCOUNT_KIND_TECHNIQUES, input.adAccountKind) : []),
    ...own(SENSOR_KIND_TECHNIQUES, input.sensorKind),
  ]);
  return [...ids].sort().map((id) => ({
    id,
    name: ATTACK_TECHNIQUES[id].name,
    tactics: [...ATTACK_TECHNIQUES[id].tactics],
  }));
}
