/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { breadcrumbKindSchema, breadcrumbStateSchema, incidentBreadcrumbLink, type IncidentBreadcrumb } from "@f0/deception-shared";
import type { DbOrTx } from "../alerts/outbox.js";
import { parseHashcatLine, verifyNtlmResponse, type HashcatCapture } from "../ntlm-verify.js";
import type { Sealer } from "../sealing.js";
import { passwordHmac, type BreadcrumbKey } from "./keys.js";
import {
  BREADCRUMB_USERNAME,
  breadcrumbPasswordComparable,
  breadcrumbsByTargetUser,
  findBreadcrumbByNtlmResponse,
  findBreadcrumbByPassword,
  findCloudBreadcrumb,
  foldUsername,
  MAX_PASSWORD_CANDIDATES,
  type BreadcrumbRecord,
} from "./store.js";

/**
 * Attribution at ingest: which breadcrumb, if any, a credential an agent's
 * honeypot captured came from. Ingest (ingest.ts, POST /api/v1/incidents)
 * calls attribute() for agent-reported events only, after the token,
 * assignment and duplicate checks and after the vault split, with the
 * secrets in memory; the answer is stored with the incident, in the same
 * transaction as the incident, the throttle decision and the alert.
 *
 * Attribution is by proof of the password, never by what the client
 * claims: the user and domain it sent only choose NTLM candidates. In order:
 *
 * 1. A clear-text `password` (SSH, and the honeypot shell's sudo prompt):
 *    one HMAC, one indexed lookup (store.ts, findBreadcrumbByPassword).
 *    Any breadcrumb, any state, on any honeypot: `match: "password"`.
 * 2. A `hashcat` line that parses (SMB, RDP): at most MAX_NTLM_CANDIDATES
 *    breadcrumbs with the capture's user name, the target's first, each
 *    password opened inside the store and verified (store.ts,
 *    findBreadcrumbByNtlmResponse; exactly 16 verifications whenever the
 *    name could be a breadcrumb's). `match: "password"`, `proof: "ntlm"`.
 * 3. Otherwise a user name the client sent (`detail.user`,
 *    `detail.username`, or the capture's), folded, on this incident's own
 *    token: the breadcrumb planted for it under that name, the live one
 *    first, else the newest; `match: "username"`, `likely`, `ambiguous`
 *    when another breadcrumb held the name there too.
 *
 * A password typed with another user name: over SSH still a password
 * match (step 1 does not look at the name); over SMB or RDP nothing but,
 * when the name is a breadcrumb's on this target, a `likely` link to that
 * one (step 3), since the name chose the candidates and the right one was
 * not among them.
 *
 * Nothing here stores, logs or returns a password, a hash line, an HMAC or
 * a candidate: the answer is an IncidentBreadcrumb, and a failure is a log
 * line naming the step and the error's class (attribute() never throws;
 * the incident is then recorded without a breadcrumb).
 */

/** The most breadcrumbs whose password is checked against one NTLM capture (the store's bound). */
export const MAX_NTLM_CANDIDATES = MAX_PASSWORD_CANDIDATES;

export interface AttributionDeps {
  /** HMAC of a captured clear-text password; default passwordHmac. */
  hmac: (key: BreadcrumbKey, password: string) => string;
  /** Whether a capture is a response computed with a password; default verifyNtlmResponse. */
  verify: (c: HashcatCapture, password: string) => boolean;
  /** The breadcrumb carrying a cloud token's key; default findCloudBreadcrumb. */
  findCloud: (db: DbOrTx, cloudTokenId: string) => BreadcrumbRecord | null;
}

/**
 * What the ingest route passes as attribute()'s deps: empty, so the
 * defaults run. A test sets fields on it to count the work, and deletes
 * them after.
 */
export const attributionDeps: Partial<AttributionDeps> = {};

/**
 * The `detail.event` of the honeypot reports that carry a credential
 * attempt (agent/internal/sensors: ssh.go, shell_cmd.go, smb1.go, smb2.go,
 * rdp_credssp.go). The http_login sensor's form post has no `event`; it is
 * known by its `username` and `password_len` (httplogin.go).
 */
export const CREDENTIAL_EVENTS: ReadonlySet<string> = new Set([
  "credential_attempt",
  "sudo_password",
  "ntlm_credentials",
  "legacy_credentials",
  "credssp_credentials",
]);

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * Whether an event is a credential attempt by a honeypot that captures
 * credentials: it carried a captured credential (`password`, `hashcat`), or
 * its `detail.event` is one of CREDENTIAL_EVENTS, or it is an http_login
 * form post. The honeypot shell's other reports (commands, file reads) and
 * bait-file reads are not: they carry the session's user name, and would
 * otherwise each be linked again.
 */
export function isCredentialAttempt(detail: Record<string, unknown>, secrets: readonly { name: string }[]): boolean {
  if (secrets.some((s) => s.name === "password" || s.name === "hashcat")) return true;
  const event = detail["event"];
  if (typeof event === "string" && CREDENTIAL_EVENTS.has(event)) return true;
  return Object.hasOwn(detail, "password_len") && typeof detail["username"] === "string";
}

/**
 * The user name the client sent, folded, when a breadcrumb could hold it:
 * the first of `detail.user`, `detail.username` and the capture's that
 * does; null when none does (no query is made for a name no breadcrumb can
 * have, a 4 KiB one included).
 */
function plantableName(detail: Record<string, unknown>, capture: HashcatCapture | null): string | null {
  for (const v of [detail["user"], detail["username"], capture?.user]) {
    if (typeof v !== "string" || v.length > 64) continue;
    const folded = foldUsername(v);
    if (BREADCRUMB_USERNAME.test(folded)) return folded;
  }
  return null;
}

/**
 * A stored row as the incident's link, made by the shared incidentBreadcrumbLink;
 * throws on a row whose kind or state is not one the API knows, or a name alone off its target.
 */
type PasswordCheck = NonNullable<IncidentBreadcrumb["passwordCheck"]>;

function linkOf(
  row: BreadcrumbRecord,
  proof: IncidentBreadcrumb["proof"],
  tokenId: string,
  ambiguous: boolean,
  passwordCheck?: PasswordCheck,
): IncidentBreadcrumb {
  return incidentBreadcrumbLink({
    id: row.id,
    kind: breadcrumbKindSchema.parse(row.kind),
    plantedOn: { agentId: row.agentId, hostname: row.hostname },
    proof,
    ambiguous,
    state: breadcrumbStateSchema.parse(row.state),
    onTarget: row.targetTokenId === tokenId,
    ...(passwordCheck !== undefined ? { passwordCheck } : {}),
  });
}

const errorClass = (err: unknown): string => {
  const name = err instanceof Error ? err.constructor.name : typeof err;
  return /^[A-Za-z][A-Za-z0-9_]{0,40}$/.test(name) ? name : "Error";
};

export interface AttributionInput {
  /** The incident's token: the honeypot the credential was used on. */
  tokenId: string;
  /** The event's detail after the vault split (no `password`, no `hashcat`). */
  detail: Record<string, unknown>;
  /** What the vault split out (vault.ts, splitCaptured): at most one per name. */
  secrets: readonly { name: string; value: string }[];
}

/**
 * The breadcrumb `input`'s credential came from, or null (see the module
 * comment). Reads only; holds no lock beyond its few reads. Never throws:
 * a failure (a row the API cannot read, a fault in a dependency) is logged
 * to `log.warn` by step and error class, never with a value, and gives
 * null.
 */
export function attribute(
  db: DbOrTx,
  sealer: Sealer,
  key: BreadcrumbKey,
  input: AttributionInput,
  deps: Partial<AttributionDeps> = {},
  log: { warn(message: string): void } = console,
): IncidentBreadcrumb | null {
  const warn = (m: string) => log.warn(m);
  let step = "gate";
  try {
    const detail = isPlainObject(input.detail) ? input.detail : {};
    if (!isCredentialAttempt(detail, input.secrets)) return null;

    // One `password` at most: splitCaptured gives one secret per name.
    const password = input.secrets.find((s) => s.name === "password")?.value;
    if (password !== undefined) {
      step = "password";
      const row = findBreadcrumbByPassword(db, key, password, { hmac: deps.hmac ?? passwordHmac, warn });
      if (row) return linkOf(row, "password", input.tokenId, false);
    }

    const line = input.secrets.find((s) => s.name === "hashcat")?.value;
    let capture: HashcatCapture | null = null;
    // The rows the NTLM response was verified against (opened).
    const ntlmChecked = new Set<string>();
    if (line !== undefined) {
      step = "ntlm";
      capture = parseHashcatLine(line);
      if (capture !== null) {
        const row = findBreadcrumbByNtlmResponse(db, sealer, key, capture, input.tokenId, deps.verify ?? verifyNtlmResponse, warn, ntlmChecked);
        if (row) return linkOf(row, "ntlm", input.tokenId, false);
      }
    }

    step = "username";
    const name = plantableName(detail, capture);
    if (name === null) return null;
    const rows = breadcrumbsByTargetUser(db, input.tokenId, name, 2);
    const first = rows[0];
    if (first === undefined) return null;
    // What the password check did against the breadcrumb named: compared
    // (and so did not match), nothing to compare, or a credential captured
    // that was never compared with this one's password (a line that did not
    // parse; a row unusable, under another key, or whose password would not
    // open), which may be the planted one.
    const passwordCheck: PasswordCheck =
      password === undefined && line === undefined
        ? "nothing_captured"
        : (password !== undefined && breadcrumbPasswordComparable(db, key, first.id)) || ntlmChecked.has(first.id)
          ? "no_match"
          : "not_checkable";
    return linkOf(first, "username", input.tokenId, rows.length > 1, passwordCheck);
  } catch (err) {
    warn(`breadcrumb attribution failed at its ${step} step (${errorClass(err)}); the incident is recorded without a breadcrumb`);
    return null;
  }
}

/**
 * The breadcrumb that carried a used cloud key: for a `key_used` incident on
 * cloud token `cloudTokenId` (an `aws_keys` or `azure_config` token), the
 * one cloud breadcrumb (`aws_profile`, `azure_profile`) that planted its
 * key, in any state, as a link with `match: "key"`, `proof: "cloud_key"`;
 * null when no breadcrumb carries it.
 *
 * Ingest (ingest.ts, POST /api/v1/incidents) calls it for a `key_used` only,
 * which only the gateway's own principal presenting the token's ingest
 * secret produces: never for a probe, a console key's event or an agent's.
 * So it answers no question a caller without that secret can ask, and what
 * it answers depends on the token alone, not on anything else the event
 * says (the key id it names included: a temporary key of the decoy's
 * identity is still the decoy's). One indexed read; no secret is read.
 *
 * Never throws: a failure is logged by its error's class, never with a
 * value, and gives null (the incident is recorded without a breadcrumb).
 */
export function attributeCloudKey(
  db: DbOrTx,
  cloudTokenId: string,
  deps: Partial<AttributionDeps> = {},
  log: { warn(message: string): void } = console,
): IncidentBreadcrumb | null {
  try {
    const row = (deps.findCloud ?? findCloudBreadcrumb)(db, cloudTokenId);
    if (row === null) return null;
    // A cloud breadcrumb names no sensor: the key is used where it leads, the cloud.
    return incidentBreadcrumbLink({
      id: row.id,
      kind: breadcrumbKindSchema.parse(row.kind),
      plantedOn: { agentId: row.agentId, hostname: row.hostname },
      proof: "cloud_key",
      ambiguous: false,
      state: breadcrumbStateSchema.parse(row.state),
      onTarget: true,
    });
  } catch (err) {
    log.warn(`cloud key attribution failed (${errorClass(err)}); the incident is recorded without a breadcrumb`);
    return null;
  }
}
