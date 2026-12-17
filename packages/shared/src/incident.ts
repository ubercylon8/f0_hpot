import { z } from "zod";
import { tokenCheckRecordSchema, tokenCloudSchema, tokenStatusSchema, tokenTypeSchema } from "./token.js";
import { BREADCRUMB_CLOUD_PROVIDER, breadcrumbKindSchema, isCloudBreadcrumbKind } from "./breadcrumb.js";
import { breadcrumbStateSchema } from "./breadcrumb-api.js";
import { SOURCE_IP_MAX_LENGTH, type CloudProvider } from "./cloud.js";
import { capturedEntrySchema } from "./security.js";
import { attackSchema } from "./attack.js";

export const triggerEventSchema = z.object({
  kind: z.enum(["http", "dns", "smtp", "audit"]),
  tokenHint: z.string().min(1),
  timestamp: z.string().datetime(),
  sourceIp: z.string(),
  sourcePort: z.number().int().optional(),
  http: z
    .object({
      method: z.string(),
      host: z.string(),
      path: z.string(),
      userAgent: z.string().optional(),
      referer: z.string().optional(),
      acceptLanguage: z.string().optional(),
      headers: z.record(z.string(), z.string()).optional(),
    })
    .optional(),
  dns: z
    .object({
      queryName: z.string(),
      queryType: z.string(),
    })
    .optional(),
  smtp: z
    .object({
      from: z.string().optional(),
      to: z.string(),
      subject: z.string().optional(),
    })
    .optional(),
  /** What the API recorded beside the event (a cloud event's `cloud`, `event` and `secret`). */
  detail: z.record(z.string(), z.unknown()).optional(),
});
export type TriggerEvent = z.infer<typeof triggerEventSchema>;

/**
 * A gateway's or a console key's event as the API stores and returns it:
 * the reported event, whose `sourceIp` may be absent. A cloud decoy's
 * `key_used` whose event stated no usable caller address is stored without
 * one (apps/api/src/cloud/ingest.ts; the gateway's own address is then in
 * `detail.cloud.forwarder`): a reader says "source not stated", never a
 * guess. Its `tokenHint` may be empty: the gateway sends "" when the host
 * it was reached by holds no label with the shape of a token id (the id is
 * in the URL path). A read shape only: ingest checks a report
 * with `reportedEventSchema` (`incidentReportSchema`, api.ts).
 */
export const storedTriggerEventSchema = triggerEventSchema.extend({ tokenHint: z.string(), sourceIp: z.string().optional() });
export type StoredTriggerEvent = z.infer<typeof storedTriggerEventSchema>;

/**
 * An event an agent reported, as the API stores and returns it: what the
 * agent sent (agent/main.go: `kind` "agent", the token id as `tokenHint`,
 * its own time, the client's address, empty when it has none, and the
 * sensor's `detail`), with the captured credentials moved to the vault and
 * listed in `captured` (name and length only, apps/api/src/vault.ts). A
 * read shape only: ingest checks a report with `reportedEventSchema` and
 * no more. Fields it does not name are kept.
 */
export const agentEventSchema = z
  .object({
    kind: z.literal("agent"),
    tokenHint: z.string(),
    timestamp: z.string(),
    sourceIp: z.string().optional(),
    detail: z.record(z.string(), z.unknown()).optional(),
    captured: z.array(capturedEntrySchema).optional(),
  })
  .passthrough();
export type AgentEvent = z.infer<typeof agentEventSchema>;

// SOURCE_IP_MAX_LENGTH, the longest source address an incident may carry,
// is defined in cloud.ts (a module with no imports, which every other can use).

/** Caps on the attacker-controlled fields of an event, in characters (headers: entries). */
export const EVENT_CAPS = {
  headerValue: 1024,
  headers: 32,
  smtpAddress: 320,
  path: 2048,
  dnsName: 255,
  subject: 200,
} as const;

/**
 * The fields of a reported event (`POST /api/v1/incidents`) that alert
 * senders read, checked at ingest for every event: agent-reported events
 * get no other check. Every other field passes through as posted.
 *
 * `detail`, when present, must be a JSON object: the API splits captured
 * credentials only out of an object detail, so any other shape would be
 * stored with them in it. No shipped sender sends anything else (the
 * gateway sends no detail, the agent always a map), and `null` is refused
 * like the rest.
 */
export const reportedEventSchema = z
  .object({
    sourceIp: z.string().max(SOURCE_IP_MAX_LENGTH).optional(),
    http: z
      .object({
        path: z.string().max(EVENT_CAPS.path).optional(),
        host: z.string().max(EVENT_CAPS.dnsName).optional(),
        userAgent: z.string().max(EVENT_CAPS.headerValue).optional(),
        referer: z.string().max(EVENT_CAPS.headerValue).optional(),
        acceptLanguage: z.string().max(EVENT_CAPS.headerValue).optional(),
        headers: z
          .record(z.string(), z.string().max(EVENT_CAPS.headerValue))
          .refine((h) => Object.keys(h).length <= EVENT_CAPS.headers, {
            message: `at most ${EVENT_CAPS.headers} headers`,
          })
          .optional(),
      })
      .passthrough()
      .optional(),
    dns: z
      .object({ queryName: z.string().max(EVENT_CAPS.dnsName).optional() })
      .passthrough()
      .optional(),
    smtp: z
      .object({
        from: z.string().max(EVENT_CAPS.smtpAddress).optional(),
        to: z.string().max(EVENT_CAPS.smtpAddress).optional(),
        subject: z.string().max(EVENT_CAPS.subject).optional(),
      })
      .passthrough()
      .optional(),
    detail: z.record(z.string(), z.unknown(), { error: "detail must be an object" }).optional(),
  })
  .passthrough();

/**
 * An incident id as a client may name one. The API makes them as `inc_`
 * followed by base-36 time and random digits (`routes/tokens.ts`), always
 * lowercase letters and digits; the cap leaves room above the 14 or so
 * characters it produces.
 */
export const INCIDENT_ID_PATTERN = /^inc_[0-9a-z]{1,32}$/;
export const incidentIdSchema = z.string().regex(INCIDENT_ID_PATTERN, "not a valid incident id");

/**
 * Incident severities, lowest first. `critical` is set only by the API
 * itself, in two ways: a breadcrumb's planted credential proved used against
 * a honeypot (an agent's report), and a cloud decoy's key used (`key_used`:
 * a gateway event whose presented secret matched the token's). An agent that
 * reports `critical` is recorded as `high`, and no token type's rule returns
 * it from an event alone.
 */
export const incidentSeveritySchema = z.enum(["low", "medium", "high", "critical"]);
export type IncidentSeverity = z.infer<typeof incidentSeveritySchema>;

/**
 * The order of the severities, for every comparison (channel thresholds,
 * throttle escalation, summaries). A record over the type: a level added to
 * the enum and not ranked here fails to compile.
 */
export const SEVERITY_RANK: Record<IncidentSeverity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

/**
 * The breadcrumb an agent-reported credential came from, as the API found it
 * at ingest (apps/api/src/breadcrumbs/attribute.ts) and stored with the
 * incident: a copy, so it stays as it was when the breadcrumb is later
 * retired, orphaned or abandoned. Never the password, its hash or the
 * capture.
 *
 * `match` and `confidence` follow from `proof`: `incidentBreadcrumbLink`
 * derives them, and is how the API makes every link; the schema refuses a
 * stored link where they disagree.
 *
 * - `match`: what matched. `password`: the captured password is the
 *   breadcrumb's, and the incident is `critical`. `username`: only the user
 *   name the client sent, on the breadcrumb's own target; the severity is
 *   the agent's. `key`: the cloud key a cloud breadcrumb (`aws_profile`,
 *   `azure_profile`) carries was used, and the incident is `critical`; only
 *   a cloud breadcrumb has this match, and it has no other.
 * - `proof`: how. `password`: a clear-text password (SSH) equal to the
 *   breadcrumb's; `ntlm`: an NTLM response (SMB, RDP) that the breadcrumb's
 *   password computes; `username`: none, the name alone; `cloud_key`: the
 *   cloud's own event, posted with the decoy token's secret.
 * - `confidence`: `confirmed` for a password or key proof, `likely` for a name.
 * - `ambiguous`: a user-name link where more than one breadcrumb held the
 *   name on this target (an older one retired or abandoned, and a newer
 *   one): the one named is the live one, else the newest. Always false for
 *   a password proof, which identifies exactly one breadcrumb.
 * - `state`: the breadcrumb's state when the credential was used. A
 *   retired, orphaned or abandoned breadcrumb is still named: its
 *   credential was copied before.
 * - `onTarget`: whether the honeypot the credential was used on is the one
 *   the breadcrumb names. Always true for a key link: the key is used where
 *   it leads, the cloud.
 * - `passwordCheck` (a user-name link only): what the password check did
 *   against this breadcrumb. `no_match`: a captured password or NTLM
 *   response was compared with its password and did not match.
 *   `nothing_captured`: the event carried neither. `not_checkable`: one was
 *   captured but could not be compared with this breadcrumb's password (the
 *   NTLM line did not parse; the row is marked unusable, under a retired
 *   HMAC key, or its sealed password would not open), so it may be the
 *   planted credential. Absent from a link stored before it was recorded:
 *   read it as `not_checkable`, the weakest claim.
 */
export const incidentBreadcrumbSchema = z
  .object({
    id: z.string(),
    kind: breadcrumbKindSchema,
    /** The agent the breadcrumb was planted by, and its host name then. */
    plantedOn: z.object({ agentId: z.string(), hostname: z.string() }),
    match: z.enum(["password", "username", "key"]),
    proof: z.enum(["password", "ntlm", "username", "cloud_key"]),
    confidence: z.enum(["confirmed", "likely"]),
    ambiguous: z.boolean(),
    state: breadcrumbStateSchema,
    onTarget: z.boolean(),
    passwordCheck: z.enum(["no_match", "nothing_captured", "not_checkable"]).optional(),
  })
  .refine(
    (b) =>
      // A key link and a cloud breadcrumb go together, and match key goes with proof cloud_key only.
      (b.match === "key") === isCloudBreadcrumbKind(b.kind) &&
      (b.match === "key") === (b.proof === "cloud_key") &&
      (b.match === "key"
        ? b.confidence === "confirmed" && !b.ambiguous && b.onTarget && b.passwordCheck === undefined
        : b.match === "password"
          ? b.proof !== "username" && b.confidence === "confirmed" && !b.ambiguous && b.passwordCheck === undefined
          : b.proof === "username" && b.confidence === "likely" && b.onTarget),
    "match, proof and confidence disagree",
  );
export type IncidentBreadcrumb = z.infer<typeof incidentBreadcrumbSchema>;

/**
 * A link from what was found: `match` and `confidence` derived from
 * `proof` (a password or an NTLM response: `password`, `confirmed`; a
 * cloud key: `key`, `confirmed`; the name alone: `username`, `likely`); a
 * password or key proof never ambiguous and without `passwordCheck` (it
 * matched). Throws (ZodError) when the result is no link: a name alone off
 * its target, a key link off its target or on a sensor breadcrumb, or a
 * cloud breadcrumb linked by anything but its key.
 */
export function incidentBreadcrumbLink(fields: Omit<IncidentBreadcrumb, "match" | "confidence">): IncidentBreadcrumb {
  const byName = fields.proof === "username";
  const byKey = fields.proof === "cloud_key";
  const { passwordCheck, ...rest } = fields;
  return incidentBreadcrumbSchema.parse({
    ...rest,
    match: byName ? "username" : byKey ? "key" : "password",
    confidence: byName ? "likely" : "confirmed",
    ambiguous: byName && fields.ambiguous,
    ...(byName && passwordCheck !== undefined ? { passwordCheck } : {}),
  });
}

const PROVIDER_WORDS: Record<CloudProvider, string> = { aws: "AWS", azure: "Azure" };

/** A link said in words: `subject`, `outcome`, then each of `notes`, joined by "; " for one line. */
export interface IncidentBreadcrumbSentence {
  /**
   * Which breadcrumb, where it was planted, and what was used: "Credential
   * from breadcrumb <kind> <id> planted on <host> (<agent id>)" for a
   * proof; "Key from breadcrumb <kind> <id> planted on <host> (<agent id>)"
   * for a cloud key; "The user name of breadcrumb <kind> <id> (planted on
   * <host>, <agent id>) was tried" for a name.
   */
  subject: string;
  /** What the password check found, no more than it knows. */
  outcome: string;
  /** Further facts, each a clause: ambiguity, another honeypot, the state when not planted. */
  notes: string[];
}

/**
 * The words for an incident's breadcrumb link, shared by the API's alerts
 * and the console. Plain strings, no markup; the values are used as given,
 * so the caller makes them safe for where they go (the API passes the host
 * name through its hostLabel first). A user-name link says what the
 * password check did (`passwordCheck`; none recorded reads as could not be
 * checked): never that a password was not the planted one unless it was
 * compared with it.
 */
export function incidentBreadcrumbSentence(link: IncidentBreadcrumb): IncidentBreadcrumbSentence {
  const notes: string[] = [];
  let subject: string;
  let outcome: string;
  if (link.match === "key") {
    // The schema holds a key link to a cloud kind; the provider is the kind's.
    const provider = BREADCRUMB_CLOUD_PROVIDER[link.kind];
    subject = `Key from breadcrumb ${link.kind} ${link.id} planted on ${link.plantedOn.hostname} (${link.plantedOn.agentId})`;
    outcome = provider === undefined ? "the cloud key was used" : `the cloud key was used (${PROVIDER_WORDS[provider]})`;
  } else if (link.match === "password") {
    subject = `Credential from breadcrumb ${link.kind} ${link.id} planted on ${link.plantedOn.hostname} (${link.plantedOn.agentId})`;
    outcome = link.proof === "ntlm" ? "the password matched (NTLM response)" : "the password matched";
  } else {
    subject = `The user name of breadcrumb ${link.kind} ${link.id} (planted on ${link.plantedOn.hostname}, ${link.plantedOn.agentId}) was tried`;
    outcome =
      link.passwordCheck === "no_match"
        ? "the password did not match the planted one"
        : link.passwordCheck === "nothing_captured"
          ? "no password was captured to check"
          : "the password could not be checked against the planted one (treat as possibly the planted credential)";
    if (link.ambiguous) {
      notes.push("more than one breadcrumb had that user name on this target: the live one, else the newest, is named");
    }
  }
  if (!link.onTarget) notes.push("used on another honeypot than its target");
  if (link.state !== "planted") notes.push(`breadcrumb ${link.state}`);
  return { subject, outcome, notes };
}

/** The most agents an incident's source labels name; `agentsMore` counts the rest. */
export const SOURCE_LABEL_MAX_AGENTS = 5;

/**
 * How recent an agent's last heartbeat must be for its address to name it
 * in source labels: an address an agent left long ago may be anyone's now.
 */
export const SOURCE_LABEL_AGENT_MAX_AGE_MS = 7 * 86_400_000;

/**
 * What the console knows about an incident's source address, found at read
 * time and shown as labels only (never a reason for a severity): the most
 * specific known network it is inside, and the agents whose last heartbeat
 * came from it within SOURCE_LABEL_AGENT_MAX_AGE_MS (an address may be
 * shared, behind NAT), each with the time of that heartbeat.
 */
export const sourceLabelsSchema = z.object({
  network: z.object({ id: z.string(), cidr: z.string(), label: z.string() }).nullable(),
  agents: z
    .array(z.object({ id: z.string(), hostname: z.string(), lastSeenAt: z.string() }))
    .max(SOURCE_LABEL_MAX_AGENTS),
  agentsMore: z.number().int().min(0),
});
export type SourceLabels = z.infer<typeof sourceLabelsSchema>;

export const incidentSchema = z.object({
  id: z.string(),
  tokenId: z.string(),
  tokenType: tokenTypeSchema,
  severity: incidentSeveritySchema,
  acknowledged: z.boolean(),
  /**
   * The gateway's (or a console key's) event, or an agent's, as stored: a
   * key_used may state no source address. Any other object as well: an
   * agent's report is checked at ingest by `reportedEventSchema` alone, and
   * a row stored by an older release may hold another shape. A reader shows
   * such an event as one it cannot read, never trusts its fields.
   */
  event: z.union([storedTriggerEventSchema, agentEventSchema, z.record(z.string(), z.unknown())]),
  seenAt: z.string().datetime(),
  /** The agent that reported it; null for the gateway's and a console key's events. */
  agentId: z.string().nullable().optional(),
  /**
   * `GET /incidents/:id` only: the reporting agent while its record exists,
   * null when there is none or it was revoked (agentId stays).
   */
  agent: z.object({ id: z.string(), hostname: z.string().nullable() }).nullable().optional(),
  /** The breadcrumb the credential came from; null when none; absent from an older API. */
  breadcrumb: incidentBreadcrumbSchema.nullable().optional(),
  /** The incident group it joined; null while ungrouped; absent from an older API. */
  groupId: z.string().nullable().optional(),
  /** The suppression that held back its alert; null when none; absent from an older API. */
  suppressedBy: z.string().nullable().optional(),
  /** That suppression's id and reason, while it exists; null when none; absent from an older API. */
  suppression: z.object({ id: z.string(), reason: z.string() }).nullable().optional(),
  /** Labels for its source address; null when there is none to label; absent from an older API. */
  sourceLabels: sourceLabelsSchema.nullable().optional(),
  /** Its ATT&CK techniques (attack.ts), found at read time; absent from an older API. */
  attack: attackSchema.optional(),
});
export type Incident = z.infer<typeof incidentSchema>;

export const tokenResponseSchema = z.object({
  id: z.string(),
  type: tokenTypeSchema,
  memo: z.string().nullable(),
  status: tokenStatusSchema,
  config: z.record(z.string(), z.unknown()),
  artifacts: z.array(
    z.object({
      kind: z.enum(["url", "hostname", "file_download"]),
      label: z.string(),
      value: z.string(),
      /** POST /tokens only: a file_download artifact's file, with its bytes (base64). */
      file: z.object({ filename: z.string(), contentType: z.string(), bodyBase64: z.string() }).optional(),
    }),
  ),
  createdAt: z.string().datetime(),
  checks: z.array(tokenCheckRecordSchema).max(20).optional(),
  hitCount: z.number().int().nonnegative(),
  /** The token's stored files, each downloaded from GET /tokens/:id/files/:idx; absent from an older API. */
  files: z.array(z.object({ idx: z.number().int().min(0), filename: z.string(), contentType: z.string() })).optional(),
  /** A cloud token's decoy (aws_keys, azure_config); null for another type; absent from an older API. */
  cloud: tokenCloudSchema,
  /** The token's metadata (token-meta.ts); each absent from an older API. */
  tags: z.array(z.string()).optional(),
  owner: z.string().nullable().optional(),
  placement: z.string().nullable().optional(),
  reviewAt: z.string().nullable().optional(),
  reviewDue: z.boolean().optional(),
});
export type TokenResponse = z.infer<typeof tokenResponseSchema>;

export const tokenCreateInputSchema = z.object({
  type: tokenTypeSchema,
  memo: z.string().max(500).optional(),
  config: z.record(z.string(), z.unknown()).default({}),
});
