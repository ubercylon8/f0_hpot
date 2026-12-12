import { z } from "zod";
import { TOKEN_ID_MAX_LENGTH, tokenStatusSchema, tokenTypeSchema } from "./token.js";

export const triggerEventSchema = z.object({
  kind: z.enum(["http", "dns", "smtp"]),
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
});
export type TriggerEvent = z.infer<typeof triggerEventSchema>;

/**
 * The longest source address an incident may carry. The longest IPv6 text
 * form is 45 characters; the rest leaves room for a zone (`%eth0`).
 */
export const SOURCE_IP_MAX_LENGTH = 64;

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
 * itself (a planted credential used against a honeypot): an agent that
 * reports it is recorded as `high`, and no token type's rule returns it.
 */
export const incidentSeveritySchema = z.enum(["low", "medium", "high", "critical"]);
export type IncidentSeverity = z.infer<typeof incidentSeveritySchema>;

/**
 * The order of the severities, for every comparison (channel thresholds,
 * throttle escalation, summaries). A record over the type: a level added to
 * the enum and not ranked here fails to compile.
 */
export const SEVERITY_RANK: Record<IncidentSeverity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

export const incidentSchema = z.object({
  id: z.string(),
  tokenId: z.string(),
  tokenType: tokenTypeSchema,
  severity: incidentSeveritySchema,
  acknowledged: z.boolean(),
  event: triggerEventSchema,
  seenAt: z.string().datetime(),
  /** The agent that reported it; null for the gateway's and a console key's events. */
  agentId: z.string().nullable().optional(),
  /**
   * `GET /incidents/:id` only: the reporting agent while its record exists,
   * null when there is none or it was revoked (agentId stays).
   */
  agent: z.object({ id: z.string(), hostname: z.string().nullable() }).nullable().optional(),
});
export type Incident = z.infer<typeof incidentSchema>;

export const incidentCreateInputSchema = z.object({
  tokenId: z.string().min(1).max(TOKEN_ID_MAX_LENGTH),
  severity: incidentSeveritySchema.default("medium"),
  event: triggerEventSchema,
});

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
    }),
  ),
  createdAt: z.string().datetime(),
  hitCount: z.number().int().nonnegative(),
});
export type TokenResponse = z.infer<typeof tokenResponseSchema>;

export const tokenCreateInputSchema = z.object({
  type: tokenTypeSchema,
  memo: z.string().max(500).optional(),
  config: z.record(z.string(), z.unknown()).default({}),
});
