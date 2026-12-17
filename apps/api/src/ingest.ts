/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHash } from "node:crypto";
import { eq, and } from "drizzle-orm";
import type { FastifyRequest } from "fastify";
import {
  CLOUD_TOKEN_PROVIDER,
  type CloudSecretVerdict,
  type IncidentBreadcrumb,
  type IncidentReport,
  type IncidentSeverity,
} from "@f0/deception-shared";
import { getTokenType, isCloudTokenType, type MatchContext } from "@f0/deception-tokens-core";
import { agentCloudEvent, judgedCloudEvent, presentedSecret, type CloudJudgement } from "./cloud/ingest.js";
import { cloudEventRecorded, cloudSecretVerdict, cloudStatus, recordCloudEvent } from "./cloud/store.js";
import { noteBreadcrumbTriggered } from "./breadcrumbs/store.js";
import type { Db } from "./db/index.js";
import { tokens, incidents, agents, agentTokens } from "./db/schema.js";
import { storedTags } from "./token-list.js";
import { groupSourceKey, joinGroup, requestGroupRepair } from "./triage/groups.js";
import { matchSuppression } from "./triage/suppressions.js";
import type { AlertPipeline } from "./alerts/pipeline.js";
import type { AgentMonitor } from "./alerts/agent-monitor.js";
import { actorOf, RefusalAudit, recordAudit } from "./audit.js";
import { resolveEventTime } from "./ingest/event-time.js";
import { extractSourceIp, type GeoLookup } from "./geoip.js";
import type { Sealer } from "./sealing.js";
import { attribute, attributeCloudKey, attributionDeps } from "./breadcrumbs/attribute.js";
import type { BreadcrumbKey } from "./breadcrumbs/keys.js";
import { acceptSentCaptured, splitCaptured, storeSecrets } from "./vault.js";

/*
 * Ingest: what POST /api/v1/incidents and POST /api/v1/incidents/batch
 * (routes/tokens.ts) do with each reported event once it parses. The trigger
 * authority: the token's own rules, the severity, the vault split, the
 * attribution, the suppression, the throttle and the alert, the group join.
 */

/** Agents remembered as told that their `critical` was recorded as `high`. */
const MAX_TOLD_CRITICAL = 4096;

/** A failed group join at ingest is logged at most once in this long. */
const GROUP_JOIN_WARN_INTERVAL_MS = 60_000;
/** How often the count of reports refused for a pending agent is logged, at most. */
const PENDING_REPORT_LOG_INTERVAL_MS = 60_000;
/** A failed suppression lookup at ingest is logged at most once in this long. */
const SUPPRESSION_LOOKUP_WARN_INTERVAL_MS = 60_000;

export type TokenRow = typeof tokens.$inferSelect;
type Tx = Parameters<Parameters<Db["transaction"]>[0]>[0];
/** Opens what one event's writes run in (a transaction, or a savepoint of one) and runs `fn` there. */
export type WriteScope = <T>(fn: (tx: Tx) => T) => T;
/**
 * What ingest made of one event. `rejected` codes: `unknown_token` (no
 * active token by that id), `no_match` (the token's rules do not take the
 * event), and for an agent `agent_pending` and `token_not_assigned`.
 */
export type IngestResult =
  | { status: "recorded"; incidentId: string; severity: IncidentSeverity }
  | { status: "duplicate"; incidentId: string }
  | { status: "rejected"; code: "unknown_token" | "no_match" | "agent_pending" | "token_not_assigned" };

/** What ingest closes over: registerTokenRoutes' own parameters, and the app's log. */
export interface IngestDeps {
  db: Db;
  pipeline: AlertPipeline;
  geo: GeoLookup;
  sealer: Sealer;
  monitor: AgentMonitor;
  breadcrumbKey: BreadcrumbKey;
  now: () => number;
  /** The app's log (not a request's): an agent told its `critical` was recorded as `high`. */
  log: { warn: (msg: string) => void };
}

/**
 * The ingest of one process: `ingestEvent` and the state it keeps between
 * events (the refused reports' audit, the agents told about `critical`, the
 * rate of its warnings). Made once, by registerTokenRoutes; both ingest
 * routes call the one it returns.
 */
export function createIngest(deps: IngestDeps): {
  ingestEvent: (request: FastifyRequest, report: IncidentReport, write: WriteScope, tokenRows?: Map<string, TokenRow | undefined>) => IngestResult;
} {
  const { db, pipeline, geo, sealer, monitor, breadcrumbKey, now, log } = deps;

  // Which refused agent reports get an audit row (RefusalAudit): one a
  // minute per agent and token id, five a minute per agent, the rest counted.
  const reportRefusals = new RefusalAudit();
  // Agents already told, in the log, that their `critical` was recorded as
  // `high`: one line per agent per process. Bounded: past the cap it starts
  // over, and an agent may be named again.
  const toldCritical = new Set<string>();
  // Reports refused because their agent waits for approval: not audited
  // (the agent keeps them in its spool and sends them again, so each would be
  // counted many times); a count is logged at most once a minute.
  let pendingRefused = 0;
  let pendingLoggedAt: number | null = null;
  const pendingReportRefused = (log: { info: (msg: string) => void }, at: number) => {
    pendingRefused += 1;
    if (pendingLoggedAt !== null && at >= pendingLoggedAt && at - pendingLoggedAt < PENDING_REPORT_LOG_INTERVAL_MS) return;
    pendingLoggedAt = at;
    log.info(`${pendingRefused} report(s) from agents waiting for approval refused (agent_pending)`);
    pendingRefused = 0;
  };
  // A failed group join is logged at most once a minute, by the error's
  // class: the message of a database error may quote a value.
  let groupJoinWarnedAt: number | null = null;
  // A failed suppression lookup likewise: the incident then alerts as it would have.
  let suppressionWarnedAt: number | null = null;
  const suppressionLookupFailed = (log: { warn: (obj: object, msg: string) => void }, err: unknown, at: number) => {
    if (
      suppressionWarnedAt !== null &&
      at >= suppressionWarnedAt &&
      at - suppressionWarnedAt < SUPPRESSION_LOOKUP_WARN_INTERVAL_MS
    ) {
      return;
    }
    suppressionWarnedAt = at;
    log.warn(
      { errorClass: err instanceof Error ? err.constructor.name : typeof err },
      "the suppression lookup failed for an incident; it is treated as not suppressed and alerts",
    );
  };
  const groupJoinFailed = (log: { warn: (obj: object, msg: string) => void }, err: unknown, at: number) => {
    if (groupJoinWarnedAt !== null && at >= groupJoinWarnedAt && at - groupJoinWarnedAt < GROUP_JOIN_WARN_INTERVAL_MS) return;
    groupJoinWarnedAt = at;
    log.warn(
      { errorClass: err instanceof Error ? err.constructor.name : typeof err },
      "an incident could not join its group; it is recorded ungrouped, and a worker tick groups it",
    );
  };
  /**
   * One reported event, judged and recorded: the whole of what
   * POST /api/v1/incidents does with its body once it parses, and what the
   * batch route does with each of its events. `request` is the caller's
   * (its principal, address, log and audit). `write` opens what the event's
   * writes run in and runs them there, at most once: the single route's own
   * transaction, or a savepoint of the batch's. What comes before it only
   * reads, but for an agent's refused report (its audit row and alert,
   * written at once). Throws what the write throws, unless a duplicate raced
   * it. The caller nudges the worker (pipeline.afterCommit) once what
   * `write` opened has committed. `tokenRows`, when given, holds the token
   * rows this caller has read already: the batch's, inside its one
   * transaction, where no other writer can change them.
   */
  const ingestEvent = (
    request: FastifyRequest,
    report: IncidentReport,
    write: WriteScope,
    tokenRows?: Map<string, TokenRow | undefined>,
  ): IngestResult => {
    const eventRecord = report.event as Record<string, unknown>;

    // Only an agent's own credential takes the agent path: its severity
    // stands and the token's trigger rules are not asked. It may report
    // only against a token it was given, checked before the token is
    // looked up, so its answers say nothing about which ids exist (a
    // bound token since deleted is refused the same way) or which
    // eventIds were seen. Any other caller's event is judged by the
    // token's rules, whatever its detail says.
    const principal = request.principal;
    const agentId = principal?.kind === "agent" ? principal.id : null;
    // An agent waiting for approval runs nothing the console gave it: its
    // reports are refused before the binding check (decision 10).
    if (agentId !== null && db.select({ approval: agents.approval }).from(agents).where(eq(agents.id, agentId)).get()?.approval === "pending") {
      pendingReportRefused(request.log, now());
      request.audit.unrecordedRefusal = "agent_pending";
      return { status: "rejected", code: "agent_pending" };
    }
    const tokenRow = (id: string): TokenRow | undefined => {
      if (tokenRows?.has(id)) return tokenRows.get(id);
      const row = db.select().from(tokens).where(eq(tokens.id, id)).get();
      tokenRows?.set(id, row);
      return row;
    };
    const token =
      agentId !== null && !isTokenAssigned(db, agentId, report.tokenId)
        ? undefined
        : tokenRow(report.tokenId);
    if (agentId !== null && !token) {
      const at = now();
      // Fixed-size keys: the agent id is ours, the token id at most
      // TOKEN_ID_MAX_LENGTH characters.
      const audit = reportRefusals.admit(agentId, `${agentId}\n${report.tokenId}`, at);
      if (audit.write) {
        recordAudit(
          db,
          {
            actor: actorOf(principal),
            action: "agent.report_refused",
            outcome: "denied",
            target: { type: "token", id: report.tokenId },
            sourceIp: request.ip,
            ...(audit.suppressed > 0 ? { detail: { suppressed: audit.suppressed } } : {}),
          },
          new Date(at),
        );
      }
      // A system alert on every refusal, audited or not: the monitor
      // bounds it (once an hour per agent host).
      monitor.reportRefused({ id: agentId, hostname: principal?.label ?? agentId }, report.tokenId, at);
      return { status: "rejected", code: "token_not_assigned" };
    }
    if (!token || token.status !== "active") {
      return { status: "rejected", code: "unknown_token" };
    }

    // A cloud decoy's events: the token's provider, and (gateway and
    // console callers) the API's judgement of the event.
    const cloudProvider = isCloudTokenType(token.type) ? CLOUD_TOKEN_PROVIDER[token.type] : null;
    let cloud: Omit<CloudJudgement, "armedKeyId"> | null = null;
    let severity: IncidentSeverity;
    if (agentId !== null) {
      // An agent key may report low, medium or high. Only the API raises
      // an incident to critical, so a key taken from one host cannot give
      // an event it made up the top level. A reported critical is
      // recorded as high rather than refused: the agent drops a report
      // the API answers with a 4xx, and the event would be lost.
      severity = report.severity === "critical" ? "high" : report.severity;
      if (report.severity === "critical" && !toldCritical.has(agentId)) {
        if (toldCritical.size >= MAX_TOLD_CRITICAL) toldCritical.clear();
        toldCritical.add(agentId);
        log.warn(`agent ${agentId} reported severity critical; recorded as high`);
      }
    } else {
      // The gateway forwards candidate events; the token's own type rules
      // are authoritative for whether this event is really a hit.
      const def = getTokenType(token.type as Parameters<typeof getTokenType>[0]);
      // A cloud event's presented secret is checked for the gateway's own
      // principal only (F0_INTERNAL_SECRET): a console key that read the
      // module, an open-mode caller, could otherwise make a critical
      // key_used by hand; theirs is not_checked, a probe. The compare runs
      // inside the cloud store, and the rule sees only the verdict.
      let verdict: CloudSecretVerdict = "not_checked";
      if (cloudProvider !== null && principal?.kind === "gateway") {
        verdict = cloudSecretVerdict(db, sealer, token.id, presentedSecret(eventRecord), {
          warn: (m) => request.log.warn(m),
        });
      }
      const ctx: MatchContext = verdict === "not_checked" ? {} : { cloudSecret: verdict };
      ctx.gateway = principal?.kind === "gateway";
      if (token.type === "mcp_config") ctx.lowDiscovery = (token.config as Record<string, unknown>)["discovery"] === "low";
      if (token.type === "audit_watch" && (principal?.kind === "key" || principal?.kind === "user" || principal?.kind === "env_admin")) {
        ctx.watchConfig = token.config;
      }
      if (token.type === "api_bearer" || token.type === "kubeconfig") {
        const digest = (token.config as Record<string, unknown>)["markerDigest"];
        if (typeof digest === "string") ctx.markerDigest = digest;
      }
      let match: ReturnType<NonNullable<typeof def>["matchTrigger"]> | undefined;
      try {
        match = def?.matchTrigger(report.event as never, token.id, ctx);
      } catch (err) {
        // A rule that throws on this event has not matched it: answering
        // 5xx would make the gateway retry the same event. The log names
        // the rule and the error's class, never the event.
        request.log.warn(
          { tokenType: token.type, errorClass: err instanceof Error ? err.constructor.name : typeof err },
          "token trigger rule failed on an event; treated as no match",
        );
        match = undefined;
      }
      if (!def || !match?.matched) {
        return { status: "rejected", code: "no_match" };
      }
      severity = match.severity;
      if (cloudProvider !== null) {
        // Only a matched secret makes a key_used (the rule says so too).
        const keyUsed = match.outcome === "key_used" && verdict === "matched";
        if (!keyUsed && severity === "critical") severity = "low";
        cloud = {
          provider: cloudProvider,
          outcome: keyUsed ? "key_used" : "probe",
          verdict,
          stated: keyUsed ? match.stated : undefined,
        };
      }
    }

    // Idempotency: a retried event (same eventId on the same token) answers
    // with the incident already recorded.
    // Collapse overlapping exports for one watch without retaining provider record IDs.
    const eventId = token.type === "audit_watch" && agentId === null
      ? createHash("sha256").update(JSON.stringify([token.id, eventRecord["timestamp"], eventRecord["sourceIp"]])).digest("hex")
      : report.eventId ?? null;
    const findDuplicate = () =>
      eventId === null
        ? undefined
        : db
            .select({ id: incidents.id })
            .from(incidents)
            .where(and(eq(incidents.tokenId, token.id), eq(incidents.eventId, eventId)))
            .get();
    const existing = findDuplicate();
    if (existing) return { status: "duplicate", incidentId: existing.id };

    const incidentId = `inc_${Date.now().toString(36)}${Math.random()
      .toString(36)
      .slice(2, 8)}`;
    const receivedAt = new Date(now());
    // Only an agent may say it lost a captured value; any other sender's
    // `captured` list is dropped here (vault.ts).
    let reported: Record<string, unknown> = acceptSentCaptured({ ...eventRecord }, agentId !== null);
    if (agentId === null && (token.type === "api_bearer" || token.type === "kubeconfig")) {
      reported["detail"] = { event: severity === "high" ? "marker_matched" : "probe" };
    }
    // A cloud token's event carries the API's judgement (cloud/ingest.ts):
    // the outcome and the verdict in `detail`, and on a key_used the
    // cloud's own caller as the source and its time as the event's, the
    // gateway's address kept as `detail.cloud.forwarder`, and the event's
    // provider identity for the duplicate check below. An agent's event
    // on a cloud token says only that no secret was checked.
    let callerIp: string | null | undefined;
    let eventKey: string | null = null;
    let rawTime: unknown = eventRecord["timestamp"];
    if (cloudProvider !== null) {
      if (agentId !== null) {
        reported = agentCloudEvent(reported, cloudProvider);
      } else if (cloud !== null) {
        // The armed key's id is no secret (the token's status shows it).
        const armedKeyId = cloud.outcome === "key_used" ? (cloudStatus(db, token.id)?.keyId ?? null) : null;
        const judged = judgedCloudEvent(reported, { ...cloud, armedKeyId });
        reported = judged.event;
        callerIp = judged.callerIp;
        eventKey = judged.eventKey;
        if (cloud.stated?.time) rawTime = cloud.stated.time;
      }
    }
    // Within the trusted window (7 days back, 5 minutes ahead), else the
    // ingest time: the cloud event's own time for a key_used.
    const eventTime = resolveEventTime(rawTime, receivedAt);
    // Captured credentials leave the event here, whoever sent it: the
    // incident row, its alert and every reader get the redacted event,
    // and the values go to the vault in the same transaction. Only the API
    // says what was captured: a `captured` list the sender supplied was
    // dropped above but for an agent's lost entries, which carry no value
    // and prove nothing (splitCaptured merges them in). A presented cloud
    // secret (`detail.cloud_secret`, the `x-api-key` header) is dropped
    // here too, from every event, and stored nowhere.
    const { event: storedEvent, secrets } = splitCaptured(reported);
    // Extract + enrich the source IP once at ingest; the event JSON stays
    // the authoritative full record. A key_used's source is the caller its
    // cloud event states, or unknown (null), never another field's hint.
    const sourceIp = callerIp !== undefined ? callerIp : (extractSourceIp(storedEvent) ?? null);
    const geoInfo = sourceIp ? geo.lookup(sourceIp) : null;
    // Which breadcrumb the captured credential came from (Plan call 9:
    // agent reports only; a console key could otherwise test passwords).
    // From the secrets in memory, before the transaction and outside it:
    // reads only, bounded per incident (breadcrumbs/attribute.ts), and
    // after the duplicate check, so a repeated event does no work. A
    // password proof makes the incident critical, and the throttle sees
    // it so; a user-name link leaves the agent's severity. A failure is
    // logged without a value and the incident is recorded unattributed.
    // A key_used (the gateway's own event with the token's ingest secret,
    // and nothing else) is linked to the cloud breadcrumb that planted the
    // key, if one did: by the token alone, one indexed read, no secret
    // (attributeCloudKey). A probe never looks; neither path opens the
    // other (an agent's event is never a key_used).
    const keyUsed = cloud?.outcome === "key_used";
    const storedDetail = storedEvent["detail"];
    const link: IncidentBreadcrumb | null =
      agentId === null
        ? keyUsed
          ? attributeCloudKey(db, token.id, attributionDeps, { warn: (m) => request.log.warn(m) })
          : null
        : attribute(
            db,
            sealer,
            breadcrumbKey,
            {
              tokenId: token.id,
              detail:
                typeof storedDetail === "object" && storedDetail !== null && !Array.isArray(storedDetail)
                  ? (storedDetail as Record<string, unknown>)
                  : {},
              secrets,
            },
            attributionDeps,
            { warn: (m) => request.log.warn(m) },
          );
    if (link?.match === "password") severity = "critical";
    // One transaction: the incident, its secrets, the throttle decision
    // and its alert commit together or not at all.
    // A verified cloud event the cloud delivered before (the Azure alert
    // posts each sign-in twice; a provider retries) answers as a duplicate
    // and records nothing: checked and recorded in this transaction, by
    // the provider's identity, for key_used events only, so a probe never
    // collides with or suppresses one.
    const recordedBefore = () => (eventKey === null ? null : cloudEventRecorded(db, token.id, eventKey));
    const seen: { id: string | null } = { id: null };
    try {
      write((tx) => {
        if (eventKey !== null) {
          seen.id = cloudEventRecorded(tx, token.id, eventKey);
          if (seen.id !== null) return;
        }
        // A suppression holds back the alert, never the incident: a
        // suppressed incident is recorded and grouped (unacknowledged) but
        // never reaches the throttle, a digest or any channel. The severity
        // is final here (a password proof included), and a critical one is
        // never suppressed. A lookup that fails means "not suppressed".
        let suppressedBy: string | null = null;
        try {
          suppressedBy =
            matchSuppression(tx, {
              sourceIp,
              tokenTags: storedTags(token.tags),
              tokenType: token.type,
              severity,
              at: receivedAt.toISOString(),
            })?.id ?? null;
        } catch (err) {
          // An error that ended the transaction itself (SQLITE_FULL,
          // IOERR, NOMEM, INTERRUPT) is not a failed lookup: what follows
          // would be written outside it. It fails the request (no row).
          if (!(db as unknown as { $client: { inTransaction: boolean } }).$client.inTransaction) throw err;
          suppressionLookupFailed(request.log, err, now());
        }
        // A suppressed incident is not throttled: it never reached the throttle.
        let throttled = false;
        if (suppressedBy === null) {
          ({ throttled } = pipeline.recordIncident(tx, {
            incidentId,
            tokenId: token.id,
            tokenType: token.type,
            tokenConfig: token.config,
            tokenTags: storedTags(token.tags),
            severity,
            sourceIp,
            seenAt: eventTime,
            receivedAt: receivedAt.toISOString(),
            event: storedEvent,
            // Names the host whose agent reported it: an event an agent
            // made up must not pass for a gateway hit with those told.
            ...(agentId !== null ? { agent: { id: agentId, hostname: principal?.label ?? agentId } } : {}),
            ...(link !== null ? { breadcrumb: link } : {}),
            // Past the throttle once per token and source an hour, up to a ceiling (alerts/pipeline.ts).
            ...(keyUsed ? { keyUsed: true } : {}),
          }));
        }
        // An agent's event on a cloud breadcrumb's reference token: its
        // sensor watches only a file it planted, so the file was written,
        // and the cloud token stays held (breadcrumbs/store.ts, write_state).
        if (agentId !== null) noteBreadcrumbTriggered(tx, token.id, agentId);
        // The incident's group, in a savepoint: a join that throws is
        // rolled back alone and the incident is recorded ungrouped, for a
        // worker tick to place (groupUngrouped). Grouping never costs an
        // incident or its alert.
        let groupId: string | null = null;
        try {
          groupId = tx.transaction((sp) =>
            joinGroup(sp, {
              incidentId,
              tokenId: token.id,
              sourceKey: groupSourceKey(sourceIp, agentId),
              seenAt: eventTime,
              receivedAt: receivedAt.toISOString(),
              severity,
              acknowledged: false,
              suppressed: suppressedBy !== null,
            }),
          );
        } catch (err) {
          // An error that ended the transaction itself (SQLITE_FULL,
          // IOERR, NOMEM, INTERRUPT, RAISE(ROLLBACK)) is no failed join:
          // the incident would be written outside it, without its alert.
          // It fails the request, with nothing written; the sender retries.
          if (!(db as unknown as { $client: { inTransaction: boolean } }).$client.inTransaction) throw err;
          groupJoinFailed(request.log, err, now());
          // Placed by the repair pass at the worker's next tick, once this commits.
          requestGroupRepair(db);
        }
        tx.insert(incidents)
          .values({
            id: incidentId,
            tokenId: token.id,
            severity,
            event: storedEvent,
            seenAt: eventTime,
            receivedAt: receivedAt.toISOString(),
            eventId,
            sourceIp,
            geo: geoInfo,
            country: geoInfo?.country ?? null,
            throttled,
            agentId,
            breadcrumb: link,
            breadcrumbId: link?.id ?? null,
            groupId,
            suppressedBy,
          })
          .run();
        if (eventKey !== null) recordCloudEvent(tx, token.id, eventKey, incidentId);
        storeSecrets(tx, sealer, incidentId, secrets, receivedAt.toISOString());
        // The gateway's and agents' reports are not audited one by one; a
        // console key's or the admin token's is, with the incident. (Open
        // mode's anonymous is not: it cannot be told from the gateway.)
        const p = request.principal;
        if (p && (p.kind === "key" || p.kind === "user" || p.kind === "env_admin")) {
          recordAudit(
            tx,
            {
              actor: actorOf(p),
              action: "incident.create",
              outcome: "ok",
              target: { type: "incident", id: incidentId },
              sourceIp: request.ip,
              detail: { tokenId: token.id },
            },
            receivedAt,
          );
        }
      });
    } catch (err) {
      // Two retries can race past the lookup; the unique index settles it
      // and the rollback takes the alert and throttle change with it.
      const raced = findDuplicate()?.id ?? recordedBefore();
      if (raced) return { status: "duplicate", incidentId: raced };
      throw err;
    }
    if (seen.id !== null) return { status: "duplicate", incidentId: seen.id };
    return { status: "recorded", incidentId, severity };
  };

  return { ingestEvent };
}

function isTokenAssigned(db: Db, agentId: string, tokenId: string): boolean {
  return (
    db
      .select({ tokenId: agentTokens.tokenId })
      .from(agentTokens)
      .where(and(eq(agentTokens.agentId, agentId), eq(agentTokens.tokenId, tokenId)))
      .get() !== undefined
  );
}
