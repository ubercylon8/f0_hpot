import { createHash, randomBytes } from "node:crypto";
import { and, asc, desc, eq, gt, inArray, sql, type SQL } from "drizzle-orm";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import {
  agentDeploySchema,
  retireDeploymentSchema,
  inventoryReference,
  agentEnrollSchema,
  agentHeartbeatIdentitySchema,
  agentHeartbeatSchema,
  agentIdSchema,
  agentListQuerySchema,
  agentPatchSchema,
  agentSensorsSaveSchema,
  canonicalAddress,
  checkHostPath,
  cloudRefusalSchema,
  DEPLOYMENT_NOTE_MAX_CHARS,
  hostnameKey,
  hostPlatformOf,
  hostWriteStatusSchema,
  isDirectoryTokenType,
  joinHostPath,
  MAX_AGENT_SENSORS,
  MAX_HEARTBEAT_ANSWER_BYTES,
  MAX_REMOVALS,
  TOKEN_ID_MAX_LENGTH,
  tokenIdSchema,
  WINLOG_MAX_ACCOUNTS,
  adAccountConfigSchema,
  type AgentApproval,
  type AgentSensorInput,
  type AgentSummary,
  type HostPathRefusal,
  type HostWriteStatus,
  type SensorRunState,
  type WinlogAccount,
} from "@f0/deception-shared";
import { getTokenType, isCloudTokenType } from "@f0/deception-tokens-core";
import type { Db } from "../db/index.js";
import { agentDeployments, agentGroups, agentGroupSensors, agents, agentSensors, agentTokens, tokens } from "../db/schema.js";
import { newId, newTokenId } from "../ids.js";
import { hashAgentKey, verifyAgentKey } from "../auth.js";
import { enrollApprovalFromEnv, findEnrollmentCredential, recordEnrollmentUse } from "../enrollment.js";
import { AUDIT_DETAIL_MAX_BYTES, RefusalAudit, recordAudit, SYSTEM_ACTOR } from "../audit.js";
import type { DbOrTx } from "../alerts/outbox.js";
import type { AgentMonitor } from "../alerts/agent-monitor.js";
import { safeText } from "../safe-text.js";
import { agentStatus, pollIntervalSeconds } from "../agent-status.js";
import { hostLabel } from "../alerts/render.js";
import { generateContextFor } from "./tokens.js";
import { DEFAULT_LIMIT } from "../rate-limit.js";
import {
  decoyBudget,
  decoyFilesError,
  deliverSensorConfig,
  type DecoyMemo,
  type OwedDecoyFile,
  plantableFile,
  stampModified,
  storedDecoyFiles,
  sweepDecoyHashes,
  undeliveredFiles,
} from "../decoy-files.js";
import { dataFieldSize, deploymentSize, packAnswer } from "../heartbeat-answer.js";
import type { Sealer } from "../sealing.js";
import {
  activeBreadcrumbCount,
  applyRemovalResults,
  BreadcrumbAuditThrottle,
  breadcrumbSensors,
  comparablePath,
  markBreadcrumbsDelivered,
  pendingRemovals,
  recordBreadcrumbStates,
  sensorUsesPath,
  STATE_AUDIT_INTERVAL_MS,
  writeOwedBreadcrumbAudits,
} from "../breadcrumbs/deliver.js";
import { cloudTokenBacked, DELIVERED_STATES, listBreadcrumbs, orphanBreadcrumbsOfAgent, pathsInUse } from "../breadcrumbs/store.js";
import {
  bumpSensorsVersion,
  groupSensorLabel,
  planOwnRows,
  portAsNumber,
  portInvalid,
  sameSensor,
  SENSOR_ORDER,
  sensorRuleErrors,
} from "../sensor-save.js";

/** The 409 of approving or rejecting an agent that does not wait for approval. */
const AGENT_NOT_PENDING = { error: "agent_not_pending", message: "this agent does not wait for approval" } as const;

/** The 409 of queueing `what` for an agent that waits for approval (deploy, breadcrumb plant). */
export function agentPendingRefusal(what: string): { error: "agent_pending"; message: string } {
  return {
    error: "agent_pending",
    message: `this agent waits for approval in the console: approve it on the Agents page before it is given ${what}`,
  };
}

/** An audit row's account of breadcrumbs: the first AUDIT_LISTED_BREADCRUMBS ids, and the count. */
const breadcrumbAuditDetail = (b: { ids: string[]; count: number }) => ({ breadcrumbs: b.ids, breadcrumbCount: b.count });

/** For a re-enrollment's audit row: the breadcrumbs whose files the new key receives, when there are any. */
function reenrolledBreadcrumbs(db: DbOrTx, agentId: string) {
  const delivered = deliveredBreadcrumbs(db, agentId);
  return delivered.count > 0 ? breadcrumbAuditDetail(delivered) : {};
}

/** The most breadcrumb ids an audit row lists; it also counts them all. */
const AUDIT_LISTED_BREADCRUMBS = 64;

/** The ids (newest first) and count of the agent's breadcrumbs whose files its heartbeat delivers. */
function deliveredBreadcrumbs(db: DbOrTx, agentId: string): { ids: string[]; count: number } {
  const count = activeBreadcrumbCount(db, agentId);
  if (count === 0) return { ids: [], count };
  const ids = listBreadcrumbs(db, { agentId, states: DELIVERED_STATES, limit: AUDIT_LISTED_BREADCRUMBS }).map((r) => r.id);
  return { ids, count };
}

/** The largest account of a written save (its version and row counts) a sensor save's audit detail gets. */
const SAVED_DETAIL_ROOM = {
  version: { from: Number.MAX_SAFE_INTEGER, to: Number.MAX_SAFE_INTEGER },
  kept: MAX_AGENT_SENSORS,
  changed: MAX_AGENT_SENSORS,
  added: MAX_AGENT_SENSORS,
  removed: MAX_AGENT_SENSORS,
};

/**
 * A sensor save's audit detail: counts, the sensors' kinds and the ids of
 * the tokens its decoy files name, never a file's content. Ids that would
 * take the detail over AUDIT_DETAIL_MAX_BYTES are counted instead, with
 * room kept for what a save adds once written (SAVED_DETAIL_ROOM).
 */
function sensorSaveDetail(sensors: readonly AgentSensorInput[]): Record<string, unknown> {
  const files = sensors.flatMap((s) => s.config.files ?? []);
  const ids = [...new Set(files.flatMap((f) => ("token_id" in f ? [f.token_id] : [])))];
  // A winlog sensor lists up to WINLOG_MAX_ACCOUNTS tokens: only how many.
  const winlogTokens = sensors
    .filter((s) => s.kind === "winlog")
    .reduce((n, s) => n + (Array.isArray(s.config["tokens"]) ? Math.min(s.config["tokens"].length, WINLOG_MAX_ACCOUNTS) : 0), 0);
  const detail = {
    sensors: sensors.length,
    kinds: sensors.map((s) => s.kind),
    files: files.length,
    token_files: files.filter((f) => "token_id" in f).length,
    ...(sensors.some((s) => s.kind === "winlog") ? { winlog_tokens: winlogTokens } : {}),
    token_ids: [] as string[],
  };
  const size = (omitted: number) =>
    Buffer.byteLength(
      JSON.stringify({ ...SAVED_DETAIL_ROOM, ...detail, ...(omitted > 0 ? { token_ids_omitted: omitted } : {}) }),
      "utf8",
    );
  for (const id of ids) {
    detail.token_ids.push(id);
    if (size(ids.length - detail.token_ids.length + 1) > AUDIT_DETAIL_MAX_BYTES) {
      detail.token_ids.pop();
      break;
    }
  }
  const omitted = ids.length - detail.token_ids.length;
  return omitted > 0 ? { ...detail, token_ids_omitted: omitted } : detail;
}

const isConfigObject = (c: unknown): c is Record<string, unknown> =>
  typeof c === "object" && c !== null && !Array.isArray(c);

/** The most issues, and characters of each, a refused sensor save names. */
const MAX_ISSUES = 3;
const MAX_ISSUE_CHARS = 160;

/**
 * A refused sensor save's issues, each naming its field
 * (`sensors.0.config.files.2.text: at most 8192 bytes of UTF-8`). A union
 * of file shapes is described by the shape it came closest to. Cut short,
 * so that a large value (an unknown key's name, which zod quotes) is not
 * sent back.
 */
export function describeIssues(issues: readonly z.core.$ZodIssue[]): string {
  const flat: string[] = [];
  const walk = (list: readonly z.core.$ZodIssue[], prefix: PropertyKey[]) => {
    for (const issue of list) {
      const path = [...prefix, ...issue.path];
      if (issue.code === "invalid_union" && issue.errors.length > 0) {
        const closest = issue.errors.reduce((a, b) => (b.length < a.length ? b : a));
        walk(closest, path);
        continue;
      }
      const line = `${path.map(String).join(".")}: ${issue.message}`;
      flat.push(line.length > MAX_ISSUE_CHARS ? `${line.slice(0, MAX_ISSUE_CHARS)}…` : line);
    }
  };
  walk(issues, []);
  const more = flat.length - MAX_ISSUES;
  return flat.slice(0, MAX_ISSUES).join("; ") + (more > 0 ? `; and ${more} more` : "");
}

/** A sensor named a token that can't receive its detections. */
class SensorTokenError extends Error {}
/** A sensor save from a version another change has passed: 409 sensors_changed. */
class SensorsChangedError extends Error {
  constructor(readonly current: number) {
    super("sensors_changed");
  }
}
/** A sensor's decoy file names a cloud token a breadcrumb holds: 409 cloud_token_in_use. */
class SensorCloudTokenError extends Error {}
/** A winlog sensor, or a token it lists or another sensor names, breaks a directory rule: 400 with its own code. */
class WinlogRuleError extends Error {
  constructor(
    readonly code: "winlog_windows_only" | "winlog_token_invalid" | "winlog_one_per_agent",
    message: string,
  ) {
    super(message);
  }
}

/** What a winlog sensor's config must hold; a disabled one may list no token yet (or no `tokens` key at all). */
const WINLOG_INPUT_ENABLED = z.object({ tokens: z.array(tokenIdSchema).min(1).max(WINLOG_MAX_ACCOUNTS) });
const WINLOG_INPUT_DISABLED = z.object({ tokens: z.array(tokenIdSchema).max(WINLOG_MAX_ACCOUNTS).default([]) });

/**
 * The 409 cloud_token_in_use of a sensor save whose decoy file names a
 * cloud token a breadcrumb holds (cloudTokenBacked): one key, one place.
 */
export function cloudTokenCarriedMessage(kind: string, name: string, tokenId: string): string {
  return (
    `sensor "${kind}" file "${name}": a breadcrumb already carries the key of cloud token ${tokenId} (planted now, or at some time ` +
    "before): a key is planted in one place only; make a new cloud token for this file"
  );
}

/** How long POST /agents/:id/reenroll lets an enrollment replace the agent's key. */
export const REENROLL_WINDOW_MS = 3_600_000;

function hostnameEnrolledMessage(hostname: string): string {
  return (
    `An agent named ${hostname} is already enrolled. Ask an operator to choose ` +
    `"Allow re-enrollment" for it in the console, then enroll again within one hour.`
  );
}

/** Moved to the shared package with the enrollment schema; still exported from here for the tests. */
export { hostnameKey };

type EnrollOutcome =
  | { kind: "created"; agentId: string }
  | { kind: "reenrolled"; agentId: string; platformFrom: string }
  | { kind: "refused"; agentId: string };

/** Why the console will not have an agent write at a path: the answer to send. */
export interface HostPathRefusalAnswer {
  status: 400 | 409;
  body: { error: "path_refused" | "platform_unknown"; reason?: HostPathRefusal; message: string };
}

/**
 * Whether the host path rules (packages/shared host-path.ts) refuse `path`
 * on an agent that reports `platform` (`linux/amd64`, as it enrolled):
 * `400 path_refused` with the rule's reason, or `409 platform_unknown` when
 * the platform maps to no rule set, so no path can be checked for it. Null:
 * the path may be asked for (the agent checks it again on the host). The
 * message never repeats the path; the platform, which the agent chose, is
 * quoted cleaned and cut.
 */
export function hostPathRefusal(platform: string, path: string): HostPathRefusalAnswer | null {
  const host = hostPlatformOf(platform);
  if (host === null) {
    return {
      status: 409,
      body: {
        error: "platform_unknown",
        message:
          `this agent reports its platform as ${JSON.stringify(safeText(platform, 64))}, which the host path rules do not cover ` +
          "(windows, darwin, linux, freebsd, openbsd and netbsd are covered): no path can be checked for it, so the console has it write nothing",
      },
    };
  }
  const checked = checkHostPath(host, path);
  if (checked.ok) return null;
  return {
    status: 400,
    body: { error: "path_refused", reason: checked.reason, message: `path refused (${checked.reason}): ${checked.detail}` },
  };
}

/** hostPathRefusal for the file a deployment writes: `filename` in `targetDir`. */
function deploymentPathRefusal(platform: string, targetDir: string, filename: string): HostPathRefusalAnswer | null {
  const host = hostPlatformOf(platform);
  return hostPathRefusal(platform, host === null ? targetDir : joinHostPath(host, targetDir, filename));
}

/**
 * What an earlier release (before the create-only writer) does with a
 * deployment: writes its file over whatever is there, 0644, and creates its
 * directory anywhere, 0755.
 */
const EARLIER_DEPLOY_WRITER =
  "which writes a deployment's file over an existing one, readable by every user, and creates its directory anywhere";
/**
 * What it does with a planted file (a planted_credential sensor, so a
 * breadcrumb): writes it only where nothing is, but creates its directories
 * anywhere and follows a link at its path (a dangling link makes it create
 * the target).
 */
export const EARLIER_PLANTED_WRITER =
  "which creates a planted file's directories anywhere and writes the file through a link at its path";

/**
 * Why nothing is written for an agent whose host_writes is null, where no
 * heartbeat is at hand: null is both an agent of an earlier release and one
 * enrolled or re-enrolled that has not sent a heartbeat since, and the
 * agent row does not tell them apart (enrolment sets last_seen_at too).
 * `writer`: what the earlier release does with this kind of write; `then`:
 * what the operator does.
 */
export function noHostWriteRecord(writer: string, then: string): string {
  return (
    `this agent has not reported a host-write record: it is of an earlier release (${writer}), ` +
    `or it has not sent a heartbeat since it was enrolled; ${then}`
  );
}

/** The same at a heartbeat that carries none: the agent is of an earlier release. */
const heartbeatWithoutRecord = (writer: string, then: string) =>
  `this agent's heartbeat carries no host-write record: it is of an earlier release (${writer}); ${then}`;

/** The error of a deployment queued before the API refused them, failed at such a heartbeat. */
const QUEUED_DEPLOYMENT_FAILED = `agent_too_old: ${heartbeatWithoutRecord(EARLIER_DEPLOY_WRITER, "upgrade the agent, then deploy again")}`;
/**
 * The error a breadcrumb not yet planted is refused with at such a
 * heartbeat: none is delivered to it (deliver.ts, breadcrumbSensors).
 */
const OLD_AGENT_BREADCRUMB = `agent_too_old: ${heartbeatWithoutRecord(
  EARLIER_PLANTED_WRITER,
  "it is delivered once the agent is upgraded and reports one",
)}`;

/** The planted_credential fields that decide what file is written, compared to tell a saved sensor sent back from a new one. */
const plantedIdentity = (config: unknown): string => {
  const c = typeof config === "object" && config !== null ? (config as Record<string, unknown>) : {};
  return JSON.stringify([c["path"] ?? null, c["content"] ?? null, c["label"] ?? null]);
};

/** The most characters of the host writer's error text that are kept. */
const HOST_WRITE_ERROR_MAX_CHARS = 500;

/**
 * The host-write state a heartbeat reported, as stored on the agent: its
 * fields only, the error text cleaned (safeText) and cut. Null when the
 * heartbeat carried none: an agent of a release before host-write records.
 */
function storedHostWrites(reported: HostWriteStatus | undefined): string | null {
  if (reported === undefined) return null;
  const error = reported.error === undefined ? "" : safeText(reported.error, HOST_WRITE_ERROR_MAX_CHARS);
  return JSON.stringify({ state: reported.state, entries: reported.entries, ...(error ? { error } : {}) });
}

/** The stored host-write state, checked again; a value that is not one reads as null. */
export function readHostWrites(stored: string | null): HostWriteStatus | null {
  if (stored === null) return null;
  let value: unknown;
  try {
    value = JSON.parse(stored);
  } catch {
    return null;
  }
  const parsed = hostWriteStatusSchema.safeParse(value);
  return parsed.success ? parsed.data : null;
}

/** A sensor's stored state as the API reports it: `unknown` until its agent reports one. */
function runState(state: string | null): SensorRunState {
  return state === "running" || state === "failed" ? state : "unknown";
}

export function registerAgentRoutes(
  app: FastifyInstance,
  db: Db,
  monitor: AgentMonitor,
  sealer: Sealer,
  now: () => number = Date.now,
): void {
  // Per agent, the decoy files its last heartbeat left out (sensor, name,
  // reason), so each change is logged once rather than at every beat. An
  // agent whose files all go out has no entry.
  const lastUndelivered = new Map<string, string>();
  // The agents whose last heartbeat listed no decoy_have: of a release
  // before decoy files by hash, they are sent token files without bytes,
  // and the listing shows those files undelivered (agent_too_old). Kept in
  // memory: after a restart an agent shows it again from its next beat.
  const withoutDecoyHave = new Set<string>();
  // Per agent, the breadcrumbs its last heartbeat left out for the 64-sensor
  // cap, so each change is logged once.
  const lastOverCap = new Map<string, string>();
  // Which report-driven breadcrumb changes get an audit row (deliver.ts).
  // A change it held back is written by the next heartbeat after its
  // interval (any agent's), by this timer when no heartbeat comes, and at
  // shutdown.
  const breadcrumbAudits = new BreadcrumbAuditThrottle();
  const writeOwed = (all: boolean) => {
    try {
      db.transaction((tx) => writeOwedBreadcrumbAudits(tx, breadcrumbAudits, new Date(now()), all));
    } catch (err) {
      app.log.error({ err }, "breadcrumb audit rows held back could not be written");
    }
  };
  const owedTimer = setInterval(() => writeOwed(false), STATE_AUDIT_INTERVAL_MS);
  owedTimer.unref();
  app.addHook("onClose", async () => {
    clearInterval(owedTimer);
    writeOwed(true);
  });

  // Which refused enrollments get an audit row (RefusalAudit): one a minute
  // per address and hostname, five a minute per address, the rest counted
  // (on top of the route's own limit of 10 requests a minute per address).
  const enrollRefusals = new RefusalAudit();
  app.post(
    "/api/v1/agent/enroll",
    // Open: the enrollment token travels in the body and is checked below.
    { config: { scope: "open", rateLimit: { max: 10, timeWindow: "1 minute" } } },
    async (request, reply) => {
    const parsed = agentEnrollSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const at = now();
    const credential = findEnrollmentCredential(db, parsed.data.enrollment_token, at);
    if (!credential) {
      return reply.unauthorized("invalid enrollment token");
    }
    // Whoever holds an enrollment token; the agent is the target.
    const actor = { kind: "anonymous" as const, id: credential.id, label: credential.label, role: null };
    const atIso = new Date(at).toISOString();
    const hostname = parsed.data.hostname;
    const key = hostnameKey(hostname);
    const rawKey = `fdk_${randomBytes(30).toString("base64url")}`;
    // A token that requires approval enrolls an agent pending, new or
    // re-enrolled alike: it is given nothing until an operator approves it.
    const approval: AgentApproval = credential.approval === "required" ? "pending" : "approved";
    const approvalColumns = { approval, enrolledVia: credential.id, pendingSince: approval === "pending" ? atIso : null };

    // A hostname already enrolled (compared in hostnameKey's form) keeps
    // its agent and key unless an operator opened its re-enrollment window.
    // One transaction: the window is closed by the update that replaces the
    // key, and that update counts only while the window is still open, so it
    // admits one enrollment. The comparison runs here, not in SQL, so that it
    // and the throttle key are one function (the fleet is read once per
    // enrollment, which the route limits to 10 a minute per address).
    const outcome = db.transaction((tx): EnrollOutcome => {
      let winlogOff: { sensors: number; tokens_unbound: number } | null = null;
      const enrolled = tx
        .select({ id: agents.id, hostname: agents.hostname, platform: agents.platform, reenrollUntil: agents.reenrollUntil })
        .from(agents)
        .orderBy(asc(agents.createdAt), asc(agents.id))
        .all()
        .filter((a) => hostnameKey(a.hostname) === key);
      let result: EnrollOutcome;
      const first = enrolled[0];
      if (first !== undefined) {
        const open = enrolled.find((a) => a.reenrollUntil !== null && a.reenrollUntil > atIso);
        if (!open) return { kind: "refused", agentId: first.id };
        // The platform and version are the re-enrolling agent's: a host
        // reinstalled with another system gets that system's host path rules.
        // The host-write record is the previous agent's: forgotten, so
        // nothing is written for the new one until its heartbeat reports one.
        const replaced = tx
          .update(agents)
          .set({
            agentKeyHash: hashAgentKey(rawKey),
            platform: parsed.data.platform,
            version: parsed.data.version,
            status: "online",
            lastSeenAt: atIso,
            reenrollUntil: null,
            hostWrites: null,
            ...approvalColumns,
          })
          .where(and(eq(agents.id, open.id), gt(agents.reenrollUntil, atIso)))
          .run();
        if (replaced.changes === 0) return { kind: "refused", agentId: open.id };
        result = { kind: "reenrolled", agentId: open.id, platformFrom: open.platform };
        // A winlog sensor runs on Windows only: on any other system its
        // sensors are disabled (kept, with their list) and the ad_account
        // tokens it watched are no longer this agent's to report on, as a
        // save that disables it would leave them.
        if (hostPlatformOf(parsed.data.platform) !== "windows") winlogOff = disableWinlog(tx, open.id, atIso);
      } else {
        const id = `agt_${randomBytes(8).toString("hex")}`;
        tx.insert(agents)
          .values({
            id,
            agentKeyHash: hashAgentKey(rawKey),
            hostname,
            platform: parsed.data.platform,
            version: parsed.data.version,
            status: "online",
            lastSeenAt: atIso,
            createdAt: atIso,
            ...approvalColumns,
          })
          .run();
        result = { kind: "created", agentId: id };
      }
      recordEnrollmentUse(tx, credential.id, at);
      recordAudit(
        tx,
        {
          actor,
          action: "agent.enroll",
          outcome: "ok",
          target: { type: "agent", id: result.agentId },
          sourceIp: request.ip,
          detail: {
            reenrolled: result.kind === "reenrolled",
            approval,
            // The breadcrumb files the new key's heartbeat will receive.
            ...(result.kind === "reenrolled" ? reenrolledBreadcrumbs(tx, result.agentId) : {}),
            // Both values are agent-chosen, at most 64 characters each.
            ...(result.kind === "reenrolled" && result.platformFrom !== parsed.data.platform
              ? { platform: { from: result.platformFrom, to: parsed.data.platform } }
              : {}),
            ...(winlogOff !== null ? { winlog_disabled: winlogOff } : {}),
          },
        },
        new Date(at),
      );
      return result;
    });

    if (outcome.kind === "refused") {
      // Fixed-size keys: the address, and a digest of the hostname's key.
      const digest = createHash("sha256").update(key).digest("base64url");
      const audit = enrollRefusals.admit(request.ip, `${request.ip}\n${digest}`, at);
      if (audit.write) {
        recordAudit(
          db,
          {
            actor,
            action: "agent.enroll_refused",
            outcome: "denied",
            target: { type: "agent", id: outcome.agentId },
            sourceIp: request.ip,
            ...(audit.suppressed > 0 ? { detail: { suppressed: audit.suppressed } } : {}),
          },
          new Date(at),
        );
      }
      // A system alert on every refusal, audited or not: the monitor bounds
      // it (once an hour per hostname). The subject is the compared form,
      // which names an enrolled host, so senders cannot mint new subjects.
      monitor.enrollRefused(key, request.ip, at);
      return reply.code(409).send({ error: "hostname_enrolled", message: hostnameEnrolledMessage(hostname) });
    }
    // After the commit: the agent exists, with its enrolled_via.
    if (approval === "pending") monitor.enrollPending(outcome.agentId, hostname, request.ip, at);
    return reply
      .code(outcome.kind === "created" ? 201 : 200)
      .send({ agent_id: outcome.agentId, agent_key: rawKey, approval });
    },
  );

  // Let the next enrollment under this agent's hostname, within the hour,
  // replace its key (a reinstalled host); the window closes when one does.
  //
  // Whoever enrolls in the window holds the agent's key, and its heartbeat
  // answer carries the files of the agent's delivered breadcrumbs, which
  // hold their passwords: opening it for such an agent is a reveal, and
  // asks for credentials:reveal as well. The audit row names those
  // breadcrumbs; a plant waits until the window closes (routes/breadcrumbs.ts).
  // A console session is asked to confirm its key first (stepUp), for any
  // agent: a window left open is how a delivered breadcrumb would be taken.
  app.post(
    "/api/v1/agents/:id/reenroll",
    { config: { permission: "agents:write", audit: "agent.reenroll_open", stepUp: true } },
    async (request, reply) => {
      const { id } = request.params as { id: string };
      if (!db.select({ id: agents.id }).from(agents).where(eq(agents.id, id)).get()) return reply.notFound("agent not found");
      const delivered = deliveredBreadcrumbs(db, id);
      const principal = request.principal;
      if (delivered.count > 0 && principal && !principal.permissions.includes("credentials:reveal")) {
        // A permission refusal, audited as the auth hook's are (audit.ts: every 403 is one).
        request.refusal = { principal, reason: "permission", permission: "credentials:reveal" };
        return reply.code(403).send({
          error: "breadcrumbs_delivered",
          message:
            `this agent is delivered ${delivered.count} breadcrumb file(s), which hold their passwords, and the key a ` +
            "re-enrollment issues receives them: retire its breadcrumbs first, or ask someone who may reveal credentials " +
            "(credentials:reveal) to allow the re-enrollment",
        });
      }
      const reenrollUntil = new Date(now() + REENROLL_WINDOW_MS).toISOString();
      const result = db.update(agents).set({ reenrollUntil }).where(eq(agents.id, id)).run();
      if (result.changes === 0) return reply.notFound("agent not found");
      request.audit.detail = { reenrollUntil, ...(delivered.count > 0 ? breadcrumbAuditDetail(delivered) : {}) };
      return reply.send({ reenrollUntil });
    },
  );

  // Open: the agent key is checked below, where a retired agent's 410 is
  // told apart from a bad key's 401.
  app.post("/api/v1/agent/heartbeat", { config: { scope: "open", rateLimit: { max: DEFAULT_LIMIT } } }, async (request, reply) => {
    const auth = request.headers.authorization;
    const key = auth?.startsWith("Bearer ") ? auth.slice(7) : undefined;
    // Who is asking comes first, from the agent id alone. The rest of the
    // body is checked once the agent is known: a body that fails its schema
    // is a 400 to the agent, not a 401.
    const named = agentHeartbeatIdentitySchema.safeParse(request.body);
    if (!key || !named.success) return reply.unauthorized("missing credentials");

    const agent = db.select().from(agents).where(eq(agents.id, named.data.agent_id)).get();
    // Distinguish "this agent was retired" from "these credentials are
    // wrong". A retired agent is told so definitively (410) so it can stop
    // its sensors instead of running honeypots nobody is listening to.
    // A bad key on an agent that still exists stays a 401: it may be an
    // orphaned process superseded by a re-enrollment, and it must keep
    // retrying rather than treat a transient problem as decommissioning.
    if (!agent) {
      return reply.code(410).send({
        statusCode: 410,
        error: "Gone",
        status: "revoked",
        message: "agent is no longer registered with this console",
      });
    }
    if (!verifyAgentKey(key, agent.agentKeyHash)) {
      return reply.unauthorized("unknown agent or bad key");
    }
    // An invalid heartbeat applies nothing.
    const body = agentHeartbeatSchema.safeParse(request.body);
    if (!body.success) {
      // Each issue names its field (`sensors.0.kind: …`): the agent stops
      // sending a state report the console refuses only when the message
      // names the states. A field's path and the schema's message never
      // quote the value.
      return reply.badRequest(body.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "));
    }
    const reported = body.data.sensors;
    // An agent waiting for approval (decision 10) is kept alive and nothing
    // more: what it reports of deployments, sensors and removals is not
    // applied, and its answer carries no sensor, deployment, removal or file.
    const pendingApproval = agent.approval === "pending";

    // One write transaction: liveness, deployment results and sensor state
    // (with the sensor_failed alerts it raises) commit together.
    const at = now();
    const atIso = new Date(at).toISOString();
    let ignoredReports = 0;
    db.transaction((tx) => {
      tx.update(agents)
        .set({
          status: "online",
          lastSeenAt: atIso,
          // Refresh on every beat: recorded only at enrollment, it went stale
          // the moment an agent was upgraded, so the fleet list showed old
          // versions for hosts that were already patched.
          ...(body.data.version ? { version: body.data.version } : {}),
          // Every beat replaces it: a beat without one (an agent downgraded
          // to a release before host-write records) clears it to null.
          hostWrites: storedHostWrites(body.data.host_writes),
          // Where this beat came from (F0_TRUSTED_PROXIES decides
          // request.ip): read only for incidents' source labels.
          lastSourceIp: canonicalAddress(request.ip),
        })
        .where(eq(agents.id, agent.id))
        .run();
      if (pendingApproval) return;

      // Token-deployment results from the agent's previous work (agent-scoped
      // update only — an agent can only complete its own pending deployments).
      for (const r of body.data.deployment_results ?? []) {
        tx.update(agentDeployments)
          .set({
            status: r.ok ? "done" : "failed",
            error: r.ok ? null : (r.error ?? "agent reported failure"),
            // Kept for a success only (`already_present: …`); a failure's error says what happened.
            note: r.ok && r.note !== undefined ? safeText(r.note, DEPLOYMENT_NOTE_MAX_CHARS) || null : null,
            completedAt: atIso,
          })
          .where(
            and(
              eq(agentDeployments.id, r.id),
              eq(agentDeployments.agentId, agent.id),
              eq(agentDeployments.status, "pending"),
            ),
          )
          .run();
      }

      // An absent list leaves the stored state alone.
      if (reported !== undefined) {
        // agent.lastSeenAt was read before this beat updated it: a sensor
        // changed since then reports as it was before the change.
        monitor.recordSensorStates(agent.id, agent.hostname, reported, at, agent.lastSeenAt, tx);
        // Its breadcrumbs (ids brc_…): running is planted, failed refused.
        ignoredReports += recordBreadcrumbStates(tx, breadcrumbAudits, agent, reported, new Date(at));
      }
      // What became of the removals of earlier answers; only this agent's
      // retiring breadcrumbs, by the removal id each was sent with.
      const breadcrumbResults = [];
      for (const result of body.data.removal_results ?? []) {
        if (!result.id.startsWith("cmp_")) {
          breadcrumbResults.push(result);
          continue;
        }
        const removed = result.outcome === "removed" || result.outcome === "missing";
        tx.update(agentDeployments).set({
          status: removed ? "retired" : "retire_refused",
          error: removed ? null : result.outcome, completedAt: atIso,
        }).where(and(eq(agentDeployments.agentId, agent.id), eq(agentDeployments.id, result.id),
          eq(agentDeployments.status, "retiring"))).run();
      }
      ignoredReports += applyRemovalResults(tx, agent, breadcrumbResults, new Date(at));
      // Breadcrumb audit rows held back whose interval has passed (any agent's).
      writeOwedBreadcrumbAudits(tx, breadcrumbAudits, new Date(at));
    });
    if (ignoredReports > 0) {
      // A count only: the ids and texts are the agent's.
      request.log.info(`agent ${agent.id}: ${ignoredReports} breadcrumb state or removal report(s) ignored (not its own, or not in a state they apply to)`);
    }
    // Before any breadcrumb or decoy work: no breadcrumb is marked delivered,
    // no decoy file is read, no deployment is looked at.
    if (pendingApproval) {
      // Its alert again, should the one at enrolment have found no channel
      // (the monitor bounds it: once an hour per host, ten an hour in all).
      monitor.enrollPending(agent.id, agent.hostname, request.ip, at);
      return reply.send({
        poll_interval_seconds: pollIntervalSeconds(),
        sensors: [],
        deployments: [],
        removals: [],
        approval: "pending",
      });
    }

    // Sensor configuration is fleet-managed via the console (DB-backed).
    // The agent echoes each sensor's id back in its state reports. A token
    // file is delivered as its bytes (decoy-files.ts), within one budget
    // for the whole heartbeat, spent in the order the sensors were saved.
    sweepDecoyHashes(db, at);
    const budget = decoyBudget();
    // The decoy files the agent holds go without their bytes.
    const have = body.data.decoy_have === undefined ? undefined : new Set(body.data.decoy_have);
    if (have === undefined) withoutDecoyHave.add(agent.id);
    else withoutDecoyHave.delete(agent.id);
    const left: string[] = [];
    const owed: OwedDecoyFile[] = [];
    const sensors = db
      .select({
        id: agentSensors.id,
        kind: agentSensors.kind,
        enabled: agentSensors.enabled,
        config: agentSensors.config,
      })
      .from(agentSensors)
      .where(eq(agentSensors.agentId, agent.id))
      .orderBy(...SENSOR_ORDER)
      .all()
      .map((s) => {
        if (!isConfigObject(s.config)) return s;
        const delivered = deliverSensorConfig(db, sealer, s.config, budget, have);
        owed.push(...delivered.owed);
        for (const u of delivered.undelivered) left.push(`sensor ${s.id} (${s.kind}) file "${u.name}": ${u.reason}`);
        return { ...s, config: delivered.config };
      });
    // The agent's breadcrumbs follow its own sensors, as planted files, within
    // the 64 an agent runs; a retiring one is not among them (the agent would
    // refuse to remove a file a sensor of the same answer plants): its
    // removal goes out instead. An agent that reported no host-write record
    // is sent none: those not planted yet are refused (agent_too_old), the
    // planted ones stay planted.
    const crumbs = breadcrumbSensors(
      db,
      sealer,
      breadcrumbAudits,
      agent,
      new Date(at),
      Number.MAX_SAFE_INTEGER,
      body.data.host_writes === undefined ? OLD_AGENT_BREADCRUMB : null,
    );
    const room = Math.max(0, MAX_AGENT_SENSORS - sensors.length);
    const overCap = crumbs.slice(room).map((c) => c.id);
    const overKey = overCap.join(",");
    if (overKey !== (lastOverCap.get(agent.id) ?? "")) {
      if (overCap.length === 0) lastOverCap.delete(agent.id);
      else {
        lastOverCap.set(agent.id, overKey);
        request.log.warn(`agent ${agent.id}: breadcrumbs not delivered, over the ${MAX_AGENT_SENSORS} sensors an agent runs: ${overKey}`);
      }
    }
    const delivered = [...sensors, ...crumbs.slice(0, room)];
    // Recorded before the answer goes: a cloud breadcrumb sent and never
    // answered holds its token (breadcrumbs/store.ts, write_state).
    markBreadcrumbsDelivered(db, crumbs.slice(0, room).map((c) => c.id));
    const removals = pendingRemovals(db, agent.id);
    const removalPlatform = hostPlatformOf(agent.platform);
    if (removalPlatform && removals.length < MAX_REMOVALS && body.data.host_writes) {
      const retiring = db.select({ id: agentDeployments.id, dir: agentDeployments.targetDir, file: agentDeployments.filename })
        .from(agentDeployments).where(and(eq(agentDeployments.agentId, agent.id), eq(agentDeployments.status, "retiring")))
        .orderBy(asc(agentDeployments.createdAt)).limit(MAX_REMOVALS - removals.length).all();
      for (const d of retiring) {
        removals.push({ id: d.id, path: joinHostPath(removalPlatform, d.dir, d.file) });
      }
    }
    const leftKey = left.join("\n");
    if (leftKey !== (lastUndelivered.get(agent.id) ?? "")) {
      if (left.length === 0) lastUndelivered.delete(agent.id);
      else {
        lastUndelivered.set(agent.id, leftKey);
        request.log.warn(`agent ${agent.id}: decoy files not delivered: ${left.join("; ")}`);
      }
    }

    // An agent that reported no host-write record (a release before the
    // create-only writer) is sent no deployment: those queued for it, before
    // the API refused them, fail now, all at once, with one audit row.
    if (body.data.host_writes === undefined) {
      const queued = db
        .select({ id: agentDeployments.id })
        .from(agentDeployments)
        .where(and(eq(agentDeployments.agentId, agent.id), eq(agentDeployments.status, "pending")))
        .all()
        .map((d) => d.id)
        .sort();
      if (queued.length > 0) {
        db.transaction((tx) => {
          const failed = tx
            .update(agentDeployments)
            .set({ status: "failed", error: QUEUED_DEPLOYMENT_FAILED, completedAt: atIso })
            .where(and(inArray(agentDeployments.id, queued), eq(agentDeployments.status, "pending")))
            .run().changes;
          if (failed === 0) return;
          recordAudit(
            tx,
            {
              actor: SYSTEM_ACTOR,
              action: "agent.deploy",
              outcome: "error",
              target: { type: "agent", id: agent.id },
              detail: { error: "agent_too_old", deployments: queued.slice(0, AUDIT_LISTED_BREADCRUMBS), failed },
            },
            new Date(at),
          );
        });
        request.log.warn(`agent ${agent.id}: ${queued.length} deployment(s) failed: the agent reports no host-write record (agent_too_old)`);
      }
    }

    // One-shot token deployments pending for this agent, oldest first, read
    // without their payloads.
    const pending = db
      .select({
        id: agentDeployments.id,
        kind: agentDeployments.kind,
        targetDir: agentDeployments.targetDir,
        filename: agentDeployments.filename,
        url: agentDeployments.url,
        payloadLength: sql<number | null>`length(${agentDeployments.payload})`,
      })
      .from(agentDeployments)
      .where(
        and(
          eq(agentDeployments.agentId, agent.id),
          eq(agentDeployments.status, "pending"),
        ),
      )
      .orderBy(asc(agentDeployments.createdAt), sql`rowid`)
      .limit(20)
      .all();
    // One queued before deployments were checked at creation may be too
    // large for any answer the agent reads, or (queued before the host path
    // rules) write where the rules refuse: failed, so the rest move on. The
    // rules apply whatever the agent's release: one without host-write
    // records would write the file without checking its path.
    const deliverable: typeof pending = [];
    for (const d of pending) {
      const refused = deploymentPathRefusal(agent.platform, d.targetDir, d.filename);
      if (refused !== null) {
        const why = refused.body.reason ?? refused.body.error;
        db.update(agentDeployments)
          .set({ status: "failed", error: `refused by the host path rules: ${why}`, completedAt: atIso })
          .where(and(eq(agentDeployments.id, d.id), eq(agentDeployments.status, "pending")))
          .run();
        request.log.warn(`agent ${agent.id}: deployment ${d.id} failed: refused by the host path rules: ${why}`);
        continue;
      }
      if ((d.payloadLength ?? 0) <= MAX_HEARTBEAT_ANSWER_BYTES) {
        deliverable.push(d);
        continue;
      }
      db.update(agentDeployments)
        .set({
          status: "failed",
          error: `too large to deliver in a heartbeat: ${d.payloadLength} bytes of base64, over ${MAX_HEARTBEAT_ANSWER_BYTES}`,
          completedAt: atIso,
        })
        .where(and(eq(agentDeployments.id, d.id), eq(agentDeployments.status, "pending")))
        .run();
      request.log.warn(`agent ${agent.id}: deployment ${d.id} failed: too large to deliver in a heartbeat`);
    }

    // Within MAX_HEARTBEAT_ANSWER_BYTES: the deployments, then the bytes of
    // the decoy files the agent does not hold (heartbeat-answer.ts). The
    // rest go on later beats; an owed file left without its bytes is late,
    // not undelivered, and the agent asks for it again.
    const pollSeconds = pollIntervalSeconds();
    const base = Buffer.byteLength(
      JSON.stringify({ poll_interval_seconds: pollSeconds, sensors: delivered, deployments: [], removals, approval: "approved" }),
    );
    const fit = packAnswer(
      base,
      deliverable.map(({ payloadLength, ...meta }, i) => deploymentSize(meta, payloadLength, i === 0)),
      owed.map((o) => dataFieldSize(o.length)),
      MAX_HEARTBEAT_ANSWER_BYTES,
    );
    for (const i of fit.owed) {
      const o = owed[i];
      const data = o?.load();
      if (o && data) o.file.data = data;
    }
    const chosen = deliverable.slice(0, fit.deployments);
    const payloads = new Map(
      chosen.length === 0
        ? []
        : db
            .select({ id: agentDeployments.id, payload: agentDeployments.payload })
            .from(agentDeployments)
            .where(inArray(agentDeployments.id, chosen.map((d) => d.id)))
            .all()
            .map((r) => [r.id, r.payload] as const),
    );
    const deployments = chosen.map(({ payloadLength: _, ...meta }) => ({ ...meta, payload: payloads.get(meta.id) ?? null }));

    return reply.send({
      poll_interval_seconds: pollSeconds,
      sensors: delivered,
      deployments,
      removals,
      approval: "approved",
    });
  });

  // What the "add agent" flow needs to render a one-liner (agents:write).
  // The enrollment token is a bootstrap secret shared with console
  // operators — they can already mint agent keys by definition.
  // `approval`: whether an agent it enrolls waits for approval (F0_ENROLL_APPROVAL).
  app.get("/api/v1/agent-bootstrap", { config: { permission: "agents:write", audit: "bootstrap_token.view" } }, async () => {
    return {
      enrollmentToken: process.env.F0_ENROLLMENT_TOKEN ?? null,
      approval: enrollApprovalFromEnv(process.env.F0_ENROLL_APPROVAL),
    };
  });

  /** The full rows of `rows`, each with its sensors (of `sensors`, in delivery order per agent). */
  const fullAgentRows = (rows: readonly AgentRow[], sensors: readonly (typeof agentSensors.$inferSelect)[]) => {
    const nowIso = new Date(now()).toISOString();
    const byAgent = new Map<string, (typeof agentSensors.$inferSelect)[]>();
    for (const s of sensors) {
      const list = byAgent.get(s.agentId);
      if (list) list.push(s);
      else byAgent.set(s.agentId, [s]);
    }
    // Each token's facts once for the whole listing, however many agents
    // serve its file; each agent's budget is its own.
    const memo: DecoyMemo = new Map();
    return rows.map((a) => {
      // The same order and budget as a heartbeat, so `undelivered` is
      // what the agent's next heartbeat leaves out.
      const budget = decoyBudget(memo);
      const tooOld = withoutDecoyHave.has(a.id);
      return {
        ...agentBase(a, nowIso),
        // The enrolment token of its latest enrolment, and since when it waits for approval.
        enrolledVia: a.enrolledVia,
        pendingSince: a.pendingSince,
        sensors: (byAgent.get(a.id) ?? []).map(({ groupSensorId: _g, changedAt: _c, ...s }) => ({
          ...s,
          state: runState(s.state),
          undelivered: isConfigObject(s.config) ? undeliveredFiles(db, sealer, s.config, budget, tooOld) : [],
        })),
      };
    });
  };

  registerAgentList(app, db, now, fullAgentRows);

  // One agent, as the full listing gives it: its sensors and their configs.
  app.get("/api/v1/agents/:id", { config: { permission: "read" } }, async (request, reply) => {
    const id = agentIdSchema.safeParse((request.params as { id: string }).id);
    if (!id.success) return reply.badRequest(describeIssues(id.error.issues));
    const rows = selectAgents(db, eq(agents.id, id.data));
    if (rows.length === 0) return reply.code(404).send({ error: "not_found", message: "agent not found" });
    const sensors = db.select().from(agentSensors).where(eq(agentSensors.agentId, id.data)).orderBy(...SENSOR_ORDER).all();
    return fullAgentRows(rows, sensors)[0];
  });

  // Update operator-facing metadata (memo/alias).
  app.patch("/api/v1/agents/:id", { config: { permission: "agents:write", audit: "agent.update" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const parsed = agentPatchSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const result = db
      .update(agents)
      .set({ memo: parsed.data.memo })
      .where(eq(agents.id, id))
      .run();
    if (result.changes === 0) return reply.notFound("agent not found");
    return reply.send({ ok: true });
  });

  /**
   * Retire an agent: its key dies with the row (heartbeats/reporting start
   * returning 410). Incident history lives against tokens, not agents.
   * `onlyPending`: only while it waits for approval (a rejection), checked in
   * the transaction that deletes it, so an approval in between wins. Answers
   * and sets the audit detail (the host as alerts name it and the enrollment
   * credential, so the row still says which host it was once the agent is
   * gone); the route names the action.
   */
  const retireAgent = (
    request: FastifyRequest,
    reply: FastifyReply,
    id: string,
    onlyPending: boolean,
  ) => {
    const retired = db.transaction(
      (tx): "missing" | "not_pending" | { host: string; enrolledVia: string | null; orphaned: string[] } => {
        const row = tx
          .select({ approval: agents.approval, hostname: agents.hostname, enrolledVia: agents.enrolledVia })
          .from(agents)
          .where(eq(agents.id, id))
          .get();
        if (!row) return "missing";
        if (onlyPending && row.approval !== "pending") return "not_pending";
        tx.delete(agentSensors).where(eq(agentSensors.agentId, id)).run();
        tx.delete(agents).where(eq(agents.id, id)).run();
        // No longer watched: what the monitor kept about it goes with it.
        monitor.forgetAgent(tx, id);
        // Its breadcrumbs stay (they still attribute) and are orphaned: no
        // agent is left to remove their files.
        const orphaned = orphanBreadcrumbsOfAgent(tx, id, new Date(now()));
        return { host: hostLabel(row.hostname), enrolledVia: row.enrolledVia, orphaned };
      },
    );
    if (retired === "missing") return reply.notFound("agent not found");
    if (retired === "not_pending") {
      request.audit.detail = { error: "agent_not_pending" };
      return reply.code(409).send(AGENT_NOT_PENDING);
    }
    const { orphaned } = retired;
    lastUndelivered.delete(id);
    withoutDecoyHave.delete(id);
    lastOverCap.delete(id);
    request.audit.detail = { host: retired.host, enrolledVia: retired.enrolledVia };
    if (orphaned.length === 0) return reply.send({ ok: true });
    const note =
      `${orphaned.length} breadcrumb(s) planted by this agent are now orphaned: their files stay on its host, ` +
      "and this console can no longer remove them; remove them on the host by hand (GET /api/v1/breadcrumbs lists their paths)";
    request.audit.detail = {
      ...request.audit.detail,
      breadcrumbsOrphaned: orphaned.length,
      breadcrumbs: orphaned.slice(0, AUDIT_LISTED_BREADCRUMBS),
      breadcrumbsNotListed: Math.max(0, orphaned.length - AUDIT_LISTED_BREADCRUMBS),
      note,
    };
    return reply.send({ ok: true, breadcrumbsOrphaned: orphaned.length, note });
  };

  app.delete("/api/v1/agents/:id", { config: { permission: "agents:write", audit: "agent.revoke" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    return retireAgent(request, reply, id, false);
  });

  // Approve an agent waiting for approval: its next heartbeat is given its
  // sensors (its own and its group's), deployments and breadcrumb files. A
  // console session confirms its key first (stepUp), as for opening a
  // re-enrollment; when the agent has delivered breadcrumbs, whose files hold
  // their passwords, approving it is a reveal and asks for
  // credentials:reveal as well (decision 9).
  app.post(
    "/api/v1/agents/:id/approve",
    { config: { permission: "agents:write", audit: "agent.approve", stepUp: true } },
    async (request, reply) => {
      const { id } = request.params as { id: string };
      const agent = db
        .select({ approval: agents.approval, enrolledVia: agents.enrolledVia, createdAt: agents.createdAt, pendingSince: agents.pendingSince })
        .from(agents)
        .where(eq(agents.id, id))
        .get();
      if (!agent) return reply.notFound("agent not found");
      if (agent.approval !== "pending") {
        request.audit.detail = { error: "agent_not_pending" };
        return reply.code(409).send(AGENT_NOT_PENDING);
      }
      const delivered = deliveredBreadcrumbs(db, id);
      const principal = request.principal;
      if (delivered.count > 0 && principal && !principal.permissions.includes("credentials:reveal")) {
        // A permission refusal, audited as the auth hook's are (audit.ts: every 403 is one).
        request.refusal = { principal, reason: "permission", permission: "credentials:reveal" };
        return reply.code(403).send({
          error: "breadcrumbs_delivered",
          message:
            `this agent is delivered ${delivered.count} breadcrumb file(s), which hold their passwords, and approving it ` +
            "sends them to the key it re-enrolled with: retire its breadcrumbs first, or ask someone who may reveal " +
            "credentials (credentials:reveal) to approve it",
        });
      }
      // Only while still pending: a second approval, or one racing a
      // rejection that deleted it, changes nothing.
      const approved = db
        .update(agents)
        .set({ approval: "approved", pendingSince: null })
        .where(and(eq(agents.id, id), eq(agents.approval, "pending")))
        .run();
      if (approved.changes === 0) {
        request.audit.detail = { error: "agent_not_pending" };
        return reply.code(409).send(AGENT_NOT_PENDING);
      }
      request.audit.detail = {
        enrolledVia: agent.enrolledVia,
        // A new agent became pending when it was made; a re-enrolled one later.
        reenrolled: agent.pendingSince !== null && agent.pendingSince > agent.createdAt,
        ...breadcrumbAuditDetail(delivered),
      };
      return reply.send({ ok: true, approval: "approved" });
    },
  );

  // Reject an agent waiting for approval: it is retired as DELETE retires it
  // (a re-enrolled agent's breadcrumbs are orphaned, said in the answer).
  app.post("/api/v1/agents/:id/reject", { config: { permission: "agents:write", audit: "agent.reject" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    return retireAgent(request, reply, id, true);
  });

  // Replace the sensor set for an agent.
  //
  // Every sensor needs a token to report against: a trigger carrying an empty
  // tokenId is rejected by the incident ingest schema, so a sensor without one
  // runs, listens, detects — and is never heard from. Requiring the operator to
  // paste a token id by hand made that silence the default outcome, so a row
  // that arrives without one gets its reference token provisioned here.
  app.put("/api/v1/agents/:id/sensors", { config: { permission: "agents:write", audit: "agent.sensors_set" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const agent = db.select().from(agents).where(eq(agents.id, id)).get();
    if (!agent) {
      return reply.notFound("agent not found");
    }
    const parsed = agentSensorsSaveSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(describeIssues(parsed.error.issues));
    }
    // A port given as a decimal string is stored as the number the agent
    // reads (it binds its default for a string).
    const sent = parsed.data.sensors.map((s) => ({ ...s, config: portAsNumber(s.kind, s.config) }));
    request.audit.detail = sensorSaveDetail(sent);
    // A port the agent would bind otherwise than the clash check reads it.
    const badPort = sent.findIndex((s) => portInvalid(s.kind, s.config));
    if (badPort !== -1) {
      request.audit.detail = { ...request.audit.detail, error: "port_invalid", sensor: badPort };
      return reply.code(400).send({
        error: "port_invalid",
        message: `sensors.${badPort}.config.port: a port is a whole number from 1 to 65535 (or leave it out for the sensor's default)`,
      });
    }
    // The version the sensors were edited from: a save from an older one
    // would overwrite a change its editor never saw (another tab, a group).
    const from = parsed.data.sensorsVersion;
    if (from === undefined) {
      request.audit.detail = { ...request.audit.detail, error: "sensors_version_required" };
      return reply.code(400).send({
        error: "sensors_version_required",
        message: "load this agent's sensors again: a save names the version it was edited from",
      });
    }
    const sensorsChanged = (current: number) => {
      request.audit.detail = { ...request.audit.detail, error: "sensors_changed", version: { from, current } };
      return reply.code(409).send({
        error: "sensors_changed",
        message: `These sensors were changed since you loaded them (version ${from}, now ${current}): load them again, then make your change.`,
        sensorsVersion: current,
      });
    };
    if (agent.sensorsVersion !== from) return sensorsChanged(agent.sensorsVersion);

    // The agent's own rows the save replaces, and its group's, which it
    // leaves as they are (they change in the group).
    const stored = db
      .select({
        id: agentSensors.id,
        kind: agentSensors.kind,
        enabled: agentSensors.enabled,
        config: agentSensors.config,
        groupId: agentSensors.groupId,
        groupSensorId: agentSensors.groupSensorId,
        // A group row's group and place in its profile, to name it by.
        groupName: sql<string | null>`(SELECT ${agentGroups.name} FROM ${agentGroups} WHERE ${agentGroups.id} = ${agentSensors.groupId})`,
        position: sql<number | null>`(SELECT ${agentGroupSensors.position} FROM ${agentGroupSensors} WHERE ${agentGroupSensors.id} = ${agentSensors.groupSensorId})`,
      })
      .from(agentSensors)
      .where(eq(agentSensors.agentId, id))
      .orderBy(...SENSOR_ORDER)
      .all();
    const groupRowLabel = (r: (typeof stored)[number]) => groupSensorLabel(r.groupName ?? r.groupId ?? "?", r.position ?? 0);
    const own = stored.filter((r) => r.groupSensorId === null);
    const groupRows = stored.filter((r) => r.groupSensorId !== null);
    const plan = planOwnRows(own, sent);
    if (plan.foreignIds.length > 0) {
      // The first sent id that keeps no own row of the agent's, and why.
      const named = new Map<string, number>();
      for (const [i, s] of sent.entries()) {
        if (s.id === undefined) continue;
        const earlier = named.get(s.id);
        named.set(s.id, i);
        const refuse = (status: 400 | 409, error: string, message: string) => {
          request.audit.detail = { ...request.audit.detail, error, sensor: i };
          return reply.code(status).send({ error, message });
        };
        if (earlier !== undefined) return refuse(400, "sensor_unknown", `sensors.${i}: ${s.id} is named by sensors.${earlier} too`);
        const group = groupRows.find((r) => r.id === s.id);
        if (group !== undefined) {
          return refuse(
            409,
            "sensor_group_owned",
            `sensors.${i} belongs to group ${hostLabel(group.groupName ?? group.groupId ?? "?")}: change it in the group`,
          );
        }
        if (!own.some((r) => r.id === s.id)) {
          return refuse(400, "sensor_unknown", `sensors.${i}: ${s.id} is not a sensor of this agent: load its sensors again`);
        }
      }
    }
    // Breadcrumbs are delivered beside the saved set and the group's rows,
    // and count toward its 64; no two enabled sensors of the host may bind
    // one port (a file_watch's platform is a group member's rule only).
    const crumbCount = activeBreadcrumbCount(db, id);
    const hostRows = [
      ...sent,
      ...groupRows.map((r) => ({
        kind: r.kind,
        enabled: r.enabled,
        config: isConfigObject(r.config) ? r.config : {},
        label: groupRowLabel(r),
      })),
    ];
    const ruleErrors = sensorRuleErrors(agent, hostRows, crumbCount);
    const overCap = ruleErrors.find((e) => e.error === "too_many_sensors");
    if (overCap !== undefined) return reply.badRequest(overCap.message);
    const clashes = ruleErrors.filter((e) => e.error === "port_clash");
    if (clashes.length > 0) {
      request.audit.detail = { ...request.audit.detail, error: "port_clash" };
      return reply.code(400).send({ error: "port_clash", message: clashes.map((e) => e.message).join("; ") });
    }
    // A planted_credential sensor writes its file at config.path: the host
    // path rules for the agent's platform must accept it. The whole set is
    // checked, so an entry saved before the rules (the console sends it back
    // with every save) is named with its reason rather than silently kept.
    // file_watch paths are only read, and are not checked.
    for (const [i, s] of sent.entries()) {
      if (s.kind !== "planted_credential") continue;
      const path = s.config["path"];
      if (typeof path !== "string") {
        request.audit.detail = { ...request.audit.detail, path_refused: { sensor: i, reason: "not_a_string" } };
        return reply.badRequest(
          `sensors.${i}.config.path: a planted_credential sensor writes its file at this path, which must be given as a string`,
        );
      }
      const refused = hostPathRefusal(agent.platform, path);
      if (refused !== null) {
        request.audit.detail = {
          ...request.audit.detail,
          path_refused: { sensor: i, reason: refused.body.reason ?? refused.body.error },
        };
        return reply.code(refused.status).send({
          ...refused.body,
          message:
            `sensors.${i}.config.path: ${refused.body.message}; ` +
            "this planted_credential sensor writes its file there: change its path or remove it, then save again",
        });
      }
    }
    // A winlog sensor reads a domain controller's Security log through
    // wevtapi.dll: an enabled one is for a Windows agent only (a disabled one
    // runs nothing and is saved anywhere), lists the tokens it watches, and
    // is the agent's only one (two subscriptions would report every event twice).
    const winlogIndexes = sent.flatMap((s, i) => (s.kind === "winlog" ? [i] : []));
    if (winlogIndexes.length > 0) {
      const refusedWinlog = (e: WinlogRuleError) => {
        request.audit.detail = { ...request.audit.detail, error: e.code };
        return reply.code(400).send({ error: e.code, message: e.message });
      };
      let enabledCount = 0;
      for (const i of winlogIndexes) {
        const s = sent[i]!;
        if (s.enabled) {
          enabledCount += 1;
          if (hostPlatformOf(agent.platform) !== "windows") {
            return refusedWinlog(
              new WinlogRuleError(
                "winlog_windows_only",
                `sensors.${i}: a winlog sensor reads the Windows Security log and runs on a Windows agent only; this agent runs ${agent.platform}. Save it disabled, or remove it`,
              ),
            );
          }
        }
        const input = (s.enabled ? WINLOG_INPUT_ENABLED : WINLOG_INPUT_DISABLED).safeParse(s.config);
        if (!input.success) {
          return reply.badRequest(describeIssues(input.error.issues.map((x) => ({ ...x, path: ["sensors", i, "config", ...x.path] }))));
        }
      }
      if (enabledCount > 1) {
        return refusedWinlog(
          new WinlogRuleError(
            "winlog_one_per_agent",
            "an agent runs one enabled winlog sensor: two subscriptions would report every event twice; list every token in one, or disable the other",
          ),
        );
      }
    }
    // An agent without a host-write record (of an earlier release, or not
    // heard from since it was enrolled: noHostWriteRecord) may be one that
    // writes a planted_credential's file only where nothing is, but creates
    // its directories anywhere and follows a link at its path: an enabled
    // one is refused unless it is one already
    // saved enabled with the same path, content and label (sent back as it
    // is, as the console does), which is kept and still delivered. A disabled
    // one is saved: that release runs no disabled sensor.
    if (readHostWrites(agent.hostWrites) === null) {
      const kept = new Set(
        db
          .select({ config: agentSensors.config })
          .from(agentSensors)
          .where(
            and(eq(agentSensors.agentId, id), eq(agentSensors.kind, "planted_credential"), eq(agentSensors.enabled, true)),
          )
          .all()
          .map((x) => plantedIdentity(x.config)),
      );
      for (const [i, s] of sent.entries()) {
        if (s.kind !== "planted_credential" || !s.enabled || kept.has(plantedIdentity(s.config))) continue;
        request.audit.detail = { ...request.audit.detail, error: "agent_too_old", sensor: i };
        return reply.code(409).send({
          error: "agent_too_old",
          message: `sensors.${i}: ${noHostWriteRecord(
            EARLIER_PLANTED_WRITER,
            "a new or changed planted_credential sensor is accepted once it reports one: upgrade it, or wait for its first heartbeat",
          )}`,
        });
      }
    }
    // The agent will not remove a breadcrumb's file while an enabled
    // planted_credential or file_watch sensor uses its path (or a file_watch
    // its directory), and a sensor's file there would collide with it: a
    // breadcrumb that is not final keeps its path.
    const host = hostPlatformOf(agent.platform);
    const crumbPaths = host === null ? [] : pathsInUse(db, id);
    for (const [i, s] of sent.entries()) {
      const path = s.config["path"];
      if (host === null || !s.enabled || typeof path !== "string") continue;
      const hit = crumbPaths.find((b) => sensorUsesPath(host, s.kind, path, b.path));
      if (hit === undefined) continue;
      request.audit.detail = { ...request.audit.detail, error: "breadcrumb_path", sensor: i, breadcrumb: hit.id };
      return reply.code(409).send({
        error: "breadcrumb_path",
        message:
          `sensors.${i}.config.path: breadcrumb ${hit.id} has its file at ${hit.path}, which this ${s.kind} sensor would ` +
          "use: retire or abandon the breadcrumb first, or choose another path",
      });
    }
    const stampAt = new Date(now());
    // The token files of all the agent's sensors share one budget.
    const budget = decoyBudget();
    // On this server's clock, as the heartbeat's last_seen_at it is compared with.
    const changedAt = stampAt.toISOString();
    const keptBy = new Map(plan.keep.map((k) => [k.input, k.id]));
    const ownById = new Map(own.map((r) => [r.id, r]));
    let saved: { version: number; changed: number };
    try {
      saved = db.transaction((tx) => {
        // First, so that of two saves from one version only one is written
        // (set back below when the save changes no row).
        const version = bumpSensorsVersion(tx, id, from);
        if (version === null) {
          const current = tx.select({ v: agents.sensorsVersion }).from(agents).where(eq(agents.id, id)).get();
          throw new SensorsChangedError(current?.v ?? from);
        }
        if (plan.remove.length > 0) {
          tx.delete(agentSensors).where(and(eq(agentSensors.agentId, id), inArray(agentSensors.id, plan.remove))).run();
        }
        let changed = 0;
        const watched = new Set<string>();
        for (const s of sent) {
          const now = new Date().toISOString();
          const supplied = s.config["token_id"];
          let tokenId = typeof supplied === "string" ? supplied.trim() : "";
          if (tokenId.length > TOKEN_ID_MAX_LENGTH) {
            // Not echoed: it is no token id, and may be large.
            throw new SensorTokenError(`sensor "${s.kind}": token_id is not a token id`);
          }
          if (tokenId) {
            // An id that names nothing receivable is an operator typo, and one
            // that silently swallows every detection. Reject the whole save
            // rather than let the agent run a sensor that reports into a void.
            const target = tx.select().from(tokens).where(eq(tokens.id, tokenId)).get();
            if (!target) {
              throw new SensorTokenError(`sensor "${s.kind}" names unknown token ${tokenId}`);
            }
            // An ad_account token reports only through the winlog sensor's
            // token list, never as another sensor's own token.
            if (isDirectoryTokenType(target.type)) {
              throw new WinlogRuleError(
                "winlog_token_invalid",
                `sensor "${s.kind}" names ad_account token ${tokenId} as its own token_id: an ad_account token is listed in a winlog sensor's tokens`,
              );
            }
            if (target.status !== "active") {
              throw new SensorTokenError(
                `sensor "${s.kind}" names ${target.status} token ${tokenId} — detections would be dropped`,
              );
            }
          } else {
            tokenId = newTokenId();
            // The honeypot type's own config keys, finally populated: they
            // render the artifact label as "Sensor reference (ssh on host)".
            // The host is named as alerts name it (hostLabel): the agent
            // chose its hostname, and the memo is read as text everywhere.
            const host = hostLabel(agent.hostname);
            tx.insert(tokens)
              .values({
                id: tokenId,
                type: "honeypot",
                memo: `${host} · ${s.kind}`,
                status: "active",
                config: { sensor: s.kind, host },
                createdAt: now,
              })
              .run();
          }
          const config: Record<string, unknown> = { ...s.config, token_id: tokenId };
          let listed: string[] = [];
          if (s.kind === "winlog") {
            // The accounts are read from the tokens, never taken from the request.
            const resolved = resolveWinlogAccounts(tx, WINLOG_INPUT_DISABLED.parse(s.config).tokens);
            // The stored config is exactly { tokens, accounts, token_id }: any
            // other key of the request is dropped (a console sends the stored
            // config back with `accounts`, and the fleet saves sensors with a
            // generic config), and `accounts` is always rebuilt from the tokens.
            for (const key of Object.keys(config)) if (key !== "token_id") delete config[key];
            config["tokens"] = resolved.tokens;
            config["accounts"] = resolved.accounts;
            listed = resolved.tokens;
          }
          const decoys = s.config.files;
          if (decoys !== undefined) {
            // One key, one place: a cloud token a breadcrumb holds is no
            // file here (checked in this transaction; the plant checks the
            // other way in its own: routes/breadcrumbs.ts).
            for (const f of decoys) {
              if ("token_id" in f) {
                const named = tx.select({ type: tokens.type }).from(tokens).where(eq(tokens.id, f.token_id)).get();
                if (named !== undefined && isDirectoryTokenType(named.type)) {
                  throw new WinlogRuleError(
                    "winlog_token_invalid",
                    `sensor "${s.kind}" file "${f.name}": ad_account token ${f.token_id} is an account in the directory, not a file: ` +
                      "it is listed in a winlog sensor's tokens",
                  );
                }
              }
              if ("token_id" in f && cloudTokenBacked(tx, f.token_id)) {
                throw new SensorCloudTokenError(cloudTokenCarriedMessage(s.kind, f.name, f.token_id));
              }
            }
            // Stored by reference (token_id); the bytes are read when a
            // heartbeat delivers them. A file's token is not bound to the
            // agent: a binding would let the agent raise incidents on it,
            // and the agent reports a read on the sensor's own token, with
            // artifact_of in the detail.
            const problem = decoyFilesError(tx, sealer, s.kind, decoys, budget);
            if (problem !== null) throw new SensorTokenError(problem);
            config["files"] = stampModified(decoys, tokenId, stampAt);
          }
          // A kept row is updated in place, and only when it differs: an
          // unchanged one keeps its reported state and panics, a changed
          // one's state is cleared until the agent reports it again.
          const keptId = keptBy.get(s);
          const keptRow = keptId === undefined ? undefined : ownById.get(keptId);
          if (keptRow === undefined) {
            tx.insert(agentSensors)
              .values({
                id: newId("sns"),
                agentId: id,
                kind: s.kind,
                enabled: s.enabled,
                config,
                createdAt: now,
                changedAt,
              })
              .run();
          } else if (!sameSensor(keptRow, { kind: s.kind, enabled: s.enabled, config })) {
            changed += 1;
            tx.update(agentSensors)
              .set({ kind: s.kind, enabled: s.enabled, config, state: null, stateError: null, stateAt: null, changedAt })
              .where(and(eq(agentSensors.id, keptRow.id), eq(agentSensors.agentId, id)))
              .run();
          }
          bindToken(tx, id, tokenId, now);
          // A disabled winlog watches nothing: its tokens are not bound.
          if (s.enabled) for (const listedId of listed) {
            watched.add(listedId);
            bindToken(tx, id, listedId, now);
          }
        }
        // The group's rows are delivered after these, from the same budget:
        // the agent's own token files may not push a group's file out. A
        // group file that is unusable for its own reason (its token revoked)
        // is the group's to fix, and does not refuse this save.
        for (const r of groupRows) {
          for (const f of storedDecoyFiles(r.config)) {
            if (decoyFilesError(tx, sealer, r.kind, [f]) !== null) continue;
            const problem = decoyFilesError(tx, sealer, r.kind, [f], budget);
            if (problem !== null) {
              throw new SensorTokenError(`${groupRowLabel(r)}: ${problem}: remove token files from this agent's own sensors`);
            }
          }
        }
        // An ad_account token no enabled winlog sensor of this save lists is
        // no longer this agent's to report on (other kinds' bindings stay).
        const bound = tx
          .select({ tokenId: agentTokens.tokenId })
          .from(agentTokens)
          .innerJoin(tokens, eq(tokens.id, agentTokens.tokenId))
          .where(and(eq(agentTokens.agentId, id), eq(tokens.type, "ad_account")))
          .all();
        for (const b of bound) {
          if (watched.has(b.tokenId)) continue;
          tx.delete(agentTokens).where(and(eq(agentTokens.agentId, id), eq(agentTokens.tokenId, b.tokenId))).run();
        }
        // A save that changes no row leaves the version where it was, so an
        // editor open elsewhere is not told its sensors changed.
        if (changed + plan.insert.length + plan.remove.length === 0) {
          tx.update(agents).set({ sensorsVersion: from }).where(eq(agents.id, id)).run();
          return { version: from, changed };
        }
        return { version, changed };
      });
    } catch (err) {
      if (err instanceof SensorsChangedError) return sensorsChanged(err.current);
      if (err instanceof SensorTokenError) return reply.badRequest(err.message);
      if (err instanceof WinlogRuleError) {
        request.audit.detail = { ...request.audit.detail, error: err.code };
        return reply.code(400).send({ error: err.code, message: err.message });
      }
      if (err instanceof SensorCloudTokenError) {
        request.audit.detail = { error: "cloud_token_in_use" };
        return reply.code(409).send({ error: "cloud_token_in_use", message: err.message });
      }
      throw err;
    }
    request.audit.detail = {
      ...request.audit.detail,
      version: { from, to: saved.version },
      kept: plan.keep.length,
      changed: saved.changed,
      added: plan.insert.length,
      removed: plan.remove.length,
    };
    return reply.send({ ok: true, sensorsVersion: saved.version });
  });

  // Queue a token deployment to an agent (one-shot; executed on the next
  // heartbeat, result reported on the one after).
  app.post("/api/v1/agents/:id/deploy", { config: { permission: "agents:write", audit: "agent.deploy" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const parsed = agentDeploySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const agent = db
      .select({ id: agents.id, platform: agents.platform, hostWrites: agents.hostWrites, approval: agents.approval })
      .from(agents)
      .where(eq(agents.id, id))
      .get();
    if (!agent) {
      return reply.notFound("agent not found");
    }
    if (agent.approval === "pending") {
      request.audit.detail = { error: "agent_pending" };
      return reply.code(409).send(agentPendingRefusal("a deployment"));
    }
    const token = db.select().from(tokens).where(eq(tokens.id, parsed.data.token_id)).get();
    if (!token) return reply.notFound("token not found");
    // A cloud token's file carries its key's secret, which the cloud store
    // keeps sealed; a deployment's payload is stored in clear (in whatever
    // state the token is, armed or not).
    if (isCloudTokenType(token.type)) {
      request.audit.detail = { error: CLOUD_NOT_DEPLOYABLE.error };
      return reply.code(409).send(CLOUD_NOT_DEPLOYABLE);
    }
    if (token.status !== "active") return reply.badRequest("token is not active");
    // A honeypot token's artifact is the reference string "token_id=<id>",
    // meaningful only to a sensor config. Deploying it planted a nonsense
    // shortcut on the host instead of being rejected.
    if (token.type === "honeypot") {
      return reply.badRequest(
        "honeypot tokens are not deployable files — reference this token from a sensor's token_id instead",
      );
    }

    // An ad_account token is an account the operator creates in the
    // directory with its script; a winlog sensor watches it. Nothing of it
    // is written to a host.
    if (isDirectoryTokenType(token.type)) {
      request.audit.detail = { error: "directory_token_not_deployable" };
      return reply.code(400).send({
        error: "directory_token_not_deployable",
        message:
          "an ad_account token is created in the directory by its script and watched by a winlog sensor: " +
          "it is not deployed to a host",
      });
    }

    const assignment = db.get<{ agent:string; directory:string; expires:string; ended:number; deployment:string|null }>(
      sql`SELECT agent,directory,expires,ended,deployment FROM campaign_placements WHERE token=${token.id}`);
    if (assignment && (!parsed.data.campaign || assignment.agent !== id || assignment.directory !== parsed.data.target_dir ||
        assignment.ended || assignment.deployment || token.status !== "active" || Date.parse(assignment.expires) <= now())) {
      return reply.badRequest("Campaign placement is closed, already queued or has a different target.");
    }
    let deployment = buildDeployment(db, token.id, token.type);
    if (parsed.data.campaign && token.type === "web_bug" && deployment?.url) {
      deployment = { kind: "file", filename: "inventory.md", url: null,
        payload: Buffer.from(inventoryReference(deployment.url)).toString("base64") };
    }
    if (!deployment) {
      return reply.badRequest("token has no deployable artifact (no file, no URL)");
    }
    // Never reuse the original name for a removable deployment. Only the
    // server issues the random component and resolves it on retirement.
    const depId = newId(parsed.data.campaign ? "cmp" : "dep");
    if (parsed.data.campaign) deployment.filename = depId + "-" + deployment.filename;
    // The file it writes, target_dir/filename, by the host path rules of
    // the agent's platform; checked again when a heartbeat delivers it.
    const refused = deploymentPathRefusal(agent.platform, parsed.data.target_dir, deployment.filename);
    if (refused !== null) {
      request.audit.detail = { error: refused.body.error, ...(refused.body.reason ? { reason: refused.body.reason } : {}) };
      return reply.code(refused.status).send(refused.body);
    }
    // An agent without a host-write record (of an earlier release, or not
    // heard from since it was enrolled) may be one that would overwrite a
    // file at the path: nothing is queued for it.
    if (readHostWrites(agent.hostWrites) === null) {
      request.audit.detail = { error: "agent_too_old" };
      return reply.code(409).send({
        error: "agent_too_old",
        message: noHostWriteRecord(
          EARLIER_DEPLOY_WRITER,
          "a deployment is accepted once it reports one: upgrade it, or wait for its first heartbeat",
        ),
      });
    }
    // Not over the file of a breadcrumb that is not final: the agent's
    // writer would replace it, and its sensor report the change.
    const platform = hostPlatformOf(agent.platform);
    if (platform !== null) {
      const written = comparablePath(platform, joinHostPath(platform, parsed.data.target_dir, deployment.filename));
      const hit = pathsInUse(db, id).find((b) => comparablePath(platform, b.path) === written);
      if (hit !== undefined) {
        request.audit.detail = { error: "breadcrumb_path", breadcrumb: hit.id };
        return reply.code(409).send({
          error: "breadcrumb_path",
          message:
            `breadcrumb ${hit.id} has its file at ${hit.path}, which this deployment would write: ` +
            "retire or abandon the breadcrumb first, or deploy to another directory",
        });
      }
    }
    // A heartbeat answer carries at most MAX_HEARTBEAT_ANSWER_BYTES, and
    // one deployment at least: a larger one could never reach the agent.
    // Only a cloned page can be (5 MiB fetched, more once decoded as UTF-8).
    if (deployment.payload !== null && deployment.payload.length > MAX_HEARTBEAT_ANSWER_BYTES) {
      return reply.badRequest(
        `token's file is too large to deploy: ${deployment.payload.length} bytes of base64, over the ${MAX_HEARTBEAT_ANSWER_BYTES} a heartbeat answer carries`,
      );
    }

    const createdAt = new Date().toISOString();
    db.transaction((tx) => {
      tx.insert(agentDeployments)
        .values({
          id: depId,
          agentId: id,
          tokenId: token.id,
          ...deployment,
          targetDir: parsed.data.target_dir,
          createdAt,
        })
        .run();
      if (assignment) tx.run(sql`UPDATE campaign_placements SET deployment=${depId} WHERE token=${token.id}`);
      bindToken(tx, id, token.id, createdAt);
    });
    app.log.warn(
      `deployment ${depId} queued for agent ${id}: ${deployment.kind} ${deployment.filename} -> ${parsed.data.target_dir}`,
    );
    return reply.code(201).send({ id: depId, ...deployment, status: "pending" });
  });

  app.post("/api/v1/agents/:id/deployments/retire", {
    config: { permission: "agents:write", audit: "agent.deployment.retire" },
  }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const parsed = retireDeploymentSchema.safeParse(request.body);
    if (!parsed.success) return reply.badRequest("Expected a campaign deployment ID.");
    const { deploymentId } = parsed.data;
    request.audit.detail = { deploymentId };
    const row = db.select().from(agentDeployments)
      .where(and(eq(agentDeployments.agentId, id), eq(agentDeployments.id, deploymentId))).get();
    if (!row) return reply.notFound("Deployment not found.");
    if (row.status === "retired" || row.status === "retiring") return { ok: true };
    if (row.status !== "done" || row.note || !row.filename.startsWith(deploymentId + "-")) {
      return reply.code(409).send({ error: "deployment_not_removable" });
    }
    db.update(agentDeployments).set({ status: "retiring" }).where(and(
      eq(agentDeployments.id, deploymentId), eq(agentDeployments.agentId, id), eq(agentDeployments.status, "done"),
    )).run();
    return { ok: true };
  });

  app.get("/api/v1/agents/:id/deployments", { config: { permission: "read" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    return db
      .select({
        id: agentDeployments.id,
        tokenId: agentDeployments.tokenId,
        kind: agentDeployments.kind,
        targetDir: agentDeployments.targetDir,
        filename: agentDeployments.filename,
        url: agentDeployments.url,
        status: agentDeployments.status,
        error: agentDeployments.error,
        note: agentDeployments.note,
        createdAt: agentDeployments.createdAt,
        completedAt: agentDeployments.completedAt,
      })
      .from(agentDeployments)
      .where(eq(agentDeployments.agentId, id))
      .orderBy(desc(agentDeployments.createdAt))
      .limit(50)
      .all();
  });
}

/**
 * Let the agent report against the token (POST /incidents). Kept when the
 * sensor or deployment that bound it goes; removed only with the agent.
 */
export function bindToken(tx: DbOrTx, agentId: string, tokenId: string, assignedAt: string): void {
  tx.insert(agentTokens).values({ agentId, tokenId, assignedAt }).onConflictDoNothing().run();
}

/**
 * The tokens a winlog sensor lists, each an active ad_account listed once,
 * and the accounts their configs name (a computer's sAMAccountName carries
 * the `$` the directory adds). Throws a WinlogRuleError naming the token.
 */
/**
 * A re-enrolment on a system that is not Windows: the agent's enabled winlog
 * sensors are disabled (their reported state cleared, changed_at set to
 * `at`, the agent's sensors version raised) and its ad_account bindings removed, in the enrolment's
 * transaction. Null when there was nothing to change.
 */
function disableWinlog(tx: DbOrTx, agentId: string, at: string): { sensors: number; tokens_unbound: number } | null {
  const sensors = tx
    .update(agentSensors)
    .set({ enabled: false, state: null, stateError: null, stateAt: null, changedAt: at })
    .where(and(eq(agentSensors.agentId, agentId), eq(agentSensors.kind, "winlog"), eq(agentSensors.enabled, true)))
    .run().changes;
  if (sensors > 0) bumpSensorsVersion(tx, agentId, null);
  const directory = tx.select({ id: tokens.id }).from(tokens).where(eq(tokens.type, "ad_account"));
  const unbound = tx
    .delete(agentTokens)
    .where(and(eq(agentTokens.agentId, agentId), inArray(agentTokens.tokenId, directory)))
    .run().changes;
  return sensors === 0 && unbound === 0 ? null : { sensors, tokens_unbound: unbound };
}

function resolveWinlogAccounts(tx: DbOrTx, ids: readonly string[]): { tokens: string[]; accounts: WinlogAccount[] } {
  const seen = new Set<string>();
  const byName = new Map<string, { tokenId: string; sam: string }>();
  const accounts: WinlogAccount[] = [];
  for (const tokenId of ids) {
    const invalid = (why: string) => new WinlogRuleError("winlog_token_invalid", `winlog token ${tokenId}: ${why}`);
    if (seen.has(tokenId)) throw invalid("it is listed twice");
    seen.add(tokenId);
    const row = tx.select().from(tokens).where(eq(tokens.id, tokenId)).get();
    if (!row) throw invalid("no such token");
    if (!isDirectoryTokenType(row.type)) throw invalid(`it is a ${row.type} token, and a winlog sensor lists ad_account tokens only`);
    if (row.status !== "active") throw invalid(`it is ${row.status}, so its events would be dropped: make it active, or remove it from the list`);
    const config = adAccountConfigSchema.safeParse(row.config);
    if (!config.success) throw invalid("its config is not an account this sensor can watch");
    const sam = config.data.kind === "computer" ? `${config.data.sam_account_name}$` : config.data.sam_account_name;
    // The agent matches names ignoring ASCII case and refuses a list where two are one.
    const same = byName.get(sam.toLowerCase());
    if (same !== undefined) {
      throw new WinlogRuleError(
        "winlog_token_invalid",
        `winlog tokens ${same.tokenId} and ${tokenId} name the same account (${sam}, case ignored): list one of them`,
      );
    }
    byName.set(sam.toLowerCase(), { tokenId, sam });
    accounts.push({ token_id: tokenId, sam, kind: config.data.kind });
  }
  return { tokens: [...ids], accounts };
}

/** The 409 of a deployment asked for a cloud token (aws_keys, azure_config). */
const CLOUD_NOT_DEPLOYABLE = {
  error: cloudRefusalSchema.enum.cloud_token_not_deployable,
  message:
    "a cloud token's key is planted by an aws_profile or azure_profile breadcrumb, which keeps it sealed; " +
    "a deployment would store it in clear",
} as const;

interface DeploymentSpec {
  kind: "file" | "shortcut";
  filename: string;
  payload: string | null;
  url: string | null;
}

/**
 * Build the deployment payload for a token:
 * - a cloud token (aws_keys, azure_config) has none: its key is planted by
 *   a breadcrumb, which keeps it sealed (null, never a shortcut instead);
 * - file-bearing tokens (word/excel/pdf/qr/custom_image/sql_injection/
 *   cloned page) deploy the file they plant (plantableFile);
 * - everything else deploys a .url shortcut pointing at its trigger URL.
 */
export function buildDeployment(db: Db, tokenId: string, tokenType: string): DeploymentSpec | null {
  if (isCloudTokenType(tokenType)) return null;
  const sanitize = (f: string) =>
    f.replaceAll("\\", "_").replaceAll("/", "_").replaceAll('"', "_").replaceAll("..", "_");

  const file = plantableFile(db, tokenId, tokenType);
  if (file) {
    return { kind: "file", filename: sanitize(file.filename), payload: file.data, url: null };
  }

  const def = getTokenType(tokenType as Parameters<typeof getTokenType>[0]);
  if (!def) return null;
  const token = db.select().from(tokens).where(eq(tokens.id, tokenId)).get();
  const artifacts = def.generate(
    generateContextFor(tokenId, (token?.config ?? {}) as Record<string, unknown>),
  );
  const artifact = artifacts.find(
    (a) => (a.kind === "url" || a.kind === "hostname") && a.value,
  );
  if (!artifact) return null;
  return { kind: "shortcut", filename: `${sanitize(tokenId)}.url`, payload: null, url: artifact.value };
}

// An agent row as GET /api/v1/agents and GET /api/v1/agents/:id read it.
function selectAgents(db: Db, where?: SQL) {
  return db
    .select({
      id: agents.id,
      hostname: agents.hostname,
      platform: agents.platform,
      version: agents.version,
      memo: agents.memo,
      status: agents.status,
      lastSeenAt: agents.lastSeenAt,
      reenrollUntil: agents.reenrollUntil,
      hostWrites: agents.hostWrites,
      lastSourceIp: agents.lastSourceIp,
      sensorsVersion: agents.sensorsVersion,
      groupId: agents.groupId,
      approval: agents.approval,
      enrolledVia: agents.enrolledVia,
      pendingSince: agents.pendingSince,
      createdAt: agents.createdAt,
    })
    .from(agents)
    .where(where)
    .all();
}
type AgentRow = ReturnType<typeof selectAgents>[number];
const agentBase = ({ createdAt: _, enrolledVia: _v, pendingSince: _p, ...a }: AgentRow, nowIso: string) => ({
  ...a,
  // Derived, not the stored column: see agent-status.ts.
  status: agentStatus(a.lastSeenAt),
  // Only a window still open: a passed one admits nothing.
  reenrollUntil: a.reenrollUntil !== null && a.reenrollUntil > nowIso ? a.reenrollUntil : null,
  hostWrites: readHostWrites(a.hostWrites),
});

export function registerAgentList(
  app: FastifyInstance, db: Db, now: () => number,
  fullAgentRows?: (rows: readonly AgentRow[], sensors: (typeof agentSensors.$inferSelect)[]) => unknown,
): void {
  // The fleet: `view=full` (the default) with every sensor and its config,
  // `view=summary` with counts only, never a configuration (the dashboard
  // and the pickers poll it).
  app.get("/api/v1/agents", { config: { permission: "read" } }, async (request, reply) => {
    const query = agentListQuerySchema.safeParse(request.query);
    if (!query.success) return reply.badRequest("view: full or summary");

    if (query.data.view === "summary") {
      return db.transaction(() => {
        const rows = selectAgents(db);
        const nowIso = new Date(now()).toISOString();
        // One grouped count over every agent's sensors; no config is read.
        const counts = new Map(
          db
            .select({
              agentId: agentSensors.agentId,
              total: sql<number>`count(*)`,
              enabled: sql<number>`coalesce(sum(${agentSensors.enabled} = 1), 0)`,
              failed: sql<number>`coalesce(sum(${agentSensors.state} = 'failed'), 0)`,
            })
            .from(agentSensors)
            .groupBy(agentSensors.agentId)
            .all()
            .map(({ agentId, ...c }) => [agentId, c]),
        );
        return rows.map(
          (a): AgentSummary => ({
            ...agentBase(a, nowIso),
            // Enrolment sets it; a row without one was last seen when it was made.
            lastSeenAt: a.lastSeenAt ?? a.createdAt,
            sensorCounts: counts.get(a.id) ?? { total: 0, enabled: 0, failed: 0 },
          }),
        );
      });
    }

    if (!fullAgentRows) return reply.notFound();
    // Every agent's sensors in one read.
    return fullAgentRows(selectAgents(db), db.select().from(agentSensors).orderBy(...SENSOR_ORDER).all());
  });
}
