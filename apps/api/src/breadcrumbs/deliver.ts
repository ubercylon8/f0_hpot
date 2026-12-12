/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { inArray, max } from "drizzle-orm";
import {
  BREADCRUMB_CLOUD_PROVIDER,
  hostPathDirKey,
  hostPathKey,
  MAX_REMOVALS,
  type Breadcrumb,
  type BreadcrumbKind,
  type BreadcrumbTokenStatus,
  type CloudDecoyStatus,
  type HostPlatform,
  type RemovalResult,
  type SensorKind,
  type SensorState,
} from "@f0/deception-shared";
import type { DbOrTx } from "../alerts/outbox.js";
import { safeText } from "../alerts/agent-monitor.js";
import { hostLabel } from "../alerts/render.js";
import { recordAudit, SYSTEM_ACTOR, type AuditActor } from "../audit.js";
import { agents, agentSensors, incidents, tokens } from "../db/schema.js";
import { cloudStatuses } from "../cloud/store.js";
import { hostPathRefusal } from "../routes/agents.js";
import type { Sealer } from "../sealing.js";
import {
  BREADCRUMB_TRANSITIONS,
  breadcrumbFilesForAgent,
  countBreadcrumbs,
  DELIVERED_STATES,
  listBreadcrumbs,
  listRemovals,
  noteBreadcrumbsDelivered,
  MAX_STATE_ERROR,
  setBreadcrumbState,
  settleRemoval,
  type BreadcrumbRecord,
  type BreadcrumbState,
} from "./store.js";

/**
 * How breadcrumbs reach their agent and how the agent's answers move them
 * (the heartbeat, routes/agents.ts), and how a row is shown.
 *
 * - A breadcrumb in a delivered state (pending, planted, refused) goes to
 *   its planting agent as a `planted_credential` sensor whose content is the
 *   file stored at plant time, never rendered again.
 * - A `retiring` one is not delivered (the agent refuses to remove a file a
 *   sensor of the same answer plants) and its removal goes out instead.
 * - What the agent reports changes only its own rows, from the states the
 *   change may start from; anything else is ignored and counted, never an
 *   error to the agent. Its text is cleaned of control and line-breaking
 *   characters (safeText) and cut before it is stored, and never written to
 *   a log or an audit row.
 * - What an agent's reports can write to the audit log is bounded
 *   (BreadcrumbAuditThrottle): a change of state at most once a minute per
 *   breadcrumb, a change of the error text alone at most once in ten
 *   minutes. A change held back is written once its interval has passed
 *   (writeOwedBreadcrumbAudits), so the last state reached is always in the
 *   trail, and each row counts the changes it stands for.
 * - Paths are compared in hostPathKey's form (packages/shared host-path.ts),
 *   as the agent compares them before it removes a file.
 */

/** How often a breadcrumb's change of state driven by its agent (or a refused delivery) is audited, at most. */
export const STATE_AUDIT_INTERVAL_MS = 60_000;
/** How often a change of a breadcrumb's error text alone is audited, at most. */
export const ERROR_AUDIT_INTERVAL_MS = 10 * 60_000;
/** The most breadcrumbs the throttle remembers; one with nothing held back is forgotten first. */
const MAX_THROTTLED = 10_000;

type Detail = Record<string, unknown>;

/** A change the throttle held back: the latest of its sort, and how many there were. */
interface Held {
  from: BreadcrumbState;
  to: BreadcrumbState;
  count: number;
  actor: AuditActor;
  extra: Detail;
}

interface ThrottleEntry {
  stateAt: number | null;
  errorAt: number | null;
  heldState: Held | null;
  heldError: Held | null;
}

/** An audit row the throttle owes: a held-back change whose interval has passed. */
export interface OwedAuditRow {
  id: string;
  actor: AuditActor;
  to: BreadcrumbState;
  detail: Detail;
}

const plus = (key: string, n: number | undefined): Detail => (n !== undefined && n > 0 ? { [key]: n } : {});

/**
 * Which of a breadcrumb's report-driven changes get an audit row now: a
 * change of state when none was written for it in the last
 * STATE_AUDIT_INTERVAL_MS, a change of its error text alone when none was in
 * the last ERROR_AUDIT_INTERVAL_MS. A change it holds back is not dropped:
 * the latest one of each sort is kept, and owed() gives its row once the
 * interval has passed (written by the next heartbeat, of any agent, and by a
 * timer), so the last state a breadcrumb reached is always in the audit
 * trail. Each row counts the changes it stands for beyond itself
 * (`suppressed`; `errorSuppressed`: changes of text a row of state
 * supersedes). In memory: what is held when the process stops is lost.
 */
export class BreadcrumbAuditThrottle {
  private readonly seen = new Map<string, ThrottleEntry>();
  private readonly holding = new Set<string>();
  private overflow: OwedAuditRow[] = [];

  private entry(id: string): ThrottleEntry {
    let e = this.seen.get(id);
    if (e !== undefined) return e;
    if (this.seen.size >= MAX_THROTTLED) {
      // Forget one with nothing held back; failing that, owe the oldest's rows now.
      let victim: string | undefined;
      for (const key of this.seen.keys()) {
        if (!this.holding.has(key)) {
          victim = key;
          break;
        }
      }
      if (victim === undefined) {
        victim = this.seen.keys().next().value as string;
        this.overflow.push(...this.release(victim, Number.POSITIVE_INFINITY));
      }
      this.seen.delete(victim);
      this.holding.delete(victim);
    }
    e = { stateAt: null, errorAt: null, heldState: null, heldError: null };
    this.seen.set(id, e);
    return e;
  }

  /** A change of state: the detail of the row to write now, or null when it is held back. */
  state(id: string, change: { from: BreadcrumbState; to: BreadcrumbState; actor: AuditActor; extra?: Detail }, at: number): Detail | null {
    const e = this.entry(id);
    if (e.stateAt !== null && at - e.stateAt < STATE_AUDIT_INTERVAL_MS) {
      e.heldState = { from: change.from, to: change.to, count: (e.heldState?.count ?? 0) + 1, actor: change.actor, extra: change.extra ?? {} };
      this.holding.add(id);
      return null;
    }
    const detail = {
      from: change.from,
      to: change.to,
      ...change.extra,
      ...plus("suppressed", e.heldState?.count),
      ...plus("errorSuppressed", e.heldError?.count),
    };
    e.stateAt = at;
    e.heldState = null;
    e.heldError = null;
    this.holding.delete(id);
    return detail;
  }

  /** A change of the error text alone, in `state`: the detail of the row to write now, or null when it is held back. */
  error(id: string, change: { state: BreadcrumbState; actor: AuditActor; extra?: Detail }, at: number): Detail | null {
    const e = this.entry(id);
    if (e.errorAt !== null && at - e.errorAt < ERROR_AUDIT_INTERVAL_MS) {
      e.heldError = { from: change.state, to: change.state, count: (e.heldError?.count ?? 0) + 1, actor: change.actor, extra: change.extra ?? {} };
      this.holding.add(id);
      return null;
    }
    const detail = { from: change.state, to: change.state, ...change.extra, errorChanged: true, ...plus("suppressed", e.heldError?.count) };
    e.errorAt = at;
    e.heldError = null;
    if (e.heldState === null) this.holding.delete(id);
    return detail;
  }

  /** The rows of breadcrumb `id`'s held-back changes whose interval has passed at `at`; they are no longer held. */
  private release(id: string, at: number): OwedAuditRow[] {
    const e = this.seen.get(id);
    if (e === undefined) return [];
    const out: OwedAuditRow[] = [];
    const hs = e.heldState;
    if (hs !== null && (e.stateAt === null || at - e.stateAt >= STATE_AUDIT_INTERVAL_MS)) {
      out.push({
        id,
        actor: hs.actor,
        to: hs.to,
        detail: { from: hs.from, to: hs.to, ...hs.extra, ...plus("suppressed", hs.count - 1), ...plus("errorSuppressed", e.heldError?.count) },
      });
      e.stateAt = Number.isFinite(at) ? at : e.stateAt;
      e.heldState = null;
      e.heldError = null;
    }
    const he = e.heldError;
    if (he !== null && (e.errorAt === null || at - e.errorAt >= ERROR_AUDIT_INTERVAL_MS)) {
      out.push({ id, actor: he.actor, to: he.to, detail: { from: he.from, to: he.to, ...he.extra, errorChanged: true, ...plus("suppressed", he.count - 1) } });
      e.errorAt = Number.isFinite(at) ? at : e.errorAt;
      e.heldError = null;
    }
    if (e.heldState === null && e.heldError === null) this.holding.delete(id);
    return out;
  }

  /** The rows owed at `at` (`Infinity`: every held-back change, as at shutdown); each is given once. */
  owed(at: number): OwedAuditRow[] {
    const out = this.overflow;
    this.overflow = [];
    for (const id of [...this.holding]) out.push(...this.release(id, at));
    return out;
  }
}

/** Write the audit rows the throttle owes at `at` (held-back changes past their interval). */
export function writeOwedBreadcrumbAudits(db: DbOrTx, throttle: BreadcrumbAuditThrottle, at: Date, all = false): number {
  const rows = throttle.owed(all ? Number.POSITIVE_INFINITY : at.getTime());
  for (const r of rows) {
    recordAudit(
      db,
      {
        actor: r.actor,
        action: "breadcrumb.state",
        outcome: r.to === "planted" ? "ok" : "error",
        target: { type: "breadcrumb", id: r.id },
        detail: r.detail,
      },
      at,
    );
  }
  return rows.length;
}

/** The agent as delivery and the state changes need it. */
export interface DeliveryAgent {
  id: string;
  hostname: string;
  platform: string;
}

/** A breadcrumb as a sensor of the heartbeat answer. */
export interface BreadcrumbSensor {
  id: string;
  kind: "planted_credential";
  enabled: true;
  config: { path: string; content: string; token_id: string; label: string; breadcrumb_id: string };
}

/** The delivered states a breadcrumb may go to `to` from (BREADCRUMB_TRANSITIONS). */
const deliveredTo = (to: BreadcrumbState): BreadcrumbState[] =>
  DELIVERED_STATES.filter((from) => BREADCRUMB_TRANSITIONS[from].includes(to));

const agentActor = (agent: DeliveryAgent): AuditActor => ({
  kind: "agent",
  id: agent.id,
  label: hostLabel(agent.hostname),
  role: null,
});

/**
 * Mark a delivered breadcrumb refused by the API itself (it cannot be
 * delivered), with its audit row as the throttle allows, in one
 * transaction: the state and its row are written together or not at all.
 */
function refuseDelivery(db: DbOrTx, throttle: BreadcrumbAuditThrottle, row: BreadcrumbRecord, reason: string, at: Date): void {
  if (row.state === "refused" && row.stateError === reason) return;
  db.transaction((tx) => {
    // The API's refusal: nothing was sent, so what is known of the write stays (store.ts, write_state).
    const changed = setBreadcrumbState(
      tx,
      row.id,
      { state: "refused", error: reason, at, by: "api" },
      { agentId: row.agentId, from: deliveredTo("refused") },
    );
    if (!changed) return;
    const extra = { by: "api", reason };
    const detail =
      row.state === "refused"
        ? throttle.error(row.id, { state: "refused", actor: SYSTEM_ACTOR, extra }, at.getTime())
        : throttle.state(row.id, { from: row.state as BreadcrumbState, to: "refused", actor: SYSTEM_ACTOR, extra }, at.getTime());
    if (detail === null) return;
    recordAudit(
      tx,
      { actor: SYSTEM_ACTOR, action: "breadcrumb.state", outcome: "error", target: { type: "breadcrumb", id: row.id }, detail },
      at,
    );
  });
}

/**
 * Why a cloud breadcrumb that is not planted yet is not delivered while its
 * cloud token is `status` (not active): its key would be planted while the
 * token's alerts are stopped.
 */
export function cloudTokenInactiveReason(status: string): string {
  return `its cloud token is ${status}: its key is not planted until the token is active again (a file already planted stays planted, and watched)`;
}

/**
 * The planted-file sensors of `agent`'s delivered breadcrumbs, oldest first,
 * read with their files in one query. Each path is checked again by the
 * host path rules of the agent's platform now (it may have been
 * re-enrolled on another system); a refused path, a row with no stored file
 * or one whose file does not open is not delivered and is marked refused
 * with the reason. At most `limit`.
 *
 * `withheld`: why none is delivered to this agent (one that has not
 * reported a host-write record). Then nothing is delivered and no file is
 * opened: a `pending` or `refused` row is marked refused with that reason (a
 * row already refused with it is left as it is: no write, no audit row); a
 * `planted` one stays planted, its file being on the host already.
 */
export function breadcrumbSensors(
  db: DbOrTx,
  sealer: Sealer,
  throttle: BreadcrumbAuditThrottle,
  agent: DeliveryAgent,
  at: Date,
  limit: number,
  withheld: string | null = null,
): BreadcrumbSensor[] {
  if (withheld !== null) {
    for (const row of listBreadcrumbs(db, { agentId: agent.id, states: ["pending", "refused"] })) {
      refuseDelivery(db, throttle, row, withheld, at);
    }
    return [];
  }
  const out: BreadcrumbSensor[] = [];
  const files = breadcrumbFilesForAgent(db, sealer, agent.id, DELIVERED_STATES);
  // The status of each cloud breadcrumb's cloud token, in one query.
  const cloudTargets = [...new Set(files.filter((f) => BREADCRUMB_CLOUD_PROVIDER[f.row.kind as BreadcrumbKind] !== undefined).map((f) => f.row.targetTokenId))];
  const cloudStatus = new Map(
    cloudTargets.length === 0
      ? []
      : db
          .select({ id: tokens.id, status: tokens.status })
          .from(tokens)
          .where(inArray(tokens.id, cloudTargets))
          .all()
          .map((t) => [t.id, t.status] as const),
  );
  for (const { row, file } of files) {
    if (out.length >= limit) break;
    // A cloud breadcrumb not planted yet waits while its cloud token is not
    // active (refused by the API: nothing sent, write_state as it was); one
    // planted stays delivered, its file being on the host and watched.
    if (BREADCRUMB_CLOUD_PROVIDER[row.kind as BreadcrumbKind] !== undefined && row.state !== "planted") {
      const status = cloudStatus.get(row.targetTokenId) ?? "deleted";
      if (status !== "active") {
        refuseDelivery(db, throttle, row, cloudTokenInactiveReason(status), at);
        continue;
      }
    }
    const refused = hostPathRefusal(agent.platform, row.path);
    if (refused !== null) {
      refuseDelivery(db, throttle, row, `refused by the host path rules: ${refused.body.reason ?? refused.body.error}`, at);
      continue;
    }
    if (file === null) {
      refuseDelivery(db, throttle, row, "no file is stored for this breadcrumb: retire it and plant a new one", at);
      continue;
    }
    if (typeof file !== "string") {
      refuseDelivery(db, throttle, row, "the stored file does not open: retire this breadcrumb and plant a new one", at);
      continue;
    }
    const content = file;
    out.push({
      id: row.id,
      kind: "planted_credential",
      enabled: true,
      config: { path: row.path, content, token_id: row.tokenId, label: row.path, breadcrumb_id: row.id },
    });
  }
  return out;
}

/**
 * The breadcrumbs `ids` of an agent's heartbeat answer, recorded as sent
 * before the answer goes: a file sent may have been written, so a cloud row
 * sent and never answered holds its token (breadcrumbs/store.ts, the table).
 */
export function markBreadcrumbsDelivered(db: DbOrTx, ids: readonly string[]): void {
  noteBreadcrumbsDelivered(db, ids);
}

/** The agent's breadcrumbs that are delivered, and so count toward its 64 sensors. */
export function activeBreadcrumbCount(db: DbOrTx, agentId: string): number {
  return countBreadcrumbs(db, agentId, DELIVERED_STATES);
}

/** The removals the agent's next answer carries: its retiring breadcrumbs, at most MAX_REMOVALS. */
export function pendingRemovals(db: DbOrTx, agentId: string): { id: string; path: string }[] {
  return listRemovals(db, agentId, MAX_REMOVALS).map((r) => ({ id: r.id, path: r.path }));
}

const BREADCRUMB_ID = /^brc_[0-9a-z]{1,60}$/;

/**
 * The states the agent reported for its breadcrumbs (ids `brc_…`): `running`
 * is planted, `failed` refused with the agent's error. Only the agent's own
 * rows in a delivered state change (read in one query), and only when the
 * state or the error differs. A change has a `breadcrumb.state` audit row
 * (from, to: never the agent's text) as the throttle allows: a change of
 * state at most once a minute per breadcrumb, a change of the error text
 * alone (`errorChanged`) at most once in ten minutes, with `suppressed`, the
 * changes not written since. Returns how many reports were ignored (another
 * agent's row, an unknown id, a row no longer delivered).
 */
export function recordBreadcrumbStates(
  tx: DbOrTx,
  throttle: BreadcrumbAuditThrottle,
  agent: DeliveryAgent,
  states: readonly SensorState[],
  at: Date,
): number {
  const reported = states.filter((s) => s.id.startsWith("brc_"));
  const wanted = [...new Set(reported.map((s) => s.id).filter((id) => BREADCRUMB_ID.test(id)))];
  const rows = new Map(
    listBreadcrumbs(tx, { agentId: agent.id, states: DELIVERED_STATES, ids: wanted }).map((r) => [r.id, r] as const),
  );
  let ignored = 0;
  for (const s of reported) {
    const row = rows.get(s.id);
    if (row === undefined) {
      ignored += 1;
      continue;
    }
    const to = s.state === "running" ? "planted" : "refused";
    const error = to === "planted" ? null : safeText(s.error ?? "", MAX_STATE_ERROR) || "the agent reported a failure";
    if (row.state === to && row.stateError === error) continue;
    // What it says of the write is read from the text as the agent sent it:
    // safeText can shorten one the agent cut (a trailing space trimmed).
    if (!setBreadcrumbState(tx, row.id, { state: to, error, at, agentText: s.error ?? null }, { agentId: agent.id, from: deliveredTo(to) })) {
      continue;
    }
    // A report naming one breadcrumb twice is taken as it changes it.
    rows.set(row.id, { ...row, state: to, stateError: error });
    const actor = agentActor(agent);
    const detail =
      row.state === to
        ? throttle.error(row.id, { state: to, actor }, at.getTime())
        : throttle.state(row.id, { from: row.state as BreadcrumbState, to, actor }, at.getTime());
    if (detail === null) continue;
    recordAudit(
      tx,
      { actor, action: "breadcrumb.state", outcome: to === "planted" ? "ok" : "error", target: { type: "breadcrumb", id: row.id }, detail },
      at,
    );
  }
  return ignored;
}

/**
 * The removal results the agent reported: `removed` and `missing` (nothing
 * there: removed already, a result lost in a crash, or never planted) are
 * retired (`removed` and `changed` prove the file was written: settleRemoval,
 * `wrote`); `changed`, `not_ours` and `refused` are retire_refused with
 * `<outcome>: <error>`. Only the agent's own `retiring` row whose removal id
 * the result names changes, so a repeated or replayed result, an earlier
 * attempt's, or another agent's changes nothing. Each change has a
 * `breadcrumb.state` audit row (to, outcome: never the agent's text).
 * Returns how many results were ignored.
 */
export function applyRemovalResults(tx: DbOrTx, agent: DeliveryAgent, results: readonly RemovalResult[], at: Date): number {
  let ignored = 0;
  for (const r of results) {
    const done = r.outcome === "removed" || r.outcome === "missing";
    const text = safeText(r.error ?? "", MAX_STATE_ERROR);
    const error = done ? null : `${r.outcome}: ${text || "no reason given"}`;
    // removed and changed found the file the agent wrote: proof of the write.
    const wrote = r.outcome === "removed" || r.outcome === "changed";
    const id = settleRemoval(tx, agent.id, r.id, { state: done ? "retired" : "retire_refused", error, at, wrote });
    if (id === null) {
      ignored += 1;
      continue;
    }
    recordAudit(
      tx,
      {
        actor: agentActor(agent),
        action: "breadcrumb.state",
        outcome: done ? "ok" : "error",
        target: { type: "breadcrumb", id },
        detail: { from: "retiring", to: done ? "retired" : "retire_refused", outcome: r.outcome },
      },
      at,
    );
  }
  return ignored;
}

/**
 * A path in the form two paths of one agent are compared in: hostPathKey
 * (the host path rule's normal form, or the path cleaned; folded where the
 * file system ignores case), or the path as written when it is not absolute.
 */
export function comparablePath(platform: HostPlatform, path: string): string {
  return hostPathKey(platform, path) ?? path;
}

/**
 * Whether a sensor of `kind` whose config path is `sensorPath` uses the file
 * at `filePath`, as the agent decides before it removes a file (agent
 * main.go, sensorUses): a planted_credential or file_watch at the same
 * path, or a file_watch on its directory. Such a sensor stops the agent
 * from removing the file, and a breadcrumb planted there would collide.
 */
export function sensorUsesPath(platform: HostPlatform, kind: string, sensorPath: string, filePath: string): boolean {
  if (kind !== "planted_credential" && kind !== "file_watch") return false;
  const sensor = hostPathKey(platform, sensorPath);
  if (sensor === null) return false;
  if (sensor === hostPathKey(platform, filePath)) return true;
  return kind === "file_watch" && sensor === hostPathDirKey(platform, filePath);
}

/**
 * Rows as the API shows them: no secret column. `target.present`: a sensor
 * of the target agent carries the target token now; `target.hostname`: the
 * target agent's host name now (null when it is gone); `lastAccessAt`: the
 * newest incident on the breadcrumb's own token; `tokenStatus`: that token's
 * status now (`missing` once hard-deleted), so a breadcrumb whose reads are
 * no longer recorded is shown as such.
 *
 * A cloud breadcrumb (aws_profile, azure_profile) points at no sensor:
 * `target` is null, and `cloud` is the cloud token whose key it carries
 * (the row's target token): its status now (`missing` once it is deleted,
 * its secrets with it), and whether its decoy is armed, with which key id.
 * Its other target columns are the store's convention, never shown.
 */
export function toBreadcrumbRows(db: DbOrTx, rows: readonly BreadcrumbRecord[]): Breadcrumb[] {
  if (rows.length === 0) return [];
  const cloudOf = (r: BreadcrumbRecord) => BREADCRUMB_CLOUD_PROVIDER[r.kind as BreadcrumbKind];
  const sensorRows = rows.filter((r) => cloudOf(r) === undefined);
  const cloudRows = rows.filter((r) => cloudOf(r) !== undefined);
  const targetAgents = [...new Set(sensorRows.map((r) => r.targetAgentId))];
  const hostnames = new Map(
    targetAgents.length === 0
      ? []
      : db
          .select({ id: agents.id, hostname: agents.hostname })
          .from(agents)
          .where(inArray(agents.id, targetAgents))
          .all()
          .map((a) => [a.id, a.hostname] as const),
  );
  const carried = new Set<string>();
  for (const s of targetAgents.length === 0
    ? []
    : db
        .select({ agentId: agentSensors.agentId, config: agentSensors.config })
        .from(agentSensors)
        .where(inArray(agentSensors.agentId, targetAgents))
        .all()) {
    const token = typeof s.config === "object" && s.config !== null ? (s.config as Record<string, unknown>)["token_id"] : undefined;
    if (typeof token === "string") carried.add(`${s.agentId}\n${token}`);
  }
  const lastAccess = new Map(
    db
      .select({ tokenId: incidents.tokenId, at: max(incidents.seenAt) })
      .from(incidents)
      .where(inArray(incidents.tokenId, [...new Set(rows.map((r) => r.tokenId))]))
      .groupBy(incidents.tokenId)
      .all()
      .map((r) => [r.tokenId, r.at] as const),
  );
  const tokenStatus = new Map(
    db
      .select({ id: tokens.id, status: tokens.status })
      .from(tokens)
      .where(inArray(tokens.id, [...new Set([...rows.map((r) => r.tokenId), ...cloudRows.map((r) => r.targetTokenId)])]))
      .all()
      .map((t) => [t.id, t.status] as const),
  );
  const decoys = cloudRows.length > 0 ? cloudStatuses(db) : new Map<string, CloudDecoyStatus>();
  const statusOf = (tokenId: string): BreadcrumbTokenStatus => {
    const status = tokenStatus.get(tokenId);
    return status === "active" || status === "paused" || status === "revoked" ? status : "missing";
  };
  const iso = (v: string | null | undefined): string | null => {
    if (v == null) return null;
    const t = Date.parse(v);
    return Number.isNaN(t) ? null : new Date(t).toISOString();
  };
  const targetOf = (r: BreadcrumbRecord): Breadcrumb["target"] =>
    cloudOf(r) !== undefined
      ? null
      : {
          agentId: r.targetAgentId,
          hostname: hostnames.get(r.targetAgentId) ?? null,
          tokenId: r.targetTokenId,
          kind: r.targetKind as SensorKind,
          host: r.targetHost,
          port: r.targetPort,
          present: carried.has(`${r.targetAgentId}\n${r.targetTokenId}`),
        };
  const cloudFor = (r: BreadcrumbRecord): Breadcrumb["cloud"] => {
    const provider = cloudOf(r);
    if (provider === undefined) return null;
    const status = statusOf(r.targetTokenId);
    // A deleted token's decoy went with it; a row left behind is not shown as armed.
    const decoy = status === "missing" ? undefined : decoys.get(r.targetTokenId);
    const armed = decoy?.state === "armed";
    return { tokenId: r.targetTokenId, provider, status, armed, keyId: armed ? (decoy?.keyId ?? null) : null };
  };
  return rows.map((r) => ({
    id: r.id,
    agentId: r.agentId,
    hostname: r.hostname,
    kind: r.kind as BreadcrumbKind,
    path: r.path,
    tokenId: r.tokenId,
    tokenStatus: statusOf(r.tokenId),
    username: r.username,
    target: targetOf(r),
    cloud: cloudFor(r),
    state: r.state as BreadcrumbState,
    stateError: r.stateError,
    stateAt: iso(r.stateAt),
    plantedAt: iso(r.createdAt) ?? new Date(0).toISOString(),
    retiredAt: iso(r.retiredAt),
    lastAccessAt: iso(lastAccess.get(r.tokenId)),
  }));
}

/** One row as the API shows it. */
export function toBreadcrumbRow(db: DbOrTx, row: BreadcrumbRecord): Breadcrumb {
  const [shown] = toBreadcrumbRows(db, [row]);
  if (!shown) throw new Error("unreachable: a row maps to a row");
  return shown;
}
