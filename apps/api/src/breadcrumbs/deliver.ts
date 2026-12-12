/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { inArray, max } from "drizzle-orm";
import {
  MAX_REMOVALS,
  type Breadcrumb,
  type BreadcrumbKind,
  type RemovalResult,
  type SensorKind,
  type SensorState,
} from "@f0/deception-shared";
import type { DbOrTx } from "../alerts/outbox.js";
import { safeText } from "../alerts/agent-monitor.js";
import { hostLabel } from "../alerts/render.js";
import { recordAudit, SYSTEM_ACTOR, type AuditActor } from "../audit.js";
import { agents, agentSensors, incidents } from "../db/schema.js";
import { hostPathRefusal } from "../routes/agents.js";
import { SealError, type Sealer } from "../sealing.js";
import {
  BREADCRUMB_TRANSITIONS,
  breadcrumbContentForAgent,
  countBreadcrumbs,
  DELIVERED_STATES,
  getBreadcrumb,
  listBreadcrumbs,
  listRemovals,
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
 */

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

/** Mark a delivered breadcrumb refused by the API itself (it cannot be delivered), once, with an audit row. */
function refuseDelivery(db: DbOrTx, row: BreadcrumbRecord, reason: string, at: Date): void {
  if (row.state === "refused" && row.stateError === reason) return;
  const changed = setBreadcrumbState(db, row.id, { state: "refused", error: reason, at }, { agentId: row.agentId, from: deliveredTo("refused") });
  if (!changed) return;
  recordAudit(
    db,
    {
      actor: SYSTEM_ACTOR,
      action: "breadcrumb.state",
      outcome: "error",
      target: { type: "breadcrumb", id: row.id },
      detail: { from: row.state, to: "refused", by: "api", reason },
    },
    at,
  );
}

/**
 * The planted-file sensors of `agent`'s delivered breadcrumbs, oldest first.
 * Each path is checked again by the host path rules of the agent's platform
 * now (it may have been re-enrolled on another system); a refused path, a
 * row with no stored file or one whose file does not open is not delivered
 * and is marked refused with the reason. At most `limit`.
 */
export function breadcrumbSensors(
  db: DbOrTx,
  sealer: Sealer,
  agent: DeliveryAgent,
  at: Date,
  limit: number,
): BreadcrumbSensor[] {
  const rows = listBreadcrumbs(db, { agentId: agent.id, states: DELIVERED_STATES }).reverse();
  const out: BreadcrumbSensor[] = [];
  for (const row of rows) {
    if (out.length >= limit) break;
    const refused = hostPathRefusal(agent.platform, row.path);
    if (refused !== null) {
      refuseDelivery(db, row, `refused by the host path rules: ${refused.body.reason ?? refused.body.error}`, at);
      continue;
    }
    let content: string | null;
    try {
      content = breadcrumbContentForAgent(db, sealer, agent.id, row.id);
    } catch (err) {
      if (!(err instanceof SealError)) throw err;
      refuseDelivery(db, row, "the stored file does not open: retire this breadcrumb and plant a new one", at);
      continue;
    }
    if (content === null) {
      refuseDelivery(db, row, "no file is stored for this breadcrumb: retire it and plant a new one", at);
      continue;
    }
    out.push({
      id: row.id,
      kind: "planted_credential",
      enabled: true,
      config: { path: row.path, content, token_id: row.tokenId, label: row.path, breadcrumb_id: row.id },
    });
  }
  return out;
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
 * rows in a delivered state change, and only when the state or the error
 * differs; each change has a `breadcrumb.state` audit row (from, to: never
 * the agent's text). Returns how many reports were ignored (another agent's
 * row, an unknown id, a row no longer delivered).
 */
export function recordBreadcrumbStates(tx: DbOrTx, agent: DeliveryAgent, states: readonly SensorState[], at: Date): number {
  let ignored = 0;
  for (const s of states) {
    if (!s.id.startsWith("brc_")) continue;
    const row = BREADCRUMB_ID.test(s.id) ? getBreadcrumb(tx, s.id) : null;
    if (!row || row.agentId !== agent.id || !DELIVERED_STATES.includes(row.state as BreadcrumbState)) {
      ignored += 1;
      continue;
    }
    const to = s.state === "running" ? "planted" : "refused";
    const error = to === "planted" ? null : safeText(s.error ?? "", MAX_STATE_ERROR) || "the agent reported a failure";
    if (row.state === to && row.stateError === error) continue;
    if (!setBreadcrumbState(tx, row.id, { state: to, error, at }, { agentId: agent.id, from: deliveredTo(to) })) continue;
    recordAudit(
      tx,
      {
        actor: agentActor(agent),
        action: "breadcrumb.state",
        outcome: to === "planted" ? "ok" : "error",
        target: { type: "breadcrumb", id: row.id },
        detail: { from: row.state, to },
      },
      at,
    );
  }
  return ignored;
}

/**
 * The removal results the agent reported: `removed` and `missing` (nothing
 * there: removed already, a result lost in a crash, or never planted) are
 * retired; `changed`, `not_ours` and `refused` are retire_refused with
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
    const id = settleRemoval(tx, agent.id, r.id, { state: done ? "retired" : "retire_refused", error, at });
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
 * Rows as the API shows them: no secret column. `target.present`: a sensor
 * of the target agent carries the target token now; `target.hostname`: the
 * target agent's host name now (null when it is gone); `lastAccessAt`: the
 * newest incident on the breadcrumb's own token.
 */
export function toBreadcrumbRows(db: DbOrTx, rows: readonly BreadcrumbRecord[]): Breadcrumb[] {
  if (rows.length === 0) return [];
  const targetAgents = [...new Set(rows.map((r) => r.targetAgentId))];
  const hostnames = new Map(
    db
      .select({ id: agents.id, hostname: agents.hostname })
      .from(agents)
      .where(inArray(agents.id, targetAgents))
      .all()
      .map((a) => [a.id, a.hostname] as const),
  );
  const carried = new Set<string>();
  for (const s of db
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
  const iso = (v: string | null | undefined): string | null => {
    if (v == null) return null;
    const t = Date.parse(v);
    return Number.isNaN(t) ? null : new Date(t).toISOString();
  };
  return rows.map((r) => ({
    id: r.id,
    agentId: r.agentId,
    hostname: r.hostname,
    kind: r.kind as BreadcrumbKind,
    path: r.path,
    tokenId: r.tokenId,
    username: r.username,
    target: {
      agentId: r.targetAgentId,
      hostname: hostnames.get(r.targetAgentId) ?? null,
      tokenId: r.targetTokenId,
      kind: r.targetKind as SensorKind,
      host: r.targetHost,
      port: r.targetPort,
      present: carried.has(`${r.targetAgentId}\n${r.targetTokenId}`),
    },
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
