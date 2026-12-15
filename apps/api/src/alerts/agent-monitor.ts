/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { SensorState } from "@f0/deception-shared";
import { and, eq, exists, gte, inArray, isNull, lt, not, or, sql } from "drizzle-orm";
import type { Db } from "../db/index.js";
import { agents, agentSensors, enrollmentTokens, pipelineState } from "../db/schema.js";
import { BOOTSTRAP_TOKEN_LABEL } from "../enrollment.js";
import { raiseSystemAlert, SYSTEM_ALERT_INTERVAL_MS, systemAlertDue, type SystemAlert } from "./health.js";
import type { DbOrTx } from "./outbox.js";
import { hostLabel } from "./render.js";
import { safeText } from "../safe-text.js";

/** An agent with an enabled sensor that has not sent a heartbeat for this long is silent. */
export const AGENT_SILENT_MS = 300_000;
/** The most of a sensor's error text an alert message quotes. */
export const SENSOR_ERROR_MAX_CHARS = 200;
/** The most of a refused enrollment's hostname (sender-supplied) its subject carries. */
export const ENROLL_SUBJECT_MAX_CHARS = 64;
/** Sensors' error texts one combined `sensor_failed` quotes; the rest are counted. */
const SENSOR_FAILURES_SHOWN = 5;
/** How long a refusal alert that was held back waits before the database is asked again. */
const REFUSAL_RETRY_MS = 60_000;
/** Refusal subjects the in-memory gate remembers; the oldest is forgotten first. */
const REFUSAL_GATE_MAX_KEYS = 1_000;

/** The most `agent_pending_approval` alerts raised in an hour, across all hosts. */
export const PENDING_APPROVAL_ALERTS_PER_HOUR = 10;
/** The `pipeline_state` key holding the times of the `agent_pending_approval` alerts of the last hour. */
const PENDING_APPROVAL_CAP_KEY = "cap:agent_pending_approval";

/**
 * An agent waiting for approval, spelled with the literal so that SQLite
 * can use the partial index agents_pending_idx (a bound parameter cannot
 * prove a partial index's WHERE).
 */
const PENDING = sql`${agents.approval} = 'pending'`;

const SILENT_PREFIX = "agent:silent:";
const OWED_PREFIX = "sensor:owed:";

/**
 * The `pipeline_state` key that marks an agent as announced silent (an
 * `agent_silent` went out and no `agent_recovered` since). Its value holds
 * the agent's `last_seen_at` at the announcement.
 */
export function agentSilentKey(agentId: string): string {
  return `${SILENT_PREFIX}${agentId}`;
}

/** The prefix of an agent's `sensor_failed` alerts that were held back, one key per sensor. */
function owedPrefix(agentId: string): string {
  return `${OWED_PREFIX}${agentId}:`;
}

/**
 * The keys that start with `prefix`, as a range on `pipeline_state`'s
 * primary key: the lookup reads those keys alone, never the whole table.
 */
function keysFrom(prefix: string) {
  const last = prefix.charCodeAt(prefix.length - 1);
  return and(
    gte(pipelineState.key, prefix),
    lt(pipelineState.key, prefix.slice(0, -1) + String.fromCharCode(last + 1)),
  );
}

/** A held-back `sensor_failed`, kept under `sensor:owed:<agent id>:<sensor id>`. */
interface HeldFailure {
  /** The sensor's kind, which with the host names the alert's subject. */
  kind: string;
  message: string;
}

function readHeld(value: unknown): HeldFailure | null {
  const v = value as { kind?: unknown; message?: unknown } | null;
  if (typeof v?.message !== "string") return null;
  return { kind: typeof v.kind === "string" ? v.kind : "sensor", message: v.message };
}

interface SilentMark {
  /** The agent's `last_seen_at` when it was announced silent. */
  lastSeenAt: string | null;
}

function readMark(value: unknown): SilentMark {
  const v = value as { lastSeenAt?: unknown } | null;
  return { lastSeenAt: typeof v?.lastSeenAt === "string" ? v.lastSeenAt : null };
}

/** The raise times (epoch ms, oldest first) kept under `key` that are less than an hour old at `now`. */
function capTimes(tx: Pick<Db, "select">, key: string, now: number): number[] {
  const row = tx.select({ value: pipelineState.value }).from(pipelineState).where(eq(pipelineState.key, key)).get();
  const list = Array.isArray(row?.value) ? (row.value as unknown[]) : [];
  return list
    .map((v) => (typeof v === "string" ? Date.parse(v) : NaN))
    .filter((t) => Number.isFinite(t) && now - t < SYSTEM_ALERT_INTERVAL_MS && t <= now)
    .sort((a, b) => a - b);
}

/** Whether a heartbeat arrived after the one an announcement was based on. */
function heardSince(lastSeenAt: string | null, mark: SilentMark): boolean {
  return lastSeenAt !== null && (mark.lastSeenAt === null || lastSeenAt > mark.lastSeenAt);
}

/**
 * Tamper signals from the fleet (spec §4.8): a deception sensor that is
 * silently stopped is worse than none, so the console is told when an agent
 * with an enabled sensor stops sending heartbeats, when a sensor reports a
 * failure or a panic, and when an agent's report or an enrollment is refused.
 *
 * Every alert goes through `raiseSystemAlert`, once an hour per code and
 * subject. Silence and sensor failures are deferred, not dropped: what could
 * not be raised is kept in `pipeline_state` and tried again (silence on each
 * check, a sensor failure on the agent's next heartbeat that reports
 * sensors). One exception: `PUT /agents/:id/sensors` replaces the rows, so
 * a held `sensor_failed` for a replaced sensor is deleted unsent (the next
 * check removes keys whose sensor is gone); the operator has just
 * reconfigured that agent's sensors. Refusals are raised on the refusal
 * itself; an in-memory gate keeps a flood of them from reaching the
 * database once per refusal.
 *
 * Hostnames enter subjects and messages as a `hostLabel`: two different
 * stored names never share a subject, so a lookalike host cannot speak for
 * another or use up its hourly limit.
 *
 * Silence is measured from the later of the agent's last heartbeat and this
 * process's start: while the API is down no agent can reach it, so a restart
 * gives every agent the full five minutes. An agent waiting for approval is
 * not watched for silence: it runs no sensor until it is approved.
 */
export class AgentMonitor {
  private readonly now: () => number;
  /** Epoch ms this API process started watching. */
  private readonly startedAt: number;
  /** `<code>\n<subject>` → when a refusal alert may next be tried, in insertion order. */
  private readonly refusalGate = new Map<string, number>();

  constructor(
    private readonly db: Db,
    private readonly opts: { maxAgeHours: number; now?: () => number; onAlert?: () => void },
  ) {
    this.now = opts.now ?? Date.now;
    this.startedAt = this.now();
  }

  /**
   * Called every 15 s (JOB_CADENCE_MS.agentMonitor, scheduler.ts), so an
   * agent is announced silent at most that long after AGENT_SILENT_MS.
   * First, every agent waiting for approval (agents_pending_idx) is offered
   * to enrollPending (its gate in memory keeps that to a read of the pending
   * agents). Then it reads, in this order: the silent marks and
   * held-back sensor alerts (two ranges of `pipeline_state`'s primary key,
   * usually empty), the agents with an enabled sensor whose last heartbeat
   * is more than `AGENT_SILENT_MS` old (agents_last_seen_idx; none at all
   * in the first five minutes after a start), and the marked agents by id.
   * A check with nothing to raise or delete opens no transaction.
   */
  check(now: number): void {
    // Agents waiting for approval: their alert, once an hour per host (gated in memory).
    for (const p of this.db
      .select({ id: agents.id, hostname: agents.hostname, lastSourceIp: agents.lastSourceIp })
      .from(agents)
      .where(PENDING)
      .all()) {
      this.enrollPending(p.id, p.hostname, p.lastSourceIp, now);
    }
    const marks = this.db
      .select({ key: pipelineState.key, value: pipelineState.value })
      .from(pipelineState)
      .where(keysFrom(SILENT_PREFIX))
      .all();
    const owedKeys = this.db
      .select({ key: pipelineState.key })
      .from(pipelineState)
      .where(keysFrom(OWED_PREFIX))
      .all()
      .map((r) => r.key);

    const quiet =
      now - this.startedAt > AGENT_SILENT_MS
        ? this.db
            .select({ id: agents.id, hostname: agents.hostname, lastSeenAt: agents.lastSeenAt })
            .from(agents)
            .where(
              and(
                or(isNull(agents.lastSeenAt), lt(agents.lastSeenAt, new Date(now - AGENT_SILENT_MS).toISOString())),
                // A pending agent runs nothing: its silence says nothing.
                not(PENDING),
                exists(
                  this.db
                    .select({ one: sql`1` })
                    .from(agentSensors)
                    .where(and(eq(agentSensors.agentId, agents.id), eq(agentSensors.enabled, true))),
                ),
              ),
            )
            .all()
        : [];

    const markOf = new Map(marks.map((m) => [m.key.slice(SILENT_PREFIX.length), readMark(m.value)]));
    const marked =
      markOf.size === 0
        ? []
        : this.db
            .select({ id: agents.id, hostname: agents.hostname, lastSeenAt: agents.lastSeenAt })
            .from(agents)
            .where(inArray(agents.id, [...markOf.keys()]))
            .all();

    const toSilence = quiet.filter(
      (a) => !markOf.has(a.id) && systemAlertDue(this.db, "agent_silent", hostLabel(a.hostname), now),
    );
    const toRecover = marked.filter((a) => {
      const mark = markOf.get(a.id);
      return (
        mark !== undefined &&
        heardSince(a.lastSeenAt, mark) &&
        systemAlertDue(this.db, "agent_recovered", hostLabel(a.hostname), now)
      );
    });
    const present = new Set(marked.map((a) => a.id));
    const vanished = [...markOf.keys()].filter((id) => !present.has(id)).map(agentSilentKey);
    const orphaned = this.orphanedOwedKeys(owedKeys);
    if (toSilence.length === 0 && toRecover.length === 0 && vanished.length === 0 && orphaned.length === 0) return;

    const nowDate = new Date(now);
    const nowIso = nowDate.toISOString();
    let raised = false;
    this.db.transaction((tx) => {
      for (const a of toSilence) {
        const host = hostLabel(a.hostname);
        const last = a.lastSeenAt === null ? NaN : Date.parse(a.lastSeenAt);
        const since = Number.isFinite(last)
          ? `since ${a.lastSeenAt} (${Math.floor((now - last) / 60_000)} min)`
          : "since it enrolled";
        const id = raiseSystemAlert(
          tx,
          {
            code: "agent_silent",
            subject: host,
            severity: "high",
            message: `Agent ${host} has sent no heartbeat ${since}. Its sensors may have been stopped.`,
          },
          nowDate,
          this.opts.maxAgeHours,
        );
        if (id === null) continue; // tried again on the next check
        raised = true;
        const mark: SilentMark = { lastSeenAt: a.lastSeenAt };
        tx.insert(pipelineState)
          .values({ key: agentSilentKey(a.id), value: mark, updatedAt: nowIso })
          .onConflictDoUpdate({ target: pipelineState.key, set: { value: mark, updatedAt: nowIso } })
          .run();
      }
      for (const a of toRecover) {
        const host = hostLabel(a.hostname);
        const id = raiseSystemAlert(
          tx,
          {
            code: "agent_recovered",
            subject: host,
            severity: "low",
            message: `Agent ${host} is sending heartbeats again.`,
          },
          nowDate,
          this.opts.maxAgeHours,
        );
        if (id === null) continue;
        raised = true;
        tx.delete(pipelineState).where(eq(pipelineState.key, agentSilentKey(a.id))).run();
      }
      const gone = [...vanished, ...orphaned];
      if (gone.length > 0) tx.delete(pipelineState).where(inArray(pipelineState.key, gone)).run();
    });
    if (raised) this.opts.onAlert?.();
  }

  /** The held-back sensor alerts whose sensor no longer belongs to that agent (or exists). */
  private orphanedOwedKeys(keys: string[]): string[] {
    if (keys.length === 0) return [];
    const parsed = keys.map((key) => {
      const rest = key.slice(OWED_PREFIX.length);
      const at = rest.indexOf(":");
      return { key, agentId: rest.slice(0, at), sensorId: rest.slice(at + 1) };
    });
    const owner = new Map(
      this.db
        .select({ id: agentSensors.id, agentId: agentSensors.agentId })
        .from(agentSensors)
        .where(inArray(agentSensors.id, parsed.map((p) => p.sensorId)))
        .all()
        .map((s) => [s.id, s.agentId]),
    );
    return parsed.filter((p) => owner.get(p.sensorId) !== p.agentId).map((p) => p.key);
  }

  /**
   * Stores what a heartbeat says about the agent's sensors. An id that is
   * not one of this agent's sensors changes nothing; when an id repeats, its
   * first entry is used. `state_at` is this server's clock.
   *
   * A report is a `sensor_failed` event when the sensor turns `failed` (its
   * stored state was not), when its error text changes while it stays
   * `failed`, or when its panic count rises. A sensor that stays failed with
   * the same error raises nothing more, however long it stays so.
   *
   * Alerts are per subject (`<host>/<kind>`), once an hour. When the
   * subject's hour is free, one alert carries every failure pending for it:
   * those held before and those of this heartbeat. Failures are held only
   * while the hour is not free, or when no channel takes the alert; held
   * ones are written only when they are new or their text changed, never
   * merely because a heartbeat arrived, and deleted in the transaction that
   * raises them.
   *
   * A report on a sensor whose row changed (changed_at) at or after
   * `previousBeatAt`, the agent's last_seen_at before this heartbeat, is
   * not stored and raises nothing: the agent collected it before the answer
   * that carried the change reached it, so it describes the sensor as it
   * was. The next heartbeat's report is stored. Null `previousBeatAt`, or a
   * row whose changed_at is null: every report is stored.
   *
   * Pass the heartbeat's transaction as `tx` so the heartbeat is one write
   * transaction; without it the call opens its own.
   */
  recordSensorStates(
    agentId: string,
    hostname: string,
    states: SensorState[],
    now: number,
    previousBeatAt: string | null,
    tx?: DbOrTx,
  ): void {
    if (states.length === 0) return;
    const store = (t: DbOrTx) => this.storeSensorStates(t, agentId, hostname, states, now, previousBeatAt);
    const raised = tx ? store(tx) : this.db.transaction(store);
    // The worker wakes asynchronously, after the caller's transaction ends.
    if (raised) this.opts.onAlert?.();
  }

  private storeSensorStates(
    tx: DbOrTx,
    agentId: string,
    hostname: string,
    states: SensorState[],
    now: number,
    previousBeatAt: string | null,
  ): boolean {
    const nowDate = new Date(now);
    const nowIso = nowDate.toISOString();
    const host = hostLabel(hostname);
    const prefix = owedPrefix(agentId);

    // Failures held back before this heartbeat, by key.
    const held = new Map<string, HeldFailure>();
    for (const r of tx
      .select({ key: pipelineState.key, value: pipelineState.value })
      .from(pipelineState)
      .where(keysFrom(prefix))
      .all()) {
      const h = readHeld(r.value);
      if (h) held.set(r.key, h);
    }

    // This heartbeat's failure events, by key, in report order.
    const fresh = new Map<string, HeldFailure>();
    const seen = new Set<string>();
    for (const s of states) {
      if (seen.has(s.id)) continue;
      seen.add(s.id);
      const mine = and(eq(agentSensors.id, s.id), eq(agentSensors.agentId, agentId));
      const row = tx
        .select({
          kind: agentSensors.kind,
          panics: agentSensors.panics,
          state: agentSensors.state,
          stateError: agentSensors.stateError,
          changedAt: agentSensors.changedAt,
        })
        .from(agentSensors)
        .where(mine)
        .get();
      if (!row) continue;
      // Collected before the change reached the agent: the sensor as it was.
      if (row.changedAt !== null && previousBeatAt !== null && row.changedAt >= previousBeatAt) continue;
      tx.update(agentSensors)
        .set({ state: s.state, stateError: s.error ?? null, stateAt: nowIso, panics: s.panics })
        .where(mine)
        .run();
      const message = sensorMessage(host, row.kind, s, row);
      if (message !== null) fresh.set(`${prefix}${s.id}`, { kind: row.kind, message });
    }

    // Per subject: the keys already held (their text possibly replaced by
    // this heartbeat's) and the new ones.
    const groups = new Map<string, { held: string[]; fresh: string[] }>();
    const groupOf = (kind: string) => {
      let g = groups.get(kind);
      if (!g) groups.set(kind, (g = { held: [], fresh: [] }));
      return g;
    };
    for (const [key, h] of held) groupOf(fresh.get(key)?.kind ?? h.kind).held.push(key);
    for (const [key, f] of fresh) if (!held.has(key)) groupOf(f.kind).fresh.push(key);

    const failureOf = (key: string): HeldFailure | undefined => fresh.get(key) ?? held.get(key);
    const hold = (keys: string[]) => {
      for (const key of keys) {
        const value = fresh.get(key);
        if (!value) continue; // unchanged since it was held: not rewritten
        tx.insert(pipelineState)
          .values({ key, value, updatedAt: nowIso })
          .onConflictDoUpdate({ target: pipelineState.key, set: { value, updatedAt: nowIso } })
          .run();
      }
    };

    let raised = false;
    for (const [kind, g] of groups) {
      const subject = `${host}/${safeText(kind, 32)}`;
      if (!systemAlertDue(tx, "sensor_failed", subject, now)) {
        hold([...g.held, ...g.fresh]);
        continue;
      }
      // The hour is free: everything pending for the subject goes out together.
      const messages = [...g.held, ...g.fresh].map((k) => failureOf(k)?.message ?? "").filter((m) => m !== "");
      if (messages.length === 0) continue;
      const id = raiseSystemAlert(
        tx,
        { code: "sensor_failed", subject, severity: "high", message: combinedMessage(host, kind, messages) },
        nowDate,
        this.opts.maxAgeHours,
      );
      if (id === null) {
        // No channel to tell: everything stays held.
        hold([...g.held, ...g.fresh]);
        continue;
      }
      raised = true;
      if (g.held.length > 0) tx.delete(pipelineState).where(inArray(pipelineState.key, g.held)).run();
    }
    return raised;
  }

  /**
   * Removes what is kept about an agent: its silent mark and its held-back
   * sensor alerts. In the transaction that deletes the agent.
   */
  forgetAgent(tx: DbOrTx, agentId: string): void {
    tx.delete(pipelineState)
      .where(or(eq(pipelineState.key, agentSilentKey(agentId)), keysFrom(owedPrefix(agentId))))
      .run();
  }

  /** An agent reported against a token it was not given (the 422 of POST /incidents). */
  reportRefused(agent: { id: string; hostname: string }, tokenId: string, now: number): void {
    const host = hostLabel(agent.hostname);
    this.raiseRefusal(
      {
        code: "agent_report_refused",
        subject: host,
        severity: "high",
        message:
          `Agent ${host} (${agent.id}) reported an incident against token ${safeText(tokenId, 64)}, ` +
          `which was not given to it. The report was refused; the host may be compromised.`,
      },
      now,
    );
  }

  /** An enrollment under a hostname already enrolled was refused (the 409 of POST /agent/enroll). */
  enrollRefused(hostname: string, sourceIp: string, now: number): void {
    const subject = hostLabel(hostname, ENROLL_SUBJECT_MAX_CHARS);
    this.raiseRefusal(
      {
        code: "agent_enroll_refused",
        subject,
        severity: "medium",
        message:
          `An enrollment as ${subject} from ${safeText(sourceIp, 64)} was refused: an agent with that ` +
          `hostname is already enrolled. Unless that host was reinstalled, someone holding an ` +
          `enrollment token tried to take its place.`,
      },
      now,
    );
  }

  /**
   * An agent waits for approval (enrolled or re-enrolled under a token that
   * requires it): `agent_pending_approval`, once an hour per host while it
   * waits. Called by the enrolment, by each of the agent's heartbeats while
   * it is pending, and by `check` for every pending agent (one that never
   * beats too), so an alert no channel took is raised later. At most
   * PENDING_APPROVAL_ALERTS_PER_HOUR across all hosts: the hostname is the
   * token holder's choice, and a leaked token must not mint one alert per
   * invented name; past the cap nothing is raised until an hour after the
   * oldest counted one (the Agents page lists every pending agent).
   * `sourceIp`: the enrolment's or heartbeat's address; null leaves it out.
   * The token's label is read from the agent's `enrolled_via`, only once the
   * gate lets the attempt through.
   */
  enrollPending(agentId: string, hostname: string, sourceIp: string | null, now: number): void {
    this.raiseGated(
      "agent_pending_approval",
      hostLabel(hostname),
      (subject) => ({
        severity: "medium",
        message:
          `Agent ${subject} enrolled${sourceIp === null ? "" : ` from ${safeText(sourceIp, 64)}`} with ` +
          `${safeText(this.enrolledWith(agentId), 128)} and waits for approval: ` +
          "it runs nothing until someone approves it on the Agents page.",
      }),
      now,
      { key: PENDING_APPROVAL_CAP_KEY, max: PENDING_APPROVAL_ALERTS_PER_HOUR },
    );
  }

  /** The label of the enrolment token an agent was (last) enrolled with. */
  private enrolledWith(agentId: string): string {
    const via = this.db.select({ enrolledVia: agents.enrolledVia }).from(agents).where(eq(agents.id, agentId)).get()?.enrolledVia ?? null;
    if (via === null) return "an enrolment token";
    if (via === "bootstrap") return BOOTSTRAP_TOKEN_LABEL;
    return this.db.select({ label: enrollmentTokens.label }).from(enrollmentTokens).where(eq(enrollmentTokens.id, via)).get()?.label ?? via;
  }

  /**
   * Raises a refusal alert unless the gate says it cannot be due yet. A
   * deferral by `raiseSystemAlert` writes nothing, but it still costs a read
   * and, in a transaction, a BEGIN and COMMIT; the gate keeps a flood of
   * refusals (an agent may send 600 reports a minute) to one attempt per
   * subject an hour once raised, or one a minute while held back.
   */
  private raiseRefusal(a: SystemAlert, now: number): void {
    this.raiseGated(a.code, a.subject, () => ({ severity: a.severity, message: a.message }), now);
  }

  /**
   * The gate of raiseRefusal, for `(code, subject)`. `make` builds the
   * alert only once the gate and the hourly limit let it through. `cap`:
   * at most `max` raises of the code an hour across subjects, counted in
   * `pipeline_state` under `key` (the raise times, in the raising
   * transaction); a subject over the cap waits until the oldest counted
   * raise is an hour old.
   */
  private raiseGated(
    code: SystemAlert["code"],
    subject: string,
    make: (subject: string) => Pick<SystemAlert, "severity" | "message">,
    now: number,
    cap?: { key: string; max: number },
  ): void {
    const gateKey = `${code}\n${subject}`;
    const until = this.refusalGate.get(gateKey);
    if (until !== undefined && now < until) return;
    let retryAt = now + REFUSAL_RETRY_MS;
    let id: string | null = null;
    if (systemAlertDue(this.db, code, subject, now)) {
      const a: SystemAlert = { code, subject, ...make(subject) };
      id = this.db.transaction((tx) => {
        if (cap === undefined) return raiseSystemAlert(tx, a, new Date(now), this.opts.maxAgeHours);
        const raised = capTimes(tx, cap.key, now);
        const oldest = raised[0];
        if (raised.length >= cap.max && oldest !== undefined) {
          retryAt = oldest + SYSTEM_ALERT_INTERVAL_MS;
          return null;
        }
        const alertId = raiseSystemAlert(tx, a, new Date(now), this.opts.maxAgeHours);
        if (alertId !== null) {
          const value = [...raised, now].map((t) => new Date(t).toISOString());
          const nowIso = new Date(now).toISOString();
          tx.insert(pipelineState)
            .values({ key: cap.key, value, updatedAt: nowIso })
            .onConflictDoUpdate({ target: pipelineState.key, set: { value, updatedAt: nowIso } })
            .run();
        }
        return alertId;
      });
    }
    this.refusalGate.delete(gateKey);
    if (this.refusalGate.size >= REFUSAL_GATE_MAX_KEYS) {
      const oldest = this.refusalGate.keys().next();
      if (!oldest.done) this.refusalGate.delete(oldest.value);
    }
    this.refusalGate.set(gateKey, id !== null ? now + SYSTEM_ALERT_INTERVAL_MS : retryAt);
    if (id !== null) this.opts.onAlert?.();
  }
}

/**
 * The `sensor_failed` message a report calls for, or null when it calls for
 * none: the sensor turned `failed`, its error text changed while `failed`,
 * or its panic count rose. The agent counts panics from the moment its
 * sensors start, which is at its own start and at every configuration
 * change that restarts the sensor set; a count below the stored one means
 * they restarted, and every panic in it is new.
 */
function sensorMessage(
  host: string,
  kind: string,
  s: SensorState,
  stored: { state: string | null; stateError: string | null; panics: number },
): string | null {
  const failed = s.state === "failed";
  const entered = failed && stored.state !== "failed";
  const errorChanged = failed && stored.state === "failed" && (s.error ?? null) !== stored.stateError;
  const restarted = s.panics < stored.panics;
  const rise = s.panics > (restarted ? 0 : stored.panics);
  if (!entered && !errorChanged && !rise) return null;
  const sensor = `Sensor ${safeText(kind, 32)} on ${host}`;
  const head = failed
    ? `${sensor} failed${s.error ? `: ${safeText(s.error, SENSOR_ERROR_MAX_CHARS)}` : ""}.`
    : `${sensor} panicked.`;
  if (!rise) return head;
  return restarted
    ? `${head} ${s.panics} panic(s) since the agent's sensors last started.`
    : `${head} ${s.panics} panic(s) since the agent's sensors last started, ${stored.panics} at the previous report.`;
}

/** One alert for one or more failures of one subject: up to five quoted, the rest counted. */
function combinedMessage(host: string, kind: string, messages: string[]): string {
  const [only] = messages;
  if (messages.length === 1 && only !== undefined) return only;
  const more = messages.length - SENSOR_FAILURES_SHOWN;
  return (
    `${messages.length} ${safeText(kind, 32)} sensors on ${host} reported failures. ` +
    messages.slice(0, SENSOR_FAILURES_SHOWN).join(" ") +
    (more > 0 ? ` And ${more} more.` : "")
  );
}
