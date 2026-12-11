/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { SensorState } from "@f0/deception-shared";
import { and, eq, exists, gte, inArray, isNull, lt, or, sql } from "drizzle-orm";
import type { Db } from "../db/index.js";
import { agents, agentSensors, pipelineState } from "../db/schema.js";
import { raiseSystemAlert, SYSTEM_ALERT_INTERVAL_MS, systemAlertDue, type SystemAlert } from "./health.js";
import type { DbOrTx } from "./outbox.js";

/** An agent with an enabled sensor that has not sent a heartbeat for this long is silent. */
export const AGENT_SILENT_MS = 300_000;
/** The most of a sensor's error text an alert message quotes. */
export const SENSOR_ERROR_MAX_CHARS = 200;
/** The most of a refused enrollment's hostname (sender-supplied) its subject carries. */
export const ENROLL_SUBJECT_MAX_CHARS = 64;
/** The longest hostname enrollment accepts; older stored names are cut to it too. */
const HOSTNAME_MAX_CHARS = 255;
/** How long a refusal alert that was held back waits before the database is asked again. */
const REFUSAL_RETRY_MS = 60_000;
/** Refusal subjects the in-memory gate remembers; the oldest is forgotten first. */
const REFUSAL_GATE_MAX_KEYS = 1_000;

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

/** Control, format and line or paragraph separator characters. */
const UNSAFE_CHARS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

/**
 * Text from an agent or an enrollment, made safe to put in a message or a
 * subject: each control, format or line-breaking character becomes a space
 * (an injected line break cannot forge a second line in an email or a
 * syslog record), and the result is cut to `max` characters.
 */
export function safeText(value: string, max: number): string {
  const chars = Array.from(value.replace(UNSAFE_CHARS, " ").trim());
  return chars.length > max ? chars.slice(0, max).join("") : chars.join("");
}

function hostSubject(hostname: string): string {
  return safeText(hostname, HOSTNAME_MAX_CHARS);
}

interface SilentMark {
  /** The agent's `last_seen_at` when it was announced silent. */
  lastSeenAt: string | null;
}

function readMark(value: unknown): SilentMark {
  const v = value as { lastSeenAt?: unknown } | null;
  return { lastSeenAt: typeof v?.lastSeenAt === "string" ? v.lastSeenAt : null };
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
 * tick, a sensor failure on the agent's next heartbeat). Refusals are raised
 * on the refusal itself; an in-memory gate keeps a flood of them from
 * reaching the database once per refusal.
 *
 * Silence is measured from the later of the agent's last heartbeat and this
 * process's start: while the API is down no agent can reach it, so a restart
 * gives every agent the full five minutes.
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
   * Called every worker tick. Reads, in this order: the silent marks and
   * held-back sensor alerts (two ranges of `pipeline_state`'s primary key,
   * usually empty), the agents with an enabled sensor whose last heartbeat
   * is more than `AGENT_SILENT_MS` old (none at all in the first five
   * minutes after a start), and the marked agents by id. A check with
   * nothing to raise or delete opens no transaction.
   */
  check(now: number): void {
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
      (a) => !markOf.has(a.id) && systemAlertDue(this.db, "agent_silent", hostSubject(a.hostname), now),
    );
    const toRecover = marked.filter((a) => {
      const mark = markOf.get(a.id);
      return (
        mark !== undefined &&
        heardSince(a.lastSeenAt, mark) &&
        systemAlertDue(this.db, "agent_recovered", hostSubject(a.hostname), now)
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
        const host = hostSubject(a.hostname);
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
        if (id === null) continue; // tried again on the next tick
        raised = true;
        const mark: SilentMark = { lastSeenAt: a.lastSeenAt };
        tx.insert(pipelineState)
          .values({ key: agentSilentKey(a.id), value: mark, updatedAt: nowIso })
          .onConflictDoUpdate({ target: pipelineState.key, set: { value: mark, updatedAt: nowIso } })
          .run();
      }
      for (const a of toRecover) {
        const host = hostSubject(a.hostname);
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
   * Stores what a heartbeat says about the agent's sensors and raises
   * `sensor_failed` for a failed sensor or a rise in its panic count. An id
   * that is not one of this agent's sensors changes nothing; when an id
   * repeats, its first entry is used. `state_at` is this server's clock.
   *
   * Pass the heartbeat's transaction as `tx` so the heartbeat is one write
   * transaction; without it the call opens its own.
   */
  recordSensorStates(agentId: string, hostname: string, states: SensorState[], now: number, tx?: DbOrTx): void {
    if (states.length === 0) return;
    const store = (t: DbOrTx) => this.storeSensorStates(t, agentId, hostname, states, now);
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
  ): boolean {
    const nowDate = new Date(now);
    const nowIso = nowDate.toISOString();
    const host = hostSubject(hostname);
    const owed = new Map(
      tx
        .select({ key: pipelineState.key, value: pipelineState.value })
        .from(pipelineState)
        .where(keysFrom(owedPrefix(agentId)))
        .all()
        .map((r) => [r.key, r.value]),
    );
    const seen = new Set<string>();
    let raised = false;
    for (const s of states) {
      if (seen.has(s.id)) continue;
      seen.add(s.id);
      const mine = and(eq(agentSensors.id, s.id), eq(agentSensors.agentId, agentId));
      const row = tx
        .select({ kind: agentSensors.kind, panics: agentSensors.panics })
        .from(agentSensors)
        .where(mine)
        .get();
      if (!row) continue;
      tx.update(agentSensors)
        .set({ state: s.state, stateError: s.error ?? null, stateAt: nowIso, panics: s.panics })
        .where(mine)
        .run();

      const key = `${owedPrefix(agentId)}${s.id}`;
      const held = owed.get(key);
      const fresh = sensorMessage(host, row.kind, s, row.panics);
      const message = fresh ?? heldMessage(held);
      if (message === null) continue;
      const id = raiseSystemAlert(
        tx,
        { code: "sensor_failed", subject: `${host}/${safeText(row.kind, 32)}`, severity: "high", message },
        nowDate,
        this.opts.maxAgeHours,
      );
      if (id !== null) {
        raised = true;
        if (held !== undefined) tx.delete(pipelineState).where(eq(pipelineState.key, key)).run();
      } else if (fresh !== null) {
        // Held back (the hourly limit, or no channel): kept for a later heartbeat.
        const value = { message: fresh };
        tx.insert(pipelineState)
          .values({ key, value, updatedAt: nowIso })
          .onConflictDoUpdate({ target: pipelineState.key, set: { value, updatedAt: nowIso } })
          .run();
      }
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
    const host = hostSubject(agent.hostname);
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
    const subject = safeText(hostname, ENROLL_SUBJECT_MAX_CHARS);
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
   * Raises a refusal alert unless the gate says it cannot be due yet. A
   * deferral by `raiseSystemAlert` writes nothing, but it still costs a read
   * and, in a transaction, a BEGIN and COMMIT; the gate keeps a flood of
   * refusals (an agent may send 600 reports a minute) to one attempt per
   * subject an hour once raised, or one a minute while held back.
   */
  private raiseRefusal(a: SystemAlert, now: number): void {
    const gateKey = `${a.code}\n${a.subject}`;
    const until = this.refusalGate.get(gateKey);
    if (until !== undefined && now < until) return;
    const id = systemAlertDue(this.db, a.code, a.subject, now)
      ? this.db.transaction((tx) => raiseSystemAlert(tx, a, new Date(now), this.opts.maxAgeHours))
      : null;
    this.refusalGate.delete(gateKey);
    if (this.refusalGate.size >= REFUSAL_GATE_MAX_KEYS) {
      const oldest = this.refusalGate.keys().next();
      if (!oldest.done) this.refusalGate.delete(oldest.value);
    }
    this.refusalGate.set(gateKey, now + (id !== null ? SYSTEM_ALERT_INTERVAL_MS : REFUSAL_RETRY_MS));
    if (id !== null) this.opts.onAlert?.();
  }
}

/** The `sensor_failed` message a report calls for, or null when it calls for none. */
function sensorMessage(host: string, kind: string, s: SensorState, storedPanics: number): string | null {
  const rise = s.panics > storedPanics;
  if (s.state !== "failed" && !rise) return null;
  const sensor = `Sensor ${safeText(kind, 32)} on ${host}`;
  const head =
    s.state === "failed"
      ? `${sensor} failed${s.error ? `: ${safeText(s.error, SENSOR_ERROR_MAX_CHARS)}` : ""}.`
      : `${sensor} panicked.`;
  return rise ? `${head} ${s.panics} panic(s) since the agent started, ${storedPanics} at the previous report.` : head;
}

function heldMessage(value: unknown): string | null {
  const v = value as { message?: unknown } | undefined;
  return typeof v?.message === "string" ? v.message : null;
}
