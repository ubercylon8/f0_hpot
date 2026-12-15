/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { GatewayStatusReport, PipelineStatus } from "@f0/deception-shared";
import { eq } from "drizzle-orm";
import type { Db } from "../db/index.js";
import { pipelineState } from "../db/schema.js";
import { raiseSystemAlert, systemAlertDue } from "./health.js";

/** A gateway that has not reported for this long is silent (spec §4.7). */
export const GATEWAY_SILENT_MS = 120_000;
const KEY = "gateway";
const SUBJECT = "gateway";

interface GatewayState {
  report: GatewayStatusReport;
  /** Epoch ms the last report arrived. */
  receivedAt: number;
  silent: boolean;
  /**
   * The operator's last word is "silent": a `gateway_silent` went out and no
   * `gateway_recovered` since. With `silent` false it means a recovery is
   * still owed. Absent in state stored before this field existed: read as
   * `silent` (an announced outage is not announced again).
   */
  silentAlerted?: boolean;
  /** Dropped events not yet named in a raised `gateway_dropped` alert. */
  unreportedDropped?: number;
}

/**
 * Watches the gateway's status reports (spec §4.7): raises a system alert when
 * they stop, resume, or show dropped events. The state lives in
 * `pipeline_state["gateway"]`, so it survives an API restart; each write and
 * the alert it raises commit together.
 *
 * Silence is measured from the later of the last report and this process's
 * start: while the API is down the gateway cannot report, so a restart gives
 * it the full 120 s before it is called silent.
 */
export class GatewayMonitor {
  private readonly now: () => number;
  /** Epoch ms this API process started watching. */
  private readonly startedAt: number;

  constructor(
    private readonly db: Db,
    private readonly opts: { maxAgeHours: number; now?: () => number; onAlert?: () => void },
  ) {
    this.now = opts.now ?? Date.now;
    this.startedAt = this.now();
  }

  /** Whether the gateway has been quiet for longer than `GATEWAY_SILENT_MS` at `now`. */
  private quiet(s: GatewayState, now: number): boolean {
    return now - Math.max(s.receivedAt, this.startedAt) > GATEWAY_SILENT_MS;
  }

  private alerted(s: GatewayState): boolean {
    return s.silentAlerted ?? s.silent;
  }

  private load(tx: Pick<Db, "select"> = this.db): GatewayState | null {
    const row = tx.select({ value: pipelineState.value }).from(pipelineState).where(eq(pipelineState.key, KEY)).get();
    const v = row?.value as GatewayState | null | undefined;
    return v && typeof v === "object" && v.report ? v : null;
  }

  private store(tx: Pick<Db, "insert">, state: GatewayState, nowIso: string): void {
    tx.insert(pipelineState)
      .values({ key: KEY, value: state, updatedAt: nowIso })
      .onConflictDoUpdate({ target: pipelineState.key, set: { value: state, updatedAt: nowIso } })
      .run();
  }

  report(r: GatewayStatusReport): void {
    const now = this.now();
    const nowDate = new Date(now);
    let raised = false;
    this.db.transaction((tx) => {
      const prev = this.load(tx);
      const raise = (code: "gateway_recovered" | "gateway_dropped", severity: "low" | "high", message: string) => {
        const id = raiseSystemAlert(tx, { code, subject: SUBJECT, severity, message }, nowDate, this.opts.maxAgeHours);
        if (id !== null) raised = true;
        return id !== null;
      };
      // A recovery is owed while the operator's last word is "silent"; held back, it stays owed.
      let told = prev ? this.alerted(prev) : false;
      if (told && raise("gateway_recovered", "low", "Gateway is reporting again.")) told = false;

      const grew = prev && prev.report.startedAt === r.startedAt ? r.dropped - prev.report.dropped : r.dropped;
      let unreported = (prev?.unreportedDropped ?? 0) + Math.max(grew, 0);
      // Retried on every report (and check) while any drop is unreported, not only on growth.
      if (unreported > 0 && raise("gateway_dropped", "high", `Gateway dropped ${unreported} event(s) it could not forward.`)) {
        unreported = 0;
      }
      this.store(tx, { report: r, receivedAt: now, silent: false, silentAlerted: told, unreportedDropped: unreported }, nowDate.toISOString());
    });
    if (raised) this.opts.onAlert?.();
  }

  /**
   * Called every 15 s (JOB_CADENCE_MS.gatewayMonitor, scheduler.ts), so
   * silence is announced at most that long after GATEWAY_SILENT_MS. Every
   * gateway alert is deferred, not dropped: a
   * `gateway_silent`, `gateway_recovered` or `gateway_dropped` held back by
   * the hourly limit, or by having no channel to tell, is retried on each
   * check until it is raised. The stored state is read first, so a check with
   * nothing owed, or nothing due yet, opens no transaction.
   */
  check(now: number): void {
    const seen = this.load();
    if (!seen || !this.owes(this.db, seen, now)) return;
    let raised = false;
    this.db.transaction((tx) => {
      const prev = this.load(tx);
      if (!prev || !this.owes(tx, prev, now)) return;
      const nowDate = new Date(now);
      const raise = (code: "gateway_silent" | "gateway_recovered" | "gateway_dropped", severity: "low" | "high", message: string) => {
        const id = raiseSystemAlert(tx, { code, subject: SUBJECT, severity, message }, nowDate, this.opts.maxAgeHours);
        if (id !== null) raised = true;
        return id !== null;
      };
      const next: GatewayState = { ...prev, silentAlerted: this.alerted(prev) };
      if (this.quiet(prev, now)) {
        // Already told "silent" (even if a recovery was owed): mark it, say nothing new.
        if (!next.silentAlerted) {
          const secs = Math.floor((now - prev.receivedAt) / 1000);
          next.silentAlerted = raise("gateway_silent", "high", `Gateway has not reported for ${secs} s. Tokens may be blind.`);
        }
        next.silent = true;
      } else if (!prev.silent && next.silentAlerted) {
        if (raise("gateway_recovered", "low", "Gateway is reporting again.")) next.silentAlerted = false;
      }
      const unreported = prev.unreportedDropped ?? 0;
      if (unreported > 0 && raise("gateway_dropped", "high", `Gateway dropped ${unreported} event(s) it could not forward.`)) {
        next.unreportedDropped = 0;
      }
      // Write only on a change: the first mark, or an alert going out.
      if (raised || next.silent !== prev.silent || next.silentAlerted !== this.alerted(prev)) {
        this.store(tx, next, nowDate.toISOString());
      }
    });
    if (raised) this.opts.onAlert?.();
  }

  /** Whether a check at `now` has something to mark or an alert that is due. */
  private owes(tx: Pick<Db, "select">, s: GatewayState, now: number): boolean {
    const told = this.alerted(s);
    if (this.quiet(s, now)) {
      if (!s.silent) return true; // the first mark
      if (!told && systemAlertDue(tx, "gateway_silent", SUBJECT, now)) return true;
    } else if (!s.silent && told && systemAlertDue(tx, "gateway_recovered", SUBJECT, now)) {
      return true;
    }
    return (s.unreportedDropped ?? 0) > 0 && systemAlertDue(tx, "gateway_dropped", SUBJECT, now);
  }

  status(): PipelineStatus["gateway"] {
    const s = this.load();
    if (!s) return { state: "unknown", lastSeenAt: null, queued: 0, dropped: 0 };
    return {
      state: s.silent ? "silent" : "ok",
      lastSeenAt: new Date(s.receivedAt).toISOString(),
      queued: s.report.queued,
      dropped: s.report.dropped,
    };
  }
}
