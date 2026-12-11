/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { GatewayStatusReport, PipelineStatus } from "@f0/deception-shared";
import { eq } from "drizzle-orm";
import type { Db } from "../db/index.js";
import { pipelineState } from "../db/schema.js";
import { raiseSystemAlert } from "./health.js";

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
   * The `gateway_silent` alert for the current outage went out. Absent in state
   * stored before this field existed: read as `silent` (an announced outage is
   * not announced again).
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
      if (prev?.silent && this.alerted(prev)) raise("gateway_recovered", "low", "Gateway is reporting again.");

      const grew = prev && prev.report.startedAt === r.startedAt ? r.dropped - prev.report.dropped : r.dropped;
      let unreported = prev?.unreportedDropped ?? 0;
      if (grew > 0) {
        unreported += grew;
        const n = unreported;
        if (raise("gateway_dropped", "high", `Gateway dropped ${n} event(s) it could not forward.`)) unreported = 0;
      }
      this.store(tx, { report: r, receivedAt: now, silent: false, silentAlerted: false, unreportedDropped: unreported }, nowDate.toISOString());
    });
    if (raised) this.opts.onAlert?.();
  }

  /**
   * Called every worker tick. A suppressed `gateway_silent` (hourly limit, or no
   * channel to tell) is deferred, not dropped: it is retried on each check until
   * it is raised. The stored state is read first so a retry that changes nothing
   * opens no write transaction.
   */
  check(now: number): void {
    const seen = this.load();
    if (!seen || !this.quiet(seen, now)) return;
    if (seen.silent && this.alerted(seen)) return;
    let raised = false;
    this.db.transaction((tx) => {
      const prev = this.load(tx);
      if (!prev || !this.quiet(prev, now)) return;
      if (prev.silent && this.alerted(prev)) return;
      const nowDate = new Date(now);
      const secs = Math.floor((now - prev.receivedAt) / 1000);
      const id = raiseSystemAlert(
        tx,
        {
          code: "gateway_silent",
          subject: SUBJECT,
          severity: "high",
          message: `Gateway has not reported for ${secs} s. Tokens may be blind.`,
        },
        nowDate,
        this.opts.maxAgeHours,
      );
      raised = id !== null;
      // Write only on a change: the first mark, or the alert going out.
      if (!prev.silent || raised) {
        this.store(tx, { ...prev, silent: true, silentAlerted: raised }, nowDate.toISOString());
      }
    });
    if (raised) this.opts.onAlert?.();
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
