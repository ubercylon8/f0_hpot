/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/** How often each of the API's background jobs runs (server.ts registers them). */
export const JOB_CADENCE_MS = {
  /** Agents silent, recovered, waiting for approval (alerts/agent-monitor.ts). */
  agentMonitor: 15_000,
  /** Gateway silent, recovered, dropped events (alerts/gateway-monitor.ts). */
  gatewayMonitor: 15_000,
  /** Channel failing or recovered and expired alerts held back before (alerts/health.ts). */
  channelHealth: 15_000,
  /** Incidents whose group join failed at ingest (triage/groups.ts); also at once after a failed join. */
  groupRepair: 5_000,
} as const;

/** Where a job's failure is reported. */
export interface SchedulerLog {
  error(obj: object, message: string): void;
}

interface Job {
  name: string;
  /** The epoch ms the job is next due at, asked at each run; Infinity: not due. */
  dueAt: (now: number) => number;
  fn: (now: number) => void;
  /** Run at the next `run`, whatever `dueAt` says. */
  requested: boolean;
}

/**
 * The API's background jobs, each on its own cadence. It has no timer: the
 * alert worker's loop calls `run` on each of its ticks (every 200 ms while
 * it delivers, every 2 s idle, and at once when nudged) with the worker's
 * clock, and `run` starts the jobs that are due then, in the order they were
 * registered. A job due at T therefore runs on the first tick at or after T.
 * A job that throws is logged and does not keep the others from running;
 * an `every` job that throws waits for its next turn like one that did not.
 */
export class Scheduler {
  private readonly jobs: Job[] = [];

  constructor(private readonly log: SchedulerLog) {}

  /**
   * Runs `fn` on the first `run` (the first tick after a start), then once
   * `ms` has passed since it last started. A clock that went back runs it at once.
   */
  every(name: string, ms: number, fn: (now: number) => void): void {
    let ranAt: number | null = null;
    this.add({
      name,
      dueAt: (now) => (ranAt === null || now < ranAt ? now : ranAt + ms),
      fn: (now) => {
        ranAt = now;
        fn(now);
      },
      requested: false,
    });
  }

  /**
   * Runs `fn` whenever `nextDueAt(now)` is at or before `now`; Infinity
   * means never until it says otherwise. `nextDueAt` is asked on every
   * tick, so it must be cheap (an in-memory value).
   */
  whenDue(name: string, nextDueAt: (now: number) => number, fn: (now: number) => void): void {
    this.add({ name, dueAt: nextDueAt, fn, requested: false });
  }

  /** Runs the job named `name` at the next `run`, due or not. */
  request(name: string): void {
    const job = this.jobs.find((j) => j.name === name);
    if (job === undefined) throw new Error(`no background job named ${name}`);
    job.requested = true;
  }

  /** Runs every job due at `now`. Returns the names of those it ran. */
  run(now: number): string[] {
    const ran: string[] = [];
    for (const job of this.jobs) {
      let due: boolean;
      try {
        due = job.requested || job.dueAt(now) <= now;
      } catch (err) {
        this.log.error({ err }, `${job.name}: could not tell whether it is due`);
        continue;
      }
      if (!due) continue;
      job.requested = false;
      ran.push(job.name);
      try {
        job.fn(now);
      } catch (err) {
        this.log.error({ err }, `${job.name} failed`);
      }
    }
    return ran;
  }

  private add(job: Job): void {
    if (this.jobs.some((j) => j.name === job.name)) throw new Error(`a background job named ${job.name} exists`);
    this.jobs.push(job);
  }
}
