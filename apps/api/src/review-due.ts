/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, eq, isNull, lte, ne, or } from "drizzle-orm";
import { safeText } from "./alerts/agent-monitor.js";
import { raiseSystemAlert } from "./alerts/health.js";
import type { Db } from "./db/index.js";
import { tokens } from "./db/schema.js";

/** The review-due check runs at most once in this long. */
export const REVIEW_CHECK_INTERVAL_MS = 600_000;
/** The most `token_review_due` alerts one run raises; the rest wait for the next. */
export const REVIEW_ALERTS_PER_RUN = 100;
/** The longest owner text an alert quotes. */
const OWNER_MAX_CHARS = 120;

/**
 * Raises one `token_review_due` system alert per active token whose review
 * date has passed, once for each review date it is given. A token's
 * `review_alerted_for` records the date an alert went out for, so a new
 * review date that passes alerts again. An alert held back (no channel, or
 * the token's hourly limit) leaves the token unmarked, and a later run
 * raises it.
 *
 * A review date only alerts: the token's status, its alerts and everything
 * else about it stay as they are.
 */
export class ReviewDueJob {
  /** When this process last ran the check; null until its first call. */
  private lastRunAt: number | null = null;

  constructor(
    private readonly db: Db,
    private readonly opts: { maxAgeHours: number; now: () => number; onAlert: () => void },
  ) {}

  /**
   * Runs the check on the first call after a start, then once
   * REVIEW_CHECK_INTERVAL_MS has passed since the last run (a clock that
   * went back runs it at once). Returns the alerts raised.
   */
  runIfDue(now: number): number {
    const last = this.lastRunAt;
    if (last !== null && now >= last && now - last < REVIEW_CHECK_INTERVAL_MS) return 0;
    this.lastRunAt = now;
    return this.run(now);
  }

  private run(now: number): number {
    const nowDate = new Date(now);
    // Stored review dates are UTC ISO (reviewAtSchema): they compare as text.
    const nowIso = nowDate.toISOString();
    const raised = this.db.transaction((tx) => {
      const due = tx
        .select({ id: tokens.id, type: tokens.type, owner: tokens.owner, reviewAt: tokens.reviewAt })
        .from(tokens)
        .where(
          and(
            eq(tokens.status, "active"),
            lte(tokens.reviewAt, nowIso),
            or(isNull(tokens.reviewAlertedFor), ne(tokens.reviewAlertedFor, tokens.reviewAt)),
          ),
        )
        .orderBy(asc(tokens.reviewAt), asc(tokens.id))
        .limit(REVIEW_ALERTS_PER_RUN)
        .all();
      let n = 0;
      for (const t of due) {
        if (t.reviewAt === null) continue;
        const owner = t.owner === null ? "" : safeText(t.owner, OWNER_MAX_CHARS);
        const id = raiseSystemAlert(
          tx,
          {
            code: "token_review_due",
            subject: t.id,
            severity: "low",
            message:
              `Token ${t.id} (${t.type}${owner ? `, owner ${owner}` : ""}) reached its review date ${t.reviewAt}. ` +
              "It is still active and still alerts: check that it is still where it was planted, then set a new review date.",
          },
          nowDate,
          this.opts.maxAgeHours,
        );
        // Held back: unmarked, so the next run tries again.
        if (id === null) continue;
        tx.update(tokens).set({ reviewAlertedFor: t.reviewAt }).where(eq(tokens.id, t.id)).run();
        n++;
      }
      return n;
    });
    if (raised > 0) this.opts.onAlert();
    return raised;
  }
}
