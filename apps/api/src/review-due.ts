/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, count, eq, isNull, lte, ne, or } from "drizzle-orm";
import { raiseSystemAlert } from "./alerts/health.js";
import type { Db } from "./db/index.js";
import { tokens } from "./db/schema.js";

/** The review-due check runs at most once in this long. */
export const REVIEW_CHECK_INTERVAL_MS = 600_000;
/** The most `token_review_due` alerts one run raises; the rest wait for the next. */
export const REVIEW_ALERTS_PER_RUN = 100;

/** The note a capped run's last alert ends with. */
function moreDue(n: number): string {
  return n === 1
    ? "1 more token is past its review date; it follows in a later check."
    : `${n} more tokens are past their review date; they follow in later checks.`;
}

/**
 * Raises one `token_review_due` system alert per active token whose review
 * date has passed, once for each review date it is given. A token's
 * `review_alerted_for` records the date an alert went out for, so a new
 * review date that passes alerts again. An alert held back (no channel, or
 * the token's hourly limit) leaves the token unmarked, and a later run
 * raises it. A run that reaches its cap says, in its last alert, how many
 * more tokens are due (a count, no ids).
 *
 * A review date only alerts: the token's status, its alerts and everything
 * else about it stay as they are. The alert names the token by id and type
 * only: its owner and placement never reach an alert payload.
 */
export class ReviewDueJob {
  /** When this process last ran the check; null until its first call. */
  private lastRunAt: number | null = null;

  constructor(
    private readonly db: Db,
    private readonly opts: { maxAgeHours: number; onAlert: () => void },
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
      const unalerted = and(
        eq(tokens.status, "active"),
        lte(tokens.reviewAt, nowIso),
        or(isNull(tokens.reviewAlertedFor), ne(tokens.reviewAlertedFor, tokens.reviewAt)),
      );
      const due = tx
        .select({ id: tokens.id, type: tokens.type, reviewAt: tokens.reviewAt })
        .from(tokens)
        .where(unalerted)
        .orderBy(asc(tokens.reviewAt), asc(tokens.id))
        .limit(REVIEW_ALERTS_PER_RUN)
        .all();
      // Counted only when the cap is reached: the due tokens this run leaves.
      const more =
        due.length < REVIEW_ALERTS_PER_RUN
          ? 0
          : (tx.select({ n: count() }).from(tokens).where(unalerted).get()?.n ?? 0) - due.length;
      let n = 0;
      for (const [i, t] of due.entries()) {
        if (t.reviewAt === null) continue;
        const last = i === due.length - 1;
        const id = raiseSystemAlert(
          tx,
          {
            code: "token_review_due",
            subject: t.id,
            severity: "low",
            message:
              `Token ${t.id} (${t.type}) reached its review date ${t.reviewAt}. ` +
              "It is still active and still alerts: check that it is still where it was planted, then set a new review date." +
              (last && more > 0 ? ` ${moreDue(more)}` : ""),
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
