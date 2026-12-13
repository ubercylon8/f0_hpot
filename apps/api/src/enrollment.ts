import { randomBytes } from "node:crypto";
import { eq, sql } from "drizzle-orm";
import { enrollApprovalSchema, type EnrollApproval } from "@f0/deception-shared";
import type { DbOrTx } from "./alerts/outbox.js";
import type { Db } from "./db/index.js";
import { enrollmentTokens } from "./db/schema.js";
import { hashAgentKey } from "./auth.js";
import { newId } from "./ids.js";
import { secretEquals } from "./secret-compare.js";

/**
 * Managed, per-installation enrollment tokens (f0et_…). An alternative
 * to the single static F0_ENROLLMENT_TOKEN: labeled, revocable, tracked
 * (uses + last used), optionally expiring. The raw value is shown once
 * at creation; only the sha256 hash is stored.
 */

export function newEnrollmentToken(): string {
  return `f0et_${randomBytes(30).toString("base64url")}`;
}

/** The message the API refuses to start with when F0_ENROLL_APPROVAL is neither value. */
export const ENROLL_APPROVAL_INVALID = "F0_ENROLL_APPROVAL must be required or auto";

/**
 * Whether an agent the bootstrap token (F0_ENROLLMENT_TOKEN) enrolls waits
 * for approval: F0_ENROLL_APPROVAL, unset or empty → `auto` (as before
 * approval existed). Any other value throws; the API checks it at start.
 */
export function enrollApprovalFromEnv(value: string | undefined): EnrollApproval {
  if (value === undefined || value === "") return "auto";
  const parsed = enrollApprovalSchema.safeParse(value);
  if (!parsed.success) throw new Error(ENROLL_APPROVAL_INVALID);
  return parsed.data;
}

export function createEnrollmentToken(
  db: Db,
  label: string,
  expiresInHours: number | undefined,
  approval: EnrollApproval,
): { id: string; label: string; token: string; expiresAt: string | null; approval: EnrollApproval } {
  const token = newEnrollmentToken();
  const id = newId("etok");
  const expiresAt = expiresInHours
    ? new Date(Date.now() + expiresInHours * 3600e3).toISOString()
    : null;
  db.insert(enrollmentTokens)
    .values({
      id,
      label,
      tokenHash: hashAgentKey(token),
      expiresAt,
      createdAt: new Date().toISOString(),
      approval,
    })
    .run();
  return { id, label, token, expiresAt, approval };
}

/** Sets a managed token's approval; false when no token has that id. */
export function setEnrollmentTokenApproval(db: DbOrTx, id: string, approval: EnrollApproval): boolean {
  return db.update(enrollmentTokens).set({ approval }).where(eq(enrollmentTokens.id, id)).run().changes > 0;
}

export function listEnrollmentTokens(db: Db) {
  return db
    .select({
      id: enrollmentTokens.id,
      label: enrollmentTokens.label,
      expiresAt: enrollmentTokens.expiresAt,
      lastUsedAt: enrollmentTokens.lastUsedAt,
      uses: enrollmentTokens.uses,
      createdAt: enrollmentTokens.createdAt,
      approval: enrollmentTokens.approval,
    })
    .from(enrollmentTokens)
    .all();
}

export function deleteEnrollmentToken(db: Db, id: string): boolean {
  return db.delete(enrollmentTokens).where(eq(enrollmentTokens.id, id)).run()
    .changes > 0;
}

/** The label the bootstrap token (id `bootstrap`) goes by. */
export const BOOTSTRAP_TOKEN_LABEL = "bootstrap enrollment token";

/**
 * Non-consuming enrollment-credential check: the bootstrap
 * F0_ENROLLMENT_TOKEN (id "bootstrap") or a live managed f0et_ token, with
 * whether an agent it enrolls waits for approval (the bootstrap token's from
 * F0_ENROLL_APPROVAL, checked at start).
 * Downloading a binary isn't enrolling, so `uses` stays untouched —
 * recordEnrollmentUse records those at /agent/enroll.
 */
export function findEnrollmentCredential(
  db: Db,
  presented: string,
  now: number,
): { id: string; label: string; approval: EnrollApproval } | null {
  const bootstrap = process.env.F0_ENROLLMENT_TOKEN;
  if (bootstrap && secretEquals(presented, bootstrap)) {
    return { id: "bootstrap", label: BOOTSTRAP_TOKEN_LABEL, approval: enrollApprovalFromEnv(process.env.F0_ENROLL_APPROVAL) };
  }
  const row = db
    .select({
      id: enrollmentTokens.id,
      label: enrollmentTokens.label,
      expiresAt: enrollmentTokens.expiresAt,
      approval: enrollmentTokens.approval,
    })
    .from(enrollmentTokens)
    .where(eq(enrollmentTokens.tokenHash, hashAgentKey(presented)))
    .get();
  if (!row) return null;
  if (row.expiresAt && row.expiresAt < new Date(now).toISOString()) return null;
  return { id: row.id, label: row.label, approval: row.approval };
}

/**
 * Record a successful enrollment with managed token `id` (uses + 1,
 * last_used_at). Called in the enrollment's own transaction, so a refused
 * enrollment uses up nothing; the bootstrap token has no row.
 */
export function recordEnrollmentUse(db: DbOrTx, id: string, now: number): void {
  if (id === "bootstrap") return;
  db.update(enrollmentTokens)
    .set({ uses: sql`${enrollmentTokens.uses} + 1`, lastUsedAt: new Date(now).toISOString() })
    .where(eq(enrollmentTokens.id, id))
    .run();
}
