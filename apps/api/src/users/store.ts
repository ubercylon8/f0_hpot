/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, desc, eq } from "drizzle-orm";
import { roleSchema, type Role } from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import { sessions, users } from "../db/schema.js";
import { newId } from "../ids.js";

export interface UserRow extends Omit<typeof users.$inferSelect, "role"> {
  role: Role;
}

function checked(row: typeof users.$inferSelect | undefined): UserRow | null {
  if (!row) return null;
  const role = roleSchema.safeParse(row.role);
  return role.success ? { ...row, role: role.data } : null;
}

export function findUser(db: Db, id: string): UserRow | null {
  return checked(db.select().from(users).where(eq(users.id, id)).get());
}

export function findUserByIdentity(db: Db, issuer: string, subject: string): UserRow | null {
  return identityStatus(db, issuer, subject)?.user ?? null;
}

/** An unreadable role must not hide a disable or prevent revocation. */
export function identityStatus(db: Db, issuer: string, subject: string) {
  const row = db.select().from(users).where(and(eq(users.issuer, issuer), eq(users.subject, subject))).get();
  return row ? { id: row.id, disabled: row.disabledAt !== null, user: checked(row) } : null;
}

export function recordSignIn(
  db: Db,
  who: { issuer: string; subject: string; email: string | null; name: string | null; role: Role },
  now: number,
): UserRow {
  const at = new Date(now).toISOString();
  const row = db.insert(users).values({ ...who, id: newId("usr"), createdAt: at, lastSignInAt: at })
    .onConflictDoUpdate({
      target: [users.issuer, users.subject],
      set: { email: who.email, name: who.name, role: who.role, lastSignInAt: at },
    }).returning().get();
  return { ...row, role: who.role };
}

export function listUsers(db: Db): UserRow[] {
  return db.select().from(users).orderBy(desc(users.lastSignInAt), users.id).limit(500).all()
    .map(checked).filter(row => row !== null);
}

export function setDisabled(db: Db, id: string, disabled: boolean, now: number): boolean {
  return db.transaction(tx => {
    const result = tx.update(users).set({ disabledAt: disabled ? new Date(now).toISOString() : null })
      .where(eq(users.id, id)).run();
    if (disabled) endUserSessions(tx, id);
    return result.changes > 0;
  });
}

export function endUserSessions(db: Db, id: string): number {
  return db.delete(sessions).where(eq(sessions.userId, id)).run().changes;
}

export function userLabel(u: { id: string; name: string | null; email: string | null }): string {
  return u.name ?? u.email ?? u.id;
}
