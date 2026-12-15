/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import { userIdParamsSchema } from "@f0/deception-shared";
import { createDb, migrate } from "../db/index.js";
import { confirmSessionByHash, findSession, openSession, sessionIdHash, SESSION_TTL_MS } from "../sessions.js";
import { endUserSessions, findUser, findUserByIdentity, listUsers, recordSignIn, setDisabled, userLabel } from "./store.js";

const identity = { issuer: "https://example.com", subject: "1", email: null, name: null, role: "viewer" } as const;
function setup() {
  const db = createDb(":memory:");
  migrate(db);
  const user = recordSignIn(db, identity, 0);
  const open = () => openSession(db, { userId: user.id }, { ip: "127.0.0.1", userAgent: undefined }, 0).value;
  return { db, user, open };
}

describe("people", () => {
  it("keys only by issuer and subject and preserves disabled state", () => {
    const { db, user } = setup();
    userIdParamsSchema.parse(user);
    expect(findUserByIdentity(db, identity.issuer, identity.subject)).toEqual(user);
    expect(recordSignIn(db, { ...identity, issuer: "https://other.example.com" }, 0).id).not.toBe(user.id);
    expect(setDisabled(db, "missing", true, 1)).toBe(false);
    expect(setDisabled(db, user.id, true, 1)).toBe(true);
    const name = "x".repeat(257);
    const changed = recordSignIn(db, { ...identity, name, email: "e", role: "admin" }, 2);
    expect(changed).toEqual({ ...user, name, email: "e", role: "admin",
      disabledAt: new Date(1).toISOString(), lastSignInAt: new Date(2).toISOString() });
    expect(userLabel(changed)).toBe(name);
    expect(userLabel({ ...changed, name: null })).toBe("e");
    expect(userLabel(user)).toBe(user.id);
    setDisabled(db, user.id, false, 3);
    expect(findUser(db, user.id)).toEqual({ ...changed, disabledAt: null });
    db.run("UPDATE users SET role='invalid'");
    expect(findUser(db, user.id)).toBeNull();
  });

  it("returns at most 500 people in descending sign-in order with stable ties", () => {
    const { db, user } = setup();
    db.run("UPDATE users SET last_sign_in_at=NULL");
    for (let i = 2; i <= 501; i++) recordSignIn(db, { ...identity, subject: String(i) }, Math.floor(i / 2));
    const rows = listUsers(db);
    expect(rows).toHaveLength(500);
    expect(rows.some(row => row.id === user.id)).toBe(false);
    expect(rows[0]?.lastSignInAt).toBe(new Date(250).toISOString());
    expect(rows.map(row => row.id)).toEqual([...rows].sort((a, b) =>
      b.lastSignInAt!.localeCompare(a.lastSignInAt!) || a.id.localeCompare(b.id)).map(row => row.id));
  });

  it("confirms only live sessions and deletes them on disable, explicit end or deletion", () => {
    const { db, user, open } = setup();
    const value = open();
    const idHash = sessionIdHash(value);
    expect(confirmSessionByHash(db, idHash, 1)).toBe(true);
    expect(findSession(db, value, 1)).toMatchObject({ userId: user.id, idHash, confirmedAt: new Date(1).toISOString() });
    expect(confirmSessionByHash(db, idHash, SESSION_TTL_MS)).toBe(false);
    open();
    expect(endUserSessions(db, user.id)).toBe(2);
    expect(confirmSessionByHash(db, idHash, 1)).toBe(false);
    const live = open();
    setDisabled(db, user.id, true, 2);
    setDisabled(db, user.id, false, 3);
    expect(findSession(db, live, 4)).toBeNull();
    const last = open();
    expect(() => db.run("UPDATE sessions SET admin_token_hash='hash'")).toThrow(expect.objectContaining({
        cause: expect.objectContaining({ message: expect.stringContaining("sessions_one_owner") }),
      }));
    db.run("DELETE FROM users");
    expect(findSession(db, last, 4)).toBeNull();
  });
});
