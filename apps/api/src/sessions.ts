/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHash, randomBytes } from "node:crypto";
import { eq } from "drizzle-orm";
import type { FastifyRequest } from "fastify";
import type { Db } from "./db/index.js";
import { sessions } from "./db/schema.js";
import { hashEquals } from "./secret-compare.js";

/**
 * Console sessions. POST /auth/login exchanges a key (or the admin token)
 * for a random session id carried in an HttpOnly cookie; only the id's
 * SHA-256 is stored. A session lasts 12 hours from sign-in, with no idle
 * timeout. It never out-ranks or outlives its key: principal.ts reads the
 * key's role and expiry on every request, and deleting a key deletes its
 * sessions (ON DELETE CASCADE). An admin-token session holds only while
 * F0_ADMIN_TOKEN still hashes to the value stored with it.
 *
 * Signing in confirms the key; POST /auth/step-up confirms it again
 * (confirmSession). A reveal from a session whose last confirmation is
 * older than STEP_UP_WINDOW_MS is refused until it does (route-access.ts).
 */

export const SESSION_COOKIE = "f0_session";
export const SESSION_TTL_MS = 43_200_000;

const MAX_COOKIE_HEADER = 4096;
const MAX_COOKIE_PAIRS = 32;
const MAX_USER_AGENT = 256;

const sha256Hex = (value: string): string => createHash("sha256").update(value, "utf8").digest("hex");

/** What a session opened with the environment admin token stores in place of a key id. */
export const adminTokenHash = (token: string): string => sha256Hex(token);

/**
 * The cookies in a Cookie header, parsed by hand: pairs split on `;` and
 * trimmed, the first `=` separates name and value, a pair with no `=` or
 * no name is skipped, the first of a repeated name wins. A header longer
 * than 4 096 characters yields nothing; at most 32 pairs are read.
 */
export function parseCookies(header: string | undefined): Record<string, string> {
  if (header === undefined || header.length > MAX_COOKIE_HEADER) return {};
  const entries: [string, string][] = [];
  const seen = new Set<string>();
  for (const part of header.split(";", MAX_COOKIE_PAIRS)) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const name = part.slice(0, eq).trim();
    if (name.length === 0 || seen.has(name)) continue;
    seen.add(name);
    entries.push([name, part.slice(eq + 1).trim()]);
  }
  // fromEntries defines own properties, so a name like __proto__ stays data.
  return Object.fromEntries(entries);
}

const COOKIE_ATTRIBUTES = "HttpOnly; SameSite=Strict; Path=/api";

/** The Set-Cookie value for a new session. `secure` when the request arrived over HTTPS. */
export function sessionCookie(value: string, secure: boolean): string {
  const cookie = `${SESSION_COOKIE}=${value}; ${COOKIE_ATTRIBUTES}; Max-Age=${SESSION_TTL_MS / 1000}`;
  return secure ? `${cookie}; Secure` : cookie;
}

/** The Set-Cookie value that removes the session cookie. */
export function clearedCookie(secure: boolean): string {
  const cookie = `${SESSION_COOKIE}=; ${COOKIE_ATTRIBUTES}; Max-Age=0`;
  return secure ? `${cookie}; Secure` : cookie;
}

export type SessionOwner = { keyId: string } | { adminTokenHash: string } | { userId: string };

export function sessionIdHash(value: string): string {
  return sha256Hex(value);
}

/** Store a new session and return the cookie value, which is not stored. */
export function openSession(
  db: Db,
  who: SessionOwner,
  meta: { ip: string; userAgent: string | undefined },
  now: number,
): { value: string; expiresAt: string } {
  const value = randomBytes(32).toString("base64url");
  const expiresAt = new Date(now + SESSION_TTL_MS).toISOString();
  const createdAt = new Date(now).toISOString();
  db.insert(sessions)
    .values({
      idHash: sessionIdHash(value),
      userId: "userId" in who ? who.userId : null,
      keyId: "keyId" in who ? who.keyId : null,
      adminTokenHash: "adminTokenHash" in who ? who.adminTokenHash : null,
      createdAt,
      // Signing in is a confirmation of the key.
      confirmedAt: createdAt,
      expiresAt,
      sourceIp: meta.ip,
      userAgent: meta.userAgent?.slice(0, MAX_USER_AGENT) ?? null,
    })
    .run();
  return { value, expiresAt };
}

/** The live session a cookie value names, or null when there is none or it has expired. */
export function findSession(
  db: Db,
  value: string,
  now: number,
) {
  return value ? findSessionByHash(db, sessionIdHash(value), now) : null;
}

export function findSessionByHash(db: Db, hash: string, now: number) {
  const row = db
    .select({
      idHash: sessions.idHash,
      keyId: sessions.keyId,
      userId: sessions.userId,
      adminTokenHash: sessions.adminTokenHash,
      expiresAt: sessions.expiresAt,
      confirmedAt: sessions.confirmedAt,
    })
    .from(sessions)
    .where(eq(sessions.idHash, hash))
    .get();
  if (!row || !hashEquals(row.idHash, hash)) return null;
  const expiresAt = Date.parse(row.expiresAt);
  if (!Number.isFinite(expiresAt) || now >= expiresAt) return null;
  return row;
}

/**
 * Record that the live session a cookie value names has just confirmed its
 * key (step-up). False when there is no such live session.
 */
export function confirmSession(db: Db, value: string, now: number): boolean {
  return value.length > 0 && confirmSessionByHash(db, sessionIdHash(value), now);
}

export function confirmSessionByHash(db: Db, idHash: string, now: number): boolean {
  if (!findSessionByHash(db, idHash, now)) return false;
  const result = db
    .update(sessions)
    .set({ confirmedAt: new Date(now).toISOString() })
    .where(eq(sessions.idHash, idHash))
    .run();
  return result.changes > 0;
}

/** Delete the session a cookie value names, if any. */
export function closeSession(db: Db, value: string): void {
  if (value.length === 0) return;
  db.delete(sessions).where(eq(sessions.idHash, sessionIdHash(value))).run();
}

/**
 * Whether a cookie-authenticated write can be shown to come from the
 * console's own origin: Sec-Fetch-Site is `same-origin`; or, when the
 * browser sent no Sec-Fetch-Site, Origin names the request's own host.
 * Any other Sec-Fetch-Site value, or neither header, is refused.
 */
export function crossSiteOk(request: FastifyRequest): boolean {
  const site = request.headers["sec-fetch-site"];
  if (site !== undefined) return site === "same-origin";
  const origin = request.headers.origin;
  if (typeof origin !== "string") return false;
  let host: string;
  try {
    host = new URL(origin).host;
  } catch {
    return false;
  }
  return host.length > 0 && host === request.host.toLowerCase();
}
