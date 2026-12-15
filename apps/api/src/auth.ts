import { StartupError } from "./startup-error.js";
import { loadConsoleSettings, type ConsoleSettings } from "./oidc/config.js";
export { StartupError };
import { hash, randomBytes } from "node:crypto";
import { eq } from "drizzle-orm";
import type { Db } from "./db/index.js";
import { agents, apiKeys } from "./db/schema.js";
import { hashEquals } from "./secret-compare.js";

/**
 * Credential material and the start-up rule.
 *
 * Who a request is lives in principal.ts (resolvePrincipal); what each route
 * requires lives on the route itself and is enforced by route-access.ts.
 * This file holds the pieces both share: key hashing, the agent-key check,
 * the environment credentials (AuthContext) and the open-mode rule.
 *
 * Open mode — the console served without authentication — is never a
 * default. It needs F0_OPEN_MODE=1 and holds only while there is no admin
 * token, no internal secret and no row in api_keys; creating the first key
 * closes it without a restart, and the last key cannot be revoked through
 * the API while that would open it again. An API with no credentials at all and no
 * F0_OPEN_MODE=1 refuses to start (assertStartable).
 */

/**
 * Indexed lookup for a generated 240-bit bearer, never a user password.
 * Keep the one-shot SHA-256 digest byte-compatible with existing key rows.
 */
export function hashApiKey(key: string): string {
  return hash("sha256", key, "hex");
}

export function newApiKey(): string {
  return `f0k_${randomBytes(30).toString("base64url")}`;
}

export function hashAgentKey(key: string): string {
  return hash("sha256", key, "hex");
}

/** Constant-time compare of a presented agent key against its stored hash. */
export function verifyAgentKey(presented: string, storedHash: string): boolean {
  return hashEquals(hashAgentKey(presented), storedHash);
}

/** The agent `agentId` if `key` is its key, else null. */
export function findAgentByKey(
  db: Db,
  agentId: string,
  key: string,
): { id: string; hostname: string } | null {
  const agent = db
    .select({ id: agents.id, hostname: agents.hostname, agentKeyHash: agents.agentKeyHash })
    .from(agents)
    .where(eq(agents.id, agentId))
    .get();
  if (!agent || !verifyAgentKey(key, agent.agentKeyHash)) return null;
  return { id: agent.id, hostname: agent.hostname };
}

export interface AuthContext {
  console: ConsoleSettings;
  adminToken?: string;
  internalSecret?: string;
  /** F0_OPEN_MODE === "1": the operator consents to an unauthenticated console. */
  openModeAllowed: boolean;
}

export function buildAuthContext(): AuthContext {
  return {
    console: loadConsoleSettings(process.env),
    adminToken: process.env.F0_ADMIN_TOKEN || undefined,
    internalSecret: process.env.F0_INTERNAL_SECRET || undefined,
    openModeAllowed: process.env.F0_OPEN_MODE === "1",
  };
}

function hasAnyKey(db: Db): boolean {
  return db.select({ id: apiKeys.id }).from(apiKeys).limit(1).all().length > 0;
}

/**
 * Evaluated per request: open only with F0_OPEN_MODE=1 and while no
 * credential of any kind exists. Once a key exists the key routes keep it
 * so: they refuse to revoke the last key while the flag is set and no
 * token or secret is (routes/auth.ts).
 */
export function isOpenMode(db: Db, ctx: AuthContext): boolean {
  if (!ctx.openModeAllowed) return false;
  if (ctx.adminToken || ctx.internalSecret) return false;
  return !hasAnyKey(db);
}

/** Throws StartupError when the API would serve with no credentials and no consent to that. */
export function assertStartable(db: Db, ctx: AuthContext): void {
  if (ctx.adminToken || ctx.internalSecret || ctx.openModeAllowed) return;
  if (hasAnyKey(db)) return;
  throw new StartupError(
    "No credentials are configured. Set F0_ADMIN_TOKEN (and F0_INTERNAL_SECRET), " +
      "or set F0_OPEN_MODE=1 to serve the console without authentication.",
  );
}
