import { eq } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import type { Db } from "../db/index.js";
import { apiKeys } from "../db/schema.js";
import { newId } from "../ids.js";
import { hashApiKey, isOpenMode, newApiKey, type AuthContext } from "../auth.js";
import { principalForBearer } from "../principal.js";

/**
 * Console auth self-service.
 *
 * POST /auth/login is a probe the console uses to validate a presented key
 * before storing it (its only side effect is a key's last_used_at). It is
 * scope `open` and checks the key itself. Key management needs
 * `keys:manage` — the first key can be created in open mode, after which a
 * key holding it or the admin token is required.
 */
export function registerAuthRoutes(
  app: FastifyInstance,
  db: Db,
  ctx: AuthContext,
  now: () => number = Date.now,
): void {
  app.post(
    "/api/v1/auth/login",
    { config: { scope: "open", rateLimit: { max: 10, timeWindow: "1 minute" } } },
    async (request, reply) => {
      const parsed = z
        .object({ key: z.string().min(1).max(256) })
        .safeParse(request.body);
      if (!parsed.success) return reply.unauthorized("invalid key");
      // Only a console credential signs in: the gateway secret, an agent
      // key or an enrollment token is not one.
      const principal = principalForBearer(db, ctx, parsed.data.key, undefined, now());
      if (principal?.kind === "key" || principal?.kind === "env_admin") {
        return reply.code(204).send();
      }
      if (isOpenMode(db, ctx)) return reply.code(204).send();
      return reply.unauthorized("invalid key");
    },
  );

  app.post("/api/v1/auth/keys", { config: { permission: "keys:manage", audit: "key.create" } }, async (request, reply) => {
    const parsed = z
      .object({ label: z.string().min(1).max(128) })
      .safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const id = newId("key");
    const key = newApiKey();
    db.insert(apiKeys)
      .values({
        id,
        keyHash: hashApiKey(key),
        label: parsed.data.label,
        createdAt: new Date().toISOString(),
      })
      .run();
    // The raw key is returned exactly once; only its hash is stored.
    return reply.code(201).send({ id, key, label: parsed.data.label });
  });

  app.get("/api/v1/auth/keys", { config: { permission: "read" } }, async () => {
    return db
      .select({
        id: apiKeys.id,
        label: apiKeys.label,
        createdAt: apiKeys.createdAt,
        lastUsedAt: apiKeys.lastUsedAt,
      })
      .from(apiKeys)
      .all();
  });

  app.delete("/api/v1/auth/keys/:id", { config: { permission: "keys:manage", audit: "key.revoke" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const result = db.delete(apiKeys).where(eq(apiKeys.id, id)).run();
    if (result.changes === 0) return reply.notFound("key not found");
    return reply.send({ ok: true });
  });
}
