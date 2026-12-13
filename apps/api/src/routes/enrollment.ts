import { eq } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { enrollApprovalSchema } from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import { enrollmentTokens } from "../db/schema.js";
import {
  createEnrollmentToken,
  deleteEnrollmentToken,
  listEnrollmentTokens,
  setEnrollmentTokenApproval,
} from "../enrollment.js";

/**
 * Managed enrollment tokens (see enrollment.ts). Each route declares its
 * permission (route-access.ts). The raw token is returned exactly once at creation.
 */
export function registerEnrollmentRoutes(app: FastifyInstance, db: Db): void {
  app.post("/api/v1/enrollment-tokens", { config: { permission: "agents:write", audit: "enrollment_token.create" } }, async (request, reply) => {
    const parsed = z
      .object({
        label: z.string().min(1).max(128),
        expires_in_hours: z.number().int().min(1).max(8760).optional(),
        // Whether an agent it enrolls waits for approval; a new token holds them.
        approval: enrollApprovalSchema.default("required"),
      })
      .safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const created = createEnrollmentToken(
      db,
      parsed.data.label,
      parsed.data.expires_in_hours,
      parsed.data.approval,
    );
    app.log.warn(`enrollment token ${created.id} ("${created.label}") created`);
    request.audit.target = { type: "enrollment_token", id: created.id };
    request.audit.detail = { label: created.label, expiresAt: created.expiresAt, approval: created.approval };
    return reply.code(201).send(created);
  });

  app.get("/api/v1/enrollment-tokens", { config: { permission: "read" } }, async () => listEnrollmentTokens(db));

  // Switch whether the agents a token enrolls wait for approval (a token
  // migrated `auto` can be tightened without handing out a new one). The
  // agents it already enrolled keep their approval.
  app.patch("/api/v1/enrollment-tokens/:id", { config: { permission: "agents:write", audit: "enrollment_token.update" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    request.audit.target = { type: "enrollment_token", id };
    const parsed = z.object({ approval: enrollApprovalSchema }).strict().safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const approval = parsed.data.approval;
    const from = db.transaction((tx) => {
      const row = tx.select({ approval: enrollmentTokens.approval }).from(enrollmentTokens).where(eq(enrollmentTokens.id, id)).get();
      if (!row) return null;
      setEnrollmentTokenApproval(tx, id, approval);
      return row.approval;
    });
    if (from === null) return reply.notFound("enrollment token not found");
    app.log.warn(`enrollment token ${id} approval ${from} -> ${approval}`);
    request.audit.detail = { approval: { from, to: approval } };
    return reply.send({ ok: true, approval });
  });

  app.delete("/api/v1/enrollment-tokens/:id", { config: { permission: "agents:write", audit: "enrollment_token.delete" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!deleteEnrollmentToken(db, id)) return reply.notFound("enrollment token not found");
    app.log.warn(`enrollment token ${id} deleted`);
    return reply.send({ ok: true });
  });
}
