import { existsSync } from "node:fs";
import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import type { Db } from "../db/index.js";
import { isStorableSecret, SECRET_UNAVAILABLE } from "../sealed-columns.js";
import { SealError, type Sealer } from "../sealing.js";
import { EXPENSIVE_LIMIT } from "../rate-limit.js";
import {
  deleteCodeSignCert,
  generateCodeSignCert,
  listCodeSignCerts,
  signReleaseBinaries,
  storeUploadedCodeSignCert,
} from "../codesign.js";

/** The response text for `err`; a SealError is logged (it names table, column and row id) and answered generically. */
function errorText(request: FastifyRequest, err: unknown): string {
  if (err instanceof SealError) {
    request.log.warn(err.message);
    return SECRET_UNAVAILABLE;
  }
  return err instanceof Error ? err.message : String(err);
}

/**
 * Code-signing certificate management + Authenticode signing of the
 * Windows release binary. See codesign.ts for how this layer differs
 * from Ed25519 release-manifest signing.
 */
export function registerCodeSignRoutes(app: FastifyInstance, db: Db, sealer: Sealer): void {
  app.post("/api/v1/codesign-certs", { config: { permission: "releases:write", audit: "codesign_cert.create", rateLimit: { max: EXPENSIVE_LIMIT } } }, async (request, reply) => {
    const parsed = z
      .union([
        z.object({
          label: z.string().min(1).max(128),
          generate: z.literal(true),
          commonName: z
            .string()
            .min(1)
            .max(64)
            .regex(/^[A-Za-z0-9_ .,'()-]+$/, "invalid characters in common name"),
          passphrase: z.string().min(4).max(128),
        }),
        z.object({
          label: z.string().min(1).max(128),
          pfx: z.string().min(100),
          passphrase: z.string().min(1).max(128),
        }),
      ])
      .safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    if (!isStorableSecret(parsed.data.passphrase)) {
      return reply.badRequest(
        "passphrase must not start with f0enc:, contain a line break or NUL, or start with a byte-order mark",
      );
    }
    try {
      const view =
        "generate" in parsed.data
          ? await generateCodeSignCert(db, sealer, parsed.data)
          : await storeUploadedCodeSignCert(db, sealer, {
              label: parsed.data.label,
              pfx: Buffer.from(parsed.data.pfx, "base64"),
              passphrase: parsed.data.passphrase,
            });
      request.audit.target = { type: "codesign_cert", id: view.id };
      request.audit.detail = { label: view.label };
      return reply.code(201).send(view);
    } catch (err) {
      return reply.badRequest(errorText(request, err));
    }
  });

  app.get("/api/v1/codesign-certs", { config: { permission: "read" } }, async () => listCodeSignCerts(db));

  app.delete("/api/v1/codesign-certs/:id", { config: { permission: "releases:write", audit: "codesign_cert.delete" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!deleteCodeSignCert(db, id)) return reply.notFound("cert not found");
    return reply.send({ ok: true });
  });

  app.post("/api/v1/agent-releases/codesign", { config: { permission: "releases:write", audit: "release.codesign", rateLimit: { max: EXPENSIVE_LIMIT } } }, async (request, reply) => {
    const parsed = z
      .object({ certId: z.string().min(1).max(64) })
      .safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const dir = process.env.F0_AGENT_RELEASE_DIR ?? "";
    if (!dir || !existsSync(dir)) {
      return reply.badRequest("F0_AGENT_RELEASE_DIR is not set or missing");
    }
    try {
      const result = await signReleaseBinaries(db, sealer, parsed.data.certId, dir);
      app.log.warn(
        `release binaries signed with cert ${parsed.data.certId}: ` +
          `${result.signed.join(", ")}${result.skipped.length ? ` (skipped: ${result.skipped.join(", ")})` : ""}`,
      );
      return reply.send({ ok: true, ...result });
    } catch (err) {
      return reply.badRequest(errorText(request, err));
    }
  });
}
