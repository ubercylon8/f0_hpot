/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { eq } from "drizzle-orm";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { awsArmSchema, azureArmSchema, CLOUD_TOKEN_PROVIDER, type CloudProvider, type CloudRefusal } from "@f0/deception-shared";
import { isCloudTokenType, renderAwsModule, renderAzureModule } from "@f0/deception-tokens-core";
import { armCloudDecoy, cloudCredentialsFile, cloudModuleInput, cloudStatus, ensureCloudDecoy } from "../cloud/store.js";
import type { Db } from "../db/index.js";
import { tokens } from "../db/schema.js";
import { revealLimiter } from "../reveal-limit.js";
import { SealError, type Sealer } from "../sealing.js";
import { generateContextFor } from "./tokens.js";

/**
 * The words of each refusal these routes answer (the Wording table's API
 * column). `invalid_key` names the field and its shape, never the value.
 */
export const CLOUD_REFUSAL_MESSAGES = {
  not_cloud_token: "this token is not a cloud decoy: only aws_keys and azure_config tokens have a module, a key and a credentials file",
  key_in_use: "a breadcrumb carries this decoy's key, so the key cannot be replaced: make a new cloud token for a new key",
  not_armed: "this cloud decoy is not armed: apply its module and paste the key back first",
} as const satisfies Partial<Record<CloudRefusal, string>>;

/** The shape of each field of an arm body, in the order the body lists them. */
const ARM_FIELD_SHAPES: Record<CloudProvider, readonly (readonly [string, string])[]> = {
  aws: [
    ["accessKeyId", "20 characters, AKIA then 16 of A-Z and 2-7"],
    ["secretAccessKey", "40 characters of A-Z, a-z, 0-9, / and +"],
  ],
  azure: [
    ["tenantId", "a GUID (8-4-4-4-12 hexadecimal digits)"],
    ["clientId", "a GUID (8-4-4-4-12 hexadecimal digits)"],
    ["clientSecret", "16 to 256 characters of A-Z, a-z, 0-9 and ~ . _ + / = -"],
  ],
};

/**
 * The `invalid_key` message of an arm body: each field it fails on, with
 * its shape; a body that is not an object, or holds another field, is told
 * the fields it holds. Built from the field names alone: nothing of the
 * body, not even a field name it sent, is repeated.
 */
function invalidKeyMessage(provider: CloudProvider, issues: readonly { code: string; path: readonly PropertyKey[] }[]): string {
  const fields = ARM_FIELD_SHAPES[provider];
  const failed = new Set(issues.filter((i) => i.path.length > 0).map((i) => String(i.path[0])));
  const named = fields.filter(([field]) => failed.has(field)).map(([field, shape]) => `${field}: ${shape}`);
  if (named.length > 0 && issues.every((i) => i.code !== "unrecognized_keys")) return named.join("; ");
  const names = fields.map(([field]) => field);
  return `the body holds ${names.slice(0, -1).join(", ")} and ${names.at(-1)}, nothing else`;
}

const idParam = (request: FastifyRequest): string => (request.params as { id: string }).id;

/** A refusal: `{ error, message }` with its status; the code is also in the audit row. */
function refuse(reply: FastifyReply, request: FastifyRequest, status: number, error: CloudRefusal, message: string) {
  request.audit.detail = { ...request.audit.detail, error };
  return reply.code(status).send({ error, message });
}

/**
 * Write the audit row before an answer that carries a secret: an answer
 * that cannot be recorded is not sent (as for the reveals). True when the
 * answer may go.
 */
function recordFirst(request: FastifyRequest, reply: FastifyReply, what: string): boolean {
  let recorded = false;
  try {
    recorded = request.recordAuditNow(200);
  } catch (err) {
    request.log.error({ err, route: request.routeOptions.url ?? null }, `audit log write failed: no ${what} was sent`);
  }
  if (!recorded) {
    void reply.code(500).send({
      error: "audit_unavailable",
      message: `The download could not be recorded in the audit log, so no ${what} was sent.`,
    });
  }
  return recorded;
}

/**
 * The cloud decoy of an `aws_keys` or `azure_config` token: its Terraform
 * module, arming it with the key the module made, and that key's
 * credentials file.
 *
 * - Every route asks for `tokens:write` and writes its audit row (naming the
 *   token and the provider, never a secret).
 * - The two downloads carry a secret (the module the ingest secret, the
 *   file the key): they are limited per principal together with the
 *   reveals, never cached, and their audit row is written before they are
 *   sent.
 * - Arming checks the key by its shape alone: the API never contacts a
 *   cloud provider. The key is stored sealed when a master key is set, in
 *   clear otherwise (cloud/store.ts).
 * - Each check and the write it decides run with no `await` between them.
 */
export function registerCloudRoutes(app: FastifyInstance, db: Db, sealer: Sealer, now: () => number = Date.now): void {
  /** The token, if it is a cloud decoy; otherwise the refusal has been sent and null is returned. */
  function cloudToken(request: FastifyRequest, reply: FastifyReply): { id: string; provider: CloudProvider; config: Record<string, unknown> } | null {
    const id = idParam(request);
    const row = db.select({ type: tokens.type, config: tokens.config }).from(tokens).where(eq(tokens.id, id)).get();
    if (!row) {
      void reply.notFound("token not found");
      return null;
    }
    if (!isCloudTokenType(row.type)) {
      void refuse(reply, request, 400, "not_cloud_token", CLOUD_REFUSAL_MESSAGES.not_cloud_token);
      return null;
    }
    const provider: CloudProvider = CLOUD_TOKEN_PROVIDER[row.type];
    request.audit.detail = { provider };
    return { id, provider, config: (row.config ?? {}) as Record<string, unknown> };
  }

  /** False when the principal is over the reveal limit (the 429 has been sent). */
  async function withinLimit(request: FastifyRequest, reply: FastifyReply): Promise<boolean> {
    const limit = await revealLimiter(app)(request);
    if (!limit.isAllowed && limit.isExceeded) {
      reply.header("retry-after", String(limit.ttlInSeconds));
      void reply.code(429).send({ error: "rate_limited" });
      return false;
    }
    return true;
  }

  /** The 500 of a stored secret that does not open; logged by token id alone. */
  function unreadable(reply: FastifyReply, tokenId: string) {
    app.log.error({ token: tokenId }, "a cloud decoy's stored secret could not be opened");
    return reply.code(500).send({ error: "secret_unreadable" });
  }

  // The Terraform module: made on the first fetch (with the token's ingest
  // secret), the same text on every fetch after.
  app.get(
    "/api/v1/tokens/:id/cloud/module",
    { config: { permission: "tokens:write", audit: "token.cloud_module" } },
    async (request, reply) => {
      reply.header("cache-control", "no-store");
      request.audit.target = { type: "token", id: idParam(request) };
      if (!(await withinLimit(request, reply))) return reply;
      const token = cloudToken(request, reply);
      if (token === null) return reply;
      let input: ReturnType<typeof cloudModuleInput>;
      try {
        ensureCloudDecoy(db, sealer, token.id, token.provider, new Date(now()));
        input = cloudModuleInput(db, sealer, token.id);
      } catch (err) {
        if (!(err instanceof SealError)) throw err;
        return unreadable(reply, token.id);
      }
      if (input === null) throw new Error("unreachable: the cloud decoy just ensured is not there");
      const moduleInput = {
        tokenId: token.id,
        gatewayOrigin: generateContextFor(token.id, token.config).gatewayOrigin,
        ingestSecret: input.ingestSecret,
        names: input.names,
      };
      const text = token.provider === "aws" ? renderAwsModule(moduleInput) : renderAzureModule(moduleInput);
      if (!recordFirst(request, reply, "module")) return reply;
      return reply
        .type("text/plain; charset=utf-8")
        .header("content-disposition", 'attachment; filename="main.tf"')
        .send(text);
    },
  );

  // Arm (or re-arm) with the key the applied module output.
  app.post(
    "/api/v1/tokens/:id/cloud/arm",
    { config: { permission: "tokens:write", audit: "token.cloud_arm" } },
    async (request, reply) => {
      request.audit.target = { type: "token", id: idParam(request) };
      const token = cloudToken(request, reply);
      if (token === null) return reply;
      const parsed = token.provider === "aws" ? awsArmSchema.safeParse(request.body) : azureArmSchema.safeParse(request.body);
      if (!parsed.success) {
        return refuse(reply, request, 400, "invalid_key", invalidKeyMessage(token.provider, parsed.error.issues));
      }
      const rearm = cloudStatus(db, token.id)?.state === "armed";
      const at = new Date(now());
      ensureCloudDecoy(db, sealer, token.id, token.provider, at);
      if (armCloudDecoy(db, sealer, token.id, parsed.data, at) === "key_in_use") {
        return refuse(reply, request, 409, "key_in_use", CLOUD_REFUSAL_MESSAGES.key_in_use);
      }
      const status = cloudStatus(db, token.id);
      if (status === null) throw new Error("unreachable: the cloud decoy just armed is not there");
      request.audit.detail = { provider: token.provider, keyId: status.keyId, rearm };
      return reply.send(status);
    },
  );

  // The armed key's credentials file.
  app.get(
    "/api/v1/tokens/:id/cloud/credentials",
    { config: { permission: "tokens:write", audit: "token.cloud_credentials" } },
    async (request, reply) => {
      reply.header("cache-control", "no-store");
      request.audit.target = { type: "token", id: idParam(request) };
      if (!(await withinLimit(request, reply))) return reply;
      const token = cloudToken(request, reply);
      if (token === null) return reply;
      let file: ReturnType<typeof cloudCredentialsFile>;
      try {
        file = cloudCredentialsFile(db, sealer, token.id, {});
      } catch (err) {
        if (!(err instanceof SealError)) throw err;
        return unreadable(reply, token.id);
      }
      if (file === null) return refuse(reply, request, 409, "not_armed", CLOUD_REFUSAL_MESSAGES.not_armed);
      request.audit.detail = { provider: token.provider, keyId: cloudStatus(db, token.id)?.keyId ?? null };
      if (!recordFirst(request, reply, "credentials file")) return reply;
      return reply
        .type("text/plain; charset=utf-8")
        .header("content-disposition", `attachment; filename="${file.filename}"`)
        .send(file.body);
    },
  );
}
