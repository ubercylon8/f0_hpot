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
  key_in_use:
    "a breadcrumb carries this decoy's key (planted now, or at some time before), so the key cannot be replaced: make a new cloud token for a new key",
  not_armed: "this cloud decoy is not armed: apply its module and paste the key back first",
  token_inactive: "this token is revoked: its cloud decoy can no longer be set up, armed or downloaded",
  cloud_token_planted:
    "a breadcrumb that is not retired, orphaned or abandoned carries this cloud token's key: retire it (or abandon its refused retirement) " +
    "first, then delete the token (deleting it now would leave the key planted with nothing watching it)",
} as const satisfies Partial<Record<CloudRefusal, string>>;

/**
 * The 403 of a download asked for by a principal that may reveal
 * credentials (the route's declared permission, checked by the auth hook)
 * but lacks tokens:write. A principal without credentials:reveal gets the
 * hook's own `{ error: "forbidden", permission: "credentials:reveal" }`.
 */
export const CLOUD_FORBIDDEN_MESSAGES = {
  module:
    "fetching a cloud decoy's module needs tokens:write as well as credentials:reveal: the module sets the decoy up " +
    "and carries the secret its cloud presents with each event",
  credentials: "downloading a cloud decoy's credentials file needs tokens:write as well as credentials:reveal: the file carries the key's secret",
} as const;

/**
 * The 409 of a module asked for while the gateway's origin is not a bare
 * https origin (EventBridge and Azure Monitor post only to https). It shows
 * the origin's scheme and host alone: never a user name, password, path or
 * query it may hold.
 */
export function gatewayOriginMessage(origin: string): string {
  let now: string;
  try {
    const url = new URL(origin);
    const extra = url.username !== "" || url.password !== "" || url.pathname !== "/" || url.search !== "" || url.hash !== "";
    now = `${url.protocol}//${url.host}${extra ? " with a path, query or credentials" : ""}`;
  } catch {
    now = "not a URL";
  }
  return (
    "the module needs the gateway's public https origin, which the cloud posts each event to: set F0_GATEWAY_ORIGIN " +
    `on the API to it (https://<host>, no path, query or credentials); it is now ${now}`
  );
}

/**
 * The token domains as the API and the gateway read F0_TOKEN_DOMAINS
 * (apps/gateway/src/server.ts): comma-separated, trimmed, lower case;
 * tokens.example.com when it is not set.
 */
export function tokenDomains(): string[] {
  return (process.env.F0_TOKEN_DOMAINS ?? "tokens.example.com")
    .split(",")
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);
}

/**
 * The 409 gateway_origin_not_token_domain of a module or an arm: the
 * gateway answers a cloud path only on a host that is exactly a token
 * domain (a name below one is taken for a token id, any other is answered
 * 421), and the cloud retries neither answer, so every event would be
 * lost. Names the domains and the origin's host alone (the origin is a
 * bare https origin by then).
 */
export function gatewayOriginDomainMessage(origin: string, domains: readonly string[]): string {
  return (
    `the gateway answers a cloud event only on a token domain (F0_TOKEN_DOMAINS: ${domains.join(", ")}), ` +
    `and the origin the cloud would post to is https://${new URL(origin).host}: set F0_GATEWAY_ORIGIN on the API to https:// and one of them`
  );
}

/**
 * Why the configured gateway origin cannot take a cloud event, or null:
 * not a bare https origin, or its host (any case, any port) not one of the
 * token domains.
 */
function gatewayOriginRefusal(origin: string): { error: "gateway_origin_not_https" | "gateway_origin_not_token_domain"; message: string } | null {
  if (!isHttpsOrigin(origin)) return { error: "gateway_origin_not_https", message: gatewayOriginMessage(origin) };
  const domains = tokenDomains();
  if (!domains.includes(new URL(origin).hostname)) {
    return { error: "gateway_origin_not_token_domain", message: gatewayOriginDomainMessage(origin, domains) };
  }
  return null;
}

/** A bare https origin, as the module renderers take it: no path, query, fragment or credentials. */
function isHttpsOrigin(origin: string): boolean {
  try {
    const url = new URL(origin);
    return url.protocol === "https:" && url.username === "" && url.password === "" && url.origin === origin;
  } catch {
    return false;
  }
}

/** What azureArmSchema's `z.uuid()` takes (RFC 9562: a version and the variant), as Azure shows its ids. */
const UUID_SHAPE =
  "a UUID, 8-4-4-4-12 hexadecimal digits whose 13th digit is 1 to 8 and 17th is 8, 9, a or b (the nil and all-f UUIDs also pass)";

/** The shape of each field of an arm body, in the order the body lists them. */
const ARM_FIELD_SHAPES: Record<CloudProvider, readonly (readonly [string, string])[]> = {
  aws: [
    ["accessKeyId", "20 characters, AKIA then 16 of A-Z and 2-7"],
    ["secretAccessKey", "40 characters of A-Z, a-z, 0-9, / and +"],
  ],
  azure: [
    ["tenantId", UUID_SHAPE],
    ["clientId", UUID_SHAPE],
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
 * - Arming asks for `tokens:write`: pasting a key shows no secret. The two
 *   downloads carry a secret (the module the ingest secret, the file the
 *   key) and ask for `credentials:reveal`, like every route that shows one,
 *   declared (the auth hook checks it first), and `tokens:write` as well,
 *   checked here before anything else. They are limited per principal
 *   together with the reveals, never cached, and their audit row is written
 *   before they are sent. A console session must have confirmed its key
 *   within 5 minutes (stepUp, route-access.ts).
 * - Every route writes its audit row, naming the token and the provider,
 *   never a secret.
 * - A revoked token is refused (409 token_inactive): revoking ends its use.
 *   A paused one is not: pausing stops recording its incidents until it is
 *   resumed, and its decoy may be set up, armed and planted meanwhile.
 * - Arming checks the key by its shape alone: the API never contacts a
 *   cloud provider. The key is stored sealed when a master key is set, in
 *   clear otherwise (cloud/store.ts).
 * - Each check and the write it decides run with no `await` between them.
 */
export function registerCloudRoutes(app: FastifyInstance, db: Db, sealer: Sealer, now: () => number = Date.now): void {
  /** The token, if it is a cloud decoy; otherwise the refusal has been sent and null is returned. */
  function cloudToken(request: FastifyRequest, reply: FastifyReply): { id: string; provider: CloudProvider; config: Record<string, unknown> } | null {
    const id = idParam(request);
    const row = db
      .select({ type: tokens.type, status: tokens.status, config: tokens.config })
      .from(tokens)
      .where(eq(tokens.id, id))
      .get();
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
    if (row.status === "revoked") {
      void refuse(reply, request, 409, "token_inactive", CLOUD_REFUSAL_MESSAGES.token_inactive);
      return null;
    }
    return { id, provider, config: (row.config ?? {}) as Record<string, unknown> };
  }

  /**
   * False when the principal lacks tokens:write (the 403 has been sent,
   * audited as the auth hook's refusals are). The declared permission,
   * credentials:reveal, was checked by the hook.
   */
  function mayWrite(request: FastifyRequest, reply: FastifyReply, message: string): boolean {
    const principal = request.principal;
    if (principal && !principal.permissions.includes("tokens:write")) {
      request.refusal = { principal, reason: "permission", permission: "tokens:write" };
      void reply.code(403).send({ error: "forbidden", permission: "tokens:write", message });
      return false;
    }
    return true;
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
    { config: { permission: "credentials:reveal", audit: "token.cloud_module", stepUp: true } },
    async (request, reply) => {
      reply.header("cache-control", "no-store");
      request.audit.target = { type: "token", id: idParam(request) };
      if (!mayWrite(request, reply, CLOUD_FORBIDDEN_MESSAGES.module)) return reply;
      if (!(await withinLimit(request, reply))) return reply;
      const token = cloudToken(request, reply);
      if (token === null) return reply;
      // Checked before the decoy is made: the renderers refuse any other origin.
      const gatewayOrigin = generateContextFor(token.id, token.config).gatewayOrigin;
      const originRefused = gatewayOriginRefusal(gatewayOrigin);
      if (originRefused !== null) return refuse(reply, request, 409, originRefused.error, originRefused.message);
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
        gatewayOrigin,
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
      // A key armed for an origin the gateway never answers as a cloud path would be watched by nothing.
      const originRefused = gatewayOriginRefusal(generateContextFor(token.id, token.config).gatewayOrigin);
      if (originRefused !== null) return refuse(reply, request, 409, originRefused.error, originRefused.message);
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
    { config: { permission: "credentials:reveal", audit: "token.cloud_credentials", stepUp: true } },
    async (request, reply) => {
      reply.header("cache-control", "no-store");
      request.audit.target = { type: "token", id: idParam(request) };
      if (!mayWrite(request, reply, CLOUD_FORBIDDEN_MESSAGES.credentials)) return reply;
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
