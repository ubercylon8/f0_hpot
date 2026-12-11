import { and, eq, desc, inArray } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import type { Db } from "../db/index.js";
import { alertChannels, alertDeliveries, pipelineState } from "../db/schema.js";
import { announcedFailureKey, channelStateKeys } from "../alerts/health.js";
import { newId } from "../ids.js";
import type { AlertPipeline } from "../alerts/pipeline.js";
import {
  CHANNEL_SEALED_FIELDS,
  CHANNEL_SECRET_FIELDS,
  isStorableSecret,
  openChannelConfigLeniently,
  sealChannelConfig,
  SECRET_UNAVAILABLE,
} from "../sealed-columns.js";
import type { Sealer } from "../sealing.js";
import { channelHealth } from "./pipeline.js";
import {
  alertChannelFilterSchema,
  alertChannelKindSchema,
  configUrlSchema,
  webhookSigningSchema,
  type WebhookSigning,
} from "@f0/deception-shared";

const channelConfigSchemas: Record<string, z.ZodType> = {
  webhook: z.object({
    url: configUrlSchema,
    secret: z.string().optional(),
    // Not a secret: stored and returned in the clear.
    signing: webhookSigningSchema.optional(),
  }),
  email: z.object({
    smtp_host: z.string().min(1),
    smtp_port: z.number().int().min(1).max(65535).optional(),
    smtp_user: z.string().optional(),
    smtp_pass: z.string().optional(),
    from: z.string().min(3),
    to: z.string().min(3),
    subject_prefix: z.string().optional(),
  }),
  syslog: z.object({
    host: z.string().min(1),
    port: z.number().int().min(1).max(65535).optional(),
    app_name: z.string().optional(),
  }),
  elasticsearch: z.object({
    url: configUrlSchema,
    index: z.string().optional(),
    username: z.string().optional(),
    password: z.string().optional(),
  }),
  loki: z.object({
    url: configUrlSchema,
    labels: z.record(z.string(), z.string()).optional(),
    tenant_id: z.string().optional(),
  }),
};

/** Trimmed, then 1 to 80 characters. */
const labelSchema = z.string().trim().min(1).max(80);

const SECRET_KEY_RE = /pass|secret|token|key/i;

/** Sentinel returned in place of a stored secret; never a real value. */
export const SECRET_MASK = "•••";

const REFUSED_SECRET =
  "a channel secret or url must not start with f0enc:, contain a line break or NUL, or start with a byte-order mark";
const REFUSED_MASK = `a channel secret cannot be the mask ${SECRET_MASK}`;

/**
 * Why `config` cannot be stored, or null. Fields in `kept` are the stored
 * values being kept, not new ones, and are not checked. A new sealed field
 * (secret or url) must pass isStorableSecret, and a new secret must not be
 * the mask (it could not be told apart from "keep what is stored"). The
 * message never holds the value.
 */
function refusal(config: Record<string, unknown>, kept: ReadonlySet<string> = new Set()): string | null {
  for (const field of CHANNEL_SEALED_FIELDS) {
    const value = config[field];
    if (kept.has(field) || typeof value !== "string") continue;
    if (!isStorableSecret(value)) return REFUSED_SECRET;
    if ((CHANNEL_SECRET_FIELDS as readonly string[]).includes(field) && value === SECRET_MASK) return REFUSED_MASK;
  }
  return null;
}

/**
 * The signing a webhook config uses: what it says, and `legacy` for a
 * config stored before the field existed.
 */
function signingOf(config: Record<string, unknown>): WebhookSigning {
  return config["signing"] === "hmac" ? "hmac" : "legacy";
}

/** Secrets are write-only and shown as the mask; a sealed url is shown (the caller opens it). */
function maskSecrets(config: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(config).map(([k, v]) => [
      k,
      SECRET_KEY_RE.test(k) && typeof v === "string" && v !== "" ? SECRET_MASK : v,
    ]),
  );
}

export function registerAlertRoutes(
  app: FastifyInstance,
  db: Db,
  pipeline: AlertPipeline,
  sealer: Sealer,
  now: () => number = Date.now,
): void {
  app.get("/api/v1/alert-channels", { config: { permission: "read" } }, async (request) => {
    // Secrets are write-only: the console never needs them back. Sealed
    // fields are opened one by one; one that does not open degrades its own
    // row (null in place of the value, storedSecretError set), never the list.
    const shown = (id: string, config: Record<string, unknown>) => {
      const opened = openChannelConfigLeniently(sealer, id, config);
      for (const err of opened.unreadable) request.log.warn(err.message);
      return {
        config: maskSecrets(opened.config),
        ...(opened.unreadable.length > 0 ? { storedSecretError: SECRET_UNAVAILABLE } : {}),
      };
    };
    return db
      .select({
        id: alertChannels.id,
        kind: alertChannels.kind,
        label: alertChannels.label,
        filter: alertChannels.filter,
        throttle: alertChannels.throttle,
        config: alertChannels.config,
        enabled: alertChannels.enabled,
        failureCount: alertChannels.failureCount,
        createdAt: alertChannels.createdAt,
        failingSince: alertChannels.failingSince,
        lastSuccessAt: alertChannels.lastSuccessAt,
        lastError: alertChannels.lastError,
        lastErrorClass: alertChannels.lastErrorClass,
        legacyBreakerDisabled: alertChannels.legacyBreakerDisabled,
      })
      .from(alertChannels)
      .orderBy(desc(alertChannels.createdAt))
      .all()
      .map(({ failingSince, lastSuccessAt, lastError, lastErrorClass, ...c }) => ({
        ...c,
        health: channelHealth(db, { id: c.id, failingSince, lastSuccessAt, lastError, lastErrorClass }),
        label: c.label ?? c.kind,
        filter: c.filter ?? null,
        ...shown(c.id, c.config as Record<string, unknown>),
      }))
      .map((c) => (c.kind === "webhook" ? { ...c, config: { ...c.config, signing: signingOf(c.config) } } : c));
  });

  app.post("/api/v1/alert-channels", { config: { permission: "channels:write", audit: "channel.create" } }, async (request, reply) => {
    const parsed = z
      .object({
        kind: alertChannelKindSchema,
        label: labelSchema,
        filter: alertChannelFilterSchema.nullable().optional(),
        throttle: z.boolean().optional(),
        config: z.record(z.string(), z.unknown()),
      })
      .safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const schema = channelConfigSchemas[parsed.data.kind];
    if (!schema) return reply.badRequest(`unsupported kind: ${parsed.data.kind}`);
    const configResult = schema.safeParse(parsed.data.config);
    if (!configResult.success) {
      return reply.badRequest(configResult.error.issues.map((i) => i.message).join("; "));
    }
    // Checked on what was sent: the schema may normalise a value (it trims a url).
    const refused = refusal(parsed.data.config);
    if (refused) return reply.badRequest(refused);
    const config = configResult.data as Record<string, unknown>;
    // A new webhook signs with HMAC unless the operator asks otherwise.
    if (parsed.data.kind === "webhook" && config["signing"] === undefined) config["signing"] = "hmac";
    const id = newId("chan");
    db.insert(alertChannels)
      .values({
        id,
        kind: parsed.data.kind,
        label: parsed.data.label,
        filter: parsed.data.filter ?? null,
        throttle: parsed.data.throttle ?? true,
        config: sealChannelConfig(sealer, id, config),
        enabled: true,
        failureCount: 0,
        createdAt: new Date().toISOString(),
      })
      .run();
    request.audit.target = { type: "channel", id };
    request.audit.detail = {
      kind: parsed.data.kind,
      label: parsed.data.label,
      ...(parsed.data.kind === "webhook" ? { signing: signingOf(config) } : {}),
    };
    return reply.code(201).send({ id });
  });

  app.delete("/api/v1/alert-channels/:id", { config: { permission: "channels:write", audit: "channel.delete" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const deleted = db.transaction((tx) => {
      const result = tx.delete(alertChannels).where(eq(alertChannels.id, id)).run();
      // Its hourly limits and announced-failure marker go with it.
      tx.delete(pipelineState).where(inArray(pipelineState.key, channelStateKeys(id))).run();
      return result.changes > 0;
    });
    if (!deleted) return reply.notFound("channel not found");
    return reply.send({ ok: true });
  });

  app.patch("/api/v1/alert-channels/:id", { config: { permission: "channels:write", audit: "channel.update" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const parsed = z
      .object({
        enabled: z.boolean().optional(),
        config: z.record(z.string(), z.unknown()).optional(),
        label: labelSchema.optional(),
        filter: alertChannelFilterSchema.nullable().optional(),
        throttle: z.boolean().optional(),
      })
      .refine((b) => Object.values(b).some((v) => v !== undefined), {
        message: "nothing to update: provide enabled, config, label, filter and/or throttle",
      })
      .safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }

    const existing = db
      .select()
      .from(alertChannels)
      .where(eq(alertChannels.id, id))
      .get();
    if (!existing) return reply.notFound("channel not found");

    const patch: Partial<typeof alertChannels.$inferInsert> = {};
    if (parsed.data.label !== undefined) patch.label = parsed.data.label;
    if (parsed.data.filter !== undefined) patch.filter = parsed.data.filter;
    if (parsed.data.throttle !== undefined) patch.throttle = parsed.data.throttle;
    // Only a real off-to-on change resets health: "enable" sent to a channel
    // that is already on (and perhaps failing) must not erase its failure.
    const turnsOn = parsed.data.enabled === true && !existing.enabled;
    if (parsed.data.enabled !== undefined) {
      patch.enabled = parsed.data.enabled;
      // Disabling, or enabling a disabled channel, restarts the consecutive-failure count.
      if (!parsed.data.enabled || turnsOn) patch.failureCount = 0;
      if (turnsOn) {
        // A re-enabled channel starts clean: no failing state, no stale
        // error, and no mark from the pre-outbox breaker.
        patch.failingSince = null;
        patch.lastError = null;
        patch.lastErrorClass = null;
        patch.legacyBreakerDisabled = false;
      }
    }

    const storedConfig = (existing.config ?? {}) as Record<string, unknown>;
    const incomingKeys = parsed.data.config ? Object.keys(parsed.data.config) : [];
    if (parsed.data.config && "signing" in parsed.data.config && existing.kind !== "webhook") {
      return reply.badRequest("signing applies to webhook channels only");
    }
    if (parsed.data.config && incomingKeys.length > 0 && incomingKeys.every((k) => k === "signing")) {
      // Only the signing changes: every other field, sealed or not, stays as stored.
      const signing = webhookSigningSchema.safeParse(parsed.data.config["signing"]);
      if (!signing.success) return reply.badRequest(signing.error.issues.map((i) => i.message).join("; "));
      patch.config = { ...storedConfig, signing: signing.data };
      patch.failureCount = 0;
    } else if (parsed.data.config) {
      // Secrets are masked on read, so an edit form cannot echo them back.
      // A field left at the mask (or omitted) keeps the stored value; a new
      // value replaces it. Without this, saving an edited channel would
      // write the literal mask string as the credential.
      const stored = (existing.config ?? {}) as Record<string, unknown>;
      const incoming = parsed.data.config;
      const merged: Record<string, unknown> = { ...incoming };
      // A form that does not know the field keeps the stored signing.
      if (existing.kind === "webhook" && incoming["signing"] === undefined && stored["signing"] !== undefined) {
        merged["signing"] = stored["signing"];
      }

      // Drive this from the STORED keys, not the incoming ones. A form that
      // omits blank fields never sends the secret at all, so iterating over
      // `incoming` would never see it and the stored credential would be
      // silently dropped on every edit.
      // A kept value is stored as it is (sealed in encrypted mode, so it is
      // not sealed again); only a new value is checked and sealed.
      const keptFromStore = (k: string, v: unknown) =>
        v === undefined || v === "" || v === SECRET_MASK;
      const kept = new Set<string>();
      for (const [k, v] of Object.entries(stored)) {
        if (SECRET_KEY_RE.test(k) && keptFromStore(k, incoming[k])) {
          merged[k] = v;
          kept.add(k);
        }
      }
      // A blank secret with nothing stored behind it is not a value — drop
      // it. The mask with nothing stored behind it is left in, and refused
      // below as a new value.
      for (const [k, v] of Object.entries(incoming)) {
        if (SECRET_KEY_RE.test(k) && keptFromStore(k, v) && v !== SECRET_MASK && stored[k] === undefined) {
          delete merged[k];
        }
      }
      const refused = refusal(merged, kept);
      if (refused) return reply.badRequest(refused);
      const schema = channelConfigSchemas[existing.kind];
      if (!schema) return reply.badRequest(`unsupported kind: ${existing.kind}`);
      const result = schema.safeParse(merged);
      if (!result.success) {
        return reply.badRequest(result.error.issues.map((i) => i.message).join("; "));
      }
      const valid = result.data as Record<string, unknown>;
      const fresh = Object.fromEntries(Object.entries(valid).filter(([k]) => !kept.has(k)));
      patch.config = { ...valid, ...sealChannelConfig(sealer, id, fresh) };
      // Failures against the old configuration say nothing about the new one.
      patch.failureCount = 0;
    }

    if (existing.kind === "webhook" && patch.config !== undefined) {
      const from = signingOf(storedConfig);
      const to = signingOf(patch.config as Record<string, unknown>);
      // Audited with the two values, never the secret.
      if (from !== to) request.audit.detail = { signing: { from, to } };
    }

    db.transaction((tx) => {
      tx.update(alertChannels).set(patch).where(eq(alertChannels.id, id)).run();
      // Starting clean also means no recovery is owed for a failure before the switch-off.
      if (turnsOn) tx.delete(pipelineState).where(eq(pipelineState.key, announcedFailureKey(id))).run();
      if (patch.enabled === false) {
        // A disabled channel takes nothing from the outbox, queued or new.
        tx.update(alertDeliveries)
          .set({ status: "cancelled", updatedAt: new Date(now()).toISOString() })
          .where(and(eq(alertDeliveries.channelId, id), eq(alertDeliveries.status, "pending")))
          .run();
      }
    });
    return reply.send({ ok: true });
  });

  app.post("/api/v1/alert-channels/:id/test", { config: { permission: "channels:write", audit: "channel.test" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    try {
      await pipeline.testChannel(id);
    } catch (err) {
      return reply.badRequest(
        `test delivery failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    return reply.send({ ok: true });
  });
}
