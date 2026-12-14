import { eq, desc, asc, sql, and, inArray, isNull, isNotNull, type SQL } from "drizzle-orm";
import QRCode from "qrcode";
import type { FastifyInstance, FastifyRequest } from "fastify";
import {
  incidentBreadcrumbSchema,
  incidentBulkAckSchema,
  incidentListQuerySchema,
  incidentNotesSchema,
  incidentBatchEnvelopeSchema,
  incidentReportSchema,
  INCIDENT_BATCH_BODY_LIMIT,
  INCIDENT_BODY_LIMIT,
  tokenBulkSchema,
  tokenCreateBodySchema,
  tokenDeleteQuerySchema,
  tokenImageUploadSchema,
  tokenStatusPatchSchema,
  TOKEN_ID_MAX_LENGTH,
  CLOUD_TOKEN_PROVIDER,
  MAX_TOKEN_TAGS,
  normalizeTags,
  tokenBulkTagsSchema,
  tokenListQuerySchema,
  tokenPatchSchema,
  type CloudSecretVerdict,
  type IncidentBatchResult,
  type IncidentBreadcrumb,
  type IncidentReport,
  type IncidentSeverity,
} from "@f0/deception-shared";
import { getTokenType, isCloudTokenType, type MatchContext } from "@f0/deception-tokens-core";
import { agentCloudEvent, judgedCloudEvent, presentedSecret, type CloudJudgement } from "../cloud/ingest.js";
import {
  cloudEventRecorded,
  cloudSecretVerdict,
  cloudStatus,
  deleteCloudDecoy,
  recordCloudEvent,
} from "../cloud/store.js";
import { clearCloudBreadcrumbFiles, cloudTokensPlanted, noteBreadcrumbTriggered } from "../breadcrumbs/store.js";
import type { Db } from "../db/index.js";
import {
  tokens,
  incidents,
  tokenFiles,
  alertThrottle,
  alerts,
  alertDeliveries,
  alertChannels,
  agents,
  agentSensors,
  agentTokens,
  pipelineState,
  suppressions,
} from "../db/schema.js";
import { systemAlertLimitKey } from "../alerts/health.js";
import { hostLabel } from "../alerts/render.js";
import { groupTokenInUseMessage, tokensInGroupProfiles } from "../groups/token-use.js";
import { forgetDecoyHash } from "../decoy-files.js";
import { CLOUD_REFUSAL_MESSAGES } from "./cloud.js";
import { BadCursorError, cloudOf, containsPattern, listTokensLegacy, listTokensPage, storedTags, tokenMetaOf } from "../token-list.js";
import { decodeCursor, encodeCursor, SEARCH_SCAN_ROWS } from "../paging.js";
import { newId, newTokenId } from "../ids.js";
import { loadSourceIndex, sourceLabelsFor } from "../triage/networks.js";
import { acknowledgeIncidents, groupSourceKey, joinGroup, requestGroupRepair } from "../triage/groups.js";
import { incidentTechniques } from "../attack.js";
import { matchSuppression } from "../triage/suppressions.js";
import { tagChangeAnnouncement, tagsInUse } from "../triage/tag-changes.js";
import type { AlertPipeline } from "../alerts/pipeline.js";
import type { AgentMonitor } from "../alerts/agent-monitor.js";
import { actorLabel, actorOf, RefusalAudit, recordAudit } from "../audit.js";
import { resolveEventTime } from "../ingest/event-time.js";
import { extractSourceIp, type GeoLookup } from "../geoip.js";
import type { Sealer } from "../sealing.js";
import { revealLimiter } from "../reveal-limit.js";
import { CloneRefusedError, guardedGet, type CloneRefusal } from "../net-guard.js";
import { attribute, attributeCloudKey, attributionDeps } from "../breadcrumbs/attribute.js";
import type { BreadcrumbKey } from "../breadcrumbs/keys.js";
import {
  acceptSentCaptured,
  redactStored,
  revealSecrets,
  searchableEvent,
  splitCaptured,
  storeSecrets,
  UnreadableSecretError,
} from "../vault.js";

// Whitelist for custom_image uploads (no svg: script-bearing markup).
const IMAGE_CONTENT_TYPES = new Set([
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
  "image/avif",
  "image/bmp",
  "image/x-icon",
]);

/** Agents remembered as told that their `critical` was recorded as `high`. */
const MAX_TOLD_CRITICAL = 4096;

/** A failed group join at ingest is logged at most once in this long. */
const GROUP_JOIN_WARN_INTERVAL_MS = 60_000;
/** How often the count of reports refused for a pending agent is logged, at most. */
const PENDING_REPORT_LOG_INTERVAL_MS = 60_000;
/** A failed suppression lookup at ingest is logged at most once in this long. */
const SUPPRESSION_LOOKUP_WARN_INTERVAL_MS = 60_000;

type TokenRow = typeof tokens.$inferSelect;
type Tx = Parameters<Parameters<Db["transaction"]>[0]>[0];
/** Opens what one event's writes run in (a transaction, or a savepoint of one) and runs `fn` there. */
type WriteScope = <T>(fn: (tx: Tx) => T) => T;
/**
 * What ingest made of one event. `rejected` codes: `unknown_token` (no
 * active token by that id), `no_match` (the token's rules do not take the
 * event), and for an agent `agent_pending` and `token_not_assigned`.
 */
type IngestResult =
  | { status: "recorded"; incidentId: string; severity: IncidentSeverity }
  | { status: "duplicate"; incidentId: string }
  | { status: "rejected"; code: "unknown_token" | "no_match" | "agent_pending" | "token_not_assigned" };

export function registerTokenRoutes(
  app: FastifyInstance,
  db: Db,
  pipeline: AlertPipeline,
  geo: GeoLookup,
  sealer: Sealer,
  monitor: AgentMonitor,
  breadcrumbKey: BreadcrumbKey,
  now: () => number,
  /**
   * Run once a critical incident has committed, by either ingest route
   * (GET /stats' cache is cleared by it: stats-cache.ts). Never inside the
   * transaction or a savepoint, which could still roll back. Required: a
   * caller that forgot it would lose the bound on hiding a new critical.
   */
  onCriticalCommitted: () => void,
  /** Run once an acknowledge (one or in bulk) that changed an incident has committed: GET /stats' cache is cleared by it too. */
  onAcknowledged: () => void,
): void {
  app.post("/api/v1/tokens", { config: { permission: "tokens:write", audit: "token.create" } }, async (request, reply) => {
      const parsed = tokenCreateBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
      }

      const def = getTokenType(parsed.data.type);
      if (!def) return reply.notFound(`unknown token type: ${parsed.data.type}`);

      const configResult = def.configSchema.safeParse(parsed.data.config ?? {});
      if (!configResult.success) {
        return reply.badRequest(configResult.error.issues.map((i) => i.message).join("; "));
      }

      // Cloned-site tokens: the target page is fetched before anything is
      // stored, so a target the guard refuses creates no token.
      const page =
        def.id === "cloned_website" ? await fetchClonePage(String(configResult.data["target_url"] ?? "")) : undefined;
      if (page && !page.ok && page.refused) {
        request.audit.detail = { type: def.id, refused: page.refused };
        return reply.code(400).send({ error: "clone_refused", reason: page.refused });
      }

      const id = newTokenId();
      const createdAt = new Date().toISOString();
      const row: typeof tokens.$inferSelect = {
        id,
        type: def.id,
        memo: parsed.data.memo ?? null,
        status: "active",
        config: configResult.data,
        createdAt,
        tags: parsed.data.tags ?? [],
        owner: parsed.data.owner ?? null,
        placement: parsed.data.placement ?? null,
        reviewAt: parsed.data.reviewAt ?? null,
        reviewAlertedFor: null,
      };
      db.insert(tokens).values(row).run();
      request.audit.target = { type: "token", id };
      request.audit.detail = { type: def.id, tags: row.tags };

      const ctx = generateContextFor(id, configResult.data);
      const artifacts = def.generate(ctx);

      // Persist generated files for download endpoints (filenames are
      // operator-configurable on several types — sanitize for the
      // content-disposition header either way).
      let fileIdx = 0;
      for (const artifact of artifacts) {
        if (!artifact.file) continue;
        db.insert(tokenFiles)
          .values({
            id: newId("file"),
            tokenId: id,
            idx: fileIdx,
            filename: artifact.file.filename.replace(/["\\/:]/g, "_"),
            contentType: artifact.file.contentType,
            data: artifact.file.bodyBase64,
            createdAt,
          })
          .run();
        fileIdx += 1;
      }

      // QR tokens: render the PNG at creation so it is downloadable from
      // token_files (the artifact value points at /files/0). Encoding the
      // trigger URL — scanning the QR visits it and fires the token.
      if (def.id === "qr_code") {
        const png = await QRCode.toBuffer(`${gatewayOriginFor(id)}/${id}/qr`, {
          width: 512,
          margin: 1,
          errorCorrectionLevel: "L",
        });
        db.insert(tokenFiles)
          .values({
            id: newId("file"),
            tokenId: id,
            idx: 0,
            filename: String(configResult.data["filename"] ?? "qr.png").replace(
              /["\\/:]/g,
              "_",
            ),
            contentType: "image/png",
            data: png.toString("base64"),
            createdAt,
          })
          .run();
      }

      // Cloned-site tokens: inject the beacon into the page fetched above
      // and store it for the gateway to serve at /<tokenId>/site.
      if (page) {
        storeClonedPage(app, db, id, String(configResult.data["target_url"] ?? ""), page);
      }

      return reply.code(201).send({
        id,
        type: def.id,
        memo: parsed.data.memo ?? null,
        status: "active",
        config: configResult.data,
        artifacts,
        // Persisted files so the console can name downloads correctly
        // right from the create dialog (mirrors GET /tokens/:id).
        files: db
          .select({
            idx: tokenFiles.idx,
            filename: tokenFiles.filename,
            contentType: tokenFiles.contentType,
          })
          .from(tokenFiles)
          .where(eq(tokenFiles.tokenId, id))
          .all(),
        createdAt,
        hitCount: 0,
        ...tokenMetaOf(row, now()),
      });
      });

  // Without any query parameter, the answer older consoles and MCP read: a
  // bare array of the newest TOKEN_LIST_LEGACY_CAP tokens, x-total-count
  // every token. With any, a filtered page (tokenListPageSchema).
  app.get("/api/v1/tokens", { config: { permission: "read" } }, async (request, reply) => {
    const raw = (request.query ?? {}) as Record<string, unknown>;
    if (Object.keys(raw).length === 0) {
      const { rows, total } = listTokensLegacy(db, now());
      reply.header("x-total-count", String(total));
      return rows;
    }
    const parsed = tokenListQuerySchema.safeParse(raw);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    try {
      return listTokensPage(db, parsed.data, now());
    } catch (err) {
      if (!(err instanceof BadCursorError)) throw err;
      return reply.code(400).send({ error: "bad_cursor", message: err.message });
    }
  });

  app.get("/api/v1/tokens/:id", { config: { permission: "read" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const row = db.select().from(tokens).where(eq(tokens.id, id)).get();
    if (!row) return reply.notFound("token not found");
    const hitCount =
      db
        .select({ count: sql<number>`count(*)` })
        .from(incidents)
        .where(eq(incidents.tokenId, id))
        .get()?.count ?? 0;
    // Artifacts are deterministic (type + config + id): regenerate for
    // display, stripping embedded file bodies (downloaded via /files/:idx).
    const def = getTokenType(row.type as Parameters<typeof getTokenType>[0]);
    const artifacts = def
      ? def
          .generate(generateContextFor(row.id, row.config as Record<string, unknown>))
          .map(({ kind, label, value }) => ({ kind, label, value }))
      : [];
    const files = db
      .select({
        idx: tokenFiles.idx,
        filename: tokenFiles.filename,
        contentType: tokenFiles.contentType,
      })
      .from(tokenFiles)
      .where(eq(tokenFiles.tokenId, id))
      .all();
    const { reviewAlertedFor: _alerted, ...fields } = row;
    return {
      ...fields,
      ...tokenMetaOf(row, now()),
      hitCount,
      artifacts,
      files,
      cloud: cloudOf(row.type, cloudStatus(db, id)),
    };
  });

  // Bulk revoke/hard-delete for the console's selection toolbar.
  app.post("/api/v1/tokens/bulk", { config: { permission: "tokens:write", audit: "token.bulk" } }, async (request, reply) => {
    const parsed = tokenBulkSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const { ids, action } = parsed.data;
    if (action === "revoke") {
      const result = db
        .update(tokens)
        .set({ status: "revoked" })
        .where(inArray(tokens.id, ids))
        .run();
      return reply.send({ ok: true, updated: result.changes });
    }
    // A cloud token whose key a breadcrumb that is not final carries is not
    // deleted (retire the breadcrumb first); one such id refuses the whole
    // request, so a selection is deleted whole or not at all.
    const planted = cloudTokensPlanted(db, ids);
    if (planted.length > 0) {
      request.audit.detail = { error: "cloud_token_planted", tokens: planted.slice(0, 20) };
      return reply.code(409).send({
        error: "cloud_token_planted",
        message: `${CLOUD_REFUSAL_MESSAGES.cloud_token_planted}; nothing was deleted (${planted.join(", ")})`,
      });
    }
    // A token a winlog sensor lists is not deleted either (the sensor would
    // still watch its account): one such id refuses the whole request.
    const watched = directoryTokensWatched(db, ids);
    if (watched.size > 0) {
      request.audit.detail = { error: "directory_token_watched", tokens: [...watched.keys()].slice(0, 20) };
      return reply.code(409).send({ error: "directory_token_watched", message: watchedRefusal(watched) });
    }
    // A token a group's profile names is not deleted (a member joining later
    // would be given a sensor or a file naming nothing).
    const inProfiles = tokensInGroupProfiles(db, ids);
    if (inProfiles.size > 0) {
      request.audit.detail = { error: "group_token_in_use", tokens: [...inProfiles.keys()].slice(0, 20) };
      return reply.code(409).send({ error: "group_token_in_use", message: groupTokenInUseMessage(inProfiles) });
    }
    // Count rows that actually existed: reporting ids.length let the
    // console claim it deleted tokens that were already gone.
    const present = db
      .select({ id: tokens.id })
      .from(tokens)
      .where(inArray(tokens.id, ids))
      .all().length;
    db.transaction((tx) => {
      for (const id of ids) hardDeleteToken(tx as unknown as Db, id);
    });
    return reply.send({ ok: true, updated: present });
  });

  // Add and remove tags on up to TOKEN_BULK_TAGS_MAX_IDS tokens, in one
  // transaction: ids that name no token are skipped; when any token would
  // end with more than MAX_TOKEN_TAGS tags nothing changes.
  app.post("/api/v1/tokens/bulk-tags", { config: { permission: "tokens:write", audit: "token.bulk_tags" } }, async (request, reply) => {
    const parsed = tokenBulkTagsSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const { ids, add, remove } = parsed.data;
    const actor = actorLabel(request.principal ?? null);
    const outcome = db.transaction((tx) => {
      const stored = new Map(
        tx
          .select({ id: tokens.id, tags: tokens.tags })
          .from(tokens)
          .where(inArray(tokens.id, ids))
          .all()
          .map((r) => [r.id, storedTags(r.tags)]),
      );
      const changes: { id: string; before: string[]; tags: string[] }[] = [];
      const over: string[] = [];
      for (const id of new Set(ids)) {
        const before = stored.get(id);
        if (before === undefined) continue;
        const after = normalizeTags([...before.filter((t) => !remove.includes(t)), ...add]);
        if (after.length > MAX_TOKEN_TAGS) over.push(id);
        else if (after.join(",") !== before.join(",")) changes.push({ id, before, tags: after });
      }
      if (over.length > 0) return { over, changed: [], announced: false };
      // One announcement for the whole request when a tag that a live
      // suppression or an enabled channel reads moved (triage/tag-changes.ts).
      const announcement = tagChangeAnnouncement(
        changes.map((c) => ({ before: c.before, after: c.tags })),
        tagsInUse(tx, new Date(now()).toISOString()),
        actor,
      );
      const announced =
        announcement !== null && pipeline.announce(tx, { code: "token_tags_changed", severity: "high", ...announcement });
      for (const c of changes) tx.update(tokens).set({ tags: c.tags }).where(eq(tokens.id, c.id)).run();
      return { over, changed: changes.map((c) => c.id), announced };
    });
    if (outcome.announced) pipeline.afterCommit();
    if (outcome.over.length > 0) {
      const named = outcome.over.slice(0, 20);
      request.audit.detail = { error: "too_many_tags", tokens: named };
      return reply.code(400).send({
        error: "too_many_tags",
        message: `${outcome.over.length} token(s) would have more than ${MAX_TOKEN_TAGS} tags (${named.join(", ")}); nothing was changed`,
        tokens: named,
      });
    }
    // The first 20 tokens that changed are named, so a retag can be traced and undone.
    request.audit.detail = { count: ids.length, add, remove, updated: outcome.changed.length, tokens: outcome.changed.slice(0, 20) };
    return reply.send({ ok: true, updated: outcome.changed.length });
  });

  app.delete("/api/v1/tokens/:id", { config: { permission: "tokens:write", audit: "token.delete" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    // ?hard=true deletes the token, its files, and its incident history;
    // the default is a soft revoke (history preserved, triggering stops).
    // Fastify's query parser gives only strings and arrays of strings, which
    // the schema takes: a refusal here is not expected.
    const query = tokenDeleteQuerySchema.safeParse(request.query ?? {});
    if (!query.success) return reply.badRequest(query.error.issues.map((i) => i.message).join("; "));
    if (query.data.hard === "true") {
      if (!db.select({ id: tokens.id }).from(tokens).where(eq(tokens.id, id)).get()) {
        return reply.notFound("token not found");
      }
      // A cloud token whose key a breadcrumb that is not final carries stays
      // (its key would be planted with nothing watching it): retire the
      // breadcrumb first. One whose breadcrumbs are all final may go.
      if (cloudTokensPlanted(db, [id]).length > 0) {
        request.audit.detail = { error: "cloud_token_planted" };
        return reply.code(409).send({ error: "cloud_token_planted", message: CLOUD_REFUSAL_MESSAGES.cloud_token_planted });
      }
      const watched = directoryTokensWatched(db, [id]);
      if (watched.size > 0) {
        request.audit.detail = { error: "directory_token_watched" };
        return reply.code(409).send({ error: "directory_token_watched", message: watchedRefusal(watched) });
      }
      const inProfiles = tokensInGroupProfiles(db, [id]);
      if (inProfiles.size > 0) {
        request.audit.detail = { error: "group_token_in_use" };
        return reply.code(409).send({ error: "group_token_in_use", message: groupTokenInUseMessage(inProfiles) });
      }
      db.transaction((tx) => hardDeleteToken(tx as unknown as Db, id));
      return reply.send({ ok: true, deleted: "hard" });
    }
    const result = db
      .update(tokens)
      .set({ status: "revoked" })
      .where(eq(tokens.id, id))
      .run();
    if (result.changes === 0) return reply.notFound("token not found");
    return reply.send({ ok: true });
  });

  app.patch("/api/v1/tokens/:id/status", { config: { permission: "tokens:write", audit: "token.status" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const parsed = tokenStatusPatchSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const result = db
      .update(tokens)
      .set({ status: parsed.data.status })
      .where(eq(tokens.id, id))
      .run();
    if (result.changes === 0) return reply.notFound("token not found");
    return reply.send({ ok: true });
  });

  // Operator edit of the memo and the metadata, each field alone or
  // together (status changes use the dedicated route above). The audit row
  // names the fields that changed and the tag diff, never a field's text.
  app.patch("/api/v1/tokens/:id", { config: { permission: "tokens:write", audit: "token.update" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const parsed = tokenPatchSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const patch = parsed.data;
    const row = db.select().from(tokens).where(eq(tokens.id, id)).get();
    if (!row) return reply.notFound("token not found");
    request.audit.target = { type: "token", id };
    const before = { ...row, tags: storedTags(row.tags) };
    const set: Partial<Pick<typeof tokens.$inferInsert, "memo" | "tags" | "owner" | "placement" | "reviewAt">> = {};
    if (patch.memo !== undefined) set.memo = patch.memo;
    if (patch.tags !== undefined) set.tags = patch.tags;
    if (patch.owner !== undefined) set.owner = patch.owner;
    if (patch.placement !== undefined) set.placement = patch.placement;
    if (patch.reviewAt !== undefined) set.reviewAt = patch.reviewAt;
    const fields = (["memo", "tags", "owner", "placement", "reviewAt"] as const).filter(
      (f) => set[f] !== undefined && JSON.stringify(set[f]) !== JSON.stringify(before[f]),
    );
    const tagsAfter = set.tags ?? before.tags;
    const actor = actorLabel(request.principal ?? null);
    const announced = db.transaction((tx) => {
      // Announced when a tag a live suppression or an enabled channel reads moved (triage/tag-changes.ts).
      const announcement =
        set.tags === undefined
          ? null
          : tagChangeAnnouncement([{ before: before.tags, after: tagsAfter }], tagsInUse(tx, new Date(now()).toISOString()), actor);
      const told =
        announcement !== null && pipeline.announce(tx, { code: "token_tags_changed", severity: "high", ...announcement });
      tx.update(tokens).set(set).where(eq(tokens.id, id)).run();
      return told;
    });
    if (announced) pipeline.afterCommit();
    request.audit.detail = {
      fields,
      tagsAdded: tagsAfter.filter((t) => !before.tags.includes(t)),
      tagsRemoved: before.tags.filter((t) => !tagsAfter.includes(t)),
    };
    return reply.send({ ok: true });
  });

  // Re-run the clone for cloned_website tokens (first attempt failed, or
  // the target page changed). Outcome is stamped into the token config.
  app.post("/api/v1/tokens/:id/reclone", { config: { permission: "tokens:write", audit: "token.reclone" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const row = db.select().from(tokens).where(eq(tokens.id, id)).get();
    if (!row) return reply.notFound("token not found");
    if (row.type !== "cloned_website") {
      return reply.badRequest("token is not a cloned_website token");
    }
    const targetUrl = String((row.config as Record<string, unknown>)["target_url"] ?? "");
    if (!targetUrl) return reply.badRequest("token has no target_url configured");
    const result = await cloneWebsiteForToken(app, db, id, targetUrl);
    if (!result.ok && result.refused) {
      return reply.code(400).send({ error: "clone_refused", reason: result.refused });
    }
    if (!result.ok) return reply.badRequest(`re-clone failed: ${result.error}`);
    return reply.send({ ok: true });
  });

  app.get("/api/v1/tokens/:id/files/:idx", { config: { permission: "read" } }, async (request, reply) => {
    const { id, idx } = request.params as { id: string; idx: string };
    const row = db
      .select()
      .from(tokenFiles)
      .where(and(eq(tokenFiles.tokenId, id), eq(tokenFiles.idx, Number(idx))))
      .get();
    if (!row) return reply.notFound("artifact not found");
    reply.header("content-type", row.contentType);
    reply.header("content-disposition", `attachment; filename="${row.filename}"`);
    return reply.send(Buffer.from(row.data, "base64"));
  });

  app.post(
    "/api/v1/tokens/:id/image",
    // Roomy body cap: 4 MiB image + base64 overhead + envelope.
    { bodyLimit: 6 * 1024 * 1024, config: { permission: "tokens:write", audit: "token.image_upload" } },
    async (request, reply) => {
      const { id } = request.params as { id: string };
      const parsed = tokenImageUploadSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
      }
      const token = db
        .select({ type: tokens.type })
        .from(tokens)
        .where(eq(tokens.id, id))
        .get();
      if (!token) return reply.notFound("token not found");
      if (token.type !== "custom_image") {
        return reply.badRequest("token is not a custom_image token");
      }
      // svg deliberately excluded: no script-bearing markup served inline.
      if (!IMAGE_CONTENT_TYPES.has(parsed.data.contentType)) {
        return reply.badRequest(
          `contentType must be one of: ${[...IMAGE_CONTENT_TYPES].join(", ")}`,
        );
      }
      const b64 = parsed.data.data.replace(/\s/g, "");
      if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) {
        return reply.badRequest("data must be base64");
      }
      const body = Buffer.from(b64, "base64");
      if (body.length === 0 || body.length > 4 * 1024 * 1024) {
        return reply.badRequest("image must decode to 1 byte - 4 MiB");
      }
      const filename = (parsed.data.filename ?? "image").replace(/["\\/:]/g, "_");
      db.delete(tokenFiles)
        .where(and(eq(tokenFiles.tokenId, id), eq(tokenFiles.idx, 0)))
        .run();
      forgetDecoyHash(id);
      db.insert(tokenFiles)
        .values({
          id: newId("file"),
          tokenId: id,
          idx: 0,
          filename,
          contentType: parsed.data.contentType,
          data: b64,
          createdAt: new Date().toISOString(),
        })
        .run();
      return reply.send({ ok: true, size: body.length });
    },
  );

  // Newest first on (seen_at, id). With `paged=true` or a `cursor`, a page
  // whose nextCursor goes on after its last row (keyset: a row recorded
  // meanwhile is neither repeated nor makes another skipped; one older than
  // the position, as a late event can be, shows on a later page); without
  // either, the bare array of the first `limit` rows older clients read.
  app.get("/api/v1/incidents", { config: { permission: "read" } }, async (request, reply) => {
    // `q`: a substring of the event JSON, never of a captured credential
    // (searchableEvent). A full search (Ruling E: not narrowed), read at
    // most SEARCH_SCAN_ROWS incidents at a time, newest first: a page's
    // nextCursor goes on from where its read stopped (it may hold fewer
    // matches than its limit, or none); the bare array goes on reading, a
    // step at a time with the event loop free between steps, until it has
    // its rows. Either way one search holds the API's one thread (and
    // ingest) for one step at most.
    const parsed = incidentListQuerySchema.safeParse(request.query);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const query = parsed.data;
    const paged = query.paged === "true" || query.cursor !== undefined;
    const searching = query.q !== undefined && query.q !== "";
    const filters: SQL[] = [];
    if (query.acknowledged === "false") {
      filters.push(eq(incidents.acknowledged, false));
    }
    if (query.acknowledged === "true") {
      filters.push(eq(incidents.acknowledged, true));
    }
    if (query.source_ip) filters.push(eq(incidents.sourceIp, query.source_ip));
    if (query.severity) filters.push(eq(incidents.severity, query.severity));
    if (query.type) filters.push(eq(tokens.type, query.type));
    if (query.token_id) filters.push(eq(incidents.tokenId, query.token_id));
    if (searching) filters.push(sql`${searchableEvent()} LIKE ${containsPattern(query.q ?? "")} ESCAPE '\\'`);
    if (query.group_id) filters.push(eq(incidents.groupId, query.group_id));
    if (query.suppressed === "exclude") filters.push(isNull(incidents.suppressedBy));
    if (query.suppressed === "only") filters.push(isNotNull(incidents.suppressedBy));

    /** The rows after `after` (and from `edge` on, when given), up to `limit`, newest first. */
    const read = (after: { at: string; id: string } | null, edge: { seenAt: string; id: string } | undefined, limit: number) => {
      const conditions = [...filters];
      if (after !== null) conditions.push(sql`(${incidents.seenAt}, ${incidents.id}) < (${after.at}, ${after.id})`);
      if (edge !== undefined) conditions.push(sql`(${incidents.seenAt}, ${incidents.id}) >= (${edge.seenAt}, ${edge.id})`);
      return db
        .select({
          id: incidents.id,
          tokenId: incidents.tokenId,
          tokenType: tokens.type,
          tokenConfig: tokens.config,
          severity: incidents.severity,
          acknowledged: incidents.acknowledged,
          event: incidents.event,
          seenAt: incidents.seenAt,
          receivedAt: incidents.receivedAt,
          sourceIp: incidents.sourceIp,
          geo: incidents.geo,
          notes: incidents.notes,
          agentId: incidents.agentId,
          breadcrumb: incidents.breadcrumb,
          groupId: incidents.groupId,
          suppressedBy: incidents.suppressedBy,
          suppressionId: suppressions.id,
          suppressionReason: suppressions.reason,
        })
        .from(incidents)
        .innerJoin(tokens, eq(incidents.tokenId, tokens.id))
        .leftJoin(suppressions, eq(suppressions.id, incidents.suppressedBy))
        .where(conditions.length > 0 ? and(...conditions) : undefined)
        .orderBy(desc(incidents.seenAt), desc(incidents.id))
        .limit(limit)
        .all();
    };
    /**
     * The last of the next SEARCH_SCAN_ROWS incidents after `after` (a walk
     * of incidents_seen_idx alone): a search step reads from there up to
     * `after` and no further. Undefined when fewer are left.
     */
    const searchEdge = (after: { at: string; id: string } | null) =>
      db
        .select({ seenAt: incidents.seenAt, id: incidents.id })
        .from(incidents)
        .where(after === null ? undefined : sql`(${incidents.seenAt}, ${incidents.id}) < (${after.at}, ${after.id})`)
        .orderBy(desc(incidents.seenAt), desc(incidents.id))
        .limit(1)
        .offset(SEARCH_SCAN_ROWS - 1)
        .get();

    let after: { at: string; id: string } | null = null;
    if (query.cursor !== undefined) {
      after = decodeCursor(query.cursor);
      if (after === null) return reply.code(400).send({ error: "bad_cursor", message: new BadCursorError().message });
    }
    // One more than the page: whether a next page exists.
    const want = paged ? query.limit + 1 : query.limit;
    let rows: ReturnType<typeof read>;
    let stoppedAt: { seenAt: string; id: string } | undefined;
    if (!searching) {
      rows = read(after, undefined, want);
    } else if (paged) {
      stoppedAt = searchEdge(after);
      rows = read(after, stoppedAt, want);
    } else {
      rows = [];
      for (;;) {
        const edge = searchEdge(after);
        rows.push(...read(after, edge, want - rows.length));
        if (rows.length >= want || edge === undefined) break;
        after = { at: edge.seenAt, id: edge.id };
        // The thread is free for ingest between two steps.
        await new Promise<void>((resolve) => setImmediate(resolve));
      }
    }
    // Source labels are found as the rows are read, once per request.
    const sources = loadSourceIndex(db, { now: now(), log: request.log });
    // Techniques from the joined token's type and config (attack.ts): no lookup per row.
    const page = rows.slice(0, query.limit);
    const listed = page.map(({ suppressionId, suppressionReason, tokenConfig, ...row }) => ({
      ...row,
      suppression: suppressionOf(suppressionId, suppressionReason),
      event: redactStored(row.event),
      breadcrumb: storedBreadcrumb(row.breadcrumb, row.id, request.log),
      sourceLabels: sourceLabelsFor(sources, row.sourceIp),
      attack: { techniques: incidentTechniques({ tokenType: row.tokenType, tokenConfig, event: row.event }) },
    }));
    if (!paged) return listed;
    const last = page.at(-1);
    if (rows.length > query.limit && last !== undefined) {
      return { incidents: listed, nextCursor: encodeCursor(last.seenAt, last.id) };
    }
    // Fewer matches than the page: every match the search read is here. If
    // it read its whole budget, it goes on after the last row it read, even
    // from a page with no match.
    if (stoppedAt !== undefined) return { incidents: listed, nextCursor: encodeCursor(stoppedAt.seenAt, stoppedAt.id) };
    return { incidents: listed };
  });

  app.get("/api/v1/incidents/:id", { config: { permission: "read" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const row = db
      .select({
        id: incidents.id,
        tokenId: incidents.tokenId,
        tokenType: tokens.type,
        tokenConfig: tokens.config,
        severity: incidents.severity,
        acknowledged: incidents.acknowledged,
        event: incidents.event,
        seenAt: incidents.seenAt,
        receivedAt: incidents.receivedAt,
        sourceIp: incidents.sourceIp,
        geo: incidents.geo,
        notes: incidents.notes,
        throttled: incidents.throttled,
        agentId: incidents.agentId,
        breadcrumb: incidents.breadcrumb,
        groupId: incidents.groupId,
        suppressedBy: incidents.suppressedBy,
        suppressionId: suppressions.id,
        suppressionReason: suppressions.reason,
        agentHostname: agents.hostname,
        agentFound: agents.id,
      })
      .from(incidents)
      .innerJoin(tokens, eq(incidents.tokenId, tokens.id))
      .leftJoin(agents, eq(agents.id, incidents.agentId))
      .leftJoin(suppressions, eq(suppressions.id, incidents.suppressedBy))
      .where(eq(incidents.id, id))
      .get();
    if (!row) return reply.notFound("incident not found");
    const { agentHostname, agentFound, suppressionId, suppressionReason, tokenConfig, ...incident } = row;
    // The reporting agent while its record exists; the id alone stays on
    // the incident after the agent is revoked.
    const agent = agentFound !== null ? { id: agentFound, hostname: agentHostname } : null;
    // One entry per delivery of every alert about this incident (its own and
    // a digest naming it). Only these fields: never the stored payload.
    const deliveries = db
      .select({
        channelId: alertDeliveries.channelId,
        channelLabel: alertChannels.label,
        channelKind: alertChannels.kind,
        kind: alerts.kind,
        status: alertDeliveries.status,
        attempts: alertDeliveries.attempts,
        sentAt: alertDeliveries.sentAt,
        lastError: alertDeliveries.lastError,
        nextAttemptAt: alertDeliveries.nextAttemptAt,
      })
      .from(alerts)
      .innerJoin(alertDeliveries, eq(alertDeliveries.alertId, alerts.id))
      .innerJoin(alertChannels, eq(alertChannels.id, alertDeliveries.channelId))
      .where(eq(alerts.incidentId, id))
      .orderBy(asc(alerts.createdAt), asc(alertDeliveries.createdAt), asc(alertDeliveries.id))
      .all()
      .map((d) => ({ ...d, channelLabel: d.channelLabel ?? d.channelKind }));
    return {
      ...incident,
      suppression: suppressionOf(suppressionId, suppressionReason),
      event: redactStored(incident.event),
      breadcrumb: storedBreadcrumb(incident.breadcrumb, incident.id, request.log),
      sourceLabels: sourceLabelsFor(loadSourceIndex(db, { now: now(), log: request.log }), incident.sourceIp),
      attack: { techniques: incidentTechniques({ tokenType: incident.tokenType, tokenConfig, event: incident.event }) },
      agent,
      alerts: deliveries,
    };
  });

  // The one way a captured credential leaves the API (vault.ts). Limited
  // per principal on top of the global per-address limit; the reply is
  // never cached, and neither the audit row nor any log line holds a value.
  // The audit row of a reveal is written before the values are sent, and a
  // failure to write it is a 500 that sends none. A console session must
  // have confirmed its key within 5 minutes (stepUp, route-access.ts).
  // Shared with the breadcrumb reveal (reveal-limit.ts): one budget for all reveals.
  const revealLimit = revealLimiter(app);
  app.post(
    "/api/v1/incidents/:id/reveal",
    // auditTarget: a refusal's row names the incident, as the reveal's own does.
    { config: { permission: "credentials:reveal", audit: "credential.reveal", auditTarget: "incident", stepUp: true } },
    async (request, reply) => {
      reply.header("cache-control", "no-store");
      const { id } = request.params as { id: string };
      request.audit.target = { type: "incident", id };
      const limit = await revealLimit(request);
      if (!limit.isAllowed && limit.isExceeded) {
        reply.header("retry-after", String(limit.ttlInSeconds));
        return reply.code(429).send({ error: "rate_limited" });
      }
      let result: ReturnType<typeof revealSecrets>;
      try {
        result = revealSecrets(db, sealer, id);
      } catch (err) {
        if (!(err instanceof UnreadableSecretError)) throw err;
        app.log.error(err.ref, "a captured credential could not be opened");
        return reply.code(500).send({ error: "secret_unreadable" });
      }
      switch (result.status) {
        // Each refusal has its own stable code, as 410, 429 and 500 do here.
        case "not_found":
          return reply.code(404).send({ error: "not_found", message: "incident not found" });
        case "nothing_captured":
          return reply.code(404).send({ error: "nothing_captured", message: "nothing was captured for this incident" });
        case "expired":
          return reply.code(410).send({ error: "expired" });
        case "ok": {
          request.audit.detail = { names: Object.keys(result.secrets) };
          // A reveal is always audited: its row is written here, before any
          // value is sent, and a reveal that cannot be recorded sends none.
          let recorded = false;
          try {
            recorded = request.recordAuditNow(200);
          } catch (err) {
            request.log.error(
              { err, route: request.routeOptions.url ?? null },
              "audit log write failed: nothing was revealed",
            );
          }
          if (!recorded) {
            return reply.code(500).send({
              error: "audit_unavailable",
              message: "The reveal could not be recorded in the audit log, so nothing was revealed.",
            });
          }
          // Entries whose value the retention sweep deleted are named apart.
          return reply.send(
            result.expired.length > 0 ? { secrets: result.secrets, expired: result.expired } : { secrets: result.secrets },
          );
        }
      }
    },
  );

  // Operator triage notes (free text, replaces on each PATCH).
  app.patch("/api/v1/incidents/:id/notes", { config: { permission: "incidents:triage", audit: "incident.notes" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const parsed = incidentNotesSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const result = db
      .update(incidents)
      .set({ notes: parsed.data.notes })
      .where(eq(incidents.id, id))
      .run();
    if (result.changes === 0) return reply.notFound("incident not found");
    return reply.send({ ok: true });
  });

  // Acknowledging keeps each group's unacknowledged count with its
  // incidents (triage/groups.ts); one already acknowledged is answered ok.
  app.patch("/api/v1/incidents/:id/ack", { config: { permission: "incidents:triage", audit: "incident.ack" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    // null: no such incident; else how many it acknowledged (0 or 1).
    const changed = db.transaction((tx) => {
      if (!tx.select({ id: incidents.id }).from(incidents).where(eq(incidents.id, id)).get()) return null;
      return acknowledgeIncidents(tx, [id]);
    });
    if (changed === null) return reply.notFound("incident not found");
    if (changed > 0) onAcknowledged();
    return reply.send({ ok: true });
  });

  // Bulk triage: acknowledge up to 500 incidents in one call.
  app.post("/api/v1/incidents/bulk-ack", { config: { permission: "incidents:triage", audit: "incident.bulk_ack" } }, async (request, reply) => {
    const parsed = incidentBulkAckSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    // `updated`: the incidents this call acknowledged (not those already acknowledged).
    const updated = db.transaction((tx) => acknowledgeIncidents(tx, parsed.data.ids));
    if (updated > 0) onAcknowledged();
    return reply.send({ ok: true, updated });
  });

  app.get("/api/v1/tokens/:id/internal-config", { config: { scope: "internal" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const row = db
      .select({ type: tokens.type, config: tokens.config, status: tokens.status })
      .from(tokens)
      .where(eq(tokens.id, id))
      .get();
    if (!row || row.status !== "active") return reply.notFound();
    return { type: row.type, config: row.config };
  });

  // Internal: gateway serves cloned pages from here.
  app.get("/api/v1/tokens/:id/internal-page", { config: { scope: "internal" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const token = db
      .select({ type: tokens.type, status: tokens.status })
      .from(tokens)
      .where(eq(tokens.id, id))
      .get();
    if (!token || token.status !== "active" || token.type !== "cloned_website") {
      return reply.notFound();
    }
    const file = db
      .select()
      .from(tokenFiles)
      .where(and(eq(tokenFiles.tokenId, id), eq(tokenFiles.idx, 0)))
      .get();
    if (!file) return reply.notFound();
    reply.header("content-type", file.contentType);
    return reply.send(Buffer.from(file.data, "base64"));
  });

  // Internal: gateway serves custom_image uploads from here.
  app.get("/api/v1/tokens/:id/internal-image", { config: { scope: "internal" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const token = db
      .select({ type: tokens.type, status: tokens.status })
      .from(tokens)
      .where(eq(tokens.id, id))
      .get();
    if (!token || token.status !== "active" || token.type !== "custom_image") {
      return reply.notFound();
    }
    const file = db
      .select()
      .from(tokenFiles)
      .where(and(eq(tokenFiles.tokenId, id), eq(tokenFiles.idx, 0)))
      .get();
    if (!file) return reply.notFound();
    reply.header("content-type", file.contentType);
    return reply.send(Buffer.from(file.data, "base64"));
  });

  app.get("/api/v1/tokens/:id/incidents", { config: { permission: "read" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    // The token is joined for the techniques (attack.ts), left: an incident
    // stored while foreign keys were off can outlive it, and lists none.
    const rows = db
      .select({ incident: incidents, tokenType: tokens.type, tokenConfig: tokens.config })
      .from(incidents)
      .leftJoin(tokens, eq(tokens.id, incidents.tokenId))
      .where(eq(incidents.tokenId, id))
      .orderBy(desc(incidents.seenAt))
      .limit(200)
      .all();
    const sources = loadSourceIndex(db, { now: now(), log: request.log });
    return rows.map(({ incident: { breadcrumbId: _id, ...row }, tokenType, tokenConfig }) => ({
      ...row,
      event: redactStored(row.event),
      breadcrumb: storedBreadcrumb(row.breadcrumb, row.id, request.log),
      sourceLabels: sourceLabelsFor(sources, row.sourceIp),
      attack: { techniques: incidentTechniques({ tokenType, tokenConfig, event: row.event }) },
    }));
  });

  // Which refused agent reports get an audit row (RefusalAudit): one a
  // minute per agent and token id, five a minute per agent, the rest counted.
  const reportRefusals = new RefusalAudit();
  // Agents already told, in the log, that their `critical` was recorded as
  // `high`: one line per agent per process. Bounded: past the cap it starts
  // over, and an agent may be named again.
  const toldCritical = new Set<string>();
  // Reports refused because their agent waits for approval: not audited
  // (the agent keeps them in its spool and sends them again, so each would be
  // counted many times); a count is logged at most once a minute.
  let pendingRefused = 0;
  let pendingLoggedAt: number | null = null;
  const pendingReportRefused = (log: { info: (msg: string) => void }, at: number) => {
    pendingRefused += 1;
    if (pendingLoggedAt !== null && at >= pendingLoggedAt && at - pendingLoggedAt < PENDING_REPORT_LOG_INTERVAL_MS) return;
    pendingLoggedAt = at;
    log.info(`${pendingRefused} report(s) from agents waiting for approval refused (agent_pending)`);
    pendingRefused = 0;
  };
  // A failed group join is logged at most once a minute, by the error's
  // class: the message of a database error may quote a value.
  let groupJoinWarnedAt: number | null = null;
  // A failed suppression lookup likewise: the incident then alerts as it would have.
  let suppressionWarnedAt: number | null = null;
  const suppressionLookupFailed = (log: { warn: (obj: object, msg: string) => void }, err: unknown, at: number) => {
    if (
      suppressionWarnedAt !== null &&
      at >= suppressionWarnedAt &&
      at - suppressionWarnedAt < SUPPRESSION_LOOKUP_WARN_INTERVAL_MS
    ) {
      return;
    }
    suppressionWarnedAt = at;
    log.warn(
      { errorClass: err instanceof Error ? err.constructor.name : typeof err },
      "the suppression lookup failed for an incident; it is treated as not suppressed and alerts",
    );
  };
  const groupJoinFailed = (log: { warn: (obj: object, msg: string) => void }, err: unknown, at: number) => {
    if (groupJoinWarnedAt !== null && at >= groupJoinWarnedAt && at - groupJoinWarnedAt < GROUP_JOIN_WARN_INTERVAL_MS) return;
    groupJoinWarnedAt = at;
    log.warn(
      { errorClass: err instanceof Error ? err.constructor.name : typeof err },
      "an incident could not join its group; it is recorded ungrouped, and a worker tick groups it",
    );
  };
  /**
   * One reported event, judged and recorded: the whole of what
   * POST /api/v1/incidents does with its body once it parses, and what the
   * batch route does with each of its events. `request` is the caller's
   * (its principal, address, log and audit). `write` opens what the event's
   * writes run in and runs them there, at most once: the single route's own
   * transaction, or a savepoint of the batch's. What comes before it only
   * reads, but for an agent's refused report (its audit row and alert,
   * written at once). Throws what the write throws, unless a duplicate raced
   * it. The caller nudges the worker (pipeline.afterCommit) once what
   * `write` opened has committed. `tokenRows`, when given, holds the token
   * rows this caller has read already: the batch's, inside its one
   * transaction, where no other writer can change them.
   */
  const ingestEvent = (
    request: FastifyRequest,
    report: IncidentReport,
    write: WriteScope,
    tokenRows?: Map<string, TokenRow | undefined>,
  ): IngestResult => {
    const eventRecord = report.event as Record<string, unknown>;

    // Only an agent's own credential takes the agent path: its severity
    // stands and the token's trigger rules are not asked. It may report
    // only against a token it was given, checked before the token is
    // looked up, so its answers say nothing about which ids exist (a
    // bound token since deleted is refused the same way) or which
    // eventIds were seen. Any other caller's event is judged by the
    // token's rules, whatever its detail says.
    const principal = request.principal;
    const agentId = principal?.kind === "agent" ? principal.id : null;
    // An agent waiting for approval runs nothing the console gave it: its
    // reports are refused before the binding check (decision 10).
    if (agentId !== null && db.select({ approval: agents.approval }).from(agents).where(eq(agents.id, agentId)).get()?.approval === "pending") {
      pendingReportRefused(request.log, now());
      request.audit.unrecordedRefusal = "agent_pending";
      return { status: "rejected", code: "agent_pending" };
    }
    const tokenRow = (id: string): TokenRow | undefined => {
      if (tokenRows?.has(id)) return tokenRows.get(id);
      const row = db.select().from(tokens).where(eq(tokens.id, id)).get();
      tokenRows?.set(id, row);
      return row;
    };
    const token =
      agentId !== null && !isTokenAssigned(db, agentId, report.tokenId)
        ? undefined
        : tokenRow(report.tokenId);
    if (agentId !== null && !token) {
      const at = now();
      // Fixed-size keys: the agent id is ours, the token id at most
      // TOKEN_ID_MAX_LENGTH characters.
      const audit = reportRefusals.admit(agentId, `${agentId}\n${report.tokenId}`, at);
      if (audit.write) {
        recordAudit(
          db,
          {
            actor: actorOf(principal),
            action: "agent.report_refused",
            outcome: "denied",
            target: { type: "token", id: report.tokenId },
            sourceIp: request.ip,
            ...(audit.suppressed > 0 ? { detail: { suppressed: audit.suppressed } } : {}),
          },
          new Date(at),
        );
      }
      // A system alert on every refusal, audited or not: the monitor
      // bounds it (once an hour per agent host).
      monitor.reportRefused({ id: agentId, hostname: principal?.label ?? agentId }, report.tokenId, at);
      return { status: "rejected", code: "token_not_assigned" };
    }
    if (!token || token.status !== "active") {
      return { status: "rejected", code: "unknown_token" };
    }

    // A cloud decoy's events: the token's provider, and (gateway and
    // console callers) the API's judgement of the event.
    const cloudProvider = isCloudTokenType(token.type) ? CLOUD_TOKEN_PROVIDER[token.type] : null;
    let cloud: Omit<CloudJudgement, "armedKeyId"> | null = null;
    let severity: IncidentSeverity;
    if (agentId !== null) {
      // An agent key may report low, medium or high. Only the API raises
      // an incident to critical, so a key taken from one host cannot give
      // an event it made up the top level. A reported critical is
      // recorded as high rather than refused: the agent drops a report
      // the API answers with a 4xx, and the event would be lost.
      severity = report.severity === "critical" ? "high" : report.severity;
      if (report.severity === "critical" && !toldCritical.has(agentId)) {
        if (toldCritical.size >= MAX_TOLD_CRITICAL) toldCritical.clear();
        toldCritical.add(agentId);
        app.log.warn(`agent ${agentId} reported severity critical; recorded as high`);
      }
    } else {
      // The gateway forwards candidate events; the token's own type rules
      // are authoritative for whether this event is really a hit.
      const def = getTokenType(token.type as Parameters<typeof getTokenType>[0]);
      // A cloud event's presented secret is checked for the gateway's own
      // principal only (F0_INTERNAL_SECRET): a console key that read the
      // module, an open-mode caller, could otherwise make a critical
      // key_used by hand; theirs is not_checked, a probe. The compare runs
      // inside the cloud store, and the rule sees only the verdict.
      let verdict: CloudSecretVerdict = "not_checked";
      if (cloudProvider !== null && principal?.kind === "gateway") {
        verdict = cloudSecretVerdict(db, sealer, token.id, presentedSecret(eventRecord), {
          warn: (m) => request.log.warn(m),
        });
      }
      const ctx: MatchContext = verdict === "not_checked" ? {} : { cloudSecret: verdict };
      let match: ReturnType<NonNullable<typeof def>["matchTrigger"]> | undefined;
      try {
        match = def?.matchTrigger(report.event as never, token.id, ctx);
      } catch (err) {
        // A rule that throws on this event has not matched it: answering
        // 5xx would make the gateway retry the same event. The log names
        // the rule and the error's class, never the event.
        request.log.warn(
          { tokenType: token.type, errorClass: err instanceof Error ? err.constructor.name : typeof err },
          "token trigger rule failed on an event; treated as no match",
        );
        match = undefined;
      }
      if (!def || !match?.matched) {
        return { status: "rejected", code: "no_match" };
      }
      severity = match.severity;
      if (cloudProvider !== null) {
        // Only a matched secret makes a key_used (the rule says so too).
        const keyUsed = match.outcome === "key_used" && verdict === "matched";
        if (!keyUsed && severity === "critical") severity = "low";
        cloud = {
          provider: cloudProvider,
          outcome: keyUsed ? "key_used" : "probe",
          verdict,
          stated: keyUsed ? match.stated : undefined,
        };
      }
    }

    // Idempotency: a retried event (same eventId on the same token) answers
    // with the incident already recorded.
    const eventId = report.eventId ?? null;
    const findDuplicate = () =>
      eventId === null
        ? undefined
        : db
            .select({ id: incidents.id })
            .from(incidents)
            .where(and(eq(incidents.tokenId, token.id), eq(incidents.eventId, eventId)))
            .get();
    const existing = findDuplicate();
    if (existing) return { status: "duplicate", incidentId: existing.id };

    const incidentId = `inc_${Date.now().toString(36)}${Math.random()
      .toString(36)
      .slice(2, 8)}`;
    const receivedAt = new Date(now());
    // Only an agent may say it lost a captured value; any other sender's
    // `captured` list is dropped here (vault.ts).
    let reported: Record<string, unknown> = acceptSentCaptured({ ...eventRecord }, agentId !== null);
    // A cloud token's event carries the API's judgement (cloud/ingest.ts):
    // the outcome and the verdict in `detail`, and on a key_used the
    // cloud's own caller as the source and its time as the event's, the
    // gateway's address kept as `detail.cloud.forwarder`, and the event's
    // provider identity for the duplicate check below. An agent's event
    // on a cloud token says only that no secret was checked.
    let callerIp: string | null | undefined;
    let eventKey: string | null = null;
    let rawTime: unknown = eventRecord["timestamp"];
    if (cloudProvider !== null) {
      if (agentId !== null) {
        reported = agentCloudEvent(reported, cloudProvider);
      } else if (cloud !== null) {
        // The armed key's id is no secret (the token's status shows it).
        const armedKeyId = cloud.outcome === "key_used" ? (cloudStatus(db, token.id)?.keyId ?? null) : null;
        const judged = judgedCloudEvent(reported, { ...cloud, armedKeyId });
        reported = judged.event;
        callerIp = judged.callerIp;
        eventKey = judged.eventKey;
        if (cloud.stated?.time) rawTime = cloud.stated.time;
      }
    }
    // Within the trusted window (7 days back, 5 minutes ahead), else the
    // ingest time: the cloud event's own time for a key_used.
    const eventTime = resolveEventTime(rawTime, receivedAt);
    // Captured credentials leave the event here, whoever sent it: the
    // incident row, its alert and every reader get the redacted event,
    // and the values go to the vault in the same transaction. Only the API
    // says what was captured: a `captured` list the sender supplied was
    // dropped above but for an agent's lost entries, which carry no value
    // and prove nothing (splitCaptured merges them in). A presented cloud
    // secret (`detail.cloud_secret`, the `x-api-key` header) is dropped
    // here too, from every event, and stored nowhere.
    const { event: storedEvent, secrets } = splitCaptured(reported);
    // Extract + enrich the source IP once at ingest; the event JSON stays
    // the authoritative full record. A key_used's source is the caller its
    // cloud event states, or unknown (null), never another field's hint.
    const sourceIp = callerIp !== undefined ? callerIp : (extractSourceIp(storedEvent) ?? null);
    const geoInfo = sourceIp ? geo.lookup(sourceIp) : null;
    // Which breadcrumb the captured credential came from (Plan call 9:
    // agent reports only; a console key could otherwise test passwords).
    // From the secrets in memory, before the transaction and outside it:
    // reads only, bounded per incident (breadcrumbs/attribute.ts), and
    // after the duplicate check, so a repeated event does no work. A
    // password proof makes the incident critical, and the throttle sees
    // it so; a user-name link leaves the agent's severity. A failure is
    // logged without a value and the incident is recorded unattributed.
    // A key_used (the gateway's own event with the token's ingest secret,
    // and nothing else) is linked to the cloud breadcrumb that planted the
    // key, if one did: by the token alone, one indexed read, no secret
    // (attributeCloudKey). A probe never looks; neither path opens the
    // other (an agent's event is never a key_used).
    const keyUsed = cloud?.outcome === "key_used";
    const storedDetail = storedEvent["detail"];
    const link: IncidentBreadcrumb | null =
      agentId === null
        ? keyUsed
          ? attributeCloudKey(db, token.id, attributionDeps, { warn: (m) => request.log.warn(m) })
          : null
        : attribute(
            db,
            sealer,
            breadcrumbKey,
            {
              tokenId: token.id,
              detail:
                typeof storedDetail === "object" && storedDetail !== null && !Array.isArray(storedDetail)
                  ? (storedDetail as Record<string, unknown>)
                  : {},
              secrets,
            },
            attributionDeps,
            { warn: (m) => request.log.warn(m) },
          );
    if (link?.match === "password") severity = "critical";
    // One transaction: the incident, its secrets, the throttle decision
    // and its alert commit together or not at all.
    // A verified cloud event the cloud delivered before (the Azure alert
    // posts each sign-in twice; a provider retries) answers as a duplicate
    // and records nothing: checked and recorded in this transaction, by
    // the provider's identity, for key_used events only, so a probe never
    // collides with or suppresses one.
    const recordedBefore = () => (eventKey === null ? null : cloudEventRecorded(db, token.id, eventKey));
    const seen: { id: string | null } = { id: null };
    try {
      write((tx) => {
        if (eventKey !== null) {
          seen.id = cloudEventRecorded(tx, token.id, eventKey);
          if (seen.id !== null) return;
        }
        // A suppression holds back the alert, never the incident: a
        // suppressed incident is recorded and grouped (unacknowledged) but
        // never reaches the throttle, a digest or any channel. The severity
        // is final here (a password proof included), and a critical one is
        // never suppressed. A lookup that fails means "not suppressed".
        let suppressedBy: string | null = null;
        try {
          suppressedBy =
            matchSuppression(tx, {
              sourceIp,
              tokenTags: storedTags(token.tags),
              tokenType: token.type,
              severity,
              at: receivedAt.toISOString(),
            })?.id ?? null;
        } catch (err) {
          // An error that ended the transaction itself (SQLITE_FULL,
          // IOERR, NOMEM, INTERRUPT) is not a failed lookup: what follows
          // would be written outside it. It fails the request (no row).
          if (!(db as unknown as { $client: { inTransaction: boolean } }).$client.inTransaction) throw err;
          suppressionLookupFailed(request.log, err, now());
        }
        // A suppressed incident is not throttled: it never reached the throttle.
        let throttled = false;
        if (suppressedBy === null) {
          ({ throttled } = pipeline.recordIncident(tx, {
            incidentId,
            tokenId: token.id,
            tokenType: token.type,
            tokenConfig: token.config,
            tokenTags: storedTags(token.tags),
            severity,
            sourceIp,
            seenAt: eventTime,
            receivedAt: receivedAt.toISOString(),
            event: storedEvent,
            // Names the host whose agent reported it: an event an agent
            // made up must not pass for a gateway hit with those told.
            ...(agentId !== null ? { agent: { id: agentId, hostname: principal?.label ?? agentId } } : {}),
            ...(link !== null ? { breadcrumb: link } : {}),
            // Past the throttle once per token and source an hour, up to a ceiling (alerts/pipeline.ts).
            ...(keyUsed ? { keyUsed: true } : {}),
          }));
        }
        // An agent's event on a cloud breadcrumb's reference token: its
        // sensor watches only a file it planted, so the file was written,
        // and the cloud token stays held (breadcrumbs/store.ts, write_state).
        if (agentId !== null) noteBreadcrumbTriggered(tx, token.id, agentId);
        // The incident's group, in a savepoint: a join that throws is
        // rolled back alone and the incident is recorded ungrouped, for a
        // worker tick to place (groupUngrouped). Grouping never costs an
        // incident or its alert.
        let groupId: string | null = null;
        try {
          groupId = tx.transaction((sp) =>
            joinGroup(sp, {
              incidentId,
              tokenId: token.id,
              sourceKey: groupSourceKey(sourceIp, agentId),
              seenAt: eventTime,
              receivedAt: receivedAt.toISOString(),
              severity,
              acknowledged: false,
              suppressed: suppressedBy !== null,
            }),
          );
        } catch (err) {
          // An error that ended the transaction itself (SQLITE_FULL,
          // IOERR, NOMEM, INTERRUPT, RAISE(ROLLBACK)) is no failed join:
          // the incident would be written outside it, without its alert.
          // It fails the request, with nothing written; the sender retries.
          if (!(db as unknown as { $client: { inTransaction: boolean } }).$client.inTransaction) throw err;
          groupJoinFailed(request.log, err, now());
          // Placed by the repair pass at the worker's next tick, once this commits.
          requestGroupRepair(db);
        }
        tx.insert(incidents)
          .values({
            id: incidentId,
            tokenId: token.id,
            severity,
            event: storedEvent,
            seenAt: eventTime,
            receivedAt: receivedAt.toISOString(),
            eventId,
            sourceIp,
            geo: geoInfo,
            country: geoInfo?.country ?? null,
            throttled,
            agentId,
            breadcrumb: link,
            breadcrumbId: link?.id ?? null,
            groupId,
            suppressedBy,
          })
          .run();
        if (eventKey !== null) recordCloudEvent(tx, token.id, eventKey, incidentId);
        storeSecrets(tx, sealer, incidentId, secrets, receivedAt.toISOString());
        // The gateway's and agents' reports are not audited one by one; a
        // console key's or the admin token's is, with the incident. (Open
        // mode's anonymous is not: it cannot be told from the gateway.)
        const p = request.principal;
        if (p && (p.kind === "key" || p.kind === "env_admin")) {
          recordAudit(
            tx,
            {
              actor: actorOf(p),
              action: "incident.create",
              outcome: "ok",
              target: { type: "incident", id: incidentId },
              sourceIp: request.ip,
              detail: { tokenId: token.id },
            },
            receivedAt,
          );
        }
      });
    } catch (err) {
      // Two retries can race past the lookup; the unique index settles it
      // and the rollback takes the alert and throttle change with it.
      const raced = findDuplicate()?.id ?? recordedBefore();
      if (raced) return { status: "duplicate", incidentId: raced };
      throw err;
    }
    if (seen.id !== null) return { status: "duplicate", incidentId: seen.id };
    return { status: "recorded", incidentId, severity };
  };

  app.post(
    "/api/v1/incidents",
    {
      // Fastify answers 413 from the content length (or once the body passes
      // it) before the handler runs; no sender needs more (the agent spools
      // at most 64 KiB an event, the gateway's events are smaller still).
      bodyLimit: INCIDENT_BODY_LIMIT,
      config: { scope: ["internal", "agent"], permission: "tokens:write" },
    },
    async (request, reply) => {
      // The gateway's forwarded events, agents' reports, and a console
      // key's (tokens:write) hand-made ones.
      // A tokenId longer than any token id is a 400 for every caller, before
      // any lookup; the event's fields senders read are checked for every
      // event (incidentReportSchema).
      const parsed = incidentReportSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
      }
      const result = ingestEvent(request, parsed.data, (fn) => db.transaction(fn));
      switch (result.status) {
        case "recorded":
          // ingestEvent's write was this route's own transaction: committed.
          pipeline.afterCommit();
          if (result.severity === "critical") onCriticalCommitted();
          return reply.code(201).send({ id: result.incidentId });
        case "duplicate":
          return reply.code(200).send({ id: result.incidentId, duplicate: true });
        case "rejected":
          switch (result.code) {
            case "agent_pending":
              return reply.code(403).send({ error: "agent_pending", message: "this agent waits for approval in the console" });
            case "token_not_assigned":
              return reply.code(422).send({ error: "token_not_assigned" });
            case "unknown_token":
              return reply.notFound("no active token for this incident");
            case "no_match":
              return reply.notFound("event does not match this token's triggers");
          }
      }
    },
  );

  // The gateway's events, up to INCIDENT_BATCH_MAX at once: one transaction
  // (one commit, one fsync) for them all, each event in a savepoint of its
  // own and given exactly what POST /api/v1/incidents would have given it
  // alone, in the order sent; an earlier event of the batch is seen by a
  // later one as a committed one would be (a repeated eventId is a
  // duplicate). An event whose ingest throws is rolled back alone, with all
  // it wrote, and answered `internal`. An error that ends the transaction
  // itself (SQLITE_FULL, IOERR, RAISE(ROLLBACK)) has taken every event with
  // it: the batch fails whole (500), nothing of it recorded, and the gateway
  // sends it again. The gateway alone: its key is on the rate limiter's
  // allow list (server.ts), and no other caller may reach that through here.
  app.post(
    "/api/v1/incidents/batch",
    {
      // 413 above it, from the content length, before the handler runs.
      bodyLimit: INCIDENT_BATCH_BODY_LIMIT,
      config: { scope: "internal" },
    },
    async (request, reply) => {
      // The scope admits the gateway, and open mode's anonymous caller,
      // which is not the gateway (it has no key at all).
      if (request.principal?.kind !== "gateway") {
        return reply.code(403).send({ error: "gateway_only", message: "only the gateway sends batches; post events one by one" });
      }
      const envelope = incidentBatchEnvelopeSchema.safeParse(request.body);
      if (!envelope.success) {
        return reply.badRequest(envelope.error.issues.map((i) => i.message).join("; "));
      }
      const client = (db as unknown as { $client: { inTransaction: boolean } }).$client;
      const results: IncidentBatchResult[] = [];
      // The token rows read so far, inside the one transaction: no other
      // writer can change them before it ends, and ingest writes none.
      const tokenRows = new Map<string, TokenRow | undefined>();
      // IMMEDIATE: the write lock is taken at BEGIN, so busy_timeout covers
      // a second writer on the file (a DEFERRED one that read first would
      // fail at its first write with SQLITE_BUSY_SNAPSHOT, every event
      // answered internal).
      db.transaction((batch) => {
        for (const raw of envelope.data.events) {
          // Each event is checked as the single route checks its body: no
          // larger than that route takes (its 413), then the same schema.
          if (Buffer.byteLength(JSON.stringify(raw), "utf8") > INCIDENT_BODY_LIMIT) {
            results.push({ status: "rejected", code: "too_large" });
            continue;
          }
          const parsed = incidentReportSchema.safeParse(raw);
          if (!parsed.success) {
            results.push({ status: "rejected", code: "invalid" });
            continue;
          }
          let result: IncidentBatchResult;
          try {
            result = batchResultOf(ingestEvent(request, parsed.data, (fn) => batch.transaction(fn), tokenRows));
          } catch (err) {
            // Its savepoint is rolled back (drizzle's tx.transaction), with
            // every row it wrote: the incident, its secrets, the throttle
            // change, the alert and its deliveries, the group join. The log
            // names the error's class: a database error's message may quote
            // a value.
            if (!client.inTransaction) throw err;
            request.log.error(
              { errorClass: err instanceof Error ? err.constructor.name : typeof err, tokenId: parsed.data.tokenId },
              "an event of a batch failed to ingest; it was rolled back alone and answered internal",
            );
            result = { status: "rejected", code: "internal" };
          }
          // Whatever answered, the batch's transaction must still be open:
          // else what follows would be written outside it, and what came
          // before was rolled back though answered recorded.
          if (!client.inTransaction) throw new Error("the batch's transaction ended while an event was ingested");
          results.push(result);
        }
      }, { behavior: "immediate" });
      // Refusals that mean the gateway and the API disagree about an event's
      // shape (caps, versions): the single route's request log shows each
      // 400 and 413; here, one line a batch, by count, never the events.
      const invalid = results.filter((r) => r.status === "rejected" && r.code === "invalid").length;
      const tooLarge = results.filter((r) => r.status === "rejected" && r.code === "too_large").length;
      if (invalid + tooLarge > 0) {
        request.log.warn({ invalid, tooLarge, events: results.length }, "a batch carried events refused as invalid or too large");
      }
      // The batch's transaction has committed: what it recorded stands.
      if (results.some((r) => r.status === "recorded")) pipeline.afterCommit();
      if (results.some((r) => r.status === "recorded" && r.severity === "critical")) onCriticalCommitted();
      return reply.code(200).send({ results });
    },
  );
}

/**
 * An ingest result as the batch answers it. The agent's codes never arise
 * (the batch is the gateway's alone); were one to, it is no answer the
 * batch documents, and it is answered `internal`.
 */
function batchResultOf(result: IngestResult): IncidentBatchResult {
  if (result.status !== "rejected") return result;
  switch (result.code) {
    case "unknown_token":
    case "no_match":
      return { status: "rejected", code: result.code };
    case "agent_pending":
    case "token_not_assigned":
      return { status: "rejected", code: "internal" };
  }
}

/** An incident's suppression as the read shapes give it (a left join on `suppressed_by`): null when none. */
function suppressionOf(id: string | null, reason: string | null): { id: string; reason: string } | null {
  return id !== null && reason !== null ? { id, reason } : null;
}

/** Incidents whose unreadable link was logged already (storedBreadcrumb). */
const warnedLinks = new Set<string>();
const MAX_WARNED_LINKS = 1000;

/**
 * An incident's stored breadcrumb link as the read shapes give it: checked
 * against the shared schema (keys it does not name are dropped), null when
 * there is none or the stored value is not one; that is logged with the
 * incident's id and the checks that failed, once per incident while the
 * process runs (list reads would repeat it on every page).
 */
function storedBreadcrumb(value: unknown, incidentId: string, log: { warn: (msg: string) => void }): IncidentBreadcrumb | null {
  if (value === null || value === undefined) return null;
  const parsed = incidentBreadcrumbSchema.safeParse(value);
  if (parsed.success) return parsed.data;
  // Where and which check, never a value: the link holds an agent's host name.
  const reasons = parsed.error.issues
    .slice(0, 3)
    .map((i) => `${i.path.length > 0 ? i.path.join(".") : "link"}: ${i.code === "custom" ? i.message : i.code}`)
    .join("; ");
  if (!warnedLinks.has(incidentId)) {
    // Bounded: past the cap it starts over, and an incident may be named again.
    if (warnedLinks.size >= MAX_WARNED_LINKS) warnedLinks.clear();
    warnedLinks.add(incidentId);
    log.warn(`incident ${incidentId}: its stored breadcrumb link is not one (${reasons}); answered as none`);
  }
  return null;
}

function isTokenAssigned(db: Db, agentId: string, tokenId: string): boolean {
  return (
    db
      .select({ tokenId: agentTokens.tokenId })
      .from(agentTokens)
      .where(and(eq(agentTokens.agentId, agentId), eq(agentTokens.tokenId, tokenId)))
      .get() !== undefined
  );
}

function gatewayOriginFor(_tokenId: string): string {
  const baseDomain = process.env.F0_TOKEN_DOMAINS?.split(",")[0]?.trim() ?? "tokens.example.com";
  return process.env.F0_GATEWAY_ORIGIN ?? `https://${baseDomain}`;
}

/**
 * Which of `ids` a sensor of any agent lists in its config's `tokens` (a
 * winlog sensor, enabled or not), with those agents. Such a token is not
 * hard-deleted: the sensor would still be delivered its account and watch
 * it, the agent's report on it would be refused as one it was not given
 * (a system alert saying the host may be compromised), and every later
 * save of that agent's sensors refused as naming no token. A config SQLite
 * cannot read as JSON lists nothing.
 */
function directoryTokensWatched(db: Db, ids: readonly string[]): Map<string, { id: string; hostname: string }[]> {
  const wanted = new Set(ids);
  const out = new Map<string, { id: string; hostname: string }[]>();
  const rows = db
    .select({ config: agentSensors.config, agentId: agents.id, hostname: agents.hostname })
    .from(agentSensors)
    .innerJoin(agents, eq(agents.id, agentSensors.agentId))
    .where(sql`json_valid(${agentSensors.config}) AND json_type(${agentSensors.config}, '$.tokens') = 'array'`)
    .orderBy(asc(agents.hostname), asc(agents.id))
    .all();
  for (const row of rows) {
    const listed = (row.config as { tokens?: unknown }).tokens;
    if (!Array.isArray(listed)) continue;
    for (const t of listed) {
      if (typeof t !== "string" || !wanted.has(t)) continue;
      const by = out.get(t) ?? [];
      if (!by.some((a) => a.id === row.agentId)) by.push({ id: row.agentId, hostname: row.hostname });
      out.set(t, by);
    }
  }
  return out;
}

/** The 409 directory_token_watched's sentence: the tokens, and the agents whose winlog sensor lists them. */
function watchedRefusal(watched: Map<string, { id: string; hostname: string }[]>): string {
  const ids = [...watched.keys()];
  const agentsById = new Map<string, string>();
  for (const by of watched.values()) for (const a of by) agentsById.set(a.id, `${hostLabel(a.hostname)} (${a.id})`);
  const names = [...agentsById.values()];
  const one = ids.length === 1;
  return (
    `${one ? "this token is" : "these tokens are"} listed by the winlog sensor of ` +
    `${names.length === 1 ? "agent" : "agents"} ${names.join(", ")}, which still ${names.length === 1 ? "watches" : "watch"} ` +
    `${one ? "its account" : "their accounts"}: remove ${one ? "it" : "them"} from the sensor first, then delete ` +
    `${one ? "it" : "them"}; nothing was deleted (${ids.join(", ")})`
  );
}

/**
 * Hard delete: token + its files + its incident history + its throttle
 * state + its review-due alert's hourly limit. Alerts already in the outbox
 * are snapshots and are still delivered.
 */
function hardDeleteToken(db: Db, id: string): void {
  db.delete(incidents).where(eq(incidents.tokenId, id)).run();
  db.delete(alertThrottle).where(eq(alertThrottle.tokenId, id)).run();
  db.delete(pipelineState).where(eq(pipelineState.key, systemAlertLimitKey("token_review_due", id))).run();
  db.delete(tokenFiles).where(eq(tokenFiles.tokenId, id)).run();
  // A cloud decoy's secrets go with its token, and so does the key in the
  // stored file of every (final) cloud breadcrumb that carried it.
  deleteCloudDecoy(db, id);
  clearCloudBreadcrumbFiles(db, id);
  db.delete(tokens).where(eq(tokens.id, id)).run();
  forgetDecoyHash(id);
}

export function generateContextFor(tokenId: string, config: Record<string, unknown>) {
  const baseDomain = process.env.F0_TOKEN_DOMAINS?.split(",")[0]?.trim() ?? "tokens.example.com";
  const gatewayOrigin = process.env.F0_GATEWAY_ORIGIN ?? `https://${baseDomain}`;
  return {
    tokenId,
    baseDomain,
    gatewayOrigin,
    config,
  };
}

/** Website clone's time limit, all redirect hops together. Its body cap is net-guard's (5 MiB). */
const CLONE_TIMEOUT_MS = 10_000;

type ClonePage =
  | { ok: true; html: string }
  | { ok: false; error: string; refused?: CloneRefusal };

/**
 * Fetch a clone target through the SSRF guard (net-guard.ts). Loopback,
 * private and link-local targets are refused unless F0_CLONE_ALLOW_PRIVATE=1.
 *
 * Trade-offs, accepted (a caller needs `tokens:write`):
 * - a refusal's reason is returned, so `unresolvable` versus
 *   `private_address` tells whether an internal name exists and resolves
 *   privately (never the address);
 * - for a public target a failed fetch keeps the connection error's own
 *   text (refused, timed out, TLS), so the route can probe the ports of
 *   public hosts;
 * - a clone is, by design, a way to read any public URL as the server sees it.
 */
async function fetchClonePage(targetUrl: string): Promise<ClonePage> {
  try {
    const res = await guardedGet(targetUrl, {
      allowPrivate: process.env.F0_CLONE_ALLOW_PRIVATE === "1",
      timeoutMs: CLONE_TIMEOUT_MS,
    });
    if (res.status < 200 || res.status > 299) return { ok: false, error: `target responded ${res.status}` };
    return { ok: true, html: res.body.toString("utf8") };
  } catch (err) {
    if (err instanceof CloneRefusedError) return { ok: false, error: err.message, refused: err.reason };
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Store a fetched clone page with the pixel beacon injected in token_files
 * idx 0, and record the outcome in the token's config (clone_status /
 * clone_error / cloned_at) so the console can show it.
 */
function storeClonedPage(
  app: FastifyInstance,
  db: Db,
  tokenId: string,
  targetUrl: string,
  page: ClonePage,
): void {
  const stamp = (status: "ok" | "failed", error: string | null) => {
    const row = db
      .select({ config: tokens.config })
      .from(tokens)
      .where(eq(tokens.id, tokenId))
      .get();
    const config = {
      ...((row?.config ?? {}) as Record<string, unknown>),
      clone_status: status,
      clone_error: error,
      cloned_at: new Date().toISOString(),
    };
    db.update(tokens).set({ config }).where(eq(tokens.id, tokenId)).run();
  };

  if (!page.ok) {
    app.log.warn(`clone fetch failed for ${targetUrl}: ${page.error}`);
    stamp("failed", page.error);
    return;
  }
  const beacon =
    `<img src="${gatewayOriginFor(tokenId)}/${tokenId}/pixel.gif" width="1" height="1" alt="" style="display:none">`;
  const html = page.html.includes("</body>")
    ? page.html.replace(/<\/body>/i, `${beacon}</body>`)
    : page.html + beacon;
  db.delete(tokenFiles)
    .where(and(eq(tokenFiles.tokenId, tokenId), eq(tokenFiles.idx, 0)))
    .run();
  forgetDecoyHash(tokenId);
  db.insert(tokenFiles)
    .values({
      id: newId("file"),
      tokenId,
      idx: 0,
      filename: "cloned_page.html",
      contentType: "text/html",
      data: Buffer.from(html).toString("base64"),
      createdAt: new Date().toISOString(),
    })
    .run();
  stamp("ok", null);
}

/** Fetch a clone target and store it for `tokenId` (see storeClonedPage). */
async function cloneWebsiteForToken(
  app: FastifyInstance,
  db: Db,
  tokenId: string,
  targetUrl: string,
): Promise<{ ok: boolean; error?: string; refused?: CloneRefusal }> {
  const page = await fetchClonePage(targetUrl);
  storeClonedPage(app, db, tokenId, targetUrl, page);
  return page.ok ? { ok: true } : { ok: false, error: page.error, ...(page.refused ? { refused: page.refused } : {}) };
}
