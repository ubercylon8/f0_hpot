/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, count, eq, inArray } from "drizzle-orm";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import {
  BREADCRUMB_CLOUD_PROVIDER,
  BREADCRUMB_TARGET_KINDS,
  BREADCRUMB_USERNAME_PATTERN,
  breadcrumbCloudPlantSchema,
  breadcrumbCountsQuerySchema,
  breadcrumbListQuerySchema,
  breadcrumbSensorPlantSchema,
  breadcrumbStateSchema,
  CLOUD_TOKEN_PROVIDER,
  cloudBreadcrumbKindSchema,
  hostPlatformOf,
  joinHostPath,
  MAX_AGENT_SENSORS,
  removalResultSchema,
  smbShareNameSchema,
  type BreadcrumbCloudPlant,
  type BreadcrumbKind,
  type CloudBreadcrumbKind,
  type CloudRefusal,
  type HostPlatform,
  type SensorKind,
} from "@f0/deception-shared";
import { isCloudTokenType } from "@f0/deception-tokens-core";
import type { DbOrTx } from "../alerts/outbox.js";
import { hostLabel } from "../alerts/render.js";
import type { BreadcrumbKey } from "../breadcrumbs/keys.js";
import { activeBreadcrumbCount, comparablePath, sensorUsesPath, toBreadcrumbRow, toBreadcrumbRows } from "../breadcrumbs/deliver.js";
import { checkRenderInput, isBreadcrumbTargetKind, renderBreadcrumb, type RenderInput } from "../breadcrumbs/render.js";
import { renderCloudBreadcrumb } from "../breadcrumbs/render-cloud.js";
import {
  abandonBreadcrumb,
  ABANDONABLE_STATES,
  beginRetire,
  BreadcrumbCloudTokenInUseError,
  BreadcrumbPasswordCollisionError,
  breadcrumbPassword,
  BreadcrumbUsernameInUseError,
  cloudTokenBacked,
  countBreadcrumbs,
  countBreadcrumbsByAgent,
  getBreadcrumb,
  insertBreadcrumb,
  listBreadcrumbs,
  pathsInUse,
  usernameTaken,
  type BreadcrumbState,
  type NewBreadcrumb,
} from "../breadcrumbs/store.js";
import { cloudNames, generatePassword, generateUsername, newSeed } from "../breadcrumbs/wording.js";
import { cloudCredentialsFile, cloudKeyServed, cloudKeySecretForReveal, cloudStatus } from "../cloud/store.js";
import { cloudTokenServed } from "../decoy-files.js";
import type { Db } from "../db/index.js";
import { agentDeployments, agents, agentSensors, tokens } from "../db/schema.js";
import { newTokenId } from "../ids.js";
import { revealLimiter } from "../reveal-limit.js";
import { SealError, type Sealer } from "../sealing.js";
import { agentPendingRefusal, bindToken, EARLIER_PLANTED_WRITER, hostPathRefusal, noHostWriteRecord, readHostWrites } from "./agents.js";

/**
 * The version of the templates (render.ts, wording.ts) a breadcrumb is
 * rendered with, stored with its file. The file is rendered once, here, and
 * delivered as stored: a later template change cannot alter the bytes of a
 * planted breadcrumb. Raise it when the templates change.
 */
export const RENDER_TEMPLATE_VERSION = 1;

/** The port each honeypot sensor listens on when its config names none (the agent's defaults, agent/internal/sensors). */
const AGENT_DEFAULT_PORT: Partial<Record<SensorKind, number>> = { ssh: 2222, rdp: 3389, smb: 445, http_login: 8081 };

/** How many passwords are drawn for one the templates take (all are, unless the generator and the templates disagree). */
const PASSWORD_TRIES = 8;

/** How many generated user names are tried before a plant asks for one. */
const USERNAME_DRAWS = 8;

const idParam = (request: { params: unknown }): string => (request.params as { id: string }).id;

/** A refusal: `{ error, message }` with its status; the code is also in the audit row. */
function refuse(
  reply: FastifyReply,
  request: { audit: { detail?: Record<string, unknown> } },
  status: number,
  error: string,
  message: string,
  reason?: string,
) {
  request.audit.detail = { ...request.audit.detail, error };
  return reply.code(status).send({ error, message, ...(reason === undefined ? {} : { reason }) });
}

/**
 * The 400 message of a plant the templates refuse: checkRenderInput's
 * refusal, which starts with the field it names ("targetHost: ..."). When
 * that field is the target host and none was given (`fromAgent`: the target
 * agent's reported host name was used), it says to give one.
 */
export function renderRefusalMessage(refusal: string, fromAgent: boolean): string {
  return fromAgent && refusal.startsWith("targetHost: ")
    ? `${refusal}: the target agent's reported host name cannot be written into the file; give targetHost`
    : refusal;
}

/** The token type whose key each cloud breadcrumb kind carries. */
const CLOUD_TOKEN_TYPE: Record<CloudBreadcrumbKind, string> = { aws_profile: "aws_keys", azure_profile: "azure_config" };

/**
 * The words of each refusal of a cloud breadcrumb's plant (the Wording
 * table's API column). Each states the cause the route found, and names no
 * secret.
 */
export const CLOUD_PLANT_MESSAGES = {
  cloud_token_invalid: {
    missing: "no token has this id: a cloud breadcrumb carries the key of an aws_keys or azure_config token",
    provider: (kind: CloudBreadcrumbKind, type: string) =>
      `an ${kind} breadcrumb carries the key of an ${CLOUD_TOKEN_TYPE[kind]} token; this token is of type ${type}`,
    inactive: (status: string) => `this cloud token is ${status}: only an active cloud token's key is planted`,
  },
  cloud_not_armed: "this cloud decoy is not armed: apply its module and paste the key back, then plant its key",
  cloud_token_in_use:
    "a breadcrumb already carries this cloud token's key (planted now, or at some time before): a key is planted in one place only; " +
    "make a new cloud token for another host",
} as const satisfies Partial<Record<CloudRefusal, unknown>>;

/**
 * The 409 cloud_token_in_use of a cloud plant whose token a sensor's decoy
 * file names (decoy-files.ts, cloudTokenServed): one key, one place.
 */
export const cloudTokenServedMessage =
  "a sensor's decoy file (on a share or in a honeypot's files) already carries this cloud token's key: a key is planted in one place only; " +
  "remove that file from its sensor, or make a new cloud token for this breadcrumb";

/**
 * The 409 cloud_token_in_use of a cloud plant whose key a sensor's decoy
 * file carried to an agent (cloud/store.ts, cloudKeyServed), the file since
 * removed or not: one key, one place, for good.
 */
export const CLOUD_KEY_SERVED_MESSAGE =
  "this cloud token's key was served as a decoy file (on a share or in a honeypot's files), and may have been taken from there: " +
  "a key is planted in one place only; arm the token with a new key (a new access key or client secret), or make a new cloud token for this breadcrumb";

/**
 * The 404 of a cloud breadcrumb's reveal once its cloud token is deleted,
 * its stored key with it. The delete is refused while a breadcrumb that is
 * not final carries the token (cloud_token_planted), so this breadcrumb was
 * retired, orphaned or abandoned before; its state says which (an orphaned
 * one's file may still be on the host).
 */
export const CLOUD_REVEAL_GONE =
  "the cloud token was deleted, and its stored key with it; this breadcrumb was retired, orphaned or abandoned first (see its state)";

/**
 * The 404 of the reveal of a cloud breadcrumb released when it ended: its
 * file was never written, so it carried no key, and its cloud token is free
 * for another breadcrumb or a new key (breadcrumbs/store.ts, released_at).
 */
export const CLOUD_REVEAL_RELEASED =
  "this breadcrumb's file was never written (its agent refused it, or it ended before one was), so it no longer holds its cloud token, which may carry another breadcrumb or key now: nothing is revealed for it";

/** How many sensors the agent has saved. */
const sensorsOf = (db: DbOrTx, agentId: string): number =>
  db.select({ n: count() }).from(agentSensors).where(eq(agentSensors.agentId, agentId)).get()?.n ?? 0;

/** The removal outcomes that leave a breadcrumb retire_refused; stateError starts with one and ": ". */
const REFUSAL_CODES: readonly string[] = removalResultSchema.shape.outcome.options.filter((o) => o !== "removed" && o !== "missing");

/** The refusal code a retire_refused breadcrumb's error starts with, or `other`. */
function refusalCode(stateError: string | null): string {
  const code = stateError?.slice(0, Math.max(0, stateError.indexOf(": "))) ?? "";
  return REFUSAL_CODES.includes(code) ? code : "other";
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** The 409 sensor_cap message when the agent runs the 64 sensors it can (its own and its delivered breadcrumbs), or null. */
function sensorCapMessage(db: DbOrTx, agentId: string): string | null {
  const sensorCount = sensorsOf(db, agentId);
  const crumbCount = activeBreadcrumbCount(db, agentId);
  return sensorCount + crumbCount >= MAX_AGENT_SENSORS
    ? `this agent runs ${sensorCount} sensors and ${crumbCount} breadcrumbs, the ${MAX_AGENT_SENSORS} it can: retire a breadcrumb or remove a sensor first`
    : null;
}

/**
 * Plant, list, retire and reveal breadcrumbs.
 *
 * - The password is generated here and never accepted; after the plant it
 *   leaves the API only through the reveal (credentials:reveal, audited
 *   before it is sent, limited with the incident reveals) and, inside the
 *   rendered file, through the heartbeat to the planting agent alone.
 * - Lists and single reads carry no password, file, HMAC or key id.
 * - A breadcrumb's file is rendered once, here, from values each checked to
 *   need no quoting (checkRenderInput): a host name the agent reported is
 *   agent-controlled text and is refused, with a 400 asking for
 *   `targetHost`, when it is not a plain host name.
 * - A cloud breadcrumb (aws_profile, azure_profile) carries an armed cloud
 *   token's key instead (plantCloud): its file is that key's credentials
 *   file, and its reveal answers the key's secret, with the same
 *   permission, limit and audit. Retire, abandon and delivery are the same.
 */
export function registerBreadcrumbRoutes(
  app: FastifyInstance,
  db: Db,
  sealer: Sealer,
  key: BreadcrumbKey,
  now: () => number = Date.now,
): void {
  /**
   * A cloud breadcrumb's plant, once the checks every plant runs have passed
   * (agent, re-enrollment window, platform, host-write record, path rule,
   * path in use): the sensor cap, then the cloud token (400
   * cloud_token_invalid: missing, of the other provider or not a cloud
   * token, or not active; 409 cloud_not_armed; 409 cloud_token_in_use when a
   * breadcrumb holds the token, in any state: not one released, whose file
   * was never written). The file is the armed key's,
   * rendered by the cloud store and sealed with the breadcrumb; the row
   * keeps the store's convention, with its own reference token bound to the
   * planting agent as every breadcrumb has. Everything from the checks to
   * the write runs with no `await`; the unique index settles a race with
   * another process: the loser is cloud_token_in_use.
   */
  function plantCloud(
    request: FastifyRequest,
    reply: FastifyReply,
    agent: { id: string; hostname: string },
    platform: HostPlatform,
    plant: BreadcrumbCloudPlant,
  ) {
    const capped = sensorCapMessage(db, agent.id);
    if (capped !== null) return refuse(reply, request, 409, "sensor_cap", capped);
    const provider = BREADCRUMB_CLOUD_PROVIDER[plant.kind];
    if (provider === undefined) throw new Error("unreachable: a cloud kind names its provider");
    const cloudTokenId = plant.cloudTokenId;
    const invalid = (message: string) => refuse(reply, request, 400, "cloud_token_invalid", message);
    const token = db.select({ type: tokens.type, status: tokens.status }).from(tokens).where(eq(tokens.id, cloudTokenId)).get();
    if (!token) return invalid(CLOUD_PLANT_MESSAGES.cloud_token_invalid.missing);
    if (!isCloudTokenType(token.type) || CLOUD_TOKEN_PROVIDER[token.type] !== provider) {
      return invalid(CLOUD_PLANT_MESSAGES.cloud_token_invalid.provider(plant.kind, token.type));
    }
    if (token.status !== "active") return invalid(CLOUD_PLANT_MESSAGES.cloud_token_invalid.inactive(token.status));
    if (cloudStatus(db, cloudTokenId)?.state !== "armed") {
      return refuse(reply, request, 409, "cloud_not_armed", CLOUD_PLANT_MESSAGES.cloud_not_armed);
    }
    if (cloudTokenBacked(db, cloudTokenId)) {
      return refuse(reply, request, 409, "cloud_token_in_use", CLOUD_PLANT_MESSAGES.cloud_token_in_use);
    }

    const seed = newSeed();
    const profile = plant.profile ?? cloudNames(seed, provider).profile;
    const at = new Date(now());
    const atIso = at.toISOString();
    const host = hostLabel(agent.hostname);
    let row;
    try {
      row = db.transaction((tx) => {
        if (sensorCapMessage(tx, agent.id) !== null) return null;
        // A sensor's decoy file naming the token (one key, one place), in the
        // transaction of the insert: a save committed by another process
        // meanwhile is seen (the sensor save checks the other way in its own).
        if (cloudTokenServed(tx, cloudTokenId)) return "served" as const;
        // A key a sensor's file carried to an agent, the file since gone or not.
        if (cloudKeyServed(tx, cloudTokenId)) return "key_served" as const;
        // Rendered here, in the transaction that reserves the token, after its
        // checks and before anything is written: the key is opened at the state
        // the rows were checked in. A SealError leaves nothing written.
        const text = renderCloudBreadcrumb({
          kind: plant.kind,
          platform,
          seed,
          profile,
          path: plant.path,
          file: (opts) => cloudCredentialsFile(tx, sealer, cloudTokenId, opts),
        });
        const tokenId = newTokenId();
        tx.insert(tokens)
          .values({
            id: tokenId,
            type: "honeypot",
            memo: `${host} · breadcrumb ${plant.kind}`,
            status: "active",
            config: { sensor: "planted_credential", host },
            createdAt: atIso,
          })
          .run();
        // The agent reports reads of the planted file against this token.
        bindToken(tx, agent.id, tokenId, atIso);
        const input: NewBreadcrumb = {
          agentId: agent.id,
          hostname: agent.hostname,
          platform,
          kind: plant.kind,
          path: plant.path,
          tokenId,
          // The store's convention for a cloud breadcrumb: the cloud token is the target.
          targetAgentId: "",
          targetTokenId: cloudTokenId,
          targetKind: provider,
          targetHost: "",
          targetPort: 0,
          targetShare: null,
          username: profile,
          domain: null,
          seed,
        };
        // The password is generated as for every breadcrumb and is in no file.
        return insertBreadcrumb(tx, sealer, key, input, at, generatePassword, { version: RENDER_TEMPLATE_VERSION, render: () => text });
      });
    } catch (err) {
      if (err instanceof SealError) {
        app.log.error({ token: cloudTokenId }, "a cloud decoy's stored key could not be opened");
        return reply.code(500).send({ error: "secret_unreadable" });
      }
      if (err instanceof BreadcrumbCloudTokenInUseError) {
        return refuse(reply, request, 409, "cloud_token_in_use", CLOUD_PLANT_MESSAGES.cloud_token_in_use);
      }
      if (err instanceof BreadcrumbPasswordCollisionError) {
        return refuse(reply, request, 409, "password_collision", "no unused password was drawn; try again");
      }
      throw err;
    }
    if (row === null) {
      return refuse(reply, request, 409, "sensor_cap", `this agent already runs the ${MAX_AGENT_SENSORS} sensors it can`);
    }
    if (row === "served") return refuse(reply, request, 409, "cloud_token_in_use", cloudTokenServedMessage);
    if (row === "key_served") return refuse(reply, request, 409, "cloud_token_in_use", CLOUD_KEY_SERVED_MESSAGE);
    request.audit.target = { type: "breadcrumb", id: row.id };
    request.audit.detail = { agentId: agent.id, kind: plant.kind, path: plant.path, cloudTokenId, profile };
    return reply.code(201).send(toBreadcrumbRow(db, row));
  }

  app.post(
    "/api/v1/agents/:id/breadcrumbs",
    { config: { permission: "agents:write", audit: "breadcrumb.plant" } },
    async (request, reply) => {
      const agentId = idParam(request);
      request.audit.target = { type: "agent", id: agentId };
      // A sensor breadcrumb or a cloud one (aws_profile, azure_profile), told
      // apart by its kind; each is held to its own shape (breadcrumbPlantSchema
      // is the union), so a refusal names the fields of the kind asked for.
      const body: unknown = request.body;
      const cloudKind = isRecord(body) && cloudBreadcrumbKindSchema.safeParse(body["kind"]).success;
      const parsed = cloudKind ? breadcrumbCloudPlantSchema.safeParse(body) : breadcrumbSensorPlantSchema.safeParse(body);
      if (!parsed.success) {
        const issues = parsed.error.issues.slice(0, 3).map((i) => `${i.path.join(".") || "body"}: ${i.message}`);
        return refuse(reply, request, 400, "invalid_request", issues.join("; "));
      }
      const plant = parsed.data;

      const agent = db
        .select({
          id: agents.id,
          hostname: agents.hostname,
          platform: agents.platform,
          hostWrites: agents.hostWrites,
          reenrollUntil: agents.reenrollUntil,
          approval: agents.approval,
        })
        .from(agents)
        .where(eq(agents.id, agentId))
        .get();
      if (!agent) return reply.notFound("agent not found");
      // An agent waiting for approval is given no file (decision 10).
      if (agent.approval === "pending") {
        return refuse(reply, request, 409, "agent_pending", agentPendingRefusal("a breadcrumb").message);
      }
      // Whoever enrolls in an open re-enrollment window gets the agent's key
      // and the files its heartbeat delivers: no breadcrumb is added then
      // (opening the window is checked the same way, routes/agents.ts).
      if (agent.reenrollUntil !== null && agent.reenrollUntil > new Date(now()).toISOString()) {
        return refuse(
          reply,
          request,
          409,
          "reenroll_open",
          `this agent's re-enrollment window is open until ${agent.reenrollUntil}: the key an enrollment issues would ` +
            "receive this breadcrumb's file; plant once the agent has re-enrolled or the window has closed",
        );
      }
      const platform = hostPlatformOf(agent.platform);
      if (platform === null) {
        const refused = hostPathRefusal(agent.platform, plant.path);
        return refuse(reply, request, 409, "platform_unknown", refused?.body.message ?? "this agent's platform is not covered");
      }
      const hostWrites = readHostWrites(agent.hostWrites);
      if (hostWrites === null) {
        return refuse(
          reply,
          request,
          409,
          "agent_too_old",
          noHostWriteRecord(
            EARLIER_PLANTED_WRITER,
            "a breadcrumb is accepted once it reports one: upgrade it, or wait for its first heartbeat",
          ),
        );
      }
      if (hostWrites.state !== "ok") {
        return refuse(
          reply,
          request,
          409,
          "host_writes_unavailable",
          `this agent's host writer reports "${hostWrites.state}": it plants nothing until that is resolved`,
        );
      }
      const pathRefused = hostPathRefusal(agent.platform, plant.path);
      if (pathRefused !== null) {
        request.audit.detail = { reason: pathRefused.body.reason ?? pathRefused.body.error };
        return refuse(reply, request, pathRefused.status, pathRefused.body.error, pathRefused.body.message, pathRefused.body.reason);
      }
      // Not where another breadcrumb of this agent (not final) is, where a
      // sensor writes or watches the file or watches its directory (the agent
      // would not remove the breadcrumb's file then), or where a deployment
      // writes a file.
      const wanted = comparablePath(platform, plant.path);
      const sensorHit = db
        .select({ kind: agentSensors.kind, enabled: agentSensors.enabled, config: agentSensors.config })
        .from(agentSensors)
        .where(and(eq(agentSensors.agentId, agent.id), inArray(agentSensors.kind, ["planted_credential", "file_watch"])))
        .all()
        .some((s) => s.enabled && isRecord(s.config) && typeof s.config["path"] === "string" && sensorUsesPath(platform, s.kind, s.config["path"], plant.path));
      const deploymentHit = db
        .select({ targetDir: agentDeployments.targetDir, filename: agentDeployments.filename })
        .from(agentDeployments)
        .where(and(eq(agentDeployments.agentId, agent.id), inArray(agentDeployments.status, ["pending", "done"])))
        .all()
        .some((d) => comparablePath(platform, joinHostPath(platform, d.targetDir, d.filename)) === wanted);
      if (sensorHit || deploymentHit || pathsInUse(db, agent.id).some((b) => comparablePath(platform, b.path) === wanted)) {
        return refuse(
          reply,
          request,
          409,
          "path_in_use",
          "a breadcrumb, a sensor or a deployment of this agent already uses this path (a file_watch sensor its directory)",
        );
      }
      if ("cloudTokenId" in plant) return plantCloud(request, reply, agent, platform, plant);

      // The target: a honeypot sensor of an enrolled agent, by its token.
      const targetAgent = db
        .select({ id: agents.id, hostname: agents.hostname })
        .from(agents)
        .where(eq(agents.id, plant.target.agentId))
        .get();
      const targetSensor = targetAgent
        ? db
            .select({ kind: agentSensors.kind, enabled: agentSensors.enabled, config: agentSensors.config })
            .from(agentSensors)
            .where(eq(agentSensors.agentId, targetAgent.id))
            .all()
            .find((s) => isRecord(s.config) && s.config["token_id"] === plant.target.tokenId)
        : undefined;
      if (!targetAgent || !targetSensor) {
        return refuse(reply, request, 400, "target_invalid", "no sensor of the target agent carries this token");
      }
      const targetKind = targetSensor.kind;
      if (!isBreadcrumbTargetKind(targetKind) || !BREADCRUMB_TARGET_KINDS[plant.kind].includes(targetKind)) {
        return refuse(
          reply,
          request,
          400,
          "target_invalid",
          `a ${plant.kind} breadcrumb cannot point at a ${targetKind} sensor (it can at: ${BREADCRUMB_TARGET_KINDS[plant.kind].join(", ")})`,
        );
      }
      if (!targetSensor.enabled) {
        return refuse(reply, request, 400, "target_invalid", "the target sensor is disabled: nothing would answer the credential");
      }
      const config = isRecord(targetSensor.config) ? targetSensor.config : {};
      const share =
        targetKind === "smb" && smbShareNameSchema.safeParse(config["share"]).success ? (config["share"] as string) : null;
      if (plant.kind === "script" && targetKind === "smb" && share === null) {
        return refuse(reply, request, 400, "target_invalid", "a script for an smb sensor needs the sensor to serve a share");
      }
      const rawPort = config["port"];
      const port = typeof rawPort === "number" ? Math.trunc(rawPort) : (AGENT_DEFAULT_PORT[targetKind] ?? 0);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return refuse(reply, request, 400, "target_invalid", "the target sensor's port is not 1 to 65535");
      }
      const rawDomain = typeof config["domain"] === "string" ? config["domain"].trim() : "";
      const domain =
        (targetKind === "smb" || targetKind === "rdp") && rawDomain !== "" && rawDomain.toUpperCase() !== "WORKGROUP"
          ? rawDomain
          : null;

      // The 64 sensors an agent runs: its own and its delivered breadcrumbs.
      const capped = sensorCapMessage(db, agent.id);
      if (capped !== null) return refuse(reply, request, 409, "sensor_cap", capped);

      // The user name: given, or drawn from a fresh seed until one is free on the target.
      let seed = newSeed();
      let username = plant.username;
      if (username !== undefined) {
        if (usernameTaken(db, plant.target.tokenId, username)) {
          return refuse(reply, request, 409, "username_in_use", "this user name is already planted for this target");
        }
      } else {
        for (let i = 0; i < USERNAME_DRAWS && username === undefined; i++) {
          if (i > 0) seed = newSeed();
          const drawn = generateUsername(seed, platform);
          if (BREADCRUMB_USERNAME_PATTERN.test(drawn) && !usernameTaken(db, plant.target.tokenId, drawn)) {
            username = drawn;
          }
        }
        if (username === undefined) {
          return refuse(reply, request, 409, "username_in_use", "no free user name was drawn for this target: give one");
        }
      }

      const fromAgent = plant.targetHost === undefined;
      const targetHost = plant.targetHost ?? targetAgent.hostname;
      const renderInput: Omit<RenderInput, "password"> = {
        kind: plant.kind,
        platform,
        seed,
        username,
        domain,
        targetHost,
        targetPort: port,
        targetKind,
        targetShare: share,
      };
      // Every value is checked now, with passwords of the generated kind, so
      // nothing can fail later while a heartbeat is being built. The password
      // stored is one the templates take (drawn again if not, a few times).
      const usablePassword = (): { password: string | null; refusal: string | null } => {
        let refusal: string | null = null;
        for (let i = 0; i < PASSWORD_TRIES; i++) {
          const password = generatePassword();
          refusal = checkRenderInput({ ...renderInput, password });
          if (refusal === null) return { password, refusal };
        }
        return { password: null, refusal };
      };
      const renderRefusal = usablePassword().refusal;
      if (renderRefusal !== null) {
        return refuse(
          reply,
          request,
          400,
          "render_refused",
          renderRefusalMessage(renderRefusal, fromAgent),
        );
      }

      const at = new Date(now());
      const atIso = at.toISOString();
      const host = hostLabel(agent.hostname);
      let row;
      try {
        row = db.transaction((tx) => {
          // Checked again inside the write: nothing may have changed, but the
          // cap is the agent's to keep.
          if (sensorsOf(tx, agent.id) + activeBreadcrumbCount(tx, agent.id) >= MAX_AGENT_SENSORS) {
            return null;
          }
          const tokenId = newTokenId();
          tx.insert(tokens)
            .values({
              id: tokenId,
              type: "honeypot",
              memo: `${host} · breadcrumb ${plant.kind}`,
              status: "active",
              config: { sensor: "planted_credential", host },
              createdAt: atIso,
            })
            .run();
          // The agent reports reads of the planted file against this token.
          bindToken(tx, agent.id, tokenId, atIso);
          const input: NewBreadcrumb = {
            agentId: agent.id,
            hostname: agent.hostname,
            platform,
            kind: plant.kind,
            path: plant.path,
            tokenId,
            targetAgentId: targetAgent.id,
            targetTokenId: plant.target.tokenId,
            targetKind,
            targetHost,
            targetPort: port,
            targetShare: share,
            username: username as string,
            domain,
            seed,
          };
          const generate = () => {
            const drawn = usablePassword().password;
            if (drawn === null) throw new Error("the generator made no password the templates take");
            return drawn;
          };
          return insertBreadcrumb(tx, sealer, key, input, at, generate, {
            version: RENDER_TEMPLATE_VERSION,
            render: (password) => renderBreadcrumb({ ...renderInput, password }),
          });
        });
      } catch (err) {
        if (err instanceof BreadcrumbUsernameInUseError) {
          return refuse(reply, request, 409, "username_in_use", "this user name is already planted for this target");
        }
        if (err instanceof BreadcrumbPasswordCollisionError) {
          return refuse(reply, request, 409, "password_collision", "no unused password was drawn; try again");
        }
        throw err;
      }
      if (row === null) {
        return refuse(reply, request, 409, "sensor_cap", `this agent already runs the ${MAX_AGENT_SENSORS} sensors it can`);
      }
      request.audit.target = { type: "breadcrumb", id: row.id };
      request.audit.detail = { agentId: agent.id, kind: plant.kind, path: plant.path, targetTokenId: plant.target.tokenId, username };
      return reply.code(201).send(toBreadcrumbRow(db, row));
    },
  );

  // The agent's breadcrumbs: those not in a final state first, then the
  // final ones, each newest first, at most MAX_LIST_ROWS; x-total-count says
  // how many the agent has, so a reader can tell a cut list from a whole one.
  app.get("/api/v1/agents/:id/breadcrumbs", { config: { permission: "read" } }, async (request, reply) => {
    const agentId = idParam(request);
    reply.header("x-total-count", String(countBreadcrumbs(db, agentId)));
    return toBreadcrumbRows(db, listBreadcrumbs(db, { agentId, liveFirst: true }));
  });

  app.get("/api/v1/breadcrumbs", { config: { permission: "read" } }, async (request, reply) => {
    // `state`: one state or several, comma-separated. The answer holds at
    // most MAX_LIST_ROWS rows, newest first; x-total-count says how many
    // match, so a reader can tell a cut list from a whole one.
    const query = breadcrumbListQuerySchema.safeParse(request.query);
    if (!query.success) return reply.badRequest(`agent: an agent id; state: one or more of ${breadcrumbStateSchema.options.join(", ")}, comma-separated`);
    const { agent, state } = query.data;
    reply.header("x-total-count", String(countBreadcrumbs(db, agent, state)));
    return toBreadcrumbRows(db, listBreadcrumbs(db, { ...(agent === undefined ? {} : { agentId: agent }), ...(state === undefined ? {} : { states: state }) }));
  });

  // How many breadcrumbs each agent has in `state` (one state or several,
  // comma-separated; every state when omitted), the whole fleet in one
  // answer: the console's count of what retiring or rejecting agents would
  // leave on their hosts.
  app.get("/api/v1/breadcrumbs/counts", { config: { permission: "read" } }, async (request, reply) => {
    const query = breadcrumbCountsQuerySchema.safeParse(request.query);
    if (!query.success) return reply.badRequest(`state: one or more of ${breadcrumbStateSchema.options.join(", ")}, comma-separated`);
    return countBreadcrumbsByAgent(db, query.data.state);
  });

  app.post(
    "/api/v1/breadcrumbs/:id/retire",
    { config: { permission: "agents:write", audit: "breadcrumb.retire" } },
    async (request, reply) => {
      const id = idParam(request);
      const row = getBreadcrumb(db, id);
      if (!row) return reply.notFound("breadcrumb not found");
      request.audit.detail = { from: row.state, agentId: row.agentId, path: row.path };
      switch (row.state) {
        case "retiring":
          // Asked already: the removal is on its way.
          return reply.send(toBreadcrumbRow(db, row));
        case "retired":
          return refuse(reply, request, 409, "already_retired", "this breadcrumb is retired already");
        case "orphaned":
          return refuse(
            reply,
            request,
            409,
            "orphaned",
            "the agent that planted this breadcrumb was removed: no agent can remove its file, which stays on its host until it is removed there by hand",
          );
        case "abandoned":
          return refuse(
            reply,
            request,
            409,
            "abandoned",
            "this breadcrumb was abandoned: its file was left on its host, and this console no longer asks the agent to remove it",
          );
      }
      const removal = beginRetire(db, id, new Date(now()), { agentId: row.agentId });
      if (removal === null) {
        return refuse(reply, request, 409, "state_changed", "this breadcrumb changed state meanwhile; read it again");
      }
      const updated = getBreadcrumb(db, id);
      if (!updated) return reply.notFound("breadcrumb not found");
      return reply.send(toBreadcrumbRow(db, updated));
    },
  );

  // Give up a refused retirement (the agent left the file: changed, not its
  // own, refused) or one never confirmed (retiring: an agent that does not
  // answer, an older release or a host that is gone): the breadcrumb is
  // abandoned, final, and its path and user name are free again. The file
  // stays on the host, or may; the answer and the audit row say so, and why.
  // A removal result that comes later names a row no longer retiring and is
  // ignored (applyRemovalResults).
  app.post(
    "/api/v1/breadcrumbs/:id/abandon",
    { config: { permission: "agents:write", audit: "breadcrumb.abandon" } },
    async (request, reply) => {
      const id = idParam(request);
      request.audit.target = { type: "breadcrumb", id };
      const row = getBreadcrumb(db, id);
      if (!row) return reply.notFound("breadcrumb not found");
      request.audit.detail = { from: row.state, agentId: row.agentId, path: row.path };
      if (!ABANDONABLE_STATES.includes(row.state as BreadcrumbState)) {
        return refuse(
          reply,
          request,
          409,
          "not_abandonable",
          `only a breadcrumb whose retirement was refused or is not confirmed (${ABANDONABLE_STATES.join(", ")}) can be ` +
            `abandoned; this one is ${row.state}`,
        );
      }
      // The refusal's code (the removal outcome the agent reported), never
      // its text: that is the agent's, and stays on the breadcrumb's row.
      // From retiring there is none: `unconfirmed`.
      const reason = row.state === "retiring" ? "unconfirmed" : refusalCode(row.stateError);
      const note =
        row.state === "retiring"
          ? `the file at ${row.path} may still be on the host of agent ${row.agentId}: its agent never confirmed its ` +
            "removal (unconfirmed); remove it there by hand if it should go. The breadcrumb's path and user name are free again"
          : `the file at ${row.path} was left on the host of agent ${row.agentId}: its retirement was refused (${reason}; ` +
            "the agent's message is the breadcrumb's stateError); remove it there by hand if it should go. " +
            "The breadcrumb's path and user name are free again";
      if (!abandonBreadcrumb(db, id, new Date(now()), { agentId: row.agentId })) {
        return refuse(reply, request, 409, "state_changed", "this breadcrumb changed state meanwhile; read it again");
      }
      request.audit.detail = { ...request.audit.detail, reason, note };
      const updated = getBreadcrumb(db, id);
      if (!updated) return reply.notFound("breadcrumb not found");
      return reply.send({ breadcrumb: toBreadcrumbRow(db, updated), note });
    },
  );

  // The one way a breadcrumb's password leaves the API on its own, as the
  // incident reveal does (routes/tokens.ts): credentials:reveal, limited per
  // principal together with the incident reveals, never cached, and the
  // audit row (without the value) written before the value is sent; a
  // reveal that cannot be recorded sends none. Step-up as there.
  app.post(
    "/api/v1/breadcrumbs/:id/reveal",
    { config: { permission: "credentials:reveal", audit: "breadcrumb.reveal", stepUp: true } },
    async (request, reply) => {
      reply.header("cache-control", "no-store");
      const id = idParam(request);
      request.audit.target = { type: "breadcrumb", id };
      const limit = await revealLimiter(app)(request);
      if (!limit.isAllowed && limit.isExceeded) {
        reply.header("retry-after", String(limit.ttlInSeconds));
        return reply.code(429).send({ error: "rate_limited" });
      }
      const row = getBreadcrumb(db, id);
      if (!row) return reply.code(404).send({ error: "not_found", message: "breadcrumb not found" });
      // A cloud breadcrumb's one credential is its cloud key's secret, held by
      // the cloud store (its generated password is in no file).
      const cloud = BREADCRUMB_CLOUD_PROVIDER[row.kind as BreadcrumbKind] !== undefined;
      if (cloud && row.releasedAt !== null) {
        request.audit.detail = { kind: row.kind, agentId: row.agentId, targetTokenId: row.targetTokenId, state: row.state };
        return reply.code(404).send({ error: "not_found", message: CLOUD_REVEAL_RELEASED });
      }
      let password: string | null;
      try {
        password = cloud ? cloudKeySecretForReveal(db, sealer, row.targetTokenId) : breadcrumbPassword(db, sealer, id);
      } catch (err) {
        if (!(err instanceof SealError)) throw err;
        app.log.error({ breadcrumb: id }, cloud ? "a cloud breadcrumb's key could not be opened" : "a breadcrumb's password could not be opened");
        return reply.code(500).send({ error: "secret_unreadable" });
      }
      request.audit.detail = { kind: row.kind, agentId: row.agentId, targetTokenId: row.targetTokenId, state: row.state };
      if (password === null) {
        return reply.code(404).send({ error: "not_found", message: cloud ? CLOUD_REVEAL_GONE : "breadcrumb not found" });
      }
      let recorded = false;
      try {
        recorded = request.recordAuditNow(200);
      } catch (err) {
        request.log.error({ err, route: request.routeOptions.url ?? null }, "audit log write failed: nothing was revealed");
      }
      if (!recorded) {
        return reply.code(500).send({
          error: "audit_unavailable",
          message: "The reveal could not be recorded in the audit log, so nothing was revealed.",
        });
      }
      return reply.send({ password });
    },
  );
}
