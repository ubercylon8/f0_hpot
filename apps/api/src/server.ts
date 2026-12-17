import { endCampaigns } from "./campaigns.js";
import http from "node:http";
import type { Socket } from "node:net";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import sensible from "@fastify/sensible";
import rateLimit from "@fastify/rate-limit";
import { placeholderSecretRefusal, retentionStatusSchema, type DashboardStats } from "@f0/deception-shared";
import { ReaderHost } from "./reader/host.js";
import { createDb, migrate, type Db } from "./db/index.js";
import { registerTokenRoutes } from "./routes/tokens.js";
import { registerAlertRoutes } from "./routes/alerts.js";
import { registerAgentRoutes } from "./routes/agents.js";
import { registerAgentGroupRoutes } from "./routes/agent-groups.js";
import { registerReleaseRoutes } from "./routes/releases.js";
import { registerUserRoutes } from "./routes/users.js";
import { registerOidcRoutes } from "./routes/oidc.js";
import { registerAuthRoutes } from "./routes/auth.js";
import { dashboardStats, registerStatsRoutes } from "./routes/stats.js";
import { registerReports } from "./routes/reports.js";
import { registerCoverageRoutes } from "./routes/coverage.js";
import { registerStatusRoutes } from "./routes/status.js";
import { outboxStatus, registerPipelineRoutes } from "./routes/pipeline.js";
import { registerCodeSignRoutes } from "./routes/codesign.js";
import { registerEnrollmentRoutes } from "./routes/enrollment.js";
import { registerAuditRoutes } from "./routes/audit.js";
import { registerBreadcrumbRoutes } from "./routes/breadcrumbs.js";
import { registerCloudRoutes } from "./routes/cloud.js";
import { registerSourceRoutes } from "./routes/sources.js";
import { registerIncidentGroupRoutes } from "./routes/incident-groups.js";
import { registerOpenApiRoutes } from "./routes/openapi.js";
import { registerAnswerCheck } from "./openapi/answer-check.js";
import { API_ROUTES } from "./openapi/registry.js";
import { recordAudit, registerAudit, SYSTEM_ACTOR, type AuditEvent } from "./audit.js";
import { ChannelHealth } from "./alerts/health.js";
import { GatewayMonitor } from "./alerts/gateway-monitor.js";
import { AgentMonitor } from "./alerts/agent-monitor.js";
import { AlertPipeline } from "./alerts/pipeline.js";
import { senders as defaultSenders } from "./alerts/senders.js";
import { ThrottleStore } from "./alerts/throttle.js";
import type { AlertSender } from "./alerts/types.js";
import { DeliveryWorker } from "./alerts/worker.js";
import { assertStartable, buildAuthContext, isOpenMode, StartupError } from "./auth.js";
import { enrollApprovalFromEnv } from "./enrollment.js";
import { collectRoutes, makeAuthHook } from "./route-access.js";
import { envAdminLastUsedAt } from "./principal.js";
import { initSealing, loadMasterKeys } from "./sealing.js";
import { loadBreadcrumbKey } from "./breadcrumbs/keys.js";
import { rekeyBreadcrumbs } from "./breadcrumbs/store.js";
import { finishOwedScrub, SCRUB_RETRY_MS, SEALED_COLUMNS, sealAllPlaintext, scrubIfPending, scrubPending } from "./sealed-columns.js";
import { createGeoLookup, type GeoLookup } from "./geoip.js";
import { backfillCountries, CountryBackfillRunner } from "./incident-country.js";
import { DecoyHashWarmUp } from "./decoy-files.js";
import { StatsCache } from "./stats-cache.js";
import { closeDatabase, installShutdown } from "./shutdown.js";
import { backfillVault } from "./vault.js";
import { RETENTION_INTERVAL_MS, retentionConfig, RetentionSweep } from "./retention.js";
import { REVIEW_CHECK_INTERVAL_MS, ReviewDueJob } from "./review-due.js";
import { JOB_CADENCE_MS, Scheduler } from "./scheduler.js";
import { groupUngrouped, onGroupRepairRequest } from "./triage/groups.js";
import {
  AGENT_INCIDENT_LIMIT,
  DEFAULT_LIMIT,
  incidentPrincipal,
  parseTrustedProxies,
} from "./rate-limit.js";

/** Set on every API response; see buildServer. */
const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
} as const;

/**
 * Fastify's default client-error handler (fastify.js, defaultClientErrorHandler)
 * with the security headers and `connection: close` added. Node calls it for
 * a request it could not parse, before any request or reply exists, and the
 * answer is written to the socket as raw bytes. Same status lines and fixed
 * bodies as the default; nothing from the request is echoed. Same safety: a
 * reset or destroyed socket is left alone, nothing is written to a socket
 * that is not writable, and the socket is destroyed afterwards.
 */
function clientErrorHandler(this: FastifyInstance, err: Error & { code?: string }, socket: Socket): void {
  if (err.code === "ECONNRESET" || socket.destroyed) return;
  let status: 400 | 408 | 431;
  let message: string;
  if (err.code === "ERR_HTTP_REQUEST_TIMEOUT") {
    status = 408;
    message = "Client Timeout";
  } else if (err.code === "HPE_HEADER_OVERFLOW") {
    status = 431;
    message = "Exceeded maximum allowed HTTP header size";
  } else {
    status = 400;
    message = "Client Error";
  }
  const reason = http.STATUS_CODES[status] ?? "Error";
  const body = `{"error":"${reason}","message":"${message}","statusCode":${status}}`;
  this.log.trace({ err }, `client error ${status}`);
  if (socket.writable) {
    const headers = Object.entries(SECURITY_HEADERS)
      .map(([name, value]) => `${name}: ${value}\r\n`)
      .join("");
    socket.write(
      `HTTP/1.1 ${status} ${reason}\r\nContent-Length: ${Buffer.byteLength(body)}\r\n` +
        `Content-Type: application/json\r\n${headers}Connection: close\r\n\r\n${body}`,
    );
  }
  socket.destroy(err);
}

/** The credentials the API reads from its environment; none may be a placeholder. */
const PLACEHOLDER_CHECKED = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN"] as const;

/** A positive integer from the environment, or `fallback` for anything else. */
function positiveIntEnv(name: string, fallback: number): number {
  const raw = process.env[name]?.trim();
  if (!raw || !/^\d+$/.test(raw)) return fallback;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : fallback;
}

export function createHttpApp(logStream?: NodeJS.WritableStream): FastifyInstance {
  const app = Fastify({
    logger: {
      ...(logStream ? { stream: logStream } : {}),
      // Authorization codes and provider errors arrive in the callback query.
      serializers: { req: (req: FastifyRequest) => ({
        method: req.method, url: req.url.split("?")[0], host: req.host, remoteAddress: req.ip,
      }) },
    },
    bodyLimit: 1024 * 1024,
    // Name the proxy alone (never a network): see spec §4.2.
    trustProxy: parseTrustedProxies(process.env.F0_TRUSTED_PROXIES),
    clientErrorHandler,
  });
  return app;
}

export function configureHttp(
  app: FastifyInstance, db: Db, authCtx: ReturnType<typeof buildAuthContext>, now: () => number,
  opts: { checkAnswers?: boolean; store?: rateLimit.FastifyRateLimitStoreCtor; audit?: (event: AuditEvent, at: number) => void },
) {
  // Every route declares its access in `config` (route-access.ts); this
  // records them as they register, so it must precede every route.
  const routes = collectRoutes(app);
  app.decorateRequest("principal", null);
  app.decorateRequest("refusal", null);
  // Before the rate-limit and auth hooks (added in app.after below), so
  // every request, refused or not, has request.audit when its row is written.
  registerAudit(app, db, now, opts.audit);
  // Security headers on every response (spec §4.9). The onSend hook sets
  // them on every reply that goes through Fastify's reply (handlers, the 404
  // handler, validation and body-limit errors, the rate limiter's 429,
  // errors thrown by hooks), overriding a handler's own cache-control. The
  // request listener sets them first on the raw response, for the replies
  // Fastify writes without its hooks: a malformed URL (400), an over-long
  // path parameter (414) and the 503 for a request arriving on a kept-alive
  // connection while the server is closing.
  app.server.prependListener("request", (_req, res) => {
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(name, value);
  });
  // Once close() has begun (preClose runs first), every reply also asks for
  // the connection to close: a keep-alive client whose request was in flight
  // at the signal would otherwise keep its socket open, and server.close()
  // would wait for it until the shutdown deadline (see shutdown.ts).
  let closing = false;
  app.addHook("preClose", async () => {
    closing = true;
  });
  app.addHook("onSend", async (_request, reply, payload) => {
    reply.headers(SECURITY_HEADERS);
    if (closing) reply.header("connection", "close");
    return payload;
  });
  // Tests only (see checkAnswers): every API test then checks the answers
  // it reads against the OpenAPI document's schemas.
  if (opts.checkAnswers ?? process.env.VITEST === "true") registerAnswerCheck(app, API_ROUTES);
  // A 5xx answer (an error that names a status of 500 or more, or none)
  // is a fixed body with the request id: the error's own text may be a
  // database's or a library's and stays in the log, on one error line with
  // the same id. Anything below 500 is passed on to Fastify's own handler,
  // so validation errors, the refusals handlers send, the rate limiter's
  // 429 and its headers, 413 and 404 keep their shape and words. A thrown
  // value that is not an Error (null, a string, a plain object that looks
  // like an HTTP error) names no status anyone vouched for: it is a 500.
  const internalError = (request: FastifyRequest, reply: FastifyReply, status: number) =>
    reply.code(status).send({ error: "internal_error", message: "Internal server error", requestId: request.id });
  app.setErrorHandler((error: Error & { statusCode?: unknown; status?: unknown }, request, reply) => {
    const thrown: unknown = error;
    if (!(thrown instanceof Error)) {
      request.log.error({ err: thrown, reqId: request.id }, "request failed");
      return internalError(request, reply, 500);
    }
    const declared = typeof error.statusCode === "number" ? error.statusCode : error.status;
    const clientError = typeof declared === "number" && declared >= 400 && declared < 500;
    if (clientError) return reply.send(error);
    const status = typeof declared === "number" && declared >= 500 && declared <= 599 ? declared : 500;
    request.log.error({ err: error, reqId: request.id }, "request failed");
    return internalError(request, reply, status);
  });
  app.register(sensible);
  // Generous global ceiling; sign-in, enrollment and the routes that start
  // a build or a signing have tighter limits of their own, set per route.
  // Incident ingest is limited per authenticated principal (rate-limit.ts).
  app.register(rateLimit, {
    // Applied below as an app-level hook, the global limit and each route's
    // own, so it runs before authentication (failed-auth requests must still
    // be counted).
    global: false,
    ...(opts.store ? { store: opts.store } : {}),
    timeWindow: "1 minute",
    keyGenerator: (req) => incidentPrincipal(req, db, authCtx),
    allowList: (_req, key) => key === "gateway",
    max: (_req, key) => (key.startsWith("agent:") ? AGENT_INCIDENT_LIMIT : DEFAULT_LIMIT),
  });
  // Hooks and routes are added once the rate-limit plugin has loaded: its
  // onRoute hook only sees routes registered after it, and the limiting hook
  // must precede the auth hook.
  app.after(() => {
    const globalLimit = app.rateLimit();
    // A route with its own `rateLimit` config gets its own limiter, made
    // once per route (keyed by that `rateLimit` object, which a GET route
    // shares with the HEAD route Fastify adds for it, so the two draw on one
    // budget) with the registration's key generator, allow list and time
    // window, and its own bucket: it does not draw on the global one. It runs here, at the app
    // level, because the hook the plugin adds to such a route runs after the
    // auth hook below, which would refuse a request without credentials
    // before it was counted. The plugin's own route hook then finds the
    // request already limited and does nothing.
    const routeLimits = new WeakMap<object, ReturnType<typeof app.rateLimit>>();
    app.addHook("onRequest", async function (req, reply) {
      const config = req.routeOptions.config;
      const own = config?.rateLimit;
      if (config == null || own == null || typeof own !== "object") {
        await globalLimit.call(this, req, reply);
        return;
      }
      let limit = routeLimits.get(own);
      if (limit === undefined) {
        limit = app.rateLimit(own);
        routeLimits.set(own, limit);
      }
      await limit.call(this, req, reply);
    });
    app.addHook("onRequest", makeAuthHook(db, authCtx, now));
  });
  return routes;
}

export function buildServer(
  opts: {
    dbPath?: string;
    reader?: { port: number; host: string; failed: () => void };
    senders?: Record<string, AlertSender>;
    now?: () => number;
    /** Where the log goes instead of stdout (tests read it). */
    logStream?: NodeJS.WritableStream;
    /**
     * Check every 2xx JSON answer against its documented schema
     * (openapi/answer-check.ts). Defaults to on under vitest only, which
     * sets VITEST; the API's own start-up (below) passes false.
     */
    checkAnswers?: boolean;
    /** The geo lookup instead of F0_GEOIP_DB's (tests). */
    geo?: GeoLookup;
  } = {},
) {
  const now = opts.now ?? Date.now;
  // Refuses (StartupError) a token that is still the placeholder an example
  // file once shipped: such a value is public, so a deployment running on it
  // has no credential at all.
  const placeholder = placeholderSecretRefusal(process.env, PLACEHOLDER_CHECKED);
  if (placeholder) throw new StartupError(placeholder);
  // Refuses (StartupError) a retention that is not a whole number of days,
  // before anything touches the database.
  const retention = retentionStatusSchema.parse(retentionConfig(process.env));
  // Refuses (StartupError) an F0_ENROLL_APPROVAL that is neither `required`
  // nor `auto`: a typo must not decide whether agents wait for approval.
  try {
    enrollApprovalFromEnv(process.env.F0_ENROLL_APPROVAL);
  } catch (err) {
    throw new StartupError((err as Error).message);
  }
  const dbPath = opts.dbPath ?? process.env.F0_DB_PATH ?? "./f0_deception.db";
  // Made before the database is opened, so the upgrade steps of migrate can
  // say in the log what they are doing and how long they took.
  const app = createHttpApp(opts.logStream);
  const db = createDb(dbPath);
  migrate(db, { info: (m) => app.log.info(m) });
  const authCtx = buildAuthContext();
  // Refuses (StartupError) to serve with no credentials unless F0_OPEN_MODE=1.
  assertStartable(db, authCtx);
  // Refuses (StartupError) to start when the master key cannot open the
  // stored secrets; with no key and nothing sealed, plaintext mode.
  // The master keys are read once (a key file is not read twice) and go to
  // both initSealing and the breadcrumb key.
  const masterKeys = loadMasterKeys(process.env);
  const sealer = initSealing(db, process.env, new Date(now()), masterKeys);
  // The key breadcrumb passwords are HMAC'd under for the lookup at ingest:
  // derived from the master key, or, in plaintext mode, a random key kept in
  // pipeline_state (breadcrumbs/keys.ts). A master key removed never gets
  // here: initSealing has refused the start, and nothing was deleted.
  const breadcrumbKey = loadBreadcrumbKey(db, masterKeys.current, new Date(now()));

  // Before any route: breadcrumb passwords HMAC'd under another key (a
  // master-key rotation, a plaintext install given a key) are HMAC'd again
  // under this one, so a password planted before the change still matches.
  // Then rows under this key are checked (all up to 10,000, else 10,000 in
  // turn per start): a sealed password that does not open or does not match
  // its HMAC is marked and never matches. Batches of 500 rows, a
  // transaction each; resumable. Measured: about 0.4 s to rekey and check
  // 10,000 rows, about 0.06 s to check them. Marked rows are named (by id) in a
  // warning and an audit row. One API process per database (store.ts).
  rekeyBreadcrumbs(db, sealer, breadcrumbKey, new Date(now()), { warn: (m) => app.log.warn(m) });
  // Rule 2: seal what is still plaintext, before the server listens (ready()
  // runs onReady hooks first; a throw fails the start). Batches of
  // SEAL_BATCH_ROWS rows yield to the event loop in between. A sealed value
  // read alongside that does not open is logged (table, column, row id).
  // Then, if sealing replaced anything (now or at a start whose scrub never
  // finished), compact the file so the old plaintext is gone from it; a
  // failed scrub is logged and retried at the next start, never fatal (one
  // whose checkpoint alone a reader blocked is finished by the worker's
  // "scrub checkpoint retry" job).
  // The delivery worker starts only after all of this (startServer).
  app.addHook("onReady", async () => {
    await sealAllPlaintext(db, sealer, SEALED_COLUMNS, new Date(now()), (message) => app.log.warn(message));
    scrubIfPending(db, { info: (m) => app.log.info(m), error: (m) => app.log.error(m) });
  });
  const reader = opts.reader && new ReaderHost({ dbPath, port: opts.reader.port, host: opts.reader.host }, db, app.log, opts.reader.failed);
  const routes = configureHttp(app, db, authCtx, now, { checkAnswers: opts.checkAnswers, store: reader?.store });
  if (reader) app.addHook("onClose", async () => reader.close());
  if (isOpenMode(db, authCtx)) {
    app.log.warn(
      "API AUTH IS OPEN (F0_OPEN_MODE=1): no F0_ADMIN_TOKEN/F0_INTERNAL_SECRET " +
        "set and no API keys exist. All console routes are unauthenticated until " +
        "you set F0_ADMIN_TOKEN or create a key via POST /api/v1/auth/keys.",
    );
    recordAudit(db, { actor: SYSTEM_ACTOR, action: "system.open_mode", outcome: "ok" }, new Date(now()));
  }
  if (sealer.mode === "plaintext") {
    // initSealing has written the system.plaintext_mode audit row.
    app.log.warn(
      "SECRETS ARE STORED IN PLAINTEXT: F0_MASTER_KEY is not set. Signing keys, " +
        "certificates, channel secrets and captured credentials are readable by " +
        "anyone who reads the database. Set F0_MASTER_KEY or F0_MASTER_KEY_FILE " +
        "(openssl rand -base64 32) to encrypt them at the next start.",
    );
  }

  // Alert outbox: ingest enqueues inside its transaction, the worker delivers.
  // The worker is started by the entry point below, never here (tests tick it).
  const senders = opts.senders ?? defaultSenders;
  const worker = new DeliveryWorker(db, { senders, now, sealer });
  const alertThrottlePerMinute = positiveIntEnv("F0_MAX_ALERTS_PER_MINUTE", 1);
  const throttle = new ThrottleStore({
    maxPerMinute: alertThrottlePerMinute,
    maxPerTokenPerMinute: positiveIntEnv("F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE", 10),
  });
  const maxAgeHours = positiveIntEnv("F0_ALERT_MAX_AGE_HOURS", 24);
  const pipeline = new AlertPipeline(db, worker, throttle, { maxAgeHours, now, senders, sealer });
  const health = new ChannelHealth(db, { maxAgeHours, now });
  const gatewayMonitor = new GatewayMonitor(db, { maxAgeHours, now, onAlert: () => worker.nudge() });
  // Takes its start time now: silence is measured from it, not from before a restart.
  const agentMonitor = new AgentMonitor(db, { maxAgeHours, now, onAlert: () => worker.nudge() });
  const reviewDue = new ReviewDueJob(db, { maxAgeHours, onAlert: () => worker.nudge() });
  const retentionSweep = new RetentionSweep(db, retention, {
    info: (m) => app.log.info(m),
    error: (m) => app.log.error(m),
  });
  // The background jobs, each on its own cadence (scheduler.ts), run from
  // the one onTick hook: on each worker tick only those due run. They are
  // independent, so a throw from one does not skip the others.
  const scheduler = new Scheduler({ error: (obj, m) => app.log.error(obj, m) });
  // Rewrites events stored before the vault, a batch a tick, until it is
  // done; the pass that finishes compacts the database. Then never again in
  // this process (a done backfill stays done).
  let vaultBackfilled = false;
  scheduler.whenDue(
    "vault backfill",
    (t) => (vaultBackfilled ? Infinity : t),
    () => {
      vaultBackfilled = backfillVault(db, sealer, undefined, {
        info: (m) => app.log.info(m),
        error: (m) => app.log.error(m),
      }).done;
    },
  );
  // Gives the incidents stored before incidents.country their geo's country:
  // a batch a pass on its own timer, every COUNTRY_BACKFILL_EVERY_MS while
  // rows remain, whatever the worker's ticks (incident-country.ts), until
  // done; then never again in this process. Done at once on a database with
  // no located incident. Started with the worker (startServer), stopped on
  // close.
  const countryBackfill = new CountryBackfillRunner(() => backfillCountries(db), {
    error: (obj, m) => app.log.error(obj, m),
  });
  // A scrub (sealed-columns.ts) whose closing checkpoint a reader blocked
  // (an f0-backup holding its snapshot) at the start or at the vault
  // backfill's end: every minute, one read of a pipeline_state row, and a
  // truncating checkpoint that does not wait when one is owed.
  scheduler.every("scrub checkpoint retry", SCRUB_RETRY_MS, () => {
    finishOwedScrub(db, { info: (m) => app.log.info(m), error: (m) => app.log.error(m) });
  });
  // Hourly (the first tick after a start runs it); after the backfill, so
  // values it moves this tick are swept by their age.
  scheduler.every("campaign expiry", 30_000, t => { endCampaigns(db, t); });
  scheduler.every("retention sweep", RETENTION_INTERVAL_MS, (t) => retentionSweep.runIfDue(t));
  // When the earliest throttle window closes (kept in memory: no read
  // before then); its digests go out then.
  scheduler.whenDue("pipeline sweep", () => pipeline.nextSweepAt(), (t) => pipeline.sweep(t));
  scheduler.every("gateway silence check", JOB_CADENCE_MS.gatewayMonitor, (t) => gatewayMonitor.check(t));
  scheduler.every("agent silence check", JOB_CADENCE_MS.agentMonitor, (t) => agentMonitor.check(t));
  scheduler.every("channel health check", JOB_CADENCE_MS.channelHealth, (t) => health.check(t));
  // Every 10 minutes (the first tick after a start runs it).
  scheduler.every("token review-due check", REVIEW_CHECK_INTERVAL_MS, (t) => reviewDue.runIfDue(t));
  // The decoy files' hashes, measured after a start up to 50 tokens (and
  // about 4 MiB of file) a tick (decoy-files.ts) until every token a sensor
  // names is done, so the first listing and heartbeats find them kept; then
  // never again in this process.
  const decoyWarmUp = new DecoyHashWarmUp(db, sealer, { error: (obj, m) => app.log.error(obj, m) });
  scheduler.whenDue(
    "decoy hash warm-up",
    (t) => (decoyWarmUp.done ? Infinity : t),
    () => decoyWarmUp.pass(),
  );
  // Incidents whose group join failed at ingest, 500 a run; with none it is
  // one indexed read. A failed join asks for a run at the next tick.
  scheduler.every("incident group repair", JOB_CADENCE_MS.groupRepair, (t) => {
    groupUngrouped(db, 500, { now: t, log: app.log });
  });
  onGroupRepairRequest(db, () => {
    scheduler.request("incident group repair");
    worker.nudge();
  });
  worker.setHooks({ onTick: (t) => scheduler.run(t) });
  worker.setHooks({
    onResult: (channelId, ok, error, reasonClass) => health.onResult(channelId, ok, error, reasonClass),
    onDelivered: (deliveryId) => health.onDelivered(deliveryId),
    onDead: (deliveryIds) => health.onDead(deliveryIds),
  });
  // Digests for windows that fell due while the API was down.
  pipeline.sweep(now());
  app.addHook("onClose", async () => {
    countryBackfill.stop();
    await worker.stop();
  });
  const geo =
    opts.geo ??
    createGeoLookup(process.env.F0_GEOIP_DB, {
      warn: (msg) => app.log.warn(msg),
    });
  // GET /stats' figures for up to 5 s, cleared by a critical ingest and by an acknowledge (stats-cache.ts).
  const statsCache = new StatsCache<DashboardStats>(now);
  const invalidate = () => { statsCache.clear(); reader?.invalidate(); };

  app.after(() => {
    registerAuthRoutes(app, db, authCtx, now);
    registerOidcRoutes(app, db, authCtx, now);
    registerUserRoutes(app, db, now);
    registerTokenRoutes(
      app,
      db,
      pipeline,
      geo,
      sealer,
      agentMonitor,
      breadcrumbKey,
      now,
      invalidate,
      invalidate,
    );
    registerAlertRoutes(app, db, pipeline, sealer, now);
    registerPipelineRoutes(app, db, { worker, gatewayMonitor, now });
    registerAgentRoutes(app, db, agentMonitor, sealer, now);
    registerAgentGroupRoutes(app, db, pipeline, sealer, now);
    registerReleaseRoutes(app, db, sealer);
    registerCodeSignRoutes(app, db, sealer);
    registerEnrollmentRoutes(app, db);
    registerAuditRoutes(app, db);
    registerBreadcrumbRoutes(app, db, sealer, breadcrumbKey, now);
    registerCloudRoutes(app, db, sealer, now);
    registerSourceRoutes(app, db, { maxAgeHours, onAlert: () => worker.nudge() }, now);
    registerIncidentGroupRoutes(app, db, now, invalidate);
    registerStatsRoutes(app, db, statsCache, now);
    registerCoverageRoutes(app, db, now);
    registerReports(app, db, statsCache, now);
    registerOpenApiRoutes(app, routes);
    registerStatusRoutes(app, {
      alertThrottlePerMinute,
      achillesUrl: authCtx.console.achillesUrl,
      geoEnabled: geo.enabled,
      isOpenMode: () => isOpenMode(db, authCtx),
      secretsAtRest: sealer.mode,
      envAdminLastUsedAt: () => envAdminLastUsedAt(db),
      secretsScrubPending: () => scrubPending(db),
      retention,
      pipeline: () => ({
        outbox: outboxStatus(db, now()),
        gateway: gatewayMonitor.status(),
      }),
    });
  });

  // GET /stats once before the API listens: on a large database its first
  // computation reads its indexes from disk (seconds on a million incidents
  // after a cold boot), and it must not land on the API's one thread inside
  // an attack. The gain is the page cache it warms (the first GET /stats
  // after it costs what a warm one does); the figures it keeps expire 5 s
  // after it began, so they serve only a viewer within that time. A
  // failure here costs only the warm-up.
  const warmUp = (): void => {
    const started = performance.now();
    try {
      dashboardStats(db, statsCache, now);
      app.log.info(`Computed the dashboard's figures once before listening (${Math.round(performance.now() - started)} ms).`);
    } catch (err) {
      app.log.warn({ errorClass: err instanceof Error ? err.constructor.name : typeof err }, "Could not compute the dashboard's figures before listening; the first GET /stats will.");
    }
  };

  return { app, db, reader, worker, pipeline, routes, sealer, agentMonitor, gatewayMonitor, health, scheduler, statsCache, warmUp, countryBackfill };
}

/**
 * Run the onReady hooks (sealing and the scrub), warm GET /stats
 * (`warmUp`), listen, then start the delivery worker and the country
 * backfill (`countryBackfill`, its own timer): no delivery goes out before
 * the hooks have finished, and none at all when they fail. Resolves to the
 * bound address; rejects with listen()'s error.
 *
 * When `opts.stopping()` is true once listen() resolves (a shutdown signal
 * arrived during start-up), neither is started: the server is closed again
 * and the promise rejects.
 */
export async function startServer(
  built: Pick<ReturnType<typeof buildServer>, "app" | "worker"> & Partial<Pick<ReturnType<typeof buildServer>, "warmUp" | "countryBackfill" | "reader">>,
  at: { port: number; host: string },
  opts: { stopping?: () => boolean } = {},
): Promise<string> {
  // The onReady hooks (sealing, the scrub), then the warm-up, then listen.
  await built.app.ready();
  built.warmUp?.();
  try {
    if (built.reader) await built.reader.start();
    if (built.reader && opts.stopping?.()) throw new Error("shut down during reader start-up");
    await built.app.listen(at);
  } catch (error) {
    await built.reader?.close();
    throw error;
  }
  if (opts.stopping?.()) {
    await built.app.close();
    throw new Error("shut down during start-up");
  }
  built.worker.start();
  built.countryBackfill?.start();
  return boundAddress(built.app);
}

/**
 * The address the server is bound to, as `http://host:port`. Read from the
 * socket: what listen() resolves to is an interface's address, and nothing
 * at all when it is bound to every address on a host with no interface up.
 */
function boundAddress(app: FastifyInstance): string {
  const address = app.server.address();
  if (address === null) return "an unknown address";
  if (typeof address === "string") return address;
  const host = address.family === "IPv6" ? `[${address.address}]` : address.address;
  return `http://${host}:${address.port}`;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split("/").pop()!)) {
  let built: ReturnType<typeof buildServer>;
  let readerFailed = false;
  try {
    // The answer check is for tests: off here whatever the environment holds (VITEST is no F0_* variable).
    const port = process.env.F0_READER_PORT;
    if (port && (!/^[1-9]\d{0,4}$/.test(port) || Number(port) < 1 || Number(port) > 65535 ||
        Number(port) === Number(process.env.F0_API_PORT ?? 8443) || process.env.F0_DB_PATH === ":memory:")) {
      throw new StartupError("F0_READER_PORT needs a distinct TCP port and a file-backed database");
    }
    built = buildServer({
      checkAnswers: false,
      reader: port ? { port: Number(port), host: process.env.F0_READER_HOST || "127.0.0.1",
        failed: () => {
          readerFailed = true;
          app.log.error("console reader exited unexpectedly, restarting the API under its supervisor");
          void stop("reader failure");
        },
      } : undefined,
    });
  } catch (err) {
    if (err instanceof StartupError) {
      process.stderr.write(`${err.message}\n`);
      process.exit(1);
    }
    throw err;
  }
  const { app, db } = built;
  // Before listen(): start-up (sealing, compaction) can take a while, and
  // a container's PID 1 ignores SIGTERM until a handler exists.
  const stop = installShutdown({ app, db }, { exit: code => process.exit(readerFailed ? 1 : code) });
  const port = Number(process.env.F0_API_PORT ?? 8443);
  startServer(built, { port, host: "0.0.0.0" }, { stopping: () => stop.stopping })
    .then((addr) => app.log.info(`f0_deception API listening on ${addr}`))
    .catch((err) => {
      // A failure caused by a shutdown under way is the shutdown's to end.
      if (stop.stopping) return;
      app.log.error(err);
      closeDatabase(db, app.log);
      process.exit(1);
    });
}
