import Fastify from "fastify";
import sensible from "@fastify/sensible";
import rateLimit from "@fastify/rate-limit";
import { createDb, migrate } from "./db/index.js";
import { registerTokenRoutes } from "./routes/tokens.js";
import { registerAlertRoutes } from "./routes/alerts.js";
import { registerAgentRoutes } from "./routes/agents.js";
import { registerReleaseRoutes } from "./routes/releases.js";
import { registerAuthRoutes } from "./routes/auth.js";
import { registerStatsRoutes } from "./routes/stats.js";
import { registerStatusRoutes } from "./routes/status.js";
import { registerCodeSignRoutes } from "./routes/codesign.js";
import { registerEnrollmentRoutes } from "./routes/enrollment.js";
import { AlertDispatcher } from "./alerts/dispatcher.js";
import { buildAuthContext, isOpenMode, makeAuthHook } from "./auth.js";
import { createGeoLookup } from "./geoip.js";
import {
  AGENT_INCIDENT_LIMIT,
  DEFAULT_LIMIT,
  incidentPrincipal,
  parseTrustedProxies,
} from "./rate-limit.js";

export function buildServer(opts: { dbPath?: string } = {}) {
  const dbPath = opts.dbPath ?? process.env.F0_DB_PATH ?? "./f0_deception.db";
  const db = createDb(dbPath);
  migrate(db);

  const app = Fastify({
    logger: true,
    bodyLimit: 1024 * 1024,
    // Name the proxy alone (never a network): see spec §4.2.
    trustProxy: parseTrustedProxies(process.env.F0_TRUSTED_PROXIES),
  });
  app.register(sensible);
  const authCtx = buildAuthContext();
  // Generous global ceiling; sensitive public endpoints tighten it per-route.
  // Incident ingest is limited per authenticated principal (rate-limit.ts).
  app.register(rateLimit, {
    // Applied below as an app-level hook so it runs before authentication
    // (failed-auth requests must still be counted).
    global: false,
    timeWindow: "1 minute",
    keyGenerator: (req) => incidentPrincipal(req, db, authCtx),
    allowList: (_req, key) => key === "gateway",
    max: (_req, key) => (key.startsWith("agent:") ? AGENT_INCIDENT_LIMIT : DEFAULT_LIMIT),
  });
  // Hooks and routes are added once the rate-limit plugin has loaded: its
  // onRoute hook (per-route limits such as enroll's 10/min) only sees routes
  // registered after it, and its app-level hook must precede the auth hook.
  app.after(() => {
    const globalLimit = app.rateLimit();
    app.addHook("onRequest", async function (req, reply) {
      // Routes with their own rateLimit config (enroll, login) are limited by
      // the plugin's route hook; the plugin runs only one limiter per request,
      // so the global one must not pre-empt it.
      if (req.routeOptions.config?.rateLimit != null) return;
      await globalLimit.call(this, req, reply);
    });
    app.addHook("onRequest", makeAuthHook(db, authCtx));
  });
  if (isOpenMode(db, authCtx)) {
    app.log.warn(
      "API AUTH IS OPEN: no F0_ADMIN_TOKEN/F0_INTERNAL_SECRET set and no API " +
        "keys exist. All console routes are unauthenticated until you set " +
        "F0_ADMIN_TOKEN or create a key via POST /api/v1/auth/keys.",
    );
  }

  const dispatcher = new AlertDispatcher(db, {
    maxAlertsPerMinute: Number(process.env.F0_MAX_ALERTS_PER_MINUTE ?? 1),
  });
  const geo = createGeoLookup(process.env.F0_GEOIP_DB, {
    warn: (msg) => app.log.warn(msg),
  });

  app.after(() => {
    registerAuthRoutes(app, db, authCtx);
    registerTokenRoutes(app, db, dispatcher, geo);
    registerAlertRoutes(app, db, dispatcher);
    registerAgentRoutes(app, db);
    registerReleaseRoutes(app, db);
    registerCodeSignRoutes(app, db);
    registerEnrollmentRoutes(app, db);
    registerStatsRoutes(app, db);
    registerStatusRoutes(app, {
      geoEnabled: geo.enabled,
      isOpenMode: () => isOpenMode(db, authCtx),
    });
  });

  return { app, db };
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split("/").pop()!)) {
  const { app } = buildServer();
  const port = Number(process.env.F0_API_PORT ?? 8443);
  app
    .listen({ port, host: "0.0.0.0" })
    .then((addr) => app.log.info(`f0_deception API listening on ${addr}`))
    .catch((err) => {
      app.log.error(err);
      process.exit(1);
    });
}
