import type { FastifyInstance } from "fastify";
import { roleHas, type PipelineStatus, type RetentionStatus, type SecretsAtRest } from "@f0/deception-shared";
import { capabilities } from "../capabilities.js";

export interface StatusDeps {
  alertThrottlePerMinute: number;
  geoEnabled: boolean;
  achillesUrl: string | null;
  /** Evaluated per request (open mode flips without a restart). */
  isOpenMode: () => boolean;
  /** Evaluated per request: the outbox is read live, the gateway part comes from the GatewayMonitor. */
  pipeline: () => PipelineStatus;
  /** Fixed at start (sealing.ts). */
  secretsAtRest: SecretsAtRest;
  /** Evaluated per request: pipeline_state["env_admin:last_used"]. */
  envAdminLastUsedAt: () => string | null;
  /** Evaluated per request: a compaction is still owed after sealing (sealed-columns.ts). */
  secretsScrubPending: () => boolean;
  /** Fixed at start (retention.ts); shown to every role. */
  retention: RetentionStatus;
}

/**
 * Server/runtime status for the settings page. Needs `read`, like every
 * other console GET (route-access.ts). The security posture (open mode,
 * secrets at rest, admin-token use) is shown only to a principal that may
 * manage keys; every other field is the same for every role.
 */
export function registerStatusRoutes(app: FastifyInstance, deps: StatusDeps): void {
  app.get("/api/v1/status", { config: { permission: "read" } }, async (request) => {
    const role = request.principal?.role ?? null;
    const security =
      role !== null && roleHas(role, "keys:manage")
        ? {
            authOpenMode: deps.isOpenMode(),
            secretsAtRest: deps.secretsAtRest,
            envAdminLastUsedAt: deps.envAdminLastUsedAt(),
            secretsScrubPending: deps.secretsScrubPending(),
          }
        : {};
    return {
      geoipEnabled: deps.geoEnabled,
      ...(request.principal?.kind === "anonymous" ? {} : { achillesUrl: deps.achillesUrl }),
      ...security,
      enrollmentConfigured: !!process.env.F0_ENROLLMENT_TOKEN,
      alertThrottlePerMinute: deps.alertThrottlePerMinute,
      // Host-dependent console actions; the UI disables what cannot work here
      // instead of letting the button fail with an opaque 400.
      capabilities: capabilities(),
      pipeline: deps.pipeline(),
      retention: deps.retention,
    };
  });
}
