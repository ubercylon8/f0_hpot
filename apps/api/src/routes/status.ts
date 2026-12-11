import type { FastifyInstance } from "fastify";
import type { PipelineStatus } from "@f0/deception-shared";
import { capabilities } from "../capabilities.js";

export interface StatusDeps {
  geoEnabled: boolean;
  /** Evaluated per request (open mode flips without a restart). */
  isOpenMode: () => boolean;
  /** Evaluated per request: the outbox is read live, the gateway part comes from the GatewayMonitor. */
  pipeline: () => PipelineStatus;
}

/**
 * Server/runtime status for the settings page. Needs `read`, like every
 * other console GET (route-access.ts).
 */
export function registerStatusRoutes(app: FastifyInstance, deps: StatusDeps): void {
  app.get("/api/v1/status", { config: { permission: "read" } }, async () => ({
    geoipEnabled: deps.geoEnabled,
    authOpenMode: deps.isOpenMode(),
    enrollmentConfigured: !!process.env.F0_ENROLLMENT_TOKEN,
    alertThrottlePerMinute: Number(process.env.F0_MAX_ALERTS_PER_MINUTE ?? 1),
    // Host-dependent console actions; the UI disables what cannot work here
    // instead of letting the button fail with an opaque 400.
    capabilities: capabilities(),
    pipeline: deps.pipeline(),
  }));
}
