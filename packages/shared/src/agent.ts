import { z } from "zod";

export const agentStatusSchema = z.enum([
  "online",
  "offline",
  "degraded",
  "retired",
]);
export type AgentStatus = z.infer<typeof agentStatusSchema>;

/**
 * The sensors an agent runs, by the names it reports them under (each
 * sensor's `Name()` in agent/internal/sensors). The API validates a sensor
 * config against it and the console offers it.
 */
export const sensorKindSchema = z.enum([
  "ssh",
  "http_login",
  "smb",
  "rdp",
  "planted_credential",
  "file_watch",
]);
export type SensorKind = z.infer<typeof sensorKindSchema>;

/** What the API and console say about a sensor; `unknown` until a heartbeat reports it. */
export const sensorRunStateSchema = z.enum(["running", "failed", "unknown"]);
export type SensorRunState = z.infer<typeof sensorRunStateSchema>;

export const agentInfoSchema = z.object({
  id: z.string(),
  hostname: z.string(),
  platform: z.string(),
  version: z.string(),
  status: agentStatusSchema,
  lastSeenAt: z.string().datetime(),
  /**
   * Until when an enrollment under this hostname may replace the agent's key
   * (POST /agents/:id/reenroll); null when that window is not open.
   */
  reenrollUntil: z.string().datetime().nullable().optional(),
  sensors: z.array(
    z.object({
      kind: sensorKindSchema,
      enabled: z.boolean(),
      config: z.record(z.string(), z.unknown()).default({}),
      /** What the agent last reported; `unknown` until a heartbeat reports it. */
      state: sensorRunStateSchema.default("unknown"),
      /** The error text that report carried, as the agent sent it. */
      stateError: z.string().nullable().default(null),
      /** When the API received that report (the API's clock). */
      stateAt: z.string().datetime().nullable().default(null),
      /** Panics the agent counted for this sensor since its sensors last started (at its start or a configuration change). */
      panics: z.number().int().min(0).default(0),
    }),
  ),
});
export type AgentInfo = z.infer<typeof agentInfoSchema>;

/**
 * Alert channel kinds. Cross-app shape: the API validates against this and
 * the console renders from it. It previously lived here unused while the
 * API redefined its own copy inline, and the two drifted (this list was
 * missing "loki") — exactly what AGENTS.md invariant 3 forbids.
 */
export const alertChannelKindSchema = z.enum([
  "email",
  "webhook",
  "syslog",
  "elasticsearch",
  "loki",
]);
export type AlertChannelKind = z.infer<typeof alertChannelKindSchema>;

/** Run state of one sensor, as the agent reports it in a heartbeat. */
export const sensorStateSchema = z.object({
  id: z.string().min(1).max(64),
  kind: z.string().min(1).max(32),
  state: z.enum(["running", "failed"]),
  error: z.string().max(500).optional(),
  panics: z.number().int().min(0),
});
export type SensorState = z.infer<typeof sensorStateSchema>;

/**
 * The most sensors one agent has: the cap on the set an operator saves
 * (PUT /agents/:id/sensors) and on the states one heartbeat carries.
 */
export const MAX_AGENT_SENSORS = 64;

export const heartbeatSensorsSchema = z.array(sensorStateSchema).max(MAX_AGENT_SENSORS);
export type HeartbeatSensors = z.infer<typeof heartbeatSensorsSchema>;
