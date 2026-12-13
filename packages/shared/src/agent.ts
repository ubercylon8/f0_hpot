import { z } from "zod";
import { tokenIdSchema } from "./token.js";
import { hostPathRefusalSchema } from "./host-path.js";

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
  "winlog",
]);
export type SensorKind = z.infer<typeof sensorKindSchema>;

/** What the API and console say about a sensor; `unknown` until a heartbeat reports it. */
export const sensorRunStateSchema = z.enum(["running", "failed", "unknown"]);
export type SensorRunState = z.infer<typeof sensorRunStateSchema>;

/**
 * Why a configured decoy file was not delivered to the agent: its token is
 * gone or no longer active, has no file to plant, its file is over
 * DECOY_FILE_LIMITS.maxArtifactBytes or past the agent's
 * maxAgentArtifactBytes (files are counted in the order the sensors were
 * saved), the stored entry is not a valid file, (a token's file) the
 * agent is of a release before decoy files: its heartbeat lists no
 * `decoy_have`, or (a cloud token's file) the cloud decoy is not armed: it
 * has no key to put in the file yet.
 */
export const undeliveredReasonSchema = z.enum([
  "token_missing",
  "token_inactive",
  "no_file",
  "too_large",
  "over_budget",
  "invalid",
  "agent_too_old",
  "not_armed",
]);
export type UndeliveredReason = z.infer<typeof undeliveredReasonSchema>;

/** A decoy file left out of what the agent receives: its name (`#<n>`, its position, when it has no valid one) and why. */
export const undeliveredFileSchema = z.object({ name: z.string(), reason: undeliveredReasonSchema });
export type UndeliveredFile = z.infer<typeof undeliveredFileSchema>;

/**
 * The most files an agent's host writer records (its manifest). The agent
 * enforces it (agent/internal/hostwrite: MaxEntries).
 */
export const HOST_WRITE_MAX_ENTRIES = 256;

/**
 * The agent's host writer as its heartbeat reports it (`host_writes`): `ok`;
 * `full` while HOST_WRITE_MAX_ENTRIES files are recorded; `unreadable` when
 * its manifest cannot be read (every write and removal is refused);
 * `unavailable` when it has no usable state directory. `error` is the
 * agent's own text: shown as text, never trusted.
 */
export const hostWriteStatusSchema = z.object({
  state: z.enum(["ok", "full", "unreadable", "unavailable"]),
  entries: z.number().int().min(0).max(HOST_WRITE_MAX_ENTRIES),
  error: z.string().max(500).optional(),
});
export type HostWriteStatus = z.infer<typeof hostWriteStatusSchema>;

/**
 * Why the agent's host writer refused a write or a removal: a path the rule
 * refuses (hostPathRefusalSchema; `denied` also for a path that resolves on
 * the host under a denied directory), and the writer's own reasons. The agent
 * reports one inside an error text (`path refused (<reason>): <detail>`).
 */
export const hostWriteRefusalSchema = z.enum([
  ...hostPathRefusalSchema.options,
  "exists_not_ours",
  "changed_since_written",
  "not_regular",
  "in_use",
  "parent_outside_home",
  "manifest_full",
  "manifest_unreadable",
  "unavailable",
]);
export type HostWriteRefusal = z.infer<typeof hostWriteRefusalSchema>;

/** What became of a removal the console asked for, as the agent reports it (`removal_results`). */
export const removalResultSchema = z.object({
  id: z.string().min(1).max(64),
  outcome: z.enum(["removed", "missing", "changed", "not_ours", "refused"]),
  error: z.string().max(500).optional(),
});
export type RemovalResult = z.infer<typeof removalResultSchema>;

/** The most removals one heartbeat answer carries, and removal results one heartbeat reports. */
export const MAX_REMOVALS = 64;

/** An agent's id: `agt_` and 16 lowercase hex characters (8 random bytes, routes/agents.ts). */
export const agentIdSchema = z.string().regex(/^agt_[0-9a-f]{16}$/, "not a valid agent id");

/**
 * An agent's approval: a `pending` agent is given no sensors, deployments or
 * files until an operator approves it. Here rather than in fleet.ts, which
 * imports this file, so agentInfoSchema can name it.
 */
export const agentApprovalSchema = z.enum(["pending", "approved"]);
export type AgentApproval = z.infer<typeof agentApprovalSchema>;

export const agentInfoSchema = z.object({
  id: z.string(),
  hostname: z.string(),
  platform: z.string(),
  version: z.string(),
  /** The operator's note about it; absent from an older API. */
  memo: z.string().nullable().optional(),
  status: agentStatusSchema,
  /** Its last heartbeat (enrolment sets it); null on a row that never had one. */
  lastSeenAt: z.string().datetime().nullable(),
  /**
   * Until when an enrollment under this hostname may replace the agent's key
   * (POST /agents/:id/reenroll); null when that window is not open.
   */
  reenrollUntil: z.string().datetime().nullable().optional(),
  /** The canonical address of its last heartbeat (through F0_TRUSTED_PROXIES; may be shared, NAT); null when none parsed; absent from an older API. */
  lastSourceIp: z.string().nullable().optional(),
  /** The agent's host writer as its last heartbeat reported it; null: it has not reported one (a release before host-write records). */
  hostWrites: hostWriteStatusSchema.nullable().default(null),
  /** Whether the agent waits for an operator's approval; absent from an older API. */
  approval: agentApprovalSchema.optional(),
  /** The enrolment token of its latest enrolment: a managed token's id, or `bootstrap`; null from before; absent from an older API. */
  enrolledVia: z.string().nullable().optional(),
  /** Since when it waits for approval (its enrolment's time); null while approved; absent from an older API. */
  pendingSince: z.string().datetime().nullable().optional(),
  /** The group whose profile it runs; null when none; absent from an older API. */
  groupId: z.string().nullable().optional(),
  /** Increases with every change to its sensors: a sensor save names the version it was edited from; absent from an older API. */
  sensorsVersion: z.number().int().min(0).optional(),
  sensors: z.array(
    z.object({
      /** The sensor's id, kept across saves; absent from an older API. */
      id: z.string().optional(),
      /** The agent it belongs to; absent from an older API. */
      agentId: z.string().optional(),
      /** The group the sensor belongs to (read-only in the agent's editor); null for the agent's own; absent from an older API. */
      groupId: z.string().nullable().optional(),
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
      /** The configured decoy files the agent is not being given, as of now. */
      undelivered: z.array(undeliveredFileSchema).default([]),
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

/**
 * Bounds on the files an SMB share or an SSH shell serves. The agent
 * enforces the same numbers (agent/internal/sensors/decoyfs.go).
 */
export const DECOY_FILE_LIMITS = {
  maxFiles: 16,
  maxInlineBytes: 8192,
  maxNameLength: 64,
  maxArtifactBytes: 262144,
  /** The most bytes of token files one agent is given, all its sensors together (16 x 256 KiB). */
  maxAgentArtifactBytes: 4194304,
} as const;

/**
 * The most bytes of JSON one heartbeat answer carries. The API adds pending
 * deployments (oldest first) and then the decoy file bytes an agent does
 * not hold (in sensor order) while they fit; the rest go on later beats.
 * Over it only when one deployment alone is, or to send one owed file's
 * bytes. Kept under the 8 MiB the agent reads of an answer
 * (maxHeartbeatAnswer in agent/internal/api/client.go), which refuses
 * anything larger. A deployment whose payload alone is over this bound is
 * refused when it is queued.
 */
export const MAX_HEARTBEAT_ANSWER_BYTES = 6 * 1024 * 1024;

/** The longest directory a deployment (POST /api/v1/agents/:id/deploy, `target_dir`) names, in UTF-16 code units (zod's length). */
export const DEPLOY_TARGET_DIR_MAX = 200;

/** The sensor kinds that serve decoy files (an SMB share, the SSH shell): the only ones that take `files` and `share`. */
export const FILE_SERVING_SENSOR_KINDS = ["smb", "ssh"] as const satisfies readonly SensorKind[];

/** Lowercases ASCII letters only, the way an SMB server compares names. */
const asciiFold = (s: string) => s.replace(/[A-Z]/g, (c) => c.toLowerCase());

/**
 * Windows device names: the part of a name before its first dot, trailing
 * spaces dropped, in any case. Windows opens the device, whatever the
 * extension, so no real share or disk holds such a file.
 */
const windowsDeviceName = /^(con|prn|aux|nul|com[1-9]|lpt[1-9]) *(\.|$)/i;

/**
 * A name both an SMB client and a shell can show: printable ASCII, none of
 * the characters Windows refuses in a file name, not `.` or `..`, no
 * leading or trailing space or trailing dot (Windows strips them), and not
 * a Windows device name.
 */
export const decoyFileNameSchema = z
  .string()
  .regex(
    new RegExp(`^[\\x20-\\x7e]{1,${DECOY_FILE_LIMITS.maxNameLength}}$`),
    "1 to 64 printable ASCII characters",
  )
  .refine((s) => !/[\\/:*?"<>|]/.test(s), 'none of \\ / : * ? " < > |')
  .refine((s) => !s.startsWith(" ") && !s.endsWith(" "), "no leading or trailing space")
  .refine((s) => !s.endsWith("."), "no trailing dot, which also refuses . and ..")
  .refine((s) => !windowsDeviceName.test(s), "not a Windows device name");
export type DecoyFileName = z.infer<typeof decoyFileNameSchema>;

// The package compiles against ES2022 alone; every runtime it runs in (Node,
// the console's browser) has TextEncoder.
declare const TextEncoder: new () => { encode(input: string): Uint8Array };
const utf8Length = (s: string) => new TextEncoder().encode(s).length;

/**
 * An RFC 3339 time, seconds included (zod alone also takes `T05:06Z`, which
 * the agent's parser, Go's time.RFC3339, refuses), in the years 1980 to 2099
 * UTC, as the agent takes it.
 */
const decoyTimeSchema = z
  .string()
  .datetime({ offset: true })
  .regex(/T\d{2}:\d{2}:\d{2}/, "seconds included")
  .refine((s) => {
    const year = new Date(s).getUTCFullYear();
    return year >= 1980 && year <= 2099;
  }, "a year from 1980 to 2099");

const inlineTextSchema = z
  .string()
  .refine((s) => utf8Length(s) <= DECOY_FILE_LIMITS.maxInlineBytes, "at most 8192 bytes of UTF-8");

/**
 * One configured decoy file: inline text, or the file of a token. Its size
 * is its content's length; nothing else may claim one.
 */
export const decoyFileSchema = z.union([
  z.strictObject({
    name: decoyFileNameSchema,
    text: inlineTextSchema,
    modified: decoyTimeSchema.optional(),
  }),
  z.strictObject({
    name: decoyFileNameSchema,
    token_id: tokenIdSchema,
    modified: decoyTimeSchema.optional(),
  }),
]);
export type DecoyFile = z.infer<typeof decoyFileSchema>;

/** At most 16 files, no two names equal when ASCII case is ignored. */
export const decoyFilesSchema = z
  .array(decoyFileSchema)
  .max(DECOY_FILE_LIMITS.maxFiles)
  .refine(
    (files) => new Set(files.map((f) => asciiFold(f.name))).size === files.length,
    "two files share a name, ignoring case",
  );
export type DecoyFiles = z.infer<typeof decoyFilesSchema>;

/** Bytes a standard, padded base64 string decodes to. */
const base64DecodedLength = (s: string) =>
  (s.length / 4) * 3 - (s.endsWith("==") ? 2 : s.endsWith("=") ? 1 : 0);

/** The SHA-256 of a decoy file's bytes, as 64 lowercase hex characters. */
export const decoySha256Schema = z.string().regex(/^[0-9a-f]{64}$/, "a sha256 is 64 lowercase hex characters");

/**
 * The most hashes a heartbeat's `decoy_have` lists: one per file the
 * agent's sensors can serve, 64 sensors of 16 files.
 */
export const MAX_DECOY_HAVE = 1024;

/**
 * `decoy_have` in a heartbeat: the SHA-256 of each decoy file's bytes the
 * agent holds. The heartbeat leaves out `data` for a file whose `sha256` is
 * listed; a hash the API does not deliver is ignored.
 */
export const decoyHaveSchema = z.array(decoySha256Schema).max(MAX_DECOY_HAVE);
export type DecoyHave = z.infer<typeof decoyHaveSchema>;

/**
 * A decoy file as the agent receives it: inline `text`, or a token's file
 * (`artifact_of`, a token id, which the agent checks as tokenIdSchema
 * does) with the SHA-256 of its bytes (`sha256`), and the bytes themselves
 * (`data`) unless the heartbeat listed that hash in `decoy_have`. A file
 * has exactly one of `text` and `artifact_of`: text names no token and
 * carries no hash, and every token file names its own token and hash.
 */
export const deliveredDecoyFileSchema = z
  .strictObject({
    name: decoyFileNameSchema,
    modified: decoyTimeSchema,
    text: inlineTextSchema.optional(),
    data: z
      .base64()
      .refine(
        (s) => base64DecodedLength(s) <= DECOY_FILE_LIMITS.maxArtifactBytes,
        "at most 262144 bytes decoded",
      )
      .optional(),
    artifact_of: tokenIdSchema.optional(),
    sha256: decoySha256Schema.optional(),
  })
  .refine((f) => (f.text === undefined) !== (f.artifact_of === undefined), "exactly one of text and artifact_of")
  .refine((f) => f.text === undefined || (f.data === undefined && f.sha256 === undefined), "text has no data or sha256")
  .refine((f) => f.artifact_of === undefined || f.sha256 !== undefined, "a token's file has its sha256");
export type DeliveredDecoyFile = z.infer<typeof deliveredDecoyFileSchema>;

/** An SMB share name: no `$` (administrative shares), no spaces. */
export const smbShareNameSchema = z
  .string()
  .regex(/^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/, "1 to 32 letters, digits, _ or -, the first a letter or digit");
export type SmbShareName = z.infer<typeof smbShareNameSchema>;

/** A banner a sensor sends: one line of printable ASCII. */
export const sensorBannerSchema = z
  .string()
  .regex(/^[\x20-\x7e]{1,200}$/, "banner must be 1 to 200 printable ASCII characters");
export type SensorBanner = z.infer<typeof sensorBannerSchema>;

/**
 * The keys of a sensor's config this package knows the shape of. Other keys
 * pass through untouched.
 */
export const sensorConfigSchema = z
  .object({
    banner: sensorBannerSchema.optional(),
    share: smbShareNameSchema.optional(),
    files: decoyFilesSchema.optional(),
  })
  .passthrough();
export type SensorConfig = z.infer<typeof sensorConfigSchema>;

/**
 * A sensor's config as a form saves it: a copy of `stored` (the config as
 * loaded) in which every key of `shown` (the keys the form edits) is set,
 * or deleted when its value is `undefined` or `""`. Keys of `stored` that
 * `shown` does not name are kept, so a save never drops what the form does
 * not show (a banner, content, keys set through the API). Neither argument
 * is changed.
 */
export function mergeSensorConfig(
  stored: Record<string, unknown>,
  shown: Record<string, unknown>,
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...stored };
  for (const [key, value] of Object.entries(shown)) {
    if (value === undefined || value === "") delete merged[key];
    else merged[key] = value;
  }
  return merged;
}
