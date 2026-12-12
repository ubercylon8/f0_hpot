import { sqliteTable, text, integer, index, primaryKey, uniqueIndex, unique, check } from "drizzle-orm/sqlite-core";
import { sql } from "drizzle-orm";
import type { AlertChannelFilter, IncidentSeverity } from "@f0/deception-shared";

export const tokens = sqliteTable(
  "tokens",
  {
    id: text("id").primaryKey(),
    type: text("type").notNull(),
    memo: text("memo"),
    status: text("status").notNull().default("active"),
    config: text("config", { mode: "json" }).notNull().default("{}"),
    createdAt: text("created_at")
      .notNull()
      .$defaultFn(() => new Date().toISOString()),
  },
  (t) => [index("tokens_type_idx").on(t.type)],
);

export const incidents = sqliteTable(
  "incidents",
  {
    id: text("id").primaryKey(),
    tokenId: text("token_id")
      .notNull()
      .references(() => tokens.id, { onDelete: "cascade" }),
    severity: text("severity").notNull().default("medium"),
    acknowledged: integer("acknowledged", { mode: "boolean" })
      .notNull()
      .default(false),
    event: text("event", { mode: "json" }).notNull(),
    seenAt: text("seen_at")
      .notNull()
      .$defaultFn(() => new Date().toISOString()),
    // Ingest time; seenAt is when the event happened (see resolveEventTime).
    receivedAt: text("received_at"),
    // Sender-supplied idempotency key, unique per token when present.
    eventId: text("event_id"),
    // The alert throttle suppressed this incident; a digest reports it.
    throttled: integer("throttled", { mode: "boolean" }).notNull().default(false),
    notes: text("notes"),
    // Extracted at insert time for filtering/enrichment (event JSON holds
    // the authoritative full record).
    sourceIp: text("source_ip"),
    geo: text("geo", { mode: "json" }),
    // The agent that reported it; null for every other sender. No foreign
    // key: revoking the agent keeps its incidents as they are.
    agentId: text("agent_id"),
  },
  (t) => [
    index("incidents_token_idx").on(t.tokenId),
    index("incidents_seen_idx").on(t.seenAt),
    index("incidents_source_ip_idx").on(t.sourceIp),
    uniqueIndex("incidents_event_idx")
      .on(t.tokenId, t.eventId)
      .where(sql`${t.eventId} IS NOT NULL`),
  ],
);

export const agents = sqliteTable("agents", {
  id: text("id").primaryKey(),
  agentKeyHash: text("agent_key_hash").notNull(),
  hostname: text("hostname").notNull(),
  platform: text("platform").notNull().default("unknown"),
  version: text("version").notNull().default("0.0.0"),
  memo: text("memo"),
  status: text("status").notNull().default("online"),
  lastSeenAt: text("last_seen_at"),
  createdAt: text("created_at")
    .notNull()
    .$defaultFn(() => new Date().toISOString()),
  // Until when (ISO time) an enrollment under this hostname may replace the
  // key (POST /agents/:id/reenroll); null: it may not.
  reenrollUntil: text("reenroll_until"),
  // The agent's host writer as its last heartbeat reported it: JSON text of
  // a hostWriteStatusSchema value, its error cleaned and cut. Null: it has
  // not reported one (a release before host-write records). Plain text, not
  // a json column: it is parsed and checked where it is read, so a damaged
  // value reads as null rather than failing the agent listing.
  hostWrites: text("host_writes"),
});

/**
 * The tokens an agent may report against. A row is added when a sensor
 * naming the token is saved or a deployment of it is queued, and removed
 * only with the agent (cascade).
 */
export const agentTokens = sqliteTable(
  "agent_tokens",
  {
    agentId: text("agent_id")
      .notNull()
      .references(() => agents.id, { onDelete: "cascade" }),
    tokenId: text("token_id").notNull(),
    assignedAt: text("assigned_at").notNull(),
  },
  (t) => [primaryKey({ columns: [t.agentId, t.tokenId] })],
);

export const agentSensors = sqliteTable(
  "agent_sensors",
  {
    id: text("id").primaryKey(),
    agentId: text("agent_id")
      .notNull()
      .references(() => agents.id, { onDelete: "cascade" }),
    kind: text("kind").notNull(),
    enabled: integer("enabled", { mode: "boolean" }).notNull().default(true),
    config: text("config", { mode: "json" }).notNull().default("{}"),
    createdAt: text("created_at")
      .notNull()
      .$defaultFn(() => new Date().toISOString()),
    // What the agent last reported in a heartbeat (alerts/agent-monitor.ts):
    // "running" | "failed", null until it reports; the error text it sent;
    // when the API received that report; the panics it has counted.
    state: text("state"),
    stateError: text("state_error"),
    stateAt: text("state_at"),
    panics: integer("panics").notNull().default(0),
  },
  (t) => [index("agent_sensors_agent_idx").on(t.agentId)],
);

export const tokenFiles = sqliteTable(
  "token_files",
  {
    id: text("id").primaryKey(),
    tokenId: text("token_id")
      .notNull()
      .references(() => tokens.id, { onDelete: "cascade" }),
    idx: integer("idx").notNull(),
    filename: text("filename").notNull(),
    contentType: text("content_type").notNull(),
    // Base64-encoded contents (SQLite blob mode isn't exposed by drizzle).
    data: text("data").notNull(),
    createdAt: text("created_at")
      .notNull()
      .$defaultFn(() => new Date().toISOString()),
  },
  (t) => [index("token_files_token_idx").on(t.tokenId)],
);

export const alertChannels = sqliteTable("alert_channels", {
  id: text("id").primaryKey(),
  kind: text("kind").notNull(),
  config: text("config", { mode: "json" }).notNull().default("{}"),
  enabled: integer("enabled", { mode: "boolean" }).notNull().default(true),
  // Consecutive failed attempts, reset by any success (see alerts/health.ts).
  failureCount: integer("failure_count").notNull().default(0),
  createdAt: text("created_at")
    .notNull()
    .$defaultFn(() => new Date().toISOString()),
  // Set when failure_count reaches the failing threshold; cleared by a success.
  failingSince: text("failing_since"),
  lastSuccessAt: text("last_success_at"),
  // The last failure's text, which may quote the receiver's reply: it may be
  // returned by authenticated read routes (the channel routes and the
  // incident detail route), but never quoted in an outbound message (system
  // alert, digest, health text), which says last_error_class instead.
  lastError: text("last_error"),
  // failureClass of the last failure: what channel health and system alerts say.
  lastErrorClass: text("last_error_class"),
  // Turned off by the pre-outbox circuit breaker, marked once at upgrade.
  legacyBreakerDisabled: integer("legacy_breaker_disabled", { mode: "boolean" })
    .notNull()
    .default(false),
  // Routing (spec §4.6). The API requires a label; the column is nullable
  // because rows written before it existed are backfilled by `migrate`.
  label: text("label"),
  // AlertChannelFilter as JSON; null matches everything.
  filter: text("filter", { mode: "json" }).$type<AlertChannelFilter>(),
  // true: first hit then digests (§4.4); false: every incident, no digests.
  throttle: integer("throttle", { mode: "boolean" }).notNull().default(true),
});

/**
 * Alert outbox: an alert is the thing to say (a full payload snapshot that
 * needs no incident row — no foreign keys; the retention sweep deletes an
 * incident's alerts with it); a delivery is saying it to one channel. All
 * timestamps are ISO-8601 strings and compare as text.
 */
export const alerts = sqliteTable(
  "alerts",
  {
    id: text("id").primaryKey(),
    kind: text("kind").notNull(),
    incidentId: text("incident_id"),
    tokenId: text("token_id"),
    severity: text("severity").notNull(),
    payload: text("payload", { mode: "json" }).notNull(),
    createdAt: text("created_at").notNull(),
  },
  (t) => [index("alerts_incident_idx").on(t.incidentId)],
);

export const alertDeliveries = sqliteTable(
  "alert_deliveries",
  {
    id: text("id").primaryKey(),
    alertId: text("alert_id")
      .notNull()
      .references(() => alerts.id, { onDelete: "cascade" }),
    channelId: text("channel_id")
      .notNull()
      .references(() => alertChannels.id, { onDelete: "cascade" }),
    status: text("status").notNull().default("pending"),
    attempts: integer("attempts").notNull().default(0),
    // 1 when the last failure means the endpoint is down: later deliveries
    // on the channel wait behind this one.
    blocking: integer("blocking").notNull().default(0),
    nextAttemptAt: text("next_attempt_at").notNull(),
    expiresAt: text("expires_at").notNull(),
    // Same rule as alert_channels.last_error: read routes only, never an outbound message.
    lastError: text("last_error"),
    summaryDeliveryId: text("summary_delivery_id"),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull(),
    sentAt: text("sent_at"),
  },
  (t) => [
    index("alert_deliveries_due_idx").on(t.status, t.nextAttemptAt),
    index("alert_deliveries_channel_idx").on(t.channelId, t.createdAt),
    index("alert_deliveries_queue_idx").on(t.channelId, t.status, t.createdAt, t.id),
    index("alert_deliveries_expiry_idx").on(t.status, t.expiresAt),
    index("alert_deliveries_alert_idx").on(t.alertId),
  ],
);

/**
 * Alert throttle state (see alerts/throttle.ts), one row per (token, source)
 * with an open window. `source_ip` is "-" for an absent source and "*" for
 * the token-level row. `window_start` and `last_hit_at` are epoch
 * milliseconds; `window_len_s` is seconds; `first_suppressed_at` is ISO-8601.
 * `sources` (token-level row only) maps address → suppressed hit count.
 */
export const alertThrottle = sqliteTable(
  "alert_throttle",
  {
    tokenId: text("token_id").notNull(),
    sourceIp: text("source_ip").notNull(),
    windowStart: integer("window_start").notNull(),
    windowLenS: integer("window_len_s").notNull(),
    alerted: integer("alerted").notNull().default(0),
    suppressed: integer("suppressed").notNull().default(0),
    maxSeverityAlerted: text("max_severity_alerted").$type<IncidentSeverity>().notNull(),
    maxSeveritySuppressed: text("max_severity_suppressed").$type<IncidentSeverity>(),
    firstSuppressedAt: text("first_suppressed_at"),
    lastHitAt: integer("last_hit_at").notNull(),
    lastIncidentId: text("last_incident_id").notNull(),
    sources: text("sources", { mode: "json" }).$type<Record<string, number>>(),
  },
  (t) => [
    primaryKey({ columns: [t.tokenId, t.sourceIp] }),
    // closeDue: a window's end, and the quiet deadline of rows holding
    // suppressed hits. The query must spell these expressions the same way.
    index("alert_throttle_window_end_idx").on(sql`${t.windowStart} + ${t.windowLenS} * 1000`),
    index("alert_throttle_quiet_idx").on(t.lastHitAt).where(sql`${t.suppressed} > 0`),
  ],
);

export const pipelineState = sqliteTable("pipeline_state", {
  key: text("key").primaryKey(),
  value: text("value", { mode: "json" }).notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const apiKeys = sqliteTable("api_keys", {
  id: text("id").primaryKey(),
  keyHash: text("key_hash").notNull(),
  label: text("label").notNull(),
  createdAt: text("created_at")
    .notNull()
    .$defaultFn(() => new Date().toISOString()),
  lastUsedAt: text("last_used_at"),
  /** A Role from @f0/deception-shared; keys created before roles existed are admin. */
  role: text("role").notNull().default("admin"),
  /** ISO time after which the key is refused like an unknown one; null = never. */
  expiresAt: text("expires_at"),
  /** Label of the principal that created the key; null for keys created before it was recorded. */
  createdBy: text("created_by"),
});

/** Console sessions (sessions.ts). Exactly one of keyId and adminTokenHash is set. */
export const sessions = sqliteTable(
  "sessions",
  {
    /** SHA-256 (hex) of the cookie value. */
    idHash: text("id_hash").primaryKey(),
    keyId: text("key_id").references(() => apiKeys.id, { onDelete: "cascade" }),
    /** SHA-256 (hex) of F0_ADMIN_TOKEN at sign-in. */
    adminTokenHash: text("admin_token_hash"),
    createdAt: text("created_at").notNull(),
    expiresAt: text("expires_at").notNull(),
    sourceIp: text("source_ip"),
    userAgent: text("user_agent"),
  },
  (t) => [
    index("sessions_expires_idx").on(t.expiresAt),
    check("sessions_one_owner", sql`(${t.keyId} IS NULL) <> (${t.adminTokenHash} IS NULL)`),
  ],
);

export const releaseKeys = sqliteTable("release_keys", {
  id: text("id").primaryKey(),
  label: text("label").notNull(),
  // base64 SPKI DER (raw 32-byte Ed25519 key = last 32 bytes).
  publicKey: text("public_key").notNull(),
  // base64 PKCS8 DER — signs release manifests server-side. Protect the DB.
  privateKey: text("private_key").notNull(),
  createdAt: text("created_at")
    .notNull()
    .$defaultFn(() => new Date().toISOString()),
});

export const agentDeployments = sqliteTable(
  "agent_deployments",
  {
    id: text("id").primaryKey(),
    agentId: text("agent_id")
      .notNull()
      .references(() => agents.id, { onDelete: "cascade" }),
    tokenId: text("token_id").notNull(),
    // file = write payload bytes to target_dir/filename;
    // shortcut = write a .url file pointing at url.
    kind: text("kind").notNull(),
    targetDir: text("target_dir").notNull(),
    filename: text("filename").notNull(),
    // base64 file bytes (file kind only).
    payload: text("payload"),
    url: text("url"),
    // pending -> done | failed (agent reports on a later heartbeat).
    status: text("status").notNull().default("pending"),
    error: text("error"),
    // What the agent noted about a done deployment (`already_present: …`:
    // the file was there with these bytes and was not written), cleaned and
    // cut to 200 characters. Null otherwise.
    note: text("note"),
    createdAt: text("created_at")
      .notNull()
      .$defaultFn(() => new Date().toISOString()),
    completedAt: text("completed_at"),
  },
  (t) => [index("agent_deployments_agent_idx").on(t.agentId)],
);

export const enrollmentTokens = sqliteTable("enrollment_tokens", {
  id: text("id").primaryKey(),
  label: text("label").notNull(),
  // sha256 of the raw token (f0et_…), shown once at creation.
  tokenHash: text("token_hash").notNull(),
  expiresAt: text("expires_at"),
  lastUsedAt: text("last_used_at"),
  uses: integer("uses").notNull().default(0),
  createdAt: text("created_at")
    .notNull()
    .$defaultFn(() => new Date().toISOString()),
});

export const codeSigningCerts = sqliteTable("code_signing_certs", {
  id: text("id").primaryKey(),
  label: text("label").notNull(),
  // Display metadata parsed from the certificate.
  subject: text("subject").notNull(),
  issuer: text("issuer").notNull(),
  notAfter: text("not_after").notNull(),
  // base64 PKCS#12 bundle (cert + private key) and its passphrase.
  // Signs agent binaries for Authenticode (SmartScreen/ASR trust in orgs
  // where this cert is deployed). Protect the DB.
  pfx: text("pfx").notNull(),
  passphrase: text("passphrase").notNull(),
  createdAt: text("created_at")
    .notNull()
    .$defaultFn(() => new Date().toISOString()),
});

/**
 * Who did what (audit.ts). Rows are only ever inserted, and deleted by the
 * retention sweep; the API offers no way to change one. `detail` never holds
 * a secret.
 */
export const auditLog = sqliteTable(
  "audit_log",
  {
    id: integer("id").primaryKey({ autoIncrement: true }),
    at: text("at").notNull(),
    /** An AuditActorKind from @f0/deception-shared. */
    actorKind: text("actor_kind").notNull(),
    actorId: text("actor_id"),
    actorLabel: text("actor_label"),
    role: text("role"),
    /** An AuditAction from @f0/deception-shared. */
    action: text("action").notNull(),
    targetType: text("target_type"),
    targetId: text("target_id"),
    sourceIp: text("source_ip"),
    /** An AuditOutcome from @f0/deception-shared. */
    outcome: text("outcome").notNull(),
    detail: text("detail", { mode: "json" }).$type<Record<string, unknown>>(),
  },
  (t) => [index("audit_log_at_idx").on(t.at), index("audit_log_action_idx").on(t.action, t.id)],
);

/**
 * Data keys for sealed values (sealing.ts). `wrapped` is
 * `<nonce>:<ciphertext and tag>` (base64url): the 32-byte data key under the
 * master key, AES-256-GCM, additional data `data_keys.wrapped:<id>`. The
 * master key and the unwrapped data key are never stored.
 */
export const dataKeys = sqliteTable("data_keys", {
  id: text("id").primaryKey(),
  wrapped: text("wrapped").notNull(),
  createdAt: text("created_at").notNull(),
});

/**
 * Captured credentials (vault.ts): one row per listed field split out of an
 * incident's event. `value` is sealed when `sealed` is set (additional data
 * `incident_secrets.value:<id>`); the value is attacker-chosen, so only the
 * flag says whether it is sealed, never its first characters.
 */
export const incidentSecrets = sqliteTable(
  "incident_secrets",
  {
    id: text("id").primaryKey(),
    incidentId: text("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    value: text("value").notNull(),
    sealed: integer("sealed", { mode: "boolean" }).notNull().default(false),
    createdAt: text("created_at").notNull(),
  },
  (t) => [unique().on(t.incidentId, t.name), index("incident_secrets_created_idx").on(t.createdAt)],
);

/**
 * Breadcrumbs (breadcrumbs/): a file planted on an enrolled host that names
 * a honeypot and carries a credential made for that breadcrumb alone.
 *
 * `agent_id` and the target and token columns have no foreign key: a
 * removed agent or token leaves its breadcrumbs in place, so a credential
 * copied before the removal is still attributed.
 *
 * `password` is sealed (`breadcrumbs.password:<id>`, SEALED_COLUMNS) and is
 * read only through breadcrumbs/store.ts. `password_hmac` is HMAC-SHA256 of
 * the password under the key whose id is `hmac_key_id` (breadcrumbs/keys.ts);
 * the index on it is unique, so two rows under one key never share a
 * password. `username_folded` is the user name in ASCII lower case, checked
 * against it here; one user name per target is the unique index on both.
 */
export const breadcrumbs = sqliteTable(
  "breadcrumbs",
  {
    id: text("id").primaryKey(),
    agentId: text("agent_id").notNull(),
    hostname: text("hostname").notNull(),
    platform: text("platform").notNull(),
    kind: text("kind").notNull(),
    path: text("path").notNull(),
    tokenId: text("token_id").notNull(),
    targetAgentId: text("target_agent_id").notNull(),
    targetTokenId: text("target_token_id").notNull(),
    targetKind: text("target_kind").notNull(),
    targetHost: text("target_host").notNull(),
    targetPort: integer("target_port").notNull(),
    targetShare: text("target_share"),
    username: text("username").notNull(),
    usernameFolded: text("username_folded").notNull(),
    domain: text("domain"),
    password: text("password").notNull(),
    passwordHmac: text("password_hmac").notNull(),
    hmacKeyId: text("hmac_key_id").notNull(),
    seed: text("seed").notNull(),
    state: text("state").notNull().default("pending"),
    stateError: text("state_error"),
    stateAt: text("state_at"),
    createdAt: text("created_at").notNull(),
    retiredAt: text("retired_at"),
  },
  (t) => [
    uniqueIndex("breadcrumbs_target_username_idx").on(t.targetTokenId, t.usernameFolded),
    uniqueIndex("breadcrumbs_password_hmac_idx").on(t.passwordHmac),
    index("breadcrumbs_agent_idx").on(t.agentId),
    index("breadcrumbs_username_idx").on(t.usernameFolded),
    check("breadcrumbs_username_folded", sql`${t.usernameFolded} = lower(${t.username})`),
    check(
      "breadcrumbs_password_hmac_hex",
      sql`length(${t.passwordHmac}) = 64 AND ${t.passwordHmac} NOT GLOB '*[^0-9a-f]*'`,
    ),
  ],
);
