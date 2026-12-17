import { sqliteTable, text, integer, index, primaryKey, uniqueIndex, unique, check, customType } from "drizzle-orm/sqlite-core";
import { sql } from "drizzle-orm";
import { TOKEN_TAG_PATTERN, normalizeTags } from "@f0/deception-shared";
import type { AlertChannelFilter, IncidentBreadcrumb, IncidentSeverity, IncidentWorkflow } from "@f0/deception-shared";

/**
 * A token's tags as stored: a JSON array of valid tags (parsed, or its JSON
 * text), sorted and unique. Anything else, text that is not JSON included,
 * reads as no tags without throwing: a hand-edited value must not stop a
 * select of its token (ingest reads the whole row).
 */
export function storedTags(value: unknown): string[] {
  let v = value;
  if (typeof v === "string") {
    try {
      v = JSON.parse(v) as unknown;
    } catch {
      return [];
    }
  }
  if (!Array.isArray(v)) return [];
  if (!v.every((t): t is string => typeof t === "string" && TOKEN_TAG_PATTERN.test(t))) return [];
  return normalizeTags(v);
}

/** tokens.tags: JSON text in the database, read through storedTags (never a throw). */
const tagsColumn = customType<{ data: string[]; driverData: string }>({
  dataType: () => "text",
  toDriver: (tags) => JSON.stringify(tags),
  fromDriver: (stored) => storedTags(stored),
});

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
    // The operator's organising metadata (token-list.ts; shapes in
    // @f0/deception-shared token-meta.ts). Tags: a JSON array, sorted and
    // unique; read only through storedTags. Owner and placement never reach
    // an artifact, the gateway or an alert payload.
    tags: tagsColumn("tags").notNull().default(sql`'[]'`),
    owner: text("owner"),
    placement: text("placement"),
    // UTC ISO; the review-due alert compares it as text.
    reviewAt: text("review_at"),
    // The review_at value a review-due alert was raised for.
    reviewAlertedFor: text("review_alerted_for"),
  },
  (t) => [
    index("tokens_type_idx").on(t.type),
    index("tokens_created_idx").on(t.createdAt, t.id),
    index("tokens_review_idx").on(t.reviewAt).where(sql`${t.reviewAt} IS NOT NULL`),
  ],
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
    // The breadcrumb an agent-reported credential, or a used cloud key, came
    // from (breadcrumbs/attribute.ts): JSON of an IncidentBreadcrumb, a copy
    // taken at ingest, parsed where it is read. Null: none. No foreign key:
    // the link outlives the breadcrumb's retirement or orphaning.
    breadcrumb: text("breadcrumb", { mode: "json" }).$type<IncidentBreadcrumb>(),
    // Its id alone, indexed: the throttle asks whether this breadcrumb was
    // already alerted on this token (alerts/pipeline.ts).
    breadcrumbId: text("breadcrumb_id"),
    // The incident group it joined (triage/groups.ts); null until it joins
    // one (a join that failed at ingest is retried on a worker tick).
    groupId: text("group_id"),
    // The suppression that held back its alert; null: none.
    suppressedBy: text("suppressed_by"),
    // The source's country code, `geo.country` at ingest (incident-country.ts
    // fills the rows stored before the column); null: none known.
    country: text("country"),
  },
  (t) => [
    index("incidents_token_idx").on(t.tokenId),
    // A group's unacknowledged count (recountUnacknowledged) and its incidents.
    index("incidents_group_idx").on(t.groupId, t.acknowledged),
    // The incidents a worker tick still has to place in a group (groupUngrouped).
    index("incidents_ungrouped_idx").on(t.receivedAt).where(sql`${t.groupId} IS NULL`),
    // The distinct suppressions of a group (routes/incident-groups.ts).
    index("incidents_group_suppressed_idx")
      .on(t.groupId, t.suppressedBy)
      .where(sql`${t.suppressedBy} IS NOT NULL`),
    // breadcrumbAlertedQuery (alerts/pipeline.ts), the only reader of breadcrumb_id.
    index("incidents_breadcrumb_alerted_idx")
      .on(t.breadcrumbId, t.tokenId, t.throttled, t.receivedAt)
      .where(sql`${t.breadcrumbId} IS NOT NULL`),
    // keyUsedAlertedQuery (alerts/pipeline.ts): the critical incidents that alerted.
    index("incidents_key_used_window_idx")
      .on(t.tokenId, t.receivedAt)
      .where(sql`${t.severity} = 'critical' AND ${t.throttled} = 0`),
    index("incidents_seen_idx").on(t.seenAt),
    index("incidents_source_ip_idx").on(t.sourceIp),
    // GET /stats by severity, and the list filtered on one, newest first.
    index("incidents_severity_idx").on(t.severity, t.seenAt),
    // The unacknowledged: their count and severities (GET /stats), and the list of them, newest first.
    index("incidents_ack_seen_idx").on(t.acknowledged, t.seenAt, t.severity),
    // The list of suppressed incidents (`suppressed=only`), newest first.
    index("incidents_suppressed_idx")
      .on(t.seenAt)
      .where(sql`${t.suppressedBy} IS NOT NULL`),
    // The located incidents: GET /stats' countries and map points, and the country backfill.
    index("incidents_country_idx")
      .on(t.country, t.id)
      .where(sql`${t.geo} IS NOT NULL`),
    uniqueIndex("incidents_event_idx")
      .on(t.tokenId, t.eventId)
      .where(sql`${t.eventId} IS NOT NULL`),
  ],
);

/**
 * Incident groups (triage/groups.ts): the incidents of one token from one
 * source while hits keep coming within INCIDENT_GROUP_WINDOW_MS of the last
 * by ingest time. Seen times are the events' own; received times open and
 * close a group. The counters follow its incidents (acknowledgement,
 * retention); a token's hard delete removes its groups by the foreign key.
 */
export const incidentGroups = sqliteTable(
  "incident_groups",
  {
    id: text("id").primaryKey(),
    tokenId: text("token_id")
      .notNull()
      .references(() => tokens.id, { onDelete: "cascade" }),
    // The source address, `agent:<id>` for an agent's event without one, or `-`.
    sourceKey: text("source_key").notNull(),
    firstSeenAt: text("first_seen_at").notNull(),
    lastSeenAt: text("last_seen_at").notNull(),
    firstReceivedAt: text("first_received_at").notNull(),
    lastReceivedAt: text("last_received_at").notNull(),
    count: integer("count").notNull(),
    maxSeverity: text("max_severity").$type<IncidentSeverity>().notNull(),
    unacknowledgedCount: integer("unacknowledged_count").notNull(),
    suppressedCount: integer("suppressed_count").notNull().default(0),
    lastIncidentId: text("last_incident_id").notNull(),
    status: text("investigation_status").$type<IncidentWorkflow["status"]>().notNull().default("new"),
    assignee: text("assignee"),
    resolution: text("resolution").$type<IncidentWorkflow["resolution"]>(),
    workflowVersion: integer("workflow_version").notNull().default(0),
    notes: text("notes"),
  },
  (t) => [
    // The newest group of a token and source (joinGroup).
    index("incident_groups_key_idx").on(t.tokenId, t.sourceKey, t.lastReceivedAt),
    // The list, newest first, and its keyset paging.
    index("incident_groups_recent_idx").on(t.lastReceivedAt, t.id),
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
  // The canonical address of the agent's last heartbeat (request.ip, which
  // F0_TRUSTED_PROXIES decides); null before one, or when it did not parse.
  // Read only for source labels (triage/networks.ts).
  lastSourceIp: text("last_source_ip"),
  // Increases with every change to the agent's agent_sensors rows: a sensor
  // save names the version it was edited from (sensor-save.ts).
  sensorsVersion: integer("sensors_version").notNull().default(0),
  // The agent group it is a member of (at most one); null: none. Its rows
  // of the group's profile are agent_sensors rows with group_sensor_id set.
  groupId: text("group_id"),
  // `pending`: enrolled (or re-enrolled) under a token that requires
  // approval; its heartbeat is given nothing and its reports are refused
  // until an agents:write principal approves it. `approved` otherwise.
  approval: text("approval", { enum: ["pending", "approved"] }).notNull().default("approved"),
  // The enrolment token of its latest enrolment: a managed token's id, or
  // `bootstrap` (F0_ENROLLMENT_TOKEN); null on an agent from before.
  enrolledVia: text("enrolled_via"),
  // When it became pending (its enrolment's time); null while approved.
  pendingSince: text("pending_since"),
}, (t) => [
  index("agents_group_idx").on(t.groupId),
  // The agent check (alerts/agent-monitor.ts): pending agents, quiet agents.
  index("agents_pending_idx").on(t.id).where(sql`${t.approval} = 'pending'`),
  index("agents_last_seen_idx").on(t.lastSeenAt),
]);

/**
 * A group of agents sharing a sensor profile (groups/profile.ts). `version`
 * increases with every change to the group, which a save names the version
 * it was edited from. Names are unique ignoring ASCII case.
 */
export const agentGroups = sqliteTable(
  "agent_groups",
  {
    id: text("id").primaryKey(),
    name: text("name").notNull(),
    description: text("description"),
    version: integer("version").notNull().default(1),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull(),
  },
  (t) => [uniqueIndex("agent_groups_name_idx").on(sql`lower(${t.name})`)],
);

/**
 * A sensor of a group's profile, in profile order (`position`): its config
 * as each member is given it (its token_id, its decoy files dated).
 */
export const agentGroupSensors = sqliteTable(
  "agent_group_sensors",
  {
    id: text("id").primaryKey(),
    groupId: text("group_id")
      .notNull()
      .references(() => agentGroups.id, { onDelete: "cascade" }),
    position: integer("position").notNull(),
    kind: text("kind").notNull(),
    enabled: integer("enabled", { mode: "boolean" }).notNull(),
    config: text("config", { mode: "json" }).notNull(),
  },
  (t) => [index("agent_group_sensors_group_idx").on(t.groupId, t.position)],
);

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
    // A row of a group's profile, materialised for this agent: the group and
    // the profile sensor it is (read-only in the agent's editor). Both null
    // for the agent's own sensors.
    groupId: text("group_id"),
    groupSensorId: text("group_sensor_id"),
    // When the row was inserted or its kind, enabled or config last changed
    // (the API's clock); null: no change pending (a row from before). A
    // state reported by a heartbeat collected before the change reached the
    // agent is not stored (alerts/agent-monitor.ts).
    changedAt: text("changed_at"),
  },
  (t) => [
    index("agent_sensors_agent_idx").on(t.agentId),
    uniqueIndex("agent_sensors_group_sensor_idx")
      .on(t.agentId, t.groupSensorId)
      .where(sql`${t.groupSensorId} IS NOT NULL`),
  ],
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
 * milliseconds; `window_len_s` is seconds; `first_suppressed_at` and
 * `last_suppressed_at` are ISO-8601. `last_hit_at` is the last hit of any
 * kind (the quiet close runs from it); `last_incident_id` and
 * `last_suppressed_at` are the last suppressed hit's, which the digest
 * names: a hit let through (escalated, or a breadcrumb's first proof)
 * changes neither. `sources` (token-level row only) maps address →
 * suppressed hit count, and `source_severity` address → the most severe of
 * those hits (the digest ranks its top sources by it first).
 * `first_hit_tags` are the token's tags at the window's first hit (`[]` until
 * one, and on a row from before it): a digest goes to the channels those
 * tags or the token's tags at its close select.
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
    lastSuppressedAt: text("last_suppressed_at"),
    lastHitAt: integer("last_hit_at").notNull(),
    lastIncidentId: text("last_incident_id").notNull(),
    sources: text("sources", { mode: "json" }).$type<Record<string, number>>(),
    sourceSeverity: text("source_severity", { mode: "json" }).$type<Record<string, IncidentSeverity>>(),
    firstHitTags: tagsColumn("first_hit_tags").notNull().default(sql`'[]'`),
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
  bearerUses: integer("bearer_uses").notNull().default(0),
  lastUsedAt: text("last_used_at"),
  /** A Role from @f0/deception-shared; keys created before roles existed are admin. */
  role: text("role").notNull().default("admin"),
  /** ISO time after which the key is refused like an unknown one; null = never. */
  expiresAt: text("expires_at"),
  /** Label of the principal that created the key; null for keys created before it was recorded. */
  createdBy: text("created_by"),
});

export const users = sqliteTable("users", {
  id: text("id").primaryKey(),
  issuer: text("issuer").notNull(),
  subject: text("subject").notNull(),
  email: text("email"),
  name: text("name"),
  role: text("role").notNull(),
  disabledAt: text("disabled_at"),
  createdAt: text("created_at").notNull(),
  lastSignInAt: text("last_sign_in_at"),
}, t => [unique().on(t.issuer, t.subject)]);

export const oidcTransactions = sqliteTable("oidc_transactions", {
  idHash: text("id_hash").primaryKey(),
  purpose: text("purpose", { enum: ["sign_in", "step_up"] }).notNull(),
  state: text("state").notNull(),
  nonce: text("nonce").notNull(),
  sessionIdHash: text("session_id_hash"),
  returnTo: text("return_to").notNull(),
  createdAt: text("created_at").notNull(),
  expiresAt: text("expires_at").notNull(),
}, t => [index("oidc_transactions_expires_idx").on(t.expiresAt)]);

/** Console sessions have exactly one owner. */
export const sessions = sqliteTable(
  "sessions",
  {
    /** SHA-256 (hex) of the cookie value. */
    idHash: text("id_hash").primaryKey(),
    keyId: text("key_id").references(() => apiKeys.id, { onDelete: "cascade" }),
    /** SHA-256 (hex) of F0_ADMIN_TOKEN at sign-in. */
    adminTokenHash: text("admin_token_hash"),
    userId: text("user_id").references(() => users.id, { onDelete: "cascade" }),
    createdAt: text("created_at").notNull(),
    /**
     * When the session last confirmed its key: at sign-in, then at each
     * step-up (route-access.ts). Null for a session from before step-up,
     * which is asked on its first reveal.
     */
    confirmedAt: text("confirmed_at"),
    expiresAt: text("expires_at").notNull(),
    sourceIp: text("source_ip"),
    userAgent: text("user_agent"),
  },
  (t) => [
    index("sessions_expires_idx").on(t.expiresAt),
    check("sessions_one_owner", sql`(${t.keyId} IS NOT NULL) + (${t.adminTokenHash} IS NOT NULL) + (${t.userId} IS NOT NULL) = 1`),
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
  // `required`: an agent it enrolls waits for approval; `auto`: approved at
  // once. Tokens from before the column were migrated `auto`, once.
  approval: text("approval", { enum: ["required", "auto"] }).notNull().default("required"),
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
 * Networks an operator has named (triage/networks.ts): an incident whose
 * source is inside one is shown with its label. A label only: it never
 * changes a severity or an alert. `cidr` is canonical (parseCidr's text).
 */
export const knownNetworks = sqliteTable(
  "known_networks",
  {
    id: text("id").primaryKey(),
    cidr: text("cidr").notNull(),
    label: text("label").notNull(),
    note: text("note"),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull(),
  },
  (t) => [uniqueIndex("known_networks_cidr_idx").on(t.cidr)],
);

/**
 * Suppressions (triage/suppressions.ts): for a window, no alert is sent for
 * the incidents from a network, optionally only on tokens with one of some
 * tags or of some types. The incidents are recorded as ever, a critical one
 * is never suppressed, and a row is never deleted: it is ended, and the
 * incidents it held back name it (`incidents.suppressed_by`). Times are UTC
 * ISO and compared as text; `token_tags` and `token_types` are JSON arrays
 * (empty: any), read only through triage/suppressions.ts.
 */
export const suppressions = sqliteTable(
  "suppressions",
  {
    id: text("id").primaryKey(),
    cidr: text("cidr").notNull(),
    tokenTags: text("token_tags").notNull().default("[]"),
    tokenTypes: text("token_types").notNull().default("[]"),
    startsAt: text("starts_at").notNull(),
    endsAt: text("ends_at").notNull(),
    reason: text("reason").notNull(),
    createdAt: text("created_at").notNull(),
    createdBy: text("created_by").notNull(),
    updatedAt: text("updated_at").notNull(),
    revision: integer("revision").notNull().default(1),
    endedAt: text("ended_at"),
    endedBy: text("ended_by"),
  },
  // The rows not ended, by their end (the ingest lookup and the live count).
  (t) => [index("suppressions_live_idx").on(t.endsAt).where(sql`${t.endedAt} IS NULL`)],
);

export const tokenChecks = sqliteTable("token_checks", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  tokenId: text("token_id").notNull().references(() => tokens.id, { onDelete: "cascade" }),
  checkedAt: text("checked_at").notNull(),
  outcome: text("outcome").notNull(),
  client: text("client").notNull(),
  incidentId: text("incident_id"),
}, t => [index("token_checks_latest").on(t.tokenId, t.id)]);
