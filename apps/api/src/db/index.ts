import { drizzle } from "drizzle-orm/better-sqlite3";
import type { BetterSQLite3Database } from "drizzle-orm/better-sqlite3";
import Database from "better-sqlite3";
import * as schema from "./schema.js";
import { markLegacyBreakerDisabled } from "../alerts/health.js";
import { backfillLabels } from "../alerts/routing.js";
import { backfillIncidentGroups, type BackfillResult } from "../triage/groups.js";
import { markCountryBackfill } from "../incident-country.js";
import { ensureGeoPoints } from "../geo-points.js";
import { portAsNumber } from "../sensor-save.js";

export type Db = BetterSQLite3Database<typeof schema>;

export function createDb(path: string): Db {
  const sqlite = new Database(path);
  sqlite.pragma("journal_mode = WAL");
  sqlite.pragma("foreign_keys = ON");
  // Durability is not traded for speed: every commit is synced (FULL, the
  // default, named so no one lowers it by accident). Ingest goes faster by
  // committing less often (POST /api/v1/incidents/batch), not more weakly.
  sqlite.pragma("synchronous = FULL");
  // A writer waits up to 5 s for another connection's lock (a maintenance
  // command on the same file) instead of failing at once.
  sqlite.pragma("busy_timeout = 5000");
  // A 64 MiB page cache (negative: KiB), so the hot indexes of a large
  // estate stay in memory.
  sqlite.pragma("cache_size = -65536");
  // Overwrite deleted and replaced content with zeros, so a value replaced by
  // its sealed form (or deleted) leaves no copy in free space or freed
  // overflow pages. What a connection without it left behind, and old page
  // images in the WAL, go when the file is compacted (scrubFreedPages, run
  // by scrubIfPending in sealed-columns.ts).
  sqlite.pragma("secure_delete = ON");
  return drizzle(sqlite, { schema });
}

export interface ScrubResult {
  /** VACUUM and a truncating WAL checkpoint both succeeded (a busy checkpoint is not success). */
  ok: boolean;
  /** VACUUM succeeded: when only the checkpoint failed, a later truncateWal finishes the scrub. */
  vacuumed: boolean;
  /** Why it failed: SQLite's message, which names no stored value. */
  reason?: string;
  ms: number;
}

/**
 * Rewrite the database so nothing that earlier writes freed or replaced is
 * left in it: VACUUM (which drops free pages and the stale cells that page
 * splits leave in pages still in use), then a truncating WAL checkpoint
 * (which empties the WAL, old page images included). For any change that
 * replaces values which must not stay on disk, and once on the first start
 * with a master key; secure_delete covers later writes, but not what an
 * earlier connection without it deleted or replaced.
 *
 * It rewrites the whole file: it takes time in proportion to the database
 * and transiently needs free disk of about twice its size (VACUUM's
 * temporary copy, then the WAL holding every page). Logs one info line
 * before and one after, with the duration. Never throws. The checkpoint
 * does not wait for a reader (checkpointWithoutWaiting): with an f0-backup
 * holding its snapshot it answers busy at once, and the result says the
 * VACUUM is done; a later truncateWal, once the reader is gone, finishes
 * the scrub (sealed-columns.ts, finishOwedScrub).
 */
export function scrubFreedPages(db: Db, log: { info(message: string): void }): ScrubResult {
  const client = (db as unknown as { $client: Database.Database }).$client;
  log.info("Compacting the database (VACUUM): this rewrites the whole file and can take a while on a large database.");
  const started = performance.now();
  let result: Omit<ScrubResult, "ms">;
  let vacuumed = false;
  try {
    client.exec("VACUUM");
    vacuumed = true;
    result = truncateWal(db)
      ? { ok: true, vacuumed }
      : { ok: false, vacuumed, reason: "the WAL checkpoint was blocked by another reader, such as an f0-backup in progress" };
  } catch (err) {
    result = { ok: false, vacuumed, reason: err instanceof Error ? err.message : String(err) };
  }
  const ms = Math.round(performance.now() - started);
  log.info(`Database compaction ${result.ok ? "finished" : "did not finish"} after ${ms} ms.`);
  return { ...result, ms };
}

/**
 * A truncating WAL checkpoint: every page in the WAL is copied into the
 * database file and the WAL is emptied, so the old page images it held
 * (deleted or replaced values among them) are gone from it. Run it outside
 * any transaction. Returns false when a reader kept it from finishing
 * (SQLITE_BUSY); throws what SQLite throws otherwise.
 */
export function truncateWal(db: Db): boolean {
  const client = (db as unknown as { $client: Database.Database }).$client;
  const [checkpoint] = checkpointWithoutWaiting(client) as { busy: number }[];
  return checkpoint !== undefined && checkpoint.busy === 0;
}

/**
 * `PRAGMA wal_checkpoint(TRUNCATE)` with the busy handler off, restored
 * after. A truncating checkpoint waits until no reader holds a snapshot,
 * and a reader may hold one for minutes (f0-backup does, for its whole
 * copy): with the connection's 5 s busy_timeout the call would block the
 * API's one thread for 5 s and then fail anyway. Without it, it answers
 * busy at once and the caller tries again at its next run.
 */
export function checkpointWithoutWaiting(client: Database.Database): unknown {
  const previous = client.pragma("busy_timeout", { simple: true }) as number;
  client.pragma("busy_timeout = 0");
  try {
    return client.pragma("wal_checkpoint(TRUNCATE)");
  } finally {
    client.pragma(`busy_timeout = ${Math.max(0, Math.trunc(Number(previous) || 0))}`);
  }
}

/**
 * Create or upgrade the schema; safe at every start. `log` hears about the
 * steps that can take a while on a large database (the one-time grouping of
 * stored incidents).
 */
export function migrate(db: Db, log: MigrateLog = SILENT): void {
  const client = (db as unknown as { $client: Database.Database }).$client;
  client.exec(`
    CREATE TABLE IF NOT EXISTS tokens (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL,
      memo TEXT,
      status TEXT NOT NULL DEFAULT 'active',
      config TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS tokens_type_idx ON tokens (type);

    CREATE TABLE IF NOT EXISTS token_checks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      token_id TEXT NOT NULL REFERENCES tokens(id) ON DELETE CASCADE,
      checked_at TEXT NOT NULL, outcome TEXT NOT NULL, client TEXT NOT NULL, incident_id TEXT
    );
    CREATE INDEX IF NOT EXISTS token_checks_latest ON token_checks(token_id, id);
    CREATE TABLE IF NOT EXISTS campaign_placements (
      token TEXT PRIMARY KEY, tag TEXT NOT NULL, agent TEXT NOT NULL, directory TEXT NOT NULL,
      expires TEXT NOT NULL, pack TEXT NOT NULL, type TEXT NOT NULL, owner TEXT NOT NULL,
      deployment TEXT UNIQUE, ended INTEGER NOT NULL DEFAULT 0, UNIQUE(tag,agent,type)
    );
    CREATE INDEX IF NOT EXISTS campaign_due ON campaign_placements(ended,expires);

    CREATE TABLE IF NOT EXISTS incidents (
      id TEXT PRIMARY KEY,
      token_id TEXT NOT NULL REFERENCES tokens(id) ON DELETE CASCADE,
      severity TEXT NOT NULL DEFAULT 'medium',
      acknowledged INTEGER NOT NULL DEFAULT 0,
      event TEXT NOT NULL,
      seen_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS incidents_token_idx ON incidents (token_id);
    CREATE INDEX IF NOT EXISTS incidents_seen_idx ON incidents (seen_at);

    CREATE TABLE IF NOT EXISTS token_files (
      id TEXT PRIMARY KEY,
      token_id TEXT NOT NULL REFERENCES tokens(id) ON DELETE CASCADE,
      idx INTEGER NOT NULL,
      filename TEXT NOT NULL,
      content_type TEXT NOT NULL,
      data BLOB NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS token_files_token_idx ON token_files (token_id);

    CREATE TABLE IF NOT EXISTS agents (
      id TEXT PRIMARY KEY,
      agent_key_hash TEXT NOT NULL,
      hostname TEXT NOT NULL,
      platform TEXT NOT NULL DEFAULT 'unknown',
      version TEXT NOT NULL DEFAULT '0.0.0',
      status TEXT NOT NULL DEFAULT 'online',
      last_seen_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS agent_sensors (
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      kind TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      config TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS agent_sensors_agent_idx ON agent_sensors (agent_id);

    CREATE TABLE IF NOT EXISTS alert_channels (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      config TEXT NOT NULL DEFAULT '{}',
      enabled INTEGER NOT NULL DEFAULT 1,
      failure_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS api_keys (
      id TEXT PRIMARY KEY,
      key_hash TEXT NOT NULL,
      label TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS release_keys (
      id TEXT PRIMARY KEY,
      label TEXT NOT NULL,
      public_key TEXT NOT NULL,
      private_key TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS code_signing_certs (
      id TEXT PRIMARY KEY,
      label TEXT NOT NULL,
      subject TEXT NOT NULL,
      issuer TEXT NOT NULL,
      not_after TEXT NOT NULL,
      pfx TEXT NOT NULL,
      passphrase TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS enrollment_tokens (
      id TEXT PRIMARY KEY,
      label TEXT NOT NULL,
      token_hash TEXT NOT NULL,
      expires_at TEXT,
      last_used_at TEXT,
      uses INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS agent_deployments (
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL,
      token_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      target_dir TEXT NOT NULL,
      filename TEXT NOT NULL,
      payload TEXT,
      url TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      error TEXT,
      created_at TEXT NOT NULL,
      completed_at TEXT
    );
  `);

  client.exec(
    "CREATE INDEX IF NOT EXISTS agent_deployments_agent_idx ON agent_deployments (agent_id)",
  );

  // Alert outbox (see alerts/outbox.ts, alerts/worker.ts).
  client.exec(`
    CREATE TABLE IF NOT EXISTS alerts (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      incident_id TEXT,
      token_id TEXT,
      severity TEXT NOT NULL,
      payload TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS alert_deliveries (
      id TEXT PRIMARY KEY,
      alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
      channel_id TEXT NOT NULL REFERENCES alert_channels(id) ON DELETE CASCADE,
      status TEXT NOT NULL DEFAULT 'pending',
      attempts INTEGER NOT NULL DEFAULT 0,
      blocking INTEGER NOT NULL DEFAULT 0,
      next_attempt_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      last_error TEXT,
      summary_delivery_id TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      sent_at TEXT
    );
    CREATE INDEX IF NOT EXISTS alert_deliveries_due_idx ON alert_deliveries (status, next_attempt_at);
    CREATE INDEX IF NOT EXISTS alert_deliveries_channel_idx ON alert_deliveries (channel_id, created_at);
    -- The worker's per-channel queue lookups read only pending rows, in order.
    CREATE INDEX IF NOT EXISTS alert_deliveries_queue_idx ON alert_deliveries (channel_id, status, created_at, id);
    -- The worker's expiry pass reads only the pending rows already past their expiry.
    CREATE INDEX IF NOT EXISTS alert_deliveries_expiry_idx ON alert_deliveries (status, expires_at);

    CREATE TABLE IF NOT EXISTS pipeline_state (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);

  // Alert throttle and digests (see alerts/throttle.ts). window_start and
  // last_hit_at are epoch milliseconds, window_len_s is seconds.
  client.exec(`
    CREATE TABLE IF NOT EXISTS alert_throttle (
      token_id TEXT NOT NULL,
      source_ip TEXT NOT NULL,
      window_start INTEGER NOT NULL,
      window_len_s INTEGER NOT NULL,
      alerted INTEGER NOT NULL DEFAULT 0,
      suppressed INTEGER NOT NULL DEFAULT 0,
      max_severity_alerted TEXT NOT NULL,
      max_severity_suppressed TEXT,
      first_suppressed_at TEXT,
      last_hit_at INTEGER NOT NULL,
      last_incident_id TEXT NOT NULL,
      sources TEXT,
      PRIMARY KEY (token_id, source_ip)
    );
    CREATE INDEX IF NOT EXISTS alert_throttle_window_end_idx
      ON alert_throttle (window_start + window_len_s * 1000);
    CREATE INDEX IF NOT EXISTS alert_throttle_quiet_idx
      ON alert_throttle (last_hit_at) WHERE suppressed > 0;
  `);

  // Additive column migrations (SQLite has no IF NOT EXISTS for columns).
  addColumnIfMissing(client, "incidents", "notes", "notes TEXT");
  addColumnIfMissing(client, "incidents", "source_ip", "source_ip TEXT");
  addColumnIfMissing(client, "incidents", "geo", "geo TEXT");
  addColumnIfMissing(client, "incidents", "received_at", "received_at TEXT");
  addColumnIfMissing(client, "incidents", "event_id", "event_id TEXT");
  addColumnIfMissing(client, "incidents", "throttled", "throttled INTEGER NOT NULL DEFAULT 0");
  client.exec(
    "CREATE UNIQUE INDEX IF NOT EXISTS incidents_event_idx ON incidents (token_id, event_id) WHERE event_id IS NOT NULL",
  );
  addColumnIfMissing(client, "alert_channels", "failing_since", "failing_since TEXT");
  addColumnIfMissing(client, "alert_channels", "last_success_at", "last_success_at TEXT");
  addColumnIfMissing(client, "alert_channels", "last_error", "last_error TEXT");
  addColumnIfMissing(client, "alert_channels", "last_error_class", "last_error_class TEXT");
  // The column gates the mark, so both commit together: a crash between them
  // would leave the column added and the mark never applied.
  client.transaction(() => {
    if (
      addColumnIfMissing(
        client,
        "alert_channels",
        "legacy_breaker_disabled",
        "legacy_breaker_disabled INTEGER NOT NULL DEFAULT 0",
      )
    ) {
      // Only on the upgrade itself: afterwards the mark is the operator's to clear.
      markLegacyBreakerDisabled(client);
    }
  })();
  addColumnIfMissing(client, "alert_channels", "filter", "filter TEXT");
  addColumnIfMissing(client, "alert_channels", "throttle", "throttle INTEGER NOT NULL DEFAULT 1");
  if (addColumnIfMissing(client, "alert_channels", "label", "label TEXT")) {
    // Only on the upgrade itself: afterwards a label is the operator's.
    backfillLabels(client);
  }
  addColumnIfMissing(client, "api_keys", "bearer_uses", "bearer_uses INTEGER NOT NULL DEFAULT 0");
  addColumnIfMissing(client, "api_keys", "last_used_at", "last_used_at TEXT");
  // Keys created before roles existed keep the full power they had.
  addColumnIfMissing(client, "api_keys", "role", "role TEXT NOT NULL DEFAULT 'admin'");
  // Null: the key never expires. created_by is the label of the principal that made it.
  addColumnIfMissing(client, "api_keys", "expires_at", "expires_at TEXT");
  addColumnIfMissing(client, "api_keys", "created_by", "created_by TEXT");
  client.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      issuer TEXT NOT NULL,
      subject TEXT NOT NULL,
      email TEXT,
      name TEXT,
      role TEXT NOT NULL,
      disabled_at TEXT,
      created_at TEXT NOT NULL,
      last_sign_in_at TEXT,
      UNIQUE (issuer, subject)
    );

    CREATE TABLE IF NOT EXISTS oidc_transactions (
      id_hash TEXT PRIMARY KEY,        -- SHA-256 (hex) of the <id> part of the f0_oidc_tx cookie value
      purpose TEXT NOT NULL,           -- 'sign_in' | 'step_up'
      state TEXT NOT NULL,
      nonce TEXT NOT NULL,
      -- no verifier column: the PKCE verifier is only in the cookie
      session_id_hash TEXT,            -- step_up only: the session to confirm
      return_to TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS oidc_transactions_expires_idx ON oidc_transactions (expires_at);
  `);
  migrateSessions(client);
  addColumnIfMissing(client, "agents", "memo", "memo TEXT");
  // Who did what (audit.ts): insert-only; detail is JSON and never a secret.
  client.exec(`
    CREATE TABLE IF NOT EXISTS audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      at TEXT NOT NULL,
      actor_kind TEXT NOT NULL,
      actor_id TEXT,
      actor_label TEXT,
      role TEXT,
      action TEXT NOT NULL,
      target_type TEXT,
      target_id TEXT,
      source_ip TEXT,
      outcome TEXT NOT NULL,
      detail TEXT
    );
    CREATE INDEX IF NOT EXISTS audit_log_at_idx ON audit_log (at);
    CREATE INDEX IF NOT EXISTS audit_log_action_idx ON audit_log (action, id);
  `);
  client.exec(
    "CREATE INDEX IF NOT EXISTS incidents_source_ip_idx ON incidents (source_ip)",
  );
  // Data keys for sealed values (sealing.ts). `wrapped` is the data key
  // under the master key, which never enters the database.
  client.exec(`
    CREATE TABLE IF NOT EXISTS data_keys (
      id TEXT PRIMARY KEY,
      wrapped TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);
  // Captured credentials (vault.ts), split out of incident events at
  // ingest. `sealed` says whether `value` is sealed: the value is
  // attacker-chosen, so its own first characters cannot say so.
  client.exec(`
    CREATE TABLE IF NOT EXISTS incident_secrets (
      id TEXT PRIMARY KEY,
      incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      value TEXT NOT NULL,
      sealed INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      UNIQUE (incident_id, name)
    );
    CREATE INDEX IF NOT EXISTS incident_secrets_created_idx ON incident_secrets (created_at);
  `);
  // The retention sweep (retention.ts) and the incident detail route find an
  // incident's alerts by it.
  client.exec("CREATE INDEX IF NOT EXISTS alerts_incident_idx ON alerts (incident_id)");
  // Deleting an alert cascades to its deliveries through it, and the
  // retention sweep's "still being delivered" check joins on it; without it
  // each lookup scans alert_deliveries.
  client.exec("CREATE INDEX IF NOT EXISTS alert_deliveries_alert_idx ON alert_deliveries (alert_id)");
  // The tokens an agent may report against (POST /incidents): bound when a
  // sensor naming the token is saved or a deployment of it is queued, and
  // never unbound except with the agent. The binding lookup is by both
  // columns and the cascade by agent_id, which the primary key leads with.
  client.exec(`
    CREATE TABLE IF NOT EXISTS agent_tokens (
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      token_id TEXT NOT NULL,
      assigned_at TEXT NOT NULL,
      PRIMARY KEY (agent_id, token_id)
    );
  `);
  // The agent that reported an incident; no foreign key, so revoking the
  // agent neither deletes nor rewrites its incidents.
  addColumnIfMissing(client, "incidents", "agent_id", "agent_id TEXT");
  // Until when (ISO time) an enrollment under this agent's hostname may
  // replace its key; null: it may not.
  addColumnIfMissing(client, "agents", "reenroll_until", "reenroll_until TEXT");
  bindExistingAgentTokens(client);
  // Each sensor's state as its agent last reported it in a heartbeat
  // (alerts/agent-monitor.ts): null until it reports.
  addColumnIfMissing(client, "agent_sensors", "state", "state TEXT");
  addColumnIfMissing(client, "agent_sensors", "state_error", "state_error TEXT");
  addColumnIfMissing(client, "agent_sensors", "state_at", "state_at TEXT");
  addColumnIfMissing(client, "agent_sensors", "panics", "panics INTEGER NOT NULL DEFAULT 0");
  // The agent's host writer as its last heartbeat reported it; null until
  // one does (and for a release before host-write records).
  addColumnIfMissing(client, "agents", "host_writes", "host_writes TEXT");
  // The note of a done deployment (`already_present: …`); null otherwise.
  addColumnIfMissing(client, "agent_deployments", "note", "note TEXT");
  // Breadcrumbs (defined, read and written only in breadcrumbs/store.ts).
  // No foreign key: a removed agent or token leaves its breadcrumbs, which
  // still attribute. The password is sealed
  // (SEALED_COLUMNS); the unique index on its HMAC keeps two rows under one
  // key from sharing a password and is what ingest looks up; the unique
  // index on (target_token_id, username_folded) keeps one user name per
  // target. User names are 3 to 32 of a-z 0-9 . _ - (so no case or
  // non-ASCII variant of one can exist), and the fold equals the name.
  client.exec(`
    CREATE TABLE IF NOT EXISTS breadcrumbs (
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL,
      hostname TEXT NOT NULL,
      platform TEXT NOT NULL,
      kind TEXT NOT NULL,
      path TEXT NOT NULL,
      token_id TEXT NOT NULL,
      target_agent_id TEXT NOT NULL,
      target_token_id TEXT NOT NULL,
      target_kind TEXT NOT NULL,
      target_host TEXT NOT NULL,
      target_port INTEGER NOT NULL,
      target_share TEXT,
      username TEXT NOT NULL,
      username_folded TEXT NOT NULL,
      domain TEXT,
      password TEXT NOT NULL,
      password_hmac TEXT NOT NULL,
      hmac_key_id TEXT NOT NULL,
      password_unusable TEXT,
      seed TEXT NOT NULL,
      state TEXT NOT NULL DEFAULT 'pending',
      state_error TEXT,
      state_at TEXT,
      created_at TEXT NOT NULL,
      retired_at TEXT,
      CONSTRAINT breadcrumbs_username
        CHECK (length(username) BETWEEN 3 AND 32 AND username NOT GLOB '*[^a-z0-9._-]*' AND username_folded = username),
      CONSTRAINT breadcrumbs_password_hmac_hex
        CHECK (length(password_hmac) = 64 AND password_hmac NOT GLOB '*[^0-9a-f]*')
    );
    DROP INDEX IF EXISTS breadcrumbs_target_username_idx;
    CREATE UNIQUE INDEX IF NOT EXISTS breadcrumbs_target_username_live_idx ON breadcrumbs (target_token_id, username_folded) WHERE state NOT IN ('retired', 'orphaned', 'abandoned');
    CREATE UNIQUE INDEX IF NOT EXISTS breadcrumbs_password_hmac_idx ON breadcrumbs (password_hmac);
    CREATE INDEX IF NOT EXISTS breadcrumbs_agent_idx ON breadcrumbs (agent_id);
    CREATE INDEX IF NOT EXISTS breadcrumbs_username_idx ON breadcrumbs (username_folded);
  `);
  // One user name per target among breadcrumbs that are not final
  // (retired, orphaned, abandoned: their user names are free again). The
  // index of earlier builds held every row; it is dropped above.
  // A table made by an earlier build of this branch lacks it (and has the
  // older user-name check; insertBreadcrumb applies the current rule).
  addColumnIfMissing(client, "breadcrumbs", "password_unusable", "password_unusable TEXT");
  // The file rendered at plant time, sealed (SEALED_COLUMNS), and the
  // version of the templates it was rendered with: delivery sends these
  // bytes and never renders again. Null in a row stored before (never
  // delivered). The id of the removal a retire sent (breadcrumbs/store.ts).
  addColumnIfMissing(client, "breadcrumbs", "content", "content TEXT");
  addColumnIfMissing(client, "breadcrumbs", "template_version", "template_version INTEGER");
  addColumnIfMissing(client, "breadcrumbs", "removal_id", "removal_id TEXT");
  // What is known of a planted file's write, and when a cloud row whose
  // file was never written let its token go (breadcrumbs/store.ts, the
  // table). A row from before has neither: null is taken as written, and
  // such a row holds its token for ever, as it did.
  addColumnIfMissing(client, "breadcrumbs", "write_state", "write_state TEXT");
  addColumnIfMissing(client, "breadcrumbs", "released_at", "released_at TEXT");
  // One cloud token is held by one breadcrumb (aws_profile, azure_profile):
  // in every state, so a retired one's key is never planted again, except
  // a row released (its file was never written) (breadcrumbs/store.ts,
  // cloudTokenBacked). It replaces the index over every cloud row. The
  // reference token's index serves an agent's event on it
  // (noteBreadcrumbTriggered).
  client.exec(`
    DROP INDEX IF EXISTS breadcrumbs_cloud_token_idx;
    CREATE UNIQUE INDEX IF NOT EXISTS breadcrumbs_cloud_token_reserved_idx ON breadcrumbs (target_token_id) WHERE kind IN ('aws_profile','azure_profile') AND released_at IS NULL;
    CREATE INDEX IF NOT EXISTS breadcrumbs_token_idx ON breadcrumbs (token_id);
  `);
  // The breadcrumb an agent-reported credential came from, copied at ingest
  // (JSON; null: none), and its id, indexed for the throttle's question
  // "was this breadcrumb's password already alerted on this token in the
  // last hour?" (breadcrumbAlertedQuery). No foreign key: the link outlives
  // the breadcrumb.
  addColumnIfMissing(client, "incidents", "breadcrumb", "breadcrumb TEXT");
  addColumnIfMissing(client, "incidents", "breadcrumb_id", "breadcrumb_id TEXT");
  // The last suppressed hit's time, for the digest (alerts/throttle.ts);
  // a row from before it falls back to last_hit_at.
  addColumnIfMissing(client, "alert_throttle", "last_suppressed_at", "last_suppressed_at TEXT");
  // The most severe suppressed hit of each source a token-level row counts
  // (alerts/throttle.ts): the digest's top sources are ranked by it first.
  // Null on a row from before: its sources rank by count, as they did.
  addColumnIfMissing(client, "alert_throttle", "source_severity", "source_severity TEXT");
  // The index has every term of that question but the match, so it reaches
  // only the alerted rows of the hour, not every hit a spray linked. It
  // replaces the first one, on breadcrumb_id alone, which nothing else read.
  client.exec(`
    DROP INDEX IF EXISTS incidents_breadcrumb_idx;
    CREATE INDEX IF NOT EXISTS incidents_breadcrumb_alerted_idx
      ON incidents (breadcrumb_id, token_id, throttled, received_at) WHERE breadcrumb_id IS NOT NULL;
  `);
  // The throttle's question "which key_used alerted on this token in the
  // last hour, and from where?" (alerts/pipeline.ts, keyUsedAlertedQuery):
  // only the critical incidents that alerted, few whatever the probes, so
  // the outcome is checked on the rows the index reaches. Plain columns
  // only: an expression over the event's JSON would make a row SQLite
  // cannot parse fail its insert. It replaces a first one that had the
  // source as a column (the rule now counts every source on the token).
  client.exec(`
    DROP INDEX IF EXISTS incidents_critical_alerted_idx;
    CREATE INDEX IF NOT EXISTS incidents_key_used_window_idx
      ON incidents (token_id, received_at) WHERE severity = 'critical' AND throttled = 0;
  `);
  // Cloud decoys (defined, read and written only in cloud/store.ts): per
  // aws_keys or azure_config token, the secret its cloud presents with each
  // event and the key pasted back after its module is applied, both sealed
  // when a master key is set (SEALED_COLUMNS) and in clear otherwise. No
  // foreign key: the token's hard delete removes the row in its transaction.
  client.exec(`
    CREATE TABLE IF NOT EXISTS cloud_decoys (
      token_id TEXT PRIMARY KEY,
      provider TEXT NOT NULL,
      seed TEXT NOT NULL,
      ingest_secret TEXT NOT NULL,
      key_id TEXT,
      key_secret TEXT,
      tenant_id TEXT,
      armed_at TEXT,
      created_at TEXT NOT NULL
    );
  `);
  // A random value drawn at each arming (no secret, nothing derived from
  // one): the credentials file's version changes with every arming, even two
  // in one millisecond with one key id (cloud/store.ts, cloudFileVersion).
  addColumnIfMissing(client, "cloud_decoys", "arm_nonce", "arm_nonce TEXT");
  // The arm nonce of the key a sensor's decoy file last carried to an agent
  // (no secret): that key is held from every breadcrumb (cloud/store.ts,
  // cloudKeyServed). Null in a row from before it: never served.
  addColumnIfMissing(client, "cloud_decoys", "served_nonce", "served_nonce TEXT");
  // The provider's identity of each verified cloud event recorded (defined,
  // read and written only in cloud/store.ts): a digest, no secret. It goes
  // with its incident; the unique index is the duplicate lookup at ingest.
  client.exec(`
    CREATE TABLE IF NOT EXISTS cloud_event_keys (
      incident_id TEXT PRIMARY KEY REFERENCES incidents(id) ON DELETE CASCADE,
      token_id TEXT NOT NULL,
      event_key TEXT NOT NULL
    );
    CREATE UNIQUE INDEX IF NOT EXISTS cloud_event_keys_token_key_idx ON cloud_event_keys (token_id, event_key);
  `);
  // A token's organising metadata (token-list.ts): tags (a JSON array,
  // sorted and unique), owner, placement, the review date (UTC ISO) and the
  // review date a review-due alert was raised for. The list is ordered and
  // paged on (created_at, id); the review-due job reads only dated tokens.
  addColumnIfMissing(client, "tokens", "tags", "tags TEXT NOT NULL DEFAULT '[]'");
  addColumnIfMissing(client, "tokens", "owner", "owner TEXT");
  addColumnIfMissing(client, "tokens", "placement", "placement TEXT");
  addColumnIfMissing(client, "tokens", "review_at", "review_at TEXT");
  addColumnIfMissing(client, "tokens", "review_alerted_for", "review_alerted_for TEXT");
  client.exec(`
    CREATE INDEX IF NOT EXISTS tokens_created_idx ON tokens (created_at, id);
    CREATE INDEX IF NOT EXISTS tokens_review_idx ON tokens (review_at) WHERE review_at IS NOT NULL;
  `);
  // Known networks and each agent's last heartbeat address: the source
  // labels incidents are read with (triage/networks.ts).
  client.exec(`
    CREATE TABLE IF NOT EXISTS known_networks (
      id TEXT PRIMARY KEY,
      cidr TEXT NOT NULL,
      label TEXT NOT NULL,
      note TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE UNIQUE INDEX IF NOT EXISTS known_networks_cidr_idx ON known_networks (cidr);
  `);
  addColumnIfMissing(client, "agents", "last_source_ip", "last_source_ip TEXT");
  // The token's tags at a throttle window's first hit: its digest goes to the
  // channels they select as well as those the tags at its close select
  // (alerts/throttle.ts). A row from before reads as none.
  addColumnIfMissing(client, "alert_throttle", "first_hit_tags", "first_hit_tags TEXT NOT NULL DEFAULT '[]'");
  // Incident groups (triage/groups.ts) and the suppression that held back an
  // incident's alert (null: none).
  client.exec(`
    CREATE TABLE IF NOT EXISTS incident_groups (
      id TEXT PRIMARY KEY,
      token_id TEXT NOT NULL REFERENCES tokens(id) ON DELETE CASCADE,
      source_key TEXT NOT NULL,
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      first_received_at TEXT NOT NULL,
      last_received_at TEXT NOT NULL,
      count INTEGER NOT NULL,
      max_severity TEXT NOT NULL,
      unacknowledged_count INTEGER NOT NULL,
      suppressed_count INTEGER NOT NULL DEFAULT 0,
      last_incident_id TEXT NOT NULL,
      notes TEXT
    );
    CREATE INDEX IF NOT EXISTS incident_groups_key_idx ON incident_groups (token_id, source_key, last_received_at);
    CREATE INDEX IF NOT EXISTS incident_groups_recent_idx ON incident_groups (last_received_at, id);
  `);
  addColumnIfMissing(client, "incident_groups", "investigation_status", "investigation_status TEXT NOT NULL DEFAULT 'new'");
  addColumnIfMissing(client, "incident_groups", "assignee", "assignee TEXT");
  addColumnIfMissing(client, "incident_groups", "resolution", "resolution TEXT");
  addColumnIfMissing(client, "incident_groups", "workflow_version", "workflow_version INTEGER NOT NULL DEFAULT 0");
  addColumnIfMissing(client, "incidents", "suppressed_by", "suppressed_by TEXT");
  // The column gates the backfill, so both commit together: the incidents
  // already stored are grouped once, at the upgrade that adds the column,
  // and a crash part way leaves neither the column nor a group (the next
  // start does it all again).
  const backfilled = client.transaction((): BackfillResult | null =>
    addColumnIfMissing(client, "incidents", "group_id", "group_id TEXT") ? backfillIncidentGroups(client, log) : null,
  )();
  client.exec(`
    CREATE INDEX IF NOT EXISTS incidents_group_idx ON incidents (group_id, acknowledged);
    CREATE INDEX IF NOT EXISTS incidents_ungrouped_idx ON incidents (received_at) WHERE group_id IS NULL;
  `);
  // Suppressions (triage/suppressions.ts): never deleted, ended; the live
  // ones are read at every ingest. A group's suppressions are read through
  // its suppressed incidents (routes/incident-groups.ts).
  client.exec(`
    CREATE TABLE IF NOT EXISTS suppressions (
      id TEXT PRIMARY KEY,
      cidr TEXT NOT NULL,
      token_tags TEXT NOT NULL DEFAULT '[]',
      token_types TEXT NOT NULL DEFAULT '[]',
      starts_at TEXT NOT NULL,
      ends_at TEXT NOT NULL,
      reason TEXT NOT NULL,
      created_at TEXT NOT NULL,
      created_by TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      revision INTEGER NOT NULL DEFAULT 1,
      ended_at TEXT,
      ended_by TEXT
    );
    CREATE INDEX IF NOT EXISTS suppressions_live_idx ON suppressions (ends_at) WHERE ended_at IS NULL;
    CREATE INDEX IF NOT EXISTS incidents_group_suppressed_idx ON incidents (group_id, suppressed_by) WHERE suppressed_by IS NOT NULL;
  `);
  // A row of a group's profile materialised for the agent: one per agent
  // and profile sensor. Null on the agent's own rows.
  addColumnIfMissing(client, "agent_sensors", "group_id", "group_id TEXT");
  addColumnIfMissing(client, "agent_sensors", "group_sensor_id", "group_sensor_id TEXT");
  client.exec(
    "CREATE UNIQUE INDEX IF NOT EXISTS agent_sensors_group_sensor_idx ON agent_sensors (agent_id, group_sensor_id) WHERE group_sensor_id IS NOT NULL",
  );
  // When the row was inserted or its kind, enabled or config last changed
  // (the API's clock): a state its agent reports in a heartbeat collected
  // before the change reached it is not stored (agent-monitor.ts). Null on a
  // row from before: no change pending.
  addColumnIfMissing(client, "agent_sensors", "changed_at", "changed_at TEXT");
  // The version an agent's sensors are edited from (sensor-save.ts). The
  // column gates the one-time rewrite of stored ports given as strings, so
  // both commit together.
  client.transaction(() => {
    if (addColumnIfMissing(client, "agents", "sensors_version", "sensors_version INTEGER NOT NULL DEFAULT 0")) {
      storedPortsAsNumbers(client, new Date().toISOString());
    }
  })();
  // Agent groups and their sensor profiles (groups/profile.ts): a member's
  // rows of the profile are agent_sensors rows (group_id, group_sensor_id).
  // A group with members is not deleted, so the cascade takes only the
  // profile of an empty one.
  client.exec(`
    CREATE TABLE IF NOT EXISTS agent_groups (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT,
      version INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE UNIQUE INDEX IF NOT EXISTS agent_groups_name_idx ON agent_groups (lower(name));
    CREATE TABLE IF NOT EXISTS agent_group_sensors (
      id TEXT PRIMARY KEY,
      group_id TEXT NOT NULL REFERENCES agent_groups(id) ON DELETE CASCADE,
      position INTEGER NOT NULL,
      kind TEXT NOT NULL,
      enabled INTEGER NOT NULL,
      config TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS agent_group_sensors_group_idx ON agent_group_sensors (group_id, position);
  `);
  addColumnIfMissing(client, "agents", "group_id", "group_id TEXT");
  client.exec("CREATE INDEX IF NOT EXISTS agents_group_idx ON agents (group_id)");
  // Enrolment approval. A token made from now on requires it (the column's
  // default); the tokens already handed out keep enrolling as they did: the
  // column gates their one-time mark as `auto`, so both commit together and a
  // later start leaves a token an operator switched as it is.
  client.transaction(() => {
    if (addColumnIfMissing(client, "enrollment_tokens", "approval", "approval TEXT NOT NULL DEFAULT 'required'")) {
      client.exec("UPDATE enrollment_tokens SET approval = 'auto'");
    }
  })();
  addColumnIfMissing(client, "agents", "approval", "approval TEXT NOT NULL DEFAULT 'approved'");
  addColumnIfMissing(client, "agents", "enrolled_via", "enrolled_via TEXT");
  addColumnIfMissing(client, "agents", "pending_since", "pending_since TEXT");
  // The agent check (alerts/agent-monitor.ts, every 15 s): the agents
  // waiting for approval, and those whose last heartbeat is old, each read
  // through an index rather than a scan of every agent.
  client.exec(`
    CREATE INDEX IF NOT EXISTS agents_pending_idx ON agents (id) WHERE approval = 'pending';
    CREATE INDEX IF NOT EXISTS agents_last_seen_idx ON agents (last_seen_at);
  `);
  // The hot reads (Phase 5, Task 5; perf-guards.test.ts checks their
  // plans): GET /stats counts by severity and the unacknowledged ones by
  // severity from covering indexes, and the incident list filtered on a
  // severity, on the unacknowledged or on the suppressed reads its newest
  // first by index rather than every incident. The suppressed ones' index is
  // keyed on seen_at: on suppressed_by, SQLite walks incidents_seen_idx
  // instead when the LIMIT is a bound parameter (every incident, when few
  // are suppressed). Each is about 0.35 s to build on a million incidents,
  // once.
  client.exec(`
    CREATE INDEX IF NOT EXISTS incidents_severity_idx ON incidents (severity, seen_at);
    CREATE INDEX IF NOT EXISTS incidents_ack_seen_idx ON incidents (acknowledged, seen_at, severity);
    CREATE INDEX IF NOT EXISTS incidents_suppressed_idx ON incidents (seen_at) WHERE suppressed_by IS NOT NULL;
  `);
  // The source's country (incident-country.ts), stored at ingest; GET /stats
  // counts countries from the located incidents' index alone. The column
  // gates the backfill's mark, so both commit together; the backfill itself
  // runs a batch a worker tick, never here.
  client.transaction(() => {
    const added = addColumnIfMissing(client, "incidents", "country", "country TEXT");
    client.exec("CREATE INDEX IF NOT EXISTS incidents_country_idx ON incidents (country, id) WHERE geo IS NOT NULL");
    if (added) markCountryBackfill(client, new Date().toISOString());
  })();
  // The map's points (geo-points.ts): a count a point kept by triggers on
  // incidents; a database from before them is counted here, a chunk a
  // transaction, before the API serves.
  ensureGeoPoints(client, undefined, log);
  // The backfill rewrote every incident row through the WAL: empty it
  // (outside the transaction). A blocked checkpoint is left to SQLite's own.
  if (backfilled !== null && backfilled.incidents > 0) truncateWal(db);
}

/** Where migrate says what a long upgrade step is doing. */
export interface MigrateLog {
  info(message: string): void;
}

const SILENT: MigrateLog = { info: () => {} };

/**
 * Bind what agents were given before agent_tokens existed: the token each
 * sensor names, and the token of each deployment whose agent still exists
 * (agent_deployments has no foreign key, so a revoked agent's rows remain).
 * Runs at every start; INSERT OR IGNORE makes a second run add nothing.
 */
function bindExistingAgentTokens(client: Database.Database): void {
  client.exec(`
    INSERT OR IGNORE INTO agent_tokens (agent_id, token_id, assigned_at)
      SELECT s.agent_id, json_extract(s.config, '$.token_id'), s.created_at
      FROM agent_sensors s
      WHERE (CASE WHEN json_valid(s.config) THEN json_type(s.config, '$.token_id') END) = 'text'
        AND EXISTS (SELECT 1 FROM agents a WHERE a.id = s.agent_id);
    INSERT OR IGNORE INTO agent_tokens (agent_id, token_id, assigned_at)
      SELECT d.agent_id, d.token_id, min(d.created_at)
      FROM agent_deployments d
      WHERE EXISTS (SELECT 1 FROM agents a WHERE a.id = d.agent_id)
      GROUP BY d.agent_id, d.token_id;
  `);
}

/**
 * Stored sensors whose `port` is a decimal string of a port get it as a
 * number (portAsNumber): the agent bound its default for the string, the
 * clash check read the string. Such a row's reported state is cleared and
 * its changed_at set to `at` (the agent now binds another port), and its
 * agent's sensors version rises once. Any other string is left: the agent
 * and the check both read the default.
 */
function storedPortsAsNumbers(client: Database.Database, at: string): void {
  const rows = client
    .prepare(
      `SELECT id, agent_id AS agentId, kind, config FROM agent_sensors
        WHERE (CASE WHEN json_valid(config) THEN json_type(config, '$.port') END) = 'text'`,
    )
    .all() as { id: string; agentId: string; kind: string; config: string }[];
  const update = client.prepare(
    "UPDATE agent_sensors SET config = ?, state = NULL, state_error = NULL, state_at = NULL, changed_at = ? WHERE id = ?",
  );
  const changed = new Set<string>();
  for (const r of rows) {
    const config = JSON.parse(r.config) as unknown;
    if (typeof config !== "object" || config === null || Array.isArray(config)) continue;
    const next = portAsNumber(r.kind, config as Record<string, unknown>);
    if (next === config) continue;
    update.run(JSON.stringify(next), at, r.id);
    changed.add(r.agentId);
  }
  const bump = client.prepare("UPDATE agents SET sensors_version = sensors_version + 1 WHERE id = ?");
  for (const agentId of changed) bump.run(agentId);
}

/** Adds the column unless it exists; returns whether it added it. */
function addColumnIfMissing(
  client: Database.Database,
  table: string,
  column: string,
  ddl: string,
): boolean {
  const cols = client.pragma(`table_info(${table})`) as { name: string }[];
  if (cols.some((c) => c.name === column)) return false;
  client.exec(`ALTER TABLE ${table} ADD COLUMN ${ddl}`);
  return true;
}

/** Use the same quoted table name SQLite writes during ALTER TABLE RENAME. */
function migrateSessions(client: Database.Database): void {
  const definition = `(
      id_hash TEXT PRIMARY KEY,
      key_id TEXT REFERENCES api_keys(id) ON DELETE CASCADE,
      admin_token_hash TEXT,
      user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      source_ip TEXT,
      user_agent TEXT,
      confirmed_at TEXT,
      CONSTRAINT sessions_one_owner CHECK (
        (key_id IS NOT NULL) + (admin_token_hash IS NOT NULL) + (user_id IS NOT NULL) = 1
      )
    )`;
  const columns = client.pragma("table_info(sessions)") as { name: string }[];
  if (columns.some(c => c.name === "user_id")) return;
  client.transaction(() => {
    if (!columns.length) {
      client.exec(`CREATE TABLE "sessions" ${definition}`);
    } else {
      // Sessions from before step-up keep a null confirmation time.
      const confirmed = columns.some(c => c.name === "confirmed_at") ? "confirmed_at" : "NULL";
      client.exec(`
        CREATE TABLE sessions_new ${definition};
        INSERT INTO sessions_new (id_hash, key_id, admin_token_hash, user_id, created_at,
          expires_at, source_ip, user_agent, confirmed_at)
        SELECT id_hash, key_id, admin_token_hash, NULL, created_at,
          expires_at, source_ip, user_agent, ${confirmed} FROM sessions;
        DROP TABLE sessions;
        ALTER TABLE sessions_new RENAME TO sessions;
      `);
    }
    client.exec("CREATE INDEX sessions_expires_idx ON sessions (expires_at)");
  })();
}
