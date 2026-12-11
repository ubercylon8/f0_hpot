# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project has not yet been tagged, so this file starts at the first
public release rather than reconstructing a history that predates it.

## [Unreleased]

Durable alert delivery: an event a sensor or the gateway has accepted
becomes exactly one incident even when the console was unreachable, and
every alert is retried until it is delivered or expires. See
`docs/ALERTING.md` and the trigger flow in `ARCHITECTURE.md`.

### Changed

- **A persistent source now produces one alert and then digests**, not one
  alert a minute. Further hits are counted and reported in digests whose
  windows grow 60 s → 5 min → 15 min → 60 min; every hit is still counted
  in a message. Channels that want every hit can be switched to
  every-incident mode.
- **One token is capped at ten immediate alerts a minute** across all its
  sources (`F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE`); hits beyond it are
  reported in one token-level digest naming the top sources.
- **A failing channel is no longer disabled.** Five failures used to turn a
  channel off silently. Now three consecutive failures mark it `failing`,
  its alerts keep queueing, the other channels are told, and it recovers on
  its own when the receiver comes back.
- `POST /api/v1/alert-channels` requires `label`. Existing channels were
  named `<kind> <n>`.
- An incident's `seenAt` is the time the event happened (taken from the
  event when it is plausible), and the new `receivedAt` is the time the
  API recorded it. Delayed delivery no longer misdates an intrusion.
- **Rate limits are now actually enforced.** Before this release the
  limiter was registered but applied to no route. A client over 300
  requests a minute from one address now gets `429` with `Retry-After`.
  Incident ingest is limited per authenticated principal instead: the
  gateway is exempt and each agent has its own bucket of 600 a minute.
- The gateway records an IPv4-mapped IPv6 source (`::ffff:a.b.c.d`) as
  plain IPv4.
- The agent no longer follows HTTP redirects on enrollment, heartbeat or
  incident report: its enrollment token and key go to the configured
  console only. Enrolling against an address that redirects (for example
  `http://` to `https://`) now fails with an error naming the redirect;
  give the agent the address that answers directly.
- Agent credentials are accepted only on `POST /api/v1/incidents`, no
  longer on the gateway status route.
- `POST /api/v1/incidents` refuses (`400`) an event whose `sourceIp` is not
  a string of at most 64 characters, or whose `http`, `dns` or `smtp` part
  is not an object. Every event the gateway and the agent's sensors send
  passes. A source address in a syslog or Loki incident line can no longer
  add a line or a field, and an alert a sender cannot render fails alone
  instead of holding back its channel's queue.

### Added

- Idempotent ingest: `POST /api/v1/incidents` accepts an `eventId`; a repeat
  answers `200` with `duplicate: true` and creates no second incident or
  alert. The gateway and the agent send one with every event.
- An alert outbox in SQLite, written in the same transaction as the
  incident, and a delivery worker: per channel one delivery at a time,
  retries at 5 s, 30 s, 2 min, 10 min, 30 min and then hourly (±20 %),
  given up after `F0_ALERT_MAX_AGE_HOURS` (default 24). Alert payloads
  carry `alertId` (stable across retries; receivers should dedupe on it),
  `kind` (`incident`, `digest`, `system`), `receivedAt`, and a `digest` or
  `system` block. Existing payload fields are unchanged.
- Persistent throttle state, so a restart no longer resets it, with
  digests for suppressed hits and severity escalation.
- Channel routing: a `filter` (minimum severity, token types, token ids, and
  a switch for system alerts) and every-incident mode (`throttle: false`),
  the default in the console for `elasticsearch`, `loki` and `syslog`.
- System alerts for a broken hop: `channel_failing`, `channel_recovered`,
  `alerts_expired`, `backlog_summary`, `gateway_silent`,
  `gateway_recovered`, `gateway_dropped`. A recovering channel with more
  than 20 queued alerts gets one summary instead of a storm. One held back
  by the once-an-hour limit, or by having no channel to tell, is sent
  later, not dropped.
- Channel health in `GET /api/v1/alert-channels`, recent deliveries at
  `GET /api/v1/alert-channels/:id/deliveries`, manual retry at
  `POST /api/v1/alert-deliveries/:id/retry`, and a `pipeline` block in
  `GET /api/v1/status` (outbox backlog and gateway liveness).
- Console: channel cards show health, the queue and the last error, with
  deliveries and "retry now"; incident detail shows each delivery and
  whether the hit was counted in a digest; the dashboard lists pipeline
  problems under "needs attention".
- Gateway: a bounded, retrying in-memory forward queue
  (`F0_GATEWAY_QUEUE_MAX`, default 10 000 events; also 16 MiB, 200 per
  token, one hour per event; half reserved for tokens the API has accepted
  before) and a status report to the API every 30 s.
- `F0_TRUSTED_PROXIES` (API and gateway): the real client address behind
  the deploy pack's Caddy, which now has a fixed address on the compose
  network (`F0_PROXY_IP`, `F0_COMPOSE_SUBNET`).
- Agent: triggers are spooled to disk and sent from there (at most 10 000
  files, 20 MiB, 7 days); a sensor never waits on the console, and an
  unreachable console loses nothing. Overflow is counted and reported as
  one `spool_overflow` incident per token. On Windows the agent restricts
  its state directory to SYSTEM, Administrators and the account it runs
  as, at every start, and refuses to start if it cannot.
- `scripts/e2e/pipeline.mjs`: console outage, channel outage, crash, burst
  and recovery-storm checks against a real API, gateway and agent.

### Upgrade notes

- Channels the old circuit breaker disabled are **flagged, not
  re-enabled**: they stay off and appear under "needs attention" until you
  enable them. A breaker-disabled channel whose config was edited since
  cannot be recognised and is not flagged.
- Docker deployments must run `docker compose down` and then `up` once, so
  the compose network is recreated with the fixed subnet and proxy address
  (`deploy/README.md`).
- **Behind your own reverse proxy (not the compose pack), set
  `F0_TRUSTED_PROXIES`** on the API (and the gateway, if it is proxied too)
  to the proxy's address. Rate limits are now enforced per client address;
  without it every request appears to come from the proxy, so the console
  and every agent heartbeat share one bucket of 300 requests a minute and
  start getting `429`. Name the proxy alone, never a network.
- Agents and gateways from before this release keep working against the new
  API (they send no `eventId` and are simply not deduplicated); a gateway
  that never reports shows as `unknown`, not silent.

## [0.1.0]

First public release.

### Added

- **16 token types** (`packages/tokens-core`, enumerated in
  `packages/shared/src/token.ts`'s `tokenTypeSchema`): `web_bug`,
  `custom_image`, `dns`, `email`, `qr_code`, `word_doc`, `excel_doc`,
  `pdf_doc`, `windows_folder`, `sensitive_cmd`, `cloned_website`,
  `sql_injection`, `fast_redirect`, `aws_keys`, `azure_config`, `honeypot`.
  Each implements `generate()` and `matchTrigger()`; related types are
  grouped a few to a file — `network-tokens.ts`, `document-tokens.ts`,
  `pdf-clone-tokens.ts`, `cloud-tokens.ts` — and all are registered in
  `packages/tokens-core/src/registry.ts`.
- **Public gateway** (`apps/gateway`) that catches token reach-back over
  HTTP, authoritative DNS, and SMTP, and forwards candidate trigger events
  to the API. The gateway never decides whether an event is a real
  trigger — that authority lives in the API's per-token-type
  `matchTrigger`, run against `POST /api/v1/incidents`.
- **Management console** (`apps/web`, React 19 + Vite + Tailwind):
  dashboard, tokens, incidents, agents, alert channels, and settings.
- **Go endpoint agent** (`agent/`) with fleet-managed enrollment,
  heartbeat, and configuration (`agent_sensors` table, delivered over
  heartbeat rather than local config) covering six sensor kinds (the
  `kind` enum in `apps/api/src/routes/agents.ts`, matching each sensor's
  `Name()` in `agent/internal/sensors/`): `ssh`,
  `http_login`, `smb`, `rdp`, `planted_credential`,
  `file_watch`. Self-update manifests are Ed25519-signed and verified
  against an embedded public key before a release is applied
  (`agent/internal/update/update.go`).
- **Five alert channel kinds** (`alertChannelKindSchema` in
  `packages/shared/src/agent.ts`): `email`, `webhook`, `syslog`,
  `elasticsearch`, `loki`, throttled per `(tokenId, sourceIp)`. `webhook`
  and `syslog` are verified against live sinks; `email` delivery is
  exercised against a local test SMTP sink in the e2e suite and needs an
  SMTP relay you supply for real delivery; `elasticsearch` and `loki` are
  verified at the wire-format level against local mock sinks, not real
  clusters. Slack and Microsoft Teams incoming webhooks reject the
  `webhook` channel's payload as shipped — see `docs/ALERTING.md` before
  pointing one at a chat platform.
- **MCP server** (`apps/mcp`) exposing management and triage tools over
  stdio and streamable HTTP for LLM-driven incident triage. It does not
  yet depend on `packages/shared` and hand-writes its own request/response
  shapes (see `AGENTS.md`, "Conventions & invariants" #3).

### Security

- This release was preceded by a self-audit against a live deployment;
  see `docs/HARDENING-LOG.md` for the full finding-by-finding record and
  the commits that fixed each one.
- The gateway's attacker-facing invariants (no `exec`, no request-path to
  filesystem mapping, size caps on all input) are enforced by design and
  by code review, not by an automated gate: the `.semgrep.yml` rules
  written for them are scoped to Go and the gateway is TypeScript, so
  they never match. See `ARCHITECTURE.md` for why.
