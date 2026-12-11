# Design — durable alert delivery

**Date:** 2026-12-10
**Status:** approved 2026-12-10, implementation plan in `docs/superpowers/plans/2026-12-10-durable-alert-delivery.md`
**Scope:** `apps/api` (incident ingest, alerting, status), `apps/gateway` (forwarding),
`agent/` (trigger reporting), `apps/web` (channels page, incident detail, dashboard strip),
`packages/shared` (alert shapes). No new token types, sensors or `matchTrigger` rules.

This is phase 1 of the roadmap agreed on 2026-12-10. The product is single-tenant and
self-hosted, and will later be fronted by ProjectAchilles as a federated service. That later
integration is a separate spec; this one only has to leave room for it (§2, §4.6).

---

## 1. Problem

A deception tool is judged on one alert. Today that alert can be lost at every hop, and
nothing tells the operator when it was.

| Hop | Today | Consequence |
|---|---|---|
| Sensor → console | `report` in `agent/main.go:101-119` does a blocking POST and logs on error | Cutting the network silences the honeypot. A slow console also stalls the sensor's own reply (the SSH password handler waits on it) |
| Gateway → API | `forwardIncident` in `apps/gateway/src/server.ts:18-37` logs and drops on any failure; one unbounded `fetch` per event | An API restart loses every trigger that arrives during it |
| API rate limit | `apps/api/src/server.ts:29`: 300 req/min per IP, no `trustProxy`, no exemption | Caddy proxies `/api/*`, so the console and every agent share one bucket; the gateway has another. A brute-force run against one honeypot can 429 the whole fleet, and those 429s are dropped |
| Ingest → alert | `void dispatcher.dispatch(...)` at `apps/api/src/routes/tokens.ts:617` | A crash between the insert and the send leaves an incident that never alerted |
| Throttle | In-memory `Map` in `alerts/dispatcher.ts:31`; throttled hits return early | Hit 2…N from a source produce no alert and no summary. The map is never pruned and resets on restart |
| Channel failure | Five failures set `enabled=false` (`dispatcher.ts:79-84`) | The channel is silently off from then on. Nobody is told, and later alerts are not queued |
| Routing | Every enabled channel gets every alert | No way to page on `high` only while a SIEM receives everything |
| Incident time | `seenAt` is the ingest time (`tokens.ts:611`) | Any delayed delivery would misdate the intrusion |
| Source IP | `req.socket.remoteAddress` in `apps/gateway/src/http.ts:41` | With a TLS token surface Caddy fronts the gateway, so every HTTPS hit carries the proxy's address and shares one throttle key |
| Gateway liveness | None | If the gateway dies, every token is blind and the console shows nothing |

The rate-limit, source-IP and liveness rows were established by reading the source and have
not been reproduced live.

## 2. Goals, non-goals, anti-goals

**Goals**

1. An event a sensor or the gateway has accepted becomes exactly one incident, stamped with
   the time it happened, even when the console was unreachable in between.
2. Every incident that should alert yields one delivery per matching channel, retried across
   API restarts until it is delivered or expires.
3. Suppressed hits are summarised, never silent.
4. When a hop is broken — a channel failing, the gateway silent, events dropped, alerts
   expired — the console says so and the remaining channels are told.
5. Operators decide which channel receives what.

**Non-goals** (each is planned elsewhere)

- Vendor formatters (Slack, Teams, PagerDuty, Splunk HEC, Sentinel) and the end-to-end
  self-test: the ProjectAchilles integration spec. The known "Slack/Teams will 400" gap stays.
- Agent-offline alerting, webhook HMAC signing, secrets at rest: phase 2. The system-alert
  mechanism in §4.5 is built so agent-offline can be added as one more code.
- Incident grouping, token tags: phase 4. A batch ingest endpoint, Postgres, multi-node: phase 5.

**Anti-goals**

- An alert storm on recovery. A channel that comes back must not send 300 messages.
- Claiming exactly-once. Delivery is at-least-once with stable ids for receivers to dedupe on.
- The gateway gaining a database or disk state.
- An upgrade after which a hit that used to reach a channel now goes unreported. Fewer
  messages is intended (§5); an unreported hit is not.

## 3. Approaches

| Question | Chosen | Considered and dropped |
|---|---|---|
| Where durability lives | **Each hop retries; ingest is idempotent** | A broker (NATS, Redis streams) between hops: new infrastructure for a single-node product. Direct DB writes from the gateway: breaks its "holds nothing" rule |
| Alert queue | **SQLite outbox table + in-process worker** | BullMQ/Redis: second datastore. In-memory retry: lost on restart, which is the bug being fixed |
| Agent spool | **One file per event, temp + rename** | JSONL segments: needs compaction and partial-line recovery. Embedded DB (bbolt): a dependency for a queue of at most 10 000 items |
| Gateway buffer | **Bounded in-memory queue** | Disk spool: state and a disk-fill vector on the internet-facing process. Gateway and API share a host, so outages are restarts, not days |
| Throttle overflow | **Escalating digest windows** | Fixed one-minute digests: an hour-long scan sends 60. Raising the limit: more noise, still silent beyond it |
| Routing | **A filter on each channel** | An ordered rule table: more flexible, but a second concept and a rule editor for what is today a two-channel problem |
| Failing channel | **Keep queueing, mark `failing`, tell the others** | Auto-disable (today): turns a transient outage into permanent silence |

All of these are the author's calls; none was chosen by the owner. See §9.

## 4. Design

### 4.1 Ingest contract: event identity and time

`POST /api/v1/incidents` accepts an optional `eventId` (16–64 chars, `[a-z0-9]`, generated by
the sender from 128 random bits). The dedupe key is `(token_id, event_id)`, because the gateway
forwards one event to several candidate token ids.

- New column `incidents.event_id`, unique with `token_id` where not null.
- A repeat returns `200 {id, duplicate: true}` for the existing incident and creates no alert.
  A first delivery still returns `201`.
- No `eventId` means today's behaviour, so old agents and gateways keep working.

`seen_at` becomes the time the event happened; a new `received_at` is the ingest time.

- Event time is `event.timestamp` when it parses and lies within
  `[received − 7 days, received + 5 minutes]`; otherwise it is the ingest time.
- Seven days matches the agent spool's maximum age (§4.8).
- Existing rows have `received_at` null, read as "same as `seen_at`".
- `seen_at` keeps its name because every query, index and chart already treats it as "when it
  happened". That is now true.

### 4.2 Trusted proxy and rate limits

New `F0_TRUSTED_PROXIES` (comma-separated IPs/CIDRs), read by both API and gateway. Unset
means today's behaviour.

- **API:** passed to Fastify's `trustProxy`, so `request.ip` is the real client behind Caddy.
- **Gateway HTTP:** when the peer is a trusted proxy, the source IP is the right-most
  `X-Forwarded-For` entry that is not itself trusted. Otherwise the socket address, as now.
  A forwarded header from an untrusted peer is ignored — it is attacker-controlled.
- It must name the proxy alone, never a whole network. The gateway's port 80 is published
  directly on the same compose network, and under some Docker configurations a direct
  client's peer address is the bridge address; trusting the network would let that client
  forge its source. The deploy pack gives the Caddy container a fixed address and sets the
  variable to that one address.

Limits on `POST /api/v1/incidents` are per authenticated principal:

| Caller | Limit |
|---|---|
| Gateway (internal secret) | Exempt. It is our own component and bounds itself (§4.7) |
| Agent | Own bucket per agent id, 600/min. Keyed by the *authenticated* id, never the raw header |
| Anything else | Per IP, as today |

Every 429 carries `Retry-After`. Senders honour it.

### 4.3 Alert outbox

Two tables. An alert is the thing to say; a delivery is saying it to one channel.

```
alerts            id, kind, incident_id?, token_id?, severity, payload (JSON), created_at
alert_deliveries  id, alert_id, channel_id, status, attempts, next_attempt_at, expires_at,
                  last_error, created_at, updated_at, sent_at
```

- `kind` is `incident`, `digest` or `system`.
- `payload` is a full snapshot, so an alert outlives its incident (a token hard-delete removes
  incidents). `alerts.incident_id` is a plain reference, not an enforced foreign key.
- Deleting a channel deletes its deliveries. Disabling one cancels its pending deliveries.
- `status` is `pending`, `sending`, `sent`, `dead`, `cancelled` or `summarized`.

**Ingest is one transaction:** insert the incident, take the throttle decision (§4.4), insert
the alert and one delivery per matching channel (§4.6). The worker is nudged after commit.
An alert row is only created when at least one delivery is.

**Worker.** One in-process loop in the API, woken by the nudge and every 2 s.

- Per channel, one delivery in flight at a time, oldest first. Channels run concurrently.
- At startup, `sending` rows go back to `pending`. That is where duplicates come from, which
  is why the payload carries `alertId`.
- Retry delays: 5 s, 30 s, 2 min, 10 min, 30 min, then every 60 min, each ±20 %.
- `expires_at` is set at creation to now + `F0_ALERT_MAX_AGE_HOURS` (default 24). A delivery
  past it becomes `dead`.
- A manual retry (§4.9) makes the delivery `pending`, due now, with `expires_at` one hour
  ahead. It works on `dead` deliveries for that reason. (Amended during implementation.) A
  manual retry never shortens a delivery's life: `expires_at` becomes the later of its
  current value and one hour ahead, so "retry now" pressed during an outage cannot turn a
  queued alert with most of its 24 h left into one that dies within the hour.
- **Endpoint-down failures block the channel's queue** (network error, timeout, 5xx, 408,
  429): later deliveries wait behind the failing head, so a dead endpoint gets one probe per
  backoff step, not one per queued alert.
- **Other 4xx failures do not block it.** That delivery keeps retrying on its own schedule
  while the queue moves on. This covers both a single rejected document (an Elasticsearch
  mapping conflict) and wrong credentials, which heal once the operator fixes them.
- No status code makes a delivery fail permanently. Only `expires_at` does.
- Shutdown stops the loop; an interrupted send is retried on the next start.

**Recovery without a storm.** When a failing channel succeeds again:

- A throttled channel (§4.6) with more than 20 pending deliveries gets one `system` alert,
  `backlog_summary` — counts by severity, the time range, the top tokens, and a pointer to
  the console in words (amended during implementation; see §4.5). The backlog is marked
  `summarized` only once that summary has been delivered.
- `backlog_summary` is addressed to the recovering channel itself and is exempt from every
  system-alert rule in §4.5: the exclusion of the subject channel, the hourly limit and the
  `system` filter switch. Otherwise the backlog would be dropped with nothing sent.
- Otherwise, and always for every-incident channels, the backlog drains in order at no more
  than 5 per second.

**Retention.** A daily sweep removes `sent` deliveries after 7 days and the other terminal
states after 30. An alert with no deliveries left is removed.

### 4.4 Throttle and digests

State moves from the in-memory map to a table keyed by `(token_id, source_ip)`, with `-`
standing in for an absent source. It only governs throttled channels.

1. First hit for a key: alert, and open a 60-second window. Up to
   `F0_MAX_ALERTS_PER_MINUTE` hits alert in that window, as today.
2. Further hits in the window are counted as suppressed.
3. When a window closes with suppressed hits, a `digest` alert goes out — count, first and
   last time, the latest incident, the highest severity seen — and the next window opens at
   the next length: 60 s → 5 min → 15 min → 60 min, then 60 min repeating.
4. In those later windows every hit is suppressed and reported by the digest.
5. A window also closes early once its key has been quiet for five minutes, so the last
   digest follows the end of the activity by minutes, not by up to an hour.
6. A window that closes with nothing suppressed deletes the row. The next hit starts over.
7. **Severity escalation:** a hit more severe than anything this key has alerted on in the
   current run alerts immediately, whatever the window.
8. A suppressed incident is marked as such: new column `incidents.throttled`, set in the
   ingest transaction. The console needs it (§4.10) and delivery rows cannot say it.

A sustained scan therefore produces one alert, then digests at about +1, +6, +21 and +81
minutes, then hourly, with a final digest about five minutes after it stops. The counts in
the alert and digests add up to the incidents recorded.

**Per-token ceiling.** `F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE` (default 10) caps immediate alerts
for one token across all sources. Beyond it, hits are counted in a token-level row and no new
per-source rows are created. Its digest reports the number of distinct sources and the top
five. This bounds both the alert rate and the table when a DNS token is hit from spoofed
addresses. Severity escalation still applies above the ceiling, judged against the token-level
row: a hit more severe than anything alerted for this token in the current run alerts at once.

### 4.5 Channel health and system alerts

`enabled` becomes operator intent only; nothing in the code flips it. Health is separate:

- `failure_count` is reused as consecutive failed attempts, reset by any success.
- A channel is `failing` at three or more. `failing_since` and `last_success_at` are new columns.

A `system` alert reports a broken hop. It goes to every enabled channel whose filter accepts
system alerts, except the channel it is about. It is never throttled, but each
`(code, subject)` is sent at most once an hour.

| Code | Raised when | Severity |
|---|---|---|
| `channel_failing` | A channel turns `failing` | high |
| `channel_recovered` | A `failing` channel delivers again | low |
| `alerts_expired` | Deliveries reached `dead` in the last sweep | high |
| `backlog_summary` | §4.3; exempt from the rules above | highest in the backlog |
| `gateway_silent` | A gateway that has reported before is quiet for 120 s, counted from the later of its last report and the API's start (amended during implementation; §4.7) | high |
| `gateway_recovered` | It reports again | low |
| `gateway_dropped` | A gateway report shows newly dropped events | high |

(Amended during implementation.) A `gateway_silent` held back by the once-an-hour limit, or
by there being no channel to tell, is deferred, not dropped: it is retried on every check
until it is raised. `gateway_recovered` is raised only after a `gateway_silent` that was
actually sent, so an outage nobody was told about does not end with a recovery message.

(Amended during implementation.) The same deferred-not-dropped rule applies to every system
alert code, not only `gateway_silent`:

- `channel_failing`: an "announced" marker is kept per failing channel. Until a
  `channel_failing` has actually been raised for the current failure, it is retried on every
  later failed attempt and on every worker tick. `channel_recovered` is raised only after an
  announced failure, and is itself retried until it goes out; a channel that fails again
  before its recovery was announced is not announced twice.
- `alerts_expired`: expired alerts not yet named in a raised alert are kept as a count and
  retried on the tick; the next alert carries the whole count.
- `gateway_recovered` is retried until it goes out, and `gateway_dropped` is retried while
  unreported drops remain, on each report and each check, not only when the count grows.
- `backlog_summary` is exempt from the hourly limit and needs no deferral.

(Amended during implementation.) The `backlog_summary` message gives the counts by severity
and the time range, names the top five tokens by number of queued alerts (the rest as a
count), and ends with a pointer in words — "See Alert deliveries in the console." — not a
link, because the API has no setting for the console's URL.

When no channel is left to tell, the console is the only signal. `GET /api/v1/status` exposes
the same health for an external monitor to poll. That route is console scope and API keys are
unscoped, so the monitor holds a full key until scoped keys arrive in phase 2.

### 4.6 Routing

Three additions to a channel:

- `label` — a name. Required for new channels; existing ones are backfilled as `<kind> <n>`.
- `filter` — `{ minSeverity?, tokenTypes?, tokenIds?, system? }`. An absent field matches
  everything.
  - `minSeverity`, `tokenTypes` and `tokenIds` combine with AND and apply to `incident` and
    `digest` alerts. A digest is matched on its token and its highest severity.
  - `system` (default true) is the only field that applies to `system` alerts. A pager set to
    `minSeverity: high` still hears that a channel recovered.
- `throttle` — boolean. `true`: the channel follows §4.4 and receives digests. `false`: it
  receives every matching incident and no digests.

Existing channels migrate to `throttle: true` with an empty filter, which is today's
behaviour. The create dialog defaults `throttle` to `false` for `elasticsearch`, `loki` and
`syslog`. The every-incident mode is what the ProjectAchilles integration needs: its
correlation of test windows to decoy hits cannot work on a throttled feed.

**Payload.** `AlertPayload` moves to `packages/shared` as a zod schema and gains `alertId`,
`kind`, `receivedAt`, and either `digest` (count, first, last, sources) or `system` (code,
message, subject). Every existing field stays present for every kind, so a receiver written
against today's shape never fails to parse; `kind` tells the three apart. For a digest the
existing fields describe the latest suppressed incident. For a system alert they carry
placeholder values in the shape the channel test already sends. `alertChannelFilterSchema`
lives in `packages/shared` too.

### 4.7 Gateway: forward queue and status report

All forwards go through one in-memory queue with at most 8 requests in flight on keep-alive
connections. This also bounds the gateway's own sockets during a flood.

- Each entry is `{eventId, tokenId, severity, event}`. The `eventId` is minted once per event
  and shared by its candidates, which is why the dedupe key in §4.1 includes the token id.
- Outcomes follow the table in §4.8. Retry delay grows from 1 s to 30 s.
- **Bounds:** `F0_GATEWAY_QUEUE_MAX` entries (default 10 000), 16 MiB in total, 200 per token
  id, one hour per entry.
- **On overflow the new event is dropped** and counted. First contact is the valuable event,
  and an attacker must not be able to evict it.
- Half the capacity is reserved for token ids the API has accepted before (a bounded
  most-recently-used set of 10 000): half the entries and half the bytes (amended during
  implementation; this said entries only, which left the 16 MiB byte cap open to the same
  flood). Without this, a flood of well-formed but fake ids during an API outage could fill
  the queue.
- On SIGTERM the gateway spends up to 5 s flushing. A crash loses what is queued; this is the
  accepted cost of keeping the gateway stateless.

Every 30 s the gateway posts `{queued, oldestAgeSec, dropped, startedAt, version}` to a new
internal-scope route, `POST /api/v1/internal/gateway-status`. The API keeps the latest report
and persists "has reported before" so `gateway_silent` survives an API restart. A gateway that
has never reported shows as `unknown` and raises nothing.

(Amended during implementation.) Silence is measured from the later of the last report received
and the start of the API process. While the API is down the gateway cannot report to it, so
measuring from the last report alone raised a false `gateway_silent` after every API downtime
over 120 s. A gateway that is really dead is still announced 120 s after the API comes up.

### 4.8 Agent: on-disk spool

`report` stops touching the network. It writes the event to the spool and signals a sender
goroutine; a sensor is never blocked on the console again.

- **Location:** `<state dir>/spool/`, directory `0700`, files `0600`. The state dir is already
  writable under the shipped systemd unit, so installed agents need no reinstall.
- **Windows** (amended during implementation): at every start the agent gives the state
  directory a protected access list — SYSTEM, Administrators and the account it runs as, full
  control, inherited by the files and `spool\` below, nothing inherited from
  `%PROGRAMDATA%` — since `0700`/`0600` mean nothing there and the inherited list let every
  local user read the agent key and the spooled credentials.
- **Format:** one file per event, `<unix nanos>-<8 hex>.json`, holding the incident body with
  its `eventId`. Written as temp file, fsync, rename.
- **Sender:** oldest first, one at a time. Retry delay grows from 1 s to 60 s with jitter and
  honours `Retry-After`. When the console is up, added latency is the file write.
- **Bounds:** 10 000 files, 20 MiB, 7 days. These are constants; agent behaviour is not
  configured through environment variables.
- **On overflow the new event is dropped** and counted per token (count, first, last) in
  `spool/overflow.json`. Once the spool drains, the agent reports one `high` incident per
  affected token with `detail.event = "spool_overflow"`.
- **If the spool cannot be written** (disk full), the event goes to a 256-slot in-memory
  queue for the same sender, and the failure is logged.
- **Revoked agent:** the sender stops with the sensors. Files stay and age out; a re-enrolled
  agent resumes them. A retired agent that stays running prunes the spool hourly, so captured
  credentials do not outlive the 7 days because the sender stopped (amended during
  implementation).

The spool holds captured credentials in clear on the honeypot host, in the directory that
already holds the agent key.

Outcome handling, shared by agent and gateway:

| Response | Action |
|---|---|
| 2xx | Done |
| 404 | Done; logged. The token is gone or paused |
| 400, 413, 422 | Done; logged with the event id. Retrying cannot help |
| 401, 403 | Retry. Credentials may be mid-rotation; a retired agent learns it from the heartbeat |
| 408, 429, 5xx, network error | Retry |

### 4.9 API surface

| Route | Change |
|---|---|
| `POST /api/v1/incidents` | Accepts `eventId`; `200` + `duplicate` on a repeat; per-principal limits |
| `GET /api/v1/incidents/:id` | Adds `receivedAt`, `throttled` and `alerts[]`: channel, status, attempts, sent time, last error |
| `GET /api/v1/alert-channels` | Adds `label`, `filter`, `throttle`, `health {state, failingSince, lastSuccessAt, lastError, queued, nextAttemptAt}` |
| `POST`, `PATCH /api/v1/alert-channels` | Accept `label`, `filter`, `throttle` |
| `GET /api/v1/alert-channels/:id/deliveries` | New. Recent deliveries, newest first |
| `POST /api/v1/alert-deliveries/:id/retry` | New. Makes a `pending` or `dead` delivery due now, with at least an hour to succeed (never less than it had; amended during implementation) |
| `POST /api/v1/internal/gateway-status` | New. Internal scope |
| `GET /api/v1/status` | Adds `pipeline {outbox {pending, oldestPendingAgeSec, dead24h}, gateway {state, lastSeenAt, queued, dropped}}` |

The channel test button keeps its synchronous path and bypasses the outbox.

### 4.10 Console

Channel card:

```
┌ webhook · soc-pager ───────────────────────────── [enabled ●] ┐
│ https://hooks.example.internal/f0                              │
│ receives: high only · all token types · throttled              │
│ ● failing since 14:02 — 3 queued, next retry in 1m 40s         │
│   last error: webhook responded 503                            │
│   last delivered 13:58                                         │
│ [test] [edit] [deliveries] [retry now] [delete]                │
└────────────────────────────────────────────────────────────────┘
```

Incident detail gains an Alerts block:

```
Alerts
  soc-pager (webhook)     delivered 14:01:07 · 2 attempts
  siem (elasticsearch)    queued · retry in 28m · responded 400: mapper_parsing_exception
  suppressed by throttle on throttled channels · counted in a digest
  Happened 13:52:10 · received 14:01:05 (delayed 8m 55s)
```

- The Alerts block lists the delivery rows that exist. The suppressed line comes from
  `incidents.throttled`. Once rows are swept (§4.3) it reads "no delivery records kept".
  (Amended during implementation.) With no rows and no throttle flag it reads "no alert on
  record: no channel took it, or its delivery records were swept", since the same empty list
  also means no channel matched when the incident arrived.
- The add/edit dialog gains the label, the filter (minimum severity, token types, a
  "pipeline health alerts" switch for `system`) and the throttled / every-incident switch.
  `tokenIds` is API-only until tokens have tags.
- The dashboard "needs attention" strip reads `pipeline`: failing channels, alerts queued for
  more than 5 minutes, alerts expired in the last 24 hours, gateway silent, gateway dropped
  events, and channels the old breaker disabled (§5).
- The delay line appears only when the gap exceeds one minute.

### 4.11 Configuration

| Var | Used by | Default | Purpose |
|---|---|---|---|
| `F0_TRUSTED_PROXIES` | api, gateway | unset | Proxies whose forwarded client address is believed |
| `F0_ALERT_MAX_AGE_HOURS` | api | `24` | Age at which an undelivered alert is given up |
| `F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE` | api | `10` | Immediate-alert ceiling per token across sources |
| `F0_GATEWAY_QUEUE_MAX` | gateway | `10000` | Forward queue length |

`F0_MAX_ALERTS_PER_MINUTE` keeps its meaning for the first window.

## 5. Upgrade and compatibility

- Migrations are additive, in the existing style of `apps/api/src/db/index.ts`.
- **Existing channels get fewer messages for a persistent source, by design.** Today the
  window resets every minute, so a source that keeps hitting produces a full alert every
  minute, indefinitely. After the upgrade it produces one alert and then digests. Likewise
  twenty sources on one token produce twenty alerts today and ten plus a digest afterwards.
  Every hit is still counted in a message; none is silent. System alerts are new messages.
- A channel the old breaker turned off is marked once, during the migration: rows with
  `enabled = false` and `failure_count ≥ 5` get `legacy_breaker_disabled`. It stays off and
  is listed in "needs attention" with a prompt to re-enable; re-enabling silently would
  surprise. Enabling the channel clears the mark. A breaker-disabled channel whose config was
  edited since has had its count zeroed and cannot be recognised.
- Disabling a channel keeps resetting `failure_count`, as today.
- Mixed versions all work: an old agent or gateway sends no `eventId` and is not deduped; a
  new one against an old API has the field ignored; an old gateway never reports and shows as
  `unknown`; a new gateway ignores a 404 from the status route.
- Docs to update: the trigger flow in `ARCHITECTURE.md`, the env table in `AGENTS.md` and
  `.env.example`, `docs/ALERTING.md`, the spool in `docs/AGENT-GUIDE.md`, `CHANGELOG.md`.

## 6. Acceptance

Each is a test that fails on today's code.

1. **Console outage.** With the API stopped for ten minutes, 50 SSH attempts hit an agent
   honeypot and 50 web-bug requests hit the gateway. After restart there are 100 incidents,
   none duplicated, each dated within a second of when it happened.
2. **Channel outage.** A webhook receiver is down for 30 minutes. Nothing is disabled; the
   console shows the channel `failing`; a second channel receives `channel_failing`; after
   recovery the queued alerts arrive in order, then `channel_recovered`.
3. **Crash.** The API is killed between the incident insert and the send. After restart the
   alert is delivered.
4. **Sustained source.** 500 hits from one address over 30 minutes produce one alert and
   digests at about +1, +6, +21 and +35 minutes, and the counts sum to 500.
5. **Burst.** 1 000 gateway events in a minute are all recorded; none is refused with 429.
6. **Replay.** The same `eventId` posted twice yields one incident and one alert.
7. **Routing.** A `minSeverity: high` channel receives no `medium` alert; an every-incident
   channel receives all 500 hits from test 4.
8. **Recovery storm.** A throttled channel with 50 queued alerts recovers and receives one
   `backlog_summary`.
9. **Spoofed sources.** Hits on one token from 1 000 distinct addresses in a minute produce
   at most `F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE` alerts and one token-level digest.
10. **Agent overflow.** With the console down, 10 500 events on one sensor leave 10 000
    spooled and, after recovery, one `spool_overflow` incident reporting 500.

Unit tests cover the worker's backoff and blocking rules with an injected clock (the
dispatcher already takes `now`), the throttle window table, the gateway queue bounds and the
spool's crash-safety. Tests 1–3 also run as a new `scripts/e2e/pipeline.mjs`.

## 7. Build order

Each step ships on its own and leaves the system working.

1. **Ingest contract** (§4.1, §4.2). Everything that retries depends on it.
2. **Outbox and worker** (§4.3), with channel health and system alerts (§4.5).
3. **Throttle and digests** (§4.4).
4. **Routing and console** (§4.6, §4.9, §4.10).
5. **Gateway queue and status report** (§4.7).
6. **Agent spool** (§4.8). Needs an agent release; older agents keep working meanwhile.

## 8. Left to the builder

- Hook ordering so the rate limiter can key on an authenticated principal.
- Id formats, exact DDL and indexes, the worker loop's internals.
- How each sender renders `digest` and `system` alerts.
- How the deploy pack pins the compose network for `F0_TRUSTED_PROXIES`.
- Checking the Windows state directory's ACL admits only SYSTEM and Administrators, and
  tightening it if not; the agent key already depends on this.
- Whether the incident detail can name the specific digest that counted a suppressed hit.
  "Suppressed by throttle" alone is sufficient.
- Component structure for the console changes.

## 9. Calls made by the author, for the owner to check

- Undelivered alerts are given up after 24 hours.
- The agent spool is capped at 10 000 events, 20 MiB and 7 days; on overflow it keeps the
  oldest events and counts the rest.
- A gateway crash loses its queue; the gateway stays stateless.
- **Behaviour change:** a persistent source goes from one alert a minute to one alert plus
  digests, and one token is capped at ten immediate alerts a minute across sources (§5).
- Digest windows escalate 1 → 5 → 15 → 60 minutes and close after five quiet minutes.
- System alerts ignore a channel's severity and token filters; only its `system` switch
  governs them.
- `F0_TRUSTED_PROXIES` names the proxy's single address, not the compose network.
- New SIEM-type channels default to every incident; existing channels are left throttled.
- A recovered channel with more than 20 queued alerts gets a summary instead.
- A channel is `failing` after three consecutive failed attempts.
- Channels the old breaker disabled stay disabled and are flagged, not re-enabled.
- `seen_at` changes meaning from "ingested" to "happened".
