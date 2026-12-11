# Alerting Guide

When the API confirms a real trigger (`POST /api/v1/incidents`, driven by
the token type's own `matchTrigger`), it records the incident and, in the
same transaction, decides whether it alerts and writes the alert to an
outbox: one delivery per matching enabled channel. A worker in the API
sends the deliveries and retries them until they succeed or expire
(`apps/api/src/alerts/`). This guide covers the five channel kinds, how
delivery, throttling, digests and routing work, the system alerts that
report a broken hop, the payload receivers get, and how channel secrets
are edited — and is deliberately blunt about which integrations are proven
end to end versus asserted-but-unverified.

## Integration status — read this before you pick a channel

| Channel | Status |
|---|---|
| `webhook` | **Verified live.** |
| `syslog` | **Verified live.** |
| `email` | Config validation and delivery are exercised against a local test SMTP sink in the e2e suite. Sending a real alert needs an SMTP relay you supply — host, port, and (usually) credentials; nothing is bundled. |
| `elasticsearch` | Wire format only — method, path, request body, and the Basic-auth header have been asserted against a local mock sink, not against a real Elasticsearch cluster. Expect to work through index-mapping conflicts on the dynamic `event` object and any TLS/auth specifics of your deployment. |
| `loki` | Wire format only, same caveat as `elasticsearch` — asserted against a local mock sink (push endpoint, labels, the `X-Scope-OrgID` tenant header), not a real Loki instance. Expect label-cardinality tuning on a real deployment. |

**Slack and Microsoft Teams incoming webhooks will reject this payload as
shipped.** The `webhook` channel POSTs the raw `AlertPayload` object as
`application/json` (`apps/api/src/alerts/webhook.ts`) — it is not Slack's
Block Kit format and not a Teams `MessageCard`/Adaptive Card. Pointing a
Slack or Teams webhook URL at this channel gets you an HTTP 400 from
Slack/Teams, not a delivered message. If you want alerts in Slack or
Teams today, put a small transformer in front (a relay that accepts this
JSON shape and re-posts it in the format that platform expects) rather
than wiring the URL in directly.

## Channel kinds and config shapes

Config shapes are enforced server-side by zod schemas
(`apps/api/src/routes/alerts.ts`); the `kind` itself comes from
`alertChannelKindSchema` in `packages/shared/src/agent.ts`.

- **`email`** — `{ smtp_host, smtp_port?, smtp_user?, smtp_pass?, from, to, subject_prefix? }`.
  Plain SMTP via `nodemailer`, STARTTLS when the server offers it, default
  port `587` (`apps/api/src/alerts/email.ts`).
- **`webhook`** — `{ url, secret? }`. POSTs the alert JSON to `url`; if
  `secret` is set it's sent verbatim as an `X-F0-Signature` header (a
  shared-secret check, not an HMAC signature — that's a stated future
  hardening step, not a bug) (`apps/api/src/alerts/webhook.ts`).
- **`syslog`** — `{ host, port?, app_name? }`. Sends one RFC 5424 message
  over UDP per alert, default port `514`, severity mapped from the
  incident's `low`/`medium`/`high` to syslog's informational/warning/critical
  (`apps/api/src/alerts/syslog.ts`).
- **`elasticsearch`** — `{ url, index?, username?, password? }`. Indexes
  one document per alert at `<url>/<index>/_doc` (default index
  `f0_deception`), Basic auth if both `username` and `password` are set
  (`apps/api/src/alerts/siem.ts`).
- **`loki`** — `{ url, labels?, tenant_id? }`. Pushes one log line per
  alert to `<url>/loki/api/v1/push`; `tenant_id`, if set, is sent as
  `X-Scope-OrgID` (`apps/api/src/alerts/siem.ts`).

## Delivery and retries

Ingest writes the incident, the throttle decision (below), an `alerts` row
and one `alert_deliveries` row per channel in one SQLite transaction, then
wakes the worker. A crash at any point either keeps all of it or none of
it, so an incident is never recorded without the alert it should have
raised (`apps/api/src/alerts/pipeline.ts`, `outbox.ts`).

The worker (`apps/api/src/alerts/worker.ts`) runs inside the API process.
It wakes on every new alert and every 2 s, and per channel sends one
delivery at a time, oldest first; channels run concurrently. A send that
has not settled after 15 s counts as failed (the webhook sender gives up
after 10 s).

| After failed attempt | Next attempt in |
|---|---|
| 1 | 5 s |
| 2 | 30 s |
| 3 | 2 min |
| 4 | 10 min |
| 5 | 30 min |
| 6 and later | 60 min |

Each delay is jittered ±20 % (`backoff.ts`). No status code makes a
delivery fail for good; only age does. A delivery still undelivered
`F0_ALERT_MAX_AGE_HOURS` (default 24) after it was created becomes `dead`
and raises `alerts_expired`.

- **Endpoint down** — a network error, timeout, 5xx, 408 or 429. The
  failed delivery stays at the head of the channel's queue and the
  deliveries behind it wait, so a dead endpoint gets one probe per retry
  step, not one per queued alert.
- **Delivery rejected** — any other 4xx (a mapping conflict, wrong
  credentials). That delivery retries on its own schedule and the queue
  moves on behind it.
- **Cannot render** — the sender could not build its message from the
  stored alert (the endpoint was never contacted). Treated like a rejected
  delivery: it retries on its own and the queue moves on.
- **Manual retry** — `POST /api/v1/alert-deliveries/:id/retry` (the console's
  "retry now") makes a `pending` or `dead` delivery due now, with at least
  an hour to succeed. It never shortens a delivery's life: a `pending`
  delivery with more than an hour left keeps its expiry.
- **Restart** — at startup a delivery left `sending` (the API stopped
  mid-send) goes back to `pending` and is sent again. The receiver may
  therefore get the same alert twice.

**Receivers should dedupe on `alertId`.** Delivery is at least once: the
same alert can arrive twice after a crash or a timeout whose request did
in fact land, and it always carries the same `alertId`.

A delivery is `pending`, `sending`, `sent`, `dead`, `cancelled` (its channel
was disabled) or `summarized` (covered by a backlog summary, below). A
daily sweep removes `sent` deliveries after 7 days and the other terminal
states after 30, then any alert left with no delivery.
`GET /api/v1/alert-channels/:id/deliveries` lists a channel's recent
deliveries, newest first.

## Channel health

A channel is never disabled by the code: `enabled` is the operator's
switch alone. Health is tracked beside it
(`apps/api/src/alerts/health.ts`):

- `failureCount` counts consecutive failed attempts and is reset by any
  success.
- At 3 the channel is **failing**: the console shows it, every other
  channel is told (`channel_failing`), and alerts keep queueing for it.
- The next successful delivery clears it and the others are told
  (`channel_recovered`).
- Disabling a channel cancels its pending deliveries; enabling it clears
  its failing state and last error.

`GET /api/v1/alert-channels` returns each channel's `health`:
`{state, failingSince, lastSuccessAt, lastError, queued, nextAttemptAt}`.

Channels that the circuit breaker in earlier versions turned off (disabled
with five or more failures) are flagged once on upgrade
(`legacyBreakerDisabled`), stay disabled, and are listed under "needs
attention" until someone enables them.

### Recovery without a storm

When a failing **throttled** channel delivers again and more than 20
incident or digest alerts are queued for it, it gets one `backlog_summary`
instead: counts by severity, the time range, the top five tokens by
number of queued alerts, and "See Alert deliveries in the console." The
queued deliveries are held back until the summary is delivered and then
marked `summarized`; if the summary itself expires they are released and
drain normally. With 20 or fewer queued, and always for an every-incident
channel, the backlog drains in order at no more than 5 a second.

## Throttle and digests

Throttling applies to **throttled** channels (the default) and is kept in
the database per `(token, source IP)`, so it survives a restart
(`apps/api/src/alerts/throttle.ts`).

1. The first hit for a pair alerts and opens a 60 s window. Up to
   `F0_MAX_ALERTS_PER_MINUTE` (default 1) hits alert in that window.
2. Further hits in the window are recorded as incidents but do not alert;
   they are counted.
3. When a window closes with counted hits, one `digest` alert reports them
   (count, first and last time, the latest incident, the highest
   severity), and the next window opens at the next length:
   **60 s → 5 min → 15 min → 60 min**, then 60 min repeating. In these
   later windows every hit is counted for the digest.
4. A window also closes once its pair has been quiet for 5 minutes, so the
   last digest follows the end of the activity by minutes.
5. A window that closes with nothing counted ends the run; the next hit
   starts over.
6. A hit more severe than anything the pair has alerted on in the current
   run alerts at once, whatever the window.

A persistent source therefore produces one alert, then digests at about
+1, +6, +21 and +81 minutes, then hourly, and a last one about five
minutes after it stops. The counts in the alert and the digests add up to
the incidents recorded. An incident that did not alert is marked
`throttled` and the console says it was counted in a digest.

**Per-token ceiling.** `F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE` (default 10)
caps immediate alerts for one token across all its sources. Hits beyond
it are counted on one token-level row and reported by one digest that
names the number of distinct sources and the top five. This bounds both
the alert rate and the table when a DNS token is hit from spoofed
addresses. Severity escalation still applies above the ceiling.

## Routing: filter and every-incident mode

Each channel has a `label` (required when creating one), an optional
`filter` and a `throttle` switch (`apps/api/src/alerts/routing.ts`):

- `filter` is `{ minSeverity?, tokenTypes?, tokenIds?, system? }`; an
  absent field matches everything. `minSeverity`, `tokenTypes` and
  `tokenIds` combine with AND and apply to incident and digest alerts (a
  digest is matched on its token and its highest severity). `system`
  (default true) is the only field that applies to system alerts, so a
  pager set to `minSeverity: high` still hears that a channel recovered.
  `tokenIds` is API-only.
- `throttle: true` — the channel follows the throttle above and receives
  digests.
- `throttle: false` — **every incident**: the channel receives every
  matching incident and no digests. Use it for a SIEM or anything that
  correlates hits. The console's add dialog defaults to it for
  `elasticsearch`, `loki` and `syslog`; the API defaults to `true`.

## System alerts

A `system` alert reports a broken hop. It goes to every enabled channel
whose filter has `system` on, except the channel it is about, and is never
throttled; each `(code, subject)` is raised at most once an hour.

| Code | Raised when | Severity |
|---|---|---|
| `channel_failing` | A channel reaches 3 consecutive failures | high |
| `channel_recovered` | A failing channel delivers again | low |
| `alerts_expired` | Deliveries passed `F0_ALERT_MAX_AGE_HOURS` undelivered | high |
| `backlog_summary` | A recovering throttled channel had more than 20 queued (above) | highest in the backlog |
| `gateway_silent` | A gateway that has reported before is quiet for 120 s (counted from the API's start when that is later, so an API restart is no false alarm) | high |
| `gateway_recovered` | A gateway announced as silent reports again | low |
| `gateway_dropped` | A gateway report shows newly dropped events | high |

`backlog_summary` goes only to the recovering channel and ignores the
hourly limit and the `system` switch.

**Held back is deferred, not dropped.** Any other system alert that the
hourly limit (or having no channel to tell) holds back is retried until it
goes out: `channel_failing` on the channel's next failed attempt or the
worker's next pass, `alerts_expired` with the whole count of alerts expired
since the last one, `gateway_dropped` while any drop is unreported, and the
recovery messages until they are sent. `channel_recovered` and
`gateway_recovered` only follow a failure or outage that was announced, so
nobody is told of a recovery from something they never heard about.

The gateway reports `{queued, oldestAgeSec, dropped, startedAt, version}`
every 30 s. When no channel is left to tell, the console is the only
signal: `GET /api/v1/status` carries
`pipeline {outbox {pending, oldestPendingAgeSec, dead24h}, gateway {state,
lastSeenAt, queued, dropped}}` for an external monitor to poll (it needs a
console API key).

## Alert payload

Every sender receives the same `AlertPayload`, defined as a zod schema in
`packages/shared/src/alert.ts`:

```ts
interface AlertPayload {
  alertId: string;       // stable across retries: dedupe on it
  kind: "incident" | "digest" | "system";
  tokenId: string;
  tokenType: string;
  severity: "low" | "medium" | "high";
  incidentId: string;
  seenAt: string;        // ISO 8601: when the event happened
  receivedAt: string;    // ISO 8601: when the API recorded it
  event: TriggerEvent;   // kind, tokenHint, timestamp, sourceIp, plus an
                         // http/dns/smtp block or an agent's detail
  digest?: { suppressedCount: number; firstAt: string; lastAt: string;
             sources?: { distinct: number; top: { ip: string; count: number }[] } };
  system?: { code: string; message: string; subject?: string };
}
```

The fields from earlier versions are present for every kind, so a receiver
written against them still parses; `kind` tells the three apart. For a
digest they describe the latest counted incident; for a system alert they
carry placeholders (`tokenId: "system"`, a synthetic `event`) and
`incidentId` equals `alertId`. `seenAt` is the time the event happened —
taken from the event when it lies within the last 7 days (and no more than
5 minutes ahead), otherwise the time it was received — so an event that
waited out an outage keeps its real time.

An incident (`event` shortened):

```json
{
  "alertId": "alr_7kf4q9su3gz4", "kind": "incident",
  "tokenId": "q7m3x9kd2wpa", "tokenType": "web_bug", "severity": "medium",
  "incidentId": "inc_mf1k2j3abc12",
  "seenAt": "2026-12-10T14:01:05.120Z", "receivedAt": "2026-12-10T14:01:05.131Z",
  "event": { "kind": "http", "tokenHint": "", "sourceIp": "198.51.100.7",
             "timestamp": "2026-12-10T14:01:05.120Z",
             "http": { "method": "GET", "host": "tokens.example.com", "path": "/q7m3x9kd2wpa/pixel.gif" } }
}
```

A digest (the latest counted hit in the legacy fields):

```json
{
  "alertId": "alr_3hd8s0qk1m2n", "kind": "digest",
  "tokenId": "q7m3x9kd2wpa", "tokenType": "web_bug", "severity": "medium",
  "incidentId": "inc_mf1k9z8xyz34",
  "seenAt": "2026-12-10T14:01:59.800Z", "receivedAt": "2026-12-10T14:01:59.810Z",
  "event": { "kind": "http", "sourceIp": "198.51.100.7", "...": "..." },
  "digest": { "suppressedCount": 41, "firstAt": "2026-12-10T14:01:07.000Z",
              "lastAt": "2026-12-10T14:01:59.800Z" }
}
```

A token-level digest also has
`"sources": { "distinct": 230, "top": [{ "ip": "203.0.113.9", "count": 12 }, …] }`.

A system alert:

```json
{
  "alertId": "alr_9p2c4v6b8n0m", "kind": "system",
  "tokenId": "system", "tokenType": "system", "severity": "high",
  "incidentId": "alr_9p2c4v6b8n0m",
  "seenAt": "2026-12-10T14:02:00.000Z", "receivedAt": "2026-12-10T14:02:00.000Z",
  "event": { "kind": "http", "tokenHint": "system", "sourceIp": "127.0.0.1",
             "timestamp": "2026-12-10T14:02:00.000Z",
             "http": { "method": "GET", "host": "system.tokens.invalid", "path": "/system" } },
  "system": { "code": "channel_failing", "subject": "chan_bsg2sz2e9bj6",
              "message": "Alert channel \"soc-pager\" is failing: webhook responded 503. 3 alert(s) queued." }
}
```

`webhook`, `elasticsearch` and `loki` carry the payload as JSON. `email`
and `syslog` write a digest or system alert as one line
(`apps/api/src/alerts/render.ts`), e.g. `41 more hit(s) on web_bug
(q7m3x9kd2wpa) from 198.51.100.7 between … and …` or `[pipeline] Alert
channel "soc-pager" is failing: …`, with control characters replaced so
attacker-influenced text cannot inject a header or a record.

`POST /api/v1/alert-channels/:id/test` sends one synthetic alert through a
channel at once, outside the outbox: nothing is queued or retried and the
channel's health is untouched.

## Editing channel secrets: blank means keep, not clear

`GET /api/v1/alert-channels` never returns real secret values — any config
key whose name matches `pass|secret|token|key` (case-insensitive) comes
back masked as `•••` (`SECRET_MASK` in `apps/api/src/routes/alerts.ts`).
Because of that, `PATCH /api/v1/alert-channels/:id` treats a secret field
in the submitted config as **unchanged** if it is omitted, empty, or still
the mask string — only a genuinely new, non-empty value overwrites what's
stored. This is deliberate: an edit form that shows the mask (or a UI that
only sends the fields the user touched) must not be able to overwrite a
real secret with an empty string just because the user didn't retype it.

The consequence: there is no way to set a secret field to *empty* through
this endpoint — "blank" always means "leave it alone." If you genuinely
need to clear a stored secret, delete the channel and recreate it.
Changing a channel's `kind` isn't supported either, for the same
config-shape reason: a different kind is a different config schema, so
that's a delete-and-recreate too, not an edit.
