# Alerting Guide

When the API confirms a real trigger (`POST /api/v1/incidents`, driven by
the token type's own `matchTrigger`), it records the incident and, in the
same transaction, decides whether it alerts and writes the alert to an
outbox: one delivery per matching enabled channel. A worker in the API
sends the deliveries and retries them until they succeed or expire
(`apps/api/src/alerts/`). This guide covers the five channel kinds, how
delivery, throttling, digests and routing work, the system alerts that
report a broken hop, a fleet problem, a token due for review or a
suppression change, the payload receivers get, how a
receiver verifies a webhook's signature, and how channel secrets are
edited — and is deliberately blunt about which integrations are proven
end to end versus asserted-but-unverified.

No alert carries a credential a honeypot captured: those stay in the
console's vault, and an alert says only that one was captured
([Alert payload](#alert-payload)).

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
(`ALERT_CHANNEL_CONFIG_SCHEMAS` in `packages/shared/src/api.ts`, applied
by `apps/api/src/routes/alerts.ts`); the `kind` itself comes from
`alertChannelKindSchema` in `packages/shared/src/agent.ts`.

- **`email`** — `{ smtp_host, smtp_port?, smtp_user?, smtp_pass?, from, to, subject_prefix? }`.
  Plain SMTP via `nodemailer`, STARTTLS when the server offers it, default
  port `587` (`apps/api/src/alerts/email.ts`).
- **`webhook`** — `{ url, secret?, signing? }`. POSTs the alert JSON to
  `url`. With a `secret`, `signing: "hmac"` (the default for a new webhook)
  signs every attempt in an `x-f0-signature-256` header and never sends the
  secret; `signing: "legacy"` sends the secret itself as `x-f0-signature`,
  which is what webhooks created before HMAC existed still do until
  switched. Without a secret, neither header is sent. See
  [Webhook signatures](#webhook-signatures)
  (`apps/api/src/alerts/webhook.ts`).
- **`syslog`** — `{ host, port?, app_name? }`. Sends one RFC 5424 message
  over UDP per alert, default port `514`, with the alert's severity mapped
  to syslog's (`apps/api/src/alerts/syslog.ts`):

  | Severity | Syslog severity | PRI (facility 1, user-level) |
  |---|---|---|
  | `critical` | 1, Alert | `<9>` |
  | `high` | 2, Critical | `<10>` |
  | `medium` | 4, Warning | `<12>` |
  | `low` | 6, Informational | `<14>` |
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
has not settled after 15 s counts as failed (the webhook, Elasticsearch
and Loki senders give up after 10 s, the email sender after 12 s).

**Redirects are not followed.** The webhook, Elasticsearch and Loki
senders treat a `3xx` answer as a failed delivery (`refused redirect`), so
an alert, its signature or a channel credential never goes to an address
the operator did not configure. Point a channel at the address that
answers directly. They read at most 64 KiB of a receiver's reply.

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
`{state, failingSince, lastSuccessAt, lastError, lastErrorClass, queued,
nextAttemptAt}`. `lastErrorClass` is the kind of the last failure, in the
API's own words: `HTTP <status>`, `timeout`, `connection refused`,
`TLS error`, `refused redirect` or `other`; `null` when no failure is
recorded. The console shows it as a badge beside the last error.

A channel whose stored secret cannot be opened (the API runs with a
different master key than the one the secret was sealed with, or the
stored value is damaged) carries `storedSecretError` in the same answer
and cannot send. The console marks it **stored secret unreadable** and
turns editing off, so nothing overwrites what is stored. Start the API
with the right master key; if it already has it, delete the channel and
add it again, entering the secret anew.

`lastError` is for the console only: anyone with read access sees it on
the channel and incident pages. It never goes into an alert. An
Elasticsearch or Loki reply quoted in it, or an SMTP server's reply quoted
in an email failure, has the parts of the channel URL removed, and every
form of the credential the sender sent or holds (an Elasticsearch
channel's Basic value and password; an email channel's password, the
base64 forms AUTH LOGIN and AUTH PLAIN send, and the base64 of the user
name) replaced by `[redacted]`; the user name itself stays. It is replaced
by `reply withheld` when that cannot be done safely, and always when the
password is shorter than four characters. A webhook's failure quotes no
reply. A sender that fails in a way it does not expect (a fault rather
than a refusal from the receiver) is stored as a fixed text,
`<kind> sender failed unexpectedly (<error class>)`, never the error's own
message; the API's log gets the same text and the stack frames. The `channel_failing` alert carries only a reason class instead:
`HTTP <status>`, `timeout`, `connection refused`, `TLS error`,
`refused redirect` or `other`. A receiver's reply can hold anything,
including a fragment of what it was sent, and the other channels may be
read by more people than the console.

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
   severity, `critical` included), and the next window opens at the next length:
   **60 s → 5 min → 15 min → 60 min**, then 60 min repeating. In these
   later windows every hit is counted for the digest.
4. A window also closes once its pair has been quiet for 5 minutes, so the
   last digest follows the end of the activity by minutes.
5. A window that closes with nothing counted ends the run; the next hit
   starts over.
6. A hit more severe than anything the pair has alerted on in the current
   run alerts at once, whatever the window: a `critical` hit after `high`
   ones is sent, never only counted.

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
addresses. Severity escalation still applies above the ceiling. The
token-level digest ranks its top five sources by their most severe
counted hit first, then by count, so one counted `critical` is named
before hundreds of probes from a few loud sources; past 200 tracked
sources a more severe hit takes the place of the least severe one.

**Hits that alert whatever the throttle holds.**

- A breadcrumb's password proved on a token alerts the first time in an
  hour (see [`breadcrumb`](#alert-payload)).
- A cloud decoy's `key_used` (`aws_keys`, `azure_config`) alerts once per
  source per hour, for at most `KEY_USED_FORCED_PER_HOUR` (10) a token in
  an hour, counted by when the uses were received
  (`apps/api/src/alerts/pipeline.ts`, `keyUsedForced`). An IPv6 source
  counts by its /64 here, and an event that stated no address is one
  source. A repeated use from one source in the hour, and any use past
  the 10, is throttled like any other hit and reported in a digest.
  Whoever holds the token's ingest secret (see
  [`docs/SECURITY-OVERVIEW.md`](SECURITY-OVERVIEW.md#known-limits)) can
  post forged uses and spend the 10, so that a real use after them is
  reported in a `critical` digest, up to an hour later; its incident is
  recorded `critical` at once.

**A suppressed incident never reaches the throttle.** An incident that an
active suppression covers (Sources page; `docs/USER-GUIDE.md`) is recorded,
grouped and listed with the suppression's reason, but the throttle never
sees it: no throttle row is read or written, no window counts it, no
digest reports it, and no channel, throttled or every-incident, is sent
anything for it. A flood from a suppressed scanner therefore spends none of
a token's per-token ceiling, and the first hit from another source on the
same token alerts as usual. A `critical` incident is never suppressed
(`AGENTS.md`, invariant 18).

## Routing: filter and every-incident mode

Each channel has a `label` (required when creating one), an optional
`filter` and a `throttle` switch (`apps/api/src/alerts/routing.ts`):

- `filter` is `{ minSeverity?, tokenTypes?, tokenIds?, tags?, system? }`; an
  absent field matches everything. `minSeverity`, `tokenTypes`,
  `tokenIds` and `tags` combine with AND and apply to incident and digest alerts (a
  digest is matched on its token and its highest severity). `tags` (the
  console's "Token tags (any of)", at most 32, folded to lower case) lets an
  alert through when the token carries any one of them, as tagged at the
  time of the hit; a token with no tags never passes a non-empty `tags`, and
  an empty list matches everything. A digest is routed by the union of the
  token's tags at the hit that opened its window and when the digest is
  written, so a channel that received the first alert also receives its
  digest after a re-tag. System alerts carry no tags: `tags` never holds one
  back. Tags are for routing only: no alert payload carries a token's tags,
  owner or placement. `minSeverity`
  is a threshold, compared in the order `low` < `medium` < `high` <
  `critical`: a channel set to `high` (saved before `critical` existed or
  since) receives `critical` too, and one set to `critical` receives
  nothing lower. `system`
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

A `system` alert reports a broken hop, a problem in the agent fleet, an
agent waiting for approval, a token due for review, a change to a
suppression or a group change that stops sensors. It
goes to every enabled channel whose filter has `system` on, except the
channel it is about, and is never throttled; each `(code, subject)` is
raised at most once an hour.

| Code | Raised when | Severity |
|---|---|---|
| `channel_failing` | A channel reaches 3 consecutive failures | high |
| `channel_recovered` | A failing channel delivers again | low |
| `alerts_expired` | Deliveries passed `F0_ALERT_MAX_AGE_HOURS` undelivered | high |
| `backlog_summary` | A recovering throttled channel had more than 20 queued (above) | highest in the backlog |
| `gateway_silent` | A gateway that has reported before is quiet for 120 s (counted from the API's start when that is later, so an API restart is no false alarm) | high |
| `gateway_recovered` | A gateway announced as silent reports again | low |
| `gateway_dropped` | A gateway report shows newly dropped events | high |
| `agent_silent` | An approved agent with at least one enabled sensor has sent no heartbeat for 5 minutes, counted from the API's start when that is later. Raised once per silence, not hourly | high |
| `agent_recovered` | An agent announced as silent sends a heartbeat again | low |
| `sensor_failed` | A heartbeat reports a sensor turning `failed`, its error text changing while it is failed, or its panic count rising (the first report after the agent restarted, or a change restarted that sensor, whose count starts again: any panic it counts). A state the agent reported before a change reached it is not stored and raises nothing. Several sensors of one kind failing on one host arrive as one alert. Not repeated while a sensor stays failed | high |
| `agent_report_refused` | An agent reported an incident for a token it was not given, or for one it was given that has since been hard-deleted (the report is refused with `422` and recorded nowhere but the audit log). After a honeypot token is deleted, its agent's spooled triggers raise this as a false alarm: see `docs/AGENT-GUIDE.md`, "Trigger spool" | high |
| `agent_enroll_refused` | An enrollment under a hostname that is already enrolled was refused (`409`); unless that host was reinstalled, someone holding an enrollment token tried to take its place | medium |
| `agent_pending_approval` | An agent enrolled or re-enrolled with an enrollment token that holds its agents for approval, and waits on the Agents page, given nothing. The message names the host, the address it enrolled or last sent a heartbeat from, when one is known, and the token it enrolled with (`bootstrap enrollment token` for `F0_ENROLLMENT_TOKEN`). Raised again each hour while the agent waits, and at most 10 an hour across all hosts, since whoever holds the token chooses the host name; past that, the waiting agents are listed on the Agents page only | medium |
| `token_review_due` | An active token's review date has passed. Raised once for each review date the token is given (again only when a new date passes), naming the token by id and type, never its owner or placement. The check runs every 10 minutes and raises at most 100 a run, earliest date first; a capped run's last alert says how many more are due. The token keeps detecting and alerting: a review date never stops it | low |
| `suppression_changed` | A suppression was created, changed or ended (Sources page). The message of a create or a change names the network, the tokens it covers, the window, the reason and who made it; that of an end, the network and who ended it | high |
| `channel_changed` | A channel change that can narrow what it receives: turned off, deleted, pointed elsewhere (a destination field other than a secret), throttled, its `system` switch off, a higher `minSeverity`, or fewer token types, ids or tags in its filter. The message names the channel, who changed it and each narrowing. Sent to the channels that took system alerts before the change, the changed one included unless it was turned off, deleted or pointed elsewhere. Creating a channel, widening one, a new secret and another signing raise nothing | high |
| `token_tags_changed` | A tag change (`PATCH /api/v1/tokens/:id` or bulk tags) added or removed a tag that a scheduled or active suppression's scope or an enabled channel's tag filter names. One per request, naming how many tokens, the tags added and removed, and up to three suppressions and channels per tag | high |
| `group_sensors_reduced` | An agent group change stopped a running sensor on at least one member: a profile save (`PUT /api/v1/agent-groups/:id`) that removed or disabled an enabled profile sensor (`sensors: []` included), or a member removal (`DELETE /api/v1/agent-groups/:id/members/:agentId`) that took an enabled group sensor off that host. One per request, naming the group, who changed it, the kinds removed or disabled and how many member hosts they stop on (a member removal names the host). Adding or enabling a sensor, changing a sensor's settings, removing a sensor that was already disabled, and any change to a group without members raise nothing | high |

`backlog_summary` goes only to the recovering channel and ignores the
hourly limit and the `system` switch.

**Held back is deferred, not dropped.** Any other system alert that the
hourly limit (or having no channel to tell) holds back is retried until it
goes out: `channel_failing` on the channel's next failed attempt or the
worker's next pass, `alerts_expired` with the whole count of alerts expired
since the last one, `gateway_dropped` while any drop is unreported, and the
recovery messages until they are sent. `channel_recovered`,
`gateway_recovered` and `agent_recovered` only follow a failure or outage
that was announced, so nobody is told of a recovery from something they
never heard about. `agent_silent` is retried on each worker pass; a held
`sensor_failed` goes out with the agent's next heartbeat after the hour
has passed. A save keeps each sensor's id, so a `sensor_failed` held for
a sensor the save changed is still sent; one held for a sensor the save
removed is deleted, unsent, by the worker's next pass (about two seconds
later), but it is still sent when a heartbeat from that agent arrives
before that pass and the hour has passed. A held
`agent_pending_approval` is raised by the agent's next heartbeat, or by
the monitor's check for an agent that sends none, once nothing holds it
back, and no longer once the agent is approved or rejected. The two refusal alerts are raised by the refusal itself: one held back is
raised by the next refusal for the same subject. A held `token_review_due`
leaves its token unmarked, and a later check (every 10 minutes) raises it
once nothing holds it back.

**`suppression_changed`, `channel_changed`, `token_tags_changed` and
`group_sensors_reduced` are the exception.** They are announcements of a
change someone made, so the hourly limit never holds one back (nor
records one). When no channel
takes system alerts they are not retried: the API answers a suppression
change with `announced: false`, and the console says "No channel receives
system alerts: nobody was told about this change." Turning off, deleting
or re-pointing the last channel that takes system alerts is therefore
told to nobody. Keep at least two channels with `system` on.

Fleet alerts name the agent's host. A hostname shows each control,
format, private-use, unassigned or separator character other than a plain
space, and the backslash, as a visible `\u{XXXX}` escape, so an invisible
or line-breaking character cannot disguise one host as another. Visible
look-alikes are not escaped: a name using letters from another script
that look like Latin ones (Cyrillic `а` for `a`), or differing only by a
variation selector or Unicode normalisation form, can read the same as
another host's. `agent_silent`, `agent_recovered`, `sensor_failed` and
`agent_pending_approval` name the host only; the Agents page, an incident alert's `agent` field and
`agent_report_refused` give the agent's id, which tells hosts apart.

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
  severity: "low" | "medium" | "high" | "critical";
  incidentId: string;
  seenAt: string;        // ISO 8601: when the event happened
  receivedAt: string;    // ISO 8601: when the API recorded it
  event: TriggerEvent;   // kind, tokenHint, timestamp, sourceIp (absent when
                         // a cloud event stated none), plus an
                         // http/dns/smtp block or an agent's detail, and
                         // captured?: { name: string; length: number; expired?: boolean }[]
  digest?: { suppressedCount: number; firstAt: string; lastAt: string;
             sources?: { distinct: number; top: { ip: string; count: number }[] } };
  system?: { code: string; message: string; subject?: string };
  agent?: { id: string; hostname: string };  // the reporting agent, for an
                                             // agent-reported incident
  breadcrumb?: IncidentBreadcrumb | null;    // the breadcrumb a captured
                                             // credential came from
  attack?: { techniques: { id: string; name: string; tactics: string[] }[] };
                         // ATT&CK techniques of an incident or digest
}
```

**`severity`** is one of four values, lowest first `low`, `medium`,
`high`, `critical`. Only the API's two proofs make an incident
`critical`: a credential it planted, used against a honeypot, and a cloud
decoy's `key_used`, which the cloud token's rule returns only when the API
found the token's ingest secret in the gateway's event. An agent that
reports `critical` for its own event has it recorded as `high`. Each
sender carries the string as it is: `severity` in the webhook JSON (a
Slack- or Teams-compatible receiver gets the same JSON), the email text's
`Severity: critical` line, the Elasticsearch document's `severity` field,
and the Loki `severity` label and line; syslog maps it to severity 1 (the
table above). A receiver that checks the field against the three older
values must accept the fourth.

**Captured credentials are never in a payload.** The honeypots capture an
attempted password (`event.detail.password`, SSH) and NTLM responses
(`event.detail.hashcat`, SMB and RDP). The API takes both out of the event
when it records the incident, before any alert is built, and the event
carries `captured` in their place: one entry per value with its name and
length, for example `"captured": [{ "name": "password", "length": 12 }]`.
To see a value, an analyst or admin opens the incident in the console and
uses Reveal, which is audited. A receiver that read `detail.password` or
`detail.hashcat` will not find them.

**`agent`** names the host whose agent reported the incident: `{ "id":
"agt_<…>", "hostname": "dmz-01" }`. It is absent for the gateway's events
and for incidents posted with a console key. A hostname is shown with
unsafe characters escaped, as in system alerts. `email` and `syslog` add
the line `Reported by agent <hostname> (<id>)`.

**`breadcrumb`** names the breadcrumb a credential captured by an agent's
honeypot came from, or the cloud breadcrumb whose key a `key_used` used
(`incidentBreadcrumbSchema` in
`packages/shared/src/incident.ts`): its `id` and `kind`, `plantedOn`
(`{ agentId, hostname }` of the host it was planted on), `match`
(`password`, `username` or `key`), `proof` (`password`, `ntlm`,
`username` or `cloud_key`), `confidence` (`confirmed` or `likely`),
`ambiguous`, its `state`,
`onTarget` (whether the honeypot was the one the breadcrumb names), and,
for a user-name link, `passwordCheck` (`no_match`, `nothing_captured` or
`not_checkable`). A `password` or `key` match is `critical`; a `key`
match is always `confirmed`, on an `aws_profile` or `azure_profile`
breadcrumb. It never holds a
password. The line the text channels carry is the shared
`incidentBreadcrumbSentence` (`packages/shared/src/incident.ts`), its
parts joined by `; `:

- `password`: `Credential from breadcrumb <kind> <id> planted on <host>
  (<agent id>); the password matched`, with `(NTLM response)` after
  `matched` for an NTLM proof;
- `key`: `Key from breadcrumb <kind> <id> planted on <host> (<agent id>);
  the cloud key was used (AWS)`, or `(Azure)`;
- `username`: `The user name of breadcrumb <kind> <id> (planted on <host>,
  <agent id>) was tried; ` then, by `passwordCheck`: `no_match`, `the
  password did not match the planted one`; `nothing_captured`, `no
  password was captured to check`; `not_checkable` (or absent, in a link
  stored before the field existed), `the password could not be checked
  against the planted one (treat as possibly the planted credential)`;
- then, when they apply: `used on another honeypot than its target`,
  `breadcrumb <state>` when it is not `planted`, and for an ambiguous
  user-name link `more than one breadcrumb had that user name on this
  target: the live one, else the newest, is named`.
 `webhook` sends it as the `breadcrumb` object; `elasticsearch`
adds `breadcrumb` and a `message` line; `loki` adds
`breadcrumb=<id> breadcrumb_match=<match>` and the line; `syslog` adds the
parameters `breadcrumb_id`, `breadcrumb_match`, `breadcrumb_agent_id` and
`breadcrumb_hostname` and the line; `email` adds the line, for example
`Credential from breadcrumb ssh_config <id> planted on ws01 (<agent id>);
the password matched`. A breadcrumb's password proved on a token alerts
the first time in an hour whatever the throttle holds; a user-name link is
throttled like any other hit; a `key` link follows the `key_used` rule
([Throttle and digests](#throttle-and-digests)).

**`attack`** lists the MITRE ATT&CK (Enterprise) techniques the hit
points to (`attackSchema` in `packages/shared/src/attack.ts`;
[`docs/USER-GUIDE.md`](USER-GUIDE.md#attck-techniques)): each technique's
`id` (`T1110`, or a sub-technique such as `T1021.004`), MITRE's `name` (a
sub-technique's is `<technique>: <sub-technique>`, as `Remote Services:
SSH`) and its `tactics` as MITRE's short names (`credential-access`,
`lateral-movement`), sorted by id. An incident alert carries those of its
token's type, an `ad_account` token's kind and, for an agent's report,
the reporting sensor; a digest carries its token's, with the sensor of
the latest hit it counts. They are worked out when the alert is queued
and stored with it, so a retry sends what the first attempt sent, and
the list can be empty (a `honeypot` token's report from a sensor the
table does not know).
A system alert carries no `attack`, nor does an alert queued before the
upgrade that added the field. A label, never a reason for a severity:
routing, throttling and filters ignore it. Each channel:

- `webhook`: the `attack` object, inside the signed body;
- `elasticsearch`: `attack` as stored, and, when the list is not empty,
  the ECS `threat` fields: `threat.framework` (`MITRE ATT&CK`),
  `threat.technique.id` and `.name` (each technique once, a sub-technique
  standing as its parent: `T1021`, `Remote Services`),
  `threat.technique.subtechnique.id` and `.name` (the sub-techniques by
  their own part of the name: `T1021.004`, `SSH`; absent when there are
  none) and `threat.tactic.name` (each tactic once, in the matrix's order,
  as MITRE writes it: `Lateral Movement`). A SIEM rule keyed on the ECS
  fields reads them there;
- `syslog`: the structured-data parameter
  `attack_techniques="T1021.004,T1110"` after the others;
- `loki`: ` techniques=T1021.004,T1110` at the end of the incident line,
  and of a digest's line;
- `email`: a line `Techniques: T1021.004 Remote Services: SSH, T1110 Brute
  Force`, after the breadcrumb line of an incident and after `Seen at` in
  a digest.

None of these appears when the list is empty, but for `webhook` and
`elasticsearch`, which send `attack` with its empty list.

An Elasticsearch index whose mapping is `dynamic: strict` refuses every
incident and digest document from the release that added `attack` on,
until its mapping adds `attack` and the `threat` fields; so does one that
already types `attack` or `threat` differently. Each refused alert is
retried until it expires (`F0_ALERT_MAX_AGE_HOURS`, then `dead` and
`alerts_expired`), and the channel is reported failing meanwhile. Add
both mappings before you upgrade (ECS gives the `threat` fields as
keywords). This advice was checked against a mock sink only, never
against a real cluster.

**A cloud token's incident** (`aws_keys`, `azure_config`, not an agent's
report) carries one more line in `email`, `syslog` and `loki`, and the
field `cloud_summary` (the same text without its head) in the
`elasticsearch` document; `webhook` has the event itself
(`apps/api/src/alerts/render.ts`, `cloudSummary`, at most 600
characters):

- a `key_used`: `Cloud event: AWS key used: <eventName> on <eventSource>;
  caller <address>; <key id words>`, or for Azure `Cloud event: Azure
  sign-in by the decoy app to <resource>; caller <address>; <key id
  words>`. A field the event did not state reads `a call not stated`, `a
  service not stated`, `a resource not stated`, and the caller `not
  stated`. The key id words are `made with the armed key id`, `made as the
  decoy's identity with another key id (for example a temporary one)`, or
  `the event did not state a key`;
- a probe: `Cloud event: a probe of the AWS decoy URL: no use of the key
  is established (what the request carries is its claim, not shown
  here)` (or `Azure`), with nothing taken from what the request carried.

**A missing source address** (a cloud `key_used` may state none) reads
`Source IP: not stated` in `email`, `triggered from a source not stated`
in `syslog` (whose structured data keeps `source_ip="-"`), and
`source=not_stated` in `loki`; `webhook` and `elasticsearch` leave
`sourceIp` and `source_ip` out. A per-source digest's line says `from an
unknown source`. Digests carry no `Cloud event` line.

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
             "http": { "method": "GET", "host": "tokens.example.com", "path": "/q7m3x9kd2wpa/pixel.gif" } },
  "attack": { "techniques": [{ "id": "T1005", "name": "Data from Local System", "tactics": ["collection"] }] }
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
              "message": "Alert channel \"soc-pager\" is failing: HTTP 503. 3 alert(s) queued." }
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

## Webhook signatures

A webhook channel with a secret and `signing: "hmac"` sends, with every
attempt,

```text
x-f0-signature-256: t=<unix seconds>,v1=<HMAC-SHA256 in lowercase hex>
```

where the MAC is computed with the channel's secret over the ASCII text
`<t>.` followed by the request body exactly as sent. Each attempt, retries
included, is signed afresh with its own `t`. The secret itself is never
sent.

A receiver verifies it in four steps:

1. Read the body as raw bytes, before any JSON parsing: re-serialising
   parsed JSON changes the bytes and the MAC no longer matches.
2. Parse the header; refuse a request without one, or with any other form.
3. Refuse a `t` more than five minutes from your own clock, so a captured
   request cannot be replayed later.
4. Compute the MAC over `<t>.` and the raw body, and compare it with `v1`
   in constant time, never with `==` on strings.

In Node:

```js
import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";

const TOLERANCE_SECONDS = 300;

// header: the x-f0-signature-256 request header; rawBody: the body as
// received (a Buffer); secret: the channel's secret.
export function verifyF0Signature(header, rawBody, secret) {
  if (typeof secret !== "string" || secret === "") return false;
  const match = /^t=(\d{1,12}),v1=([0-9a-f]{64})$/.exec(typeof header === "string" ? header : "");
  if (match === null) return false;
  const [, t, v1] = match;
  if (Math.abs(Date.now() / 1000 - Number(t)) > TOLERANCE_SECONDS) return false;
  const expected = createHmac("sha256", secret).update(`${t}.`).update(rawBody).digest();
  const given = Buffer.from(v1, "hex");
  // timingSafeEqual throws on buffers of different lengths.
  return given.length === expected.length && timingSafeEqual(given, expected);
}

// The body is read before it can be verified, so cap it: otherwise anyone
// who can reach the receiver can make it buffer an endless request. An
// alert is far smaller (the API takes an incident of at most 128 KiB).
const MAX_BODY_BYTES = 1024 * 1024;

createServer((req, res) => {
  const chunks = [];
  let size = 0;
  req.on("data", (chunk) => {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) {
      if (!res.headersSent) res.writeHead(413, { connection: "close" }).end(() => req.destroy());
      return;
    }
    chunks.push(chunk);
  });
  req.on("end", () => {
    if (size > MAX_BODY_BYTES) return;
    const rawBody = Buffer.concat(chunks);
    if (!verifyF0Signature(req.headers["x-f0-signature-256"], rawBody, process.env.WEBHOOK_SECRET)) {
      res.writeHead(401).end();
      return;
    }
    let alert;
    try {
      alert = JSON.parse(rawBody.toString("utf8"));
    } catch {
      res.writeHead(400).end(); // signed, but not JSON
      return;
    }
    // Delivery is at least once: dedupe on alert.alertId.
    res.writeHead(204).end();
  });
}).listen(8080);
```

A missing secret, a malformed header, a `v1` of the wrong length or a
stale `t` returns `false`; nothing in `verifyF0Signature` throws for any
header a sender can send.

### Moving a webhook to HMAC

A webhook created before HMAC signing existed keeps sending its secret in
`x-f0-signature` until you switch it; the Channels page labels it "Legacy
secret header". To switch without losing an alert:

1. Change the receiver to accept either: verify `x-f0-signature-256` as
   above when it is present, and otherwise compare `x-f0-signature` with
   the secret in constant time. Deploy it.
2. On the Channels page choose **Switch to HMAC** on the channel (or send
   `PATCH /api/v1/alert-channels/<id>` with
   `{"config":{"signing":"hmac"}}`; nothing else in the channel changes).
   Every attempt from then on, retries of alerts already queued included,
   is signed and no longer carries the secret.
3. Press **test** on the channel and check that the receiver accepted it.
4. Replace the secret. Until now the channel sent it in the clear, in a
   header, with every delivery, so it may sit in the receiver's or a
   proxy's logs. In this order, so that no alert is refused:
   1. Give the receiver a new secret and have it accept a signature made
      with either the old or the new one.
   2. Edit the channel on the Channels page and type the new secret.
      Every attempt from then on is signed with it, retries included.
   3. Press **test** again and check that the receiver accepted it.
5. Remove from the receiver the legacy check and the old secret.

An alert the receiver refuses during the switch is not lost: the delivery
fails and is retried on the schedule above. Switching back needs the
secret again, because legacy signing sends it on the wire: send the
channel's config with the secret typed in,
`{"config":{"url":"<the url>","secret":"<the secret>","signing":"legacy"}}`.
`{"config":{"signing":"legacy"}}` alone answers `400 secret_required`.

## Editing channel secrets: blank means keep, not clear

`GET /api/v1/alert-channels` never returns real secret values — any config
key whose name matches `pass|secret|token|key` (case-insensitive) comes
back masked as `•••` (`SECRET_MASK` in `apps/api/src/routes/alerts.ts`).
With a master key, those fields and the channel's `url` are stored
encrypted. The `url` is returned whole only to a role with
`channels:write` (operator, admin). A viewer or analyst gets its scheme,
host and port followed by `/…` (`https://hooks.example.com/…`): for an
incoming webhook the path is the credential, and whoever holds it can post
to the receiver. Two channels on one host then differ, for those roles, by
label only.
Because of that, `PATCH /api/v1/alert-channels/:id` treats a secret field
in the submitted config as **unchanged** if it is omitted, empty, or still
the mask string — only a genuinely new, non-empty value overwrites what's
stored. This is deliberate: an edit form that shows the mask (or a UI that
only sends the fields the user touched) must not be able to overwrite a
real secret with an empty string just because the user didn't retype it.

**A kept secret stays with its destination.** An edit that keeps a stored
secret (omitted, empty or the mask) may not change where the channel
sends:

| Kind | What counts as the destination |
|---|---|
| `webhook`, `elasticsearch`, `loki` | The `url`'s scheme, host, port and path. A different spelling of the same URL (upper-case host, default port written out) and a changed query string are not a change |
| `email` | `smtp_host` and `smtp_port` |
| `syslog` | Holds no secret: host and port change freely |

Nor may it switch a webhook's `signing` from `hmac` to `legacy`, which
sends the secret itself in a header. In both cases the API answers
`400 {"error":"secret_required", …}` and changes nothing; send the secret
again in the same request and it is accepted. Without this rule, anyone
with `channels:write` could point a channel at a server of their own, press
**test**, and read a secret the API never shows. In the console the edit
form says so under the secret field. Changing the label, the filter, the
throttle mode or `enabled`, or switching to HMAC, never needs the secret.
The audit row of an edit (`channel.update`) lists the config fields that
changed, by name only, and `destinationChanged`.

The other consequence: there is no way to set a secret field to *empty* through
this endpoint — "blank" always means "leave it alone." If you genuinely
need to clear a stored secret, delete the channel and recreate it.
Changing a channel's `kind` isn't supported either, for the same
config-shape reason: a different kind is a different config schema, so
that's a delete-and-recreate too, not an edit.
