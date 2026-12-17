# Architecture

f0_deception is a self-hosted deception platform. It plants artifacts that
nobody legitimate has a reason to touch — a pixel in a document, a hostname in
a config file, a credential in a backup script, an SSH service on a host that
runs nothing — and turns any contact with one into an incident.

Two halves feed one pipeline:

- **Agentless canarytokens** reach back over the public internet. The artifact
  itself is the sensor; a public **gateway** catches the reach-back.
- **Endpoint agents** run emulated honeypots (SSH with a shell, SMB with a
  read-only share, RDP up to the NLA logon, fake HTTP login) and local
  detectors (planted credentials, file-access watches, and a reader of a
  domain controller's Security log that watches decoy accounts in Active
  Directory) on hosts you control.
  A honeypot holds a real client for as long as it can and reports each
  step, but builds every answer in memory: it runs no process, opens no
  outbound connection and executes nothing a client sends (`AGENTS.md`, invariant
  13).

Both converge on the same incident record and the same alert fan-out, so
triage does not care which half fired.

This document covers the trigger flow, the component boundaries, the agent
lifecycle, and — most importantly — the invariants, each with the reason it
exists. The rules are cheap to state and expensive to rediscover.

## Trigger flow

```mermaid
flowchart TD
    A[Attacker touches an artifact<br/>pixel · DNS name · document · link] --> B
    CL[Attacker uses a cloud decoy's key<br/>the operator's CloudTrail + EventBridge<br/>or Azure Monitor alert posts the event<br/>with the token's ingest secret] --> B

    subgraph GW["apps/gateway — public, parses hostile input by design"]
        B[HTTP · authoritative DNS · SMTP catch-all]
        B --> C[lowercase hostname<br/>extract every candidate token id<br/>any label depth, or first path segment<br/>bounded JSON for cloud and MCP decoys]
        C --> Q[bounded in-memory forward queue<br/>retries until the API answers]
    end

    S[agent sensor] --> SP[on-disk spool<br/>a captured value's name and length only,<br/>the value held in memory<br/>retries until the API answers]

    Q -->|candidate event + eventId| D
    SP -->|agent event + eventId| D

    subgraph API["apps/api — the trigger authority"]
        D{made with<br/>an agent key?}
        D -->|yes| B2{token bound<br/>to this agent?}
        B2 -->|no| R[422 token_not_assigned<br/>audited · agent_report_refused]
        B2 -->|yes| T1{token active?}
        T1 -->|no| E[404 — benign, not an error]
        T1 -->|yes| G[trust the sensor's own severity<br/>bypass type rules]
        D -->|no| T2{token exists<br/>and active?}
        T2 -->|no| E
        T2 -->|yes| H[run the token's own matchTrigger<br/>a cloud token's presented secret is first<br/>compared in the cloud store, for the gateway only]
        H -->|no match| E
        H -->|match| I[severity from the match]
        G --> V[captured credentials move to the vault<br/>event keeps their names and lengths<br/>a presented cloud secret is dropped]
        I --> V
        V --> J[(one transaction: suppression match,<br/>throttle decision and alert enqueued unless suppressed,<br/>group join in a savepoint, incident and vault rows<br/>SQLite WAL)]
    end

    J --> K[alert outbox in SQLite<br/>delivery worker retries until sent or expired<br/>throttled hits reported as digests]
    J -.->|join failed: ungrouped| RP[worker tick: group repair pass]
    K --> L[email · webhook · syslog · elasticsearch · loki]
```

### The gateway forwards candidates, not verdicts

The gateway is a catch-all. It answers for the entire token domain — every
hostname beneath it, every path, every recipient address — because a token
artifact can be shaped like anything and an attacker will not send a
well-formed request out of courtesy.

Normalising that input is all the gateway does:

- **HTTP** — lowercase the `Host` header, strip the base domain, split what
  remains into labels, and treat every label that has the shape of a token id
  as a candidate. For apex-hosted artifacts (documents embed
  `https://tokens.example.com/<id>/pixel.gif`) the first path segment is a
  candidate too, on the same condition.
- **DNS** — same label extraction on the lowercased query name. The gateway is
  authoritative for the token domain and answers a fixed A record; anything
  outside its domains is `REFUSED`, because it is not a resolver.
- **SMTP** — the local part of each accepted `RCPT TO` on a mail domain.
- **Cloud** — on `/<id>/aws` and `/<id>/azure/<secret>`, where a cloud
  decoy's provider posts an event, the gateway also reads the request body,
  the one place it does, and takes a fixed list of fields from it. The
  secret the provider presents goes in `detail.cloud_secret`; the gateway
  holds no secret and cannot check it.

Nothing in that list is a decision about whether an event *is* a trigger. The
gateway holds no database. It does not know which ids exist, which are active,
or what type any of them is. It applies one coarse shape filter — does this
event look like a trigger for *any* registered token type — and forwards
everything that survives. That filter cannot do attribution, because
attribution requires knowing the token's type, and only the API knows that.

### The API is the trigger authority

`POST /api/v1/incidents` looks the id up, requires the token to be **active**,
and then runs the `matchTrigger` belonging to *that token's own type*. The
severity written to the incident comes from that match. The `severity` the
gateway sent along is not used for gateway-sourced events — it is a hint from
a component that does not know the answer.

The practical consequence: a request for `/<id>/pixel.gif` fires only if that
id is a web-bug-shaped token. The same id under a `custom_image` token does not
fire on `pixel.gif`, and vice versa. One id, one type, one set of rules, and
the rules live next to the code that generated the artifact.

`POST /api/v1/incidents/batch` takes up to 100 of the gateway's events at once
(1 MiB, the gateway's key alone) and gives each exactly what the single route
would give it alone, in the order sent: the same function judges and records
it (`ingestEvent`, `apps/api/src/ingest.ts`). The batch is one transaction, so one
commit and one sync for all its events (`synchronous` stays `FULL`); each event
runs in a savepoint of its own, so one whose ingest throws is rolled back
alone, with everything it wrote, and answered `rejected`, `internal`. An
earlier event of the batch counts for a later one as a committed one would (a
repeated `eventId` is a `duplicate`). An error that ends the transaction itself
fails the whole batch with nothing of it recorded. Each event answers
`recorded`, `duplicate`, or `rejected` with the single route's reason
(`invalid`, `too_large`, `unknown_token`, `no_match`); the worker is nudged
once per batch, after the commit.

The gateway's forward queue (`apps/gateway/src/forward-queue.ts`) holds its
waiting events in one FIFO per token and serves the tokens round-robin, so a
flood on one token holds another token's event back by one round at most.
One event that can go goes to the single route (the lowest latency); when
more can, up to 100 go in one batch, taken round-robin and measured as they
are taken so the body stays under 1 MiB (an event too large for any batch
goes alone, in its token's turn). Up to 8 posts are in flight, at most 4 of
them batches (`DEFAULT_MAX_BATCHES_IN_FLIGHT`): the API ingests a batch at a
time on its one thread, so more in flight only lengthen the line a console
read waits in (2 in flight gave reads under a flood ~250 ms less, and cost a
third of the ingest headroom). With 4 batches in flight nothing more is taken
until one ends, unless exactly one event is ready, which then goes alone;
events waiting out their own backoff are not ready and do not count. Per
result: `recorded` and `duplicate` are done, `rejected` with a code is done
whatever the code (as a 4xx on the single route), except `internal`; a
result it cannot read (a `rejected` with no code among them) is retried,
and a `rejected` one is logged as retried. A final `rejected` other than `unknown_token` and
`no_match` (`invalid`, `too_large`, a code the gateway does not know: the
gateway and the API disagree about an event) is logged by the gateway at
most once a minute per code, with the token and event ids, as a refused
single post is; the API logs the batch's count of them. An event the API
failed (an `internal` result, a 500 on the single route, a faulted batch)
leaves its token's FIFO to wait out its own backoff (1 s doubling to 30 s,
or the Retry-After), then goes back to the head of that FIFO: it never
holds its token, whose later events (a `critical` among them) keep their
turns, and several failing events on one token back off side by side, not
one after another. Order within a token is not kept after a failure, and
need not be: the API dedupes on the event id, and an incident's time is
its event's own. A failing event is dropped and counted at the 1-hour
maximum age like any other. A batch answered 500, 400, or 2xx with an
answer that is not one result per event (no telling which result is whose)
is faulted: each of its events backs off on its own, and the failure counts
against each: an event in two such batches goes on the single route from
then on, alone in its token's turn, so one bad event cannot keep failing
batches. A batch refused with another 4xx (413) is sent one by one, also in
its tokens' turns. Only a failure that is not the events' doing puts the
whole batch back and pauses the whole queue, as for a single post: no
answer (a network error, the 10-second timeout), any 1xx or 3xx, any 5xx
but 500 (502, 503, 504 from a proxy or an API restarting among them), 401,
408, 429, and a 403 other than `gateway_only`. An API without the batch
route (404, an older API: the gateway can be upgraded first) or one that
refuses it as not the gateway's (403 `gateway_only`) gets single posts for
10 minutes, then batches are tried again; without `F0_INTERNAL_SECRET`
(open mode) the gateway posts singly from the start. The queue's age line,
which gives the oldest entry's age, keeps of a finished entry only its
enqueue time, never its payload, so its memory stays within the queue's
byte cap however long an entry is stuck at its head.
Retrying is safe because the API dedupes on `(tokenId, eventId)`.

### A 404 is a normal outcome

There are two 404 paths above and **neither is an error**:

- **No active token for that id** — the candidate was never a token, or was one
  and has been paused, revoked, or deleted.
- **Event does not match this token's triggers** — a live id was touched in a
  way its type does not consider a hit.

A public catch-all on the internet receives a constant stream of traffic that
has nothing to do with any token: port scanners, certificate-transparency
crawlers, resolver probes, opportunistic bots walking `/wp-login.php`, links
that outlived the token behind them. Every one of those produces a candidate,
and every candidate that is not a live trigger produces a 404. That is the
system working — the noise floor is being rejected exactly where it should be.

The gateway therefore treats `404` as success and logs nothing. Any *other*
non-2xx response is a genuine fault — a misconfigured shared secret, an API
that is down — and is logged, at most once a minute per status so a flood
cannot become a log flood. What happens next follows the answer: `400`, `413`
and `422` are final (retrying cannot help); `401`, `403`, `408`, `429`, any
`5xx` and a network error keep the event queued and retry it (see
[Three retry points](#three-retry-points)). If 404s were alarms, the alert stream
would be a feed of internet background radiation, and the real alerts would be
buried in it. **A high 404 count on the gateway is not a symptom.** If you are
debugging a token that will not fire, the useful signal is a `401`/`403`, or
the absence of any forwarded request at all.

### The agent branch

An event posted with an agent's own key is an agent-reported detection and
bypasses the type rules, keeping the severity the sensor assigned, up to
`high`: a reported `critical` is recorded as `high`, because only the API
raises an incident to `critical` and a key taken from one host must not
give an event it made up the top level. This is not
a shortcut: an SSH honeypot capturing a credential attempt or an SMB sensor
capturing an NTLM exchange has no artifact URL for a token type's rules to
match against. The sensor observed the interaction directly and is the only
component that can grade it.

The branch is chosen by *who sent the event*, never by what it contains. The
same event from the gateway or a console key, `detail.sensor` and all, is
judged by the token's rules like any other: otherwise anyone able to post an
event could pick its severity and skip the rules.

Agent detections still report against a **managed token id**, so a honeypot hit
lands on the same revocable, alertable, filterable entity as a canarytoken hit.
And an agent may report only a token it was **given** — one a sensor of its
own references, a deployment queued for it or a breadcrumb it plants
carries, or an enabled `winlog` sensor of its own lists (`agent_tokens`). A
stolen agent key therefore cannot raise incidents on the rest of the estate's
tokens. The check runs before the token is looked up, and every token the
agent was not given answers the same `422 token_not_assigned`, so the answer
does not reveal which ids exist. A token the agent was given that has since
been hard-deleted no longer exists to check against, and is refused the
same way; a revoked or paused one answers `404`. The agent treats `422` as final and drops the
event from its spool, which keeps a refused report from blocking every report
behind it. Bindings are not removed while the agent exists, because a
trigger for a sensor removed a minute ago may still be in that agent's spool.
The one exception is an `ad_account` token: it is bound only while an
enabled `winlog` sensor of the agent lists it, and a save that stops
listing it unbinds it in the same transaction, as does a re-enrolment on
a system that is not Windows, which also disables the agent's `winlog`
sensors. A decoy account is watched
on purpose, by name; an agent that no longer watches it must not keep
reporting on it, and the cost, a report of it still in the spool being
refused, is the smaller one. For the same reason a token that a sensor
lists, enabled or not, is not hard-deleted (`409 directory_token_watched`):
its account would still be delivered and watched, and every report of it
refused with an alert that the host may be compromised.

### An Active Directory decoy is reported by its domain controller

An `ad_account` token is an account in the operator's own Active Directory,
made by a PowerShell script the token's files hold and the operator runs
(`packages/tokens-core/src/directory-tokens.ts`). The product never
connects to the domain and holds no credential of it; the script draws the
account's password itself, shows it to no one and hands it to no cmdlet
(PowerShell module logging records a cmdlet's parameter values): it is
appended to a secure string one character at a time. Nothing reaches the
gateway: a `winlog` sensor on a domain controller reads the controller's
Security log through `agent/internal/winevt` and reports the events that
name a listed account, on the account's token, by the agent branch above.

So its severity stops at `high`, a successful logon as the decoy
included. The event is the agent's word for what the log holds, and only
the API's two proofs make a `critical`. The subscription's query names
event ids only and the names are matched in the agent: a client chooses
the case and form of the name it sends, and nothing an event carries is
ever put in a query. A report's `eventId` is derived from the controller,
the record, the event id and its time, so an event read again after a
crash is the same event at ingest.

### Captured credentials leave the event at ingest

Two detail fields hold a credential an attacker typed: `password` (SSH) and
`hashcat` (the NTLM line of the SMB, SMB1 and RDP honeypots). Before anything
is written, ingest moves them into the vault (`incident_secrets`) and leaves
`captured: [{ name, length }]` in the event. Every consumer downstream — the
incident row, the alert payload, every channel, the search, the MCP tools —
therefore sees a redacted event and needs no rule of its own; a new consumer
cannot leak a credential by forgetting one. The split applies to every
sender's event, not only an agent's: the gateway never sends those fields, so
nothing changes for it, and one rule is easier to trust than two. The split
reads only an object `detail`, so a report whose `detail` is anything else
(an array, a string, `null`) is refused with `400` before anything is
stored.

The agent keeps the same two fields off its own disk. Its spool writes a
trigger with `captured: [{ name, length }]` in their place and holds the
values in memory under the event's id (`agent/internal/spool/held.go`),
putting them back into the event at each send and forgetting them once
the console has answered. A process that exits loses them, and the event
then goes with each entry marked `lost`. Ingest keeps such an entry from an
agent key only, as the agent's word: it reveals nothing and, holding no
value, proves nothing. The reason is the host, not the wire: a honeypot
host is the place an intruder is most likely to hold root, and a file
deleted once sent is not overwritten, so a value written there could be
read back long after the console sealed its own copy. The cost is
accepted: a value captured just before a restart cannot prove a
breadcrumb.

**Then, for an agent's event only, attribution.** With the captured values
still in memory and before the incident's transaction, ingest asks which
breadcrumb they came from (`apps/api/src/breadcrumbs/attribute.ts`): a
clear-text password by its HMAC (one indexed lookup), an NTLM response by
checking it against the passwords of at most 16 breadcrumbs with the user
name the client sent, and otherwise that user name on the incident's own
token. A password proof makes the incident `critical`, and its first use on
a token in an hour alerts whatever the throttle holds; a user name alone is
a `likely` link and leaves the severity. The link is stored with the
incident (`incidents.breadcrumb`) and goes into the alert payload; the
values themselves go on to the vault as before. A console key or the
gateway gets no attribution: otherwise anyone able to post an event could
test guesses against the breadcrumbs' passwords and read the answer in the
incident.

### A cloud decoy is proved by its own secret

An `aws_keys` or `azure_config` token is a real key in the operator's own
cloud, made by a Terraform module the API writes and the operator applies;
the cloud reports each use of the key to the gateway, presenting the
token's ingest secret (`packages/tokens-core/src/cloud-modules.ts`). The
API never contacts a cloud provider, and holds no credential of the
account or tenant.

At ingest, for a cloud token's event posted by the gateway's own principal,
the presented secret is compared with the token's inside
`apps/api/src/cloud/store.ts`, in constant time, and the token's
`matchTrigger` sees only the verdict: `matched` is a `key_used`,
`critical`; anything else is a `low` probe. For any other caller (a console
key, an agent) the secret is not checked, so knowing it cannot make a
`critical` through the console: the gateway is the way the cloud posts. A
`key_used` is an event presented with the token's ingest secret: the
provider's event, or a forgery by whoever holds that secret (the module's
state, the AWS Secrets Manager secret EventBridge keeps it in, the Azure
webhook address). A `key_used` takes the
caller's address and time from the cloud event (`apps/api/src/cloud/ingest.ts`),
a second delivery of a verified event records nothing, and the incident is
linked by the token alone to the `aws_profile` or `azure_profile`
breadcrumb that holds the key; a key is served as a decoy file or carried
by one breadcrumb, never both (`409 cloud_token_in_use`), so the link
names the only host the key was put on. The presented secret is dropped from every
event, whatever its token or sender, and stored nowhere. A `key_used`
from a source no `key_used` alerted from on the token in the last hour
alerts whatever the throttle holds, for at most 10 a token an hour; the
rest are throttled and digested like any other hit.

### After the match

The incident is written to SQLite (WAL) with the full event JSON as the
authoritative record. The source IP is extracted once at ingest and, if a
MaxMind-format database is configured, enriched with geo data — enrichment
failure never blocks ingest. The geo's country is also stored in a column of
its own (`incidents.country`), which the dashboard's figures count from an
index.

The dashboard's figures (`GET /api/v1/stats`) are the one answer the API
keeps: computed at most once every 5 s for every viewer
(`apps/api/src/stats-cache.ts`), and cleared once a `critical` incident has
committed, by either ingest route (after the commit, never inside the
transaction or a savepoint that could still roll back), and once an
acknowledge (one, in bulk, or a group's) that changed an incident has
committed. A suppression or another incident shows within the 5 s.
Computed, no figure reads the incident table's rows
(`apps/api/src/perf-guards.test.ts` checks the plans): the counts by
severity, by token and by source walk every incident's entry of a covering
index, so their cost still grows with the table (`docs/PERFORMANCE.md`,
Known limits); the unacknowledged and the last 30 days read a range of one;
the countries read the located incidents' partial index; and the map's
points read a rollup,
`incident_geo_points`: one count per point, kept by SQLite triggers on
`incidents` (insert, delete, an update of `geo`), so a token's deletion and
retention are counted (`apps/api/src/geo-points.ts`). A database from before
the rollup is counted once, at the first start, before the API listens, in
transactions of 50,000 incidents with its progress kept, logged at its start
and end (about 15 s per million incidents). Every start then computes the
figures once before it listens, so the first `GET /api/v1/stats` does not
read its indexes from disk in the middle of an attack (a few seconds of
start-up on a large database). `GET /api/v1/incidents` pages by a cursor
when asked (`paged=true` or `cursor`: `{ incidents, nextCursor }`, keyset on
`seen_at` and `id`), and answers the bare array otherwise. Its search (`q`,
a substring of each event's JSON, read row by row) reads at most 50,000
incidents a request (`SEARCH_SCAN_ROWS`, `apps/api/src/paging.ts`): a page
goes on from where its read stopped, so it may hold fewer matches than its
limit, or none, and still name a cursor; the bare array reads on a step at
a time, with the event loop free between steps, and stops once its client
has gone (checked between two steps). `GET /api/v1/incident-groups`
bounds its `q` the same way, by whole groups, in one step a request. One search thus holds the
API's one thread, and ingest, for one step at most.

Alerting is an outbox with retries. The incident, the throttle decision and
the alert (one delivery per enabled channel whose filter and throttle mode
accept it) are written in one transaction, so a crash cannot leave an incident
that never alerts; a worker in the API then delivers each alert, retrying with
backoff until it succeeds or expires. A channel that keeps failing is marked
`failing` and the other channels are told; it is never switched off.
`docs/ALERTING.md` has the schedule, the digest windows and the routing
rules. The
throttle is kept per `(token, source IP)` pair, with a ceiling per token, and
throttled hits are reported as digests rather than dropped. Without that
throttle, one attacker refreshing a cloned login page would generate one alert
per request, and the first genuinely interesting event would arrive on page
four of an inbox.

### Suppression and grouping in the ingest transaction

Two triage steps run inside that same transaction
(`apps/api/src/ingest.ts`), and neither may cost an incident or its
alert.

**The suppression match** comes first, once the severity is final (a
breadcrumb's password proof and a cloud `key_used` included), before the
throttle. `matchSuppression` (`apps/api/src/triage/suppressions.ts`) takes
the first live suppression, oldest first, whose network holds the source
address (an IPv4-mapped address read as IPv4), whose token tags (any of
them) and token types, when it names any, fit the token, and whose
half-open window holds the time the event was *received*, never the time
it claims. A `critical` incident, an event with no source address and one
whose source is not an address are never suppressed. A suppressed incident
skips the throttle entirely: no throttle row is read or written, no digest
counts it, and no channel is sent anything; it is stored with
`suppressed_by` and joins its group, unacknowledged, like any other. A
stored row that does not read back (a network wider than a /16 or /48, a
window over 90 days, times or a scope list that do not parse: only a hand
edit makes one) suppresses nothing. A lookup that throws means "not
suppressed": the incident alerts, and the failure is logged by its error
class at most once a minute.

**The group join** comes after the throttle, in a savepoint
(`tx.transaction`). `joinGroup` (`apps/api/src/triage/groups.ts`) finds the
newest group of the token and source key (the address when it parses as
one, else `agent:<agent id>`, else `-`) whose first hit was received at or before
this one, and joins it when this hit was received less than 24 hours after
that group's last; otherwise it opens a group. A join that throws is rolled
back to the savepoint alone, the incident is written with no group, and
the delivery worker's tick places it later (`groupUngrouped`, up to 500 a
tick, each in a savepoint of its own; one that keeps failing is skipped
and tried again on the next pass, so it never holds back the others, and
the skips are logged at most once a minute).

**An error that ends the whole transaction** (a full disk, an I/O error,
an interrupt, a trigger's `RAISE(ROLLBACK)`) is neither a failed lookup
nor a failed join: what followed would be written outside the
transaction, without its alert. In both places the handler checks whether
the connection is still in a transaction and, if not, fails the request
with nothing written; the sender retries with the same `eventId`.

Why this shape: grouping and suppression are conveniences for the people
reading the incidents, and detection must not depend on them. So a group is
a view over its incidents (its counts are kept with them on ingest,
acknowledgement and retention, and can be recomputed from them), a
suppression fails towards alerting, and `critical`, the two proofs of
invariant 16, pages whatever a suppression says. Every create, change and
end of a suppression raises a `suppression_changed` system alert
(`AGENTS.md`, invariant 18), and so does what could move a suppression's
or a channel's reach without touching it: a channel change that can
narrow what it receives raises `channel_changed`, and a token tag change
that moves a tag a live suppression or an enabled channel's filter names
raises `token_tags_changed`. All three go out past the hourly limit, to
the channels that took system alerts before the change. Revoking or
hard-deleting tokens stops their detection and is audited, not
announced; and the last channel that takes system alerts has nobody left
to tell when it is turned off (`docs/SECURITY-OVERVIEW.md`, Known
limits). The first start after the upgrade groups the incidents
already stored once, in one SQL pass inside the migration's transaction
(`backfillIncidentGroups`), by the same rule ingest uses.

Source labels (the known network an address falls in, and the agents whose
last heartbeat came from it) are not part of this: they are computed when
incidents are read (`apps/api/src/triage/networks.ts`) and never change a
severity, a route or an alert.

### Three retry points

An event can be held at three places on its way to a receiver, and each
retries until the next hop takes it. The sender mints an `eventId` once per
event (a `winlog` report derives its own from the event log record, so a
record read twice is one event) and ingest dedupes on `(token id, eventId)`, so a retried post never
makes a second incident; the incident's `seenAt` is the time the event
happened, not the time it finally arrived.

| Where | Holds | Retries | Lost on a crash of that process |
|---|---|---|---|
| Agent spool (`agent/internal/spool/`) | One file per trigger under the agent's state directory: at most 10 000 files, 20 MiB, 7 days; the captured values in memory, at most 10 000 events and 4 MiB | 1 s doubling to 60 s, jittered, honouring `Retry-After` (an agent waiting for approval is answered `403` and keeps retrying) | Nothing on disk, but the captured values: their events are sent with those entries marked `lost`. Triggers held in the 256-slot memory fallback (when the spool cannot be written) are lost. Beyond the bounds new triggers are dropped and counted per token, and reported as one `spool_overflow` incident per token once the spool drains |
| Gateway forward queue (`apps/gateway/src/forward-queue.ts`) | Memory only: `F0_GATEWAY_QUEUE_MAX` entries (10 000), 16 MiB, 200 per token, 1 hour per entry. Half of both ordinary limits is reserved for previously accepted tokens. F0_GATEWAY_BURST_MAX optionally adds a shared pool for those tokens once they reach 200 each (default off, up to 100 000 extra entries and 64 MiB of serialized events) | 1 s doubling to 30 s, honouring `Retry-After`; batches of up to 100 events (1 MiB) when several wait, single posts for 10 min after a 404 (an older API) or a 403 `gateway_only`; an event the API fails by itself waits on its own backoff, not the queue | Everything queued. On SIGTERM it spends up to 5 s flushing first. Overflow drops the new event and counts it; the count reaches the console in the gateway's 30 s status report and raises `gateway_dropped` |
| Alert outbox (`apps/api/src/alerts/`) | `alerts` and `alert_deliveries` rows in SQLite, written in the ingest transaction | 5 s, 30 s, 2 min, 10 min, 30 min, then hourly, ±20 %, until `F0_ALERT_MAX_AGE_HOURS` (24) | Nothing. A send interrupted by the crash is sent again on restart, so a receiver can see the same `alertId` twice |

The gateway is the one hop that can lose events, by design: it keeps no disk
state. It runs on the same host as the API, so an API outage it has to ride
out is a restart, not days.

## Components

```mermaid
flowchart LR
    subgraph public["Public internet-facing"]
        GW["apps/gateway<br/>:80 HTTP · :53 DNS · :2525 SMTP (opt-in :25)"]
    end
    subgraph internal["Internal"]
        API["apps/api<br/>Fastify + Drizzle"]
        DB[("SQLite WAL<br/>tokens · incidents · agents")]
        WEB["apps/web<br/>React 19 + Vite console"]
        MCP["apps/mcp<br/>stdio + streamable HTTP"]
    end
    subgraph fleet["Managed endpoints"]
        AG["agent/ (Go)<br/>sensors + honeypot services"]
    end

    GW -->|candidate events| API
    WEB -->|console API| API
    MCP -->|management + triage| API
    AG -->|enroll · heartbeat · incidents| API
    API --> DB
    API -->|sensor config via heartbeat| AG
```

### The gateway is the only thing that should face the internet

It publishes three listeners in production: `:80` for artifact delivery and
HTTP reach-backs, `:53/udp` as the authoritative nameserver for the delegated
token zone, and SMTP for email tokens. (Local runs default to unprivileged
`8080`/`5353` via `F0_HTTP_PORT`/`F0_DNS_PORT`, where production uses the
privileged `80`/`53`. SMTP is different: `F0_SMTP_PORT` defaults to the
unprivileged `2525` in every deployment, including production, so the
installer doesn't collide with a mail server the host may already run.
Email tokens that must trigger from arbitrary internet senders need to opt
into the real `:25` instead, since no sender will retry on an alternate
port — see `docs/INSTALL.md`'s "Mail-server coexistence" section.)

The gateway is the only component whose input is attacker-controlled, so it is
the only one built under those rules: no shelling out, no mapping of request
paths onto the filesystem, size caps on every input. Keeping that surface to
exactly one process is the point — every other component gets to assume its
input came from something that already authenticated.

In `apps/gateway/src` the Semgrep rules `gateway-no-dangerous-import`, `gateway-no-eval` and `gateway-no-process-escape` (`.semgrep.yml`, `scripts/ci/semgrep-test.sh`) forbid importing or requiring `child_process`, `fs` (and any sub-path), `worker_threads`, `vm`, `cluster`, `sqlite`, `inspector` and `repl` (including through `createRequire(...)("fs")`), `eval`/`Function`, string timers, and `process.binding`/`dlopen`/`mainModule`/`_linkedBinding`; CI runs their fixtures through `semgrep --test` and a canary proves that a violation in the real directory fails the scan. They are a syntactic guard, not a sandbox: a computed or obfuscated module name, third-party packages the gateway depends on, and code in the workspace packages it imports (`packages/shared`, `packages/tokens-core`) are not covered and remain a reviewer's obligation.
Size caps are not a lint: the gateway cuts every field of an event to `EVENT_CAPS` before forwarding (tested in `apps/gateway/src/event-caps.test.ts` and the HTTP test that checks a hostile request against the schema), and the API's `reportedEventSchema` refuses an event whose source IP, HTTP path, host, user agent, referer, accept-language or headers (value length and count), DNS query name, or SMTP from, to or subject is over its cap, or whose `detail` is not an object; every other field passes through, bounded only by the 128 KiB body limit of `POST /api/v1/incidents`, which `POST /api/v1/incidents/batch` applies to each of its events.
The gateway reads a request body in one place, `apps/gateway/src/cloud-body.ts`,
for cloud events and simulated MCP requests. Both share a limit of 256 KiB per request (EventBridge's largest event,
so a thief cannot strip their event's facts by padding it), 10 seconds to
arrive, 64 bodies at once (at most 16 MiB held) and 4 from one source (an
IPv6 sender by its /48, where a `key_used`'s alert counts one by its /64),
parsed only once whole, a fixed list of fields taken from it and each cut to
its cap; any path whose second segment is `aws`
or `azure` is forwarded cut to those two segments, so the secret in an Azure
path never reaches `http.path`.
`apps/gateway/src/artifacts.ts` imports no filesystem or path module at all,
and nothing in the gateway spawns a process.

The developer decoys use reserved gateway routes. `/<id>/mcp` answers
a stateless JSON subset with one fixed tool. Only an event stage leaves
the simulator. `/<id>/bearer` accepts no real credentials and always
returns 401. Only a synthetic marker in the expected format is hashed
for comparison at ingest. The marker is inert fixture data in the
downloadable file. Neither endpoint forwards headers, input bodies or
query strings. Only gateway reports can produce these HTTP incidents.
Management MCP and the decoy endpoint have no connection.

The gateway also holds almost nothing worth stealing. No database, no disk
state, no console credentials — only a bounded in-memory queue of events
waiting to be forwarded. It carries one shared secret (`F0_INTERNAL_SECRET`) whose scope is
*only* incident forwarding and internal artifact lookups; that credential is
deliberately rejected on console routes, so gateway compromise does not become
console compromise.

### Everything else is internal

The **API** is the source of truth for tokens, incidents, agents, alert
channels, and keys, over Fastify + Drizzle + SQLite in WAL mode. Single-file
storage is a deliberate deployment choice: the whole system is meant to be a
`docker compose up` and a volume, not a database tier.

The **console** is private by default — bound to loopback and reached over an
SSH tunnel — with publishing it on `:443` behind ACME as an explicit opt-in.
The gateway keeps public `:80` in every configuration, because token reach-backs
must arrive unproxied for the source IP to mean anything.

The **MCP server** is the same management and triage surface exposed to an LLM
over stdio or streamable HTTP. It calls the API like any other client and gets
no privileges the console does not have: over stdio it acts with the access key
in `F0_API_TOKEN`, over HTTP with the bearer key each request carries, which it
checks against the API first. None of its 15 tools reveals a captured
credential or reduces detection: none deletes, revokes or pauses a token or
creates, changes or ends a suppression, and `tag_tokens`, its one change to
tokens, refuses to add a tag a scheduled or active suppression names or
to remove one an alert channel's filter names (spec section 4: a model steered by the incident text it reads must
not be able to quiet the product). `revoke_token` was removed for that
reason. Each tool parses the API's answer with a shared schema, so a field
the schema does not list never reaches the model; an incident's event, which
is evidence and free-form, is given whole as the API sent it. Its token-type enum comes from the same zod
definition the API validates against (`tokenTypeSchema` in `packages/shared`).
It did not until recently: `apps/mcp` declared no workspace dependency and
hand-wrote its tool shapes, and that copy had silently lost `pdf_doc` and
`cloned_website`, so neither could be created through MCP while every document
promised all 16. A test in `packages/tokens-core` now asserts the shared enum
matches the registry exactly, so a type added to one and not the other fails the
build rather than going missing from an interface.

### Endpoints dial out; nothing dials in

Agents enroll, heartbeat, and report to the API. The API never opens a
connection to an endpoint, which is what makes the fleet workable across NAT,
laptops, and segmented networks without inbound firewall rules.

Sensor configuration therefore travels *down* the heartbeat, from the
`agent_sensors` table — not from environment variables or a config file on the
host. The console is the source of truth for what a host is running: an
operator changes a honeypot's port in the UI and the change lands on the next
beat, with no per-host redeploy. It also keeps the map of your detection layout
in the console rather than in a file sitting on the box an intruder is standing
on. Decoy files for a share or a shell ride the configuration: a token's file
goes down by reference and the agent says which bytes it already holds.

An **agent group** is not a second source: a group's profile is written
into each member's `agent_sensors` rows (`apps/api/src/groups/profile.ts`,
the rows marked with the group and the profile sensor they come from), so
the heartbeat, the token bindings, the 64-sensor cap and every save's
checks read one table, as before groups existed. A group save checks the
rows every member would have and writes all of them or none
(`409 member_refused`). A profile holds network honeypots and `file_watch`
only: what the console makes an agent *write* (planted files, breadcrumbs,
deployments) and a `winlog` sensor's accounts stay per agent, behind their
own checks. Each agent's rows carry a version, `agents.sensors_version`,
raised by every change to them (an own save, a group save, a member add or
removal, a re-enrollment that disables `winlog`); a save names the version
it was edited from and is refused `409 sensors_changed` when another change
came first, so two consoles, or a console and a group, cannot overwrite
each other unseen. Because one group save reaches every member, a save or a
member removal that stops a running sensor on any member is announced as a
`group_sensors_reduced` system alert, past the hourly limit
(`apps/api/src/groups/sensor-changes.ts`), as a channel change that can
narrow its reach is. What a
honeypot must present the same way across restarts (host keys, the RDP
certificate, seeds) is the exception: it is made on the host and kept in the
agent's state directory, never sent to the console. One-shot token deployments ride the same channel — pending work goes out on
the next heartbeat, and results come back on a *later* one, never the same one.

### Who a request is, and what it may do

Every request resolves to at most one **principal** in one function,
`resolvePrincipal` (`apps/api/src/principal.ts`): an access key, a console
session, the environment admin token, the gateway's internal secret, an
agent's key, or an enrollment token. A bearer header, when present, is the
only thing read, so a bad bearer is never rescued by a cookie. Console
principals carry a role, a fixed bundle of permissions
(`packages/shared/src/security.ts`); the other three carry none and are
admitted only where a route names their scope.

Each route declares what it needs next to its handler, in its Fastify
`config`: a `permission`, a scope (`open`, `internal`, `agent`,
`enrollment`), or both. One hook (`apps/api/src/route-access.ts`) compares.
A route that declares nothing answers `500 route_unclassified` to every
caller, and a test walks the route table and fails on any such route. The
declaration sits on the route because a separate list of paths drifts from
the routes it describes, and the failure of drift is a route nobody guards;
here the failure of a forgotten declaration is a route nobody can use.

Because identity is resolved in one function and compared in one place,
a new kind of credential is one more branch in `resolvePrincipal`, and every
route's declaration applies to it unchanged.

What a route takes and answers is written in one other place, the route
registry (`apps/api/src/openapi/registry.ts`): each route's params, query
and body schemas (the shared schemas its handler parses, where it parses
one), and a schema for each answer. From the registry and the server's own declarations
(`collectRoutes`) the API builds an OpenAPI 3.1 document
(`apps/api/src/openapi/build.ts`), served at `GET /api/v1/openapi.json`
and committed as `docs/openapi.json`. Unlike the access declaration this
list is kept apart from the handlers: one file is one place to review, and
a parity test (every served route has an entry, every entry a route) plus
a freshness test (the committed file equals a fresh build) catch the
drift a separate list invites. Under vitest an `onSend` hook
(`answer-check.ts`) checks every 2xx JSON answer against its schema and
turns a mismatch into `500 answer_undocumented`, so the whole API suite
proves the document; production never registers it. Answers are
documented open, because the API adds answer fields across releases and
a client must tolerate them.

### Console sessions

With OIDC configured, the browser can start sign-in at
`GET /api/v1/auth/oidc/login`. The callback verifies the grant, maps the
role and opens a user session. See decisions 73 to 77 and [Single
sign-on](docs/SSO.md). User sessions confirm at
`GET /api/v1/auth/oidc/step-up` and cannot confirm with a key.

For key sign-in, the console exchanges a key for a session and never keeps the
key (`apps/api/src/sessions.ts`). The cookie is HttpOnly, so script in the
page cannot read it, and `SameSite=Strict`; a cookie-authenticated write
must also show it came from the console's own origin (`Sec-Fetch-Site:
same-origin`, or a matching `Origin`), or it is refused `403 cross_site`.
Only the SHA-256 of the session id is stored. The session reads its key's
role and expiry on every request, and revoking a key ends its sessions, so
both take effect at once.
Sessions last 12 hours with no idle timeout: the console polls, so an idle
timer would never fire.

Because nothing ends an unattended session sooner, a route that shows a
secret declares `stepUp: true` (the incident reveal, the breadcrumb reveal,
a cloud decoy's two downloads, and minting an access key, since a new key
is a bearer that reveals without being asked; and opening an agent's
re-enrollment window and approving an agent, since the agent's key then
receives its breadcrumbs' files). The hook lets a key session
through only within 5 minutes of confirming its key, at sign-in or with
`POST /api/v1/auth/step-up`, which takes the very key the session was
opened with; otherwise it answers `401 step_up_required` and the console
asks for the key and tries once more. A bearer key is never asked: it is
the key. A step-up does not lengthen the session.

### The audit log

`apps/api/src/audit.ts` writes one row for every request a console
principal makes to a route that declares an `audit` action (every route
needing a permission other than `read`), one for every `403`, and explicit
rows for what is not such a request: sign-in and its failures, a refused
agent report or enrollment, start-up events. A row is built from the
route's declaration and the response, plus non-secret detail a handler
chooses to add; the request body is never copied, so a row cannot hold a
secret by accident. A failure to write a row in that hook is logged and
never changes the response: an audit failure must not turn a refusal into an
admission. Refusals a caller can repeat at will are bounded in memory, so a
flood of them cannot flood the table.

### Secrets at rest

`apps/api/src/sealing.ts` is envelope encryption: the master key from the
environment wraps random data keys stored in `data_keys`, and values are
sealed under a data key with AES-256-GCM, bound by additional data to their
table, column and row. `apps/api/src/sealed-columns.ts` lists the columns
(`SEALED_COLUMNS`) and seals what is still plaintext at start. The key never
enters the database, so a copy of the database alone opens nothing. A
missing or wrong key stops the API at start, before anything is written: a
secret sealed under a key the server then loses is lost silently, and that
must not happen in the middle of a request. After a pass that sealed
anything, the API compacts the database file, so the plaintext it replaced
does not linger in free pages.

### The credential vault and retention

`apps/api/src/vault.ts` holds what ingest split off: one row per captured
value in `incident_secrets`, sealed when there is a master key. The value
comes back only through `POST /api/v1/incidents/:id/reveal`, which needs its
own permission and is audited. Incidents stored before the vault existed are
rewritten in the background, a batch per worker tick, and redacted on every
read until then.

`apps/api/src/retention.ts` runs at most once an hour from the same tick and
deletes in batches of 1 000, so the write lock is never held long: captured
values after 30 days, audit rows after 365, incidents never (each
configurable; `0` keeps), and expired sessions.

### Background jobs

The delivery worker ticks every 200 ms while it delivers and every 2 s when
idle; each tick runs only the background jobs that are due
(`apps/api/src/scheduler.ts`, no timer of its own). The vault backfill runs
every tick until it is done, then never again in that process; so does the
decoy hash warm-up, which measures the tokens agents' sensors name as
decoy files after a start, at most 50 a tick and stopping once about
4 MiB of file has been read, decoded and hashed in that tick (at least
one token; `DecoyHashWarmUp`, `apps/api/src/decoy-files.ts`), so the
first listing and heartbeats find their hashes kept and read no file's
content (one it has not reached yet is measured on demand, as before; if
the tokens cannot be listed, that is logged once and every token is
measured on demand); retention
hourly; the token review-due check every 10 minutes; the agent check, the
gateway check and the channel health check every 15 s; the incident group
repair every 5 s and at the next tick after a join fails at ingest. The
country backfill (incidents stored before `incidents.country`, 500 a pass)
is the one job on a timer of its own (`CountryBackfillRunner`,
`apps/api/src/incident-country.ts`), so an idle worker does not slow it: it
starts with the worker once the API listens, never at start-up, runs a pass
250 ms after the last one ended until it is done, then never again in that
process, and is stopped when the server closes. A failing pass waits twice
as long each time in a row (up to 30 s, back to 250 ms after one that
returns) and is logged at most once a minute, with the count held back. The
throttle sweep runs when the earliest throttle window closes: that time is
kept in memory (read from two indexes at a start and after a sweep, lowered
by every throttle decision), so a tick before it reads nothing. Each
threshold is unchanged (an agent is silent after five minutes, the gateway
after 120 s); a system alert goes out at most one cadence later than on the
first tick after its threshold. A tick with nothing due opens no
transaction: it reads the outbox's due deliveries and nothing else.

### The agent monitor

A deception sensor that has been quietly stopped is worse than none: the
host looks covered. `apps/api/src/alerts/agent-monitor.ts` raises system
alerts through the same outbox as every other alert: `agent_silent` when an
agent with an enabled sensor has not been heard from for five minutes
(counted from the API's start when that is later, so a restart is no false
alarm), `agent_recovered` when it is heard again, `sensor_failed` when a
heartbeat reports a sensor failing or panicking, and `agent_report_refused`
and `agent_enroll_refused` when the binding or the enrollment rule refuses
someone. Each code and subject alerts at most once an hour.
`agent_pending_approval` says an agent waits for approval, each hour while
it waits, at most 10 an hour across all hosts: the host name is chosen by
whoever holds the enrollment token, and must not buy one alert per name
it invents. A pending agent is not watched for silence.

## Agent lifecycle

```mermaid
stateDiagram-v2
    [*] --> Enrolling
    Enrolling --> Active: enrollment token accepted<br/>agent key issued (token approves automatically)
    Enrolling --> Pending: token holds its agents for approval<br/>agent key issued
    Pending --> Pending: heartbeat — receives nothing,<br/>reports answered 403 agent_pending
    Pending --> Active: operator approves (step-up)
    Pending --> Dormant: operator rejects → agent deleted, HTTP 410
    Active --> Pending: re-enrolled with a token that holds its agents
    Active --> Active: heartbeat — reports version,<br/>receives sensor config + deployments
    Active --> Updating: signed manifest advertises a newer build
    Updating --> Active: Ed25519 verified, binary replaced, service restarted
    Active --> Dormant: console retires the agent → HTTP 410
    Dormant --> [*]: operator uninstalls on the host

    note right of Dormant
        Retirement stops sensors and goes dormant.
        It is deliberately NOT a remote uninstall.
    end note
```

**Enrolling.** The agent presents a bootstrap enrollment token — either the
environment-configured one or a managed, hash-stored, optionally expiring token
minted in the console — and receives an agent id and a long-lived agent key.
An enrollment under a hostname that already has an agent record is refused
(`409 hostname_enrolled`) unless an operator opened that agent's one-hour
re-enrollment window (`POST /api/v1/agents/:id/reenroll`); inside it, one
enrollment replaces the key and closes the window. A revoked agent's hostname
is free again.

**Pending.** An enrollment token says whether the agents it enrolls wait for an
operator (`approval: required`, the default for a token made in the console) or
not (`auto`, what tokens made before approval existed were set to, and the
bootstrap token's default through `F0_ENROLL_APPROVAL`). A waiting agent holds
its key and its heartbeat keeps it known, but the answer carries no sensor,
deployment or removal, and its reports are refused `403 agent_pending` and kept
in its spool. A token is a bearer: anyone who copies it can enroll a host of
their choosing, and a re-enrollment hands the new key every breadcrumb the agent
holds. Approval puts a person between the token and what an agent receives, at
the cost of an unwatched host until someone acts, so it is per token, and
approving asks what a re-enrollment window asks: a step-up, and
`credentials:reveal` when breadcrumbs would be delivered. Rejecting deletes the
agent as retiring does.

Where that state lands is platform-specific, and both cases exist for a
reason. On **Windows** it is machine-wide (`%PROGRAMDATA%\f0-deception`):
enrollment is run by the interactive administrator while the service runs as
LocalSystem, whose profile is a different directory entirely, so a per-user path
left the service permanently "not enrolled" — agents enrolled before the service
existed are migrated from the old per-user path once. On **unix** it stays under
the invoking user's home, falling back to the passwd home and then `/root`. The
fallbacks are not cosmetic: systemd starts services with no `HOME`, which makes
`os.UserHomeDir()` fail outright and used to crash-loop the unit with
"load state: $HOME is not defined". The generated systemd unit therefore pins
`Environment=HOME=…` so the service resolves the same directory the operator
enrolled into. The deb and rpm's unit pins `HOME=/root`, the one-line installer's
directory when it runs as root, so a host moves between the two without
enrolling again.

**Active.** Each heartbeat reports the running version and each sensor's state
(`running` or `failed`, with its error, and its panic count), and receives the
poll interval, the sensor set (a breadcrumb arrives as one more
`planted_credential` sensor, and a group's sensors follow the agent's own), and any pending
deployments and removals. The agent restarts only the sensors that differ —
and the comparison includes each sensor's *config*, not just its kind and
enabled flag, because a port or path edit changes neither of those and would
otherwise leave the host running yesterday's configuration while the console
displayed today's. Sensors are matched by **id**, which the console keeps
across saves (a save names the rows it keeps; only a changed row's state is
cleared), so a change to one sensor leaves the others' sessions open and their
panic counts as they were. That is why ids are stable: the earlier API gave
every row a new id at each save, and an agent matching by id would then have
restarted everything anyway. Every stop happens before any start, under one
shared grace, so a port one sensor gives up in a change can be taken by another
in the same change. A sensor that crashed is retried with a back-off (the next
heartbeat, then after 2, 4, 8… of them, at most 5 minutes after it ended) even
when it is delivered unchanged; one that stopped itself after saying why, or
reports failed while it runs, is left alone. An agent of an earlier release
still restarts every sensor at any change.

Every file the answer makes the agent write goes through one writer,
`agent/internal/hostwrite`: created only where nothing is, recorded first in
`<state dir>/keys/host-writes.json`, and removed (a retired breadcrumb's
`removals`) only while it still matches its record. The heartbeat reports
the writer's state (`host_writes`) and the removals' outcomes
(`removal_results`). Create-only is the rule because the console is the
remote side: a console that could overwrite or delete any file the agent's
account can reach could replace a start-up file, and so run code on every
host it manages. The paths are checked twice against one deny
list, at the API when they are saved and at the agent after it resolves
links, because only the API can refuse a path before anything is queued
and only the agent can see where a path leads on the host. The rule is about files: the one other thing the agent writes outside
its state directory is a registry value on Windows,
`HKLM\Software\f0_hpot\agent\Enrolled`, which it sets of its own accord,
enrolled and running as the MSI's service, so that a later MSI upgrade
starts the service; no answer of the console decides it.

**Updating.** When `F0_UPDATE_MANIFEST_URL` is set, the agent fetches a release
manifest, verifies an Ed25519 signature against a public key compiled into the
binary, and only then swaps itself and restarts. It takes a manifest only when
its version is higher than the running one: a signature proves a release is
genuine, not that it is newer, and without the comparison anyone able to serve
an old signed manifest could roll the fleet back to a release with a known
flaw. A version either side cannot parse is refused, so a development build
never updates itself. An agent installed from a deb, rpm or MSI runs with `--package-managed`
and makes no update check at all (invariant 65); it is upgraded by its
package manager. Verification is over a
*canonical* serialisation of the manifest that the signer and the agent
reproduce byte-for-byte; both sides are locked by golden tests, and changing
the encoding on one side alone silently breaks every deployed agent's ability
to update.

**Dormant.** Retiring an agent from the console deletes its row, and its next
heartbeat gets a definitive `410 Gone`. The agent stops its sensors and idles.

The `410`/`401` distinction is deliberate. A `401` might be a transient fault or
an orphaned process superseded by a re-enrollment, so the agent keeps retrying.
A `410` is the console stating that this agent is decommissioned, which is the
only signal that justifies shutting honeypots down — a host still listening on
a honeypot port while every detection is rejected upstream looks defended and
is not.

Retirement stops there, on purpose. It is **not** a remote uninstall:

- A compromised console must not be able to wipe a fleet, and with it the
  evidence of what happened.
- An API restored from an older backup will not recognise agents enrolled after
  the snapshot. Under a remote-uninstall design, a routine restore would silently
  disarm healthy hosts.
- Dormancy is recoverable — re-enroll and the host is back. Deletion is not.

The dormant agent also stays resident rather than exiting, so the service
manager does not restart it into a crash loop that scrolls the one log line
explaining what happened off the screen. Removing it is a local action:
`--uninstall` on the host.

## Invariants

These are load-bearing. Each has cost a debugging session at least once.

**1. Token ids are lowercase-only, from `23456789abcdefghjkmnpqrstuvwxyz`.**
DNS is case-insensitive and the gateway lowercases every hostname and query
name before extracting candidates, so an id containing an uppercase character
could never match the id stored in the database — the token would be
undetectable rather than obviously broken. The alphabet also omits `0`, `1`,
`i`, `l`, and `o`, because token ids get read off screens, typed into config
files, and embedded in documents by hand.

**2. A token id may sit at any label depth under the base domain, or in the
first URL path segment.** Attackers and the software they touch mangle
hostnames: a resolver may prepend labels, a mail system may qualify a name, a
document viewer may fetch a subresource. Pinning the id to the leftmost label
would make a trigger's detectability depend on someone else's string handling.
So the gateway forwards *every* label that has the shape of a token id as a
candidate, plus the first path segment for apex-hosted artifacts (a document
embeds `https://tokens.example.com/<id>/pixel.gif`, not a per-token hostname).
The shape is the shared `tokenIdSchema` (the id alphabet, at most 64
characters), checked in `apps/gateway/src/candidates.ts` before anything is
forwarded or placed in an API path: `..`, `www-1` or an over-long label cannot
be a token, so it costs no request and cannot name another API route. Ids that
are not live tokens are dropped by the API — which is precisely why 404s are
expected in gateway logs rather than alarming.

**3. Token artifacts are DB-backed (`token_files`, base64), never filesystem
paths.** The gateway serves attacker-chosen paths, so any mapping from a
request path onto the filesystem is a traversal bug waiting to be written.
Storing artifacts as rows removes the category: there is no path to normalise,
no symlink to follow, no directory to escape. It also makes tokens portable —
a backup of the database is a complete backup of every artifact — and lets the
stateless gateway be redeployed or replicated freely. The Semgrep rule
`gateway-no-dangerous-import` flags imports of filesystem modules in the gateway
source, as a syntactic guard with the limits listed under
[Components](#components); the gateway upholds it: no module under
`apps/gateway/src/` touches the filesystem.

**4. Agent-reported incidents bypass type rules and carry their own severity —
and only an agent's own key makes an incident agent-reported.** An agent's
event is a detection only the sensor saw whole: a credential attempt against an SSH
honeypot, an NTLM exchange with an SMB sensor, a read of a planted credential
file. There is no artifact URL for a token type's `matchTrigger` to inspect,
and the sensor is the only component that saw enough to grade the event. It
still reports against a managed token id, so honeypot detections stay attached
to a revocable, alertable entity instead of becoming a second, parallel class
of incident. The path is taken for an agent principal alone, and only for a
token bound to that agent: if the event's content chose the path, any sender
could choose its own severity. That severity stands from `low` to `high`; a
reported `critical` is recorded as `high`, since only the API's own two
proofs raise an incident to `critical`: a breadcrumb's password, and a
cloud token's secret on the gateway's event.

**5. Sensor config is fleet-managed through `agent_sensors` and delivered by
heartbeat.** Endpoint-local configuration would have to be reapplied host by
host, would drift silently, and would place a description of your detection
layout on the machine an intruder is most likely to be reading. The console
owns the intent; the endpoint asks what to run. A corollary the API enforces:
every sensor must reference an active token id — a sensor without one detects
into a void, because ingest rejects an incident with an empty token id. Rows
saved without a token get a `honeypot` token provisioned automatically, and a
row naming a missing or inactive token fails the whole save.

**6. Agent retirement is dormancy, not remote uninstall.** A console that can
delete agents remotely is a console whose compromise wipes the fleet and
destroys the evidence of the intrusion, and an API restored from an older
backup would disarm every agent enrolled since the snapshot. Retirement stops
sensors and idles; removal is a local, deliberate act on the host.

**7. Adding a token type is one file in `packages/tokens-core/src/` plus
registration — and its `matchTrigger` must mirror the artifact paths served by
`apps/gateway/src/artifacts.ts`.** Each type is a single
`TokenTypeDefinition` — `configSchema`, `generate()`, `matchTrigger()` — so
generation and detection are written together and reviewed together. The
mirroring requirement is the sharp edge: the gateway serves the artifact and
the API decides whether touching it was a trigger, and if those two disagree
the token is *silently* undetectable. It serves its pixel, it 404s the
incident, and nothing anywhere reports a fault. Every new type needs
registry-side match tests plus a live end-to-end trigger before it can be
trusted. Registering a type also means updating it in three places: the shared
enum, the tokens-core definition and registry, and the console's type list. The
MCP server derives its enum from the shared one, and a tokens-core test asserts
that shared enum matches the registry.

Two more that are conventions rather than mechanisms, but break things just as
effectively: cross-app data shapes belong in `packages/shared` zod schemas —
the API, console and MCP server all validate against those definitions — and
configuration comes from `F0_*` environment variables with no secrets in code.

## Calls behind the security model

The security model rests on a set of deliberate choices. Each is listed with
the reason, so that it is changed on purpose or not at all.

1. **Identity is a named access key, not a user account.** There are no
   passwords to store, reset or guess, and every action is attributed to a
   key an administrator named and can revoke.
2. **Four fixed roles; `credentials:reveal` goes to `analyst` and `admin`,
   not `operator`.** Those who run the sensors need not see what the
   sensors capture.
3. **Existing keys became `admin`.** That is the power they had; anything
   less would lock deployments out at upgrade.
4. **Open mode needs `F0_OPEN_MODE=1`.** Serving the console to anyone must
   be a choice, not the default of a forgotten variable.
5. **Sessions last 12 hours, with no idle timeout.** The console polls, so
   an idle timer would never fire.
6. **Without a master key the API still starts**, in plaintext mode with a
   standing warning: refusing would break every existing deployment at
   upgrade.
7. **Captured credentials go to no alert channel**, with no opt-in: a
   channel is a copy outside the product's control.
8. **Captured values are deleted after 30 days; incidents are kept.** The
   value is the risk; the incident is the evidence.
9. **No MCP tool reveals credentials.** An LLM client should not be the
   path by which a password leaves the product.
10. **An unbound agent report answers `422`, and the agent drops it.**
    Retrying a report that will never be accepted would block the spool.
11. **Re-enrolling a hostname needs a one-hour window an operator opens.**
    Otherwise anyone holding an enrollment token could take over a host's
    identity. For an agent delivered breadcrumbs, opening it also needs
    `credentials:reveal`: the new key receives their files.
12. **Existing webhooks stay on the legacy header until switched.**
    Switching silently would break every receiver that checks it.
13. **Website clone blocks private addresses by default.** A clone is a
    request from inside the network that its caller chooses.
14. **Alert channels may send to private addresses.** Internal SIEMs are
    the normal receiver.
15. **Container hardening ships because it was exercised** with Docker
    against volumes the earlier images created, upgrade included.
16. **The audit log is not hash-chained or forwarded.** That is a later
    step; the log is honest about it.
17. **The console's content security policy allows inline styles.** Its
    component library inserts `<style>` elements at run time, and a static
    file server cannot issue nonces; scripts stay same-origin.
18. **The vault split applies to every event, not only an agent's.** One
    rule is simpler to trust; the gateway sends no such field.
19. **The captured fields are exactly `password` and `hashcat`.** What an
    SSH intruder types after signing in is evidence, not a credential the
    product can know to be one, and is not vaulted.
20. **The internal routes refuse console keys and the admin token.** Each
    credential works where it is meant to, and nowhere else.
21. **An agent gets `422` for any token it was not given, whether or not it
    exists.** The answer must not reveal which ids exist. A bound token that
    was hard-deleted is refused the same way, so it also raises
    `agent_report_refused`; a bound token that is revoked or paused answers
    `404`.
22. **A refused enrollment does not use up a managed enrollment token.**
    An attempt to take over a host must not also cost the operator a token.
23. **`GET /api/v1/auth/keys` stays under `read`.** Every role can see who
    holds keys, with which role and until when; never a key.
24. **A heartbeat's sensor list over 64 entries, or malformed, is
    refused.** It is input from a host that may be compromised.
25. **Update versions are dotted numbers with an optional `v`, and a
    development build never updates itself.** A version that cannot be
    ordered cannot be shown to move forward.
26. **SSH honeypot timeouts: 30 seconds idle, 300 seconds in total.** An
    attacker must not hold connections open for free.
27. **MCP over HTTP checks the caller's key against the API on every
    request.** It holds no state that could outlive a revoked key.
28. **Website clone connects to the address it checked**, and also refuses
    carrier-grade NAT, multicast and IPv4-mapped IPv6 addresses: a second
    lookup could answer differently.
29. **The installer never adds a master key to an existing `.env`.**
    Starting an existing deployment with a new key it did not ask for
    would seal its secrets under a key the operator may not have kept.
30. **Containers run as uid 1000, and low ports are opened with a
    sysctl.** A file capability does not work together with
    `no-new-privileges`.
31. **A backfilled credential is dated by when its incident was
    received**, so retention counts from the capture, not from the
    upgrade.
32. **Host writes are create-only and recorded.** The agent never writes
    over or removes a file it did not create; a file already holding the
    requested bytes is used as it is. Otherwise a console key could
    replace any file the agent's account can write.
33. **A breadcrumb's password is generated by the API and never typed.**
    Attribution rests on it being unique and unguessable; a password an
    operator chose could be one an intruder already holds.
34. **Password attribution runs for agent reports only, and by proof.** A
    console key that could post events would otherwise have an oracle for
    breadcrumb passwords; a user name the client sends only chooses
    candidates. A cloud key's link is made only for a `key_used` proved by
    its token's secret on the gateway's event.
35. **Re-enrolling an agent that is delivered breadcrumbs needs
    `credentials:reveal`.** The key a re-enrollment issues receives the
    breadcrumbs' files, which hold their passwords.
36. **A cloud decoy is made by the operator's own Terraform, not by the
    product.** The API holds no credential of a cloud account and calls no
    provider; it checks a pasted key by its shape alone.
37. **A cloud token's secret is checked for the gateway's events only.**
    A console key or an agent that learned the secret must not be able to
    make a `critical`.
38. **A cloud token is never deployed.** A deployment's file is stored in
    clear; a breadcrumb keeps the key sealed.
39. **A cloud decoy's profile is never `default`.** An AWS or Azure tool
    on the host would use it without being asked, and a real user's own
    calls would raise false alerts.
40. **A cloud token is planted in one place, held for good once its file
    may have been written.** The incident's link names one host; a key on
    a second host, or also served as a decoy file, would be one the link
    does not name. A plant refused before any write releases its token,
    since replacing a token means a new `terraform apply`; a refusal text
    the agent may have cut proves no such thing, and holds it.
41. **A `key_used` pages once per source an hour, at most 10 a token.** A
    flood of probes must not turn a second real use into a digest line,
    and a holder of the ingest secret must not page without end. Such a
    holder can still spend the 10, so a real use after them reaches a
    `critical` digest up to an hour later.
42. **Downloading a cloud decoy's module or credentials needs
    `credentials:reveal` as well as `tokens:write`.** Each carries a
    secret, and every route that shows one asks for that permission.
43. **A cloud module or arm needs the gateway origin on a token domain.**
    The gateway answers a cloud path only on a host that is exactly a
    token domain (a name below one is taken for a token id, any other host
    is answered `421`), and the cloud retries neither answer, so a module
    pointed elsewhere would lose every event in silence (`409
    gateway_origin_not_token_domain`).
44. **The cloud body cap is EventBridge's own largest event, 256 KiB.** A
    smaller cap would let a thief strip the caller, time and `eventID`
    from their own event by padding their call's record; the cost is
    16 MiB of bodies in flight at most.

45. **An Active Directory decoy is made by the operator's own script, not
    by the product.** The product holds no credential of the domain and
    never connects to it; the password is drawn by the script and known to
    no one.
46. **A `winlog` report is at most `high`, a successful logon as a decoy
    included.** It is an agent's report; `critical` stays the API's verdict
    on its two proofs.
47. **An `ad_account` token is bound only while an enabled `winlog` sensor
    lists it.** An agent that no longer watches a decoy must not report on
    it; a report of it still in the spool is refused. A listed token is not
    hard-deleted, and a re-enrolment on another system disables the sensor.
48. **The `winlog` query names event ids only; account names are matched
    in the agent.** A client chooses the name's case and form, and nothing
    from an event or a token is put in a query; the cost is that every
    event of those ids on a controller is read.
49. **An enabled `winlog` sensor is refused for a non-Windows agent,
    rather than run in an "unsupported" state.** A sensor that cannot run
    would show failed and page; the save says why instead.
50. **The event log binding is its own package with its own guards.**
    `agent/internal/sensors` keeps its ban on `golang.org/x/sys`;
    `agent/internal/winevt` may load `wevtapi.dll` and its six procedures
    only, with no callback, and nothing else of the agent may.
51. **A group is written into its members' sensor rows, not read beside
    them.** One table keeps one heartbeat query, one binding rule and one
    set of checks; the cost is that a group save writes every member's
    rows, inside one transaction.
52. **A group carries sensors only.** What the console makes an agent
    write, and `winlog`'s accounts, are checked per host and audited per
    host; a profile that planted files would multiply one mistake across
    every member.
53. **Every save names the version it was edited from.** Last writer wins
    was silent; a refused save tells its editor to load the change first.
54. **An agent restarts only what changed, matched by stable ids.** A
    restart cuts open sessions, which are the evidence a honeypot exists
    for.
55. **An approval-required token holds its agents, and a pending agent
    receives nothing.** An enrollment token is a bearer, and a
    re-enrollment receives the agent's breadcrumbs; approval puts a person,
    with a step-up and `credentials:reveal`, between the two.
56. **The agent keeps captured values off its disk.** A honeypot host is
    where an intruder is likeliest to have root; a value lost at a restart
    proving nothing is the accepted cost.
57. **The route registry is one hand-written file, not schemas spread
    through the route files.** It is one place to review, and its parity
    test guards it; the cost is a route's schema living away from its
    handler.
58. **The answer check runs in every API test and never in production.**
    The existing tests then prove the document; the cost is that a wrong
    schema fails an unrelated test, and that an answer no test reaches is
    documented from its handler alone.
59. **An incident's techniques are worked out when it is read, an alert's
    when it is queued.** A corrected table then applies to incidents
    already stored, while what a channel was sent is what is stored. An
    incident group takes its token's techniques and its latest hit's
    sensor's, not a scan of every hit.
60. **Elasticsearch gets ECS `threat.*` beside `attack.techniques`.** SIEM
    rules read ECS; the cost is two copies in one document.
61. **MCP has no `revoke_token`.** Revoking stops detection, which a model
    led by attacker-written text must not be able to do; revoking is the
    console's and the API's.
62. **Coverage places an agent in a known network by the address its last
    heartbeat came from.** It is the one address the API knows for a
    host; behind a NAT it is the outside address, as `docs/USER-GUIDE.md`
    and `docs/SECURITY-OVERVIEW.md` (Known limits) say.
63. **Coverage counts only what would raise an incident now, and gives a
    silent host a day.** A page whose one job is to show cover must not
    claim cover that is absent: an `ad_account` token counts only through
    a `winlog` sensor that lists it (nothing else reports one), an
    unarmed cloud token covers nothing (no key exists), a sensor its
    agent reports `failed` covers nothing, and an agent not seen for more
    than 24 hours (`COVERAGE_STALE_MS`) covers nothing and is listed
    stale. A day rather than the agent's online window, so a short outage
    does not make coverage flap; a host down for less than a day still
    shows covered.
64. **No agent package carries a secret, and a package enrolls only from a
    file the agent parses.** A package is published to every console's
    operators alike, so it holds no token, key or server address; the
    deb, rpm and MSI enroll from a `KEY=VALUE` file the operator's tooling
    writes, which no maintainer script sources (a sourced file is code)
    and which the agent refuses, rather than unquotes, when a value holds
    shell syntax. The release inspects every package for a token, a key,
    a server address or an enrollment command line before it signs.
65. **A packaged agent never updates itself.** Its package manager owns
    the binary: a binary replaced behind it would no longer be the one the
    package database lists, and the packaged unit leaves the binary's
    directory read-only. So `--package-managed` turns the self-update
    off, and the fleet upgrades through the package manager.
66. **An enrollment goes over https, or over http only to loopback.**
    Packages make enrolling a whole fleet one command; over plain http the
    token, and the agent key the console answers with, would cross the
    network in clear. An agent enrolled over http before the rule keeps
    running, with a warning at each start, so an upgrade does not cut a
    fleet off.
67. **A backup is SQLite's online backup from one held read snapshot,
    never a copy of the file.** A copy of a live WAL database misses what
    the WAL still holds, or catches it half-written. `f0-backup`
    (`apps/api/src/backup.ts`) copies through better-sqlite3's stepped
    `backup()` from a read-only connection that holds one read
    transaction for the whole copy: without it SQLite restarts a stepped
    backup whenever the API commits, and under steady ingest it never
    finishes. In WAL mode the reader never blocks the API's writer; the
    cost is that the WAL cannot be checkpointed past the snapshot until
    the copy ends, so it grows by what is written meanwhile, and the
    API's truncating checkpoints (the retention sweep's, the one at
    shutdown, and the one that closes the compaction after sealing) run
    with the busy handler off (`checkpointWithoutWaiting`, `db/index.ts`):
    they answer busy at once and are retried at their next run, instead
    of holding the API's one thread for the 5 s busy timeout. For the
    compaction (`scrubIfPending`, `sealed-columns.ts`), whose `VACUUM` has
    already rewritten the file by then, the next run is the worker's
    "scrub checkpoint retry" job, every minute: it runs only the
    checkpoint, never a second `VACUUM` on the API's thread, and only
    while no value was replaced since; otherwise the next start compacts
    again. The copy is written under a temporary name named after its
    process, checked read-only (`integrity_check` = `ok`) and only then
    linked to its name, never replacing a file; a failure or a signal
    removes it, and the next run removes a killed run's. Restore stays a
    documented, manual step: stopping the API and replacing its file is
    a decision for the operator, not a command.
68. **The API's container is healthy when it answers HTTP, not when it
    answers 200.** No health route is added: a route that answers without
    a key is one more surface. The compose check asks `GET
    /api/v1/status` with no key and counts any answer below 500 as
    alive, the expected one being `401`. It is informational: no service
    waits for it (`condition: service_healthy`), because the gateway
    queues and retries while the API is away, and holding it back would
    leave reach-backs unanswered during the API's start, and the console
    (which also serves the token surface's TLS) must come up even when
    the API does not.
69. **One SQLite file and one API process, on one node.** The product is
    meant to be a `docker compose up` and a volume, run by a security team
    rather than a database team: one file, backed up with one command
    (`f0-backup`, decision 67), and no database tier to run, size or
    patch. One process lets the API keep its coordination in memory and in
    the order of its one thread: better-sqlite3's synchronous transactions
    run ingest, the vault split, the attribution, the suppression match,
    the throttle decision and the outbox write as one unit with no
    interleaving, and every background job (`scheduler.ts`) and the alert
    worker assume they are the only ones. Measured on the reference
    machine (decision 70), that one node holds every Phase 5 budget but
    the reads during an overload (decision 71), at the design's estate of
    10,000 tokens, 1,000 agents and a million incidents. The one other
    miss is the agent's, not the node's: a heartbeat that delivers an
    agent's whole decoy allowance (16 files of 256 KiB) adds 46–49 MiB to
    it against 8, and it stays at 54–65 MiB while it holds them; with
    typical sensors it idles at 15–16 MiB (`docs/PERFORMANCE.md`, Agent
    memory). Postgres and a
    second process stay unbuilt until a threshold of decision 72 is met.
70. **The single writer's ceiling is measured, and so is what grows with
    the table.** On the reference machine (`docs/PERFORMANCE.md`,
    Results (Phase 5, final)) the API sustains 600–800 events a second through the gateway,
    every one synced (`synchronous` FULL), with one core at 92–95 %:
    the bound is the API's one thread, judging each event and committing
    its batch, not the disk. An unknown token id, which the gateway
    forwards because it cannot tell, costs the API about 0.5 ms of that
    thread to answer `unknown_token` (0.47–0.51 ms), so about 2,000
    unknown ids a second would take the whole thread by themselves; a
    scan of 1,000 ids a second, four in five of them unknown, took 78–81 %
    of it and cost no real event (Results, the scanner). Two costs grow
    with the incident table: the start, which computes the dashboard
    once before it listens (3.8–4.3 s at a million incidents; the first
    start after the Phase 5 upgrade also counts the map's points, about
    15 s a million, once), and a computed `/stats`, whose counts by
    severity, token and source walk a covering index (175–179 ms p50 at
    a million, p95 181–199 ms of the 200 ms budget in the final runs): linear, so about
    1.8 s at ten million, at most once every 5 s and once at each start,
    on the thread every commit also needs.
71. **During an overload, a console read waits behind the ingest in
    flight; the budget is missed and kept.** A flood of 2,000 events a
    second on one token is 2.5 to 3.3 times what the API commits; the
    gateway keeps up to 4 batches of 100 in flight, and the API reads and
    ingests on one thread, so a read queues behind those batches by
    construction. Measured, a console read started every 250 ms during
    the flood answered in 504–593 ms (p50) and 729–828 ms (p95) against
    200 ms (`flood.reads`), and during the scanner (1,000 hits a second,
    which the API keeps up with) in 171–222 ms p95 (`scanner.reads`,
    missed in one run of three). Neither the budget nor detection gives:
    every event on a real token was recorded once, another token's event
    within 0.6 s and the `critical` within 0.5 s, in every run. Capping batches in flight at 2 brought the
    reads to about 0.5 s at the cost of a ramp step of ingest, and
    committing a batch in chunks did no better (Phase 5's first pull
    request); the cap stays at 4, because a detection outranks a
    console's half second. The remedy is reads off the ingest thread
    (decision 72), not a looser budget.
72. **When to leave one process, and when to leave SQLite, and what would
    have to change.** The thresholds, each from a measured figure:
    - *Console reads must hold during an overload*, or real (not unknown)
      events run above about half the measured ceiling, 300 a second,
      for minutes: give reads their own thread first, a second API
      process on the same file serving reads only (WAL lets it read while
      the first writes) or a reader connection on a worker thread. This
      does not raise the write ceiling, and it needs one change before
      it helps: a console read is not read-only today. Every request a
      stored console key authenticates, by bearer or by session, writes
      that key's `last_used_at` (`liveKey`, `principal.ts`), a commit of
      its own with an fsync (synchronous FULL). In a second process that
      write would wait for SQLite's one write lock behind the ingest
      process's batch commits, up to the 5 s busy timeout and then
      `SQLITE_BUSY` (a 500), so the reads would queue on the lock instead
      of the thread. The write has to be coarsened in memory first (as
      the environment admin token's last use is written at most once a
      minute, `noteEnvAdminUse`) or handed to the writer process. On one
      thread it is already one more synced commit per read, behind the
      same batches (the harness reads with a stored key, so the measured
      reads include it).
    - *Sustained real events above the measured ceiling* (600 a second
      here, less on the design's 4-vCPU machine), or a write load the
      gateway's queue (10,000 events, 200 a token) cannot absorb: move
      to Postgres, for writers that are not one thread, or split ingest
      into its own process.
    - *An incident table past about ten million rows* (computed `/stats`
      near 2 s; the file near 11 GB at about 1,100 bytes an incident;
      a backup about a minute and a copy as large): first keep
      `/stats`' counts in tables maintained by triggers, as the map's
      points are (`incident_geo_points`), and set incident retention;
      Postgres when the file's size itself is the operational problem.

    A second API process on one database would need, before it runs:
    the rate limits (`@fastify/rate-limit`, in each process's memory) in
    a shared store, or every limit doubles; the alert worker and every
    scheduled job (`scheduler.ts`: the monitors, the throttle sweep, the
    group repair, retention, the backfills, the decoy-hash warm-up) run
    in one process only, since none claims its work and two would send
    an alert twice; the per-process gates and holds below, moved into the
    database or kept with the one process that ingests (or that receives
    every heartbeat); the `/stats` cache, cleared by a `critical` only in
    the process that recorded it, cleared across processes or accepted
    5 s stale for a `critical`; the decoy-hash cache, which is safe (each
    process checks the file's version) but would be built twice; and one
    master key for every process, which `rekeyBreadcrumbs` assumes at each
    start (`breadcrumbs/store.ts`). The gates and holds kept in one
    process's memory, the known set as of this decision:
    - the agent monitor's (`alerts/agent-monitor.ts`): a pending agent's
      alert once an hour per host, and a refusal alert's next try per
      code and subject (`refusalGate`);
    - the audit row for a use of an expired key, once an hour per key
      (`noteExpiredUse`, `principal.ts`). A key's `last_used_at` is not
      gated: it is written on every request (above);
    - the refusal audit rows, once a minute per pair and a per-minute
      quota per group with the count of those unwritten (`RefusalAudit`,
      `audit.ts`); two processes would each write their own;
    - the breadcrumb audit rows held back (`BreadcrumbAuditThrottle`,
      `breadcrumbs/deliver.ts`), owed by the next heartbeat of any agent:
      two processes would each hold their own, so a row could be written
      twice, or lost with the process that held it at a stop;
    - which agents' last heartbeat listed no `decoy_have`
      (`withoutDecoyHave`, `routes/agents.ts`), from which the agent
      listing shows `agent_too_old`: it would depend on which process took
      the agent's last heartbeat, and flip from one listing to the next;
    - the throttle's next due time, which only the ingesting process
      learns (`nextSweepAt`, `server.ts`: a window another process opened
      would not wake this one's sweep).

    Others may exist. Most per-process state carries a comment saying
    "in memory", "in-memory" or "per process" (`grep -rniE
    "in.memory|per process" apps/api/src`), but not all of it, and a
    comment may break the words across lines (`withoutDecoyHave`'s
    does): a second process starts with that search and a read of every
    module-level and long-lived `Map` and `Set`. The
    log-once sets (`decoy-files.ts`, `cloud/store.ts`,
    `triage/networks.ts`) and the key-drift check (`breadcrumbs/store.ts`)
    would only log or check once per process. `plantCloud` already
    holds with two processes: its checks and write run with no `await`,
    and the unique index settles a race (the loser is
    `cloud_token_in_use`). Postgres would also change every transaction
    that better-sqlite3 runs synchronously (ingest, the outbox, the
    vault), the backup (decision 67) and the install.

73. **Read the current person on each request.** A session lasts 12 hours.
    Without refresh tokens, removal at the provider can take that long to
    take effect. Local disable ends sessions immediately. Identity is the
    issuer and subject pair, even when two accounts share an email.
74. **Keep sign-in transactions on the server.** A hashed random ID names
    a single-use row for ten minutes. The PKCE verifier stays in the cookie.
    At 10,000 rows, a distributed flood can evict sign-ins in progress.
    Existing sessions and bearer access continue working. If this becomes
    a problem, revisit sealed cookies and their key management.
75. **Only the transaction cookie uses SameSite=Lax.** It must accompany
    the provider's return navigation. The session stays Strict. Step-up
    uses the session hash saved before the redirect and checks the same
    identity and a fresh authentication time before confirming it.
76. **Access-key sign-in defaults off with OIDC.** This directs people to
    named sessions while keeping bearer automation and emergency access
    with the environment admin token available during an outage.
77. **Use a single mapped role.** Choose the first match in the order
    admin, operator, analyst, viewer. Roles are not nested. Combining them
    would give an operator with an analyst mapping the power to reveal
    captured credentials. An unmapped sign-in ends existing sessions.

78. **Require a manual retry after provider confirmation.** The console
    carries only the return path and query through the round trip. A
    confirmation never replays a write or opens a secret on page load.
79. **Separate sign-in options from authenticated status.** A failed
    options request leaves the emergency key form available. The API
    enforces key policy. The optional product link uses the shared
    status poll after sign-in and checks the URL before rendering.

80. **Keep installer credentials off the terminal.** Interactive and
    unattended runs use the same validation and preserve the environment.
    Compose supplies empty optional sign-in values, which the API treats
    as unset so existing installations keep their defaults.
81. **Verify a backup before rebuilding.** Use the running API's online
    copy when available. Older images require a stopped database and a
    checked volume archive. Restart only a service the backup stopped.
    Restoring data stays an explicit operator decision.
82. **Share health probes with read-only diagnostics.** Doctor runs
    bounded checks concurrently and reports fixed messages so a command
    failure cannot disclose its environment.

83. **Build the guides independently.** Docusaurus reads the same Markdown
    as repository readers. A separate lockfile keeps site dependencies out
    of product installs. CommonMark preserves the guides' syntax and a
    local search index and bundled fonts keep readers' requests on site.
84. **Separate checking from publishing.** CI checks links and anchors with
    read-only access. The owner can run a manual workflow after enabling
    Pages. Only its deployment job has Pages write and ID token permissions.
    The build takes its origin and path from Pages so the same guides work
    at a domain root and under a repository path.

85. **Separate sign-in from proof of recent authentication.** A provider can
    reuse an old login silently. Apply the same authentication time limits
    at sign-in and step-up. Store a null confirmation time until a fresh
    authentication succeeds. Presenting a key still confirms it immediately.

86. **Retry sign-in options independently.** Share one request across
    consumers. Allow an explicit retry and one recovery attempt after a
    successful session check so a transient outage cannot hide People
    until the next page load. Status reports the same validated alert
    limit the throttle uses to keep the response parseable.

87. **Allow migrations to finish before declaring startup failure.** Give
    the API 180 seconds. When the public console address is missing at
    install time, check container health and report pending DNS separately.
88. **Protect the cold backup interval.** Register signal handling before
    stopping the API. Abort the archive, restart only a previously running
    API and clean up only the file created by this run. Stream Compose
    diagnostics through credential redaction into a private log.
89. **Share literal settings and delegation checks.** Doctor and upgrade
    refuse ambiguous configuration before probing. Test each token domain
    at the gateway and verify the first delegation directly at its parent.
    Preserve the previous Caddyfile only when its rendered text changes.

## Where to look

| Question | File |
|---|---|
| How is a candidate extracted from a request? | `apps/gateway/src/candidates.ts` (labels from `http.ts`, `dns.ts`; recipients from `smtp.ts`) |
| Which candidates get forwarded? | `apps/gateway/src/candidates.ts` (the id shape), then `apps/gateway/src/server.ts` (the type's trigger rule) |
| What does an artifact actually serve? | `apps/gateway/src/artifacts.ts` |
| Is this event a trigger? | `apps/api/src/ingest.ts` (`ingestEvent`), called by `apps/api/src/routes/tokens.ts` (`POST /api/v1/incidents`, `POST /api/v1/incidents/batch`) |
| What are the token types? | `packages/tokens-core/src/registry.ts` |
| How are alerts throttled and delivered? | `apps/api/src/alerts/pipeline.ts`, `throttle.ts`, `worker.ts`, `routing.ts` |
| When is a channel failing, and who is told? | `apps/api/src/alerts/health.ts`, `gateway-monitor.ts` |
| How does the gateway hold events while the API is down? | `apps/gateway/src/forward-queue.ts`, `status-beacon.ts` |
| How does an agent hold triggers while the console is unreachable? | `agent/internal/spool/spool.go`; captured values `held.go` |
| Which sensors does an agent restart on a change? | `agent/internal/sensors/sensors.go` (`Apply`, `SpecKey`) |
| How does a group reach its members, and what refuses it? | `apps/api/src/groups/profile.ts`, `apps/api/src/routes/agent-groups.ts` |
| How is a sensor save versioned, and which rows does it keep? | `apps/api/src/sensor-save.ts` |
| When does an agent wait for approval? | `apps/api/src/routes/agents.ts` (enroll, heartbeat, approve, reject), `routes/enrollment.ts` |
| What does an agent do on each beat? | `agent/main.go`, `apps/api/src/routes/agents.ts` |
| Who is this request, and may it do this? | `apps/api/src/principal.ts`, `route-access.ts`, `packages/shared/src/security.ts` |
| How do sessions and the cross-site rule work? | `apps/api/src/sessions.ts` |
| What is audited? | `apps/api/src/audit.ts` |
| Which secrets are encrypted, and how? | `apps/api/src/sealing.ts`, `sealed-columns.ts` |
| Where do captured credentials go? | `apps/api/src/vault.ts`, `retention.ts` |
| Which breadcrumb did a credential come from? | `apps/api/src/breadcrumbs/attribute.ts`, `store.ts` |
| What may the console make an agent write, and where? | `agent/internal/hostwrite/`, `packages/shared/src/host-path.ts` |
| What does a cloud decoy's module make, and what does it report? | `packages/tokens-core/src/cloud-modules.ts`, `cloud-tokens.ts` |
| How does a cloud's event become a `key_used`? | `apps/gateway/src/cloud-body.ts`, then `apps/api/src/cloud/store.ts` (`cloudSecretVerdict`), `cloud/ingest.ts`, `ingest.ts` |
| How is a cloud decoy set up and armed? | `apps/api/src/routes/cloud.ts`, `cloud/store.ts` |
| What do an Active Directory decoy's scripts do? | `packages/tokens-core/src/directory-tokens.ts`, `packages/shared/src/directory.ts` |
| Which events does the `winlog` sensor report, and how? | `agent/internal/sensors/winlog.go`, `winlog_map.go`, `winlog_event.go`; the binding `agent/internal/winevt/` |
| Which tokens may a `winlog` sensor list, and when are they bound? | `apps/api/src/routes/agents.ts` (`resolveWinlogAccounts`, the sensor save) |
| When is the operator told an agent went quiet? | `apps/api/src/alerts/agent-monitor.ts` |
| What shapes cross app boundaries? | `packages/shared/src/` |
| What does each route take and answer? | `apps/api/src/openapi/registry.ts`; the built document `docs/openapi.json` (`build.ts`, `write.ts`) |
| Which ATT&CK techniques does a hit point to? | `packages/shared/src/attack.ts` (the table); `apps/api/src/attack.ts` (an incident's), `alerts/render.ts` (`alertAttack`, `ecsThreat`) |
| What does the Coverage page count? | `apps/api/src/coverage.ts` |

### Audit watches and verification

The console and scripts/audit-feed.mjs use packages/shared/src/watch.ts to project exported records locally. The API checks the submitted source, scope and resource against token configuration. Trust the submitting console principal for provenance. No provider credential is required by the API. Verification records belong to the token, expire from fresh coverage after 90 days and are capped at 20 per token. Operators distinguish fixtures from observed activity.
