# Alert payload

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
found the token's ingest secret in the gateway's event.

An agent that
reports `critical` for its own event has it recorded as `high`. Each
sender carries the string as it is: `severity` in the webhook JSON (a
Slack- or Teams-compatible receiver gets the same JSON), the email text's
`Severity: critical` line, the Elasticsearch document's `severity` field,
and the Loki `severity` label and line; syslog maps it to severity 1 (the
table above).

A receiver that checks the field against the three older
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
`not_checkable`).

A `password` or `key` match is `critical`; a `key`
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
the password matched`.

  A breadcrumb's password proved on a token alerts
the first time in an hour whatever the throttle holds; a user-name link is
throttled like any other hit; a `key` link follows the `key_used` rule
([Throttle and digests](throttle.md)).

**`attack`** lists the MITRE ATT&CK (Enterprise) techniques the hit
points to (`attackSchema` in `packages/shared/src/attack.ts`;
[`docs/USER-GUIDE.md`](techniques.md)): each technique's
`id` (`T1110`, or a sub-technique such as `T1021.004`), MITRE's `name` (a
sub-technique's is `<technique>: <sub-technique>`, as `Remote Services:
SSH`) and its `tactics` as MITRE's short names (`credential-access`,
`lateral-movement`), sorted by id.

An incident alert carries those of its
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
`alerts_expired`), and the channel is reported failing meanwhile.

Add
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
  stated`.

  The key id words are `made with the armed key id`, `made as the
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
`incidentId` equals `alertId`.

`seenAt` is the time the event happened —
taken from the event when it lies within the last 7 days (and no more than
5 minutes ahead), otherwise the time it was received — so an event that
waited out an outage keeps its real time.

An incident (`event` shortened):

```json
{
  "alertId": "alr_7kf4q9su3gz4", "kind": "incident",
  "tokenId": "abc234abc234", "tokenType": "web_bug", "severity": "medium",
  "incidentId": "inc_mf1k2j3abc12",
  "seenAt": "2026-12-10T14:01:05.120Z", "receivedAt": "2026-12-10T14:01:05.131Z",
  "event": { "kind": "http", "tokenHint": "", "sourceIp": "198.51.100.7",
             "timestamp": "2026-12-10T14:01:05.120Z",
             "http": { "method": "GET", "host": "tokens.example.com", "path": "/abc234abc234/pixel.gif" } },
  "attack": { "techniques": [{ "id": "T1005", "name": "Data from Local System", "tactics": ["collection"] }] }
}
```

A digest (the latest counted hit in the legacy fields):

```json
{
  "alertId": "alr_3hd8s0qk1m2n", "kind": "digest",
  "tokenId": "abc234abc234", "tokenType": "web_bug", "severity": "medium",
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
uses a one-line digest or system summary in its plain text fallback.
`syslog` uses the same summary
(`apps/api/src/alerts/render.ts`), e.g. `41 more hit(s) on web_bug
(abc234abc234) from 198.51.100.7 between … and …` or `[pipeline] Alert
channel "soc-pager" is failing: …`, with control characters replaced so
attacker-influenced text cannot inject a header or a record.

`POST /api/v1/alert-channels/:id/test` sends one synthetic alert through a
channel at once, outside the outbox: nothing is queued or retried and the
channel's health is untouched.
