# System alerts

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
| `agent_report_refused` | An agent reported an incident for a token it was not given, or for one it was given that has since been hard-deleted (the report is refused with `422` and recorded nowhere but the audit log). After a honeypot token is deleted, its agent's spooled triggers raise this as a false alarm: see [Trigger spool](spool.md) | high |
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
recovery messages until they are sent.

`channel_recovered`,
`gateway_recovered` and `agent_recovered` only follow a failure or outage
that was announced, so nobody is told of a recovery from something they
never heard about. `agent_silent` is retried on each worker pass; a held
`sensor_failed` goes out with the agent's next heartbeat after the hour
has passed.

A save keeps each sensor's id, so a `sensor_failed` held for
a sensor the save changed is still sent; one held for a sensor the save
removed is deleted, unsent, by the worker's next pass (about two seconds
later), but it is still sent when a heartbeat from that agent arrives
before that pass and the hour has passed.

A held
`agent_pending_approval` is raised by the agent's next heartbeat, or by
the monitor's check for an agent that sends none, once nothing holds it
back, and no longer once the agent is approved or rejected. The two refusal alerts are raised by the refusal itself: one held back is
raised by the next refusal for the same subject.

A held `token_review_due`
leaves its token unmarked, and a later check (every 10 minutes) raises it
once nothing holds it back.

**`suppression_changed`, `channel_changed`, `token_tags_changed` and
`group_sensors_reduced` are the exception.** They are announcements of a
change someone made, so the hourly limit never holds one back (nor
records one). When no channel
takes system alerts they are not retried: the API answers a suppression
change with `announced: false`, and the console says "No channel receives
system alerts: nobody was told about this change."

Turning off, deleting
or re-pointing the last channel that takes system alerts is therefore
told to nobody. Keep at least two channels with `system` on.

Fleet alerts name the agent's host. A hostname shows each control,
format, private-use, unassigned or separator character other than a plain
space, and the backslash, as a visible `\u{XXXX}` escape, so an invisible
or line-breaking character cannot disguise one host as another. Visible
look-alikes are not escaped: a name using letters from another script
that look like Latin ones (Cyrillic `а` for `a`), or differing only by a
variation selector or Unicode normalisation form, can read the same as
another host's.

`agent_silent`, `agent_recovered`, `sensor_failed` and
`agent_pending_approval` name the host only; the Agents page, an incident alert's `agent` field and
`agent_report_refused` give the agent's id, which tells hosts apart.

The gateway reports `{queued, oldestAgeSec, dropped, startedAt, version}`
every 30 s. When no channel is left to tell, the console is the only
signal: `GET /api/v1/status` carries
`pipeline {outbox {pending, oldestPendingAgeSec, dead24h}, gateway {state,
lastSeenAt, queued, dropped}}` for an external monitor to poll (it needs a
console API key).
