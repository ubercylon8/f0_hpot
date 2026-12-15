# Configuration delivery

Sensor configuration is fleet-managed from the console, not from local
files or environment variables on the host. `PUT
/api/v1/agents/:id/sensors` sets the agent's own sensor rows in the
database; every subsequent `POST /api/v1/agent/heartbeat` response
includes the current sensor list (id, kind, enabled, config: the agent's
own sensors first, then its group's, in the group profile's order)
alongside the poll interval and any pending one-shot token deployments
(`apps/api/src/routes/agents.ts`), and the removals of retired
breadcrumbs (`removals`).

## A sensor keeps its id

The console keeps a sensor's id across saves:
a save names each sensor it keeps by its id (a save from an older
console, which sends none, keeps a row it sends unchanged), a changed
sensor keeps its id with its state cleared until the agent reports it
again, and only a sensor the save leaves out is deleted.

Each save names
the version of the agent's sensors it was edited from (`sensorsVersion`,
which rises with every change to the agent's rows, a group's included):
a save without it is refused `400 sensors_version_required`, and one from
a version another change has passed `409 sensors_changed`, with the
current version, so two editors cannot overwrite each other unseen.

A
save that changes nothing keeps the version. A port is a whole number from
1 to 65535: a decimal string is stored as the number, and anything else
(`0`, `70000`, `"22x"`) is refused `400 port_invalid`; two enabled sensors
of the agent (its group's included) on one port are refused
`400 port_clash`, naming both.

A group's rows are read-only here
(`409 sensor_group_owned`): they change in the group
([`docs/USER-GUIDE.md`](honeypots.md)).

## An agent waiting for approval is given nothing

An agent enrolled, or
re-enrolled, with an enrollment token that holds its agents for approval
is `pending` until someone approves it in the console: each heartbeat
answer carries no sensor, deployment or removal and says
`"approval": "pending"`, its reports are answered `403 agent_pending` and
kept in the [spool](spool.md), and the agent logs, at enrollment and
each time the answer turns to pending:

```text
this agent waits for approval in the console; it runs no sensor until then
```

A re-enrolled agent that waits therefore stops every sensor it ran, and
its planted files are not watched until it is approved. Rejecting it
deletes the agent, as retiring does. The heartbeat itself carries the host writer's
state (`host_writes`) and what became of earlier removals
(`removal_results`, at most 64); see
[Files the agent writes](host-files.md).

The console admits 300 heartbeats a minute per source address. Agents
behind one address (a NAT, or a proxy the API does not trust through
`F0_TRUSTED_PROXIES`) share that budget: at the default interval of 60
seconds about 300 agents fit, at 5 seconds 25.

An agent answered `429`
logs "heartbeat failed (429)", keeps its sensors running as they are,
does not read `Retry-After`, and tries again after its usual interval;
deployment results not yet delivered go with a later heartbeat. If it
stays refused, the console counts it offline and, if it has an enabled
sensor, raises `agent_silent` after 5 minutes. See the rate-limit table in
[`docs/SECURITY-OVERVIEW.md`](edge.md#rate-limits).

On each heartbeat, the agent compares each delivered sensor with the one
it runs under the same id — kind, `enabled`, and the full config object,
not just kind and enabled (`Apply` and `SpecKey` in
`agent/internal/sensors/sensors.go`; a config-only edit, such as a changed
port or token id, must still restart it).

**Only what changed restarts:**
a sensor delivered as it runs keeps running with its open sessions and its
panic count; a changed, disabled or removed sensor is stopped, and a new or
changed one started.

Every sensor to stop is stopped first, with one shared
grace of up to ten seconds to release its port (`shutdownGrace`), and only
then are the new ones started, so a sensor can take a port another one
gave up in the same change; otherwise a change would routinely fail with
"address already in use" as the old listener held the port a moment
longer than the new one waited.

The agent logs `sensors: <n> kept, <n>
stopped, <n> started` when anything stopped or started, and names a sensor
that has not stopped when the grace runs out. A sensor delivered without an
id (from a console that assigns none) is matched by its place among the
enabled ones; one whose id changed (a console of an earlier release gave
every sensor a new id at each save) restarts.

The agent's host name is part of every sensor's
configuration, so a change of the host's name restarts every sensor once.
An agent of an earlier release restarts every sensor at any change, as
before.

A sensor that **crashed** (its start failed, for example on a port in use,
it panicked, or it ended without saying why) is started again even when it
is delivered unchanged: at the next heartbeat, then after 2, 4, 8…
heartbeats, and at the latest 5 minutes after it ended; a change to it, or
a run seen running, starts the count again.

Meanwhile it shows failed.
It is started again only at a heartbeat the console answers: while the
console cannot be reached, a sensor that crashed stays down until the
console is back (the console's `agent_silent` reports the outage).
Its error is logged when its text changes and otherwise once every 10
minutes, and a panic's stack once for each different panic (up to 16).

A sensor that
shows failed while it keeps running (a planted file that is in use or
tampered with, a `winlog` subscription being retried) is not restarted,
and neither is one that stopped itself after saying why (a deleted bait,
above).

The console aims for at most 6 MiB of JSON in one heartbeat answer:
pending deployments first, oldest first, then the bytes of the decoy files
the agent does not hold; what does not fit goes on later heartbeats. The
first pending deployment and the first missing file always go, so one
answer can be larger than 6 MiB; it stays under the 8 MiB the agent
accepts.

The agent refuses an answer over 8 MiB, which only an older
console sends. While a sensor's new
files are still arriving, the agent keeps that sensor running as it is for
up to 5 heartbeats, so open sessions are not cut once per file; any other
change, and a stop, applies at once.

A deployment whose file is too large
for any answer is refused when it is queued.

When the console refuses a heartbeat's sensor-state report with `400`, the
agent logs the console's message once and sends no state report again
until the states change.
