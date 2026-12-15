# Sensor health

Each heartbeat reports, for every sensor the agent runs, its state —
`running`, or `failed` with the error — and how many times a connection
handler has panicked. The Agents page shows each sensor as "running",
"failed" (with the error text) or "unknown", and its panic count when it
is above zero.

An agent from before this release reports nothing, and its
sensors show "unknown". Beside the state is the time it was reported. It
is marked "old" when it is more than five minutes behind the agent's last
heartbeat: the agent is still heard from but has stopped reporting that
sensor, so the state shown may no longer hold.

An agent reports at most 64
sensors a heartbeat, the most the console lets you configure for one
agent; one that somehow runs more logs how many it left out. A changed
sensor shows "unknown" until the agent has run the change: a state
reported for it by a heartbeat that cannot yet have carried the change
(the first after the save) is not stored and raises nothing, and the next
one is. A pending agent's reports are not stored at all.

The honeypots are built to survive hostile input: every connection handler
and every sensor's start runs under a panic guard, so a panic is logged
with its stack, counted, and closes only that connection. Each TCP
honeypot serves at most 128 connections at once and gives each 60 seconds
in total, except the `ssh` sensor (30 seconds idle, 300 in total) and an
`smb` sensor with a share (300 seconds in total); the HTTP login honeypot
reads at most 64 KiB of a form.

The console raises seven system alerts about the fleet, through the alert
channels ([`docs/ALERTING.md`](system.md)):

| Code | Raised when | Severity |
|---|---|---|
| `agent_silent` | An approved agent with at least one enabled sensor has sent no heartbeat for 5 minutes (counted from the console's start when that is later) | high |
| `agent_recovered` | That agent sends heartbeats again | low |
| `sensor_failed` | A sensor turns `failed`, its error changes while failed, or its panic count rises (after the agent restarted, or a change restarted that sensor, whose count starts again: any panic it counts). Several sensors of one kind failing on one host arrive as one alert | high |
| `agent_report_refused` | The agent reported a token it was not given (see [Trigger spool](spool.md)) | high |
| `agent_enroll_refused` | An enrollment under an already enrolled hostname was refused | medium |
| `agent_pending_approval` | An agent enrolled or re-enrolled with a token that holds its agents for approval, and waits; raised again each hour while it waits, at most 10 an hour across all hosts | medium |
| `group_sensors_reduced` | A group save removed or disabled a running profile sensor on at least one member, or a member removal took a running group sensor off its host; one per request, past the hourly limit | high |

A sensor that stays failed does not alert again every hour; a new error or
a new panic does.
