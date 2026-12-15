# Manage the fleet

Open **Agents → Fleet** to check each host’s status, sensors, last heartbeat and group. A `pending` agent is waiting for approval.

## Add a host

**Add agent**
gives a copy-paste install one-liner, and on its **Package** tab the
enrol file (`enroll.env`, with this console's address and the token)
and the apt, dnf or msiexec command that installs a release's deb, rpm
or MSI ([Installing from a package](packages.md)).

Use HTTPS outside loopback. The console warns you if the current address cannot be used for enrollment.

## Approve a host

A new enrollment token’s
**Approval** is **Hold for approval** (the default) or **Approve
automatically**: the agents a holding token enrolls, new or
re-enrolled, wait under **Waiting for approval** above the fleet, given
no sensors, deployments or breadcrumb files, until someone approves
them.

Each managed token has a switch to change this later (the agents
it already enrolled keep theirs); tokens made before this release
approve automatically, and the one-liner says what the bootstrap token
does (`F0_ENROLL_APPROVAL`, approve automatically unless set to
`required`). **Approve** and **Reveal** both require recent confirmation.

A key session asks for the original key and a provider session sends
you to the provider. Approval also needs
`credentials:reveal` when the agent holds breadcrumbs (a re-enrolled
host's files and passwords are then sent to it). **Reject** says
"Reject deletes this agent; the host keeps its files", counts the
breadcrumbs it would orphan, and asks you to **confirm reject**: the
agent is retired, and a re-enrolled agent's breadcrumbs become
`orphaned`, their files still on the host.

Approve only a host you
expected to enroll.

## Inspect a host

Click a row to open its drawer. You’ll find the memo,
sensor editor (*save & deploy* lands on the next heartbeat), the
breadcrumbs planted on the host ([Breadcrumbs](breadcrumbs.md)), token
deployments, retire, and a warning at the top while the agent cannot
write files (its host writes are not `ok`) or has reported no host-write
record: "This agent has not reported a host-write record: it is of an
earlier release, or has not sent a heartbeat since it was enrolled.

Nothing new is written on it until it does." After enrolling an agent,
wait for its first heartbeat before deploying or planting on it (a
deployment, a new `planted_credential` sensor or a breadcrumb is refused
with `agent_too_old` until then).
## Configure sensors

In the sensor editor an `smb` sensor takes a share name, and an `smb`
or `ssh` sensor up to 16 decoy files (on the share, or in the SSH
shell's home directory): each a name and either inline text or a
token's own file, chosen from the tokens that make one.

A file the
console does not send to the agent is marked "not sent to the agent"
with the reason (its token was revoked, its file is too large, the
agent's release predates decoy files, and so on). An `ssh` sensor
takes a banner (empty for the default, Ubuntu 24.04's OpenSSH line)
and, under its token disclosure, the host name its shell shows; `smb`
and `rdp` sensors take a persona, a domain and a host name there.

## Check sensor state

Each sensor shows its state as reported by the last heartbeat:
"running", "failed" with the error text, or "unknown", and how many
times it has panicked when that is above zero. A sensor you change
shows "unknown" until the agent has run the change; saving restarts
only the sensors you changed, added or removed, so the others keep
their open sessions (on an agent of this release; an earlier agent
restarts all of them).

A port is checked as you type (a whole number
from 1 to 65535, or empty for the sensor's default) and two sensors
of the agent, its group's included, cannot share one. When the
sensors would make the host answer as Linux and as Windows (an `ssh`
sensor beside an `rdp` sensor, or an `smb` sensor with a Windows
persona), the editor warns "This host would answer as Linux (...) and
as Windows (...): an attacker who sees both knows it is a decoy."; the
warning never blocks a save.

If someone else saved this agent's
sensors after you opened them, your save is refused: "Someone changed
this agent's sensors since you opened them. Your edit is kept here:
load the current sensors to start again from them." **Load current
sensors** does that. An agent in a group lists the group's sensors
read-only under "From group `<name>`" (change them in the group), says
"Runs the sensors of group `<name>` beside its own", and offers **add to
group** or **remove from group** (its group sensors stop on that host;
its own sensors stay).

## Allow re-enrollment

To reinstall an agent on
a host that is still listed, open its drawer and choose **Allow
re-enrollment** first: the confirmation explains that the host may then
enroll again within one hour, and the drawer and the row show until
when. Like a reveal, it requires confirmation within five minutes.

When the agent has breadcrumbs pending, planted or refused, allowing it
also needs `credentials:reveal` (the admin role; the new key receives
their files and passwords): an operator is refused with
`breadcrumbs_delivered` and must ask an admin or retire them first.
Without it the new
enrollment is refused (see [Enrolling a host that is already enrolled](enrollment.md)).

## Retire a host

Retirement leaves the service installed. When you retire a host, the agent's key stops
working immediately (its past incidents are kept), and on its next
heartbeat it learns it was retired and shuts its sensors down — but the
service stays installed on the host until you run its binary with
`--uninstall` there yourself.

The retire confirmation (one agent or
several) counts the agent's breadcrumbs not yet retired: their files
stay on the host, and once the agent is retired no agent can remove
them, so retire them first and wait until they show `retired` (one
still `retiring` when the agent is retired becomes `orphaned`).

Once
it is retired, the console says how many it left: "agent retired; `<n>`
breadcrumb file(s) left on its host: see Breadcrumbs".
Uninstalling the agent on the host removes neither those files nor its
state directory ([Retirement](retirement.md)). Release binaries and Ed25519 signing keys
live here too.

## Manage groups

The **Groups** tab gives many agents one set of sensors. **New group**
takes a name (at most 80 characters, used by no other group, ignoring
case: `group_name_taken`) and a description (at most 500); there can be
at most 200 groups (`too_many_groups`). A group's page holds its profile
(**edit group**: `ssh`, `http_login`, `smb`, `rdp` and `file_watch`
sensors, edited as an agent's are) and its members.

"A group carries
sensors only. Planted files, breadcrumbs, deployments and winlog stay on
each agent." Each member runs the profile beside its own sensors: an
agent is in one group at most, and the group's sensors appear in its
drawer read-only. A profile sensor with no token gets one honeypot token
for the group, shared by every member.

**Add agents** lists the agents
in no group and adds at most 200 at once; an agent that joined another
group or was retired since the list was read is named, unticked, and
the list read again. A save or an add is checked against every member, and if
one would break a rule (a port its own sensors use, its platform for a
`file_watch` path, the 64-sensor cap, a breadcrumb's path, its token
files' budget) nothing changes on any member and the refusal names the
members and their reasons (`member_refused`, at most 20 listed).

Like an
agent's sensors, a group save is refused when someone saved the group
after you opened it. A save that removes or disables a running sensor stops
it on every member, and a **Remove** stops the group's running sensors
on that host: either raises a `group_sensors_reduced` system alert (high) to
every channel that takes system alerts.

The member table shows the persona warning for each
member whose own sensors and the profile's together would answer as
Linux and as Windows. **Remove** takes one member out: its group sensors
stop on that host; its own sensors stay. **Delete group** is offered
only once the group has no members.

A token a group's profile names
cannot be deleted (revoking it is allowed). Reading groups needs `read`;
changing them `agents:write`.
