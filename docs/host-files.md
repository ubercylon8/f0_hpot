# Host file protection

The console can make the agent write three things: the file of a token
deployment, the file of a `planted_credential` sensor, and a
[breadcrumb](#breadcrumbs)'s file. Each goes through the host writer
(`agent/internal/hostwrite`), which creates a file only where nothing is,
records it, writes again only over its own unchanged file, and removes
only its own unchanged file.

None of them is made executable, and nothing
the console sends is run. What the writer guarantees, and what it does
not, is in
[`docs/SECURITY-OVERVIEW.md`](writes.md).

## An agent with no host-write record

Every heartbeat of this release
carries `host_writes`. Until the console has one from an agent, it writes
nothing new on it: a deployment, adding, changing or enabling a
`planted_credential` sensor, and planting a breadcrumb are refused with
`409 agent_too_old`.

That is an agent of an earlier release, which has no
host writer, and also an agent just enrolled or re-enrolled that has not
sent a heartbeat yet (a re-enrollment forgets the previous record): enroll
the agent, wait for its first heartbeat (the drawer then drops the notice
"This agent has not reported a host-write record: …"), then deploy or
plant.

At a heartbeat that carries no record, the agent is of an earlier
release: a deployment queued for it before the console was upgraded fails
then, unsent, and a breadcrumb not yet on the host (`pending` or
`refused`) is refused with `agent_too_old`; a `planted` one stays
planted.

A planted file such an agent already had keeps running as that
release runs it until you upgrade the agent; its first heartbeat after the
upgrade lifts the refusals and delivers the breadcrumbs again.

## Mode and owner

A file is created `0600`. When the agent runs as root
(the shipped systemd unit), the file is given the owner and group of the
directory it is in, so a file in a user's home belongs to that user. On
Windows the file's owner is the agent's account, and the file inherits
the folder's permissions.

## Directories

A missing parent directory is made (`0700`, and given
the home's owner when the agent runs as root) only inside a home
directory: `/root`, `/home/<name>` and `/var/home/<name>` on Linux;
`/Users/<name>` (not `/Users/Shared`) and `/var/root` on macOS;
`<drive>:\Users\<name>` (not `Public`, `Default`, `Default User` or
`All Users`) on Windows; and the agent's own home directory. Anywhere
else the directory must already exist; otherwise the write is refused
(`parent_outside_home`).

## Paths

The console and the agent refuse a path under the deny lists
(system directories, the agent's own, and the start-up files of shells,
desktop sessions, cron, systemd, launchd, SSH and Windows logon; the full
table is in
[`docs/SECURITY-OVERVIEW.md`](writes.md)).
The agent checks again after resolving the parent directory's links, so a
link that leads into a denied directory is refused too.

## The manifest

The writer records every file it writes in
`<state dir>/keys/host-writes.json` (`0600`, kept like the other files of
the [key store](keystore.md)) before it creates the
file: its path, the SHA-256 of its bytes, when, why (`deployment:<id>`,
`sensor:planted_credential` or `breadcrumb:<id>`), and whether the agent
created it (`created`) or found it (`present`).

It holds at most 256
entries, in at most 1.5 MiB; a write that would take it over either is
refused (`manifest_full`). The entry of a file that is gone is dropped at
the agent's start, and when the manifest is full.

## Entries set aside

When a recorded file's path is now refused as
`denied` (the deny lists grew in an upgrade, or the agent's `PATH` or own
directories differ from an earlier run), its entry is set aside: kept and
counted toward the 256, logged at each start with its path, and never
read, changed or removed.

The heartbeat's `ok` state then carries the note
`<n> recorded file(s) in places now refused are set aside: …`. A sensor or
breadcrumb on such a file fails `denied` (`… is now a refused location
(…); the file this agent wrote there is left where it is and is no longer
read, changed or removed`).

The agent never drops such an entry, since
the file may still be there and the entry is its only trace: its slot
stays taken until the file and its entry are dealt with by hand on the
host. Each heartbeat reports the writer's state,
shown on the Agents page:

| State | Meaning |
|---|---|
| `ok` | Writes and removals are made as described here |
| `full` | 256 files are recorded: every new file is refused (`manifest_full`) until one is retired or deleted on the host |
| `unreadable` | The manifest cannot be read (a damaged or truncated file): every write and removal is refused (`manifest_unreadable`), and the error says why |
| `unavailable` | The agent has no usable state directory: every write and removal is refused |

To resolve `unreadable`: stop the agent, move `host-writes.json` aside
(keep it, it lists the files the agent wrote), and start the agent. It
starts with an empty manifest, and every file it recorded before is then
unknown to it: one whose bytes are still what the console asks for is
used as `present`, any other is refused as not its own
(`exists_not_ours`), and a retirement leaves it on the host.

## A file that is already there

A file the agent did not write is never
written over:

- When its bytes are exactly what was asked for (a file an earlier release
  wrote, or the same deployment again), it is used and recorded as
  `present`: a planted file is watched, and a deployment is `done` with
  the note `already_present: the file was there with these bytes; it was
  not written`.

  The agent never overwrites or removes a `present` file. To
  change its content (another `content`, a breadcrumb over it, a
  different deployment), delete it on the host once: the agent then
  creates and records its own.
- When its bytes are anything else, the write is refused
  (`exists_not_ours`) and the file is left as it is. Delete it on the host,
  or choose another path.

## Refusals

A refused write or removal reports
`path refused (<reason>): <detail>` as the deployment's error, the
sensor's error, or the breadcrumb's state error:

| Reason | Meaning | What to do |
|---|---|---|
| `exists_not_ours` | A file the agent did not create is at the path, with other bytes; or a `present` file was to be replaced or removed | Delete the file on the host, or choose another path |
| `changed_since_written` | A file the agent wrote has changed since | Nothing is written over it. Delete it on the host to have it written again |
| `not_regular` | A file the agent wrote is no longer a regular file with one link | It is left as it is; look at it on the host |
| `in_use` | Another program has the file open or locked, or access to it is denied | It is left as it is; ask again once it is free |
| `parent_outside_home` | A missing directory is outside every home | Make the directory on the host, or choose a path in a home |
| `denied` | The path is under a deny list, resolves into one on the host, passes through a link or junction the agent does not follow, is in the agent's own or the system's directories, or is a file directly in a directory on the agent's `PATH` (not deeper; checked on the host only: the console cannot know it); or the file is a recorded one set aside | Choose another path |
| `manifest_full` | 256 files are recorded, or the manifest would exceed 1.5 MiB | Retire breadcrumbs, or delete files on the host |
| `manifest_unreadable` | The manifest cannot be read | See above |
| `unavailable` | The agent has no usable state directory | Fix the state directory and restart the agent |
| `empty`, `too_long`, `unc`, `bad_character`, `not_absolute`, `bad_segment`, `stream`, `trailing_dot_or_space`, `device_name`, `short_name` | The path itself is refused by the rule; the console refuses these before the agent sees them (`400 path_refused`) | Correct the path |

## Deployments

A deployment writes the token's file into the directory
you give, which the console's form leaves empty and checks against the
rule as you type. A cloud token (`aws_keys`, `azure_config`) is never
deployed (`409 cloud_token_not_deployable`): a deployment's file is stored
in clear, so its key is planted by an `aws_profile` or `azure_profile`
breadcrumb, which keeps it sealed; a cloud token deployment queued before
the upgrade is still delivered as it was stored.

It is created only where nothing is: a deployment over
an existing file with other bytes fails with `exists_not_ours` and the
file is left as it is. A deployment queued before an agent's rules
applied is checked again when it is delivered, and fails with
`refused by the host path rules: <reason>` when the rule refuses it.

## Removals

Retiring a breadcrumb sends the agent a removal
(`removals` in the heartbeat answer, at most 64 at once). The agent
removes the file only when it created it, it is unchanged, and no enabled
`planted_credential` or `file_watch` sensor uses it, and reports the
outcome on its next heartbeat: `removed`, `missing` (the file is gone),
`changed` (left as it is), `not_ours` (a file it did not create, or a
`present` one: left in place) or `refused` (a sensor still uses it, the
writer could not decide, or the path is refused; the error says why).

The
path rule runs first: a path refused for its form (relative, `.` or `..`,
a bad character, on Windows a network share or a device path) is answered
`refused` and never looked up on the host, and a path under a denied place
is refused `denied` before anything is looked at.

## Breadcrumbs

A breadcrumb arrives as a `planted_credential` sensor beside the ones you
configure, with its `content` rendered by the console, its `breadcrumb_id`,
and its own reference token, and is planted and watched like any other.
Breadcrumbs count toward the 64 sensors an agent runs. Planting one needs
an agent that has reported its host writes as `ok`: one with no record
yet (an earlier release, or not heard from since it was enrolled) is
refused (`agent_too_old`), and one whose writer is not `ok` too
(`host_writes_unavailable`).

Its file is never written over; a change to
it is reported and leaves the breadcrumb `refused` with the reason.
Retiring it removes the file only if it is unchanged; see
[`docs/USER-GUIDE.md`](breadcrumbs.md) for the console side.

An `aws_profile` or `azure_profile` breadcrumb arrives the same way, its
`content` an armed cloud token's credentials file under a profile of its
own (never `default`), and points at no honeypot: a use of its key is
reported by the cloud, on the cloud token, and linked to the breadcrumb
([`docs/TOKEN-TYPES.md`](cloud.md)).

The agent writes
and watches it like any other. A file named `config` directly in a `.aws`
or `.azure` directory, and anything in `.aws/cli` or
`.azure/cliextensions`, is refused `denied`, for a breadcrumb as for any file the console writes:
each would run code or a command on the next call of the AWS or Azure
command-line tool.

The plant is refused `409 cloud_token_in_use` while any
agent's sensor serves the token as a decoy file, and once a decoy file
carried the armed key to an agent, until the token is armed with a new
key (the file removed or not; the same key armed again stays held).

A cloud breadcrumb is not
sent to the agent while its cloud token is paused or revoked (the
breadcrumbs list says why); one already planted stays planted and
watched.

When the agent refuses a cloud breadcrumb before writing
anything (a file already at the path, a refused path, a full or
unreadable manifest), the breadcrumb releases its cloud token once it
reaches a final state (retired, orphaned or abandoned), for a plant on any
agent; one whose file was written, or was sent and never answered, keeps
it for good, and so does one whose refusal text is 497 bytes or more,
since the agent cuts its error text at 500 bytes and a cut text no longer
proves that nothing was written.
