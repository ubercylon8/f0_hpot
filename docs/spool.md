# Offline delivery

A sensor never talks to the console itself. Every trigger is first written
to a spool directory on the host, and a single sender goroutine delivers
the spool to `POST /api/v1/incidents`, deleting each file only once the
console has answered for it (`agent/internal/spool/spool.go`, wired up in
`runAgent` in `agent/main.go`).

An attacker who cuts the host off from the
console delays the evidence; they do not erase it.

## Where it lives

`<state dir>/spool/`, directory `0700`, files `0600`:

- Linux and macOS: `~/.f0-deception/spool/` of the account running the
  agent — `/root/.f0-deception/spool/` for the shipped systemd unit. The
  unit's `ReadWritePaths` already names the state directory, so installed
  agents need no reinstall to write the spool.
- Windows: `%PROGRAMDATA%\f0-deception\spool\`.

If the spool directory cannot be created or opened at startup the agent
logs it and spools to a fresh private directory under the system temp
directory (`f0-deception-spool-*`, not picked up again after a restart); if
that fails too, or access to that directory cannot be restricted, it keeps
running and holds triggers in memory only. (A state directory whose access
cannot be restricted is different: the agent does not start at all, see
"Windows access list" below.)

## Files

One file per trigger, named `<unix nanoseconds, 19
digits>-<8 hex>.json` so that name order is time order. The content is
the incident body exactly as it is posted, including its `eventId`; every
retry reuses that id, so the console deduplicates a report that arrived
but whose answer was lost.

Files are written to a temp file, synced and
renamed, so a crash leaves either the whole file or a `*.tmp` that the
next start removes. When the spool is read back, only regular files
matching that exact name pattern are touched; symlinks are not followed.

## A captured value never reaches the spool's disk

A honeypot's report
can carry what it captured: an attempted password (`password`) or an NTLM
response line (`hashcat`), the fields of
`agent/internal/sensors/captured.go`. Before a trigger is written, the
spool takes those values out of its `detail`: the file says only each
one's name and length (`captured: [{"name": "password", "length": 11}]`),
and the values are held in the agent's memory under the event's id
(`agent/internal/spool/held.go`).

They are put back into the event when it
is sent, again at every retry, and forgotten once the console has
answered for it or it is dropped. The memory fallback holds them the same
way. The held values are bounded: 10 000 events and 4 MiB together.

A value the agent no longer holds is not lost silently. When the agent
restarts before an event is sent, or a value finds the held values full,
the event is sent with that entry marked `"lost": true` and no value; the
console shows it as "not received (the agent restarted or could not hold
it)".

A lost value proves nothing: it cannot link the incident to a
breadcrumb by its password, so the incident is not made `critical`, and a
breadcrumb's user name gives at most a `likely` link
([`docs/SECURITY-OVERVIEW.md`](breadcrumb-trust.md)).

A spool written by an earlier release, whose files still hold values, is
rewritten at the first start of this release: each such file is replaced
by one that holds names and lengths only (a temporary file, synced and
renamed over it, so a crash leaves one or the other), and its values are
held and sent with it.

A file whose value cannot be held (the held values
are full, or the file has no event id) is not rewritten: it is left as it was, its value on disk, and
sent with it, as before the upgrade; so is a file that cannot be
rewritten.

The number of files left for each reason is logged once. Renaming over a file does not overwrite its
old blocks: the values an earlier release wrote, like the files it
deleted once sent, can remain in the file system's free blocks until they
are reused, where someone with root on the host can recover them. An
agent of an earlier release still writes them.

## Sending

Oldest first, one at a time. A `Done` answer (2xx, or a
definitive 4xx such as 400, 404, 413, 422) deletes the file. A `422` means
the console refused the report because its token was not given to this
agent (by one of its sensors or a deployment); the agent logs
`report refused by the console (token not assigned to this agent);
dropped` and the event is gone.

That happens to triggers spooled for a
sensor removed before the console was upgraded, to triggers for a token
that was hard-deleted, to `winlog` reports of an `ad_account` token whose
binding a save removed (dropped from the list, or the sensor disabled or
removed) while they were still in the spool, and to an agent whose key is
being used to report tokens that are not its own.

**Deleting a honeypot token raises a false alarm** if an agent still has
triggers for it in its spool, or a sensor that still uses it: each such
report is refused with `422`, recorded in the audit log, and raises a
high-severity `agent_report_refused`. Both are bounded: the audit log
gets at most one row a minute for each agent and token, and at most five
a minute for each agent, and the next row written for that agent counts
the refusals that got none (`suppressed`); the alert is raised at most
once an hour for each host name.

Before you delete such a token
(**delete permanently** in its drawer, `?hard=true` in the API), remove or re-point
the sensor first and let the agent take the change at its next heartbeat;
otherwise expect the alert and dismiss it. An `ad_account` token a
`winlog` sensor lists is not hard-deleted at all (`409
directory_token_watched`); removing it from the sensor while the agent
still holds reports of it raises the same alert.

Revoking the token instead
raises nothing: the agent's reports for it answer `404` and are dropped. Anything
else — no answer, 401, 403, 408, 429, 5xx — keeps it and retries after a
delay that starts at 1 s and doubles to 60 s, with ±20 % jitter, or after
the console's `Retry-After` when it sends one.

An agent waiting for
approval is answered `403 agent_pending`, so the triggers it spooled stay
on the host and are sent once it is approved, or dropped when they reach
the age limit below. When the console is up the
only added latency is the file write.

A file that is not valid JSON is
deleted and its name logged; a file the agent cannot read is skipped and
logged once, and tried again an hour later.

## Limits

These are Go constants; the agent takes no environment
variables for them.

| Limit | Value |
|---|---|
| Files | 10 000 |
| Total size | 20 MiB |
| Age | 7 days (checked at start and hourly; older files are dropped and the count logged) |
| One trigger | 64 KiB (a larger one is refused and counted as dropped) |

## Overflow

At a limit the spool keeps the oldest triggers and drops
the new one. Dropped triggers are counted per token — count, first, last —
in `spool/overflow.json`, which survives a restart. Once the spool has
drained, the agent reports one `high` incident per affected token, retried
like any other, and removes `overflow.json` when every summary is
delivered:

```json
{
  "tokenId": "<token id>",
  "severity": "high",
  "eventId": "<32 hex>",
  "event": {
    "kind": "agent",
    "tokenHint": "<token id>",
    "timestamp": "<time of the last drop>",
    "sourceIp": "",
    "detail": {
      "sensor": "agent",
      "event": "spool_overflow",
      "dropped": 412,
      "first": "<time of the first drop>",
      "last": "<time of the last drop>"
    }
  }
}
```

`overflow.json` tracks at most 1 000 tokens. Drops for any further token
are counted together under the key `"*"`. That bucket cannot be reported
— the console only accepts an incident against a real token id — so its
count is written to the agent log when the summaries are cleared.

## Disk full

If a trigger cannot be written, it goes to a 256-slot
in-memory queue that the same sender drains after the files; the failure
is logged at most once a minute. A full queue counts as overflow.
Triggers in that queue are lost if the agent stops, and the agent logs how
many when it does.

## What it holds in clear

The spool stores what the sensors report,
but for the captured values above: `ssh` keeps attempted usernames and
the commands typed (a password typed as a command's argument, such as
`mysql -pX`, or one the shell could not carry in the event's `password`
field and so left as typed, is part of the command), `smb` and `rdp` keep
user and domain names, `http_login` keeps usernames.

Passwords, those of
`sudo`, `su`, `passwd` and `chpasswd` included, and NTLM responses are
held in memory only, as above. An agent of an earlier release writes them
in clear, until it is upgraded. It sits in
the same directory as the agent key and the honeypots' own keys
([Keys in the state directory](keystore.md)).

Treat the
state directory, and any backup of it, as you would the key.

## Windows access list

`mkdir` modes mean nothing on Windows: a
directory under `%PROGRAMDATA%` normally inherits an access list that lets
every local user read it. On every start the agent therefore replaces the
state directory's access list with a protected one (nothing inherited)
granting full control to `NT AUTHORITY\SYSTEM`, `BUILTIN\Administrators`
and the account the agent runs as, passed down to the spool and every file
(`RestrictDir` in `agent/internal/config/statedir_windows.go`).

If that
fails the agent refuses to start (`load state: cannot restrict access to
the state directory ...`) rather than keep its key or captured credentials
where other accounts may read them; the console then shows the agent
offline. The usual cause is an agent started by an account that is neither
SYSTEM nor an administrator in an elevated prompt.

`--uninstall` still
works. To check a host, from an elevated prompt once the service has
started:

```text
> icacls C:\ProgramData\f0-deception
C:\ProgramData\f0-deception NT AUTHORITY\SYSTEM:(OI)(CI)(F)
                            BUILTIN\Administrators:(OI)(CI)(F)

Successfully processed 1 files; Failed processing 0 files
```

Directly after enrollment, before the service first starts, a third line
names the administrator who enrolled; the service, running as SYSTEM,
drops it on its first start. `BUILTIN\Users`, `Everyone`, `Authenticated
Users` or any entry marked `(I)` (inherited) on this directory means the
restriction is not in place: that agent predates this behaviour or has
not started since the directory was changed.

## Windows owner

A directory's owner can rewrite its access list
whatever the agent sets, and a standard user may create directories in
`C:\ProgramData`. Two agents **refuse** the state directory, and its
`keys` directory, unless it is a plain directory (not a link or a
junction) owned by `NT AUTHORITY\SYSTEM`, `BUILTIN\Administrators` or the
account the agent runs as, or when its owner cannot be read:

- an **enrollment** (`--enroll` with `--server`, `--enroll-file`, and so
  the MSI's), which stops before it sends or writes anything;
- the **packaged** agent (`--package-managed`: the MSI's service), at
  every start, so its service does not start. An agent's "enrolled
  already" rests on the `agent.yaml` in that very directory, and packages
  are new in this release, so none runs on a directory an earlier release
  left owned otherwise.

```text
load state: the state directory C:\ProgramData\f0-deception is owned by S-1-5-21-…-1002, not by SYSTEM, Administrators or the account the agent runs as (S-1-5-18): … icacls "C:\ProgramData\f0-deception" /setowner *S-1-5-32-544 /T
```

The **one-line installer's** agent, enrolled already (not package-managed),
never stops over it: it logs one warning per directory at start and runs
on, with its access list applied as usual:

```text
warning: foreign owner: the state directory C:\ProgramData\f0-deception is owned by S-1-5-21-…-1001, not by SYSTEM, Administrators or the account the agent runs as (S-1-5-18): … icacls "C:\ProgramData\f0-deception" /setowner *S-1-5-32-544 /T; …
```

When the owner cannot be read at all, that warning starts `warning: owner
could not be read:` instead. An agent of an earlier release, enrolled from
an elevated prompt on a host whose policy makes the administrator's own
account the owner of what it creates, shows this warning after it updates
itself (CHANGELOG, upgrade note 60), and such a host moved to the MSI needs
the fix before its service starts.

The agent never changes or removes such
a directory; the directories it creates itself are owned by Administrators
(or, for an account that is not an elevated administrator, by that
account). To see the owner, from an elevated PowerShell:
`(Get-Acl C:\ProgramData\f0-deception).Owner`. If it is an account you
know, such as the administrator who enrolled the agent, make
Administrators the owner (then start the packaged service; the one-liner's
warning goes at its next start):

```powershell
icacls "C:\ProgramData\f0-deception" /setowner *S-1-5-32-544 /T
```

If you do not know the owner, someone may have made the directory to
read the agent's key or point it at another console: retire the agent
in the console, delete the directory, and enroll the host again.

## Clearing it by hand

Stop the agent first — it holds counts in memory
and would recreate files — then delete the directory's contents and start
it again:

```sh
sudo systemctl stop f0-deception-agent
sudo rm -f /root/.f0-deception/spool/*
sudo systemctl start f0-deception-agent
```

```powershell
Stop-Service f0-deception-agent
Remove-Item C:\ProgramData\f0-deception\spool\*
Start-Service f0-deception-agent
```

Deleting `overflow.json` with the rest discards the drop counts, so no
`spool_overflow` incident will be sent for them.

## Retired agents

When the console answers a heartbeat with 410 the
sender stops with the sensors and the spool stays on disk. A re-enrolled
agent sends it (a captured value it no longer holds marked lost, as
above). A retired agent that stays idle keeps pruning hourly, so
the files, and what they hold, are deleted once they pass 7 days;
to remove them sooner, delete them by hand as above.
