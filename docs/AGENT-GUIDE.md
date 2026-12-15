# Agent guide

The Go agent enrolls with the console, sends heartbeats and runs the sensors you assign. Start with [enrollment](enrollment.md) or [package installation](packages.md), then [manage your fleet](fleet.md).

## Read this first: three limitations

**1. Bait *reads* cannot be detected on most modern Windows hosts.**
NTFS last-access timestamp updates are disabled by default on current
Windows releases (`fsutil behavior query DisableLastAccess` typically
reports `2 (System Managed, Disabled)`). Both `planted_credential` and
`file_watch` detect a read by watching a file's access time move; if the
filesystem never updates it, a read is indistinguishable from doing
nothing.

**Only `planted_credential` protects you from that silently.**
Rather than assume the caveat applies from the OS alone, it **probes it
empirically at startup** — it arms the bait file, reads it, and checks
whether the timestamp moved (`readsAreDetectable` in
`agent/internal/sensors/planted.go`, backed by the platform-specific
`atimeOf` in `agent/internal/sensors/atime_windows.go` /
`atime_linux.go` / `atime_bsd.go`).

When reads won't register, it logs a
warning naming the fix (`fsutil behavior set disablelastaccess 0` on
Windows; check for a `noatime` mount on Linux) instead of silently
pretending to watch. Writes and deletions of the bait file are still
detected either way.

`file_watch` has **no such probe and logs no such warning**. It calls the
same platform `atimeOf` helper inside its polling loop, so it shares the
identical blind spot on a host where last-access updates are disabled or
the filesystem is mounted `noatime` — but nothing checks for that
condition at startup, and nothing tells you it's happening.

Point
`file_watch` at a credential store on such a host and reads of it go
undetected with no indication in the log that anything is wrong. Treat
this as read-detection support you must confirm yourself (for example,
by checking `fsutil behavior query DisableLastAccess` or the mount
options on the target file ahead of time), not something the sensor will
warn you about.

**2. Retiring an agent from the console is not a remote uninstall.** It
stops the agent's sensors and leaves it dormant. `DELETE
/api/v1/agents/:id` deletes the agent's row (and its sensor rows); the
agent's key dies with it, so its next heartbeat gets `HTTP 410` instead of
a normal response (see `apps/api/src/routes/agents.ts`).

The agent (`agent/main.go`)
treats 410 as "revoked": it stops every running sensor and then blocks
indefinitely rather than exiting, so a service manager cannot crash-loop it
back into the same state. It deliberately does **not** remove itself — a
compromised console being able to erase agents and their evidence remotely
would be worse than an idle process.

Actually removing the agent from a
host is a separate, local action: run the same binary with `--uninstall`
(removes the systemd unit on Linux, the launchd agent on macOS, or the
Windows service via the SCM), or, for an agent installed from a package,
remove the package.

It removes only that: see
[Retirement](retirement.md) for what stays on the host.
To bring a retired agent back into service, re-enroll it: `--server <url>
--enroll <token>`.

**3. A sensor needs a reporting token; you don't have to supply one.**
Every sensor kind reports its detections against a token id. A sensor
config with no `token_id` used to run, listen, and detect — and be heard
from nowhere, because the incident-ingest endpoint rejects an empty token
id.

`PUT /api/v1/agents/:id/sensors` now resolves this at save time
(`apps/api/src/routes/agents.ts`): if a sensor's `config.token_id` is
missing or blank, the API provisions a `honeypot`-type token for it in the
same transaction (memoed `<hostname> · <sensor kind>`) and stores that id
back into the sensor's config. A group's sensor without one gets one the
same way when the group is saved (memoed `group <name> · <sensor kind>`),
shared by every member of the group.

If you *do* supply a `token_id`, it must
name an existing, active token, or the whole sensor-set save is rejected
with a 400 — the field exists so several sensors can deliberately share
one token, not so you have to mint one by hand for every sensor.

![The agents page: fleet status, release binaries and signing keys](img/console-agents.png)

## In this guide

- [Enrollment](enrollment.md)
- [Install from a package](packages.md)
- [Sensor reference](sensors.md)
- [SSH](ssh.md)
- [SMB](smb.md)
- [RDP](rdp.md)
- [Personas and protocol limits](personas.md)
- [Windows event log](winlog.md)
- [Decoy files](decoys.md)
- [Agent keys](keystore.md)
- [Host file protection](host-files.md)
- [Reported events](reports.md)
- [Configuration delivery](configuration.md)
- [Sensor health](status.md)
- [Offline delivery](spool.md)
- [Signed updates](updates.md)
- [Retirement](retirement.md)
