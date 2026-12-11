# Agent Guide

`agent/` is a Go binary that enrolls with the console, sends a periodic
heartbeat, and runs whatever sensors the console has configured for it. This
guide covers enrollment, the sensor kinds, how configuration reaches a
running agent, sensor state and the alerts it raises, the on-disk trigger
spool, self-update, and retirement — including three limitations you
should know about before you rely on any of this in production.

## Read this first: three limitations

**1. Bait *reads* cannot be detected on most modern Windows hosts.**
NTFS last-access timestamp updates are disabled by default on current
Windows releases (`fsutil behavior query DisableLastAccess` typically
reports `2 (System Managed, Disabled)`). Both `planted_credential` and
`file_watch` detect a read by watching a file's access time move; if the
filesystem never updates it, a read is indistinguishable from doing
nothing. **Only `planted_credential` protects you from that silently.**
Rather than assume the caveat applies from the OS alone, it **probes it
empirically at startup** — it arms the bait file, reads it, and checks
whether the timestamp moved (`readsAreDetectable` in
`agent/internal/sensors/planted.go`, backed by the platform-specific
`atimeOf` in `agent/internal/sensors/atime_windows.go` /
`atime_linux.go` / `atime_bsd.go`). When reads won't register, it logs a
warning naming the fix (`fsutil behavior set disablelastaccess 0` on
Windows; check for a `noatime` mount on Linux) instead of silently
pretending to watch. Writes and deletions of the bait file are still
detected either way.

`file_watch` has **no such probe and logs no such warning**. It calls the
same platform `atimeOf` helper inside its polling loop, so it shares the
identical blind spot on a host where last-access updates are disabled or
the filesystem is mounted `noatime` — but nothing checks for that
condition at startup, and nothing tells you it's happening. Point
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
a normal response (see `apps/api/src/routes/agents.ts`). The agent (`agent/main.go`)
treats 410 as "revoked": it stops every running sensor and then blocks
indefinitely rather than exiting, so a service manager cannot crash-loop it
back into the same state. It deliberately does **not** remove itself — a
compromised console being able to erase agents and their evidence remotely
would be worse than an idle process. Actually removing the agent from a
host is a separate, local action: run the same binary with `--uninstall`
(removes the systemd unit on Linux, or the Windows service via the SCM).
To bring a retired agent back into service, re-enroll it: `--server <url>
--enroll <token>`.

**3. A sensor needs a reporting token; you don't have to supply one.**
Every sensor kind reports its detections against a token id. A sensor
config with no `token_id` used to run, listen, and detect — and be heard
from nowhere, because the incident-ingest endpoint rejects an empty token
id. `PUT /api/v1/agents/:id/sensors` now resolves this at save time
(`apps/api/src/routes/agents.ts`): if a sensor's `config.token_id` is
missing or blank, the API provisions a `honeypot`-type token for it in the
same transaction (memoed `<hostname> · <sensor kind>`) and stores that id
back into the sensor's config. If you *do* supply a `token_id`, it must
name an existing, active token, or the whole sensor-set save is rejected
with a 400 — the field exists so several sensors can deliberately share
one token, not so you have to mint one by hand for every sensor.

![The agents page: fleet status, sensor chips, release binaries and signing keys](img/console-agents.png)

## Enrollment

An agent needs a server URL and an enrollment token to register. Two kinds
of enrollment token work:

- A single static token from the `F0_ENROLLMENT_TOKEN` environment
  variable on the API — simple, but shared by every install and only
  revocable by rotating the env var.
- A **managed enrollment token** (`f0et_...`), created from the console.
  These are per-installation, labeled, optionally expiring, and tracked
  (use count, last-used time) — and can be deleted individually to revoke
  just that install (`apps/api/src/enrollment.ts`).

`POST /api/v1/agent/enroll` accepts either kind, checks it, and returns an
`agent_id` plus a per-agent `agent_key`. The console's
"add agent" screen renders this as a copyable one-liner using whichever
token you generated, for example:

```sh
# Linux
curl -fLO -H 'authorization: Bearer <enrollment-token>' \
  https://console.example.com/api/v1/agent-releases/f0-deception-agent-linux-amd64 \
  && chmod +x f0-deception-agent-linux-amd64 \
  && sudo ./f0-deception-agent-linux-amd64 \
       --server https://console.example.com --enroll <enrollment-token> --install
```

```powershell
# Windows (elevated PowerShell)
.\f0-deception-agent-windows-amd64.exe --server https://console.example.com `
  --enroll <enrollment-token> --install
```

`--install` does the platform-appropriate thing and then exits — it does
not itself run the agent loop:

- **Linux** (`agent/install_linux.go`): writes a systemd unit to
  `/etc/systemd/system/f0-deception-agent.service` and runs `systemctl
  daemon-reload && systemctl enable --now f0-deception-agent`. The unit
  hardens the process (`NoNewPrivileges=yes`, `ProtectSystem=full`) while
  leaving the state directory and the binary's own directory writable —
  the latter because self-update replaces the executable in place, and a
  read-only binary directory makes that impossible. The unit starts the
  binary at the path `--install` was run from, as root, and `--install`
  does not move it or change its owner or mode. Before you run
  `--install`, put the binary in a directory of its own that root owns and
  nobody else can write (for example `install -d -m 755 -o root -g root
  /opt/f0-deception` and `install -m 755 -o root -g root
  f0-deception-agent /opt/f0-deception/`), and run it from there: whoever
  can write the binary or its directory runs code as root at the next
  start.
- **Windows** (`agent/install_windows.go`, `agent/service_windows.go`):
  connects to the Windows Service Control Manager and creates a real
  service running as `LocalSystem`, with automatic-restart recovery
  actions (10s/30s/60s backoff on crash). Re-running `--install` replaces
  an existing installation rather than failing, so the one-liner is
  idempotent. The running binary detects it was launched by the SCM and
  answers service control requests (`isWindowsService()` /
  `runAsService()` in `agent/main.go`) instead of running as a plain
  foreground process.

Uninstalling either service is `--uninstall` on the same binary.

### Enrolling a host that is already enrolled

An enrollment token alone cannot take over a host that already has an agent
record. Enrolling under such a hostname answers `409 hostname_enrolled`, and
the agent logs this and exits:

```text
Enrollment refused: An agent named <hostname> is already enrolled. Ask an operator to choose "Allow re-enrollment" for it in the console, then enroll again within one hour.
```

This is what you see when you reinstall an agent on a host whose record is
still in the console. To let it through:

1. On the Agents page, click that host's row to open its drawer and choose
   **Allow re-enrollment** there (the operator or admin role). The drawer
   and the row show until when the window is open: one hour.
2. Run the enrollment one-liner on the host again within that hour.

One enrollment in the window replaces the agent's key and closes the
window; the old key stops working at once. If you did not reinstall that
host, a `409` means someone holding an enrollment token tried to take its
place: the console raises `agent_enroll_refused` (see
[Sensor state and alerts](#sensor-state-and-alerts)) and the audit log
records the attempt.

The comparison ignores letter case, surrounding spaces and one trailing
dot. A hostname containing whitespace, control, format, private-use or
unassigned characters is refused with `400`. A refused enrollment does not
use up a managed enrollment token. A retired agent's record is deleted, so
its host enrolls as new with no window needed.

## Sensor kinds

Six sensor kinds are registered (`agent/main.go`, `sensors.Register(...)`).
Each is looked up by its `kind` string, which must match exactly what the
console sends — an unrecognized kind is logged and skipped rather than
failing the whole agent (`agent/internal/sensors/sensors.go`).

Every sensor's `config` also carries a `token_id` (see limitation 3 above),
in addition to the fields below. All config values are read defensively —
a missing or wrong-typed field falls back to a default rather than
crashing the sensor.

| Kind | File | Config fields | Notes |
|---|---|---|---|
| `ssh` | `agent/internal/sensors/ssh.go` | `port` (default `2222`), `banner`: the identification line it sends (default `SSH-2.0-OpenSSH_9.6`; a value without the `SSH-2.0-` prefix gets it, and the prefix is never sent twice; a value that holds a control character, is longer than 200 bytes or is empty is not one a client accepts, so the default is sent instead and the agent's log says why) | Accepts *any* password for *any* user — that's the point — and captures the attempted credentials plus, on interactive login, the command and environment. The password goes to the console's credential vault; the agent log records the username, the password's length and the commands, never the password. Each connection gets 30 seconds idle and 300 seconds in total. |
| `http_login` | `agent/internal/sensors/httplogin.go` | `port` (default `8081`), `app_name` (default `Router Admin`), `alert_on_get` (bool, default `false`) | Serves a fake login form; a `POST /login` always reports the attempt and returns 503. With `alert_on_get: true`, a plain page view alerts too — off by default so a scanner's GET doesn't also fire. |
| `smb` | `agent/internal/sensors/smb.go`, `smb1.go` | `port` (default `445`) | Answers SMB2 and SMB1 negotiation (a non-SMB payload is reported as a probe, a negotiation as an incident of its own), then runs one NTLM challenge round in session setup and refuses the logon. A client that authenticates with NTLM (SMB2, or SMB1 with extended security) is captured as username, domain, workstation and its NTLM response as a hashcat line scored against the challenge the sensor issued; an SMB1 client using legacy security is captured as username, domain and the password bytes it sent. The hashcat line goes to the console's credential vault. Not captured: Kerberos, and anything after the logon (shares and files are not emulated). |
| `rdp` | `agent/internal/sensors/rdp.go`, `rdp_credssp.go` | `port` (default `3389`) | **Known issue: connections from standard RDP clients are not reported yet.** The handler reads the first byte after the TPKT header as the X.224 PDU type (`0xe0`), where a conforming client (`mstsc`, FreeRDP, the common scanners) sends the length indicator first and the type second. Such a connection is closed without an incident, so nothing below happens for it. A sender that puts `0xe0` first is reported as a `connection_request` with its source address and the security it asked for, and answered with a connection confirm; if it asked for NLA it is taken into TLS with a self-signed certificate made when the sensor starts, and its CredSSP NTLM exchange is captured (username, domain, workstation and the NTLM response as a hashcat line, to the credential vault). The username from a `mstshash` cookie is not reported. No session is emulated after authentication. Until this is fixed, do not rely on the `rdp` sensor to see RDP connection attempts; the `smb` and `ssh` sensors are not affected. |
| `planted_credential` | `agent/internal/sensors/planted.go` | `path` (**required**), `label` (default: `path`), `content` (default: a canned bait file), `interval_seconds` (default `5`) | Writes a bait file (creating parent directories as needed) if it doesn't already exist, then polls its access/modification signature. Any access — read or write — reports a high-severity trigger; a deletion reports once and the sensor stops (re-plant to resume). Subject to limitation 1 above. |
| `file_watch` | `agent/internal/sensors/filewatch.go` | `path` (**required**), `label` (default: `path`), `interval_seconds` (default `5`), `watch_atime` (bool, default `true`) | Watches an *existing* file you did not create (`/etc/shadow`, a browser cookie store, a KeePass database) for any change to its modification time, and — unless `watch_atime` is set to `false` — its access time. Same read-detection caveat as `planted_credential`. |

### Server personas (`smb` and `rdp`)

A persona (`agent/internal/sensors/persona.go`) is a coherent bundle of
everything the `smb` and `rdp` sensors advertise about the host they are
pretending to be — native OS string, NetBIOS/LanMan version fields, and
DNS suffix — so that no one wire field can contradict another (the defect
this replaced was a Samba server reporting a Windows build number that
never existed, with its NetBIOS domain equal to its own computer name).
`Resolve(cfg, kind)` builds an `Identity` from three config keys, each
read defensively with a default:

- `persona` — which shipped persona to use; defaults to
  `windows-server-2019`.
- `domain` — the NetBIOS/DNS domain the host claims to belong to;
  defaults to `WORKGROUP`.
- `hostname` — the host's own name; defaults to the agent's own
  hostname.

Four personas ship (`Personas()` in `persona.go`): `windows-server-2019`,
`windows-server-2022`, `windows-11`, and `samba-ubuntu-2204`. The Samba
persona sets no version block at all (`HasVersion: false`), matching real
Samba, which never sends `NTLMSSP_NEGOTIATE_VERSION`. An unrecognized
`persona` value falls back to the default and logs a message rather than
failing the sensor.

Setting `domain` to a real Active Directory domain name is what makes
these honeypots convincing inside an enterprise: a server claiming
membership in a domain that is not the intruder's own is discounted
immediately, while `windows-server-2019` inside `WORKGROUP` reads as
just another unmanaged box.

One limitation is intentional and recorded here so it isn't "fixed" by
accident: Windows has shipped with SMB1 disabled by default since 2017,
so a host that answers SMB1 while claiming a modern Windows persona is
mildly implausible. The SMB1 path (`agent/internal/sensors/smb1.go`)
exists deliberately anyway, because it is what captures NTLMv1 responses
from legacy clients that still speak it.

### Known protocol gaps

Three defects in the SMB and NTLM wire encodings are known and deliberately
deferred, not overlooked. All three predate the persona work. They are
recorded here because a honeypot whose whole premise is "no wire field may
lie about another" should not keep its own known lies in a private file.

- **SMB2 negotiate response field layout is off by eight bytes.**
  `buildSMB2NegotiateResponse` (`agent/internal/sensors/smb.go`) writes
  `SecurityBufferOffset`/`SecurityBufferLength` at body offsets 48 and 50,
  where MS-SMB2 2.2.4 places `ServerStartTime`; the real fields at 56 and 58
  are left zero. A conformant client therefore sees no security buffer.
  Capture still works, because clients send their own NTLM NEGOTIATE
  regardless of what the negotiate response advertises.
- **The SMB1 legacy negotiate response omits `DomainName`.** The spec
  (MS-CIFS 2.2.4.52.2) puts a null-terminated `DomainName` after the
  challenge key; `agent/internal/sensors/smb1.go` sends only the key. If it
  is added it should carry the identity's NetBIOS domain (`id.NBDomain`),
  not a constant.
- **The NTLM CHALLENGE sets neither `TARGET_TYPE_DOMAIN` nor
  `TARGET_TYPE_SERVER`.** Real servers set one of the two to describe what
  `TargetName` holds; `BuildChallenge` (`agent/internal/sensors/ntlm.go`)
  sets neither.

## Configuration delivery and generation restarts

Sensor configuration is fleet-managed from the console, not from local
files or environment variables on the host. `PUT
/api/v1/agents/:id/sensors` replaces the agent's sensor rows in the
database; every subsequent `POST /api/v1/agent/heartbeat` response
includes the current sensor list (kind, enabled, config) alongside the
poll interval and any pending one-shot token deployments
(`apps/api/src/routes/agents.ts`).

The console admits 300 heartbeats a minute per source address. Agents
behind one address (a NAT, or a proxy the API does not trust through
`F0_TRUSTED_PROXIES`) share that budget: at the default interval of 60
seconds about 300 agents fit, at 5 seconds 25. An agent answered `429`
logs "heartbeat failed (429)", keeps its sensors running as they are,
does not read `Retry-After`, and tries again after its usual interval;
deployment results not yet delivered go with a later heartbeat. If it
stays refused, the console counts it offline and, if it has an enabled
sensor, raises `agent_silent` after 5 minutes. See the rate-limit table in
[`docs/SECURITY-OVERVIEW.md`](SECURITY-OVERVIEW.md#rate-limits).

On each heartbeat, the agent deep-compares the delivered sensor set against
what it's currently running — kind, `enabled`, and the full config object,
not just kind and enabled (`specsEqual` in `agent/main.go`; a config-only
edit, such as a changed port or token id, must still trigger a restart).
If anything differs, it starts a **new generation**: the previous
generation is cancelled and given up to ten seconds to release its ports
before the new one binds them (`shutdownGrace` in
`agent/internal/sensors/sensors.go`) — otherwise a config change would
routinely fail with "address already in use" as the old listener held the
port a moment longer than the new one waited.

## Sensor state and alerts

Each heartbeat reports, for every sensor the agent runs, its state —
`running`, or `failed` with the error — and how many times a connection
handler has panicked. The Agents page shows each sensor as "running",
"failed" (with the error text) or "unknown", and its panic count when it
is above zero. An agent from before this release reports nothing, and its
sensors show "unknown". Beside the state is the time it was reported. It
is marked "old" when it is more than five minutes behind the agent's last
heartbeat: the agent is still heard from but has stopped reporting that
sensor, so the state shown may no longer hold. An agent reports at most 64
sensors a heartbeat, the most the console lets you configure for one
agent; one that somehow runs more logs how many it left out.

The honeypots are built to survive hostile input: every connection handler
and every sensor's start runs under a panic guard, so a panic is logged
with its stack, counted, and closes only that connection. Each TCP
honeypot serves at most 128 connections at once and gives each 60 seconds
in total; the HTTP login honeypot reads at most 64 KiB of a form.

The console raises five system alerts about the fleet, through the alert
channels ([`docs/ALERTING.md`](ALERTING.md#system-alerts)):

| Code | Raised when | Severity |
|---|---|---|
| `agent_silent` | An agent with at least one enabled sensor has sent no heartbeat for 5 minutes (counted from the console's start when that is later) | high |
| `agent_recovered` | That agent sends heartbeats again | low |
| `sensor_failed` | A sensor turns `failed`, its error changes while failed, or its panic count rises (after the agent or a configuration change restarted its sensors, which start counting again: any panic it counts). Several sensors of one kind failing on one host arrive as one alert | high |
| `agent_report_refused` | The agent reported a token it was not given (see [Trigger spool](#trigger-spool)) | high |
| `agent_enroll_refused` | An enrollment under an already enrolled hostname was refused | medium |

A sensor that stays failed does not alert again every hour; a new error or
a new panic does.

## Trigger spool

A sensor never talks to the console itself. Every trigger is first written
to a spool directory on the host, and a single sender goroutine delivers
the spool to `POST /api/v1/incidents`, deleting each file only once the
console has answered for it (`agent/internal/spool/spool.go`, wired up in
`runAgent` in `agent/main.go`). An attacker who cuts the host off from the
console delays the evidence; they do not erase it.

**Where it lives.** `<state dir>/spool/`, directory `0700`, files `0600`:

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

**Files.** One file per trigger, named `<unix nanoseconds, 19
digits>-<8 hex>.json` so that name order is time order. The content is
the incident body exactly as it is posted, including its `eventId`; every
retry reuses that id, so the console deduplicates a report that arrived
but whose answer was lost. Files are written to a temp file, synced and
renamed, so a crash leaves either the whole file or a `*.tmp` that the
next start removes. When the spool is read back, only regular files
matching that exact name pattern are touched; symlinks are not followed.

**Sending.** Oldest first, one at a time. A `Done` answer (2xx, or a
definitive 4xx such as 400, 404, 413, 422) deletes the file. A `422` means
the console refused the report because its token was not given to this
agent (by one of its sensors or a deployment); the agent logs
`report refused by the console (token not assigned to this agent);
dropped` and the event is gone. That happens to triggers spooled for a
sensor removed before the console was upgraded, to triggers for a token
that was hard-deleted, and to an agent whose key is being used to report
tokens that are not its own.

**Deleting a honeypot token raises a false alarm** if an agent still has
triggers for it in its spool, or a sensor that still uses it: each such
report is refused with `422`, recorded in the audit log, and raises a
high-severity `agent_report_refused`. Both are bounded: the audit log
gets at most one row a minute for each agent and token, and at most five
a minute for each agent, and the next row written for that agent counts
the refusals that got none (`suppressed`); the alert is raised at most
once an hour for each host name. Before you delete such a token
(**delete permanently** in its drawer, `?hard=true` in the API), remove or re-point
the sensor first and let the agent take the change at its next heartbeat;
otherwise expect the alert and dismiss it. Revoking the token instead
raises nothing: the agent's reports for it answer `404` and are dropped. Anything
else — no answer, 401, 403, 408, 429, 5xx — keeps it and retries after a
delay that starts at 1 s and doubles to 60 s, with ±20 % jitter, or after
the console's `Retry-After` when it sends one. When the console is up the
only added latency is the file write. A file that is not valid JSON is
deleted and its name logged; a file the agent cannot read is skipped and
logged once, and tried again an hour later.

**Limits.** These are Go constants; the agent takes no environment
variables for them.

| Limit | Value |
|---|---|
| Files | 10 000 |
| Total size | 20 MiB |
| Age | 7 days (checked at start and hourly; older files are dropped and the count logged) |
| One trigger | 64 KiB (a larger one is refused and counted as dropped) |

**Overflow.** At a limit the spool keeps the oldest triggers and drops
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

**Disk full.** If a trigger cannot be written, it goes to a 256-slot
in-memory queue that the same sender drains after the files; the failure
is logged at most once a minute. A full queue counts as overflow.
Triggers in that queue are lost if the agent stops, and the agent logs how
many when it does.

**It holds captured credentials in clear.** The spool stores what the
sensors capture: `ssh` keeps attempted usernames and plaintext passwords,
`smb` keeps NTLM responses as hashcat lines, `http_login` keeps
usernames. The console moves those credentials into its encrypted vault
when it receives them; the spool, until then, does not. It sits in the
same directory as the agent key. Treat the state directory, and any backup
of it, as you would the key.

**Windows access list.** `mkdir` modes mean nothing on Windows: a
directory under `%PROGRAMDATA%` normally inherits an access list that lets
every local user read it. On every start the agent therefore replaces the
state directory's access list with a protected one (nothing inherited)
granting full control to `NT AUTHORITY\SYSTEM`, `BUILTIN\Administrators`
and the account the agent runs as, passed down to the spool and every file
(`RestrictDir` in `agent/internal/config/statedir_windows.go`). If that
fails the agent refuses to start (`load state: cannot restrict access to
the state directory ...`) rather than keep its key or captured credentials
where other accounts may read them; the console then shows the agent
offline. The usual cause is an agent started by an account that is neither
SYSTEM nor an administrator in an elevated prompt. `--uninstall` still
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

**Clearing it by hand.** Stop the agent first — it holds counts in memory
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

**Retired agents.** When the console answers a heartbeat with 410 the
sender stops with the sensors and the spool stays on disk. A re-enrolled
agent sends it. A retired agent that stays idle keeps pruning hourly, so
the files, and the credentials in them, are deleted once they pass 7 days;
to remove them sooner, delete them by hand as above.

## Signed self-update

If `F0_UPDATE_MANIFEST_URL` is set, the agent checks for an update once
per heartbeat cycle (`agent/main.go`, `agent/internal/update/fetch.go`).
The manifest is a small JSON document naming a version and per-artifact
checksums, signed with an Ed25519 private key; the agent verifies the
signature against a public key **embedded in the binary at build time**
before trusting anything in it (`VerifyManifest` in
`agent/internal/update/update.go`). Only after the manifest verifies does
it fetch the named artifact for the current platform (matched by a
`f0-deception-agent-<os>-<arch>[.exe]` key — `releaseArtifactName()`) and
check that download's SHA-256 against the matching entry in the verified
manifest, inline in `FetchAndApply` itself (`agent/internal/update/fetch.go`),
before staging it over the running binary and re-executing. A manifest that
doesn't verify, or a download that doesn't match, is discarded and logged;
the agent keeps running its current version.

**Updates only move forward.** The agent applies a verified manifest only
when its version is higher than the one it runs. A version is one to four
dot-separated numbers of up to nine digits, with an optional leading `v`
(`v1.4`, `1.4.0`); parts are compared as numbers, and a missing part counts
as zero. If either version does not have that form the update is refused.
An older or equal signed release is therefore never installed, and an
agent built from a development version (a plain `go build` reports
`0.1.0-dev`; a build from a commit between tags, `v1.4.0-3-g<commit>`)
never updates itself: install a release build where you rely on
self-update. The release workflow refuses to build from a tag of any other
form.

**Check the embedded key.** `--version` prints the version and a
fingerprint of the embedded update key, then exits:

```text
$ ./f0-deception-agent-linux-amd64 --version
version v1.4.0
update-key <first 16 hex characters of the SHA-256 of the key>
```

`update-key none` means the binary carries no update key and will never
update; `invalid` means the key it carries cannot be used. Agents built by
the release workflow carry the key derived from the release signing secret;
a binary built by hand carries one only if you embed it
(`docs/INSTALL.md`, "Upgrading the agent fleet").

Note: replacing the binary requires the binary's own directory to be
writable. On Linux under the shipped systemd unit that directory is
explicitly listed in `ReadWritePaths` alongside the state directory — a
tighter `ProtectSystem=strict` (which the unit does not use) would break
this.

## Retirement

See limitation 2 above for the mechanism and the deliberate reasoning
behind it, and [Trigger spool](#trigger-spool) for what happens to
undelivered triggers. In short: retiring stops sensors and idles the process; it is
never a substitute for `--uninstall` run on the host itself.

**The old Windows state file.** Agents enrolled before the state directory
moved to `%PROGRAMDATA%\f0-deception` kept their identity in the enrolling
administrator's profile (`%USERPROFILE%\.f0-deception\agent.yaml`). An
agent that finds that file copies it into the protected state directory,
reads the copy back, and only then deletes the old one (and its directory,
when that leaves it empty). At every start it also deletes an old copy it
left behind earlier, provided it holds the same identity. The service runs
as LocalSystem, whose profile is not the administrator's, so a copy in an
administrator's profile is removed only when that administrator next runs
the binary: delete it by hand, or run the binary once as that account. Until
then it holds the agent's key outside the protected directory.
