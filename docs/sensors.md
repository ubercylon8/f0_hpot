# Sensor reference

Seven sensor kinds are registered (`agent/main.go`, `sensors.Register(...)`).
Each is looked up by its `kind` string, which must match exactly what the
console sends — an unrecognized kind is logged and skipped rather than
failing the whole agent (`agent/internal/sensors/sensors.go`).

Every sensor's `config` also carries a `token_id` (see [agent limitations](AGENT-GUIDE.md)),
in addition to the fields below. All config values are read defensively —
a missing or wrong-typed field falls back to a default rather than
crashing the sensor.

## `ssh`

**Implementation** `agent/internal/sensors/ssh.go`, `ssh_hostkeys.go`, `ssh_refuse.go`, `shell*.go`

**Configuration** `port` (default `2222`); `banner`: the identification line it sends (default `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`, Ubuntu 24.04's OpenSSH package); `hostname`: the shell's host name (default: the agent's host name); `files`: the [decoy files](decoys.md) in the session's home directory

Accepts *any* password for *any* user — that's the point — refuses every public key, and gives the session an emulated shell that reports each command and runs none. See [The `ssh` sensor](ssh.md).

## `http_login`

**Implementation** `agent/internal/sensors/httplogin.go`

**Configuration** `port` (default `8081`), `app_name` (default `Router Admin`), `alert_on_get` (bool, default `false`)

Serves a fake login form; a `POST /login` always reports the attempt and returns 503. With `alert_on_get: true`, a plain page view alerts too — off by default so a scanner's GET doesn't also fire.

## `smb`

**Implementation** `agent/internal/sensors/smb.go`, `smb1.go`, `smb2*.go`

**Configuration** `port` (default `445`); `share`: a share name, 1 to 32 letters, digits, `_` or `-`, the first a letter or digit (default: none); `files`: the [decoy files](decoys.md) on the share; the [persona](personas.md#server-personas-smb-and-rdp) keys

Captures the NTLM exchange of every logon. Without a `share` it then refuses the logon; with one it admits the client as a guest to a read-only share. See [The `smb` sensor](smb.md).

## `rdp`

**Implementation** `agent/internal/sensors/rdp.go`, `rdp_cert.go`, `rdp_credssp.go`

**Configuration** `port` (default `3389`); the [persona](personas.md#server-personas-smb-and-rdp) keys

Reports each X.224 Connection Request, with the user name of its `mstshash` cookie, and captures the NTLM exchange of a client that uses CredSSP (NLA). No session is emulated after authentication. See [The `rdp` sensor](rdp.md).

## `planted_credential`

**Implementation** `agent/internal/sensors/planted.go`

**Configuration** `path` (**required**), `label` (default: `path`), `content` (default: a canned bait file), `interval_seconds` (default `5`), `breadcrumb_id` (set by the console for a [breadcrumb](host-files.md#breadcrumbs)'s file, never typed)

Plants the bait file through the [host writer](host-files.md): created `0600` only where nothing is (a missing parent directory only inside a home), or used as it is when a file already there holds exactly `content`. Any other file at the path is refused (`exists_not_ours`) and left as it is; the refusal is the sensor's error and nothing is watched.

Then polls the file's signature (its access, modification and change times and its size; the change time is the one only the system sets): a read, where the access time alone moved, reports `bait_file_touched` (`access: bait_file_read`), high. A moved change time with the modification time and size as planted, and the bytes checked to be as planted, is a change of the metadata only (mode, owner, access list, attributes; management, backup and antivirus tools usually cause it): it reports `bait_file_metadata_changed`, medium, which the console shows by that name, and the sensor keeps watching.

Different bytes, or a moved modification time, are a modification (a rewrite of the same size with its times put back included), checked through the writer. A file that is no longer the one planted (other bytes, a second link, a link or another kind of file in its place) is reported once as `bait_file_touched` with `access: bait_file_modified` and the writer's refusal (`changed_since_written`, `not_regular`, `exists_not_ours`) in `refusal`; the file is never written over, and the sensor shows failed until the file is as planted again.

A deletion reports `bait_file_deleted` once, the sensor stops and shows failed (`<path> was deleted; the sensor stopped: change the sensor, or disable and enable it, to plant it again`), and a breadcrumb's file is then shown `refused`; the agent does not plant it again by itself.

Changing that sensor in the console, or disabling it and, after the agent's next heartbeat has carried that, enabling it again, plants it again and logs `<path> had been deleted; planted again (the sensors were started again)`. Saving it unchanged does not: an unchanged sensor keeps running as it is ([Configuration delivery](configuration.md)), and a sensor that stopped itself after a deletion is not restarted.

A breadcrumb's file cannot be changed: retire the breadcrumb and plant a new one. An agent restart, and a change of the host's name (which restarts every sensor once), plant it again the same way. A file deleted while the agent was stopped is planted again at its start the same way, with that log line and no incident; one changed while it was stopped makes the sensor fail with the writer's refusal, and no incident. See [Windows read detection limits](AGENT-GUIDE.md).

## `file_watch`

**Implementation** `agent/internal/sensors/filewatch.go`

**Configuration** `path` (**required**), `label` (default: `path`), `interval_seconds` (default `5`), `watch_atime` (bool, default `true`)

Watches an *existing* file you did not create (`/etc/shadow`, a browser cookie store, a KeePass database) for any change to its modification time, and — unless `watch_atime` is set to `false` — its access time. Same read-detection caveat as `planted_credential`.

## `winlog`

**Implementation** `agent/internal/sensors/winlog.go`, `winlog_event.go`, `winlog_map.go`; `agent/internal/winevt`

**Configuration** `tokens`: the `ad_account` tokens it watches, 1 to 64 (the API stores their account names beside them as `accounts`)

Windows only. Reads the Security event log of a domain controller and reports the events that name a decoy account. Listens on no port. See [The `winlog` sensor](winlog.md).

## Validation

The console checks `banner`, `share` and `files` when a sensor set is
saved (`PUT /api/v1/agents/:id/sensors`, `sensorConfigSchema` in
`packages/shared/src/agent.ts`) and refuses the save with `400` naming the
field. `share` and `files` are taken only on `smb` and `ssh` sensors; a
`share` on an `ssh` sensor has no effect.

The agent checks each of them
again, with a log line for each it does not take: a `banner` it cannot
send is replaced by the default, a `share` of another shape is ignored
(which leaves the sensor without a share), and a file that breaks a rule
is dropped.

No honeypot runs a process, opens an outbound connection or executes what
a client sends: every answer is built in the agent's memory from the
sensor's configuration, its persona and a per-sensor seed. The `winlog`
sensor accepts no connection: it reads the event log through
`agent/internal/winevt`, the one package of the agent that calls
`wevtapi.dll`, and runs nothing it reads. The guards are listed in
[`docs/SECURITY-OVERVIEW.md`](agent-trust.md).