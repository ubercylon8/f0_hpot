# Enrollment

## Agent lifecycle

A held agent waits for approval before receiving work. Retirement revokes its key. The service remains installed until removed on the host.

```mermaid
flowchart TD
  Enroll -->|Held| Pending -->|Approved| Active
  Enroll -->|Automatic| Active
  Active --> Retired
```

## Choose an enrollment method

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
`agent_id` plus a per-agent `agent_key`, and `approval`: whether the agent
may run at once (`approved`) or waits for an operator (`pending`).

**Approval.** Each enrollment token says whether the agents it enrolls
wait for approval. A managed token is made holding them (`approval:
"required"`) unless you choose **Approve automatically** (`"auto"`), and
can be switched later (`PATCH /api/v1/enrollment-tokens/:id`); the agents
it already enrolled keep theirs. Tokens made before this release approve
automatically.

The bootstrap token follows `F0_ENROLL_APPROVAL` on the API,
`required` or `auto` (the default); any other value stops the API at
start. An agent that waits is listed under **Waiting for approval** on the
Agents page, raises `agent_pending_approval`, and is given nothing until
someone with `agents:write` approves it (see
[Configuration delivery](configuration.md)).

Approval requires a console session confirmed within the last five
minutes. Confirm with the original key or [identity provider](SSO.md).
When the agent has delivered breadcrumbs, approval also needs `credentials:reveal`
(`403 breadcrumbs_delivered` otherwise), as allowing a re-enrollment
does. Rejecting deletes the agent; its host keeps its files.

The console's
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
  read-only binary directory makes that impossible.

  The unit starts the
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

**An enrollment goes over https.** Every enrollment, from `--enroll`, from
an enrol file (`--enroll-file`, a package's postinstall, the MSI), refuses
a server URL that is not `https://`, unless it is `http://` to the host's
own loopback address (`127.0.0.0/8`, `::1` or `localhost`), and one that
holds a user name or password, a space, a quote, a backslash, a control or
a non-ASCII character (`agent/enrollserver.go`).

The check runs before
anything is sent and before the state directory is touched, and the
refusal names the rule, never the URL or the token. The one-time token and
the agent key it buys therefore never cross a network in clear.
`localhost` is accepted by name and resolved by the host's own resolver; a
host whose hosts file maps it elsewhere is already in an administrator's
hands, but `127.0.0.1` names the loopback address without asking.

An agent
on another host that reaches a console without TLS through a tunnel can
still enroll when the tunnel's end is its own loopback (`ssh -L`). An
agent enrolled earlier over `http://` to another host keeps running and
logs one warning at each start; enroll it again over https to end it
(CHANGELOG, upgrade note 59).

**Each flag once.** The agent refuses a command line that gives a flag
twice (`--server`, `-server` and `--server=` are one flag) or holds an
argument that is neither a flag nor a flag's value, such as `true` after
a bool flag (write `--install`, or `--install=true`).

It exits non-zero
with one line that names the flag or the argument's position, never a
value. Go's flag package would keep a repeated flag's last value, so a
command line built from a value with a quote in it (see [MSI installation](packages.md))
could otherwise name a second server (CHANGELOG, upgrade note 61).

The agent is also published as deb, rpm and MSI packages, which enroll
from a file instead of a command line: see
[Installing from a package](packages.md).

## Enrolling a host that is already enrolled

An enrollment token alone cannot take over a host that already has an agent
record. Enrolling under such a hostname answers `409 hostname_enrolled`, and
the agent logs this and exits:

```text
Enrollment refused: An agent named <hostname> is already enrolled. Ask an operator to choose "Allow re-enrollment" for it in the console, then enroll again within one hour.
```

This is what you see when you reinstall an agent on a host whose record is
still in the console. To let it through:

1. On the Agents page, click that host's row to open its drawer and choose
   **Allow re-enrollment** there. It needs `agents:write`; when the agent
   is delivered breadcrumbs (any `pending`, `planted` or `refused`), it
   also needs `credentials:reveal`, since the new key receives their
   files, which hold their passwords.

   Of the built-in roles only admin
   holds both: an operator is refused with `403 breadcrumbs_delivered`
   and must ask an admin, or retire the agent's breadcrumbs first. The
   drawer and the row show until when the window is open: one hour.
2. Run the enrollment one-liner on the host again within that hour.

One enrollment in the window replaces the agent's key and closes the
window; the old key stops working at once. Under a token that holds its
agents for approval the re-enrolled agent then waits, given nothing (its
sensors stop on that host only) until it is approved; rejecting it deletes
the agent and leaves its breadcrumbs `orphaned`, their files on the host.

An agent re-enrolled on a
system that is not Windows has its enabled `winlog` sensors disabled
(their list kept) and its `ad_account` bindings removed, in the same
transaction; the audit entry says so (`winlog_disabled`). If you did not reinstall that
host, a `409` means someone holding an enrollment token tried to take its
place: the console raises `agent_enroll_refused` (see
[Sensor state and alerts](status.md)) and the audit log
records the attempt.

The comparison ignores letter case, surrounding spaces and one trailing
dot. A hostname containing whitespace, control, format, private-use or
unassigned characters is refused with `400`. A refused enrollment does not
use up a managed enrollment token. A retired agent's record is deleted, so
its host enrolls as new with no window needed.
