# Agent Guide

`agent/` is a Go binary that enrolls with the console, sends a periodic
heartbeat, and runs whatever sensors the console has configured for it. This
guide covers enrollment, installing from a deb, rpm or MSI package, the
sensor kinds and the events they report, the
decoy files a honeypot serves, the keys it keeps, how configuration reaches
a running agent, sensor state and the alerts it raises, the on-disk trigger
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
(removes the systemd unit on Linux, the launchd agent on macOS, or the
Windows service via the SCM), or, for an agent installed from a package,
remove the package. It removes only that: see
[Retirement](#retirement) for what stays on the host.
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
back into the sensor's config. A group's sensor without one gets one the
same way when the group is saved (memoed `group <name> · <sensor kind>`),
shared by every member of the group. If you *do* supply a `token_id`, it must
name an existing, active token, or the whole sensor-set save is rejected
with a 400 — the field exists so several sensors can deliberately share
one token, not so you have to mint one by hand for every sensor.

![The agents page: fleet status, release binaries and signing keys](img/console-agents.png)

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
`agent_id` plus a per-agent `agent_key`, and `approval`: whether the agent
may run at once (`approved`) or waits for an operator (`pending`).

**Approval.** Each enrollment token says whether the agents it enrolls
wait for approval. A managed token is made holding them (`approval:
"required"`) unless you choose **Approve automatically** (`"auto"`), and
can be switched later (`PATCH /api/v1/enrollment-tokens/:id`); the agents
it already enrolled keep theirs. Tokens made before this release approve
automatically. The bootstrap token follows `F0_ENROLL_APPROVAL` on the API,
`required` or `auto` (the default); any other value stops the API at
start. An agent that waits is listed under **Waiting for approval** on the
Agents page, raises `agent_pending_approval`, and is given nothing until
someone with `agents:write` approves it (see
[Configuration delivery](#configuration-delivery-and-per-sensor-restarts)).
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

**An enrollment goes over https.** Every enrollment, from `--enroll`, from
an enrol file (`--enroll-file`, a package's postinstall, the MSI), refuses
a server URL that is not `https://`, unless it is `http://` to the host's
own loopback address (`127.0.0.0/8`, `::1` or `localhost`), and one that
holds a user name or password, a space, a quote, a backslash, a control or
a non-ASCII character (`agent/enrollserver.go`). The check runs before
anything is sent and before the state directory is touched, and the
refusal names the rule, never the URL or the token. The one-time token and
the agent key it buys therefore never cross a network in clear.
`localhost` is accepted by name and resolved by the host's own resolver; a
host whose hosts file maps it elsewhere is already in an administrator's
hands, but `127.0.0.1` names the loopback address without asking. An agent
on another host that reaches a console without TLS through a tunnel can
still enroll when the tunnel's end is its own loopback (`ssh -L`). An
agent enrolled earlier over `http://` to another host keeps running and
logs one warning at each start; enroll it again over https to end it
(CHANGELOG, upgrade note 59).

**Each flag once.** The agent refuses a command line that gives a flag
twice (`--server`, `-server` and `--server=` are one flag) or holds an
argument that is neither a flag nor a flag's value, such as `true` after
a bool flag (write `--install`, or `--install=true`). It exits non-zero
with one line that names the flag or the argument's position, never a
value. Go's flag package would keep a repeated flag's last value, so a
command line built from a value with a quote in it (the MSI's, below)
could otherwise name a second server (CHANGELOG, upgrade note 61).

The agent is also published as deb, rpm and MSI packages, which enroll
from a file instead of a command line: see
[Installing from a package](#installing-from-a-package).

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
   **Allow re-enrollment** there. It needs `agents:write`; when the agent
   is delivered breadcrumbs (any `pending`, `planted` or `refused`), it
   also needs `credentials:reveal`, since the new key receives their
   files, which hold their passwords. Of the built-in roles only admin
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
[Sensor state and alerts](#sensor-state-and-alerts)) and the audit log
records the attempt.

The comparison ignores letter case, surrounding spaces and one trailing
dot. A hostname containing whitespace, control, format, private-use or
unassigned characters is refused with `400`. A refused enrollment does not
use up a managed enrollment token. A retired agent's record is deleted, so
its host enrolls as new with no window needed.

## Installing from a package

Each release publishes, beside the binaries, packages of the same
binaries, byte for byte (`<version>` is the release tag without its `v`):

- `f0-deception-agent-<version>-linux-amd64.deb` and `-linux-arm64.deb`;
- `f0-deception-agent-<version>-linux-amd64.rpm` and `-linux-arm64.rpm`;
- `f0-deception-agent-<version>-windows-amd64.msi`.

macOS has no package. A package holds no token, no key and no server
address, so one file serves every console: it enrolls from an **enrol
file** your deployment tooling writes on the host. The console's **Add
agent** dialog shows that file, with its own address and the token, and
the install commands on its **Package** tab. There is no apt or dnf
repository: install the file you downloaded.

### The enrol file

```text
F0_AGENT_SERVER=https://console.example.com
F0_AGENT_ENROLL_TOKEN=<enrollment-token>
```

It is data, never code: only the agent reads it (`agent/enrollfile.go`),
and no package script sources it. The rules:

- UTF-8 without a byte-order mark (the values are ASCII, so an ASCII
  file is one), LF or CRLF line endings, at most 4096 bytes. A file that
  starts with a byte-order mark, holds a NUL byte (UTF-16, which Windows
  PowerShell's `>` and `Out-File` write) or is not valid UTF-8 is
  refused. Blank lines and lines starting with `#` are skipped.
- Every other line is `KEY=VALUE`. The keys are exactly `F0_AGENT_SERVER`
  and `F0_AGENT_ENROLL_TOKEN`, each at most once; any other key is
  refused. The token is required. The server may be left out when
  `--server` gives it, and when both give one they must be the same.
- A value is taken as written: no quote is stripped and nothing is
  expanded. A value that is empty, or holds a quote, `$`, a backtick, a
  backslash, whitespace, a control or a non-ASCII character, is refused
  rather than misread. A refusal names the line and the problem, never
  the value.
- On Linux and macOS the file must be a regular file, not a symbolic link, owned by
  root or by the account the agent runs as, with no permission for group
  or others: mode `0600`. A file with mode `0644` is refused, naming its
  mode. On Windows neither its owner nor its access list is checked: keep
  it where only administrators can read it.
- The agent never writes or removes the file. The deb and rpm postinstall
  removes it after a successful enrollment, or unused on a host enrolled
  already, and keeps it after a failure; the MSI never removes it, so your
  tooling does.

The server must be https, or http to the host's loopback address, as for
every enrollment ([Enrollment](#enrollment)).

### `--enroll-file` and `--package-managed`

`--enroll-file <path>` enrolls with the file's server and token and then
**exits**: unlike `--enroll`, it does not go on to run the agent, since a
package script or an installer's action must return before the service
starts the agent. With `--install` it goes on to install the service, as
`--enroll` does. `--enroll` and `--enroll-file` together are refused. The
token is never on a command line, so it is in no process listing or shell
history.

`--package-managed` is how the packaged service runs the agent. Such an
agent never updates itself, even with `F0_UPDATE_MANIFEST_URL` set (it
logs once that updates come from the package manager): the package
manager owns the binary, and a binary replaced behind it would no longer
be the one the package database lists. `--install` and `--uninstall` are
refused with it; remove the package instead. Upgrade a packaged agent by
installing the later package.

### Linux: deb and rpm

Write the enrol file first, then install the package:

```sh
sudo install -d -m 0700 -o root -g root /etc/f0-deception-agent
# write /etc/f0-deception-agent/enroll.env, owned by root, mode 0600
sudo apt install ./f0-deception-agent-<version>-linux-amd64.deb    # Debian, Ubuntu
sudo dnf install ./f0-deception-agent-<version>-linux-amd64.rpm    # RHEL, Rocky, Fedora
```

The package installs `/usr/bin/f0-deception-agent`, the unit
`/usr/lib/systemd/system/f0-deception-agent.service` and the directory
`/etc/f0-deception-agent` (`0700`, root; the postinstall sets that owner
and mode on a directory your tooling made first). The unit runs
`/usr/bin/f0-deception-agent --package-managed` as root with
`Restart=always`, `RestartSec=10`, `Environment=HOME=/root`,
`NoNewPrivileges=yes`, `ProtectSystem=full` and
`ReadWritePaths=-/root/.f0-deception`: unlike the one-liner's unit, the
binary's directory is not writable, since this agent never replaces its
binary. The state directory is `/root/.f0-deception`, the one the
one-liner uses when run as root, so a host moves between the two without
enrolling again.

What the postinstall does (`agent/packaging/scripts/postinstall.sh`):

- **The host is enrolled already** (`/root/.f0-deception/agent.yaml`
  exists): it never enrolls again, which would replace the agent's
  identity. An `enroll.env` found there is removed unused, saying so. On
  an upgrade it runs `systemctl try-restart`, which restarts the service
  only if it was running.
- **`/etc/f0-deception-agent/enroll.env` exists:** it runs
  `HOME=/root /usr/bin/f0-deception-agent --enroll-file /etc/f0-deception-agent/enroll.env`.
  After a success it removes the file and runs `systemctl enable --now
  f0-deception-agent`. After a failure the package stays installed (the
  install exits 0), the file is kept for a retry and the service stays
  off; the agent's reason is printed above the script's line, never the
  token, and the script prints the command that retries:

  ```sh
  HOME=/root /usr/bin/f0-deception-agent --enroll-file /etc/f0-deception-agent/enroll.env \
    && rm -f /etc/f0-deception-agent/enroll.env && systemctl enable --now f0-deception-agent
  ```

- **Neither:** the package is installed, the service left off, and the
  script prints how to write the file and the same command.
- **No systemd** (a container: no `/run/systemd/system`): the script calls
  no `systemctl` itself. On an enrolled host and after a successful
  enrollment it says to start `/usr/bin/f0-deception-agent
  --package-managed` with the host's init system; after a failed
  enrollment, and when there is no file, it prints the same retry command
  as with systemd, whose last step, `systemctl enable --now`, such a host
  replaces with its own init system.

No script makes a network call; the agent's enrollment is the only one.

**Golden images.** Do not enroll a host you are about to capture as an
image: every clone would share its identity, the agent key included, and
the console would see one agent. A package installed while an image is
built enrolls then if an `enroll.env` is present, systemd or not. Build
the image with the package and no `enroll.env` (or with no package), and
let each clone's first boot write the file and enroll; an image enrolled
by mistake must have its state removed (`/root/.f0-deception`, or
`%PROGRAMDATA%\f0-deception` and the enrolled marker on Windows) and the
agent retired in the console before it is captured.

**Upgrading.** Install the later package (`apt install ./<later>.deb`,
`dnf install ./<later>.rpm`, or your fleet tooling's equivalent). The
state is kept, the agent is not enrolled again, and the service is
restarted only if it was running.

**Removing.**

- `apt remove` and `dnf remove` (`rpm -e`) disable and stop the
  package's service (`systemctl disable --now`; the one-liner's is left
  alone, below), remove the binary and the unit, and keep
  `/root/.f0-deception`.
- `apt purge` also removes `/etc/f0-deception-agent` (with any
  `enroll.env` in it) and the state directory `/root/.f0-deception`: the
  agent's key and identity, its key store and any spool not yet sent. It
  never deletes the files the agent wrote on the host (breadcrumbs,
  deployments, planted credentials): it counts those
  `keys/host-writes.json` lists and, when there are any, prints a
  `WARNING` that they stay where they are. Once the state is gone nothing
  lists them, so retire the agent's breadcrumbs and deployments in the
  console first, wait until they show `retired`, then retire the agent
  and purge ([Retirement](#retirement)).
- rpm has no purge: an erase keeps `/root/.f0-deception`, printing how
  many files it lists, and an `enroll.env` left in `/etc/f0-deception-agent`,
  printing that it holds a token; remove them by hand.

**Moving from the one-liner to a package.** The one-liner's unit,
`/etc/systemd/system/f0-deception-agent.service`, has the packaged unit's
name and takes precedence over it. On such a host the package never
starts, restarts, enables, stops or disables that service, never enrolls
again, and a purge keeps the state that service's agent uses; each script
says so. To move the host to the package:

```sh
grep HOME= /etc/systemd/system/f0-deception-agent.service   # must be HOME=/root
sudo apt install ./f0-deception-agent-<version>-linux-amd64.deb   # or dnf install ./….rpm
sudo f0-deception-agent --uninstall                     # removes the one-liner's unit
sudo systemctl enable --now f0-deception-agent          # the packaged unit, same state
```

`--uninstall` is allowed here because the command line does not carry
`--package-managed`. If the one-liner's unit names another `HOME`, its
agent's state is in that directory's `.f0-deception`: move it to
`/root/.f0-deception` before you enable the packaged unit, or the agent
starts unenrolled. The one-liner's binary stays where you put it; delete it
by hand.

The scripts tell the one-liner's unit by its `ExecStart`, which never
runs the agent with `--package-managed`. A unit at that path whose
`ExecStart` does is a copy of the packaged unit, which `systemctl edit
--full f0-deception-agent` writes there to customise it (a proxy
variable, say): the package treats it as its own, so an upgrade restarts
the service, a removal stops it and a purge removes the state, as without
it. The copy is yours and stays after a removal; customise with
`systemctl edit f0-deception-agent` (a drop-in) instead and it never
shadows a later package's unit.

**Moving from a package to the one-liner.** Nothing guards this
direction: `--install` run on a host the package installed, even with
`/usr/bin/f0-deception-agent`, writes the one-liner's unit over the
packaged one, and the package then stands aside as above. Remove the
package first, keeping the state, then install the one-liner's binary,
which uses the same state and does not enroll again:

```sh
sudo apt remove f0-deception-agent    # or dnf remove; not purge: the state stays
sudo install -m 0755 f0-deception-agent-linux-amd64 /usr/local/bin/f0-deception-agent
sudo HOME=/root /usr/local/bin/f0-deception-agent --install
```

The unit `--install` writes runs the binary from where it is, and an
agent that updates itself replaces it there.

### Windows: the MSI

From an elevated PowerShell, or a deployment tool running as SYSTEM, in
a directory only administrators can read:

```powershell
Set-Content -LiteralPath 'C:\<path>\enroll.env' -Encoding ascii -Value `
  'F0_AGENT_SERVER=https://console.example.com', 'F0_AGENT_ENROLL_TOKEN=<enrollment-token>'
$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList `
  '/i "f0-deception-agent-<version>-windows-amd64.msi" /qn SERVER=https://console.example.com ENROLL_TOKEN_FILE="C:\<path>\enroll.env"'
if (0, 3010, 1641 -contains $p.ExitCode) { Remove-Item -LiteralPath 'C:\<path>\enroll.env' }
```

Write the file as ASCII, as above, or as UTF-8 without a byte-order mark
(`[IO.File]::WriteAllText($path, $text, [Text.UTF8Encoding]::new($false))`).
Windows PowerShell 5.1's `>`, `Out-File` and `Set-Content -Encoding UTF8`
write UTF-16 or a byte-order mark, which the agent refuses, and msiexec
only reports 1603. msiexec succeeds with 0, or with 3010 or 1641 when a
reboot is required or started: delete the file on any of the three.
Quote every path inside the argument string, as above: msiexec splits an
unquoted path at its first space.

- It installs `%ProgramFiles%\f0_hpot\f0-deception-agent.exe` and
  registers the service `f0-deception-agent`: LocalSystem, automatic
  start, run with `--package-managed`.
- **Without `SERVER` and `ENROLL_TOKEN_FILE`** the service is registered
  and not started: an agent that is not enrolled cannot run. An install
  with no command line (Group Policy software installation, say) is one.
  Enroll afterwards, as SYSTEM or from an elevated prompt (a startup
  script, say), with the installed exe, then start the service once; the
  agent then writes the enrolled marker and later upgrades start it:

  ```powershell
  & "$env:ProgramFiles\f0_hpot\f0-deception-agent.exe" --server https://console.example.com --enroll-file 'C:\<path>\enroll.env'
  if ($LASTEXITCODE -eq 0) { Remove-Item -LiteralPath 'C:\<path>\enroll.env'; sc.exe start f0-deception-agent }
  ```
- **With both**, a deferred custom action runs as SYSTEM once the exe is
  installed: `"<install dir>\f0-deception-agent.exe" --package-managed
  --server "[SERVER]" --enroll-file "[ENROLL_TOKEN_FILE]"`. After it, the MSI writes the
  enrolled marker (below), then registers and starts the service. The token is read from the file
  only, so it is on no command line and in no msiexec log; `SERVER` and
  the file's path are in the log. The file need not name the server; when
  it does, it must be exactly `SERVER`. Neither property may hold a `"`:
  one closes its quoted argument and could append flags, and the agent
  refuses a command line that gives a flag twice or holds an argument
  that is not a flag (a second `--server` would otherwise win), and, run
  with `--package-managed`, refuses `--install` and `--uninstall`, so
  such an install fails with 1603 and enrolls nothing.
- **A failed enrollment fails the install** (exit code 1603), which is
  rolled back: no service and no exe are left. msiexec does not show the
  agent's reason. To see it, run the same enrollment by hand from an
  elevated prompt with the release's exe:
  `.\f0-deception-agent-windows-amd64.exe --server https://console.example.com --enroll-file 'C:\<path>\enroll.env'`.
  If that run succeeds, the host is enrolled: install the MSI as for a
  host enrolled before (below), without `SERVER`.
- **There is no rollback of a successful enrollment.** If a step after
  the enrollment fails (registering or starting the service, for
  example), the install is rolled back, but the agent's state in
  `%PROGRAMDATA%\f0-deception` and its record in the console stay, and the
  enrollment counts as a use of the token. A retry with `SERVER` then
  enrolls again and fails with 1603 (`409 hostname_enrolled`). Either
  install the MSI without `SERVER` and run `sc.exe start
  f0-deception-agent` once, as for a host enrolled before (below), which
  keeps that enrollment; or retire the agent in the console, delete
  `%PROGRAMDATA%\f0-deception`, and install again with `SERVER` and a
  token that is still valid.
- **The token file** is the operator's: the MSI leaves it as it was, so
  delete it once msiexec succeeds, as above, and keep it after a failure
  for a retry. The enrollment runs only on an install given both
  properties on a host with no enrolled marker: never on a repair, and
  never on a host the marker says is enrolled.
- `SERVER` and `ENROLL_TOKEN_FILE` are not secure properties, so they take
  effect only when an administrator or SYSTEM runs the install. `SERVER`
  must be https, or http to the host's loopback address.

**Upgrading.** Run the later MSI with no property
(`msiexec /i "f0-deception-agent-<later>-windows-amd64.msi" /qn`). It
replaces the earlier version, keeps the state, never enrolls again, and
starts the service when the host's agent is enrolled, even if an
administrator had stopped it (a deb or rpm upgrade leaves a stopped
service stopped). It knows that by the
**enrolled marker**, `HKLM\Software\f0_hpot\agent\Enrolled`, a DWORD `1`
in the 64-bit view of the registry: the MSI writes it when it enrolls the
agent, and the agent writes it at every start when it is enrolled and
runs as this package's service (`agent/enrolled_marker.go`). The MSI takes
any value named `Enrolled` there as the marker; the agent sets anything
but `1` back to `1` at its next start. An older version over a newer one
is refused ("A newer version of the f0_hpot deception agent is
installed."), and so is another build of the installed version ("Another build of this version …
is installed"): the MSI is not reproducible, so a rebuild of a version is
a different package.

**Uninstalling** (`msiexec /x <msi> /qn`, or Apps in Settings) stops and
removes the service and the exe and deletes the key
`HKLM\Software\f0_hpot\agent`, the marker with it. The state in
`%PROGRAMDATA%\f0-deception` is kept, and neither does it delete a file the
agent planted ([Retirement](#retirement)).

**A host whose agent was enrolled before** (by the one-liner, by hand, or
before the MSI was uninstalled) holds `%PROGRAMDATA%\f0-deception\agent.yaml`,
which the MSI cannot see: the wixl toolset that builds it has no file
search. With `SERVER` the agent would enroll again, which the console
refuses for a host name it knows (`409 hostname_enrolled`), and the install
fails with 1603. On such a host install the MSI **without** `SERVER`,
make Administrators the owner of the state directory, and start the
service once by hand; the agent then writes the marker, and every later
upgrade starts it. The packaged service refuses a state directory another
account owns ("Windows owner" in [Trigger spool](#trigger-spool)), and the one-liner's
enrollment from an elevated prompt may have left the administrator's own
account its owner; check what the directory holds if you did not enroll
it yourself. When the one-line installer's service exists, the MSI
refuses to install (a service of the same name it did not install) and
its message gives the same steps:

```powershell
.\f0-deception-agent-windows-amd64.exe --uninstall   # the one-liner's service; its state is kept
msiexec /i "f0-deception-agent-<version>-windows-amd64.msi" /qn
icacls "$env:ProgramData\f0-deception" /setowner *S-1-5-32-544 /T
sc.exe start f0-deception-agent
```

The reverse is not guarded: the one-liner's `--install` on a host the MSI
installed replaces the MSI's service, which the MSI's uninstall would then
remove. Do not run the one-liner there.

**A marker without state** (the state directory deleted by hand while the
MSI is installed) makes the MSI take the host for enrolled: an install
with `SERVER` skips the enrollment and starts an agent that is not
enrolled. Uninstall the MSI first, which deletes the marker, then install
it with `SERVER`.

**Recovery actions.** The agent sets its service's recovery actions
itself, at every start as a package-managed service: restart after 10 s,
30 s, then 60 s, the count reset after a day without a failure, as the
one-liner's `--install` sets them (wixl cannot write them). It replaces
actions an administrator or a policy set on the service. A failure to set
them is logged and the agent runs on.

**Limits.** The MSI is not reproducible (wixl stamps each build with a new
revision id and the build time) and is not Authenticode-signed: the
console's code signing signs `.exe` files only. Check it against the
release's signed manifest or `SHA256SUMS`, which list its SHA-256 like
every file's. Its ProductVersion is the tag's version padded to three
numbers (`v1.2` is 1.2.0), so the release refuses a tag with a fourth
number, or a number over 255.255.65535, before it builds anything.

## Sensor kinds

Seven sensor kinds are registered (`agent/main.go`, `sensors.Register(...)`).
Each is looked up by its `kind` string, which must match exactly what the
console sends — an unrecognized kind is logged and skipped rather than
failing the whole agent (`agent/internal/sensors/sensors.go`).

Every sensor's `config` also carries a `token_id` (see limitation 3 above),
in addition to the fields below. All config values are read defensively —
a missing or wrong-typed field falls back to a default rather than
crashing the sensor.

| Kind | File | Config fields | Notes |
|---|---|---|---|
| `ssh` | `agent/internal/sensors/ssh.go`, `ssh_hostkeys.go`, `ssh_refuse.go`, `shell*.go` | `port` (default `2222`); `banner`: the identification line it sends (default `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`, Ubuntu 24.04's OpenSSH package); `hostname`: the shell's host name (default: the agent's host name); `files`: the [decoy files](#decoy-files-files) in the session's home directory | Accepts *any* password for *any* user — that's the point — refuses every public key, and gives the session an emulated shell that reports each command and runs none. See [The `ssh` sensor](#the-ssh-sensor). |
| `http_login` | `agent/internal/sensors/httplogin.go` | `port` (default `8081`), `app_name` (default `Router Admin`), `alert_on_get` (bool, default `false`) | Serves a fake login form; a `POST /login` always reports the attempt and returns 503. With `alert_on_get: true`, a plain page view alerts too — off by default so a scanner's GET doesn't also fire. |
| `smb` | `agent/internal/sensors/smb.go`, `smb1.go`, `smb2*.go` | `port` (default `445`); `share`: a share name, 1 to 32 letters, digits, `_` or `-`, the first a letter or digit (default: none); `files`: the [decoy files](#decoy-files-files) on the share; the [persona](#server-personas-smb-and-rdp) keys | Captures the NTLM exchange of every logon. Without a `share` it then refuses the logon; with one it admits the client as a guest to a read-only share. See [The `smb` sensor](#the-smb-sensor). |
| `rdp` | `agent/internal/sensors/rdp.go`, `rdp_cert.go`, `rdp_credssp.go` | `port` (default `3389`); the [persona](#server-personas-smb-and-rdp) keys | Reports each X.224 Connection Request, with the user name of its `mstshash` cookie, and captures the NTLM exchange of a client that uses CredSSP (NLA). No session is emulated after authentication. See [The `rdp` sensor](#the-rdp-sensor). |
| `planted_credential` | `agent/internal/sensors/planted.go` | `path` (**required**), `label` (default: `path`), `content` (default: a canned bait file), `interval_seconds` (default `5`), `breadcrumb_id` (set by the console for a [breadcrumb](#breadcrumbs)'s file, never typed) | Plants the bait file through the [host writer](#files-the-agent-writes): created `0600` only where nothing is (a missing parent directory only inside a home), or used as it is when a file already there holds exactly `content`. Any other file at the path is refused (`exists_not_ours`) and left as it is; the refusal is the sensor's error and nothing is watched. Then polls the file's signature (its access, modification and change times and its size; the change time is the one only the system sets): a read, where the access time alone moved, reports `bait_file_touched` (`access: bait_file_read`), high. A moved change time with the modification time and size as planted, and the bytes checked to be as planted, is a change of the metadata only (mode, owner, access list, attributes; management, backup and antivirus tools usually cause it): it reports `bait_file_metadata_changed`, medium, which the console shows by that name, and the sensor keeps watching. Different bytes, or a moved modification time, are a modification (a rewrite of the same size with its times put back included), checked through the writer. A file that is no longer the one planted (other bytes, a second link, a link or another kind of file in its place) is reported once as `bait_file_touched` with `access: bait_file_modified` and the writer's refusal (`changed_since_written`, `not_regular`, `exists_not_ours`) in `refusal`; the file is never written over, and the sensor shows failed until the file is as planted again. A deletion reports `bait_file_deleted` once, the sensor stops and shows failed (`<path> was deleted; the sensor stopped: change the sensor, or disable and enable it, to plant it again`), and a breadcrumb's file is then shown `refused`; the agent does not plant it again by itself. Changing that sensor in the console, or disabling it and, after the agent's next heartbeat has carried that, enabling it again, plants it again and logs `<path> had been deleted; planted again (the sensors were started again)`. Saving it unchanged does not: an unchanged sensor keeps running as it is ([Configuration delivery](#configuration-delivery-and-per-sensor-restarts)), and a sensor that stopped itself after a deletion is not restarted. A breadcrumb's file cannot be changed: retire the breadcrumb and plant a new one. An agent restart, and a change of the host's name (which restarts every sensor once), plant it again the same way. A file deleted while the agent was stopped is planted again at its start the same way, with that log line and no incident; one changed while it was stopped makes the sensor fail with the writer's refusal, and no incident. Subject to limitation 1 above. |
| `file_watch` | `agent/internal/sensors/filewatch.go` | `path` (**required**), `label` (default: `path`), `interval_seconds` (default `5`), `watch_atime` (bool, default `true`) | Watches an *existing* file you did not create (`/etc/shadow`, a browser cookie store, a KeePass database) for any change to its modification time, and — unless `watch_atime` is set to `false` — its access time. Same read-detection caveat as `planted_credential`. |
| `winlog` | `agent/internal/sensors/winlog.go`, `winlog_event.go`, `winlog_map.go`; `agent/internal/winevt` | `tokens`: the `ad_account` tokens it watches, 1 to 64 (the API stores their account names beside them as `accounts`) | Windows only. Reads the Security event log of a domain controller and reports the events that name a decoy account. Listens on no port. See [The `winlog` sensor](#the-winlog-sensor). |

The console checks `banner`, `share` and `files` when a sensor set is
saved (`PUT /api/v1/agents/:id/sensors`, `sensorConfigSchema` in
`packages/shared/src/agent.ts`) and refuses the save with `400` naming the
field. `share` and `files` are taken only on `smb` and `ssh` sensors; a
`share` on an `ssh` sensor has no effect. The agent checks each of them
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
[`docs/SECURITY-OVERVIEW.md`](SECURITY-OVERVIEW.md#agent-trust).

### The `ssh` sensor

**Banner.** `banner` is the identification line the sensor sends; the
default is `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`, the line Ubuntu
24.04's OpenSSH package sends (the shell's `ssh -V` names the same
release). A value without the `SSH-2.0-` prefix
gets it, and the prefix is never sent twice. The console refuses a
`banner` that is not 1 to 200 printable ASCII characters. The agent checks
it again: a value that holds a control character or a byte outside
US-ASCII, is longer than 200 bytes or is empty is not one the console
takes, so the default is sent instead and the agent's log says why. A banner that names another OpenSSH version
still gets OpenSSH 9.6's algorithm lists.

**Host keys.** The sensor has three host keys, as a stock OpenSSH server
has: RSA-3072, ECDSA P-256 and Ed25519. It offers them in OpenSSH's order
(`rsa-sha2-512`, `rsa-sha2-256`, `ecdsa-sha2-nistp256`, `ssh-ed25519`) and
never signs with `ssh-rsa`. Each key is made at the sensor's first start
and kept in the agent's [key store](#keys-in-the-state-directory), so a
client sees the same keys after a restart. When the key store cannot be
read or written, the sensor runs on keys held in memory until the agent
restarts, and logs that once. The key exchange, cipher and MAC lists are
OpenSSH 9.6's, without the algorithms the SSH library does not implement
([`docs/SECURITY-OVERVIEW.md`](SECURITY-OVERVIEW.md#known-limits)).

**Authentication.** Any password for any user is accepted and reported as
`credential_attempt`; the password goes to the console's credential vault,
and the agent's log records its length only. Every public key a client
offers is refused and reported as `publickey_attempt`, with the key's type
and SHA-256 fingerprint; the key itself is not reported. A connection ends
at its sixth failed authentication attempt, as with OpenSSH's
`MaxAuthTries`.

**The shell.** An accepted session gets an emulated shell of an Ubuntu
24.04 server. On a terminal it shows a login banner and the prompt
`<user>@<host>:<dir>$ ` (`#` for `root`); without one it shows neither and
echoes nothing. `<user>` is the login name (one that is not a valid Linux
user name shows as `admin`). `<host>` is the first label of `hostname`, in
lower case, or `ubuntu` when that is not a valid host name label. The home
directory is `/root` for `root` and `/home/<user>` for anyone else, and it
holds the sensor's [decoy files](#decoy-files-files). An `exec` request
(`ssh host 'cmd'`) gets the same answers as the shell.

- The line is parsed as bash parses it: `;`, `&&`, `||`, pipes, groups,
  redirections, quotes, variables, aliases, here-documents and
  here-strings, command substitution one level deep and integer
  arithmetic (`$((…))`).
- These commands are answered: the common bash builtins (`cd`, `pwd`,
  `echo`, `printf`, `export`, `unset`, `alias`, `type`, `which`,
  `history`, `test`, `read`, `set`, `declare`, `exit`, `logout` and
  others); `whoami`, `id`, `hostname`, `uname`, `ps`, `w`, `who`, `last`,
  `env`, `date`, `uptime`, `nproc`, `free`, `df`, `ip`, `mount`,
  `findmnt`, `dmesg`, `sleep`; `ls`, `cat`, `grep`, `egrep`, `fgrep`,
  `head`, `tail`, `wc`, `cut`, `sort`, `uniq`, `awk`, `tee`, `base64`,
  `xargs` over a read-only tree held in memory, which includes the
  persona's files under `/etc` and `/proc`; `crontab`, `apt`, `apt-get`,
  `dpkg`, `python3`, `perl`, `sh`, `bash`, `dash`.
- `sudo`, `su`, `passwd` and `chpasswd` take passwords as the real tools
  do, report each as `sudo_password` (to the credential vault), and accept
  none: nothing changes.
- `wget`, `curl`, `nc`, `ssh` and `scp` fail as on a host without a way
  out: the connection is refused, or the name does not resolve. Nothing
  is looked up and nothing is dialled. `ssh -V` prints the version of
  Ubuntu 24.04's client.
- `ls` on a terminal quotes a name as GNU `ls` does (`'Q3 budget.xlsx'`);
  written to a pipe it lists one name a line, unquoted.
- Every write (`touch`, `mkdir`, `rm`, `mv`, `cp`, `chmod`, `chown`, a
  redirection into a file) fails with `Read-only file system`, and
  `mount` shows `/` mounted read-only. `python3` and `perl` run nothing:
  they print their version when asked for it, and otherwise nothing.
- Any other command answers `<name>: command not found`.
- On a terminal the line can be edited as in bash's readline for the
  common keys: Left, Right, Home, End, Backspace, Delete, Ctrl-A, -E, -B,
  -F, -U, -K, -W, -L, Up and Down over the session's last 128 lines, and
  Tab, which completes a word that has one candidate and lists up to 64 at
  a second Tab. A completed name is quoted as bash quotes it (a backslash
  before a space and the other characters bash escapes), and a word with
  an escaped space is one word.

**Reports.** Each command is reported as one `command` incident: a line
`whoami; ls` gives two. Before a text is reported, each control
character, Unicode format character and byte that is not part of a UTF-8
character becomes one `?`, so a report is never longer than its text and
a line (at most 512 bytes) is never cut. Two texts can still be longer
than 512 bytes and are then cut, with `truncated: true`: a command with
the body of its here-document after it, and a line of a script piped to a
shell that was assembled from several writes. The lines of a script fed
to `sh`, `bash` or `dash` on standard input are reported as commands, each
with `via` naming the shell. When a command's report was cut, every
command run inside it (by `bash -c`, `sh -c` or `dash -c`, in a command
substitution or in a group) is also reported on its own, with `via` set to
`bash`, `sh`, `dash`, `substitution` or `group`; the rest of the cut text
(arguments, a here-document body no shell runs) is not reported. A
command that connects somewhere (`wget`, `curl`, `nc`, `ssh`, `scp`, a
redirection to `/dev/tcp` or `/dev/udp`) carries `targets`: the
addresses as expanded, each cut to 256 bytes, and `target_hosts`: the
host and port each names (`host:port`, at most 256 bytes), so a host past
the cut of its target is still reported (a host name of the full 253
bytes with a port loses its last bytes to that 256). A command acts on at most 8
targets: a ninth is not fetched or connected to, and the command goes on
as if it had failed. A decoy file a command reads (`cat`, `head`, `grep`
and the other commands that read a file, or a redirection `< file`) is
reported as `file_read`, once a session for each file, before the file
is shown.

A session sends at most 64 reports, `command`, `file_read` and
`sudo_password` together. At the cap it sends one `session_truncated`
(`reason: "reports"`) and the connection is dropped: the command that
would have been the 65th is not acted on, and a file whose `file_read`
would have been the 65th is not shown, so nothing the shell answers goes
unreported.

**Passwords.** A password given to `sudo`, `su`, `passwd` or `chpasswd`
is reported as `sudo_password` (at most 512 bytes; at most 9 such reports
a session). A password a command hands to `sudo -S`, `passwd` or
`chpasswd` through a pipe, a here-string or a here-document is replaced
by `********` in that command's report and its `targets`, which then
carry `masked: true`, and the values masked travel in the same
`command` event's `password` field: one per line, each at most 512 bytes,
at most 4 KiB in all, with `passwords_left_out` counting those that did
not fit. The console moves `password` to the credential vault, so the
`command` incident keeps only its length. A password a command delivered
past the ninth is therefore still captured, in that command's event; one
typed at a prompt past the ninth is not. The line's other
commands and later lines are reported as typed, and so is any other
command text: a password typed as an argument (`mysql -pX`) is in the
incident as evidence, not in the vault.

**Limits.**

- A line is at most 512 bytes; one line runs at most 16 commands; an
  `exec` request is cut to 64 KiB and 256 lines.
- A session writes at most 256 KiB to the client, then reports
  `session_truncated` (`reason: "output"`) and ends with status 1.
- A session may pass at most 32 MiB through its pipes and substitutions
  and run at most 4 096 lines; past either it reports
  `session_truncated` (`reason: "work"`) and the connection is closed.
- The pauses a session's commands make (`sudo` after a wrong password,
  `sleep`, a name that does not resolve) add up to at most 30 seconds;
  after that they take no time.
- A sensor runs at most a quarter of the host's processors' worth of shell
  lines at once (at least one); the others wait.
- The agent runs its Go code on at most half the host's processors, but
  on at least two unless the Go runtime's own default is lower (a
  one-processor host, or a container's processor limit), which it never
  raises; so on a two-processor host it can use both. It logs the number
  at start. Under attack it can use that much; this does not bound
  its memory. Set `GOMAXPROCS` lower in the agent's environment to give it
  less; when `GOMAXPROCS` is set, the agent leaves it as it is.
- A connection holds at most 10 sessions at once, as with OpenSSH's
  `MaxSessions`, and a sensor at most 128 across its connections; one more
  is refused (past a sensor's, as a server out of resources refuses it)
  and reported once a connection as `forward_refused` with
  `kind: "session"`. Input a session
  has not read is kept up to 64 KiB; the rest is dropped.
- Each connection gets 30 seconds idle and 300 seconds in total.

**Refused and reported** (`forward_refused`): a `direct-tcpip` or any other
channel that is not a session, `tcpip-forward`, `cancel-tcpip-forward`,
`streamlocal-forward@openssh.com`, agent forwarding, X11 forwarding, every
subsystem (`sftp` included) and a session over the connection's 10 or the
sensor's 128. Each is refused as an
OpenSSH server that does not allow it refuses it. A connection reports at
most 16 refusals; the rest are refused unreported.

### The `smb` sensor

**Negotiation and capture.** The sensor answers SMB1 and SMB2 negotiation.
A payload that is not SMB is reported as `probe`, each negotiation as
`negotiate`. SMB2 is spoken at dialect 2.1 or 2.0.2, the highest the
client offers, with signing enabled but not required and no encryption.
Session setup runs one NTLM exchange, bare or in SPNEGO; a client that
leads with another mechanism is asked for NTLM. The response is reported
as `ntlm_credentials` with a hashcat line scored against the challenge the
sensor issued (hashcat mode 5500 for NTLMv1, 5600 for NTLMv2), which goes
to the credential vault. An SMB1 client using legacy security is reported
as `legacy_credentials`, its password bytes as a mode 5500 line. A
connection reports at most 3 credential attempts; further ones are
answered and counted in one `credentials_truncated`. Kerberos is not
captured.

**Without `share`** the logon is refused (`STATUS_LOGON_FAILURE`), as
before this release. The connection gets 60 seconds in total and 5 seconds
for each message after the first.

**With `share`** the logon is admitted as a guest session (an anonymous
logon as a null session), over SMB2 only. An SMB1 negotiation that also
offers SMB2 is then answered in SMB2, so a client with SMB1 enabled still
reaches the share. An SMB1-only client is captured and refused; there is
no share over SMB1. The session can:

- connect to `IPC$` and to the configured share (`tree_connect`, with
  `granted: false` and `STATUS_BAD_NETWORK_NAME` for any other name, such
  as `C$` or `ADMIN$`);
- open the share's root, or one of its files for reading;
- list the root (`QUERY_DIRECTORY`; the first listing of a connection is
  reported as `share_listed` with the names it matched) and query a file's
  or the volume's information (`QUERY_INFO`);
- read a file (`READ`, at most 64 KiB a request, and 64 KiB for all the
  reads of one compound frame: a read past that is answered
  `STATUS_INSUFFICIENT_RESOURCES`; the first read of each file on a
  connection is reported as `file_read`), and close it;
- disconnect, log off and echo.

Everything that would change the share is refused with
`STATUS_ACCESS_DENIED` and reported as `write_refused`, naming the
operation: a `CREATE` that asks for any write access, any disposition
other than opening an existing file, or delete on close (`create`); a pipe
opened on `IPC$` (`pipe`); `WRITE` (`write`); `SET_INFO`, which renames,
deletes and sets attributes (`set_info`); `LOCK` (`lock`); `FLUSH`
(`flush`); and any `IOCTL` (`ioctl`, with its `code`). Two IOCTLs are
not reported as `write_refused`: `FSCTL_VALIDATE_NEGOTIATE_INFO` is
answered as a 2.1 server answers it (`STATUS_FILE_CLOSED`) and counted in
`refusals_truncated`, and a DFS referral request on `IPC$` is answered as
a server without DFS answers it. `CHANGE_NOTIFY` and `OPLOCK_BREAK` are answered as not supported.
Nothing a client sends is stored or served back.

A connection reports at most 16 `tree_connect` and 16 `write_refused`
incidents; the rest are counted in one `refusals_truncated` when it ends.
It holds at most 8 tree connects and 16 open files, takes at most 16
commands in a compound frame, 128 KiB in a frame and 4 096 commands in all,
and gets 300 seconds in total and 60 seconds for each message after the
first. The server GUID, the volume's label, serial number, sizes and
creation time, and the file ids are derived from a seed kept in the
[key store](#keys-in-the-state-directory), so they hold across restarts
and differ between sensors.

### The `rdp` sensor

**The request.** The sensor reads one X.224 Connection Request as
MS-RDPBCGR gives it: the TPKT header, the length indicator, the CR code,
the source reference, then an optional cookie line and an optional
`RDP_NEG_REQ`. The cookie line is `Cookie: mstshash=<name>`, whose name is
reported as `cookie_user` (its first 64 bytes, each byte outside printable
ASCII shown as `?`), or a routing token, `Cookie: msts=…`, reported as
`routing_cookie: true` without its value. The PDU is at most 1 024 bytes
and must arrive within 5 seconds. Anything that is not such a request is
closed without a report; that includes the layout earlier versions of the
sensor took, with the type byte where the length indicator belongs.

**The answer.** Each request is reported as `connection_request`, with the
protocols it offers (`requested_protocols`) and the one the sensor selects
(`selected`). To a request that carries an `RDP_NEG_REQ` the sensor
answers with one of three:

- an `RDP_NEG_RSP` selecting CredSSP (`selected: "credssp"`) when the
  client offers it;
- an `RDP_NEG_RSP` selecting TLS (`selected: "tls"`) when it offers TLS
  and not CredSSP;
- an `RDP_NEG_FAILURE` (`selected: "none"`) when it offers neither, with
  the code `SSL_REQUIRED_BY_SERVER`.

A sensor that could not make or load its certificate (its start then logs
"no certificate … NLA credential capture disabled") selects nothing: it
answers every request with an `RDP_NEG_REQ` with `RDP_NEG_FAILURE`, the
code `SSL_CERT_NOT_ON_SERVER` when the request offers TLS or CredSSP and
`SSL_REQUIRED_BY_SERVER` otherwise.

A request without an `RDP_NEG_REQ` gets a bare Connection Confirm and is
closed. The report is `medium` when a protocol is selected and `high`
otherwise.

**After the answer.** With CredSSP or TLS selected the connection is taken
into TLS (1.2 or 1.3) with the sensor's certificate. With TLS alone the
sensor reads the client's next PDU and closes; nothing is captured. With
CredSSP the sensor runs the NTLM exchange in the client's own wrapping,
SPNEGO or bare, and asks a client that leads with another mechanism for
NTLM. It reports the response as `credssp_credentials` with a hashcat line
(to the credential vault) once it has sent its own challenge on that
connection; an AUTHENTICATE that answers no challenge of the sensor's is
reported with its names and no hashcat line, as the SMB sensor does. User
and domain names outside the Basic Multilingual Plane are kept as sent,
so a breadcrumb's right password still verifies. It answers a logon failure to a client of CredSSP
version 3 or later, and closes. The exchange has at most three rounds and
15 seconds.

**The certificate.** The sensor makes an RSA-2048 key and a self-signed
certificate at its first start and keeps both in the
[key store](#keys-in-the-state-directory). The certificate has the shape of
the one a Windows host makes for Remote Desktop: subject and issuer are a
CN alone, with no subject alternative name; it is signed SHA-256 with RSA
and has a 16-byte serial and two extensions, both not critical, in this
order: extended key usage `serverAuth`, then key usage `keyEncipherment`
and `dataEncipherment`. The CN is, for a persona with no domain
(`WORKGROUP`), the computer name as NetBIOS has it: upper case, at most 15
characters; for a persona with a domain, the host's DNS name in that
domain. It is valid from 24 hours before it was made for exactly 183 days
(15 811 200 seconds). The sensor checks it at each handshake and, in its
last 7 days or when the host name changes, issues a new one for the same
key, so a client that pinned the key sees no change. A stored value of
another shape is replaced by a new key. When the key store cannot be read
or written, the certificate is kept in memory until the agent restarts,
and that is logged once. The certificate was compared with one Windows
host's own; the domain-joined form was not compared
([`docs/SECURITY-OVERVIEW.md`](SECURITY-OVERVIEW.md#known-limits)).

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

Defects in the SMB and NTLM wire encodings that are known and deliberately
deferred are recorded here, because a honeypot whose whole premise is "no
wire field may lie about another" should not keep its own known lies in a
private file.

The three listed in the previous release are closed: the SMB2 negotiate
response puts its security buffer where MS-SMB2 places it
(`TestSMB2NegotiateSelects21AndPutsTheSecurityBufferAt128`), the SMB1
legacy negotiate response carries the domain and computer names after the
challenge (`TestSMB1LegacyNegotiateResponseHasTheNTLMLayout`), and the
NTLM CHALLENGE sets `TARGET_TYPE_DOMAIN` or `TARGET_TYPE_SERVER`
(`TestChallengeFlagsAreTheOnesClientsRequire`).

One is open:

- **The SMB1 extended-security negotiate response sets `ChallengeLength`
  to the length of its security blob**, where MS-CIFS wants zero
  (`buildSMB1NegotiateResponse`, `agent/internal/sensors/smb1.go`).

### The `winlog` sensor

**What it is for.** A `winlog` sensor runs on a domain controller and
watches decoy accounts in Active Directory, `ad_account` tokens
([`docs/TOKEN-TYPES.md`](TOKEN-TYPES.md#ad_account)). It reads the
controller's Security event log and reports each event that names one of
the accounts it lists. It runs on a Windows agent only, listens on no
port, and changes nothing in the directory or on the host but its own
bookmark.

**Configuration.** `tokens` lists the ids of the `ad_account` tokens it
watches, 1 to 64; a new decoy is watched once it is added to the list. The
API checks the list when the sensor set is saved (`PUT
/api/v1/agents/:id/sensors`, `apps/api/src/routes/agents.ts`) and refuses
it with `400 winlog_token_invalid`, naming the token, when a token does
not exist, is not an `ad_account`, is not active, is listed twice, or names
the same account as another listed token (letter case ignored; a
computer's name with its `$`). It stores the sensor's configuration as
`tokens`, `accounts` (each token's id, account name and kind, read from
the token's own configuration, never from the request) and `token_id`;
any other key it was sent is dropped. Further rules:

- An enabled `winlog` sensor is saved for a Windows agent only: on any
  other agent the save is refused, `400 winlog_windows_only`. A disabled
  one is saved on any agent, and may list no token yet.
- An agent runs at most one enabled `winlog` sensor (`400
  winlog_one_per_agent`): two subscriptions would report every event
  twice.
- The sensor's own `token_id` is a `honeypot` token like any sensor's
  (made at the save when none is given); it carries the sensor's own
  reports, `events_truncated`, `events_skipped` and `bookmark_lost`. An
  `ad_account` token is never a sensor's own token, nor a decoy file of
  an `smb` or `ssh` sensor (`400 winlog_token_invalid`), and is never
  deployed to a host
  (`400 directory_token_not_deployable`). A breadcrumb cannot target a
  `winlog` sensor (`400 target_invalid`).
- A listed token is bound to the agent while an enabled `winlog` sensor
  of that agent lists it. A save that drops it from the list, disables the
  sensor or removes it unbinds it; a disabled `winlog` sensor binds no
  listed token. The bindings of other token types are kept as before, and
  another agent that lists the same token keeps its own. A report of an
  unbound token still in the agent's spool is refused
  ([Trigger spool](#trigger-spool)).
- A listed token that is paused or revoked later makes the next save of
  the agent's sensors fail, naming it: remove it from the list. Meanwhile
  the agent's reports of it answer `404` and are dropped.
- A token any agent's sensor lists, enabled or not, is not hard-deleted
  (`409 directory_token_watched`, naming the agents; a bulk delete with
  one such token deletes nothing): remove it from the sensor first.
- A Windows agent re-enrolled on another system has its `winlog` sensor
  disabled ([Enrollment](#enrollment)).

The agent checks the configuration again and fails the sensor with the
reason when `token_id` is not a token id, or when `accounts` is empty, has
more than 64 entries, or holds an entry whose token id is not one, whose
name is empty, over 64 bytes, or holds a control character, `\`, `@`,
`<`, `>`, `&`, `"` or `'`, whose kind is not one of the four, or whose
name was listed before (ASCII letter case ignored).

**What it reads.** It subscribes to the `Security` channel with a query
that names event ids only: 4768, 4769, 4771, 4625, 4624 and 4776. Nothing
from an event or from a token's configuration is put in the query; account
names are compared in the agent, so every one of those events on the
controller is read. An event names a decoy when its `TargetUserName`
(for 4769, its `ServiceName`: the account the service ticket is for) is a
listed account's name, after one leading `DOMAIN\` and one trailing
`@realm` are removed, comparing the ASCII letters A to Z without regard to
case and nothing else. A client chooses the name and the form it sends, so
`CORP\SVC-SQL01` and `svc-sql01@CORP.EXAMPLE.TEST` match `svc-sql01`; a
full-width letter or the Kelvin sign does not. One event gives at most one
report. The events of other accounts, most of what a controller logs, are
dropped by one scan of the event's text before it is parsed. An event
whose rendering is over 64 KiB, or that Windows cannot render, is skipped
and never parsed: it may have named a decoy (a padded workstation name),
so the count is reported as `events_skipped` (medium, on the sensor's own
token, `count`), at most once a second. One that does not parse is
dropped and counted in the agent's log, not reported.

| Event id | Logged by the controller when | Reported as |
|---|---|---|
| 4768 | A ticket-granting ticket was requested for the account | `asrep_roast`, high, when it was issued without pre-authentication (`PreAuthType` 0); `tgt_requested`, high, when it was issued otherwise; `tgt_request_failed`, medium, when it was refused (a `Status` that is not 0, or one that cannot be read) |
| 4769 | A service ticket was requested; logged for every service ticket the controller issues, and reported only when the service is a decoy account | `service_ticket_requested`, high, whatever its encryption type and outcome |
| 4771 | Kerberos pre-authentication failed | `preauth_failed`, medium |
| 4776 | The controller validated an account's credentials for NTLM: logged on the controller for an NTLM logon anywhere in the domain; the event holds no address | `ntlm_validation_succeeded`, high, when its `Status` is 0; `ntlm_validation_failed`, medium, otherwise |
| 4624 | A logon succeeded on this host (on a controller, a logon to the controller itself) | `logon_succeeded`, high |
| 4625 | A logon failed on this host | `logon_failed`, medium |

A Kerberoast with AES is reported as well: `weak_etype: true` marks a
ticket encrypted with RC4 or DES (`0x17`, `0x18`, `0x1`, `0x3`), `false`
any other type. An `admin_lookalike` account is disabled, so what names it
can only fail. An NTLM logon to the controller itself gives two reports,
its 4776 and its 4624 or 4625. The fields of each report are in
[Events the honeypots report](#events-the-honeypots-report).

**Severity, never `critical`.** A `winlog` report is an agent's report,
recorded at most `high`. Only two proofs make an incident `critical`: a
breadcrumb's password on an agent's report and a cloud token's secret on
the gateway's event
([`docs/SECURITY-OVERVIEW.md`](SECURITY-OVERVIEW.md#agent-trust)). An
event read from a controller's log is the agent's own word for what the log
holds, so a successful logon as a decoy is `high`, as any agent's report
can be.

**At most 20 reports a second for each decoy, 200 in all.** The sensor
reports at most 20 events naming one decoy account for each second of the
log, the second the event was logged (`SystemTime`; an event whose time
cannot be read counts in the agent's current second), and at most 200 for
all its accounts together, so a flood about one decoy does not hide
another's events. The rest are counted, and one `events_truncated` report
(on the sensor's own token, at the highest severity among the reports it
dropped, so `high` when a `high` one was dropped, else `medium` or `low`;
with `count`, `event_ids`, the distinct event ids dropped, at most 5, and
`accounts`, up to 5 decoy account names that had reports dropped) is sent
a second later by the agent's clock, or when the sensor stops. A backlog
read after the agent was stopped is reported as it was spread when it was
logged: up to those limits for each second of it, within the limits of
the [spool](#trigger-spool).

**Where it resumes.** The sensor keeps its position in the log as a
bookmark in the key store, `<state dir>/keys/winlog-bookmark`
([Keys in the state directory](#keys-in-the-state-directory)). It is saved
at most once a second while events arrive and once more when the sensor
stops, and only after the reports of the events before it were written to
the spool. After a restart it reads on from the event after the bookmark,
so a clean stop misses nothing. After a crash between a report and the
next save, the events since the last save are read and reported again;
each report's event id is derived from the controller's name, the event's
record id, its event id and its time, so the console answers the second
report `200 duplicate` and records it once. With no stored bookmark (the
first start; every start when the key store is held in memory; a bookmark
that cannot be read, which also marks the sensor failed) the sensor reads
the events written from then on; earlier ones are not read.

**A lost position.** When the log no longer holds the bookmarked event
(it was cleared, or has wrapped past it), or loses the running
subscription's position, the sensor reports `bookmark_lost` (medium, on
its own token) each time, clears the stored bookmark and reads on from the
events written from then on: the events in between are not read. A
bookmark that cannot be stored (larger than the key store's 64 KiB, or a
write error) marks the sensor failed until one is stored; a restart then
reads on from the last one stored.

**Errors.** When the subscription fails (the event log service restarted,
an RPC error), the sensor shows `failed` with the error and subscribes
again from the last bookmark stored, after 1 s, then 2 s, 4 s and so on up
to a minute; the wait starts again at 1 s after a subscription that
delivered an event or lasted a minute. It shows `running` again at the new
subscription's first event, saved position, skip or lost position, or once
it has lasted 2 seconds.
An event Windows cannot render is skipped, counted and reported as
`events_skipped`, and the bookmark moves past it; 16 such events in a row
end the subscription with the error, which is then retried the same way.

**What the domain controllers need.**

- **Audit policy.** Each controller must log these, success and failure,
  under Advanced Audit Policy Configuration: Account Logon, "Audit
  Kerberos Authentication Service" (4768, 4771), "Audit Kerberos Service
  Ticket Operations" (4769) and "Audit Credential Validation" (4776);
  Logon/Logoff, "Audit Logon" (4624, 4625). Without it Windows writes
  nothing and the sensor reports nothing, while it shows `running`.
- **An agent on every domain controller.** An event is logged only on the
  controller that handled the request, and a client may ask any of them.
  A controller without a `winlog` sensor is a blind spot.
- **Read access to the Security log.** The installed service runs as
  `LocalSystem`, which has it.

**What it does not see.** Directory reads (LDAP reconnaissance of the
account, event 4662) and changes to it (5136) are not read. A name that
the directory treats as the decoy's but that differs in other than ASCII
letter case (a full-width letter, the Kelvin sign) is not matched. The
sensor reads every 4624, 4769 and 4776 the controller logs, and a busy
controller logs many: what that costs on a real controller was not
measured ([`docs/SECURITY-OVERVIEW.md`](SECURITY-OVERVIEW.md#known-limits)).

## Decoy files (`files`)

An `smb` sensor serves its files in the root of its share, an `ssh` sensor
in the home directory of each session. Both read them with the same code
(`agent/internal/sensors/decoyfs.go`), so the same entry gives the same
name, bytes and date in either place. No other sensor kind takes `files`.

**The two forms.** In the sensor's configuration, as the console saves it,
each file is one of:

```text
{ "name": "notes.txt", "text": "the file's content", "modified": "2026-03-02T09:14:07Z" }
{ "name": "Q3-forecast.docx", "token_id": "<token id>" }
```

- `text` is the file's content, at most 8 192 bytes of UTF-8.
- `token_id` names a token whose file is served: the file that token
  plants, which for `aws_keys` and `azure_config` is the armed key's
  credentials file, not the readme, and for the other file-bearing types
  their one file. It must be an active token with a file of at most
  256 KiB, or the save is refused with `400` naming the sensor, the file
  and the token. A cloud token that is not armed yet is accepted, and
  left out until it is. A cloud token that a breadcrumb holds is refused
  `409 cloud_token_in_use`: a cloud key is served as a decoy file or
  carried by one breadcrumb, never both, so that a use of it names the one
  place it was put.
- A file's size is its content's length; nothing else sets one.

**Limits.** At most 16 files per sensor. A token's file is at most
256 KiB, and the token files of one agent's sensors together at most
4 MiB, counted in the order the sensors were saved.

**Names.** 1 to 64 printable ASCII characters, none of
`\ / : * ? " < > |`, no leading or trailing space, no trailing dot (which
also refuses `.` and `..`), and not a Windows device name (`CON`, `PRN`,
`AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`, with any extension, in
any case). Two files of one sensor may not have names that differ only in
ASCII case. The share looks names up ignoring ASCII case, as an SMB server
does; the shell matches them exactly, as Linux does.

**`modified`.** An RFC 3339 time with seconds, in the years 1980 to 2099.
A file saved without one is given one at the save: a time between 1 and
about 181 days before it, to any second of the day, derived from the sensor's token id and the file's name, so it
stays the same for that sensor and differs between files and between
sensors. The same file on an `smb` and an `ssh` sensor therefore has two
dates unless you set `modified`. This console sends every file with a
`modified`. The agent's own default, a time in the 300 days before
`decoy-epoch` chosen by `decoy-seed` and the file's name
([Keys in the state directory](#keys-in-the-state-directory)), applies
only to a file that reaches it without a usable `modified` (missing, not
RFC 3339, or outside 1980 to 2099).

**Delivery.** The console stores a token's file by reference and reads its
bytes when a heartbeat delivers the sensor's configuration. The agent
receives `{ "name", "modified", "text" }` for inline text, and
`{ "name", "modified", "artifact_of", "sha256", "data" }` for a token's
file: `artifact_of` is the token id, `data` the bytes in base64 and
`sha256` their hash, which the agent checks before it serves them. Each
heartbeat lists the hashes of the token files the agent holds
(`decoy_have`), and the console sends only the bytes it lacks. An agent
of a release before decoy files lists none and is sent no token file's
bytes: the Agents page shows those files as not sent, `agent_too_old`,
until the agent is upgraded. Such an agent serves no decoy file at all
(inline text is sent to it and ignored, and the page does not mark those
files). A file whose
token was deleted, is no longer active, has no file, is too large or is
over the agent's 4 MiB is left out, and the Agents page shows it as "not
sent to the agent" with the reason; so is a cloud token's file until the
token is armed (`not_armed`), and when its stored key does not open
(`no_file`, with one warning in the API log per token). A cloud token's
file is its credentials file as the download gives it: the profile drawn
for the token (never `default`), with the `region` line, lines ending in
LF. Re-arming the token
changes the bytes, and the agent is sent the new ones. The agent drops an entry that breaks a
rule, logs why, and serves the rest.

**Which token a read reports.** A file's token is not given to the agent:
a read of the file is reported on the sensor's own token as `file_read`,
from the share and from the shell alike, with `artifact_of` naming the
file's token. The file's own token fires when the file is opened as it
was made to be (a document that fetches its remote image, credentials
that are used), which needs the machine that opens it to reach the
gateway; a cloud token's key is reported only when it is used, by its
cloud ([`docs/TOKEN-TYPES.md`](TOKEN-TYPES.md#cloud-decoys)).

## Keys in the state directory

The honeypots keep what they must present the same way across restarts in
`<state dir>/keys/`: `~/.f0-deception/keys/` of the agent's account on
Linux and macOS (`/root/.f0-deception/keys/` under the shipped systemd
unit), `%PROGRAMDATA%\f0-deception\keys\` on Windows. The agent creates the
directory `0700` and refuses one that is a symbolic link; on Windows it
gets the state directory's access list. Each value is one file, written
`0600` through a temp file and a rename; a file found readable by other
accounts is set back to `0600`, and one with a second hard link is refused
(Linux and macOS).
Files are named by sensor kind and port, because the console's sensor ids
do not survive a save (the `winlog` sensor, one per agent, has no port):

| File | Holds |
|---|---|
| `rdp-<port>.pem` | The `rdp` sensor's RSA-2048 key and certificate, as PEM |
| `ssh-<port>-rsa.key`, `ssh-<port>-ecdsa.key`, `ssh-<port>.key` | The `ssh` sensor's RSA-3072, ECDSA P-256 and Ed25519 host keys, each one PKCS#8 PEM block |
| `ssh-<port>.seed` | 32 random bytes the `ssh` sensor's shell derives what differs between honeypots from |
| `ssh-<port>.pids` | The highest process id the shell has reserved and the persona's boot it belongs to, so the ids a session sees do not start again after a restart |
| `smb-<port>.seed` | 32 random bytes the `smb` sensor derives its server GUID, volume and file ids from |
| `decoy-epoch` | The time this agent first set up the directory: default file dates and the shell persona's dates count back from it |
| `decoy-seed` | 32 random bytes the default file dates are derived from |
| `winlog-bookmark` | The `winlog` sensor's position in the Security log: the bookmark Windows renders for the last event it read, empty after a lost position ([The `winlog` sensor](#the-winlog-sensor)) |
| `host-writes.json` | The host writer's record of the files the console made the agent write ([Files the agent writes](#files-the-agent-writes)) |

The keys and seeds are not encrypted, and nothing in this directory is
sent to the console. A sensor reads its files when it starts. Changing a
sensor's port gives it new files, and so a new key; the old port's files
stay until you delete them. Deleting a file makes a new value at the
sensor's next start: a client that pinned the old SSH host key or RDP
certificate sees a changed key, and every value derived from a seed or the
epoch changes, which an intruder who came before can notice. When the
directory cannot be used, the sensors run on values held in memory, which
change at every start of the agent.

## Files the agent writes

The console can make the agent write three things: the file of a token
deployment, the file of a `planted_credential` sensor, and a
[breadcrumb](#breadcrumbs)'s file. Each goes through the host writer
(`agent/internal/hostwrite`), which creates a file only where nothing is,
records it, writes again only over its own unchanged file, and removes
only its own unchanged file. None of them is made executable, and nothing
the console sends is run. What the writer guarantees, and what it does
not, is in
[`docs/SECURITY-OVERVIEW.md`](SECURITY-OVERVIEW.md#what-the-console-can-make-an-agent-write).

**An agent with no host-write record.** Every heartbeat of this release
carries `host_writes`. Until the console has one from an agent, it writes
nothing new on it: a deployment, adding, changing or enabling a
`planted_credential` sensor, and planting a breadcrumb are refused with
`409 agent_too_old`. That is an agent of an earlier release, which has no
host writer, and also an agent just enrolled or re-enrolled that has not
sent a heartbeat yet (a re-enrollment forgets the previous record): enroll
the agent, wait for its first heartbeat (the drawer then drops the notice
"This agent has not reported a host-write record: …"), then deploy or
plant. At a heartbeat that carries no record, the agent is of an earlier
release: a deployment queued for it before the console was upgraded fails
then, unsent, and a breadcrumb not yet on the host (`pending` or
`refused`) is refused with `agent_too_old`; a `planted` one stays
planted. A planted file such an agent already had keeps running as that
release runs it until you upgrade the agent; its first heartbeat after the
upgrade lifts the refusals and delivers the breadcrumbs again.

**Mode and owner.** A file is created `0600`. When the agent runs as root
(the shipped systemd unit), the file is given the owner and group of the
directory it is in, so a file in a user's home belongs to that user. On
Windows the file's owner is the agent's account, and the file inherits
the folder's permissions.

**Directories.** A missing parent directory is made (`0700`, and given
the home's owner when the agent runs as root) only inside a home
directory: `/root`, `/home/<name>` and `/var/home/<name>` on Linux;
`/Users/<name>` (not `/Users/Shared`) and `/var/root` on macOS;
`<drive>:\Users\<name>` (not `Public`, `Default`, `Default User` or
`All Users`) on Windows; and the agent's own home directory. Anywhere
else the directory must already exist; otherwise the write is refused
(`parent_outside_home`).

**Paths.** The console and the agent refuse a path under the deny lists
(system directories, the agent's own, and the start-up files of shells,
desktop sessions, cron, systemd, launchd, SSH and Windows logon; the full
table is in
[`docs/SECURITY-OVERVIEW.md`](SECURITY-OVERVIEW.md#what-the-console-can-make-an-agent-write)).
The agent checks again after resolving the parent directory's links, so a
link that leads into a denied directory is refused too.

**The manifest.** The writer records every file it writes in
`<state dir>/keys/host-writes.json` (`0600`, kept like the other files of
the [key store](#keys-in-the-state-directory)) before it creates the
file: its path, the SHA-256 of its bytes, when, why (`deployment:<id>`,
`sensor:planted_credential` or `breadcrumb:<id>`), and whether the agent
created it (`created`) or found it (`present`). It holds at most 256
entries, in at most 1.5 MiB; a write that would take it over either is
refused (`manifest_full`). The entry of a file that is gone is dropped at
the agent's start, and when the manifest is full.

**Entries set aside.** When a recorded file's path is now refused as
`denied` (the deny lists grew in an upgrade, or the agent's `PATH` or own
directories differ from an earlier run), its entry is set aside: kept and
counted toward the 256, logged at each start with its path, and never
read, changed or removed. The heartbeat's `ok` state then carries the note
`<n> recorded file(s) in places now refused are set aside: …`. A sensor or
breadcrumb on such a file fails `denied` (`… is now a refused location
(…); the file this agent wrote there is left where it is and is no longer
read, changed or removed`). The agent never drops such an entry, since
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

**A file that is already there.** A file the agent did not write is never
written over:

- When its bytes are exactly what was asked for (a file an earlier release
  wrote, or the same deployment again), it is used and recorded as
  `present`: a planted file is watched, and a deployment is `done` with
  the note `already_present: the file was there with these bytes; it was
  not written`. The agent never overwrites or removes a `present` file. To
  change its content (another `content`, a breadcrumb over it, a
  different deployment), delete it on the host once: the agent then
  creates and records its own.
- When its bytes are anything else, the write is refused
  (`exists_not_ours`) and the file is left as it is. Delete it on the host,
  or choose another path.

**Refusals.** A refused write or removal reports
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

**Deployments.** A deployment writes the token's file into the directory
you give, which the console's form leaves empty and checks against the
rule as you type. A cloud token (`aws_keys`, `azure_config`) is never
deployed (`409 cloud_token_not_deployable`): a deployment's file is stored
in clear, so its key is planted by an `aws_profile` or `azure_profile`
breadcrumb, which keeps it sealed; a cloud token deployment queued before
the upgrade is still delivered as it was stored. It is created only where nothing is: a deployment over
an existing file with other bytes fails with `exists_not_ours` and the
file is left as it is. A deployment queued before an agent's rules
applied is checked again when it is delivered, and fails with
`refused by the host path rules: <reason>` when the rule refuses it.

**Removals.** Retiring a breadcrumb sends the agent a removal
(`removals` in the heartbeat answer, at most 64 at once). The agent
removes the file only when it created it, it is unchanged, and no enabled
`planted_credential` or `file_watch` sensor uses it, and reports the
outcome on its next heartbeat: `removed`, `missing` (the file is gone),
`changed` (left as it is), `not_ours` (a file it did not create, or a
`present` one: left in place) or `refused` (a sensor still uses it, the
writer could not decide, or the path is refused; the error says why). The
path rule runs first: a path refused for its form (relative, `.` or `..`,
a bad character, on Windows a network share or a device path) is answered
`refused` and never looked up on the host, and a path under a denied place
is refused `denied` before anything is looked at.

### Breadcrumbs

A breadcrumb arrives as a `planted_credential` sensor beside the ones you
configure, with its `content` rendered by the console, its `breadcrumb_id`,
and its own reference token, and is planted and watched like any other.
Breadcrumbs count toward the 64 sensors an agent runs. Planting one needs
an agent that has reported its host writes as `ok`: one with no record
yet (an earlier release, or not heard from since it was enrolled) is
refused (`agent_too_old`), and one whose writer is not `ok` too
(`host_writes_unavailable`). Its file is never written over; a change to
it is reported and leaves the breadcrumb `refused` with the reason.
Retiring it removes the file only if it is unchanged; see
[`docs/USER-GUIDE.md`](USER-GUIDE.md#breadcrumbs) for the console side.

An `aws_profile` or `azure_profile` breadcrumb arrives the same way, its
`content` an armed cloud token's credentials file under a profile of its
own (never `default`), and points at no honeypot: a use of its key is
reported by the cloud, on the cloud token, and linked to the breadcrumb
([`docs/TOKEN-TYPES.md`](TOKEN-TYPES.md#cloud-decoys)). The agent writes
and watches it like any other. A file named `config` directly in a `.aws`
or `.azure` directory, and anything in `.aws/cli` or
`.azure/cliextensions`, is refused `denied`, for a breadcrumb as for any file the console writes:
each would run code or a command on the next call of the AWS or Azure
command-line tool. The plant is refused `409 cloud_token_in_use` while any
agent's sensor serves the token as a decoy file, and once a decoy file
carried the armed key to an agent, until the token is armed with a new
key (the file removed or not; the same key armed again stays held). A cloud breadcrumb is not
sent to the agent while its cloud token is paused or revoked (the
breadcrumbs list says why); one already planted stays planted and
watched. When the agent refuses a cloud breadcrumb before writing
anything (a file already at the path, a refused path, a full or
unreadable manifest), the breadcrumb releases its cloud token once it
reaches a final state (retired, orphaned or abandoned), for a plant on any
agent; one whose file was written, or was sent and never answered, keeps
it for good, and so does one whose refusal text is 497 bytes or more,
since the agent cuts its error text at 500 bytes and a cut text no longer
proves that nothing was written.

## Events the honeypots report

Every report of the honeypots carries `event` and `source_ip`; a `winlog`
report carries `source_ip` only when the event logged an address.
`password` and `hashcat` go to the console's credential vault at ingest;
the incident keeps only `captured: [{ name, length }]`. A `winlog` report
carries no credential.

| Sensor | `event` | Severity | Other fields |
|---|---|---|---|
| `ssh` | `credential_attempt` | high | `user`, `password` (at most 512 bytes), `password_len` (its length in bytes, when it was longer), `auth` (`password`), `client_version` |
| `ssh` | `publickey_attempt` | medium | `user`, `algorithm`, `fingerprint` (SHA-256), `client_version` |
| `ssh` | `command` | high | `user`, `session`, `seq` (its number in the session), `pty`, `command` (at most 512 bytes); `truncated: true` when cut; `unterminated: true` when its here-document never ended; `targets` (at most 8, 256 bytes each) and `target_hosts` (`host:port`, 256 bytes each) when it connects somewhere; `via` (`bash`, `sh`, `dash`, `substitution` or `group`) for a line of a script a shell read on standard input, or a command run inside a command whose report was cut; `masked: true` when a password was masked in it, with the masked values in `password` (to the credential vault; a value is masked only when it is carried there, each at most 512 bytes and 4 KiB together) and `passwords_left_out`: how many it delivered that did not fit and are left as typed |
| `ssh` | `file_read` | high | `user`, `session`, `seq` (the command that read it), `file`, `size`, `artifact_of` (a token's file); once a session for each file |
| `ssh` | `sudo_password` | high | `user`, `session`, `password` (at most 512 bytes), `command`, `masked` as for `command` |
| `ssh` | `session_truncated` | medium | `user`, `session`, `reason`: `reports` (64 reports sent; the connection is dropped), `work` (the connection is dropped) or `output` (the session ends with status 1) |
| `ssh` | `forward_refused` | high | `user`, `kind` (the channel or request type, `agent`, `x11`, `subsystem` or `session`), `target` (the address, socket path or subsystem, when there is one) |
| `smb` | `probe` | medium | `bytes` |
| `smb` | `negotiate` | high | `protocol` (`SMB1` or `SMB2`), `bytes` |
| `smb` | `ntlm_credentials` | high | `username`, `domain`, `host`, `hashcat` (when the response is a hash); `protocol: "SMB1"` on SMB1 |
| `smb` | `legacy_credentials` | high | `protocol` (`SMB1-legacy`), `username`, `domain`, `hashcat` |
| `smb` | `credentials_truncated` | medium | `count`: the credential attempts not reported |
| `smb` | `tree_connect` | medium | `share`, `granted`, `username`, `domain` |
| `smb` | `share_listed` | medium | `share`, `files`, `pattern` (when not `*`), `username`, `domain` |
| `smb` | `file_read` | high | `share`, `file`, `size`, `artifact_of` (a token's file), `username`, `domain` |
| `smb` | `write_refused` | high | `operation`, `share`, `file`, `code` (an IOCTL's), `username`, `domain` |
| `smb` | `refusals_truncated` | medium | `refusals`, `tree_connects`: the ones not reported |
| `rdp` | `connection_request` | medium when a protocol is selected, high otherwise | `requested_protocols` (`tls`, `credssp`, `rdstls`, `credssp_ex`, `rdsaad`), `selected` (`credssp`, `tls` or `none`), `cookie_user` (when the request has a `mstshash` cookie), `routing_cookie: true` (when it has a routing token) |
| `rdp` | `credssp_credentials` | high | `username`, `domain`, `host`, `hashcat` |
| `winlog` | `asrep_roast`, `tgt_requested`, `service_ticket_requested`, `logon_succeeded`, `ntlm_validation_succeeded` | high | `event_id`, `record_id`; `account` (the decoy's name as listed) and `account_as_typed` (the name as logged); `computer` (the controller, as logged); `source_ip` and `source_port` when the event logged an address (an IPv4 address mapped in IPv6 given as IPv4; none for `-`); `requester` (4769: the account that asked); `workstation` (4624, 4625, 4776); `logon_type` (4624, 4625); `etype` and `weak_etype` (when an encryption type was logged); `pre_auth_type` (4768, 4771); `failure_code` (a `Status` that is not 0); `failure_sub_code` (4625). Every text taken from the event is cut and cleaned of control and format characters: a client chooses the name a 4768 or 4625 logs |
| `winlog` | `tgt_request_failed`, `preauth_failed`, `logon_failed`, `ntlm_validation_failed` | medium | As above |
| `winlog` | `events_truncated` | the highest among the reports dropped | On the sensor's own token: `count` (reports not sent), `event_ids` (the distinct event ids among them, at most 5), `accounts` (up to 5 decoy account names that had reports dropped) |
| `winlog` | `events_skipped` | medium | On the sensor's own token: `count`, the event log records skipped unparsed (over 64 KiB, or not renderable); one of them may have named a decoy |
| `winlog` | `bookmark_lost` | medium | On the sensor's own token: the position in the log was lost, and the events between were not read |

The `http_login`, `planted_credential` and `file_watch` sensors report as
described in the table of [Sensor kinds](#sensor-kinds).

## Configuration delivery and per-sensor restarts

Sensor configuration is fleet-managed from the console, not from local
files or environment variables on the host. `PUT
/api/v1/agents/:id/sensors` sets the agent's own sensor rows in the
database; every subsequent `POST /api/v1/agent/heartbeat` response
includes the current sensor list (id, kind, enabled, config: the agent's
own sensors first, then its group's, in the group profile's order)
alongside the poll interval and any pending one-shot token deployments
(`apps/api/src/routes/agents.ts`), and the removals of retired
breadcrumbs (`removals`).

**A sensor keeps its id.** The console keeps a sensor's id across saves:
a save names each sensor it keeps by its id (a save from an older
console, which sends none, keeps a row it sends unchanged), a changed
sensor keeps its id with its state cleared until the agent reports it
again, and only a sensor the save leaves out is deleted. Each save names
the version of the agent's sensors it was edited from (`sensorsVersion`,
which rises with every change to the agent's rows, a group's included):
a save without it is refused `400 sensors_version_required`, and one from
a version another change has passed `409 sensors_changed`, with the
current version, so two editors cannot overwrite each other unseen. A
save that changes nothing keeps the version. A port is a whole number from
1 to 65535: a decimal string is stored as the number, and anything else
(`0`, `70000`, `"22x"`) is refused `400 port_invalid`; two enabled sensors
of the agent (its group's included) on one port are refused
`400 port_clash`, naming both. A group's rows are read-only here
(`409 sensor_group_owned`): they change in the group
([`docs/USER-GUIDE.md`](USER-GUIDE.md#4-honeypots-agents)).

**An agent waiting for approval is given nothing.** An agent enrolled, or
re-enrolled, with an enrollment token that holds its agents for approval
is `pending` until someone approves it in the console: each heartbeat
answer carries no sensor, deployment or removal and says
`"approval": "pending"`, its reports are answered `403 agent_pending` and
kept in the [spool](#trigger-spool), and the agent logs, at enrollment and
each time the answer turns to pending:

```text
this agent waits for approval in the console; it runs no sensor until then
```

A re-enrolled agent that waits therefore stops every sensor it ran, and
its planted files are not watched until it is approved. Rejecting it
deletes the agent, as retiring does. The heartbeat itself carries the host writer's
state (`host_writes`) and what became of earlier removals
(`removal_results`, at most 64); see
[Files the agent writes](#files-the-agent-writes).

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

On each heartbeat, the agent compares each delivered sensor with the one
it runs under the same id — kind, `enabled`, and the full config object,
not just kind and enabled (`Apply` and `SpecKey` in
`agent/internal/sensors/sensors.go`; a config-only edit, such as a changed
port or token id, must still restart it). **Only what changed restarts:**
a sensor delivered as it runs keeps running with its open sessions and its
panic count; a changed, disabled or removed sensor is stopped, and a new or
changed one started. Every sensor to stop is stopped first, with one shared
grace of up to ten seconds to release its port (`shutdownGrace`), and only
then are the new ones started, so a sensor can take a port another one
gave up in the same change; otherwise a change would routinely fail with
"address already in use" as the old listener held the port a moment
longer than the new one waited. The agent logs `sensors: <n> kept, <n>
stopped, <n> started` when anything stopped or started, and names a sensor
that has not stopped when the grace runs out. A sensor delivered without an
id (from a console that assigns none) is matched by its place among the
enabled ones; one whose id changed (a console of an earlier release gave
every sensor a new id at each save) restarts. The agent's host name is part of every sensor's
configuration, so a change of the host's name restarts every sensor once.
An agent of an earlier release restarts every sensor at any change, as
before.

A sensor that **crashed** (its start failed, for example on a port in use,
it panicked, or it ended without saying why) is started again even when it
is delivered unchanged: at the next heartbeat, then after 2, 4, 8…
heartbeats, and at the latest 5 minutes after it ended; a change to it, or
a run seen running, starts the count again. Meanwhile it shows failed.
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
accepts. The agent refuses an answer over 8 MiB, which only an older
console sends. While a sensor's new
files are still arriving, the agent keeps that sensor running as it is for
up to 5 heartbeats, so open sessions are not cut once per file; any other
change, and a stop, applies at once. A deployment whose file is too large
for any answer is refused when it is queued.

When the console refuses a heartbeat's sensor-state report with `400`, the
agent logs the console's message once and sends no state report again
until the states change.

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
channels ([`docs/ALERTING.md`](ALERTING.md#system-alerts)):

| Code | Raised when | Severity |
|---|---|---|
| `agent_silent` | An approved agent with at least one enabled sensor has sent no heartbeat for 5 minutes (counted from the console's start when that is later) | high |
| `agent_recovered` | That agent sends heartbeats again | low |
| `sensor_failed` | A sensor turns `failed`, its error changes while failed, or its panic count rises (after the agent restarted, or a change restarted that sensor, whose count starts again: any panic it counts). Several sensors of one kind failing on one host arrive as one alert | high |
| `agent_report_refused` | The agent reported a token it was not given (see [Trigger spool](#trigger-spool)) | high |
| `agent_enroll_refused` | An enrollment under an already enrolled hostname was refused | medium |
| `agent_pending_approval` | An agent enrolled or re-enrolled with a token that holds its agents for approval, and waits; raised again each hour while it waits, at most 10 an hour across all hosts | medium |
| `group_sensors_reduced` | A group save removed or disabled a running profile sensor on at least one member, or a member removal took a running group sensor off its host; one per request, past the hourly limit | high |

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

**A captured value never reaches the spool's disk.** A honeypot's report
can carry what it captured: an attempted password (`password`) or an NTLM
response line (`hashcat`), the fields of
`agent/internal/sensors/captured.go`. Before a trigger is written, the
spool takes those values out of its `detail`: the file says only each
one's name and length (`captured: [{"name": "password", "length": 11}]`),
and the values are held in the agent's memory under the event's id
(`agent/internal/spool/held.go`). They are put back into the event when it
is sent, again at every retry, and forgotten once the console has
answered for it or it is dropped. The memory fallback holds them the same
way. The held values are bounded: 10 000 events and 4 MiB together.

A value the agent no longer holds is not lost silently. When the agent
restarts before an event is sent, or a value finds the held values full,
the event is sent with that entry marked `"lost": true` and no value; the
console shows it as "not received (the agent restarted or could not hold
it)". A lost value proves nothing: it cannot link the incident to a
breadcrumb by its password, so the incident is not made `critical`, and a
breadcrumb's user name gives at most a `likely` link
([`docs/SECURITY-OVERVIEW.md`](SECURITY-OVERVIEW.md#breadcrumbs)).

A spool written by an earlier release, whose files still hold values, is
rewritten at the first start of this release: each such file is replaced
by one that holds names and lengths only (a temporary file, synced and
renamed over it, so a crash leaves one or the other), and its values are
held and sent with it. A file whose value cannot be held (the held values
are full, or the file has no event id) is not rewritten: it is left as it was, its value on disk, and
sent with it, as before the upgrade; so is a file that cannot be
rewritten. The number of files left for each reason is logged once. Renaming over a file does not overwrite its
old blocks: the values an earlier release wrote, like the files it
deleted once sent, can remain in the file system's free blocks until they
are reused, where someone with root on the host can recover them. An
agent of an earlier release still writes them.

**Sending.** Oldest first, one at a time. A `Done` answer (2xx, or a
definitive 4xx such as 400, 404, 413, 422) deletes the file. A `422` means
the console refused the report because its token was not given to this
agent (by one of its sensors or a deployment); the agent logs
`report refused by the console (token not assigned to this agent);
dropped` and the event is gone. That happens to triggers spooled for a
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
once an hour for each host name. Before you delete such a token
(**delete permanently** in its drawer, `?hard=true` in the API), remove or re-point
the sensor first and let the agent take the change at its next heartbeat;
otherwise expect the alert and dismiss it. An `ad_account` token a
`winlog` sensor lists is not hard-deleted at all (`409
directory_token_watched`); removing it from the sensor while the agent
still holds reports of it raises the same alert. Revoking the token instead
raises nothing: the agent's reports for it answer `404` and are dropped. Anything
else — no answer, 401, 403, 408, 429, 5xx — keeps it and retries after a
delay that starts at 1 s and doubles to 60 s, with ±20 % jitter, or after
the console's `Retry-After` when it sends one. An agent waiting for
approval is answered `403 agent_pending`, so the triggers it spooled stay
on the host and are sent once it is approved, or dropped when they reach
the age limit below. When the console is up the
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

**What it holds in clear.** The spool stores what the sensors report,
but for the captured values above: `ssh` keeps attempted usernames and
the commands typed (a password typed as a command's argument, such as
`mysql -pX`, or one the shell could not carry in the event's `password`
field and so left as typed, is part of the command), `smb` and `rdp` keep
user and domain names, `http_login` keeps usernames. Passwords, those of
`sudo`, `su`, `passwd` and `chpasswd` included, and NTLM responses are
held in memory only, as above. An agent of an earlier release writes them
in clear, until it is upgraded. It sits in
the same directory as the agent key and the honeypots' own keys
([Keys in the state directory](#keys-in-the-state-directory)). Treat the
state directory, and any backup of it, as you would the key.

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

**Windows owner.** A directory's owner can rewrite its access list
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
the fix before its service starts. The agent never changes or removes such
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
agent sends it (a captured value it no longer holds marked lost, as
above). A retired agent that stays idle keeps pruning hourly, so
the files, and what they hold, are deleted once they pass 7 days;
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
writable. On Linux under the one-liner's systemd unit that directory is
explicitly listed in `ReadWritePaths` alongside the state directory — a
tighter `ProtectSystem=strict` (which the unit does not use) would break
this.

**A packaged agent never updates itself.** An agent installed from a deb,
rpm or MSI runs with `--package-managed` and makes no update check, with or
without `F0_UPDATE_MANIFEST_URL`: upgrade it by installing the later
package ([Installing from a package](#installing-from-a-package)). The
release's signed manifest lists the packages too, but an agent that
updates itself fetches only the entry named
`f0-deception-agent-<os>-<arch>[.exe]`, never a package.

## Retirement

See limitation 2 above for the mechanism and the deliberate reasoning
behind it, and [Trigger spool](#trigger-spool) for what happens to
undelivered triggers. In short: retiring stops sensors and idles the process; it is
never a substitute for `--uninstall` run on the host itself.

Retiring an agent removes none of the files it wrote. Its breadcrumbs
become `orphaned`: their files stay on the host, no agent can remove them,
and the console says how many, in the confirmation before and, after
the agent is retired, in its message (`agent retired; <n> breadcrumb
file(s) left on its host: see Breadcrumbs`); the Breadcrumbs page ("files left on hosts") and
`GET /api/v1/breadcrumbs?state=orphaned,abandoned` list their paths.
Retire the breadcrumbs first and wait until they show `retired` (the
agent removes each file at its next heartbeat; one still `retiring` when
the agent is deleted becomes `orphaned`), or delete the files on the
host; `host-writes.json` in the state directory lists every file the
agent wrote.

**Uninstalling leaves the state directory and the planted files.**
`--uninstall` removes the systemd unit, the launchd agent or the Windows
service, and no code of the agent removes its state directory:
`/root/.f0-deception/` for the shipped systemd unit (`~/.f0-deception/`
of the account running it on Linux and macOS), `%PROGRAMDATA%\f0-deception\`
on Windows. It keeps the agent's key and enrollment (`agent.yaml`), the
key store (`keys/`, with `host-writes.json` and the honeypots' host keys),
and any spool file not yet sent, which holds usernames and commands typed
in clear, and, from an agent of an earlier release not yet upgraded, a
captured password ([Trigger spool](#trigger-spool)). They stay on the host until you
delete the directory by hand after uninstalling. Neither does
uninstalling remove a file the agent planted or deployed: retire the
agent's breadcrumbs, wait until they show `retired`, then retire and
uninstall the agent. Removing a package is the same, but for `apt purge`,
which deletes the state directory and with it the record of those files
([Installing from a package](#installing-from-a-package)).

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
