# Agent trust

## Agent events are agent-only

An event takes the agent path (the
sensor's own severity, no token rule asked) only when the request is
authenticated with an agent key. The same event from the gateway or a
console key is judged by the token's own trigger rules like any other.

## Binding

An agent may report only a token it was given: one a sensor
of that agent references, one a deployment queued for it carries, one of
its breadcrumbs, or an `ad_account` token an enabled `winlog` sensor of it
lists.

Bindings are kept while the agent exists, so a trigger spooled for
a sensor that was since removed still arrives, with one exception: an
`ad_account` token is bound only while an enabled `winlog` sensor of the
agent lists it, so that an agent no longer watching a decoy cannot report
on it, and a report of it still in the spool when it is unbound is
refused.

Anything else answers
`422 token_not_assigned`, whether or not the token exists, so the answer
does not reveal which ids exist; a bound token that has since been
hard-deleted is refused the same way, while a revoked or paused one
answers `404`. The agent treats `422` as final and drops the event from
its spool.

The refusal is audited and raises `agent_report_refused`, so
hard-deleting a honeypot token while an agent still holds triggers for it
raises a false alarm ([Trigger spool](spool.md)). Bindings for existing sensors and deployments are
created at upgrade.

## Enrollment cannot take over a host

Enrolling under a hostname that
already has an agent record answers `409 hostname_enrolled`, unless an
operator opened that agent's re-enrollment window in the last hour
(`POST /api/v1/agents/:id/reenroll`, `agents:write`, audited); one
enrollment then replaces the agent's key and closes the window.

The
comparison ignores letter case, surrounding spaces and one trailing dot.
Hostnames containing whitespace, control, format, private-use or
unassigned characters are refused (`400`). A refused enrollment does not
use up a managed enrollment token, is audited and raises
`agent_enroll_refused`. Retiring an agent deletes its record, so a retired
host enrolls as new.

## An enrollment goes over https

The agent refuses to enroll with a
server URL that is not `https://`, unless it is `http://` to its own
loopback address (`127.0.0.0/8`, `::1`, `localhost`), and with one that
holds a user name, a password, a space, a quote, a backslash, a control or
a non-ASCII character (`agent/enrollserver.go`), whether the URL comes from
`--server`, an enrol file or the MSI.

It checks before any request and
before touching its state, and the refusal names the rule, never the URL.
So neither the one-time token nor the agent key crosses a network in
clear. An agent enrolled over `http://` to another host before this rule
keeps running, and logs a warning at each start.

## Each flag once

The URL rule reads `--server` after the command line
is split, so it does not guard how the command line was built. The MSI's
enrolment runs `--package-managed --server "[SERVER]" --enroll-file
"[ENROLL_TOKEN_FILE]"` as SYSTEM, and a `"` in either property closes its quoted argument and
can append flags; Go's flag package keeps a repeated flag's last value,
so an appended `--server` would win over `SERVER`.

The guard is the
agent's flag parser (`parseFlags`, `agent/main.go`): on every path it
refuses a flag given twice, in any of its forms, and an argument that is
neither a flag nor a flag's value, with one line that names the flag or
the position, never a value, before it reads an enrol file or its state.

Such an install fails (1603) and enrolls nothing. A flag the command
line does not already hold is refused too: `--enroll` beside
`--enroll-file`, and `--install` and `--uninstall` under
`--package-managed`, which the custom action passes for that reason
(`--package-managed=false` is that flag given twice). What is left is
`--version` (or `-h`), which ends the custom action with exit 0 and
nothing enrolled: the MSI goes on as after an enrolment, so the host has
a service that cannot run and an enrolled marker without a state (Known
limits, "Agent packages") until the MSI is uninstalled and installed
again.

That takes an install an administrator or SYSTEM runs with a
property that holds a quote.
CI installs the MSI with an appended `--server` and with an appended
`--install`; each fails (1603), is rolled back and enrolls nothing.

## The enrol file

A package enrolls from a file the operator's tooling
writes (`/etc/f0-deception-agent/enroll.env` for the deb and rpm, the file
the MSI's `ENROLL_TOKEN_FILE` names), so the token is on no command line.
The agent alone reads it (`agent/enrollfile.go`), as data: `KEY=VALUE`
lines, two known keys, at most 4 KiB, a value taken as written and refused
when it holds a quote, `$`, a backtick, a backslash, whitespace, a control
or a non-ASCII character; no package script sources it.

On Unix the agent
reads it only when it is a regular file, not a link, owned by root or the
agent's own account, with no permission for group or others (`0600`).

On
Windows its access list is not checked ([Known limits](limits.md)).
The deb and rpm remove it after a successful enrollment or on a host that
is enrolled already, and keep it after a failure for a retry, with the
mode it was written with (one refused for its mode keeps that mode),
inside `/etc/f0-deception-agent`, which the postinstall makes `0700` root,
so no other account can reach it; the MSI never removes it.

No package holds a token, a key or a
server address ([Release supply chain](releases.md)).

## An enrollment can wait for approval

Each enrollment token says
whether the agents it enrolls, new or re-enrolled, wait for an operator
(`approval: "required"`) or not (`"auto"`). A managed token is made
`required` unless its maker chooses `auto`, and is switched with
`PATCH /api/v1/enrollment-tokens/:id` (`agents:write`, audited); tokens
made before this release were set `auto` once, at the upgrade.

The
bootstrap token follows `F0_ENROLL_APPROVAL`, `auto` by default; a value
other than `required` or `auto` stops the API at start, so a typo cannot
decide it. An agent that waits is `pending`, and is given nothing: its
heartbeat answer carries no sensor, deployment or removal, the sensor
states, breadcrumb states, deployment results and removal results it
reports are not applied, its reports are answered `403 agent_pending` (the agent keeps
them in its spool), and a deployment or a breadcrumb for it is refused
`409 agent_pending`.

Detection stops only on the host that enrolled: a
pending re-enrollment leaves every other agent as it was. Someone with
`agents:write` approves it (`POST /api/v1/agents/:id/approve`, audited,
with a step-up for a console session and `credentials:reveal` when the
agent is delivered breadcrumbs, [Breadcrumbs](breadcrumb-trust.md)) or rejects
it (`POST /api/v1/agents/:id/reject`, audited), which deletes it as
retiring does: a re-enrolled agent's breadcrumbs are then `orphaned`.

Each waiting agent raises `agent_pending_approval` (medium) at enrollment
and again each hour while it waits, at most 10 an hour across all hosts,
since the host name is chosen by whoever holds the token; the Agents page
lists every one. A pending agent is not watched for silence.

## A group carries sensors only

An agent belongs to at most one group,
whose profile holds `ssh`, `http_login`, `smb`, `rdp` and `file_watch`
sensors only; planted files, breadcrumbs, deployments and `winlog` stay
on each agent, behind their own rules. A profile is materialised into
each member's sensor rows (`apps/api/src/groups/profile.ts`), so the
heartbeat, the token bindings and every check read one table, and a
profile token is checked as an agent's save checks it.

A group save, and
a member add, is checked against every member (a port clash with its own
sensors, its platform for a `file_watch` path, the 64-sensor cap with its
own sensors and active breadcrumbs, a breadcrumb's path, its 4 MiB of
token files) and refused whole, changing nothing on any member, when one
member breaks a rule (`409 member_refused`, naming up to 20).

Every save
of an agent's or a group's sensors names the version it was edited from
(`409 sensors_changed` otherwise), so a save cannot overwrite a change
its editor never saw. A token a group's profile names is not
hard-deleted (`409 group_token_in_use`), and a member add checks the
profile's tokens again (`409 profile_token_invalid`).

One save stops a
sensor on every member at once, so a group save that removes or disables
a running profile sensor on at least one member, and a member removal
that takes a running group sensor off its host, raise a
`group_sensors_reduced` system alert (high) to every channel that takes
system alerts, past the hourly limit
(`apps/api/src/groups/sensor-changes.ts`); a save that adds, enables or
changes a sensor, or reaches no member, raises nothing.

## Limits on what an agent sends

`POST /api/v1/incidents` takes at most
128 KiB, a token id of at most 64 characters, and a severity of `low`,
`medium` or `high` (a `critical` from an agent is recorded as `high` and
logged once per agent: only the API raises an incident to `critical`).

Within the body, only the fields listed under
[Edge rules](edge.md) have caps of their own;
an agent's `detail` is bounded by the 128 KiB alone. Each agent has its own limit of 600 reports a minute.

## Attacker bytes cannot stop the agent

Every honeypot connection handler
and every sensor's start runs under a panic guard: a panic is logged with
its stack, counted against the sensor, and closes only that connection.
Each TCP honeypot serves at most 128 connections at once and gives each 60
seconds in total; the SSH honeypot has a 30-second idle and a 300-second
total timeout, and an SMB honeypot with a share 300 seconds in total; the
HTTP login honeypot reads at most 64 KiB of form.

The parsers the
sensors implement themselves have Go fuzz targets that CI runs for 10
seconds each on every pull request and every push to the default branch
(the SSH protocol and HTTP are parsed by Go libraries and are not fuzzed
here): NTLM
(`FuzzNTLMParse`), DER (`FuzzDER`), SMB framing, SMB1 and SMB2
(`FuzzSMBFraming`, `FuzzSMB1Conn`, `FuzzSMB2Conn`, `FuzzSMB2Session`), RDP
(`FuzzRDPConn`, `FuzzRDPConnectionRequest`, `FuzzTSRequest`,
`FuzzRDPCredSSP`, the last past the TLS layer), the SSH forwarding
requests (`FuzzSSHForwardTarget`), the emulated shell's lines and its line
reader (`FuzzShellLine`, `FuzzShellLineReader`), the decoy files
(`FuzzDecoyFiles`) and the `winlog` sensor's events (`FuzzWinlogEvent`).

## A sensor runs no process and opens no outbound connection

No sensor
starts a process, dials out, resolves a name or executes what a client
sends; the SSH honeypot's shell renders every answer in memory and refuses
forwarding, agent forwarding, X11 and subsystems, and the SMB share is
read-only, so neither is a stepping stone. Two checks enforce it, over the
non-test files of `agent/internal/sensors`:

- The Semgrep rules, each tested by a fixture and a canary. The first
  three and `sensors-no-dynamic-dll` also cover the host writer and the
  deployments (`agent/internal/hostwrite`, `agent/internal/deploy`); the
  first three also cover the event log binding (`agent/internal/winevt`,
  below).
  `sensors-no-exec-in-handler` refuses calls to `exec.Command`,
  `exec.CommandContext`, `os.StartProcess`, `syscall.Exec`,
  `syscall.ForkExec`, `syscall.StartProcess`, `syscall.CreateProcess`,
  `syscall.CreateProcessAsUser`, `unix.Exec`, `windows.CreateProcess`,
  `windows.CreateProcessAsUser` and `windows.ShellExecute`.

    `sensors-no-outbound-connection` refuses every
  `net.Dial*` and `net.Lookup*`, `tls.Dial`, `tls.DialWithDialer`, any
  `DialContext` call, `http.Get`, `Head`, `Post`, `PostForm` and
  `http.DefaultClient`, a `net` or `http` dialer, resolver, client or
  transport however it is made or held, the packages that send for their
  caller (`net/smtp`, `log/syslog`, `net/rpc`, `net/textproto`), and a
  datagram socket (`net.ListenPacket`, `net.ListenUDP`) or a datagram sent
  to an address of the caller's choosing (`WriteTo`, `WriteToUDP`,
  `WriteMsgUDP`, on anything).

  `sensors-no-dot-import` refuses
  dot-imports. `sensors-no-dynamic-dll` refuses loading a DLL by name or
  taking a procedure from one, called or held as a function value:
  `NewLazyDLL`, `LoadDLL`, `MustLoadDLL`, `LoadLibrary`, `LoadLibraryEx`,
  `GetProcAddress`, `GetProcAddressByOrdinal`, `GetModuleHandle`,
  `GetModuleHandleEx`, any `NewProc`, `FindProc` or `MustFindProc` but
  `NewProc("ReOpenFile")`, the one procedure in use there (kernel32's;
  the six event log procedures are refused there too), and the
  raw system calls `syscall.Syscall`, `SyscallN`, `Syscall6` to
  `Syscall18` and `RawSyscall(6)`: a function reached by name, or an
  address called directly, would escape every other rule.

  `shell-no-host-access` refuses, in the shell's files, the
  imports `os`, `path/filepath`, `io/ioutil`, `syscall`,
  `golang.org/x/sys`, `net`, `os/user` and `runtime` (each with its
  sub-packages) and the host's time zone.
- `TestSensorsRunNoProcessAndDialNothing`
  (`agent/internal/sensors/noexec_test.go`) parses the package's source on
  every `go test`, resolving import aliases. It refuses importing
  `os/exec` (so an `exec.Cmd` literal and `exec.Command` alike), `plugin`
  and `net/http/httputil`; any name of package `syscall` except two
  file-time types (so `syscall.StartProcess`, `Exec`, `ForkExec` and
  `Syscall`); `os.StartProcess`; the same dial, lookup, client, dialer and
  resolver names as Semgrep, and `ssh.Dial`.

  It also rejects the same mail, syslog, RPC, text-protocol and datagram
  names as Semgrep, dot-imports and, in the shell's files, a subset of the imports `shell-no-host-access` matches
  (`os`, `path/filepath`, `io/ioutil`, `syscall`, `os/user`, `runtime`
  and its sub-packages, and of `net` only `net` and `net/http`, of
  `golang.org/x/sys` only `unix` and `windows`, where Semgrep matches
  every sub-package) and the host's time zone.

The Go test does not refuse `golang.org/x/sys/unix` or
`golang.org/x/sys/windows` outside the shell's files, so only Semgrep's
spelling of `unix.Exec` and `windows.CreateProcess` guards those. Neither
check refuses the
other datagram and packet calls (`net.ListenUnixgram`, `net.ListenIP`,
`net.ListenMulticastUDP`, `net.FilePacketConn`, `WriteToUDPAddrPort`,
`WriteMsgUDPAddrPort`), the sub-packages of `net/rpc`
(`net/rpc/jsonrpc`), a call made through reflection, code in another agent package that a
sensor calls, or what a sensor's third-party libraries do: those remain a
reviewer's obligation.

Real clients
(`xfreerdp3`, `smbclient`, `ssh`) are started only by `_test.go` files and
the e2e scripts.

## The event log binding reaches `wevtapi.dll` and nothing else

The
`winlog` sensor reads the Security log through `agent/internal/winevt`, the
one package of the agent that calls the Windows event log API; the
sensor's own files import that package and no `golang.org/x/sys`. The
binding loads one DLL, `windows.NewLazySystemDLL("wevtapi.dll")` (from
System32), and takes six procedures from it, each once: `EvtSubscribe`,
`EvtNext`, `EvtRender`, `EvtClose`, `EvtCreateBookmark` and
`EvtUpdateBookmark`.

It subscribes in the pull model (a signal event,
then `EvtNext` on the agent's own goroutine), with no callback, so no
Windows thread runs the agent's code. Three checks hold it:

- `winevt-no-dynamic-dll` (Semgrep, non-test files of the package): the
  same refusals as `sensors-no-dynamic-dll`, with the six procedures in
  place of `ReOpenFile`, plus `NewCallback` and `NewCallbackCDecl`,
  `reflect`, a `//go:linkname` or `//go:cgo_` directive, any `.Name` or
  `.System` selector, and any mention of `windows.LazyDLL`, `windows.DLL`
  or `windows.Proc`, or of `windows.LazyProc` outside
  `[]*windows.LazyProc{...}`.
- `winevt-only-wevtapi` (Semgrep): `windows.NewLazySystemDLL` anywhere but
  in `windows.NewLazySystemDLL("wevtapi.dll")`.
- `TestTheBindingReachesOnlyWevtapiAndItsSixProcedures`
  (`agent/internal/winevt/guard_test.go`), which parses every `.go` file
  of the package on every `go test`, whatever its build tags, and follows
  import aliases. It is deny-by-default: a selector on the
  `golang.org/x/sys/windows` import may name only 16 identifiers
  (`NewLazySystemDLL`; `CreateEvent`, `ResetEvent`, `CloseHandle`,
  `WaitForSingleObject`, `Handle`, `WAIT_OBJECT_0`, `WAIT_TIMEOUT`;
  `UTF16PtrFromString`; `Errno` and six error codes), plus `LazyProc` as
  the element type of the binding's own list of its procedures.

  It refuses
  any import outside the standard library but `golang.org/x/sys/windows`,
  and `os/exec`, `net` and its sub-packages, `plugin`, `syscall`,
  `golang.org/x/sys/unix`, `runtime/cgo`, `reflect` and dot-imports;
  `unsafe` anywhere but `winevt_windows.go`; a DLL loaded any other way or
  by any other name; a procedure taken by any name but the six, twice, as
  a value, or by anything but a string literal; a `Name` or `System`
  selector on anything; the loaders, lookups, raw system calls, callbacks
  and process starts by name (`os.StartProcess` included); `//go:linkname`,
  `//go:cgo_` and `import "C"` in any file, test files included; and any
  file that is not `.go`, or a sub-directory.

  `TestTheBindingGuardRefuses`
  and `TestTheBindingGuardRefusesWhatTheDirectoryHolds` hold the guard to
  a table of sources it must refuse.

`sensors-no-dynamic-dll` is unchanged for the sensors, the host writer
and the deployments. These are syntactic guards for review, not a
sandbox. Known residual: `winevt_windows.go` imports `unsafe` to hand the
API pointers to its buffers, and an `unsafe` pointer cast there could still
rewrite a loaded DLL's name without naming any refused identifier (for
example by writing through a pointer to the `LazyDLL`'s first field); that
file is a reviewer's obligation.

## Updates only move forward

An agent applies a signed update manifest
only when the manifest's Ed25519 signature verifies against the public key
compiled into the binary, the downloaded binary matches the manifest's
SHA-256, and the manifest's version is higher than the running one.
Versions are one to four dot-separated numbers with an optional leading
`v`; a version either side cannot parse is refused, so a development build
(a plain `go build` reports `0.1.0-dev`; one built between tags has a
`-<n>-g<commit>` suffix) never updates itself.

The release
workflow embeds the update key derived from the signing secret, and checks
that the binary it built reports it: `f0-deception-agent --version` prints
the version and the first 16 hex characters of the SHA-256 of the embedded
key (`none` when there is none).

## Sensor state and tamper signals

Each heartbeat reports every sensor's
state (`running` or `failed`, with an error) and its panic count; the
console shows them, and an agent from before this release shows
`unknown`. Seven system alerts tell the operator when the fleet may have
been tampered with, an agent waits to be let in, or a group change stops
sensors ([`docs/ALERTING.md`](system.md)):

| Code | Raised when | Severity |
|---|---|---|
| `agent_silent` | An approved agent with at least one enabled sensor has sent no heartbeat for 5 minutes, counted from the later of its last heartbeat and the API's start | high |
| `agent_recovered` | That agent is heard from again | low |
| `sensor_failed` | A heartbeat reports a sensor turning `failed`, its error changing while failed, or its panic count rising (the first report after the agent restarted, or a change restarted that sensor, whose count starts again: any panic it counts) | high |
| `agent_report_refused` | An agent reported a token it was not given | high |
| `agent_enroll_refused` | An enrollment under an enrolled hostname was refused | medium |
| `agent_pending_approval` | An agent enrolled or re-enrolled with a token that holds its agents for approval, and waits; again each hour while it waits, at most 10 an hour across all hosts | medium |
| `group_sensors_reduced` | A group save removed or disabled a running profile sensor on at least one member, or a member removal took a running group sensor off its host; one per request | high |

Each code and subject alerts at most once an hour, but for
`group_sensors_reduced`, an announcement of a change someone made, which
the hourly limit never holds back and which is not sent later when no
channel takes it. A silence or sensor
failure that the hourly limit (or having no channel) holds back is sent
later; a refusal held back is raised by the next refusal for the same
subject; an `agent_pending_approval` held back is raised by the agent's
next heartbeat, or by the monitor's check, once nothing holds it back.

## On the host

The agent's key, its spool and the honeypots' keys
(`keys/`: SSH host keys, the RDP private key, seeds; `0600`, written
through a temporary file and a rename, never sent to the console) sit in a
state directory readable only by the agent's account (on Windows, an
access list of SYSTEM, Administrators and the agent's account, applied at
every start; the agent refuses to start if it cannot apply it).

Since a
directory's owner can always rewrite its access list, Windows agents check
the owner of the state directory and its `keys` directory: SYSTEM,
Administrators or the agent's own account, a plain directory (not a link
or a junction), and an owner that can be read (`agent/internal/config`).
What that protects depends on the path:

- **An enrollment** (`--enroll`, `--enroll-file`, the MSI with `SERVER`)
  refuses any other owner before it sends or writes anything, naming the
  directory, the owner's SID and the fix. So a standard user who made
  `%PROGRAMDATA%\f0-deception` before an enrollment cannot receive the key
  it writes.
- **The packaged agent** (`--package-managed`: the MSI's service) refuses
  the same at every start, so it does not start. So a directory a
  standard user made, with an `agent.yaml` naming a console of theirs,
  before a property-less MSI install (Group Policy) is not taken for an
  enrolled agent's state.
- **The one-line installer's agent, enrolled already,** only warns, once
  per directory at each start, and runs on (Known limits). A standard user
  who made the directory before an earlier release's enrollment, or who
  planted an `agent.yaml` before the one-liner's service started, keeps an
  owner's rights over the key and over the console the agent trusts until
  an administrator acts on the warning.

The agent never changes or removes such a directory, and makes the ones it
creates owned by Administrators. The spool
holds no captured value: a trigger's password or NTLM response line is
taken out of the event before the file is written, which then says only
its name and length, and held in the agent's memory under the event's id
until the console has the event (at most 10 000 events and 4 MiB).

A
restart, or held values that are full, loses it: the event is sent with
that entry marked `lost`, which proves nothing at the console. At its
first start an agent of this release rewrites, in place, each spool file
an earlier release wrote with a value in it; a file whose value the held
values have no room for, or that cannot be rewritten, is left as it was,
its value on disk, and sent with it.

The SSH honeypot no
longer writes the password to the agent log; it logs the username and the
commands run. After a Windows agent has copied a per-user `agent.yaml`
into the protected directory and read it back, it deletes the old copy.
