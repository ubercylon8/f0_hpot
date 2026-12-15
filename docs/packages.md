# Install from a package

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

## The enrol file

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
  mode.

  On Windows neither its owner nor its access list is checked: keep
  it where only administrators can read it.
- The agent never writes or removes the file. The deb and rpm postinstall
  removes it after a successful enrollment, or unused on a host enrolled
  already, and keeps it after a failure; the MSI never removes it, so your
  tooling does.

The server must be https, or http to the host's loopback address, as for
every enrollment ([Enrollment](enrollment.md)).

## `--enroll-file` and `--package-managed`

`--enroll-file <path>` enrolls with the file's server and token and then
**exits**: unlike `--enroll`, it does not go on to run the agent, since a
package script or an installer's action must return before the service
starts the agent. With `--install` it goes on to install the service, as
`--enroll` does.

`--enroll` and `--enroll-file` together are refused. The
token is never on a command line, so it is in no process listing or shell
history.

`--package-managed` is how the packaged service runs the agent. Such an
agent never updates itself, even with `F0_UPDATE_MANIFEST_URL` set (it
logs once that updates come from the package manager): the package
manager owns the binary, and a binary replaced behind it would no longer
be the one the package database lists.

`--install` and `--uninstall` are
refused with it; remove the package instead. Upgrade a packaged agent by
installing the later package.

## Linux: deb and rpm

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
binary.

The state directory is `/root/.f0-deception`, the one the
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
built enrolls then if an `enroll.env` is present, systemd or not.

Build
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
  `WARNING` that they stay where they are.

  Once the state is gone nothing
  lists them, so retire the agent's breadcrumbs and deployments in the
  console first, wait until they show `retired`, then retire the agent
  and purge ([Retirement](retirement.md)).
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
it.

The copy is yours and stays after a removal; customise with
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

## Windows: the MSI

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
  the file's path are in the log.

  The file need not name the server; when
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
  enrollment counts as a use of the token.

  A retry with `SERVER` then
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
service stopped).

It knows that by the
**enrolled marker**, `HKLM\Software\f0_hpot\agent\Enrolled`, a DWORD `1`
in the 64-bit view of the registry: the MSI writes it when it enrolls the
agent, and the agent writes it at every start when it is enrolled and
runs as this package's service (`agent/enrolled_marker.go`).

The MSI takes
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
agent planted ([Retirement](retirement.md)).

**A host whose agent was enrolled before** (by the one-liner, by hand, or
before the MSI was uninstalled) holds `%PROGRAMDATA%\f0-deception\agent.yaml`,
which the MSI cannot see: the wixl toolset that builds it has no file
search. With `SERVER` the agent would enroll again, which the console
refuses for a host name it knows (`409 hostname_enrolled`), and the install
fails with 1603.

On such a host install the MSI **without** `SERVER`,
make Administrators the owner of the state directory, and start the
service once by hand; the agent then writes the marker, and every later
upgrade starts it. The packaged service refuses a state directory another
account owns ("Windows owner" in [Trigger spool](spool.md)), and the one-liner's
enrollment from an elevated prompt may have left the administrator's own
account its owner; check what the directory holds if you did not enroll
it yourself.

When the one-line installer's service exists, the MSI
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
one-liner's `--install` sets them (wixl cannot write them).

It replaces
actions an administrator or a policy set on the service. A failure to set
them is logged and the agent runs on.

**Limits.** The MSI is not reproducible (wixl stamps each build with a new
revision id and the build time) and is not Authenticode-signed: the
console's code signing signs `.exe` files only. Check it against the
release's signed manifest or `SHA256SUMS`, which list its SHA-256 like
every file's.

Its ProductVersion is the tag's version padded to three
numbers (`v1.2` is 1.2.0), so the release refuses a tag with a fourth
number, or a number over 255.255.65535, before it builds anything.
