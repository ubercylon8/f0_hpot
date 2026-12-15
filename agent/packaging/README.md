# Agent packages (deb, rpm, MSI)

`make packages VERSION=v1.2.3` (from `agent/`, after `make release VERSION=v1.2.3`) wraps the Linux binaries in
`bin/` byte for byte into `bin/f0-deception-agent-1.2.3-linux-{amd64,arm64}.{deb,rpm}`. `VERSION` must pass
`check_release_tag.sh` and equal `bin/.version`, which `make release` writes. File times are `SOURCE_DATE_EPOCH`
(default: the last commit's time), so a commit always gives the same package bytes. nfpm is `$(NFPM)`, default
`nfpm` on `PATH`, pinned at v2.48.0 and built static, since it runs only inside a container (`in-container.sh build`:
pinned Debian image, no network, read-only root; mounted are an empty output directory, the binary, this directory and
nfpm, never the checkout or a CI runner's environment files), so docker (or `$CONTAINER_ENGINE`) is needed:

```sh
CGO_ENABLED=0 GOBIN=<dir> go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.48.0
make packages VERSION=v1.2.3 NFPM=<dir>/nfpm
```

| File | What it is |
|---|---|
| `nfpm.yaml` | `/usr/bin/f0-deception-agent`, the unit, and `/etc/f0-deception-agent/` (0700); no token, key or server address |
| `f0-deception-agent.service` | `/usr/lib/systemd/system/`; runs the agent with `--package-managed` (never self-updates) |
| `scripts/postinstall.sh` | makes `/etc/f0-deception-agent` 0700 root; enrols only from its `enroll.env`, never on an enrolled host; enables the service only after a successful enrolment |
| `scripts/preremove.sh` | a removal (not an upgrade) disables and stops the service, unless the one-line installer's unit (`/etc/systemd/system`) overrides it |
| `scripts/postremove.sh` | deb purge removes `/etc/f0-deception-agent` and `/root/.f0-deception`, counting (never deleting) the files `keys/host-writes.json` lists; rpm erase keeps both |
| `in-container.sh` | `build`: runs nfpm in a container (above); `msi`: runs wixl in a container (below); `inspect`: runs `inspect-packages.sh` on each deb or rpm in the pinned Debian or Rocky image, and `inspect-msi.sh` on an MSI in the wixl image, with no network, against the sha256 of the `f0-deception-agent-linux-<arch>` or `f0-deception-agent-windows-amd64.exe` beside it; CI and the release run both |
| `inspect-packages.sh` | prints a package's control fields and files; fails when `/usr/bin/f0-deception-agent` is missing or is not the release binary the package was built from (by sha256), on a file under `/etc/f0-deception-agent/` or named `enroll.env`, on `F0_AGENT_ENROLL_TOKEN=`/`F0_AGENT_SERVER=` with a value or an `f0et_`/`f0k_` token-shaped string in any unpacked file, maintainer script, the header or the file list, and on an `-enroll`/`-server` argument (one or two dashes, `=` or space, quoted or not) anywhere but in the release binary |
| `f0-deception-agent.wxs` | the MSI (below) |
| `wixl.Dockerfile` | wixl and msitools 0.106 on a pinned `debian:trixie-slim`, packages pinned by version |
| `inspect-msi.sh` | fails when the MSI's payload is not exactly the release exe (by sha256), when its service, service control, enrolment custom action, launch conditions or registry searches are not the rows the `.wxs` makes (wixl drops what it does not know and exits 0), when the Property table gives `SERVER` or `ENROLL_TOKEN_FILE` a value, and on an enrolment value, a token-shaped string, a URL other than the homepage, or an `-enroll`/`-server` argument outside the one custom action, in any table, the summary information or the stream list (the exe: values and tokens only); prints the tables only when it passes |
| `test-in-container.sh` | installs, upgrades, removes and purges a package in containers with `--network none` |
| `fakeconsole.go` | answers an enrolment on the container's loopback for the test (`//go:build ignore`; never packaged) |

When the one-line installer's unit (`/etc/systemd/system/f0-deception-agent.service`) exists, the service of that name
is the installer's: the scripts never start, restart, enable, stop or disable it, and purge keeps the state it uses;
each says so.

The scripts are POSIX `sh`, shared by both formats (they tell dpkg's arguments from rpm's), work without systemd
(`[ -d /run/systemd/system ]`), never source the enrol file and make no network call but the agent's enrolment.

## MSI

`make msi VERSION=v1.2.3` (after `make release VERSION=v1.2.3`) wraps `bin/f0-deception-agent-windows-amd64.exe` byte
for byte into `bin/f0-deception-agent-1.2.3-windows-amd64.msi`. wixl 0.106 runs in a container built from
`wixl.Dockerfile` (the image build is the one step with a network; it is sent that file alone), with no network, as
the caller, a read-only root, and only an empty output directory, the exe and this directory mounted. Any wixl output on
stderr fails the build. ProductVersion is the version padded to three numbers (`v1` gives 1.0.0, `v0.0.0` gives 0.0.0);
a fourth number, or one over 255.255.65535, is refused, since Windows Installer would not order it
(`in-container.sh msi-version`; the release's tag check runs it, so such a tag is refused before anything is built).

```bat
msiexec /i "f0-deception-agent-1.2.3-windows-amd64.msi" /qn
msiexec /i "f0-deception-agent-1.2.3-windows-amd64.msi" /qn SERVER=https://console.example.test ENROLL_TOKEN_FILE="C:\path\enroll.env"
msiexec /x "f0-deception-agent-1.2.3-windows-amd64.msi" /qn
```

- It installs `%ProgramFiles%\f0_hpot\f0-deception-agent.exe` and registers the service `f0-deception-agent`:
  LocalSystem, automatic start, run with `--package-managed`. Without `SERVER` it does not start it: an agent that is
  not enrolled cannot run.
- With `SERVER` and `ENROLL_TOKEN_FILE` (the enrol file's format, `F0_AGENT_ENROLL_TOKEN=...`), a deferred custom action
  runs `"<install dir>\f0-deception-agent.exe" --package-managed --server "[SERVER]" --enroll-file "[ENROLL_TOKEN_FILE]"` as SYSTEM after
  the exe is installed; then the MSI writes the enrolled marker and registers and starts the service. A failed
  enrolment fails the install (1603), which is rolled back. A successful enrolment is not rolled back: if a later step
  fails, the install is, but the state in `%PROGRAMDATA%\f0-deception` and the console's record stay, so a retry with
  `SERVER` fails (409, 1603). Install without `SERVER` and `sc start` once (below), or retire the agent in the console,
  delete the state and install again with `SERVER`.
  The token is never on a command line or in msiexec's log; the file is the operator's to keep private (on Windows the
  agent does not check its ACL) and to remove once msiexec returns 0, 3010 or 1641: the MSI leaves it as it was. Write
  it as ASCII or UTF-8 without a byte-order mark (`Set-Content -Encoding ascii`): Windows PowerShell's `>` writes
  UTF-16, which the agent refuses, and msiexec reports only 1603. `SERVER` is https, or http only to this
  host's loopback address (the agent refuses any other, as every enrolment does). That rule reads the URL after
  Windows has split the command line, so it does not guard the quoting: a `"` in `SERVER` or `ENROLL_TOKEN_FILE`
  closes its quoted argument and can append flags. The guard is the agent's flag parser, which refuses a flag given
  twice (a second `--server` would otherwise win) and an argument that is not a flag, and `--package-managed`, under
  which the agent refuses `--install` and `--uninstall`; so such an install fails (1603) and enrols nothing.
  `inspect-msi.sh` holds the command line to the character, and CI installs one with an injected `--server` and one
  with an injected `--install`.
- An upgrade (a later version's `msiexec /i`, with no property) replaces the earlier one and starts the service again
  when the host's agent is enrolled, without enrolling a second time. It knows by the enrolled marker
  `HKLM\Software\f0_hpot\agent\Enrolled` (DWORD 1), which the MSI writes when it enrols the agent and the enrolled
  agent writes at every start as this package's service (`--package-managed`); uninstall deletes the key. It is the
  one thing the agent writes outside its state directory, a registry value, not a file. The MSI reads the value raw, so
  any value named `Enrolled` counts; the agent sets anything but 1 back to 1 at its next start. Enrolment runs only on
  an install given `SERVER` and `ENROLL_TOKEN_FILE` on a host without the marker, never on a repair; a marker left
  without the state (the state directory deleted by hand) skips it until the MSI is uninstalled. Another build of the
  same version (a new ProductCode: wixl builds are not reproducible) is refused, saying so.
- A failed enrolment's reason is not in msiexec's output or log: run the same enrolment by hand from an elevated
  prompt with the release's exe, `f0-deception-agent-windows-amd64.exe --server <url> --enroll-file <file>`, to see
  it. If that succeeds the host is enrolled: install the MSI without `SERVER` (below).
- **A host that already holds an agent's state** (`%PROGRAMDATA%\f0-deception\agent.yaml`: the one-line installer's
  agent after `--uninstall`, an agent enrolled by hand) is not recognised at the first install: wixl 0.106 has no
  `DirectorySearch`/`FileSearch`, the only way an MSI finds a file before it installs. On such a host install the MSI
  **without** `SERVER`, make Administrators the owner of the state directory
  (`icacls "%PROGRAMDATA%\f0-deception" /setowner *S-1-5-32-544 /T`: the packaged service refuses a state directory
  another account owns, and an elevated prompt may have left the administrator's own account its owner), then start
  the service by hand once, `sc start f0-deception-agent` (or let the next boot start it). The agent then writes the
  enrolled marker, so every later upgrade starts it. With `SERVER` the agent would
  enrol again, which the console refuses for a host name it knows (the install fails with 1603).
- The service of the one-line installer (`f0-deception-agent --install`) has the same name: the MSI refuses that host
  (a launch condition) and says what to run: `--uninstall`, this package without `SERVER`, the `icacls /setowner` above,
  `sc start`.
- Uninstall stops and removes the service and the exe; the state in `%PROGRAMDATA%\f0-deception` is kept.
- The agent sets the service's recovery actions (restart after 10 s, 30 s, 60 s) itself when it runs: wixl cannot.
  It does so at every start, so it replaces actions an administrator or a policy set on the service.
- `SERVER` and `ENROLL_TOKEN_FILE` are not secure properties (wixl writes `SecureCustomProperties` for its upgrade
  rows and refuses a second), so they take effect only when an administrator or SYSTEM runs the install.
- The MSI is not reproducible (wixl stamps a new revision UUID and the build time) and not Authenticode-signed.

The `agent-msi` job of CI installs it on a GitHub-hosted `windows-latest` runner: a failed enrolment rolled back, the
launch condition, an install without `SERVER`, an upgrade, an uninstall; then, against `fakeconsole.go` on the
runner's loopback address, an enrolling install (the service running, the recovery actions the agent set, the token
file left as it was), an upgrade with no property that starts it again without enrolling again, an uninstall that
keeps the state and removes the marker, and the way onto a host enrolled before (the exe enrols, the MSI without
`SERVER`, `sc start` once, the marker the agent writes), then that host's upgrade with no property, which starts the
service with no `sc start`.

## Testing

```sh
sh packaging/test-in-container.sh bin/f0-deception-agent-1.2.3-linux-amd64.deb "" bin/f0-deception-agent-linux-amd64
sh packaging/test-in-container.sh bin/f0-deception-agent-1.2.3-linux-amd64.rpm "" bin/f0-deception-agent-linux-amd64
```

The second argument is an image pinned by digest (empty: the script's pinned `debian:12-slim` for a .deb,
`rockylinux/rockylinux:9-minimal` for a .rpm); the third, if given, is the binary the package must hold. Each case
runs once without systemd and once with `/run/systemd/system` present (one case puts a copy of the packaged unit in
`/etc/systemd/system`, as `systemctl edit --full` does, which the scripts treat as the package's own); `systemctl` is a stub that records its calls,
and the package manager runs with a decoy `HOME`. The test needs `go` (it builds `fakeconsole.go`); a case that does
not apply to the format prints SKIP. The engine is `$CONTAINER_ENGINE` (default `docker`); `CASES` picks cases;
`EXPECT_SKIPPED`, when set (even to ''), names the cases that must skip, and the run fails if any other skips or one
of them does not (CI: empty for the deb, `abort purge purge_beside_installer` for the rpm). arm64 packages are
inspected, not installed:

```sh
sh packaging/in-container.sh inspect bin/f0-deception-agent-1.2.3-linux-*.deb bin/f0-deception-agent-1.2.3-linux-*.rpm \
  bin/f0-deception-agent-1.2.3-windows-amd64.msi
```

Lint:

```sh
docker run --rm --network none -v "$PWD/packaging:/mnt:ro" -w /mnt \
  koalaman/shellcheck:stable@sha256:bb596a0d169b85ddd81d8b6d3a2ff6d5baf5fca10b97f575ebc647c3dff62b3d \
  scripts/postinstall.sh scripts/preremove.sh scripts/postremove.sh test-in-container.sh inspect-packages.sh in-container.sh inspect-msi.sh
```
