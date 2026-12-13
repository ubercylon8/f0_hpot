# Agent packages (deb, rpm)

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
| `in-container.sh` | `build`: runs nfpm in a container (above); `inspect`: runs `inspect-packages.sh` on each package in the pinned Debian or Rocky image, with no network, against the sha256 of the `f0-deception-agent-linux-<arch>` beside it; CI and the release run both |
| `inspect-packages.sh` | prints a package's control fields and files; fails when `/usr/bin/f0-deception-agent` is missing or is not the release binary the package was built from (by sha256), on a file under `/etc/f0-deception-agent/` or named `enroll.env`, on `F0_AGENT_ENROLL_TOKEN=`/`F0_AGENT_SERVER=` with a value or an `f0et_`/`f0k_` token-shaped string in any unpacked file, maintainer script, the header or the file list, and on an `-enroll`/`-server` argument (one or two dashes, `=` or space, quoted or not) anywhere but in the release binary |
| `test-in-container.sh` | installs, upgrades, removes and purges a package in containers with `--network none` |
| `fakeconsole.go` | answers an enrolment on the container's loopback for the test (`//go:build ignore`; never packaged) |

When the one-line installer's unit (`/etc/systemd/system/f0-deception-agent.service`) exists, the service of that name
is the installer's: the scripts never start, restart, enable, stop or disable it, and purge keeps the state it uses;
each says so.

The scripts are POSIX `sh`, shared by both formats (they tell dpkg's arguments from rpm's), work without systemd
(`[ -d /run/systemd/system ]`), never source the enrol file and make no network call but the agent's enrolment.

## Testing

```sh
sh packaging/test-in-container.sh bin/f0-deception-agent-1.2.3-linux-amd64.deb "" bin/f0-deception-agent-linux-amd64
sh packaging/test-in-container.sh bin/f0-deception-agent-1.2.3-linux-amd64.rpm "" bin/f0-deception-agent-linux-amd64
```

The second argument is an image pinned by digest (empty: the script's pinned `debian:12-slim` for a .deb,
`rockylinux/rockylinux:9-minimal` for a .rpm); the third, if given, is the binary the package must hold. Each case
runs once without systemd and once with `/run/systemd/system` present; `systemctl` is a stub that records its calls,
and the package manager runs with a decoy `HOME`. The test needs `go` (it builds `fakeconsole.go`); a case that does
not apply to the format prints SKIP. The engine is `$CONTAINER_ENGINE` (default `docker`); `CASES` picks cases;
`EXPECT_SKIPPED`, when set (even to ''), names the cases that must skip, and the run fails if any other skips or one
of them does not (CI: empty for the deb, `abort purge purge_beside_installer` for the rpm). arm64 packages are
inspected, not installed:

```sh
sh packaging/in-container.sh inspect bin/f0-deception-agent-1.2.3-linux-*.deb bin/f0-deception-agent-1.2.3-linux-*.rpm
```

Lint:

```sh
docker run --rm --network none -v "$PWD/packaging:/mnt:ro" -w /mnt \
  koalaman/shellcheck:stable@sha256:bb596a0d169b85ddd81d8b6d3a2ff6d5baf5fca10b97f575ebc647c3dff62b3d \
  scripts/postinstall.sh scripts/preremove.sh scripts/postremove.sh test-in-container.sh inspect-packages.sh in-container.sh
```
