# Agent packages (deb, rpm)

`make packages VERSION=v1.2.3` (from `agent/`, after `make release VERSION=v1.2.3`) wraps the Linux binaries in
`bin/` byte for byte into `bin/f0-deception-agent-1.2.3-linux-{amd64,arm64}.{deb,rpm}`. `VERSION` must pass
`check_release_tag.sh` and equal `bin/.version`, which `make release` writes. File times are `SOURCE_DATE_EPOCH`
(default: the last commit's time), so a commit always gives the same package bytes. nfpm is `$(NFPM)`, default
`nfpm` on `PATH`; the pinned version is v2.49.2:

```sh
GOBIN=<dir> go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.2
make packages VERSION=v1.2.3 NFPM=<dir>/nfpm
```

| File | What it is |
|---|---|
| `nfpm.yaml` | `/usr/bin/f0-deception-agent`, the unit, and `/etc/f0-deception-agent/` (0700); no token, key or server address |
| `f0-deception-agent.service` | `/usr/lib/systemd/system/`; runs the agent with `--package-managed` (never self-updates) |
| `scripts/postinstall.sh` | makes `/etc/f0-deception-agent` 0700 root; enrols only from its `enroll.env`, never on an enrolled host; enables the service only after a successful enrolment |
| `scripts/preremove.sh` | a removal (not an upgrade) disables and stops the service, unless the one-line installer's unit (`/etc/systemd/system`) overrides it |
| `scripts/postremove.sh` | deb purge removes `/etc/f0-deception-agent` and `/root/.f0-deception`, counting (never deleting) the files `keys/host-writes.json` lists; rpm erase keeps both |
| `inspect-packages.sh` | prints each package's control fields and files; fails on a file under `/etc/f0-deception-agent/`, an `enroll.env`, or `F0_AGENT_ENROLL_TOKEN=`/`F0_AGENT_SERVER=` with a value |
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
not apply to the format prints SKIP. The engine is `$CONTAINER_ENGINE` (default `docker`); `CASES` picks cases. arm64 packages are inspected, not installed.
CI runs `inspect-packages.sh` on the runner over all four packages; without `dpkg-deb` and `rpm` on the host, run it in
the pinned images:

```sh
docker run --rm --network none -v "$PWD/packaging:/p:ro" -v "$PWD/bin:/o:ro" \
  debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e \
  sh /p/inspect-packages.sh /o/f0-deception-agent-1.2.3-linux-amd64.deb /o/f0-deception-agent-1.2.3-linux-arm64.deb
docker run --rm --network none -v "$PWD/packaging:/p:ro" -v "$PWD/bin:/o:ro" \
  rockylinux/rockylinux:9-minimal@sha256:96aef88435673089451d3ca68780d3f68936f19a03b15b685bff54e55b6ef3a5 \
  sh /p/inspect-packages.sh /o/f0-deception-agent-1.2.3-linux-amd64.rpm /o/f0-deception-agent-1.2.3-linux-arm64.rpm
```

Lint:

```sh
docker run --rm --network none -v "$PWD/packaging:/mnt:ro" -w /mnt \
  koalaman/shellcheck:stable@sha256:bb596a0d169b85ddd81d8b6d3a2ff6d5baf5fca10b97f575ebc647c3dff62b3d \
  scripts/postinstall.sh scripts/preremove.sh scripts/postremove.sh test-in-container.sh inspect-packages.sh
```
