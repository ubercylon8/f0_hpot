# Agent packages (deb, rpm)

`make packages VERSION=v1.2.3` (from `agent/`, after `make release VERSION=v1.2.3`) wraps the Linux binaries in
`bin/` byte for byte into `bin/f0-deception-agent-1.2.3-linux-{amd64,arm64}.{deb,rpm}`. `VERSION` must pass
`check_release_tag.sh`. nfpm is `$(NFPM)`, default `nfpm` on `PATH`; the pinned version is v2.49.2:

```sh
GOBIN=<dir> go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.2
make packages VERSION=v1.2.3 NFPM=<dir>/nfpm
```

| File | What it is |
|---|---|
| `nfpm.yaml` | `/usr/bin/f0-deception-agent`, the unit, and `/etc/f0-deception-agent/` (0700); no token, key or server address |
| `f0-deception-agent.service` | `/usr/lib/systemd/system/`; runs the agent with `--package-managed` (never self-updates) |
| `scripts/postinstall.sh` | enrols only from `/etc/f0-deception-agent/enroll.env`, never on an enrolled host; enables the service only after a successful enrolment |
| `scripts/preremove.sh` | a removal (not an upgrade) disables and stops the service, unless the one-line installer's unit (`/etc/systemd/system`) overrides it |
| `scripts/postremove.sh` | deb purge removes `/etc/f0-deception-agent` and `/root/.f0-deception`, counting (never deleting) the files `keys/host-writes.json` lists; rpm erase keeps the state |
| `test-in-container.sh` | installs, upgrades, removes and purges a package in containers with `--network none` |

The scripts are POSIX `sh`, shared by both formats (they tell dpkg's arguments from rpm's), work without systemd
(`[ -d /run/systemd/system ]`), never source the enrol file and make no network call but the agent's enrolment.

## Testing

```sh
sh packaging/test-in-container.sh bin/f0-deception-agent-1.2.3-linux-amd64.deb "" bin/f0-deception-agent-linux-amd64
sh packaging/test-in-container.sh bin/f0-deception-agent-1.2.3-linux-amd64.rpm "" bin/f0-deception-agent-linux-amd64
```

The second argument is an image pinned by digest (empty: the script's pinned `debian:12-slim` for a .deb,
`rockylinux/rockylinux:9-minimal` for a .rpm); the third, if given, is the binary the package must hold. Each case
runs once without systemd and once with `/run/systemd/system` present; `systemctl` is a stub that records its calls.
The engine is `$CONTAINER_ENGINE` (default `docker`). arm64 packages are inspected (`dpkg-deb -I`/`-c`,
`rpm -qpi`/`-qpl`), not installed. Lint:

```sh
docker run --rm --network none -v "$PWD/packaging:/mnt:ro" -w /mnt \
  koalaman/shellcheck:stable@sha256:bb596a0d169b85ddd81d8b6d3a2ff6d5baf5fca10b97f575ebc647c3dff62b3d \
  scripts/postinstall.sh scripts/preremove.sh scripts/postremove.sh test-in-container.sh
```
