# Upgrade the agent fleet

Agents self-update when built with an embedded Ed25519 public key:

```sh
# operator side: sign a release
openssl genpkey -algorithm ed25519 -out release.key
openssl pkey -in release.key -pubout -out release.pub

cd agent && RELEASE_PRIVKEY=../release.key make release
# upload bin/ + bin/release-manifest.json to a URL, then:
export F0_UPDATE_MANIFEST_URL=https://your.cdn/release-manifest.json
# embed pub key into future agent builds.
#
# Two things this line gets wrong if you shorten it:
#   * -X needs the FULL import path, not "update.…", or the symbol is
#     silently not matched and the updater is a permanent no-op.
#   * the key must be the RAW 32 bytes, not the PEM. base64-ing release.pub
#     directly yields "public key has wrong size" at runtime.
PUB=$(openssl pkey -in release.key -pubout -outform DER | tail -c 32 | base64 -w0)
go build -ldflags "-X github.com/f0rt1ka/f0-deception-agent/internal/update.UpdatePublicKey=$PUB" .
```

Running agents fetch, verify, swap and restart themselves once per poll
interval (default 60s — not hourly).

Upgrade the console first, then the agents: see the CHANGELOG's upgrade
notes 29 and 40 for what an agent not yet upgraded is refused meanwhile.

An agent installs a release only when its version is higher than its own.
`make release` takes the version from `git describe`, so build releases
from a tag such as `v1.4.0`: a build from a commit between tags
(`v1.4.0-3-g<commit>`), from a repository without tags (a bare commit id)
or a plain `go build` (`0.1.0-dev`) cannot be ordered, never updates
itself, and no agent moves to it.

Set `VERSION=1.4.1` on the `make` line
to choose one explicitly, and `UPDATE_PUBKEY=$PUB` to embed the key in
every binary it builds. Check what a binary carries before you ship it:

```sh
./bin/f0-deception-agent-linux-amd64 --version
# version v1.4.0
# update-key <first 16 hex characters of the SHA-256 of the key>, or none
```

The release workflow (`.github/workflows/release.yml`, on a `v*` tag) does
all of this for you: it derives the public key from the
`RELEASE_ED25519_KEY` secret, embeds it, signs the manifest, checks the
result, and publishes the binaries and the agent packages (deb and rpm
for Linux amd64 and arm64, an MSI for Windows amd64) with `SHA256SUMS`,
two SPDX SBOMs and a build-provenance attestation
([Release supply chain](releases.md)).

**Agents installed from a package do not update themselves.** They run
with `--package-managed`, so `F0_UPDATE_MANIFEST_URL` changes nothing for
them: upgrade them through the package manager, from your fleet tooling,
with the later release's packages:

```sh
sudo apt install ./f0-deception-agent-1.4.1-linux-amd64.deb   # Debian, Ubuntu
sudo dnf install ./f0-deception-agent-1.4.1-linux-amd64.rpm   # RHEL, Rocky, Fedora
```

```powershell
msiexec /i "f0-deception-agent-1.4.1-windows-amd64.msi" /qn    # Windows, elevated; no property
```

Each keeps the agent's state and enrollment and enrolls nothing again. A
deb or rpm restarts the service only if it was running, so one an
administrator stopped stays stopped; the MSI starts the service whenever
its enrolled marker is set, one an administrator had stopped included.

A Windows
host moved to the MSI from the one-liner needs, after its first install,
one `icacls ... /setowner *S-1-5-32-544 /T` on its state directory and one
`sc start`, then no more ([Windows: the MSI](packages.md)). One fleet can mix packaged agents and
self-updating ones; a host is either, never both.

There is no apt or dnf
repository: distribute the files yourself. Installing, the enrol file,
removing and moving a host from the one-liner are in
[Installing from a package](packages.md).

Build the packages yourself from `agent/`, after `make release` with the
same `VERSION`, the tag with its `v`: `make packages VERSION=v1.4.1` (deb and rpm) and
`make msi VERSION=v1.4.1`. Both run their tool (nfpm, wixl) in a container
with no network, so they need docker; `agent/packaging/README.md` has the
details.

**The MSI step needs Debian's archive at release time.** wixl's image is
built when the release runs, with apt, from `agent/packaging/wixl.Dockerfile`:
a base image pinned by digest and wixl's packages pinned by version
(`0.106+repack-1`), fetched from Debian's signed archive, before the signing
key is on disk.

If Debian withdraws that version, the release stops at the
MSI step, after the tag is pushed and before anything is signed or
published: pin the version Debian now serves in `wixl.Dockerfile`, check
it on a branch (CI builds and installs the MSI), and tag again.

The MSI a
release publishes is inspected, never installed, before it is published:
CI installs a build of the same source, versioned `0.0.x`, on a
GitHub-hosted Windows runner (wixl's builds are not reproducible, so it is
another file).

Note the manifest cannot be served from the console API: `GET
/api/v1/agent-releases/:file` only matches `f0-deception-agent-*`, so
`release-manifest.json` returns 400. Host it on any static server.
