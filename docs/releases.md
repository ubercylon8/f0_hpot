# Release integrity

Agent releases are built by `.github/workflows/release.yml` when a `v*`
tag is pushed. The workflow refuses a tag that is not a plain dotted
version, embeds the update public key derived from the signing secret,
checks that the built binary reports that key and the tag's version, signs
the manifest and verifies the signature with the agent's own code, then
publishes the binaries, the signed manifest, `SHA256SUMS`, two SPDX SBOMs
and a build-provenance attestation of the binaries and the manifest.

Every
action is pinned by commit SHA, and the workflow audit (zizmor) is a
blocking check.

**The agent packages.** The same release builds, from the binaries it has
just built, byte for byte, a deb and an rpm for Linux amd64 and arm64
(`make packages`, nfpm v2.48.0) and an MSI for Windows amd64 (`make msi`,
wixl 0.106), named `f0-deception-agent-<version>-linux-<arch>.<deb|rpm>`
and `f0-deception-agent-<version>-windows-amd64.msi`.

Each tool is
third-party code, so it runs only in a throwaway container
(`agent/packaging/in-container.sh`): an image pinned by digest (wixl's is
built from a pinned `debian:trixie-slim` with its packages pinned by
version; building that image is the one step with a network), with
`--network none`, a read-only root, no privilege gain, and only an empty
output directory, the one binary and the packaging files mounted.

It never
sees the checkout, the signing key, the job's tokens or the runner's
environment files. nfpm is compiled with `go install` against the Go
checksum database before it runs; any output of wixl on its error stream
fails the build, since wixl drops what it does not understand and still
succeeds.

The packages are built before the manifest is signed, so they
are in the signed manifest, `SHA256SUMS`, the provenance attestation and
the release, like every `f0-deception-agent-*` file. An agent that updates
itself still fetches only its own binary, `f0-deception-agent-<os>-<arch>`
(`.exe` on Windows), never a package; a packaged agent never updates
itself (`--package-managed`).

Before anything is signed, the release inspects each package
(`inspect-packages.sh`, `inspect-msi.sh`, in the pinned images with no
network), as CI does on every push, and fails when:

- the packaged agent is not the release binary it was built from (by
  SHA-256), or, in the MSI, the payload is anything more than that exe;
- a deb or rpm holds a file under `/etc/f0-deception-agent` or a file
  named `enroll.env`;
- any unpacked file, maintainer script, header, file list, MSI table,
  summary or stream holds `F0_AGENT_ENROLL_TOKEN=` or `F0_AGENT_SERVER=`
  with a value, or a string shaped like an enrollment token or an API key
  (`f0et_` or `f0k_` and 20 or more characters);
- anything but the release binary holds an `-enroll` or `-server`
  argument (one or two dashes, `=` or a space, quoted or not), the MSI's
  one enrollment action aside;
- an MSI table, its summary information or its stream list names a URL
  other than the project's homepage;
- the MSI's service, service control, enrollment action, launch
  conditions, upgrade rows or registry rows are not exactly the ones
  `agent/packaging/f0-deception-agent.wxs` makes, or its Property table
  gives `SERVER` or `ENROLL_TOKEN_FILE` a value.

So **no package carries a secret**: no token, no key and no server
address. An agent installed from one enrolls from an enrol file the
operator's tooling writes on the host ([Agent trust](agent-trust.md)).

CI also tests the amd64 deb and rpm in pinned containers with no network
(`agent/packaging/test-in-container.sh`, with `systemctl` a stub that
records its calls): the deb is installed, enrolled, upgraded, removed and
purged, beside the one-line installer's unit, beside a copy of the
packaged unit in `/etc/systemd/system` (which is the package's own: an
upgrade restarts it, a removal stops it, a purge removes the state) and
with neither. The deb must run every case.

The rpm runs the same cases but must skip exactly the three
that apply to dpkg alone (dpkg's abort path and the two purges: rpm has
no purge, and its erase is tested as a removal).

It also installs, upgrades
and uninstalls the MSI on a GitHub-hosted `windows-latest` runner, against
a test console on the runner's loopback address, and checks there that
the agent gives its state directory to Administrators; that, once
`BUILTIN\Users` owns it, the one-liner's enrolled agent warns with the fix
and keeps running, while the MSI's service stays stopped (and its exe,
run with the service's command line, refuses with the fix) until the
documented `icacls /setowner` makes it start; and that an enrollment into
a directory `BUILTIN\Users` owns is refused with nothing written, the
owner unchanged throughout.

**The two SBOMs.** `f0-deception-agent.spdx.json` is made from the
`agent/` directory: the Go module and its dependencies, and, since the
packages are in `agent/bin` when it runs, the deb and rpm packages too.
`f0-deception-agent-packages.spdx.json` is made from `agent/bin`, the files
the release publishes: each deb and rpm, named by its file with its version
and checksums, and the Go modules of each binary.

The release fails when
either is empty or the second does not name every deb and rpm. Neither
catalogues the MSI (the generator has no MSI cataloguer) or looks inside a
package: the binary in a package is the published binary, which both
catalogue.

**Reproducible, but for the MSI.** The deb and rpm are reproducible: their
file times are `SOURCE_DATE_EPOCH`, the time of the tagged commit, and the
rpm's build host is written as `localhost`, so one commit gives the same
bytes. The MSI is not: wixl stamps each build with a new revision id and
the time it ran.

Nor is the MSI Authenticode-signed: the console's code
signing signs `.exe` files only, and the release signs none. Its SHA-256 is
in the signed manifest and `SHA256SUMS`, and the attestation covers it, as
for every file. The release refuses a tag the MSI cannot version (a fourth
number, or one over 255.255.65535) before it builds anything.

This workflow has not been run with the real signing secret: the first
tag will be its first run.

The tag check guards against accidents, not attackers: anyone who can push
a `v*` tag chooses the workflow file that runs with the signing secret.
Real protection is a repository setting the maintainer must make: a tag
ruleset that restricts who may create `v*` tags, or a protected
environment with required reviewers holding the secret.

Container images are built on the deployment host from the checkout; they
are not published or signed.
