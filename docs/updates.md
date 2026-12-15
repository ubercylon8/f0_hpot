# Signed updates

If `F0_UPDATE_MANIFEST_URL` is set, the agent checks for an update once
per heartbeat cycle (`agent/main.go`, `agent/internal/update/fetch.go`).
The manifest is a small JSON document naming a version and per-artifact
checksums, signed with an Ed25519 private key; the agent verifies the
signature against a public key **embedded in the binary at build time**
before trusting anything in it (`VerifyManifest` in
`agent/internal/update/update.go`).

Only after the manifest verifies does
it fetch the named artifact for the current platform (matched by a
`f0-deception-agent-<os>-<arch>[.exe]` key — `releaseArtifactName()`) and
check that download's SHA-256 against the matching entry in the verified
manifest, inline in `FetchAndApply` itself (`agent/internal/update/fetch.go`),
before staging it over the running binary and re-executing.

A manifest that
doesn't verify, or a download that doesn't match, is discarded and logged;
the agent keeps running its current version.

**Updates only move forward.** The agent applies a verified manifest only
when its version is higher than the one it runs. A version is one to four
dot-separated numbers of up to nine digits, with an optional leading `v`
(`v1.4`, `1.4.0`); parts are compared as numbers, and a missing part counts
as zero.

If either version does not have that form the update is refused.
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
([Upgrading the agent fleet](fleet-upgrade.md)).

Note: replacing the binary requires the binary's own directory to be
writable. On Linux under the one-liner's systemd unit that directory is
explicitly listed in `ReadWritePaths` alongside the state directory — a
tighter `ProtectSystem=strict` (which the unit does not use) would break
this.

**A packaged agent never updates itself.** An agent installed from a deb,
rpm or MSI runs with `--package-managed` and makes no update check, with or
without `F0_UPDATE_MANIFEST_URL`: upgrade it by installing the later
package ([Installing from a package](packages.md)). The
release's signed manifest lists the packages too, but an agent that
updates itself fetches only the entry named
`f0-deception-agent-<os>-<arch>[.exe]`, never a package.
