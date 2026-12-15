# Agent packages Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Software-distribution tools (apt/dnf repositories, Ansible, Intune, GPO) can install the agent from a `.deb`, `.rpm` or (if wixl can build and CI can check one) `.msi`. The package carries no secret, enrols only from a file the operator's tooling writes, and leaves the service disabled otherwise.

**Architecture:** The agent gains two flags:
- `--enroll-file <path>` reads the server and enrolment token from a strict KEY=VALUE file, so the token never appears on a command line;
- `--package-managed` turns off self-update, because the package manager owns the binary.

nfpm builds `.deb` and `.rpm` for linux amd64/arm64 from the binaries `make release` already built. They carry a systemd unit and POSIX `sh` maintainer scripts, are named so the existing release globs sign, checksum, attest and publish them, and are installed in a container in CI. An MSI is attempted with wixl behind an explicit feasibility gate.

**Tech Stack:** Go agent (`agent/`), nfpm (pinned, installed with `go install`), systemd, POSIX sh, msitools/wixl, GitHub Actions (SHA-pinned, zizmor-clean), Docker for local and CI container tests.

**Spec:** `docs/superpowers/specs/2026-12-12-fleet-usability-design.md` §6.4, with the §4 anti-goal "A package that enrols silently with a secret baked in" and §7. Facts (file:line), a survey at d94d7b0 plus PR 3: `/tmp/claude-1000/s/152484283777/scratchpad/p4pr4-facts.md`.

## Global Constraints

- **No secret in any package:** no token, no key and no server URL. Enrolment reads `/etc/f0-deception-agent/enroll.env` (Linux) or the file the MSI's `ENROLL_TOKEN_FILE` names (Windows), which the operator's tooling writes.
- **The enrol file is data, never code:** no maintainer script `source`s or `eval`s it. Only the agent parses it, with a strict parser.
- **Package file names** match the API's `^f0-deception-agent-[a-z0-9.-]+$` (`apps/api/src/routes/releases.ts:19`, `release-signing.ts:140`):
  - `f0-deception-agent-<version>-linux-amd64.deb`, `-linux-arm64.deb`, `-linux-amd64.rpm`, `-linux-arm64.rpm`, `-windows-amd64.msi`;
  - `<version>` is the release tag without its leading `v`.
- **Packages wrap the binaries `make release` built, byte for byte.** The signed manifest's hashes of the raw binaries stay valid, and the packages are added to `agent/bin` before `sign_release.sh` runs.
- **Maintainer scripts:**
  - POSIX `sh` with `set -e`;
  - they must work where systemd is absent (a container), checking with `[ -d /run/systemd/system ]`;
  - they make no network call themselves; only the agent's enrolment call goes out.
- **Package metadata:**
  - maintainer `The f0_hpot Authors`, with no email address;
  - homepage `https://github.com/ubercylon8/f0_hpot`;
  - license `Apache-2.0`;
  - description "f0_hpot deception agent".
- Agent invariants 13 and 14 hold. Do not add a host write in a file `agent/writeguard_test.go` guards; the agent never deletes the enrol file (the package script does).
- Workflows: every action pinned by SHA with a version comment, `permissions` least-privilege, inputs passed through `env:` not `${{ }}` inside `run:`, and `zizmor` clean (`uvx zizmor@1.29.0 .github/workflows/`). Container images are pinned by digest.
- Locally, containers run with `--network none`. Never run an enrolled agent outside a network namespace or container, and never on a Windows VM.
- Apache-2.0 header on every new source file, including scripts (`# Copyright 2026 The f0_hpot Authors` / `# SPDX-License-Identifier: Apache-2.0`).

## Review Focus

1. **The enrol file is hostile or malformed:** it has quotes, `$(...)`, a second token line, an unknown key, CRLF line endings, is very large, or is world-readable. The parser refuses each one, names the problem, executes nothing, and the token never reaches a log or the command line. Tests in Task 1.
2. **The host has the agent already enrolled by the one-line installer** (its own unit in `/etc/systemd/system`, state in `/root/.f0-deception`). Installing the package must not enrol it a second time, must not lose its state, and must explain which unit wins. Tested in Task 2's container test.
3. **The server is unreachable at install time.** The package installs, `dpkg`/`rpm` exits 0, the service stays disabled, the enrol file stays for a retry with a printed reason, and a later `f0-deception-agent --enroll-file …` succeeds. Container test in Task 2.
4. **An upgrade of the package while the agent runs.** The service is restarted only if it was running, state is kept, and self-update never replaces `/usr/bin/f0-deception-agent` behind the package manager. Container and unit tests in Tasks 1 and 2.
5. **Purge or remove** leaves no running service. Purge removes the state directory and warns about host writes still listed there; `rpm -e` keeps the state. Container test in Task 2.

---

### Task 1: Agent: `--enroll-file` and `--package-managed`

**Files:**
- Create: `agent/enrollfile.go`, `agent/enrollfile_test.go`
- Modify: `agent/main.go` (flags and wiring only, no file writes), and the self-update path (`agent/internal/update/` caller in `main.go`), `agent/main_test.go`

**Interfaces:**
- Produces:
  - `readEnrollFile(path string) (server string, token string, err error)`.
  - The format: UTF-8, LF or CRLF line endings, at most 4 KiB. Blank lines and lines starting with `#` are ignored. Every other line is `KEY=VALUE`, with keys exactly `F0_AGENT_SERVER` (optional when `--server` is given) and `F0_AGENT_ENROLL_TOKEN` (required).
  - Values are taken literally: no quotes are stripped, no expansion, no surrounding whitespace allowed.
  - A duplicate key, an unknown key, a line without `=`, a NUL byte, or a file over 4 KiB is refused, with an error naming the line number but never the value.
  - On Unix the file must be a regular file, not a symlink (`Lstat`), owned by root or the running user, with mode `& 0o077 == 0`; otherwise it is refused, naming the mode.
  - `--server` given together with a file that has `F0_AGENT_SERVER` must agree, or the agent refuses.
- `--enroll-file` and `--enroll` are mutually exclusive, and `--enroll-file` can be combined with `--install`, as `--enroll` is today.
- `--package-managed`: the agent never applies a self-update (it logs once, "updates come from the package manager"), and `--install` refuses with "this agent is installed by a package; its service is managed by the package". Nothing else changes.

- [ ] **Step 1: Write the failing tests**, table-driven over each malformed input in Review Focus 1, plus:
  - a valid file with and without `F0_AGENT_SERVER`;
  - the mode and symlink refusals;
  - the server mismatch;
  - error text that never contains the token (assert on a sentinel token);
  - `--package-managed` stops an offered update before any download (use the existing update test seam);
  - `--install` is refused under `--package-managed`.
- [ ] **Step 2: Implement.** Run `cd agent && gofmt -l . && go vet ./... && GOOS=windows go vet ./... && GOOS=darwin go vet ./...`, then `go test -race -p 2 ./...` inside `unshare -rn`, and `semgrep` (the invariant 13/14 rules and `writeguard_test.go` stay green).
- [ ] **Step 3: Commit** `feat(agent): enrol from a file the operator's tooling writes; a package-managed agent never self-updates`.

### Task 2: deb and rpm packages

**Files:**
- Create:
  - `agent/packaging/nfpm.yaml`;
  - `agent/packaging/f0-deception-agent.service`;
  - `agent/packaging/scripts/{postinstall.sh,preremove.sh,postremove.sh}` (one set used by both formats; branch on the arguments dpkg or rpm pass);
  - `agent/packaging/test-in-container.sh`;
  - `agent/packaging/README.md` (one screen).
- Modify: `agent/Makefile` (`packages` target).

**Interfaces:**
- `make packages VERSION=vX.Y.Z` (it requires `bin/` binaries from `make release` and refuses a non-numeric version) builds the four Linux files named in Global Constraints into `$(OUT)`. The nfpm binary is taken from `$(NFPM)`, default `nfpm` on `PATH`.
- **The unit**, `/usr/lib/systemd/system/f0-deception-agent.service`:
  - `ExecStart=/usr/bin/f0-deception-agent --package-managed`;
  - `Environment=HOME=/root`, so the state stays `/root/.f0-deception`, the same as the one-line installer, and a host can move between the two;
  - `Restart=always`, `RestartSec=10`, `NoNewPrivileges=yes`, `ProtectSystem=full`;
  - `ReadWritePaths` only for the state directory;
  - no `ProtectHome` or `PrivateTmp` (bait locations, as `install_linux.go:78-80` explains);
  - `After`/`Wants=network-online.target`, `WantedBy=multi-user.target`.
- **The package** owns `/usr/bin/f0-deception-agent` and `/etc/f0-deception-agent/` (mode 0700 root). It does not own `enroll.env`.
- **postinstall** (deb `configure` / rpm `%post`):
  1. Run `systemctl daemon-reload` if systemd is present.
  2. If `/etc/systemd/system/f0-deception-agent.service` exists (the one-line installer's unit), print that it overrides the packaged unit, and how to switch: `f0-deception-agent --uninstall`, then `systemctl enable --now f0-deception-agent` (the state is kept).
  3. If the agent is already enrolled (`/root/.f0-deception/agent.yaml` exists):
     - do not enrol;
     - if `enroll.env` exists, remove it and say so;
     - on an upgrade, run `systemctl try-restart`.
  4. Else, if `enroll.env` exists, run `/usr/bin/f0-deception-agent --enroll-file /etc/f0-deception-agent/enroll.env`:
     - on success, remove the file and `systemctl enable --now` the service;
     - on failure, keep the file, print the agent's reason and how to retry, leave the service disabled, and exit 0.
  5. Else, print how to enrol (write the file, then run the same command) and leave the service disabled.
- **preremove** (deb `remove`, not upgrade / rpm `$1 == 0`): `systemctl disable --now` if systemd is present.
- **postremove:**
  - deb `purge` removes `/etc/f0-deception-agent` and `/root/.f0-deception`. First it prints how many paths `keys/host-writes.json` still lists, with a warning to retire breadcrumbs first, and it never deletes those listed paths itself.
  - rpm erase keeps the state (rpm has no purge) and says so.

- [ ] **Step 1: Write `test-in-container.sh`.** It takes a package path and an image (pinned by digest: `debian:12-slim`, `rockylinux:9-minimal` or `fedora`), runs the container with `--network none`, and asserts:
  1. install without `enroll.env` exits 0, the binary runs `--version`, the unit file exists, `/etc/f0-deception-agent` is 0700, and nothing is enrolled;
  2. install with an `enroll.env` pointing at an unreachable `https://console.example.test` exits 0, the file is kept, and the output names the failure;
  3. a pre-existing `agent.yaml` (fake state) and an `enroll.env` leave the state untouched and remove the file;
  4. remove leaves no binary;
  5. deb purge removes the state directory and prints the host-writes count;
  6. an upgrade (install the same package again, or a second build with a higher version) keeps the state.
- [ ] **Step 2: Implement the config, unit, scripts and Makefile target.** Build with nfpm installed by `go install github.com/goreleaser/nfpm/v2/cmd/nfpm@<pinned version>` into a scratch `GOBIN`. Run `test-in-container.sh` for the deb on Debian and the rpm on Rocky, both amd64; arm64 is inspected only, with `dpkg-deb -I` / `rpm -qpi` run in a container.
- [ ] **Step 3: Run** `shellcheck` (via a pinned container image) on every script, then commit `feat(agent): deb and rpm packages that enrol only from a file and leave the service off otherwise`.

### Task 3: CI and release

**Files:**
- Modify: `.github/workflows/ci.yml` (agent job), `.github/workflows/release.yml`

- [ ] **Step 1: CI, after `make release` in the agent job:**
  - install nfpm, pinned, with `go install` (setup-go is already present);
  - `make packages VERSION=v0.0.0`;
  - inspect each package, printing control fields and file lists, and fail when a token-like key or an `enroll.env` is inside: `dpkg-deb -I`/`-c` (preinstalled) and `rpm -qpi`/`-qpl` (`apt-get install -y rpm`);
  - run `test-in-container.sh` for the amd64 deb (Debian) and the amd64 rpm (Rocky).
- [ ] **Step 2: Release:**
  - build the packages after `make release` and before signing;
  - make sure `sign_release.sh`'s glob, `SHA256SUMS`, the provenance attestation and the GitHub release all pick them up (they match `f0-deception-agent-*`);
  - extend the SBOM so it lists the packages: a second `anchore/sbom-action` run, pinned, over `agent/bin`, published as `f0-deception-agent-packages.spdx.json`, or a single SBOM over `agent`; the builder chooses, but the published SBOM must name each package file.
- [ ] **Step 3: Check the workflows:** `uvx zizmor@1.29.0 --format=plain .github/workflows/`. The `actionlint` container is optional. Run `make release` and `make packages` locally as CI would.
- [ ] **Step 4: Commit** `ci: build, inspect and container-test the agent packages; sign, attest and publish them with each release`.

### Task 4: MSI (feasibility gate)

**Files:**
- Create: `agent/packaging/f0-deception-agent.wxs`
- Modify: `agent/Makefile` (`msi` target), `.github/workflows/ci.yml`, `.github/workflows/release.yml`

- [ ] **Step 1: Spike** in a container (`msitools` from Debian or Fedora; record the version). Try to build an MSI that:
  - installs the exe to `[ProgramFiles64Folder]f0_hpot\`;
  - registers the service `f0-deception-agent` with `ServiceInstall`: `Arguments="--package-managed"`, LocalSystem, automatic start, and no `ServiceControl Start`, because an unenrolled agent cannot start;
  - when `SERVER` and `ENROLL_TOKEN_FILE` are set, runs a deferred custom action, `"[INSTALLDIR]f0-deception-agent.exe" --server "[SERVER]" --enroll-file "[ENROLL_TOKEN_FILE]"`, then starts the service;
  - removes the service on uninstall.

  Check what can be checked on Linux by dumping the `ServiceInstall`, `CustomAction` and `File` tables with `msiinfo export`.
- [ ] **Step 2: Gate.** Keep the MSI only if both hold:
  1. wixl builds it, and its tables show the service and the custom action;
  2. a `windows-latest` CI job (GitHub-hosted; never the maintainer's VM) installs it with `msiexec /i … /qn` without `SERVER`, shows the service registered and stopped with `sc qc`, and uninstalls it cleanly.

  Otherwise drop the MSI. Commit nothing of it, and record why (the wixl version, the missing feature, the error) in the report for Task 5 to document.
- [ ] **Step 3: If kept:**
  - add the `msi` target;
  - add the CI jobs (Linux build + `msiinfo` inspection; Windows install/uninstall);
  - add the release build before signing;
  - run zizmor;
  - commit `feat(agent): an MSI that registers the service and enrols only from the token file it is given`.

### Task 5: Console and documents

**Files:**
- Modify:
  - `apps/web/src/pages/agents.tsx` (the enrol dialog: a "Package" tab beside the one-liner, showing the `enroll.env` lines with the server and the token, the install commands for apt/dnf and, if Task 4 kept it, `msiexec`, and a note that the file is removed after a successful enrolment);
  - its unit test;
  - `docs/AGENT-GUIDE.md` (install from a package; the enrol file format; `--enroll-file`; `--package-managed`; upgrade through the package manager; remove and purge; moving from the one-liner to a package);
  - `docs/INSTALL.md` (fleet upgrades);
  - `docs/SECURITY-OVERVIEW.md` (the release supply chain lists the packages; the enrol file's permissions; no secret in a package);
  - `README.md`;
  - `CHANGELOG.md` (entries; upgrade notes after 58);
  - `AGENTS.md` (Commands: `make packages`);
  - `ARCHITECTURE.md` if it lists release artifacts.

- [ ] **Step 1: Console.** Write a helper `enrollFileText(server, token)` with a unit test (exact lines, no quoting) and render it through the existing copy component.
- [ ] **Step 2: Documents.** Write every sentence against the final code and scripts, and list the checks in the report. If the MSI was dropped, document why, from Task 4's report.
- [ ] **Step 3: Run** web tests, build, typecheck and `scripts/ci/check-identifiers.sh`, then commit `docs: install the agent from a package`.

## Unpinned decisions (my rulings, recorded in the ledger)

1. **The enrol file is KEY=VALUE** (`F0_AGENT_SERVER`, `F0_AGENT_ENROLL_TOKEN`), parsed only by the agent and never sourced. Why: a sourced file is code. Cost: operators cannot use shell syntax in it.
2. **The token file needs mode 0600** (no group or other bits) on Unix, like ssh keys. Cost: an operator's tooling that writes 0644 fails loudly.
3. **After an enrolment failure the file is kept** for a retry; after a success, or on an already enrolled host, it is removed. Why: a retry should need no re-push, and a token should not outlive its use. Cost: a token sits 0600-root on a host that could not reach the server.
4. **A packaged agent never self-updates** (`--package-managed`). Why: the package manager owns `/usr/bin`. Cost: a fleet upgrade goes through the operator's package tooling.
5. **State stays at `/root/.f0-deception`** (`HOME=/root`), the same as the one-line installer, so a host can move between the two without re-enrolling.
6. **deb purge removes the state, but never the planted files listed in it**, and warns. rpm erase keeps the state.
7. **The MSI is kept only through the Task 4 gate,** as the spec requires.
