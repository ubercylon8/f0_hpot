# AGENTS.md — f0_deception

Open-source, self-hosted deception platform: agentless canarytokens (reach-back)
plus agent-deployed honeypots/sensors, web console, and MCP server.

## Hand-off

- `ARCHITECTURE.md` — component boundaries, the trigger flow, and the reasoning behind the invariants.
- **Phase 6 is merged into `master`** (sign-in through an identity provider, console, installer, docs site; pull request #41). Its design is `docs/superpowers/specs/2026-12-14-phase-6-standalone-readiness-design.md` and its plans are `docs/superpowers/plans/2026-12-14-p6-*.md`. The hand-off file `2026-12-14-p6-0-handoff.md` beside them records the working rules and the verification commands that applied; its branch rule (work goes into `phase-6`, never into `master`) ended with the merge, and new work branches from `master` again.

## Repo layout

- `apps/api` — Fastify REST API + Drizzle ORM + SQLite (WAL). Source of truth for tokens, incidents, agents, alert channels, access keys, OIDC users and the audit log; seals stored secrets under the master key.
- `apps/gateway` — public trigger catcher: HTTP catch-all (artifacts: pixel gifs, redirects) + authoritative DNS server (dns-packet/UDP).
- `apps/web` — React 19 + Vite + Tailwind console, eleven pages (Audit for admins only); uses cookie sessions for key and OIDC sign-in, never stores a key. Settings includes People for administrators with OIDC enabled.
- `apps/mcp` — MCP server (stdio + streamable HTTP) for management/triage: 15 tools (`apps/mcp/src/tools.ts`, pinned by `tools.test.ts`), none of which deletes, revokes or pauses a token, changes a suppression, known network, sensor or group, or reveals a secret; `tag_tokens` refuses a tag change that would quiet a token.
- `packages/shared` — zod schemas; single source of truth for API validation and MCP tool definitions; a tokens-core test asserts its token-type enum matches the registry — see the note under invariant 3.
- `packages/tokens-core` — token type registry. Each token type = `{configSchema, generate(), matchTrigger()}`.
- `agent/` — Go agent (fork of achilles-agent skeleton): enroll → heartbeat → poll → execute sensors → report. `agent/internal/sensors` holds the honeypots and the SSH sensor's emulated shell (`shell*.go`); `agent/internal/keystore` the `0600` files of `<state dir>/keys/` (host keys, RDP certificate, seeds); `agent/internal/decoyhash` the rule for naming a decoy file's bytes (SHA-256, 64 lowercase hex, as the console's `decoySha256Schema`), used inside the agent by the API client's decoy cache and the sensors' file parser; `agent/internal/hostwrite` the host writer, the one way the console's answers write a file on the host (create-only, recorded in `<state dir>/keys/host-writes.json`; invariant 14); `agent/internal/deploy` the token deployments, written through it; `agent/internal/winevt` the Windows event log binding (`wevtapi.dll`), the one package the `winlog` sensor reads the Security log through (invariant 13); `agent/internal/spool` the on-disk trigger spool, whose files hold a captured value's name and length only, the values held in memory (`held.go`; invariant 19); `agent/packaging` the deb, rpm and MSI (`nfpm.yaml`, the unit, the maintainer scripts, `f0-deception-agent.wxs`) and the scripts that build, inspect and test them in containers (`README.md` there).
- `site/` — standalone Docusaurus site outside the pnpm workspace, with its own lockfile. Builds the guides directly from `docs/`.
- `deploy/` — Docker Compose, Caddy and the Node installer. Keep answers and prompts in sync. Run the environment guards before writes, verify a backup before upgrade builds, and keep doctor read-only. Never print credentials.

## Commands

```sh
node --test 'deploy/*.test.mjs'  # installer, upgrades, doctor and deployment guards
node deploy/install.mjs doctor --json  # read-only report on the installation host
pnpm install                 # bootstrap
pnpm build                   # turbo build all
pnpm test                    # turbo test all
pnpm typecheck               # tsc --noEmit everywhere
pnpm dev                     # parallel dev servers

# Standalone guides. Skip dependency lifecycle scripts for this install only.
pnpm_config_ignore_scripts=true pnpm --dir site install --frozen-lockfile
pnpm --dir site build
pnpm --filter @f0/deception-api openapi:write   # regenerate docs/openapi.json from the route registry
                             # (after a route or a shape it uses changes; a test fails until it is current)
pnpm e2e                     # the pipeline, security, honeypots, breadcrumbs, cloud and OIDC checks first (self-contained, below), then
                             # `pnpm e2e:ui`: the Playwright UI suites (every `scripts/e2e/*-ui.mjs`). A red UI
                             # suite cannot keep the pipeline checks from running. The UI
                             # part needs the demo stack running AND seeded:
                             #   F0_E2E_ADMIN=<F0_ADMIN_TOKEN> F0_E2E_ENROLL=<F0_ENROLLMENT_TOKEN> \
                             #     node scripts/e2e/seed.mjs      # prints F0_E2E_KEY
                             #   export F0_E2E_KEY=...
                             # The suites assume a demo-console key, an enrolled agent and
                             # three alert channels; without the seed they fail in ways that
                             # look like product bugs. The seeded channels are filtered so
                             # no other suite's traffic reaches them, and the channels suite
                             # restores them, so the suites pass in any order. Start the e2e
                             # API with a short F0_AGENT_POLL_INTERVAL (e.g. 5): sensor config
                             # reaches an agent on its next heartbeat, and the dashboard counts
                             # an agent offline only after two missed beats (its suite waits).
                             # Run the stack without F0_MASTER_KEY (deploy/local-demo.env sets
                             # none): settings-ui's plaintext-mode check fails on an encrypted one.
node scripts/e2e/developer.mjs  # disposable loopback gateway, MCP SDK, synthetic bearer and pixel after pnpm build
node scripts/e2e/oidc.mjs       # OIDC with the built API and a loopback provider in a private namespace
node scripts/e2e/pipeline.mjs   # outage, crash, burst and batched-flood checks of the alert pipeline;
                             # self-contained (own API, gateway and agent on free ports,
                             # temp DB); needs `pnpm build` and `make -C agent build` first.
                             # Its API, gateway and sensor listen on all interfaces while
                             # it runs; its own traffic stays on localhost
node scripts/e2e/security.mjs   # the release's security claims, 15 checks (docs/SECURITY-OVERVIEW.md,
                             # "How to verify"); self-contained like the pipeline script: API with a
                             # run-time F0_MASTER_KEY, MCP over HTTP, a real agent (ssh, rdp), a local
                             # alert receiver; also needs the ssh client and Chromium. Its API and
                             # sensors listen on all interfaces while it runs; the rest on 127.0.0.1
node scripts/e2e/honeypots.mjs  # xfreerdp3, smbclient and OpenSSH against a real agent's rdp, smb and ssh
                             # sensors, 4 checks, and a 5th only when named (`honeypots.mjs 5`, run alone,
                             # no client: the agent's VmRSS and VmHWM idle, across heartbeats and with an
                             # agent's whole decoy allowance; docs/PERFORMANCE.md, "Agent memory")
                             # (a client not on PATH is a SKIP, a FAIL with
                             # F0_E2E_REQUIRE_CLIENTS=1; a run in which no check ran exits non-zero);
                             # self-contained (own API and agent, no gateway); needs `pnpm build` and
                             # `make -C agent build`. Runs itself in a private user, network, mount and
                             # UTS namespace (`unshare -rnmu`, scripts/e2e/netns.mjs) whose host name it
                             # sets to ws01 (the clients write it into their NTLM messages); `/run` is
                             # covered by an empty tmpfs and names resolve from files only (a
                             # bind-mounted nsswitch.conf and /etc/hosts). Needs util-linux unshare and
                             # mount, iproute2 ip, hostname, unprivileged user namespaces, and an
                             # /etc/hosts and /etc/nsswitch.conf to cover. Where those are missing it
                             # exits 2, and so does `pnpm e2e`, unless F0_E2E_ALLOW_HOST_NET=1: that
                             # runs it on the host's network with the API and sensors on all interfaces
                             # (disposable runners only), and the runner must then be named ws01
node scripts/e2e/breadcrumbs.mjs  # two real agents (ws01 plants, srv02 runs ssh, smb and rdp sensors in a
                             # second UTS namespace): breadcrumbs used with ssh, smbclient and xfreerdp3,
                             # create-only deployments, retire, a tampered and a pre-existing file,
                             # roles; 11 checks (`node scripts/e2e/breadcrumbs.mjs 1 4` runs some). Same
                             # build, namespace and client rules as honeypots.mjs, also bash; it never
                             # runs on the host's network (no F0_E2E_ALLOW_HOST_NET): without the
                             # namespace it exits 2. It also fails when a sweep finds a password or
                             # this machine's names in its output, logs or the agents' state directories
node scripts/e2e/cloud.mjs   # cloud decoys end to end, 7 checks (`pnpm e2e:cloud`; same build and namespace rules as breadcrumbs.mjs): provider fixtures posted to the real gateway, a real agent plants the keys; no cloud account, no Terraform
F0_E2E_OIDC=1 node scripts/e2e/run-ui.mjs oidc  # private namespace, own API, Vite and fake provider
                             # after pnpm build, with Chromium. No demo seed needed for this suite.
node scripts/e2e/breadcrumbs-ui.mjs  # the agent drawer's breadcrumbs and the create-only changes, against
                             # fake agents driven over HTTP; one of the UI suites (needs the demo stack
                             # and F0_E2E_KEY, like the others). No CI job runs the e2e scripts; CI
                             # runs only `node --test 'scripts/e2e/*.test.mjs' 'scripts/bench/*.test.mjs' 'scripts/lib/*.test.mjs'`

# performance (scripts/bench/README.md, docs/PERFORMANCE.md; after pnpm build):
node scripts/bench/seed.mjs --size small|full  # a deterministic estate in .bench/<size>.db (git-ignored, on disk:
                             # never tmpfs, commits are what is measured); full = 10k tokens, 1k agents, 1M
                             # incidents, about 1 GB and a minute; --seed N, --anchor <ISO>, --checksum
pnpm bench --db .bench/full.db --suite all --report-only   # = node scripts/bench/run.mjs: ingest (with the
                             # flood), scanner, reads, workers, growth, heartbeat against the built API and gateway in a private
                             # network namespace (unshare -rnmu, as the e2e scripts; refuses without one),
                             # compared with scripts/bench/budgets.json (exit 1 on a miss unless --report-only);
                             # about 18 minutes on full (one heavy run at a time); --quick for a smoke run
                             # (the scanner needs the full estate's tokens unless --quick); --memory-probe adds the
                             # scanner gateway's heap after forced collections (off for budget runs). CI runs none of it: it runs
                             # apps/api/src/perf-guards.test.ts (statement counts, small vs 10x estate)

# agent packages (from agent/, after `make release VERSION=v1.2.3`; docker needed, see agent/packaging/README.md):
make packages VERSION=v1.2.3 NFPM=<dir>/nfpm   # deb + rpm, amd64 + arm64, nfpm v2.48.0 (CGO_ENABLED=0 go install)
                             # run in a pinned container with no network; VERSION must be the tag that
                             # `make release` wrote to bin/.version; reproducible (SOURCE_DATE_EPOCH = commit time)
make msi VERSION=v1.2.3      # the Windows MSI, wixl 0.106 in a container built from packaging/wixl.Dockerfile
sh packaging/in-container.sh inspect bin/f0-deception-agent-1.2.3-*.deb bin/f0-deception-agent-1.2.3-*.rpm \
  bin/f0-deception-agent-1.2.3-windows-amd64.msi   # the release's gate: no token, key, server or command line
sh packaging/test-in-container.sh bin/f0-deception-agent-1.2.3-linux-amd64.deb "" bin/f0-deception-agent-linux-amd64
                             # install, upgrade, remove, purge in a pinned container with --network none
                             # (systemctl stubbed; also the .rpm); needs go for its test console

# smoke run (local, no root ports); without a credential the API refuses to start
# (F0_OPEN_MODE=1 instead serves it unauthenticated, local demo only):
F0_DB_PATH=/tmp/f0.db F0_API_PORT=18443 F0_ADMIN_TOKEN=<admin token> F0_INTERNAL_SECRET=<secret> \
  F0_ENROLLMENT_TOKEN=<enroll token> F0_CLONE_ALLOW_PRIVATE=1 npx tsx src/server.ts   # in apps/api
                             # (F0_CLONE_ALLOW_PRIVATE=1: the UI suite clones a loopback site; local demo only)
F0_API_BASE_URL=http://127.0.0.1:18443 F0_INTERNAL_SECRET=<secret> F0_HTTP_PORT=18080 F0_DNS_PORT=15353 \
  npx tsx src/server.ts      # in apps/gateway
F0_API_PORT=18443 npx vite   # in apps/web: console on http://localhost:5173; its /api proxy
                             # targets 127.0.0.1:$F0_API_PORT (default 8443, not the smoke API)
```

## Conventions & invariants (do not break)

1. **Token IDs are lowercase-only** (`23456789abcdefghjkmnpqrstuvwxyz`). Hostnames/DNS are case-insensitive and get lowercased at the gateway; an uppercase ID would never match.
2. **Token id may sit at ANY label depth** under the base domain (`sub.<id>.tokens.example.com`). The gateway forwards every label that has the shape of a token id (`tokenIdSchema`, checked in `apps/gateway/src/candidates.ts` before any forward or API lookup; anything else never reaches the API); the API drops ids that aren't live tokens (404 is benign in gateway logs).
3. All cross-app data shapes should live in `packages/shared` zod schemas — never redefine them locally (the sensor configuration's `sensorConfigSchema`, `decoyFileSchema` and `deliveredDecoyFileSchema` in `packages/shared/src/agent.ts` are examples; the Go agent checks the same rules again on what it receives). `apps/mcp` derives its token-type enum from `tokenTypeSchema`, and every tool parses the API's answer with a shared schema (`apps/mcp/src/tools.ts`), so a field the schema does not list never reaches the model (an incident's event, free-form evidence, is given whole as the API sent it).
4. New token types = one file in `packages/tokens-core/src/` implementing `TokenTypeDefinition` + registration. Trigger rules in `matchTrigger` must mirror artifact paths served by the gateway's `artifactResponder`.
5. The gateway parses attacker-controlled input by definition: cap sizes, never shell out, no dynamic path→filesystem mapping. In `apps/gateway/src` the Semgrep rules `gateway-no-dangerous-import`, `gateway-no-eval` and `gateway-no-process-escape` forbid importing or requiring `child_process`, `fs` (and any sub-path), `worker_threads`, `vm`, `cluster`, `sqlite`, `inspector` and `repl` (including through `createRequire(...)("fs")`), `eval`/`Function`, string timers, and `process.binding`/`dlopen`/`mainModule`/`_linkedBinding`; CI runs their fixtures through `semgrep --test` and a canary proves that a violation in the real directory fails the scan. They are a syntactic guard, not a sandbox: a computed or obfuscated module name, third-party packages the gateway depends on, and code in the workspace packages it imports (`packages/shared`, `packages/tokens-core`) are not covered and remain a reviewer's obligation. Size caps are not a lint: the gateway cuts every field of an event to `EVENT_CAPS` before forwarding (tested in `apps/gateway/src/event-caps.test.ts` and the HTTP test that checks a hostile request against the schema), and the API's `reportedEventSchema` refuses an event whose source IP, HTTP path, host, user agent, referer, accept-language or headers (value length and count), DNS query name, or SMTP from, to or subject is over its cap, or whose `detail` is not an object; every other field passes through, bounded only by the 128 KiB body limit of `POST /api/v1/incidents`, which `POST /api/v1/incidents/batch` applies to each of its events. The gateway reads request bodies only for the simulated MCP endpoint `/<id>/mcp` (admission stops at 8 bodies total or 2 per source, fixed responses and an allowlisted stage only) and a cloud decoy's provider posting to `/<id>/aws` or `/<id>/azure/<secret>` (`apps/gateway/src/cloud-body.ts`): at most 256 KiB (`CLOUD_BODY_LIMIT`, EventBridge's largest event, so a padded event cannot lose its facts), 10 seconds, 64 bodies in flight (at most 16 MiB) and 4 per source (IPv6 by /48, where a `key_used`'s alert counts an IPv6 source by its /64), parsed only once whole, a fixed list of fields taken from it, each cut to `CLOUD_FIELD_CAPS`; the presented secret travels only in `detail.cloud_secret`, and any path whose second segment is `aws` or `azure` is forwarded cut to those two segments. See `ARCHITECTURE.md` (Components).
6. No secrets in code; config via env (`F0_*`). `.env.example` documents each var, and holds no credential: the three tokens are empty there, and the API, the gateway and the MCP server refuse to start with one that begins `change-me`.
7. TypeScript strict mode; `noUncheckedIndexedAccess` on — handle undefined explicitly.
8. Apache-2.0; keep license headers on new source files.
9. **Every API route declares its access** in its Fastify `config` — a `permission`, a non-console `scope` (`internal`, `agent`, `enrollment`), or both — or it answers `500 route_unclassified` to everyone and fails `authz.test.ts`. Such a route learns its caller only from `resolvePrincipal` (`apps/api/src/principal.ts`) and never checks a credential itself; one needing a permission other than `read` and no scope also names its `audit` action. The one exception is `scope: "open"`: its handler authenticates the caller itself (sign-in, sign-out, agent enrollment and heartbeat) and a comment where it is declared says so. Every route also has an entry in `apps/api/src/openapi/registry.ts` (its params, query and body schemas and each answer's, from `packages/shared`) and an `ACCESS_TABLE` line in `authz.test.ts`; after any change to a route or a shape it uses, regenerate `docs/openapi.json` (`pnpm --filter @f0/deception-api openapi:write`). The parity and freshness tests in `apps/api/src/openapi/openapi.test.ts` fail otherwise, and under vitest every 2xx JSON answer is checked against its documented schema (`answer-check.ts`: a mismatch is `500 answer_undocumented`).
10. Secrets in the database are sealed through `apps/api/src/sealing.ts`; a new secret column is added to `SEALED_COLUMNS` (`apps/api/src/sealed-columns.ts`), as `breadcrumbs.password` and `breadcrumbs.content` were. Hashed credentials (keys, session ids) stay hashed.
11. A captured credential field is added to both lists: `CAPTURED_CREDENTIAL_FIELDS` in `packages/shared/src/security.ts` and `CapturedFields` in `agent/internal/sensors/captured.go`. Ingest moves those fields to the vault; nothing downstream may read them from an event.
12. The agent event path (the sensor's own severity, no `matchTrigger`) is for agent principals only, and an agent reports only tokens bound to it (`agent_tokens`, filled when a sensor, a deployment or a breadcrumb gives it one); anything else is `422 token_not_assigned`. Bindings stay while the agent exists, except an `ad_account` token's: it is bound only while an enabled `winlog` sensor of the agent lists it, and the save that stops listing it unbinds it (`apps/api/src/routes/agents.ts`), as does a re-enrolment on a system that is not Windows (which also disables the agent's `winlog` sensors), so a report of it still in the spool is then refused; a token any sensor lists is not hard-deleted (`409 directory_token_watched`). An agent's own severity stands from `low` to `high`: a reported `critical` is recorded as `high`, since only the API raises an incident to `critical` (invariant 16). An agent's event on a cloud token is never a `key_used`: its secret is not checked. A gateway or console event is always judged by the token's rules.
13. **A sensor never runs a process, opens an outbound connection or executes what a client sends.** Every honeypot answer is built in memory; the SSH shell emulates commands and refuses forwarding, and the SMB share is read-only. Two guards cover the non-test files of `agent/internal/sensors`. The Semgrep rules, of which the first three and `sensors-no-dynamic-dll` also cover `agent/internal/hostwrite` and `agent/internal/deploy`: `sensors-no-exec-in-handler` refuses calls to `exec.Command`, `exec.CommandContext`, `os.StartProcess`, `syscall.Exec`, `syscall.ForkExec`, `syscall.StartProcess`, `syscall.CreateProcess`, `syscall.CreateProcessAsUser`, `unix.Exec`, `windows.CreateProcess`, `windows.CreateProcessAsUser` and `windows.ShellExecute`; `sensors-no-outbound-connection` refuses `net.Dial*`, `net.Lookup*`, `tls.Dial*`, any `DialContext`, `http.Get`/`Head`/`Post`/`PostForm`/`DefaultClient`, a `net` or `http` dialer, resolver, client or transport however held, importing `net/smtp`, `log/syslog`, `net/rpc` or `net/textproto`, `net.ListenPacket`, `net.ListenUDP`, and a `WriteTo`, `WriteToUDP` or `WriteMsgUDP` call on anything; `sensors-no-dot-import`; `sensors-no-dynamic-dll`, which refuses loading a DLL or looking up a module by name, taking a procedure from one, called or as a function value (`NewLazyDLL`, `LoadDLL`, `MustLoadDLL`, `LoadLibrary(Ex)`, `GetProcAddress(ByOrdinal)`, `GetModuleHandle(Ex)`, any `NewProc`, `FindProc` or `MustFindProc` but `NewProc("ReOpenFile")`), and the raw `syscall.Syscall*` and `RawSyscall*` calls; and `shell-no-host-access`, which keeps `shell*.go` from importing `os`, `path/filepath`, `io/ioutil`, `syscall`, `golang.org/x/sys`, `net`, `os/user` or `runtime` and from the local time zone. `TestSensorsRunNoProcessAndDialNothing` (`noexec_test.go`) parses the package's source on every `go test`, resolving aliases, and also refuses importing `os/exec` (so an `exec.Cmd{}` literal), `plugin` and `net/http/httputil`, every `syscall` name but two file-time types (so `syscall.StartProcess`), and `ssh.Dial`, and the same mail, syslog, RPC, text-protocol and datagram names as Semgrep. The Go test does not refuse `golang.org/x/sys/unix` or `/windows` outside the shell's files, so only Semgrep's spelling of `unix.Exec` and `windows.CreateProcess` guards those; neither guard refuses the other datagram and packet calls (`net.ListenUnixgram`, `net.ListenIP`, `net.ListenMulticastUDP`, `net.FilePacketConn`, `WriteToUDPAddrPort`, `WriteMsgUDPAddrPort`), the sub-packages of `net/rpc` (`net/rpc/jsonrpc`), reflection, code in another agent package a sensor calls, or a sensor's third-party libraries: like invariant 5's gaps, those are a reviewer's obligation. Real clients (`xfreerdp3`, `smbclient`, `ssh`) are run only from `_test.go` files and `scripts/e2e`. **The event log binding, `agent/internal/winevt`**, is the one package that calls into `wevtapi.dll`, and the `winlog` sensor's files import it and no `golang.org/x/sys`. It loads only `windows.NewLazySystemDLL("wevtapi.dll")` and takes only `EvtSubscribe`, `EvtNext`, `EvtRender`, `EvtClose`, `EvtCreateBookmark` and `EvtUpdateBookmark`, each once, in the pull model with no callback. `sensors-no-exec-in-handler`, `sensors-no-outbound-connection` and `sensors-no-dot-import` cover it too; `sensors-no-dynamic-dll` is unchanged for the other three directories (`ReOpenFile` alone, the six refused there); `winevt-no-dynamic-dll` refuses there the same loaders, lookups and raw calls with the six in place of `ReOpenFile`, plus callbacks, `reflect`, `//go:linkname` and `//go:cgo_` directives, any `.Name` or `.System` selector and any mention of `windows.LazyDLL`, `DLL` or `Proc`, `LazyProc` only in `[]*windows.LazyProc{...}`; `winevt-only-wevtapi` refuses `NewLazySystemDLL` but with `"wevtapi.dll"`. `TestTheBindingReachesOnlyWevtapiAndItsSixProcedures` (`agent/internal/winevt/guard_test.go`) reads every `.go` file of the package on every `go test`, whatever its build tags, following aliases, deny-by-default: a selector on the `x/sys/windows` import may name only 16 identifiers (`NewLazySystemDLL`; `CreateEvent`, `ResetEvent`, `CloseHandle`, `WaitForSingleObject`, `Handle`, `WAIT_OBJECT_0`, `WAIT_TIMEOUT`; `UTF16PtrFromString`; `Errno` and six error codes) plus `LazyProc` in the binding's list of its procedures; it refuses any import outside the standard library but `golang.org/x/sys/windows`, and `os/exec`, `net/...`, `plugin`, `syscall`, `x/sys/unix`, `runtime/cgo`, `reflect`, dot-imports, `unsafe` outside `winevt_windows.go`, a `Name` or `System` selector, process starts (`os.StartProcess` included), linkname and cgo in any file, and any non-`.go` file or sub-directory. These are syntactic guards, not a sandbox: `unsafe` in `winevt_windows.go` could still rewrite a DLL's name by a pointer cast, and that file remains a reviewer's obligation.
14. **The console writes on a host only through the host writer, create-only.** A deployment's file, a `planted_credential` sensor's file and a breadcrumb's file go through `agent/internal/hostwrite`: a file is created `0600` only where nothing is, recorded first in `<state dir>/keys/host-writes.json` (256 entries at most, refused at the cap, never evicted while its file exists), written again only over the agent's own unchanged file, and removed only when it still matches its record; a file the agent did not create is never written over (identical bytes: used as `present`, never overwritten or removed); a missing parent directory is made only inside a home. `TestConsoleReachableCodeWritesOnlyThroughTheHostWriter` (`agent/writeguard_test.go`) fails when the source files the console's answers reach (`internal/api`, `internal/deploy`, `internal/sensors`, `main.go`) call a listed file-writing function or import `io/ioutil` or `golang.org/x/sys` outside the places it allows: a syntactic guard, not a sandbox. It does not read the key store, spool, config or update packages, and does not see reflection, other packages or third-party code; those remain a reviewer's obligation. The host path rule is written twice, `packages/shared/src/host-path.ts` (`checkHostPath`, `HOST_PATH_DENY`, applied by the API when a path is saved and when a deployment is delivered) and `agent/internal/hostwrite/paths.go` (`CheckPath`, `Deny`, applied by the agent again after resolving links); both are held to `packages/shared/test-vectors/host-paths.json` (its deny lists, fold table and vectors) by `host-path.test.ts` and `TestCheckPathAgreesWithTheSharedVectors`, so a change on one side alone fails a suite. Refusal reasons and removal outcomes are spelled the same in Go, TypeScript (`hostWriteRefusalSchema`, `removalResultSchema`), the console and the documents. The deny lists are a floor, not a proof (`docs/SECURITY-OVERVIEW.md`, Known limits). An agent with no host-write record (an earlier release, which has no such writer, or one not heard from since it was enrolled or re-enrolled) is sent no new deployment, no added, changed or enabled `planted_credential` sensor and no new breadcrumb (`409 agent_too_old` in `apps/api/src/routes/agents.ts` and `routes/breadcrumbs.ts`); at a heartbeat with no record its queued deployments fail and its breadcrumbs not yet on the host are refused; a planted file saved before still reaches it. The agent also refuses, at run time only, a file directly in a directory on its own `PATH` (not that directory's subtree; the fixed lists refuse subtrees); a recorded file whose place is now denied is set aside (kept, counted, never acted on), not a corrupt manifest. The rule covers files. The agent writes one registry value outside it, of its own accord and never at a console's answer: on Windows, enrolled and run as the MSI's service (`--package-managed`), it sets `HKLM\Software\f0_hpot\agent\Enrolled` (DWORD 1) so that a later MSI upgrade starts the service (`agent/enrolled_marker*.go`); the MSI's uninstall deletes that key. Packages are built so that none holds a token, key or server address; the agent enrols from a file only it parses (`agent/enrollfile.go`), and never writes or removes that file.
15. **The `breadcrumbs` table is reachable only through `apps/api/src/breadcrumbs/store.ts`.** It is defined there and not exported, and a test holds every other API source to never naming it. Its readers return a `BreadcrumbRecord` (no password, HMAC, key id or file), except `breadcrumbPassword` (one caller: the reveal route, `credentials:reveal`) and `breadcrumbFilesForAgent` (one caller: the heartbeat delivery to the planting agent); `findBreadcrumbByPassword` and `findBreadcrumbByNtlmResponse` compare or open passwords inside the store and return only a record, and their one caller is `attribute.ts`. A test holds each of those to its caller. Passwords are generated by the API, never given, and a breadcrumb's file is rendered once at plant time and stored with the password, sealed when a master key is set and in clear otherwise (plaintext mode). A cloud breadcrumb's (`aws_profile`, `azure_profile`) file carries its cloud token's key, which the operator gave when arming the token, rendered by the cloud store (invariant 17); its `password` column still holds a generated password, which no file carries, and its row is never a password or user-name candidate.
16. **`critical` comes from two proofs only: a breadcrumb's password on an agent's report, and a cloud token's own secret on the gateway's event.** Attribution by password is for agent reports only: `apps/api/src/breadcrumbs/attribute.ts` runs at ingest, after the vault split, only for an event posted with an agent key (a console key or the gateway gets none: it would be an oracle for breadcrumb passwords). A captured password's HMAC or a verified NTLM response (at most 16 candidates, chosen by the user name sent) is a `password` match and makes the incident `critical`. A cloud token's ingest secret, presented by the gateway's own principal, is compared in the cloud store and makes a `key_used`, `critical`, linked by the token alone to the cloud breadcrumb that holds it (`attributeCloudKey`, `match: key`); any other caller's secret is not checked, and the event is a `low` probe. A user name alone is a `likely` link on the incident's own token and leaves the severity. What the client claims only chooses candidates; the stored link never holds a password, a hash line or an HMAC.
17. **The `cloud_decoys` table is reachable only through `apps/api/src/cloud/store.ts`.** It is defined there and not exported, and a test holds every other API source to never naming it. Its two secrets, the ingest secret (drawn by the API, never given) and the armed key's secret, are sealed (`SEALED_COLUMNS`) when a master key is set. Its secret-returning functions are held by a test to their callers: `cloudModuleInput` (the module download), `cloudCredentialsFile` (the credentials download, the decoy files, the breadcrumb plant), `cloudKeySecretForReveal` (the breadcrumb reveal); `cloudSecretVerdict` compares a presented secret in constant time inside the store and returns only `matched`, `wrong` or `absent`, and its one caller is ingest (`apps/api/src/ingest.ts`). The presented secret is then discarded at ingest from every event (`DISCARDED_DETAIL_FIELDS`, and the `x-api-key` header in any case): never stored, vaulted or listed. The API never contacts a cloud provider.
18. **A suppression stops alerts, never detection.** A suppressed incident is recorded, grouped and listed with its suppression; it never reaches the throttle; `critical` is never suppressed; a suppression needs a source network no wider than a /16 or /48, an end at most 90 days after its start and a reason; every create, change and end is audited and announced as a `suppression_changed` system alert, and a token tag change that moves a tag a live suppression's scope names is announced as `token_tags_changed` (`apps/api/src/triage/tag-changes.ts`), as a channel change that can narrow its reach is as `channel_changed` (`apps/api/src/alerts/channel-changes.ts`), each past the hourly limit; MCP gets no tool that creates one (spec section 4). Source labels (known networks, agents' last addresses) are read-time annotations and never change severity or routing. The match is `matchSuppression` and the announcement `announceSuppression` (`apps/api/src/triage/suppressions.ts`), called inside the ingest transaction (`apps/api/src/ingest.ts`) and by the routes in `routes/sources.ts`; a lookup that fails means "not suppressed", and a stored row that does not read back (a hand edit: a wider network, a longer window, a scope list that does not parse) suppresses nothing. Labels are computed only by the read routes (`apps/api/src/triage/networks.ts`).
19. **A group carries sensors only, and a pending agent receives nothing.** A group profile holds `ssh`, `http_login`, `smb`, `rdp` and `file_watch` sensors, materialised into members' `agent_sensors` rows (`apps/api/src/groups/profile.ts`) and refused whole if any member breaks a rule; planted files, breadcrumbs, deployments and `winlog` stay per agent. A group save or a member removal that stops a running sensor on any member is announced as `group_sensors_reduced` past the hourly limit (`apps/api/src/groups/sensor-changes.ts`). Every sensor save names the `sensors_version` it was edited from (`409 sensors_changed`). An agent enrolled or re-enrolled under an approval-required token is `pending`: its heartbeat answer is empty, its reports are `403 agent_pending`, and approving it is audited, needs step-up, and `credentials:reveal` when it holds delivered breadcrumbs. The agent's spool holds a captured value's name and length only (`agent/internal/spool/held.go`).

20. **OIDC identifies people by (issuer, subject).** Only `apps/api/src/users/store.ts` reads or writes `users`. Sign-in requires a mapped role. Every request reads the current user and role. Step-up requires fresh provider authentication for the same person, checked by `auth_time`. A session opened by a provider sign-in starts confirmed only when the same `auth_time` rule as step-up holds; otherwise it starts unconfirmed and the first sensitive action asks for confirmation. The PKCE verifier lives only in the transaction cookie. Never forward provider responses or errors. Only bounded display fields appear in authenticated identity and people responses and the audit actor. The console renders provider text with InertText and requires a manual retry after provider confirmation. See `docs/SSO.md`.

## Env vars

| Var | Used by | Default | Purpose |
|---|---|---|---|
| `F0_DOCS_URL` | site build | `https://example.com` | Origin supplied by Pages during a manual publish |
| `F0_DOCS_BASE_URL` | site build | `/` | Base path supplied by Pages during a manual publish |
| `F0_DB_PATH` | api | `./f0_deception.db` | SQLite file |
| `F0_API_PORT` | api | `8443` | API listen port |
| `F0_TOKEN_DOMAINS` | api, gateway | `tokens.example.com` | comma-separated base domains |
| `F0_GATEWAY_ORIGIN` | api, gateway | derived | public URL of gateway; for cloud decoy modules and arming, a bare `https` origin whose host is one of `F0_TOKEN_DOMAINS` |
| `F0_GATEWAY_IP` | gateway dns | `127.0.0.1` | A-record answer |
| `F0_HTTP_PORT` / `F0_DNS_PORT` / `F0_SMTP_PORT` | gateway | `8080`/`5353`/`2525` | listener ports |
| `F0_MAIL_DOMAINS` | gateway smtp | = token domains | accepted email-token domains |
| `F0_API_BASE_URL` | gateway, mcp | `http://127.0.0.1:8443` | console API location |
| `F0_GATEWAY_QUEUE_MAX` | gateway | `10000` | entries the in-memory incident forward queue holds while the API is down or slow (also bounded at 16 MiB, 200 per token, 1 h per entry); half is reserved for tokens the API has accepted before; beyond it new events are dropped and counted |
| `F0_GATEWAY_BURST_MAX` | gateway | `0` | extra memory queue for previously accepted tokens above 200 entries each. Shared limit of 100000 entries or 64 MiB serialized, whichever fills first |
| `F0_READER_PORT` | api | unset | optional read-only console listener on a distinct internal port |
| `F0_READER_HOST` | api | `127.0.0.1` | reader bind address. Compose binds inside the network without publishing the port |
| `F0_MAX_ALERTS_PER_MINUTE` | api | `1` | alert throttle per (token, source IP): immediate alerts in the first 60 s window |
| `F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE` | api | `10` | immediate-alert ceiling per token across all sources; hits beyond it go to a digest |
| `F0_ALERT_MAX_AGE_HOURS` | api | `24` | age at which an undelivered alert is given up (delivery marked `dead`) |
| `F0_TRUSTED_PROXIES` | api, gateway | unset (no proxy trusted) | comma-separated proxy IPs or CIDRs whose `X-Forwarded-For` is trusted; name the proxy alone, never a network. On the API it also decides the session cookie's `Secure` attribute (through `X-Forwarded-Proto`), the host used in the cross-site check (`X-Forwarded-Host`), and the address an agent's heartbeat is recorded from (its source label) |
| `F0_PROXY_IP` | deploy (compose) | `172.28.0.10` | fixed address of the Caddy (console) container on the compose network; compose sets `F0_TRUSTED_PROXIES` to it for the api and gateway. Must lie inside `F0_COMPOSE_SUBNET` |
| `F0_COMPOSE_SUBNET` | deploy (compose) | `172.28.0.0/24` | subnet of the compose network; change it (and `F0_PROXY_IP`) only if it collides with an existing network |
| `F0_GEOIP_DB` | api | unset (disabled) | MaxMind .mmdb path for incident source-IP geo enrichment |
| `F0_CLONE_ALLOW_PRIVATE` | api | unset | `1` lets website clone reach loopback, private and link-local addresses (labs only). Even unset, a `tokens:write` caller can tell a refused internal name (`unresolvable` or `private_address`, never the address), probe ports of public hosts through clone errors, and read any public URL as the server sees it: that is what a clone is |
| `F0_ADMIN_TOKEN` | api | unset | environment admin credential (role `admin`, as a bearer or to sign in to the console); bootstrap for `POST /api/v1/auth/keys`. Not an encryption key: that is `F0_MASTER_KEY`. The API refuses to start with a value that begins `change-me` |
| `F0_OIDC_ISSUER` | api | unset (off) | HTTPS issuer, HTTP only on loopback. Entra requires a tenant. Incompatible with open mode |
| `F0_OIDC_CLIENT_ID` | api | unset | Required client ID when OIDC is on |
| `F0_OIDC_CLIENT_SECRET` / `F0_OIDC_CLIENT_SECRET_FILE` | api | unset | Set exactly one when OIDC is on. The file is trimmed |
| `F0_OIDC_TOKEN_AUTH_METHOD` | api | `basic` | Client authentication method, `basic` or `post` |
| `F0_OIDC_SCOPES` | api | `openid profile email` | Space-separated scopes including `openid` |
| `F0_OIDC_ROLE_CLAIM` | api | `roles` | ID-token claim containing provider values |
| `F0_OIDC_ROLE_MAP` | api | unset | Required comma-separated `role=value` pairs when OIDC is on |
| `F0_OIDC_PROVIDER_NAME` | api | `your organization` | Sign-in button label, at most 64 characters |
| `F0_CONSOLE_URL` | api | unset | Console origin required for OIDC, HTTPS or loopback HTTP |
| `F0_E2E_OIDC` | UI runner | unset | Set to `1` to include the isolated OIDC browser suite |
| `F0_CONSOLE_KEY_SIGN_IN` | api | `off` with OIDC, otherwise `on` | Allow access keys to start sessions. Admin token and bearer use remain available |
| `F0_ACHILLES_URL` | api | unset | HTTPS origin for the authenticated console's f0_csv link |
| `F0_OPEN_MODE` | api | unset | `1` allows an API with no credentials to serve the console unauthenticated; without it such an API refuses to start |
| `F0_INTERNAL_SECRET` | api, gateway | unset | gateway→API shared secret (incident forwarding, internal-config/page). The API and the gateway refuse to start with a value that begins `change-me` |
| `F0_MASTER_KEY` / `F0_MASTER_KEY_FILE` | api | unset | key-encryption key for stored secrets, 32 bytes base64 (or a file holding it); without one, secrets are stored in plaintext. The installer generates one for a new install and never changes an existing one |
| `F0_MASTER_KEY_OLD` | api | unset | previous key, for one rotation start |
| `F0_CREDENTIAL_RETENTION_DAYS` | api | `30` | days a captured credential value is kept; `0` keeps |
| `F0_INCIDENT_RETENTION_DAYS` | api | `0` | days an incident is kept; `0` keeps |
| `F0_AUDIT_RETENTION_DAYS` | api | `365` | days an audit row is kept; `0` keeps |
| `F0_ENROLLMENT_TOKEN` | api | unset (enroll disabled) | bootstrap token for agent enrollment. The API refuses to start with a value that begins `change-me` |
| `F0_ENROLL_APPROVAL` | api | `auto` | whether an agent the bootstrap token enrolls waits for approval in the console: `required` or `auto` (unset or empty is `auto`); any other value stops the API at start. Managed tokens carry their own setting |
| `F0_AGENT_RELEASE_DIR` | api | unset (release features off) | directory of the agent release binaries and their manifest: what `GET /api/v1/agent-releases` serves, and where the console builds, signs and code-signs them in place. Compose sets it to `/release-bin` (`deploy/release-bin` on the host) |
| `F0_AGENT_SOURCE_DIR` | api | the checkout's `agent/` | Go module the console's "build binaries" compiles; set it where the API runs without the checkout beside it |
| `F0_RCODESIGN` | api | `rcodesign` on `PATH`, then `~/.cargo/bin/rcodesign` | path of the `rcodesign` binary that signs macOS agents. `osslsigncode` (Windows agents) and `openssl` are taken from `PATH` only |
| `F0_AGENT_POLL_INTERVAL` | api | `60` | heartbeat interval (seconds) served to agents; an agent counts as offline after two missed beats. Set it short (e.g. `5`) for e2e stacks |
| `F0_MCP_HTTP` / `F0_MCP_PORT` | mcp | stdio / `8444` | HTTP transport for MCP |
| `F0_MCP_HOST` | mcp | `127.0.0.1` | bind address of the MCP HTTP transport. It is plain HTTP, so a non-loopback address sends callers' access keys in cleartext unless put behind TLS. When the API runs in open mode (`F0_OPEN_MODE=1`, no credentials) any bearer is accepted and acts as admin, as on the API itself |
| `F0_API_TOKEN` | mcp | none | Bearer token sent to API; used in stdio mode only (HTTP mode acts with each caller's own key). The MCP server refuses to start (stdio) with a value that begins `change-me` |

## Architecture notes

- **Trigger authority is per-token-type at the API**: the gateway forwards candidate
  events; `POST /api/v1/incidents` runs the token's own `matchTrigger` before recording.
  Severity comes from that match, not the gateway. Only a request made with an agent
  key skips the match (invariant 12).
- Token ids may be in hostname labels OR the first path segment (apex-hosted
  artifacts like documents embed `https://base.domain/<tokenId>/pixel.gif`).
- Agent sensors reference managed token ids so honeypot hits stay linked to
  revocable, alertable entities.
- Sensor config is fleet-managed (`agent_sensors` table) and delivered via heartbeat.

## Roadmap snapshot

- Phase 6, sign-in API ✅ Optional OIDC with role mapping, named audit actors, administrator controls and provider step-up (invariant 20). Console sign-in, provider confirmation, Settings → People and the optional f0_csv link are available. The installer supports JSON answers, OIDC, upgrade with verified backups and read-only doctor checks. CI builds images and exercises API health and backups. The standalone guides build in CI with strict link and anchor checks. Publishing requires an owner-triggered Pages workflow. Sign-in options can be retried. Upgrades handle interrupted cold backups and share literal configuration and delegation checks with doctor.

- P0-P2 ✅ scaffold · core tokens · alerts (webhook/email/syslog) + throttling
- P3 ✅ word/excel/windows_folder/sql_injection (+ qr, email, sensitive_cmd)
- P4 ✅ Go agent: enroll, fleet-managed sensors, SSH+HTTP honeypots,
  planted_credential/file_watch local sensors, installers, 5-platform release
- P5 ✅ MCP server (stdio+HTTP; 15 tools since automation and coverage, `revoke_token` removed)
- P6 ✅ PDF/cloned-site tokens, SMB (NTLM capture) + RDP (CredSSP/NLA)
  honeypots, Elastic/Loki channels, AWS/Azure decoys, Ed25519 signed
  self-updates, CI (build/test/semgrep/gitleaks)
- P7 ✅ web console overhaul → f0_hpot (A–G: stats/fleet APIs, dark-SOC
  design system, dashboard, tokens/agents/channels/settings UX)
- P8 ✅ security: roles + sessions, audit log, sealed secrets,
  credential vault + retention, agent token binding + re-enrollment window,
  tamper alerts, gateway caps + Semgrep gate, outbound guard, webhook HMAC,
  unprivileged containers, release SBOM + provenance (`docs/SECURITY-OVERVIEW.md`)
- Coverage, honeypots ✅ RDP reads standard clients and captures NLA; SMB 2.1
  guest session on a read-only share; SSH with kept host keys and an emulated
  shell that runs nothing; decoy files on the share and in the shell; key store;
  no-process/no-dial guard (invariant 13); `scripts/e2e/honeypots.mjs`
- Coverage, breadcrumbs ✅ create-only host writes with a manifest and a
  shared host path rule (invariant 14); a `critical` severity; breadcrumbs
  (four kinds, planted and retired from the agent drawer, password sealed
  when a master key is set and in clear otherwise,
  `list_breadcrumbs`) attributed by proof at ingest (invariants 15, 16);
  `scripts/e2e/breadcrumbs.mjs`, `breadcrumbs-ui.mjs`
- Coverage, cloud decoys ✅ (nothing applied to a live account) `aws_keys` and
  `azure_config` as real keys that may do nothing, from a Terraform module the
  operator applies and arms with the key it made; the gateway's one body path
  (invariant 5); `key_used`, critical, on an event presented with the token's
  secret (invariants 16, 17); `aws_profile` and `azure_profile` breadcrumbs, one
  key in one place (a breadcrumb or a decoy file, never both); cloud tokens never deployed; `scripts/e2e/cloud.mjs`
- Coverage, Active Directory decoys ✅ (no domain controller exercised) `ad_account`, a
  decoy account made and removed by PowerShell scripts the operator runs (password
  drawn by the script, known to no one, handed to no cmdlet); the Windows-only `winlog` sensor reading a
  domain controller's Security log (4768, 4769, 4771, 4776, 4624, 4625), never above
  `high`, with its tokens bound only while listed (invariant 12) and the
  `agent/internal/winevt` binding under its own guards (invariant 13)
- Fleet usability, organisation and triage ✅ (Phase 4, first of four parts) tokens'
  tags, owner, placement and review date (a `token_review_due` alert, never a
  stop); a filtered, paged token list (the bare list capped at 5000); routing
  by tag; incident groups by token and source, backfilled once; known networks
  and source labels; suppressions that stop alerts, never detection
  (invariant 18); step-up for reveals and for minting a key; the Sources page
- Fleet policy ✅ (Phase 4, second of four parts) agent groups whose sensor
  profile is materialised into each member's rows and refused whole when one
  member breaks a rule; versioned sensor saves with stable sensor ids
  (`409 sensors_changed`), port checks, and a persona warning; the agent
  restarts only the sensors a change touches and backs off a crashed one;
  approval of enrollments per enrollment token (`F0_ENROLL_APPROVAL` for the
  bootstrap token), with step-up, `credentials:reveal` for a re-enrolled host
  holding breadcrumbs, and an `agent_pending_approval` alert; a
  `group_sensors_reduced` alert when a group change stops sensors; captured values
  held in the agent's memory, never in its spool (invariant 19); the fleet
  summary, the dashboard's top tokens and the token pickers read every token
- Automation and coverage ✅ (Phase 4, third of four parts) an OpenAPI 3.1
  document built from the route registry (`GET /api/v1/openapi.json`,
  `docs/openapi.json`; invariant 9), each answer checked against its
  schema throughout the API tests; MITRE ATT&CK techniques on incidents, incident
  groups and alerts (`packages/shared/src/attack.ts`; ECS `threat.*` for
  Elasticsearch); the Coverage page and `GET /api/v1/coverage`;
  `GET /api/v1/agents/:id`; MCP at 15 tools, every answer parsed with a
  shared schema, `revoke_token` removed and `tag_tokens` unable to quiet a
  token
- Agent packages ✅ (Phase 4, fourth of four parts) deb and rpm (amd64, arm64)
  and a Windows MSI wrapping the release binaries byte for byte, built in
  containers with no network and inspected before signing; enrolment only from
  an operator-written file (`--enroll-file`), never sourced; `--package-managed`
  agents never self-update; every enrolment over https or to loopback; the
  console's Package tab. Not exercised: real systemd, an arm64 install, the MSI
  outside CI's `windows-latest`, an apt/dnf repository
- Performance, measured ✅ (Phase 5, two parts) a benchmark harness
  and budgets (`scripts/bench/`, `docs/PERFORMANCE.md`), statement counts and
  query plans guarded in CI (`perf-guards.test.ts`); the gateway's fair batches
  (round-robin across tokens, at most 4 in flight) to the gateway-only
  `POST /api/v1/incidents/batch`, one commit a batch, `synchronous` FULL; the
  worker's jobs on their own cadence (`scheduler.ts`); `/stats` from indexes
  and a map rollup kept by triggers, cached at most 5 s and cleared by a
  `critical`; cursor paging of incidents. The second part: the agent's
  memory budget (`docs/PERFORMANCE.md`, Agent memory: held for typical
  sensors, missed at the full decoy allowance) and an
  online backup, `docker compose exec api f0-backup [--out <name>] [--keep
  <N>]` (`apps/api/src/backup.ts`, on the API image's PATH: one held read
  snapshot, a copy verified by `integrity_check`, nothing left behind on a
  failure or a signal; restore by hand, `docs/OPERATIONS.md`), the API's
  compose healthcheck, and sizing guidance (`docs/INSTALL.md`, Sizing);
  the console reading only what it shows (polls paused while hidden, one
  `/status`, pickers that search the server); the scanner scenario; and
  the decision record for one SQLite node and one API process, with the
  thresholds for Postgres or a second process (`ARCHITECTURE.md`
  decisions 69 to 72; final results in `docs/PERFORMANCE.md`)

## Optional client evidence

After pnpm build, run `node scripts/e2e/developer.mjs` and `node scripts/e2e/client-matrix.mjs /path/to/venv/bin/python` with OpenSSL and the Python mcp and kubernetes packages in an isolated lab. Keep generated fixtures on loopback. Test audit projections with synthetic records in packages/shared/src/watch.test.ts. Distinguish export fixtures from live provider delivery in docs/superpowers/research/coverage-tracker.md.

## Phase 12 operations

See scripts/ops/README.md for the validation, collector and campaign commands. Campaign deployments use server-generated cmp_ IDs and matching unique filenames. Retirement is agent-scoped and only queues the recorded path of a completed campaign write. Breadcrumb and campaign removals share MAX_REMOVALS, with breadcrumb priority. The agent host writer and sensor-use checks remain authoritative. Keep the projection and client tests under scripts/e2e and record pilot evidence separately from synthetic fixtures.

## Phase 13 console campaigns

The console records an immutable campaign_placements assignment when creating a scheduled token. Only a deployment to that agent and directory can bind it. Expiry and manual retirement select recorded assignments, never mutable token tags. Preserve the CLI workflow separately. See docs/coverage.md for first-campaign evidence requirements.
