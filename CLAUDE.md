# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Read first

- `AGENTS.md` — repo layout, invariants, env var reference, roadmap. The invariants section ("Conventions & invariants") is binding.
- `ARCHITECTURE.md` — component boundaries, the trigger flow, and the reasoning behind the invariants.

## Commands

pnpm monorepo (turbo), Node ≥22, plus a Go agent in `agent/`.

```sh
pnpm install && pnpm build        # bootstrap; build is required before typecheck/test (deps on ^build)
pnpm typecheck                    # tsc --noEmit everywhere
pnpm test                         # vitest across all packages
pnpm dev                          # parallel dev servers (tsx watch / vite)

# single package / single test (vitest):
pnpm --filter @f0/deception-api test          # also -gateway, -shared, -tokens-core, -mcp
cd apps/api && npx vitest run src/auth.test.ts
cd apps/api && npx vitest run -t "name substring"

# Go agent:
cd agent && go test ./... && go vet ./... && gofmt -l .
cd agent && make build            # or `make release` for 5-platform cross-build

# security lint (blocking in CI):
semgrep scan --config .semgrep.yml

# e2e: pipeline.mjs, security.mjs, honeypots.mjs, breadcrumbs.mjs, cloud.mjs and oidc.mjs start their own stack (need pnpm build,
#   make -C agent build; security.mjs also ssh and Playwright's Chromium; honeypots.mjs no browser, but xfreerdp3, smbclient,
#   ssh and a private network namespace; breadcrumbs.mjs and cloud.mjs the same, and never run without it: see AGENTS.md);
pnpm e2e                          # then the console suites (demo stack + F0_E2E_KEY); one suite: node scripts/e2e/tokens-ui.mjs

# performance harness (local only, wall-clock budgets; after pnpm build; see AGENTS.md and docs/PERFORMANCE.md):
node scripts/bench/seed.mjs --size full && pnpm bench --db .bench/full.db --suite all --report-only
```

Local smoke run (no root ports): see `AGENTS.md` Commands section and `deploy/local-demo.env`. After editing TS, restart tsx processes — tsx compiles at startup, so edits silently don't run.

## Architecture: how a token trigger flows

The one cross-cutting flow worth knowing before touching any package:

1. **`packages/tokens-core`** defines each token type as a `TokenTypeDefinition` (`configSchema`, `generate()`, `matchTrigger()`), registered in `registry.ts`. The 21 shipped types are grouped a few to a file: `network-tokens.ts`, `document-tokens.ts`, `pdf-clone-tokens.ts`, `cloud-tokens.ts`, `directory-tokens.ts`, `developer-tokens.ts`, `audit-watch.ts`. `generate()` produces artifacts (pixel URLs, documents, DNS hostnames); artifacts are DB-backed (`token_files`, base64) — never filesystem paths.
2. **`apps/gateway`** is the public catch-all (HTTP + authoritative DNS + SMTP). It parses attacker-controlled input by design: it lowercases hostnames, extracts every label with the shape of a token id (ids can sit at any depth, or as the first URL path segment; `candidates.ts` checks each against the shared `tokenIdSchema` before any forward or API lookup), reads a request body only for the MCP simulator and a cloud decoy's two paths (`cloud-body.ts`: 256 KiB, 10 s, bounded in flight), and forwards candidate events to the API through a bounded in-memory queue that retries while the API is down (`forward-queue.ts`), with one `eventId` per event: one FIFO per token served round-robin, a lone event on `POST /api/v1/incidents`, several in batches of up to 100 (1 MiB) on `POST /api/v1/incidents/batch`, at most 4 batches in flight (singles for 10 minutes after a 404 from an older API or a 403 `gateway_only`, and always in open mode); an event the API fails by itself waits on its own backoff while other tokens flow. It never decides whether an event is a real trigger — 404s from the API are benign.
3. **`apps/api`** (`POST /api/v1/incidents`; `POST /api/v1/incidents/batch`, the gateway's key alone, gives each event what the single route would through the same `ingestEvent`, in one transaction a batch and a savepoint an event) is the trigger authority: it runs the token's own `matchTrigger` and takes severity from that match. A repeated `(tokenId, eventId)` answers `200 duplicate` and records nothing; `seenAt` is the event's own time. In the same transaction as the incident it takes the throttle decision and writes the alert to an outbox (`src/alerts/`): one delivery per enabled channel whose filter and throttle mode accept it, sent by an in-process worker with retries, whose ticks also run the background jobs, each only when due (`src/scheduler.ts`); throttled hits (per token + source IP, with a per-token ceiling) are reported as digests. Captured credentials (`password`, `hashcat` in `event.detail`) are split off at ingest into the vault (`incident_secrets`, sealed when a master key is set), so the stored event, the alert and every reader see only `captured: [{name, length}]`. For an agent's event only, attribution follows the split (`src/breadcrumbs/attribute.ts`): a captured password or NTLM response that proves a breadcrumb's password links the incident to it and makes it `critical`; the `breadcrumbs` table is reached only through `src/breadcrumbs/store.ts`. A cloud token's (`aws_keys`, `azure_config`) event from the gateway is a `critical` `key_used` only when its presented ingest secret matches, compared inside `src/cloud/store.ts` (the only reader of `cloud_decoys`), and is linked to the cloud breadcrumb that holds the key (a key is served as a decoy file or carried by one breadcrumb, never both); anything else there is a `low` probe, and the presented secret is dropped from every event. Those two proofs are the only ways an incident becomes `critical`. In the same transaction, once the severity is final, a live suppression whose network holds the source (and whose optional token tags or types match) marks the incident `suppressed_by` and keeps it from the throttle and every channel (it is still recorded), never for a `critical` one, a failed lookup meaning "not suppressed" (`src/triage/suppressions.ts`, `AGENTS.md` invariant 18). Every incident then joins its incident group (token and source, 24 hours by ingest time) in a savepoint, and a join that fails leaves it ungrouped for the worker tick's repair pass (`src/triage/groups.ts`), so grouping never costs an incident or its alert. Fastify + Drizzle + SQLite (WAL).
4. **`packages/shared`** holds the zod schemas that are the single source of truth for API validation and MCP tool definitions — never redefine shapes locally. `apps/mcp` derives its token-type enum from `tokenTypeSchema`. A test in `packages/tokens-core` asserts that enum matches the registry, so a type registered in one place and not the other fails the build.
5. **`agent/`** (Go) enrolls, heartbeats, and runs fleet-managed sensors/honeypots (`agent_sensors` table delivers config — not env vars). Triggers go to an on-disk spool first (`internal/spool/`) and are sent from there. The honeypots (`internal/sensors/`, the SSH shell in `shell*.go`) build every answer in memory: no process, no outbound connection, nothing a client sends is executed (`AGENTS.md` invariant 13). Decoy files for the SMB share and the SSH shell arrive with the sensor config; host keys, the RDP certificate and seeds stay on the host in `<state dir>/keys/` (`internal/keystore/`). Every file the console makes the agent write (a deployment, a planted file, a breadcrumb) goes through `internal/hostwrite/`: create-only, `0600`, recorded in `<state dir>/keys/host-writes.json`, removed only while unchanged, paths checked against the deny lists shared with `packages/shared/src/host-path.ts` (`AGENTS.md` invariant 14). Agent-reported incidents reference a managed token id, bypass type rules and carry their own severity, up to `high` (a reported `critical` is recorded as `high`) — decided by the agent key the request was made with, never by the event's content — and are accepted only for a token bound to that agent (`agent_tokens`), else `422 token_not_assigned`. An agent group's sensor profile is materialised into each member's `agent_sensors` rows (`apps/api/src/groups/profile.ts`), carries sensors only, and every sensor save names the version it was edited from (`409 sensors_changed`). An agent enrolled with an enrollment token that holds its agents for approval is `pending` and receives nothing (an empty heartbeat answer, its reports `403 agent_pending`) until someone approves it with step-up (`AGENTS.md` invariant 19). The spool writes a captured `password` or `hashcat` as its name and length only and holds the value in memory (`internal/spool/held.go`), so a value unsent at an agent restart arrives `lost` and proves nothing.
6. **`apps/mcp`** exposes management/triage tools over stdio + streamable HTTP, calling the API.

Adding a token type = one file in `packages/tokens-core/src/` + registration; its `matchTrigger` rules must mirror the artifact paths served by the gateway's `artifactResponder` (`apps/gateway/src/artifacts.ts`).

## Console authentication

The API accepts bearer keys and the admin token. Console sessions can also
belong to an OIDC user. See `apps/api/src/oidc/`, `routes/oidc.ts` and
`users/store.ts` under the API source tree, `AGENTS.md` invariant 20 and
`docs/SSO.md`. The console reads sign-in options from `/api/v1/auth/config`.
Failed sign-in options can be retried without reloading the page.
Only a fresh provider authentication confirms sign-in.
Provider confirmation returns to the same page for a manual retry. With
OIDC on, administrators manage people in Settings. In a private network
namespace run `node scripts/e2e/oidc.mjs` and then
`F0_E2E_OIDC=1 node scripts/e2e/run-ui.mjs oidc`.

## Installer

Keep `deploy/` dependency-free. The installer accepts `--answers`, checks
the backup before rebuilding on `upgrade`, and runs read-only `doctor`
checks. Use `envSetting` for literal non-secret settings and `composeEnvValue`
for secrets. Keep signal recovery around the cold copy and route Compose
output through `runLogged`. Run `node --test 'deploy/*.test.mjs'`. See `docs/OPERATIONS.md` for recovery
and `deploy/README.md` for the Compose reference.

## Guides

Edit the Markdown in `docs/`. Use the standalone site commands in
`AGENTS.md` to verify links, anchors and the search index. CI builds the
site. Only the owner runs the manual Pages workflow.

## Non-negotiables (from AGENTS.md)

- Token IDs are lowercase-only (`23456789abcdefghjkmnpqrstuvwxyz`) — DNS is case-insensitive.
- Gateway: no exec, no request-path→filesystem mapping, size caps on all input. In `apps/gateway/src` the Semgrep rules `gateway-no-dangerous-import`, `gateway-no-eval` and `gateway-no-process-escape` forbid importing or requiring `child_process`, `fs` (and any sub-path), `worker_threads`, `vm`, `cluster`, `sqlite`, `inspector` and `repl` (including through `createRequire(...)("fs")`), `eval`/`Function`, string timers, and `process.binding`/`dlopen`/`mainModule`/`_linkedBinding`; CI runs their fixtures through `semgrep --test` and a canary proves that a violation in the real directory fails the scan. They are a syntactic guard, not a sandbox: a computed or obfuscated module name, third-party packages the gateway depends on, and code in the workspace packages it imports (`packages/shared`, `packages/tokens-core`) are not covered and remain a reviewer's obligation. Size caps are not a lint: the gateway cuts every field of an event to `EVENT_CAPS` before forwarding (tested in `apps/gateway/src/event-caps.test.ts` and the HTTP test that checks a hostile request against the schema), and the API's `reportedEventSchema` refuses an event whose source IP, HTTP path, host, user agent, referer, accept-language or headers (value length and count), DNS query name, or SMTP from, to or subject is over its cap, or whose `detail` is not an object; every other field passes through, bounded only by the 128 KiB body limit of `POST /api/v1/incidents`, which `POST /api/v1/incidents/batch` applies to each of its events. The gateway reads a request body only on `/<id>/mcp` (admission stops at 8 total or 2 per source), `/<id>/aws` and `/<id>/azure/<secret>` (`cloud-body.ts`): at most 256 KiB, 10 s, 64 in flight and 4 per source (IPv6 by /48). See `ARCHITECTURE.md`, Components.
- Agent sensors: no process, no outbound connection, no executed input; enforced by the Semgrep rules `sensors-no-exec-in-handler`, `sensors-no-outbound-connection`, `sensors-no-dot-import`, `sensors-no-dynamic-dll`, `shell-no-host-access` and by `TestSensorsRunNoProcessAndDialNothing`. The `winlog` sensor reads the Security log only through `agent/internal/winevt`, which alone loads `wevtapi.dll` (six procedures, no callback), held by `winevt-no-dynamic-dll`, `winevt-only-wevtapi` and `TestTheBindingReachesOnlyWevtapiAndItsSixProcedures` (`AGENTS.md` invariant 13); syntactic guards, not a sandbox. Real clients run only from `_test.go` files and `scripts/e2e`.
- A new API route needs an entry in `apps/api/src/openapi/registry.ts` (shared schemas for params, query, body and each answer) and an `ACCESS_TABLE` line in `authz.test.ts`, then `pnpm --filter @f0/deception-api openapi:write`; the parity and freshness tests fail otherwise (`AGENTS.md`, invariant 9).
- TypeScript strict with `noUncheckedIndexedAccess` — handle `undefined` explicitly.
- Config via `F0_*` env vars only (table in `AGENTS.md`); Apache-2.0 license headers on new source files.
