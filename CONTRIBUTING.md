# Contributing to f0_hpot

Thanks for considering a contribution. This document covers the local setup,
the gate list a PR must pass, and a couple of gotchas that cost real time in
this repo.

## Prerequisites

- Node.js ≥ 22 (developed against 25.x)
- pnpm 11.23.0 (pinned via `packageManager` in `package.json`; use `corepack
  enable` to get the exact version)
- Go 1.26.5 for `agent/`
- `semgrep` on your `PATH` for the security lint gate

## Bootstrap

```sh
pnpm install
pnpm build
```

`pnpm build` must run before `pnpm typecheck` or `pnpm test`: turbo tasks
declare `dependsOn: ["^build"]`, so typecheck and test consume the built
output of their workspace dependencies, not just their own source.

## The gate list

Every one of these must pass on a clean tree before a PR is reviewed. This is
the exact sequence CI runs, and it has been verified to pass on this repo as
of this document's last update:

```sh
pnpm build
pnpm typecheck
pnpm test

cd agent
go test ./...
go vet ./...
gofmt -l .
cd ..

semgrep scan --config .semgrep.yml

./scripts/ci/check-identifiers.sh
```

A few notes:

- `pnpm typecheck` is `tsc --noEmit` across every package; `pnpm test` is
  `vitest` across every package. Both can be scoped to one package when
  you're iterating:

  ```sh
  pnpm --filter @f0/deception-api test   # also -gateway, -shared, -tokens-core, -mcp
  cd apps/api && npx vitest run src/auth.test.ts
  cd apps/api && npx vitest run -t "name substring"
  ```

- `gofmt -l .` should print nothing; any listed file is not gofmt-formatted
  and needs `gofmt -w <file>`.

- `semgrep scan --config .semgrep.yml --error` runs the project's own seven
  rules; any finding blocks CI. Four of them: `sensors-no-exec-in-handler`
  (no `exec.Command` in `agent/internal/sensors`), `no-string-sql-concat`
  (no `run`/`exec` of a string built with `+` in `apps/api/src`),
  `no-plaintext-http-urls-in-api` (no literal `http://` URL to another host
  in `apps/api/src`) and `no-hardcoded-secrets` (a variable named
  `password`, `secret`, `token` or `apiKey` given a string literal of eight
  characters or more; tests and `scripts/e2e` are left out). The registry
  set `p/security-audit` runs beside them and does not block. Every rule has
  a fixture in `scripts/ci/semgrep-fixtures` and a canary in
  `scripts/ci/semgrep-test.sh`: a rule you add without both fails that
  script, and so CI. In `apps/gateway/src`
  the rules `gateway-no-dangerous-import`, `gateway-no-eval` and
  `gateway-no-process-escape` forbid importing or requiring `child_process`,
  `fs` (and any sub-path), `worker_threads`, `vm`, `cluster`, `sqlite`,
  `inspector` and `repl`, `eval`/`Function`, string timers, and
  `process.binding`/`dlopen`/`mainModule`/`_linkedBinding`; CI runs every
  rule's fixture through `semgrep --test` and, for each rule, a canary
  proves a violation in the real directory fails the scan
  (`sh scripts/ci/semgrep-test.sh` does the same locally). They are a
  syntactic guard, not a sandbox: computed or obfuscated module names,
  third-party packages and code in `packages/shared` or `packages/tokens-core`
  are not covered and stay a reviewer's obligation. Size caps are not a lint: the gateway cuts every field of an event to `EVENT_CAPS` before forwarding (tested in `apps/gateway/src/event-caps.test.ts` and the HTTP test that checks a hostile request against the schema), and the API's `reportedEventSchema` refuses anything larger. See `AGENTS.md`
  and `ARCHITECTURE.md`.

- `./scripts/ci/check-identifiers.sh` fails a tracked file that contains a
  real operational identifier — the point being that deception
  infrastructure only works while an attacker doesn't know which domain and
  console belong to the defender. Its public-IPv4-literal check always runs
  and needs no configuration; that's the part that catches most mistakes
  from a fresh clone. Maintainers additionally export
  `F0_IDENTIFIER_DENYLIST` (a space-separated list of patterns, injected in
  CI from a repository secret) to catch specific real hostnames. A fork
  without that secret still gets the structural IPv4 check — it just won't
  know the maintainers' own denylist, which is by design: publishing the
  denylist would publish the very strings it exists to hide.

## Two workflow gotchas

- **After editing TypeScript, restart any running `tsx` process.** `tsx`
  compiles at startup; a `pnpm dev` server or a manually started
  `npx tsx src/server.ts` will not pick up source edits until you restart it.
  If a change "isn't happening," check this before anything else.

- **`pnpm e2e` needs a seeded stack.** The Playwright suites assume a
  populated console: a demo API key, an enrolled agent, and three alert
  channels in specific states. Against a fresh, unseeded stack they fail in
  ways that read as product bugs rather than as a missing fixture. Seed it
  first:

  ```sh
  F0_E2E_ADMIN=<F0_ADMIN_TOKEN> F0_E2E_ENROLL=<F0_ENROLLMENT_TOKEN> node scripts/e2e/seed.mjs
  # prints the F0_E2E_KEY to export, then:
  export F0_E2E_KEY=...
  pnpm e2e                       # or one suite: node scripts/e2e/tokens-ui.mjs
  ```

## How to add a token type

A token type is one file in `packages/tokens-core/src/` implementing
`TokenTypeDefinition` (`configSchema`, `generate()`, `matchTrigger()`),
registered in `packages/tokens-core/src/registry.ts`. `generate()` produces
the artifacts a defender deploys (pixel URLs, documents, DNS hostnames);
artifacts are DB-backed (`token_files`, base64) rather than files on disk.
`matchTrigger` rules must mirror the artifact paths the gateway actually
serves in `apps/gateway/src/artifacts.ts` — if those two drift, the token
looks like it fires but the API never confirms it (or vice versa).

`apps/mcp` does not currently pull its token-type list from
`packages/tokens-core` or `packages/shared` — it hand-declares its own enum
in `apps/mcp/src/server.ts`. Until that's wired up, adding a token type also
means updating that file so the MCP tool surface stays in sync.

For the full set of repo invariants (token ID format, trigger authority,
gateway hardening rules, env var reference), see `AGENTS.md` — that document
is the authority; this file doesn't duplicate it.

## Commit / PR expectations

- Keep commits focused; explain the *why* in the commit message.
- New source files carry an Apache-2.0 license header (see existing files
  for the exact form).
- Config goes through `F0_*` environment variables, documented in
  `AGENTS.md` — no new hardcoded values, no secrets in code.
- Don't add real hostnames, IPs, or other operational identifiers to
  tracked files; `./scripts/ci/check-identifiers.sh` will catch most of
  this, but it's not a substitute for thinking about it.
