# Performance, part 2: console, agent, operations and the decision record — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Finish Phase 5: the console reads only what it shows, the agent's measured memory and CPU costs come down, an operator can take a consistent backup and size a host, and the limits of one SQLite node are written down with the numbers that call for more.

**Architecture:**
- **API leftovers from part 1:**
  - the ingest closure moves to its own module;
  - a cursorless search stops when its client goes;
  - the country backfill paces itself.
- **Console:** pickers search the server instead of reading every token; one status read per page; polling pauses while the tab is hidden.
- **Agent:** the heartbeat answer is decoded as a stream; shell pipelines reuse their buffers; decoy-file hashes warm in the background after an API start.
- **Operations:** an `f0-backup` command built on better-sqlite3's online backup, plus a healthcheck.
- **Docs:** sizing guidance and decision records 67+ in ARCHITECTURE.md, with a scanner scenario added to the harness.

**Tech Stack:** As part 1 (Fastify 5, better-sqlite3, zod 4, React, vitest), plus Go 1.26 for the agent (`go test -p 2`, benchmarks with `-benchmem`).

**Spec:** `docs/superpowers/specs/2026-12-13-performance-design.md` (§4 budgets, §5.5, §5.6, §6 item 2). Facts with file:line: `/tmp/claude-1000/s/152484283777/scratchpad/p5pr2-facts.md`. Part 1's carry-overs: `.superpowers/sdd/carry-overs.md`, "From Phase 5 PR 1".

## Global Constraints

- **Part 1's guarantees still hold.**
  - No event the gateway was told was recorded may be lost.
  - `synchronous` stays FULL.
  - The batch route is a pure batching of the single route.
  - The `/stats` cache is ≤ 5 s stale.
  - CI enforces statement counts and query plans, never wall-clock times.
  - The harness runs only inside `unshare -rn`, on disk (`.bench/`), never tmpfs.
- **Agent:** invariant 13 holds:
  - no process, no outbound connection, no executed input;
  - the Semgrep rules `sensors-no-exec-in-handler`, `sensors-no-outbound-connection`, `shell-no-host-access` and the guard test `TestSensorsRunNoProcessAndDialNothing` stay green.
  - The heartbeat answer limit stays 8 MiB on the agent (6 MiB on the API). A streaming decoder must refuse an answer over the limit exactly as today.
- **Backup:**
  - Read-only on the live database: online backup API, never a file copy of a live WAL database.
  - It writes only under the data directory.
  - It verifies the copy (`PRAGMA integrity_check` = `ok`) before reporting success.
  - It never prints secrets.
  - It runs as the API's own unprivileged user.
- **Repo rules:**
  - a new route needs a registry entry, an `ACCESS_TABLE` line and `openapi:write` (invariant 9);
  - shared shapes live in `packages/shared`;
  - TS strict + `noUncheckedIndexedAccess`;
  - `F0_*` env only, with test-only variables named `BENCH_*`;
  - Apache-2.0 headers;
  - no real identifiers.
- **Machine safety:**
  - loopback and `unshare -rn` for anything that listens;
  - vitest `--maxWorkers=2`;
  - `go test -p 2`;
  - keep ≥ 6 GB free memory;
  - stop only processes you started;
  - never `git stash`.

## Review Focus

1. **A picker on an estate of 10,000 tokens.** It must find any active token by typing part of its name, and must never fetch every page. Tests in Task 2.
2. **A heartbeat answer of exactly the limit, one byte over, or malformed partway through.** It must be refused or parsed exactly as `io.ReadAll` + `json.Unmarshal` did, and a sensor config must never be half-applied. Tests in Task 3.
3. **A backup taken while ingest is running.** The copy must be consistent, contain every incident committed before the backup started, and pass `integrity_check`. The API keeps answering throughout. Test in Task 4.
4. **A tab hidden for an hour, then shown.** Polling resumes at once with one fresh read, with no burst of missed polls. Test in Task 2.
5. **A client that disconnects during a cursorless search.** The API stops reading at the next step. Test in Task 1.

---

### Task 1: API leftovers from part 1

**Files:**
- Create: `apps/api/src/ingest.ts`.
- Modify:
  - `apps/api/src/routes/tokens.ts` (the ingest closure at :1052-1427 moves out; the bare-search loop);
  - `apps/api/src/server.ts` (the country backfill's cadence);
  - their tests.

**Interfaces:**
- **`createIngest(deps): { ingestEvent(request, report, write, tokenRows?): IngestResult }`.** It carries the closure's state, declared at tokens.ts:1007-1063 (refusal audit, told-critical set, warn-throttle timestamps). Both routes call it.
  - This is a pure move: no behaviour changes. The existing ingest, batch and perf-guards tests pass unchanged.
- **Cursorless `q` search** checks between steps whether the request's socket is closed (`request.raw.destroyed` or the `close` event) and stops reading.
- **Country backfill** runs on its own cadence: a pass every 250 ms while rows remain, and never once done. It no longer depends on the worker tick, which is 2 s when idle.

- [ ] **Step 1: Write the failing tests.** A disconnect during a bare search stops it within one step (count the steps read); the backfill finishes N rows in ⌈N/500⌉ passes at 250 ms each (fake clock).
- [ ] **Step 2: Extract `ingest.ts`.** Commit it as a pure move, confirmed by the unchanged suite.
- [ ] **Step 3: Implement** the disconnect stop and the cadence.
- [ ] **Step 4: Commit:** `refactor(api): ingest in its own module; a search stops when its client goes; the country backfill paces itself`.

### Task 2: Console reads

**Files:**
- Modify:
  - `apps/web/src/lib/use-poll.ts`, `apps/web/src/lib/token-picker.ts`, `apps/web/src/api.ts`;
  - `apps/web/src/AppShell.tsx` and a status context;
  - `apps/web/src/pages/dashboard.tsx`, `agents.tsx`, `agents/sensor-form.ts`, `agents/breadcrumbs-section.tsx`, `settings.tsx`, `channels.tsx`, `incidents/groups.tsx`;
  - the hand-rolled `setInterval`s listed in the facts §1;
  - tests and the console e2e suites that cover these pages.

**Interfaces:**
- **Polling.**
  - `usePoll` pauses while `document.visibilityState === "hidden"`. On becoming visible it reads once at once, then resumes the interval.
  - Every hand-rolled `setInterval` poll moves to `usePoll`, or gets the same pause.
- **One status read per page.**
  - AppShell's 30 s `/status` poll feeds a React context.
  - The dashboard, settings, the agent drawer (`caps`) and the code-sign section read the context, not their own `GET /status`.
  - A page that needs fresher status asks the context to refresh: one request, shared.
- **Pickers.**
  - `readTokenPicker` reads one page of up to 50 tokens, filtered server-side by type, status and a search string (`q`, if the token list supports it). Otherwise add a `q` name filter to the paged `GET /tokens`, in the shared schema, registry and OpenAPI.
  - The picker shows a search box and "type to narrow" when more exist. `listAllTokens` is removed from pickers, or removed entirely if nothing else uses it.
- **Fan-outs and refreshes.**
  - The agents page's per-agent breadcrumbs fan-out (agents.tsx:221-233) becomes one fleet call. Add an API filter if one is missing.
  - The grouped incidents refresh is capped like the incident list: it re-reads at most 500 shown groups and trims beyond that.

- [ ] **Step 1: Write the failing tests:**
  - a hidden tab makes no requests, and showing it makes exactly one;
  - the Agents page with its drawer open makes one `/status` request per 30 s;
  - a picker over 10,000 tokens makes one request, and typing makes one request per settled query;
  - a token on page 20 is found by its name;
  - the breadcrumbs fan-out is one request.
- [ ] **Step 2: Implement; run the console suites** for dashboard, agents, breadcrumbs, settings, channels, groups, tokens and incidents.
- [ ] **Step 3: Commit:** `perf(web): the console reads only what it shows`.

### Task 3: Agent and heartbeat costs

**Files:**
- Modify:
  - `agent/internal/api/client.go` (heartbeat decoding);
  - `agent/internal/sensors/shell_run.go` and `shell_text.go` (pipe buffers, base64);
  - `apps/api/src/decoy-files.ts` and `apps/api/src/server.ts` (hash warm-up);
  - their tests and benchmarks.

**Interfaces:**
- **Heartbeat decoding.**
  - The answer is decoded with `json.NewDecoder` over `io.LimitReader(body, max+1)`. It must reject over-limit answers and trailing garbage exactly as before (read to EOF and check the count).
  - No raw copy of the whole body is held.
  - A test measures the heap high-water during a 6 MiB answer with 16 decoy files, against the old path. Target: peak ≤ 2× the decoded answer size.
- **Shell pipe buffers.**
  - A pipeline stage's buffer comes from a small pool, or is preallocated to the stage's input size up to 64 KiB.
  - base64 encode and decode avoid the intermediate copies (`clean`, `EncodeToString` + re-slice).
  - A benchmark (`BenchmarkShellBase64Chain`, `-benchmem`) shows fewer bytes per op than before. Record before and after.
  - Every existing shell bound test stays green.
- **Decoy-file hashes on the API.**
  - After start, a background pass on the worker cadence fills the hash cache in chunks of 50 tokens per pass.
  - The first heartbeats find most hashes warm. A cold miss still computes on demand, as now.
  - A test: after start and N passes, a listing reads no `token_files` rows.

- [ ] **Step 1: Write the failing tests and the benchmark baseline** (`go test -run X -bench BenchmarkShellBase64Chain -benchmem ./internal/sensors/`, heartbeat heap test, API warm-up test).
- [ ] **Step 2: Implement.** Then:
  - `cd agent && go test -race -p 2 ./... && go vet ./... && gofmt -l .`;
  - semgrep;
  - `unshare -rn sh -c "ip link set lo up; node scripts/e2e/honeypots.mjs"` and `breadcrumbs.mjs`.
- [ ] **Step 3: Measure** with the harness heartbeat suite (1,000 agents) and record before and after in `docs/PERFORMANCE.md`.
- [ ] **Step 4: Commit:** `perf(agent): the heartbeat answer is streamed, shell pipes reuse buffers; the API warms decoy hashes`.

### Task 4: Backup, healthcheck and sizing

**Files:**
- Create:
  - `deploy/f0-backup.mjs` (or `apps/api/src/backup.ts`, with a bin entry the API image ships);
  - its test.
- Modify:
  - the API image (`Dockerfile`, api target) so the command is on the path;
  - `deploy/docker-compose.yml` (a healthcheck on the API: no health route exists and none is added; the check is `node -e` fetching `http://127.0.0.1:<F0_API_PORT>/api/v1/status` with no key, healthy on any answer below 500 (the expected one is `401`), every 30 s, timeout 5 s, 3 retries, start period 120 s for the first start after an upgrade);
  - `deploy/README.md` (the Operations section: replace the tar recipe);
  - `docs/INSTALL.md` (a "Sizing" section).

**Interfaces:**
- **`docker compose exec api f0-backup [--out <name>]`:**
  - opens the database read-only;
  - runs better-sqlite3 `db.backup(<data dir>/backups/f0_deception-<UTC timestamp>.db)`;
  - opens the copy and checks `PRAGMA integrity_check` = `ok`, plus a row count of `incidents`;
  - prints the path, size and count;
  - exits non-zero on any failure, removing a partial file.
- **Restore** is documented, not automated: stop the API, copy the file in place, start.
- The README states that `.env` (the master key) must be backed up separately and that a backup without it cannot unseal secrets.
- **Sizing section**, from measured numbers in `docs/PERFORMANCE.md`:
  - bytes per incident (1,047 B stored + outbox rows for 7 days);
  - per token and per agent, measured from the seeded estate;
  - disk for a year at stated rates;
  - RAM (an idle API ~206 MiB RSS);
  - when to set `F0_INCIDENT_RETENTION_DAYS`.

- [ ] **Step 1: Write the failing test:** a backup taken while a loop inserts incidents gives a copy that passes `integrity_check` and holds every row committed before it started; a write failure removes the partial file.
- [ ] **Step 2: Implement.** Build the API image locally with `--network none` if the build allows it; otherwise run the command from `dist` and say so.
- [ ] **Step 3: Commit:** `feat(deploy): f0-backup, a consistent online backup; sizing guidance`.

### Task 5: The scanner scenario, the decision record and the results

**Files:**
- Modify:
  - `scripts/bench/run.mjs`, `scripts/bench/budgets.json`, `scripts/bench/bench.test.mjs`, `scripts/bench/README.md`;
  - `docs/PERFORMANCE.md`, `ARCHITECTURE.md` (decisions 67+), `CHANGELOG.md`, `AGENTS.md` where commands or invariants change.

**Interfaces:**
- **The scanner scenario** (spec §1): DNS and HTTP hits on 5,000 distinct token ids, 4,000 unknown and 1,000 real, at 1,000/s for 60 s, alongside the steady trickle on 20 other tokens and one `critical`.
  - Measure: every real event recorded exactly once; the other tokens' and the `critical`'s latency; reads p95; gateway memory.
  - The budgets are the flood's.
- **Raise the flood scenario's read sample** to ≥ 200 reads per run.
- **ARCHITECTURE.md decisions 67+:**
  - (a) one SQLite node, one API process, and why;
  - (b) the measured single-writer ceiling, start-up cost and `/stats`'s linear growth;
  - (c) the overload read miss and its cause;
  - (d) the thresholds at which Postgres or a second API process is needed, and what would have to change: the in-memory rate limits, monitors and caches; the `plantCloud` two-process note; the in-memory throttle due time; the `/stats` cache.
- **Final run:** three full runs of every suite on the located estate, worst of three in `PERFORMANCE.md`, misses stated.
- **CHANGELOG:** entries and upgrade notes (`f0-backup`; the healthcheck; the picker search; any route or query added).

- [ ] **Step 1: Write the scenario and its harness self-tests.**
- [ ] **Step 2: Run** the final measurements.
- [ ] **Step 3: Write the documents** against the final code.
- [ ] **Step 4: Run** the e2e suites touched (pipeline, security, honeypots, breadcrumbs) in `unshare -rn`.
- [ ] **Step 5: Commit:** `docs: the decision record for one node, the scanner scenario, final results`.

## Unpinned decisions (my rulings, recorded in the ledger)

1. **Pickers search the server rather than read every page.** Why: at 10,000 tokens the old picker made 20 requests against a 300/min limit. Cost: a user must type to find a token beyond the first 50.
2. **The heartbeat is streamed, not size-capped further.** Why: it keeps the contract and lowers the peak. Cost: a little decoder code.
3. **`f0-backup` runs inside the API container.** Why: same user, same volume, no host tooling needed. Cost: the API image ships one more entry point.
4. **No new health route: the healthcheck counts any answer below 500, a `401` included, as alive.** Why: the API's auth model stays as it is, and an answer proves the process serves HTTP. Cost: it cannot tell a database fault that still answers `401`.
5. **The ingest move is a pure refactor in its own commit.** Why: reviewable as a move. Cost: none.
