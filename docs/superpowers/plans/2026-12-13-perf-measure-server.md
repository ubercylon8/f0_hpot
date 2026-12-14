# Performance: measure and the server path — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Measure f0_hpot against written budgets, and make the API and gateway hold them: batched ingest, background work on its own cadence, and read routes whose cost does not grow with the incident table.

**Architecture:**
- A benchmark harness in `scripts/bench/` seeds an estate and measures ingest, reads, workers and growth against `scripts/bench/budgets.json`. Its reduced form guards statement counts in the API's vitest suite.
- The API gains `POST /api/v1/incidents/batch`, which commits one transaction per batch with a savepoint per event. The gateway's forward queue sends batches.
- The worker's tick jobs move to their own cadences, and the hot reads get cursors, a short shared cache and the indexes the harness justifies.

**Tech Stack:** Fastify 5, Drizzle + better-sqlite3 (WAL), zod 4 schemas in `packages/shared`, vitest, Node scripts for the harness and load generator (no new dependency unless the task justifies it).

**Spec:** `docs/superpowers/specs/2026-12-13-performance-design.md` (§4 budgets, §5.1–5.4, §2 anti-goals). Facts with file:line: `/tmp/claude-1000/s/152484283777/scratchpad/p5-facts.md`.

## Global Constraints

- **No event the gateway was told was recorded may be lost.** `synchronous` stays FULL. Gains come from fewer commits, not weaker ones.
- **The batch route is a pure batching of the single route.** The same validation, `matchTrigger` authority, severity, duplicate rule on `(tokenId, eventId)`, vault split, attribution, cloud verdict, suppression, throttle, outbox, grouping and audit apply per event. Each event runs in its own savepoint, so one event failing never fails another.
  - Limits: at most 100 events and 1 MiB per batch. It takes the gateway key only, as the single route does for gateway events.
  - Rate limiting counts events, not requests. (Note, 2026-12-14, Ruling C: not built; the gateway's key is on the limiter's allow list, so the batch route counts no event against a limit, and it refuses every other key. See Task 2.)
- **Ordering and fairness:**
  - A flood on one token must not delay another token's first event, nor a `critical` one, by more than 2 s (spec §4).
  - The gateway's batches take events round-robin across tokens.
- **Caches:** `/stats` may be at most 5 s old and is invalidated by a `critical` ingest. Nothing else is cached.
- **CI enforces statement counts and growth ratios, never wall-clock times.** Wall-clock budgets are reported by the harness and enforced only when it is run locally.
- Repo rules (AGENTS.md invariants, CLAUDE.md):
  - every new API route needs a registry entry in `apps/api/src/openapi/registry.ts`, an `ACCESS_TABLE` line, and a regenerated `docs/openapi.json`;
  - shared shapes live in `packages/shared`;
  - TypeScript strict with `noUncheckedIndexedAccess`;
  - `F0_*` env only;
  - Apache-2.0 headers;
  - the gateway's Semgrep rules hold: no fs, child_process or worker_threads in `apps/gateway/src`.
- No real identifiers anywhere: example.com, `*.test` and RFC 5737 addresses only. The harness's seeded data uses the same.

## Review Focus

1. **A batch whose events differ in token, type and validity.** Each event gets the answer the single route would give, the duplicate rule holds within one batch (the same `eventId` twice) and across batches, and one invalid event never changes another's outcome. Tests in Task 2.
2. **The API restarting mid-batch, or answering 5xx.** The gateway retries exactly the events not acknowledged, and records no event twice (`eventId`). Tests in Task 3.
3. **A flood on one token alongside a trickle on others, and one `critical`.** The trickle and the `critical` are recorded within 2 s. Harness scenario and a gateway unit test in Task 3.
4. **Moving the worker's jobs off the tick.** No system alert, throttle digest or group repair arrives later than one cadence after today. Tests with fake timers in Task 4.
5. **Cursor paging while incidents arrive.** No incident is skipped or repeated across pages taken while new ones are ingested. Test in Task 5.

---

### Task 1: Harness, budgets and the baseline

**Files:**
- Create:
  - `scripts/bench/seed.mjs`, `scripts/bench/run.mjs`, `scripts/bench/budgets.json`, `scripts/bench/README.md`;
  - `scripts/bench/lib/*.mjs` as needed;
  - `docs/PERFORMANCE.md` (method, reference machine, baseline results table);
  - `apps/api/src/perf-guards.test.ts`.
- Modify: `AGENTS.md` (Commands), `package.json` (a `bench` script if the repo's pattern allows).

**Interfaces:**
- Seeder:
  - `node scripts/bench/seed.mjs --db <file> --size small|full [--seed N]` builds a deterministic estate.
  - `full`: 10,000 tokens across all types, 1,000 agents × 5 sensors, 1,000,000 incidents over 365 days with realistic severity, type and source spread and grouping, 10 channels (3 enabled), 1,000 known networks.
  - `small`: one tenth of each.
  - It writes through the API's own schema and store functions (import from `apps/api/dist`), never raw shapes of its own.
- Runner: `node scripts/bench/run.mjs --db <file> --suite ingest|reads|workers|growth|heartbeat|all [--json out.json]`.
  - It spawns the API and gateway from `dist` on loopback. It must be run inside `unshare -rn` (it refuses otherwise, the way the e2e scripts guard), with a minted API key.
  - Output: p50/p95/max and events/s per scenario, CPU percent for workers, bytes per incident for growth.
  - It compares against `budgets.json` and exits 1 on a miss, unless `--report-only`.
- Ingest scenarios:
  - steady 100/s for 60 s (latency);
  - ramp to the maximum sustained rate (throughput, all events recorded: count by `eventId`);
  - a flood of 2,000/s on one token plus 1/s on 20 others plus one `critical` (time to record each).
- `perf-guards.test.ts` (vitest, CI): for each hot read route, count SQL statements per request (wrap the better-sqlite3 handle) on a small estate and on a 10× estate built in-process, and assert equality. Also count statements per ingested event.
  - Statement counts that are proportional today: mark the test with the measured counts and `it.fails` and leave it in place, so the later tasks flip it. Record them in the report.

- [ ] **Step 1:** Write the seeder and runner. Prove the seeder is deterministic (same seed, same row counts and checksum of ids) and that the full estate builds in under 15 minutes on this machine.
- [ ] **Step 2:** Write `perf-guards.test.ts` with the current counts.
- [ ] **Step 3:** Run every suite on the full estate (`--report-only`) and write the baseline table into `docs/PERFORMANCE.md`, with the machine described (CPU model and count, RAM, disk type; no host name).
- [ ] **Step 4: Commit** `perf: a benchmark harness with budgets, and the baseline`.

### Task 2: The batch ingest route

**Files:**
- Create: `apps/api/src/routes/incidents-batch.ts` (or a module beside the single route), `apps/api/src/ingest.ts` if extraction is needed, and tests.
- Modify:
  - `apps/api/src/routes/tokens.ts`: extract the single route's per-event body into one function both routes call;
  - `packages/shared/src/api.ts` (batch request and answer schemas);
  - `apps/api/src/openapi/registry.ts`, `apps/api/src/authz.test.ts` (`ACCESS_TABLE`), `docs/openapi.json`;
  - `apps/api/src/rate-limit.ts`;
  - `apps/api/src/db/index.ts` (pragmas: `busy_timeout = 5000`, `cache_size = -65536`).

**Interfaces:**
- Produces `ingestEvent(ctx, tx, reported): IngestResult`, the single route's logic run inside a caller-supplied transaction or savepoint. Both routes call it.
- `IngestResult = { status: "recorded" | "duplicate" | "rejected", code?: string, incidentId?: string, severity?: Severity }`.
- `POST /api/v1/incidents/batch`:
  - body `{ events: IncidentReport[] }` (1–100 events, ≤ 1 MiB);
  - answer `200 { results: IngestResult[] }`, in the same order;
  - `400` only for a malformed envelope;
  - gateway key only; the single route's auth rules otherwise.
  - Within one transaction, each event runs in a savepoint; a thrown error on one event rolls back only its savepoint and answers `rejected` with code `internal`.
  - `afterCommit` (worker nudge) runs once per batch.
- Rate limit: each event counts against the gateway's limit; a batch that exceeds the remaining allowance answers 429 for the whole batch, so the gateway retries it.
  **Note, 2026-12-14 (Ruling C).** Not built: the gateway's key is on the rate limiter's allow list (`apps/api/src/server.ts`), so the batch route counts no event against a limit; it refuses every non-gateway key instead (`403 gateway_only`), and `rate-limit.ts` is unchanged. The design §5.2 carries the same note.

- [ ] **Step 1: Write failing tests:**
  - the batch versions of the single route's ingest tests (table-driven over the existing cases: cloud verdict, breadcrumb proof, suppression, throttle, duplicate, unknown token 404 → `rejected` `unknown_token`);
  - the same `eventId` twice in one batch (one `recorded`, one `duplicate`);
  - a poisoned event (force a throw via a test seam) beside two good ones;
  - 101 events → 400;
  - more than 1 MiB → 413;
  - an agent key → 403;
  - the outbox gets exactly the rows the single route would write;
  - statement count per event in a batch ≤ the single route's.
- [ ] **Step 2: Implement.** Extract first: the single route's tests must still pass unchanged.
- [ ] **Step 3: Registry and docs.** Add the registry and access-table entries, then `pnpm --filter @f0/deception-api openapi:write`.
- [ ] **Step 4: Commit** `feat(api): a batch ingest route, one commit per batch, one savepoint per event`.

### Task 3: Gateway batching

**Files:**
- Modify: `apps/gateway/src/forward-queue.ts`, `apps/gateway/src/server.ts` (forward function), and their tests.

**Interfaces:**
- Consumes the batch route and its answer.
- Behaviour:
  - when one event is waiting, use the single route (unchanged behaviour, lowest latency);
  - when more than one is waiting, take up to 100 round-robin across tokens and POST the batch;
  - per-result handling: `recorded`/`duplicate` → done; `rejected` → done, as a non-auth 4xx is today;
  - a whole-batch failure (network, 5xx, 401/403/408/429) puts every event back in its place and backs off as today.
- `putBack` becomes O(1): a deque or per-token queues. `stats()` must not be O(n) per call.
- Concurrency stays 8 requests.

- [ ] **Step 1: Write failing tests:**
  - batching only when the depth is above 1;
  - round-robin fairness: a 1,000-event single-token flood plus one other token's event → that event is in the first batch;
  - a `critical`-capable token's event is never behind more than one batch of a flood;
  - a 500 mid-flood → every event retried, none duplicated (`eventId` set);
  - a partial answer → only the unanswered ones retried;
  - an old API without the batch route (404 on `/incidents/batch`) → the gateway falls back to single posts and remembers it for 10 minutes (an upgrade-order safety: gateway before API);
  - `putBack` O(1): a timing-free test counts operations.
- [ ] **Step 2: Implement.** The gateway's Semgrep rules and `event-caps` tests stay green.
- [ ] **Step 3: Measure.** Run the harness ingest suite on the full estate and record before and after in `docs/PERFORMANCE.md`.
- [ ] **Step 4: Commit** `feat(gateway): forward in fair batches when events wait`.

### Task 4: Background work on its own cadence

**Files:**
- Modify:
  - `apps/api/src/server.ts` (onTick wiring), `apps/api/src/alerts/worker.ts`, `apps/api/src/alerts/agent-monitor.ts`, `apps/api/src/alerts/pipeline.ts` (sweep due time), `apps/api/src/triage/groups.ts` (repair on demand);
  - `apps/api/src/db/index.ts` (indexes the agent monitor needs);
  - their tests.

**Interfaces:**
- A small scheduler with `every(name, ms, fn)` and `whenDue(name, getNextDueAt, fn)`, driven by the worker loop's clock, testable with an injected clock.
- Cadences: agent monitor 15 s; gateway monitor and health 15 s; group repair 5 s, plus on demand after a failed join; throttle-window sweep at the earliest window end (no transaction when none is due); backfillVault until done, then never; retention hourly; review-due every 10 min.
- The agent monitor's queries use indexes: pending agents by a partial index on approval = pending; quiet agents by `last_seen_at`.

- [ ] **Step 1: Write failing tests** (fake clock): each job runs at its cadence, not per tick; a busy worker (200 ms ticks) runs the agent monitor once per 15 s; alert timing is within one cadence of today's for agent offline, pending approval, gateway down and throttle digests; idle CPU proxy: zero transactions in a tick with nothing due.
- [ ] **Step 2: Implement, then measure.** Record the workers suite (idle and loaded CPU) in `docs/PERFORMANCE.md`.
- [ ] **Step 3: Commit** `perf(api): background jobs on their own cadence; the agent monitor reads by index`.

### Task 5: Read paths

**Files:**
- Modify:
  - `apps/api/src/routes/tokens.ts` (GET /incidents), `packages/shared/src/api.ts` (incident list query and answer: cursor);
  - `apps/api/src/routes/stats.ts` and a small cache module;
  - the incident insert (country column);
  - `apps/api/src/token-list.ts` (legacy hit counts);
  - `apps/api/src/db/index.ts` (indexes and the column, with an idempotent `ALTER` plus a backfill in batches at startup, following the repo's existing pattern for added columns);
  - the console's incident list (`apps/web/src/pages/incidents.tsx`) to page with the cursor;
  - registry and OpenAPI;
  - tests.

**Interfaces:**
- `GET /incidents`:
  - `cursor` (opaque, base64url of `(seen_at, id)`) and `limit` (default 200, max 500);
  - answer `{ incidents, nextCursor? }`, with the answer shape extended in the shared schema;
  - documented open: older clients that ignore `nextCursor` keep working;
  - filters unchanged.
- Indexes: `(severity, seen_at)`; `(suppressed_by)` partial where not null; whatever else the harness's query plans show scanning on a hot route (use `EXPLAIN QUERY PLAN` in a test for each hot query: no `SCAN incidents` without an index).
- `/stats`: memoised per normalised filter set for 5 s; cleared on a `critical` ingest; by-country reads `incidents.country`, filled at ingest from the geo lookup and backfilled.
- Legacy `GET /tokens`: hit counts only for the returned ids.

- [ ] **Step 1: Write failing tests:**
  - cursor paging with concurrent ingest: no skips, no repeats;
  - the cache serves within 5 s and is cleared by a `critical`;
  - query-plan tests for each hot query;
  - `perf-guards` counts flipped to constant (remove the `it.fails`);
  - the console pages incidents (unit test of the paging helper; e2e incidents suite still passes).
- [ ] **Step 2: Implement, then measure.** Record the reads suite in `docs/PERFORMANCE.md`.
- [ ] **Step 3: Commit** `perf(api): cursor paging for incidents, a short stats cache, and the indexes the harness asked for`.

### Task 5b: Reads under a flood, and the map with GeoIP on

Added after Task 5's measurement: console reads during a flood still wait ~500 ms behind 100-event batch transactions on the API's single thread (flood.reads p95 ~700 ms, budget 200 ms), and with GeoIP on and every incident located, the map's aggregate takes ~2.1 s at 1,000,000 incidents.

**Files:**
- Modify: the batch route and the shared ingest function (`apps/api/src/routes/tokens.ts` and what Task 2 extracted), `apps/api/src/routes/stats.ts`, `apps/api/src/db/index.ts` (rollup table, triggers, backfill), `scripts/bench/` (seeded geo), `apps/api/src/perf-guards.test.ts`, the new Task 5 test files, `apps/web/src/pages/incidents.tsx`, the incidents console e2e suite, `docs/PERFORMANCE.md`.

**Interfaces:**
- Batch commits in chunks: a batch is committed in chunks of at most 25 events, each chunk its own transaction (a savepoint per event inside it, as now), with a yield to the event loop (`setImmediate`) between chunks. Per-event results say exactly what committed: if a chunk's commit fails, its events answer `internal` (retryable) and earlier chunks stay `recorded`. After-commit work runs per committed chunk. The answer is sent after the last chunk.
- Map rollup: a table of (rounded location → count) maintained by SQLite `AFTER INSERT` / `AFTER DELETE` triggers on `incidents` (so cascades and retention are covered), backfilled once at startup in bounded chunks like the country column, read by the map aggregate. Built only if the map counts every incident regardless of acknowledged/suppressed state; otherwise stop and report.
- The seeder gives a realistic share of incidents a location (the reads suite then measures the GeoIP-on case).

- [ ] **Step 1: Write failing tests:**
  - a batch of 100 → 4 chunks, 4 commits; a forced commit failure in chunk 3 → chunks 1–2 `recorded`, chunk 3 `internal`, chunk 4 answered as its own commit decides; duplicates across chunks of one batch still `duplicate`;
  - a read issued while a 100-event batch is being ingested is answered before the batch finishes (event-loop interleaving, no wall-clock);
  - the rollup equals a fresh `GROUP BY` after inserts, a token delete (cascade), retention and the backfill;
  - the query-plan guard also fails on a full walk through an index (`SCAN incidents USING INDEX` / `USING COVERING INDEX` without a range) on a hot query;
  - a "load more" during a refresh is not lost; the refresh does not re-read every loaded page;
  - the incidents console suite loads a second page through "load more".
- [ ] **Step 2: Implement.** The new Task 5 test files build their servers with the quiet log stream perf-guards uses.
- [ ] **Step 3: Measure** on the full estate (ingest and reads suites, builds on the same file system); record in `docs/PERFORMANCE.md`.
- [ ] **Step 4: Commit** `perf(api): batches commit in chunks so reads interleave; the map reads a rollup kept by triggers`.

### Task 6: Results, documents and e2e

**Files:**
- Modify:
  - `docs/PERFORMANCE.md` (final table vs budgets; misses explained or carried to PR 2);
  - `CHANGELOG.md` (entries, and an upgrade note if the incident answer or the indexes' startup backfill matters);
  - `ARCHITECTURE.md` (ingest batching; the worker scheduler);
  - `AGENTS.md` (Commands; invariant text if the ingest flow description changes);
  - `CLAUDE.md`'s architecture paragraph if the trigger flow wording changes (batch route);
  - `scripts/e2e/pipeline.mjs` (a batch through the real gateway: flood a token and check every event recorded);
  - `scripts/e2e/security.mjs` (batch route refuses an agent key and an unauthenticated call).
- [ ] **Step 1:** Write the documents against the final code and the final harness run.
- [ ] **Step 2:** Run the e2e changes in `unshare -rn`.
- [ ] **Step 3: Commit** `docs: performance budgets and results; the batch ingest route`.

## Unpinned decisions (my rulings, recorded in the ledger)

1. **CI guards statement counts and growth ratios, not times** — why: shared runners vary by 3× — cost: a constant-but-slow query passes CI (the local harness catches it).
2. **The batch route is gateway-only.** Agents keep the single route — why: agent reports are low volume and go through the spool — cost: none now.
3. **`synchronous` FULL stays** — why: an acknowledged event must survive a power loss — cost: throughput comes from batching only.
4. **The `/stats` cache is 5 s, cleared on `critical`** — why: the dashboard polls every 15 s per viewer, and a short bound keeps triage honest — cost: a non-critical count may lag 5 s.
5. **The gateway falls back to single posts when the API lacks the batch route** — why: gateway and API may be upgraded in either order — cost: a little code.
6. **A country column filled at ingest**, rather than an expression index over `json_extract` — why: simpler and portable to Postgres later — cost: a startup backfill once.
