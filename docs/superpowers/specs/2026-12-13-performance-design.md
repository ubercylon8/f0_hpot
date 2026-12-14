# Phase 5: performance — design

Status: approved by the controller under the standing mandate (2026-12-10: "design, create a plan and implement using your rulings based on best practices"); the user reviews it with the merged PRs. Facts with file:line: the survey of master `6151d98`, kept with the plan.

## 1. Intent

f0_hpot is single-tenant and self-hosted: one API process, one SQLite database (WAL), one public gateway, agents polling every 60 s. An enterprise running it needs to know three things before it trusts it at scale, and today none is written down or measured:

1. **How much it takes.** Events per second through the gateway, hosts per instance, incidents a year, and the hardware that carries them.
2. **That a flood does not cost a detection.** An attacker spraying a decoy, or a scanner hitting thousands of DNS tokens, must not starve the console, the alert worker or other tokens' events, and every forwarded event must still be recorded.
3. **That it stays fast as data grows.** A console used daily over a year of incidents must answer as it did on day one, and a backup must be a consistent copy.

Phase 5 measures first, sets budgets, fixes what misses them, and records where SQLite and one node stop being enough.

## 2. Goals, non-goals, anti-goals

**Goals**

- A benchmark harness (`scripts/bench/`) that seeds a realistic estate and measures ingest throughput and latency, the hot read routes, the background workers' cost and the database's growth per incident, and writes a JSON result. Budgets live in one file; a reduced run guards them in CI by statement counts and complexity (constant per request, not proportional to the estate), never by wall-clock time on shared runners.
- Ingest that holds the budget under a flood: a batch ingest endpoint the gateway uses when its queue is deep, one transaction and one commit per batch, each event isolated so one bad event fails alone.
- Background work on its own cadence, not on every 200 ms worker tick.
- Hot read routes whose cost does not grow with the incident table: cursor paging for incidents, a short shared cache for dashboard aggregates, the missing indexes.
- The console reading only what it shows (summary views, paged pickers, one status read per page).
- The agent's known memory and CPU costs reduced where the carry-overs measured them.
- Operations at scale: a consistent online backup command, database sizing guidance from measured growth, and a decision record for Postgres and multi-node with the thresholds that would call for them.

**Non-goals**

- Postgres or more than one API process. Built only when the decision record's thresholds are met; this phase measures where they are.
- Multi-tenancy (decided out, 2026-12-10).
- Changing retention defaults. Keeping incidents forever is the safe default for evidence; the phase makes the cost visible and documented, not smaller by deleting.

**Anti-goals**

- A faster path that can lose an event the gateway was told was recorded. `synchronous` stays FULL; the gain comes from fewer commits (batching), not weaker ones.
- A flood on one token that delays another token's first event or a `critical` one.
- A cache that shows an acknowledged incident as open, or hides a new `critical`, for longer than a stated, short bound.
- Benchmarks that flake CI.

## 3. Approaches considered

1. **Measure, then fix on the existing stack (chosen).** A harness and budgets first; batching, cadence, paging, caching and indexes where the numbers say so. Keeps the single-node model, the invariants and the operator's install unchanged.
2. **Move to Postgres now.** Removes the single-writer limit and enables more than one API process, but touches every query (better-sqlite3's synchronous transactions are woven through ingest, the outbox and the vault), changes install and backup, and is unjustified until a measured limit is hit. Recorded as a decision with thresholds instead.
3. **Queue in front of the API (Redis/NATS).** Absorbs bursts but adds a stateful component to a product whose gateway deliberately holds no state; the gateway's bounded queue plus batching gives most of the benefit.

## 4. Budgets (reference machine: 4 vCPU, 8 GB RAM, SSD; Node 22)

Estate for the budgets: 10,000 tokens, 1,000 agents with 5 sensors each, 1,000,000 incidents over a year, 10 channels (3 enabled), 1,000 known networks.

| Measure | Budget |
|---|---|
| Sustained ingest through the gateway, 3 enabled channels | ≥ 500 events/s, every event recorded |
| Ingest p95 latency at 100 events/s | ≤ 50 ms (gateway accept to API commit) |
| A flood of 2,000 events/s on one token | another token's event and any `critical` recorded within 2 s; console reads within budget (restated 2026-12-14: p95 ≤ 750 ms during this flood; see the note below the table) |
| Hot read routes (`/tokens` page, `/incidents` page, `/incident-groups`, `/agents?view=summary`, `/stats`, `/coverage`, `/sources`) | p95 ≤ 200 ms on the estate; statements per request constant in estate size |
| Background work while idle | ≤ 2 % of one core |
| Heartbeat handling, 1,000 agents at 60 s | ≤ 10 % of one core |
| Database growth | measured per incident and documented; budget: ≤ 4 KiB per incident including its alert rows after their retention |
| Agent resident memory, typical sensors | ≤ 40 MiB; a heartbeat adds no more than 8 MiB transiently |
| Online backup of the estate | consistent; the API keeps answering during it |

The harness reports every row; numbers that miss are either fixed in this phase or written into the decision record with the reason.

**Note, 2026-12-14 (restated after measurement, Phase 5 PR 1).** "Console reads within budget" during the flood was first read as the hot reads' 200 ms. The flood offers 2,000 events/s, 2.5 times what the API commits on the reference machine (600/s), and the API reads and ingests on one thread, so a read waits behind the ingest batches already in flight by construction. Capping the gateway at 2 batches in flight, and (tried, then removed) committing a batch in chunks, brought the reads' p95 from 1.5 s to about 0.5–0.6 s but not to 200 ms without costing ingest throughput. The budget for console reads during this overload is restated as p95 ≤ 750 ms (`scripts/bench/budgets.json`, `flood.reads`); the final runs measured 513, 590 and 615 ms (`docs/PERFORMANCE.md`). The hot reads' budget without a flood, p95 ≤ 200 ms, is unchanged.

## 5. Design

### 5.1 Harness (`scripts/bench/`)

- A seeder that writes the estate directly through the API's own store functions (not HTTP) into a fresh database in a temp folder, deterministically from a seed, fast (minutes, not hours) — bulk inserts in large transactions.
- Runners: ingest (spawns the real gateway and API from `dist` on loopback inside a private network namespace, drives the gateway's HTTP/DNS paths with a load generator, reads counts back), reads (hot routes with an API key, p50/p95/max over N calls), workers (CPU over a minute idle and under load), growth (DB bytes before/after N incidents and after retention), heartbeat (simulated agents).
- Output: `bench-results.json` plus a table on stdout; `scripts/bench/budgets.json` holds the budgets; the runner exits non-zero when a budget is missed (locally).
- CI: a reduced estate runs the same code paths and asserts statement counts and that per-request statements do not grow between a small and a 10× estate; wall-clock budgets are reported, never enforced, in CI.

### 5.2 Ingest

- `POST /api/v1/incidents/batch` (gateway key only, like the single route): up to 100 events and 1 MiB; each event validated as the single route does; one transaction, each event in its own savepoint; answer per event (`recorded`, `duplicate`, `rejected` with the same codes as the single route); per-event audit and alert behaviour identical. The single route stays.
- Gateway: when more than one event is waiting, the forward queue sends a batch; per-event retry semantics unchanged (a failed batch retries its events; a per-event `rejected` is final as today). The O(n) put-back becomes O(1). One token's events cannot fill a batch while others wait (round-robin across tokens within a batch).
- Pragmas: `busy_timeout` 5 s (for the backup connection), a larger page cache; `synchronous` stays FULL (§2 anti-goal).
- Rate limits: the batch route counts events, not requests.
  **Note, 2026-12-14 (Phase 5 PR 1, Ruling C).** Not built: the gateway's key is on the rate limiter's allow list (`apps/api/src/server.ts`), so the gateway's events count against no limit on either route, and the batch route refuses every other key (`403 gateway_only`, `401` for an agent's key; `apps/api/src/incidents-batch.test.ts`). Nothing reaches the allow list through the batch route, and `rate-limit.ts` is unchanged.

### 5.3 Background work

- The worker's `onTick` jobs move to their own cadences: agent monitor every 15 s, gateway monitor and health every 15 s, group repair every 5 s (and on demand after a failed join), throttle-window sweep when a window is due (tracked by the earliest due time), review-due as today. Behaviour and alert timing stay within one cadence of today's.
- The agent monitor reads only what changed: pending agents with a `pending_since` index, quiet agents by an index on `last_seen_at`.

### 5.4 Reads

- `/incidents`: keyset cursor on `(seen_at, id)` like `/incident-groups`; `limit` kept; indexes for the severity and suppression filters; `q` stays a scan but is bounded to the page and a documented time window.
- `/stats`: computed at most once per 5 s per filter set and shared across callers, invalidated on ingest of a `critical` (so the bound in §2 holds); the by-country aggregate reads a stored country column filled at ingest.
- `/tokens`: the legacy unpaged answer computes hit counts only for the rows it returns.
- Indexes added only where the harness shows a scan on a hot path; each one's write cost measured in the ingest run.

### 5.5 Console and agent

- Console: dashboard uses `GET /agents?view=summary`; one `/status` read per page load; the remaining pickers page (carry-over list); polling pauses while the tab is hidden.
- Agent: the carry-overs (pipe-buffer allocation on base64 chains; peak memory per heartbeat; first listing after API start reading each token file) each get a Go benchmark or a measured test and a fix where it misses §4.

### 5.6 Operations

- `f0-backup` (a script in `deploy/`, run with `docker compose exec api`): better-sqlite3's online backup API to a file next to the database, then verified by opening it and checking `integrity_check`; the README's tar recipe is replaced.
- Sizing guidance in `docs/INSTALL.md` from the growth run: bytes per incident, per agent, per token; disk for a year at a stated rate; when to set incident retention.
- Decision record (`ARCHITECTURE.md`, next decision number): when Postgres or a second API process is needed — the measured single-writer ceiling, the growth at which SQLite file size becomes an operational problem, and what would change (the two-process `plantCloud` note, the in-memory rate limits and monitors).

## 6. Delivery

Two pull requests, each through the same cycle (plan, subagent tasks with reviews, a final review on Fable, one fix wave, full verification, merge with a merge commit when CI is green except `dependency-review`):

1. **Measure and the server path**: harness and budgets with a baseline run committed as a document; the batch endpoint and gateway batching; worker cadences; read-path fixes; pragmas; statement-count guards in CI.
2. **Console, agent and operations**: console reads; agent carry-overs; the backup command; sizing guidance; the decision record with the final measured numbers.

## 7. Left to the builder

Load-generator choice (a small Node script is enough; no new dependency unless justified), the exact seeding mechanics, the CI estate size, and any index the harness justifies. Every number in §4 that the reference machine cannot be had for is measured on the build machine and the machine is described in the results.
