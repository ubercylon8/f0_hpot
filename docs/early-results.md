# Initial measurements

The final code of the first pull request, after the final review's fix
wave (the gateway capped at 4 batches in flight; a failing entry never
holds its token), built once; the full estate, seed 1, located; the
ingest suite (which holds the flood) and the reads suite, three times
back to back (ingest, reads; ingest, reads; ingest, reads), the builds
and the estate on the same NVMe file system.

Each budget's verdict is
taken on the worst of the three runs. The raw results are
`.bench/ffw-{ingest,reads}-{1,2,3}.{json,log}` (not committed).

| budget | limit | run 1 | run 2 | run 3 | worst | verdict |
|---|---|---|---|---|---|---|
| `ingest.sustained` | ≥ 500/s | 800/s | 600/s | 800/s | 600/s | held |
| `ingest.allRecorded` (unrecorded of those the gateway answered) | 0 | 0 of 58,500 | 0 of 43,500 | 0 of 58,500 | 0 | held |
| `ingest.recordedOnce` (recorded twice) | 0 | 0 of 88,458 | 0 of 73,154 | 0 of 88,599 | 0 | held |
| `ingest.p95` (steady, 100/s) | ≤ 50 ms | 20.2 ms | 23.2 ms | 23.3 ms | 23.3 ms | held |
| `flood.otherToken` (max) | ≤ 2,000 ms | 562 ms | 492 ms | 469 ms | 562 ms | held |
| `flood.critical` | ≤ 2,000 ms | 138 ms | 368 ms | 167 ms | 368 ms | held |
| `flood.accounted` | = 0 | 0 | 0 | 0 | 0 | held |
| `flood.reads` (p95) | ≤ 200 ms | **711 ms** | **714 ms** | **647 ms** | 714 ms | **missed** (below) |
| `flood.readFailures` | 0 | 0 of 32 | 0 of 29 | 0 of 31 | 0 | held |
| `reads.p95` (worst hot route: a computed `/stats`) | ≤ 200 ms | 185.4 ms | 197.0 ms | 174.6 ms | 197.0 ms | held |
| `reads.failures` | 0 | 0 | 0 | 0 | 0 | held |
| `growth.perIncident` (one run, after the three) | ≤ 4,096 B | 1,133 B | | | 1,133 B | held |
| `workers.idle` (before the fix wave) | ≤ 2 % | 0.3 % | 0.3 % | 0.3 % | 0.3 % | held |
| `heartbeat.cpu` (before the fix wave) | ≤ 10 % | 6.4 % | 6.7 % | 6.6 % | 6.7 % | held |
| `heartbeat.failures` (before the fix wave) | 0 | 0 of 2,000 | 0 of 2,000 | 0 of 2,000 | 0 | held |
| agent memory, online backup | | | | | | second pull request |

The workers and heartbeat suites were not run again: the fix wave changed
neither the worker nor the heartbeat route, and their rows are the three
runs before it (on the gateway capped at 2). The growth run accounted
for every event: 20,000 of 20,000 recorded, none lost, refused, unresolved
or recorded twice, the gateway dropped none, and none was taken and left
unaccounted (`growth.integrity.unaccounted`, new in the fix wave).

Against the baseline (one run, same machine): ingest 400 → 600–800/s;
other tokens' events under a flood 3,589 → at most 562 ms; the `critical`
1,294 → at most 368 ms; console reads under the flood 924 → at most
714 ms (still a miss); the worst hot read 893 → 197 ms (a computed
`/stats`; served from the cache, 19–36 ms).

**The verdicts are thinner than the table reads.** `flood.reads` is a
p95 over about 30 reads a run (one every 500 ms for the flood's 30 s
and its drain); the reference machine of the design (4 vCPU) is slower per
core than this one, and `reads.p95` held at 197 of 200 ms in its worst
run and `ingest.sustained` at 600/s in its worst.

The reference machine
would likely miss `reads.p95` (a computed `/stats`, linear in the table:
Known limits) and may hold `ingest.sustained` with one ramp step of
margin or none.

**`flood.reads` is missed, and carried to the second pull request's
decision record.** The budget is the hot reads' 200 ms, kept during the
flood (the design's §4; a restatement to 750 ms was reverted). The flood
offers 2,000 events/s, 2.5 times what the API commits here (600–800/s),
and the API reads and ingests on one thread: a console read waits
behind the ingest batches in flight, by construction.

Measured p95 647–714
ms (p50 415–514 ms) with 4 batches in flight; with 2 it was 466–615 ms
(Task 5b's fix round and the runs before this wave), at the cost of one
ramp step of ingest. No cap brought it under 200 ms, nor did committing
a batch in chunks (Task 5b).

What would: reads off the ingest thread (a
second API process or a reader connection on a worker thread), which the
second pull request's decision record weighs (`ARCHITECTURE.md` decisions
71 and 72).

## Ingest in the final runs

| ramp step | committed (runs 1, 2, 3) | API CPU | latency p95 (runs 1, 2, 3) |
|---|---|---|---|
| 100/s | 100, 100, 100 | 64–66 % | 24, 28, 26 ms |
| 200/s | 200, 200, 200 | 70–77 % | 35, 44, 57 ms |
| 300/s | 299, 299, 299 | 76–82 % | 64, 86, 84 ms |
| 400/s | 398, 398, 399 | 81–87 % | 106, 124, 130 ms |
| 500/s | 497, 496, 496 | 86–90 % | 169, 196, 205 ms |
| 600/s | 592, 592, 594 | 88–92 % | 275, 289, 330 ms |
| 800/s | 777, 478 (not sustained), 774 | 93–95 % (60 % in run 2) | 741, 733, 741 ms |
| 1,000/s | 646, –, 735 (not sustained) | 77–88 % | 7.2, –, 6.4 s |

Nothing the gateway answered was lost or recorded twice in any run, and
the flood's shortfall equalled the gateway's `dropped` counter exactly
(it recorded 23,357, 23,053 and 23,498 of the flood's 60,000 events, the
rest refused at the per-token cap of 200 queued). Run 2's 800/s step
committed 478/s with the API at 60 % of a core: waiting, not working, as
in the disturbed run before the fix wave (below); it is counted as run
2's ceiling all the same.

The previous final runs (on the gateway capped at 2, before the fix
wave): `ingest.sustained` 600, 600, 500/s; `ingest.p95` 24.0, 22.4 and
**277.8 ms** (a run whose commits were slow for minutes: the API at 22 %
of a core, its p50 147 ms; a fourth, diagnostic run measured 23.7 ms);
`flood.otherToken` at most 413 ms; `flood.critical` at most 353 ms;
`flood.reads` 513, 590, 615 ms; `reads.p95` at most 187.9 ms.

## Known limits

- **Ingest headroom.** With the gateway's 4 batches in flight the API
  sustained 800/s in two runs of three and 600/s in the third, against a
  budget of 500/s; the 1,000/s step is past it (646–735/s committed).
  With 2 in flight it sustained 500–600/s (the previous final runs).
- **Start-up.** Every start computes the dashboard's figures before it
  listens: the API answered 3.7–3.9 s after its start on the full estate
  (0.6–0.7 s before the warm-up). The first start after the upgrade from
  a database without the map rollup also counts every incident's map
  point once, before it answers: 14.8 s for a million incidents (about
  15 s a million), logged at its start and end (`CHANGELOG.md`, upgrade
  note 62). The gateway queues meanwhile, within its limits.
- **The workers suite cannot see the background-job change** (Task 4):
  idle, the API uses 0.3 % of a core before and after, below the suite's
  resolution. Measured in process instead, a minute of idle worker ticks
  on the full estate took 21–35 ms of CPU before Task 4 and 6–8 ms after.
- **The country backfill after an upgrade** runs in the background, 500
  located incidents a pass, a pass 250 ms after the last one ended: 2,000
  passes a million located incidents, about 8 minutes plus the passes'
  own time (about 86 s measured), busy or idle.

  The dashboard's countries
  are partial until it ends. In the first pull request it ran on the
  worker's ticks, so up to about an hour while the worker was idle (a
  tick every 2 s; 11 hours for ten million); the second gave it a timer
  of its own (`CountryBackfillRunner`, `apps/api/src/incident-country.ts`).
- **A downgrade between upgrade steps is not recovered from.** Incidents
  an older build records after this release added `incidents.country`
  keep it empty for good, and a map count resumed after an older build
  ran counts those incidents twice. Upgrade note 62 says not to start an
  older build on a database this release has started on.
- **A faulted batch costs each of its events at least 3 s** (a 2xx the
  gateway cannot read, or whose results do not match: retried after 1 s,
  then 2 s, then sent one by one). Nothing a sender controls reaches it
  today; a gateway test pinning that is left to the second pull request.
- **`ingestEvent` was a 360-line closure in a 1,700-line
  `routes/tokens.ts`.** The second pull request moved it, unchanged, to
  `apps/api/src/ingest.ts` (`createIngest`), which both ingest routes call.
- **The rollup keys exact coordinates.** A city-level GeoIP database
  gives one row per distinct point, possibly tens of thousands; the
  seeder's 480 points cannot show that cost.
- **`/stats` grows with the incident table.** Computed, its counts by
  severity, by token and by source walk every incident's entry of a
  covering index: no table scan, but linear in the table. On the million
  incidents a computed `/stats` takes 165–183 ms (p50) of the 200 ms
  budget, p95 175–197 ms in the final runs, so the budget holds at this
  size only; ten million would put it near 2 s on the API's one thread, at
  most once every 5 s per open dashboard and once at every start (the
  warm-up).

  The remedy, counters kept by SQLite triggers as the map's
  points already are (`incident_geo_points`), is carried to the second
  pull request's decision record (`ARCHITECTURE.md` decisions 70 and 72).
- **A scanner across many tokens is not measured.** The flood scenario
  hits one token; the design's §1 also names a scanner hitting thousands
  of DNS tokens. The gateway's round-robin gives a token's first event a
  wait of one round across the tokens waiting, so with thousands of lanes
  that round is thousands of entries: at 600 events/s, 5,000 tokens hit
  twice each put a new token's first event about 8 s back, and past
  10,000 queued events the gateway refuses (and counts) the rest.

  The
  binding bound (§4) is worded for one token, so this is no breach, but
  it is unmeasured: a flood spread over a few thousand tokens is to be
  added to the ingest suite (report-only at first) in the second pull
  request, and its figure written into the decision record. (Measured
  since, as a suite of its own with the flood's budgets: [Results (Phase
  5, final)](results.md), The scanner.)
- **A search (`q`) reads at most 50,000 incidents a request**
  (`SEARCH_SCAN_ROWS`), newest first, and a page names the cursor where
  its read stopped, matches or not. Measured on the full estate (seed 1,
  located), a search matching nothing, so reading its whole budget:
  108–121 ms a page warm (20 requests), 488 ms for the first after a
  start; a common match fills its page in 26–35 ms.

  The bare array (no
  `paged`, no `cursor`, as MCP's `list_incidents` and scripts call it)
  keeps its answer: it reads on 50,000 at a time, the event loop free
  between steps, until it has its `limit` or reaches the oldest incident,
  or its client has gone (checked between two steps: it then reads at
  most the step under way and answers no one).

  A search matching nothing thus still costs 2.2 s in all (13.4 s for
  the first after a start, cold pages: the reads suite's
  `GET /incidents?q=…`), but holds the API's one thread for one step at
  a time, not for the whole search.

  `GET /incident-groups?q=` is bounded
  the same way by whole groups: 118–135 ms a page warm, 998 ms the first
  after a start; one group holding more than 50,000 incidents is read
  whole in one step.
- **The seeded estate** has no breadcrumbs, agent groups, deployments,
  audit log or token files, runs in plaintext mode (no sealing cost), and
  seeds the throttle table empty; its gateway events are pixel fetches
  and DNS queries only; the statement counts in CI cover one ingest shape
  (a gateway `web_bug` event), and channels (10) and suppressions (3) do
  not scale with it.
- **One machine**, the load generator beside the servers on the same
  cores, loopback with no network latency; three runs give a spread, not
  a distribution.
- **The growth suite's one missing incident.** Run 1 recorded 19,999
  incidents of the 20,000 events it sent (runs 2 and 3: 20,000). The suite
  then counted rows only, and that run's logs are gone, so that one cannot
  be traced. The suite now accounts for every event: the gateway reaches
  the API through a recording pass-through in the runner, every answer the
  API gave is kept per `eventId`, and an event answered `recorded` or
  `duplicate` with no row fails the suite as a loss
  (`scripts/bench/README.md`).

  In ten runs since, nine recorded 20,000 of
  20,000, each with a `recorded` answer, and one recorded 19,999: the
  missing event's HTTP request failed in the load generator with
  `read ECONNRESET` and the API gave it no `recorded` or `duplicate`
  answer. No event the API answered `recorded` lacked its row, none was
  recorded twice, and the gateway dropped none.

  The likely cause is a
  client reusing a kept-alive connection as the server closes it (the
  gateway's HTTP server closes an idle one after Node's default 5 s; the
  generator holds one per source, 512 sources at 250/s): the request
  refused at the connection, never answered.

  That run did not yet record
  whether the gateway had forwarded it; the suite now lists each such
  event with that and the API's answers.
