# Performance

For capacity planning, start with the [sizing tables](INSTALL.md#sizing).
Allow space for the active database, its write-ahead log and each
[backup](OPERATIONS.md#backups) you retain on the volume.

These measurements describe the Phase 5 builds identified below. The budgets
are the Phase 5 design's (`docs/superpowers/specs/2026-12-13-performance-design.md`
§4), kept in [`scripts/bench/budgets.json`](https://github.com/ubercylon8/f0_hpot/blob/phase-6/scripts/bench/budgets.json)
as the design wrote them; the harness is [`scripts/bench/`](https://github.com/ubercylon8/f0_hpot/blob/phase-6/scripts/bench/README.md).
[Results (Phase 5, final)](#results-phase-5-final) gives the figures of
those builds: every budget held but console reads during an overload
(`flood.reads` in every run, `scanner.reads` in one of three), whose cause
and remedy are `ARCHITECTURE.md` decisions 71 and 72, and the agent's
memory when one heartbeat delivers an agent's whole decoy allowance
([Agent memory](#agent-memory-phase-5-part-2-final-fix-wave)). The sections after
it are the record of how it got there, each measured on the code of its
day.

## Method

- **The estate** (`scripts/bench/seed.mjs --size full`): 10,000 tokens of
  all 17 types (5,000 of them the honeypot tokens of the sensors), 1,000
  agents with 5 sensors each, 1,000,000 incidents over the year before the
  seeding (in bursts, on Zipf-weighted tokens and sources, severities from
  each type's own trigger rule, 172,756 groups from the API's own
  grouping), 10 channels of which 3 are enabled, 1,000 known networks, 3
  suppressions, the vault's last 30 days and the outbox's last 7. Written
  through the API's own schema, migrations and functions; deterministic
  (the same seed and anchor give the same checksum). About 44 % of the
  incidents carry a location, as with GeoIP on (Task 5b). About 1.07 GB
  (950 MB before Task 5's indexes and the location), built in about a
  minute.
- **The run** (`scripts/bench/run.mjs --db .bench/full.db --suite all
  --report-only`, inside `unshare -rn`): every suite (ingest with its
  flood, the scanner, reads, workers, growth, heartbeat) on a fresh copy
  of the estate, the API and
  the gateway from their builds with default settings (`synchronous` FULL,
  production logging, plaintext mode; without `--memory-probe`, so the
  gateway runs with no flag of the harness's), in a private network namespace, a
  load generator and a webhook sink for the three enabled channels in the
  runner. How each suite measures: `scripts/bench/README.md`.
- **CI** runs no wall-clock budget: `apps/api/src/perf-guards.test.ts`
  checks that the SQL statements per hot request, per ingested event and per
  idle worker tick are the same on an estate ten times larger (built by the
  same estate builder at 1/500 and 1/50 of the full one).

## Reference machine

AMD Ryzen AI 9 HX 370 (12 cores, 24 threads), 30 GiB RAM, NVMe SSD;
Node 26.13.1. The API, the gateway
and the load generator ran on the same machine; the API is one Node
process with one SQLite connection, so one core bounds it.

## Results (Phase 5, final)

The code of Phase 5's second pull request at `e9a40b3` (the harness of
that commit, the API and gateway of `ea2cb12`), built once; a fresh full
estate, seed 1, located (checksum `d748375922cb…`, as every seed since
Task 5b), 1,074,667,520 bytes, seeded in 62 s; then `--suite all` three
times back to back, each run in `unshare -rn`, each suite on its own
fresh copy, the builds and the estate on one NVMe file system (btrfs),
nothing else running. Each budget's verdict is taken on the worst of the
three runs. Raw results: `.bench/t5-final-{1,2,3}.{json,log}` (not
committed).

| budget | limit | run 1 | run 2 | run 3 | worst | verdict |
|---|---|---|---|---|---|---|
| `ingest.sustained` | ≥ 500/s | 600/s | 800/s | 600/s | 600/s | held |
| `ingest.allRecorded` (unrecorded of those sent) | 0 | 0 of 49,500 | 0 of 64,500 | 0 of 49,500 | 0 | held |
| `ingest.recordedOnce` (recorded twice) | 0 | 0 of 94,848 | 0 of 109,743 | 0 of 99,578 | 0 | held |
| `ingest.p95` (steady, 100/s) | ≤ 50 ms | 26.8 ms | 24.2 ms | 28.6 ms | 28.6 ms | held |
| `flood.otherToken` (max) | ≤ 2,000 ms | 514 ms | 548 ms | 486 ms | 548 ms | held |
| `flood.critical` | ≤ 2,000 ms | 160 ms | 419 ms | 222 ms | 419 ms | held |
| `flood.accounted` | = 0 | 0 | 0 | 0 | 0 | held |
| `flood.reads` (p95 of 240) | ≤ 200 ms | **822 ms** | **828 ms** | **729 ms** | 828 ms | **missed** |
| `flood.readFailures` | 0 | 0 of 240 | 0 of 240 | 0 of 240 | 0 | held |
| `scanner.otherToken` (max) | ≤ 2,000 ms | 62 ms | 103 ms | 135 ms | 135 ms | held |
| `scanner.critical` | ≤ 2,000 ms | 48 ms | 44 ms | 57 ms | 57 ms | held |
| `scanner.reads` (p95 of 240) | ≤ 200 ms | 185.2 ms | 170.8 ms | **222.4 ms** | 222.4 ms | **missed** |
| `scanner.readFailures` | 0 | 0 of 240 | 0 of 240 | 0 of 240 | 0 | held |
| `scanner.allRecorded` (real tokens' events unrecorded) | 0 | 0 of 13,201 | 0 of 13,201 | 0 of 13,201 | 0 | held |
| `scanner.recordedOnce` | 0 | 0 | 0 | 0 | 0 | held |
| `reads.p95` (worst hot route: a computed `/stats`) | ≤ 200 ms | 199.4 ms | 186.6 ms | 181.3 ms | 199.4 ms | held |
| `reads.failures` | 0 | 0 | 0 | 0 | 0 | held |
| `workers.idle` | ≤ 2 % | 0.3 % | 0.2 % | 0.2 % | 0.3 % | held |
| `heartbeat.cpu` | ≤ 10 % | 6.3 % | 5.7 % | 6.4 % | 6.4 % | held |
| `heartbeat.failures` | 0 | 0 of 2,000 | 0 of 2,000 | 0 of 2,000 | 0 | held |
| `growth.perIncident` | ≤ 4,096 B | 1,137 B | 1,139 B | 1,135 B | 1,139 B | held |
| agent memory: resident, typical sensors, idle (peak) | ≤ 40 MiB | 15.4 MiB | 15.5 MiB | 15.8 MiB | 15.8 MiB | held |
| agent memory: a heartbeat with the usual answer adds | ≤ 8 MiB | 0.1 MiB | 0.2 MiB | 0.3 MiB | 0.3 MiB | held |
| agent memory: a heartbeat delivering the largest decoy answer adds | ≤ 8 MiB | **46.3 MiB** | **46.0 MiB** | **48.6 MiB** | 48.6 MiB | **missed** |
| online backup | | | | | | `apps/api/src/backup.test.ts`: [Sizing and backup](#sizing-and-backup-phase-5-part-2-task-4) |

Three budgets are missed, and all three are stated, not restated. Two
are console reads during an overload: `flood.reads` in every run
(729–828 ms against 200) and `scanner.reads` in one run of three (222.4
ms). Detection did not give in either: every event on a real token was
recorded, once, in every run, another token's event within 548 ms and
the `critical` within 419 ms. Why a read waits during an overload, and
what would fix it, is `ARCHITECTURE.md` decisions 71 and 72. The third
is the agent's: the heartbeat that delivers an agent's whole decoy
allowance (16 files of 256 KiB) adds 46–49 MiB against 8, and the agent
then stays at 54–65 MiB while it holds those files; with typical sensors
it idles at 15–16 MiB and a heartbeat adds under 1 MiB. The agent rows
are not this harness's: they come from three runs of
`node scripts/e2e/honeypots.mjs 5` ([Agent memory](#agent-memory-phase-5-part-2-final-fix-wave)).

The growth runs accounted for every event (20,000 of 20,000 recorded in
each, none lost, refused, unresolved or recorded twice, the gateway
dropping none). The API answered 3.8–4.3 s after its start on the full
estate (18 starts: the dashboard's figures computed once before it
listens). Heartbeats: p95 5.8–6.0 ms, 2,000 of 2,000 answered `200` in
each run.

**Against the first pull request's final runs** (Results, first pull
request, below): `ingest.p95` is 24.2–28.6 ms against 20.2–23.3,
`flood.reads` 729–828 ms against 647–714, and `reads.p95` 199.4 ms at
worst against 197.0. None of it is the code. The same harness ran the
ingest and scanner suites on a build of the first pull request's merge
(`3a56d64`, in a worktree) and on this one, alternately, twice each, on
the same estate the same morning:

| | first pull request (`3a56d64`) | this one (`e9a40b3`) |
|---|---|---|
| `ingest.p95` (steady) | 26.4, 22.5 ms | 28.7, 24.4 ms |
| `ingest.sustained` | 600, 800/s | 600, 800/s |
| `flood.otherToken` | 526, 559 ms | 587, 509 ms |
| `flood.critical` | 401, 144 ms | 446, 178 ms |
| `flood.reads` (p95 of 240) | 880, 760 ms | 801, 794 ms |
| `scanner.reads` (p95 of 240) | 185, 189 ms | 190, 187 ms |
| unknown id, API CPU an answer | 0.538, 0.494 ms | 0.556, 0.497 ms |

The two builds are within each other's spread on every row. The steady
latency was higher on this day for both (the first pull request's own
code measured 22.5–26.4 ms against its recorded 20.2–23.3), and the
flood's reads are a different sample: 240 reads started every 250 ms
whatever the one before was doing, where the first pull request read one
at a time with 500 ms between (about 30 a run), which let each read
start after the one before had cleared its queue.

### Ingest and the flood, final runs

| ramp step | committed (runs 1, 2, 3) | API CPU | latency p95 (runs 1, 2, 3) |
|---|---|---|---|
| 100/s | 100, 100, 100 | 70–72 % | 37, 28, 34 ms |
| 200/s | 200, 200, 199 | 74–76 % | 69, 43, 76 ms |
| 300/s | 299, 299, 299 | 78–83 % | 115, 75, 115 ms |
| 400/s | 397, 397, 397 | 84–88 % | 177, 144, 146 ms |
| 500/s | 494, 496, 497 | 89–92 % | 264, 245, 234 ms |
| 600/s | 590, 592, 592 | 92–93 % | 409, 317, 343 ms |
| 800/s | 740 (not sustained), 776, 714 (not sustained) | 94–96 % | 1,411, 775, 2,257 ms |
| 1,000/s | –, 799 (not sustained), – | 95 % | –, 4,420, – ms |

The flood, now 60 s: 44,147, 44,042 and 48,877 of its 120,000 events
recorded, the rest refused by the gateway at the per-token cap and
counted (`flood.accounted` 0 in each run); its reads' p50 was 593, 581
and 504 ms. The gateway's resident memory at the end of the ingest suite
was 173–177 MiB, the API's 313–321 MiB.

### The scanner

The design's §1 names "a scanner hitting thousands of DNS tokens";
the first pull request left it unmeasured (Known limits, below). The
`scanner` suite (`scripts/bench/README.md`) hits 5,000 distinct token ids
at 1,000 a second for 60 s from 32 sources, each id 12 times: 1,000 real
tokens (700 pixel tokens over HTTP, 300 DNS tokens by DNS) and 4,000 ids
of the token id shape that the estate does not hold (1,200 by DNS, 2,800
over HTTP), beside the flood's trickle (1/s on 20 other tokens), one
`critical` and a console read every 250 ms. The gateway cannot tell an
unknown id from a real one: it forwards each, and the API answers it
`unknown_token` (a 404 on the single route). Before the scan, the 4,000
unknown ids alone for 15 s say what that costs.

| | run 1 | run 2 | run 3 |
|---|---|---|---|
| unknown ids alone, 1,000/s: API CPU | 48.8 % | 50.7 % | 46.5 % |
| API CPU an unknown answered | 0.493 ms | 0.511 ms | 0.469 ms |
| gateway CPU | 38.3 % | 38.5 % | 36.8 % |
| scan: API CPU, gateway CPU | 78.1 %, 17.4 % | 78.5 %, 18.1 % | 80.7 %, 18.1 % |
| real tokens' events recorded (once) | 12,000 of 12,000 | 12,000 of 12,000 | 12,000 of 12,000 |
| their latency p50 / p95 / max | 25 / 80 / 269 ms | 27 / 77 / 276 ms | 26 / 97 / 365 ms |
| unknown ids' events answered `unknown_token` | 48,000 of 48,000 | 48,000 of 48,000 | 48,000 of 48,000 |
| the gateway dropped | 0 | 0 | 0 |
| other tokens p95 / max | 58 / 62 ms | 63 / 103 ms | 78 / 135 ms |
| `critical` | 48 ms | 44 ms | 57 ms |
| reads p50 / p95 / max | 54 / 185 / 244 ms | 59 / 171 / 333 ms | 57 / 222 / 404 ms |
| gateway RSS: at its start, highest | 111.3, 261.7 MiB | 112.2, 263.7 MiB | 111.9, 264.3 MiB |
| API RSS: at the suite's start, highest | 279.8, 399.7 MiB | 279.5, 395.1 MiB | 279.5, 401.1 MiB |

What it shows:

- **An unknown id costs the API about half a millisecond** of its one
  thread (0.47–0.51 ms): the event's validation in the batch, a token
  lookup and an answer, with nothing written. About 2,000 unknown ids a
  second would take the whole thread by themselves; at 800 a second,
  beside 200 real events, the API ran at 78–81 % and kept up: nothing
  waited in the gateway (it dropped none) and the last unknown event was
  answered within 65 ms of the real events' drain (the harness waits for
  the scan's, the trickle's and the `critical`'s events to be recorded
  before it looks for the unknown ones' answers).
- **Thousands of tokens hit at once cost no detection here.** The first
  pull request reasoned that a token's first event waits one
  round-robin turn across every token waiting, about 8 s with 5,000
  tokens hit twice at 600/s. At 1,000 hits a second, which the API keeps
  up with, the queue stays short: the slowest real event took 365 ms.
  The bound in that note holds only when the offered rate is above what
  the API commits; a scanner past it is the flood's case, spread over
  more tokens.
- **Console reads come close to the budget, and missed it once**
  (222.4 ms, run 3). The reads go through the hot routes in turn, a
  `GET /stats` every 2 s against its 5 s cache, so about one read in 24
  computes the dashboard (175–199 ms alone, Results above) and then
  waits behind the batches in flight; the 95th percentile of 240 reads
  sits on those. That is an inference: the suite keeps each read's route
  but reports the summary only.
- **The gateway's resident memory more than doubles under the scan,
  and it is not a leak.** RSS went from about 112 MiB at its start to
  262–264 MiB and was 238–264 MiB at the suite's end. What the gateway
  keeps per token id or source is released when it empties: a token's
  lane and its count in the forward queue when its last entry finishes,
  a source's count of cloud bodies at zero; the confirmed-token set (10,000)
  and the artifact caches (1,000 each) are capped. A gateway test drives
  three sweeps of 5,000 ids (4,000 answered unknown) through the queue
  against a stub API and finds no lane, ring slot, count, retry or age
  mark left after each, and at most `confirmedMax` confirmed ids
  (`apps/gateway/src/forward-queue.test.ts`, "ForwardQueue memory"). In
  the running gateway, `run.mjs --suite scanner --memory-probe` asks for
  the heap before and after a forced collection (`--expose-gc` and a
  preload of the harness's, `scripts/bench/lib/memory-probe-preload.mjs`;
  nothing in the gateway's source), at its start, after the unknown ids
  alone and after the scan. The flag is off by default and was off for
  the three runs above: the collections change the RSS curve, so its
  RSS rows are not comparable with theirs. One run with it, on the full
  estate:

  | | at the start | after the unknown ids alone | after the scan |
  |---|---|---|---|
  | heap used, before / after a forced collection | 26.3 / 24.3 MiB | 52.8 / 25.8 MiB | 61.4 / 26.3 MiB |
  | heap total, before / after | 43.4 / 29.0 MiB | 102.5 / 32.8 MiB | 97.0 / 34.3 MiB |
  | RSS, before / after | 110.4 / 111.0 MiB | 218.8 / 218.8 MiB | 199.7 / 188.6 MiB |

  What the gateway holds once collected is back to within 2 MiB of its
  start after about 76,000 events on 5,000 ids. Its RSS is not: the pages the
  heap grew into, and what the allocator outside it kept, stay with the
  process, but RSS fell between the two probes while the scan sent four
  times as many events as the phase before it, so it does not grow with
  them. That run's RSS peaked at 221.7 MiB (the probe's collection after
  the first phase made it lower than the three runs above). No budget
  covers the gateway's memory.

## Results (Phase 5, first pull request)

The final code of the first pull request, after the final review's fix
wave (the gateway capped at 4 batches in flight; a failing entry never
holds its token), built once; the full estate, seed 1, located; the
ingest suite (which holds the flood) and the reads suite, three times
back to back (ingest, reads; ingest, reads; ingest, reads), the builds
and the estate on the same NVMe file system. Each budget's verdict is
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
run and `ingest.sustained` at 600/s in its worst. The reference machine
would likely miss `reads.p95` (a computed `/stats`, linear in the table:
Known limits) and may hold `ingest.sustained` with one ramp step of
margin or none.

**`flood.reads` is missed, and carried to the second pull request's
decision record.** The budget is the hot reads' 200 ms, kept during the
flood (the design's §4; a restatement to 750 ms was reverted). The flood
offers 2,000 events/s, 2.5 times what the API commits here (600–800/s),
and the API reads and ingests on one thread: a console read waits
behind the ingest batches in flight, by construction. Measured p95 647–714
ms (p50 415–514 ms) with 4 batches in flight; with 2 it was 466–615 ms
(Task 5b's fix round and the runs before this wave), at the cost of one
ramp step of ingest. No cap brought it under 200 ms, nor did committing
a batch in chunks (Task 5b). What would: reads off the ingest thread (a
second API process or a reader connection on a worker thread), which the
second pull request's decision record weighs (`ARCHITECTURE.md` decisions
71 and 72).

### Ingest in the final runs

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

### Known limits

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
  own time (about 86 s measured), busy or idle. The dashboard's countries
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
  warm-up). The remedy, counters kept by SQLite triggers as the map's
  points already are (`incident_geo_points`), is carried to the second
  pull request's decision record (`ARCHITECTURE.md` decisions 70 and 72).
- **A scanner across many tokens is not measured.** The flood scenario
  hits one token; the design's §1 also names a scanner hitting thousands
  of DNS tokens. The gateway's round-robin gives a token's first event a
  wait of one round across the tokens waiting, so with thousands of lanes
  that round is thousands of entries: at 600 events/s, 5,000 tokens hit
  twice each put a new token's first event about 8 s back, and past
  10,000 queued events the gateway refuses (and counts) the rest. The
  binding bound (§4) is worded for one token, so this is no breach, but
  it is unmeasured: a flood spread over a few thousand tokens is to be
  added to the ingest suite (report-only at first) in the second pull
  request, and its figure written into the decision record. (Measured
  since, as a suite of its own with the flood's budgets: [Results (Phase
  5, final)](#results-phase-5-final), The scanner.)
- **A search (`q`) reads at most 50,000 incidents a request**
  (`SEARCH_SCAN_ROWS`), newest first, and a page names the cursor where
  its read stopped, matches or not. Measured on the full estate (seed 1,
  located), a search matching nothing, so reading its whole budget:
  108–121 ms a page warm (20 requests), 488 ms for the first after a
  start; a common match fills its page in 26–35 ms. The bare array (no
  `paged`, no `cursor`, as MCP's `list_incidents` and scripts call it)
  keeps its answer: it reads on 50,000 at a time, the event loop free
  between steps, until it has its `limit` or reaches the oldest incident,
  or its client has gone (checked between two steps: it then reads at
  most the step under way and answers no one);
  a search matching nothing thus still costs 2.2 s in all (13.4 s for
  the first after a start, cold pages: the reads suite's
  `GET /incidents?q=…`), but holds the API's one thread for one step at
  a time, not for the whole search. `GET /incident-groups?q=` is bounded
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
  (`scripts/bench/README.md`). In ten runs since, nine recorded 20,000 of
  20,000, each with a `recorded` answer, and one recorded 19,999: the
  missing event's HTTP request failed in the load generator with
  `read ECONNRESET` and the API gave it no `recorded` or `duplicate`
  answer. No event the API answered `recorded` lacked its row, none was
  recorded twice, and the gateway dropped none. The likely cause is a
  client reusing a kept-alive connection as the server closes it (the
  gateway's HTTP server closes an idle one after Node's default 5 s; the
  generator holds one per source, 512 sources at 250/s): the request
  refused at the connection, never answered. That run did not yet record
  whether the gateway had forwarded it; the suite now lists each such
  event with that and the API's answers.

## Baseline

Commit of the harness (Phase 5, PR 1), the full estate, seed 1,
`--report-only`, every suite once. Four budgets missed; they are what the
next pull requests of Phase 5 are for.

| budget | measured | limit | verdict |
|---|---|---|---|
| ingest: sustained rate, all recorded (`ingest.sustained`) | 400/s | ≥ 500/s | **missed** |
| ingest: no accepted event lost (`ingest.allRecorded`) | 0 of 22,500 missing | 0 | held |
| ingest: no event recorded twice (`ingest.recordedOnce`)\* | 0 of 34,461 | 0 | held |
| ingest: p95 send → committed at 100/s (`ingest.p95`) | 8.8 ms | ≤ 50 ms | held |
| flood: another token's event recorded (`flood.otherToken`) | 3,589 ms (max) | ≤ 2,000 ms | **missed** |
| flood: the `critical` recorded (`flood.critical`) | 1,294 ms | ≤ 2,000 ms | held |
| flood: unrecorded = refused by the gateway (`flood.accounted`)\* | 53,471 − 53,471 = 0 | = 0 | held |
| flood: console reads p95 (`flood.reads`) | 924 ms | ≤ 200 ms | **missed** |
| flood: console reads not 200 (`flood.readFailures`)\* | 0 of 42 | 0 | held |
| reads: worst hot route p95 (`reads.p95`) | 893 ms (`GET /stats`) | ≤ 200 ms | **missed** |
| reads: hot answers not 200 (`reads.failures`)\* | 0 of 240 | 0 | held |
| workers: API CPU idle (`workers.idle`) | 0.3 % of a core | ≤ 2 % | held |
| heartbeat: API CPU, 1,000 agents a minute (`heartbeat.cpu`) | 5.4 % of a core | ≤ 10 % | held |
| heartbeat: beats not 200 (`heartbeat.failures`)\* | 0 of 2,000 | 0 | held |
| growth: bytes per incident after retention (`growth.perIncident`) | 1,047 B | ≤ 4,096 B | held |
| agent memory, online backup | not measured here | | PR 2 |

\* Checks added to the harness after this run (a review's findings), their
values computed from the run's raw results. For `flood.accounted` this
run read the gateway's `dropped` counter by eye from a report that could be
up to 30 s old; the harness now waits for a report sent after the flood,
with the gateway's queue empty. Since then, a missing measurement (a failed
suite, a `critical` never recorded, the gateway's counters not read) is a
miss, and an event never recorded counts as an infinite latency in the
`ingest.p95` and `flood.otherToken` figures. In this run none was missing.

### Ingest

| | offered | committed | API CPU (one core) | latency p50 / p95 / max |
|---|---|---|---|---|
| steady, 60 s | 100/s | 100/s | 58 % | 5.2 / 8.8 / 46.8 ms |
| ramp | 100/s | 100/s | 52 % | 5.0 / 8.1 / 23 ms |
| ramp | 200/s | 200/s | 94 % | 6.0 / 13.8 / 70 ms |
| ramp | 300/s | 300/s | 101 % | 9.9 / 23 / 58 ms |
| ramp | 400/s | 385/s | 101 % | 87 / 517 / 595 ms |
| ramp | 500/s | 317/s | 101 % | 3,039 / 6,888 / 7,344 ms (not sustained) |

- **The API is CPU-bound on one core from about 300 events/s.** One
  incident costs about 6 ms of the API's CPU at 100/s (58 % of a core,
  its HTTP request included),
  with 18 SQL statements for the first hit of a source and 16 for a
  throttled one (below) and three enabled channels; at 500/s the committed
  rate fell to 317/s while the backlog grew in the gateway's queue. Batching
  the gateway's forwards (Task 2) and the per-event work are where the
  missing headroom is.
- **Nothing accepted was lost.** Every one of the 22,500 events the gateway
  answered during the ramp was recorded once (counted by tag and by
  `eventId`, no duplicates), including the 500/s step's backlog, which the
  gateway's queue retried until it drained.
- **Flood.** 2,000/s on one token from one source for 30 s: 6,529 recorded
  and 53,471 refused by the gateway's own per-token queue cap (its
  `dropped` counter matched the shortfall exactly). Those were never
  forwarded, so they were never "recorded" to the gateway: by design, not
  loss. While the API worked through the flood's forwards at its full rate:
  the 600 events on 20 other tokens were all recorded but waited up to
  3.6 s (p95 2.9 s) behind the flood in the shared queue; the `critical`
  (a CloudTrail call with an armed key) took 1.3 s; a console read every
  500 ms had a p95 of 924 ms and a max of 2.9 s. The flood's token and the
  others share the gateway's eight forwarding slots and the API's one core:
  neither is kept apart.
- At the end of the ingest suite the API held 263 MiB RSS, the gateway
  247 MiB; the webhook sink had received 37,483 deliveries for the three
  enabled channels.

### Reads

30 requests a route after a first, one every 250 ms (the API allows a key
300 requests a minute per address; the harness keeps under it rather than
lifting it), on the API alone with no other load.

| route | first | p50 | p95 | answer |
|---|---|---|---|---|
| `GET /tokens?limit=100` | 32 ms | 3.9 ms | 5.8 ms | 27 KB |
| `GET /incidents` (200) | 20 ms | 8.8 ms | 12.3 ms | 194 KB |
| `GET /incident-groups` | 35 ms | 7.6 ms | 9.6 ms | 59 KB |
| `GET /agents?view=summary` | 9 ms | 8.0 ms | 10.6 ms | 380 KB |
| **`GET /stats`** | **2,935 ms** | **771 ms** | **893 ms** | 3 KB |
| `GET /coverage` | 30 ms | 26 ms | 34 ms | 125 KB |
| `GET /known-networks` | 3 ms | 3.3 ms | 4.7 ms | 168 KB |
| `GET /suppressions` | 3 ms | 2.2 ms | 3.2 ms | 1 KB |
| `GET /status` | 15 ms | 17 ms | 19 ms | 0.6 KB |
| `GET /tokens` (legacy, unpaged) | 68 ms | 54 ms | 58 ms | 1.4 MB |
| `GET /agents` (full) | 19 ms | 18 ms | 21 ms | 1.8 MB |
| `GET /incidents?severity=high` | 12 ms | 8.2 ms | 9.9 ms | 192 KB |
| `GET /incidents?q=…` (no match) | 1,789 ms | 1,790 ms | 1,837 ms | 2 B |

- `GET /stats` is the one hot route over budget: of its 16 statements,
  about ten aggregate over every incident (totals, unacknowledged, by
  severity twice, by token type and by token for the leaderboard, top
  source addresses, countries and map points), which grow with the table:
  81 ms on the small estate, 771 ms on the full one.
  `?q=` (a free-text search, not in the hot list) scans every incident too.
  The other routes stay near their small-estate times.
- The first request of a route pays for cold pages and statement
  preparation; `/stats`' first took 2.9 s.

### Workers, heartbeats, growth

- **Idle**, 15 s after the API started (after the start's hourly jobs): the
  API used 0.3 % of a core and the gateway none over 60 s; 206 MiB RSS.
  At 100 events/s the API used 55 % and the gateway 9 %.
- **Heartbeats**: the estate's 1,000 agents, each every 60 s with five
  sensors' states, for two minutes: 2,000 beats, all `200`, p95 4.2 ms,
  5.4 % of the API's core. The heartbeat route allows 300 a minute per
  source address: the harness sends from 20 addresses of 50 agents each,
  and more than 300 agents behind one NAT address would be refused.
  Measured again before and after the agent's and the heartbeat's costs
  were cut: [Agent and heartbeat costs](#agent-and-heartbeat-costs-phase-5-second-pull-request-task-3).
- **Growth**: 20,000 events through the gateway, all recorded. The
  incident's rows that stay (the incident, its share of the groups) took
  1,047 bytes each, indexes included (1,048 in a fresh seed of the
  current schema, measured with `dbstat`: [Sizing and
  backup](#sizing-and-backup-phase-5-part-2-task-4); the 922 first given
  here was taken on an earlier schema); the alert and delivery rows of the
  three channels took 2,232 more per incident until the outbox's 7-day
  retention deletes them, and the throttle's rows 111. 1,000,000 incidents
  are a 950 MB file.

### Statement counts (CI)

`apps/api/src/perf-guards.test.ts` counts the SQL statements run on the
API's one connection (every `run`, `get`, `all` and `iterate`, transaction
statements included) for one request, on an estate of 1/500 of the full
one and on one of 1/50. None of them grows with the estate:

| | 1/500 | 1/50 |
|---|---|---|
| `GET /tokens?limit=100`, `GET /tokens` (legacy) | 6, 6 | 6, 6 |
| `GET /incidents`, `GET /incident-groups` | 4, 5 | 4, 5 |
| `GET /agents?view=summary`, `GET /agents` | 3, 3 | 3, 3 |
| `GET /stats`, `GET /coverage`, `GET /status` | 16, 11, 6 | 16, 11, 6 |
| `GET /known-networks`, `GET /suppressions` | 2, 2 | 2, 2 |
| ingest, a source's first event (alerted on 3 channels) | 18 | 18 |
| ingest, a throttled event | 16 | 16 |
| an idle worker tick (2 transactions) | 24 | 24 |
| the first worker tick after a start | 42 | 93 |

The first tick runs the hourly and ten-minute jobs (review-due alerts,
retention), whose work is proportional to what is due; the test drains them
before counting an idle tick. An idle tick reads each enabled channel's
pending deliveries (two statements a channel) and opens two transactions
with nothing to write: the test marks "an idle tick opens no transaction"
`it.fails` (Phase 5, Task 4), and "a batch of ten gateway events commits
once" `it.fails` (no batch route yet: Task 2). A count is not a time: it
cannot see a statement that scans a whole table, which is why `/stats`
holds 16 statements on both estates and still misses its budget on the full
one. The wall-clock run above is what sees that.

### What the numbers do not cover

(As of the baseline. The current list is under "Known limits" in the
results above: the estate is now located, and the final figures are the
worst of three runs.)

- Synthetic events: the gateway's events are pixel fetches and DNS queries
  (no SMTP, cloned site or redirect lookups that call the API), the
  agents' are the estate's only. The estate has no breadcrumbs, agent
  groups, deployments, audit log or token files, and runs in plaintext mode
  (no master key: no sealing cost on captured values).
- No geography: every seeded incident has `geo` empty (as without
  `F0_GEOIP_DB`), so `/stats`' country and map-point aggregates scan the
  table but group nothing; with GeoIP they would cost more.
- The throttle table is seeded empty: the first events of a run open their
  windows, where an installation's table holds the last windows' rows.
  The seeded `critical` rows are written in the shape the API stores, not
  through the cloud verdict.
- The statement counts cover one ingest shape, a gateway `web_bug` HTTP
  event: not an agent's event (the vault split, breadcrumb attribution) or
  a cloud event. Channels (10) and suppressions (3) do not scale with the
  estate, so a statement per channel or suppression would not show as
  growth.
- One machine, the generator beside the servers: a generator on the same
  cores takes some of them, and loopback has no network latency.
- Each figure is one run; the run-to-run spread was not measured. A
  `--quick` run on the small estate (5 s steps) committed about 590/s at
  its ceiling: the ceiling falls as the estate grows.

## Gateway batching (Phase 5, Task 3)

The gateway's forward queue now serves its waiting events round-robin
across tokens (one FIFO per token) and, when more than one waits, posts up
to 100 of them (at most 1 MiB) to `POST /api/v1/incidents/batch`: one
transaction and one commit for the batch on the API (Task 2). A lone event
still goes to `POST /api/v1/incidents`. (Task 5b's fix round capped the
batches in flight at 2, the final fix wave at 4; at the cap an event goes
alone only when it is the only one ready to send.) How the queue takes the batch's
answers, and when it falls back to single posts: `ARCHITECTURE.md` (after the
batch route).

The ingest suite on the full estate (seed 1), `--report-only`, twice before
(the commit before this change, so with Task 2's batch route in the API but
a gateway that does not use it) and twice after, back to back on the
reference machine. The first baseline above (Task 1) measured 400/s and an
8.8 ms p95 on the same machine; on this day the same pre-batching build
measured 200/s and 24–27 ms twice, so the machine (its disk, as commits
are synchronous) was slower than then. The before/after pairs below are
from the same session.

| budget | before (2 runs) | after (2 runs) | limit | verdict after |
|---|---|---|---|---|
| `ingest.sustained` | 200/s, 200/s | **800/s, 800/s** | ≥ 500/s | held (was missed) |
| `ingest.allRecorded` | 0 missing of 9,000 + 6,000 (each) | 0 missing of 58,500 + 6,000 (each) | 0 | held |
| `ingest.recordedOnce` | 0 of 21,647; 0 of 20,838 | 0 of 86,171; 0 of 85,822 | 0 | held |
| `ingest.p95` (steady, 100/s) | 24.3, 26.8 ms | 26.3, 26.2 ms | ≤ 50 ms | held |
| `flood.otherToken` (max) | 4,155, 4,064 ms | 3,650, 3,639 ms | ≤ 2,000 ms | **missed** |
| `flood.critical` | 1,628, 1,793 ms | **409, 259 ms** | ≤ 2,000 ms | held |
| `flood.accounted` | 0, 0 | 0, 0 | = 0 | held |
| `flood.reads` (p95) | 974, 984 ms | 1,500, 1,476 ms | ≤ 200 ms | **missed** |
| `flood.readFailures` | 0, 0 | 0, 0 | 0 | held |

### Ingest after batching

| ramp step | committed | API CPU | latency p50 / p95 / max |
|---|---|---|---|
| 100/s | 100/s | 67 % | 15 / 31 / 129 ms |
| 200/s | 200/s | 72 % | 24 / 61 / 213 ms |
| 300/s | 299/s | 76 % | 43 / 88 / 147 ms |
| 400/s | 398/s | 81 % | 68 / 138 / 266 ms |
| 500/s | 497/s | 87 % | 92 / 192 / 306 ms |
| 600/s | 595/s | 92 % | 129 / 258 / 365 ms |
| 800/s | 784/s | 94 % | 272 / 589 / 687 ms |
| 1,000/s | 876/s | 95 % | 1,266 / 2,406 / 4,630 ms (not sustained) |

(The first after-run; the second was within a few percent at every step:
776/s committed at 800/s, 868/s at 1,000/s.) Before batching, the 300/s step
already fell behind: 250/s and 231/s committed, p95 2.8 s and 4.2 s, with the
API at 75–79 % of a core: one synchronous commit per event bounded it, not
its CPU.

- **The sustained rate quadrupled**, 200/s to 800/s, and the ceiling is now
  the API's core (95 % at 1,000/s). At 100/s little changes: the events
  mostly arrive one at a time and go one by one (steady p95 26 ms before
  and after). Latency at high rates is the batch's own wait: at
  800/s the p95 is 0.6 s, against seconds of backlog before.
- **Nothing accepted was lost or recorded twice**: every event the gateway
  answered in the steady phase and the ramp (64,500 a run) was recorded once,
  and the flood's shortfall equals the gateway's `dropped` counter exactly
  in all four runs.
- **The flood.** The API now takes 20,721 and 21,070 of the flood's 60,000
  events (5,237 and 6,046 before); the gateway's per-token cap (200 queued)
  refused the rest, as before, and counted them. The `critical` was recorded
  in 259 and 409 ms (1.6 and 1.8 s before).
- **`flood.otherToken` still misses.** The other tokens' events had a p50 of
  259 and 364 ms (819 and 971 ms before), but a p95 of 2.6 s and a max of
  3.64 s in both runs, which is the slowest console read of the flood
  (3,684 and 3,688 ms): a read runs on the API's one thread and holds every
  ingest behind it until it ends. The flood's own recorded events show
  less of this (p95 426 and 453 ms) only because while the API is held, the
  flood's events are refused at the gateway's per-token cap and so are not
  in its latencies, where every other token's event waits the stall out. A
  second share is the API's own queue: the gateway keeps 8 posts in flight,
  so an event in the next batch waits behind up to 7 batches of 100 (about
  0.1 s each at this rate). The reads are Tasks 4 and 5.
- **`flood.reads` got slower** (p95 1.5 s, from 1.0 s): the API now ingests
  about four times as many events during the flood, and a read waits for
  the batch in progress (about 0.1 s each) as well as for its own scans
  (`/stats`). Tasks 4 and 5.
- Memory at the end of the suite: API 306–309 MiB RSS (300 before), gateway
  173–175 MiB (197–232 before).
- After the review's fixes (an event the API fails by itself waits on its
  own backoff; entries sent singly take their tokens' turns), one more run:
  800/s sustained, steady p95 25.5 ms, `critical` 251 ms, other tokens max
  3,459 ms, reads p95 1,372 ms, nothing lost or recorded twice: the same
  figures within the run-to-run spread above.

## Background jobs on their own cadence (Phase 5, Task 4)

Every worker tick (every 200 ms while it delivers, every 2 s idle, and after
each ingest's nudge) used to run every background job: the vault backfill,
retention, a transaction to sweep throttle windows, the gateway, agent and
channel health checks (the agent check reading every pending agent, and
after five minutes every agent, with no index), the review-due check and a
transaction for the group repair. The jobs now run from a small scheduler
(`apps/api/src/scheduler.ts`) driven by the same ticks, each when it is due:

| job | before | after |
|---|---|---|
| agent check (silent, recovered, pending approval) | every tick | every 15 s; pending agents by `agents_pending_idx`, quiet ones by `agents_last_seen_idx` |
| gateway check, channel health check | every tick | every 15 s |
| incident group repair | every tick, in a transaction | every 5 s, and at the next tick after a join fails at ingest; no transaction with nothing to place |
| throttle window sweep | every tick, in a transaction | when the earliest window closes (kept in memory; read from two indexes at a start and after a sweep) |
| vault backfill | every tick (one read once done) | every tick until done, then never in that process |
| retention, review-due | hourly, every 10 minutes (each read its last run every tick) | the same, read only when due |
| the outbox's own retention | daily (read its last run every tick) | the same, its last run kept in memory |

Thresholds are unchanged (an agent is silent after 5 minutes, the gateway
after 120 s); an alert goes out at most one cadence later than on the first
tick after its threshold (`apps/api/src/background-jobs.test.ts`, one
fake-clock test per job). A digest goes out on the first tick after its
window closes, as before.

**Statements** (`apps/api/src/perf-guards.test.ts`, 1/500 and 1/50 estates):

| | before | after |
|---|---|---|
| an idle worker tick | 24 (2 transactions), 24 | **8 (no transaction)**, 8 |
| the first worker tick after a start | 42, 93 | 37, 88 |
| ingest, a source's first event; a throttled one | 18; 16 | 17; 15 |

"An idle tick opens no transaction" is now an `it`. The first tick still
grows with the estate: it runs the hourly and ten-minute jobs (retention,
review-due), whose work is what is due. An idle tick is now the outbox's
own work alone: the expired deliveries, the enabled channels, and two
statements per enabled channel. Ingest reads no throttle window for
closing while none can be due.

**Workers suite** (full estate, seed 1, `--report-only`, before = the commit
before this change built in a worktree on tmpfs, after = this change built
in the repository, back to back; see the last paragraph on where builds sit):

| | before | after |
|---|---|---|
| `workers.idle`, API CPU over 60 s idle | 0.3 % | 0.3 % |
| API CPU at 100 events/s | 66.4 % | 67.1 % |
| events recorded at 100 events/s | 6,000 of 6,000 | 6,000 of 6,000 |

The suite cannot see the change: its idle minute is 15–75 s after the start,
when the old agent check did not yet read the quiet agents, and a tick's
jobs cost a fraction of a millisecond against the process's own idle
work, below the suite's 0.1 % resolution; at 100 events/s ingest is the
cost. Measured in process instead (the API's `worker.tick()` on a copy of
the full estate, six minutes after its start so the agent check reads the
quiet agents, every agent heard 30 s before, delivery off, three runs):
a minute of idle ticks (30) took 21–35 ms of CPU before and 6–8 ms after
(the first after-run, 76 ms, included start-up work); a minute of busy
ticks (300) took 175–247 ms before and 53–89 ms after.

**Ingest suite**, run again since the worker shares the API's thread (the
same day, back to back, before and after from the same location):

| | before (2 runs) | after | limit |
|---|---|---|---|
| `ingest.sustained` | 800/s, 800/s | 800/s | ≥ 500/s |
| `ingest.p95` (steady) | 33.6, 26.1 ms | 25.2 ms | ≤ 50 ms |
| `flood.otherToken` (max) | 3,123, 3,595 ms | 3,769 ms | ≤ 2,000 ms (**missed**) |
| `flood.critical` | 162, 239 ms | 194 ms | ≤ 2,000 ms |
| `flood.reads` (p95) | 1,557, 1,532 ms | 1,542 ms | ≤ 200 ms (**missed**) |

Nothing was lost or recorded twice in any run. The two flood misses are
unchanged within the run-to-run spread: they are the console reads holding
the API's one thread (Task 5), not the worker. An in-process A/B of the
ingest path (600 batches of 100 events through the batch route, a worker
tick after each, as the nudge causes) took 51–52 s of CPU after against
55.5–55.8 s before, p50 90–91 ms a batch against 99–100 ms.

Where the build lives changed the harness's figures more than this change
did: two runs of the after-build from the repository's own directory (on
the SSD) sustained 600/s, with other tokens' max 4,682
and 3,724 ms and reads p95 2,768 and 1,969 ms, while the same code built in
a worktree on tmpfs, like the before-build, gave the after column above.
Compare runs whose builds sit on the same file system.

## Hot reads (Phase 5, Task 5)

What changed:

- **`GET /stats`** computes each figure over the incidents from an index,
  never the table: the counts by severity from `incidents_severity_idx
  (severity, seen_at)`, the unacknowledged ones and their severities from
  `incidents_ack_seen_idx (acknowledged, seen_at, severity)`, incidents by
  token type and the leaderboard from one grouped pass over
  `incidents_token_idx` (the token joined per group, not per incident), the
  countries from a stored `incidents.country` column and the map points
  from `incidents_country_idx`, a partial index of the located incidents
  (empty without `F0_GEOIP_DB`). Its answer is then kept for 5 s for every
  viewer (`apps/api/src/stats-cache.ts`) and cleared once a `critical`
  incident has committed, through either ingest route (after the commit,
  never in the transaction or a savepoint). An acknowledge, a suppression,
  a retention sweep or a non-critical incident does not clear it: they show
  within the 5 s, the design's contract.
- **`GET /incidents`** pages by a cursor: `paged=true` (or a `cursor`)
  answers `{ incidents, nextCursor? }`, keyset on `(seen_at DESC, id DESC)`,
  `nextCursor` absent on the last page, the filters unchanged and
  combinable with it, `q` a full search as before (Ruling E). Without
  either, the bare array older clients (MCP's `list_incidents`, scripts)
  read, unchanged. The console's single view reads 100 at a time with
  **load more** (it used to stop at 500). Filtered on a severity, on the
  unacknowledged or on the suppressed, the list reads its newest rows by
  index (`incidents_suppressed_idx` is keyed on `seen_at`, partial on
  `suppressed_by IS NOT NULL`: keyed on `suppressed_by`, SQLite walked every
  incident by `incidents_seen_idx` when the LIMIT is a bound parameter).
- **The legacy `GET /tokens`** counts hits for the tokens it lists, not for
  every token.
- **`incidents.country`**: stored at ingest from the geo lookup; the
  incidents stored before it are filled by a background pass, 500 a
  worker tick at most every 250 ms, never at start-up; until it is done the dashboard counts
  only the countries already filled. A database with no located incident
  is done at once.
- CI (`apps/api/src/perf-guards.test.ts`) now also checks each hot read's
  query plans on both estates: no statement reads a table that grows with
  the incidents without an index (`EXPLAIN QUERY PLAN`), and a `GET /stats`
  within 5 s of the last reads nothing. The statement counts are taken on
  a computed `/stats`, not a cached one.

**`GET /stats`, statement by statement** (full estate, seed 1, a copy
migrated by the API; each statement as the route runs it, through
better-sqlite3 with the API's 64 MiB cache; warm median of 5, ms):

| statement | before | plan before | after | plan after |
|---|---|---|---|---|
| incidents by severity | 217.5 | `SCAN incidents` | 30.7 | covering `incidents_severity_idx` |
| unacknowledged by severity | 119.9 | `SCAN incidents` | 5.3 | covering range of `incidents_ack_seen_idx` |
| unacknowledged count | 26.2 | covering scan of `incidents_group_idx` | 0.7 | covering range of `incidents_ack_seen_idx` |
| by token type + leaderboard | 38.3 + 114.8 | per type, then the token joined per incident | 43.0 | one grouped pass of `incidents_token_idx`, the token per group |
| by country | 117.4 | `SCAN incidents` (`json_extract` per row) | 0.0 | `incidents_country_idx` (no located incident) |
| map points | 125.3 | `SCAN incidents` | 0.0 | `incidents_country_idx` (no located incident) |
| top sources | 37.2 | covering `incidents_source_ip_idx` | 38.0 | the same |
| timeline (30 days) | 12.7 | covering range of `incidents_seen_idx` | 12.9 | the same |
| the rest (tokens, agents, totals, 24 h, 7 d, deployments) | 1.9 | | 1.3 | |
| **sum** | **811** | | **132** | |

Statements per computed `/stats`: 16 before, 15 after, on both CI estates.

**Reads suite** (full estate, seed 1, `--report-only`; before = the commit
before this change built in a worktree inside the repository, after = this
change built in the repository, back to back; first / p50 / p95 ms):

| route | before | after |
|---|---|---|
| `GET /stats` (every 250 ms: cached after the first) | 3,014 / 863 / **956** | 147 / 5.4 / **7.7** |
| `GET /stats` (computed: 12 samples 5.1 s apart) | (not sampled) | 5.3 / 138 / **143** |
| `GET /incidents` (a page of 200) | 19.8 / 10.8 / 22.6 | 15.6 / 12.0 / 26.2 |
| `GET /incidents?severity=high` | 12.5 / 10.8 / 13.6 | 14.4 / 11.1 / 13.8 |
| `GET /tokens` (legacy, unpaged) | 67.5 / 59.0 / 68.0 | 60.7 / 50.2 / 54.8 |
| other hot routes (tokens page, groups, agents summary, coverage, sources, status) | p95 7–36 | p95 7–36 |
| `GET /incidents?q=…` (a full search, informative) | p95 1,866 | p95 1,845 |
| **`reads.p95`** (worst hot route) | **955.6, missed** | **143.2, held** |

The "computed" row is new in the suite (`scripts/bench/run.mjs`): at 250 ms
most `/stats` samples are the cache's, so the route is also sampled more
than 5 s apart, each sample computed, under the same budget. Its "first"
is a cached answer (the row before it computed the figures a moment
earlier). The API took 2.2 s to answer after its start on the estate
(0.6 s before): the first start of a new build builds the four indexes,
once.

**Write cost of the indexes.** In process, on a copy of the full estate,
300 batches of 100 gateway events through `POST /api/v1/incidents/batch`
with a worker tick after each, with the four new indexes dropped and kept,
two runs each: 20.2–20.4 s of CPU without, 20.8 s with (+2–3 %, about
7 µs an event), p50 70.6–71.7 ms a batch without, 72.3–73.5 ms with.

**With GeoIP: the located incidents.** The seeded estate has no located
incident, so `by country` and `map points` read an empty index above.
Measured on a copy where every one of the million incidents has a geo
(40 countries, 625 points):

- `by country` reads `incidents_country_idx`: 43.9 ms.
- `map points` still reads every located row's JSON (`json_extract` of
  `lat`, `lon` and `country`): **2,104 ms**, so a computed `/stats` on such
  a database is about 2.3 s, once per 5 s at most. The budget holds on the
  harness's estate, not on this one. Stored `lat`/`lon` columns with a
  covering partial index `(country, lat, lon) WHERE geo IS NOT NULL`
  measured 60.9 ms for the points and 33.8 ms for the countries (about
  225 ms computed in all, still over 200 ms with every incident located);
  left for a ruling (columns and their backfill, or an aggregate kept at
  ingest).
- The country backfill on that database (the upgrade's one-time pass):
  500 incidents a pass, 2,001 passes. At the worker's busy cadence (a pass,
  then 200 ms) a pass took p50 41.8 ms, p95 69 ms, max 194 ms, 86 s of
  work in all. Run back to back with no pause, the same passes stalled
  for 7.6–11.2 s fourteen times (writeback of the pages the passes
  scattered over the file; the busy cadence gave them time): a pass runs
  250 ms after the last one ended, on the backfill's own timer (first on
  the worker's ticks, at most every 250 ms). 2,000 a pass took p50 118 ms,
  p95 596 ms back to back; hence 500.

**Ingest suite** (full estate, seed 1, `--report-only`; before and after
built inside the repository as for the reads suite, back to back; after
run twice, the second on the final build):

| | before | after (2 runs) | limit |
|---|---|---|---|
| `ingest.sustained` | 800/s | 800/s, 800/s | ≥ 500/s |
| `ingest.p95` (steady) | 22.8 ms | 23.5, 23.3 ms | ≤ 50 ms |
| `flood.otherToken` (max) | 3,637 ms (**missed**) | **513, 448 ms** | ≤ 2,000 ms |
| `flood.critical` | 168 ms | 153, 205 ms | ≤ 2,000 ms |
| `flood.reads` (p95) | 1,624 ms (**missed**) | 711, 678 ms (**missed**) | ≤ 200 ms |
| flood reads p50 / max | 500 / 3,808 ms | 477 / 746, 498 / 679 ms | |

Nothing was lost or recorded twice in any run; the gateway's flood drops
are all counted (`flood.accounted` 0). Another token's events now wait
behind the flood for at most half a second: the multi-second waits were a
computed `/stats` (0.9 s each, read about every 4 s by the suite's reader)
holding the API's one thread. The reads still miss: under the flood every
read, cached `/stats` included, waits about 0.5 s (p50), the time the
thread spends on the ingest batches queued ahead of it (the flood token's
own events wait p50 230 ms), not the reads' own cost (each 5–30 ms
unloaded). Closing it needs the ingest side to leave room for reads
(fewer batches in flight from the gateway, or reads served off the
ingest thread), not a faster read.

**Budgets after Task 5:** `reads.p95` held (143 ms computed, 7.7 ms
cached; 956 ms before); `flood.otherToken` held (513 ms; 3,637 before);
`flood.reads` missed (678–711 ms; 1,624 before); every other budget in the
ingest and reads suites held, as before.

## Reads under a flood, and the map with GeoIP on (Phase 5, Task 5b)

What changed:

- **The estate is located.** The seeder gives each internet source a
  location, as GeoIP would (19 in 20 of them, at one of 480 points in 30
  countries, from the address alone, so the checksum is unchanged); agents'
  private sources have none. About 44 % of the million incidents carry a
  `geo`, so the reads suite now measures the GeoIP-on case.
- **The map reads a rollup.** `incident_geo_points` holds one count a
  point (lat, lon, country), kept by SQLite triggers on `incidents`
  (`apps/api/src/geo-points.ts`): after an insert, after a delete (so a
  token's deletion and retention are counted), and after an update of
  `geo`, which nothing does today. An incident's geo is written with it
  and never changed by an acknowledge, a suppression, a note or the vault,
  and the map counts every located incident whatever its state, so the
  count is exact. A database from before the table is counted once, at
  start-up before the API serves, 50,000 incidents a transaction, its
  progress kept in `pipeline_state`. A computed `/stats` reads one row a
  point.
- **A batch commits in chunks** (removed again in the fix round below:
  a batch is one transaction). `POST /api/v1/incidents/batch` commits
  25 events a transaction and yields to the event loop (`setImmediate`)
  between chunks; a chunk whose transaction fails answers its events
  `internal` (the gateway sends them again) and the chunks before it stay
  recorded. The worker is nudged after each committed chunk.
- The plan guard (`perf-guards.test.ts`) now also fails a walk through a
  whole index of a growing table (`SCAN incidents USING [COVERING] INDEX
  x`), unless `ALLOWED_WALKS` lists that route, that walk and its reason
  (a page stopped by its LIMIT, or one of `/stats`' aggregates).
- The console's 15 s refresh reads the first page alone and merges it;
  a "load more" answered meanwhile is kept.

**Reads suite** (full estate, seed 1, located; before = 1ceb8dc built in a
worktree inside the repository, run on a copy of the estate without the
rollup; after = this change built in the repository; first / p50 / p95 ms):

| route | before | after |
|---|---|---|
| `GET /stats` (computed, 5.1 s apart) | 6.2 / 950 / **965** | 4.2 / 166 / **169** |
| `GET /stats` (every 250 ms) | 9,496 / 5.2 / 938 | 3,070 / 5.4 / 162 |
| `GET /incidents` (a page of 200) | 19.9 / 12.0 / 26.7 | 22.5 / 13.1 / 24.8 |
| other hot routes | p95 7.7–36 | p95 7.4–37 |
| **`reads.p95`** | **965, missed** | **169, held** |

With 44 % of the incidents located, the map's GROUP BY took about 800 ms
of the 950 ms; the rollup answers in well under a millisecond (480 rows).
The first `/stats` after a start reads its indexes from disk (3 s here).

**Write cost of the triggers.** In process, on a copy of the full estate,
every event located (300 batches of 100 through the batch route, a worker
tick after each, triggers dropped and kept, two runs each): 24.3–24.8 s of
CPU without, 25.4–25.7 s with (+3.4–4.4 %, about 35 µs an event), batch
p50 89.2–89.6 ms without, 91.5–92.6 ms with.

The start-up count of a database from before the table: 14.8 s once, for
the million incidents (440,000 located, 480 points), in 21 transactions,
before the API answers; the gateway holds its events meanwhile.

**Ingest suite** (located estate; before as above; after = the final
build, two runs; a third run, right after four 1 GB copies were written
and deleted for the in-process A/B, had a steady p95 of 289 ms at 100/s
and is left out as disturbed):

| | before | after (2 runs) | limit |
|---|---|---|---|
| `ingest.sustained` | 800/s | 600/s, 600/s | ≥ 500/s |
| `ingest.p95` (steady) | 22.6 ms | 23.8, 22.3 ms | ≤ 50 ms |
| `flood.otherToken` (max) | 9,983 ms (**missed**) | 2,893, 3,001 ms (**missed**) | ≤ 2,000 ms |
| `flood.critical` | 3,982 ms (**missed**) | 319, 392 ms | ≤ 2,000 ms |
| `flood.reads` (p95) | 1,479 ms (**missed**) | 665, 618 ms (**missed**) | ≤ 200 ms |
| flood reads p50 | 465 ms | 475, 443 ms | |

Before, on the located estate, every computed `/stats` took a second and
the flood's critical cleared the cache, so the other tokens waited up to
10 s and the critical 4 s. The rollup removes that.

**The chunks do not bring the reads under a flood to 200 ms.** (The
other tokens' ~3 s in every row below is a cold page cache, not the
variant: see the fix round.) Measured
on the same estate, one variable at a time (one run each; ingest
sustained, flood reads p50 / p95, other tokens' max):

| batch commit | sustained | reads p50 / p95 | others max |
|---|---|---|---|
| one transaction a batch (the rollup alone) | 800/s | 541 / 1,188 ms | 3,336 ms |
| chunks of 25, `setImmediate` between (this change) | 600/s | 475 / 665 ms | 2,893 ms |
| chunks of 25, one chunk at a time across batches | 400/s | 98 / 248 ms | 2,622 ms |
| chunks of 50, one chunk at a time across batches | 500/s | 129 / 289 ms | 2,844 ms |
| a batch at a time across batches (no chunks) | 600/s | 131 / 327 ms | 3,190 ms |

The gateway keeps up to 8 batches in flight. Each batch yielding between
its own chunks, a read still waits for a chunk of every batch in flight:
p50 stays near 0.5 s. Letting one chunk run at a time across the batches
(a turn taken in order, the next after the event loop has read pending
I/O) brings the reads' p50 to about 0.1 s, but each chunk then waits its
turn and the commits (each a sync, `synchronous` FULL) are 4× as many:
sustained ingest falls to 400/s at 25 a chunk. No variant tried holds both
`flood.reads` and `ingest.sustained`; the other tokens' max stays near
3 s in all of them, the flood token's backlog in the gateway ahead of
them. The turns are not in this change.

**Budgets after Task 5b** (located estate): `reads.p95` held (169 ms
computed; 965 ms before); `flood.critical` held (319–392 ms; 3,982
before); `ingest.sustained` held at 600/s (800/s before: the chunks' 4×
commits); `flood.reads` missed (618–665 ms); `flood.otherToken` missed
(2.9–3.0 s; 10.0 s before); every other budget held.

### Task 5b, fix round: one transaction a batch, a warm start, 2 batches in flight

**Why the other tokens waited ~3 s** (task-5b-investigation.md): not the
located estate and not the chunks.
- Every suite runs on a fresh copy of the estate, whose pages are not in
  the OS page cache.
- The ingest suite reads `/stats` for the first time during the flood.
  That first computation reads its indexes from disk: 2.4 s unlocated,
  3.0 s located, and 9.3 s with Task 5's map GROUP BY. It holds the API's
  one thread, and every commit waits behind it.
- Warm, the same read takes 170 ms, 200 ms and 1.0 s.
- Task 5's runs escaped it because their API built Task 5's indexes at
  start-up, which read the whole table.

Changes:

- **A batch is one transaction again** (Task 2's semantics). The chunks
  of 25 cost a quarter of sustained ingest (800 → 600/s) for about 70 ms
  of reads p50, and changed neither reads p95 nor the other tokens'
  latency.
- **The API computes `/stats` once before it listens**, and logs it
  (`startServer`, server.ts). The first `GET /stats` after a start now
  takes 168 ms, against 3,070 ms. The cost is start-up time: the API
  answers after 3.7–3.8 s on the full estate, against 0.6–0.7 s.
- **The map points' one-time count logs its start and end.** A new
  database has nothing to count and logs nothing.
- **The gateway keeps at most 2 batches in flight**
  (`DEFAULT_MAX_BATCHES_IN_FLIGHT`). Singles keep 8: they carry one event.

**The in-flight cap**: located full estate, warm-up in place, two runs
each:

| batches in flight | ingest.sustained | flood.reads p50 / p95 (ms) | others max (ms) | critical (ms) |
|---|---|---|---|---|
| 8 (before) | 600, 800 | 471 / 736, 576 / 755 | 515, 559 | 183, 281 |
| 4 | 800, 800 | 461 / 835, 480 / 693 | 477, 458 | 227, 258 |
| **2** | 600, 600 | 337 / 466, 342 / 525 | 402, 455 | 150, 456 |

The 800/s ramp step, committed: 646 and 779/s with 8 in flight, 714 and
506/s with 2. The flood recorded about the same in all six runs (22,800
to 24,900 events in 30 s). Four batches in flight did no better than
eight. With two, a read waits behind about two batches, and no cap
brought `flood.reads` under 200 ms.

**Measurement at the end of the fix round** (full estate, seed 1,
located; the gateway capped at 2; the final three runs are under
[Results](#results-phase-5-first-pull-request)):

| budget | value | limit | |
|---|---|---|---|
| `reads.p95` (computed `/stats`) | 170 ms | ≤ 200 | held |
| `ingest.sustained` | 600/s, 600/s | ≥ 500 | held |
| `ingest.p95` (steady) | 22.1, 22.8 ms | ≤ 50 | held |
| `flood.otherToken` (max) | 392, 477 ms | ≤ 2,000 | held |
| `flood.critical` | 250, 373 ms | ≤ 2,000 | held |
| `flood.accounted`, recorded once, all recorded | 0 | | held |
| `flood.reads` (p95) | 611, 501 ms | ≤ 200 (then) | **missed** |

Flood reads p50: 383 and 327 ms.

Every budget held but `flood.reads`. A 2,000/s flood is 2.5 times what
the API commits, so console reads queue behind ingest by construction;
the cap shortens that queue but does not remove it. That budget was then
restated for the overload (≤ 750 ms); the final fix wave reverted the
restatement: it stays 200 ms, missed, and carried to the second pull
request's decision record (Results). The same wave set the cap at 4
(Results).

Limit, from review M4: the rollup keys exact coordinates, as the GROUP BY
did. With a city-level GeoIP database it holds one row per distinct
point, possibly tens of thousands. The seeder's 480 points cannot show
that cost.

## Agent and heartbeat costs (Phase 5, second pull request, Task 3)

Agent figures are from Go 1.26.5, the toolchain `agent/go.mod` pins and
CI and the release build use (`GOTOOLCHAIN=go1.26.5`).

**The agent's heartbeat answer.** The agent read the console's answer
whole (`io.ReadAll` over the 8 MiB limit) and then decoded it.
`TestHeartbeatAnswerAllocation` (`agent/internal/api/answer_test.go`)
reads and decodes a 6 MiB answer (6,291,455 bytes) with 16 decoy files
of 256 KiB. It asserts on bytes allocated (the `TotalAlloc` delta, the
same run to run); the live high-water beside it is sampled with the
collector at `GOGC=1` and only logged (one sampled run; varies):

| path | read allocates | read and decode allocate | live high-water at `GOGC=1` |
|---|---|---|---|
| `io.ReadAll`, then `json.Unmarshal` (before) | 14,966,600 B | 21,309,776 B | 14.98 MB (2.38× the answer) |
| `json.NewDecoder` over the body | (one step) | 23,118,720 B | 14.73 MB (2.34×) |
| `readAnswer`, length declared (after) | 6,291,504 B | 12,634,680 B | 12.63 MB (2.01×) |
| `readAnswer`, length not declared (after) | 12,590,464 B | 18,933,640 B | 13.57 MB (2.16×) |

The test holds the declared read to the answer's bytes, one more and a
page (4 KiB), the undeclared read to twice the answer's bytes and one
64 KiB piece, and both reads, and both reads with the decode, below
`io.ReadAll`'s. The agent runs at the default `GOGC=100`, where the
process's heap grows with what is allocated rather than with what is
live at one instant: the allocation columns are the ones that carry over
to it, the high-water column is the floor a collection could reach.

A `json.Decoder` was the plan; it was not taken. `encoding/json` (v1)
reads the whole value into a buffer it grows by doubling before it
decodes any of it, so the raw answer is held either way: with Go 1.26.5
it holds a little less live than the old path and allocates more (with
Go 1.27.4 it held more, 15.72 MB). Streaming the value needs
`encoding/json/v2`'s `jsontext` (behind `GOEXPERIMENT=jsonv2`) or a
parser of our own; neither was taken. With `json.Unmarshal` the floor is
the answer's bytes beside what is decoded from them: `readAnswer`
(`agent/internal/api/client.go`) reaches it when the answer declares its
length (one buffer of that length), and comes within 8 % of it when it
does not (64 KiB pieces joined once, where `io.ReadAll`'s pieces grow by
half each time and the last may be mostly empty). Behind the Caddy of
`deploy/` the answer is gzip-encoded and declares no length. The bytes
read and the errors are `io.ReadAll`'s
(`TestReadAnswerReadsWhatReadAllRead`), and the decoding is unchanged:
an answer of exactly the limit is applied, one byte over is refused as
before, and trailing bytes or an answer cut partway are refused with
nothing applied (`TestHeartbeatReadsUpToTheLimitAndNoMore`).

**The SSH shell's pipes and base64.** A pipeline now passes its stages'
output through two buffers used in turn (a stage writes to the one whose
reader has ended), each starting with room for its first stage's input
and grown by doubling to at most 64 KiB, where every stage had a buffer
of its own grown by `append`. `base64` decodes the input where it is
(the decoder passes over line breaks itself; a copy only when `-i` drops
something) and encodes 57 bytes into one 77-byte line at a time, where
it copied the input to decode and built the whole encoding before
cutting it. The output is byte for byte what it was
(`TestShellBase64PrintsAsBefore`: lengths around the 57-byte and
76-column boundaries, padding, garbage with and without `-i`, CR LF, an
error partway). `BenchmarkShellBase64Chain` (`-benchmem`, five runs,
medians; `cat` of ten `/proc/cpuinfo` through 14 stages):

| | before | after |
|---|---|---|
| encode (`base64`, 14 stages) | 7,201,175 B/op, 16,792 allocs/op, 2.29 ms | 602,827 B/op, 866 allocs/op, 0.87 ms |
| round trip (`base64` then `base64 -d`, 7 times) | 4,724,733 B/op, 6,614 allocs/op, 1.64 ms | 1,025,304 B/op, 938 allocs/op, 0.79 ms |

`TestShellBase64ChainAllocatesLittle` holds both lines under 2 MiB of
allocation in a session (7.3 and 4.8 MB before, measured with Go 1.27.4;
0.68 and 1.09 MB after).

**Decoy file hashes on the API.** The hashes of the decoy files
(`decoyHashes`, `apps/api/src/decoy-files.ts`) are kept in memory, so
after a start the first listing and the first heartbeats read every
served token file's content between them. A background job on the
worker's ticks (`DecoyHashWarmUp`, scheduled in `server.ts`) now lists
the tokens agents' sensors name as decoy files once, then measures up to
50 a tick, stopping once about 4 MiB of file has been read, decoded and
hashed in that tick (at least one token), until each has had its turn,
and never runs again in that process; a token it has not reached is
measured on demand, as before. Without the byte bound a tick could read
50 files at the 256 KiB limit, 12.5 MiB, on the API's one thread.
`apps/api/src/decoy-cost.test.ts` checks that after a start and three
passes over 120 such tokens, a listing and a heartbeat from an agent that
holds its files read no file's content, that a pass over 20 files of
240 KiB stops at the 18th and takes the other two at the next, and that a
warm-up that cannot list the tokens logs once and is done. Listing the
tokens took 28 ms
cold and 0.7 ms warm on the full estate (5,000 sensors, none naming a
decoy file).

**Heartbeats, full estate** (`--suite heartbeat`, 1,000 agents every
60 s for 120 s; before: the build of `020de60`):

| | before | after |
|---|---|---|
| beats, all `200` | 2,000 | 2,000 |
| p50 / p95 / p99 | 4.1 / 5.5 / 7.4 ms | 4.1 / 5.9 / 7.2 ms |
| API CPU | 5.8 % | 5.9 % |
| API RSS at the end | 275 MiB | 280 MiB |

The same within the spread: the estate holds no token files and its
sensors name no decoy file (`scripts/bench/README.md`), so the suite does
not exercise the warm-up, and the agent's side is not in it (the harness
sends the heartbeats itself).

## Agent memory (Phase 5 part 2, final fix wave)

**Method.** `node scripts/e2e/honeypots.mjs 5` (check 5 runs only when
named; run it alone): the built API and a real agent (`make -C agent
build`, Go 1.26.5) in a private user, network, mount and UTS namespace,
the agent's heartbeat every 2 s (`F0_AGENT_POLL_INTERVAL=2`), with the
sensors that suite gives it: `rdp`, `smb` (a share with an inline
`notes.txt` and a `word_doc` token's file) and `ssh` (the same
`notes.txt`). The check reads the agent's `VmRSS` every 250 ms (every
100 ms while a delivery is under way) and its `VmHWM` from
`/proc/<pid>/status`, resetting the high-water mark to the current RSS
before each phase (`clear_refs` 5). The peak is the larger of `VmHWM` and
the highest sample: `VmHWM` alone missed peaks the samples saw (the
kernel records it when pages are unmapped, and the Go runtime hands
memory back with `madvise`). The phases:

1. idle, 20 s after the sensors listen: 60 s, 30 heartbeats with the
   usual answer (the three sensors' configuration; the `word_doc` file's
   bytes are held, so the answer names it without them);
2. three times: 16 new `custom_image` tokens with 262,144 random bytes
   each (an agent's whole allowance, 4 MiB; incompressible), saved as the
   share's files, so one heartbeat answer carries 5,592,448 bytes of
   base64; 20 s sampled from the save;
3. idle again, 60 s, holding those 16 files.

The API declares the answer's length here (no Caddy, no gzip); behind
`deploy/`'s Caddy the agent reads it in pieces, which allocates 18.9 MB
where a declared length allocates 12.6 MB for a 6 MiB answer
(`TestHeartbeatAnswerAllocation`, [Agent and heartbeat
costs](#agent-and-heartbeat-costs-phase-5-second-pull-request-task-3)).
Three runs on the reference machine, nothing else running; the API and
the agent built at `0683f72` (no agent change on this branch since
`f8e6d90`). Raw output: the runs' logs (not committed).

| | run 1 | run 2 | run 3 | budget | verdict |
|---|---|---|---|---|---|
| idle, typical sensors: `VmRSS` (median) | 15.2–15.4 MiB (15.3) | 14.9–15.5 MiB (15.2) | 15.1–15.8 MiB (15.5) | | |
| idle, typical sensors: peak | 15.4 MiB | 15.5 MiB | 15.8 MiB | ≤ 40 MiB | held |
| a heartbeat with the usual answer adds (peak over the median) | 0.1 MiB | 0.2 MiB | 0.3 MiB | ≤ 8 MiB | held |
| the largest decoy answer, first delivery: peak (over before) | 61.7 MiB (+46.3) | 61.5 MiB (+46.0) | 64.4 MiB (+48.6) | ≤ 8 MiB added | **missed** |
| the second and third deliveries: peak (over before) | 63.8 (+2.5), 67.5 (+3.7) MiB | 74.2 (+13.4), 75.0 (+12.2) MiB | 70.4 (+7.8), 69.4 (+5.9) MiB | | |
| idle holding the 16 files: `VmRSS` (median) | 55.1–62.7 MiB (61.6) | 54.9–64.6 MiB (59.6) | 54.4–64.8 MiB (62.8) | | |
| a heartbeat while it holds them adds (peak over the median) | 1.5 MiB | 5.0 MiB | 1.9 MiB | | |

A first set of three runs, taking `VmHWM` alone, gave the same picture:
idle 14.1–15.8 MiB, the usual heartbeat 0.1–0.2 MiB over the median, the
first large delivery +45.5 to +46.5 MiB.

**With typical sensors both budgets hold**: the agent idles at 15–16 MiB
and the usual heartbeat adds a few hundred KiB. Its answer is small: a
held decoy file's bytes are not sent again (`decoy_have`).

**The heartbeat that delivers an agent's whole decoy allowance misses
"adds no more than 8 MiB"**, by 38–41 MiB, and the agent does not come
back below 40 MiB while it holds those files (54–65 MiB; in a
diagnostic run, 55–63 MiB for the five minutes after the first delivery). A diagnostic run with
`GODEBUG=gctrace=1` shows why: before the delivery one collection in
86 s, with 1–3 MB live; after it, 20–25 MB live after each collection, a
heap goal of 40–50 MB, and a collection every 4–6 s (every two or three
heartbeats). What is live:

- during the delivery, `encoding/json` (v1) holds the raw answer
  (5.6 MB, read whole by `readAnswer`) beside the decoded tree, whose
  base64 strings (5.6 MB) are the sensors' configuration
  (`map[string]interface{}`), while the decoded bytes (4 MiB) go to the
  decoy cache, and each sensor decodes its own copy from the base64
  (`agent/internal/sensors/decoyfs.go`);
- at the default `GOGC=100` the heap grows to twice what was live at the
  last collection before the next one, and the Go runtime keeps those
  pages for a while after;
- afterwards, every heartbeat puts the held bytes back into the
  configuration it hands the sensors as base64 again
  (`decoyCache.resolve`, `agent/internal/api/decoycache.go`): about 5.6 MB
  of strings each beat at the whole allowance, which keeps the heap at
  its goal.

Recorded as a miss, not restated: the budget names typical sensors, and
16 files of 256 KiB on one agent is the allowance's ceiling, but an
operator who fills it should plan for about 75 MiB: it idles at 54–65 MiB
and reached 74.2–75.0 MiB on a re-delivery. The later path,
not built here: decode the answer as a stream (`encoding/json/v2`'s
`jsontext`, behind `GOEXPERIMENT=jsonv2`, see above), hand the sensors
the held bytes instead of re-encoding them each heartbeat, and a
`GOMEMLIMIT` for the agent.

## Sizing and backup (Phase 5 part 2, Task 4)

The figures `docs/INSTALL.md` ("Sizing") gives beyond the ones above.
Measured on 2026-12-14 on the reference machine, with the build of
`db67446` (the seed's schema) and `f0-backup` as committed in `71a2e38`.

**The seeded estate, table by table.** `node scripts/bench/seed.mjs --size
full --db <file>` (seed 1, 62 s): 10,000 tokens, 1,000 agents with 5,000
sensors and 5,308 token bindings, 1,000,000 incidents in 172,756 groups,
32,482 captured values, 447 cloud decoys, 6,650 alerts. The file:
1,074,790,400 bytes, 262,400 pages of 4,096 bytes, none free. Read-only,
with SQLite's `dbstat` table, the pages each table occupies with its
indexes (`pgsize`, so including the unused part of each page):

```sql
WITH s AS (SELECT name, sum(pgsize) AS bytes FROM dbstat GROUP BY name)
SELECT coalesce(m.tbl_name, s.name) AS tbl, sum(s.bytes) AS bytes
FROM s LEFT JOIN sqlite_schema m ON m.name = s.name
GROUP BY 1 ORDER BY 2 DESC;
```

| table, with its indexes | bytes | per item |
|---|---|---|
| `incidents` | 985,001,984 | 985 an incident |
| `incident_groups` | 62,857,216 | 63 an incident |
| `alert_deliveries` | 8,343,552 | |
| `alerts` | 6,967,296 | |
| `incident_secrets` | 6,688,768 | 206 a captured value |
| `tokens` | 2,207,744 | |
| `cloud_decoys` | 114,688 | (tokens with it: 232 a token) |
| `agent_sensors` | 1,175,552 | |
| `agent_tokens` | 602,112 | |
| `agents` | 372,736 | (with the two above: 2,150 an agent) |
| everything else | under 0.6 MB | |

The incident and its share of the groups come to 1,048 bytes, as the
1,047 of the gateway-driven growth run above.

**Token files.** The estate stores none (`token_files` is empty). The
file each type's `generate()` returns with its default settings
(`packages/tokens-core` build, base64 as stored): `sql_injection` 156 B,
`windows_folder` 216 + 888 B, `pdf_doc` 1,396 B, `aws_keys` 2,936 B,
`azure_config` 3,508 B, `word_doc` 3,872 B, `excel_doc` 3,932 B; a QR
code's PNG (the API's `qrcode` call, 512 px) 3,123 B, 4,164 B base64.
`cloned_website` stores the page it cloned (up to the clone's 5 MiB).

**`f0-backup` on that estate**, the API not running, the file cache warm
(the file had just been written), one run: 6.8 s from start to the
verified copy (`integrity_check` included), 90 MiB maximum RSS
(`process.resourceUsage().maxRSS`); the copy is the file's size,
1,074,790,400 bytes. A cold cache, a slower disk, or an API writing
meanwhile make it longer; not measured.

**A backup beside a writer.** Without a held read transaction a stepped
backup restarts each time another connection commits: under a writer
committing all the time, one of a 41 MB database never finished (stopped
after 60 s); with the snapshot held it finished in one pass, and the
writer kept committing. `apps/api/src/backup.test.ts` holds that, and
`src/db-pragmas.test.ts` that the API's truncating checkpoint does not
wait for such a reader: before the change it was blocked for the
connection's 5 s busy timeout (5,005 ms measured), after it answers busy
at once.
