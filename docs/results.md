# Benchmark results

The code of Phase 5's second pull request at `e9a40b3` (the harness of
that commit, the API and gateway of `ea2cb12`), built once; a fresh full
estate, seed 1, located (checksum `d748375922cb…`, as every seed since
Task 5b), 1,074,667,520 bytes, seeded in 62 s; then `--suite all` three
times back to back, each run in `unshare -rn`, each suite on its own
fresh copy, the builds and the estate on one NVMe file system (btrfs),
nothing else running.

Each budget's verdict is taken on the worst of the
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
| online backup | | | | | | `apps/api/src/backup.test.ts`: [Sizing and backup](storage.md) |

Three budgets are missed, and all three are stated, not restated. Two
are console reads during an overload: `flood.reads` in every run
(729–828 ms against 200) and `scanner.reads` in one run of three (222.4
ms). Detection did not give in either: every event on a real token was
recorded, once, in every run, another token's event within 548 ms and
the `critical` within 419 ms.

Why a read waits during an overload, and
what would fix it, is `ARCHITECTURE.md` decisions 71 and 72. The third
is the agent's: the heartbeat that delivers an agent's whole decoy
allowance (16 files of 256 KiB) adds 46–49 MiB against 8, and the agent
then stays at 54–65 MiB while it holds those files; with typical sensors
it idles at 15–16 MiB and a heartbeat adds under 1 MiB.

The agent rows
are not this harness's: they come from three runs of
`node scripts/e2e/honeypots.mjs 5` ([Agent memory](memory.md)).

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

## Ingest and the flood, final runs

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

## The scanner

The design's §1 names "a scanner hitting thousands of DNS tokens";
the first pull request left it unmeasured (Known limits, below). The
`scanner` suite (`scripts/bench/README.md`) hits 5,000 distinct token ids
at 1,000 a second for 60 s from 32 sources, each id 12 times: 1,000 real
tokens (700 pixel tokens over HTTP, 300 DNS tokens by DNS) and 4,000 ids
of the token id shape that the estate does not hold (1,200 by DNS, 2,800
over HTTP), beside the flood's trickle (1/s on 20 other tokens), one
`critical` and a console read every 250 ms.

The gateway cannot tell an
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
  lookup and an answer, with nothing written.

  About 2,000 unknown ids a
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
  sits on those.

  That is an inference: the suite keeps each read's route
  but reports the summary only.
- **The gateway's resident memory more than doubles under the scan,
  and it is not a leak.** RSS went from about 112 MiB at its start to
  262–264 MiB and was 238–264 MiB at the suite's end. What the gateway
  keeps per token id or source is released when it empties: a token's
  lane and its count in the forward queue when its last entry finishes,
  a source's count of cloud bodies at zero; the confirmed-token set (10,000)
  and the artifact caches (1,000 each) are capped.

  A gateway test drives
  three sweeps of 5,000 ids (4,000 answered unknown) through the queue
  against a stub API and finds no lane, ring slot, count, retry or age
  mark left after each, and at most `confirmedMax` confirmed ids
  (`apps/gateway/src/forward-queue.test.ts`, "ForwardQueue memory"). In
  the running gateway, `run.mjs --suite scanner --memory-probe` asks for
  the heap before and after a forced collection (`--expose-gc` and a
  preload of the harness's, `scripts/bench/lib/memory-probe-preload.mjs`;
  nothing in the gateway's source), at its start, after the unknown ids
  alone and after the scan.

  The flag is off by default and was off for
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
  them.

  That run's RSS peaked at 221.7 MiB (the probe's collection after
  the first phase made it lower than the three runs above). No budget
  covers the gateway's memory.
