# Reads under load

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
  `geo`, which nothing does today.

  An incident's geo is written with it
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
sustained ingest falls to 400/s at 25 a chunk.

No variant tried holds both
`flood.reads` and `ingest.sustained`; the other tokens' max stays near
3 s in all of them, the flood token's backlog in the gateway ahead of
them. The turns are not in this change.

**Budgets after Task 5b** (located estate): `reads.p95` held (169 ms
computed; 965 ms before); `flood.critical` held (319–392 ms; 3,982
before); `ingest.sustained` held at 600/s (800/s before: the chunks' 4×
commits); `flood.reads` missed (618–665 ms); `flood.otherToken` missed
(2.9–3.0 s; 10.0 s before); every other budget held.

## Task 5b, fix round: one transaction a batch, a warm start, 2 batches in flight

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
[Results](early-results.md)):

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
