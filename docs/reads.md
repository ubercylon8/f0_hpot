# Hot reads

What changed:

- **`GET /stats`** computes each figure over the incidents from an index,
  never the table: the counts by severity from `incidents_severity_idx
  (severity, seen_at)`, the unacknowledged ones and their severities from
  `incidents_ack_seen_idx (acknowledged, seen_at, severity)`, incidents by
  token type and the leaderboard from one grouped pass over
  `incidents_token_idx` (the token joined per group, not per incident), the
  countries from a stored `incidents.country` column and the map points
  from `incidents_country_idx`, a partial index of the located incidents
  (empty without `F0_GEOIP_DB`).

  Its answer is then kept for 5 s for every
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
  read, unchanged.

  The console's single view reads 100 at a time with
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
earlier).

The API took 2.2 s to answer after its start on the estate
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
  harness's estate, not on this one.

  Stored `lat`/`lon` columns with a
  covering partial index `(country, lat, lon) WHERE geo IS NOT NULL`
  measured 60.9 ms for the points and 33.8 ms for the countries (about
  225 ms computed in all, still over 200 ms with every incident located);
  left for a ruling (columns and their backfill, or an aggregate kept at
  ingest).
- The country backfill on that database (the upgrade's one-time pass):
  500 incidents a pass, 2,001 passes. At the worker's busy cadence (a pass,
  then 200 ms) a pass took p50 41.8 ms, p95 69 ms, max 194 ms, 86 s of
  work in all.

  Run back to back with no pause, the same passes stalled
  for 7.6–11.2 s fourteen times (writeback of the pages the passes
  scattered over the file; the busy cadence gave them time): a pass runs
  250 ms after the last one ended, on the backfill's own timer (first on
  the worker's ticks, at most every 250 ms).

  2,000 a pass took p50 118 ms,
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
holding the API's one thread.

The reads still miss: under the flood every
read, cached `/stats` included, waits about 0.5 s (p50), the time the
thread spends on the ingest batches queued ahead of it (the flood token's
own events wait p50 230 ms), not the reads' own cost (each 5–30 ms
unloaded).

Closing it needs the ingest side to leave room for reads
(fewer batches in flight from the gateway, or reads served off the
ingest thread), not a faster read.

**Budgets after Task 5:** `reads.p95` held (143 ms computed, 7.7 ms
cached; 956 ms before); `flood.otherToken` held (513 ms; 3,637 before);
`flood.reads` missed (678–711 ms; 1,624 before); every other budget in the
ingest and reads suites held, as before.
