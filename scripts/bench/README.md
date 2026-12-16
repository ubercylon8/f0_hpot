# Benchmark harness

Measures f0_hpot against the performance budgets of the Phase 5 design
(`docs/superpowers/specs/2026-12-13-performance-design.md` §4), kept in
[`budgets.json`](budgets.json). The baseline and the method's limits are in
[`docs/PERFORMANCE.md`](../../docs/PERFORMANCE.md).

```sh
pnpm build                                         # the harness runs the built API and gateway
node scripts/bench/seed.mjs --size full            # .bench/full.db, about 1 GB, about a minute
node scripts/bench/run.mjs --db .bench/full.db --suite all --report-only
node scripts/bench/run.mjs --db .bench/small.db --suite ingest --quick   # a smoke run of the harness
node --test 'scripts/bench/*.test.mjs'             # the harness's own checks (its budget gate, its poller); CI runs them
```

## Seeder (`seed.mjs`)

`--size small|full [--db <file>] [--seed N] [--anchor <ISO time>] [--force]`
builds an estate into a new file (default `.bench/<size>.db`; `.bench/` is
git-ignored). `--checksum --db <file>` prints an existing estate's counts and
checksum.

| | full | small |
|---|---|---|
| tokens (all 17 types; one honeypot token per sensor) | 10,000 | 1,000 |
| agents × sensors (ssh, http_login, smb, rdp, file_watch) | 1,000 × 5 | 100 × 5 |
| incidents, over the 365 days before the anchor | 1,000,000 | 100,000 |
| known networks | 1,000 | 100 |
| channels (enabled), suppressions | 10 (3), 3 | 10 (3), 3 |

Channels, suppressions, the year and five sensors an agent do not scale:
the ingest budget is defined with three enabled channels.

The incidents come in bursts (one token, one source, hits seconds to minutes
apart, now and then a scan of hundreds), on tokens and sources drawn from
Zipf-like weights (a few hot tokens and busy sources), with more in recent
months. Gateway tokens are hit by HTTP, DNS or SMTP events of the shape the
gateway forwards, each checked against the token type's own `matchTrigger`,
which also gives its severity; honeypot and AD account tokens by agent
events (captured passwords split off through the vault); one in 2,000 bursts
is a `critical` key_used on an armed cloud decoy. Older incidents are mostly
acknowledged; hits after a burst's first are marked throttled. The vault
keeps captured values for the last 30 days, and the last 7 days' alerts are
in the outbox as sent: what retention leaves. Groups come from the API's own
grouping (`backfillIncidentGroups`). The incidents from internet sources
carry a location, as with GeoIP on (`geo`, and `country` beside it): 19
sources in 20 are placed, each always at the same one of 480 points in 30
countries, derived from the address so the random draws (and the checksum)
are as without; agents' private sources never are. About 44 % of the
incidents are located.

Rows are written through the API's own Drizzle schema and database set-up
(`createDb`, `migrate`), in multi-row inserts and large transactions; rows
with derived state go through the API's functions (`lib/estate.mjs` lists
them). The same seed, size and anchor give the same rows: the checksum
(`lib/estate.mjs` `estateChecksum`) covers every seeded id and the grouping,
not the ids the API's functions mint at random (groups, vault rows, alerts,
cloud secrets). Addresses are documentation ranges (RFC 5737, RFC 3849) or
private ones; names are under `example.com` or `example.test`.

Not in the estate: breadcrumbs, agent groups, deployments, the audit log
and token files (artifacts). The estate runs in plaintext mode (no
`F0_MASTER_KEY`).

## Runner (`run.mjs`)

`--db <file> --suite ingest|scanner|reads|workers|growth|heartbeat|all [--json <file>] [--report-only] [--quick] [--memory-probe]`

It starts itself again inside a private network namespace
(`scripts/e2e/netns.mjs`, `unshare -rnmu`, only `lo`) and refuses to run
when it cannot make one. Each suite starts from a fresh copy of the estate
(`<db>.run.db`, a reflink where the file system has them): an admin API key
is minted into the copy, the enabled channels are pointed at a webhook sink
in the runner, and the agents are marked seen now. The API and the gateway
run from their builds with their default settings (`synchronous` FULL, the
production log level). Results go to `--json` (default
`.bench/bench-results.json`) and a table on stdout; the runner exits 1 when
a budget is missed, unless `--report-only`. A measurement that is missing
is a miss, never a pass: a suite that failed (a dead database poller
fails its suite), a `critical` never recorded (or not as `critical`), the
gateway's counters not read; and an event never recorded counts as an
infinite latency in the latency budgets. `--quick` shortens every phase
for a smoke run; its numbers are no baseline. `--memory-probe` adds the
scanner's gateway heap (`gatewayHeapMiB`, below); it is off by default,
and a budget run goes without it. The runner warns when the
database is on tmpfs: a commit there never reaches a disk.

How it measures:

- **Ingest.** A load generator in the runner fetches tokens' pixel URLs and
  queries DNS tokens' names through the gateway, from loopback addresses of
  its own (`127.1.x.y`, a client each). Each event carries a tag (its user
  agent, or the first label of its DNS name). A worker thread polls the
  database read-only every 5 ms for new incident rows: an event's latency is
  from the moment the generator sent it to the poll that first saw it
  committed (so it includes up to 5 ms of polling). Every event the gateway
  answered must be recorded, once: `ingest.allRecorded` counts the steady
  phase's and the ramp's unrecorded events by tag, `ingest.recordedOnce`
  the rows recorded twice and the recorded events sharing an `eventId`.
  - *steady*: 100 events/s for 60 s (70 % HTTP, 30 % DNS, 64 sources).
  - *ramp*: 15 s steps from 100/s up; a step is sustained when the generator
    kept the rate, the API committed at least 95 % of it, and nothing was
    left 5 s after the step. The ramp stops at the first step that is not;
    then it waits up to 90 s for the backlog and counts the shortfall.
  - *flood*: 2,000/s on one token from one source for 60 s, 1/s on 20 other
    tokens from their own sources, and one `critical` (a CloudTrail call with
    an armed AWS decoy's key, posted to the gateway with its ingest secret)
    a third of the way in; a console read of the hot routes, in turn,
    started every 250 ms whether or not the one before has answered (an
    open loop, `lib/reads.mjs`: 240 reads a run, one address under the
    API's 300 a minute; until Phase 5's second pull request one read at a
    time with 500 ms between, about 30 a run). The gateway's own
    `dropped` counter, from status reports it sent the API after the ramp
    and after the flood with its queue empty (the runner waits for them, up
    to 100 s each), says how many it refused: every flood event answered and
    not recorded must be one of those (`flood.accounted`).
    Both the flood and scanner report `readsByRoute` for diagnosis. Each
    route lists the successful sample count, latency percentiles and maximum
    in milliseconds, and a separate failure count. The budget still applies
    to all successful reads pooled together.
- **Scanner** (spec §1: "a scanner hitting thousands of DNS tokens";
  `lib/scenarios.mjs`). The scan's ids: 1,000 real tokens (700 pixel
  tokens fetched over HTTP, 300 DNS tokens queried, past the flood's token
  and its trickle's) and 4,000 ids of the token id shape that the estate
  does not hold (1,200 queried by DNS, 2,800 fetched), shuffled once. The
  gateway forwards every one of them (it cannot tell), and the API answers
  an unknown one `unknown_token` (a 404 on the single route): benign, and
  measured here. The gateway reaches the API through the recording
  pass-through of the growth suite (`lib/api-tap.mjs`), so every event's
  answer is known.
  - *unknown alone*: the 4,000 unknown ids in turn at 1,000/s for 15 s,
    from 32 sources; the API's and the gateway's CPU from the first send
    to the last answer, and the API's CPU per event it answered unknown
    (`unknownOnly.apiCpuMsPerAnswer`).
  - *scan*: the 5,000 ids in turn at 1,000/s for 60 s (each hit 12
    times), from 32 sources, beside the flood's trickle (1/s on 20 other
    tokens), one `critical` a third of the way in, and the flood's console
    reads (one started every 250 ms, 240 a run). The flood's budgets hold
    here (`scanner.otherToken`, `scanner.critical`, `scanner.reads`,
    `scanner.readFailures`), and every event on a real token (the scan's,
    the trickle's, the `critical`) must be answered and recorded once
    (`scanner.allRecorded`, `scanner.recordedOnce`): a refusal the gateway
    counted is a miss here, not an excuse. `scan.unknown` says what became
    of the unknown ids' events (answered unknown, not forwarded, unresolved,
    recorded); `gatewayRssMiB` and `apiRssMiB` are each process's VmRSS
    (`/proc/<pid>/status`) sampled every second through both phases.
    With `--memory-probe` only, `gatewayHeapMiB` is the gateway's
    `process.memoryUsage()` before and after a forced collection, at its
    start, after the unknown ids alone and after the scan: the suite then
    starts this gateway with `--expose-gc` and a preload of the harness's
    (`lib/memory-probe-preload.mjs`, which answers SIGUSR2), never
    anything in the gateway's source. The collections change the
    gateway's RSS curve (`gatewayRssMiB`), so a run with the flag is not
    comparable with one without it on those rows; the results file says
    which it was (`memoryProbe`).
- **Reads.** The hot routes one at a time, 30 requests each after a first
  (reported apart), one every 250 ms: the API allows a key 300 requests a
  minute per address, and the harness keeps under it rather than lifting it. An answer
  other than 200 fails `reads.failures`.
- **Workers.** The API's CPU (user + system, `/proc`) over 60 s idle, 15 s
  after its start; then over 60 s at 100 events/s, which includes the
  requests themselves.
- **Growth.** 20,000 events through the gateway at 250/s; SQLite's `dbstat`
  before and after gives the bytes per table. The incident's own rows
  (incident, group, vault) are what stays; alert rows are reported apart
  (sent alerts are deleted after 7 days). The gateway reaches the API here
  through a recording pass-through in the runner (`lib/api-tap.mjs`), which
  keeps every answer the API gave each event (a single post's status, a
  batch's result); `growth.integrity` puts every event sent in one class:
  recorded (a row, answered `recorded` or `duplicate`), refused by the
  client's connection or the gateway (`notAccepted`, with the error and
  whether it was forwarded anyway), not forwarded, refused by the API (its
  code), or unresolved (only retryable answers). An event answered
  `recorded` or `duplicate` with no row is a loss, and a row recorded twice
  or a row no answer accounts for breaks the accounting: each fails the
  suite, with the event's answers and the API's log lines around them. So
  does, after the drain, any event the gateway took (answered 200) that is
  not forwarded or unresolved beyond the growth of the gateway's own
  `dropped` counter (`growth.integrity.unaccounted`): an event taken and
  lost uncounted.
- **Heartbeat.** Every approved agent of the estate beats every 60 s for two
  minutes with its five sensors' states, its key derived from the estate's
  seed (`agentKeyFor`), 50 agents to a source address (the heartbeat route
  allows 300 a minute per address).

CI does not run the harness: wall-clock numbers vary with the runner.
`apps/api/src/perf-guards.test.ts` guards what CI can: the SQL statements a
hot route, an ingested event and an idle worker tick run, on estates built
by the same `lib/estate.mjs` at 1/500 and 1/50 of the full one.

Two test-only variables (not product configuration, hence not `F0_*`)
write what a test counted to a file, for the record:

| Variable | Test | Writes |
|---|---|---|
| `BENCH_PERF_GUARDS_OUT=<file>` | `apps/api/src/perf-guards.test.ts` | the statement counts and growth ratios it guards (docs/PERFORMANCE.md) |
| `BENCH_BATCH_COUNTS_OUT=<file>` | `apps/api/src/incidents-batch.test.ts` | the statements of a batch against the same events posted one by one |

### Comparing the optional console reader

After building the workspace and seeding the small and full estates, run
these commands one at a time on the same machine.

```sh
node scripts/e2e/reader.mjs
node scripts/e2e/reader-proxy.mjs  # requires caddy on PATH
node scripts/bench/run.mjs --db .bench/full.db --suite ingest --report-only --json .bench/writer.json
node scripts/bench/run.mjs --db .bench/full.db --suite ingest --reader --report-only --json .bench/reader.json
```

The first command uses a private network namespace and a disposable copy of
the small estate. It checks both listeners on a sealed database. The second
checks the generated proxy against two loopback servers. The benchmark
uses separate copies of the full estate. With `--reader`, the HTTP client
selects the reader port for the GET requests that the console proxies there.
These timings exclude Caddy and TLS. Compare the read percentiles, critical
event latency, losses on other tokens and the hot token's queue drops together.

### Gateway burst capacity

For an isolated comparison, run the ingestion suite twice on the same
estate. Leave `F0_BENCH_BURST_MAX` unset for the baseline. Set it on the
second command to pass that many additional slots to the test gateway.

```sh
F0_BENCH_BURST_MAX=100000 node scripts/bench/run.mjs --db .bench/full.db --suite ingest --reader --json .bench/burst.json
```

With the reserve enabled, `suites.ingest.atFloodDrainDeadline` records
the hot token's tally when the ordinary 60-second drain ends. The final
tally also includes events recorded while waiting for the next empty-queue
status report. Check both, the hot token's latency distribution and
the drop count. The benchmark's RSS reading is a sample after the flood
and can be lower than the peak.
