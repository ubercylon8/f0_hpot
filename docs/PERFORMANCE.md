# Performance

For capacity planning, start with the [sizing tables](sizing.md).
Allow space for the active database, its write-ahead log and each
[backup](backup.md#backups) you retain on the volume.

These measurements describe the Phase 5 builds identified below. The budgets
are the Phase 5 design's (`docs/superpowers/specs/2026-12-13-performance-design.md`
§4), kept in [`scripts/bench/budgets.json`](https://github.com/ubercylon8/f0_hpot/blob/master/scripts/bench/budgets.json)
as the design wrote them; the harness is [`scripts/bench/`](https://github.com/ubercylon8/f0_hpot/blob/master/scripts/bench/README.md).
[Results (Phase 5, final)](results.md) gives the figures of
those builds: every budget held but console reads during an overload
(`flood.reads` in every run, `scanner.reads` in one of three), whose cause
and remedy are `ARCHITECTURE.md` decisions 71 and 72, and the agent's
memory when one heartbeat delivers an agent's whole decoy allowance
([Agent memory](memory.md)).

The sections after
it are the record of how it got there, each measured on the code of its
day.

## Method

- **The estate** (`scripts/bench/seed.mjs --size full`): 10,000 tokens of
  all 17 types (5,000 of them the honeypot tokens of the sensors), 1,000
  agents with 5 sensors each, 1,000,000 incidents over the year before the
  seeding (in bursts, on Zipf-weighted tokens and sources, severities from
  each type's own trigger rule, 172,756 groups from the API's own
  grouping), 10 channels of which 3 are enabled, 1,000 known networks, 3
  suppressions, the vault's last 30 days and the outbox's last 7.

  Written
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

## In this guide

- [Benchmark results](results.md)
- [Initial measurements](early-results.md)
- [Baseline](baseline.md)
- [Gateway batching](batching.md)
- [Background jobs](jobs.md)
- [Hot reads](reads.md)
- [Reads under load](flood.md)
- [Heartbeat costs](heartbeat.md)
- [Agent memory](memory.md)
- [Storage and backups](storage.md)
