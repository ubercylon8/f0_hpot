# Background jobs

Every worker tick (every 200 ms while it delivers, every 2 s idle, and after
each ingest's nudge) used to run every background job: the vault backfill,
retention, a transaction to sweep throttle windows, the gateway, agent and
channel health checks (the agent check reading every pending agent, and
after five minutes every agent, with no index), the review-due check and a
transaction for the group repair.

The jobs now run from a small scheduler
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
cost.

Measured in process instead (the API's `worker.tick()` on a copy of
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
