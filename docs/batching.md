# Gateway batching

The gateway's forward queue now serves its waiting events round-robin
across tokens (one FIFO per token) and, when more than one waits, posts up
to 100 of them (at most 1 MiB) to `POST /api/v1/incidents/batch`: one
transaction and one commit for the batch on the API (Task 2).

A lone event
still goes to `POST /api/v1/incidents`. (Task 5b's fix round capped the
batches in flight at 2, the final fix wave at 4; at the cap an event goes
alone only when it is the only one ready to send.) How the queue takes the batch's
answers, and when it falls back to single posts: `ARCHITECTURE.md` (after the
batch route).

The ingest suite on the full estate (seed 1), `--report-only`, twice before
(the commit before this change, so with Task 2's batch route in the API but
a gateway that does not use it) and twice after, back to back on the
reference machine.

The [first baseline](baseline.md) (Task 1) measured 400/s and an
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

## Ingest after batching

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
  ingest behind it until it ends.

  The flood's own recorded events show
  less of this (p95 426 and 453 ms) only because while the API is held, the
  flood's events are refused at the gateway's per-token cap and so are not
  in its latencies, where every other token's event waits the stall out.

  A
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
