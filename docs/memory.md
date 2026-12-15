# Agent memory

**Method.** `node scripts/e2e/honeypots.mjs 5` (check 5 runs only when
named; run it alone): the built API and a real agent (`make -C agent
build`, Go 1.26.5) in a private user, network, mount and UTS namespace,
the agent's heartbeat every 2 s (`F0_AGENT_POLL_INTERVAL=2`), with the
sensors that suite gives it: `rdp`, `smb` (a share with an inline
`notes.txt` and a `word_doc` token's file) and `ssh` (the same
`notes.txt`).

The check reads the agent's `VmRSS` every 250 ms (every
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
costs](heartbeat.md)).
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
diagnostic run, 55–63 MiB for the five minutes after the first delivery).

A diagnostic run with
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
and reached 74.2–75.0 MiB on a re-delivery.

The later path,
not built here: decode the answer as a stream (`encoding/json/v2`'s
`jsontext`, behind `GOEXPERIMENT=jsonv2`, see above), hand the sensors
the held bytes instead of re-encoding them each heartbeat, and a
`GOMEMLIMIT` for the agent.
