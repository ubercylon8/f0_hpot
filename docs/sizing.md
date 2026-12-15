# Capacity planning

Every figure here was measured, on the reference machine of
[`docs/PERFORMANCE.md`](PERFORMANCE.md#reference-machine) (NVMe SSD), or
derived from those measurements as shown; the worked example is
arithmetic on them, not a run.

**Disk, per incident** ([Workers, heartbeats,
growth](baseline.md#workers-heartbeats-growth)): 20,000 events sent
through the gateway, with three alert channels enabled.

| what | bytes per incident | how long it stays |
|---|---|---|
| the incident and its share of the incident groups, indexes included | 1,047 | until `F0_INCIDENT_RETENTION_DAYS` (default: for ever) |
| the alert throttle's rows | 111 | counted here as staying |
| the alert and its deliveries to three channels | 2,232 | 7 days (the outbox's retention) |

The seeded estate of the performance harness agrees: its 1,000,000
incidents take 985,001,984 bytes and their 172,756 groups 62,857,216
bytes, 1,048 bytes an incident together ([Sizing and backup](storage.md); method below). Fewer channels,
or hits the throttle folds into a digest, write fewer alert rows.

**Disk, per token and per agent** ([Sizing and backup](storage.md)), measured on the seeded estate
(10,000 tokens of all 17 types, 1,000 agents with five sensors each,
1,000,000 incidents over a year; `scripts/bench/README.md`):

| what | measured | per item |
|---|---|---|
| tokens (rows, indexes, the cloud decoys' 447 rows) | 2,322,432 bytes for 10,000 | about 230 bytes a token |
| agents (rows, their 5,000 sensor rows, 5,308 token bindings, indexes) | 2,150,400 bytes for 1,000 | about 2,150 bytes an agent |
| a captured credential value, kept `F0_CREDENTIAL_RETENTION_DAYS` (30) | 6,688,768 bytes for 32,482 | about 206 bytes |
| the whole estate's file | 1,074,790,400 bytes (262,400 pages of 4 KiB, none free) | |

A token that carries a file stores it too, base64 (measured from each
type's `generate()` with its default settings, [Sizing and backup](storage.md)): 156 to 3,932 bytes
(`sql_injection` to `excel_doc`), 4,164 for a QR code's PNG. A cloned
website stores the page it cloned, up to the clone's 5 MiB limit.

Tokens
and agents are small beside the incidents: 10,000 tokens and 1,000 agents
are under 5 MB.

Method: the estate was seeded with `node scripts/bench/seed.mjs --size
full --db <file>` (seed 1), then measured read-only with SQLite's `dbstat`
table, summing `pgsize` (the pages a table and its indexes occupy, not
only the bytes stored in them) for each table with its indexes:

```sql
WITH s AS (SELECT name, sum(pgsize) AS bytes FROM dbstat GROUP BY name)
SELECT coalesce(m.tbl_name, s.name) AS tbl, sum(s.bytes) AS bytes
FROM s LEFT JOIN sqlite_schema m ON m.name = s.name
GROUP BY 1 ORDER BY 2 DESC;
```

**A year, worked example.** Incidents a day × 365 × 1,158 bytes (the
rows that stay, with the throttle's), plus 7 days of alert rows at 2,232
bytes; tokens and agents left out (see above). With
`F0_INCIDENT_RETENTION_DAYS=90` the incidents of the last 90 days stay.

| incidents a day | after a year, all kept | after a year, 90-day retention |
|---|---|---|
| 100 | 44 MB | 12 MB |
| 1,000 | 438 MB | 120 MB |
| 10,000 | 4.4 GB | 1.2 GB |

Each backup `f0-backup` writes needs as much again: it is a full copy of
the file (with `--keep 7`, seven such copies).

- The file does not shrink when rows are deleted: SQLite reuses the freed
  pages, so with retention it levels off at about the size of the
  retention window, and without it grows for as long as incidents come.
- Leave free room besides: the WAL beside the file grows between
  checkpoints, and while a backup runs, by what the API writes meanwhile
  (during a backup the API's truncating checkpoints, the compaction's
  among them, are skipped until their next run); the one-time compaction the API runs when encryption of stored secrets
  starts (`VACUUM`) needs about twice the database's size while it runs.
- Each backup is a full copy of the file: `f0-backup` copied the
  1,074,790,400-byte estate into a file of the same size, and checked it,
  in 6.8 s with 90 MiB of memory (warm file cache, one run; [Sizing and backup](storage.md)). The
  copies stay on the same volume (`backups/` beside the database) until
  removed: plan room for as many as `--keep` keeps, and copy them off the
  host ([Backups](backup.md#backups)).

  `f0-backup` refuses to start with
  less free space than the database's size plus 10 % and 64 MiB.

**Memory** ([Workers, heartbeats, growth](baseline.md#workers-heartbeats-growth),
[Ingest](baseline.md#ingest) and [Ingest after
batching](batching.md#ingest-after-batching)): the API idles at about
206 MiB RSS on the 1,000,000-incident estate and held 263 to 309 MiB at
the end of the ingest runs; the gateway held 173 to 247 MiB at the end of
them.

The API's SQLite page cache, at most 64 MiB, is part of that. The operating
system's file cache serves the rest of the database: reads stay fast while
the indexes the console reads fit in free memory. On each monitored host
the agent, with an rdp, an smb and an ssh sensor, idles at about 16 MiB;
one whose sensors serve its whole decoy allowance (16 token files of
256 KiB) idles at 54–65 MiB and peaks near 75 MiB when the files are
delivered again, so plan for 75 MiB ([Agent memory](memory.md)).

**When to set `F0_INCIDENT_RETENTION_DAYS`:**

- when the projection above outgrows the disk you have for the database
  and its backups;
- when the console grows slow on a large table: on 1,000,000 incidents a
  computed `GET /stats` took 181–199 ms (p95, the final runs: [Results](results.md),
  against a 200 ms budget) and a free-text search that matches nothing
  1.8 s ([Hot reads](reads.md)); both read
  in proportion to the incidents kept;
- never without a backup taken just before: incidents the sweep deletes
  are gone, with their alerts and captured values (see the checklist).

---
