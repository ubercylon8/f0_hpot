# Storage and backups

Use these measurements with the [capacity planning tables](sizing.md).
Measured on 2026-12-14 on the reference machine, with the build of
`db67446` (the seed's schema) and `f0-backup` as committed in `71a2e38`.

**The seeded estate, table by table.** `node scripts/bench/seed.mjs --size
full --db <file>` (seed 1, 62 s): 10,000 tokens, 1,000 agents with 5,000
sensors and 5,308 token bindings, 1,000,000 incidents in 172,756 groups,
32,482 captured values, 447 cloud decoys, 6,650 alerts. The file:
1,074,790,400 bytes, 262,400 pages of 4,096 bytes, none free.

Read-only,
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
writer kept committing.

`apps/api/src/backup.test.ts` holds that, and
`src/db-pragmas.test.ts` that the API's truncating checkpoint does not
wait for such a reader: before the change it was blocked for the
connection's 5 s busy timeout (5,005 ms measured), after it answers busy
at once.
