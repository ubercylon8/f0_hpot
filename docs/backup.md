# Back up and restore

Run the commands from the repository root.

## Backups

Everything the API knows is one SQLite database, `/data/f0_deception.db`
in the `api-data` volume, written all the time. Do not copy that file, or
the volume, while the API runs: the copy would miss what is still in its
WAL, or catch it half-written. `f0-backup`, in the API image, takes a
consistent copy while the API keeps running:

```sh
docker compose -f deploy/docker-compose.yml exec api f0-backup
docker compose -f deploy/docker-compose.yml exec api f0-backup --out before-upgrade.db
docker compose -f deploy/docker-compose.yml exec api f0-backup --keep 7
```

- It copies the database through SQLite's online backup, from a read-only
  connection that holds one snapshot for the whole copy: the API keeps
  recording incidents meanwhile, and none of them is in the copy. While
  the copy runs the API's WAL grows by what it writes, and its truncating
  checkpoints (after a retention sweep, at shutdown, after the compaction
  that follows sealing) are skipped until their next run; the
  compaction's is retried every minute.

  Avoid a backup during the first
  start with a master key: until that checkpoint runs, the plaintext the
  compaction removed is still in the file.
- It writes `/data/backups/f0_deception-<UTC time>.db` (for example
  `f0_deception-20261214T031500Z.db`), or the bare file name `--out` gives,
  in the same volume, and nowhere else. `--out` refuses a path, `..` and a
  name already taken. The directory is `0700` and the file `0600`, owned
  by the API's user.
- Before it reports success it opens the copy read-only and checks it:
  `PRAGMA integrity_check` must answer `ok`. It then prints the file's
  path, its size and the number of incidents in it. On any failure, and
  when stopped by Ctrl-C, SIGTERM or SIGHUP while it copies, it removes
  what it wrote and exits non-zero; once the copy is taken, the check, the
  naming and `--keep` run to their end.

  The hidden `.f0-backup-*.tmp`
  files of a run killed outright (SIGKILL, the container stopped under it)
  are removed by the next run.
- It refuses to start when the volume has less free space than the
  database's size plus 10 % and 64 MiB (a file system that cannot report
  its free space gets a warning, and the backup is made).
- `--keep <N>` (1 to 365): once the new copy is verified, it removes the
  oldest timestamp-named backups (`f0_deception-<UTC time>.db`) beyond the
  newest N, the new copy among them and never removed. Files named with
  `--out` are never counted or removed, and nothing is removed when the
  backup fails.

  Nor is a backup modified less than a minute before the run
  started, or since: it may be the new copy of a run that overlaps this
  one (the nightly cron and a manual run), so two overlapping runs can
  leave one backup too many, never none.

  A backup that cannot be removed
  is a warning, not a failure: the new copy is written and verified.
- It runs as the API's user (uid 1000, what `exec` uses), and refuses to
  run as root: do not add `-u 0`.
- Each copy is as large as the database (see "Sizing" in
  `docs/INSTALL.md`), and stays on the database's own volume until it is
  removed: without `--keep`, or the removal below, backups fill the disk
  the API writes to.

Run it on a schedule from the host's cron, with `-T` as there is no
terminal, for example at 03:15 every night, keeping the last seven:

```sh
15 3 * * * cd /path/to/f0_deception && docker compose -f deploy/docker-compose.yml exec -T api f0-backup --keep 7 >> /var/log/f0-backup.log 2>&1
```

**Copy each backup off the host**: the copies `--keep` leaves are on the
same disk as the database, and do not survive the disk. The file holds every token, incident and captured
credential (sealed, with a master key), so store it as you would the
host's secrets:

```sh
docker compose -f deploy/docker-compose.yml exec api ls -l /data/backups
docker compose -f deploy/docker-compose.yml cp api:/data/backups/f0_deception-20261214T031500Z.db ./
# then move it to your backup storage, and remove it from the volume:
docker compose -f deploy/docker-compose.yml exec api rm /data/backups/f0_deception-20261214T031500Z.db
```

**Back up `deploy/.env` separately**, and the file `F0_MASTER_KEY_FILE`
names if you use one: it holds `F0_MASTER_KEY` and the other `F0_*`
settings. Without the master key the database was sealed with, its sealed
secrets (captured credentials, alert channel secrets, signing keys,
breadcrumb passwords, cloud decoy secrets) cannot be unsealed,
and the API does not start on it. Keep the two apart: a backup that holds
both protects nothing.

## Restore

For a cold archive, stop the API. Preserve a separate copy of the current
volume, then restore the trusted archive into an empty API data volume
using the matching release image. Keep the database and any WAL and SHM
files from that archive together.

Start the restored release with the
matching master key. For example, with the empty volume mounted by Compose,

```sh
docker compose -f deploy/docker-compose.yml run --rm --no-deps -T --entrypoint tar api \
  -xzf - -C /data < deploy/backups/pre-upgrade-20261214T000000Z.tar.gz
```

For a single online database copy, follow the steps below.

Restoring is done by hand: stop the API, put the backup in place of the
database, remove the old database's `-wal` and `-shm` files, and start
it. The gateway keeps running and holds the events that arrive meanwhile
(`F0_GATEWAY_QUEUE_MAX`, at most an hour each). Each step runs as the
API's user, in the API's image:

```sh
docker compose -f deploy/docker-compose.yml stop api
# a backup still in the volume:
docker compose -f deploy/docker-compose.yml run --rm --no-deps -T --entrypoint sh api \
  -c 'cp /data/backups/f0_deception-20261214T031500Z.db /data/restore.tmp'
# or one from elsewhere, streamed in from the host:
docker compose -f deploy/docker-compose.yml run --rm --no-deps -T --entrypoint sh api \
  -c 'cat > /data/restore.tmp' < ./f0_deception-20261214T031500Z.db
# then, in one step:
docker compose -f deploy/docker-compose.yml run --rm --no-deps -T --entrypoint sh api \
  -c 'rm -f /data/f0_deception.db-wal /data/f0_deception.db-shm && mv /data/restore.tmp /data/f0_deception.db'
docker compose -f deploy/docker-compose.yml start api
```

- The `.env` in place must hold the master key the backup was sealed
  with.
- What happened after the backup is gone: incidents, tokens created since
  (their hits are then ignored), and agents enrolled since, which must
  enroll again (`ARCHITECTURE.md`, agent retirement).
