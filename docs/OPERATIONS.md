# Operations

Run these commands from the repository root. For a first interactive setup, see [Install](INSTALL.md).

## Unattended install

Copy [answers.example.json](https://github.com/ubercylon8/f0_hpot/blob/master/deploy/answers.example.json) outside the checkout and
edit it for the host. Run from the repository root with Node 20 or newer.

```sh
node deploy/install.mjs --answers /path/to/answers.json --dry-run
node deploy/install.mjs install --answers /path/to/answers.json
```

Both commands validate one JSON object and require Docker daemon access,
Compose, Git, OpenSSL, curl and dig. Install Go and make for binary builds.
The installer reports missing prerequisites without prompting, installing
packages or invoking sudo. The dry run **writes** the private environment
file, Caddyfile and any imported certificate files. It skips DNS checks,
downloads, binary builds and launch. A repeated run keeps existing secrets.

| Field | Value |
|---|---|
| `ip` | Gateway IPv4 address, for example `203.0.113.10` |
| `tokenDomain` | Delegated domain, for example `tokens.example.com` |
| `consoleMode` | `private` for loopback or `public` for HTTPS |
| `consoleDomain` | Console DNS name, required for public mode |
| `acmeEmail` | Certificate contact email, required for public mode |
| `mailDomain` | Email-token domain, defaults to `tokenDomain` |
| `tlsMode` | `http` or `import` for the token surface |
| `certPath` | Existing wildcard certificate chain file, required for import |
| `keyPath` | Existing private key file, required for import |
| `smtpPort` | Integer from 1 to 65535, default 2525 |
| `geoip` | Boolean, default true |
| `buildBinaries` | Boolean, default false |
| `dnsWaitSeconds` | Integer from 0 to 3600, default 0. Check immediately and wait up to this long, polling every 30 seconds |
| `oidc` | Optional [single sign-on](SSO.md) object described below |
| `achillesUrl` | Optional HTTPS origin for the f0_csv sidebar link |

Use absolute file paths. Relative paths start at the directory where you
run the command. The optional `oidc` object requires `issuer`, `clientId`,
`clientSecretFile` (a host file containing a single line) and `roleMap`
(for example `admin=manage,viewer=read`). Optional strings are `roleClaim`
(default `roles`), `providerName` (default `your organization`), `scopes`
(default `openid profile email`) and `tokenAuthMethod` (default `basic`,
or `post`). The installer copies the trimmed secret into `deploy/.env`.
Protect both files. To rotate it, remove the `F0_OIDC_CLIENT_SECRET` line
and rerun with the new file. Omitting the object keeps existing settings.

Register the redirect URI printed by the installer. For a private console
use `http://127.0.0.1:8080` through the tunnel so the browser returns to
the same origin. For a public console use `https://` and its DNS name.
Both append `/api/v1/auth/oidc/callback`.

| Exit | Meaning |
|---|---|
| 0 | Finished, including a successful dry run |
| 1 | Installation or prerequisite failed |
| 2 | Invalid arguments or answers. Correct every reported problem and rerun |
| 3 | Launched with DNS records still missing. Add the listed records and run doctor |

If the public console A record is missing, installation checks the API
container's health instead of contacting the console. Once the other
checks pass, it records the version, prints the finish card and exits
with code 3. Add the missing records, then run doctor.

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
  compaction's is retried every minute. Avoid a backup during the first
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
  naming and `--keep` run to their end. The hidden `.f0-backup-*.tmp`
  files of a run killed outright (SIGKILL, the container stopped under it)
  are removed by the next run.
- It refuses to start when the volume has less free space than the
  database's size plus 10 % and 64 MiB (a file system that cannot report
  its free space gets a warning, and the backup is made).
- `--keep <N>` (1 to 365): once the new copy is verified, it removes the
  oldest timestamp-named backups (`f0_deception-<UTC time>.db`) beyond the
  newest N, the new copy among them and never removed. Files named with
  `--out` are never counted or removed, and nothing is removed when the
  backup fails. Nor is a backup modified less than a minute before the run
  started, or since: it may be the new copy of a run that overlaps this
  one (the nightly cron and a manual run), so two overlapping runs can
  leave one backup too many, never none. A backup that cannot be removed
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
files from that archive together. Start the restored release with the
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

## Upgrading

Use `upgrade` to change releases. Running `install` again on a different
revision warns before preflight and continues without an upgrade backup.

Upgrade and doctor read literal values from `deploy/.env`. The last
assignment wins. Matching single or double quotes and trailing comments
are accepted. Use whitespace before a comment. Write plain values for
the gateway IP, token and mail domains, console binding and domain,
ACME email, token TLS mode, SMTP port and GeoIP path. Dollar signs,
backslashes and unmatched quotes in these settings stop the command
before it probes the host. Secret settings are read separately.

Keep a separate secure copy of `deploy/.env` and record your current Git
revision before checking out the new release. Run
`node deploy/install.mjs upgrade` with direct Docker access. It reads the
existing environment, checks Docker and Compose, and takes a verified
[backup](#backups) before updating configuration and rendering Caddy.
It lists added variable names, builds the images, runs Compose up, checks
the API and gateway, and records the new revision in `.installed-version`.
Exit 0 means success. Exit 1 means a step failed. A failed build leaves
the old containers in place.

An unchanged Caddyfile stays in place. Before writing a changed one,
upgrade saves the previous file as `deploy/Caddyfile.before-upgrade`
with mode `0644`. The next change replaces this copy.

A running API with `f0-backup` writes a verified pre-upgrade database
under `/data/backups/`. For a stopped API or an image from before Phase 5,
keep the existing container available. The installer stops the API if
running, mounts its data read-only in the existing image and archives
the volume into `deploy/backups/pre-upgrade-<time>.tar.gz`. It checks for
the database in the archive and restarts an API it stopped, including on
backup failure. Allow space for the entire volume and downtime for the
cold copy. Copy the backup off the host.

Each verified backup has a `pre-upgrade-<time>` name. Neither the online
`.db` nor the cold `.tar.gz` is pruned by `f0-backup --keep`. Move these
copies off the host and manage their retention separately.

During a cold copy, SIGINT, SIGTERM or SIGHUP interrupts the archive.
Upgrade tries to restart the API if it was running, removes the partial
archive and exits 130. Check the recovery message. An API that was
already stopped stays stopped.

### Diagnosing a failed upgrade

The launch check allows 180 seconds for the API and 30 seconds for each
gateway probe. Each attempt gets at most 10 seconds. For a Compose error,
check the step label and exit code, then read `deploy/install.log` (mode
`0600`). The installer redacts known credential values of eight or more
characters. Treat the log as private. API startup diagnostics show
rejected variable names and count hidden lines.

| Failed step | How to respond |
|---|---|
| Host checks or backup | Look for `Nothing was changed.` and, after a restart, `The API was started again.` If no API container exists, start the installed version with `docker compose up -d` from `deploy/`. |
| Configuration or build | The running containers are still the previous version. Save the reported backup path and fix the configuration or build error. |
| Start or health | Check `docker compose ps` and `docker compose logs api` from `deploy/`. The summary mentions the 180-second API wait even if Compose failed earlier or a gateway probe failed. Check the failed step before deciding whether to restore. |

There is no automatic rollback. Check out the reported previous revision
(use your recorded revision if unknown), follow [Restore](#restore) with
the reported backup, then run `node deploy/install.mjs upgrade` again.
For a revision predating this command, rebuild and start that revision
with `docker compose -f deploy/docker-compose.yml up -d --build` instead.
Watch for changes since the backup that a restore would discard.

## Checking an install

Run `node deploy/install.mjs doctor` for a table or append `--json` for
`{ ok, checks }`. Each check has a ten-second limit. The command makes
no changes. Failures give exit 1. Warnings alone leave exit 0.

| Check | Meaning |
|---|---|
| `host.docker` | Docker and Compose respond |
| `host.disk` | Warn below 2 GiB of free space |
| `env.present` | The environment exists and passes the installer guards |
| `env.mode` | Warn unless permissions are 0600 |
| `env.placeholders` | No credential still starts with change-me |
| `env.master_key` | Warn when neither a key nor its file is configured |
| `containers.running` | API, console and gateway run and init-perms exited successfully |
| `api.health` | Docker reports the API healthy |
| `api.status` | Authenticated status through the console works |
| `gateway.http` | HTTP probe uses the first token domain |
| `gateway.dns` | The gateway answers authoritatively with the expected address for every token domain |
| `dns.delegation` | The parent zone supplies the first token domain’s NS referral and glue. Applicable console and mail records are checked too |
| `oidc.discovery` | Discovery reports the configured issuer, or sign-in is unconfigured |
| `backup.recent` | Warn if the API backup directory has no database newer than seven days |
