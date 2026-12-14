# f0_hpot — production deployment (single host)

## One command

```sh
node deploy/install.mjs
```

A zero-dependency TUI that walks the whole deployment. "Zero-dependency"
means it imports only Node builtins — no `pnpm install` on a fresh clone —
but **Node.js ≥ 20 does have to be on the host**, since the installer is a
Node script and cannot bootstrap its own runtime. It handles the rest:
preflight (with **automatic dependency installation** on Debian/Ubuntu — it
offers the exact `apt-get` command before running it) → questions → secrets
→ DNS records (verified) → binaries/GeoIP → `docker compose up` → health
checks → first-run card with the console URL and recovery instructions.

Flag: `--dry-run` (write `.env` + `Caddyfile`, stop before compose up).
Re-running the installer asks the questions again and keeps every existing
secret and every line of `.env` it does not own. To rotate a token, delete its
line from `.env` and run the installer again; it never regenerates
`F0_MASTER_KEY`.

`deploy/.env.example` holds no credential: `F0_ADMIN_TOKEN`,
`F0_INTERNAL_SECRET` and `F0_ENROLLMENT_TOKEN` are empty there, and
`docker compose up` refuses to start without the first two. If you write
`.env` by hand, generate each with `openssl rand -hex 32`. A token whose
value begins `change-me` (what an earlier example shipped) is public: the
installer treats it as missing, generates a real one and says so, and the
API and the gateway refuse to start with one. A token line in any form
Compose reads (indented, `export NAME=value`, spaces around `=`, quoted)
is understood and kept as it is; a line that names a token in a form
Compose would not read (`NAME: value`) stops the installer before it
writes anything, since it would otherwise generate a second token beside
yours.

Run it as your own account (a regular user; it uses sudo where it needs to).
Running the whole installer as root is supported only when `deploy/` and
every directory above it are not writable by uid 1000 (see "Unprivileged
services"). Preflight verifies docker
*daemon access* (not just the binary): if your user can't reach the
socket it offers to add you to the docker group (effective next login)
and finishes the current run through sudo; if the daemon isn't running
it offers `systemctl enable --now docker`.

## Unattended install

Copy [answers.example.json](answers.example.json) outside the checkout and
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
| `oidc` | Optional [single sign-on](../docs/SSO.md) object described below |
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

## Upgrading

Keep a separate secure copy of `deploy/.env` and record your current Git
revision before checking out the new release. Run
`node deploy/install.mjs upgrade` with direct Docker access. It reads the
existing environment, checks Docker and Compose, and takes a verified
[backup](#backups) before updating configuration and rendering Caddy.
It lists added variable names, builds the images, runs Compose up, checks
the API and gateway, and records the new revision in `.installed-version`.
Exit 0 means success. Exit 1 means a step failed. A failed build leaves
the old containers in place.

A running API with `f0-backup` writes a verified pre-upgrade database
under `/data/backups/`. For a stopped API or an image from before Phase 5,
keep the existing container available. The installer stops the API if
running, mounts its data read-only in the existing image and archives
the volume into `deploy/backups/pre-upgrade-<time>.tar.gz`. It checks for
the database in the archive and restarts an API it stopped, including on
backup failure. Allow space for the entire volume and downtime for the
cold copy. Copy the backup off the host.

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
| `gateway.http` | HTTP probe gets an expected status |
| `gateway.dns` | The gateway answers authoritatively with the expected address |
| `dns.delegation` | A public resolver sees the required records |
| `oidc.discovery` | Discovery reports the configured issuer, or sign-in is unconfigured |
| `backup.recent` | Warn if the API backup directory has no database newer than seven days |

## What the installer asks

| Question | Used for |
|---|---|
| Public IP (auto-detected) | `GATEWAY_PUBLISH_IP`, `F0_GATEWAY_IP` (A-record answers) |
| Token base domain | attacker-facing token URLs + the DNS zone the gateway answers |
| Console exposure | `private` (loopback, `ssh -L`) or `public` (ACME TLS, needs FQDN + email) |
| Email-token domain | `F0_MAIL_DOMAINS` (MX target) |
| Token-surface TLS | `http` (default) / `import` your wildcard cert |
| SMTP port | email-token ingest (default 2525; 25 if no MTA) |
| GeoIP download | DB-IP city-lite (~62MB, optional, enables the world map) |
| OIDC provider | Optional sign-in through your organization |
| ProjectAchilles | Optional HTTPS console origin |
| Binary build | cross-compile all 5 agent platforms with Go (optional) |

Secrets (`F0_ADMIN_TOKEN`, `F0_INTERNAL_SECRET`, `F0_ENROLLMENT_TOKEN`,
and for a new install `F0_MASTER_KEY`)
are generated for you and written to `deploy/.env` (mode 600). Read the admin
token securely from that file. Sign in with it and
create an access key with a role for each person (Settings), then keep the
admin token for recovery. The compose file requires `F0_ADMIN_TOKEN` and
`F0_INTERNAL_SECRET`, so this deployment never runs in open mode (an API
with no admin token, no internal secret and no access key refuses to start
unless `F0_OPEN_MODE=1`).

Every run of the installer asks the questions again and keeps the secrets
already in `deploy/.env`, and every line of it the installer does not
write. To rotate `F0_ADMIN_TOKEN`, `F0_INTERNAL_SECRET` or
`F0_ENROLLMENT_TOKEN`, delete its line and run the installer again. Never
delete `F0_MASTER_KEY`.

`F0_MASTER_KEY` encrypts the secrets the API stores. The installer writes it
once, for a new install, and never changes or adds one on an existing `.env`:
a database sealed under a key that is then replaced cannot be read. An
existing install without one is told so and stays unencrypted until you add
one (see "Encrypting secrets at rest" in `CHANGELOG.md`). It is never printed.
**Back the `.env` up separately from the database**: a backup that holds both
protects nothing.

The Caddyfile sends `Content-Security-Policy`, `X-Content-Type-Options`,
`X-Frame-Options`, `Referrer-Policy` and `Permissions-Policy` for the console,
and `Strict-Transport-Security` (one year) on the HTTPS site only.

## DNS records (the installer prints and verifies these)

```text
A    ns1.<token-domain>    → <your-ip>        # glue: gateway nameserver address
NS   <token-domain>        → ns1.<token-domain>  # delegates the token zone to the gateway
MX   <mail-domain>         → ns1.<token-domain>  (priority 10)  # only when mail-domain sits outside the token zone
A    <console-domain>      → <your-ip>        # only for public console
```

No wildcard `A` record — once the `NS` record is live the gateway's own DNS
server answers every name under the delegated zone itself, so a wildcard at
the parent would just be occluded by the delegation and do nothing. NS
values must be hostnames, not IPs. See `docs/INSTALL.md` § "DNS: delegation,
not a record in your existing zone" for the full explanation of why a plain
record in an existing zone can't work here.

Verification queries the parent zone's authoritative nameserver directly,
not a recursive resolver: 8.8.8.8 is used only to find *which* nameserver
is authoritative for the parent zone, then every record check goes straight
to it — a recursive lookup would instead follow the (not-yet-live)
delegation to the gateway and fail. Retries with retry/skip/abort.

## Signing prerequisites

The API image ships `openssl` and `osslsigncode`, so release-manifest signing
and Authenticode code signing work on a fresh install — nothing to install by
hand. `GET /api/v1/status` reports which host-dependent actions are available
(`capabilities`), and the console disables the ones that are not, with the
reason. `build binaries` stays unavailable in the container image by design:
it needs the Go toolchain and the agent source, which the runtime image does
not carry — build releases on a host checkout instead.

## Topology

| Surface | Exposure | Ports |
|---|---|---|
| Gateway (attacker reach-back) | public IP | 80/tcp (HTTP triggers), 53/udp (DNS), SMTP |
| Token TLS (`import`) | public IP | 443/tcp |
| Console + API proxy | loopback (default) or public | 8080 (private) / 443 (public; TLS-ALPN ACME — the gateway owns :80, so use `https://` explicitly) |
| API | internal only | — |

Private console access: `ssh -L 8080:127.0.0.1:8080 <user>@<host>` →
`http://localhost:8080`.

## The proxy's fixed address (`F0_TRUSTED_PROXIES`)

Caddy (the `console` service) sits in front of the API for every console
request, and in front of the gateway for HTTPS token hits when
`TOKEN_TLS_MODE` is `import`. Without help, both would see Caddy's address
as every client's: the API's rate limit would put the whole console and every
agent in one bucket, and every HTTPS token hit would share one source IP.

So the compose network has a fixed subnet (`F0_COMPOSE_SUBNET`, default
`172.28.0.0/24`), Caddy has a fixed address in it (`F0_PROXY_IP`, default
`172.28.0.10`), and compose sets `F0_TRUSTED_PROXIES` to that one address on
the api and gateway. Only a request whose TCP peer is that address has its
`X-Forwarded-For` believed; the gateway takes the right-most entry that is
not itself trusted. From anyone else the header is ignored — it is
attacker-controlled.

- Trust the proxy's address alone, never the subnet. The gateway's port 80
  is published straight onto the same network, and under some Docker setups
  a direct client's peer address is the bridge address: trusting the network
  would let that client forge its source.
- Change `F0_COMPOSE_SUBNET` and `F0_PROXY_IP` together, and only if the
  default subnet collides with a network the host already has; the address
  must lie inside the subnet.
- On the API the same setting decides whether the console's session cookie
  is marked `Secure` (from `X-Forwarded-Proto`) and which host the
  cross-site check compares a request's `Origin` with (`X-Forwarded-Host`).
  Behind a proxy of your own, set it to that proxy's address.

**A proxy of your own in front of the console must not send its own
`Authorization` header on to the API.** The API takes an `Authorization`
header, when there is one, as the caller's credential and then does not
read the session cookie. A proxy that asks for HTTP basic authentication
and forwards that header therefore makes every console call answer `401`,
however the user signed in. Strip it at the proxy. In Caddy:

```
reverse_proxy 127.0.0.1:8080 {
	header_up -Authorization
}
```

API clients that send a bearer access key need that header to arrive: give
them a route that does not pass through the basic-auth proxy, or do not
strip it for them.

**Upgrading an existing deployment:** the fixed subnet and address are a
change to the compose network, which `up -d` does not apply to a network
that already exists. Recreate it once:

```sh
docker compose -f deploy/docker-compose.yml down
docker compose -f deploy/docker-compose.yml up -d --build
```

`down` keeps the named volumes (the database, Caddy's certificates); it
removes the containers and the network only. After that, ordinary upgrades
are `up -d --build` again.

## Unprivileged services

Every service runs as uid and gid 1000 (the user each image declares) and
holds no capability, not even in its bounding set, with `no-new-privileges`
set. A host account with uid 1000 therefore has the same uid as every
service process (see the security notes).

**Building the images** needs BuildKit, the default builder of current
Docker (the `Dockerfile` uses `COPY --chmod`), and installs exactly the
dependencies in `pnpm-lock.yaml` (`pnpm install --frozen-lockfile`): a
build from a checkout whose lock file does not match its `package.json`
files fails rather than resolving new versions.

**Low ports.** The gateway (80, 53 and the SMTP port, 25 if you chose it) and
Caddy (443) bind their ports as uid 1000 because the compose file sets
`net.ipv4.ip_unprivileged_port_start=0` in their own network namespace. That
needs a daemon that allows `net.*` sysctls in a container's network
namespace (Docker's `docker run` reference: they are namespaced, and not
allowed with `--network=host`; Docker Engine 20.10.0 added such a default
for unprivileged ports) and a kernel that has the setting: check that
`/proc/sys/net/ipv4/ip_unprivileged_port_start` exists on the host. Without
it the containers do not start, and `up` reports
`OCI runtime create failed: … open sysctl net.ipv4.ip_unprivileged_port_start file: … No such file or directory`
(or `… not allowed in host network namespace` under host networking). A
service that came up without the setting would log
`listen EACCES: permission denied 0.0.0.0:80`. Under rootless Docker the host
side of a published port below 1024 also needs, per Docker's rootless
documentation, `CAP_NET_BIND_SERVICE` on `rootlesskit` or
`net.ipv4.ip_unprivileged_port_start=0` on the host itself.

**init-perms.** A one-shot service runs before the api and console: it gives
the api's data volume, `deploy/release-bin`, `deploy/certs` and Caddy's data
and config volumes to uid 1000, then exits. It runs as root with `CHOWN` and
`DAC_READ_SEARCH` only, no network and a read-only root file system, changes
only what is not 1000's yet, and on every start after the first finds
nothing to change. It never descends through a symbolic link and changes a
link itself rather than its target. Before changing an entry it enters the
entry's directory and checks that the directory resolves to the path it
listed, so a directory on the way that was replaced by a link after the
listing stops the run, with nothing more changed. Not detected: a real
directory renamed into the place of a listed one (it resolves to the same
path; doing that needs write access to both parent directories on the same
file system, which is the same as being able to put it there before the run,
when it would have been handed over anyway), and a replacement in the instant
between the check and the change. Either can only give something inside the
directories it mounts to uid 1000. `docker compose ps -a`
shows it as `exited (0)`: that is expected. If it cannot hand something over
it exits non-zero, the api and console do not start, and
`docker compose -f deploy/docker-compose.yml logs init-perms` names the path.

**Upgrading from a version that ran as root:** the first start after the
upgrade changes the owner of the data volume, Caddy's volumes,
`deploy/release-bin` and `deploy/certs` on the host to uid 1000, and they stay
so. Your own account (unless it is uid 1000) can then no longer write to
those directories: change them with `sudo`, or let the installer do it. A
re-run of the installer places the imported certificate and key and the
agent binaries through the `init-perms` image, run as uid 1000 with every
capability dropped and none added (its effective and bounding sets are
empty), no network, a read-only root file system, and only the one directory
it writes to mounted; the data goes in on standard input. It uses the same
`docker` (or `sudo docker`) as everything else, so run the installer as
your own account: it needs no root of its own for these two directories.
Files put into those directories as root are handed over at the next `up`.

**Security notes:**

- A host account with uid 1000 has the same uid as every service process,
  and those processes hold no capabilities that set them apart: treat such
  an account as having full control of the deployment. It can read and
  write the data volume, `deploy/certs` (an imported TLS private key
  included) and `deploy/release-bin` (the agent binaries the console
  serves), read the services' environment, which holds the master key,
  the admin token and the internal secret, and signal the services. Make
  sure no interactive or shared account on the host has uid 1000:
  `getent passwd 1000` prints nothing when none does. Where one must
  exist, at least keep token TLS on `http` instead of importing a key.
- The installer writes into `deploy/certs` and `deploy/release-bin` without
  ever acting on a name it did not just create, but it does not guard
  against `deploy/` itself, or a directory above it, being swapped. That is
  only possible for an account that can write `deploy/` or a directory
  above it, which uid 1000 cannot on an ordinary checkout. Run the whole
  installer as root only when that holds (`ls -ld` each of them: none owned
  by uid 1000 nor writable by its group or by all).
- The imported key is written 0600 and the certificate 0644, whatever the
  modes of the files you pointed the installer at.
- Copy files into `deploy/certs`, never hard-link them: a hard link is the
  same file, and the next start would give the original to uid 1000 too.
- Under a rootless daemon, uid 1000 in the containers is a subordinate uid on
  the host: the host-side owner of those directories and volumes is that
  uid, not 1000. Not exercised.
- **userns-remap is not supported as installed.** With it, root in
  `init-perms` is a subordinate uid, and the kernel lets it change the owner
  only of files whose host owner is inside the daemon's uid map; the
  installer creates `deploy/release-bin` and `deploy/certs` as your account,
  which is outside it, so `init-perms` fails on them and nothing starts. If
  you use userns-remap, create those two directories before the first start,
  owned by the host uid and gid that container uid and gid 1000 map to (the
  start of the remap user's range in `/etc/subuid` and `/etc/subgid`, plus
  1000), for example
  `sudo install -d -o $((SUBUID_START + 1000)) -g $((SUBGID_START + 1000)) deploy/release-bin deploy/certs`.
  The installer then writes into them through the `init-perms` image. This
  has not been exercised.

## Operations

```sh
docker compose -f deploy/docker-compose.yml logs -f     # follow logs
docker compose -f deploy/docker-compose.yml up -d --build  # rebuild after upgrades
docker compose -f deploy/docker-compose.yml ps          # the api's health
```

The API's health is shown by `ps` (and waited for by `up -d --wait`): the
check asks `GET /api/v1/status` inside the container every 30 s and counts
any answer below 500 as healthy (`401`, as it sends no key). It is
informational: Docker does not restart an unhealthy container, and the
gateway and the console do not wait for it (the gateway queues its events
while the API is away). The first start after an upgrade may run
migrations before the API listens; the check allows it 120 s.

### Backups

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

### Restore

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

Generated artifacts (`deploy/.env`, `Caddyfile`, `certs/`, `data/`,
`release-bin/`, `backups/`, `.installed-version`, `install.log`) are gitignored.
