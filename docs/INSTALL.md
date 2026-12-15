# Installation Guide

Two paths: **local testing** (no root, no public domain — runs in minutes)
and **production** (public VPS with real DNS).

---

## Option A: Local test installation (recommended first)

Use an isolated test machine. The API and gateway listen on all interfaces
and this example enables unauthenticated access. Keep the listeners off
shared networks. DNS and email tokens need extra steps noted below.

### Prerequisites

- Node.js ≥ 22 + pnpm (`npm i -g pnpm`)
- Go ≥ 1.26.5 (only for the agent; the version `agent/go.mod` declares)

### 1. Build

```sh
git clone https://github.com/ubercylon8/f0_hpot && cd f0_hpot
pnpm install
pnpm build            # builds api, gateway, web, mcp
(cd agent && go build -o /tmp/f0-deception-agent .)
```

### 2. Start the platform

Use distinct shells, or append `&`:

```sh
# Terminal 1 — API (console backend) on :18443
F0_OPEN_MODE=1 F0_API_PORT=18443 F0_DB_PATH=/tmp/f0-demo.db \
F0_ENROLLMENT_TOKEN=bootstrap-test-123 \
F0_GATEWAY_ORIGIN=http://localhost:18080 \
F0_TOKEN_DOMAINS=localhost,tokens.example.com \
pnpm --filter @f0/deception-api dev

# Terminal 2 — Gateway on :18080 (HTTP triggers) + :15353/udp (DNS)
F0_API_BASE_URL=http://127.0.0.1:18443 \
F0_HTTP_PORT=18080 F0_DNS_PORT=15353 \
F0_TOKEN_DOMAINS=localhost,tokens.example.com \
F0_GATEWAY_ORIGIN=http://localhost:18080 \
pnpm --filter @f0/deception-gateway dev

# Terminal 3 — Console (Vite dev server) on :5173
F0_API_PORT=18443 pnpm --filter @f0/deception-web dev
```

Then open <http://localhost:5173>.

> **Five things this block gets wrong if you trim it:**
>
> - **`F0_OPEN_MODE=1` is what lets this API start.** An API with no
>   `F0_ADMIN_TOKEN`, no `F0_INTERNAL_SECRET` and no access key refuses to
>   start unless that variable is set; with it, the console and API need no
>   sign-in and the API logs a warning at every start. Use it only on a
>   machine nothing else can reach. Creating an access key, or setting
>   either variable, ends open mode; the first key created must be an
>   admin key.
>
> - **`F0_API_PORT` is not optional on the API.** Without it the server binds
>   its default `:8443`, and every other command here — the gateway's
>   `F0_API_BASE_URL`, the `$F0` exports below — points at `:18443` and finds
>   nothing listening.
> - **The console has to be the Vite dev server, not a static file server.**
>   `apps/web/index.html` loads `/src/main.tsx`, which no browser can execute;
>   serving the directory statically renders a blank page. Vite also proxies
>   `/api` to `F0_API_PORT`, so that variable has to match the API's port here
>   too — without the proxy the console loads but every request 404s.
> - **`F0_ENROLLMENT_TOKEN` has to be set before step 3.** It is the
>   credential `--enroll bootstrap-test-123` presents; unset, enrollment is
>   rejected.
> - **`localhost` must come first in `F0_TOKEN_DOMAINS`.** The API builds
>   every artifact URL from the first entry, so any other order produces
>   tokens pointing at a name you cannot reach from this machine.

### 3. Enroll an agent + deploy honeypots

```sh
export F0=http://localhost:18443
curl -s $F0/api/v1/agents   # empty until you enroll

# enroll (one-shot; saves identity to ~/.f0-deception/)
/tmp/f0-deception-agent --server $F0 --enroll bootstrap-test-123

# deploy sensors via the console (Agents tab → sensor editor),
# or via API. Leave token_id out: the API mints one honeypot token per
# sensor, memoed "<host> · <kind>", so there is no token to create first.
AID=$(curl -s $F0/api/v1/agents | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["id"])')

curl -s -X PUT $F0/api/v1/agents/$AID/sensors -H 'content-type: application/json' -d '{
  "sensorsVersion": 0,
  "sensors": [
    {"kind":"ssh","enabled":true,"config":{"port":12222}},
    {"kind":"http_login","enabled":true,"config":{"port":18081}},
    {"kind":"smb","enabled":true,"config":{"port":1445}},
    {"kind":"rdp","enabled":true,"config":{"port":13389}}
  ]}'

/tmp/f0-deception-agent    # run the agent (foreground)
```

On later saves, send the `sensorsVersion` returned by the previous save.
Omitting it gives `400 sensors_version_required`.

> Set `token_id` explicitly only when you want several sensors reporting
> against one shared token — create a `honeypot`-type token for that and
> paste its id. A supplied id must name an **active** token or the whole save
> is rejected, which is deliberate: a sensor pointed at a revoked or
> mistyped token would swallow every detection it makes.
>
> Honeypot sensors can be saved as soon as the agent is enrolled. A token
> deployment, a `planted_credential` sensor or a breadcrumb waits for the
> agent's first heartbeat, which carries its host-write record: before it
> the API answers `409 agent_too_old`.

### 4. Fire a test attack

```sh
# SSH honeypot
ssh -p 12222 admin@127.0.0.1          # any password → captured

# HTTP login honeypot
curl -s "http://127.0.0.1:18081/?user=admin&pass=hunter2"

# SMB: any scanner, or smbclient against 127.0.0.1:1445
smbclient -L //127.0.0.1 -p 1445 -U alice%x
# RDP: a standard client; FreeRDP's NLA logon is captured
xfreerdp3 /v:127.0.0.1:13389 /u:alice /p:x /cert:ignore +auth-only
```

Open the console → **Incidents** appear within seconds.

### Notes per token type (local mode)

| Token | Works locally? | Notes |
|---|---|---|
| http_login, ssh, smb honeypots | ✅ | fully functional on high ports |
| rdp honeypot | ✅ | reports each connection request and captures a CredSSP (NLA) logon; exercised with FreeRDP, not `mstsc` (`docs/AGENT-GUIDE.md`, "The `rdp` sensor") |
| cloned_website | ✅ | clone any public page; a page on `localhost` or a private address is refused unless the API runs with `F0_CLONE_ALLOW_PRIVATE=1` |
| pdf_doc | ✅ | generates fine |
| aws_keys, azure_config | ❌ | the token and its readme are made, but its Terraform module, and arming it, are refused (`409 gateway_origin_not_https`): the cloud posts each event to the gateway's public `https` origin (`F0_GATEWAY_ORIGIN`), which `http://localhost:18080` is not, and that origin's host must also be one of `F0_TOKEN_DOMAINS` (`409 gateway_origin_not_token_domain`). See `docs/TOKEN-TYPES.md`, "Cloud decoys" |
| ad_account, winlog sensor | ❌ | the token and its two PowerShell scripts are made, but the scripts need an Active Directory domain, and an enabled `winlog` sensor is saved only for a Windows agent (`400 winlog_windows_only`), and it is meant to read a domain controller's Security log. See `docs/TOKEN-TYPES.md`, "`ad_account`" |
| dns | ⚠️ | gateway listens on :15353/udp — test with `dig -p 15353 @127.0.0.1 <id>.tokens.example.com` |
| email | ❌ | needs production MX |

---

## Option B: Production VPS

### Prerequisites

- A public domain (e.g. `tokens.example.com`) — delegated by NS record to
  the gateway, not just an A record inside your existing DNS (see
  "DNS: delegation, not a record in your existing zone" below)
- Ports: the **gateway** owns `:80/tcp` (HTTP token reach-backs — needs
  raw source IPs, so it can't sit behind a proxy) and `:53/udp` (DNS
  tokens), plus an SMTP ingest port for email tokens (default `2525`,
  configurable — see "Mail-server coexistence" below). The **console**
  is `:443` only (or loopback `:8080` in private mode) — see
  `deploy/docker-compose.yml`.
- **Node.js ≥ 20 on the host** — to run the installer, which is a Node
  script and therefore the one dependency it cannot install for you. `node
  -v` has to print v20 or newer; Debian/Ubuntu's `nodejs` package is
  sometimes older than that, in which case install from
  [NodeSource](https://github.com/nodesource/distributions) or `nvm` first.
  Nothing else on the host needs Node: the platform runs on the Node 22
  baked into the container images. (The bare-metal path below skips the
  installer, but then needs Node 22 + Go on the host proper.)
- Docker + Docker Compose — the installer checks for these and offers to
  install them on Debian/Ubuntu. For a bare-metal install instead (no
  Docker), you need Node 22 + Go on the host and run the services directly;
  see "Bare metal" below.

### Automated install (recommended)

```sh
git clone https://github.com/ubercylon8/f0_hpot && cd f0_hpot
node deploy/install.mjs
```

> `node: command not found`? Install Node.js ≥ 20 first — see Prerequisites
> above. The installer is a Node script, so it is the only dependency it
> cannot bootstrap for you; it installs the rest (Docker, `dig`, `openssl`)
> itself on Debian/Ubuntu.

This is a zero-dependency TUI (`deploy/install.mjs`) — zero dependencies
meaning it imports only Node builtins, so it runs on a fresh clone with no
`pnpm install` beforehand. It drives the whole deployment in phases:

1. **Preflight** — checks for `docker`, the compose plugin, `git`,
   `openssl`, `curl`, `dig` (offers to `apt-get install` anything missing
   on Debian/Ubuntu), then verifies **docker daemon access**, not just
   that the binary exists: if the daemon isn't running it offers
   `systemctl enable --now docker`; if your user can't reach the socket
   (not root, not in the `docker` group) it offers to add you to the
   group (effective next login) and runs the rest of *this* install
   through `sudo` either way.
2. **Questions** — public IP (auto-detected), token base domain, console
   exposure (`private`: loopback + `ssh -L`, or `public`: ACME TLS),
   email-token (MX) domain, token-surface TLS mode (`http` default, or
   `import` a wildcard certificate and key for the token domain), SMTP ingest
   port (default `2525`), whether to download the GeoIP city database,
   and whether to cross-compile agent binaries for all 5 platforms.
3. **Secrets & config** — generates `F0_ADMIN_TOKEN`, `F0_INTERNAL_SECRET`,
   `F0_ENROLLMENT_TOKEN` into `deploy/.env` (mode 600, preserved across
   re-runs: an existing `.env` is updated in place, its other lines are kept,
   and `F0_MASTER_KEY` is generated only for a new install and never changed;
   to rotate a token, delete its line and run the installer again), and renders `deploy/Caddyfile` from
   `deploy/Caddyfile.template`.
4. **DNS records** — prints the exact records to create and then verifies
   them by querying the *parent* zone's authoritative nameserver directly
   (not a recursive resolver, and not 8.8.8.8) — a recursive lookup would
   follow the delegation to a gateway that isn't running yet and fail
   spuriously. Retries until the records are visible, or lets you skip.
5. **Binaries & GeoIP** — cross-compiles agent binaries and/or fetches the
   DB-IP city-lite database, if you asked for them.
6. **Launch & health checks** — `docker compose up -d --build`, then
   confirms the API answers through the console proxy, the gateway serves
   HTTP on the public IP, and the gateway's DNS actually answers
   authoritatively for the token zone. Every service runs as uid 1000 and
   holds no capabilities; the gateway and Caddy bind ports 25, 53, 80 and
   443 through the `net.ipv4.ip_unprivileged_port_start` sysctl the compose
   file sets, which the host's kernel and Docker daemon must allow (see
   `deploy/README.md`, "Unprivileged services", for the check and what the
   failure looks like). A one-shot `init-perms` service runs first, gives
   the data volume, Caddy's volumes, `deploy/release-bin` and
   `deploy/certs` to uid 1000, and exits: `exited (0)` in
   `docker compose ps -a` is expected. On the first start after upgrading
   from a version that ran as root, this changes the owner of those
   volumes and host directories to uid 1000 for good; your own account then
   needs `sudo` (or the installer, which writes through the `init-perms`
   container) to change them. Run the installer as your own account: it
   writes those two directories through docker (with sudo if needed).
   Running the whole installer as root is supported only when `deploy/` and
   every directory above it are not writable by uid 1000. On a host where uid 1000 is another person's
   account, that person can read an imported TLS private key and replace
   the agent binaries: run on a host where uid 1000 is you or nobody, or use
   the built-in certificate modes. Under rootless Docker the host-side owner
   is a subordinate uid; userns-remap is not supported as installed (see
   `deploy/README.md` for what to create first if you use it). Copy, never
   hard-link, files into `deploy/certs`.
7. **Done** — prints the console URL and, with single sign-on, the provider
   redirect URI. Read the admin and enrollment tokens securely from
   `deploy/.env`.

Flag: `--dry-run` (writes `.env` + `Caddyfile`, stops before `compose up`).

### Unattended install

Copy [the example answers](https://github.com/ubercylon8/f0_hpot/blob/master/deploy/answers.example.json), edit the JSON
and run `node deploy/install.mjs --answers /path/to/answers.json`.
Add `--dry-run` to write configuration without launching. The installer
asks about optional OIDC and ProjectAchilles in interactive mode. See
[all fields and exit codes](OPERATIONS.md#unattended-install).
Exit 3 means the stack launched with DNS records still outstanding.

### Upgrading

Record the old revision and save the environment file securely. Check out
the new release and run `node deploy/install.mjs upgrade`. It verifies a
backup before rebuilding. Older images need a brief API stop for the cold
copy. See [Upgrading](OPERATIONS.md#upgrading) for manual recovery.

### Checking an install

Run `node deploy/install.mjs doctor` for read-only checks or add `--json`
for automation. A failed check returns exit 1. See the
[check list](OPERATIONS.md#checking-an-install).

### TLS: shipped, not something you add

The production compose (`deploy/docker-compose.yml`) already runs Caddy
with ACME for the console — you do not need to put your own reverse proxy
in front of it. The compose file states the reasoning directly: *"No :80
publish — the gateway owns public :80 for token reach-backs (source IPs
must arrive unproxied); the console cert uses the TLS-ALPN-01 challenge,
which needs only :443."* The installer renders Caddy's config for you
(`deploy/Caddyfile`, from `deploy/Caddyfile.template`) based on your
console-exposure and token-TLS answers; don't hand-edit it, re-run the
installer instead.

If you skip Docker Compose entirely (bare metal, below), there's no Caddy
container — put a reverse proxy (Caddy/Nginx) in front of the API/console
yourself for TLS.

### Bare metal

Same as local, but run services under systemd with the standard ports,
`F0_TOKEN_DOMAINS` set to your domain, and your own reverse proxy + TLS in
front of the console/API (see above — this path doesn't get Caddy for
free).

### Mail-server coexistence

Internet SMTP senders always deliver to port 25, no matter what the MX
record says (RFC 5321) — so a host that will actually receive real
`email` token triggers from the Internet needs port 25 free. The
installer defaults the gateway's SMTP ingest port to `2525` precisely
because a VPS often already runs a mail stack (Postfix, Mail-in-a-Box,
etc.) bound to `:25`, and colliding with it would break both. If you want
`email` tokens to fire from real Internet mail, you have two options:
stop/move the existing MTA and answer `25` at the installer's SMTP-port
prompt (`F0_SMTP_PORT`, also the `docker-compose.yml` port mapping), or
accept that at the default `2525` the address only works for senders you
point at that port directly (manual testing, not real inbound mail).

### DNS: delegation, not a record in your existing zone

The token domain must be **delegated** to the gateway by an `NS` record —
adding the token domain as a plain record inside your existing DNS zone
does not work, because the gateway needs to be *authoritative* for every
name under it (it answers arbitrary token-id subdomains it has never seen
before). Concretely:

```
NS <token-domain>     → ns1.<token-domain>      # the delegation itself
A  ns1.<token-domain> → <gateway-ip>             # glue: the NS needs an address
```

NS values must be hostnames, not IPs (some DNS panels reject an IP there
with "Invalid value"). No wildcard `A` record is needed or wanted — the
gateway's own DNS server answers every name under the delegated zone, so
adding one at the parent would just be occluded by the delegation anyway.
Once the zone is delegated, any other record you might add at or below
that name in the *parent* zone (wildcard `A`, `MX`) is invisible to
resolvers — the parent answers with a referral, not the record, and the
child (gateway) answers instead.

### Production checklist

- [ ] Set `F0_TOKEN_DOMAINS` and `F0_GATEWAY_ORIGIN` consistently. For
  cloud decoys (`aws_keys`, `azure_config`), `F0_GATEWAY_ORIGIN` must be a
  bare `https` origin (no path) whose host is one of `F0_TOKEN_DOMAINS`
  exactly; otherwise their module and arming are refused `409`. The
  installer sets `https://<token domain>`, or `http://` when
  `TOKEN_TLS_MODE` is `http`.
- [ ] Delegate the token zone as described above; verify it resolves
  (the installer's DNS phase does this against the parent's authoritative
  nameserver, so it doesn't need to wait for propagation)
- [ ] Email tokens: if the mail domain is the (delegated) token domain, no
  MX record is needed — senders fall back to the gateway's A answer
  (implicit MX). Set `MX <mail-domain> → ns1.<token-domain>` only for a
  mail domain outside the token zone. Decide port 25 vs 2525 per the
  mail-server coexistence note above
- [ ] TLS is handled by the shipped Caddy service when using Docker
  Compose; bare-metal installs need their own reverse proxy + TLS
- [ ] Enroll agents with the *production* API URL
- [ ] Configure alert channels (SIEM tab) before planting decoys
- [ ] Active Directory decoys (`ad_account`): every domain controller
  audits, success and failure, "Audit Kerberos Authentication Service",
  "Audit Kerberos Service Ticket Operations", "Audit Credential
  Validation" and "Audit Logon" (Advanced Audit Policy Configuration), or
  nothing is logged and nothing is reported; and every domain controller
  runs an agent with a `winlog` sensor listing the decoys
  (`docs/AGENT-GUIDE.md`, "The `winlog` sensor")
- [ ] Check that Settings → Security says "Encrypted". A new install has a
  master key (`F0_MASTER_KEY` in `deploy/.env`); an existing one is
  encrypted as `CHANGELOG.md`, "Encrypting secrets at rest", describes.
  Keep a copy of the key, and keep it out of the database backups: the API
  will not start without it, and a backup holding both protects nothing
- [ ] Set up [single sign-on](SSO.md) for people or issue individual keys.
  Give each integration a separate expiring [access key](API.md) with the
  least privilege it needs. Keep `F0_ADMIN_TOKEN` for recovery.
  **Settings → Security** shows when it was last used.
- [ ] Decide how long to keep captured credentials, incidents and the audit
  log (`F0_CREDENTIAL_RETENTION_DAYS`, default 30;
  `F0_INCIDENT_RETENTION_DAYS`, default 0 = keep;
  `F0_AUDIT_RETENTION_DAYS`, default 365). Each must be a whole number of
  days, 0 or more (`0` keeps); anything else (`30d`, `-1`) stops the API at
  start with `<variable> must be a whole number of days, 0 or more (0 keeps
  everything).` Take a backup before you turn incident retention on
  (`docker compose -f deploy/docker-compose.yml exec api f0-backup --out
  before-retention.db`, see [Backups](OPERATIONS.md#backups)): the
  settings are read when the API starts, so it takes a restart, and right
  after that start the sweep deletes every overdue incident, with its
  alerts and captured values, in one run. That cannot be undone
- [ ] Size the disk and memory (next section), schedule `f0-backup`, and
  copy its files off the host
- [ ] Console headers: the generated Caddyfile sends a content security
  policy, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer` and a `Permissions-Policy` for the
  console, and HSTS for a public one. A bare-metal install behind your own
  proxy must send the same headers itself
- [ ] Review `docs/USER-GUIDE.md` § Legal before deploying honeypots

### Sizing

Every figure here was measured, on the reference machine of
[`docs/PERFORMANCE.md`](PERFORMANCE.md#reference-machine) (NVMe SSD), or
derived from those measurements as shown; the worked example is
arithmetic on them, not a run.

**Disk, per incident** ([Workers, heartbeats,
growth](PERFORMANCE.md#workers-heartbeats-growth)): 20,000 events sent
through the gateway, with three alert channels enabled.

| what | bytes per incident | how long it stays |
|---|---|---|
| the incident and its share of the incident groups, indexes included | 1,047 | until `F0_INCIDENT_RETENTION_DAYS` (default: for ever) |
| the alert throttle's rows | 111 | counted here as staying |
| the alert and its deliveries to three channels | 2,232 | 7 days (the outbox's retention) |

The seeded estate of the performance harness agrees: its 1,000,000
incidents take 985,001,984 bytes and their 172,756 groups 62,857,216
bytes, 1,048 bytes an incident together ([Sizing and backup](PERFORMANCE.md#sizing-and-backup-phase-5-part-2-task-4); method below). Fewer channels,
or hits the throttle folds into a digest, write fewer alert rows.

**Disk, per token and per agent** ([Sizing and backup](PERFORMANCE.md#sizing-and-backup-phase-5-part-2-task-4)), measured on the seeded estate
(10,000 tokens of all 17 types, 1,000 agents with five sensors each,
1,000,000 incidents over a year; `scripts/bench/README.md`):

| what | measured | per item |
|---|---|---|
| tokens (rows, indexes, the cloud decoys' 447 rows) | 2,322,432 bytes for 10,000 | about 230 bytes a token |
| agents (rows, their 5,000 sensor rows, 5,308 token bindings, indexes) | 2,150,400 bytes for 1,000 | about 2,150 bytes an agent |
| a captured credential value, kept `F0_CREDENTIAL_RETENTION_DAYS` (30) | 6,688,768 bytes for 32,482 | about 206 bytes |
| the whole estate's file | 1,074,790,400 bytes (262,400 pages of 4 KiB, none free) | |

A token that carries a file stores it too, base64 (measured from each
type's `generate()` with its default settings, [Sizing and backup](PERFORMANCE.md#sizing-and-backup-phase-5-part-2-task-4)): 156 to 3,932 bytes
(`sql_injection` to `excel_doc`), 4,164 for a QR code's PNG. A cloned
website stores the page it cloned, up to the clone's 5 MiB limit. Tokens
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
  in 6.8 s with 90 MiB of memory (warm file cache, one run; [Sizing and backup](PERFORMANCE.md#sizing-and-backup-phase-5-part-2-task-4)). The
  copies stay on the same volume (`backups/` beside the database) until
  removed: plan room for as many as `--keep` keeps, and copy them off the
  host ([Backups](OPERATIONS.md#backups)). `f0-backup` refuses to start with
  less free space than the database's size plus 10 % and 64 MiB.

**Memory** ([Workers, heartbeats, growth](PERFORMANCE.md#workers-heartbeats-growth),
[Ingest](PERFORMANCE.md#ingest) and [Ingest after
batching](PERFORMANCE.md#ingest-after-batching)): the API idles at about
206 MiB RSS on the 1,000,000-incident estate and held 263 to 309 MiB at
the end of the ingest runs; the gateway held 173 to 247 MiB at the end of
them. The API's SQLite page cache, at most 64 MiB, is part of that. The operating
system's file cache serves the rest of the database: reads stay fast while
the indexes the console reads fit in free memory. On each monitored host
the agent, with an rdp, an smb and an ssh sensor, idles at about 16 MiB;
one whose sensors serve its whole decoy allowance (16 token files of
256 KiB) idles at 54–65 MiB and peaks near 75 MiB when the files are
delivered again, so plan for 75 MiB ([Agent memory](PERFORMANCE.md#agent-memory-phase-5-part-2-final-fix-wave)).

**When to set `F0_INCIDENT_RETENTION_DAYS`:**

- when the projection above outgrows the disk you have for the database
  and its backups;
- when the console grows slow on a large table: on 1,000,000 incidents a
  computed `GET /stats` took 181–199 ms (p95, the final runs: [Results](PERFORMANCE.md#results-phase-5-final),
  against a 200 ms budget) and a free-text search that matches nothing
  1.8 s ([Hot reads](PERFORMANCE.md#hot-reads-phase-5-task-5)); both read
  in proportion to the incidents kept;
- never without a backup taken just before: incidents the sweep deletes
  are gone, with their alerts and captured values (see the checklist).

---

## Upgrading the agent fleet

Agents self-update when built with an embedded Ed25519 public key:

```sh
# operator side: sign a release
openssl genpkey -algorithm ed25519 -out release.key
openssl pkey -in release.key -pubout -out release.pub

cd agent && RELEASE_PRIVKEY=../release.key make release
# upload bin/ + bin/release-manifest.json to a URL, then:
export F0_UPDATE_MANIFEST_URL=https://your.cdn/release-manifest.json
# embed pub key into future agent builds.
#
# Two things this line gets wrong if you shorten it:
#   * -X needs the FULL import path, not "update.…", or the symbol is
#     silently not matched and the updater is a permanent no-op.
#   * the key must be the RAW 32 bytes, not the PEM. base64-ing release.pub
#     directly yields "public key has wrong size" at runtime.
PUB=$(openssl pkey -in release.key -pubout -outform DER | tail -c 32 | base64 -w0)
go build -ldflags "-X github.com/f0rt1ka/f0-deception-agent/internal/update.UpdatePublicKey=$PUB" .
```

Running agents fetch, verify, swap and restart themselves once per poll
interval (default 60s — not hourly).

Upgrade the console first, then the agents: see the CHANGELOG's upgrade
notes 29 and 40 for what an agent not yet upgraded is refused meanwhile.

An agent installs a release only when its version is higher than its own.
`make release` takes the version from `git describe`, so build releases
from a tag such as `v1.4.0`: a build from a commit between tags
(`v1.4.0-3-g<commit>`), from a repository without tags (a bare commit id)
or a plain `go build` (`0.1.0-dev`) cannot be ordered, never updates
itself, and no agent moves to it. Set `VERSION=1.4.1` on the `make` line
to choose one explicitly, and `UPDATE_PUBKEY=$PUB` to embed the key in
every binary it builds. Check what a binary carries before you ship it:

```sh
./bin/f0-deception-agent-linux-amd64 --version
# version v1.4.0
# update-key <first 16 hex characters of the SHA-256 of the key>, or none
```

The release workflow (`.github/workflows/release.yml`, on a `v*` tag) does
all of this for you: it derives the public key from the
`RELEASE_ED25519_KEY` secret, embeds it, signs the manifest, checks the
result, and publishes the binaries and the agent packages (deb and rpm
for Linux amd64 and arm64, an MSI for Windows amd64) with `SHA256SUMS`,
two SPDX SBOMs and a build-provenance attestation
(`docs/SECURITY-OVERVIEW.md`, "Release supply chain").

**Agents installed from a package do not update themselves.** They run
with `--package-managed`, so `F0_UPDATE_MANIFEST_URL` changes nothing for
them: upgrade them through the package manager, from your fleet tooling,
with the later release's packages:

```sh
sudo apt install ./f0-deception-agent-1.4.1-linux-amd64.deb   # Debian, Ubuntu
sudo dnf install ./f0-deception-agent-1.4.1-linux-amd64.rpm   # RHEL, Rocky, Fedora
```

```powershell
msiexec /i "f0-deception-agent-1.4.1-windows-amd64.msi" /qn    # Windows, elevated; no property
```

Each keeps the agent's state and enrollment and enrolls nothing again. A
deb or rpm restarts the service only if it was running, so one an
administrator stopped stays stopped; the MSI starts the service whenever
its enrolled marker is set, one an administrator had stopped included. A Windows
host moved to the MSI from the one-liner needs, after its first install,
one `icacls ... /setowner *S-1-5-32-544 /T` on its state directory and one
`sc start`, then no more (`docs/AGENT-GUIDE.md`, "Windows: the MSI"). One fleet can mix packaged agents and
self-updating ones; a host is either, never both. There is no apt or dnf
repository: distribute the files yourself. Installing, the enrol file,
removing and moving a host from the one-liner are in
`docs/AGENT-GUIDE.md`, "Installing from a package".

Build the packages yourself from `agent/`, after `make release` with the
same `VERSION`, the tag with its `v`: `make packages VERSION=v1.4.1` (deb and rpm) and
`make msi VERSION=v1.4.1`. Both run their tool (nfpm, wixl) in a container
with no network, so they need docker; `agent/packaging/README.md` has the
details.

**The MSI step needs Debian's archive at release time.** wixl's image is
built when the release runs, with apt, from `agent/packaging/wixl.Dockerfile`:
a base image pinned by digest and wixl's packages pinned by version
(`0.106+repack-1`), fetched from Debian's signed archive, before the signing
key is on disk. If Debian withdraws that version, the release stops at the
MSI step, after the tag is pushed and before anything is signed or
published: pin the version Debian now serves in `wixl.Dockerfile`, check
it on a branch (CI builds and installs the MSI), and tag again. The MSI a
release publishes is inspected, never installed, before it is published:
CI installs a build of the same source, versioned `0.0.x`, on a
GitHub-hosted Windows runner (wixl's builds are not reproducible, so it is
another file).

Note the manifest cannot be served from the console API: `GET
/api/v1/agent-releases/:file` only matches `f0-deception-agent-*`, so
`release-manifest.json` returns 400. Host it on any static server.
