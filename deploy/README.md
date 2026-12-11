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
checks → first-run card with your console URL and admin token.

Flag: `--dry-run` (write `.env` + `Caddyfile`, stop before compose up).
Re-running the installer asks the questions again and keeps every existing
secret and every line of `.env` it does not own. To rotate a token, delete its
line from `.env` and run the installer again; it never regenerates
`F0_MASTER_KEY`.

Runs as root or as a regular user with sudo. Preflight verifies docker
*daemon access* (not just the binary): if your user can't reach the
socket it offers to add you to the docker group (effective next login)
and finishes the current run through sudo; if the daemon isn't running
it offers `systemctl enable --now docker`.

## What the installer asks

| Question | Used for |
|---|---|
| Public IP (auto-detected) | `GATEWAY_PUBLISH_IP`, `F0_GATEWAY_IP` (A-record answers) |
| Token base domain | attacker-facing token URLs + the DNS zone the gateway answers |
| Console exposure | `private` (loopback, `ssh -L`) or `public` (ACME TLS, needs FQDN + email) |
| Email-token domain | `F0_MAIL_DOMAINS` (MX target) |
| Token-surface TLS | `http` (default) / `import` your wildcard cert / `on_demand` |
| SMTP port | email-token ingest (default 2525; 25 if no MTA) |
| GeoIP download | DB-IP city-lite (~62MB, optional, enables the world map) |
| Binary build | cross-compile all 5 agent platforms with Go (optional) |

Secrets (`F0_ADMIN_TOKEN`, `F0_INTERNAL_SECRET`, `F0_ENROLLMENT_TOKEN`,
and for a new install `F0_MASTER_KEY`)
are generated for you and written to `deploy/.env` (mode 600). The admin
token is shown **once** on the final card — the console runs in open mode
until you create the first API key with it (Settings), so store it.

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
| Token TLS (import/on-demand) | public IP | 443/tcp |
| Console + API proxy | loopback (default) or public | 8080 (private) / 443 (public; TLS-ALPN ACME — the gateway owns :80, so use `https://` explicitly) |
| API | internal only | — |

Private console access: `ssh -L 8080:127.0.0.1:8080 <user>@<host>` →
`http://localhost:8080`.

## The proxy's fixed address (`F0_TRUSTED_PROXIES`)

Caddy (the `console` service) sits in front of the API for every console
request, and in front of the gateway for HTTPS token hits when
`TOKEN_TLS_MODE` is not `http`. Without help, both would see Caddy's address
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
set. The gateway and Caddy bind their low ports (80, 53, 443) through the
`net.ipv4.ip_unprivileged_port_start` sysctl of their own network namespace.

A one-shot service, `init-perms`, runs before the api and console: it gives
the api's data volume, `deploy/release-bin`, `deploy/certs` and Caddy's data
and config volumes to uid 1000, then exits. It runs as root with `CHOWN` and
`DAC_READ_SEARCH` only, no network and a read-only root file system; it never
follows a symbolic link, changes only what is not 1000's yet, and on every
start after the first finds nothing to change. `docker compose ps -a` shows
it as `exited (0)`: that is expected. If it cannot hand something over it
exits non-zero, the api and console do not start, and
`docker compose -f deploy/docker-compose.yml logs init-perms` names the path.

**Upgrading from a version that ran as root:** the first start after the
upgrade changes the owner of the data volume, Caddy's volumes,
`deploy/release-bin` and `deploy/certs` on the host to uid 1000. Files put
into those directories as root later are handed over at the next `up`.

## Operations

```sh
docker compose -f deploy/docker-compose.yml logs -f     # follow logs
docker compose -f deploy/docker-compose.yml up -d --build  # rebuild after upgrades
# backup the incident/token DB (SQLite volume):
docker run --rm -v f0-deception_api-data:/data -v $(pwd):/backup alpine \
  tar czf /backup/api-data-$(date +%F).tar.gz -C /data .
```

Generated artifacts (`deploy/.env`, `Caddyfile`, `certs/`, `data/`,
`release-bin/`, `install.log`) are gitignored.
