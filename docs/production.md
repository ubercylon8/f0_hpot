# Production installation

## Prerequisites

- A public domain (e.g. `tokens.example.com`) — delegated by NS record to
  the gateway, not just an A record inside your existing DNS (see
  [DNS delegation](networking.md))
- Ports: the **gateway** owns `:80/tcp` (HTTP token reach-backs — needs
  raw source IPs, so it can't sit behind a proxy) and `:53/udp` (DNS
  tokens), plus an SMTP ingest port for email tokens (default `2525`,
  configurable — see [mail-server coexistence](networking.md#mail-server-coexistence)). The **console**
  is `:443` only (or loopback `:8080` in private mode) — see
  `deploy/docker-compose.yml`.
- **Node.js ≥ 20 on the host** — to run the installer, which is a Node
  script and therefore the one dependency it cannot install for you. `node
  -v` has to print v20 or newer; Debian/Ubuntu's `nodejs` package is
  sometimes older than that, in which case install from
  [NodeSource](https://github.com/nodesource/distributions) or `nvm` first.

  Nothing else on the host needs Node: the platform runs on the Node 22
  baked into the container images. (The [bare-metal path](networking.md#bare-metal) skips the
  installer, but then needs Node 22 + Go on the host proper.)
- Docker + Docker Compose — the installer checks for these and offers to
  install them on Debian/Ubuntu. For a bare-metal install instead (no
  Docker), you need Node 22 + Go on the host and run the services directly;
  see [bare metal](networking.md#bare-metal).

## Automated install (recommended)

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
   email-token (MX) domain, token-surface TLS mode (`http` default, `acme` for the exact domain, or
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
   failure looks like).

   A one-shot `init-perms` service runs first, gives
   the data volume, Caddy's volumes, `deploy/release-bin` and
   `deploy/certs` to uid 1000, and exits: `exited (0)` in
   `docker compose ps -a` is expected. On the first start after upgrading
   from a version that ran as root, this changes the owner of those
   volumes and host directories to uid 1000 for good; your own account then
   needs `sudo` (or the installer, which writes through the `init-perms`
   container) to change them.

   Run the installer as your own account: it
   writes those two directories through docker (with sudo if needed).
   Running the whole installer as root is supported only when `deploy/` and
   every directory above it are not writable by uid 1000. On a host where uid 1000 is another person's
   account, that person can read an imported TLS private key and replace
   the agent binaries: run on a host where uid 1000 is you or nobody, or use
   the built-in certificate modes.

   Under rootless Docker the host-side owner
   is a subordinate uid; userns-remap is not supported as installed (see
   `deploy/README.md` for what to create first if you use it). Copy, never
   hard-link, files into `deploy/certs`.
7. **Done** — prints the console URL and, with single sign-on, the provider
   redirect URI. Read the admin and enrollment tokens securely from
   `deploy/.env`.

Flag: `--dry-run` (writes `.env` + `Caddyfile`, stops before `compose up`).

## Unattended install

Copy [the example answers](https://github.com/ubercylon8/f0_hpot/blob/master/deploy/answers.example.json), edit the JSON
and run `node deploy/install.mjs --answers /path/to/answers.json`.
Add `--dry-run` to write configuration without launching. The installer
asks about optional OIDC and ProjectAchilles in interactive mode. See
[all fields and exit codes](OPERATIONS.md#unattended-install).
Exit 3 means the stack launched with DNS records still outstanding.

## Upgrading

Record the old revision and save the environment file securely. Check out
the new release and run `node deploy/install.mjs upgrade`. It verifies a
backup before rebuilding. Older images need a brief API stop for the cold
copy. See [Upgrading](upgrade.md) for manual recovery.

## Checking an install

Run `node deploy/install.mjs doctor` for read-only checks or add `--json`
for automation. A failed check returns exit 1. See the
[check list](doctor.md).
