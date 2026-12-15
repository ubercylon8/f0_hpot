# Upgrade the server

Run the commands from the repository root.

Use `upgrade` to change releases. Running `install` again on a different
revision warns before preflight and continues without an upgrade backup.

Upgrade and doctor read literal values from `deploy/.env`. The last
assignment wins. Matching single or double quotes and trailing comments
are accepted. Use whitespace before a comment. Write plain values for
the gateway IP, token and mail domains, console binding and domain,
ACME email, token TLS mode, SMTP port and GeoIP path.

Dollar signs,
backslashes and unmatched quotes in these settings stop the command
before it probes the host. Secret settings are read separately.

If you previously added a manual Caddy site for the token domain, migrate
it before upgrading. For automatic HTTPS on one name, set `TOKEN_TLS_MODE=acme`,
`ACME_EMAIL` and `F0_GATEWAY_ORIGIN=https://<token domain>` in `deploy/.env`.
Use a single DNS name in `F0_TOKEN_DOMAINS`. The upgrade regenerates the
site from those settings. See [TLS, mail and DNS](networking.md).

Keep a separate secure copy of `deploy/.env` and record your current Git
revision before checking out the new release. Run
`node deploy/install.mjs upgrade` with direct Docker access. It reads the
existing environment, checks Docker and Compose, and takes a verified
[backup](backup.md#backups) before updating configuration and rendering Caddy.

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
the volume into `deploy/backups/pre-upgrade-<time>.tar.gz`.

It checks for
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

## Diagnosing a failed upgrade

The launch check allows 180 seconds for the API and 30 seconds for each
gateway probe. Each attempt gets at most 10 seconds. For a Compose error,
check the step label and exit code, then read `deploy/install.log` (mode
`0600`). The installer redacts known credential values of eight or more
characters.

Treat the log as private. API startup diagnostics show
rejected variable names and count hidden lines.

| Failed step | How to respond |
|---|---|
| Host checks or backup | Look for `Nothing was changed.` and, after a restart, `The API was started again.` If no API container exists, start the installed version with `docker compose up -d` from `deploy/`. |
| Configuration or build | The running containers are still the previous version. Save the reported backup path and fix the configuration or build error. |
| Start or health | Check `docker compose ps` and `docker compose logs api` from `deploy/`. The summary mentions the 180-second API wait even if Compose failed earlier or a gateway probe failed. Check the failed step before deciding whether to restore. |

There is no automatic rollback. Check out the reported previous revision
(use your recorded revision if unknown), follow [Restore](backup.md#restore) with
the reported backup, then run `node deploy/install.mjs upgrade` again.
For a revision predating this command, rebuild and start that revision
with `docker compose -f deploy/docker-compose.yml up -d --build` instead.
Watch for changes since the backup that a restore would discard.
