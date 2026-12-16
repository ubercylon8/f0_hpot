# Production checklist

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
- [ ] Configure [Alert Channels](channels.md) before planting decoys
- [ ] Active Directory decoys (`ad_account`): every domain controller
  audits, success and failure, "Audit Kerberos Authentication Service",
  "Audit Kerberos Service Ticket Operations", "Audit Credential
  Validation" and "Audit Logon" (Advanced Audit Policy Configuration), or
  nothing is logged and nothing is reported; and every domain controller
  runs an agent with a `winlog` sensor listing the decoys
  ([The `winlog` sensor](winlog.md))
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
  `F0_AUDIT_RETENTION_DAYS`, default 365).

      Each must be a whole number of
  days, 0 or more (`0` keeps); anything else (`30d`, `-1`) stops the API at
  start with `<variable> must be a whole number of days, 0 or more (0 keeps
  everything).` Take a backup before you turn incident retention on
  (`docker compose -f deploy/docker-compose.yml exec api f0-backup --out
  before-retention.db`, see [Backups](backup.md#backups)): the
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
- [ ] Review [responsible deployment](safety.md) before deploying honeypots

## Verify an upgrade

- [ ] Record the current revision and identify the backup and master key
  needed for [restore](backup.md#restore). Verify a restore in isolation.
- [ ] Follow the [upgrade guide](upgrade.md). Check token-domain HTTPS
  and any custom Caddy changes before switching revisions.
- [ ] Run `node deploy/install.mjs doctor --json`. Confirm that the
  console loads, enrolled agents resume heartbeats and sensors report
  their expected states.
- [ ] Trigger a designated test token. Confirm the incident time, source
  and delivery record, then verify receipt at the intended destination.
  Check that the email link opens the same incident when configured.
- [ ] Compare the [executive report](dashboard.md#save-an-executive-report)
  with the dashboard and Coverage. Check the reporting dates before
  comparing totals.
- [ ] If using the optional reader, confirm that its listener stays
  internal. Check the gateway queue, drop count and alert delay before
  changing [burst capacity](PERFORMANCE.md#optional-gateway-burst-capacity).
