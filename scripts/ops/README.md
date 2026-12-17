# Operator tools

Run from a built checkout with the project's Node version. Keep the collector on a trusted management host separate from the public gateway. Assign one owner and one serialized schedule per active audit watch. No command provisions accounts or modifies provider settings. Treat the collector as a trusted reporter.

## Poll a provider

Use the console origin in F0_API_BASE_URL and a dedicated key with tokens:write. For scheduled Linux polling, install the built tree read-only under /opt/f0 and the two template units in /etc/systemd/system. Configure /etc/f0-watch/ID.conf with only F0_API_BASE_URL. Replace ID with the watch token ID. Store the console key and a short-lived provider access token as systemd encrypted credentials in /etc/f0-watch/ID.console and /etc/f0-watch/ID.provider. Use systemd-creds encrypt with names console and provider and read the values on stdin. Restrict file access. Rotate before expiry using the organization's credential broker. Start f0-collector@ID.timer after daemon-reload. Disable and stop the timer and service before retiring the watch and revoking access. For a manual lab run supply F0_API_TOKEN and F0_PROVIDER_BEARER through a secret manager.

```sh
node scripts/ops/collector.mjs "$TOKEN_ID" "$PRIVATE_STATE_DIR"
```

- For [Graph sign-ins](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0), use AuditLog.Read.All against the directory named in scope. The operator binds the credential to that directory. The collector wraps sign-ins with the configured ID. SAML uses beta.
- For [Microsoft 365](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference), use ActivityFeed.Read with a previously enabled Audit.SharePoint subscription and organization GUID.
- For [Google Drive](https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list), use admin.reports.audit.readonly with an authorized reporting principal.
- For [Slack](https://docs.slack.dev/admins/audit-logs-api/), use auditlogs:read. No write scopes are needed on providers.

The first run scans one hour. Following runs resume with five minutes of overlap in windows up to one hour. Provider lag beyond the overlap can cause gaps. Catch up with repeated successful runs. Backfill older exports using scripts/audit-feed.mjs. Only matching projections leave the collector. Redirects, unexpected page origins, more than 200 requests or a response above 8 MiB stop the run. Rate limits and server errors retry three times with backoff. Other failures wait for the next scheduled run. A failed run may submit partial results but never advances the checkpoint. Duplicate reports can coalesce by watch, timestamp and IP.

## File and Windows sources

For [CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-find-log-files.html), enable S3 data events. Have an approved delivery job atomically land complete .json.gz files in a dedicated flat read-only inbox. Use arrival time as mtime. Append the inbox path as a third argument. The collector scans it each run (8 MiB compressed, 32 MiB expanded per file). It never accesses AWS directly. Use a separate schedule without the provider credential.

For Windows, schedule the signed scripts/ops/windows.ps1 exporter as the user whose mapped drives are visible or a principal with Security log read access for smb. Use an approved execution policy. Match the short workstation or server name. File Share success auditing must already be enabled for [5140 events](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent). Capture stdout to a private temporary UTF-8 file. Only on successful completion pass the complete snapshot to the collector on stdin. Retain failed batches for replay. Never send an empty snapshot on exporter failure. The default share window is 60 minutes. An empty successful mapping snapshot clears presence, and a later reconnect reports again. The disposable test scripts/e2e/windows-share.ps1 needs an administrator and creates a temporary read-only share for the current user. It leaves audit policy alone.

Inspect the exit status and ID.json after each scheduled run. lastSuccess and through are milliseconds since epoch. Alert on failures or a stale through time. State contains counts, a binding digest and mapping presence. No credentials or raw records are saved. An empty successful poll cannot prove upstream audit configuration.
