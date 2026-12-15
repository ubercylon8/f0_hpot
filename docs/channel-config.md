# Channel settings

Config shapes are enforced server-side by zod schemas
(`ALERT_CHANNEL_CONFIG_SCHEMAS` in `packages/shared/src/api.ts`, applied
by `apps/api/src/routes/alerts.ts`); the `kind` itself comes from
`alertChannelKindSchema` in `packages/shared/src/agent.ts`.

- **`email`** — `{ smtp_host, smtp_port?, smtp_user?, smtp_pass?, from, to, subject_prefix? }`.
  Plain SMTP via `nodemailer`, STARTTLS when the server offers it, default
  port `587` (`apps/api/src/alerts/email.ts`).
- **`webhook`** — `{ url, secret?, signing? }`. POSTs the alert JSON to
  `url`. With a `secret`, `signing: "hmac"` (the default for a new webhook)
  signs every attempt in an `x-f0-signature-256` header and never sends the
  secret; `signing: "legacy"` sends the secret itself as `x-f0-signature`,
  which is what webhooks created before HMAC existed still do until
  switched. Without a secret, neither header is sent. See
  [Webhook signatures](signatures.md)
  (`apps/api/src/alerts/webhook.ts`).
- **`syslog`** — `{ host, port?, app_name? }`. Sends one RFC 5424 message
  over UDP per alert, default port `514`, with the alert's severity mapped
  to syslog's (`apps/api/src/alerts/syslog.ts`):

  | Severity | Syslog severity | PRI (facility 1, user-level) |
  |---|---|---|
  | `critical` | 1, Alert | `<9>` |
  | `high` | 2, Critical | `<10>` |
  | `medium` | 4, Warning | `<12>` |
  | `low` | 6, Informational | `<14>` |
- **`elasticsearch`** — `{ url, index?, username?, password? }`. Indexes
  one document per alert at `<url>/<index>/_doc` (default index
  `f0_deception`), Basic auth if both `username` and `password` are set
  (`apps/api/src/alerts/siem.ts`).
- **`loki`** — `{ url, labels?, tenant_id? }`. Pushes one log line per
  alert to `<url>/loki/api/v1/push`; `tenant_id`, if set, is sent as
  `X-Scope-OrgID` (`apps/api/src/alerts/siem.ts`).
