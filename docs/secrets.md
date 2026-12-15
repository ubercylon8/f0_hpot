# Secrets at rest

With a master key configured, the secrets the API stores are encrypted in
the database. Without one, the API runs in **plaintext mode**: it starts,
logs a warning at every start, writes an audit row, and shows
administrators a standing warning in the console.

**What is sealed:**

| Stored value | Content |
|---|---|
| `release_keys.private_key` | The Ed25519 key that signs agent update manifests |
| `code_signing_certs.pfx`, `.passphrase` | The Authenticode certificate and its passphrase |
| `alert_channels.config`, the fields `secret`, `smtp_pass`, `password` and `url` | Channel credentials, and the URL, which for an incoming webhook is itself a credential |
| `incident_secrets.value` | Captured credentials ([vault](credentials.md)) |
| `breadcrumbs.password`, `breadcrumbs.content` | A breadcrumb's password and the file rendered for it, which holds the password ([Breadcrumbs](breadcrumb-trust.md)) |
| `cloud_decoys.ingest_secret`, `cloud_decoys.key_secret` | A cloud decoy's ingest secret, which its cloud presents with each event, and the secret of the key pasted back after its module was applied ([Cloud decoys](cloud-trust.md)) |

In plaintext mode every value in this table is stored in clear: the
signing keys, the channel credentials, the captured credentials, every
breadcrumb's password and file, and every cloud decoy's two secrets.

Access keys, agent keys, enrollment tokens and session ids are stored as
SHA-256 hashes; the server never needs them back.

A breadcrumb's password is also stored as an HMAC-SHA256, so that ingest
can find the breadcrumb a captured password belongs to without opening
every sealed one. With a master key, the HMAC key is derived from it
(HKDF-SHA256) and never stored; in plaintext mode it is 32 random bytes in
`pipeline_state` (`breadcrumbs:hmac_key`), deleted at the first start with
a master key.

At every start, rows HMAC'd under another key (after a
rotation, or once a key is set) are opened and HMAC'd again, 500 a
transaction, resumed by the next start if interrupted, and recorded as
`system.breadcrumb_keys_rekeyed`; up to 10,000 rows a start are also
checked, and one that no longer opens or matches is marked and named in
a warning (`apps/api/src/breadcrumbs/store.ts`, `keys.ts`).

Run one API
process per database: a second process with another master key HMACs the
rows again under its own key at its start, and the first then matches
none of them (it logs a warning that says so).

## Channel secrets are write-only and cannot be redirected

No route
returns a channel's `secret`, `smtp_pass` or `password`: they read `•••`.
An edit that keeps a stored secret (one not entered again in the same
request) may not change where the channel sends, which is the URL's
scheme, host, port and path for a webhook, Elasticsearch or Loki channel
and the SMTP host and port for email; nor may it switch a webhook from
HMAC to legacy signing, which sends the secret itself.

The API answers
`400 secret_required` and changes nothing. Otherwise a user with
`channels:write` could point a channel at a server of their own and
receive the secret they were never shown. A channel's `url` is returned
whole only to a role with `channels:write` (operator, admin): a viewer or
analyst reads its scheme, host and port followed by `/…`, because for an
incoming webhook the rest of the URL is the credential.

Host fields that
are not secrets (`smtp_host`, a syslog `host`) are shown to every role.

## How

`F0_MASTER_KEY` (32 bytes, base64), or `F0_MASTER_KEY_FILE` naming
a file that holds it, is the key-encryption key. It never enters the
database. It wraps random 32-byte data keys stored in the `data_keys`
table, and values are sealed with a data key as
`f0enc:v1:<data key id>:<nonce>:<ciphertext and tag>` (base64url parts):
AES-256-GCM with a random 96-bit nonce per value, and additional data
`<table>.<column>:<row id>`, so a sealed value moved to another row or
column does not open.

SQLite runs with `secure_delete` on, so deleted
values are overwritten in the file from then on; what a version before
that setting deleted is removed by the one compaction of rule 1.

**Start-up rules:**

1. A master key and no data key yet (the first start with a master key):
   the API creates one and, in the same transaction, marks the database
   for one compaction.
2. A master key: the API seals every listed value that is still plaintext,
   in batches, before it listens. If it sealed anything, or this is the
   first start with a master key, it then compacts the whole database file
   (`VACUUM` and a truncating WAL checkpoint) so no old plaintext copy
   stays in it: neither the values just sealed nor secrets deleted earlier
   (a removed channel, a deleted release key), which an earlier version
   left in the pages it freed.

   On the first start with a key this happens
   even when nothing was left to seal. Until it has succeeded,
   `GET /api/v1/status` shows administrators `secretsScrubPending`, and it
   is tried again at every start. The checkpoint does not wait for a
   reader: when one holds a snapshot (an `f0-backup` copying), the
   `VACUUM` is done and the checkpoint alone is retried by the background
   worker every minute, unless a value was replaced since, which owes the
   next start a whole compaction.
3. Data keys exist but no master key is configured, or the key does not
   open them: the API refuses to start and says which variable to set.
   Nothing is written first.
4. No master key and no data key: plaintext mode.

## Rotation

Start the API once with the new key in `F0_MASTER_KEY` and
the old one in `F0_MASTER_KEY_OLD`: the data keys are wrapped again under
the new key, and the start is recorded in the audit log. Values are not
re-encrypted. Then remove `F0_MASTER_KEY_OLD`.

**What the master key does not protect against:**

- A host, account or backup that holds both the key and the database.
  Anyone who can read the API container's environment or `deploy/.env` has
  the key; keep `.env` (or the key file) out of database backups.
- Backups of the database taken before the key was set: they hold
  plaintext.
- Secrets that are not in the database: `F0_ADMIN_TOKEN`,
  `F0_INTERNAL_SECRET` and `F0_ENROLLMENT_TOKEN` live in `.env`.
- Everything else in the database is stored in the clear: incident events
  (including what [Captured credentials](credentials.md) lists as
  not vaulted), token configurations and artifacts, the audit log, agent
  records and channel settings other than the fields above.
- A session opened with the admin token stores an unsalted SHA-256 of
  `F0_ADMIN_TOKEN`. A copy of the database therefore allows offline
  guessing of a weak admin token. The installer generates a random one;
  if you set your own, make it long and random.
