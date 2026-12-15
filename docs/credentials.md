# Captured credentials

## Evidence and vault

The API separates captured values from the event. Alerts can indicate a capture. Access to a stored value requires a privileged reveal.

```mermaid
flowchart TD
  Report --> Split[API ingest]
  Split --> Evidence --> Alert
  Split --> Vault --> Reveal[Audited reveal]
```

## What the API stores

Two event-detail fields carry a captured credential: `password` (the SSH
honeypot's attempted password, a password given to `sudo`, `su`,
`passwd` or `chpasswd` in its emulated shell, and the passwords masked in a
shell `command` event, one per line) and `hashcat` (the NTLM
response line the SMB, SMB1 and RDP honeypots build, which also carries
legacy SMB1 password bytes).

The list is kept in `packages/shared/src/security.ts` and in the
agent's `agent/internal/sensors/captured.go`; an agent test fails when a
sensor emits a credential-like field that is not on the list.

**At ingest**, for every event whatever its sender, the API removes those
two fields from `event.detail` and stores their values in the vault table
`incident_secrets`, sealed under the master key when there is one. The
event keeps `captured: [{ name, length }]`. A `captured` list the sender
supplied is dropped first, with one exception: from an agent key only, an
entry `{ name, length, lost: true }` for one of the two fields is kept (the
first for each name, a length of at most 128 KiB, anything else in it
dropped).

It is how an agent says it captured a value it can no longer
send ([known limits](limits.md)); it is stored and shown as sent, reveals
nothing, and proves nothing. A value present in the event takes its place.
The stored incident, its alert payload on every
channel, the incident search, every read route and every MCP tool
therefore see only the redacted event.

**Reveal** is the one way a value leaves the API:
`POST /api/v1/incidents/:id/reveal` (`credentials:reveal`: the analyst and
admin roles). It is audited as `credential.reveal` with the names
revealed, and the audit row is written first: a reveal that cannot be
recorded answers `500 audit_unavailable` and returns nothing.

It is
limited to 30 a minute per principal, and answered with
`cache-control: no-store`. It answers `410` once the values have expired;
a partial answer names the expired entries. No MCP tool reveals a
credential. A console session must have been confirmed within the last
5 minutes (see "Step-up for reveals").

The console shows a value only
while the incident panel is open and never writes it to browser storage.

## Retention

An hourly sweep, first run right after start, deletes:

| Setting | Default | Deletes |
|---|---|---|
| `F0_CREDENTIAL_RETENTION_DAYS` | `30` | Captured values older than that; the incident keeps each entry, marked `expired: true` |
| `F0_INCIDENT_RETENTION_DAYS` | `0` (keep) | Incidents received longer ago than that, with their alerts and captured values, except one with an alert still being delivered |
| `F0_AUDIT_RETENTION_DAYS` | `365` | Audit rows older than that |

`0` keeps. A value that is not a whole number of days, zero or more
(`30d`, `-1`), stops the API at start with
`<variable> must be a whole number of days, 0 or more (0 keeps everything).`
The settings are read when the API starts, so turning incident retention
on takes a restart, and the sweep that runs on the first worker tick after
that start deletes every overdue incident in one run; nothing can bring
them back, so take a backup first.
Expired sessions are deleted by the same sweep.

**Incidents stored before this release** are converted in the background,
500 rows a pass, and redacted on every read until then. Since this
release the API refuses a report whose `detail` is not an object
(`400 detail must be an object`), so every newly stored event has its
credential fields split out.

Two kinds of older row are not converted
and keep what they hold in the database file until incident retention
(off by default) or deleting their token removes them: an event that is
not JSON, which the API logs once by id, never its content
(`Vault backfill: incidents row <id> was left as it was (its event is not JSON).`),
and an event whose `detail` is not an object (an array, a string,
`null`), which is not logged.

The API has always stored events as JSON,
so the first kind comes only from a change made to the database by hand.
The agent and the gateway never send the second: only a caller that
posted to the API directly, with an agent key, an admin or operator key,
the admin token or the internal secret, could have stored one, so an
ordinary install is unlikely to hold either.

Use [f0-backup](backup.md#backups) to take a
verified copy. Transfer it to a private directory off the server and
name the copy `f0_deception.db`. Run this read-only query there.
Never run it on the live file.

```sh
sqlite3 -readonly f0_deception.db "SELECT id, received_at FROM incidents WHERE CASE WHEN json_valid(event) THEN json_type(event, '\$.detail') <> 'object' ELSE 1 END"
```

No
route deletes a single incident: deleting its token permanently
(`DELETE /api/v1/tokens/<id>?hard=true`) removes it with the token's whole
history, and otherwise it has to be deleted in the database by hand.

**Not vaulted:**

- What an SSH intruder types as commands after signing in, and usernames
  from every honeypot. A command is evidence and is stored as typed, so a
  credential typed as a command's argument (`mysql -pX`, `sshpass -p X`)
  is readable by every role that can read incidents.

  The one exception is
  a password a command line hands to `sudo -S`, `passwd` or `chpasswd`
  through a pipe, a here-string or a here-document: it is replaced by
  `********` in the report of the command that delivered it (its text,
  its `targets` and its `target_hosts`), which is marked `masked: true`
  and carries the masked values in its own `password` field, which goes
  to the vault.

  A value is masked only when that field carries it (each
  value at most 512 bytes, 4 KiB together): one that does not fit is left
  as typed, readable as the command is, and counted in
  `passwords_left_out`. The agent's log masks them all. The first 9
  passwords of a session are also reported as `sudo_password`; one a
  command delivers after those is captured only through its command's
  `password`, and one typed at a prompt after those is not captured.

  A
  session sends at most 64 reports and is then dropped, so no password is
  acted on unreported. The same text in another command is not masked. The `http_login` honeypot reports the password's length
  only.
- What the gateway records about a request to a token: the path and query,
  and up to 32 request headers (an `Authorization` or `Cookie` header a
  client sends to a token URL included), each cut to 1 024 characters.
- The agent's on-disk spool, which holds each trigger until it is sent,
  usernames and commands included. The two captured fields never reach
  it: an agent of this release writes their names and lengths only and
  holds the values in memory until the console has the event
  (`agent/internal/spool/held.go`).

  An agent of an earlier release writes
  the values too, and its deleted or rewritten files can stay in the
  disk's free blocks ([Known limits](limits.md)).
