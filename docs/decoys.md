# Decoy files

An `smb` sensor serves its files in the root of its share, an `ssh` sensor
in the home directory of each session. Both read them with the same code
(`agent/internal/sensors/decoyfs.go`), so the same entry gives the same
name, bytes and date in either place. No other sensor kind takes `files`.

**The two forms.** In the sensor's configuration, as the console saves it,
each file is one of:

```text
{ "name": "notes.txt", "text": "the file's content", "modified": "2026-03-02T09:14:07Z" }
{ "name": "Q3-forecast.docx", "token_id": "<token id>" }
```

- `text` is the file's content, at most 8 192 bytes of UTF-8.
- `token_id` names a token whose file is served: the file that token
  plants, which for `aws_keys` and `azure_config` is the armed key's
  credentials file, not the readme, and for the other file-bearing types
  their one file. It must be an active token with a file of at most
  256 KiB, or the save is refused with `400` naming the sensor, the file
  and the token.

  A cloud token that is not armed yet is accepted, and
  left out until it is. A cloud token that a breadcrumb holds is refused
  `409 cloud_token_in_use`: a cloud key is served as a decoy file or
  carried by one breadcrumb, never both, so that a use of it names the one
  place it was put.
- A file's size is its content's length; nothing else sets one.

**Limits.** At most 16 files per sensor. A token's file is at most
256 KiB, and the token files of one agent's sensors together at most
4 MiB, counted in the order the sensors were saved.

**Names.** 1 to 64 printable ASCII characters, none of
`\ / : * ? " < > |`, no leading or trailing space, no trailing dot (which
also refuses `.` and `..`), and not a Windows device name (`CON`, `PRN`,
`AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`, with any extension, in
any case).

Two files of one sensor may not have names that differ only in
ASCII case. The share looks names up ignoring ASCII case, as an SMB server
does; the shell matches them exactly, as Linux does.

**`modified`.** An RFC 3339 time with seconds, in the years 1980 to 2099.
A file saved without one is given one at the save: a time between 1 and
about 181 days before it, to any second of the day, derived from the sensor's token id and the file's name, so it
stays the same for that sensor and differs between files and between
sensors.

The same file on an `smb` and an `ssh` sensor therefore has two
dates unless you set `modified`. This console sends every file with a
`modified`. The agent's own default, a time in the 300 days before
`decoy-epoch` chosen by `decoy-seed` and the file's name
([Keys in the state directory](keystore.md)), applies
only to a file that reaches it without a usable `modified` (missing, not
RFC 3339, or outside 1980 to 2099).

**Delivery.** The console stores a token's file by reference and reads its
bytes when a heartbeat delivers the sensor's configuration. The agent
receives `{ "name", "modified", "text" }` for inline text, and
`{ "name", "modified", "artifact_of", "sha256", "data" }` for a token's
file: `artifact_of` is the token id, `data` the bytes in base64 and
`sha256` their hash, which the agent checks before it serves them.

Each
heartbeat lists the hashes of the token files the agent holds
(`decoy_have`), and the console sends only the bytes it lacks. An agent
of a release before decoy files lists none and is sent no token file's
bytes: the Agents page shows those files as not sent, `agent_too_old`,
until the agent is upgraded.

Such an agent serves no decoy file at all
(inline text is sent to it and ignored, and the page does not mark those
files). A file whose
token was deleted, is no longer active, has no file, is too large or is
over the agent's 4 MiB is left out, and the Agents page shows it as "not
sent to the agent" with the reason; so is a cloud token's file until the
token is armed (`not_armed`), and when its stored key does not open
(`no_file`, with one warning in the API log per token).

A cloud token's
file is its credentials file as the download gives it: the profile drawn
for the token (never `default`), with the `region` line, lines ending in
LF. Re-arming the token
changes the bytes, and the agent is sent the new ones. The agent drops an entry that breaks a
rule, logs why, and serves the rest.

**Which token a read reports.** A file's token is not given to the agent:
a read of the file is reported on the sensor's own token as `file_read`,
from the share and from the shell alike, with `artifact_of` naming the
file's token. The file's own token fires when the file is opened as it
was made to be (a document that fetches its remote image, credentials
that are used), which needs the machine that opens it to reach the
gateway; a cloud token's key is reported only when it is used, by its
cloud ([`docs/TOKEN-TYPES.md`](cloud.md)).
