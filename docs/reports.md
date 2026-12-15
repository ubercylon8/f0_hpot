# Reported events

Every report of the honeypots carries `event` and `source_ip`; a `winlog`
report carries `source_ip` only when the event logged an address.
`password` and `hashcat` go to the console's credential vault at ingest;
the incident keeps only `captured: [{ name, length }]`. A `winlog` report
carries no credential.

| Sensor | `event` | Severity | Other fields |
|---|---|---|---|
| `ssh` | `credential_attempt` | high | `user`, `password` (at most 512 bytes), `password_len` (its length in bytes, when it was longer), `auth` (`password`), `client_version` |
| `ssh` | `publickey_attempt` | medium | `user`, `algorithm`, `fingerprint` (SHA-256), `client_version` |
| `ssh` | `command` | high | `user`, `session`, `seq` (its number in the session), `pty`, `command` (at most 512 bytes); `truncated: true` when cut; `unterminated: true` when its here-document never ended; `targets` (at most 8, 256 bytes each) and `target_hosts` (`host:port`, 256 bytes each) when it connects somewhere; `via` (`bash`, `sh`, `dash`, `substitution` or `group`) for a line of a script a shell read on standard input, or a command run inside a command whose report was cut; `masked: true` when a password was masked in it, with the masked values in `password` (to the credential vault; a value is masked only when it is carried there, each at most 512 bytes and 4 KiB together) and `passwords_left_out`: how many it delivered that did not fit and are left as typed |
| `ssh` | `file_read` | high | `user`, `session`, `seq` (the command that read it), `file`, `size`, `artifact_of` (a token's file); once a session for each file |
| `ssh` | `sudo_password` | high | `user`, `session`, `password` (at most 512 bytes), `command`, `masked` as for `command` |
| `ssh` | `session_truncated` | medium | `user`, `session`, `reason`: `reports` (64 reports sent; the connection is dropped), `work` (the connection is dropped) or `output` (the session ends with status 1) |
| `ssh` | `forward_refused` | high | `user`, `kind` (the channel or request type, `agent`, `x11`, `subsystem` or `session`), `target` (the address, socket path or subsystem, when there is one) |
| `smb` | `probe` | medium | `bytes` |
| `smb` | `negotiate` | high | `protocol` (`SMB1` or `SMB2`), `bytes` |
| `smb` | `ntlm_credentials` | high | `username`, `domain`, `host`, `hashcat` (when the response is a hash); `protocol: "SMB1"` on SMB1 |
| `smb` | `legacy_credentials` | high | `protocol` (`SMB1-legacy`), `username`, `domain`, `hashcat` |
| `smb` | `credentials_truncated` | medium | `count`: the credential attempts not reported |
| `smb` | `tree_connect` | medium | `share`, `granted`, `username`, `domain` |
| `smb` | `share_listed` | medium | `share`, `files`, `pattern` (when not `*`), `username`, `domain` |
| `smb` | `file_read` | high | `share`, `file`, `size`, `artifact_of` (a token's file), `username`, `domain` |
| `smb` | `write_refused` | high | `operation`, `share`, `file`, `code` (an IOCTL's), `username`, `domain` |
| `smb` | `refusals_truncated` | medium | `refusals`, `tree_connects`: the ones not reported |
| `rdp` | `connection_request` | medium when a protocol is selected, high otherwise | `requested_protocols` (`tls`, `credssp`, `rdstls`, `credssp_ex`, `rdsaad`), `selected` (`credssp`, `tls` or `none`), `cookie_user` (when the request has a `mstshash` cookie), `routing_cookie: true` (when it has a routing token) |
| `rdp` | `credssp_credentials` | high | `username`, `domain`, `host`, `hashcat` |
| `winlog` | `asrep_roast`, `tgt_requested`, `service_ticket_requested`, `logon_succeeded`, `ntlm_validation_succeeded` | high | `event_id`, `record_id`; `account` (the decoy's name as listed) and `account_as_typed` (the name as logged); `computer` (the controller, as logged); `source_ip` and `source_port` when the event logged an address (an IPv4 address mapped in IPv6 given as IPv4; none for `-`); `requester` (4769: the account that asked); `workstation` (4624, 4625, 4776); `logon_type` (4624, 4625); `etype` and `weak_etype` (when an encryption type was logged); `pre_auth_type` (4768, 4771); `failure_code` (a `Status` that is not 0); `failure_sub_code` (4625). Every text taken from the event is cut and cleaned of control and format characters: a client chooses the name a 4768 or 4625 logs |
| `winlog` | `tgt_request_failed`, `preauth_failed`, `logon_failed`, `ntlm_validation_failed` | medium | As above |
| `winlog` | `events_truncated` | the highest among the reports dropped | On the sensor's own token: `count` (reports not sent), `event_ids` (the distinct event ids among them, at most 5), `accounts` (up to 5 decoy account names that had reports dropped) |
| `winlog` | `events_skipped` | medium | On the sensor's own token: `count`, the event log records skipped unparsed (over 64 KiB, or not renderable); one of them may have named a decoy |
| `winlog` | `bookmark_lost` | medium | On the sensor's own token: the position in the log was lost, and the events between were not read |

The `http_login`, `planted_credential` and `file_watch` sensors report as
described in the table of [Sensor kinds](sensors.md).
