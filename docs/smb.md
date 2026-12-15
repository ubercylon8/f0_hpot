# SMB

**Negotiation and capture.** The sensor answers SMB1 and SMB2 negotiation.
A payload that is not SMB is reported as `probe`, each negotiation as
`negotiate`. SMB2 is spoken at dialect 2.1 or 2.0.2, the highest the
client offers, with signing enabled but not required and no encryption.

Session setup runs one NTLM exchange, bare or in SPNEGO; a client that
leads with another mechanism is asked for NTLM. The response is reported
as `ntlm_credentials` with a hashcat line scored against the challenge the
sensor issued (hashcat mode 5500 for NTLMv1, 5600 for NTLMv2), which goes
to the credential vault.

An SMB1 client using legacy security is reported
as `legacy_credentials`, its password bytes as a mode 5500 line. A
connection reports at most 3 credential attempts; further ones are
answered and counted in one `credentials_truncated`. Kerberos is not
captured.

**Without `share`** the logon is refused (`STATUS_LOGON_FAILURE`), as
before this release. The connection gets 60 seconds in total and 5 seconds
for each message after the first.

**With `share`** the logon is admitted as a guest session (an anonymous
logon as a null session), over SMB2 only. An SMB1 negotiation that also
offers SMB2 is then answered in SMB2, so a client with SMB1 enabled still
reaches the share. An SMB1-only client is captured and refused; there is
no share over SMB1. The session can:

- connect to `IPC$` and to the configured share (`tree_connect`, with
  `granted: false` and `STATUS_BAD_NETWORK_NAME` for any other name, such
  as `C$` or `ADMIN$`);
- open the share's root, or one of its files for reading;
- list the root (`QUERY_DIRECTORY`; the first listing of a connection is
  reported as `share_listed` with the names it matched) and query a file's
  or the volume's information (`QUERY_INFO`);
- read a file (`READ`, at most 64 KiB a request, and 64 KiB for all the
  reads of one compound frame: a read past that is answered
  `STATUS_INSUFFICIENT_RESOURCES`; the first read of each file on a
  connection is reported as `file_read`), and close it;
- disconnect, log off and echo.

Everything that would change the share is refused with
`STATUS_ACCESS_DENIED` and reported as `write_refused`, naming the
operation: a `CREATE` that asks for any write access, any disposition
other than opening an existing file, or delete on close (`create`); a pipe
opened on `IPC$` (`pipe`); `WRITE` (`write`); `SET_INFO`, which renames,
deletes and sets attributes (`set_info`); `LOCK` (`lock`); `FLUSH`
(`flush`); and any `IOCTL` (`ioctl`, with its `code`).

Two IOCTLs are
not reported as `write_refused`: `FSCTL_VALIDATE_NEGOTIATE_INFO` is
answered as a 2.1 server answers it (`STATUS_FILE_CLOSED`) and counted in
`refusals_truncated`, and a DFS referral request on `IPC$` is answered as
a server without DFS answers it. `CHANGE_NOTIFY` and `OPLOCK_BREAK` are answered as not supported.
Nothing a client sends is stored or served back.

A connection reports at most 16 `tree_connect` and 16 `write_refused`
incidents; the rest are counted in one `refusals_truncated` when it ends.
It holds at most 8 tree connects and 16 open files, takes at most 16
commands in a compound frame, 128 KiB in a frame and 4 096 commands in all,
and gets 300 seconds in total and 60 seconds for each message after the
first.

The server GUID, the volume's label, serial number, sizes and
creation time, and the file ids are derived from a seed kept in the
[key store](keystore.md), so they hold across restarts
and differ between sensors.
