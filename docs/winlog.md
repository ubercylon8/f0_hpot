# Windows event log

**What it is for.** A `winlog` sensor runs on a domain controller and
watches decoy accounts in Active Directory, `ad_account` tokens
([`docs/TOKEN-TYPES.md`](agent-tokens.md#ad_account)). It reads the
controller's Security event log and reports each event that names one of
the accounts it lists. It runs on a Windows agent only, listens on no
port, and changes nothing in the directory or on the host but its own
bookmark.

**Configuration.** `tokens` lists the ids of the `ad_account` tokens it
watches, 1 to 64; a new decoy is watched once it is added to the list. The
API checks the list when the sensor set is saved (`PUT
/api/v1/agents/:id/sensors`, `apps/api/src/routes/agents.ts`) and refuses
it with `400 winlog_token_invalid`, naming the token, when a token does
not exist, is not an `ad_account`, is not active, is listed twice, or names
the same account as another listed token (letter case ignored; a
computer's name with its `$`).

It stores the sensor's configuration as
`tokens`, `accounts` (each token's id, account name and kind, read from
the token's own configuration, never from the request) and `token_id`;
any other key it was sent is dropped. Further rules:

- An enabled `winlog` sensor is saved for a Windows agent only: on any
  other agent the save is refused, `400 winlog_windows_only`. A disabled
  one is saved on any agent, and may list no token yet.
- An agent runs at most one enabled `winlog` sensor (`400
  winlog_one_per_agent`): two subscriptions would report every event
  twice.
- The sensor's own `token_id` is a `honeypot` token like any sensor's
  (made at the save when none is given); it carries the sensor's own
  reports, `events_truncated`, `events_skipped` and `bookmark_lost`. An
  `ad_account` token is never a sensor's own token, nor a decoy file of
  an `smb` or `ssh` sensor (`400 winlog_token_invalid`), and is never
  deployed to a host
  (`400 directory_token_not_deployable`). A breadcrumb cannot target a
  `winlog` sensor (`400 target_invalid`).
- A listed token is bound to the agent while an enabled `winlog` sensor
  of that agent lists it. A save that drops it from the list, disables the
  sensor or removes it unbinds it; a disabled `winlog` sensor binds no
  listed token. The bindings of other token types are kept as before, and
  another agent that lists the same token keeps its own.

  A report of an
  unbound token still in the agent's spool is refused
  ([Trigger spool](spool.md)).
- A listed token that is paused or revoked later makes the next save of
  the agent's sensors fail, naming it: remove it from the list. Meanwhile
  the agent's reports of it answer `404` and are dropped.
- A token any agent's sensor lists, enabled or not, is not hard-deleted
  (`409 directory_token_watched`, naming the agents; a bulk delete with
  one such token deletes nothing): remove it from the sensor first.
- A Windows agent re-enrolled on another system has its `winlog` sensor
  disabled ([Enrollment](enrollment.md)).

The agent checks the configuration again and fails the sensor with the
reason when `token_id` is not a token id, or when `accounts` is empty, has
more than 64 entries, or holds an entry whose token id is not one, whose
name is empty, over 64 bytes, or holds a control character, `\`, `@`,
`<`, `>`, `&`, `"` or `'`, whose kind is not one of the four, or whose
name was listed before (ASCII letter case ignored).

**What it reads.** It subscribes to the `Security` channel with a query
that names event ids only: 4768, 4769, 4771, 4625, 4624 and 4776. Nothing
from an event or from a token's configuration is put in the query; account
names are compared in the agent, so every one of those events on the
controller is read.

An event names a decoy when its `TargetUserName`
(for 4769, its `ServiceName`: the account the service ticket is for) is a
listed account's name, after one leading `DOMAIN\` and one trailing
`@realm` are removed, comparing the ASCII letters A to Z without regard to
case and nothing else.

A client chooses the name and the form it sends, so
`CORP\SVC-SQL01` and `svc-sql01@CORP.EXAMPLE.TEST` match `svc-sql01`; a
full-width letter or the Kelvin sign does not. One event gives at most one
report. The events of other accounts, most of what a controller logs, are
dropped by one scan of the event's text before it is parsed.

An event
whose rendering is over 64 KiB, or that Windows cannot render, is skipped
and never parsed: it may have named a decoy (a padded workstation name),
so the count is reported as `events_skipped` (medium, on the sensor's own
token, `count`), at most once a second.

One that does not parse is
dropped and counted in the agent's log, not reported.

| Event id | Logged by the controller when | Reported as |
|---|---|---|
| 4768 | A ticket-granting ticket was requested for the account | `asrep_roast`, high, when it was issued without pre-authentication (`PreAuthType` 0); `tgt_requested`, high, when it was issued otherwise; `tgt_request_failed`, medium, when it was refused (a `Status` that is not 0, or one that cannot be read) |
| 4769 | A service ticket was requested; logged for every service ticket the controller issues, and reported only when the service is a decoy account | `service_ticket_requested`, high, whatever its encryption type and outcome |
| 4771 | Kerberos pre-authentication failed | `preauth_failed`, medium |
| 4776 | The controller validated an account's credentials for NTLM: logged on the controller for an NTLM logon anywhere in the domain; the event holds no address | `ntlm_validation_succeeded`, high, when its `Status` is 0; `ntlm_validation_failed`, medium, otherwise |
| 4624 | A logon succeeded on this host (on a controller, a logon to the controller itself) | `logon_succeeded`, high |
| 4625 | A logon failed on this host | `logon_failed`, medium |

A Kerberoast with AES is reported as well: `weak_etype: true` marks a
ticket encrypted with RC4 or DES (`0x17`, `0x18`, `0x1`, `0x3`), `false`
any other type. An `admin_lookalike` account is disabled, so what names it
can only fail. An NTLM logon to the controller itself gives two reports,
its 4776 and its 4624 or 4625. The fields of each report are in
[Events the honeypots report](reports.md).

**Severity, never `critical`.** A `winlog` report is an agent's report,
recorded at most `high`. Only two proofs make an incident `critical`: a
breadcrumb's password on an agent's report and a cloud token's secret on
the gateway's event
([`docs/SECURITY-OVERVIEW.md`](agent-trust.md)). An
event read from a controller's log is the agent's own word for what the log
holds, so a successful logon as a decoy is `high`, as any agent's report
can be.

**At most 20 reports a second for each decoy, 200 in all.** The sensor
reports at most 20 events naming one decoy account for each second of the
log, the second the event was logged (`SystemTime`; an event whose time
cannot be read counts in the agent's current second), and at most 200 for
all its accounts together, so a flood about one decoy does not hide
another's events.

The rest are counted, and one `events_truncated` report
(on the sensor's own token, at the highest severity among the reports it
dropped, so `high` when a `high` one was dropped, else `medium` or `low`;
with `count`, `event_ids`, the distinct event ids dropped, at most 5, and
`accounts`, up to 5 decoy account names that had reports dropped) is sent
a second later by the agent's clock, or when the sensor stops.

A backlog
read after the agent was stopped is reported as it was spread when it was
logged: up to those limits for each second of it, within the limits of
the [spool](spool.md).

**Where it resumes.** The sensor keeps its position in the log as a
bookmark in the key store, `<state dir>/keys/winlog-bookmark`
([Keys in the state directory](keystore.md)). It is saved
at most once a second while events arrive and once more when the sensor
stops, and only after the reports of the events before it were written to
the spool.

After a restart it reads on from the event after the bookmark,
so a clean stop misses nothing. After a crash between a report and the
next save, the events since the last save are read and reported again;
each report's event id is derived from the controller's name, the event's
record id, its event id and its time, so the console answers the second
report `200 duplicate` and records it once.

With no stored bookmark (the
first start; every start when the key store is held in memory; a bookmark
that cannot be read, which also marks the sensor failed) the sensor reads
the events written from then on; earlier ones are not read.

**A lost position.** When the log no longer holds the bookmarked event
(it was cleared, or has wrapped past it), or loses the running
subscription's position, the sensor reports `bookmark_lost` (medium, on
its own token) each time, clears the stored bookmark and reads on from the
events written from then on: the events in between are not read.

A
bookmark that cannot be stored (larger than the key store's 64 KiB, or a
write error) marks the sensor failed until one is stored; a restart then
reads on from the last one stored.

**Errors.** When the subscription fails (the event log service restarted,
an RPC error), the sensor shows `failed` with the error and subscribes
again from the last bookmark stored, after 1 s, then 2 s, 4 s and so on up
to a minute; the wait starts again at 1 s after a subscription that
delivered an event or lasted a minute.

It shows `running` again at the new
subscription's first event, saved position, skip or lost position, or once
it has lasted 2 seconds.
An event Windows cannot render is skipped, counted and reported as
`events_skipped`, and the bookmark moves past it; 16 such events in a row
end the subscription with the error, which is then retried the same way.

**What the domain controllers need.**

- **Audit policy.** Each controller must log these, success and failure,
  under Advanced Audit Policy Configuration: Account Logon, "Audit
  Kerberos Authentication Service" (4768, 4771), "Audit Kerberos Service
  Ticket Operations" (4769) and "Audit Credential Validation" (4776);
  Logon/Logoff, "Audit Logon" (4624, 4625). Without it Windows writes
  nothing and the sensor reports nothing, while it shows `running`.
- **An agent on every domain controller.** An event is logged only on the
  controller that handled the request, and a client may ask any of them.
  A controller without a `winlog` sensor is a blind spot.
- **Read access to the Security log.** The installed service runs as
  `LocalSystem`, which has it.

**What it does not see.** Directory reads (LDAP reconnaissance of the
account, event 4662) and changes to it (5136) are not read. A name that
the directory treats as the decoy's but that differs in other than ASCII
letter case (a full-width letter, the Kelvin sign) is not matched.

The
sensor reads every 4624, 4769 and 4776 the controller logs, and a busy
controller logs many: what that costs on a real controller was not
measured ([`docs/SECURITY-OVERVIEW.md`](limits.md)).
