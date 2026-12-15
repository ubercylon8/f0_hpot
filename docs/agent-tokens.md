# Agent and directory tokens

## `honeypot`

**`honeypot` is the odd one out.** It plants no artifact a network
attacker could ever reach: `matchTrigger` returns `{ matched: false }`
unconditionally, so no gateway HTTP/DNS/SMTP event can trip it — full
stop. Its only purpose is to give an agent-run sensor (SSH, SMB, RDP,
HTTP login, planted-credential, file-watch, and the `winlog` sensor's own
reports — see the agent's own sensor kinds) a managed, revocable token id to report detections against.

Agent-reported incidents carry their own severity (`low`, `medium` or
`high`; a reported `critical` is recorded as `high`) and bypass the type's
`matchTrigger` entirely. Only a report made with an agent's own key is
agent-reported, and an agent's report for a token it was not given (by one
of its sensors or a deployment) is refused with `422`.

A report made with
any other credential is judged by `matchTrigger`, which a `honeypot` token
never matches.

**You will almost never create one by hand.** Since the sensor-provisioning
fix, saving a sensor in the Agents console tab without a `token_id`
automatically creates a `honeypot` token for it — named `<hostname> ·
<sensor kind>` (e.g. `dmz-01 · ssh`), with `sensor`/`host` config populated
so the artifact label reflects it.

Create one manually only when you want
several sensors across different agents to share a single revocable token —
then paste that token's id into the `token_id` field behind each sensor
row.

**Config:** `sensor` (label) and `host` (label) — cosmetic only, they
render into the artifact's display label and are otherwise unused by
`matchTrigger`.

**Each breadcrumb gets its own.** Planting a breadcrumb
([`docs/USER-GUIDE.md`](breadcrumbs.md)) creates a `honeypot`
token named `<hostname> · breadcrumb <kind>` (config
`sensor: planted_credential`), bound to the planting agent. The agent
reports reads and changes of the planted file (`bait_file_touched`), a
change of its metadata alone (`bait_file_metadata_changed`, medium) and
its deletion (`bait_file_deleted`) against it, and the newest such
incident is the breadcrumb's "last touched".

While it is paused or revoked those reports are not recorded.
It does not carry the credential's use: that is an incident on the
target honeypot's token, linked to the breadcrumb.

> **One SSH session produces several incidents.** The SSH sensor reports
> the login (`credential_attempt`, or `publickey_attempt` for a refused
> key), then one `command` incident for each command run after it, plus
> `sudo_password` for a password given to `sudo`, `su`, `passwd` or
> `chpasswd`, and `forward_refused` for a refused forwarding request, all
> against the same honeypot token and told apart by their `event` field.
> They are separate evidence, not duplicate alerts; an alert channel's
> throttle (per token and source IP) can report a burst of them as a
> digest.

> The SMB
> and RDP sensors do the same for their own steps
> ([`docs/AGENT-GUIDE.md`](reports.md)).

## `ad_account`

**An Active Directory decoy is an account in your own directory, made by
a script you read and run.** The product never connects to the domain,
holds no credential of it and creates nothing in it: the token's two
files are PowerShell scripts, and a `winlog` sensor on a domain controller
reads the controller's Security log and reports the events that name the
account ([`docs/AGENT-GUIDE.md`](winlog.md)).

**Config:** `sam_account_name` (1 to 20 letters, digits, `.`, `_` or
`-`, starting with a letter or digit, not ending in a dot), `kind` (below),
an optional `description` (at most 200 letters, digits, spaces and
`. , ( ) / _ : -`), `spn` (required for `kerberoast`, refused for any
other kind) and `dns_host_name` (required for `computer`, refused for any
other kind).

A computer's name is at most 15 characters, letters, digits
and inner hyphens, with at least one letter. Every value reaches a script
as a single-quoted PowerShell literal, after the schema refused every
character a name does not need.

| `kind` | What the create script makes |
|---|---|
| `kerberoast` | An enabled user account with the service principal name you give (`spn`, for example `MSSQLSvc/db01.corp.example.test:1433`): a service ticket requested for it is what Kerberoasting asks for. The SPN must not name a real host or alias in the domain: it could break Kerberos for that host's service |
| `asrep` | An enabled user account with Kerberos pre-authentication turned off: a ticket requested for it without pre-authentication is what AS-REP roasting asks for |
| `admin_lookalike` | A disabled user account in no group, under a name you choose to look like an administrator's: any use of it can only fail |
| `computer` | An enabled computer account, `<name>$`, with the DNS host name you give |

**Artifacts:** `create-account.ps1` and `remove-account.ps1`, plain
ASCII text with CRLF line ends. Nothing in either script, or in the object
it makes, names this product or holds the token id; the description is the
one you typed, or none. Read both before you run them.

- **Running the create script** needs the `ActiveDirectory` PowerShell
  module and an account allowed to create accounts where you put it.
  `-Path '<OU>'` chooses the organizational unit (for example
  `-Path 'OU=Service Accounts,DC=corp,DC=example,DC=test'`); without it
  the directory's default container is used. The script declares
  `-WhatIf` and `-Confirm` (`SupportsShouldProcess`).
- **The password** is 40 characters drawn by the script from the system's
  random number generator, drawn again until it has an upper-case letter,
  a lower-case letter and a digit and holds no three consecutive
  characters of the account's name (compared character by character). It
  exists only as an array of characters, appended one at a time to a
  secure string by method calls, then cleared: no cmdlet receives it, so
  PowerShell module logging (event 4103, which records the values a
  cmdlet is called with) does not record it.

  It is never printed, written
  to a file or returned, and the product never sees it. Nobody knows it.
- **The output** is the new object's GUID and nothing else. Keep it: the
  remove script needs it.
- **A failed create** stops with the cmdlet's own error and prints no GUID.
  An object made before the failure stays in the directory (for `asrep`,
  if turning pre-authentication off failed: an enabled account that still
  requires it): find it by its name and remove it yourself.
- **The remove script** takes `-ObjectGuid <GUID>`, reads the object with
  that GUID, and deletes it only when its `sAMAccountName` is the decoy's
  (letter case ignored; a computer's with its `$`), after asking you to
  confirm; any other object is left, with "The object with this GUID does
  not have the expected account name; nothing was removed."

  It leaves out
  `-Recursive` on purpose: an object with children (a computer object can
  have some) is not removed, and the cmdlet says so.
- **What the object looks like.** The script sets the name, the
  description you typed and what the kind needs, nothing else: a user
  decoy has no UPN, `displayName`, `givenName` or `sn`, its CN is its
  account name, and its logon count is 0; a computer decoy has no
  `operatingSystem`.

  That shape is the same in every deployment, and a
  careful attacker can fingerprint it. You may set those attributes by
  hand after the script has run: the sensor matches the account name
  only, so it is unaffected.

**Trigger:** none from the gateway: `matchTrigger` never matches. A
`winlog` sensor that lists the token reports the controller's events that
name the account: a ticket-granting ticket issued for it (`asrep_roast`,
`tgt_requested`), a service ticket requested for it
(`service_ticket_requested`, whatever its outcome), a logon as it
(`logon_succeeded`) and an NTLM validation of its credentials that
succeeded (`ntlm_validation_succeeded`) are **high**; a ticket-granting
ticket request, a pre-authentication, a logon or an NTLM validation that
failed is **medium**. The
events, their fields and what the controllers must log are in
[`docs/AGENT-GUIDE.md`](winlog.md).

**Never `critical`.** A report of the `winlog` sensor is an agent's report,
recorded at most `high`; only two proofs make an incident `critical`, a
breadcrumb's password on an agent's report and a cloud token's secret on
the gateway's event ([`docs/SECURITY-OVERVIEW.md`](agent-trust.md)).
An event read from a controller's log is the agent's word for what the log
holds, so a successful logon as the decoy is `high`.

**Watching it:** list the token in the `winlog` sensor of an agent on
every domain controller (an event is logged only on the controller that
handled the request). It must be active when the sensor is saved. An
`ad_account` token is not deployed to a host (`400
directory_token_not_deployable`), not served as a decoy file, and not
another sensor's own token (`400 winlog_token_invalid`, for both).

**Deleting it:** run the remove script as well; deleting the token removes
nothing from the directory. Remove it from the `winlog` sensor first: a
hard delete (single or bulk) of a token that any agent's sensor lists,
enabled or not, is refused (`409 directory_token_watched`, naming the
agents), and nothing is deleted.

Revoking or pausing it is not refused:
the agent still watches the account, and its reports are dropped (`404`).
Once the token is off the sensor, a report of it still in the agent's
spool is refused and raises `agent_report_refused`
([`docs/AGENT-GUIDE.md`](spool.md)).

---
