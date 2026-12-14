# Token Types

f0_hpot ships 17 token types. A matching trigger records an incident.
[Alerting](ALERTING.md) explains when a channel receives a notification
and how throttling and suppressions affect delivery.
This page is the reference for what each type actually plants, what trips
it, how severe that trip is scored, and where it's worth deploying.

Every type is defined in `packages/tokens-core/src/` as a single
`TokenTypeDefinition` implementing `generate()` (produces the artifact) and
`matchTrigger()` (decides whether an incoming gateway event is a real hit,
and at what severity). Related types are grouped a few to a file —
`network-tokens.ts`, `document-tokens.ts`, `pdf-clone-tokens.ts`,
`cloud-tokens.ts`, `directory-tokens.ts` — and all of them are listed in
`registry.ts`. The gateway
(`apps/gateway`) only recognizes the token id in
attacker-controlled input and forwards a candidate event; the API
(`apps/api`) is what actually runs `matchTrigger` and creates the incident.
For an agent report, the API checks the token binding and uses the
agent's severity up to `high`. Only the API can raise it to `critical`.

## Summary

| Type | Artifact you plant | What trips it | Severity | Group | ATT&CK techniques |
|---|---|---|---|---|---|
| `web_bug` | 1×1 pixel URL | any HTTP fetch of the pixel | medium | Network | T1005 |
| `custom_image` | operator-uploaded image URL | any HTTP fetch of the image | medium | Network | T1005 |
| `dns` | unique hostname | any DNS resolution of the name | high | Network | T1018 |
| `email` | unique trigger address | inbound mail to the address (needs MX + inbound :25) | high | Network | T1589.002 |
| `windows_folder` | folder containing `desktop.ini` | Explorer resolving the icon's UNC path → DNS | high | Network | T1039, T1083 |
| `sensitive_cmd` | fake command-output page | HTTP fetch of the decoy page | high | Network | T1016, T1033 |
| `fast_redirect` | link that 302s onward | the click — captured, then redirected | medium | Network | T1005 |
| `sql_injection` | decoy endpoint rules | a request matching the injection decoy | high | Network | T1190 |
| `qr_code` | printable QR PNG | scanning it (fetches the encoded URL) | high | Documents | T1005 |
| `word_doc` | `.docx` with a remote image | opening it in Word | high | Documents | T1005, T1039 |
| `excel_doc` | `.xlsx` with a hyperlink | opening / following the link | high | Documents | T1005, T1039 |
| `pdf_doc` | PDF with an open-action | opening it in a reader that honours the action | high | Documents | T1005, T1039 |
| `cloned_website` | beaconed clone of a real page | loading the clone | high | Documents | T1566.002, T1583.001 |
| `aws_keys` | a real IAM user's access key, which may do nothing, made by a Terraform module you apply | a call made with the key, reported by your account's CloudTrail and EventBridge | critical (`key_used`); any other request to its address low (`probe`) | Cloud decoys | T1078.004, T1552.001 |
| `azure_config` | a real service principal's client secret, which may do nothing, made by a Terraform module you apply | a sign-in with the secret, reported by an Azure Monitor alert | critical (`key_used`); any other request to its address low (`probe`) | Cloud decoys | T1078.004, T1552.001 |
| `ad_account` | an account in your Active Directory, made by a PowerShell script you run | a domain controller's Security log event naming it, reported by a `winlog` sensor | high (a ticket issued, a logon or an NTLM validation that succeeded); medium (one that failed); never critical | Agent | T1087.002, plus its `kind`'s (below) |
| `honeypot` | *nothing* — a reference token | an agent sensor reporting against it | n/a — never matches | Agent | none of its own: its sensor's (below) |

All 17 rows come straight from `tokenTypeSchema` in
`packages/shared/src/token.ts` — that enum is the authoritative list. If a
type isn't in this table, it isn't a real token type.

### ATT&CK techniques

The last column is what a hit on the type points to in MITRE ATT&CK
(Enterprise, v20.1), from `TOKEN_TYPE_TECHNIQUES` in
`packages/shared/src/attack.ts`, where each mapping has its reason
beside it. An incident, an incident group and an alert list the union of
their token type's techniques, an `ad_account` token's kind's and, for an
agent's report, the reporting sensor's
([`docs/USER-GUIDE.md`](USER-GUIDE.md#attck-techniques)). Techniques are
a label only: they never set or change a severity. For `aws_keys` and
`azure_config` the type lists T1078.004 on a `probe` too; the severity
(`critical` for `key_used`, `low` for a probe) says whether the key was
used.

| `ad_account` kind | Adds |
|---|---|
| `kerberoast` | T1558.003 |
| `asrep` | T1558.004 |
| `admin_lookalike` | T1078.002, T1110 |
| `computer` | T1018 |

| Sensor kind | Techniques |
|---|---|
| `ssh` | T1021.004, T1110 |
| `http_login` | T1110 |
| `smb` | T1021.002, T1039 |
| `rdp` | T1021.001, T1110 |
| `planted_credential` | T1552.001 (the read of the file; the credential's use is an incident on its target honeypot) |
| `file_watch` | T1005, T1083 |
| `winlog` | T1110, T1558 |

| Id | MITRE name | Tactics |
|---|---|---|
| T1005 | Data from Local System | Collection |
| T1016 | System Network Configuration Discovery | Discovery |
| T1018 | Remote System Discovery | Discovery |
| T1021.001 | Remote Services: Remote Desktop Protocol | Lateral Movement |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | Lateral Movement |
| T1021.004 | Remote Services: SSH | Lateral Movement |
| T1033 | System Owner/User Discovery | Discovery |
| T1039 | Data from Network Shared Drive | Collection |
| T1078.002 | Valid Accounts: Domain Accounts | Initial Access, Persistence, Privilege Escalation, Stealth |
| T1078.004 | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth |
| T1083 | File and Directory Discovery | Discovery |
| T1087.002 | Account Discovery: Domain Account | Discovery |
| T1110 | Brute Force | Credential Access |
| T1190 | Exploit Public-Facing Application | Initial Access |
| T1552.001 | Unsecured Credentials: Credentials In Files | Credential Access |
| T1558 | Steal or Forge Kerberos Tickets | Credential Access |
| T1558.003 | Steal or Forge Kerberos Tickets: Kerberoasting | Credential Access |
| T1558.004 | Steal or Forge Kerberos Tickets: AS-REP Roasting | Credential Access |
| T1566.002 | Phishing: Spearphishing Link | Initial Access |
| T1583.001 | Acquire Infrastructure: Domains | Resource Development |
| T1589.002 | Gather Victim Identity Information: Email Addresses | Reconnaissance |

Each id and name above was checked by hand against its page on
attack.mitre.org; the tactics are MITRE's (in v20.1, TA0005 is Stealth
and Defense Impairment, TA0112, is new). The table holds only techniques
that a type, kind or sensor maps to, which `attack.test.ts` keeps so, and
the Coverage page lists every one of them, covered or not.

---

## Network tokens

These are served directly by the gateway. The token id is embedded in a
hostname label or the first URL path segment; the gateway lowercases and
extracts it before ever asking the API whether it's real.

### `web_bug`

**Artifact:** a URL — `<gateway>/<tokenId>/pixel.gif` — serving a static 1×1
transparent GIF. No config.

**Trigger:** any HTTP GET of that path. Severity: **medium**.

**Plant it:** emails, wikis, internal bookmark pages, anywhere an HTML
`<img>` tag or link preview will fetch it automatically.

### `custom_image`

**Artifact:** a URL — `<gateway>/<tokenId>/image` — serving an image you
upload after creation (`POST /api/v1/tokens/:id/image`; ≤4 MiB, common
raster formats). Until you upload one, the URL has nothing behind it.

**Trigger:** any HTTP GET of that path. Severity: **medium**.

**Plant it:** anywhere a web bug would go, when you want the bait to look
like your own logo, screenshot, or document thumbnail instead of a blank
pixel.

### `dns`

**Artifact:** a unique hostname, `<tokenId>.<baseDomain>`. No config.

**Trigger:** any DNS query naming that hostname (as the query name or one of
its labels). Severity: **high** — a DNS lookup for a name that exists only
in one config file or one attacker's notes is rarely accidental.

**Plant it:** `/etc/hosts` entries, tool configs, internal documentation,
anywhere that gets read rather than executed. Requires your zone delegated
to (or served by) the gateway's authoritative DNS.

### `email`

**Artifact:** a unique address, `<tokenId>@<mailDomain>` (defaults to the
base domain; `mail_domain` config overrides it per-token).

**Trigger:** inbound SMTP `RCPT TO`/delivery naming that address. Severity:
**high**. Requires MX records pointing at the gateway and inbound `:25`
actually reaching it — without that wiring the address is a dead end that
looks planted but never fires.

**Plant it:** breach-filler credential dumps, retired resumes, "contact"
fields in decoy config files.

### `windows_folder`

**Artifact:** a `desktop.ini` file (plus a readme) whose `IconResource`
points at a UNC path on the token's hostname — `\\<tokenId>.<baseDomain>\share\folder.ico`.
No config.

**Trigger:** Windows Explorer resolving that UNC path to render the folder
icon sends a DNS query for the hostname; that query is what actually fires
the alert (a `dns`-shaped match, severity **high**). Browsing the folder is
enough — nothing needs to be opened.

**Plant it:** drop `desktop.ini` into a folder an intruder would browse
(e.g. `Finance\Payroll Exports`), then mark the folder and file `system`/
`hidden` so Explorer reads it (`attrib +s`/`attrib +h`). Explorer caches
folder icons, so test from a machine that hasn't opened the folder before.

### `sensitive_cmd`

**Artifact:** a URL — `<gateway>/<tokenId>/cmd/<cmd_name>` — serving a
realistic fake output page. `cmd_name` config picks the flavor: `ifconfig`
(default), `ipconfig`, `whoami`, or `cat_etc_shadow`.

**Trigger:** any HTTP fetch of `/<tokenId>/cmd` or `/<tokenId>/cmd/...`.
Severity: **high**.

**Plant it:** behind a bookmarklet, shell alias, or "helpful" documentation
link — something that looks like it *runs* a command but actually just
fetches a page. Someone triggering "the wrong" planted command from a bait
doc is exactly the signal this is for.

### `fast_redirect`

**Artifact:** a URL — `<gateway>/<tokenId>/r` — that 302-redirects to a
`target_url` you configure (required).

**Trigger:** any HTTP fetch of that path — the visitor is captured (source
IP, UA, etc.) *before* the redirect fires. Severity: **medium**.

**Plant it:** link-tracking inside documents, shortened URLs, anywhere you
want a working link that also tells you who clicked it.

### `sql_injection`

**Artifact:** a config snippet (nginx `location` block or Apache
`Redirect`) that 302s a decoy path (`path`, default `/search.php`) on
**your own** web server to `<gateway>/<tokenId>/sqli`. `server_kind` picks
nginx or apache.

**Trigger:** any HTTP fetch of `/<tokenId>/sqli` — i.e., a scanner or
attacker hitting your decoy "vulnerable" endpoint and getting redirected
into the tracker. Severity: **high**.

**Plant it:** deploy the generated rule on a real, internet-facing web
server. This is the one network type whose artifact lives outside f0_hpot
entirely — the gateway only ever sees the resulting redirect.

---

## Document tokens

### `qr_code`

**Artifact:** a printable PNG QR code encoding `<gateway>/<tokenId>/qr`,
plus the URL itself. Optional `filename`.

**Trigger:** scanning the code (or otherwise fetching the encoded URL).
Severity: **high**.

**Plant it:** printed and stuck somewhere physical, or embedded in a slide
deck / PDF / poster — anything a phone camera might scan.

### `word_doc`

**Artifact:** a `.docx` (default `quarterly_report.docx`, or your
`filename`) containing an image relationship marked
`TargetMode="External"`, pointing at `<gateway>/<tokenId>/pixel.gif`.

**Trigger:** Word resolving that external image when the document is
opened (and remote content isn't blocked). Severity: **high**.

**Plant it:** shared drives, intranets, bait email attachments. Pick a
`filename` that blends into the share it lands in — the generated default
is a placeholder, not camouflage.

### `excel_doc`

**Artifact:** an `.xlsx` (default `figures.xlsx`) with one hyperlinked
cell, external relationship targeting `<gateway>/<tokenId>/pixel.gif`.

**Trigger:** clicking the hyperlink from within Excel. Severity: **high**.

**Plant it:** same bait locations as `word_doc` — this one needs the click,
not just the open.

### `pdf_doc`

**Artifact:** a hand-built PDF (default `confidential_report.pdf`) whose
`/OpenAction` fires a URI action at `<gateway>/<tokenId>/pixel.gif`, with a
link annotation over the visible text pointing at the same URL.

**Trigger:** either the open-action firing when the document is opened, or
the link being clicked — both resolve the same tracking URL. Severity:
**high**. Detection depends on the reader actually honoring open-actions
and remote URI fetches; some viewers strip or sandbox both, so treat this
as the least reliable of the document types.

**Plant it:** anywhere a Word/Excel bait file would go, when a PDF fits the
pretext better.

### `cloned_website`

**Artifact:** a copy of a page you point it at (`target_url`, required),
fetched and stored at creation time, served from
`<gateway>/<tokenId>/site` with an invisible beacon injected into the
markup (the markup itself is left otherwise unmodified).

**Trigger:** loading the cloned page — either the `/site` path itself or a
beaconed request that hits `/pixel.gif` inside it. Severity: **high**.

**Plant it:** phish-test your own users, or watch for link-scrapers picking
up a lookalike of your VPN/SSO portal. The token detail view shows clone
status — re-clone if the source page changed or the fetch failed.

---

## Cloud decoys

**A cloud decoy is a real key in your own cloud, and reports nothing until
its module is applied.** An `aws_keys` or `azure_config` token is set up in
two steps from its page: download its Terraform module and apply it, with
your own credentials, in the AWS account or Entra ID tenant to watch; then
paste back the key the module output. Until then the token is `not_armed`:
it has no key to plant or download (the credentials download answers
`409 not_armed`), and nothing to report. Once the key is pasted back it is
`armed`, with the key id and when. A key of the wrong shape is refused
`400 invalid_key`, which names the field and the shape it needs, never the
value. The platform
creates nothing in your cloud, holds no credential of it, and makes no
request to a cloud provider: the key is checked by its shape alone, and
your cloud posts each use of it to the gateway. The permissions, refusals
and audit of each step are in
[`docs/SECURITY-OVERVIEW.md`](SECURITY-OVERVIEW.md#cloud-decoys).

**Artifacts:** the token's address, `<gateway>/<tokenId>/aws` or
`<gateway>/<tokenId>/azure`, and a readme with the two steps. No config.
The module (`main.tf`) and, once the token is armed, the credentials file
are downloaded from the token's page, each with `credentials:reveal` and
`tokens:write`. The module, and arming, are refused while the gateway's
origin (`F0_GATEWAY_ORIGIN`) is not a bare `https` origin (`409
gateway_origin_not_https`: the cloud posts to `https` only) or its host is
not one of `F0_TOKEN_DOMAINS` (`409 gateway_origin_not_token_domain`: the
gateway answers a cloud path only on a token domain, and the cloud would
not retry, so every event would be lost).

**Trigger:** the API decides from the token's ingest secret, a secret the
module gives your cloud to present with each event. An event the gateway
forwards from the token's address with that secret is `key_used`, severity
**critical**, with the caller's address and the time the cloud event
states: your cloud's event, or a forgery by whoever holds that secret
([who can](SECURITY-OVERVIEW.md#known-limits)). Any other request to the address (without the secret, with a
wrong one, or from a console key or an agent, whatever it sends) is a
`probe`, severity **low**, and its cloud fields are only what the sender
wrote. A verified event your cloud delivers twice is recorded once.

**Plant it:** as an `aws_profile` or `azure_profile` breadcrumb on an
enrolled host
([`docs/AGENT-GUIDE.md`](AGENT-GUIDE.md#breadcrumbs)), which links a use
of the key to the host it was planted on, or as a decoy file on an `smb`
or `ssh` sensor
([`docs/AGENT-GUIDE.md`](AGENT-GUIDE.md#decoy-files-files)), never both:
a key served as a decoy file cannot be planted, even after the file is
removed, until the token is armed with a new key, and a key a breadcrumb
holds cannot be served (`409 cloud_token_in_use`). A token's key is
planted by one breadcrumb, for good once its file was written. A cloud
token cannot be deployed (`409 cloud_token_not_deployable`): a
deployment's file is stored in clear, where a breadcrumb keeps the key
sealed.

- A breadcrumb's profile is never `default`, in any letter case: an AWS
  or Azure command-line tool or SDK on that host would use it without
  being asked, and a real user's own calls would raise `key_used`.
- A tool that reads the fixed path, `~/.aws/credentials`, finds the file
  only there; a backup-style name (`credentials.bak`, `sp-old.json`) is
  found by a person, or by a tool that copies whole folders. The first
  path the console suggests for an `aws_profile` is `~/.aws/credentials`;
  where that file already exists, the plant is refused (`exists_not_ours`)
  and the file is left as it is.
- `~/.aws/config`, `~/.azure/config`, anything in `~/.aws/cli` and
  anything in `~/.azure/cliextensions` are never written, for any file
  the console writes: each runs code or a command on the next call of
  the tool (a `credential_process` line, a `!` alias or a plugin, an
  extension or a directory extensions are loaded from).

**Pausing or revoking it:** a cloud breadcrumb not yet planted is not
delivered while its token is paused or revoked; a file already planted
stays planted, and watched.

**Deleting it:** run `terraform destroy` with the token's module as well;
deleting the token removes nothing from your cloud. A token whose key a
breadcrumb that is not retired, orphaned or abandoned carries cannot be
hard-deleted (`409 cloud_token_planted`): retire the breadcrumb first. A
hard delete also clears the key from the stored files of the token's
ended breadcrumbs.

### `aws_keys`

**What the module makes:** an IAM user whose one policy denies every
action on every resource, its access key (no end date), and EventBridge
rules that post each of the user's CloudTrail events to
`<gateway>/<tokenId>/aws`, with the ingest secret in the `x-api-key`
header, at most 5 a second.

**What it needs:** the Terraform AWS provider 5.27 or later; a CloudTrail
trail with logging on, multi-Region, logging read and write management
events and global service events; the `aws` partition (GovCloud and China
are not supported).

**What it reports:** each management call made with the key, read-only
or not, in the module's region; IAM calls and calls to STS's global
endpoint, which CloudTrail records in `us-east-1` (the module adds rules
there when its region is another); and calls made with temporary
credentials the key obtained from `sts:GetSessionToken`. `keyMatches` says
whether the event named the armed key id: `false` for such temporary
credentials, whose key id is another, and `null` when the event did not
state a key. **Not reported:** calls in any other
region; data events (S3 object reads and writes, for example) your trail
does not log; a key that is only tested offline. Whether a call AWS denied
reaches EventBridge, AWS's documentation does not say. Events over 5 a
second arrive late: EventBridge retries them for up to 24 hours, then
drops them; the module sets no dead-letter queue.

**Who can read the secret:** besides the module's Terraform state,
EventBridge keeps the ingest secret in a Secrets Manager secret in the
account; anyone who can read it can post events the console records as
`key_used`.

**The file:** a `credentials` file in the AWS format, one section named
after the profile, with the key and a `region` line naming the module's
region. Every file has the region line: it steers a thief's calls into
the region the module watches.

### `azure_config`

**What the module makes:** an Entra ID application and service principal
with no role and no API permission, a client secret valid until 2099, a
Log Analytics workspace (billed per GB, kept 30 days) that receives the
tenant's service principal sign-in logs through a diagnostic setting, and
an alert that every five minutes posts each sign-in of the application to
`<gateway>/<tokenId>/azure/<ingest secret>`.

**What it needs:** Microsoft Entra ID P1 or P2; at least the Security
Administrator role in Entra ID, for the tenant's diagnostic setting, and
Contributor on the subscription; a free diagnostic setting (Azure Monitor
allows five per resource); `azurerm` 4.11 or later and `azuread` 3.0 or
later, with `ARM_SUBSCRIPTION_ID` set.

**What it reports:** sign-ins of the decoy application, minutes after
Entra ID logs them; a new diagnostic setting can take up to three days to
send its first logs. The alert posts each sign-in twice by design; the
console records one incident when the alert carries the sign-in's time as
a dimension (not exercised). **Not reported:** anything but this
application's sign-ins; rows a run delayed by more than five minutes
misses; sign-ins beyond 6,000 in one run.

**What it costs:** the diagnostic setting sends every service principal
sign-in of the tenant to the workspace, not only this application's, and
each sign-in is an alert, billed as one.

**Who can read the secret:** the webhook address ends with the ingest
secret and is readable by anyone with Reader on the module's resource
group or above, who can then post events the console records as
`key_used`. Apply it where only the people who may see this decoy hold
Reader.

**The file:** the three variables the Azure SDKs read (`AZURE_TENANT_ID`,
`AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`), or the JSON `az ad sp
create-for-rbac` prints. The download is the variables (`.env`). A
breadcrumb's file name decides (`.json`; `.env`, or a name starting
`.env`), and otherwise its seed.

---

## Agent

### `honeypot`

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
of its sensors or a deployment) is refused with `422`. A report made with
any other credential is judged by `matchTrigger`, which a `honeypot` token
never matches.

**You will almost never create one by hand.** Since the sensor-provisioning
fix, saving a sensor in the Agents console tab without a `token_id`
automatically creates a `honeypot` token for it — named `<hostname> ·
<sensor kind>` (e.g. `dmz-01 · ssh`), with `sensor`/`host` config populated
so the artifact label reflects it. Create one manually only when you want
several sensors across different agents to share a single revocable token —
then paste that token's id into the `token_id` field behind each sensor
row.

**Config:** `sensor` (label) and `host` (label) — cosmetic only, they
render into the artifact's display label and are otherwise unused by
`matchTrigger`.

**Each breadcrumb gets its own.** Planting a breadcrumb
([`docs/USER-GUIDE.md`](USER-GUIDE.md#breadcrumbs)) creates a `honeypot`
token named `<hostname> · breadcrumb <kind>` (config
`sensor: planted_credential`), bound to the planting agent. The agent
reports reads and changes of the planted file (`bait_file_touched`), a
change of its metadata alone (`bait_file_metadata_changed`, medium) and
its deletion (`bait_file_deleted`) against it, and the newest such
incident is the breadcrumb's "last touched". While it is paused or revoked those reports are not recorded.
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
> digest. The SMB
> and RDP sensors do the same for their own steps
> ([`docs/AGENT-GUIDE.md`](AGENT-GUIDE.md#events-the-honeypots-report)).

### `ad_account`

**An Active Directory decoy is an account in your own directory, made by
a script you read and run.** The product never connects to the domain,
holds no credential of it and creates nothing in it: the token's two
files are PowerShell scripts, and a `winlog` sensor on a domain controller
reads the controller's Security log and reports the events that name the
account ([`docs/AGENT-GUIDE.md`](AGENT-GUIDE.md#the-winlog-sensor)).

**Config:** `sam_account_name` (1 to 20 letters, digits, `.`, `_` or
`-`, starting with a letter or digit, not ending in a dot), `kind` (below),
an optional `description` (at most 200 letters, digits, spaces and
`. , ( ) / _ : -`), `spn` (required for `kerberoast`, refused for any
other kind) and `dns_host_name` (required for `computer`, refused for any
other kind). A computer's name is at most 15 characters, letters, digits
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
  cmdlet is called with) does not record it. It is never printed, written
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
  not have the expected account name; nothing was removed." It leaves out
  `-Recursive` on purpose: an object with children (a computer object can
  have some) is not removed, and the cmdlet says so.
- **What the object looks like.** The script sets the name, the
  description you typed and what the kind needs, nothing else: a user
  decoy has no UPN, `displayName`, `givenName` or `sn`, its CN is its
  account name, and its logon count is 0; a computer decoy has no
  `operatingSystem`. That shape is the same in every deployment, and a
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
[`docs/AGENT-GUIDE.md`](AGENT-GUIDE.md#the-winlog-sensor).

**Never `critical`.** A report of the `winlog` sensor is an agent's report,
recorded at most `high`; only two proofs make an incident `critical`, a
breadcrumb's password on an agent's report and a cloud token's secret on
the gateway's event ([`docs/SECURITY-OVERVIEW.md`](SECURITY-OVERVIEW.md#agent-trust)).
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
agents), and nothing is deleted. Revoking or pausing it is not refused:
the agent still watches the account, and its reports are dropped (`404`).
Once the token is off the sensor, a report of it still in the agent's
spool is refused and raises `agent_report_refused`
([`docs/AGENT-GUIDE.md`](AGENT-GUIDE.md#trigger-spool)).

---

## On a honeypot

A token that has a file to plant (a document, a cloud token's
credentials) can also be served by an agent's honeypot: name it in the
`files` of an `smb` sensor with a `share`, which puts it on the share, or of an `ssh`
sensor, which puts it in the emulated shell's home directory
([`docs/AGENT-GUIDE.md`](AGENT-GUIDE.md#decoy-files-files)). The file
served is the one a deployment writes; for `aws_keys` and `azure_config`,
which are never deployed, it is the armed key's credentials file, not the
readme, and until the token is armed it is left out (`not_armed`). A
sensor naming a cloud token that a breadcrumb holds is not saved (`409
cloud_token_in_use`), and one naming an `ad_account` token is refused
(`400 winlog_token_invalid`): that token is an account in the directory,
and its files are the scripts that make and remove it. A read
of it on the honeypot is reported by the sensor, on the sensor's own
token, with the file's token as `artifact_of`. The file's own token fires
as it does anywhere else: a document when it is opened, which needs the
machine that opens it to reach the gateway; a cloud token's key when it is
used, as its cloud reports it.

---

## Where the trigger rules live

Every `matchTrigger` above mirrors a path the gateway actually serves in
`apps/gateway/src/artifacts.ts` (`pixel.gif`, `image`, `r`, `qr`,
`cmd/:name`, `site`, `sqli`, `azure`, `aws`) or an event kind it forwards
(`dns`, `smtp`). If you add a new token type, its `matchTrigger` rules and
the gateway's `artifactResponder` need to move together — a type that
matches a path the gateway never serves can never trigger, and one where
the gateway serves a path nothing matches leaks a working artifact with no
alert behind it.
