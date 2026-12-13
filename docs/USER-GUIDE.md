# User Guide

How to use f0_deception day-to-day: plant tokens, read alerts, run honeypots.

---

## 1. Concepts

| Term | Meaning |
|---|---|
| **Token** | a deception artifact (URL, file, hostname, credentials…) tied to an alert |
| **Incident** | one recorded trigger of a token, with evidence (IP, headers, DNS query…) |
| **Gateway** | public listener that catches token triggers (HTTP / DNS / SMTP) |
| **Agent** | endpoint software running honeypot sensors + local canary detectors |
| **Sensor** | one deception component on an agent (SSH, SMB, planted credential…) |
| **Access key** | a named credential for a person or an integration, with a role and an optional expiry |
| **Role** | what a key may do: `viewer`, `analyst`, `operator` or `admin` (see below) |

**Golden rule:** every sensor references a *managed token id*, so all
detections — network or agent-side — appear in the same incident feed and can
be revoked/alerted centrally.

## 2. Console tour

Open `http://<console-host>` and sign in with your access key (an
administrator creates one for you on the Settings page; the first one can
be made with `F0_ADMIN_TOKEN`). Signing in exchanges the key for a session
that lasts 12 hours; the browser keeps only the session cookie, never the
key, so you sign in again after 12 hours or after **Sign out**. The
sidebar shows who you are signed in as and your role.

What you can do depends on your key's role. Controls your role does not
allow are hidden or disabled, and an action refused by the API shows
"Your role does not allow this".

| Role | Can |
|---|---|
| `viewer` | see tokens, incidents, agents, alert channels, access keys (never a key itself) and server status; not captured credential values or the audit log |
| `analyst` | as viewer, plus acknowledge and annotate incidents, and reveal captured credentials |
| `operator` | as viewer, plus acknowledge and annotate incidents, manage tokens, agents and alert channels; cannot reveal credentials |
| `admin` | everything, including access keys, releases and signing keys, and the audit log |

The console has a sidebar with eight pages (Audit appears for
administrators only); press `?` anywhere for keyboard shortcuts (`1–6`
jump to Dashboard, Tokens, Incidents, Agents, Alert Channels and
Settings, skipping Breadcrumbs and Audit; `/`
focuses the search box).

- **Dashboard** – posture at a glance: unacknowledged/24h/7d counters,
  active tokens, agents online, 30-day incident timeline, severity mix,
  incidents by token type, top source IPs and countries, token
  leaderboard, and a live recent-incidents feed.
- **Tokens** – searchable/filterable table. **New token** opens a dialog
  (type picker + per-type config) that hands you the artifacts to plant.
  Click any row for the detail drawer: artifacts (copy/download),
  custom-image upload, pause/resume/revoke/delete, incident history.
- **Incidents** – filter by severity, token type, ack state, or free-text
  search over the raw event. Select multiple unacknowledged incidents and
  **ack selected** in one shot; click a row for the raw event JSON and
  triage notes. Severity colors: solid red = critical (a planted
  credential used against a honeypot, or a cloud decoy's key used; only
  the API sets it), red = high,
  amber = medium, blue = low. An incident linked to a breadcrumb carries
  a mark, "breadcrumb: confirmed" or "breadcrumb: likely", and its detail
  says which breadcrumb ([What an incident shows](#breadcrumbs)).
  An incident reported by an agent names the reporting host, with a link
  to it on the Agents page. A captured password or NTLM hash is not shown:
  the event says "password captured (N characters)", and an analyst or
  admin can press **Reveal** to see the value. Every reveal is recorded in
  the audit log. Copying a revealed value puts it on your clipboard, and
  the console does not clear it: when the value is hidden, it says the
  clipboard still holds it. Values are deleted after 30 days by default;
  after that the incident shows them as expired.
- **Agents** – fleet table (status, sensors, last seen). **Add agent**
  gives a copy-paste install one-liner. Click a row for the drawer: memo,
  sensor editor (*save & deploy* lands on the next heartbeat), the
  breadcrumbs planted on the host ([Breadcrumbs](#breadcrumbs)), token
  deployments, retire, and a warning at the top while the agent cannot
  write files (its host writes are not `ok`) or has reported no host-write
  record: "This agent has not reported a host-write record: it is of an
  earlier release, or has not sent a heartbeat since it was enrolled.
  Nothing new is written on it until it does." After enrolling an agent,
  wait for its first heartbeat before deploying or planting on it (a
  deployment, a new `planted_credential` sensor or a breadcrumb is refused
  with `agent_too_old` until then).
  In the sensor editor an `smb` sensor takes a share name, and an `smb`
  or `ssh` sensor up to 16 decoy files (on the share, or in the SSH
  shell's home directory): each a name and either inline text or a
  token's own file, chosen from the tokens that make one. A file the
  console does not send to the agent is marked "not sent to the agent"
  with the reason (its token was revoked, its file is too large, the
  agent's release predates decoy files, and so on). An `ssh` sensor
  takes a banner (empty for the default, Ubuntu 24.04's OpenSSH line)
  and, under its token disclosure, the host name its shell shows; `smb`
  and `rdp` sensors take a persona, a domain and a host name there.
  Each sensor shows its state as reported by the last heartbeat:
  "running", "failed" with the error text, or "unknown", and how many
  times it has panicked when that is above zero. To reinstall an agent on
  a host that is still listed, open its drawer and choose **Allow
  re-enrollment** first: the confirmation explains that the host may then
  enroll again within one hour, and the drawer and the row show until
  when. When the agent has breadcrumbs pending, planted or refused, allowing it
  also needs `credentials:reveal` (the admin role; the new key receives
  their files and passwords): an operator is refused with
  `breadcrumbs_delivered` and must ask an admin or retire them first.
  Without it the new
  enrollment is refused (see `docs/AGENT-GUIDE.md`, "Enrolling a host that
  is already enrolled").
  Retiring is server-side dormancy, not uninstall: the agent's key stops
  working immediately (its past incidents are kept), and on its next
  heartbeat it learns it was retired and shuts its sensors down — but the
  service stays installed on the host until you run its binary with
  `--uninstall` there yourself. The retire confirmation (one agent or
  several) counts the agent's breadcrumbs not yet retired: their files
  stay on the host, and once the agent is retired no agent can remove
  them, so retire them first and wait until they show `retired` (one
  still `retiring` when the agent is retired becomes `orphaned`). Once
  it is retired, the console says how many it left: "agent retired; <n>
  breadcrumb file(s) left on its host: see Breadcrumbs".
  Uninstalling the agent on the host removes neither those files nor its
  state directory (`docs/AGENT-GUIDE.md`, "Retirement"). Release binaries and Ed25519 signing keys
  live here too.
- **Breadcrumbs** – every agent's breadcrumbs, newest first, with the
  host each was planted on, filtered by state; **files left on hosts**
  shows the orphaned and abandoned ones, whose files stay on their hosts
  for you to remove there. Reveal is offered on every row, orphaned ones
  included; retire and abandon only on rows whose agent still exists, as
  in the agent's drawer. When more match than
  the list holds, it says "the newest N of T". See
  [Breadcrumbs](#breadcrumbs).
- **Alert Channels** – webhook / email / syslog / Elasticsearch / Loki.
  Every channel has **edit**, a **test** button, and an enable switch
  (disabling resets the failure counter); failing channels show a failure
  badge. The edit form shows a stored secret as an empty field marked
  "unchanged": leave it empty to keep the stored value, or type a new one
  to replace it. Changing where a channel sends (its URL, or the SMTP host
  or port) needs the secret typed again, and the form says so under the
  secret field: a kept secret is never sent to a new destination. A viewer
  or analyst sees a channel's URL as its scheme, host and port only
  (`https://hooks.example.com/…`); operators and admins see all of it.
  Each webhook shows how it proves itself to its receiver: "HMAC
  signature" or "Legacy secret header". A legacy webhook offers **Switch
  to HMAC**; update the receiver to verify `x-f0-signature-256` first
  (`docs/ALERTING.md`, "Moving a webhook to HMAC"). A new webhook is
  always HMAC.
- **Audit** (administrators) – who did what: every change made with an
  access key or the admin token, every action refused for lack of
  permission, sign-ins and failed sign-ins, credential
  reveals, agent enrollments and refused agent reports and enrollments,
  newest first, filtered by action, actor, outcome and time range.
- **Settings** – **Access keys**: create one per person or integration
  with a label, a role and an expiry in days (the key is shown once), see
  who created each and when it was last used, revoke. **Security**
  (administrators): whether stored secrets are encrypted at rest, with the
  steps to turn it on, whether the API runs in open mode, when
  `F0_ADMIN_TOKEN` was last used, and how long credentials, incidents and
  audit entries are kept. **Server status**: GeoIP, enrollment, throttle.
  Administrators also see a standing banner while the API runs in open
  mode or without encryption at rest.

![The tokens table: types, memos, hit counts and status](img/console-tokens.png)

![The incident feed: severity, geo, captured evidence and triage notes](img/console-incidents.png)

## 3. Token playbook

### Web bug (URL pixel)
Create `web_bug` → copy the pixel URL into emails, wikis, bookmark pages,
HTML documents. Fires when anything fetches it.

### Custom image
Create `custom_image`, then upload your own image (logo, document
screenshot, bait picture) — max 4 MiB, common raster formats (no svg):

```sh
curl -X POST $CONSOLE/api/v1/tokens/<id>/image \
  -H "authorization: Bearer $F0_KEY" \
  -H 'content-type: application/json' \
  -d "{\"data\":\"$(base64 -w0 bait.png)\",\"contentType\":\"image/png\",\"filename\":\"bait.png\"}"
```

Plant the `/<id>/image` URL like a web bug; the gateway serves your image
and any fetch fires a medium alert. Re-upload replaces the image.

### DNS token
Create `dns` → you get `<id>.tokens.example.com`. Any lookup of it or its
subdomains alerts. Plant in: `hosts` files, documentation, tool configs.

> Requires your token domain delegated to (or served by) the gateway's
> authoritative DNS — see `docs/INSTALL.md` § DNS delegation.

### Unique email address
Create `email` → `<id>@tokens.example.com`. Plant in breach-filler accounts,
old resumes, config comments. Requires MX records.

### QR code
Create `qr_code` → download the PNG. Print/stick anywhere physical or digital;
scanning fires a high-severity hit.

### Word/Excel/PDF documents
Download the generated file and plant it in shared folders, intranets, or as
bait attachments. Word fetches its embedded remote image on open; Excel fires
when the hyperlink is clicked. PDF uses open-action/link (viewer dependent).
Set a custom bait filename at creation — default names like
`quarterly_report.docx` are fine, but something that blends into *your*
share drive is better.

### Cloned website
Give it a URL to clone (e.g. your VPN portal). You get a lookalike page on
your infrastructure with an invisible beacon. Phish-test your users or watch
for link-scrapers. Any visit = high severity. The token's detail drawer
shows the clone status — if the fetch failed or the target page changed,
fix the target and hit **re-clone now** there. The API refuses to clone a
page on a loopback, private, link-local or similar internal address
("clone refused"), unless it runs with `F0_CLONE_ALLOW_PRIVATE=1`; it
follows at most 5 redirects and never from `https:` to `http:`.

### Windows folder
Create `windows_folder` → download the generated `desktop.ini` (plus a
readme). Drop `desktop.ini` into a folder an intruder would browse (e.g.
`Finance\Payroll Exports`), then mark the folder and file `system`/`hidden`
(`attrib +s`/`attrib +h`) so Explorer actually reads it. Its `IconResource`
points at a UNC path on the token's hostname; browsing the folder makes
Explorer resolve that hostname to fetch the icon, which is what fires the
alert — nothing needs to be opened. Explorer caches folder icons, so test
from a machine that hasn't browsed the folder before. See
`docs/TOKEN-TYPES.md` for the full mechanism.

### SQL injection canary
Generates an nginx/Apache snippet redirecting a decoy path (default
`/search.php`) to our tracker. Deploy the rule on your real web server;
scanners probing for injection get flagged.

### Sensitive command
Serves a realistic fake output page (`ifconfig`, `whoami`, …). Wrap it behind
an alias/bookmark/tool shortcut — if someone runs "the wrong" command from a
planted doc, you'll know.

### AWS key decoy / Azure service principal decoy
A real key in your own AWS account or Entra ID tenant that may do nothing,
and whose use your cloud reports. On the token's page, **Download
Terraform module**, apply it with your own credentials, then paste the key
it output and **Arm**; **Download credentials file** then gives the
armed key's file. Until it is armed the token has no key and reports
nothing. A use of the key is a **critical** incident; any other request to
the token's address is a **low** probe. Plant the key as an AWS or Azure
breadcrumb ([Breadcrumbs](#breadcrumbs)) or serve it as a decoy file on a
honeypot, never both. The platform creates nothing in your cloud: run
`terraform destroy` with the module when you delete the token. What each
module makes, needs, reports and costs is in
[`docs/TOKEN-TYPES.md`](TOKEN-TYPES.md#cloud-decoys).

### Active Directory decoy account
An account in your own Active Directory that nobody should use, watched on
your domain controllers. Create `ad_account` with an account name and a
kind: `kerberoast` (a service account with the SPN you give; the SPN must
not name a real host or alias in your domain, which could break Kerberos
for that service), `asrep` (an
account without Kerberos pre-authentication), `admin_lookalike` (a
disabled account named like an administrator's) or `computer` (a computer
account with the DNS name you give). The token's files are two PowerShell
scripts: read `create-account.ps1`, then run it with the `ActiveDirectory`
module as an account allowed to create accounts, with `-Path` naming the
organizational unit (otherwise the directory's default container). It
sets a random password that is never shown (and never passed to a cmdlet,
so PowerShell module logging does not record it) and prints the new
object's GUID: keep it, `remove-account.ps1 -ObjectGuid <GUID>` needs it,
and deletes only that object, only when its name is the decoy's, and not
when it has children. The object has the same plain shape in every
deployment (no display or first name, no UPN, never logged on), which a
careful attacker can recognise: you may fill those in by hand afterwards,
and the sensor still matches its name. Then list
the token in the `winlog` sensor of an agent on every domain controller
(section 4). A ticket-granting ticket issued for it, a service ticket
requested for it, and a logon or NTLM validation as it that succeeds are
**high** incidents; a failed ticket-granting ticket request,
pre-authentication, logon or NTLM validation is **medium**; never
critical. The platform creates nothing in your directory: run the
remove script when you delete the token, and take the token off the
`winlog` sensor first (a listed token cannot be deleted). A Windows agent
re-enrolled on another system has its `winlog` sensor disabled. What each kind makes, the events
and the audit policy the controllers need are in
[`docs/TOKEN-TYPES.md`](TOKEN-TYPES.md#ad_account) and
[`docs/AGENT-GUIDE.md`](AGENT-GUIDE.md#the-winlog-sensor).

### Honeypot link
Reference token for agent-side sensors — it plants nothing and can never be
tripped from the public internet; it exists so a sensor's detections have a
revocable entity to hang off.

**You normally never create one by hand.** Add a sensor in the Agents tab and
save: the console provisions a honeypot token for it named `<host> · <kind>`
(e.g. `dmz-01 · ssh`). Create one here only when you want several sensors to
report against a *shared* token — then paste its id into the `token:` field
behind each sensor row's disclosure.

> One SSH session produces TWO incidents by design: a **credential attempt**
> (password captured) and a **command execution** (what they ran). They are
> separate evidence, labeled by their `event` field.

### Fast redirect
302s visitors to any target while capturing them. Use for link-tracking in
documents or shortened URLs.

## 4. Honeypots (agents)

| Sensor | Port | What it captures |
|---|---|---|
| ssh | 22-ish | usernames, passwords (to the credential vault), public keys offered (refused), each command typed in an emulated shell that runs nothing, passwords given to `sudo` and the like (to the vault), refused forwarding |
| http_login | 8080-ish | login POST creds (user + pass length) |
| smb | 445 | negotiate probes, **NTLM user/domain/hash** (hashcat format, to the credential vault); with a `share`, a guest's listing and reads of the decoy files and every refused write |
| rdp | 3389 | each connection request (`cookie_user`, the protocols offered), and the **NTLM user/domain/hash** of a CredSSP (NLA) logon (to the credential vault); exercised with FreeRDP, not `mstsc`. See `docs/AGENT-GUIDE.md`, "The `rdp` sensor" |
| planted_credential | — | bait file reads, changes of its metadata (`bait_file_metadata_changed`, medium), tampering, deletion |
| file_watch | — | access/modification of real sensitive files |
| winlog | — | on a domain controller (Windows agents only): the Security log events that name an `ad_account` decoy, ticket requests (Kerberoasting, AS-REP roasting), failed and successful logons, NTLM validations. Lists its tokens; one per agent. See `docs/AGENT-GUIDE.md`, "The `winlog` sensor" |

Deployment tips:

- Put agents on juicy subnets (DC-adjacent, user VLANs, DMZ), and a
  `winlog` sensor on every domain controller that watches a decoy account:
  each controller logs only the requests it handled, and only when its
  audit policy says so (`docs/AGENT-GUIDE.md`, "The `winlog` sensor")
- Name sensors' tokens clearly (`memo: "DC-adjacent SMB"` etc.)
- For `file_watch`, good targets: `/etc/shadow`, browser cookie stores,
  KeePass databases
- For `planted_credential`, use believable names: `passwords.txt`,
  `.env.prod`, `servicenow_creds.txt` — content ships with plausible defaults
- An agent never writes over a file it did not create: a planted file or a
  deployment at a path that already holds another file is refused and
  that file is left as it is. Files are written `0600`, and a missing
  directory is made only inside a home directory. The deployment form
  starts with no directory; type one. An agent with no host-write record
  (an earlier release, or one not heard from since it was enrolled) is
  refused deployments and new or changed planted files (`agent_too_old`)
  until a heartbeat carries one: an earlier release could overwrite files
  or make directories anywhere. See `docs/AGENT-GUIDE.md`, "Files
  the agent writes", for each refusal and what to do about it.

### Breadcrumbs

A breadcrumb is a file planted on a host that leads to one of your
honeypots, with a user name and a password made for that breadcrumb
alone. When the credential is used against a honeypot, the incident names
the breadcrumb and the host it was planted on: the intruder was on that
host and read that file. A cloud breadcrumb (an AWS credentials file, an
Azure service principal file) carries an armed cloud decoy's key instead,
and names no honeypot: when the key is used, the cloud reports it and the
incident names the breadcrumb and its host the same way.

**Plant** (operator or admin): open the drawer of the agent whose host
gets the file, and fill in **Breadcrumbs**:

- **Kind**, and the honeypot sensors it can lead to:

  | Kind | File | Targets |
  |---|---|---|
  | SSH client config (`ssh_config`) | An OpenSSH client configuration, with the user name, and the password in a comment | `ssh` |
  | RDP connection file (`rdp_file`) | An `.rdp` file naming the host and the user name; it carries no password | `rdp` |
  | Credentials note (`credentials_note`) | A text note with the host, the user name and the password | `ssh`, `rdp`, `smb`, `http_login` |
  | Script (`script`) | A shell script (Linux, macOS) or PowerShell script (Windows) that connects with the user name and the password | `ssh`, `rdp`, `smb` |
  | AWS credentials file (`aws_profile`) | An AWS `credentials` file with an armed AWS key decoy's key under a profile, and a `region` line | none: a cloud token |
  | Azure service principal file (`azure_profile`) | An armed Azure decoy's tenant id, client id and client secret, as `.env` lines or JSON (by the file's name, otherwise drawn) | none: a cloud token |

- **Target**: a honeypot sensor of any enrolled agent, of a kind the
  breadcrumb leads to. A script to an `smb` target needs a sensor that
  serves a share, and a Windows script one on port 445. A cloud breadcrumb
  takes a **Cloud token** instead: an active, armed cloud decoy whose key
  no other breadcrumb carries and no sensor serves as a decoy file (a key
  is planted in one place only; otherwise `409 cloud_token_in_use`). Its
  optional profile name (AWS) is drawn when empty and is never
  `default`, which the host's own AWS tools would use without being
  asked. A cloud breadcrumb is not sent to the agent while its token is
  paused or revoked.
- **Path**: suggested from the kind and the agent's platform, under the
  home of a user you name in place of `<user>` (for example
  `/home/<user>/notes/access.txt`, `C:\Users\<user>\Desktop\access.txt`);
  **another name** draws another file name. Any path the host path rules
  accept will do, and one already used by a breadcrumb, a sensor or a
  deployment of this agent is refused.
- **User name** (optional): drawn when empty; otherwise 3 to 32 of `a-z`,
  `0-9`, `.`, `_` and `-`. A target has each user name once. Choose a name
  that is no real account's: the API creates no account with it, and the
  file's credential is tried wherever the file points.
- **Target host** (optional): the host name or bracketed IPv6 address the
  file names; by default the target agent's host name. Set it when the
  planting host reaches the honeypot by another name or address, and only
  to a name or address of the honeypot: the API accepts any host name, and
  a file naming a real host sends its attempts there (possibly locking a
  real account out of it) and makes no incident. An `rdp` or `smb` target
  cannot be named by an IPv6 address.

The API generates the password; nobody types it. **plant breadcrumb**
stores it as pending, and the agent writes the file on its next
heartbeat. A refusal is shown next to the field it concerns. Planting
needs an agent that has reported a host-write record (one of an earlier
release, or one not heard from since it was enrolled, is refused as
`agent_too_old`: upgrade it, or wait for its first heartbeat), and is
refused while the agent's re-enrollment window is open.

**The list** shows each breadcrumb's kind, path, target, state and when
it was last touched (the newest incident on its token: a read, a change
or a deletion). In the drawer, the breadcrumbs not yet retired come
first; when an agent has more than the list holds, it says how many. A read of the file is an incident on the
breadcrumb's own reference token, a `honeypot` token named
`<host> · breadcrumb <kind>`; while that token is paused or revoked, reads
are not recorded, and the list says so.

| State | Meaning |
|---|---|
| pending | Stored; the agent plants it on its next heartbeat |
| planted | The agent wrote the file and watches it |
| refused | The agent could not plant or keep the file (a file was already at the path, the file was changed, …); the error says why |
| removal requested | Retired; the agent removes the file on its next heartbeat |
| retired | The agent confirmed the file removed, or nothing was there |
| removal refused | The agent left the file in place (it changed, or it is not the agent's); the error says why |
| orphaned | The planting agent was deleted: the file stays on its host and no agent can remove it |
| abandoned | An operator gave up a removal that was refused (the file was left on the host) or never confirmed (it may still be there) |

**Reveal** (analyst or admin) shows the password in a dialog, and it is
gone when the dialog closes. A copied password stays on the clipboard:
closing the dialog says so, and the console does not clear it. Every
reveal is in the audit log (never the password), and reveals are limited
to 30 a minute together with the incident reveal.

**Retire** (operator or admin) asks the agent to remove the file: the
breadcrumb shows "removal requested" until the agent confirms. The agent
removes the file only if it created it and it is unchanged. When it
refuses, **abandon** gives up: the file stays on the host, and the path
and user name are free for another breadcrumb. A removal requested and
never confirmed can be abandoned too, and its confirmation says when to:
"Do this only when the host is gone or its agent will never answer: an
agent that is merely slow removes the file on its next heartbeat, and its
answer is ignored once this is abandoned." The file may then still be on
the host: remove it there by hand if it is. Retired, orphaned and
abandoned breadcrumbs keep attributing: a credential used later still
names them.

**What an incident shows.** When a breadcrumb's password is used against
any honeypot (an SSH login, or an NTLM response over SMB or RDP that the
password computes), the incident is **critical** and the link is
*confirmed*. When a cloud breadcrumb's key is used, the incident is on the
cloud token, **critical**, and its link to the breadcrumb is *confirmed*
too, whatever state the breadcrumb is in. A user name alone (an `.rdp` breadcrumb, a wrong password,
the `http_login` honeypot, which does not capture the password) makes a
*likely* link on the honeypot the breadcrumb names, and leaves the
severity as the sensor set it.

In the Incidents list a linked incident carries a mark, "breadcrumb:
confirmed" or "breadcrumb: likely". Its detail says the link in the words
the alerts use, followed by **show this breadcrumb**, which opens its row
on the Breadcrumbs page:

- confirmed: `Credential from breadcrumb <kind> <id> planted on <host>
  (<agent id>): the password matched` (`the password matched (NTLM
  response)` for SMB and RDP);
- confirmed, a cloud key: `Key from breadcrumb <kind> <id> planted on
  <host> (<agent id>): the cloud key was used (AWS)` (or `(Azure)`);
- likely: `The user name of breadcrumb <kind> <id> (planted on <host>,
  <agent id>) was tried: ` and then what the password check found:
  - `the password did not match the planted one`: a captured password or
    NTLM response was compared with the breadcrumb's and did not match;
  - `no password was captured to check`: the event carried none;
  - `the password could not be checked against the planted one (treat as
    possibly the planted credential)`: one was captured but could not be
    compared (it did not parse, or the breadcrumb's stored password cannot
    be used). Treat it as the planted credential until you know otherwise.

Notes follow when they apply: the credential was used on another honeypot
than the breadcrumb's target, the breadcrumb is no longer `planted` (it
still attributes when retired, orphaned or abandoned), or, for a likely
link, more than one breadcrumb had that user name on the target. The same
link is the `breadcrumb` object of the API's incident
(`GET /api/v1/incidents` and `/incidents/:id`) and of
`get_incident_detail`, and is in every alert
([`docs/ALERTING.md`](ALERTING.md#alert-payload)).

#### After a critical incident

**What it proves.** A *confirmed* password link means a honeypot received the
breadcrumb's password, typed over SSH or as an NTLM response it computes.
The API generated that password for this breadcrumb alone; outside the
console (and whoever revealed it), it exists only in the file on the
planting host. So someone, or something, read that file on that host and
used what was in it: treat the planting host, and the account the file
sat in (its home directory, its owner), as compromised. The honeypot
took the login and ran nothing: the SSH honeypot accepts any password
into an emulated shell, whose commands are in the incidents it reports;
the SMB honeypot refuses the logon or, with a share, serves its read-only
decoy files; the RDP honeypot ends the logon. None of them gives access to
anything real.

**What to do.**

- Start incident response on the planting host (the incident names it:
  `planted on <host> (<agent id>)`). The incident's source address is
  where the attempt reached the honeypot from, which may be another host
  than the planting one.
- Keep the breadcrumb while you investigate: retiring it removes the file
  from the host, and with it the file's access times. Its other incidents
  (a read, a change, a deletion) are on its own token.
- Reveal the password only if you need it (to search logs for it, say):
  every reveal is in the audit log.
- Afterwards, retire it and plant a new one with a new user name.

**A *likely* link** means only that the breadcrumb's user name was tried
on the honeypot it names; nothing proves the password came from the file.
It is a lead for the investigation, not proof. What the password check
found says how far to take it: `the password did not match the planted
one` (someone tried that name with another password), `no password was
captured to check` (the honeypot captured no password: `http_login`, or
an `.rdp` breadcrumb, which carries none), or `the password could not be
checked against the planted one (treat as possibly the planted
credential)`: handle that one as a confirmed link until you know
otherwise.

## 5. Alerting

Configure channels under **Alert Channels**, then press **test** on the
card, or use the API:

```sh
curl -X POST -H "authorization: Bearer $F0_KEY" $F0/api/v1/alert-channels/<id>/test
```

Throttling: one immediate alert per (token, source IP) by default
(`F0_MAX_ALERTS_PER_MINUTE`), then digests of the further hits. Incidents
are ALWAYS recorded even when alerts are throttled. `docs/ALERTING.md`
has the details, and the system alerts about failing channels, gateways,
silent agents and failed sensors.

No alert carries a captured password or NTLM hash; it says only that one
was captured and how long it is.

Channel notes:
- **webhook**: JSON POST of the whole alert, signed with HMAC-SHA256 in
  `x-f0-signature-256` when it has a secret (`docs/ALERTING.md`, "Webhook
  signatures"); a webhook created before this signing existed sends the
  secret itself in `x-f0-signature` until switched
- **syslog**: UDP RFC5424, severity-mapped (critical→alert, high→critical)
- **elasticsearch**: indexes to `<url>/<index>/_doc`
- **loki**: pushes log lines with labels `{app="f0_deception", severity=…}`

## 6. MCP server (LLM triage)

```jsonc
// claude_desktop_config.json / opencode config
{
  "mcpServers": {
    "f0_deception": {
      "command": "node",
      "args": ["/path/to/apps/mcp/dist/server.js"],
      "env": {
        "F0_API_BASE_URL": "http://localhost:18443",
        "F0_API_TOKEN": "<access key>"
      }
    }
  }
}
```

Over stdio the server acts with the access key in `F0_API_TOKEN`. Over
HTTP (`F0_MCP_HTTP=1`) every request must carry its own key as
`Authorization: Bearer <access key>`, and the server listens on
`127.0.0.1` unless `F0_MCP_HOST` says otherwise.

Tools available to the LLM: `list_tokens`, `create_token`, `revoke_token`,
`list_incidents`, `get_incident_detail`, `acknowledge_incident`,
`list_agents`, `list_breadcrumbs` and `get_platform_stats`. `revoke_token`
stops a token from detecting anything (its incident history is kept);
`create_token` can create any token type, a website clone included;
`list_breadcrumbs` lists breadcrumbs and their states, never a password,
optionally for one agent (`agentId`) or some states (`state`, e.g.
`["orphaned", "abandoned"]` for files left on hosts), and answers
`{ breadcrumbs, total, cut, note? }`: at most 500, newest first, `cut`
saying whether some were left out. No
tool hard-deletes a token or an incident, retires an agent, changes a
sensor or a channel, plants, retires or reveals a breadcrumb, or reveals
a captured credential, and an id the model passes is checked
before any request is made, so it cannot point a tool at another route.

The key's role is the only other limit on what the model can do, and the
model can be steered: what it reads includes text written by attackers
(request paths and headers, usernames, commands typed into a honeypot).
Give the MCP server its own key with a `viewer` role, or `analyst` if it
should acknowledge incidents. Use an `operator` or `admin` key only if you
want it to create and revoke tokens.

## 7. Triage workflow

1. Incident appears (console / SIEM / LLM ping)
2. Open detail: source IP, UA, exact request/DNS query
3. Assess: internal IP → possible compromise walk-back; external → likely scan
4. Ack the incident; escalate via your normal IR process if warranted

## 8. Legal & safety

- Only deploy honeypots/cloned sites on systems and networks you own or are
  authorized to test
- Cloned-site tokens impersonate pages — use your own properties
- Credential material captured by honeypots is attacker-supplied; handle per
  your evidence procedures
- The platform itself is internet-exposed attack surface: keep it patched,
  restrict console access (VPN/reverse proxy auth), monitor the monitor

## 9. Troubleshooting

| Symptom | Fix |
|---|---|
| No incidents but curl works | gateway's `F0_API_BASE_URL` must point at the API |
| DNS token silent | check :53/:15353 listener + NS/A records; test with `dig -p PORT @host name` |
| Agent shows offline | heartbeat every 60s — check `~/.f0-deception/agent.yaml` server URL matches |
| "sensor not available in this build" | rebuild the agent binary |
| Email token silent | MX record + the gateway's actual SMTP ingest port (`F0_SMTP_PORT`, default `2525` — not 25 unless you chose that) reachable from the sender; spam filters may block first |
| Word doc doesn't alert | viewer blocked external content; PDF viewers vary — prefer web bugs for reliability |
