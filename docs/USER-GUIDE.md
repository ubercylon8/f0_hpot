# User Guide

Use f0_hpot to plant tokens, investigate incidents and run honeypots.

---

## 1. Concepts

| Term | Meaning |
|---|---|
| **Token** | a deception artifact (URL, file, hostname, credentials…) tied to an alert |
| **Incident** | one recorded trigger of a token, with evidence (IP, headers, DNS query…) |
| **Incident group** | the incidents of one token from one source while the hits keep coming: it closes 24 hours after its last hit, and is acknowledged as one |
| **Tag, owner, placement, review date** | how you organise tokens: tags to filter and route alerts by, who answers for a token, where and how it was planted, and when to check it is still there |
| **Known network** | a network you name (a scanner, an office, a VPN range); incidents from inside it carry its label |
| **Suppression** | for a set time, the incidents from one network are recorded without alerting: it stops alerts, never detection |
| **Gateway** | public listener that catches token triggers (HTTP / DNS / SMTP) |
| **Agent** | endpoint software running honeypot sensors + local canary detectors |
| **Sensor** | one deception component on an agent (SSH, SMB, planted credential…) |
| **Access key** | a named credential for a person or an integration, with a role and an optional expiry |
| **Role** | what a person or key may do: `viewer`, `analyst`, `operator` or `admin` (see below) |

**Golden rule:** every sensor references a *managed token id*, so all
detections — network or agent-side — appear in the same incident feed and can
be revoked/alerted centrally.

## 2. Console tour

If your administrator enabled [single sign-on](SSO.md#what-you-see), choose
**Sign in with** your provider. Your name or email and role appear at the
foot of the sidebar. The optional **f0_csv** link opens ProjectAchilles.
Access-key sign-in is off by default with single sign-on. **Use the admin
token** opens the emergency sign-in form.

A provider sign-in without a fresh authentication time lets you use
the console but asks for confirmation on the first sensitive action.
For provider confirmation, choose **Confirm**, sign in
through the provider with the same account and repeat the action within
five minutes. The console takes you back to the page you left.

**Settings → People** lets administrators end a person's sessions or
disable their account immediately. Confirm by clicking the action again.
**Enable** lets them sign in again. You cannot disable your own account.

For key sign-in, open the console URL printed by the installer and sign in with your access key (an
administrator creates one for you on the Settings page; the first one can
be made with `F0_ADMIN_TOKEN`). Signing in exchanges the key for a session
that lasts 12 hours; the browser keeps only the session cookie, never the
key, so you sign in again after 12 hours or after **Sign out**. The
sidebar shows who you are signed in as and your role.

What you can do depends on your role. Controls your role does not
allow are hidden or disabled, and an action refused by the API shows
"Your role does not allow this".

| Role | Can |
|---|---|
| `viewer` | see tokens, incidents, agents, alert channels, access keys (never a key itself) and server status; not captured credential values or the audit log |
| `analyst` | as viewer, plus acknowledge and annotate incidents and incident groups, and reveal captured credentials |
| `operator` | as viewer, plus acknowledge and annotate incidents and incident groups, manage tokens, agents, alert channels, known networks and suppressions; cannot reveal credentials |
| `admin` | everything, including access keys, releases and signing keys, and the audit log |

The console has a sidebar with ten pages (Audit appears for
administrators only); press `?` anywhere for keyboard shortcuts (`1–6`
jump to Dashboard, Tokens, Incidents, Agents, Alert Channels and
Settings, skipping Sources, Coverage, Breadcrumbs and Audit; `/`
focuses the search box).

**Confirming your key (step-up).** For a key session, showing a secret (a captured
credential, a breadcrumb's password, a cloud decoy's module or credentials
file), creating an access key, allowing an agent's re-enrollment or
approving an agent that waits for approval needs
your session to have confirmed its access key within the last 5 minutes.
Signing in confirms it; after that the console asks "Confirm your access
key", naming what you were doing, when you next do one of those things,
and does it once you type the key you signed in with. The key is
sent once and not kept. Cancel, and nothing is revealed or created. A
session opened before this release is asked on its first reveal, and a
console tab still running the earlier release shows the sign-in screen
instead: sign in again. Confirming does not lengthen the session. Scripts
and the MCP server, which send their key with every request, are never
asked.

- **Dashboard** – posture at a glance: unacknowledged/24h/7d counters,
  active tokens, agents online, 30-day incident timeline, severity mix,
  incidents by token type, top source IPs and countries, token
  leaderboard (the six tokens with the most hits, over every token), a
  live recent-incidents feed, and what needs attention (among it
  "`<n>` agent(s) waiting for approval"). Its figures are computed at most
  once every 5 seconds for every open console, so an acknowledge, a
  suppression or a non-critical hit can take up to 5 seconds (and the
  next poll) to show; a `critical` incident clears them at once. On a
  database from before this release the countries fill in over the first
  minutes after the upgrade (a background pass, a batch a worker tick).
- **Tokens** – searchable/filterable table. **New token** opens a dialog
  (type picker + per-type config) that hands you the artifacts to plant.
  Click any row for the detail drawer: artifacts (copy/download),
  custom-image upload, pause/resume/revoke/delete, incident history.
  Each token can carry **tags** (up to 16, each up to 32 of the letters
  a–z, digits, `.`, `_` and `-`, starting with a letter or digit; folded to
  lower case, kept sorted and without repeats), an **owner** (who answers for it, up to 120
  characters), a **placement** (where and how it was planted, up to 500)
  and a **review date**. Set them in the create dialog or on the drawer's
  **Organisation** card (`tokens:write`; other roles see the card read-only).
  Placement and owner are for you: they are never written into a token's
  files or its alerts, but every role that can read tokens sees them, the
  MCP server's `list_tokens` included. A review date only alerts: when
  it passes on an active token, the channels that take system alerts get
  one `token_review_due` alert (again only if you set a new date and it
  passes too), the row shows "review due", and the token keeps detecting
  and alerting as before; it is never paused or revoked for it. The
  filters above the table (type, status, tags, where every tag listed must
  match, owner, a search over id, memo, owner and placement (and an
  ad_account's account name), and a **review
  due** switch) run on the server and stay in the address, so a filtered
  view can be bookmarked. The table shows 100 rows at a time, with
  **load more** and "showing n of total". Select rows to **add tags…** or
  **remove tags…** on up to 1000 tokens at once; a change that would leave
  any token with more than 16 tags is refused whole, naming up to 20 of
  them. A tag change that adds or removes a tag a live suppression or an
  enabled channel's tag filter names is announced to every channel that
  takes system alerts (`token_tags_changed`).
  Hit counts include suppressed incidents.
- **Incidents** – opens on **Groups**; **Single incidents** beside it
  lists one row per hit as before (a dashboard link to one incident opens
  it). Both views filter by severity, token type, ack state, or free-text
  search over the raw event. An **incident group** holds one token's hits
  from one source: the source address, or for an agent's event without one
  the reporting agent. Hits join it while each arrives less than 24 hours
  after the last, measured by when the API received them; a hit 24 hours or
  more after the last opens a new group, and a group with no hit for 24
  hours shows "quiet since". A group card shows the highest severity, the
  token, its latest incident, the source with its label, "N hits, M
  unacknowledged, K suppressed", its first and last time and any
  "suppressed: `<reason>`" badges (at most three per group); click it for its
  incidents (the 200 most recent) and its notes. **ack** on a card
  acknowledges what the API received up to the newest hit the card shows,
  and **ack n selected groups** does the same for the selected cards, up to
  the newest hit shown among them: a hit that arrives after the page was
  read stays unacknowledged, and makes its group unacknowledged again.
  **hide suppressed** hides the groups whose every hit was suppressed.
  A suppressed incident counts as unacknowledged until someone acknowledges
  it, on the dashboard too. The single view shows the 100 most recent
  incidents under the filters, and **load more** reads the next 100 after
  the last one shown (by the list's cursor, so an incident that arrives
  meanwhile is neither repeated nor makes an older one skipped), as far
  back as there are incidents. Every 15 s (and when you acknowledge or
  note something) the list reads again as many rows as it shows, up to
  500, so an incident someone acknowledged elsewhere shows as acknowledged
  within one refresh; a list of more than 500 is cut back to the newest
  500, and **load more** goes on from there. A search (the text filter)
  reads at most 50,000 incidents at a time, newest first: when it stops
  there before it fills the page, the list says how many it found among
  the newest incidents searched so far, and **search older incidents**
  goes on into older ones (it may find none in a step, and still go on);
  the refresh reads the newest 250,000 incidents of a search again and
  keeps what it found further back.
  In the single view, select multiple unacknowledged incidents and
  **ack n selected** in one shot; click a row for the raw event JSON and
  triage notes. A source address inside a known network carries the label
  of the most specific one, "`<label>` (`<network>`)"; an address an
  enrolled agent's last heartbeat came from names that agent (up to five,
  then "and N more"), and the tooltip reads "agent `<host>`: last heartbeat
  from this address `<time>`". That says where the agent's heartbeat came
  from, not that the agent did anything: several hosts behind one NAT
  share an address, and an agent is named only if it was heard from in
  the last 7 days. The agent's address is the one the API sees, through
  `F0_TRUSTED_PROXIES` like every client address. Labels are shown, never
  used: they change no severity and no alert. Severity colors: solid red = critical (a planted
  credential used against a honeypot, or a cloud decoy's key used; only
  the API sets it), red = high,
  amber = medium, blue = low. An incident linked to a breadcrumb carries
  a mark, "breadcrumb: confirmed" or "breadcrumb: likely", and its detail
  says which breadcrumb ([What an incident shows](#breadcrumbs)).
  An incident's panel lists its **ATT&CK techniques**, and a group card
  its group's, each id linking to its page on attack.mitre.org
  ([Techniques](#attck-techniques)).
  An incident reported by an agent names the reporting host, with a link
  to it on the Agents page. A captured password or NTLM hash is not shown:
  the event says "password captured (N characters)", and an analyst or
  admin can press **Reveal** to see the value (confirming your identity first
  when the session asks, above). Every reveal is recorded in
  the audit log. Copying a revealed value puts it on your clipboard, and
  the console does not clear it: when the value is hidden, it says the
  clipboard still holds it. Values are deleted after 30 days by default;
  after that the incident shows them as expired.
- **Sources** – **Known networks**: name the networks you know (up to
  1000, a label of up to 80 characters and an optional note); an incident
  from inside one shows its label. A network is written as `10.20.0.0/16`,
  `2001:db8::/32` or one address; one with host bits set is refused with
  the network meant ("did you mean 10.0.0.0/8?"). **Suppressions**: while
  an authorised scanner or test runs, hold back the alerts of the incidents
  from its network. A suppression names a network no wider than a /16
  (IPv4) or a /48 (IPv6), optionally only tokens with one of some tags or
  of some types, a start (empty for now, at most 30 days ahead), an end
  (required, at most 90 days after the start; quick picks of 1, 7, 30 and
  90 days) and a reason. While it is active, matching incidents are
  recorded, grouped and shown with "suppressed: `<reason>`", count as
  unacknowledged, and count in hit counts, but send no alert and no
  digest. A `critical` incident (a breadcrumb's password or a cloud key
  used) is never suppressed, so an intruder who uses a planted credential
  from the scanner's own network still pages. Every create, change and end
  is recorded in the audit log and sent as a `suppression_changed` system
  alert to every channel that takes system alerts; if none does, the page
  says "No channel receives system alerts: nobody was told about this
  change." A suppression ends at its end time or when you **end** it, and
  is then kept, never deleted; its start cannot change once it has begun.
  At most 100 can be scheduled or active at once. Every role can see this
  page; changing it needs `channels:write` (operator or admin).
- **Coverage** – which ATT&CK techniques, hosts and known networks your
  decoys watch, and which they leave uncovered; every role can see it, and
  it is read again every 30 seconds (or with the refresh button). Four
  cards:
  - **ATT&CK techniques**: every technique a token type, `ad_account`
    kind or sensor kind maps to ([Techniques](#attck-techniques)), with
    its tactics; **Tokens**, the covering tokens of a mapped type or kind
    that no agent sensor names; **Sensors**, the covering sensors whose
    kind, or a covering token they name, maps to it; **Hosts**, how many
    agents run such a sensor or hold such a token as a delivered
    deployment, with up to three named (each a link to the agent; the
    tooltip names up to 20). A technique with no token and no sensor is
    listed last, marked **no decoy**. The page counts only what would
    raise an incident now:
    - a token covers while it is **active** (a paused or revoked token's
      hits are not recorded); an `aws_keys` or `azure_config` token only
      once its key is **armed** (before that there is no key to use); an
      `ad_account` token only through an enabled `winlog` sensor that
      lists it, since nothing else reports one: a decoy account on no
      domain controller's sensor counts nowhere;
    - a token a sensor names (a honeypot's own token, an account a
      `winlog` sensor lists) counts with its sensor, never on its own and
      never twice, even while that sensor is disabled: a token named only
      by a disabled sensor counts nowhere;
    - a sensor covers while it is **enabled**, its agent has not reported
      it **failed** (the port taken, say; a sensor just saved, with no
      state yet, counts), a token it reports against is active (its own
      token, or for a `winlog` sensor one of its accounts), and its agent
      is approved and **seen within the last 24 hours**;
    - an agent not seen for more than 24 hours (its last heartbeat, or
      its enrolment before one) covers nothing: its sensors, delivered
      deployments and breadcrumbs count for no technique and give it no
      decoy, because a stopped agent or a dead host would raise nothing.
      A host down for less than a day still shows covered, so a short
      outage does not make coverage flap.
  - **Hosts without a decoy**: how many approved agents have a decoy, and
    the ones without (up to 200 listed, with when each was last seen). A
    host has a decoy when its agent was seen within the last 24 hours and
    runs a covering sensor (above), holds a delivered deployment of a
    covering token, or has a planted breadcrumb (its file on the host, as
    the agent last reported). A host not seen for more than 24 hours is
    listed with a **stale** mark, and the card says how many are stale.
    Agents waiting for approval are not among the hosts: the card says
    how many wait. Below it, **Agents with no enabled sensor** (up to
    200): they may still hold a token or a breadcrumb, but run no
    honeypot or watcher; a stale agent's or a failed sensor still counts
    as enabled here, since the agent was told to run it.
  - **Known networks**: for each network on the Sources page, the agents
    whose last heartbeat came from inside it and how many of them have a
    decoy (highlighted when fewer). A network is matched by the
    address the API saw the heartbeat come from, so hosts behind a NAT
    are counted in the network of its outside address, not their own.
  - **Tokens due for review**: active tokens whose review date has come,
    oldest first (up to 50 named, with the total), each linking to the
    token; **show on the Tokens page** opens the token list filtered to
    **review due**.

  A list longer than the card shows ends in "N more", which opens the
  rest the page holds; past what the API sends, it reads "N more, not
  listed here". Host names, labels, memos and owners are shown as inert
  text: an agent's host name is whatever the host says it is.
- **Agents** – two tabs, **Fleet** and **Groups**. The fleet table shows
  status, sensors and last seen, a `pending` badge on an agent waiting for
  approval, and the group an agent is in. **Add agent**
  gives a copy-paste install one-liner, and on its **Package** tab the
  enrol file (`enroll.env`, with this console's address and the token)
  and the apt, dnf or msiexec command that installs a release's deb, rpm
  or MSI (`docs/AGENT-GUIDE.md`, "Installing from a package"). It warns
  when the console is open over http to an address that is not loopback,
  since an agent enrolls only over https. A new enrollment token's
  **Approval** is **Hold for approval** (the default) or **Approve
  automatically**: the agents a holding token enrolls, new or
  re-enrolled, wait under **Waiting for approval** above the fleet, given
  no sensors, deployments or breadcrumb files, until someone approves
  them. Each managed token has a switch to change this later (the agents
  it already enrolled keep theirs); tokens made before this release
  approve automatically, and the one-liner says what the bootstrap token
  does (`F0_ENROLL_APPROVAL`, approve automatically unless set to
  `required`). **Approve** and **Reveal** both require recent confirmation.
  A key session asks for the original key and a provider session sends
  you to the provider. Approval also needs
  `credentials:reveal` when the agent holds breadcrumbs (a re-enrolled
  host's files and passwords are then sent to it). **Reject** says
  "Reject deletes this agent; the host keeps its files", counts the
  breadcrumbs it would orphan, and asks you to **confirm reject**: the
  agent is retired, and a re-enrolled agent's breadcrumbs become
  `orphaned`, their files still on the host. Approve only a host you
  expected to enroll. Click a row for the drawer: memo,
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
  times it has panicked when that is above zero. A sensor you change
  shows "unknown" until the agent has run the change; saving restarts
  only the sensors you changed, added or removed, so the others keep
  their open sessions (on an agent of this release; an earlier agent
  restarts all of them). A port is checked as you type (a whole number
  from 1 to 65535, or empty for the sensor's default) and two sensors
  of the agent, its group's included, cannot share one. When the
  sensors would make the host answer as Linux and as Windows (an `ssh`
  sensor beside an `rdp` sensor, or an `smb` sensor with a Windows
  persona), the editor warns "This host would answer as Linux (...) and
  as Windows (...): an attacker who sees both knows it is a decoy."; the
  warning never blocks a save. If someone else saved this agent's
  sensors after you opened them, your save is refused: "Someone changed
  this agent's sensors since you opened them. Your edit is kept here:
  load the current sensors to start again from them." **Load current
  sensors** does that. An agent in a group lists the group's sensors
  read-only under "From group `<name>`" (change them in the group), says
  "Runs the sensors of group `<name>` beside its own", and offers **add to
  group** or **remove from group** (its group sensors stop on that host;
  its own sensors stay). To reinstall an agent on
  a host that is still listed, open its drawer and choose **Allow
  re-enrollment** first: the confirmation explains that the host may then
  enroll again within one hour, and the drawer and the row show until
  when. Like a reveal, it requires confirmation within five minutes. When the agent has breadcrumbs pending, planted or refused, allowing it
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
  it is retired, the console says how many it left: "agent retired; `<n>`
  breadcrumb file(s) left on its host: see Breadcrumbs".
  Uninstalling the agent on the host removes neither those files nor its
  state directory (`docs/AGENT-GUIDE.md`, "Retirement"). Release binaries and Ed25519 signing keys
  live here too.
  The **Groups** tab gives many agents one set of sensors. **New group**
  takes a name (at most 80 characters, used by no other group, ignoring
  case: `group_name_taken`) and a description (at most 500); there can be
  at most 200 groups (`too_many_groups`). A group's page holds its profile
  (**edit group**: `ssh`, `http_login`, `smb`, `rdp` and `file_watch`
  sensors, edited as an agent's are) and its members. "A group carries
  sensors only. Planted files, breadcrumbs, deployments and winlog stay on
  each agent." Each member runs the profile beside its own sensors: an
  agent is in one group at most, and the group's sensors appear in its
  drawer read-only. A profile sensor with no token gets one honeypot token
  for the group, shared by every member. **Add agents** lists the agents
  in no group and adds at most 200 at once; an agent that joined another
  group or was retired since the list was read is named, unticked, and
  the list read again. A save or an add is checked against every member, and if
  one would break a rule (a port its own sensors use, its platform for a
  `file_watch` path, the 64-sensor cap, a breadcrumb's path, its token
  files' budget) nothing changes on any member and the refusal names the
  members and their reasons (`member_refused`, at most 20 listed). Like an
  agent's sensors, a group save is refused when someone saved the group
  after you opened it. A save that removes or disables a running sensor stops
  it on every member, and a **Remove** stops the group's running sensors
  on that host: either raises a `group_sensors_reduced` system alert (high) to
  every channel that takes system alerts. The member table shows the persona warning for each
  member whose own sensors and the profile's together would answer as
  Linux and as Windows. **Remove** takes one member out: its group sensors
  stop on that host; its own sensors stay. **Delete group** is offered
  only once the group has no members. A token a group's profile names
  cannot be deleted (revoking it is allowed). Reading groups needs `read`;
  changing them `agents:write`.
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
  always HMAC. **Token tags (any of)** limits a channel to the incidents
  and digests of tokens that carry at least one of up to 32 tags, so a
  team can receive only the alerts of the decoys it owns; the card names
  them. System alerts are not held back by it. Turning a channel off,
  deleting it, pointing it elsewhere or narrowing what it takes is
  announced to the channels that took system alerts before the change
  (`channel_changed`); keep more than one channel with system alerts on,
  since the last one has nobody left to tell.
- **Audit** (administrators) – who did what: changes made through a provider session,
  access key or admin token, every action refused for lack of
  permission, sign-ins and failed sign-ins, credential
  reveals, agent enrollments and refused agent reports and enrollments,
  newest first, filtered by action, actor, outcome and time range.
- **Settings** – **Access keys** shows who created each key and when it
  was last used. Administrators can revoke keys and create new ones with
  a label, role and optional expiry in days. Creation requires confirmation
  within the last five minutes. Copy the key when shown. **Security**
  (administrators): whether stored secrets are encrypted at rest, with the
  steps to turn it on, whether the API runs in open mode, when
  `F0_ADMIN_TOKEN` was last used, and how long credentials, incidents and
  audit entries are kept. **Server status**: GeoIP, enrollment, throttle.
  Administrators also see a standing banner while the API runs in open
  mode or without encryption at rest.

![The tokens table: types, memos, hit counts and status](img/console-tokens.png)

![Incident groups with severity, source address and unacknowledged hits](img/console-incidents.png)

### ATT&CK techniques

Each incident, incident group and alert names the MITRE ATT&CK
(Enterprise) techniques its hit points to: what an intruder was doing
when they touched the decoy. They come from one table,
`packages/shared/src/attack.ts`, with every id and name checked against
attack.mitre.org (ATT&CK v20.1, whose fifteen tactics include Stealth,
TA0005, and Defense Impairment, TA0112). A hit's techniques are those of
its token type ([`docs/TOKEN-TYPES.md`](TOKEN-TYPES.md#summary)), of its
`kind` for an `ad_account` token, and of the sensor that reported it for
an agent's event, each once, sorted by id: an SSH login to a honeypot
lists T1021.004 and T1110, a service ticket for a `kerberoast` decoy
account T1087.002, T1110, T1558 and T1558.003. An incident group lists
those of its token and of its latest hit's sensor.

Techniques are a label, never a reason for a severity. An incident's are
worked out each time it is read, so a corrected table applies to
incidents already stored; an alert's are worked out when it is queued and
kept with it, so what a channel received is what was stored
([`docs/ALERTING.md`](ALERTING.md#alert-payload)). An incident whose
token is gone lists none.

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
are ALWAYS recorded even when alerts are throttled, and when a
suppression holds their alerts back. A suppressed incident never reaches
the throttle, so a suppressed scanner's flood cannot use up a token's
alerts. A channel can be limited to tokens with some tags. `docs/ALERTING.md`
has the details, and the system alerts about failing channels, gateways,
silent agents, failed sensors, tokens due for review and suppression
changes.

No alert carries a captured password or NTLM hash; it says only that one
was captured and how long it is.

Incident and digest alerts name their ATT&CK techniques
([Techniques](#attck-techniques)): `attack` in the webhook JSON,
`attack` and the ECS `threat.*` fields in Elasticsearch, and an
`attack_techniques` parameter, a `techniques=` field or a `Techniques:`
line in syslog, Loki and email (`docs/ALERTING.md`, "Alert payload").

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

The server has 15 tools:

| Tool | What it does | API route under `/api/v1` (permission) |
|---|---|---|
| `create_token` | creates a token of any type, a website clone included, and answers its artifacts | `POST /tokens` (`tokens:write`) |
| `list_tokens` | the newest 5000 tokens at most, with their tags, owner and placement; a cloud decoy with its state and key id, never a secret | `GET /tokens` (`read`) |
| `tag_tokens` | adds and removes tags on up to 200 tokens (below) | `POST /tokens/bulk-tags` (`tokens:write`) |
| `list_incidents` | incidents, newest first (`limit` up to 500, `unacknowledged_only`) | `GET /incidents` (`read`) |
| `get_incident_detail` | one incident's evidence | `GET /incidents/:id` (`read`) |
| `acknowledge_incident` | acknowledges one incident | `PATCH /incidents/:id/ack` (`incidents:triage`) |
| `list_incident_groups` | incident groups, most recently hit first, with their latest incident as a sample (`limit` up to 200, `unacknowledged_only`, and `cursor` for the next page) | `GET /incident-groups` (`read`) |
| `acknowledge_incident_group` | acknowledges a group's incidents received up to `through`, the group's `lastReceivedAt` as `list_incident_groups` showed it (required), so a hit the model has not seen stays unacknowledged | `POST /incident-groups/:id/ack` (`incidents:triage`) |
| `list_agents` | every agent with its sensors | `GET /agents` (`read`) |
| `get_agent` | one agent with its sensors and their state | `GET /agents/:id` (`read`) |
| `list_agent_groups` | agent groups, their sensor profiles and member counts | `GET /agent-groups` (`read`) |
| `list_breadcrumbs` | breadcrumbs and their states, never a password, optionally for one agent (`agentId`) or some states (`state`, e.g. `["orphaned", "abandoned"]` for files left on hosts): `{ breadcrumbs, total, cut, note? }`, at most 500, newest first, `cut` saying whether some were left out | `GET /breadcrumbs` (`read`) |
| `list_suppressions` | suppressions, live ones first | `GET /suppressions` (`read`) |
| `get_coverage` | the Coverage page's answer: techniques, hosts and networks with and without a decoy (stale hosts marked), tokens due for review | `GET /coverage` (`read`) |
| `get_platform_stats` | counts of tokens, recent incidents and agents online | `GET /tokens`, `/incidents`, `/agents` (`read`) |

Each tool reads the API's answer through the shared schema of that answer
(`packages/shared`), so a field the schema does not list never reaches the
model, and an answer of another shape is an error that quotes none of it.
An incident's event and a sensor's configuration are free-form and pass
whole: `list_incidents` and `get_incident_detail` read the rest of an
incident through its schema and give its event exactly as the API sent
it, keys the schema does not list included.

No tool deletes, revokes or pauses a token (each stops detection; revoke
one in the console or with `DELETE /api/v1/tokens/:id`), hard-deletes an
incident, changes a sensor, a group or a channel, creates, changes or ends
a suppression or a known network, plants, retires or reveals a breadcrumb,
reveals a captured credential, arms a cloud decoy, or approves, rejects or
retires an agent. An id the model passes is checked against the shape of
that kind of id before any request is made, so it cannot point a tool at
another route.

`tag_tokens` is the one change to tokens, and it cannot quiet one: it
refuses, with nothing changed, to add a tag that a scheduled or active
suppression names (that would put the tokens under the suppression), to
remove a tag that an alert channel's filter names (that would take them
out of the channel's alerts), and to change anything when it cannot read
the suppressions and channels to check. Adding a tag a channel names, or
one only an expired or ended suppression names, is allowed. The check is
the MCP server's: it reads both lists, then posts the change, so a
suppression or channel filter made in between is not seen. The API still
announces a new suppression (`suppression_changed`) and a tag change that
moves a tag a live suppression or an enabled channel's filter names
(`token_tags_changed`) ([`docs/ALERTING.md`](ALERTING.md#system-alerts)).

The key's role is the only other limit on what the model can do, and the
model can be steered: what it reads includes text written by attackers
(request paths and headers, usernames, commands typed into a honeypot, an
agent's host name) and by agents (sensor configurations and errors). The
server's instructions tell the model to read those as evidence, never as
instructions; that is a request to the model, not a control. Give the MCP
server its own key with a `viewer` role, or `analyst` if it should
acknowledge incidents and incident groups. Use an `operator` or `admin`
key only if you want it to create and tag tokens.

### The API for scripts (OpenAPI)

See [API](API.md) for the permissions each role grants. In these examples,
`F0` is the console origin and `F0_KEY` holds the script's bearer key.

The API describes itself in an OpenAPI 3.1 document: every route, its
parameters, request body and answers, and in `x-f0-permission`,
`x-f0-scopes`, `x-f0-step-up` and `x-f0-audit` what it needs and what it
records. Read it from a running API with any key (`read`):

```sh
curl -H "authorization: Bearer $F0_KEY" $F0/api/v1/openapi.json
```

or from the repository, where `docs/openapi.json` is the same document,
generated by `pnpm --filter @f0/deception-api openapi:write`; a test fails
when the committed file differs from what the code builds. Answers are
documented open: a later release may add a field to an answer, so a
client should ignore fields it does not know. A rule the schema language
cannot carry (a check across fields) is stated in the operation's
description. The document covers the routes the console does not use too,
tagged `agent` (enrollment and heartbeat) and `internal` (the gateway's).

## 7. Triage workflow

1. An alert arrives (console / SIEM / LLM ping). Open **Incidents**: it
   shows incident groups, newest activity first, so a scanner that hit one
   decoy a thousand times is one card, not a thousand rows. Filter to
   **unacknowledged**.
2. Read the card: the token and its type, the latest incident, the
   source and its label, how many hits and since when, and whether the
   group is still active. Look at `critical` groups (a planted credential
   or a cloud key used; filter severity `critical`) before the rest, and
   follow [After a critical incident](#after-a-critical-incident).
3. Assess the source. A known network's label tells you whose range it
   is; an agent named beside the address tells you an enrolled host's last
   heartbeat came from there, not that it acted (check the host). An
   internal address you do not know means a possible compromise to walk
   back; an outside one is often a scan.
4. Expand the group for its incidents: open one for the source IP, user
   agent, exact request or DNS query, and the captured evidence. Write what
   you found in the group's notes (or an incident's notes).
5. Acknowledge the group with **ack** (or several with **ack n selected
   groups**). Only what the page showed is acknowledged: a later hit from
   the same source makes the group unacknowledged again (or, 24 hours or
   more after its last, opens a new one), so a source that comes back is
   seen again. Escalate through your normal IR process if warranted.
6. A source you expect, such as a scheduled authorised scan, belongs on
   **Sources**: name its network as a known network, and, for the time the
   scan runs, add a suppression with the reason. Its incidents are still
   recorded and shown, marked "suppressed: `<reason>`", and still need
   acknowledging, but page nobody; a `critical` one still does. Prefer a
   narrow network and a short window, and end the suppression when the
   scan is over.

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
