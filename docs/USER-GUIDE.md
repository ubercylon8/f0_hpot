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

The console has a sidebar with seven pages (Audit appears for
administrators only); press `?` anywhere for keyboard shortcuts (`1–6`
jump between the pages from Dashboard to Settings, skipping Audit; `/`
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
  credential used against a honeypot; only the API sets it), red = high,
  amber = medium, blue = low.
  An incident reported by an agent names the reporting host, with a link
  to it on the Agents page. A captured password or NTLM hash is not shown:
  the event says "password captured (N characters)", and an analyst or
  admin can press **Reveal** to see the value. Every reveal is recorded in
  the audit log. Values are deleted after 30 days by default; after that
  the incident shows them as expired.
- **Agents** – fleet table (status, sensors, last seen). **Add agent**
  gives a copy-paste install one-liner. Click a row for the drawer: memo,
  sensor editor (*save & deploy* lands on the next heartbeat), retire.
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
  when. Without it the new
  enrollment is refused (see `docs/AGENT-GUIDE.md`, "Enrolling a host that
  is already enrolled").
  Retiring is server-side dormancy, not uninstall: the agent's key stops
  working immediately (its past incidents are kept), and on its next
  heartbeat it learns it was retired and shuts its sensors down — but the
  service stays installed on the host until you run its binary with
  `--uninstall` there yourself. Release binaries and Ed25519 signing keys
  live here too.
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
Generates believable credentials + instructions wiring YOUR cloud tenant's
audit logs to this platform's ingest URL. Without cloud wiring they are inert
decorations — do the one-time wiring step in the readme.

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
| planted_credential | — | bait file reads/tampering/deletion |
| file_watch | — | access/modification of real sensitive files |

Deployment tips:

- Put agents on juicy subnets (DC-adjacent, user VLANs, DMZ)
- Name sensors' tokens clearly (`memo: "DC-adjacent SMB"` etc.)
- For `file_watch`, good targets: `/etc/shadow`, browser cookie stores,
  KeePass databases
- For `planted_credential`, use believable names: `passwords.txt`,
  `.env.prod`, `servicenow_creds.txt` — content ships with plausible defaults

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
`list_agents` and `get_platform_stats`. `revoke_token` stops a token from
detecting anything (its incident history is kept); `create_token` can
create any token type, a website clone included. No tool hard-deletes a
token or an incident, retires an agent, changes a sensor or a channel, or
reveals a captured credential, and an id the model passes is checked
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
