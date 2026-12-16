# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This file starts at the first public release rather than reconstructing a
history that predates it.

## [Unreleased]

### Added

- [Triage and Overview](docs/dashboard.md) organize the dashboard around
  outstanding incidents, delivery health and recent activity. Open the
  world map on demand from Sources. Print an executive report or save it
  as a PDF with four complete weeks of activity and current coverage.
- [Incident investigation](docs/incidents.md) brings source details,
  breadcrumb attribution, ATT&CK techniques and a delivery timeline
  together. Compare recent matches by IP address or decoy.
- Guided creation shows the expected token artifact before creation.
  The [honeypot guide](docs/honeypots.md) checks ports and adds listeners
  to a draft. Operators still choose when to deploy.
- [Email notifications](docs/channels.md) include HTML and plain text.
  Preview incident, digest, system and test messages using fictional data.
  An HTTPS console origin enables links back to incidents.
- Optional [read isolation and gateway burst capacity](docs/PERFORMANCE.md)
  are available for busy installations. Both are off by default.

### Changed

- Phone layouts stack token and agent details, keep navigation within
  reach and provide larger controls. Desktop inventory tables retain
  their columns.

### Fixed

- Newly generated Word files use a linked image. Create a new Word token and replace previously
  deployed files to pick up the fix. Word must allow remote content for
  a callback to occur. Review [document behavior](docs/documents.md)
  and [token-domain HTTPS](docs/upgrade.md) before rollout.

- The installer asked DB-IP for the GeoIP database of one fixed month
  (`2026-08`), which DB-IP no longer serves: an install with GeoIP, the
  default, stopped at "Binaries & GeoIP" with `HTTP 404`. It now asks for
  the current month's file, then the two before. When none can be fetched
  it names each address it tried and says how to go on: place a
  MaxMind-format city database at `deploy/data/dbip-city-lite.mmdb` and run
  the installer again, or install without GeoIP. On 0.2.0, do the former:
  the installer keeps a database that is already there.

## [0.2.0] - 2026-12-15

Provider sign-in now confirms a session only with fresh authentication.
Silent sign-in with an old or missing `auth_time` requires confirmation
before sensitive actions.

The [guides](docs/index.md) now build as a searchable standalone site.
[Operations](docs/OPERATIONS.md) covers unattended installation and recovery.
[API](docs/API.md) maps roles to permissions. CI checks the guides on each
build. Publishing to Pages is manual.

The installer accepts `install --answers` for unattended runs, `upgrade`
for verified backups before rebuilding, and `doctor --json` for read-only
checks. It configures OIDC and the optional product link through Compose.

Optional [OpenID Connect sign-in](docs/SSO.md) adds named users, claim-based
roles, provider confirmation and audited APIs for disabling people and
ending sessions. The console now offers provider sign-in, confirmation,
**Settings → People** and an optional **f0_csv** sidebar link.

Security: actions are tied to a principal with a role and
written to an audit log; the console holds a session, never a key; stored
secrets and captured credentials are encrypted under a master key;
captured credentials leave the API only through an audited reveal and
expire; an agent can report only its own tokens, and an enrolled host
cannot be taken over by enrolling again; the operator is told when an
agent goes silent or a sensor fails. `docs/SECURITY-OVERVIEW.md` states what is protected and
what is not.

Durable alert delivery: an event a sensor or the gateway has accepted
becomes exactly one incident even when the console was unreachable, and
every alert is retried until it is delivered or expires. See
`docs/ALERTING.md` and the trigger flow in `ARCHITECTURE.md`.

Honeypots that hold a real client: the `rdp` sensor reads the standard
Connection Request and captures a CredSSP (NLA) logon, exercised end to
end with FreeRDP (`mstsc`'s path is covered by unit tests only); an
`smb` sensor with a `share` admits a guest to a read-only share and
reports what is listed, read and refused; the `ssh` sensor keeps its host
keys, refuses public keys and forwarding, and gives the session an
emulated Ubuntu shell that reports each command and runs none. Decoy files,
inline text or a token's own file, can be put on the share and in the
shell. No sensor runs a process or opens an outbound connection. See
`docs/AGENT-GUIDE.md` and the Known limits in `docs/SECURITY-OVERVIEW.md`.

Breadcrumbs and create-only host writes: an agent plants a breadcrumb, a
file that points at a honeypot and carries a credential made for it
alone, and an incident in which that password is used is `critical` and
names the host the breadcrumb was planted on. Everything the console can
make an agent write (a deployment, a planted file, a breadcrumb) is created
only where nothing is, recorded, and checked against deny lists at the API
and again on the host; the console can make an agent run nothing. See
`docs/SECURITY-OVERVIEW.md`, "Breadcrumbs" and "What the console can make
an agent write", and `docs/AGENT-GUIDE.md`, "Files the agent writes".

Cloud decoys that detect use: an `aws_keys` or `azure_config` token is
now a real key that may do nothing, made in the operator's own AWS account
or Entra ID tenant by a Terraform module the console writes and the
operator applies, then armed with the key it made. A use of the key,
reported by the cloud with the token's own secret, is a `critical`
`key_used` incident (so is a forgery by whoever holds that secret),
linked to the `aws_profile` or `azure_profile` breadcrumb that planted
it; any other request to the token's address is a
`low` probe. The product creates nothing in a cloud, holds no credential
of it and makes no request to a provider. Nothing was applied to a live
account: see `docs/TOKEN-TYPES.md`, "Cloud decoys", and
`docs/SECURITY-OVERVIEW.md`, "Cloud decoys" and "Known limits".

Active Directory decoys: an `ad_account` token is a decoy account in the
operator's own Active Directory (a service account with an SPN, an account
without Kerberos pre-authentication, a disabled administrator look-alike,
or a computer account), made and removed by PowerShell scripts the
operator reads and runs; its password is drawn by the script and known to
no one. A new Windows-only agent sensor, `winlog`, on each domain
controller reads the Security log and reports the ticket requests, logons
and NTLM validations that name a decoy, `high` when one succeeds and
`medium` when it fails, never `critical`. The product never connects to
the domain and holds no credential of it. No domain controller was
exercised: see `docs/TOKEN-TYPES.md`, "`ad_account`",
`docs/AGENT-GUIDE.md`, "The `winlog` sensor", and
`docs/SECURITY-OVERVIEW.md`, "Active Directory decoys" and "Known limits".

Organisation and triage, for a fleet of hundreds of decoys: a token
carries tags, an owner, where it was planted and a review date; the token
list filters and pages on the server, and a channel can take only the
alerts of tokens with some tags. Repeated hits from one source on one
token are one incident group, acknowledged once. A network you name
labels its incidents, and an agent's last heartbeat address names the
agent. A suppression holds back the alerts of an authorised scanner's
network for a set time: its incidents are still recorded and shown, a
`critical` one still pages, and every change is announced to every
channel that takes system alerts, as is a channel change or a token tag
change that could narrow where alerts go. A console session reveals a
secret, creates an access key or allows an agent's re-enrollment only
within 5 minutes of confirming its key. The
first start groups the incidents already stored (upgrade note 51). See
`docs/USER-GUIDE.md`, `docs/ALERTING.md`, and
`docs/SECURITY-OVERVIEW.md`, "Step-up for reveals" and "Known limits".

Fleet policy: an agent group gives many agents one set of honeypot
sensors, and a change to the group reaches every member or none. Every
sensor save names the version it was edited from, so two people editing
one agent cannot overwrite each other unseen, and a sensor keeps its id
across saves, so the agent restarts only the sensors a change touches and
open sessions on the others survive it. An enrollment token can hold the
agents it enrolls until someone approves them, with a step-up; a waiting
agent is given nothing. The agent keeps a captured password or NTLM
response in memory, never in its spool on disk. Sensor saves from an
older console are refused until it is reloaded, and tokens made before
this release approve automatically (upgrade notes 53 to 56). See
`docs/USER-GUIDE.md`, `docs/AGENT-GUIDE.md`, "Enrollment",
"Configuration delivery and per-sensor restarts" and "Trigger spool", and
`docs/SECURITY-OVERVIEW.md`, "Agent trust" and "Known limits".

Automation and coverage: the API describes every route, what it takes and
what it answers, in an OpenAPI 3.1 document served at
`GET /api/v1/openapi.json` and committed as `docs/openapi.json`, kept
current by tests that also check against it every answer a test reaches.
Every incident, incident group and incident or digest alert names the
MITRE ATT&CK techniques its hit points to, a label that never changes a severity; Elasticsearch receives them as
ECS `threat.*` too. A Coverage page shows which techniques, hosts and
known networks have a decoy and which do not, and which tokens are due
for review. The MCP server has 15 tools, reads every answer through a
shared schema, and can no longer revoke a token; its new `tag_tokens`
cannot put a token under a suppression or take it out of a channel
(upgrade notes 57 and 58). See `docs/USER-GUIDE.md`, "Coverage", "ATT&CK
techniques" and "MCP server", `docs/ALERTING.md`, "Alert payload",
`docs/TOKEN-TYPES.md`, and `docs/SECURITY-OVERVIEW.md`, "Known limits".

Agent packages: each release also publishes the agent as deb and rpm
packages for Linux amd64 and arm64 and an MSI for Windows amd64, built
from the release's own binaries byte for byte, in containers with no
network, and inspected before they are signed. No package holds a token,
key or server address: it enrolls from a file the operator's tooling
writes, which only the agent reads, and a packaged agent never updates
itself, so a fleet upgrades through its package manager. Every enrollment
now goes over https, or over plain http only to the host's own loopback
address (upgrade note 59), and a Windows enrolment or packaged agent
refuses a state directory another account owns, about which the
one-liner's enrolled agent only warns (upgrade note 60). Real systemd, an arm64 install and the MSI on a Windows host
outside CI were not exercised, and the MSI a release publishes is
inspected, not installed: CI installs another build of the same source. See `docs/AGENT-GUIDE.md`,
"Installing from a package", `docs/INSTALL.md`, "Upgrading the agent
fleet", and `docs/SECURITY-OVERVIEW.md`, "Release supply chain".

Performance, measured (Phase 5, first part): a benchmark harness seeds an
estate of 10,000 tokens, 1,000 agents and a million incidents and measures
ingest, a flood on one token, the console's hot reads, idle work,
heartbeats and database growth against written budgets; CI counts the SQL
statements of the hot paths on two estate sizes instead of timing them.
The gateway now forwards waiting events in batches, taken round-robin
across tokens, to a route of its own that records each event exactly as
the single route would, with one commit a batch (every commit is still
synced): sustained ingest through the gateway went from 400 to 600–800
events a second on the reference machine, and nothing accepted was lost
or recorded twice. Background jobs run each on its own cadence; the
dashboard's figures read indexes and a rollup of the map's points, are
kept for at most 5 s and are cleared by a `critical` or an acknowledge;
the incident list pages by a cursor with **load more**, its refresh reads
again every row shown (up to 500), and a search reads at most 50,000
incidents a request and goes on with **search older incidents**. Every
budget held in all three final runs but one: console reads during a
flood of 2.5 times what the API can commit took 647–714 ms at the 95th
percentile against 200, a miss carried to the second part's decision
record (reads wait behind ingest on the API's one thread). The first start
after the upgrade counts the map's points (about 15 s a million
incidents), and every start computes the dashboard once before it listens
(upgrade notes 62 to 64). See `docs/PERFORMANCE.md` and
`scripts/bench/README.md`.

Performance and operations (Phase 5, second part): `f0-backup` takes a
consistent copy of the live database from inside the API container,
checks it before it says so and keeps the last N, replacing the tar
recipe; `docs/INSTALL.md` sizes disk from measured growth (about 1,100
bytes an incident kept). The console reads only what it shows: polls
pause while their tab is hidden, the shell reads `/status` once for every
page, and token pickers search the server 50 at a time instead of reading
every token. The agent reads its heartbeat answer with less memory and
its emulated shell's pipes reuse their buffers; the API measures decoy
files' hashes in the background after a start. A new benchmark scenario,
a scanner hitting 5,000 token ids at 1,000 a second (4,000 of them
unknown), recorded every real event once; an unknown id costs the API
about 0.5 ms. In three final runs every budget held but two: console
reads during an overload (729–828 ms against 200 under a 2,000-a-second
flood, and 222 ms in one scanner run of three), and the agent's memory
when one heartbeat delivers an agent's whole decoy allowance (16 files of
256 KiB add 46–49 MiB against 8, and the agent then stays at 54–65 MiB
while it holds them; with typical sensors it idles at 15–16 MiB and a
heartbeat adds under 1 MiB, measured on a real agent with the new
`honeypots.mjs 5`). `ARCHITECTURE.md` decisions 69
to 72 record why one SQLite node and one API process, the measured
ceilings, and when Postgres or a second process would be needed (upgrade
notes 65 to 68). See `docs/PERFORMANCE.md`, `docs/INSTALL.md`, "Sizing",
and `docs/OPERATIONS.md`.

### Upgrade notes

Read these before upgrading; the first two concern data you cannot get
back.

1. **Before you upgrade, back up the database; there is no way back
   without it.**
   - Follow [Operations](docs/OPERATIONS.md#upgrading) to take a verified
     backup before rebuilding. If the old deployment ran in plaintext mode,
     the copy holds every channel secret, signing key and captured credential
     in plaintext: store it like a secret, keep it only until
     you are satisfied with the upgrade, then destroy it.
   - Once the new version has started, the old one cannot take its
     database back: captured credential values are moved out of incidents
     and alert payloads (and later deleted, note 2), stored events and
     alert payloads are rewritten, and with a master key the sealed values
     cannot be read by the old version. Going back means restoring that
     copy and losing everything recorded since.
   - The first start converts the stored incidents and alert payloads in
     the background, 500 rows at a time, and once it has rewritten
     anything it compacts the whole database file (`VACUUM`) inside the
     running API, with or without a master key. During the compaction the
     API answers no request, for a time in proportion to the size of the
     database (agents spool and the gateway queues meanwhile, within their
     limits), and it needs free disk of about twice the compacted
     database. Plan the upgrade for a quiet time and check the free space.
2. **Captured credential values older than 30 days are deleted by the
   retention sweep**, which first runs as soon as the upgraded API starts.
   Values still inside incidents the background conversion has not reached
   yet are deleted at later hourly sweeps, as the conversion moves them.
   To keep them, set `F0_CREDENTIAL_RETENTION_DAYS` before you upgrade:
   in `deploy/.env` for the compose deployment, in the API's environment
   otherwise. The value must be a whole number of days, `0` or more (`0`
   keeps them); anything else (`30d`, `-1`) stops the API at start with
   `F0_CREDENTIAL_RETENTION_DAYS must be a whole number of days, 0 or more
   (0 keeps everything).` The incidents themselves are kept; their
   credentials show as expired. The other two retention settings follow
   the same rule: `F0_INCIDENT_RETENTION_DAYS` (default `0`, incidents
   are kept) and `F0_AUDIT_RETENTION_DAYS` (default `365`). Take a backup
   before you set `F0_INCIDENT_RETENTION_DAYS`: the settings are read when
   the API starts, so it takes a restart, and right after that start the
   sweep deletes, in one run, every incident received longer ago than that
   (except one with an alert still being delivered), with its alerts and
   its captured values. It cannot be undone.
3. **An API with no `F0_ADMIN_TOKEN`, no `F0_INTERNAL_SECRET` and no access
   key now refuses to start** unless `F0_OPEN_MODE=1` is set. Set an admin
   token (and the internal secret the gateway uses), or set
   `F0_OPEN_MODE=1` for a local demonstration only. The compose deployment
   always sets both and is not affected.
4. **Encrypt the secrets the API stores** by adding a master key: see
   [Encrypting secrets at rest](#encrypting-secrets-at-rest) below. Without
   one the API keeps working in plaintext mode and warns at every start.
5. **Existing access keys become `admin`**, the power they had. Create a
   key with the least role that works for each person and integration,
   then revoke the old ones. Creating a key now needs a `role`
   (`POST /api/v1/auth/keys` without one answers `400`).
6. **The console signs in with a session.** Nothing to do: a key an earlier
   console kept in the browser is exchanged for a session once and
   removed.
7. **Alerts and MCP results no longer carry `event.detail.password` or
   `hashcat`.** They carry `event.captured: [{ name, length }]` instead.
   A receiver that read those fields will not find them: an analyst or
   admin uses Reveal on the incident in the console.
8. **Webhooks created before this release keep sending the legacy
   `x-f0-signature` header** (the shared secret itself) until you switch
   them to HMAC on the Channels page. Update each receiver first, as
   `docs/ALERTING.md` ("Moving a webhook to HMAC") describes, or it will
   reject the signed alerts.
9. **MCP over HTTP needs a bearer access key on every request** and
   listens on `127.0.0.1` unless `F0_MCP_HOST` is set. Give each MCP client
   its own key (its role applies); a request without one gets `401`.
   `F0_API_TOKEN` is used by the stdio transport only.
10. **Re-installing an agent on a host whose record still exists needs
   "Allow re-enrollment"** on the Agents page first; otherwise enrollment
   answers `409 hostname_enrolled` and the agent stops with a message
   saying so. Agents already enrolled keep working.
11. **Agent events spooled for a sensor that was removed before the
    upgrade are refused** (`422 token_not_assigned`) and dropped from the
    agent's spool: nothing recorded which agent that sensor's token was
    given to. Bindings for every existing sensor and deployment are created
    at upgrade, so other spooled events arrive as before.
12. **Scripts that posted agent-style incidents** (with `detail.sensor`)
    using a console key or `F0_INTERNAL_SECRET` must enroll an agent and
    post with its key. Otherwise their events are judged by the token's
    own trigger rules, which a `honeypot` token never matches (`404`).
13. **Containers run as uid 1000.** The first start runs a one-shot
    `init-perms` service that gives the data volume, Caddy's volumes,
    `deploy/certs` and `deploy/release-bin` to uid 1000 for good. Your own
    account (unless it is uid 1000) then needs `sudo` to change those
    directories; the installer writes them for you. See
    `deploy/README.md`, "Unprivileged services". The images now need
    BuildKit (the default builder of current Docker), and a build fails
    when `pnpm-lock.yaml` does not match the manifests.
14. **Website clone refuses private addresses** (loopback, private,
    link-local, carrier-grade NAT and the like), in the console and the
    API alike, with `400 clone_refused`, unless `F0_CLONE_ALLOW_PRIVATE=1`
    is set on the API. A clone token whose target is an internal page can
    no longer be re-cloned without it; set it only for a lab.
15. **Agents built from a non-release version do not update themselves**:
    plain `go build` binaries (`0.1.0-dev`) and builds from a commit between
    tags cannot be ordered against a release version. Install a release
    build where you rely on self-update; `f0-deception-agent --version`
    shows the version and the embedded update key.
16. **On Windows, delete a stale `%USERPROFILE%\.f0-deception\agent.yaml`
    in the profile of the administrator who enrolled the agent.** The agent
    service runs as LocalSystem and removes that copy only when that
    administrator next runs the binary. Until then it holds the agent's key
    outside the protected state directory. Delete it by hand, or run the
    binary once as that account.
17. **The installer has no `--reconfigure` flag any more.** Every run asks
    the questions, keeps the secrets in `deploy/.env` and every line it does
    not own, and never generates or replaces `F0_MASTER_KEY` on an existing
    `.env`. To rotate `F0_ADMIN_TOKEN`, `F0_INTERNAL_SECRET` or
    `F0_ENROLLMENT_TOKEN`, delete its line and run the installer again.
    Never delete the `F0_MASTER_KEY` line: the API will not start without
    it once secrets are sealed.
18. Channels the old circuit breaker disabled are **flagged, not
    re-enabled**: they stay off and appear under "needs attention" until you
    enable them. A breaker-disabled channel whose config was edited since
    cannot be recognised and is not flagged.
19. Docker deployments must run `docker compose down` and then `up` once,
    so the compose network is recreated with the fixed subnet and proxy
    address (`deploy/README.md`).
20. **A deployment with `TOKEN_TLS_MODE=on_demand` must change it to `http`
    or `import` in `deploy/.env` before running the installer**, which
    stops on that value and writes nothing. The bundled Caddy refuses to
    start with on-demand TLS when no permission check limits the hostnames
    it requests certificates for, so in that mode the console service
    does not start. With `import`, the installer asks for a wildcard certificate
    and key for the token domain and places them in `deploy/certs/`.
21. **Behind your own reverse proxy (not the compose pack), set
    `F0_TRUSTED_PROXIES`** on the API (and the gateway, if it is proxied
    too) to the proxy's address. Rate limits are enforced per client
    address; without it every request appears to come from the proxy, so
    the whole console shares one bucket of 300 requests a minute, and
    every agent heartbeat another, and they start getting `429`. It also decides whether the session
    cookie gets `Secure` (from `X-Forwarded-Proto`) and which host the
    cross-site check compares with (`X-Forwarded-Host`). Name the proxy
    alone, never a network.
22. Agents and gateways from before this release keep working against the
    new API. They send no `eventId` and are not deduplicated; a gateway
    that never reports shows as `unknown`, not silent; an agent that sends
    no sensor state shows its sensors as `unknown`.
23. **A deployment still running on a placeholder token will not start.**
    Earlier versions of `deploy/.env.example` shipped `F0_ADMIN_TOKEN`,
    `F0_INTERNAL_SECRET` and `F0_ENROLLMENT_TOKEN` with values beginning
    `change-me`. Those values are public. The API now refuses to start
    while any of the three begins with `change-me`, the gateway does the
    same for `F0_INTERNAL_SECRET`, and the MCP server (stdio) for
    `F0_API_TOKEN`; each names the variable. Before you upgrade, look in
    `deploy/.env`. Replace each such value with a real one (`openssl rand
    -hex 32`), or delete the line and run the installer again, which
    generates it and says so. The gateway reads the same `.env`; if yours
    runs elsewhere, give it the new `F0_INTERNAL_SECRET` too. Agents
    already enrolled keep working (they hold their own key); use the new
    enrollment token for the next host. Treat anything such a deployment
    held as read by others. `deploy/.env.example` now leaves the three
    empty.
24. **The first start with a master key compacts the database once**,
    whether or not anything is left to seal. The release before this one
    did not overwrite deleted rows, so a deleted channel's secret or a
    deleted signing key could still sit in the file's free pages. Allow
    for the time and the free disk space described under "Encrypting
    secrets at rest".
25. **Editing a channel: a kept secret stays with its destination.** A
    `PATCH /api/v1/alert-channels/:id` that changes where the channel
    sends (the URL's scheme, host, port or path; for email the SMTP host
    or port), or switches a webhook from `hmac` to `legacy` signing, while
    keeping the stored secret, now answers `400 secret_required`. Send the
    secret in the same request. A script that repoints a channel must be
    changed; edits to the label, the filter, the throttle mode or
    `enabled` are not affected. The console's edit form says so under the
    secret field.
26. **The last admin key cannot be removed.** With no `F0_ADMIN_TOKEN`
    set, `DELETE /api/v1/auth/keys/:id` answers `409 last_admin_key` for
    the last usable admin key; with `F0_OPEN_MODE=1` and no other
    credential, it answers the same for the last key of any role, since
    deleting it would open the API to everyone again. Create another admin
    key first, or set `F0_ADMIN_TOKEN`.
27. **A viewer or analyst no longer reads a channel's whole URL.**
    `GET /api/v1/alert-channels` returns `url` in full only to a role with
    `channels:write` (operator, admin). Other roles get the scheme, host
    and port followed by `/…`, because the path of an incoming webhook is
    its credential. An integration that reads channel URLs needs an
    operator or admin key.
28. **A server error no longer carries its cause.** Every `5xx` answer is
    `{"error":"internal_error","message":"Internal server error",
    "requestId":"<id>"}`; the cause is in the API's log under that id.
    So is the answer to anything thrown that is not an error object (`null`,
    a string, a plain object naming a status). `4xx` answers are unchanged. Three `500` answers keep a code of their
    own: `route_unclassified`, `secret_unreadable` and `audit_unavailable`.
29. **Upgrade the console before the agents.** An agent of this release
    refuses a heartbeat answer over 8 MiB, which only an older console
    sends. This console aims for at most 6 MiB in one answer and delivers
    the rest of a backlog on later heartbeats; the first pending deployment
    and the first missing decoy file always go, so one answer can be
    larger, and it stays under the 8 MiB the agent accepts. A cloned-page
    deployment too
    large for any answer is refused when it is queued, and one already
    queued is marked failed with the reason. What an agent not yet
    upgraded is refused meanwhile, and for how long, is in note 40.
30. **Some NTLM lines captured before this release do not crack as
    stored.** The hashcat lines the `smb` and `rdp` sensors built put the
    challenge before the responses in NetNTLMv1 lines (24-byte responses,
    the SMB1 legacy path included), and, on the NTLMSSP path, put
    `DOMAIN\user` in the user field whenever the client sent a domain. A NetNTLMv2 line whose client
    sent no domain was already correct. Every old line holds all the
    fields except a NetNTLMv1 line whose LM response was empty, which
    cannot be corrected (this release emits no line in that case); the
    rest can be corrected by hand: for NetNTLMv1 (hashcat
    mode 5500) move the challenge after the NT response, giving
    `user::domain:lm:nt:challenge`; for NetNTLMv2 (mode 5600) remove
    `DOMAIN\` from the user field, giving
    `user::domain:challenge:ntproofstr:blob`. Lines captured from now on
    are in those forms.
31. **The RDP sensor's incidents changed shape.** A sender that put the PDU
    type where the standard puts a length, the only layout the old sensor
    read, is no longer reported (`agent/scripts/rdp_credssp_test.py` now
    sends the standard layout). A connection is reported as
    `connection_request` with `cookie_user`, `requested_protocols` and
    `selected`, in place of `cookie_hint` and `requested_security`, and an
    NLA logon as `credssp_credentials`.
32. **The SSH sensor reports one incident per command.** `command`
    incidents, one per command with the text as a string of at most 512
    bytes, replace the one `command_execution` per session, which carried
    the command as a list and the client's environment. New events:
    `publickey_attempt`, `sudo_password`, `forward_refused` and
    `session_truncated`; `credential_attempt` is unchanged. A filter or a
    SIEM rule that matches `command_execution` needs the new name. Also
    for rule writers: a `command` event can carry a captured `password`
    (the values masked in its text, which the console moves to the vault,
    so the incident shows only `captured`), `targets` (where a network
    command connects, as expanded) and `via`; and after 64 reports a
    session sends `session_truncated` with `reason: "reports"` and the
    intruder is disconnected (the other reasons are `work`, also a
    disconnection, and `output`).
33. **New SMB events.** `tree_connect`, `share_listed`, `file_read`,
    `write_refused`, `credentials_truncated` and `refusals_truncated`. An
    `smb` sensor without `share` behaves as before: it captures the NTLM
    exchange and refuses the logon.
34. **Honeypot keys are kept, so clients see one last change.** The SSH
    host keys (now three: RSA, ECDSA and Ed25519) and the RDP certificate
    were made again at every start; they are now kept in
    `<state dir>/keys/`, made once at the first start after the upgrade. A
    client that saw an older key sees a changed one once. Back up that
    directory with the state directory; see `docs/AGENT-GUIDE.md`, "Keys
    in the state directory".
35. **The console checks sensor configuration.**
    `PUT /api/v1/agents/:id/sensors` refuses with `400` a `banner` that is
    not 1 to 200 printable ASCII characters, a `share` that is not 1 to 32
    letters, digits, `_` or `-` beginning with a letter or digit, and
    `files` or `share` on a sensor kind other than `smb` and `ssh`. A
    sensor saved earlier with such a banner keeps running (the agent sends
    the default banner and logs why), but the next save of that agent's
    sensor set is refused with `400` until the banner is corrected, since
    the whole set is checked. A save from the
    console keeps the configuration keys its form does not show (a banner,
    a share or files set through the API).
36. **Cloud tokens are no longer deployed.** Deploying an `aws_keys` or
    `azure_config` token to an agent is refused with `409
    cloud_token_not_deployable`: a deployment's file is stored in clear,
    and a cloud token's key is now planted by an `aws_profile` or
    `azure_profile` breadcrumb, which keeps it sealed (note 50). A
    deployment queued before the upgrade is delivered as it was stored.
37. **Decoy files reach only agents of this release or later; configure
    `files` after upgrading the agent.** An agent lists the hashes of the
    token files it holds (`decoy_have`) and the console sends only the
    bytes it lacks. An older agent lists none: it is sent its token files
    without their bytes, and the Agents page shows each as not sent to the
    agent, `agent_too_old`, until the agent is upgraded. Such an agent
    serves no decoy file at all: inline text is sent to it and ignored,
    and the page does not mark those files.
38. **The Go agent depends on `golang.org/x/crypto` v0.61.0** (was
    v0.31.0, which has a server-side denial-of-service advisory fixed in
    v0.35.0).
39. **A refused sensor-state report is not resent.** When the console
    answers a heartbeat's state report with `400`, the agent logs the
    message once and sends no state report until the states change.
40. **Deployments and planted files are created only where nothing is.**
    A deployment over an existing file used to overwrite it; it now fails
    with `exists_not_ours` and the file is left as it is. A
    `planted_credential` sensor whose path holds another file (an earlier
    agent watched whatever was there) now fails with the same refusal and
    watches nothing.
    **An agent with no host-write record is sent no deployment and no new
    planted file.** That is an agent whose last heartbeat carried no
    host-write record (`host_writes`; `hostWrites` is `null` in
    `GET /api/v1/agents`), an earlier release, and also an agent enrolled
    or re-enrolled that has not sent a heartbeat since (a re-enrollment
    forgets the previous record); the API reads no version and cannot
    tell the two apart, and each `409` names both causes. **Enroll an
    agent and wait for its first heartbeat before you deploy or plant on
    it**; a script that deploys right after enrolling gets `409
    agent_too_old`. For such an agent:
    - a deployment is refused with `409 agent_too_old`, after the path
      rules, and nothing is queued: that release writes a deployment's
      file over an existing one, readable by every user (`0644`), and
      makes its directory anywhere (`0755`);
    - a deployment queued before the API was upgraded is never sent: at
      the agent's next heartbeat every pending one fails with
      `agent_too_old: …`, recorded in one audit row (`agent.deploy`,
      outcome `error`, by the system) and one warning in the API log;
    - saving its sensors is refused with `409 agent_too_old` when it adds,
      changes (path, content or label) or enables a `planted_credential`
      sensor: that release writes a planted file only where nothing is,
      but makes its directories anywhere and writes through a link at the
      path. One saved enabled before may be saved back unchanged and is
      still delivered, and a disabled one is saved (that release runs no
      disabled sensor). `file_watch` and the honeypot sensors are not
      affected;
    - planting a breadcrumb is refused (note 45), and at a heartbeat with
      no record a breadcrumb not yet on the host (`pending` or `refused`)
      is refused with `agent_too_old` and not delivered, while a `planted`
      one stays planted; they are delivered again once the agent reports
      a record.

    Not closed: a `planted_credential` sensor saved before the upgrade
    keeps running on such an agent as that release runs it until the agent
    is upgraded. Once it is, its next heartbeat carries the record, and
    deployments and planted files are accepted with nothing else to do;
    deploy again what failed.

    **Upgrade order.** Upgrade the console first, then the agents. Until
    an agent runs this release it is refused new deployments and adding,
    changing or enabling a `planted_credential` sensor (`409
    agent_too_old`); deployments queued for it before the console was
    upgraded fail at its next heartbeat and are never sent: deploy them
    again once the agent is upgraded. This lasts, for an agent that
    updates itself (`F0_UPDATE_MANIFEST_URL`), about one poll interval
    (`F0_AGENT_POLL_INTERVAL`, 60 seconds by default) after this release
    is in its manifest, since it checks once per heartbeat cycle; for an
    agent reinstalled with the console's install line (its binary from
    `F0_AGENT_RELEASE_DIR`, a host still enrolled needing a re-enrollment
    window), until it is reinstalled. Upgrading the agents first also
    works and avoids these refusals (an earlier console drops the
    heartbeat fields it does not know, note 46), except that an agent of
    this release applies nothing from an earlier console's heartbeat
    answer over 8 MiB until the console is upgraded (note 29).
41. **Files an agent wrote before this release keep working while their
    bytes are what the console asks for.** An existing planted file with
    exactly the sensor's content is used and watched as `present`, and a
    deployment repeated over an identical file is `done` with the note
    `already_present: …`, without writing. The agent never overwrites or
    removes a `present` file: to give a planted file other content, to
    plant a breadcrumb over it, or to deploy different bytes there, delete
    the file on the host once; the agent then creates and records its own.
42. **Paths under the deny lists are refused** when a deployment is
    queued, a `planted_credential` sensor is saved or a breadcrumb is
    planted (`400 path_refused` with the reason; `409 platform_unknown`
    when the agent has reported no platform the rule knows), and when a
    queued deployment is delivered (it fails with `refused by the host
    path rules: <reason>`). The whole sensor set is checked at each save, so
    a `planted_credential` sensor saved earlier with such a path blocks the
    next save of that agent's sensors until its path is changed. An
    upgraded agent applies the same rules itself: a `planted_credential`
    sensor saved earlier whose path is now denied, or whose missing parent
    directory is outside a home (note 43's rule holds for planted files
    too), fails on it and raises a high `sensor_failed` alert until its
    path is changed. The lists are in `docs/SECURITY-OVERVIEW.md`, "What
    the console can make an agent write".
43. **Deployed files are now `0600`**, owned by the directory's owner when
    the agent runs as root (they were `0644`, owned by the agent's
    account), and a missing directory is made only inside a home
    directory, `0700`; elsewhere the deployment fails with
    `parent_outside_home` until the directory exists. The console's
    deployment form no longer fills in a directory.
44. **A new severity, `critical`, above `high`.** Only the API sets it, for
    a breadcrumb's password used against a honeypot and for a cloud
    decoy's key used (`key_used`, note 50); an agent that reports
    `critical` has it recorded as `high` (logged once per agent and API
    process, and again after 4096 agents have been logged, when the list
    is cleared). A channel
    filtered on `high` receives `critical` too. Anything that switches on
    the severity string must accept a fourth value: the webhook JSON's
    `severity`, the email's `Severity:` line, the Elasticsearch document's
    `severity` field, the Loki `severity` label, and syslog, where
    `critical` is severity 1 (`<9>`) and `high` stays 2 (`<10>`).
    `GET /api/v1/stats` has a `critical` key in `bySeverity` and
    `unackedBySeverity`, and `GET /api/v1/incidents?severity=critical`
    filters on it.
45. **Breadcrumbs need agents of this release.** Planting on an agent that
    has reported no host-write record (an earlier release, or one not
    heard from since it was enrolled) is refused with `409
    agent_too_old`, and on one whose host writes are not `ok` with `409
    host_writes_unavailable`.
46. **The heartbeat carries `host_writes` and `removal_results`, its answer
    `removals`, and a deployment result a `note`.** A console of an earlier
    release drops these fields. Re-enrollment now takes the agent's
    platform and version from the enrollment, so the host path rule of the
    reinstalled system applies.
47. **The first start migrates the database**: the `breadcrumbs` table,
    the columns `agents.host_writes`, `agent_deployments.note`,
    `incidents.breadcrumb`, `incidents.breadcrumb_id`,
    `alert_throttle.last_suppressed_at`, `alert_throttle.source_severity`,
    `breadcrumbs.write_state` and `breadcrumbs.released_at`, the tables
    `cloud_decoys` and `cloud_event_keys`, and the indexes
    `incidents_breadcrumb_alerted_idx`, `incidents_key_used_window_idx`,
    `breadcrumbs_cloud_token_reserved_idx`, `breadcrumbs_token_idx` and
    `cloud_event_keys_token_key_idx`. Nothing is converted, and nothing
    needs to be done. Run one API process per database: a second process
    with another master key would key the breadcrumbs' password HMACs to
    itself, and the first would attribute none of them.
48. **Allowing re-enrollment of an agent that has breadcrumbs needs
    `credentials:reveal` as well as `agents:write`.** The new key receives
    the files of the agent's `pending`, `planted` and `refused`
    breadcrumbs, which hold their passwords, so the operator role is
    refused with `403 breadcrumbs_delivered`; an admin can open the
    window, or the breadcrumbs can be retired first. Scripts that reinstall
    agents with an operator key need an admin key for such agents.
49. **The deny floor grew, and the agent's `PATH` is refused.** The lists
    now hold `/var/lib/polkit-1` (Linux and macOS), a `bin` directory at
    any depth on Windows too, and a file named `config` directly in a
    `.aws` directory on every platform (a `credential_process` line there
    names a command the AWS tools run; `.aws/credentials` stays allowed),
    anything in `.aws/cli` (a `!` alias runs a shell command; plugins load
    code) and in `.azure/cliextensions` (Python the Azure CLI loads), and
    the agent refuses, at run time only, a
    file directly in an absolute directory on its own `PATH` (not deeper:
    the fixed lists refuse subtrees, a `PATH` directory only what is
    directly in it). A deployment, a
    `planted_credential` sensor or a breadcrumb there is refused `denied`;
    a saved sensor on such a path fails on the upgraded agent (a high
    `sensor_failed`) until its path is changed. A file the agent recorded
    there before is set aside: it stays where it is, counted toward the
    256 entries, logged at each start, and never read, changed or removed
    (the heartbeat's `ok` state carries a note). Deal with such a file and
    its entry by hand on the host.
50. **`aws_keys` and `azure_config` tokens are set up again.** A token made
    before this release keeps its old files, a readme and made-up
    credentials that never detected anything, and is `not_armed`: fetch its
    module, apply it and paste the key back as for a new token
    (`docs/TOKEN-TYPES.md`, "Cloud decoys"). The module, and arming, need
    `F0_GATEWAY_ORIGIN` to be the gateway's public `https` origin, with no
    path (`409 gateway_origin_not_https` otherwise), whose host is one of
    `F0_TOKEN_DOMAINS` (`409 gateway_origin_not_token_domain` otherwise).
    A request to an old token's address, from anything wired up as its old
    readme said, is now a `low` `probe`, no longer `high`. Until a cloud
    token is armed, a sensor that names it as a decoy file is saved, and
    the file is left out (`not_armed`, shown on the Agents page): shares
    and shells stop serving an old token's made-up credentials. Files that
    earlier cloud token deployments wrote stay on their hosts, holding
    made-up keys: remove those deployments. A cloud token's key is planted
    on a host as an `aws_profile` or `azure_profile` breadcrumb (never
    under the profile `default`) or served as a decoy file, never both
    (`409 cloud_token_in_use`); a hard delete of a cloud token is refused
    (`409 cloud_token_planted`) while a breadcrumb that is not retired,
    orphaned or abandoned carries its key. Deleting a cloud token removes
    nothing in the cloud: run `terraform destroy` with its module.
    The upgrade order is unchanged: the console first, then the agents
    (note 40).
51. **The first start groups every existing incident, once; back up
    first** (note 1). Before it answers requests, the API adds
    `incidents.group_id` and, in the same transaction, puts every stored
    incident into an incident group by token and source, as ingest now
    does, in one SQL pass. The log says "Grouping <n> existing incidents
    by token and source (once, at this upgrade)…" and then "Grouped <n>
    incidents into <g> groups in <ms> ms." The time grows with the number
    of incidents: measured on a developer machine, about 0.4 s for 50,000
    and 4.4 s for 400,000. A start that is stopped part way leaves no
    column and no group behind, and the next start does it all again. The
    same first start adds the tables `incident_groups`, `known_networks`
    and `suppressions`, the columns `tokens.tags`, `tokens.owner`,
    `tokens.placement`, `tokens.review_at`, `tokens.review_alerted_for`,
    `incidents.suppressed_by`, `agents.last_source_ip`,
    `sessions.confirmed_at` and `alert_throttle.first_hit_tags`, and their
    indexes. Nothing else is converted. Sessions opened before the upgrade
    have no confirmation and are asked for their key at their first
    reveal; a console tab still running the earlier release shows the
    sign-in screen instead. Do not run an older release against the
    upgraded database: its retention sweep deletes incidents without
    recounting their groups, whose counts then stay wrong until each
    group's next change.
52. **`GET /api/v1/tokens` with no parameter returns at most 5000
    tokens**, the newest first, with `x-total-count` saying how many there
    are; scripts that list tokens that way, and MCP's `list_tokens`, see
    no more. It keeps its bare-array answer for older consoles and MCP. Any
    query parameter gives the paged form, `{ tokens, total, nextCursor }`,
    up to 500 a page (`limit`, default 100), following `cursor`; for
    every token, page with `?limit=500` until `nextCursor` is `null`.
    The console's token pickers (on the dashboard, an agent's sensors and
    breadcrumbs) still read the capped list: past 5000 tokens the older
    ones cannot be picked there, with no sign; a later release pages them.
53. **Sensor saves name a version, and new enrollment tokens hold their
    agents for approval.** The first start adds the tables `agent_groups`
    and `agent_group_sensors`, the columns `agents.sensors_version`,
    `agents.group_id`, `agents.approval`, `agents.enrolled_via`,
    `agents.pending_since`, `agent_sensors.group_id`,
    `agent_sensors.group_sensor_id`, `agent_sensors.changed_at` and
    `enrollment_tokens.approval`, and their indexes. In the same start:
    - Every enrollment token that exists is set to approve automatically
      (`auto`), once, so the hosts you enroll with it behave as before.
      A token made after the upgrade, in the console or by a script's
      `POST /api/v1/enrollment-tokens` that names no `approval`, holds the
      agents it enrolls until someone approves them on the Agents page:
      pass `"approval": "auto"` to keep the old behaviour, or switch it
      with `PATCH /api/v1/enrollment-tokens/:id`. The bootstrap token
      (`F0_ENROLLMENT_TOKEN`) follows `F0_ENROLL_APPROVAL`, `auto` when
      unset; set it to `required` to hold its agents too. Any other value
      stops the API at start. Every agent already enrolled is approved.
    - A sensor port stored as a decimal string is rewritten as the number,
      that sensor's state cleared and its agent's version raised; it
      logs nothing. The agent listened on the sensor's default port for
      such a string, and now listens on the port written: check that
      nothing else on the host holds it. A stored port that is no port (`0`, `70000`, `"22x"`)
      is left as it is and refused `400 port_invalid` at that agent's next
      save, enabled or not: correct it then.

    Scripts that `PUT /api/v1/agents/:id/sensors` must now send
    `sensorsVersion`, the version they read from `GET /api/v1/agents`
    (each agent's `sensorsVersion`; a save also answers the new one), and
    each kept sensor's `id`: a save without
    the version is refused `400 sensors_version_required`, one from a
    version another change has passed `409 sensors_changed` (read again,
    then save). A sensor sent without its `id` keeps its id only when it is
    sent exactly as stored; otherwise it is a new sensor and the old one is
    removed, its state with it. A console tab still running the earlier
    release has its sensor saves refused `sensors_version_required` until
    it is reloaded. A save that changes nothing keeps the version.
54. **A sensor change restarts only that sensor on agents of this
    release.** An older agent restarts every sensor at any change, as
    before, and works with the upgraded console otherwise; upgrade the
    agents (after the console, note 40) to keep open sessions on the
    sensors a change does not touch, to have a crashed sensor started
    again by itself, and for note 55. A deleted planted file is planted
    again by changing its sensor, or by disabling it and enabling it a
    heartbeat later: saving
    the sensors unchanged no longer does. Changing a host's name restarts
    every sensor of that agent once. An agent of this release against a
    console of an earlier release (which gives every sensor a new id at
    each save) cannot tell which sensors a save changed: a sensor whose
    token files are still on their way restarts without them, and once
    more when they arrive; nothing is lost.
55. **After an agent restart, an event not yet sent arrives without its
    captured value, and so cannot prove a breadcrumb.** An agent of this
    release keeps a captured password or NTLM response line in memory,
    never in its spool. When it restarts with an event still unsent (the
    console unreachable, or the agent waiting for approval), the event
    arrives with that value marked lost: the incident shows "not received
    (the agent restarted or could not hold it)", has nothing to reveal,
    and is not made `critical`; a breadcrumb's user name links it as
    `likely` at most. At its first start the upgraded agent rewrites each
    spool file an earlier release wrote with a value in it, holding the
    value in memory and sending it as before; the old file's blocks are
    not overwritten, and can hold those values until the file system
    reuses them (`docs/SECURITY-OVERVIEW.md`, Known limits). A file whose
    value the held values have no room for (10 000 events and 4 MiB), or
    that cannot be rewritten, is left as it was, its value on disk, and
    sent with it; the number left is logged once. An agent of an earlier
    release still writes values to its spool until upgraded.
56. **`GET /api/v1/agents?view=summary`, `GET /api/v1/stats`'s
    `topTokens`, and the console's token pickers read every token**,
    which closes note 52's limit. The dashboard reads the summary view
    (each agent's sensor counts, no configuration) and the six tokens with
    the most hits from the API, and the pickers on an agent's sensors, its
    breadcrumbs and a group's profile page through the token list with
    `?limit=500` until `nextCursor` is `null`. The bare token list is
    still capped at 5000 for scripts and MCP.
57. **MCP has no `revoke_token`.** A revoked token detects nothing, and a
    model can be steered by the incident text it reads, so no tool
    revokes, pauses or deletes a token any more. Revoke in the console
    (the token's drawer) or with `DELETE /api/v1/tokens/:id`
    (`tokens:write`; `?hard=true` deletes it with its history). An MCP
    client that calls `revoke_token` is told there is no such tool. The other
    tools now read each answer through its shared schema
    (`packages/shared`): a field the schema does not list is dropped, and
    an answer of another shape is an error. The new `tag_tokens` needs
    `tokens:write` and refuses to add a tag a scheduled or active
    suppression names, to remove one an alert channel's filter names, or
    to change anything when it cannot read both lists: such a retag is
    the console's (`docs/USER-GUIDE.md`, "MCP server").
58. **Alert payloads gain `attack`, and the text channels a field or a
    line.** An incident or digest alert carries `attack: { techniques:
    [{ id, name, tactics }] }` (`docs/ALERTING.md`, "Alert payload"); a
    system alert carries none, and nor does an alert queued before the
    upgrade and sent after it. Check what each receiver does with them:
    - `webhook`: a new top-level key in the signed JSON; a receiver that
      refuses unknown keys must accept it.
    - `elasticsearch`: every incident and digest document gains a
      top-level `attack` and, when the list is not empty, ECS
      `threat.framework`, `threat.technique.id` and `.name`,
      `threat.technique.subtechnique.id` and `.name`, and
      `threat.tactic.name`. An index with `dynamic: strict` refuses
      **every** such document after the upgrade, not only some, until
      its mapping adds `attack` and `threat.*`; so does an index whose
      mapping already types `attack` or `threat` differently. Each
      refused alert is retried until it expires
      (`F0_ALERT_MAX_AGE_HOURS`, then `dead` and `alerts_expired`), and
      the channel is reported failing meanwhile. Add the two mappings
      (ECS gives `threat.*` as keywords) before you upgrade, and point
      detection rules at the ECS fields if you want them. This advice
      was checked against a mock sink only, never a real cluster
      (`docs/ALERTING.md`, "Alert payload").
    - `syslog`: the structured data gains `attack_techniques="<ids>"`,
      comma-separated, after the other parameters.
    - `loki`: the incident line, and a digest's, end with
      ` techniques=<ids>`; a pattern anchored at the end of the line must
      allow it.
    - `email`: a `Techniques:` line after the breadcrumb line of an
      incident and after `Seen at` in a digest.

    Nothing in the database changes: incidents' techniques are worked
    out when they are read, so incidents stored before the upgrade show
    them too, and the alerts table keeps each alert's as it was queued.
59. **An agent enrols only over https, or over http to its own loopback
    address.** `--server` with `--enroll`, `--enroll-file`, a package's
    postinstall and the MSI refuse a server URL that is not `https://`
    unless its host is `127.0.0.0/8`, `::1` or `localhost`, and one that
    holds a user name or password, a space, a quote, a backslash, a
    control or a non-ASCII character, before any request is made and
    before the state directory is touched, so neither the token nor the
    agent key crosses a network in clear. A lab that enrols over http on
    a LAN must put the console behind https first, or reach it through a
    tunnel whose end is on the agent's host's own loopback address
    (`ssh -L`); so must a host that reaches a private-mode console over
    a VPN. The console's Add agent dialog says so when it is opened over
    http to an address that is not loopback. An agent enrolled already
    over http to another host keeps running after the upgrade and logs
    one warning at each start; enrol it again over https to stop it.
60. **A Windows enrolment and the packaged agent refuse a state directory
    another account owns; the one-line installer's agent, enrolled already,
    warns about one and keeps running.** The owner
    of `%PROGRAMDATA%\f0-deception` can always rewrite its access list, so
    a standard user who made that directory before the agent could read
    the agent key or change the console it trusts. An enrolment (`--enroll`
    with `--server`, `--enroll-file`, and so the MSI's) now refuses the
    directory, or its `keys` directory, unless `NT AUTHORITY\SYSTEM`,
    `BUILTIN\Administrators` or the account it runs as owns it, naming the
    directory, the owner's SID and the fix; so does the packaged agent
    (`--package-managed`, the MSI's service) at every start, since its
    "enrolled already" rests on the `agent.yaml` in that directory. The
    agent never changes or removes the directory, and the directories it
    creates are owned by Administrators. **Nothing stops on upgrade:**
    packages are new in this release, and the one-line installer's agent
    enrolled already whose directory another account owns (as on a host whose policy,
    "System objects: Default owner for objects created by members of the
    Administrators group", made the administrator who enrolled it the
    owner) keeps running and logs, once per start and directory,
    `warning: foreign owner: the state directory
    C:\ProgramData\f0-deception is owned by <SID>, ...` with the command
    that ends it (`warning: owner could not be read: ...` when it cannot
    read the owner). If that SID is an account
    you know (the administrator who enrolled the agent), run it from an
    elevated prompt:
    `icacls "C:\ProgramData\f0-deception" /setowner *S-1-5-32-544 /T`. If
    you do not know it, treat the directory as another's: retire the agent
    in the console, delete the directory, and enrol the host again. Moving
    such a host to the MSI needs that command before the service's first
    `sc start` (the MSI's message says so). Linux and macOS agents are
    unchanged.
61. **The agent refuses a command line that gives a flag twice, or holds
    an argument that is not a flag or a flag's value**, on every path,
    with one line naming the flag (or the argument's position), never a
    value, and a non-zero exit. Go's flag package kept a repeated flag's
    last value, so a quote in the MSI's `ENROLL_TOKEN_FILE` or `SERVER`
    could close its quoted argument in the enrolment command line and
    append a second `--server`, which won, run as SYSTEM; the server URL
    rule (note 59) could not see it, since the command line is split
    before the agent reads the URL. The MSI's custom action now also
    passes `--package-managed`, under which an appended `--install` or
    `--uninstall` is refused. No unit, package, script or document
    of this project repeats a flag; a script of yours that does, or that
    passes a bool flag a separate value (`--install true`), must give
    each flag once (`--install`, or `--install=true`).
62. **The first start after this upgrade is longer on a large database,
    once, and every start a little longer; back up first** (note 1).
    Before it answers, the API adds the column `incidents.country`, the
    table `incident_geo_points` with the triggers that keep it, and the
    indexes `incidents_severity_idx`, `incidents_ack_seen_idx`,
    `incidents_suppressed_idx`, `incidents_country_idx`,
    `agents_pending_idx` and `agents_last_seen_idx` (each about 0.35 s a
    million incidents). It then counts every stored incident's map point
    into `incident_geo_points`, 50,000 incidents a transaction with its
    progress kept, so a start stopped part way goes on from there. The log
    says "Counting the incidents' map points once (incident_geo_points):
    this reads every incident and can take a while on a large database;
    the API answers when it is done." and then "The incidents' map points
    are counted (<n> passes, <ms> ms)."; measured on a developer machine,
    about 15 s a million incidents. A new database logs neither. Agents
    spool and the gateway queues meanwhile, within their limits (the
    gateway's: 200 events a token, 10,000 in all, an hour each). After
    that, every start computes the dashboard's figures once before it
    listens and logs "Computed the dashboard's figures once before
    listening (<ms> ms).": on a million incidents the API answered 3.7 s
    after its start instead of 0.6 s. The country of the incidents stored
    before is filled in the background, 500 a pass, a pass 250 ms after
    the last one ended, busy or idle: 2,000 passes a million located
    incidents, about 8 minutes plus the passes' own time. Until it is
    done the dashboard's countries count only the incidents already
    filled. Without `F0_GEOIP_DB` no incident is located and both passes
    have nothing to do. Do not start an older build on a database this
    release has started on: an older API writes incidents without their
    country, which this release does not fill in again (the dashboard's
    countries leave them out for good), and a map count it interrupted,
    resumed after it, counts some incidents twice; restore the backup of
    note 1 instead.
63. **`GET /api/v1/incidents` pages when asked.** With `paged=true` or a
    `cursor` it answers `{ incidents, nextCursor }`, newest first (`limit`
    up to 500, default 200), `nextCursor` absent on the last page; pass it
    back as `cursor` with the same filters for the next page, which an
    incident arriving meanwhile neither repeats nor shifts. Without either
    it answers the bare array as before, so MCP's `list_incidents` and
    scripts are unchanged; a script that read "the latest 500" still
    does. `q` reads at most 50,000 incidents a request, newest first: a
    page (`paged=true` or `cursor`) may hold fewer matches than its
    `limit`, or none, and still carry a `nextCursor` where its read
    stopped, so a script that pages a search goes on while `nextCursor`
    is there, not until a page comes back short; the bare array reads on
    50,000 at a time until it has its `limit` or reaches the oldest
    incident, as before, or until its client has gone.
    `GET /api/v1/incident-groups?q=` is bounded the same way, by whole
    groups. The console's single view now reads 100 at a time with
    **load more**, as far back as there are incidents (it
    stopped at 500); its refresh reads again every row shown, up to 500,
    and a search that stopped says so and goes on with **search older
    incidents**.
64. **The gateway sends events in batches to a new route,
    `POST /api/v1/incidents/batch`, which takes the gateway's key
    (`F0_INTERNAL_SECRET`) alone**: an agent's key is `401`, a console
    key (an admin's included) `403`, and in open mode (`F0_OPEN_MODE=1`)
    every caller `403 gateway_only`; a gateway with no internal secret
    posts one by one from the start. Upgrade the API and the gateway in
    either order: a gateway of this release in front of an older API is
    answered 404, posts one by one for 10 minutes and then tries a batch
    again; an older gateway keeps posting one by one, which this API
    takes as before. A batch is at most 100 events and 1 MiB. If the
    gateway reaches the API through a proxy of yours, let it pass bodies
    of 1 MiB on that path: a `413` from it makes the gateway send that
    batch's events one by one, slower but nothing lost. Agents keep the
    single route.
65. **Back up with `f0-backup`; the tar recipe is gone.** `docker compose
    -f deploy/docker-compose.yml exec api f0-backup` copies the live
    database through SQLite's online backup into
    `/data/backups/f0_deception-<UTC time>.db` (or `--out <name>`), in the
    database's own volume, checks the copy (`integrity_check`) and only
    then reports it; the API keeps running. Replace a cron job that
    stopped the API and archived the volume with `exec -T api f0-backup
    --keep 7` (`docs/OPERATIONS.md`), and copy the backups off the host: they
    sit on the disk the API writes to, each as large as the database, and
    `--keep` is what removes old ones. It refuses to start without the
    database's size plus 10 % and 64 MiB free (when the file system
    reports its free space; otherwise it warns and proceeds), and refuses
    to run as root.
    While a backup runs the API's WAL grows by what is written, and the
    truncating checkpoints of the hourly retention sweep, of shutdown and
    of the compaction after sealing no longer wait for a reader: one that
    meets the backup's snapshot is skipped until its next run, so the WAL
    can stay large until then. For the compaction (the first start with a
    master key, the end of the vault backfill) the next run is a worker
    job, every minute, which logs when it finishes; avoid a backup during
    that start all the same, since until then the replaced plaintext stays
    in the file.
66. **The API container has a healthcheck.** `docker compose ps` shows the
    API `healthy` once `GET /api/v1/status` answers anything below 500
    (with no key the answer is `401`, which counts), checked every 30 s
    after a 120 s start period. Nothing waits for it: the gateway and the
    console start as before. A database fault that still answers `401`
    is not detected by it.
67. **The token list takes `type` more than once, and its `q` finds an
    Active Directory account by name.** `GET /api/v1/tokens?type=a&type=b`
    lists tokens of any of the types named (at most 16; a repeated `type`
    was refused before); one `type` is unchanged. `q` also matches an
    `ad_account` token's account name (`sam_account_name`), besides the
    id, memo, owner and placement. `GET /api/v1/breadcrumbs/counts?state=…`
    is new (`read`): each agent's number of breadcrumbs in the states
    named. Nothing to change in a script.
68. **Token pickers in the console search.** A picker shows the first 50
    tokens that match (type, status, and what is typed in its search box)
    and says "type to narrow" when more match; a token beyond the first 50
    is found by typing part of its id, name, owner or placement (an
    Active Directory account by its account name). Pages poll only while
    their tab is shown, and read once at once when it is shown again.

69. **Existing sessions survive the sessions table rebuild.** With default
    settings, sign-in is unchanged until you set `F0_OIDC_ISSUER`. Enabling
    it turns off console access-key sign-in by default. Bearer keys and the
    environment admin token continue working. Check emergency access before
    enabling OIDC and read [Single sign-on](docs/SSO.md).
70. **Update the console alongside the sign-in API.** With OIDC enabled
    and key sign-in off, choose **Use the admin token** for emergency
    access. Removing a person at the provider can leave sessions active
    for up to 12 hours. Use **Settings → People → Disable** for immediate
    removal.

71. **Plan downtime for the first upgrade from before Phase 5.** The API
    stops for the length of a cold backup. Keep the old container and its
    image available. Record the current Git revision and protect a copy
    of `deploy/.env` before [upgrading](docs/OPERATIONS.md#upgrading).
    The installer no longer prints recovery or enrollment tokens.

72. **Check provider confirmation before upgrading.** Configure the provider
    to return `auth_time` for fresh authentication. Without it, people can
    sign in but cannot confirm sensitive actions. See [Single sign-on](docs/SSO.md).

73. **Check literal settings and backup space before upgrading.** Replace
    interpolated non-secret settings in `deploy/.env` with plain values.
    Save local Caddyfile edits elsewhere before the next upgrade. Retain
    or remove pre-upgrade copies separately from scheduled backups.
    See [Operations](docs/OPERATIONS.md#upgrading).

#### Encrypting secrets at rest

A new install made with `deploy/install.mjs` already has a master key. An
existing one is encrypted as follows. Read this first: once the API has
sealed its secrets, **it will not start without that key**, and losing the
key loses the signing keys, channel secrets and captured credentials it
protects. Keep a copy of the key somewhere safe, and keep it **out of
database backups**: a backup that holds both the database and `.env`
protects nothing.

1. Generate a key: `openssl rand -base64 32`, and put a copy of it in
   that safe place.
2. Add it to `deploy/.env` as `F0_MASTER_KEY=<the key>`. Or set
   `F0_MASTER_KEY_FILE=<path>` instead: the path is read inside the API
   container, compose does not mount any file for it (add the volume to
   the `api` service yourself), and the file must be readable by uid 1000.
3. Restart the API (`docker compose -f deploy/docker-compose.yml up -d`).
   Before it answers requests, it seals every stored secret and then
   compacts the database file so no plaintext copy remains. It compacts
   on this first start with a key even when there is nothing to seal,
   because rows deleted under the earlier release were not overwritten
   (the first start after the upgrade may already have compacted it once,
   for the converted incidents: note 1). Compaction takes time in proportion to
   the file and needs free disk of about twice the compacted database;
   the Settings page shows administrators when it is still pending, and
   it is retried at each start.
4. Check that Settings → Security says "Encrypted".

Backups taken before this step still hold plaintext.

To rotate the key, put the new key in `F0_MASTER_KEY` and the old one in
`F0_MASTER_KEY_OLD`, start the API once, then remove `F0_MASTER_KEY_OLD`.

### Added

- **Access control.** Four fixed roles (`viewer`, `analyst`, `operator`,
  `admin`) over nine permissions; access keys carry a role, an optional
  expiry and their creator. Every API route declares its permission or
  scope, and an undeclared route is refused (`500 route_unclassified`).
  `GET /api/v1/auth/me` describes the caller.
- **Console sessions.** Sign-in exchanges a key for an HttpOnly,
  `SameSite=Strict` session cookie lasting 12 hours; `POST
  /api/v1/auth/logout` ends it; cookie-authenticated writes from another
  site are refused (`403 cross_site`). The console shows the signed-in
  label and role and hides what the role cannot do.
- **Audit log.** Privileged actions, permission refusals, sign-ins,
  credential reveals, enrollments and their refusals, refused agent
  reports, and start-up events, at `GET /api/v1/audit`
  (`audit:read`) and on the console's new Audit page.
- **Secrets at rest.** With `F0_MASTER_KEY` or `F0_MASTER_KEY_FILE`, release
  signing keys, code-signing certificates and passphrases, channel secrets
  and URLs, and captured credentials are sealed with AES-256-GCM;
  `F0_MASTER_KEY_OLD` rotates the key. The installer generates a key for a
  new install.
- **Captured credentials.** Passwords and NTLM `hashcat` lines go to a
  vault at ingest; the event keeps their names and lengths. `POST
  /api/v1/incidents/:id/reveal` (`credentials:reveal`, audited) returns
  them; the console's incident detail has a Reveal button.
- **Retention.** An hourly sweep deletes captured credentials after
  `F0_CREDENTIAL_RETENTION_DAYS` (30), incidents after
  `F0_INCIDENT_RETENTION_DAYS` (0 = keep) and audit rows after
  `F0_AUDIT_RETENTION_DAYS` (365), and expired sessions.
- **Agents.** Each heartbeat reports sensor state (`running`, `failed`,
  error text, panic count), shown on the Agents page. "Allow
  re-enrollment" opens a one-hour window for a reinstalled host
  (`POST /api/v1/agents/:id/reenroll`). The incident detail names the
  reporting host. `f0-deception-agent --version` prints the version and
  the embedded update key's fingerprint.
- **Alerts.** System alerts `agent_silent`, `agent_recovered`,
  `sensor_failed`, `agent_report_refused` and `agent_enroll_refused`;
  alerts for agent-reported incidents carry an `agent` block naming the
  reporting host.
- **Webhook signatures.** `x-f0-signature-256: t=<unix seconds>,v1=<hex
  HMAC-SHA256>` over the timestamp and the body, the default for new
  webhooks; the Channels page shows each webhook's mode and offers "Switch
  to HMAC".
- **Settings → Security** shows administrators encryption at rest, open
  mode, the last use of `F0_ADMIN_TOKEN` and the retention in effect.
- **Release signing.** The release workflow embeds the update public key
  in the agents it builds and publishes an SPDX SBOM and a
  build-provenance attestation.
- `docs/SECURITY-OVERVIEW.md`.
- Idempotent ingest: `POST /api/v1/incidents` accepts an `eventId`; a repeat
  answers `200` with `duplicate: true` and creates no second incident or
  alert. The gateway and the agent send one with every event.
- An alert outbox in SQLite, written in the same transaction as the
  incident, and a delivery worker: per channel one delivery at a time,
  retries at 5 s, 30 s, 2 min, 10 min, 30 min and then hourly (±20 %),
  given up after `F0_ALERT_MAX_AGE_HOURS` (default 24). Alert payloads
  carry `alertId` (stable across retries; receivers should dedupe on it),
  `kind` (`incident`, `digest`, `system`), `receivedAt`, and a `digest` or
  `system` block. Existing payload fields are unchanged.
- Persistent throttle state, so a restart no longer resets it, with
  digests for suppressed hits and severity escalation.
- Channel routing: a `filter` (minimum severity, token types, token ids, and
  a switch for system alerts) and every-incident mode (`throttle: false`),
  the default in the console for `elasticsearch`, `loki` and `syslog`.
- System alerts for a broken hop: `channel_failing`, `channel_recovered`,
  `alerts_expired`, `backlog_summary`, `gateway_silent`,
  `gateway_recovered`, `gateway_dropped`. A recovering channel with more
  than 20 queued alerts gets one summary instead of a storm. One held back
  by the once-an-hour limit, or by having no channel to tell, is sent
  later, not dropped.
- Channel health in `GET /api/v1/alert-channels`, recent deliveries at
  `GET /api/v1/alert-channels/:id/deliveries`, manual retry at
  `POST /api/v1/alert-deliveries/:id/retry`, and a `pipeline` block in
  `GET /api/v1/status` (outbox backlog and gateway liveness).
- Console: channel cards show health, the queue and the last error, with
  deliveries and "retry now"; incident detail shows each delivery and
  whether the hit was counted in a digest; the dashboard lists pipeline
  problems under "needs attention".
- Gateway: a bounded, retrying in-memory forward queue
  (`F0_GATEWAY_QUEUE_MAX`, default 10 000 events; also 16 MiB, 200 per
  token, one hour per event; half reserved for tokens the API has accepted
  before) and a status report to the API every 30 s.
- `F0_TRUSTED_PROXIES` (API and gateway): the real client address behind
  the deploy pack's Caddy, which now has a fixed address on the compose
  network (`F0_PROXY_IP`, `F0_COMPOSE_SUBNET`).
- Agent: triggers are spooled to disk and sent from there (at most 10 000
  files, 20 MiB, 7 days); a sensor never waits on the console, and an
  unreachable console loses nothing. Overflow is counted and reported as
  one `spool_overflow` incident per token. On Windows the agent restricts
  its state directory to SYSTEM, Administrators and the account it runs
  as, at every start, and refuses to start if it cannot.
- `scripts/e2e/pipeline.mjs`: console outage, channel outage, crash, burst
  and recovery-storm checks against a real API, gateway and agent.
- `scripts/e2e/security.mjs`: twelve checks of the security properties in
  `docs/SECURITY-OVERVIEW.md` against a running stack it starts itself
  (API with a master key, gateway, MCP over HTTP, a real agent, a local
  alert receiver). `pnpm e2e` runs it after the pipeline checks.
- `pnpm e2e:ui` (`scripts/e2e/run-ui.mjs`) runs every console suite and
  exits non-zero if any of them failed.
- **Placeholder credentials are refused.** The API, the gateway and the
  MCP server will not start with a token that begins `change-me`; the
  installer replaces such a value with a generated one (upgrade note 23).
- **The last admin key is protected** (`409 last_admin_key`, upgrade note
  26).
- Semgrep rules for the API and the agent's sensors, each with a fixture
  and a canary: `sensors-no-exec-in-handler`, `no-string-sql-concat`,
  `no-plaintext-http-urls-in-api`, `no-hardcoded-secrets`.
- A channel's `health` carries `lastErrorClass` (`HTTP <status>`,
  `timeout`, `connection refused`, `TLS error`, `refused redirect`,
  `other`).
- **An SMB share.** An `smb` sensor with `share` set admits any client
  that completes NTLM as a guest (SMB 2.1 or 2.0.2) to a read-only share
  holding its decoy files, and reports `tree_connect`, `share_listed`,
  `file_read` and every attempt to write (`write_refused`). Up to 3
  credential reports, 16 refusals and 16 tree connects per connection;
  the rest are counted in one report.
- **An emulated shell on the SSH sensor.** Bash's grammar and builtins, the
  common read-only tools over a file tree held in memory, network and
  write commands that fail as on an isolated read-only host, line editing,
  history and Tab completion on a terminal. Each command is reported as
  `command`, with `targets` and `target_hosts` for a network command (at
  most 8 targets acted on), and each decoy file it reads as `file_read`;
  passwords given to
  `sudo`, `su`, `passwd` and `chpasswd` go to the vault as
  `sudo_password`, and those masked in a command in its `password`.
  Bounded per session (64 reports, then the connection is dropped;
  256 KiB of output; a work budget; 30 s of pauses) and per sensor (a
  quarter of the host's processors for shell lines, 128 sessions).
- **SSH public keys, forwarding and sessions.** A public key is reported
  (`publickey_attempt`, with its SHA-256 fingerprint) and refused;
  port, socket, agent and X11 forwarding and subsystems are refused and
  reported (`forward_refused`); a connection holds at most 10 sessions,
  a sensor 128.
- **Decoy files (`files`)** on `smb` and `ssh` sensors: up to 16 per
  sensor, inline text (8 KiB) or a token's file (256 KiB, 4 MiB per
  agent), with a name rule and a `modified` time. A read is reported on
  the sensor's token with `artifact_of`. The Agents page shows a file
  that was not sent to the agent and why.
- **The sensor editor sets the honeypots' content.** On the Agents page an
  `smb` sensor takes its share, an `smb` or `ssh` sensor its decoy files
  (a name and inline text or a token's file), and an `ssh` sensor its
  banner and the host name its shell shows.
- **RDP NLA capture.** The `rdp` sensor answers by what the client
  offers (CredSSP, TLS, or a negotiation failure), presents a certificate
  of the shape a Windows host makes for itself, and captures a CredSSP
  client's NTLM response as `credssp_credentials`.
- **A key store** (`agent/internal/keystore`): `<state dir>/keys/` holds
  the SSH host keys, the RDP certificate and the honeypots' seeds, `0600`.
- Semgrep rules `sensors-no-outbound-connection`,
  `sensors-no-dot-import` and `shell-no-host-access`, each with a fixture
  and a canary, and `TestSensorsRunNoProcessAndDialNothing`, which parses
  the sensors' source on every test run: no sensor starts a process,
  dials or resolves a name.
- Fuzz targets for DER, SMB2 sessions, the RDP Connection Request,
  TSRequest and CredSSP, SSH forwarding requests, the shell's lines and
  line reader, and decoy files, run in CI with the others.
- `scripts/e2e/honeypots.mjs` runs `xfreerdp3`, `smbclient` and OpenSSH
  against an enrolled agent and checks what the console records.
- **Breadcrumbs.** `POST /api/v1/agents/:id/breadcrumbs` (`agents:write`)
  plants one of four kinds (`ssh_config`, `rdp_file`, `credentials_note`,
  `script`) on an agent's host, naming a honeypot sensor of any enrolled
  agent by its token id. The API draws the user name (unless given) and
  the password, renders the file once with wording that varies per
  breadcrumb, and stores both (sealed when a master key is set, in clear
  otherwise); the agent plants it as a
  `planted_credential` file, and reads of it are incidents on a `honeypot`
  token of its own. `GET /api/v1/breadcrumbs` (`?agent=`, `?state=` one or
  more states comma-separated; at most 500, newest first, with the number
  that match in `x-total-count`) and `GET /api/v1/agents/:id/breadcrumbs`
  list them (never a password);
  `POST /api/v1/breadcrumbs/:id/retire` asks the agent to remove the file,
  `/abandon` gives up a removal refused or never confirmed, and `/reveal`
  (`credentials:reveal`) returns the password, audited. States: `pending`,
  `planted`, `refused`, `retiring`, `retired`, `retire_refused`,
  `orphaned`, `abandoned`. The agent drawer on the Agents page plants,
  lists, retires, abandons and reveals them, and a Breadcrumbs page lists
  every agent's, filtered by state ("files left on hosts": orphaned and
  abandoned). An incident linked to a breadcrumb is marked in the list and
  says the link in its detail; retiring an agent counts the breadcrumbs it
  leaves on the host. The MCP server lists them (`list_breadcrumbs`,
  read-only, by agent and state; it answers
  `{ breadcrumbs, total, cut, note? }`). Audit actions `breadcrumb.plant`,
  `breadcrumb.retire`, `breadcrumb.abandon`, `breadcrumb.reveal`,
  `breadcrumb.state` and `system.breadcrumb_keys_rekeyed`.
- **Attribution at ingest.** A credential an agent's honeypot captured is
  linked to the breadcrumb it came from: by the HMAC of a clear-text
  password, by verifying an NTLMv2 or NTLMv1 response against at most 16
  candidates' passwords, or, as `likely`, by the user name on the
  incident's own token. A password proof makes the incident `critical`;
  a user-name link says what the password check found (`passwordCheck`:
  `no_match`, `nothing_captured` or `not_checkable`). The link is the incident's `breadcrumb` field (in the incident list and
  detail and `get_incident_detail`) and is in every alert: the webhook's
  `breadcrumb` object, syslog's `breadcrumb_id`, `breadcrumb_match`,
  `breadcrumb_agent_id` and `breadcrumb_hostname` parameters, the
  Elasticsearch document's `breadcrumb` and `message`, Loki's
  `breadcrumb=` and `breadcrumb_match=`, and a line in the email and
  syslog text.
- **A `critical` severity** above `high` (upgrade note 44), with its own
  colour in the console, counts on the dashboard and syslog severity 1.
- **A host writer on the agent** (`agent/internal/hostwrite`) through
  which every deployment, planted file and breadcrumb is written, with its
  manifest `<state dir>/keys/host-writes.json`; the heartbeat reports its
  state (`host_writes`, shown on the Agents page when not `ok`) and the
  outcome of removals (`removal_results`).
- **One host path rule** in TypeScript (`packages/shared/src/host-path.ts`)
  and Go (`agent/internal/hostwrite/paths.go`), held to the deny lists and
  459 vectors of `packages/shared/test-vectors/host-paths.json`.
- `TestConsoleReachableCodeWritesOnlyThroughTheHostWriter`, which reads the
  agent's console-reachable code on every test run; `FuzzParseManifest`,
  run in CI by a new step for agent parsers outside the sensors.
- `scripts/e2e/breadcrumbs.mjs` (two real agents, real `ssh`, `smbclient`
  and `xfreerdp3`, 11 checks; it runs only in its private namespace) and
  the UI suite `scripts/e2e/breadcrumbs-ui.mjs`. `breadcrumbs.mjs` and
  `honeypots.mjs` fail a run in which no check ran, and
  `F0_E2E_REQUIRE_CLIENTS=1` makes a missing client a failure; their
  namespace also covers `/run` and resolves names from files only.
- **Cloud decoys that detect use** (upgrade notes 36 and 50). For an
  `aws_keys` or `azure_config` token, `GET /api/v1/tokens/:id/cloud/module`
  (`credentials:reveal` and `tokens:write`, audited `token.cloud_module`)
  answers a Terraform module: for AWS an IAM user denied every action, its
  access key, and EventBridge rules that post the user's CloudTrail
  management events to `<gateway>/<id>/aws` (AWS provider 5.27 or later);
  for Azure an application and service principal with no role, the
  tenant's service principal sign-in logs in a Log Analytics workspace,
  and an alert that posts each of its sign-ins to
  `<gateway>/<id>/azure/<secret>` (`azurerm` 4.11 and `azuread` 3.0 or
  later; Entra ID P1 or P2). `POST /api/v1/tokens/:id/cloud/arm`
  (`tokens:write`, `token.cloud_arm`) takes the key the module made,
  checked by its shape; `GET /api/v1/tokens/:id/cloud/credentials`
  (`credentials:reveal` and `tokens:write`, `token.cloud_credentials`)
  answers its credentials file. The module and arming are refused unless
  `F0_GATEWAY_ORIGIN` is a bare `https` origin whose host is a token domain
  (`gateway_origin_not_https`, `gateway_origin_not_token_domain`). A
  token's answers carry `cloud` (state,
  key id, when armed, the breadcrumb that holds it). An event the gateway
  forwards with the token's ingest secret is a `critical` `key_used`, with
  the caller's address and time the cloud states; any other request to
  the token's address is a `low` `probe`; a verified event delivered twice
  is recorded once. A `key_used` alerts once per source an hour whatever
  the throttle holds, at most 10 a token an hour, and a digest ranks its
  top sources by severity first. A cloud incident's email, syslog and
  Loki alert carries a `Cloud event: …` line, and its Elasticsearch
  document a `cloud_summary` field; a missing source address reads "not
  stated". Breadcrumb kinds `aws_profile` and `azure_profile` plant an
  armed token's credentials file (an AWS one always with its `region`
  line), one breadcrumb per token, and a `key_used` names the breadcrumb
  and its host. A key is carried by a breadcrumb or served as a decoy
  file, never both (`409 cloud_token_in_use`). A cloud breadcrumb not yet
  planted is not delivered while its token is paused or revoked, and a
  hard delete clears the key from its ended breadcrumbs' stored files. The
  console's token page fetches the module, arms the decoy and downloads
  its file; the agent drawer plants the two kinds; an incident says
  whether a key was used or the address was probed. `list_tokens` in the
  MCP server shows a cloud token's status, never a secret, and its
  instructions say a probe's cloud fields are only claimed.
  `scripts/e2e/cloud.mjs` (a real gateway, API and agent; provider events
  written from the providers' documentation; no cloud account).

- **Active Directory decoys.** Token type `ad_account`
  (`packages/tokens-core/src/directory-tokens.ts`; config
  `sam_account_name`, `kind` of `kerberoast`, `asrep`, `admin_lookalike`
  or `computer`, an optional `description`, `spn` for `kerberoast`,
  `dns_host_name` for `computer`), whose files are `create-account.ps1`,
  which makes the account with a password it draws and shows to no one and
  prints only the object's GUID (`-Path` chooses the organizational
  unit), and `remove-account.ps1`, which deletes only the object whose
  GUID and account name both match. Sensor kind `winlog`, Windows only:
  it subscribes to the Security log by event id (4768, 4769, 4771, 4625,
  4624, 4776), matches the listed accounts' names in the agent (ASCII
  letter case, `DOMAIN\` and `@realm` ignored), and reports
  `asrep_roast`, `tgt_requested`, `service_ticket_requested`,
  `logon_succeeded` and `ntlm_validation_succeeded` (high),
  `tgt_request_failed`, `preauth_failed`, `logon_failed` and
  `ntlm_validation_failed` (medium), with `weak_etype` for RC4 and DES
  tickets; at most 20 reports a second of the log for each decoy and 200
  in all, and one `events_truncated` for the rest, at the highest severity
  it dropped, naming up to 5 of the decoys (`accounts`); an event log
  record over 64 KiB or not renderable skipped unparsed and its count
  reported as `events_skipped` (medium); its position kept in
  `<state dir>/keys/winlog-bookmark`, a lost one reported as
  `bookmark_lost` (medium) each time; a failed subscription retried after
  1 s up to a minute, the sensor shown failed meanwhile; an event id
  derived from the record, so an event read twice is recorded once. Its
  configuration lists its tokens (`tokens`, 1 to 64), and the API stores
  their names beside them (`accounts`). A save is refused `400
  winlog_windows_only` for an enabled `winlog` on an agent that is not
  Windows, `400 winlog_one_per_agent` for a second enabled one, and `400
  winlog_token_invalid` for a listed token that does not exist, is not an
  active `ad_account`, is listed twice, or names the same account as
  another; an `ad_account` token is never another sensor's own token or a
  decoy file (`winlog_token_invalid`), never deployed (`400
  directory_token_not_deployable`), and a breadcrumb never targets a
  `winlog` sensor. A token a sensor lists, enabled or not, is not
  hard-deleted (`409 directory_token_watched`, naming the agents), and an
  agent re-enrolled on a system that is not Windows has its `winlog`
  sensors disabled and its `ad_account` bindings removed. The scripts set
  only the name, the description and what the kind needs, so the decoy's
  shape is the same everywhere (documented, with what to set by hand); the
  remove script leaves out `-Recursive` on purpose. The Windows event log binding,
  `agent/internal/winevt`, with its guard test and the Semgrep rules
  `winevt-no-dynamic-dll` and `winevt-only-wevtapi`; `FuzzWinlogEvent` in
  CI.
- **Token organisation.** A token carries `tags` (at most 16, each
  `[a-z0-9][a-z0-9._-]{0,31}`, folded to lower case, stored sorted and
  unique), an `owner` (at most 120 characters), a `placement` (where and
  how it was planted, at most 500) and a `reviewAt` date, set on create and
  changed with `PATCH /api/v1/tokens/:id` (`tokens:write`, audited by field
  name, never the owner or placement text; `{ memo }` alone still works).
  `POST /api/v1/tokens/bulk-tags` adds or removes tags on up to 1000
  tokens in one transaction, and changes nothing when one would pass 16
  tags (`400 too_many_tags`, naming the first 20). Placement and owner are
  never written into a token's files, the gateway's internal routes or an
  alert.
- **A filtered, paged token list.** `GET /api/v1/tokens` takes `type`,
  `status`, `tag` (repeatable, every one must match), `owner` (letter case
  ignored), `q` (over id, memo, owner and placement), `review=due`,
  `limit` (at most 500, default 100) and `cursor`, and answers
  `{ tokens, total, nextCursor }` with every page's hit counts from one
  grouped query (a cursor it did not give is `400 bad_cursor`). Without a
  parameter it answers as before, capped (upgrade note 52).
- **Review dates.** Every 10 minutes the API raises one `token_review_due`
  system alert (low) for each active token whose review date has passed,
  once per date, at most 100 a run; the token keeps detecting and alerting.
  The console flags it "review due" and filters on it.
- **Routing by tag.** A channel's `filter.tags` (at most 32, any of)
  routes incidents and digests by the token's tags; system alerts carry
  none (`docs/ALERTING.md`, "Routing").
- **Incident groups.** Each incident joins the group of its token and
  source (the address when it parses as one, else the reporting agent,
  else `-`) while hits come less than 24 hours apart by the time the API
  received them. `GET /api/v1/incident-groups` filters like the incident
  list (its `q`, like the incident list's, matches `%` and `_` literally)
  and pages
  newest activity first; `POST /api/v1/incident-groups/:id/ack` and
  `POST /api/v1/incident-groups/bulk-ack` (at most 200 groups) acknowledge
  the incidents received up to an optional `through`, and
  `PATCH /api/v1/incident-groups/:id/notes` keeps a group's notes
  (`incidents:triage`, audited). `GET /api/v1/incidents` takes `group_id`.
  The incidents page shows groups by default.
- **Known networks and source labels.** `GET`, `POST`, `PATCH` and
  `DELETE /api/v1/known-networks` (writes need `channels:write`, audited):
  at most 1,000 networks, IPv4 or IPv6, each with a label of at most 80
  characters and a note; a network with host bits set is refused naming
  the one meant. Each agent's last heartbeat address is recorded
  (`lastSourceIp` in `GET /api/v1/agents`). Incidents and groups carry
  `sourceLabels`, computed when read: the most specific known network of
  the source, and up to five agents (and how many more) whose last
  heartbeat, within 7 days, came from it, each with that heartbeat's time.
- **Suppressions** (`AGENTS.md`, invariant 18). `GET` and `POST
  /api/v1/suppressions`, `PATCH /api/v1/suppressions/:id`, `POST
  /api/v1/suppressions/:id/end` (writes need `channels:write`, audited): a
  network no wider than a /16 or /48, optional token tags (any of) and
  types, a start at most 30 days ahead, an end at most 90 days after the
  start, and a reason; at most 100 scheduled or active. A matching
  incident is recorded with `suppressed_by`, grouped and listed with its
  reason, and counted unacknowledged, but never reaches the throttle, a
  digest or a channel; a `critical` one is never suppressed. Every create,
  edit and end raises `suppression_changed` (high) and answers whether a
  channel took it (`announced`); an edit that changes nothing answers
  `unchanged: true` and is neither announced nor audited.
  `GET /api/v1/incidents` takes `suppressed=exclude|only`, and incidents
  carry `suppression`.
- **Changes that move where alerts go are announced.** A channel change
  that can narrow what it receives (turned off, deleted, pointed
  elsewhere, throttled, `system` off, a higher `minSeverity`, a narrower
  filter) raises `channel_changed` (high), and a token tag change that
  adds or removes a tag named by a live suppression's scope or an enabled
  channel's tag filter raises one `token_tags_changed` (high) per request.
  Both go to the channels that took system alerts before the change, past
  the hourly limit (`docs/ALERTING.md`, "System alerts"). The
  `token.bulk_tags` audit row names up to 20 of the tokens changed.
- **Step-up for reveals** (`docs/SECURITY-OVERVIEW.md`, "Step-up for
  reveals"). A console session reveals a captured credential or a
  breadcrumb's password, downloads a cloud decoy's module or credentials,
  creates an access key, or allows an agent's re-enrollment (whose next
  enrollment receives the agent's breadcrumbs) only within 5 minutes of
  confirming its key (at sign-in, or `POST /api/v1/auth/step-up`, 10 a
  minute per address); otherwise `401 step_up_required`, and the console
  asks for the key, naming the action, and tries once more. Bearer keys
  are never asked; reading the bootstrap enrollment token is not.
- **The Sources page** in the console: known networks and suppressions.

- **Agent groups** (`docs/USER-GUIDE.md`, Agents). A group's profile of
  `ssh`, `http_login`, `smb`, `rdp` and `file_watch` sensors runs on every
  member beside its own sensors, materialised into the member's rows,
  read-only on the agent (`409 sensor_group_owned`). A group save or a
  member add is checked against every member and refused whole
  (`409 member_refused`, naming up to 20 members and their reasons). An
  agent is in one group at most (`409 agent_in_group`); a group with
  members is not deleted (`409 group_not_empty`); a token a profile names
  is not hard-deleted (`409 group_token_in_use`), and a member add checks
  the profile's tokens again (`409 profile_token_invalid`). At most 200
  groups (`409 too_many_groups`), each named once ignoring case (`409
  group_name_taken`; a name of at most 80 characters, a description of
  at most 500), and at most 200 agent ids in one member add. Routes under
  `/api/v1/agent-groups` (`read`; changes `agents:write`), audited as
  `agent_group.create`, `.update`, `.delete`, `.members_add` and
  `.member_remove`; a save's row counts the profile sensors it removed,
  disabled and left enabled. The console's Agents page gains a **Groups**
  tab.
- **`group_sensors_reduced`**, a high system alert: a group save removed
  or disabled a running profile sensor on at least one member, or a member
  removal took a running group sensor off its host. One per request, past
  the hourly limit, like `channel_changed` (`docs/ALERTING.md`, "System
  alerts").
- **Approval of enrollments** (`docs/AGENT-GUIDE.md`, "Enrollment"). An
  enrollment token holds the agents it enrolls (`approval: "required"`,
  the default for a new one) or approves them (`"auto"`); `PATCH
  /api/v1/enrollment-tokens/:id` switches it (`enrollment_token.update`).
  `F0_ENROLL_APPROVAL` sets the bootstrap token's. A waiting agent is
  `pending`: its heartbeat answer is empty, its reports `403
  agent_pending`, and a deployment or a breadcrumb for it `409
  agent_pending`. `POST /api/v1/agents/:id/approve` (`agents:write`,
  step-up, `credentials:reveal` when it is delivered breadcrumbs, audited
  `agent.approve`) and `POST /api/v1/agents/:id/reject` (`agent.reject`,
  which retires it; its row, and `agent.revoke`'s, names the host and the
  enrollment token it came in with). The console lists waiting agents under **Waiting for
  approval**, and the dashboard counts them.
- **`agent_pending_approval`**, a medium system alert: an agent waits for
  approval; each hour while it waits, at most 10 an hour across all hosts
  (`docs/ALERTING.md`, "System alerts").
- **Versioned sensor saves.** `PUT /api/v1/agents/:id/sensors` takes
  `sensorsVersion` (`400 sensors_version_required` without it, `409
  sensors_changed` from a stale one), and `GET /api/v1/agents` gives each
  agent's; a
  sensor keeps its id across saves, and the audit row says the version
  saved from and to and how many sensors were kept, changed, added and
  removed. The console keeps your edit on a refusal and offers **Load
  current sensors**.
- **Port checks and a persona warning** in the sensor editor and at the
  API: a port is a whole number from 1 to 65535 (`400 port_invalid`), two
  enabled sensors of one agent, its group's included, never share one
  (`400 port_clash`), and a host whose sensors answer as Linux and as
  Windows is warned about, never refused.
- `GET /api/v1/agents?view=summary` and `GET /api/v1/stats`'s
  `topTokens` (upgrade note 56).

- **An OpenAPI 3.1 document of the API** (`docs/USER-GUIDE.md`, "The API
  for scripts"). `GET /api/v1/openapi.json` (`read`) serves it, and
  `docs/openapi.json` is the same bytes, written by `pnpm --filter
  @f0/deception-api openapi:write`. It is built from one route registry
  (`apps/api/src/openapi/registry.ts`) and the server's own access
  declarations: every route with its parameters, body and answers from
  the shared schemas, an `operationId`, its credential, and
  `x-f0-permission`, `x-f0-scopes`, `x-f0-step-up` and `x-f0-audit`;
  agent and internal routes are tagged as such. Answers are documented
  open; a rule a schema cannot express is stated in the operation's
  description. Tests fail when a served route has no entry, when the
  document's access differs from the server's, or when the committed
  file is stale, and under vitest every 2xx JSON answer is checked against
  its documented schema (`500 answer_undocumented` otherwise).
- **ATT&CK techniques** (`docs/USER-GUIDE.md`, "ATT&CK techniques";
  `docs/TOKEN-TYPES.md`). A table of MITRE ATT&CK (Enterprise, v20.1)
  techniques for each token type, `ad_account` kind and sensor kind
  (`packages/shared/src/attack.ts`, 21 techniques, each checked on
  attack.mitre.org). Incidents (`GET /api/v1/incidents`, `/:id`,
  `/api/v1/tokens/:id/incidents`) and incident groups carry `attack`,
  worked out when read; incident and digest alerts carry it as queued
  (upgrade note 58). The console shows them on an incident's panel and a
  group's card, linked to MITRE's pages.
- **Coverage** (`docs/USER-GUIDE.md`, Coverage). `GET /api/v1/coverage`
  (`read`) and a Coverage page: each technique with the covering tokens,
  sensors and hosts behind it, uncovered ones marked; approved
  hosts without a decoy and agents with no enabled sensor, up to 200
  each with totals; each known network with the agents whose last
  heartbeat came from it and how many have a decoy; the tokens due for
  review, up to 50 with the total. It counts only what would raise an
  incident now: an active token (an `aws_keys` or `azure_config` one
  once its key is armed; an `ad_account` one only through a `winlog`
  sensor that lists it; a token any sensor names, enabled or not, only
  with that sensor); an enabled sensor its agent has not reported
  `failed`, reporting against an active token; a delivered deployment of
  such a token; a planted breadcrumb; and none of these on an agent not
  seen for more than 24 hours, which is listed `stale` among the hosts
  without a decoy and counted in `staleAgents`. Eight reads, whatever
  the estate's size.
- `GET /api/v1/agents/:id` (`read`): one agent as `GET /api/v1/agents`
  lists it; `400` for an id that is not an agent id, `404 not_found` for
  an unknown one.
- **MCP tools:** `get_agent`, `list_agent_groups`, `list_incident_groups`
  (`unacknowledged_only`, `limit`, `cursor`), `acknowledge_incident_group`
  (a required `through`, the group's `lastReceivedAt` as listed: a hit
  the model has not seen stays unacknowledged), `list_suppressions`,
  `get_coverage` and `tag_tokens` (upgrade note 57), 15 tools in all.
  `list_incidents` and `get_incident_detail` give each incident's event
  exactly as the API sent it; the rest of every answer is read through
  its shared schema.
- **Agent packages** (`docs/AGENT-GUIDE.md`, "Installing from a
  package"). `f0-deception-agent-<version>-linux-<amd64|arm64>.<deb|rpm>`
  install `/usr/bin/f0-deception-agent` and a systemd unit that runs it
  with `--package-managed` and its state in `/root/.f0-deception`, the
  one-line installer's, so a host moves between the two without
  enrolling again. The postinstall enrolls from
  `/etc/f0-deception-agent/enroll.env` when it exists and the host is
  not enrolled, removes the file after a success, and enables the
  service only then; after a failure the package stays installed, the
  file is kept and the command that retries is printed. On a host the
  one-line installer's unit manages, the package never touches that
  service or its state, and prints the commands that move the host over;
  a unit in `/etc/systemd/system` that runs the agent with
  `--package-managed` (a copy of the packaged unit, as
  `systemctl edit --full` writes) is the package's own.
  A deb purge removes the state and warns about the files the agent
  wrote, which it never deletes; an rpm erase keeps the state.
  `f0-deception-agent-<version>-windows-amd64.msi` registers the service
  (LocalSystem, automatic, `--package-managed`) and enrolls, as SYSTEM,
  only from the file its `ENROLL_TOKEN_FILE` names with its `SERVER`; a
  failed enrollment rolls the install back, and an upgrade starts the
  service again when the registry value
  `HKLM\Software\f0_hpot\agent\Enrolled` says the agent is enrolled.
  `make packages` and `make msi` build them in containers with no
  network.
- **`--enroll-file <path>`** enrolls with the server and token in a
  `KEY=VALUE` file (`F0_AGENT_SERVER`, `F0_AGENT_ENROLL_TOKEN`), read as
  data, and exits; **`--package-managed`** turns self-update off and
  refuses `--install` and `--uninstall`. A package-managed Windows
  service sets its own recovery actions (10 s, 30 s, 60 s).
- **The Add agent dialog's Package tab** shows the enrol file with the
  console's address and the token, and the apt, dnf and msiexec commands.

- **A benchmark harness** (`scripts/bench/`, `docs/PERFORMANCE.md`).
  `node scripts/bench/seed.mjs --size full` builds a deterministic estate
  (10,000 tokens, 1,000 agents with 5 sensors, 1,000,000 incidents, 44 %
  of them located) through the API's own schema; `pnpm bench --db
  .bench/full.db --suite all` runs the built API and gateway in a private
  network namespace and measures ingest, a flood, the hot reads, idle
  work, heartbeats and growth against `scripts/bench/budgets.json`. CI
  runs the harness's own tests and `apps/api/src/perf-guards.test.ts`,
  which counts the SQL statements of each hot route, an ingested event
  and an idle worker tick on two estate sizes and checks the hot reads'
  query plans: never a wall-clock time.
- **`POST /api/v1/incidents/batch`** (the gateway's key alone, upgrade
  note 64): up to 100 events and 1 MiB, each judged and recorded exactly
  as `POST /api/v1/incidents` would, in its own savepoint, in one
  transaction; one result per event in the order sent (`recorded`,
  `duplicate`, or `rejected` with the single route's reason or
  `internal`).
- **Cursor paging for `GET /api/v1/incidents`** (`paged=true` or
  `cursor`; upgrade note 63) and **load more** in the console's
  incident list.
- **`f0-backup`** (`apps/api/src/backup.ts`, on the API image's PATH;
  upgrade note 65): an online backup from one held read snapshot,
  written under `<data dir>/backups/` only (`0700`, `0600`), verified with
  `integrity_check` before it reports, `--out <name>` and `--keep <N>`
  (1 to 365, timestamp-named backups only, after a verified copy, never
  one written since the run started, so overlapping runs cannot remove
  each other's new copy), a free-space check, and nothing left behind on
  a failure, a signal during the copy or a killed run.
- **A healthcheck for the API's container** (upgrade note 66):
  `GET /api/v1/status` without a key, alive below 500.
- **`GET /api/v1/breadcrumbs/counts`** (`read`): each agent's breadcrumbs
  in the states asked, the whole fleet in one answer; the console's
  warning before agents are retired or rejected is one request.
- **The benchmark's `scanner` suite** (`scripts/bench/`): 5,000 token
  ids, 4,000 unknown, at 1,000 hits a second beside a trickle, a
  `critical` and console reads, under the flood's budgets and with every
  real event recorded once; the flood now lasts 60 s and samples 240
  console reads a run.
- **The agent's memory, measured on a real agent**
  (`node scripts/e2e/honeypots.mjs 5`, only when named): VmRSS and VmHWM
  with the rdp, smb and ssh sensors, idle across heartbeats, while 16
  decoy files of 256 KiB arrive, and while they are held.

### Changed

- The gateway sets AA and clears RA on DNS answers for its own zones.
- Provider sign-in applies the step-up freshness rule. The console can
  retry sign-in options, and status reports the effective alert limit.
- Install and upgrade wait up to 180 seconds for the API. Upgrades handle
  interrupted cold backups, preserve changed Caddyfiles and log redacted
  build output. Upgrade and doctor read quoted settings and probe each
  token domain. Doctor checks delegation at the parent zone.

- **The honeypots look like the host they claim to be.** The SSH sensor
  offers OpenSSH 9.6's host key types and algorithm order as far as its
  library allows; the SMB sensor takes its server GUID, volume, file ids
  and dates, and the SSH shell what differs between honeypots, from a
  per-sensor seed in the key store, not from anything a client can see;
  the RDP certificate has the shape of a Windows host's own. See the Known limits in
  `docs/SECURITY-OVERVIEW.md` for what still differs.
- An `smb` sensor with a share gives a connection 300 seconds in total and
  60 seconds between requests; one without a share keeps 60 and 5.
- The console aims for at most 6 MiB per heartbeat answer (upgrade note
  29); the agent keeps a
  sensor running as it is for up to 5 heartbeats while its new decoy files
  arrive, instead of restarting it once per file.
- The agent runs its Go code on at most half the host's processors, and on
  at least two unless the Go runtime's own default is lower (a
  one-processor host, a container's processor limit), unless `GOMAXPROCS`
  is set in its environment; set it lower to give the agent less. It does
  not bound memory.
- **Open mode is a decision.** An API with no admin token, no internal
  secret and no key refuses to start unless `F0_OPEN_MODE=1`; the first
  key created in open mode must be an admin key.
- **Agent events are agent-only.** The agent path (the sensor's own
  severity, no token rule) is taken only for a request made with an agent
  key; an agent may report only tokens it was given (`422
  token_not_assigned` otherwise, which the agent drops from its spool).
- **Enrolling an already enrolled hostname is refused** (`409
  hostname_enrolled`) until an operator allows re-enrollment. Hostnames
  with whitespace, control, format, private-use or unassigned characters
  are refused (`400`).
- **Agent updates only move forward**: a manifest whose version is not
  higher than the running one is not applied, and a development build
  never updates itself.
- **The SSH honeypot no longer writes passwords to the agent log.** A
  Windows agent deletes its old per-user `agent.yaml` once it has copied
  it into the protected state directory.
- **MCP over HTTP** requires a bearer access key on every request, acts
  with that key, reads at most 1 MiB and binds `127.0.0.1` unless
  `F0_MCP_HOST` is set.
- **Gateway and API hardening.** The gateway caps each event field by
  field (header values 1 024 characters, 32 headers, SMTP addresses 320,
  path 2 048, DNS name 255, subject 200), and its HTTP listener parses at
  most 16 KiB of a request's line plus header names and values (the head
  on the wire, separators included, can be several times that),
  answering `431` above it with no event and closing the connection. The
  API refuses (`400`) an event
  whose source address, HTTP path, host, user agent, referrer, language
  or headers, DNS name, or SMTP sender, recipient or subject exceeds those
  caps; every other field of an event, an agent's `detail` included, is
  bounded only by the body limit: `POST /api/v1/incidents` takes at most
  128 KiB, and a token id of at most 64 characters. The API sets `nosniff`, `x-frame-options: DENY`,
  `referrer-policy: no-referrer` and `cache-control: no-store` on every
  response, and on `SIGTERM` finishes in-flight requests for up to 10
  seconds, closes the database and exits.
- **Outbound requests.** Webhook, Elasticsearch and Loki senders do not
  follow redirects and read at most 64 KiB of a reply; `channel_failing`
  carries a reason class instead of the receiver's text. An Elasticsearch
  or Loki reply, or an SMTP server's reply in an email failure, quoted in
  a delivery's last error has the parts of the channel URL and every form
  of the credential the sender sent or holds (a Basic value, a password,
  an SMTP AUTH argument) removed, or is withheld; it is always withheld
  for a password shorter than four characters.
  Website clone
  refuses private addresses (`F0_CLONE_ALLOW_PRIVATE=1` for labs) and
  follows at most 5 redirects. Channel and clone URLs are at most 2 048
  characters on create and update.
- **Deployment.** Every service runs as uid 1000 with no capabilities and
  `no-new-privileges`; the generated Caddyfile sends a content security
  policy and the other security headers for the console, and HSTS on the
  public console. Images install exactly the locked dependencies.
- **Installer.** `--reconfigure` is gone: every run keeps the existing
  secrets and the lines of `.env` it does not own.
- `GET /api/v1/status` returns open mode, encryption at rest and the admin
  token's last use to administrators only.
- **A persistent source now produces one alert and then digests**, not one
  alert a minute. Further hits are counted and reported in digests whose
  windows grow 60 s → 5 min → 15 min → 60 min; every hit is still counted
  in a message. Channels that want every hit can be switched to
  every-incident mode.
- **One token is capped at ten immediate alerts a minute** across all its
  sources (`F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE`); hits beyond it are
  reported in one token-level digest naming the top sources.
- **A failing channel is no longer disabled.** Five failures used to turn a
  channel off silently. Now three consecutive failures mark it `failing`,
  its alerts keep queueing, the other channels are told, and it recovers on
  its own when the receiver comes back.
- `POST /api/v1/alert-channels` requires `label`. Existing channels were
  named `<kind> <n>`.
- An incident's `seenAt` is the time the event happened (taken from the
  event when it is plausible), and the new `receivedAt` is the time the
  API recorded it. Delayed delivery no longer misdates an intrusion.
- **Rate limits are now actually enforced.** Before this release the
  limiter was registered but applied to no route. A client over 300
  requests a minute from one address now gets `429` with `Retry-After`.
  Incident ingest is limited per authenticated principal instead: the
  gateway is exempt and each agent has its own bucket of 600 a minute.
- Building, signing or code-signing a release and creating a code-signing
  certificate, which start a compiler, `openssl` or `osslsigncode`, are
  limited to 10 requests a minute per address, each route on its own.
  The agent heartbeat and the routes that list, download or delete
  release files have 300 a minute per address each, apart from the
  address's general 300 (a `GET` route and its `HEAD` share one), so one
  address can send up to 1 570 requests a minute across all routes (with
  the step-up route's 10); the table is in `docs/SECURITY-OVERVIEW.md`. Agents behind one address share
  its 300 heartbeats a minute: about 300 agents at the default 60-second
  interval. Every limit per address, these and sign-in's
  and enrollment's included, counts a request before its credential is
  checked.
- The gateway's DNS server answers only a query with exactly one
  question; any other is dropped unanswered.
- The gateway records an IPv4-mapped IPv6 source (`::ffff:a.b.c.d`) as
  plain IPv4.
- The agent no longer follows HTTP redirects on enrollment, heartbeat or
  incident report: its enrollment token and key go to the configured
  console only. Enrolling against an address that redirects (for example
  `http://` to `https://`) now fails with an error naming the redirect;
  give the agent the address that answers directly.
- An agent's key is accepted only on `POST /api/v1/incidents` and on its
  own heartbeat, no longer on the gateway status route.
- `POST /api/v1/incidents` refuses (`400`) an event whose `sourceIp` is not
  a string of at most 64 characters, or whose `http`, `dns` or `smtp` part
  is not an object. Every event the gateway and the agent's sensors send
  passes. A source address in a syslog or Loki incident line can no longer
  add a line or a field, and an alert a sender cannot render fails alone
  instead of holding back its channel's queue.
- **A kept channel secret cannot be sent somewhere new** (upgrade note
  25). The audit row of a channel edit lists the config fields that
  changed, by name, and whether the destination changed.
- **A channel's URL is whole only for `channels:write`** (upgrade note
  27).
- **A reveal is recorded before it is answered.** The audit row of a
  credential reveal is written first; if it cannot be written the API
  answers `500 audit_unavailable` and sends no value.
- **Server errors are generic** (upgrade note 28).
- **The gateway forwards only what has the shape of a token id.** A host
  label, first path segment, DNS label or SMTP recipient that is not in
  the id alphabet or is longer than 64 characters is neither forwarded
  nor looked up, so a label without that shape costs no request and no
  path segment can name another API route. A label that has the shape
  is still looked up, one request each.
- An audit row's detail is at most 4 KiB; a larger one is stored as
  `{"truncated":true,"bytes":n}`. `keyId` (release signing) and `certId`
  (code signing) are at most 64 characters.
- An agent has at most 64 sensors (`PUT /api/v1/agents/:id/sensors`
  answers `400` for more), the number a heartbeat reports. The agent logs
  how many sensor states it left out of a heartbeat.
- A heartbeat with an invalid body from an authenticated agent answers
  `400`; it used to answer `401`, as if the agent's key were wrong.
- The memo and `host` of a honeypot token made for a sensor hold the
  agent's hostname as the alerts show it, without control or
  direction-changing characters.
- The console renders the values that come from an agent or an attacker
  (incident labels and source addresses, the GeoIP place and network of a
  source, an agent's hostname, platform, version and reported errors) as
  inert text on the Dashboard, Tokens, Agents, Incidents and Channels
  pages, and encodes such a value when it goes into a link. Labels typed
  by an operator or admin (an access key, including the one signed in, an
  enrollment token, a release key, a certificate and its subject, a
  signed manifest's version) are shown the same way, in the page and in
  the notices that name them.
- `deploy/.env.example` holds no token value. The installer reads a token
  line in any form Compose reads (indented, `export`, spaces around `=`,
  quoted) and keeps it; a line naming a token in a form it cannot read
  stops the install before anything is written, where it used to append
  a second token.
- The release workflow writes the signing key file with owner-only
  permissions.
- **Deployments and planted files are create-only, `0600`, and recorded**
  (upgrade notes 40 to 43). A planted file that is changed, replaced by a
  link or given a second link is reported once as `bait_file_touched`
  (`access: bait_file_modified`, with the refusal in `refusal`), never
  written over, and watched again when it is as planted; the sensor shows
  failed meanwhile. An agent whose heartbeat carries no host-write record
  (an earlier release) is sent no new deployment and no added, changed or
  enabled `planted_credential` sensor (`409 agent_too_old`), and
  deployments queued for it fail at its next heartbeat (upgrade note 40).
- A sensor save is refused when a `planted_credential` path is refused by
  the host path rule (`400 path_refused`) or an enabled sensor would use
  a live breadcrumb's file (`409 breadcrumb_path`); a deployment onto a
  breadcrumb's file is refused the same way. Breadcrumbs count toward the
  64 sensors of an agent.
- Opening the re-enrollment window of an agent that is delivered
  breadcrumbs needs `credentials:reveal` as well
  (`403 breadcrumbs_delivered`), and a plant waits until the window
  closes (`409 reenroll_open`). Re-enrollment takes the agent's platform
  and version.
- Deleting an agent leaves its breadcrumbs `orphaned`; the answer and the
  audit row count them (`breadcrumbsOrphaned`).
- The Semgrep rules `sensors-no-exec-in-handler`,
  `sensors-no-outbound-connection` and `sensors-no-dot-import` also cover
  `agent/internal/hostwrite` and `agent/internal/deploy`, and the first
  refuses more process starts by name (`syscall.StartProcess`,
  `syscall.CreateProcess`, `syscall.CreateProcessAsUser`, `unix.Exec`,
  `windows.CreateProcess`, `windows.CreateProcessAsUser`,
  `windows.ShellExecute`).
- A digest names the last suppressed hit and its time, also when a hit
  was let through after it.
- **A deleted bait leaves its sensor failed** (`<path> was deleted; the
  sensor stopped: save the sensors to plant it again`), so a breadcrumb's
  file deleted on the host shows `refused`, not `planted`. It is still
  reported once (`bait_file_deleted`), and the agent does not plant it
  again by itself: saving the sensors, or any sensor change, plants it
  again and logs `<path> had been deleted; planted again`.
- The planted sensor's signature includes the file's change time (set
  only by the system), so a rewrite of the same size with its times put
  back is a modification. A change of the metadata alone (mode, owner,
  access list, attributes; the change time moved, the modification time,
  size and bytes as planted) is a new event, `bait_file_metadata_changed`,
  at medium: management, backup and antivirus tools usually cause it.
- The manifest is written without HTML escaping and may take 1.5 MiB
  (was 512 KiB), enough for 256 of the longest entries; a write that
  would not fit is refused `manifest_full`.
- A recorded file whose place the deny rule now refuses is set aside
  (upgrade note 49) instead of making the manifest unreadable.
- A removal is checked against the path rule before anything is looked
  up: a path refused for its form is answered `refused` without a lookup,
  and one under a denied place is refused `denied` (it was `not_ours`).
- `agent_too_old` also covers an agent not heard from since it was
  enrolled or re-enrolled (a re-enrollment forgets the previous host-write
  record), for deployments, sensor saves and plants; each `409` names
  both causes. A breadcrumb is no longer delivered to an agent whose
  heartbeat carries no record (upgrade note 40).
- A breadcrumb removal requested and never confirmed (`retiring`) can be
  abandoned (`POST /api/v1/breadcrumbs/:id/abandon`, audit reason
  `unconfirmed`); a removal result that comes later is ignored.
- `GET /api/v1/agents/:id/breadcrumbs` lists the breadcrumbs not in a
  final state first, then the final ones, each newest first, at most 500,
  with the agent's total in `x-total-count`.
- An NTLM response is checked against the breadcrumbs planted for this
  honeypot first, then those not in a final state, then the newest, so
  retired breadcrumbs sharing a user name cannot push a live one out of
  the 16 candidates.
- Console: the drawer says when an agent has reported no host-write
  record and shows `agent_too_old` at the deploy and sensor forms; every
  host-writer refusal is worded as the agent means it (`in_use`: "Another
  program has the file open or locked, or access to it is denied"); the
  abandon confirmation differs for a refused and an unconfirmed removal;
  the Breadcrumbs page offers Reveal on every row, orphaned included;
  retiring an agent says how many breadcrumb files it left; the list says
  "last touched" (the newest incident on the breadcrumb's token).
- `GET /api/v1/tokens` without parameters returns the newest 5000 tokens
  at most, with `x-total-count` (upgrade note 52); its rows, and those of
  `GET /api/v1/tokens/:id`, also carry `tags`, `owner`, `placement`,
  `reviewAt` and `reviewDue`. MCP's `get_platform_stats` counts tokens
  from the paged list's `total`, so it is right past 5000.
- `POST /api/v1/incidents/bulk-ack` answers `updated` as the number of
  incidents it acknowledged, no longer counting those that were
  acknowledged already; acknowledging an
  incident, one by one or in bulk, from the console or MCP, also updates
  its group's counts. Incident rows carry `groupId`, `suppressedBy`,
  `suppression` and `sourceLabels`.
- A digest is routed by the union of the token's tags at the hit that
  opened its window and when it is written, so a re-tag never drops it
  from the channel that had the first alert.
- A console session that has not confirmed its key for 5 minutes is asked
  for it before a reveal, a cloud decoy download, creating an access key
  or allowing a re-enrollment; a console tab of an earlier release shows the sign-in screen at
  that point. Scripts and MCP, which send a bearer key, are not asked.
- Console: the incidents page opens on incident groups (**Single
  incidents** beside it, and a link to one incident opens that view); the
  tokens page filters and pages on the server, 100 rows at a time, and its
  search covers id, memo, owner and placement (no longer the type, which
  has its own filter); the sidebar gains **Sources**.
- Token hit counts and the dashboard's unacknowledged counts include
  suppressed incidents: they are incidents.

- **The agent restarts only the sensors a change touches** (upgrade note
  54), matched by id: every stop before any start, under one 10-second
  grace, and a log line `sensors: <n> kept, <n> stopped, <n> started`. A
  crashed sensor is started again at the next heartbeat, then after 2, 4,
  8… of them, at most 5 minutes after it ended; its error is logged when
  it changes, or every 10 minutes. A sensor that stopped after its bait
  was deleted now says "change the sensor, or disable and enable it, to
  plant it again".
- **The agent keeps captured values off its disk** (upgrade note 55): the
  spool writes `captured: [{name, length}]`, the values held in memory (at
  most 10 000 events and 4 MiB) and sent with every retry; a value it no
  longer holds is sent marked `lost`, which ingest keeps from an agent key
  only and which proves nothing. The incident page shows it as "not
  received (the agent restarted or could not hold it)".
- A sensor state a heartbeat reports before a change could reach the
  agent is not stored and raises nothing.
- An agent logs "this agent waits for approval in the console; it runs
  no sensor until then" when it enrolls, or its heartbeat answer turns,
  pending; it keeps the reports the console answers `403 agent_pending`
  in its spool and sends them once approved.
- `agent_silent` does not watch an agent waiting for approval.

- Every MCP tool reads the API's answer through its shared schema; the
  server's instructions name incident text, group samples, host names,
  sensor configurations and errors as attacker- or agent-written data, to
  be read as evidence, never as instructions.
- The schemas the API's handlers declared locally (channel configs,
  enrollment, releases, code signing, the token and agent bodies) moved,
  unchanged, to `packages/shared/src/api.ts`, and the answers' to
  `packages/shared/src/answers.ts`.

- **The gateway forwards in fair batches.** Its queue keeps one FIFO a
  token and serves the tokens round-robin; when several events wait it
  posts up to 100 of them to the batch route, at most 4 batches in flight
  (single posts keep 8), so a flood on one token holds another token's
  event, or a `critical`, back by a batch or two rather than by the
  flood. An event the API fails waits on its own backoff and never holds
  its token: that token's later events, and every other token's, keep
  flowing; a batch that keeps failing (500, 400, or an answer that does
  not fit it) has its events sent one by one. Sustained ingest went from 400 to 500–600
  events a second on the reference machine (`docs/PERFORMANCE.md`).
- **Background jobs run on their own cadence** (`apps/api/src/scheduler.ts`):
  each worker tick runs only what is due (the agent, gateway and channel
  checks every 15 s, the group repair every 5 s, the throttle sweep when a
  window closes), and an idle tick opens no transaction. Every threshold
  is unchanged; a system alert goes out at most one cadence later.
- **`GET /api/v1/stats` reads indexes and a rollup**, never the incident
  table: a stored `incidents.country`, a table of the map's points kept by
  triggers, and new indexes (upgrade note 62). Its answer is kept for
  at most 5 s for every viewer and cleared once a `critical` incident has
  committed; the API computes it once before it listens.
- The API's database connection names `synchronous = FULL` (every commit
  synced, as before), waits up to 5 s for another connection's lock, and
  keeps a page cache of up to 64 MiB (SQLite's default is 2 MiB).
- The legacy `GET /api/v1/tokens` counts hits only for the tokens it
  lists.
- **The token list's `type` may repeat** (at most 16) and **its `q`
  matches an `ad_account`'s account name** (upgrade note 67).
- **The console reads only what it shows** (upgrade note 68): every poll
  pauses while its tab is hidden; one `GET /status` serves the shell, the
  dashboard and Settings (every 30 s); token pickers read one page of at
  most 50 that the API filters by type, status and search, instead of
  every token.
- **The agent reads its heartbeat answer into one buffer** of its
  declared length (or 64 KiB pieces joined once), where it grew a buffer
  over the 8 MiB limit: for a 6 MiB answer, 12.6 MB allocated with the
  decode instead of 21.3 MB when the length is declared, and 18.9 MB
  without a declared length, as behind the bundled proxy, which
  compresses the answer. The bytes read, the limit and the errors are
  unchanged. The emulated shell's pipeline stages share two buffers and
  `base64` works a line at a time (an encode chain allocates 0.6 MB
  instead of 7.2 MB), its output byte for byte as before.
- **The API measures decoy files' hashes in the background** after a
  start (up to 50 tokens and about 4 MiB of file a worker tick), so the
  first listing and heartbeats read no file content.
- **The API's truncating checkpoints no longer wait for a reader**
  (upgrade note 65): busy means "at the next run", never a 5 s stall of
  the API's thread behind a backup's snapshot. The compaction after
  sealing, whose checkpoint a backup can block that way, has its
  checkpoint retried by the worker every minute instead of at the next
  start.

### Removed

- **The `on_demand` token TLS mode.** The bundled Caddy refuses a
  configuration that uses it, and the console service then does not
  start. The installer offers `http` and `import`
  and stops on an `.env` that still holds `on_demand` (upgrade note 20).
- **The MCP tool `revoke_token`** (upgrade note 57).

### Fixed

- **The `rdp` sensor did not report standard RDP clients.** It read the
  first byte of the X.224 Connection Request as the PDU type, where
  `mstsc`, FreeRDP and the common scanners send a length, so their
  connections were dropped unreported. It now parses the request as the
  standard gives it (upgrade note 31).
- NTLM hashcat lines from the `smb` and `rdp` sensors did not crack
  (upgrade note 30).
- The SMB2 negotiate response wrote its security buffer's offset and
  length eight bytes early; the SMB1 legacy negotiate response left out
  the domain and computer names; the NTLM challenge set neither target
  type flag. All three now follow the specification.
- The SPNEGO tokens of the `smb` and `rdp` sensors are valid DER.
- An SMTP server offering only a sign-in method the API does not support
  (XOAUTH2) stopped the API, and the pending delivery stopped it again
  after each restart. It is now a failed delivery. An email session also
  reads at most 32 KiB from the server and lasts at most 12 seconds, so a
  server sending endless reply lines cannot hold the channel test open,
  and before STARTTLS cannot stall the API. After STARTTLS a server with
  a certificate valid for the configured host can still stall it for
  some seconds (`docs/SECURITY-OVERVIEW.md`).
- One RDP connection that sent a TPKT header and nothing else crashed the
  agent and every honeypot on it. Every connection handler now recovers
  from a panic and closes only its own connection.
- The SMB honeypot took every SMB2 client for SMB1 and dropped it, and
  read the SMB2 session-setup security buffer from the wrong offset.
- A token trigger rule that throws on a malformed event now answers "does
  not match" (`404`) instead of `500`, which made the gateway retry it.
- The gateway's DNS responder can no longer throw out of its socket
  handler on an answer it cannot encode.
- An id passed to an MCP tool went into the API path unchecked, so
  `revoke_token` with `x?hard=true` deleted the token and its history, and
  `../agents/<id>` reached another route. Ids are now checked against the
  shape the API gives them, and percent-encoded, before any request.
- The SSH honeypot sent its protocol prefix twice (`SSH-2.0-SSH-2.0-…`)
  when the configured banner already began with it, which marks a server
  as not a real one. The banner now has one prefix. Agents send the
  doubled banner until they are upgraded.
- An SSH banner holding a control character, longer than 200 bytes or
  empty made the sensor refuse every client while it reported `running`.
  The sensor now sends the default banner and logs why; so it does for a
  banner holding a byte outside US-ASCII, which the console refuses.
- The SSH sensor's default banner, `SSH-2.0-OpenSSH_9.6`, had no
  distribution suffix, which no packaged server sends. It is now Ubuntu
  24.04's, `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`, and the shell's
  `ssh -V` names the same release.
- An SSH `credential_attempt` carried the password at any length up to
  the packet's; it is now cut to 512 bytes, with `password_len` giving
  the length when it was longer.
- The SSH shell connected (in emulation) to a ninth target of a network
  command without reporting it; a command now acts on at most 8. A host
  past the 256-byte cut of its target is reported in `target_hosts`.
  A value was masked in a command even when the command's `password`
  field could not carry it, so it was reported nowhere; it is now left
  as typed and counted in `passwords_left_out`.
- The SSH shell reported only the first decoy file a command read, and
  none read through a redirection (`cmd < file`); each file read is now
  reported as `file_read`, once a session, before it is shown, and a
  read past the session's 64 reports is not shown.
- The SSH shell's Tab completion left a space in a file name unquoted,
  so the completed command named two files; it now quotes as bash does.
  `ls` on a terminal quotes such names as GNU `ls` does, and written to a
  pipe lists one name a line. `/etc/resolv.conf` exists.
- An SMB2 client could make the share hold many file reads' worth of
  bytes for one compound request, copied several times (128 sessions
  held 129 MiB); a compound reply now holds at most one read's worth
  (64 KiB), copied once (under 10 MiB for the same load), and a read
  past it is answered `STATUS_INSUFFICIENT_RESOURCES`.
- While a sensor's decoy files were still arriving, the agent held its
  running configuration only until the next save: the hold matched the
  sensor by its console id, which every save changes, so the sensor
  restarted twice. It now matches by kind and port, and holds no sensor
  that failed or moved to another port.
- Listing agents read every decoy token's file length once per agent and
  file, and a heartbeat twice per file: with 200 agents sharing 16
  token files a listing took 6,602 queries. Each token is now looked up
  once per listing or heartbeat without reading its content (218
  queries).
- A decoy file's default time of day was taken from 16 bits, so it fell
  in the first 18 hours of the day; it now covers the whole day.
- The console's sensor editor had no host name field for an SSH sensor;
  an SMB1 `legacy_credentials` incident was shown without its captured
  hash, and a `file_read` incident did not name its token (or, from the
  SSH shell, said "on ?").
- A deployment error longer than 500 bytes was refused by the API and
  resent by the agent until it restarted. The agent now cuts it to 500
  bytes.
- A newline in a DNS query name or in a source address reported by an
  agent could add lines to an alert email, including a forged "Reported
  by agent" line. Every such field is now written on one line.
- On the first start with a master key, secrets in rows deleted under
  the earlier release stayed in the database file when nothing was left
  to seal, and the status said no compaction was pending (upgrade note
  24).
- Three of the Semgrep rules could never match: their paths needed a
  directory above the repository, and one held its condition outside the
  pattern. They are repaired and tested.
- The Add agent dialog said that enrolling again with the same hostname
  re-keys the agent. It is refused until **Allow re-enrollment** is
  chosen in the agent's drawer; the dialog now says so.
- The API logged "listening on undefined" at start; it logs the address
  it is bound to.
- `deploy/.env.example` pointed `F0_GEOIP_DB` at `/data/…`; Compose
  mounts the database under `/geoip`.
- A deployment could overwrite any file the agent's account could write,
  `0644`, and make directories anywhere; the console's form defaulted to a
  directory under `/tmp`. See upgrade notes 40 to 43. An agent of an
  earlier release, which still does that, is now sent no deployment.
- Re-enrolling a reinstalled host kept the platform and version of its
  first enrollment; with host paths checked by platform, that would apply
  the old system's rule.
- An NTLM user or domain name outside the Basic Multilingual Plane was
  reported as two replacement characters, so a breadcrumb's right
  password was not verified (critical became likely).
- The `rdp` sensor reported a hashcat line for a CredSSP AUTHENTICATE that
  answered no challenge of its own (an all-zero challenge nothing can
  crack); the attempt is now reported with its names only.
- On Windows a removal of a network-share path made the agent connect to
  that host before any rule ran.
- A re-enrollment kept the previous agent's host-write record, so a
  breadcrumb could be planted before the new agent had reported one.
- An `aws_profile` or `azure_profile` breadcrumb's file was rendered
  before the transaction that reserves its cloud token; it is now rendered
  inside it, after its checks, so it carries the key as it was when they
  ran, and a key that cannot be opened leaves nothing written.

### Security

- **Access control:** every route is classified and enforced by role; the
  admin token, the internal secret, agent keys and session ids are compared
  in constant time; the gateway's secret is refused on console routes.
- **Audit:** privileged actions and every `403` are recorded, refused agent
  reports and enrollments at a bounded rate; a request refused for want
  of a valid credential (`401`) is not, apart from a failed sign-in and
  the use of an expired key (once an hour per key). No route changes or
  deletes a row.
- **Secrets at rest:** envelope encryption under an operator-held master
  key; the API will not start with sealed data and no key; the database is
  compacted after sealing so no plaintext copy stays in the file.
- **Captured credentials:** never in an alert payload, an MCP result or a
  read route; revealed only to `credentials:reveal`, with an audit row;
  deleted after 30 days by default. A reported event whose `detail` is not
  an object, which would keep its credential fields, is refused with `400`.
- **Agents:** reports bound to their own tokens, enrollment cannot replace
  an enrolled host, parsers fuzzed in CI, connections capped, updates
  forward-only. No sensor runs a process, opens an outbound connection or executes
  what a client sends (Semgrep rules and a test that parses the source);
  the SSH shell answers from memory and the SMB share is read-only.
- **Gateway:** Semgrep rules that can actually fail now guard the gateway
  (`gateway-no-dangerous-import`, `gateway-no-eval`,
  `gateway-no-process-escape`); all ten of the project's rules are
  proven by a fixture and a canary each in CI. Only id-shaped candidates
  reach the API.
- **Channels:** a stored secret is write-only and stays with its
  destination; a webhook URL is whole only for `channels:write`.
- **Credentials of the deployment:** a placeholder token stops the start;
  the last admin key cannot be removed.
- **Release signing:** CI-built agents carry the update key; releases
  carry an SBOM and provenance. The release workflow has not yet been run
  with the real signing secret.
- **Host writes:** the console can make an agent write a deployment's
  file, a planted file's content and a breadcrumb's file, nothing else,
  and can make it run nothing. Each is created only where nothing is,
  `0600`, recorded, never over a file the agent did not create, never
  under the deny lists, with parent directories only inside a home; a
  removal deletes only a file that still matches its record, on agents of
  this release; an agent of an earlier release is sent no new deployment
  and no new, changed or enabled planted file, though one planted before
  keeps running there as that release runs it until it is upgraded
  (upgrade note 40). The deny lists are a floor, not a proof (Known
  limits).
- **The agent's spool** (unchanged, now stated): every trigger is written
  to disk before it is sent, a captured password or NTLM response in
  clear, and a deleted spool file's bytes can stay in free blocks; treat
  honeypot hosts' disks as holding captured credentials (Known limits).
- **Breadcrumbs:** passwords generated by the API and stored with the
  rendered file, sealed when a master key is set (in clear in plaintext
  mode); the table reachable only through its store; attribution
  only for agent reports and only by proof; a reveal needs
  `credentials:reveal` and is audited without the value.
- **Agent guards:** the Semgrep rule `sensors-no-dynamic-dll` refuses, in
  the sensors, the host writer and the deployments, loading a DLL or
  looking up a module by name, taking a procedure from one (called or as
  a function value; kernel32's `ReOpenFile` alone allowed) and a raw
  system call; the
  deny floor refuses a file directly in a directory on the agent's own
  `PATH` at run time, and `bin` on Windows, `/var/lib/polkit-1`,
  `.aws/config`, `.aws/cli` and `.azure/cliextensions` everywhere.
- **Cloud decoys:** the product creates nothing in a cloud, holds no
  credential of it and calls no provider. A cloud token's ingest secret is
  drawn by the API and its key's secret is pasted back, both sealed when a
  master key is set, in a table reachable only through its store; the
  presented secret is compared there in constant time, for the gateway's
  events only, and dropped from every event before it is stored. The
  gateway reads a request body on the two cloud paths alone: 256 KiB
  (EventBridge's largest event, so a padded event keeps its facts), 10
  seconds, 64 at once (16 MiB at most) and 4 per source (an IPv6 sender
  by its /48), a fixed list of fields. A cloud
  token is never deployed (its key would be stored in clear), a decoy
  profile is never `default`, and a token is not hard-deleted while a live
  breadcrumb carries its key. What was not exercised against a live
  account is listed in `docs/SECURITY-OVERVIEW.md`, Known limits.

- **Active Directory decoys:** the product creates nothing in the
  directory, holds no credential of it and never connects to it; the
  create script's password is never printed, stored or returned, and is
  handed to no cmdlet (it is appended to a secure string one character at
  a time, so PowerShell module logging does not record it), and every
  configured value reaches a script through a strict schema and a
  single-quoted literal. A `winlog` report is at most `high`. An
  `ad_account` token is bound to an agent only while an enabled `winlog`
  sensor of it lists it: a save that stops listing it unbinds it, and a
  report of it still in the agent's spool is then refused (`422`,
  `agent_report_refused`); a listed token is not hard-deleted, so deleting
  a watched decoy raises no false `agent_report_refused`. Nothing read from an event is put in a query or
  run, and every text taken from one is cut and cleaned before it is
  reported. The event log binding, `agent/internal/winevt`, alone loads
  `wevtapi.dll` and takes six procedures from it, with no callback, held by
  `winevt-no-dynamic-dll`, `winevt-only-wevtapi` and a deny-by-default
  guard test; `sensors-no-dynamic-dll` is unchanged elsewhere. They are
  syntactic guards: `unsafe` in `winevt_windows.go` remains a reviewer's
  obligation. What was not exercised (no domain controller, no domain, no
  script run) is listed in `docs/SECURITY-OVERVIEW.md`, Known limits.
- **Organisation and triage:** a suppression stops alerts, never
  detection (`AGENTS.md`, invariant 18): a suppressed incident is
  recorded, grouped and listed; `critical` is never suppressed; a
  suppression is never open-ended (90 days at most), never wider than a
  /16 or /48, needs a reason and `channels:write`, and each create, edit
  and end is audited and announced to every channel that takes system
  alerts; a lookup that fails, or a stored row that does not read back,
  suppresses nothing; MCP has no tool for it. A failed group join leaves
  the incident ungrouped, never lost. Source labels are read-time hints
  that change no severity or route. A token's owner and placement reach no
  generated file, gateway route or alert. A console session reveals a
  secret or mints a key only within 5 minutes of confirming its own key
  (`auth.step_up`, audited without the key), and allows an agent's
  re-enrollment only so; bearer keys are never asked. A channel change
  that can narrow what it receives raises `channel_changed`, and a token
  tag change that moves a tag a live suppression or a channel's filter
  names raises `token_tags_changed`, to the channels that took system
  alerts before it. Turning off the last such channel is told to nobody,
  revoking or deleting tokens is audited but not announced, and every role
  reads owners, placements and agents' last addresses:
  `docs/SECURITY-OVERVIEW.md`, Known limits.

- Fleet policy (`AGENTS.md`, invariant 19). An enrollment token that holds
  its agents puts a person between whoever copies the token and what an
  agent receives: a pending agent is given no sensor, deployment or
  breadcrumb file, and approving it asks for a step-up and, when the
  agent is delivered breadcrumbs, `credentials:reveal`. A group carries
  sensors only, so what the console makes an agent write stays per host,
  and a group change that one member would refuse changes no member. A
  save names its version, so a change its editor never saw is not
  overwritten. The agent writes no captured password or NTLM response to
  its disk; an earlier release's values can remain in free blocks, and a
  value lost at a restart proves nothing: `docs/SECURITY-OVERVIEW.md`,
  Known limits. Not exercised: a group of hundreds of members, and
  approval on a Windows host (Linux and fake agents only).

- Automation and coverage. No MCP tool reduces detection: `revoke_token`
  is gone, the tool list is pinned by a test that holds every tool to a
  list of routes with no `DELETE` and no write to a suppression, known
  network, sensor or group, and `tag_tokens` refuses a retag that would
  bring a token under a live suppression or out of a channel, failing
  closed; its check is the MCP server's read before its write, not the
  API's (`docs/SECURITY-OVERVIEW.md`, Known limits). Every MCP answer is
  parsed with a shared schema; an incident's event and a sensor's
  configuration stay free-form and pass whole. The answer check runs only
  under vitest and logs where an answer differs, never its value.
  `GET /api/v1/openapi.json` needs `read`, and the document holds no
  secret. Techniques are labels from the token's type and kind and the
  sensor the agent names, never a severity or a route; coverage matches
  networks by an agent's last heartbeat address, which a NAT hides.

- Agent packages. No package carries a token, key or server address,
  and the release refuses one that does, or whose agent is not the
  release binary, before it signs anything. nfpm and wixl run in
  containers with no network that see only the binary and the packaging
  files, never the signing key or the job's tokens. The enrol file is
  data: no script sources it, and the agent refuses one with shell
  syntax, an unknown or repeated key, more than 4 KiB, or, on Unix, a
  link, another owner or any permission for group or others. An
  enrollment goes over https or to loopback only (upgrade note 59). A
  Windows enrolment or packaged agent refuses a state directory another
  account owns; the one-liner's enrolled agent warns about one (upgrade
  note 60). The agent refuses a repeated flag and an argument that is
  not a flag, and the MSI's enrolment runs as `--package-managed`, so a
  quote in an MSI property cannot append a `--server`, `--install` or
  `--uninstall` to the enrolment it runs as SYSTEM (upgrade note 61). The
  MSI is not Authenticode-signed or reproducible, the enrol file's
  access list is not checked on Windows, and the MSI's properties are not
  secure properties: `docs/SECURITY-OVERVIEW.md`, Known limits.

## [0.1.0]

First public release.

### Added

- **16 token types** (`packages/tokens-core`, enumerated in
  `packages/shared/src/token.ts`'s `tokenTypeSchema`): `web_bug`,
  `custom_image`, `dns`, `email`, `qr_code`, `word_doc`, `excel_doc`,
  `pdf_doc`, `windows_folder`, `sensitive_cmd`, `cloned_website`,
  `sql_injection`, `fast_redirect`, `aws_keys`, `azure_config`, `honeypot`.
  Each implements `generate()` and `matchTrigger()`; related types are
  grouped a few to a file — `network-tokens.ts`, `document-tokens.ts`,
  `pdf-clone-tokens.ts`, `cloud-tokens.ts` — and all are registered in
  `packages/tokens-core/src/registry.ts`.
- **Public gateway** (`apps/gateway`) that catches token reach-back over
  HTTP, authoritative DNS, and SMTP, and forwards candidate trigger events
  to the API. The gateway never decides whether an event is a real
  trigger — that authority lives in the API's per-token-type
  `matchTrigger`, run against `POST /api/v1/incidents`.
- **Management console** (`apps/web`, React 19 + Vite + Tailwind):
  dashboard, tokens, incidents, agents, alert channels, and settings.
- **Go endpoint agent** (`agent/`) with fleet-managed enrollment,
  heartbeat, and configuration (`agent_sensors` table, delivered over
  heartbeat rather than local config) covering six sensor kinds (the
  `kind` enum in `apps/api/src/routes/agents.ts`, matching each sensor's
  `Name()` in `agent/internal/sensors/`): `ssh`,
  `http_login`, `smb`, `rdp`, `planted_credential`,
  `file_watch`. Self-update manifests are Ed25519-signed and verified
  against an embedded public key before a release is applied
  (`agent/internal/update/update.go`).
- **Five alert channel kinds** (`alertChannelKindSchema` in
  `packages/shared/src/agent.ts`): `email`, `webhook`, `syslog`,
  `elasticsearch`, `loki`, throttled per `(tokenId, sourceIp)`. `webhook`
  and `syslog` are verified against live sinks; `email` delivery is
  exercised against a local test SMTP sink in the e2e suite and needs an
  SMTP relay you supply for real delivery; `elasticsearch` and `loki` are
  verified at the wire-format level against local mock sinks, not real
  clusters. Slack and Microsoft Teams incoming webhooks reject the
  `webhook` channel's payload as shipped — see `docs/ALERTING.md` before
  pointing one at a chat platform.
- **MCP server** (`apps/mcp`) exposing management and triage tools over
  stdio and streamable HTTP for LLM-driven incident triage. It does not
  yet depend on `packages/shared` and hand-writes its own request/response
  shapes (see `AGENTS.md`, "Conventions & invariants" #3).

### Security

- This release was preceded by a self-audit against a live deployment;
  see `docs/HARDENING-LOG.md` for the full finding-by-finding record and
  the commits that fixed each one.
- The gateway's attacker-facing invariants (no `exec`, no request-path to
  filesystem mapping, size caps on all input) are enforced by design and
  by code review, not by an automated gate: the `.semgrep.yml` rules
  written for them are scoped to Go and the gateway is TypeScript, so
  they never match. See `ARCHITECTURE.md` for why.
