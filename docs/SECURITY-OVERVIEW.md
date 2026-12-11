# Security overview

This document is for a security reviewer deciding whether to deploy
f0_hpot. It states what the product trusts, what it stores and how that is
protected, what is recorded, and what is not protected. Each claim names
the test or file that shows it; [How to verify](#how-to-verify) collects
them. `ARCHITECTURE.md` explains the design behind these rules.

## What the product is and where its trust boundaries lie

f0_hpot is a self-hosted, single-tenant deception platform. It plants decoy
artifacts (a pixel URL in a document, a DNS name in a config file) whose
use reaches back over the internet, and it runs honeypot services (SSH,
SMB, RDP, an HTTP login page) and file sensors on hosts you control
through an endpoint agent. Every contact becomes an incident and an alert.
The honeypots capture credentials that attackers type: that is their
purpose, and it is why the product holds sensitive data.

Five parties meet at four boundaries:

| Party | Reaches | Trusted with |
|---|---|---|
| Console users and integrations | The API through the console (Caddy), or the MCP server | What their access key's role allows; nothing else |
| The gateway (`apps/gateway`) | The internet on ports 80, 53/udp and an SMTP port; the API on its internal routes | Forwarding candidate events and reading token artifacts, with `F0_INTERNAL_SECRET`. It decides nothing: the API judges every event |
| Agents (`agent/`) | The API: enroll, heartbeat, report | Reporting incidents for the tokens it was given, with its own key |
| Attackers | The gateway, and the honeypot ports an agent opens | Nothing. Their input is parsed by design and is capped in size |
| The host operator | The host, Docker, `deploy/.env`, the database volume | Everything. A host administrator can read every secret (see [Secrets at rest](#secrets-at-rest)) |

The deployment that `deploy/install.mjs` builds publishes only the gateway
to the internet. The API has no published port: it is reached through
Caddy, which serves the console on loopback (`127.0.0.1:8080`, used over
an SSH tunnel) unless the operator chooses a public console on `:443`
with an ACME certificate. The MCP server is not part of that deployment;
its HTTP transport listens on loopback unless `F0_MCP_HOST` says
otherwise.

The API never connects to an agent. Agents dial out to the API, and their
sensor configuration travels back on the heartbeat answer.

## Principals and roles

Every request to the API resolves to at most one principal:

| Principal | Credential | Allowed |
|---|---|---|
| Access key | `Authorization: Bearer f0k_<…>`; stored as a SHA-256 hash with a label, a role, an optional expiry and its creator | The routes its role allows |
| Console session | Cookie `f0_session`, opened with an access key or the admin token | The role of the key it was opened with, read again on every request |
| Environment admin | `F0_ADMIN_TOKEN`, as a bearer or to open a session | `admin` |
| Gateway | `F0_INTERNAL_SECRET` as a bearer | The internal routes only: forwarding an event, reading a token's artifact |
| Agent | Its agent key as a bearer, with its id in `x-agent-id` | Reporting incidents; heartbeat and release download |
| Enrollment | `F0_ENROLLMENT_TOKEN`, or a managed enrollment token from the console | Enrolling an agent and downloading an agent release |

The four roles are fixed bundles of permissions (`packages/shared/src/security.ts`):

| Permission | What it allows | viewer | analyst | operator | admin |
|---|---|:-:|:-:|:-:|:-:|
| `read` | Every read-only route. Captured credentials are redacted and channel secrets masked | ✓ | ✓ | ✓ | ✓ |
| `incidents:triage` | Acknowledge incidents, write notes | | ✓ | ✓ | ✓ |
| `credentials:reveal` | Reveal a captured credential ([below](#captured-credentials)) | | ✓ | | ✓ |
| `tokens:write` | Create, change and delete tokens and their files; clone a website; post an incident by hand | | | ✓ | ✓ |
| `agents:write` | Sensors, deployments, rename and retire agents, enrollment tokens, view the bootstrap enrollment token, open a re-enrollment window | | | ✓ | ✓ |
| `channels:write` | Alert channels, test sends, retrying a delivery | | | ✓ | ✓ |
| `releases:write` | Build, sign and code-sign agent releases; release keys and signing certificates | | | | ✓ |
| `keys:manage` | Create and revoke access keys | | | | ✓ |
| `audit:read` | Read the audit log | | | | ✓ |

The operator role cannot reveal credentials on purpose: the people who
manage sensors are not, by default, the people who handle what the sensors
capture. Every role can list access keys (label, role, creator, last use,
expiry); no route ever returns a key after it was created.

**How routes are guarded.** Each route declares the permission it needs,
or the non-console scope it admits (`open`, `internal`, `agent`,
`enrollment`), next to its handler. One function resolves a request to its
principal, and one hook compares the principal with the declaration:

- no credential, or one that names nothing, answers `401`; an expired key
  is refused exactly like an unknown one;
- a console principal without the permission answers
  `403 {"error":"forbidden","permission":"<permission>"}`;
- a gateway, agent or enrollment credential on a route outside its scope
  answers `401`; the gateway's secret and the agent keys never act as
  console credentials;
- a route that declares nothing answers `500 route_unclassified` to every
  caller, so a forgotten declaration fails closed. A test walks the route
  table and fails the build if any route lacks a declaration.

Presented secrets (agent key hashes, the admin token, the internal secret,
the bootstrap enrollment token, session ids) are compared in constant time.

**Open mode.** An API with no `F0_ADMIN_TOKEN`, no `F0_INTERNAL_SECRET` and
no access key refuses to start unless `F0_OPEN_MODE=1` is set. With it, the
API serves every console route to anyone, as an anonymous admin, until the
first credential exists; the first access key created in open mode must
have the `admin` role. Open mode is for a local demonstration only: it is
written to the audit log at start, logged as a warning, and shown to
administrators in the console. The deployment the installer builds always
sets an admin token and an internal secret and never runs open.

**The MCP server** is an API client with no privileges of its own. Over
stdio it acts with the access key in `F0_API_TOKEN`. Over HTTP it requires
`Authorization: Bearer <access key>` on every request, checks the key
against the API, and makes that request's API calls with it, so the
caller's role applies; it reads at most 1 MiB of a request and listens on
`127.0.0.1` unless `F0_MCP_HOST` says otherwise. The transport is plain
HTTP: on any other address, put TLS in front of it. None of its eight
tools reveals a captured credential.

## Sessions and the cross-site rule

The console never stores a key. Signing in (`POST /api/v1/auth/login`,
10 attempts a minute per address) exchanges an access key or the admin
token for a session:

- The cookie is `f0_session=<32 random bytes, base64url>; HttpOnly;
  SameSite=Strict; Path=/api; Max-Age=43200`, with `Secure` when the
  request arrived over HTTPS. Behind a proxy, HTTPS is known from
  `X-Forwarded-Proto`, believed only from an address in
  `F0_TRUSTED_PROXIES`. The private console (plain HTTP on loopback,
  reached through an SSH tunnel) therefore gets no `Secure` attribute.
- The server stores only the SHA-256 of the session id, with the key it
  belongs to, its times, the address and the user agent.
- A session lasts 12 hours from sign-in, with no idle timeout (the console
  polls, so an idle timer would never fire).
- The role is read from the key on every request: demoting, expiring or
  revoking a key takes effect at once, and revoking it deletes its
  sessions. A session opened with the admin token ends when
  `F0_ADMIN_TOKEN` changes.
- Signing out deletes the session and clears the cookie. Expired sessions
  are deleted by the hourly retention sweep.
- A console that stored a key in `localStorage` before this release
  exchanges it for a session once and removes it.

**Cross-site requests.** A request authenticated by the cookie, with a
method other than `GET` or `HEAD`, is refused with `403 cross_site` unless
`Sec-Fetch-Site` is `same-origin`, or, when the browser sent no
`Sec-Fetch-Site`, `Origin` names the request's own host (behind a trusted
proxy, the host in `X-Forwarded-Host`). Requests that carry a bearer
credential are not subject to this rule: a browser never adds one by
itself.

## Audit log

The audit log is a table in the API's database. Each row holds the time,
the actor (kind `key`, `env_admin`, `agent`, `system` or `anonymous`, with
its id, label and role), the action, the target, the source address, the
outcome (`ok`, `denied`, `error`) and a detail object.

**Recorded:**

- every request to a route that needs a permission other than `read`,
  whatever the method, with its outcome;
- every `403`, with the route, the method, the reason (missing permission
  or cross-site) and the permission;
- sign-in, failed sign-in (address only), sign-out, key created, key
  revoked, and a use of an expired key (once an hour per key);
- every credential reveal (the names revealed, never a value), every view
  of the bootstrap enrollment token, and every read of the audit log
  itself;
- an incident posted by hand with a console key or the admin token;
- an agent enrolled, an enrollment refused, an agent report refused;
- start-up events: open mode in effect, plaintext mode in effect, secrets
  sealed, master key rotated; and each retention run that deleted
  anything.

**Not recorded:** other reads; the gateway's forwarded events and agents'
reports and heartbeats one by one (they are not administrative actions,
and would flood the table); incidents posted in open mode. A row never
holds a request body or a secret.

Refusals that a caller can repeat at will are bounded so they cannot flood
the table: a refused agent report writes at most one row a minute per
agent and token, and five a minute per agent; a refused enrollment at most
one a minute per address and hostname, and five a minute per address. The
next row written carries `suppressed: <n>`, the number of refusals that
got none.

`GET /api/v1/audit` (`audit:read`) returns rows newest first, 50 by
default and at most 200 a page, paged with `before=<id>`, filtered by
`action`, `actor`, `outcome`, `since` and `until`. The console's Audit page
shows the same. No route changes or deletes a row. Rows older than
`F0_AUDIT_RETENTION_DAYS` (default 365, `0` keeps) are deleted by the
retention sweep.

The log protects against a console user covering their tracks through the
product. It does not protect against someone with write access to the
database file: rows are not hash-chained and not forwarded anywhere.

## Secrets at rest

With a master key configured, the secrets the API stores are encrypted in
the database. Without one, the API runs in **plaintext mode**: it starts,
logs a warning at every start, writes an audit row, and shows
administrators a standing warning in the console.

**What is sealed:**

| Stored value | Content |
|---|---|
| `release_keys.private_key` | The Ed25519 key that signs agent update manifests |
| `code_signing_certs.pfx`, `.passphrase` | The Authenticode certificate and its passphrase |
| `alert_channels.config`, the fields `secret`, `smtp_pass`, `password` and `url` | Channel credentials, and the URL, which for an incoming webhook is itself a credential |
| `incident_secrets.value` | Captured credentials ([below](#captured-credentials)) |

Access keys, agent keys, enrollment tokens and session ids are stored as
SHA-256 hashes; the server never needs them back.

**How.** `F0_MASTER_KEY` (32 bytes, base64), or `F0_MASTER_KEY_FILE` naming
a file that holds it, is the key-encryption key. It never enters the
database. It wraps random 32-byte data keys stored in the `data_keys`
table, and values are sealed with a data key as
`f0enc:v1:<data key id>:<nonce>:<ciphertext and tag>` (base64url parts):
AES-256-GCM with a random 96-bit nonce per value, and additional data
`<table>.<column>:<row id>`, so a sealed value moved to another row or
column does not open. SQLite runs with `secure_delete` on, so deleted
values are overwritten in the file.

**Start-up rules:**

1. A master key and no data key yet: the API creates one.
2. A master key: the API seals every listed value that is still plaintext,
   in batches, before it listens. If it sealed anything, it then compacts
   the whole database file (`VACUUM` and a truncating WAL checkpoint) so
   no old plaintext copy stays in it. Until that has succeeded,
   `GET /api/v1/status` shows administrators `secretsScrubPending`, and it
   is tried again at every start.
3. Data keys exist but no master key is configured, or the key does not
   open them: the API refuses to start and says which variable to set.
   Nothing is written first.
4. No master key and no data key: plaintext mode.

**Rotation.** Start the API once with the new key in `F0_MASTER_KEY` and
the old one in `F0_MASTER_KEY_OLD`: the data keys are wrapped again under
the new key, and the start is recorded in the audit log. Values are not
re-encrypted. Then remove `F0_MASTER_KEY_OLD`.

**What the master key does not protect against:**

- A host, account or backup that holds both the key and the database.
  Anyone who can read the API container's environment or `deploy/.env` has
  the key; keep `.env` (or the key file) out of database backups.
- Backups of the database taken before the key was set: they hold
  plaintext.
- Secrets that are not in the database: `F0_ADMIN_TOKEN`,
  `F0_INTERNAL_SECRET` and `F0_ENROLLMENT_TOKEN` live in `.env`.
- Everything else in the database is stored in the clear: incident events
  (including what [Captured credentials](#captured-credentials) lists as
  not vaulted), token configurations and artifacts, the audit log, agent
  records and channel settings other than the fields above.
- A session opened with the admin token stores an unsalted SHA-256 of
  `F0_ADMIN_TOKEN`. A copy of the database therefore allows offline
  guessing of a weak admin token. The installer generates a random one;
  if you set your own, make it long and random.

## Captured credentials

Two event-detail fields carry a captured credential: `password` (the SSH
honeypot's attempted password) and `hashcat` (the NTLM response line the
SMB, SMB1 and RDP honeypots build, which also carries legacy SMB1 password
bytes). The list is kept in `packages/shared/src/security.ts` and in the
agent's `agent/internal/sensors/captured.go`; an agent test fails when a
sensor emits a credential-like field that is not on the list.

**At ingest**, for every event whatever its sender, the API removes those
two fields from `event.detail` and stores their values in the vault table
`incident_secrets`, sealed under the master key when there is one. The
event keeps `captured: [{ name, length }]`. A `captured` list the sender
supplied is dropped first. The stored incident, its alert payload on every
channel, the incident search, every read route and every MCP tool
therefore see only the redacted event.

**Reveal** is the one way a value leaves the API:
`POST /api/v1/incidents/:id/reveal` (`credentials:reveal`: the analyst and
admin roles). It is audited as `credential.reveal` with the names
revealed, limited to 30 a minute per principal, and answered with
`cache-control: no-store`. It answers `410` once the values have expired;
a partial answer names the expired entries. No MCP tool reveals a
credential. The console shows a value only while the incident panel is
open and never writes it to browser storage.

**Retention.** Values older than `F0_CREDENTIAL_RETENTION_DAYS` (default
30, `0` keeps) are deleted; the incident keeps its entry marked
`expired: true`.

**Incidents stored before this release** are converted in the background,
500 rows a pass, and redacted on every read until then. A row the
conversion cannot parse (an event that is not JSON, or a `detail` that is
an array) keeps its text until incident retention removes it.

**Not vaulted:**

- What an SSH intruder types after signing in (commands, environment
  variables), and usernames from every honeypot. The `http_login`
  honeypot reports the password's length only.
- What the gateway records about a request to a token: the path and query,
  and up to 32 request headers (an `Authorization` or `Cookie` header a
  client sends to a token URL included), each cut to 1 024 characters.
- The agent's on-disk spool, which holds each trigger unredacted until it
  is sent ([Agent trust](#agent-trust)).

## Agent trust

**Agent events are agent-only.** An event takes the agent path (the
sensor's own severity, no token rule asked) only when the request is
authenticated with an agent key. The same event from the gateway or a
console key is judged by the token's own trigger rules like any other.

**Binding.** An agent may report only a token it was given: one a sensor
of that agent references, or one a deployment queued for it carries.
Bindings are kept while the agent exists, so a trigger spooled for a
sensor that was since removed still arrives. Anything else answers
`422 token_not_assigned`, whether or not the token exists, so the answer
does not reveal which ids exist. The agent treats `422` as final and drops
the event from its spool. The refusal is audited and raises
`agent_report_refused`. Bindings for existing sensors and deployments are
created at upgrade.

**Enrollment cannot take over a host.** Enrolling under a hostname that
already has an agent record answers `409 hostname_enrolled`, unless an
operator opened that agent's re-enrollment window in the last hour
(`POST /api/v1/agents/:id/reenroll`, `agents:write`, audited); one
enrollment then replaces the agent's key and closes the window. The
comparison ignores letter case, surrounding spaces and one trailing dot.
Hostnames containing whitespace, control, format, private-use or
unassigned characters are refused (`400`). A refused enrollment does not
use up a managed enrollment token, is audited and raises
`agent_enroll_refused`. Retiring an agent deletes its record, so a retired
host enrolls as new.

**Limits on what an agent sends.** `POST /api/v1/incidents` takes at most
128 KiB, a token id of at most 64 characters, and a severity of `low`,
`medium` or `high`. Each agent has its own limit of 600 reports a minute.

**Attacker bytes cannot stop the agent.** Every honeypot connection handler
and every sensor's start runs under a panic guard: a panic is logged with
its stack, counted against the sensor, and closes only that connection.
Each TCP honeypot serves at most 128 connections at once and gives each 60
seconds in total; the SSH honeypot has a 30-second idle and a 300-second
total timeout; the HTTP login honeypot reads at most 64 KiB of form. The
NTLM, SMB framing, SMB1, SMB2 and RDP parsers have Go fuzz targets that CI
runs for 10 seconds each on every push.

**Updates only move forward.** An agent applies a signed update manifest
only when the manifest's Ed25519 signature verifies against the public key
compiled into the binary, the downloaded binary matches the manifest's
SHA-256, and the manifest's version is higher than the running one.
Versions are one to four dot-separated numbers with an optional leading
`v`; a version either side cannot parse is refused, so a development build
(`dev`, or one built between tags) never updates itself. The release
workflow embeds the update key derived from the signing secret, and checks
that the binary it built reports it: `f0-deception-agent --version` prints
the version and the first 16 hex characters of the SHA-256 of the embedded
key (`none` when there is none).

**Sensor state and tamper signals.** Each heartbeat reports every sensor's
state (`running` or `failed`, with an error) and its panic count; the
console shows them, and an agent from before this release shows
`unknown`. Five system alerts tell the operator when the fleet may have
been tampered with ([`docs/ALERTING.md`](ALERTING.md#system-alerts)):

| Code | Raised when | Severity |
|---|---|---|
| `agent_silent` | An agent with at least one enabled sensor has sent no heartbeat for 5 minutes, counted from the later of its last heartbeat and the API's start | high |
| `agent_recovered` | That agent is heard from again | low |
| `sensor_failed` | A heartbeat reports a sensor turning `failed`, its error changing while failed, or its panic count rising | high |
| `agent_report_refused` | An agent reported a token it was not given | high |
| `agent_enroll_refused` | An enrollment under an enrolled hostname was refused | medium |

Each code and subject alerts at most once an hour. A silence or sensor
failure that the hourly limit (or having no channel) holds back is sent
later; a refusal held back is raised by the next refusal for the same
subject.

**On the host.** The agent's key and its spool sit in a state directory
readable only by the agent's account (on Windows, an access list of
SYSTEM, Administrators and the agent's account, applied at every start;
the agent refuses to start if it cannot apply it). The SSH honeypot no
longer writes the password to the agent log; it logs the username and the
commands run. After a Windows agent has copied a per-user `agent.yaml`
into the protected directory and read it back, it deletes the old copy.

## Edge rules and how each is enforced

| Rule | Enforced by |
|---|---|
| The gateway runs no process, touches no file system and loads no code at run time | Semgrep rules `gateway-no-dangerous-import`, `gateway-no-eval` and `gateway-no-process-escape` over `apps/gateway/src` (`.semgrep.yml`): no import or require of `child_process`, `fs` and its sub-paths, `worker_threads`, `vm`, `cluster`, `sqlite`, `inspector` or `repl`, no `eval` or `Function`, no string timers, no `process.binding`, `dlopen`, `mainModule` or `_linkedBinding`. `scripts/ci/semgrep-test.sh` runs the rules' fixtures through `semgrep --test` and proves a violation in the real directory fails the scan; the Semgrep workflow is a blocking check |
| No request path maps to a file | Token artifacts are rows in the database, read through the API; the gateway holds no database and no disk state |
| Every input from an attacker is capped | The gateway cuts each event to `EVENT_CAPS` (`packages/shared/src/incident.ts`): each header value 1 024 characters, 32 headers, an SMTP sender and each recipient 320, a path 2 048, a DNS name 255, a subject 200 (`apps/gateway/src/event-caps.test.ts`). The API's `reportedEventSchema` refuses anything larger from any sender with `400`, and the incident route refuses a body over 128 KiB with `413`. The gateway's artifact caches hold 1 000 entries, oldest out |
| A gateway compromise is not a console compromise | `F0_INTERNAL_SECRET` is admitted only on the internal routes (`401` elsewhere), and the internal routes refuse console keys and the admin token |
| Rate limits | 300 requests a minute per client address; sign-in and enrollment 10 a minute per address; reveal 30 a minute per principal; incident reports 600 a minute per agent (the gateway is exempt). `429` with `Retry-After` |
| Security headers | The API sets `x-content-type-options: nosniff`, `x-frame-options: DENY`, `referrer-policy: no-referrer` and `cache-control: no-store` on every response. The installer's Caddyfile sets, for the console, a content security policy (`default-src 'none'`; scripts, images, fonts and connections from the console's own origin; styles from its own origin and inline; `frame-ancestors 'none'`, `base-uri 'self'`, `form-action 'self'`), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, a `Permissions-Policy` that turns off camera, microphone, geolocation, payment, USB and motion sensors, and, on the public HTTPS console only, `Strict-Transport-Security` for one year |
| Clean shutdown | On `SIGTERM` or `SIGINT` the API stops accepting requests, lets those in flight finish for up to 10 seconds, stops the delivery worker, checkpoints and closes the database and exits 0; after 10 seconds it exits regardless. The gateway flushes its queue for up to 5 seconds and closes its listeners |
| Proxy headers are believed only from the proxy | `X-Forwarded-For`, `-Proto` and `-Host` are read only when the TCP peer is in `F0_TRUSTED_PROXIES`; the compose file sets it to Caddy's fixed address alone |

The Semgrep rules are a syntactic guard, not a sandbox: a module name the
code computes at run time, the gateway's third-party dependencies, and the
workspace packages it imports (`packages/shared`, `packages/tokens-core`)
are not covered and remain a reviewer's obligation.

## Outbound requests

The API sends requests to addresses an operator chose: alert channels and
website clones.

- **Alert channels.** Webhook, Elasticsearch and Loki senders do not follow
  redirects (a `3xx` is a failed delivery), give up after 10 seconds, and
  read at most 64 KiB of a reply. A delivery's last error is shown on the
  channel and incident pages to anyone with `read`; an Elasticsearch or
  Loki reply quoted in it has the parts of the channel URL removed, or is
  withheld when that cannot be done safely. The `channel_failing` alert
  carries only a reason class (`HTTP 503`, `timeout`, `connection
  refused`, `TLS error`, `refused redirect`, `other`), never the receiver's
  text. Channel URLs are at most 2 048 characters on create and update.
- **Webhook signatures.** A webhook channel with a secret signs each
  attempt with `x-f0-signature-256: t=<unix seconds>,v1=<hex
  HMAC-SHA256(secret, "<t>." + body)>` and does not send the secret. New
  webhooks use it. Webhooks created before this release keep sending the
  secret itself in `x-f0-signature` until an operator switches them; the
  console says which a channel uses. The receiver recipe is in
  [`docs/ALERTING.md`](ALERTING.md#webhook-signatures).
- **Website clone** (`tokens:write`) refuses a URL whose host resolves to a
  loopback, private, link-local (the cloud metadata address included),
  carrier-grade NAT, benchmarking, IETF protocol-assignment, multicast or
  reserved IPv4 address, an IPv6 link-local, site-local, unique-local or
  multicast address, or an IPv6 address that embeds a blocked IPv4 one
  (IPv4-mapped, -compatible and -translated forms, the NAT64 well-known
  and local-use prefixes, 6to4). It connects to the address it checked,
  follows at most 5 redirects, never from `https:` to `http:`, and checks
  each hop. Target URLs are at most 2 048
  characters. `F0_CLONE_ALLOW_PRIVATE=1` lifts the address check, for labs.

## Containers

Every image declares `USER 1000:1000`. In the compose deployment every
service runs as uid 1000 with all capabilities dropped (none left in its
bounding set) and `no-new-privileges`. The gateway and Caddy bind their
low ports through the `net.ipv4.ip_unprivileged_port_start=0` sysctl of
their own network namespace, not through a capability. A one-shot
`init-perms` service, run as root with only `CHOWN` and `DAC_READ_SEARCH`,
no network and a read-only root file system, gives the data volume,
Caddy's volumes, `deploy/certs` and `deploy/release-bin` to uid 1000 at
first start and exits. The uid is fixed at 1000.

Images install exactly the dependencies the lockfile pins
(`pnpm install --frozen-lockfile`, no fallback), and a `.dockerignore`
keeps `.env` files, databases, keys and certificates out of the build
context.

On the host, the data volume, `deploy/certs` and `deploy/release-bin`
belong to uid 1000. A host account with that uid can read an imported TLS
private key, replace the agent binaries the console serves, and read and
write the database wherever it can reach the volume's directory. Run the
deployment on a host where uid 1000 is the operator or nobody.
`deploy/README.md` ("Unprivileged services") covers the details and the
setups that are not supported.

## Release supply chain

Agent releases are built by `.github/workflows/release.yml` when a `v*`
tag is pushed. The workflow refuses a tag that is not a plain dotted
version, embeds the update public key derived from the signing secret,
checks that the built binary reports that key and the tag's version, signs
the manifest and verifies the signature with the agent's own code, then
publishes the binaries, the signed manifest, `SHA256SUMS`, an SPDX SBOM of
the agent (`f0-deception-agent.spdx.json`) and a build-provenance
attestation of the binaries and the manifest. Every action is pinned by
commit SHA, and the workflow audit (zizmor) is a blocking check.

This workflow has not been run with the real signing secret: the first
tag will be its first run.

The tag check guards against accidents, not attackers: anyone who can push
a `v*` tag chooses the workflow file that runs with the signing secret.
Real protection is a repository setting the maintainer must make: a tag
ruleset that restricts who may create `v*` tags, or a protected
environment with required reviewers holding the secret.

Container images are built on the deployment host from the checkout; they
are not published or signed.

## Known limits

These are not protected, by design or for now. Each is stated so that
nobody assumes it is.

- **Single tenant.** One deployment serves one organisation. There is no
  separation between users' data.
- **No user accounts.** Identity is a named access key: no passwords, no
  single sign-on, no multi-factor authentication. Give each person and each
  integration its own key, with the least role that works and an expiry.
  The admin token is shared by whoever holds it, and the audit log records
  it only as "admin token".
- **The audit log is not hash-chained or forwarded.** Anyone with write
  access to the database can change it.
- **Alert channels may send to private addresses.** Internal SIEMs are the
  usual receiver, so a user with `channels:write` can point a channel at
  any address the API host reaches.
- **The console's content security policy allows inline styles**
  (`style-src 'self' 'unsafe-inline'`). The console's toast and dialog
  components insert `<style>` elements at run time, and a static file
  server cannot issue nonces. Scripts stay limited to the console's own
  origin.
- **Sign-in and sign-out.** Sign-out is not protected against a page on
  the same site (a nuisance: it ends a session, it cannot take one over),
  and sign-in is open to login CSRF in the usual sense. When a sibling
  subdomain plants a second `f0_session` cookie, the first one the browser
  sends wins.
- **Failed sign-ins are bounded per address only.** Their audit rows come
  from the sign-in limit of 10 a minute per address. In open mode the
  key-creation route has no limit of its own beyond the general one.
- **Incident searches are logged.** The `?q=` text of an incident search
  appears in the API's request log (it is the operator's own input).
- **The agent's spool holds unredacted triggers**, credentials an attacker
  typed included, until they are sent. It is limited to the agent's
  account and is not encrypted.
- **The SSH library's own goroutines are outside the sensor's panic
  guard.** A panic there would stop the agent.
- **The gateway's Semgrep rules are a syntactic guard, not a sandbox**
  ([Edge rules](#edge-rules-and-how-each-is-enforced)).
- **Website clone, even with private addresses blocked:** a NAT64 prefix
  the network operator chose cannot be recognised, and Teredo addresses
  are not blocked. A user with `tokens:write` can tell an internal name
  that does not resolve from one that resolves to a private address,
  probe ports of public hosts through the error text, and read any public
  URL as the server sees it.
- **Look-alike hostnames.** Agent hostnames that differ only in Unicode
  normalisation or a variation selector are distinct hosts and can look
  the same. Alerts show unsafe characters as visible `\u{XXXX}` escapes.
- **Refusal-audit bounds are in memory.** More than a few thousand
  distinct source addresses in one minute can reset one address's ceiling,
  and a restart may write one more row per agent or address.
- **A large fleet and a console outage.** An API outage longer than five
  minutes raises one `agent_silent` and later one `agent_recovered` per
  agent. This has not been exercised with thousands of agents.

**Not exercised end to end for this release:** the release workflow with
the real signing secret; an installer run by an operator whose uid is not
1000, through `sudo docker`, with user-namespace remapping or rootless
Docker (user-namespace remapping is not supported as installed);
receiving email tokens on port 25, and importing a real TLS certificate
for the token domain; a fleet of thousands of agents.

## How to verify

Each claim above is backed by an automated check. Run the API tests with
`cd apps/api && npx vitest run src/<file>`, the agent tests with
`cd agent && go test ./...`.

| Claim | Check |
|---|---|
| Every route declares a permission or a scope, and every write route an audit action | `apps/api/src/authz.test.ts`: "every route is classified, and every write route names an audit action" |
| An undeclared route is refused | `authz.test.ts`: "an undeclared route answers 500 route_unclassified to everyone" |
| Each role gets exactly its permissions | `authz.test.ts`: the `describe.each` over the roles against `MATRIX`, one route per permission |
| An expired key is refused | `apps/api/src/sessions.test.ts`: "an expired key is refused like an unknown one" |
| The console signs in with a session and stores no key; a viewer sees no write control; sign-out ends the session | `scripts/e2e/session-ui.mjs`, checks 1–3, 7 and 9 (needs the demo stack, see `AGENTS.md`) |
| A cross-site write with the cookie is refused | `sessions.test.ts`: "refuses a cross-site write made with the cookie" |
| No secret is readable in a database written with a master key | `apps/api/src/sealed-secrets.test.ts`: "a database written with a master key holds none of the secrets"; `apps/api/src/vault.test.ts`: "with a master key the stored value is sealed" |
| The API will not start without the key once secrets are sealed | `apps/api/src/sealing.test.ts`: "rule 3: refuses to start without the key once data keys exist" |
| An SSH password reaches no stored event, alert or read route; reveal is role-gated and audited | `vault.test.ts`: "an SSH login's password is in no stored event, alert payload or read route", "reveal as %s", "a reveal writes an audit row without the value" |
| An MCP tool returns what the API returned for the caller's key | `apps/mcp/src/http.test.ts`: "a tool result is what the API returned for that key" |
| An agent cannot report another agent's token | `apps/api/src/agent-trust.test.ts`: "an agent reporting another agent's token gets 422 and nothing is recorded"; `apps/api/src/agent-monitor.test.ts`: "a refused report raises agent_report_refused" |
| Enrollment cannot take over a host | `agent-trust.test.ts`: "enrolling under an existing hostname is refused", "after the window is opened, re-enrollment succeeds once" |
| Attacker bytes do not stop the agent | `agent/internal/sensors/rdp_test.go`: `TestRDPHeaderWithNothingAfterItDoesNotPanic`; `agent/internal/sensors/guard_test.go`: `TestPanickingHandlerClosesOneConnectionAndTheSensorKeepsAccepting` |
| Every fuzz target runs in CI | `agent/internal/sensors/fuzz_test.go`: `TestEveryFuzzTargetRunsInCI`, and the step "Fuzz the sensor parsers (10 s per target)" in `.github/workflows/ci.yml` |
| An older signed manifest is not applied | `agent/internal/update/update_test.go`: `TestAnOlderSignedManifestIsNotApplied` |
| Silence and sensor failures raise alerts | `agent-monitor.test.ts`: "raises agent_silent after 5 minutes without a heartbeat", "raises sensor_failed for a failed sensor and for a rise in panics" |
| The gateway rules can fail | `sh scripts/ci/semgrep-test.sh` (fixtures through `semgrep --test`, then a `child_process` import written into the real gateway directory must fail the scan) |
| `SIGTERM` ends the API within 10 seconds with a clean database | `apps/api/src/shutdown.test.ts`: "SIGTERM ends the process within 10 seconds and leaves a clean database" |
| The alert pipeline still survives outages, crashes and bursts | `node scripts/e2e/pipeline.mjs` (self-contained; 5 of 5) |
