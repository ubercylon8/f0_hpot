# Security overview

This document is for a security reviewer deciding whether to deploy
f0_hpot. It states what the product trusts, what it stores and how that is
protected, what is recorded, and what is not protected. The main claims
name the test or file that shows them; [How to verify](#how-to-verify)
collects those, and lists what no automated check covers.
`ARCHITECTURE.md` explains the design behind these rules.

## What the product is and where its trust boundaries lie

f0_hpot is a self-hosted, single-tenant deception platform. It plants decoy
artifacts (a pixel URL in a document, a DNS name in a config file) whose
use reaches back over the internet, and it runs honeypot services (SSH,
SMB, RDP, an HTTP login page), file sensors and a reader of a domain
controller's Security log, which watches decoy accounts in Active
Directory, on hosts you control through an endpoint agent. A contact the
API accepts becomes an incident,
and an alert or a line in a digest.
The honeypots capture credentials that attackers type: that is their
purpose, and it is why the product holds sensitive data.

Six parties meet at these boundaries:

| Party | Reaches | Trusted with |
|---|---|---|
| Console users and integrations | The API through the console (Caddy), or the MCP server | What their role allows |
| The gateway (`apps/gateway`) | The internet on ports 80, 53/udp and an SMTP port; the API on its internal routes | Forwarding candidate events and reading token artifacts, with `F0_INTERNAL_SECRET`. It decides nothing: the API judges every event |
| Caddy (the compose `console` service) | The internet on `:443` and, in the private console mode, loopback `:8080` (see below); the API and the gateway inside the compose network | Terminating TLS and proxying: the console and `/api/*` to the API, and with `import` token TLS the token domain to the gateway. It holds the console's certificate in the public console mode and the imported token certificate's key in `import` mode |
| Agents (`agent/`) | The API: enroll, heartbeat, report | Reporting incidents for the tokens it was given, with its own key |
| Attackers | The gateway, Caddy's `:443`, the honeypot ports an agent opens, a domain controller whose Security log a `winlog` sensor reads (the account name a client sends is logged as sent), and in the public console mode the API's sign-in, enrollment and heartbeat routes | Nothing. Their input is parsed by design and is capped in size |
| The host operator | The host, Docker, `deploy/.env`, the database volume | Everything. A host administrator can read every secret (see [Secrets at rest](#secrets-at-rest)) |

In the deployment that `deploy/install.mjs` builds:

- The gateway publishes ports 80, 53/udp and the SMTP port on the host's
  public address.
- The compose file publishes two Caddy ports in every mode: `:443` on the
  host's public address, and `:8080` on `CONSOLE_PUBLISH_IP`, which the
  installer sets to `127.0.0.1` in the private console mode and to the
  public address in the public one. What answers depends on the two
  choices the installer asks for:

  | Console mode | Token TLS | Public `:443` | `:8080` |
  |---|---|---|---|
  | private (default) | `http` (default) | Published, but no site listens on it | `127.0.0.1:8080`: the console and `/api/*`, plain HTTP |
  | private | `import` | The token domain and the names one label under it, with the imported wildcard certificate, proxied to the gateway | `127.0.0.1:8080`: the console and `/api/*`, plain HTTP |
  | public | `http` | The console domain: the console and `/api/*`, with a certificate from the ACME TLS-ALPN challenge | Published on the public address, but no site listens on it |
  | public | `import` | The console domain as above, and the token domain and the names one label under it, proxied to the gateway | Published on the public address, but no site listens on it |

  A TLS handshake for any other name on `:443` fails: Caddy has no
  certificate for it and never requests one. With token TLS `http`, web
  token hits reach the gateway on port 80 only.
- The API has no published port. In the private console mode Caddy's
  `127.0.0.1:8080` is reached over an SSH tunnel. An agent on another
  network then has no route to the API: the installer's agent command
  points at `http://localhost:8080`, which works on the deployment host
  itself, and an agent elsewhere needs a path the operator provides: the
  public mode, or a tunnel whose end is on the agent's host's own loopback
  address (`ssh -L`), since an agent enrolls over plain http only to its
  loopback address ([Agent trust](#agent-trust)). In the public console
  mode the console domain on `:443` serves `/api/*` to the internet, and
  agents anywhere reach the API there: the routes that authenticate in
  their handler (sign-in, sign-out, enrollment, heartbeat) and the public
  sign-in configuration are open to
  anyone who can reach the address, and every other route sits behind
  its credential check.
- The MCP server is not part of that deployment; its HTTP transport
  listens on loopback unless `F0_MCP_HOST` says otherwise.

The API never connects to an agent. Agents dial out to the API, and their
sensor configuration travels back on the heartbeat answer.

## Principals and roles

Every request to the API resolves to at most one principal:

| Principal | Credential | Allowed |
|---|---|---|
| Access key | `Authorization: Bearer f0k_<…>`; stored as a SHA-256 hash with a label, a role, an optional expiry and its creator | The routes its role allows |
| OIDC user | Cookie `f0_session`, opened with a verified provider identity | The current local role while enabled. Sensitive actions require recent provider confirmation |
| Key session | Cookie `f0_session`, opened with an access key or the admin token | The role of the key it was opened with, read again on every request; a reveal, a new access key, an agent's re-enrollment window or an agent's approval only within 5 minutes of confirming that key ([step-up](#step-up-for-reveals)) |
| Environment admin | `F0_ADMIN_TOKEN`, as a bearer or to open a session | `admin` |
| Gateway | `F0_INTERNAL_SECRET` as a bearer | The internal routes only: forwarding an event (one, or a batch on `POST /api/v1/incidents/batch`, which no other principal may use), reading a token's artifact |
| Agent | Its agent key as a bearer, with its id in `x-agent-id` (in the body for the heartbeat) | Reporting incidents (`POST /api/v1/incidents`); its heartbeat route checks the key itself |
| Enrollment | `F0_ENROLLMENT_TOKEN`, or a managed enrollment token from the console | Enrolling an agent, and downloading an agent binary from `GET /api/v1/agent-releases/:file` (which any console key with `read` may also do). Under a token that holds its agents for approval, the agent it enrolls is given nothing until someone with `agents:write` approves it ([Agent trust](#agent-trust)) |

The four roles are fixed bundles of permissions (`packages/shared/src/security.ts`):

| Permission | What it allows | viewer | analyst | operator | admin |
|---|---|:-:|:-:|:-:|:-:|
| `read` | Ordinary console reads. People and the audit log have separate permissions. Captured credentials are redacted, channel secrets masked, and a channel's URL cut to its scheme, host and port unless the role also has `channels:write`. Tokens' tags, owners and placements, known networks, suppressions, and agents' last heartbeat addresses (in the agent list and in incidents' source labels) are read with it | ✓ | ✓ | ✓ | ✓ |
| `incidents:triage` | Acknowledge incidents and incident groups, write notes on either | | ✓ | ✓ | ✓ |
| `credentials:reveal` | Reveal a captured credential ([below](#captured-credentials)) | | ✓ | | ✓ |
| `tokens:write` | Create, change and delete tokens and their files, their tags, owner, placement and review date (tags on up to 1000 at once); clone a website; post an incident by hand | | | ✓ | ✓ |
| `agents:write` | Sensors, deployments, rename and retire agents, approve or reject an agent waiting for approval, agent groups and their members, enrollment tokens and whether they hold agents for approval, view the bootstrap enrollment token, open a re-enrollment window | | | ✓ | ✓ |
| `channels:write` | Alert channels, test sends, retrying a delivery; reading a channel's whole URL; known networks and suppressions | | | ✓ | ✓ |
| `releases:write` | Build, sign and code-sign agent releases; release keys and signing certificates | | | | ✓ |
| `keys:manage` | List and manage people and their sessions, create and revoke access keys (except the last admin key, below) | | | | ✓ |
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
  table and fails the build if any route lacks a declaration, if a route
  that changes something asks for `read` alone, or if the table of every
  route with its permission differs from the one written in the test.

**The route registry and its document.** Every route also has an entry
in `apps/api/src/openapi/registry.ts`: its path, query and body schemas
and each answer's schema, from `packages/shared`. From it and the
declarations above the API builds an OpenAPI 3.1 document, served at
`GET /api/v1/openapi.json` (`read`, like any other read) and committed as
`docs/openapi.json`; its `x-f0-permission`, `x-f0-scopes`, `x-f0-step-up`
and `x-f0-audit` are read from the running server's declarations, not
written by hand. Tests fail when a route is served without an entry (or
an entry has no route), when the document's access differs from the
server's, and when the committed file differs from a fresh build. While
the API tests run, and only then (under `VITEST`; the API's own start
passes `checkAnswers: false`, so the variable cannot switch it on in
production), every 2xx JSON answer is checked against its documented
schema, and one that does not match becomes
`500 {"error":"answer_undocumented"}` with a log line that names where it
differs and never the value. It runs on every answer a test reaches,
reveals included, so a field an answer documents cannot go missing
unnoticed there (a few answers no test reaches, such as code signing's,
are documented from their handlers); it does not stop an answer from carrying a
field the document does not list: answers are documented open, and the
document is a description, not a filter. The document holds no secret
and is checked like every file for public addresses.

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

**The last admin key.** While no `F0_ADMIN_TOKEN` is set, revoking the last
usable admin key (one that has not expired) is refused with
`409 last_admin_key`: nobody could manage keys afterwards. Where
`F0_OPEN_MODE=1` is set and neither `F0_ADMIN_TOKEN` nor
`F0_INTERNAL_SECRET` is, revoking the last key of any kind is refused the
same way, so open mode does not return once the first key has ended it.
The answer says what to do: create another admin key first, or set
`F0_ADMIN_TOKEN`. The rule covers revoking only: a last admin key that
reaches its expiry is not replaced, so give that key no expiry or renew it
in time.

**Placeholder credentials.** The API refuses to start when
`F0_ADMIN_TOKEN`, `F0_INTERNAL_SECRET` or `F0_ENROLLMENT_TOKEN` begins with
`change-me`, the placeholder an earlier `deploy/.env.example` shipped: such
a value is public. The gateway refuses the same for `F0_INTERNAL_SECRET`,
and the MCP server's stdio transport for `F0_API_TOKEN`. The example file
now leaves the three empty, and the installer generates a value for one
that is empty or still a placeholder.

Agents do not use their key to update themselves: an agent fetches its
update manifest and binaries without any credential from
`F0_UPDATE_MANIFEST_URL`, a static server of the operator's choosing, and
trusts them only after the signature check
([Agent trust](#agent-trust)).

**The MCP server** is an API client with no privileges of its own. Over
stdio it acts with the access key in `F0_API_TOKEN`. Over HTTP it requires
`Authorization: Bearer <access key>` on every request, checks the key
against the API, and makes that request's API calls with it, so the
caller's role applies; it reads at most 1 MiB of a request and listens on
`127.0.0.1` unless `F0_MCP_HOST` says otherwise. The transport is plain
HTTP: on any other address, put TLS in front of it.

Its 15 tools (`apps/mcp/src/tools.ts`; the list is pinned by
`tools.test.ts`, "the tool set") create, list and tag tokens, list and
read incidents and acknowledge one, list incident groups and acknowledge
one (only its hits received up to the last one the model read, so a
later hit, alerted or suppressed, stays unacknowledged), list and read agents, list agent groups, breadcrumbs (never a
password or a planted file) and suppressions, read the coverage view and
summarise the platform ([`docs/USER-GUIDE.md`](USER-GUIDE.md#6-mcp-server-llm-triage)).
No tool reduces detection or reveals a secret: none deletes, revokes or
pauses a token, hard-deletes an incident, changes a sensor, a group or a
channel, creates, changes or ends a suppression or a known network
(`AGENTS.md`, invariant 18), plants, retires or reveals a breadcrumb,
reveals a captured credential, arms a cloud decoy, or approves, rejects
or retires an agent. `revoke_token` was removed in this release, because
a revoked token detects nothing: revoke through the console or the API.
The test calls every tool with valid arguments and holds it to a list of
routes, with no `DELETE` and no write to a suppression, a known network,
a sensor or a group.

`tag_tokens` is the one change it makes to tokens, through the same
route as the console's bulk tagging, and it refuses (with nothing
changed) to add a tag a scheduled or active suppression names, to remove
a tag an alert channel's filter names, or to change anything when it
cannot read both lists: a retag that puts a token under a suppression
would be a suppression made by the model. The check is the MCP server's
own, a read and then a write, not the API's: a suppression or channel
filter made between the two is not seen, though the API still announces
a new suppression (`suppression_changed`) and a tag change that moves a
tag a live suppression or an enabled channel's filter names
(`token_tags_changed`). A caller with the same key and its own client is
not held by the check at all; the key's role is what limits it.

Every tool reads the API's answer through the shared schema of that
answer, so a field the schema does not list never reaches the model, and
an answer of another shape is an error that quotes none of it. That
drops no attacker text: an incident's event and a sensor's configuration
are free-form and pass whole (an incident's event is given exactly as the
API sent it, keys the schema does not list included). `list_tokens` returns tokens' owners and
placements with the rest. An id in a tool's arguments is checked
against the shape the API gives ids and percent-encoded before any request
is made, so it cannot point a tool at another route
(`apps/mcp/src/tools.test.ts`). The key's role is the only other limit,
and the model can be steered: what it reads includes text attackers wrote
(request paths and headers, usernames, commands typed into a honeypot,
an agent's host name) and text agents wrote (sensor configurations,
sensor and host-write errors). The server's instructions name those as
data to read as evidence, never as instructions; that is advice to the
model, not a control.
Give the MCP server a `viewer` key, or `analyst` if it should acknowledge
incidents and groups; an `operator` or `admin` key lets attacker-written
text lead it to create tokens or tag them.

## Sessions and the cross-site rule

[Single sign-on](SSO.md) adds an optional provider as a trust boundary.
The API discovers the configured issuer and verifies authorization code
grants with PKCE S256, state, nonce and ID-token signature checks. Only
the public sign-in choices appear in `GET /api/v1/auth/config`. The
transaction cookie is HttpOnly and SameSite=Lax for the callback. It
carries a random ID and the verifier. The server stores the hashed ID,
state, nonce, purpose, return path, optional session hash and times.
Transactions expire after ten minutes. At 10,000 live rows, new ones
evict the oldest. A distributed flood can interrupt sign-ins.

A user session reads the local role and disabled state on each request.
A new sign-in without a role ends the person's sessions. Provider removal
alone can take 12 hours to take effect. Disable the person locally for
immediate revocation. Step-up requires the same issuer and subject and an
authentication time from 300 seconds ago to 60 seconds ahead. Sign-in uses the same time limits to confirm a session. A missing or
out-of-window `auth_time` allows sign-in but leaves the session unconfirmed.
The API omits query strings from request logs. Configure upstream logs to omit
callback queries and cookies as well.

The console never stores a key. Signing in (`POST /api/v1/auth/login`,
10 attempts a minute per address) exchanges an access key or the admin
token for a session:

- The cookie is `f0_session=<32 random bytes, base64url>; HttpOnly;
  SameSite=Strict; Path=/api; Max-Age=43200`, with `Secure` when the
  request arrived over HTTPS. Behind a proxy, HTTPS is known from
  `X-Forwarded-Proto`, believed only from an address in
  `F0_TRUSTED_PROXIES`. The private console (plain HTTP on loopback,
  reached through an SSH tunnel) therefore gets no `Secure` attribute.
- The server stores only the SHA-256 of the session id, with its owner, its times, the address and the user agent.
- A session lasts 12 hours from sign-in, with no idle timeout (the console
  polls, so an idle timer would never fire).
- The key is read on every request: its expiry and its revocation take
  effect at once, and revoking it deletes its sessions. No route changes a
  key's role; to change someone's role, create a new key and revoke the
  old one. A session opened with the admin token ends when
  `F0_ADMIN_TOKEN` changes.
- Signing out deletes the session and clears the cookie. Expired sessions
  are deleted by the hourly retention sweep.
- A console that stored a key in `localStorage` before this release
  removes it and attempts sign-in once, subject to the key sign-in policy.

**Cross-site requests.** A request authenticated by the cookie, with a
method other than `GET` or `HEAD`, is refused with `403 cross_site` unless
`Sec-Fetch-Site` is `same-origin`, or, when the browser sent no
`Sec-Fetch-Site`, `Origin` names the request's own host (behind a trusted
proxy, the host in `X-Forwarded-Host`). Requests that carry a bearer
credential are not subject to this rule: a browser never adds one by
itself.

### Step-up for reveals

A session lasts 12 hours, so a browser left signed in, or a stolen
session cookie, would otherwise reveal secrets all day. Seven routes
declare `stepUp: true`, enforced by the access hook
(`apps/api/src/route-access.ts`): the four that
show a secret, `POST /api/v1/incidents/:id/reveal` (captured credentials),
`POST /api/v1/breadcrumbs/:id/reveal` (a breadcrumb's password) and a
cloud decoy's `GET /api/v1/tokens/:id/cloud/module` and
`GET /api/v1/tokens/:id/cloud/credentials` (with their `HEAD` routes), and
three that reveal by another road: `POST /api/v1/auth/keys`, because a new
key is a bearer that is never asked,
`POST /api/v1/agents/:id/reenroll`, because the key the next enrollment
takes receives the agent's delivered breadcrumbs, passwords included
(asked for every agent, whatever it holds today), and
`POST /api/v1/agents/:id/approve`, because an approved agent's next
heartbeat receives them (asked for every agent too). On those routes a
session principal is let through only within 5 minutes
(`STEP_UP_WINDOW_MS`) of confirmation. For an OIDC session, a stale confirmation
returns `401 step_up_required`. Confirm with the same provider account
and repeat the action. The key confirmation endpoint rejects a provider
session with `400 step_up_via_provider`.

For a key session, signing in confirms the key. After that, `POST /api/v1/auth/step-up` with `{"key": "<the key>"}` confirms it
again. Otherwise the route answers
`401 {"error":"step_up_required","message":"Confirm your access key to continue: this session last confirmed it more than 5 minutes ago."}`
after the permission and cross-site checks, and the console asks for the
key, confirms it and tries the request once more.

- The step-up route needs the live session's cookie, a same-origin request
  (`403 cross_site` otherwise), and the very key the session was opened
  with, or the admin token for a session opened with it: another key, even
  of the same role, answers `401 step_up_failed`. It is limited to 10 a
  minute per address. It compares the key only with the session's own
  (in constant time, so it looks up no other key and records no use of
  one) and drops it: no audit row, log line or answer holds it.
- A confirmation time that is missing (a session opened before this
  release), does not parse, or lies ahead of the clock is no confirmation:
  the session is asked. A step-up never lengthens the session.
- A request with a bearer key (scripts, the MCP server) and open mode's
  anonymous admin are never asked: the bearer is the key.
- Reading the bootstrap enrollment token (`GET /api/v1/agent-bootstrap`)
  is not asked: an agent it enrolls is a new one, which holds no
  breadcrumb, and it cannot take over an enrolled host unless a
  re-enrollment window, itself asked for above, is open. With
  `F0_ENROLL_APPROVAL=required` an agent it enrolls also waits for an
  approval, itself asked for above.
- A console tab of an earlier release takes `step_up_required` as any
  `401` and shows the sign-in screen; signing in again confirms the new
  session.

## Audit log

The audit log is a table in the API's database. Each row holds the time,
the actor (kind `key`, `env_admin`, `agent`, `system` or `anonymous`, with
its id, label and role), the action, the target, the source address, the
outcome (`ok`, `denied`, `error`) and a detail object. A detail whose JSON
is over 4 KiB is stored as `{"truncated": true, "bytes": <size>}`, so no
request can grow the table by more than that a row.

**Recorded:**

- every request a console principal (an access key, a session, the admin
  token, or open mode's anonymous admin) makes to a route that needs a
  permission other than `read`, whatever the method, with its outcome;
  `POST /api/v1/incidents` writes its own rows instead (below);
- every `403`, including refusal of access-key sign-in when disabled;
- sign-in, failed sign-in (including a fixed reason for OIDC), sign-out, key created, key
  revoked, and a use of an expired key (once an hour per key);
- every credential reveal (the names revealed, never a value), every view
  of the bootstrap enrollment token, and every read of the audit log
  itself. A reveal's row is written before the values are sent: when it
  cannot be written, the reveal answers `500 audit_unavailable` and sends
  no value;
- a channel edit, with the names of the config fields that changed (never
  a value) and whether the destination changed;
- user listing, disable, enable and ending sessions. Unmapped sign-in
  details retain up to 256 characters each of issuer and subject locally.
  The audit API exposes only the reason from these details.
- an incident posted by hand with a user session, console key or the admin token;
- an agent enrolled (with whether it waits for approval), an enrollment
  refused, an agent report refused (but for `403 agent_pending`, below),
  an agent approved or rejected (`agent.approve`, with its enrollment
  token, whether it re-enrolled and the breadcrumbs its approval sends;
  `agent.reject`, and an agent retired, `agent.revoke`, each with the
  host's name, the enrollment token it came in with and the breadcrumbs
  it orphaned), and an enrollment
  token's approval switched (`enrollment_token.update`, from and to);
- an agent's sensors saved, with the version saved from and to and how
  many sensors were kept, changed, added and removed, and an agent group
  created, changed, deleted, or its members added or removed
  (`agent_group.create`, `.update`, `.delete`, `.members_add`,
  `.member_remove`: the sensors' count, how many are enabled, kinds and
  token ids, the version, for a save how many profile sensors it removed
  and disabled, how many members changed and up to 64 of their ids, for a
  member removal the member and how many of its rows went, never a
  file's content);
- a breadcrumb planted, retired, abandoned or its password revealed
  (`breadcrumb.plant`, `.retire`, `.abandon`, `.reveal`; a reveal's row,
  written first as for a credential reveal, never holds the password),
  and each change of a breadcrumb's state that its agent reports
  (`breadcrumb.state`, below);
- a token's tags, owner, placement or review date changed
  (`token.update`, naming the fields that changed and the tags added and
  removed, never the owner or placement text) and tags changed on many at
  once (`token.bulk_tags`, the count and the tags);
- an incident group acknowledged (`incident_group.ack`,
  `incident_group.bulk_ack`, with the count acknowledged and the `through`
  bound) or its notes written (`incident_group.notes`);
- a known network created, changed or deleted (`known_network.create`,
  `.update`, `.delete`, with its network and label; an edit that changes
  nothing writes no row), and a suppression created, changed or ended
  (`suppression.create`, `.update`, `.end`, with its network, its window
  on a create, and the fields changed and its end on an edit; every edit
  is a change, recorded and announced);
- a step-up (`auth.step_up`), a refused one (`auth.step_up_failed`), and a
  request refused with `401 step_up_required` (the route's own action,
  outcome `denied`, reason `step_up`); none holds the key;
- start-up events: open mode in effect, plaintext mode in effect, secrets
  sealed, master key rotated, breadcrumb passwords keyed again
  (`system.breadcrumb_keys_rekeyed`); and each retention run that deleted
  anything.

**Not recorded:** other reads; a request refused with `401` (no
credential, or one that names nothing), apart from a failed sign-in,
an expired key's use once an hour, and a refused or required step-up; the gateway's forwarded events and
agents' reports and heartbeats one by one (they are not administrative
actions, and would flood the table); the report of an agent waiting for
approval, answered `403 agent_pending` (the one `403` not recorded: the
API logs a count of them at most once a minute, and the agent sends them
again once approved); incidents posted in open mode. A row
never holds a request body or a secret.

Refusals that a caller can repeat at will are bounded so they cannot flood
the table: a refused agent report writes at most one row a minute per
agent and token, and five a minute per agent; a refused enrollment at most
one a minute per address and hostname, and five a minute per address. The
next row written carries `suppressed: <n>`, the number of refusals that
got none. An agent drives a breadcrumb's state, so `breadcrumb.state` is
bounded the same way: a change of state gets a row when none was written
for that breadcrumb in the last minute, a change of its error text alone
when none was in the last 10 minutes, and each row counts the changes it
stands for (`suppressed`, `errorSuppressed`). A change held back is kept
in memory and written later (by the next heartbeat, a timer, or a clean
shutdown), so the last state reached is in the log unless the API is
killed before then (`apps/api/src/breadcrumbs/deliver.ts`).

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
| `breadcrumbs.password`, `breadcrumbs.content` | A breadcrumb's password and the file rendered for it, which holds the password ([Breadcrumbs](#breadcrumbs)) |
| `cloud_decoys.ingest_secret`, `cloud_decoys.key_secret` | A cloud decoy's ingest secret, which its cloud presents with each event, and the secret of the key pasted back after its module was applied ([Cloud decoys](#cloud-decoys)) |

In plaintext mode every value in this table is stored in clear: the
signing keys, the channel credentials, the captured credentials, every
breadcrumb's password and file, and every cloud decoy's two secrets.

Access keys, agent keys, enrollment tokens and session ids are stored as
SHA-256 hashes; the server never needs them back.

A breadcrumb's password is also stored as an HMAC-SHA256, so that ingest
can find the breadcrumb a captured password belongs to without opening
every sealed one. With a master key, the HMAC key is derived from it
(HKDF-SHA256) and never stored; in plaintext mode it is 32 random bytes in
`pipeline_state` (`breadcrumbs:hmac_key`), deleted at the first start with
a master key. At every start, rows HMAC'd under another key (after a
rotation, or once a key is set) are opened and HMAC'd again, 500 a
transaction, resumed by the next start if interrupted, and recorded as
`system.breadcrumb_keys_rekeyed`; up to 10,000 rows a start are also
checked, and one that no longer opens or matches is marked and named in
a warning (`apps/api/src/breadcrumbs/store.ts`, `keys.ts`). Run one API
process per database: a second process with another master key HMACs the
rows again under its own key at its start, and the first then matches
none of them (it logs a warning that says so).

**Channel secrets are write-only and cannot be redirected.** No route
returns a channel's `secret`, `smtp_pass` or `password`: they read `•••`.
An edit that keeps a stored secret (one not entered again in the same
request) may not change where the channel sends, which is the URL's
scheme, host, port and path for a webhook, Elasticsearch or Loki channel
and the SMTP host and port for email; nor may it switch a webhook from
HMAC to legacy signing, which sends the secret itself. The API answers
`400 secret_required` and changes nothing. Otherwise a user with
`channels:write` could point a channel at a server of their own and
receive the secret they were never shown. A channel's `url` is returned
whole only to a role with `channels:write` (operator, admin): a viewer or
analyst reads its scheme, host and port followed by `/…`, because for an
incoming webhook the rest of the URL is the credential. Host fields that
are not secrets (`smtp_host`, a syslog `host`) are shown to every role.

**How.** `F0_MASTER_KEY` (32 bytes, base64), or `F0_MASTER_KEY_FILE` naming
a file that holds it, is the key-encryption key. It never enters the
database. It wraps random 32-byte data keys stored in the `data_keys`
table, and values are sealed with a data key as
`f0enc:v1:<data key id>:<nonce>:<ciphertext and tag>` (base64url parts):
AES-256-GCM with a random 96-bit nonce per value, and additional data
`<table>.<column>:<row id>`, so a sealed value moved to another row or
column does not open. SQLite runs with `secure_delete` on, so deleted
values are overwritten in the file from then on; what a version before
that setting deleted is removed by the one compaction of rule 1.

**Start-up rules:**

1. A master key and no data key yet (the first start with a master key):
   the API creates one and, in the same transaction, marks the database
   for one compaction.
2. A master key: the API seals every listed value that is still plaintext,
   in batches, before it listens. If it sealed anything, or this is the
   first start with a master key, it then compacts the whole database file
   (`VACUUM` and a truncating WAL checkpoint) so no old plaintext copy
   stays in it: neither the values just sealed nor secrets deleted earlier
   (a removed channel, a deleted release key), which an earlier version
   left in the pages it freed. On the first start with a key this happens
   even when nothing was left to seal. Until it has succeeded,
   `GET /api/v1/status` shows administrators `secretsScrubPending`, and it
   is tried again at every start. The checkpoint does not wait for a
   reader: when one holds a snapshot (an `f0-backup` copying), the
   `VACUUM` is done and the checkpoint alone is retried by the background
   worker every minute, unless a value was replaced since, which owes the
   next start a whole compaction.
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
honeypot's attempted password, a password given to `sudo`, `su`,
`passwd` or `chpasswd` in its emulated shell, and the passwords masked in a
shell `command` event, one per line) and `hashcat` (the NTLM
response line the SMB, SMB1 and RDP honeypots build, which also carries
legacy SMB1 password bytes). The list is kept in `packages/shared/src/security.ts` and in the
agent's `agent/internal/sensors/captured.go`; an agent test fails when a
sensor emits a credential-like field that is not on the list.

**At ingest**, for every event whatever its sender, the API removes those
two fields from `event.detail` and stores their values in the vault table
`incident_secrets`, sealed under the master key when there is one. The
event keeps `captured: [{ name, length }]`. A `captured` list the sender
supplied is dropped first, with one exception: from an agent key only, an
entry `{ name, length, lost: true }` for one of the two fields is kept (the
first for each name, a length of at most 128 KiB, anything else in it
dropped). It is how an agent says it captured a value it can no longer
send ([below](#known-limits)); it is stored and shown as sent, reveals
nothing, and proves nothing. A value present in the event takes its place.
The stored incident, its alert payload on every
channel, the incident search, every read route and every MCP tool
therefore see only the redacted event.

**Reveal** is the one way a value leaves the API:
`POST /api/v1/incidents/:id/reveal` (`credentials:reveal`: the analyst and
admin roles). It is audited as `credential.reveal` with the names
revealed, and the audit row is written first: a reveal that cannot be
recorded answers `500 audit_unavailable` and returns nothing. It is
limited to 30 a minute per principal, and answered with
`cache-control: no-store`. It answers `410` once the values have expired;
a partial answer names the expired entries. No MCP tool reveals a
credential. A console session must have been confirmed within the last
5 minutes (see "Step-up for reveals"). The console shows a value only
while the incident panel is open and never writes it to browser storage.

**Retention.** An hourly sweep, first run right after start, deletes:

| Setting | Default | Deletes |
|---|---|---|
| `F0_CREDENTIAL_RETENTION_DAYS` | `30` | Captured values older than that; the incident keeps each entry, marked `expired: true` |
| `F0_INCIDENT_RETENTION_DAYS` | `0` (keep) | Incidents received longer ago than that, with their alerts and captured values, except one with an alert still being delivered |
| `F0_AUDIT_RETENTION_DAYS` | `365` | Audit rows older than that |

`0` keeps. A value that is not a whole number of days, zero or more
(`30d`, `-1`), stops the API at start with
`<variable> must be a whole number of days, 0 or more (0 keeps everything).`
The settings are read when the API starts, so turning incident retention
on takes a restart, and the sweep that runs on the first worker tick after
that start deletes every overdue incident in one run; nothing can bring
them back, so take a backup first.
Expired sessions are deleted by the same sweep.

**Incidents stored before this release** are converted in the background,
500 rows a pass, and redacted on every read until then. Since this
release the API refuses a report whose `detail` is not an object
(`400 detail must be an object`), so every newly stored event has its
credential fields split out. Two kinds of older row are not converted
and keep what they hold in the database file until incident retention
(off by default) or deleting their token removes them: an event that is
not JSON, which the API logs once by id, never its content
(`Vault backfill: incidents row <id> was left as it was (its event is not JSON).`),
and an event whose `detail` is not an object (an array, a string,
`null`), which is not logged. The API has always stored events as JSON,
so the first kind comes only from a change made to the database by hand.
The agent and the gateway never send the second: only a caller that
posted to the API directly, with an agent key, an admin or operator key,
the admin token or the internal secret, could have stored one, so an
ordinary install is unlikely to hold either. Use [f0-backup](OPERATIONS.md#backups) to take a
verified copy. Transfer it to a private directory off the server and
name the copy `f0_deception.db`. Run this read-only query there.
Never run it on the live file.

```sh
sqlite3 -readonly f0_deception.db "SELECT id, received_at FROM incidents WHERE CASE WHEN json_valid(event) THEN json_type(event, '\$.detail') <> 'object' ELSE 1 END"
```

No
route deletes a single incident: deleting its token permanently
(`DELETE /api/v1/tokens/<id>?hard=true`) removes it with the token's whole
history, and otherwise it has to be deleted in the database by hand.

**Not vaulted:**

- What an SSH intruder types as commands after signing in, and usernames
  from every honeypot. A command is evidence and is stored as typed, so a
  credential typed as a command's argument (`mysql -pX`, `sshpass -p X`)
  is readable by every role that can read incidents. The one exception is
  a password a command line hands to `sudo -S`, `passwd` or `chpasswd`
  through a pipe, a here-string or a here-document: it is replaced by
  `********` in the report of the command that delivered it (its text,
  its `targets` and its `target_hosts`), which is marked `masked: true`
  and carries the masked values in its own `password` field, which goes
  to the vault. A value is masked only when that field carries it (each
  value at most 512 bytes, 4 KiB together): one that does not fit is left
  as typed, readable as the command is, and counted in
  `passwords_left_out`. The agent's log masks them all. The first 9
  passwords of a session are also reported as `sudo_password`; one a
  command delivers after those is captured only through its command's
  `password`, and one typed at a prompt after those is not captured. A
  session sends at most 64 reports and is then dropped, so no password is
  acted on unreported. The same text in another command is not masked. The `http_login` honeypot reports the password's length
  only.
- What the gateway records about a request to a token: the path and query,
  and up to 32 request headers (an `Authorization` or `Cookie` header a
  client sends to a token URL included), each cut to 1 024 characters.
- The agent's on-disk spool, which holds each trigger until it is sent,
  usernames and commands included. The two captured fields never reach
  it: an agent of this release writes their names and lengths only and
  holds the values in memory until the console has the event
  (`agent/internal/spool/held.go`). An agent of an earlier release writes
  the values too, and its deleted or rewritten files can stay in the
  disk's free blocks ([Known limits](#known-limits)).

## Breadcrumbs

A breadcrumb is a file planted on an enrolled host that names a honeypot
and carries a credential made for that breadcrumb alone. Someone with
`agents:write` plants one (`POST /api/v1/agents/:id/breadcrumbs`): one of
four kinds (`ssh_config`, `rdp_file`, `credentials_note`, `script`), a
path on the planting agent's host, and a target, which is a honeypot
sensor of an enrolled agent named by the sensor's token id. The request
has no password field: the API draws the password (`crypto.randomInt`;
every password style carries at least 64 bits, which a test holds it to)
and renders the file once, at plant time. The file is stored with the
password (`breadcrumbs.content`), both sealed when a master key is set
and in clear otherwise, and delivery sends those bytes and
never renders again. An `.rdp` file carries no password: it names the
target and the user name only. Among breadcrumbs that are not final, a
target has each user name once. Two more kinds, `aws_profile` and
`azure_profile`, carry a cloud decoy's key instead, point at no honeypot,
and are linked by the cloud's own report of the key's use, not by a
password ([Cloud decoys](#cloud-decoys)); what follows is about the four
sensor kinds unless it says otherwise.

**Attribution.** At ingest, after the vault split and with the captured
values still in memory, the API asks which breadcrumb a captured
credential came from (`apps/api/src/breadcrumbs/attribute.ts`). It asks
only for an event posted with an agent key: a console key or the gateway
gets no attribution, so neither can use ingest to test a guess against
the breadcrumbs' passwords. The link is by proof of the password, never
by what the client claims:

1. A clear-text password (an SSH login, a password given to the shell's
   `sudo`): one HMAC and one indexed lookup, against breadcrumbs in any
   state.
2. An NTLM response (SMB, RDP): the breadcrumbs planted with the user name
   the client sent, at most 16: those planted for this honeypot first,
   then those not in a final state, then the newest; each one's password
   is opened inside the store and the response checked against it. When
   the name could be a breadcrumb's, exactly 16 checks are made, however
   many breadcrumbs have it.
3. Otherwise, a user name the client sent, on this incident's own token:
   the breadcrumb planted for that target under that name, a `likely`
   link.

A proof (1 or 2) makes the incident `critical`, whichever honeypot it
was used on (`onTarget` says whether it was the breadcrumb's target). A
user name alone leaves the sensor's severity. A value the agent captured
but lost before sending it (an entry marked `lost`, above) is no proof:
nothing is compared, and the user name gives at most a `likely` link,
whose `passwordCheck` says nothing was captured. The link is stored with
the incident (`breadcrumb`: the breadcrumb's id, kind and planting host,
`match`, `proof`, `confidence`, `ambiguous`, its state, `onTarget`, and
for a user-name link `passwordCheck`: whether a captured password was
compared with the breadcrumb's and did not match, nothing was captured,
or it could not be compared) and carried by every alert; it never holds a password, a hash line or an
HMAC. The first proof of a breadcrumb's password on a token in an hour
alerts whatever the throttle holds; a user-name link is throttled like
any other hit, so a spray of common names cannot page the operator with
the planting host's name. A cloud breadcrumb is never a candidate for
any of the three: its row holds a generated password that appears in no
file, and its profile name is no user name a honeypot is sent.

**Who can read a breadcrumb's password.** In the console, only through
`POST /api/v1/breadcrumbs/:id/reveal` (`credentials:reveal`), which is
audited before the value is sent (`500 audit_unavailable` and nothing
when it cannot be), answered with `cache-control: no-store`, and limited
to 30 a minute per principal together with the incident reveal; like it,
it asks a console session to have been confirmed within the last 5
minutes ("Step-up for reveals"). For a cloud breadcrumb the reveal
answers the cloud key's secret in the same field, read from the cloud
decoy's sealed row. No list,
plant answer, MCP tool or alert carries it. The breadcrumbs table is
defined, read and written only in `apps/api/src/breadcrumbs/store.ts`; its
readers return no password, HMAC, key id or file, except the reveal's
read and the heartbeat's delivery of an agent's own files, and a test
holds those to their one caller each. On the host the file holds the
password in clear, by design, and it travels to the planting agent in
its heartbeat answers: whoever holds that agent's key receives it.
Opening the re-enrollment window of an agent that is delivered
breadcrumbs therefore needs `credentials:reveal` as well
(`403 breadcrumbs_delivered` otherwise), opening any agent's window asks a
console session for a step-up, and a plant is refused while a window is
open (`409 reenroll_open`). Approving an agent that waits for approval
(enrolled or re-enrolled with a token that holds its agents) is the same
kind of act and has the same two rules: a step-up for a console session,
and `credentials:reveal` when the agent is delivered breadcrumbs
(`403 breadcrumbs_delivered`); a breadcrumb is not planted on an agent
that waits (`409 agent_pending`). What that does not cover:

- After someone with `credentials:reveal` opens a window, whoever enrolls
  first under that host name within the hour receives the files: anyone
  holding an enrollment token that approves automatically. Under one that
  holds its agents, the files go only once someone approves that
  enrollment, so the approver, not the window, decides who receives them.
- Someone who re-enrolls an agent before anything is planted on it holds
  its key, and receives what is planted on that agent later (once
  approved, under a token that holds its agents).
- Someone with `agents:write` who can also enroll an agent can plant on
  an agent of their own and read those files.

Whoever can enroll or re-enroll agents is trusted with the content of
what is planted on them, as with the hosts themselves.

**Lifecycle.** Retiring a breadcrumb sends its agent a removal; the agent
removes the file only when it created it and it is unchanged
([What the console can make an agent write](#what-the-console-can-make-an-agent-write)).
A removal the agent refuses leaves the breadcrumb `retire_refused`, which
an operator may abandon: the file stays on the host. A `retiring` one may
be abandoned too, for an agent that will never answer (a host that is
gone): the file may still be on the host, and a removal result that comes
later is ignored. Deleting the planting
agent leaves its breadcrumbs `orphaned`: their files stay on the host, no
agent can remove them, and they still attribute. Each breadcrumb reports
reads of its file on a reference token of its own (type `honeypot`),
bound to the planting agent.

## Cloud decoys

An `aws_keys` or `azure_config` token is a real key, made in the
operator's own AWS account or Entra ID tenant, that may do nothing, and
whose use the cloud itself reports. The product creates nothing in a
cloud, holds no credential of the account or tenant, and makes no request
to a cloud provider: it writes a Terraform module, the operator applies it
with their own credentials, and pastes back the key it made. Until then
the decoy is `not_armed` and has no key to plant
(`apps/api/src/routes/cloud.ts`, `packages/tokens-core/src/cloud-modules.ts`).

**Setting one up.**

- `GET /api/v1/tokens/:id/cloud/module` answers the module (`main.tf`).
  The first fetch draws the token's ingest secret (32 bytes from the
  CSPRNG, base64url), which the module carries: AWS in the EventBridge
  connection's `x-api-key` header, Azure as the last path segment of the
  action group's webhook. It is refused `409 gateway_origin_not_https`
  unless `F0_GATEWAY_ORIGIN` is a bare `https` origin, with no path, query
  or credentials (EventBridge and Azure Monitor post to `https` only, and a
  gateway behind a path prefix is not supported), and `409
  gateway_origin_not_token_domain` unless that origin's host is one of
  `F0_TOKEN_DOMAINS` exactly: the gateway answers a cloud path only there
  (a name below a token domain is taken for a token id, any other host is
  answered `421`), and the cloud retries neither answer, so every event
  would be lost.
- `POST /api/v1/tokens/:id/cloud/arm` stores the key the module output
  (AWS access key id and secret; Azure tenant id, client id and client
  secret). The key is checked by its shape alone (`400 invalid_key` names
  the field and the shape, never the value); nothing contacts the
  provider. Arming is refused, as the module is, unless the gateway origin
  is a bare `https` origin on a token domain. Re-arming replaces the key,
  and is refused `409 key_in_use` while a breadcrumb holds the token (One
  key, one place, below).
- `GET /api/v1/tokens/:id/cloud/credentials` answers the armed key's
  credentials file (`credentials` or `.env`), `409 not_armed` before
  arming.

Each answers `400 not_cloud_token` for a token of another type.

The two downloads carry a secret and need `credentials:reveal` and
`tokens:write`; arming needs `tokens:write`. The downloads are answered
with `cache-control: no-store`, are limited to 30 a minute per principal
together with the reveals, and are audited before they are sent
(`token.cloud_module`, `token.cloud_credentials`; `500 audit_unavailable`
and nothing when the row cannot be written). Arming is audited as
`token.cloud_arm` with the provider, the key id and whether it was a
re-arm. No audit row holds a secret. A revoked token is refused all three
(`409 token_inactive`); a paused one is not. A token's answers carry
`cloud`: the provider, `not_armed` or `armed`, the key id, when it was
armed and the breadcrumb that carries it, never a secret.

**What each module makes.** AWS (provider 5.27 or later, the `aws`
partition only): an IAM user whose one inline policy denies every action
on every resource, its access key, and EventBridge rules in state
`ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` that match the user's
CloudTrail events, by its ARN or its key id, in the module's region and,
unless that is `us-east-1`, a second set in `us-east-1`, where CloudTrail
records IAM calls and calls to STS's global endpoint; an API destination
posts each match to `<gateway>/<token id>/aws` at most 5 times a second.
It needs a CloudTrail trail that logs read and write management events in
every region, global service events included. Azure (`azurerm` 4.11 or
later, `azuread` 3.0 or later): an application and service principal with
no role and no API permission and a client secret valid until 2099, a Log
Analytics workspace that receives the tenant's service principal sign-in
logs through a diagnostic setting, and a scheduled query alert, every five
minutes, on sign-ins of that application, whose action group posts to
`<gateway>/<token id>/azure/<ingest secret>`. It needs Entra ID P1 or P2,
the Security Administrator role for the tenant's diagnostic setting, and
Contributor on the subscription. Each module's header states what it
reports, what it costs and what its state file holds.

**What reaches the gateway.** The gateway reads a request body on these
two paths alone ([Edge rules](#edge-rules-and-how-each-is-enforced)),
takes a fixed list of fields from it, and forwards the presented secret
in `detail.cloud_secret`, never in the path or the headers.
`detail.cloud.body` says what became of the body: `read`; `none`, no body
was read (a `GET`); `too_large`, over 256 KiB; `not_json`; `incomplete`,
it did not arrive whole in time, or was not read because the gateway was
reading as many as it may. Any path whose second segment is `aws` or `azure` is
forwarded cut to its first two segments, so a mis-shaped URL does not put
the secret in `http.path`.

**What ingest decides.**

- The secret is compared with the token's ingest secret inside
  `apps/api/src/cloud/store.ts`, in constant time, and only for an event
  posted by the gateway; for any other caller (a console key, an agent,
  open mode) it is `not_checked`. A token whose module was never fetched
  has no secret to match.
- A matched secret makes the incident `critical`, `event: key_used`; any
  other request on those paths is a `low` `probe`. `detail.secret` says
  which: `matched`; `wrong`, a secret was presented and it is not this
  token's; `absent`, no secret was presented; `not_checked`, only the
  gateway's own events are checked. An agent's event on a cloud token is
  never a `key_used`: it keeps the agent's severity, up to `high`.
- `detail.cloud_secret`, and an `x-api-key` header in any letter case, are
  dropped from every event, whatever its token or sender, before it is
  stored: they are not vaulted, not listed in `captured`, and redacted in
  an older stored event on read and in the search.
- On a `key_used` the source is the caller's address the cloud event
  states (CloudTrail `sourceIPAddress`, the sign-in's `IPAddress`) when it
  is an IP literal with no zone id, and otherwise none; the gateway's
  address is kept as `detail.cloud.forwarder`. The incident's time is the
  event's own, within the window ingest trusts (7 days back, 5 minutes
  ahead). `keyMatches` says whether the event named the armed key id;
  `false` is the case of temporary credentials the key obtained
  (`sts:GetSessionToken`), not of another key.
- A verified event the cloud delivers again is recorded once: AWS by the
  CloudTrail `eventID`, Azure by the sign-in's application id, time,
  address and result (`200 duplicate`, `cloud_event_keys`, a SHA-256 of
  those fields). A probe is never de-duplicated on these fields, and a
  verified event without them is always recorded.
- A probe's `detail.cloud` fields are what the sender wrote, never
  established. A `key_used` with `secret: matched` was presented with the
  token's ingest secret: the provider's event, or a forgery by whoever
  holds that secret ([Known limits](#known-limits)). The MCP server's
  instructions say a probe's cloud fields are only claimed.

**Alerts.** A `key_used` alerts whatever the throttle holds, once per
source (an IPv6 address counts by its /64; an event with no stated
address is one source) per hour, for at most
`KEY_USED_FORCED_PER_HOUR` (10) per token in an hour, counted by when
the uses were received. Past that, a use is throttled like any other hit
and reported in the token's digest, whose top sources are ranked by
severity before count (`apps/api/src/alerts/pipeline.ts`). The email,
syslog and Loki text of a cloud token's incident carries one line,
`Cloud event: …`, and the Elasticsearch document a `cloud_summary` field:
for a `key_used` the call (AWS `eventName` on `eventSource`; the Azure
resource signed in to), the caller's address or "not stated", and whether
the key id was the armed one; for a probe a fixed sentence, nothing taken
from what the request carries (`apps/api/src/alerts/render.ts`,
`cloudSummary`). A missing source address reads "not stated" in every
text channel ([`docs/ALERTING.md`](ALERTING.md)).

**Cloud breadcrumbs.** An `aws_profile` or `azure_profile` breadcrumb
plants an armed cloud token's credentials file on an enrolled host, as
any breadcrumb's file is planted (create-only, through the host writer).
The plant names the cloud token (`cloudTokenId`), which must exist, be of
the kind's provider and be active (`400 cloud_token_invalid`), and be
armed (`409 cloud_not_armed`). The
profile is never `default`, in any letter case, for any caller: an AWS or
Azure command-line tool or SDK on that host would use it without being
asked, and a real user's own calls would raise `key_used`. A file named
`config` directly in a `.aws` directory is refused for every file the
console writes, since a `credential_process` line there names a command
the AWS tools run, and so is anything in `.aws/cli` (a `!` alias runs a
shell command, and plugins load code), `.azure/cliextensions` (Python
the Azure CLI loads), or a file named `config` directly in a `.azure`
directory (its `[extension] dev_sources` names more directories the Azure
CLI loads extensions from): each would run code or a command on the next
call of that tool. A planted `aws_profile` file always carries a `region` line
naming the module's region, which steers a thief's calls into the region
the module watches. The first path the console suggests is
`~/.aws/credentials`, which is refused `exists_not_ours` (nothing written)
where a file is already there. A `key_used` on a token a breadcrumb
holds is linked to that breadcrumb (`match: key`, `proof: cloud_key`),
in whatever state it is, and the alert names the planting host. The
breadcrumbs list shows a cloud breadcrumb with no target and with its
cloud token's status: `active`, `paused`, `revoked`, or `missing` once the
token was deleted.

**One key, one place.** One armed key is never both served as a decoy
file and carried by a breadcrumb, so that the link names the only host the
key was put on. Refused `409 cloud_token_in_use`, each with its own
message: saving a sensor whose decoy file names a token a breadcrumb
holds; planting a breadcrumb on a token any agent's sensor names as a
decoy file; and planting one on a token whose armed key a decoy file was
ever served with (a heartbeat answer carried the file's bytes to an agent),
even after that file was removed, until the token is armed with a new
key. Re-arming with the same key id and secret keeps the key held. The link
goes by the cloud token, not by the key id: after a new key is armed, a
use of the earlier key (if it still works in the cloud account) is linked
to the token's breadcrumb, if it has one, and says the call was made with
another key id. Deactivate or delete a replaced key in the cloud
account. A token
saved in a sensor and never delivered (not armed, or never fetched) was
not served. Each check runs in the transaction of the write it guards. A breadcrumb holds its cloud token from the plant on, and while it
does, another plant on the token is refused `409 cloud_token_in_use` and
re-arming it `409 key_in_use`. A breadcrumb whose file was written, or was
delivered to the agent and never answered, holds its token for good,
whatever state it ends in; so does one whose refusal text is long enough
to have been cut by the agent (at 500 bytes), since a cut text no longer
proves that nothing was written. One that reached a final state with its file never written
(the agent refused it before writing, or it ended before it was sent)
releases its token for a new plant on any agent or a decoy file: it is
never linked to a use, and its reveal answers `404`. A cloud breadcrumb
not yet planted is not delivered while its cloud token is paused or
revoked (the list says so); a file already planted stays planted and
watched. While a breadcrumb that is not retired, orphaned or abandoned
carries a cloud token, the token's hard delete, alone or in bulk, is
refused `409 cloud_token_planted` (deleting it would leave the key planted
with nothing watching it); a soft revoke is allowed. A hard delete removes
the decoy's row, and both secrets with it, and clears the stored file of
the token's ended breadcrumbs, in the same transaction.

**Not deployed, served once armed.** Deploying a cloud token to an agent
is refused `409 cloud_token_not_deployable`: a deployment's file is
stored in clear, and a breadcrumb keeps the key sealed. A cloud token
named as a decoy file on a share or in the shell is served as its
credentials file once armed; until then it is left out as `not_armed`,
when revoked or paused as `token_inactive`, and when its stored key does
not open as `no_file`, with one warning per token in the API log.

**Who can obtain a key.** The `cloud_decoys` table is defined, read and
written only in `apps/api/src/cloud/store.ts`; its readers return no
secret except three: the module download's (the ingest secret), the
credentials file's (for the credentials download, the decoy files and the
breadcrumb plant) and the breadcrumb reveal's (the key's secret). A
fourth, ingest's comparison, opens the ingest secret and returns only the
verdict. A test holds each of the four to its callers. Through those
routes:

- an analyst with `credentials:reveal` reads a cloud key through the
  breadcrumb reveal, without `tokens:write`;
- whoever has `agents:write` can obtain an armed key without
  `credentials:reveal`, by naming the token as a decoy file on a share (if
  no breadcrumb holds it) or planting it on an agent they enrolled, and
  reading it from there.

Using the key raises `key_used` either way. No MCP tool arms a decoy,
fetches a module, downloads a credentials file or reveals a key;
`list_tokens` shows the cloud status only.

## Active Directory decoys

An `ad_account` token is an account in the operator's own Active
Directory, and a `winlog` sensor on a domain controller reports the
controller's Security log events that name it
([`docs/TOKEN-TYPES.md`](TOKEN-TYPES.md#ad_account),
[`docs/AGENT-GUIDE.md`](AGENT-GUIDE.md#the-winlog-sensor)).

**The product creates nothing in the directory and holds no credential of
it.** The token's files are two PowerShell scripts
(`packages/tokens-core/src/directory-tokens.ts`), which the operator reads
and runs with their own rights. The create script draws the account's
password itself, 40 characters from the system's random number generator,
held only as an array of characters, appends them one at a time to a
secure string by method calls and clears the array: no cmdlet receives the
password, so PowerShell module logging (event 4103, which records the
values a cmdlet is called with) does not record it, and it is never
printed, written or returned. Nobody knows it. The script prints the
new object's GUID and nothing else. The remove script deletes only the
object with the GUID it is given, and only when that object's
`sAMAccountName` is the decoy's; any other is left. It leaves out
`-Recursive` on purpose: an object with children is not removed. Neither script nor the
object it makes names the product or holds the token id; a description is
set only when the operator typed one. A failed create stops with the
cmdlet's error, prints no GUID, and leaves any object it made (for
`asrep`, possibly an enabled account that still requires
pre-authentication) for the operator to find by name.

**What reaches a script.** Every configured value (account name, kind,
SPN, DNS host name, description) passes a strict schema that admits only
the characters a name of its kind needs (`adAccountConfigSchema`,
`packages/shared/src/directory.ts`), and is then written as a
single-quoted literal in which each of PowerShell's five single-quote
characters is doubled and a control character throws (`psLiteral`). A
stored configuration that no longer passes the schema yields no script.

**The sensor's input is an attacker's.** A client chooses the account name
a 4768 or 4625 event logs, in any letter case and form. The sensor parses
each event strictly (no DTD, no entity, a 64 KiB cap, every value cut to
256 bytes), matches names in the agent with ASCII letter case ignored, and
reports every text it takes from an event cut and cleaned of control and
format characters. Nothing read from an event is put in the subscription's
query, run or written anywhere but the spool. The parser is fuzzed in CI
(`FuzzWinlogEvent`).

**Never `critical`.** A `winlog` report is an agent's report, recorded at
most `high` (invariant 12 of `AGENTS.md`); a successful logon as a decoy
is `high`. `critical` stays the API's own verdict on its two proofs
([Breadcrumbs](#breadcrumbs), [Cloud decoys](#cloud-decoys)).

**Binding.** A listed token is bound to the agent only while an enabled
`winlog` sensor of that agent lists it; a save that drops it, disables the
sensor or removes it unbinds it, in the same transaction. An enabled
`winlog` sensor is refused for an agent that is not Windows
(`winlog_windows_only`), and an agent runs one at most
(`winlog_one_per_agent`). An `ad_account` token is never deployed, never a
decoy file and never another sensor's own token; a breadcrumb never
targets a `winlog` sensor. A token any sensor lists, enabled or not, is
not hard-deleted (`409 directory_token_watched`, naming the agents): a
deleted one would still be watched, and the agent's reports of it refused
with a false `agent_report_refused`. An agent re-enrolled on a system that
is not Windows has its `winlog` sensors disabled and its `ad_account`
bindings removed in the enrolment's transaction.

## Agent trust

**Agent events are agent-only.** An event takes the agent path (the
sensor's own severity, no token rule asked) only when the request is
authenticated with an agent key. The same event from the gateway or a
console key is judged by the token's own trigger rules like any other.

**Binding.** An agent may report only a token it was given: one a sensor
of that agent references, one a deployment queued for it carries, one of
its breadcrumbs, or an `ad_account` token an enabled `winlog` sensor of it
lists. Bindings are kept while the agent exists, so a trigger spooled for
a sensor that was since removed still arrives, with one exception: an
`ad_account` token is bound only while an enabled `winlog` sensor of the
agent lists it, so that an agent no longer watching a decoy cannot report
on it, and a report of it still in the spool when it is unbound is
refused. Anything else answers
`422 token_not_assigned`, whether or not the token exists, so the answer
does not reveal which ids exist; a bound token that has since been
hard-deleted is refused the same way, while a revoked or paused one
answers `404`. The agent treats `422` as final and drops the event from
its spool. The refusal is audited and raises `agent_report_refused`, so
hard-deleting a honeypot token while an agent still holds triggers for it
raises a false alarm (`docs/AGENT-GUIDE.md`, "Trigger spool"). Bindings for existing sensors and deployments are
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

**An enrollment goes over https.** The agent refuses to enroll with a
server URL that is not `https://`, unless it is `http://` to its own
loopback address (`127.0.0.0/8`, `::1`, `localhost`), and with one that
holds a user name, a password, a space, a quote, a backslash, a control or
a non-ASCII character (`agent/enrollserver.go`), whether the URL comes from
`--server`, an enrol file or the MSI. It checks before any request and
before touching its state, and the refusal names the rule, never the URL.
So neither the one-time token nor the agent key crosses a network in
clear. An agent enrolled over `http://` to another host before this rule
keeps running, and logs a warning at each start.

**Each flag once.** The URL rule reads `--server` after the command line
is split, so it does not guard how the command line was built. The MSI's
enrolment runs `--package-managed --server "[SERVER]" --enroll-file
"[ENROLL_TOKEN_FILE]"` as SYSTEM, and a `"` in either property closes its quoted argument and
can append flags; Go's flag package keeps a repeated flag's last value,
so an appended `--server` would win over `SERVER`. The guard is the
agent's flag parser (`parseFlags`, `agent/main.go`): on every path it
refuses a flag given twice, in any of its forms, and an argument that is
neither a flag nor a flag's value, with one line that names the flag or
the position, never a value, before it reads an enrol file or its state.
Such an install fails (1603) and enrolls nothing. A flag the command
line does not already hold is refused too: `--enroll` beside
`--enroll-file`, and `--install` and `--uninstall` under
`--package-managed`, which the custom action passes for that reason
(`--package-managed=false` is that flag given twice). What is left is
`--version` (or `-h`), which ends the custom action with exit 0 and
nothing enrolled: the MSI goes on as after an enrolment, so the host has
a service that cannot run and an enrolled marker without a state (Known
limits, "Agent packages") until the MSI is uninstalled and installed
again. That takes an install an administrator or SYSTEM runs with a
property that holds a quote.
CI installs the MSI with an appended `--server` and with an appended
`--install`; each fails (1603), is rolled back and enrolls nothing.

**The enrol file.** A package enrolls from a file the operator's tooling
writes (`/etc/f0-deception-agent/enroll.env` for the deb and rpm, the file
the MSI's `ENROLL_TOKEN_FILE` names), so the token is on no command line.
The agent alone reads it (`agent/enrollfile.go`), as data: `KEY=VALUE`
lines, two known keys, at most 4 KiB, a value taken as written and refused
when it holds a quote, `$`, a backtick, a backslash, whitespace, a control
or a non-ASCII character; no package script sources it. On Unix the agent
reads it only when it is a regular file, not a link, owned by root or the
agent's own account, with no permission for group or others (`0600`). On
Windows its access list is not checked ([Known limits](#known-limits)).
The deb and rpm remove it after a successful enrollment or on a host that
is enrolled already, and keep it after a failure for a retry, with the
mode it was written with (one refused for its mode keeps that mode),
inside `/etc/f0-deception-agent`, which the postinstall makes `0700` root,
so no other account can reach it; the MSI never removes it. No package holds a token, a key or a
server address ([Release supply chain](#release-supply-chain)).

**An enrollment can wait for approval.** Each enrollment token says
whether the agents it enrolls, new or re-enrolled, wait for an operator
(`approval: "required"`) or not (`"auto"`). A managed token is made
`required` unless its maker chooses `auto`, and is switched with
`PATCH /api/v1/enrollment-tokens/:id` (`agents:write`, audited); tokens
made before this release were set `auto` once, at the upgrade. The
bootstrap token follows `F0_ENROLL_APPROVAL`, `auto` by default; a value
other than `required` or `auto` stops the API at start, so a typo cannot
decide it. An agent that waits is `pending`, and is given nothing: its
heartbeat answer carries no sensor, deployment or removal, the sensor
states, breadcrumb states, deployment results and removal results it
reports are not applied, its reports are answered `403 agent_pending` (the agent keeps
them in its spool), and a deployment or a breadcrumb for it is refused
`409 agent_pending`. Detection stops only on the host that enrolled: a
pending re-enrollment leaves every other agent as it was. Someone with
`agents:write` approves it (`POST /api/v1/agents/:id/approve`, audited,
with a step-up for a console session and `credentials:reveal` when the
agent is delivered breadcrumbs, [Breadcrumbs](#breadcrumbs)) or rejects
it (`POST /api/v1/agents/:id/reject`, audited), which deletes it as
retiring does: a re-enrolled agent's breadcrumbs are then `orphaned`.
Each waiting agent raises `agent_pending_approval` (medium) at enrollment
and again each hour while it waits, at most 10 an hour across all hosts,
since the host name is chosen by whoever holds the token; the Agents page
lists every one. A pending agent is not watched for silence.

**A group carries sensors only.** An agent belongs to at most one group,
whose profile holds `ssh`, `http_login`, `smb`, `rdp` and `file_watch`
sensors only; planted files, breadcrumbs, deployments and `winlog` stay
on each agent, behind their own rules. A profile is materialised into
each member's sensor rows (`apps/api/src/groups/profile.ts`), so the
heartbeat, the token bindings and every check read one table, and a
profile token is checked as an agent's save checks it. A group save, and
a member add, is checked against every member (a port clash with its own
sensors, its platform for a `file_watch` path, the 64-sensor cap with its
own sensors and active breadcrumbs, a breadcrumb's path, its 4 MiB of
token files) and refused whole, changing nothing on any member, when one
member breaks a rule (`409 member_refused`, naming up to 20). Every save
of an agent's or a group's sensors names the version it was edited from
(`409 sensors_changed` otherwise), so a save cannot overwrite a change
its editor never saw. A token a group's profile names is not
hard-deleted (`409 group_token_in_use`), and a member add checks the
profile's tokens again (`409 profile_token_invalid`). One save stops a
sensor on every member at once, so a group save that removes or disables
a running profile sensor on at least one member, and a member removal
that takes a running group sensor off its host, raise a
`group_sensors_reduced` system alert (high) to every channel that takes
system alerts, past the hourly limit
(`apps/api/src/groups/sensor-changes.ts`); a save that adds, enables or
changes a sensor, or reaches no member, raises nothing.

**Limits on what an agent sends.** `POST /api/v1/incidents` takes at most
128 KiB, a token id of at most 64 characters, and a severity of `low`,
`medium` or `high` (a `critical` from an agent is recorded as `high` and
logged once per agent: only the API raises an incident to `critical`). Within the body, only the fields listed under
[Edge rules](#edge-rules-and-how-each-is-enforced) have caps of their own;
an agent's `detail` is bounded by the 128 KiB alone. Each agent has its own limit of 600 reports a minute.

**Attacker bytes cannot stop the agent.** Every honeypot connection handler
and every sensor's start runs under a panic guard: a panic is logged with
its stack, counted against the sensor, and closes only that connection.
Each TCP honeypot serves at most 128 connections at once and gives each 60
seconds in total; the SSH honeypot has a 30-second idle and a 300-second
total timeout, and an SMB honeypot with a share 300 seconds in total; the
HTTP login honeypot reads at most 64 KiB of form. The parsers the
sensors implement themselves have Go fuzz targets that CI runs for 10
seconds each on every pull request and every push to the default branch
(the SSH protocol and HTTP are parsed by Go libraries and are not fuzzed
here): NTLM
(`FuzzNTLMParse`), DER (`FuzzDER`), SMB framing, SMB1 and SMB2
(`FuzzSMBFraming`, `FuzzSMB1Conn`, `FuzzSMB2Conn`, `FuzzSMB2Session`), RDP
(`FuzzRDPConn`, `FuzzRDPConnectionRequest`, `FuzzTSRequest`,
`FuzzRDPCredSSP`, the last past the TLS layer), the SSH forwarding
requests (`FuzzSSHForwardTarget`), the emulated shell's lines and its line
reader (`FuzzShellLine`, `FuzzShellLineReader`), the decoy files
(`FuzzDecoyFiles`) and the `winlog` sensor's events (`FuzzWinlogEvent`).

**A sensor runs no process and opens no outbound connection.** No sensor
starts a process, dials out, resolves a name or executes what a client
sends; the SSH honeypot's shell renders every answer in memory and refuses
forwarding, agent forwarding, X11 and subsystems, and the SMB share is
read-only, so neither is a stepping stone. Two checks enforce it, over the
non-test files of `agent/internal/sensors`:

- The Semgrep rules, each tested by a fixture and a canary. The first
  three and `sensors-no-dynamic-dll` also cover the host writer and the
  deployments (`agent/internal/hostwrite`, `agent/internal/deploy`); the
  first three also cover the event log binding (`agent/internal/winevt`,
  below).
  `sensors-no-exec-in-handler` refuses calls to `exec.Command`,
  `exec.CommandContext`, `os.StartProcess`, `syscall.Exec`,
  `syscall.ForkExec`, `syscall.StartProcess`, `syscall.CreateProcess`,
  `syscall.CreateProcessAsUser`, `unix.Exec`, `windows.CreateProcess`,
  `windows.CreateProcessAsUser` and `windows.ShellExecute`.
  `sensors-no-outbound-connection` refuses every
  `net.Dial*` and `net.Lookup*`, `tls.Dial`, `tls.DialWithDialer`, any
  `DialContext` call, `http.Get`, `Head`, `Post`, `PostForm` and
  `http.DefaultClient`, a `net` or `http` dialer, resolver, client or
  transport however it is made or held, the packages that send for their
  caller (`net/smtp`, `log/syslog`, `net/rpc`, `net/textproto`), and a
  datagram socket (`net.ListenPacket`, `net.ListenUDP`) or a datagram sent
  to an address of the caller's choosing (`WriteTo`, `WriteToUDP`,
  `WriteMsgUDP`, on anything). `sensors-no-dot-import` refuses
  dot-imports. `sensors-no-dynamic-dll` refuses loading a DLL by name or
  taking a procedure from one, called or held as a function value:
  `NewLazyDLL`, `LoadDLL`, `MustLoadDLL`, `LoadLibrary`, `LoadLibraryEx`,
  `GetProcAddress`, `GetProcAddressByOrdinal`, `GetModuleHandle`,
  `GetModuleHandleEx`, any `NewProc`, `FindProc` or `MustFindProc` but
  `NewProc("ReOpenFile")`, the one procedure in use there (kernel32's;
  the six event log procedures are refused there too), and the
  raw system calls `syscall.Syscall`, `SyscallN`, `Syscall6` to
  `Syscall18` and `RawSyscall(6)`: a function reached by name, or an
  address called directly, would escape every other rule. `shell-no-host-access` refuses, in the shell's files, the
  imports `os`, `path/filepath`, `io/ioutil`, `syscall`,
  `golang.org/x/sys`, `net`, `os/user` and `runtime` (each with its
  sub-packages) and the host's time zone.
- `TestSensorsRunNoProcessAndDialNothing`
  (`agent/internal/sensors/noexec_test.go`) parses the package's source on
  every `go test`, resolving import aliases. It refuses importing
  `os/exec` (so an `exec.Cmd` literal and `exec.Command` alike), `plugin`
  and `net/http/httputil`; any name of package `syscall` except two
  file-time types (so `syscall.StartProcess`, `Exec`, `ForkExec` and
  `Syscall`); `os.StartProcess`; the same dial, lookup, client, dialer and
  resolver names as Semgrep, and `ssh.Dial`; the same mail, syslog, RPC,
  text-protocol and datagram names as Semgrep; dot-imports; and, in the
  shell's files, a subset of the imports `shell-no-host-access` matches
  (`os`, `path/filepath`, `io/ioutil`, `syscall`, `os/user`, `runtime`
  and its sub-packages, and of `net` only `net` and `net/http`, of
  `golang.org/x/sys` only `unix` and `windows`, where Semgrep matches
  every sub-package) and the host's time zone.

The Go test does not refuse `golang.org/x/sys/unix` or
`golang.org/x/sys/windows` outside the shell's files, so only Semgrep's
spelling of `unix.Exec` and `windows.CreateProcess` guards those. Neither
check refuses the
other datagram and packet calls (`net.ListenUnixgram`, `net.ListenIP`,
`net.ListenMulticastUDP`, `net.FilePacketConn`, `WriteToUDPAddrPort`,
`WriteMsgUDPAddrPort`), the sub-packages of `net/rpc`
(`net/rpc/jsonrpc`), a call made through reflection, code in another agent package that a
sensor calls, or what a sensor's third-party libraries do: those remain a
reviewer's obligation. Real clients
(`xfreerdp3`, `smbclient`, `ssh`) are started only by `_test.go` files and
the e2e scripts.

**The event log binding reaches `wevtapi.dll` and nothing else.** The
`winlog` sensor reads the Security log through `agent/internal/winevt`, the
one package of the agent that calls the Windows event log API; the
sensor's own files import that package and no `golang.org/x/sys`. The
binding loads one DLL, `windows.NewLazySystemDLL("wevtapi.dll")` (from
System32), and takes six procedures from it, each once: `EvtSubscribe`,
`EvtNext`, `EvtRender`, `EvtClose`, `EvtCreateBookmark` and
`EvtUpdateBookmark`. It subscribes in the pull model (a signal event,
then `EvtNext` on the agent's own goroutine), with no callback, so no
Windows thread runs the agent's code. Three checks hold it:

- `winevt-no-dynamic-dll` (Semgrep, non-test files of the package): the
  same refusals as `sensors-no-dynamic-dll`, with the six procedures in
  place of `ReOpenFile`, plus `NewCallback` and `NewCallbackCDecl`,
  `reflect`, a `//go:linkname` or `//go:cgo_` directive, any `.Name` or
  `.System` selector, and any mention of `windows.LazyDLL`, `windows.DLL`
  or `windows.Proc`, or of `windows.LazyProc` outside
  `[]*windows.LazyProc{...}`.
- `winevt-only-wevtapi` (Semgrep): `windows.NewLazySystemDLL` anywhere but
  in `windows.NewLazySystemDLL("wevtapi.dll")`.
- `TestTheBindingReachesOnlyWevtapiAndItsSixProcedures`
  (`agent/internal/winevt/guard_test.go`), which parses every `.go` file
  of the package on every `go test`, whatever its build tags, and follows
  import aliases. It is deny-by-default: a selector on the
  `golang.org/x/sys/windows` import may name only 16 identifiers
  (`NewLazySystemDLL`; `CreateEvent`, `ResetEvent`, `CloseHandle`,
  `WaitForSingleObject`, `Handle`, `WAIT_OBJECT_0`, `WAIT_TIMEOUT`;
  `UTF16PtrFromString`; `Errno` and six error codes), plus `LazyProc` as
  the element type of the binding's own list of its procedures. It refuses
  any import outside the standard library but `golang.org/x/sys/windows`,
  and `os/exec`, `net` and its sub-packages, `plugin`, `syscall`,
  `golang.org/x/sys/unix`, `runtime/cgo`, `reflect` and dot-imports;
  `unsafe` anywhere but `winevt_windows.go`; a DLL loaded any other way or
  by any other name; a procedure taken by any name but the six, twice, as
  a value, or by anything but a string literal; a `Name` or `System`
  selector on anything; the loaders, lookups, raw system calls, callbacks
  and process starts by name (`os.StartProcess` included); `//go:linkname`,
  `//go:cgo_` and `import "C"` in any file, test files included; and any
  file that is not `.go`, or a sub-directory. `TestTheBindingGuardRefuses`
  and `TestTheBindingGuardRefusesWhatTheDirectoryHolds` hold the guard to
  a table of sources it must refuse.

`sensors-no-dynamic-dll` is unchanged for the sensors, the host writer
and the deployments. These are syntactic guards for review, not a
sandbox. Known residual: `winevt_windows.go` imports `unsafe` to hand the
API pointers to its buffers, and an `unsafe` pointer cast there could still
rewrite a loaded DLL's name without naming any refused identifier (for
example by writing through a pointer to the `LazyDLL`'s first field); that
file is a reviewer's obligation.

**Updates only move forward.** An agent applies a signed update manifest
only when the manifest's Ed25519 signature verifies against the public key
compiled into the binary, the downloaded binary matches the manifest's
SHA-256, and the manifest's version is higher than the running one.
Versions are one to four dot-separated numbers with an optional leading
`v`; a version either side cannot parse is refused, so a development build
(a plain `go build` reports `0.1.0-dev`; one built between tags has a
`-<n>-g<commit>` suffix) never updates itself. The release
workflow embeds the update key derived from the signing secret, and checks
that the binary it built reports it: `f0-deception-agent --version` prints
the version and the first 16 hex characters of the SHA-256 of the embedded
key (`none` when there is none).

**Sensor state and tamper signals.** Each heartbeat reports every sensor's
state (`running` or `failed`, with an error) and its panic count; the
console shows them, and an agent from before this release shows
`unknown`. Seven system alerts tell the operator when the fleet may have
been tampered with, an agent waits to be let in, or a group change stops
sensors ([`docs/ALERTING.md`](ALERTING.md#system-alerts)):

| Code | Raised when | Severity |
|---|---|---|
| `agent_silent` | An approved agent with at least one enabled sensor has sent no heartbeat for 5 minutes, counted from the later of its last heartbeat and the API's start | high |
| `agent_recovered` | That agent is heard from again | low |
| `sensor_failed` | A heartbeat reports a sensor turning `failed`, its error changing while failed, or its panic count rising (the first report after the agent restarted, or a change restarted that sensor, whose count starts again: any panic it counts) | high |
| `agent_report_refused` | An agent reported a token it was not given | high |
| `agent_enroll_refused` | An enrollment under an enrolled hostname was refused | medium |
| `agent_pending_approval` | An agent enrolled or re-enrolled with a token that holds its agents for approval, and waits; again each hour while it waits, at most 10 an hour across all hosts | medium |
| `group_sensors_reduced` | A group save removed or disabled a running profile sensor on at least one member, or a member removal took a running group sensor off its host; one per request | high |

Each code and subject alerts at most once an hour, but for
`group_sensors_reduced`, an announcement of a change someone made, which
the hourly limit never holds back and which is not sent later when no
channel takes it. A silence or sensor
failure that the hourly limit (or having no channel) holds back is sent
later; a refusal held back is raised by the next refusal for the same
subject; an `agent_pending_approval` held back is raised by the agent's
next heartbeat, or by the monitor's check, once nothing holds it back.

**On the host.** The agent's key, its spool and the honeypots' keys
(`keys/`: SSH host keys, the RDP private key, seeds; `0600`, written
through a temporary file and a rename, never sent to the console) sit in a
state directory readable only by the agent's account (on Windows, an
access list of SYSTEM, Administrators and the agent's account, applied at
every start; the agent refuses to start if it cannot apply it). Since a
directory's owner can always rewrite its access list, Windows agents check
the owner of the state directory and its `keys` directory: SYSTEM,
Administrators or the agent's own account, a plain directory (not a link
or a junction), and an owner that can be read (`agent/internal/config`).
What that protects depends on the path:

- **An enrollment** (`--enroll`, `--enroll-file`, the MSI with `SERVER`)
  refuses any other owner before it sends or writes anything, naming the
  directory, the owner's SID and the fix. So a standard user who made
  `%PROGRAMDATA%\f0-deception` before an enrollment cannot receive the key
  it writes.
- **The packaged agent** (`--package-managed`: the MSI's service) refuses
  the same at every start, so it does not start. So a directory a
  standard user made, with an `agent.yaml` naming a console of theirs,
  before a property-less MSI install (Group Policy) is not taken for an
  enrolled agent's state.
- **The one-line installer's agent, enrolled already,** only warns, once
  per directory at each start, and runs on (Known limits). A standard user
  who made the directory before an earlier release's enrollment, or who
  planted an `agent.yaml` before the one-liner's service started, keeps an
  owner's rights over the key and over the console the agent trusts until
  an administrator acts on the warning.

The agent never changes or removes such a directory, and makes the ones it
creates owned by Administrators. The spool
holds no captured value: a trigger's password or NTLM response line is
taken out of the event before the file is written, which then says only
its name and length, and held in the agent's memory under the event's id
until the console has the event (at most 10 000 events and 4 MiB). A
restart, or held values that are full, loses it: the event is sent with
that entry marked `lost`, which proves nothing at the console. At its
first start an agent of this release rewrites, in place, each spool file
an earlier release wrote with a value in it; a file whose value the held
values have no room for, or that cannot be rewritten, is left as it was,
its value on disk, and sent with it. The SSH honeypot no
longer writes the password to the agent log; it logs the username and the
commands run. After a Windows agent has copied a per-user `agent.yaml`
into the protected directory and read it back, it deletes the old copy.

## What the console can make an agent write

The console can make an agent write three things and nothing else: the
file of a token deployment (`POST /api/v1/agents/:id/deploy`), the
`content` of a `planted_credential` sensor (a canned text when it has
none), and a breadcrumb's file as the API rendered it. On an agent of
this release all three go through one writer, `agent/internal/hostwrite`.

The agent also writes one thing no answer of the console decides: on
Windows, when it runs enrolled as the MSI's service, the registry value
`HKLM\Software\f0_hpot\agent\Enrolled` (a DWORD `1`), by which a later
MSI upgrade knows to start the service (`agent/enrolled_marker_windows.go`).
It is a registry value, not a file, so the host-write rules above do not
apply to it; the MSI's uninstall deletes its key.

An agent of an earlier release has no such writer, and its heartbeat
carries no host-write record (`hostWrites` stays `null`; no version is
read). An agent enrolled or re-enrolled that has not sent a heartbeat
since has none either (a re-enrollment forgets the previous one), and
the API cannot tell the two apart: either way it sends the agent nothing
new to write until a heartbeat carries a record. So enroll an agent and
wait for its first heartbeat before deploying or planting on it.

- a deployment is refused, `409 agent_too_old` after the path rules,
  because that release writes a deployment's file over an existing one,
  readable by every user (`0644`), and makes its directory anywhere; a
  deployment queued before the API was upgraded fails at the agent's next
  heartbeat and is never sent (one audit row, `agent.deploy`, outcome
  `error`, by the system);
- adding, changing or enabling a `planted_credential` sensor is refused,
  `409 agent_too_old`, because that release makes a planted file's
  directories anywhere and writes through a link at its path (it does not
  write over an existing file); one saved enabled before is still
  delivered and may be saved back unchanged, and a disabled one is saved,
  since that release runs no disabled sensor;
- a breadcrumb is refused, `409 agent_too_old`; at a heartbeat that
  carries no record, a breadcrumb not yet on the host (`pending` or
  `refused`) is refused with `agent_too_old` and not delivered, and a
  `planted` one stays planted.

Each `409` names both causes and what that release does with that kind of
write; a refusal at a heartbeat with no record says the agent is of an
earlier release.

`file_watch` and the honeypot sensors are not affected. Once the agent is
upgraded, its next heartbeat carries the record and nothing else is
needed. What stays open is in [Known limits](#known-limits).
`TestConsoleReachableCodeWritesOnlyThroughTheHostWriter`
(`agent/writeguard_test.go`) reads the source files of the code the
console's answers reach (the heartbeat client, the deployments, the
sensors, the main loop) on every test run and fails when one of them
calls a listed function that writes, moves, removes or changes a file
(`os.WriteFile`, `os.Rename`, `syscall.Unlink` and the like) or imports
`io/ioutil` or `golang.org/x/sys`, outside the places allowed. It is a
syntactic guard, not a sandbox: it does not read the key store, the
spool, the state directory's code (`internal/config`) or the
self-update, and it does not see a call made through reflection, through
another package, or in third-party code.

**The console can run nothing.** No answer the console sends names a
command, starts a process or sets an executable bit: the writer creates
regular files with mode `0600` and directories with `0700`, and the
Semgrep rule `sensors-no-exec-in-handler` refuses process calls in the
writer and the deployments as in the sensors ([Agent trust](#agent-trust)).
What the writer cannot rule out is software already on the host acting on
a file it finds ([Known limits](#known-limits)).

The writer:

- **Creates a file only where nothing is.** The create is exclusive, so a
  link at the name makes it fail rather than be followed. The file is
  `0600`; when the agent runs as root it is given the owner and group of
  its directory. On Windows its owner is the agent's account and it
  inherits the folder's permissions.
- **Records each file before it creates it**, in a manifest in the key
  store, `<state dir>/keys/host-writes.json` (`0600`, at most 256 entries
  in at most 1.5 MiB, written without HTML escaping).
  At 256, or when the manifest would not fit, the writer refuses
  (`manifest_full`); it never evicts the entry of a file that still exists
  (entries of files that are gone are dropped at start and when the
  manifest is full). A recorded file whose place the rule now refuses as
  `denied` is set aside: kept and counted, logged at each start, never
  read, changed or removed, and a sensor or breadcrumb on it fails
  `denied`. A
  manifest it cannot read refuses every write and removal
  (`manifest_unreadable`), and each heartbeat reports the writer's state
  (`host_writes`: `ok`, `full`, `unreadable` or `unavailable`). The
  manifest's parser is fuzzed in CI (`FuzzParseManifest`).
- **Never writes over a file it did not create.** A file found at the path
  that holds exactly the bytes asked for is used, and recorded as
  `present` (files an earlier release wrote are found so): it is never
  overwritten or removed by the agent. Any other file is refused
  (`exists_not_ours`) and left as it is.
- **Writes again only over its own unchanged file**, by writing a new
  file beside it and renaming it over the name, never by writing into the
  existing file. A recorded file whose bytes changed is refused
  (`changed_since_written`), and so is one that is no longer a regular
  file with one link (`not_regular`).
- **Removes only its own unchanged file**: it moves the file aside,
  checks that what moved is the file it hashed, and deletes it; otherwise
  it puts it back. A removal reports `removed`, `missing`, `changed`,
  `not_ours` or `refused`. The rule runs before anything is looked up: a
  removal whose path is refused for its form (on Windows a network share
  among them) is `refused` without a lookup, and one under a denied place
  is refused `denied` before anything is looked at.
- **Makes a missing parent directory only inside a home**: on Linux
  `/root`, `/home/<name>` and `/var/home/<name>`; on macOS
  `/Users/<name>` (not `/Users/Shared`) and `/var/root`; on Windows
  `<drive>:\Users\<name>` (not `Public`, `Default`, `Default User` or
  `All Users`); and on every platform the agent's own home directory.
  Anywhere else a missing directory is refused (`parent_outside_home`).
- **Refuses every path under the deny lists.** The API checks the path
  when a deployment is queued, a `planted_credential` sensor is saved or
  a breadcrumb is planted, and again when a queued deployment is delivered (one queued before these rules is then
  `failed`, `refused by the host path rules: <reason>`). The agent checks
  it again after resolving the parent directory's links, and holds every
  directory from the volume's root down while it writes, each checked to
  be the plain directory it resolved. It also refuses, at run time, the
  directory of its own executable, its state and key directories, a file
  directly in an absolute directory on its own `PATH` (that directory
  alone, not what is under it, since `PATH` is searched by name in it
  only; resolved through its links; the console cannot know a host's
  `PATH`, so this check is the agent's alone), and, on Windows, the
  system directories its environment names. The fixed lists refuse whole
  subtrees. On Windows a
  junction or a symbolic link on the way is refused, and so is any reparse
  point at the file's own path.

**The deny lists** are written twice, `HOST_PATH_DENY` in
`packages/shared/src/host-path.ts` and `Deny` in
`agent/internal/hostwrite/paths.go`, and both are held to the deny lists
and 443 vectors of `packages/shared/test-vectors/host-paths.json`. A
prefix matches whole components from the root (a final `*` the rest of
its last component); a sequence matches consecutive components anywhere.
Both sides are folded on every platform (ASCII case, and a short table of
Unicode letters that fold to ASCII, such as `ß` and `ſ`):

| Platform | Prefixes | Sequences, anywhere in the path |
|---|---|---|
| Linux | `/etc`, `/bin`, `/sbin`, `/usr`, `/boot`, `/lib*`, `/proc`, `/sys`, `/dev`, `/run`, `/var/run`, `/var/spool/cron`, `/var/spool/anacron`, `/var/spool/at`, `/opt/f0-deception`, `/var/lib/polkit-1` | `.f0-deception`; `bin`; `.ssh/authorized_keys`, `.ssh/authorized_keys2`, `.ssh/config`, `.ssh/rc`, `.ssh/environment`; the start-up files of bash, zsh, csh, tcsh, ksh and fish (`.bashrc`, `.profile`, `.zshrc` and the rest), `.login`, `.logout`, `.pam_environment`, `.forward`; X and desktop sessions (`.xinitrc`, `.xsession`, `.xsessionrc`, `.xprofile`, `.Xclients`, `.config/autostart`, `.config/autostart-scripts`, `.config/plasma-workspace`) and the configurations of i3, sway, Hyprland, awesome, Openbox, bspwm, Qtile, xmonad, river, labwc, niri, Fluxbox and herbstluftwm; `.config/systemd`, `.config/environment.d`, `.local/share/systemd`; `.gitconfig`, `.config/git`; `.aws/config` (a `credential_process` line names a command the AWS CLI and SDKs run), `.aws/cli` (a `!` alias runs a shell command; plugins load code), `.azure/cliextensions` (the Azure CLI loads extensions from it as Python) and `.azure/config` (its `dev_sources` names more such directories); `.local/lib`, `.local/bin` |
| macOS | as Linux, and `/System`, `/Library`, `/private/etc`, `/private/var/run`, `/private/var/at` | as Linux, and `Library/LaunchAgents`, `Library/LaunchDaemons` |
| Windows (any drive) | `C:\Windows`, `C:\Program Files*`, `C:\ProgramData\f0-deception`, `C:\ProgramData\ssh`, `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp` | `AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup`, `Start Menu`, `WindowsPowerShell`, `PowerShell`, `.ssh/authorized_keys`, `.ssh/config`, `AppData/Local/Microsoft/WindowsApps`, `.gitconfig`, `.config/git`, `.aws/config`, `.aws/cli`, `.azure/cliextensions`, `.azure/config`, `.f0-deception`, `Word/STARTUP`, `Excel/XLSTART`, `Microsoft/Templates`, `bin`, and the legacy link names `Documents and Settings`, `All Users`, `Default User`, `Application Data`, `Local Settings`, `My Documents` |

The exact entries are in the shared file. Before any list, the rule
refuses a path that is empty, longer than 400 characters, not absolute,
a UNC path, or that holds a control or other refused character, a `.` or
`..` component, and on Windows an alternate data stream, a trailing dot or
space, a device name or an 8.3 short name. The API answers a refused path
`400 path_refused` with the reason, or `409 platform_unknown` when the
agent has not reported a platform the rule knows.

## Edge rules and how each is enforced

| Rule | Enforced by |
|---|---|
| The gateway runs no process, touches no file system and loads no code at run time | Semgrep rules `gateway-no-dangerous-import`, `gateway-no-eval` and `gateway-no-process-escape` over `apps/gateway/src` (`.semgrep.yml`): no import or require of `child_process`, `fs` and its sub-paths, `worker_threads`, `vm`, `cluster`, `sqlite`, `inspector` or `repl`, no `eval` or `Function`, no string timers, no `process.binding`, `dlopen`, `mainModule` or `_linkedBinding`. `scripts/ci/semgrep-test.sh` runs the rules' fixtures through `semgrep --test` and proves a violation in the real directory fails the scan; the Semgrep workflow is a blocking check |
| No request path maps to a file | Token artifacts are rows in the database, read through the API; the gateway holds no database and no disk state |
| Only a token id reaches the API from the gateway | Every candidate the gateway takes from a host name, the first path segment, a DNS name or an SMTP recipient is checked against the shared token id shape (`tokenIdSchema`: the id alphabet, at most 64 characters) before it is forwarded or placed in an API path (`apps/gateway/src/candidates.ts`). `..`, an encoded dot, an upper-case or over-long label is answered as an unknown token is, without a request to the API; of a DNS name with many labels only those with the id shape are forwarded |
| A server error tells the caller nothing internal | The API answers every `5xx` with `{"error":"internal_error","message":"Internal server error","requestId":"<id>"}` and logs the error with that id; a database or library message never reaches the caller. A thrown value that is not an `Error` (`null`, a string, a plain object naming a status) is such a `500` too. `4xx` answers keep their own words. Three `500` answers are written on purpose and keep their code: `route_unclassified`, `secret_unreadable` and `audit_unavailable` |
| Every input from an attacker is capped | The gateway cuts each event to `EVENT_CAPS` (`packages/shared/src/incident.ts`): each header value 1 024 characters, 32 headers, an SMTP sender and each recipient 320, a path 2 048, a DNS name 255, a subject 200 (`apps/gateway/src/event-caps.test.ts`). Its HTTP listener parses at most 16 KiB of a request's line plus header names and values (`MAX_HEADER_BYTES`, Node's `maxHeaderSize`, set explicitly) and answers a longer head `431` with no event. Separators and line ends are not counted, so the head on the wire can be several times 16 KiB (about 48 KB of one-character headers is served). The number of headers is not limited: Node refuses a request over a header-count limit outright, so the trigger would be lost; the event keeps the first 32. The API's `reportedEventSchema` refuses (`400`), from any sender, an event whose source address, HTTP path, host, user agent, referrer, language or headers, DNS name, or SMTP sender, recipient or subject exceeds those caps. Every other field, an agent's `detail` included, passes through as posted and is bounded only by the incident route's body limit of 128 KiB (`413` above it), which the gateway's batch route applies to each of its events (at most 100 and 1 MiB a batch). The gateway's artifact caches hold 1 000 entries, oldest out |
| The gateway reads a request body on two paths only | `/<id>/aws` and `/<id>/azure/<secret>`, a cloud decoy's provider posting an event (`apps/gateway/src/cloud-body.ts`); every other request's body is left unread. A body is held to 256 KiB (`CLOUD_BODY_LIMIT`, EventBridge's own largest event, so a thief cannot strip their event's facts by padding their call's record: a larger `Content-Length` is answered `413` before a byte is read, a chunked body is cut at the cap and answered `413`), 10 seconds to arrive (`408`), and 64 bodies read at once across the process, at most 16 MiB held, and 4 from one source, an IPv6 address counting by its /48 for this cap (`503`, the body unread). It is parsed only once whole, and only a fixed list of fields is taken from it, from own data properties, each cut to its cap (`CLOUD_FIELD_CAPS`; an Azure alert's first 16 conditions and 32 dimensions are looked at). A body refused or not JSON is still forwarded as an event that says so (`too_large`, `incomplete`, `not_json`). The presented secret (the `x-api-key` header, or the Azure path's last segment, at most 256 characters) is forwarded only in `detail.cloud_secret`, and the path is cut to `/<id>/<provider>`. A throw in this handler answers `400` and makes no event. `apps/gateway/src/cloud-body.test.ts`, with a seeded run of 12 000 random and mutated bodies, up to 260 KiB, against the schema |
| A gateway compromise is not a console compromise | `F0_INTERNAL_SECRET` is admitted only on `POST /api/v1/incidents` and the gateway-only routes (`401` elsewhere). The gateway-only routes (`/api/v1/tokens/:id/internal-config`, `internal-page`, `internal-image`, `/api/v1/internal/gateway-status` and `POST /api/v1/incidents/batch`) refuse console keys and the admin token (`403`), the batch route an agent's key too (`401`); `POST /api/v1/incidents` also admits a console principal with `tokens:write` |
| Rate limits | Per client address, per route group, a minute: see [Rate limits](#rate-limits) below. Reveal 30 a minute per principal, the cloud decoys' module and credentials downloads counted with them; incident reports 600 a minute per agent (the gateway is exempt). Every limit per address counts a request before its credential is checked, so a refused request counts too. `429` with `Retry-After` |
| Security headers | The API sets `x-content-type-options: nosniff`, `x-frame-options: DENY`, `referrer-policy: no-referrer` and `cache-control: no-store` on every response. The installer's Caddyfile sets, for the console, a content security policy (`default-src 'none'`; scripts, images, fonts and connections from the console's own origin; styles from its own origin and inline; `frame-ancestors 'none'`, `base-uri 'self'`, `form-action 'self'`), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, a `Permissions-Policy` that turns off camera, microphone, geolocation, payment, USB and motion sensors, and, on the public HTTPS console only, `Strict-Transport-Security` for one year |
| Clean shutdown | On `SIGTERM` or `SIGINT` the API stops accepting requests, lets those in flight finish for up to 10 seconds, stops the delivery worker, checkpoints and closes the database and exits 0; after 10 seconds it exits regardless. The gateway flushes its queue for up to 5 seconds and closes its listeners |
| Proxy headers are believed only from the proxy | `X-Forwarded-For`, `-Proto` and `-Host` are read only when the TCP peer is in `F0_TRUSTED_PROXIES`; the compose file sets it to Caddy's fixed address alone |
| A suppression stops alerts, never detection (`AGENTS.md`, invariant 18) | `matchSuppression` in the ingest transaction (`apps/api/src/triage/suppressions.ts`, `apps/api/src/ingest.ts`): a matched incident is stored with `suppressed_by`, grouped and listed with the suppression's reason, counted unacknowledged, and kept from the throttle, every digest and every channel; a `critical` incident, a source that is not an address, and an event with none are never suppressed; the window is half-open and read against the time the API received the hit, never the time the event claims. A suppression is created, changed and ended only with `channels:write`, never deleted, and needs a network no wider than a /16 (IPv4) or /48 (IPv6) (`cidr_too_broad`), an end after its start and in the future (`window_invalid`) and at most 90 days after its start (`window_too_long`, an edit counted from the suppression's own start), a start at most 30 days ahead (`start_too_late`), and a reason; at most 100 are scheduled or active at once (`409 too_many_suppressions`); a start that has passed cannot change (`409 suppression_started`), and a row whose stored scope does not read back cannot be edited (`409 suppression_unreadable`), only ended. Every create, edit and end is audited and raises a `suppression_changed` system alert (high) to every channel that takes system alerts, never held back by the hourly limit; the answer says `announced: false` when no channel took it, and an edit that changes nothing answers `unchanged: true`, unannounced and unaudited. A token tag change that adds or removes a tag a live suppression's scope (or an enabled channel's tag filter) names raises one `token_tags_changed` (high) per request, and a channel change that can narrow its reach raises `channel_changed` (high), both to the channels that took system alerts before the change and past the hourly limit (`apps/api/src/triage/tag-changes.ts`, `apps/api/src/alerts/channel-changes.ts`, `token-tag-changes.test.ts`, `channel-changes.test.ts`). A lookup that throws means "not suppressed"; a stored row wider than the limits, longer than 90 days, or with times or a scope list that do not parse suppresses nothing. MCP has no tool that creates, changes or ends a suppression, and its `tag_tokens` refuses to add a tag a scheduled or active suppression names (`apps/mcp/src/tools.test.ts`, "tag_tokens") |
| Source labels never change severity or routing | Labels (the most specific known network, and the agents, at most five named, whose last heartbeat came from the address within the last 7 days, each with that heartbeat's time) are computed by the incident and group read routes only (`apps/api/src/triage/networks.ts`), never at ingest, and are in no alert payload. An agent's last address is the heartbeat's client address, through `F0_TRUSTED_PROXIES` like every other |
| A pending agent receives nothing (`AGENTS.md`, invariant 19) | `apps/api/src/routes/agents.ts`: the enrollment sets `approval: pending` under a token whose `approval` is `required` (`F0_ENROLL_APPROVAL` for the bootstrap token, checked at start: `F0_ENROLL_APPROVAL must be required or auto`); the heartbeat of a pending agent records its liveness and answers `sensors: []`, `deployments: []`, `removals: []`, `approval: "pending"` before any delivery, applying none of the states and results it reports; a deployment and a breadcrumb plant answer `409 agent_pending`; ingest (`apps/api/src/ingest.ts`) answers the agent's report `403 agent_pending` before the binding check, unaudited and counted in the log once a minute. `POST /api/v1/agents/:id/approve` (`agents:write`, `stepUp`, audited `agent.approve`) also needs `credentials:reveal` when the agent is delivered breadcrumbs (`403 breadcrumbs_delivered`, audited as a permission refusal), and changes only a row still pending (`409 agent_not_pending`); `POST /api/v1/agents/:id/reject` deletes only a row still pending, in the transaction that checks it. `agent_pending_approval` (`apps/api/src/alerts/agent-monitor.ts`) is gated once an hour per host and capped at 10 an hour across hosts, the cap kept in the database so a restart keeps it |
| A group carries sensors only, and a refused group change changes nothing (`AGENTS.md`, invariant 19) | `groupSensorKindSchema` (`packages/shared/src/fleet.ts`) admits `ssh`, `http_login`, `smb`, `rdp` and `file_watch` only; `apps/api/src/groups/profile.ts` checks the profile with the agent save's own rules (`prepareProfile`) and every member against the rows it would have (`materialise`: its own sensors, the profile, its active breadcrumbs, its platform, its token-file budget), writes nothing when one is refused, and the route throws to roll the transaction back (`409 member_refused`). A group's rows are refused in an agent's own save (`409 sensor_group_owned`); an agent is in at most one group (`409 agent_in_group`); a group with members is not deleted (`409 group_not_empty`) |
| A save cannot overwrite a change its editor did not see | Every `PUT /api/v1/agents/:id/sensors` names `sensorsVersion` (`400 sensors_version_required`) and every group save its `version`; the version is compared before the work and again inside the save's transaction by a compare-and-set (an agent's by `bumpSensorsVersion` in `apps/api/src/sensor-save.ts`, a group's in `apps/api/src/routes/agent-groups.ts`), so a race between two saves refuses the later one `409 sensors_changed` with nothing written. A port is a whole number from 1 to 65535 (`400 port_invalid`), and two enabled sensors of one agent, its group's included, never share one (`400 port_clash`) |

The Semgrep rules are a syntactic guard, not a sandbox: a module name the
code computes at run time, the gateway's third-party dependencies, and the
workspace packages it imports (`packages/shared`, `packages/tokens-core`)
are not covered and remain a reviewer's obligation.

`.semgrep.yml` holds eight more rules, blocking like the gateway's and
tested the same way (a fixture and a canary each): `sensors-no-exec-in-handler`
(no `exec.Command`, `exec.CommandContext`, `os.StartProcess`, or one of
the process calls of `syscall`, `unix` and `windows` listed under
[Agent trust](#agent-trust), in `agent/internal/sensors`,
`agent/internal/hostwrite` and `agent/internal/deploy`),
`sensors-no-outbound-connection` (no dial, name lookup, or dialer,
resolver, HTTP client or transport there), `sensors-no-dot-import`,
`sensors-no-dynamic-dll` (no DLL loaded or module looked up by name, no
procedure taken from one but `ReOpenFile`, no raw system call, in the same
three directories),
`shell-no-host-access` (the SSH shell's files import no file system,
system call, network, host user or `runtime` package and read no time
zone; see [Agent trust](#agent-trust)), `no-string-sql-concat`
(no `run` or `exec` of a string built with `+` in `apps/api/src`),
`no-plaintext-http-urls-in-api` (no literal `http://` URL to another host
in `apps/api/src`) and `no-hardcoded-secrets` (a variable named like a
credential given a string literal of eight characters or more; tests and
the e2e scripts are left out). They catch one spelling each and are no
proof of absence.

### Rate limits

A route with a limit of its own counts in a budget of its own, per client
address, and not in the address's general 300; a `GET` route and the
`HEAD` route Fastify adds for it share one. The most one address can send
in a minute across all routes is therefore the sum of the budgets, not
300:

| Routes | Per address, a minute |
|---|---|
| Every route without a limit of its own | 300 |
| `POST /api/v1/auth/login` (sign-in) | 10 |
| OIDC login, callback and step-up (each) | 60 |
| `POST /api/v1/auth/step-up` | 10 |
| `POST /api/v1/agent/enroll` | 10 |
| `POST /api/v1/agent-releases/build`, `/sign`, `/codesign`, `POST /api/v1/codesign-certs`: each | 10 (40 together) |
| `GET /api/v1/agent-releases`, `GET /api/v1/agent-releases/:file`, `DELETE /api/v1/agent-releases/:file`, `POST /api/v1/agent/heartbeat`: each | 300 (1 200 together) |
| **All routes, one address** | **1 570** |

Not in that sum: incident reports an agent sends with its key are counted
per agent (600 a minute each), the gateway's are not counted, and reveals
(with the cloud decoys' two downloads) are limited to 30 a minute per
principal on top of the address's budget.

The heartbeat's 300 a minute is per source address, so every agent behind
one address (a NAT, or a proxy without `F0_TRUSTED_PROXIES`) shares it: at
the default heartbeat interval of 60 seconds about 300 agents fit, at 5
seconds 25. An agent answered `429` logs "heartbeat failed (429)", keeps
its sensors running as they are, ignores `Retry-After`, and tries again
after its usual interval; deployment results it has not delivered are
sent with a later heartbeat. While it stays refused the console counts it
offline and, if it has an enabled sensor, raises `agent_silent` after 5
minutes.

## Outbound requests

The API sends requests to addresses an operator chose: alert channels and
website clones. It sends none to a cloud provider: a cloud decoy's key is
checked by its shape alone, and the cloud posts its events to the gateway
([Cloud decoys](#cloud-decoys)).

- **Alert channels.** Webhook, Elasticsearch and Loki senders do not follow
  redirects (a `3xx` is a failed delivery), give up after 10 seconds, and
  read at most 64 KiB of a reply. A delivery's last error is shown on the
  channel and incident pages to anyone with `read`. An Elasticsearch or
  Loki reply, or an SMTP server's reply quoted in an email failure, has the
  parts of the channel URL and every form of the credential the sender
  sent or holds replaced by `[redacted]`: an Elasticsearch channel's Basic
  value and password; an email channel's password, its base64 (AUTH
  LOGIN), the base64 of `\0user\0password` (AUTH PLAIN) and the base64 of
  the user name. The user name itself is not hidden. The reply is withheld
  instead when a cut echo of a credential remains (also one quoted a few
  characters a line across an SMTP reply's lines), or when the password is
  shorter than four characters, too short to replace without shredding
  ordinary words. A webhook's failure never quotes the reply, so its
  secret and signature cannot reach it; a syslog channel gets no reply. The `channel_failing` alert
  carries only a reason class (`HTTP 503`, `timeout`, `connection
  refused`, `TLS error`, `refused redirect`, `other`), never the receiver's
  text. Channel URLs are at most 2 048 characters on create and update.
  An email session reads at most 32 KiB from the SMTP server and lasts at
  most 12 seconds, the channel test included (`apps/api/src/alerts/smtp-socket.ts`).
  It signs in with PLAIN, LOGIN or CRAM-MD5; a server offering only
  XOAUTH2 is a failed delivery. Before STARTTLS a fault in the SMTP
  client's handling of an answer also ends as a failed delivery; after it,
  the server has passed certificate checks, the byte count is checked
  every 20 ms, and a flood of reply lines can hold the API for about ten
  seconds on a fast processor, longer on a slow one, before the session
  is cut.
- **What is sent in cleartext.** The API encrypts a delivery only when the
  channel's own settings do. Email is sent over SMTP with STARTTLS when
  the server offers it and in cleartext when it does not: there is no
  setting that requires TLS, so someone on the path who removes the offer
  reads the alert and the SMTP password. Syslog is sent over UDP, always
  in cleartext. A webhook, Elasticsearch or Loki channel whose URL begins
  `http://` sends the alert, its basic-auth password and, for a legacy
  webhook, the secret in cleartext. Use `https://` URLs, and keep email
  and syslog receivers on a network you trust.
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
long-running service runs as uid 1000 with all capabilities dropped (none left in its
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
belong to uid 1000. A host account with uid 1000 has the same uid as
every service process, and those processes hold no capabilities that set
them apart: treat such an account as having full control of the
deployment. It can read and write the data volume, the certificates and
the release binaries, read the services' environment (which holds the
master key, the admin token and the internal secret), and signal the
services. Make sure no interactive or shared account on the host has uid
1000: `getent passwd 1000` prints nothing when none does.
`deploy/README.md` ("Unprivileged services") covers the details and the
setups that are not supported.

## Release supply chain

Agent releases are built by `.github/workflows/release.yml` when a `v*`
tag is pushed. The workflow refuses a tag that is not a plain dotted
version, embeds the update public key derived from the signing secret,
checks that the built binary reports that key and the tag's version, signs
the manifest and verifies the signature with the agent's own code, then
publishes the binaries, the signed manifest, `SHA256SUMS`, two SPDX SBOMs
and a build-provenance attestation of the binaries and the manifest. Every
action is pinned by commit SHA, and the workflow audit (zizmor) is a
blocking check.

**The agent packages.** The same release builds, from the binaries it has
just built, byte for byte, a deb and an rpm for Linux amd64 and arm64
(`make packages`, nfpm v2.48.0) and an MSI for Windows amd64 (`make msi`,
wixl 0.106), named `f0-deception-agent-<version>-linux-<arch>.<deb|rpm>`
and `f0-deception-agent-<version>-windows-amd64.msi`. Each tool is
third-party code, so it runs only in a throwaway container
(`agent/packaging/in-container.sh`): an image pinned by digest (wixl's is
built from a pinned `debian:trixie-slim` with its packages pinned by
version; building that image is the one step with a network), with
`--network none`, a read-only root, no privilege gain, and only an empty
output directory, the one binary and the packaging files mounted. It never
sees the checkout, the signing key, the job's tokens or the runner's
environment files. nfpm is compiled with `go install` against the Go
checksum database before it runs; any output of wixl on its error stream
fails the build, since wixl drops what it does not understand and still
succeeds. The packages are built before the manifest is signed, so they
are in the signed manifest, `SHA256SUMS`, the provenance attestation and
the release, like every `f0-deception-agent-*` file. An agent that updates
itself still fetches only its own binary, `f0-deception-agent-<os>-<arch>`
(`.exe` on Windows), never a package; a packaged agent never updates
itself (`--package-managed`).

Before anything is signed, the release inspects each package
(`inspect-packages.sh`, `inspect-msi.sh`, in the pinned images with no
network), as CI does on every push, and fails when:

- the packaged agent is not the release binary it was built from (by
  SHA-256), or, in the MSI, the payload is anything more than that exe;
- a deb or rpm holds a file under `/etc/f0-deception-agent` or a file
  named `enroll.env`;
- any unpacked file, maintainer script, header, file list, MSI table,
  summary or stream holds `F0_AGENT_ENROLL_TOKEN=` or `F0_AGENT_SERVER=`
  with a value, or a string shaped like an enrollment token or an API key
  (`f0et_` or `f0k_` and 20 or more characters);
- anything but the release binary holds an `-enroll` or `-server`
  argument (one or two dashes, `=` or a space, quoted or not), the MSI's
  one enrollment action aside;
- an MSI table, its summary information or its stream list names a URL
  other than the project's homepage;
- the MSI's service, service control, enrollment action, launch
  conditions, upgrade rows or registry rows are not exactly the ones
  `agent/packaging/f0-deception-agent.wxs` makes, or its Property table
  gives `SERVER` or `ENROLL_TOKEN_FILE` a value.

So **no package carries a secret**: no token, no key and no server
address. An agent installed from one enrolls from an enrol file the
operator's tooling writes on the host ([Agent trust](#agent-trust)).

CI also tests the amd64 deb and rpm in pinned containers with no network
(`agent/packaging/test-in-container.sh`, with `systemctl` a stub that
records its calls): the deb is installed, enrolled, upgraded, removed and
purged, beside the one-line installer's unit, beside a copy of the
packaged unit in `/etc/systemd/system` (which is the package's own: an
upgrade restarts it, a removal stops it, a purge removes the state) and
with neither, and must skip no case; the rpm runs the same cases but must skip exactly the three
that apply to dpkg alone (dpkg's abort path and the two purges: rpm has
no purge, and its erase is tested as a removal). It also installs, upgrades
and uninstalls the MSI on a GitHub-hosted `windows-latest` runner, against
a test console on the runner's loopback address, and checks there that
the agent gives its state directory to Administrators; that, once
`BUILTIN\Users` owns it, the one-liner's enrolled agent warns with the fix
and keeps running, while the MSI's service stays stopped (and its exe,
run with the service's command line, refuses with the fix) until the
documented `icacls /setowner` makes it start; and that an enrollment into
a directory `BUILTIN\Users` owns is refused with nothing written, the
owner unchanged throughout.

**The two SBOMs.** `f0-deception-agent.spdx.json` is made from the
`agent/` directory: the Go module and its dependencies, and, since the
packages are in `agent/bin` when it runs, the deb and rpm packages too.
`f0-deception-agent-packages.spdx.json` is made from `agent/bin`, the files
the release publishes: each deb and rpm, named by its file with its version
and checksums, and the Go modules of each binary. The release fails when
either is empty or the second does not name every deb and rpm. Neither
catalogues the MSI (the generator has no MSI cataloguer) or looks inside a
package: the binary in a package is the published binary, which both
catalogue.

**Reproducible, but for the MSI.** The deb and rpm are reproducible: their
file times are `SOURCE_DATE_EPOCH`, the time of the tagged commit, and the
rpm's build host is written as `localhost`, so one commit gives the same
bytes. The MSI is not: wixl stamps each build with a new revision id and
the time it ran. Nor is the MSI Authenticode-signed: the console's code
signing signs `.exe` files only, and the release signs none. Its SHA-256 is
in the signed manifest and `SHA256SUMS`, and the attestation covers it, as
for every file. The release refuses a tag the MSI cannot version (a fourth
number, or one over 255.255.65535) before it builds anything.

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
- **Identity and revocation.** [Single sign-on](SSO.md) uses one OIDC
  provider. Enforce multi-factor authentication there. Provider removal
  alone can leave a session active for up to 12 hours. For immediate
  removal, disable the person under **Settings → People** and revoke
  their separate access keys.
  The admin token is shared by whoever holds it, and the audit log records
  it only as "admin token".
- **The audit log is not hash-chained or forwarded.** Anyone with write
  access to the database can change it.
- **Alert channels may send to private addresses.** Internal SIEMs are the
  usual receiver, so a user with `channels:write` can point a channel at
  any address the API host reaches.
- **Email, syslog and `http://` channels are not encrypted**
  ([Outbound requests](#outbound-requests)).
- **An SMB share admits anyone who completes NTLM, as a guest.** It serves
  exactly the files the operator configured, read-only, to whoever
  connects; the password is not checked.
- **The SMB sensor can be told from a Windows server.** It speaks SMB
  2.0.2 and 2.1 only, without required signing or encryption, which no
  supported Windows server release does, so a careful intruder can tell.
  Its file system attributes and volume labels were not compared with a
  Windows server.
- **Current Windows clients do not reach the share.** A Windows client
  that refuses guest logons (the default in current releases), or that
  requires signing (Windows 11 24H2), hands over its NTLM response, which
  is captured, and then refuses the share itself.
- **SMB1-only clients are captured and refused.** There is no share over
  SMB1; a client that offers SMB2 as well is answered in SMB2.
- **A token's file on a share or in the shell reports its own opening only
  from a machine that can reach the gateway.** A cloud token's file
  reports nothing when it is opened: only its key's use, as its cloud
  reports it. The read itself is reported by the sensor either way.
- **The SSH shell is recognisable to someone who tries more than the
  common commands.** It answers bash's builtins and a set of common tools
  ([`docs/AGENT-GUIDE.md`](AGENT-GUIDE.md#the-ssh-sensor)); `lscpu`, `top`,
  `find`, `systemctl`, `stat` and the editors answer `command not found`.
  `ls /usr/bin` and `ls /etc` are bare listings. `SSH_CONNECTION` shows
  the port the sensor listens on. Command substitution works one level
  deep, here-document bodies are not expanded, and arithmetic has no octal,
  hexadecimal, comparison, bitwise or assignment operators. Every write
  answers `Read-only file system`, even on `/dev/shm`, which `mount` shows
  writable, and interpreters run nothing. A command with its
  here-document body, or a piped script line assembled from several
  writes, is reported to its first 512 bytes; the commands a cut one runs
  are reported on their own (`via`), but the rest of its text (arguments,
  a here-document body no shell runs) is not. A session is dropped after
  64 reports, which an intruder notices, and a command acts on at most 8
  network targets. Line editing has no kill ring, no
  Alt-word moves, no reverse search and no common-prefix completion. The
  persona is Ubuntu 24.04 only, and every honeypot shows the same kernel
  (6.8.0-45) and the same OpenSSH package revision (`9.6p1-3ubuntu13.5`,
  in the default banner and in `ssh -V`); neither the kernel's build
  string nor that package revision was checked against a primary source.
- **The SSH sensor can be told from a stock OpenSSH 9.6 server** by the
  algorithms the SSH library does not implement: no post-quantum key
  exchange (`sntrup761x25519-sha512@openssh.com`), no
  `diffie-hellman-group18-sha512`, no `ext-info-s`, no umac MACs or
  `hmac-sha1-etm`, no `zlib@openssh.com` compression, no
  `publickey-hostbound@openssh.com`, and no `ssh-dss` or webauthn type in
  `server-sig-algs`; it offers authentication methods as
  `password,publickey`. A banner that names another OpenSSH version still
  gets 9.6's lists.
  How the server picks `diffie-hellman-group-exchange-sha256` moduli was
  not compared: the library uses fixed groups, where `sshd` draws from
  `/etc/ssh/moduli`.
- **The RDP sensor was exercised end to end with FreeRDP (`xfreerdp3`)
  only.** `mstsc`, whose CredSSP starts in SPNEGO, is covered by unit
  tests only. It refuses TLS 1.0 and 1.1 and accepts TLS 1.3 whichever
  Windows version the persona claims.
- **The RDP certificate was compared with one Windows host's own.** Its
  shape, its 183-day validity and, for a persona with no domain, its
  upper-case NetBIOS computer name as CN match that host's. A
  domain-joined host's certificate was not compared: for a persona with a
  domain the CN is the host's DNS name, which is unverified.
- **The honeypots' keys are files readable by the agent's account, not
  encrypted.** The SSH host keys, the RDP private key and the seeds the
  honeypots derive what they show from are in `<state dir>/keys/`, `0600`
  ([`docs/AGENT-GUIDE.md`](AGENT-GUIDE.md#keys-in-the-state-directory)).
  The key store was not exercised on Windows.
- **Under attack the agent can use half the host's processors.** It runs
  its Go code on at most half of them, and on at least two unless the Go
  runtime's own default is lower (a one-processor host, a container's
  processor limit), so both of a two-processor host; the honeypots'
  sessions and the garbage collection they cause can take that much. Its memory is not bounded by this. Set
  `GOMAXPROCS` lower in the agent's environment to give it less.
- **A last admin key that expires locks key management** until
  `F0_ADMIN_TOKEN` is set: only revoking it is refused.
- **The console's content security policy allows inline styles**
  (`style-src 'self' 'unsafe-inline'`). The console's toast and dialog
  components insert `<style>` elements at run time, and a static file
  server cannot issue nonces. Scripts stay limited to the console's own
  origin.
- **Sign-in and sign-out.** Sign-out is not protected against a page on
  the same site (a nuisance: it ends a session, it cannot take one over),
  and key sign-in is open to login CSRF in the usual sense. When a sibling
  subdomain plants a second `f0_session` cookie, the first one the browser
  sends wins.
- **Failed sign-ins are bounded per address only.** Their audit rows come
  from the per-address limits above. In open mode the
  key-creation route has no limit of its own beyond the general one.
- **Incident searches.** The API omits query strings, including incident
  search text in `?q=`, from request logs. Check your proxy's logging
  settings separately.
- **A honeypot host's disk can hold credentials an earlier release
  captured.** An agent of this release never writes a captured password
  (`password`) or NTLM response line (`hashcat`) to its spool: the file
  says only the name and length, and the value is held in memory
  (`agent/internal/spool/held.go`). An agent of an earlier release, until
  it is upgraded, writes the whole report to its spool
  (`<state dir>/spool/`), values included. At its first start, this release
  rewrites each such file in place: a new file without the values is
  written to a temporary file, synced and renamed over the old one. A
  rename, like the deletion of a file once sent, does not overwrite the
  old file's blocks, and they can stay in the file system's free blocks
  until they are reused. Someone with root on a host that ran an earlier
  release can therefore recover the credentials captured there, a
  breadcrumb's password that was used against it included. The spool of
  every release holds usernames and the commands typed in clear, and a
  password typed as a command's argument, or one the shell could not
  carry in the event's `password` field, is part of its command. Treat a
  honeypot host's disk as holding what its honeypots saw, and use
  full-disk encryption on it. The API creates no account with a
  breadcrumb's password, and retiring the breadcrumb does not remove a
  use already written to a honeypot host's disk.
- **A captured value lost at an agent restart cannot prove a
  breadcrumb.** The values are held in memory, so an event still unsent
  when the agent restarts, or captured while the held values are full
  (10 000 events or 4 MiB), arrives with that entry marked `lost` and no
  value: the console shows "not received (the agent restarted or could
  not hold it)", there is nothing to reveal, and a breadcrumb's password
  used in it is not recognised. The incident keeps the sensor's
  severity, never `critical`, and a breadcrumb's user name links it as
  `likely` at most. An intruder who can restart the agent, or fill its
  held values, between a capture and its sending turns a proof into a
  user-name link. A `lost` entry is accepted from an agent key only; it
  is the agent's word and proves nothing either way.
- **Uninstalling an agent leaves its state directory.** `--uninstall`
  removes the systemd unit, the launchd agent or the Windows service, and
  no code of the agent removes the state directory
  (`/root/.f0-deception/` for the shipped systemd unit, `~/.f0-deception/`
  of the agent's account on Linux and macOS,
  `%PROGRAMDATA%\f0-deception\` on Windows). The agent's key, the
  manifest `host-writes.json`, the honeypots' host keys and every spool
  file not yet sent (usernames and commands typed, and from an earlier
  release captured passwords, in clear) stay on the host until
  someone deletes the directory: delete it by hand after uninstalling.
  Uninstalling removes no planted or deployed file either: retire the
  agent's breadcrumbs and wait until they show `retired` first.
- **A planted file saved before the upgrade still runs on an agent of an
  earlier release** as that release runs it, making its directories
  anywhere and writing through a link at its path, until the agent is
  upgraded. The API refuses only new, changed or enabled planted files
  and new deployments for such an agent ([What the console can make an
  agent write](#what-the-console-can-make-an-agent-write)); upgrade order
  and its effects are in the CHANGELOG's upgrade note 40.
- **A breadcrumb can point at a real account.** The API creates no
  account, and a generated password of at least 64 bits will not match a
  real one by chance; but the operator chooses the user name, which can
  be a real account's, and the target host, which the API accepts as any
  host name. A file that names a real host and account sends whoever
  uses it there: the attempts reach the real account (and can lock it
  out) and make no incident. Choose a user name that is no real account
  and a target host that is the honeypot.
- **The SSH library's own goroutines are outside the sensor's panic
  guard.** A panic there would stop the agent.
- **Agent packages.** The MSI is not Authenticode-signed (the console's
  code signing signs `.exe` files only) and not reproducible; its SHA-256
  is in the signed manifest and `SHA256SUMS`. On Windows the agent does
  not check the enrol file's access list, and the MSI never deletes the
  file: the operator's tooling keeps it private and deletes it.
  `SERVER` and `ENROLL_TOKEN_FILE` are not secure MSI properties, so they
  take effect only for an install an administrator or SYSTEM runs. The
  MSI cannot see an agent's state file before it installs (wixl has no
  file search): it knows an enrolled host by the registry value
  `HKLM\Software\f0_hpot\agent\Enrolled`, any value of which it takes
  for enrolled, so a value left without the state makes it skip the
  enrollment until it is uninstalled. A successful enrollment is not
  rolled back when a later step of the MSI fails: the state and the
  console's record stay (`docs/AGENT-GUIDE.md`, "Windows: the MSI"). The
  one-line installer's `--install`
  on a host the MSI installed replaces the MSI's service unchecked, and on
  Linux one run by hand on a host the deb or rpm installed writes the
  one-liner's unit over the packaged one, after which the package stands
  aside (`docs/AGENT-GUIDE.md`, "Moving from a package to the one-liner").
  The MSI a release publishes is inspected, not installed, before it is
  published: CI installs a build of the same source, versioned `0.0.x`.
  The MSI's service refuses a state directory another account owns, so a
  host moved to it from the one-liner whose directory an administrator's
  own account owns needs `icacls /setowner` first (CHANGELOG, upgrade
  note 60). A deb
  purge deletes the agent's state, and with it the record of the files
  it wrote, which stay on the host (it warns and counts them first).
- **The one-line installer's enrolled Windows agent only warns about its
  state directory's owner.** When the owner of `%PROGRAMDATA%\f0-deception`
  or its `keys` directory is not SYSTEM, Administrators or the agent's own
  account, or cannot be read, the one-liner's agent, enrolled already and
  not package-managed, logs a warning at each start (`warning: foreign
  owner: ...` or `warning: owner could not be read: ...`, with the fix)
  and keeps running; an enrollment and the packaged agent refuse. So a
  self-update never stops a fleet whose directories an earlier release
  left owned by the administrator who enrolled them; but a standard user
  who owns such a directory keeps an owner's rights over it, the agent key
  included, until an administrator acts on the warning, and a Windows
  service's warnings go to no log an operator reads. Refusing this agent
  too unless the owner is SYSTEM, its own account or a member of
  `BUILTIN\Administrators` (which needs a group-membership lookup, and a
  domain controller for a domain account) is a planned follow-up.
- **Self-update compares with the running version only.** An agent
  applies any validly signed release whose version is higher than the one
  it runs, not only the latest, and it keeps no record of the highest
  version it has installed. Whoever can serve the manifest URL can offer
  an older signed release, as long as it is newer than the running one;
  after an operator installs an older release by hand, the agent accepts
  again every signed release above it.
- **The gateway's Semgrep rules are a syntactic guard, not a sandbox**
  ([Edge rules](#edge-rules-and-how-each-is-enforced)).
- **Website clone, even with private addresses blocked:** a NAT64 prefix
  the network operator chose cannot be recognised, and Teredo addresses
  are not blocked. A user with `tokens:write` can tell an internal name
  that does not resolve from one that resolves to a private address,
  probe ports of public hosts through the error text, and read any public
  URL as the server sees it.
- **Look-alike hostnames.** Agent hostnames that use letters from another
  script that look like Latin ones (confusables such as Cyrillic `а`), or
  that differ only in Unicode normalisation or a variation selector, are
  distinct hosts and can look the same. Alerts show invisible and
  line-breaking characters as visible `\u{XXXX}` escapes, not look-alikes.
  The silence and sensor alerts name the host only; the agent's id, on the
  Agents page and in incident alerts, tells hosts apart.
- **Refusal-audit bounds are in memory.** More than a few thousand
  distinct source addresses in one minute can reset one address's ceiling,
  and a restart may write one more row per agent or address.
- **Identity is configured per sensor.** With the defaults one host shows
  Ubuntu 24.04 on SSH and Windows Server on SMB and RDP, and the Samba
  persona is Ubuntu 22.04's.
- **The same token file has different default dates on an SMB share and
  in the SSH shell**, each derived from its own sensor's token, unless its
  `modified` is set.
- **A change restarts the sensors it changes**, which drops the sessions
  they hold: on an agent of this release, a changed, added, disabled or
  removed sensor (a breadcrumb planted or retired is one); every sensor at
  once on an agent of an earlier release, and on any agent when its
  host's name changes. A group save restarts the changed sensor on every
  member at its next heartbeat. A sensor that crashed is started again
  after a back-off of up to 5 minutes, so one whose port another program
  held may take that long to listen once the port is free; it is
  started again only at a heartbeat the console answers, so during a
  console outage a crashed sensor stays down until the console is back
  (`agent_silent` reports the outage); a sensor that
  shows failed while it runs is not restarted by a heartbeat.
- **An agent waiting for approval detects nothing.** A host re-enrolled
  with a token that holds its agents stops every sensor, and its planted
  files and breadcrumbs are not watched, until someone approves it; its
  reports already spooled wait on the host, 7 days at most. Approve or
  reject such a host promptly. `agent_pending_approval` is raised at most
  10 times an hour across all hosts: past that, a waiting host is seen on
  the Agents page only, until the hour has passed.
- **The deny lists are a floor.** They cover system directories and the
  start-up files of shells, desktop sessions, cron, systemd, launchd, SSH
  and Windows logon, and cannot cover every program that reads a file it
  finds (a web server's root, a plugin directory, a language's start-up
  path): text the console writes can still be acted on by software
  already on the host. The agent's `PATH` is its own environment's, not
  every user's or service's: a directory on another account's `PATH` is
  not refused unless a list holds it, and a directory on the agent's
  `PATH` refuses only a file placed directly in it. Only the fold table is applied, so a
  compatibility spelling (full-width letters) is another name to the
  rule.
- **The console can learn whether a file exists on a host** at a path the
  rule allows: a removal answers `missing` or `not_ours`, and a write over
  a file with exactly the bytes asked for answers `already_present`,
  which confirms its content; up to 64 removals a heartbeat. This is
  accepted: the console already chooses where an agent writes and which
  files it watches.
- **Across an agent restart, a planted file is not watched.** One deleted
  while the agent was stopped is planted again at its start, with a log
  line and no incident; one changed while it was stopped makes its sensor
  fail with the writer's refusal, and no incident.
- **An entry set aside keeps its slot.** A recorded file whose place is
  now denied stays in the manifest, counted toward the 256, until the
  file and its entry are dealt with by hand on the host.
- **The writer's checks race a local user in two places.** On Linux and
  macOS the create is exclusive and relative to a directory handle checked
  after resolving links; a rename of that verified directory by its owner
  afterwards is not prevented, and the file then lands where the directory
  now is. A replace or a removal checks the file and then renames or
  deletes it: in between, a writer of that directory can swap the name.
- **On Windows a file's owner is the agent's account**, with the folder's
  inherited permissions. The writer's Go tests have run on Windows as a
  test binary (no enrolled agent); an agent writing through it there has
  not.
- **The agent knows its files by path and content.** A file holding the
  recorded bytes at a recorded path is taken as the agent's own, whoever
  put it there. The manifest is a file readable by the agent's account,
  neither signed nor encrypted.
- **A file found with exactly the requested bytes is `present`**: the
  agent uses it and never overwrites or removes it. To change or remove
  it, delete it on the host once; the agent then creates and records its
  own.
- **A crash in the middle of a write can leave a part-written
  `<path>.<8 hex>.tmp`** beside the file, which is not removed (the next
  start removes one only when it holds exactly what was recorded). A
  removal is refused while the manifest cannot be saved (a full disk),
  since the removal is recorded first.
- **A breadcrumb's password is in clear on its host and in heartbeat
  answers**, by design: the file is meant to be found. Whoever holds the
  planting agent's key receives it ([Breadcrumbs](#breadcrumbs)).
- **An `.rdp` breadcrumb carries no password**, so its link is only
  `likely`, by user name, and an intruder can avoid using that name. The
  `http_login` honeypot reports the password's length only, so its links
  are by user name too.
- **Attribution of an NTLM capture depends on the planted password, a user
  name the client sent and at most 16 candidates.** A breadcrumb's
  password sent over SMB or RDP with another user name proves nothing;
  over SSH the password alone is proof.
- **A breadcrumb can be recognised.** The source is public: its layouts,
  word lists, options and password styles can be matched as a set, a
  password is always generator-shaped, and an `.rdp` file is ASCII where
  `mstsc` saves UTF-16. Attribution does not depend on the disguise: an
  intruder who uses the credential is attributed whether or not they
  recognised it.
- **Reads of a breadcrumb's file are not recorded while its reference
  token is paused or revoked** (the agent's report answers `404`), and
  raise `agent_report_refused` once the token is deleted for good; the
  console shows the token's status beside the breadcrumb. Its credential
  still attributes.
- **An orphaned breadcrumb's file stays on its host**: no agent is left to
  remove it. The console's Breadcrumbs page lists these, and abandoned
  ones, as files left on hosts, and the confirmation to retire an agent
  counts the breadcrumbs it would leave.
- **Run one API process per database.** A second process with another
  master key keys the breadcrumbs' HMACs to itself at its start, and the
  first then attributes none of them (it logs a warning).
- **Inline decoy text and decoy token ids are readable by every role that
  can list agents.**
- **The honeypots' key store** does not sync its directory after a
  rename, is not safe for two agents sharing one state directory, and a
  key made again after the store could not be used changes what clients
  see with only a log line.
- **A cloud decoy sees only what its cloud reports.** The AWS module
  reports management calls CloudTrail records in the module's region, and
  IAM and global STS calls, which it records in `us-east-1`; not calls in
  any other region, not data events of a type the trail does not log (S3
  object reads and writes, for example, unless it logs them), and nothing
  of a key that is only tested offline (a scanner
  that checks its shape). Whether CloudTrail's record of a call AWS denied
  reaches EventBridge, AWS's documentation does not say. The Azure module
  reports sign-ins of the decoy application only, minutes after Entra ID
  logs them, and a new diagnostic setting can take up to three days to
  send its first logs.
- **A cloud report can arrive late, or not at all.** The AWS module posts
  at most 5 events a second; EventBridge queues the rest and retries them
  for up to 24 hours, then drops them; there is no dead-letter queue. The
  Azure alert posts each sign-in twice by design (the console records one
  incident when the alert carries the sign-in's time as a dimension, which
  was not exercised), can miss rows when a run is delayed by more than
  five minutes, and posts at most 6,000 sign-ins a run.
- **A cloud decoy's ingest secret is readable outside the console.** The
  module's Terraform state holds it with the key's secret. On AWS,
  EventBridge keeps it in a Secrets Manager secret in the account, readable
  by anyone allowed to read that secret; on Azure the action group's
  webhook address holds it, readable by anyone with Reader on the module's
  resource group or above. Whoever holds it can
  post events the console records as `key_used`, stating any address and
  any time within the window ingest trusts; can spend the token's 10 forced alerts of an hour, so that a real
  use is reported in a `critical` digest up to an hour later (its incident
  is recorded `critical` at once); and can pre-empt a real event's record
  by posting first a forged one with the same CloudTrail `eventID` or
  sign-in fields. An ingest secret cannot be rotated: delete the token,
  `terraform destroy` its module, and make a new one.
- **Deleting a cloud token removes nothing in the cloud.** Run
  `terraform destroy` with its module: the AWS access key has no end
  date, and the Azure client secret is valid until 2099.
- **The gateway's cloud body slots can be filled.** 16 sources (IPv4
  addresses, or IPv6 /48s) holding 4 stalled bodies each take all 64, for
  up to 10 seconds at a time; the cloud's posts are then answered `503`
  and depend on its own retries. Providers that post from one IPv6 /48
  share its 4 slots. A gateway origin with a path prefix is not supported:
  a module needs a bare `https` origin whose host is a token domain.
- **A cloud token's hold can be released wrongly in two ways.** An agent
  that reports a refusal it did not make releases the token of its own
  breadcrumb, whose key it already received; and a report of a changed
  file that arrives after a breadcrumb was released does not hold the
  token again.
- **An Active Directory decoy is seen only where an agent reads the log,
  and only what the log holds.** The domain controllers must audit, success
  and failure, "Audit Kerberos Authentication Service" (4768, 4771),
  "Audit Kerberos Service Ticket Operations" (4769), "Audit Credential
  Validation" (4776) and "Audit Logon" (4624, 4625); without it nothing is
  logged and nothing is reported, while the sensor shows `running`. An
  event is logged only on the controller that handled the request, so
  every controller needs an agent with a `winlog` sensor. Directory reads
  and LDAP reconnaissance of the account (4662) and changes to it (5136)
  are not read.
- **The `winlog` sensor reads every 4624, 4769 and 4776 on a controller.**
  Its query names event ids only, and names are matched in the agent:
  4769 is logged for every service ticket the controller issues, and each
  is rendered and scanned. The scan of an event that names no decoy
  allocates nothing (`TestWinlogDropsOtherAccountsCheaply`, which also
  reads 100,000 such events); what this costs on a real controller was not
  measured.
- **What a `winlog` report means, and what it misses.** A Kerberoast that
  asks for an AES ticket is reported as well; `weak_etype` marks RC4 and
  DES. An NTLM logon to the controller itself gives two reports (its 4776
  and its 4624 or 4625). A backlog read after the agent was stopped can
  give up to 20 reports for each decoy, and 200 in all, for each second
  of it. An event log record over 64 KiB, or one Windows cannot render, is
  skipped and never parsed; since it may have named a decoy, its count is
  reported (`events_skipped`). A name the directory may
  resolve to the decoy but that differs in more than ASCII letter case (a
  full-width letter, the Kelvin sign) is not matched. A lost position (a
  cleared or wrapped log) is reported, and the events in between are not
  read. Reports of an `ad_account` token still in an agent's spool when a
  save unbinds it are refused, with `agent_report_refused`; a listed token
  is not hard-deleted, so deleting one does not raise it.
- **The event log binding's guards are syntactic.** `unsafe` in
  `agent/internal/winevt/winevt_windows.go` could still rewrite a loaded
  DLL's name through a pointer cast; that file is a reviewer's obligation
  ([Agent trust](#agent-trust)).
- **The `ad_account` scripts can be recognised.** The source is public:
  their shape, and a password drawn as they draw it, can be matched by
  whoever finds a script. The object in the directory carries only what
  the operator chose.
- **The decoy object's shape is the same in every deployment.** A user
  decoy has no UPN, `displayName`, `givenName` or `sn`, its CN equals its
  account name, and its logon count is 0; a computer decoy has no
  `operatingSystem`. A careful attacker can fingerprint that shape. The
  operator may set those attributes by hand after the script has run;
  the sensor matches the account name only, so it is unaffected.
- **A `kerberoast` decoy's SPN must not name a real host or alias in the
  domain**: it could break Kerberos for that host's service. The schema
  checks the SPN's form, not what it names.
- **CI runs the SSH real-client tests but not the `smbclient` or
  `xfreerdp3` ones** (those binaries are not installed there, so the
  recorded fixtures are replayed), and it runs no e2e suite.
- **A large fleet and a console outage.** An API outage longer than five
  minutes raises one `agent_silent` and later one `agent_recovered` per
  agent. This has not been exercised with thousands of agents.
- **A suppression covers everyone in its network.** An intruder inside an
  authorised scanner's network, during its window, is recorded and listed
  but pages nobody, unless a hit is `critical` (a breadcrumb's password
  proved or a cloud key used). The limits (a /16 or /48 at most, 90 days at
  most, a reason, an announcement to every channel that takes system
  alerts) bound the blind spot; they do not remove it. Suppress the
  scanner's own addresses, for the time it runs. A DNS hit's source is the
  address its UDP query claims, which a sender can forge: a DNS-kind hit
  can be made to fall inside a suppressed network, or to carry a known
  network's label.
- **The last channel that takes system alerts can be silenced unannounced.**
  A channel change that can narrow what it receives (turning it off,
  deleting it, pointing it elsewhere, throttling it, its `system` switch
  off, a higher `minSeverity`, fewer token types, ids or tags) raises a
  `channel_changed` system alert (high) to the channels that took system
  alerts before the change, the changed one included unless it was turned
  off, deleted or pointed elsewhere; so is a token tag change that moves a
  tag a live suppression or an enabled channel's filter names
  (`token_tags_changed`). Turning off, deleting or re-pointing the last
  channel that takes system alerts is told to nobody, and after that a
  suppression is announced to nobody: the API answers `announced: false`
  and the console says so to the person making it, and an announcement no
  channel took is not sent later. A new secret or another signing is not
  announced: deliveries then fail, which `channel_failing` reports.
  Revoking or hard-deleting tokens stops their detection and is audited
  (`token.status`, `token.delete`, `token.bulk`), not announced. Review
  those rows in the audit log.
- **One group save stops a sensor on every member.** A profile save that
  removes or disables a sensor (`sensors: []` included) does so on all
  the group's members at their next heartbeat, with no step-up asked of
  the session. It is audited with the counts removed, disabled and still
  enabled, and announced as `group_sensors_reduced` (high) to the channels
  that take system alerts, past the hourly limit; with no such channel it
  is told to nobody. The agents keep sending heartbeats, so
  `agent_silent` does not fire. A save that keeps a sensor running but
  narrows what it covers (a `file_watch` path moved, an `smb` share's
  files dropped) raises nothing. Keep at least two channels with `system`
  on, and review `agent_group.update` and `agent_group.member_remove`
  rows.
- **A source label is a hint, not attribution.** An agent named beside an
  address is one whose last heartbeat, within the last 7 days, came from
  it, as the API saw it (through `F0_TRUSTED_PROXIES`): hosts behind one
  NAT share an address, a host that moved leaves its old address
  unlabelled, and whoever holds an agent's key can heartbeat from anywhere
  and so put that agent's name beside their address. A known network's
  label is what an operator typed. Neither changes a severity or a route.
- **Every role reads tokens' owners and placements, known networks,
  suppressions and agents' last addresses.** A placement says where a
  decoy was planted: together they are a map of the deception, readable by
  a `viewer` key and by the MCP server's `list_tokens`. They are kept out
  of a token's generated files, the gateway's internal routes and every
  alert payload, not from readers of the console.
- **Key confirmation proves possession.** Within 5 minutes of a
  confirmation, a session reveals as before; a bearer key is never asked,
  so a stolen key reveals whatever its role may; and viewing the bootstrap
  enrollment token asks for no step-up (an agent it enrolls is new and
  holds no breadcrumb).
- **ATT&CK techniques and coverage are labels and estimates.** A hit's
  techniques come from its token type, an `ad_account` kind and the
  reporting sensor's kind, which the agent states; they never set a
  severity, a route or a suppression. The Coverage page counts what
  would raise an incident as configured and last reported (active
  tokens, a cloud token only once its key is armed, an `ad_account`
  token only through a `winlog` sensor that lists it; enabled sensors of
  active tokens that their agent has not reported `failed`; delivered
  deployments; planted breadcrumbs; nothing on an agent not seen for
  more than 24 hours, which it lists as stale), not what an attacker
  would find. It trusts the agent's reports: a sensor's state and an
  agent's heartbeat come from the agent, so a compromised agent that
  keeps beating can keep its host covered, and a host down for less than
  24 hours still shows covered. It matches an
  agent to a known network by the address its last heartbeat came from,
  as the API saw it: hosts behind a NAT are counted where their outside
  address lies, and an agent's key held elsewhere can move it.
- **`tag_tokens` is checked by the MCP server, not the API.** The check
  that keeps it from bringing a token under a suppression or out of a
  channel reads the suppressions and channels, then posts: a change made
  between the two is not seen (a new suppression is still announced as
  `suppression_changed`, and the tag change, when it moves a tag a live
  suppression or an enabled channel's filter names, as
  `token_tags_changed`), and
  a client that calls `POST /api/v1/tokens/bulk-tags` itself with the same
  key is not checked at all.

**Not exercised end to end for this release:** the release workflow with
the real signing secret; an installer run by an operator whose uid is not
1000, through `sudo docker`, with user-namespace remapping or rootless
Docker (user-namespace remapping is not supported as installed);
receiving email tokens on port 25, and importing a real TLS certificate
for the token domain; a fleet of thousands of agents. For the honeypots:
`mstsc`; Windows Explorer or any other Windows SMB client (the Windows
query and information classes the share answers are written from the
specification, and `FSCTL_VALIDATE_NEGOTIATE_INFO` is covered by a unit
test only); a client that starts with Kerberos; any client other than
`xfreerdp3`, `smbclient` and OpenSSH; the agent's key store on Windows.
For the agent packages: real systemd (the container tests stub
`systemctl`), an arm64 install, the MSI on a Windows host other than CI's
runner, and the MSI a release publishes (CI installs another build of the
same source).
For host writes and breadcrumbs: the writer's Go test suite ran on an
isolated Windows machine as a test binary (140 passed, 1 skipped), with
no enrolled agent. Not exercised: macOS (`/private` and APFS case
folding); an agent running as root writing into another account's home
(the `/home/<name>` and `/root` branches, and the change of owner to
that account); an agent not running as root; cloud-synced folders on
Windows (OneDrive's); a full disk; NTLMv1 with extended session security
from a real client; `net.exe` given a quoted password that starts with
`-` or `?`; `mstsc` opening a planted `.rdp` file (FreeRDP did).
For cloud decoys, nothing was applied to a live AWS account or Azure
tenant. `terraform validate` passed on both modules at their lowest
provider versions and the newest at the time (Terraform 1.17.3; aws
5.27.0 and 6.75.0, azuread 3.10.0, azurerm 5.16.0); the `azurerm` 4.11
floor was validated once, on 2026-12-12, at 4.11.0. Validation checks no
query and nothing the provider checks at apply. The provider events the tests post are
written from the providers' documentation
(`packages/shared/test-vectors/cloud-events`), not captured. Not
exercised: `terraform plan` and `apply`; whether Azure Resource Manager
accepts the alert's query (the riskiest unknown); the Entra ID P1 or P2
licence the sign-in logs need; whether read-only calls, and calls AWS
denied, reach EventBridge in a given account; EventBridge's retries and
delay; an event near EventBridge's 256 KiB maximum; Azure's ingestion and alert delay, how a
sign-in record that arrives late is dated and found, several sign-ins in
one alert, whether `CreatedDateTime` survives as a dimension, and a
`Resolved` notification; whether the AWS command-line tool and SDKs or
the Azure SDKs read a planted file as written (the end-to-end script
parses it with a small reader); AWS GovCloud and China (not
supported).
For Active Directory decoys there was no domain controller and no
domain. Neither script was run (no PowerShell was available): both were
read as text and reviewed, and their generation is tested. No Kerberos
event and no 4776 came from a real controller: the event fixtures were
written from, and checked against, Microsoft's documentation of each
event. Run by hand on 2026-12-12 on an isolated Windows machine without a
domain, with test binaries and no enrolled agent: the subscription read
real 4624 records from the Security log, saved a bookmark and resumed
after it; the whole sensor reported a real logon of the test's own
account as `logon_succeeded`, and reported nothing for an absent account
while reading other events. Not exercised: a cleared or wrapped Security
log under the strict bookmark; a restart of the event log service; the
sensor's cost and throughput on a real controller; the binding's
behaviour on an Event Log service restart and on a very large batch
(`RPC_S_INVALID_BOUND`) was not verified.
For organisation and triage: the incident group backfill was measured on
a developer machine with generated data, about 0.4 s for 50,000 incidents
and 4.4 s for 400,000, and survived a process killed in the middle of it;
it was not run on a production-size database. Suppressions were exercised
with generated hits only, not against a real scanner.
For fleet policy: groups were exercised with up to five members, not with
a group of hundreds; approval with the agent's own tests on Linux and with
agents faked over HTTP, not on a Windows host. The agent's partial restart and its held
values were exercised on Linux; on Windows the agent's packages were
compiled and vetted (`GOOS=windows`), not run.
For the agent packages: the deb and rpm were installed, upgraded, removed
and purged in Debian 12 and Rocky Linux 9 containers with no network, with
`systemctl` a stub that records its calls and a test console on the
container's loopback address; real systemd never ran them. The arm64
packages were inspected, never installed. The MSI was installed, upgraded
and uninstalled on GitHub-hosted `windows-latest` runners only (a failed
enrollment rolled back, the launch condition, an enrollment against a test
console on the runner's loopback address, the service running with the
recovery actions the agent set, a property-less upgrade, the move from an
agent enrolled before), never on a real Windows host outside CI. There is
no apt or dnf repository.

## How to verify

The main claims above have an automated check, listed here; the list
after the table names what has none. Run the API tests with
`cd apps/api && npx vitest run src/<file>`, the agent tests with
`cd agent && go test ./...`, the deployment tests with
`node --test 'deploy/*.test.mjs'`.

| Claim | Check |
|---|---|
| Every route declares a permission or a scope, and every write route an audit action | `apps/api/src/authz.test.ts`: "every route is classified, and every write route names an audit action" |
| The permission table cannot drift unnoticed | `authz.test.ts`: "no route is undeclared, and none that changes something asks for read alone", "the access table is exactly this one" |
| A placeholder credential stops the start | `authz.test.ts`: "the API refuses to start while a token still begins with change-me, naming the variable"; `apps/gateway/src/startup.test.ts`: "refuses an internal secret that is still a placeholder, naming the variable only"; `deploy/install-lib.test.mjs`: "a placeholder token counts as unset: a real one is generated, with a note", "the shipped deploy/.env.example holds no credential: the installer generates all three" |
| The last admin key cannot be revoked, and open mode does not return | `apps/api/src/auth.test.ts`: "the last usable admin key cannot be revoked while no admin token is set", "with an admin token set, the last admin key can be revoked" |
| A kept channel secret cannot be sent somewhere new | `apps/api/src/alert-channel-redirect.test.ts`: "an Elasticsearch channel: a new url with the password kept is refused and nothing is sent there", "an HMAC webhook: switching to legacy and then moving the url sends the secret nowhere", "an email channel: a new SMTP host or port with the password kept is refused" |
| A role without `channels:write` reads no more of a channel URL than its origin | `alert-channel-redirect.test.ts`: "is whole for a role that may edit channels and cut to its origin for one that may not" |
| A `5xx` answer carries no internal text | `apps/api/src/error-handler.test.ts`: "is the fixed body with the request id, and the thrown text is only in the log" |
| An audit detail is bounded | `apps/api/src/audit.test.ts`: "a detail over 4 KiB is replaced by its size" |
| A reveal that cannot be audited reveals nothing | `apps/api/src/vault.test.ts`: "a reveal that cannot be audited reveals nothing" |
| An undeclared route is refused | `authz.test.ts`: "an undeclared route answers 500 route_unclassified to everyone" |
| Each role gets exactly its permissions | `authz.test.ts`: the `describe.each` over the roles against `MATRIX`, one route per permission |
| An expired key is refused | `apps/api/src/sessions.test.ts`: "an expired key is refused like an unknown one" |
| The console signs in with a session and stores no key; a viewer sees no write control; sign-out ends the session | `scripts/e2e/session-ui.mjs`, checks 1–3, 7 and 9 (needs the demo stack, see `AGENTS.md`) |
| A cross-site write with the cookie is refused | `sessions.test.ts`: "refuses a cross-site write made with the cookie" |
| No secret is readable in a database written with a master key | `apps/api/src/sealed-secrets.test.ts`: "a database written with a master key holds none of the secrets"; `apps/api/src/vault.test.ts`: "with a master key the stored value is sealed" |
| Secrets deleted before the first keyed start do not stay in the file | `sealed-secrets.test.ts`: "the first start with a master key compacts once, even when nothing is left to seal" |
| An alert email's lines cannot be forged by an event | `apps/api/src/alerts/render.test.ts`: "an email's lines cannot be forged by a DNS query name", "an email's lines cannot be forged by a source address or an HTTP field" |
| The gateway asks the API about token ids only | `apps/gateway/src/candidates.test.ts`: "asks the API nothing for a first segment that is not a token id", "a DNS name of 127 labels gives only the labels with the id shape, each once" |
| The API will not start without the key once secrets are sealed | `apps/api/src/sealing.test.ts`: "rule 3: refuses to start without the key once data keys exist" |
| An SSH password reaches no stored event, alert or read route; reveal is role-gated and audited | `vault.test.ts`: "an SSH login's password is in no stored event, alert payload or read route", "reveal as %s", "a reveal writes an audit row without the value" |
| An MCP tool returns what the API returned for the caller's key | `apps/mcp/src/http.test.ts`: "a tool result is what the API returned for that key" |
| An id in an MCP tool's arguments cannot change the API route | `apps/mcp/src/tools.test.ts`: "ids in tool arguments" |
| No MCP tool deletes, revokes or pauses a token or writes to a suppression, known network, sensor or group; the tool list is pinned | `tools.test.ts`: "is exactly the pinned list: no revoke_token", "every tool, called with valid arguments, calls only allowlisted routes, never a DELETE or a detection-reducing route" |
| `tag_tokens` cannot bring a token under a suppression or out of a channel, and fails closed | `tools.test.ts`: "refuses to add a tag a scheduled or active suppression names, naming the suppression, and never posts", "refuses to remove a tag a channel's filter names, naming the channel, and never posts", "fails closed: a read that fails (500, 403) or answers another shape refuses, and nothing is posted" |
| An MCP tool passes on no field its answer's shared schema does not name | `tools.test.ts`: "the new read tools parse each answer with its shared schema", "the older tools parse each answer with its shared schema too" |
| Every 2xx JSON answer an API test reaches matches its documented schema, the check never runs in production, and a mismatch logs no value | `apps/api/src/openapi/answer-check.test.ts`: "turns a 2xx JSON answer that lacks a documented field into 500 answer_undocumented, and logs why", "logs where an answer is wrong, never the value it holds", "checks by default under vitest only: production never sets VITEST", "is switched off by the API's own start-up, whatever the environment says" |
| The OpenAPI document names every route with the access the server declares, and the committed copy is current | `apps/api/src/openapi/openapi.test.ts`: "names every route the server serves, and no other", "carries each route's access as the server declares it", "is the committed docs/openapi.json" |
| Refusals cannot flood the audit log | `agent-trust.test.ts`: "writes at most one refusal row a minute per agent and token", "writes at most five refusal rows a minute per address, then the count of the rest" |
| A malformed retention value stops the start | `apps/api/src/retention.test.ts`: "refuses a value that is not a whole number of days" |
| The console's headers are generated; services drop every capability | `deploy/install-lib.test.mjs`: "both console blocks carry the headers; HSTS only with TLS", "every service drops all capabilities and forbids new privileges; only init-perms adds any" (needs Docker) |
| An agent cannot report another agent's token | `apps/api/src/agent-trust.test.ts`: "an agent reporting another agent's token gets 422 and nothing is recorded"; `apps/api/src/agent-monitor.test.ts`: "a refused report raises agent_report_refused" |
| Enrollment cannot take over a host | `agent-trust.test.ts`: "enrolling under an existing hostname is refused", "after the window is opened, re-enrollment succeeds once" |
| Attacker bytes do not stop the agent | `agent/internal/sensors/rdp_test.go`: `TestRDPHeaderWithNothingAfterItDoesNotPanic`; `agent/internal/sensors/guard_test.go`: `TestPanickingHandlerClosesOneConnectionAndTheSensorKeepsAccepting` |
| Every fuzz target runs in CI | `agent/internal/sensors/fuzz_test.go` and `agent/internal/hostwrite/fuzzci_test.go`: `TestEveryFuzzTargetRunsInCI`, and the steps "Fuzz the sensor parsers (10 s per target)" and "Fuzz the other agent parsers (10 s per target)" in `.github/workflows/ci.yml` |
| The RDP sensor reads the standard Connection Request, no longer the old layout, and answers by what the client offers | `agent/internal/sensors/rdp_test.go`: `TestRDPParsesTheStandardLayout`, `TestRDPTheOldLayoutIsNoLongerAccepted`, `TestRDPAnswersByWhatTheClientOffers`; `rdp_credssp_test.go`: `TestRDPFixtureFromXfreerdp` (replays bytes recorded from `xfreerdp3`) |
| The honeypots' keys are written `0600` and stay the same across restarts | `agent/internal/keystore/keystore_unix_test.go`: `TestValuesAreWritten0600`, `TestAFileWidenedTo0644IsNarrowedBeforeUse`; `agent/internal/sensors/ssh_keys_test.go`: `TestSSHHostKeysAreTheSameAfterARestart`; `rdp_cert_test.go`: `TestRDPCertificateSurvivesARestart` |
| The SMB share is read-only | `agent/internal/sensors/smb2_tree_test.go`: `TestSMB2EveryWriteIsRefusedAndReported` |
| No sensor executes what a client sends, starts a process or dials out | `agent/internal/sensors/shell_test.go`: `TestShellRunsNothingOnTheHost`; `noexec_test.go`: `TestSensorsRunNoProcessAndDialNothing`; `ssh_refuse_test.go`: `TestSSHForwardingIsRefusedAndReported`; the Semgrep rules `sensors-no-exec-in-handler`, `sensors-no-outbound-connection`, `sensors-no-dot-import` and `shell-no-host-access` (`sh scripts/ci/semgrep-test.sh`) |
| Everything the console can make an agent write goes through the host writer | `agent/writeguard_test.go`: `TestConsoleReachableCodeWritesOnlyThroughTheHostWriter` |
| The writer never writes over a file it did not create, never follows a link at the path, and checks the resolved parent against the rule again | `agent/internal/hostwrite/write_test.go`: `TestCreateRefusesAFileItDidNotCreate`, `TestCreateNeverFollowsALinkAtThePath`, `TestCreateResolvesTheParentAndRechecks` |
| A manifest that cannot be read refuses every write; a lost one knows no file | `write_test.go`: `TestATruncatedManifestRefusesEveryWrite`, `TestALostManifestKnowsNothing` |
| A deployment over a file the agent did not create is refused and the file is unchanged | `agent/internal/deploy/deploy_test.go`: `TestADeploymentOverAFileTheAgentDidNotCreateIsRefusedAndTheFileIsUnchanged` |
| The API and the agent apply the same host path rule | the host path vectors in both suites: `packages/shared/src/host-path.test.ts`: "agrees with every vector"; `agent/internal/hostwrite/paths_test.go`: `TestCheckPathAgreesWithTheSharedVectors` |
| A breadcrumb's password used against a honeypot makes a critical incident that names it, and its alert says so | `apps/api/src/attribution.test.ts`: "an SSH password from a breadcrumb: critical, names the breadcrumb and host A; the alert says so", "a verified NTLMv2 response is a password match" |
| An NTLM capture is checked against a bounded number of breadcrumb passwords | `attribution.test.ts`: "verifies at most 16 candidates" |
| A breadcrumb's password is revealed only to `credentials:reveal`, and the audit row does not hold it | `apps/api/src/breadcrumbs.test.ts`: "reveal is for credentials:reveal and audited without the value" |
| Only the breadcrumb store reaches a password, its HMAC or its key id | `apps/api/src/breadcrumbs/store.test.ts`: "the password, its HMAC and its key id are reachable only through the store" |
| On a running stack with two agents: a breadcrumb's credential used with real `ssh`, `smbclient` and `xfreerdp3` is linked to it (critical on a password proof, `likely` by user name), deployments are create-only, retire removes only an unchanged file, a file already at the path is left as it is, and a viewer can list but not reveal | `node scripts/e2e/breadcrumbs.mjs` (self-contained; 11 checks; needs `ssh`, `smbclient` and `xfreerdp3`, and runs in a private network namespace, see `AGENTS.md`) |
| A cloud key's use, posted by the gateway with the token's ingest secret, is a critical `key_used`; anything else on the path is a low probe, whoever else knows the secret | `apps/api/src/cloud-ingest.test.ts`: "the right secret: critical key_used, source the event's address, time the event's", "a wrong secret of the right length is a probe", "a console key that knows the secret gets a probe", "an agent bound to the token that sends the secret is never key_used and never critical" |
| The presented cloud secret is stored nowhere | `cloud-ingest.test.ts`: "drops detail.cloud_secret and the x-api-key header in any case, lists neither, vaults neither", "the presented secret is nowhere after ingest" |
| A cloud decoy's secrets are sealed and reachable only through its store, by the callers named | `apps/api/src/cloud/store.test.ts`: "the ingest secret and key secret are sealed with a master key and open again", "no other API source names cloud_decoys", "cloudModuleInput, cloudCredentialsFile, cloudKeySecretForReveal and cloudSecretVerdict are called only from the files named" |
| A cloud decoy's downloads need `credentials:reveal` and `tokens:write` and are audited before they are sent | `apps/api/src/cloud-routes.test.ts`: "the two downloads need credentials:reveal as well as tokens:write; arming needs tokens:write", "a download whose audit row cannot be written sends nothing", "a module and an arm need the gateway origin's host to be a token domain: 409 gateway_origin_not_token_domain" |
| The gateway's cloud body bounds hold, and the secret reaches no path or header | `apps/gateway/src/cloud-body.test.ts`: "a body of 256 KiB + 1 byte is refused 413 and the event says too_large", "a body that stalls is answered 408 after the deadline", "the 65th body in flight is answered 503 at once", "one source cannot hold every slot: its fifth body is answered 503 and another source is read meanwhile", "an IPv6 /48 is one source for the in-flight cap (16 /64s of one sender cannot hold every slot)", "the secret header and the path segment never reach the event", "random bodies never throw and always give a schema-valid event" |
| A used cloud key names the breadcrumb that planted it; a burst of uses pages at most 10 times a token an hour | `apps/api/src/cloud-attribution.test.ts`: "a used key planted by a breadcrumb: critical, names the breadcrumb and host A; the alert says so", "at most 10 key_used a token an hour are forced: 300 uses from 300 addresses give 10 alerts, the rest a digest" |
| A cloud key is planted in one place (a breadcrumb or a decoy file, never both), never as `default`, never in `.aws/config`, and its token is not deleted while planted | `apps/api/src/cloud-breadcrumbs.test.ts`: "a second breadcrumb on one cloud token is refused, even after the first is retired", "a plant refused before any write frees its token once it ends: planted again on another agent, the token's from then", "a profile named default, in any letter case, is refused for either kind, saying why; a drawn one is never default", "the AWS config file is never planted (the host path rule); every file written is a credentials section [`<name>`]", "a bulk delete naming a token a live breadcrumb carries deletes nothing; a soft revoke is allowed", "a share may not serve a token a breadcrumb holds; a released breadcrumb holds none", "a plant may not carry a token any sensor's decoy file names; once the file is gone, a key never delivered may be planted", "a key a sensor delivered stays held after its file is gone, through a re-arm with the same key, until a new key is armed", "a breadcrumb whose file was ever written holds the token from every share for good: retired or orphaned", "the rendered file is cleared in the same transaction (with a master key)", "paused or revoked: a pending one is refused by the API (said in the list), delivered again once active; a planted one stays" |
| A cloud incident's alert says what happened, a probe nothing of what it claims, and a missing address reads "not stated" | `apps/api/src/alerts/render.test.ts`: "a key_used: the outcome, the call, the stated caller and the key id's words", "a probe states nothing of its cloud fields; other events and other tokens get no line", "every text channel says it, and a missing address reads not stated, never undefined" |
| On a running gateway, API and agent, with provider events written from the providers' documentation and no cloud account: a planted AWS or Azure key used is a critical `key_used` linked to its breadcrumb and host, anything else a low probe; the gateway's body limits hold; one key is planted in one place; a burst of uses pages ten times; no ingest or key secret is found anywhere but the planted file and its delivery | `node scripts/e2e/cloud.mjs` (self-contained; 7 checks; runs in a private network namespace, see `AGENTS.md`) |
| A cloud token is never deployed, and is served as a decoy file only once armed | `apps/api/src/sensor-config.test.ts`: "a cloud token is never deployed", "an unarmed one is left out as not_armed" |
| An `ad_account` script sets a password nobody sees, prints only the GUID, names neither the product nor the token, removes only the object whose GUID and name match, and keeps hostile config out of code | `packages/tokens-core/src/directory-tokens.test.ts`: "draws a long password from the system generator and never shows it", "never hands the password to a cmdlet, and never holds it as one string", "prints the object GUID and nothing else", "names neither the product nor the token", "has a remove script that checks the name before it removes", "keeps hostile config out of code: the schema refuses it, and a quote would be doubled", "doubles each of the five quote characters PowerShell accepts" |
| A `winlog` sensor is saved only as the rules say, binds its tokens only while enabled and listed, keeps a listed token from a hard delete, is disabled when its agent re-enrols on another system, and an agent's `critical` on an `ad_account` token is `high` | `apps/api/src/winlog-sensor.test.ts`: "a single hard delete is refused 409 naming the agents, enabled or disabled sensor; a revoke is not", "a bulk delete with one listed token deletes nothing and names it", "no report refusal (and no compromise alert) follows from deleting, pausing or revoking a listed token", "has its winlog sensor disabled and its ad_account bindings removed, in the enrolment, audited", "refuses an enabled winlog on a non-Windows agent, accepts a disabled one", "refuses a token that does not exist, is not an ad_account, or is not active, and names it", "at most one enabled winlog sensor per agent", "bound while listed by an enabled winlog; unbound by a save that drops it, disables it or removes the sensor; others keep theirs", "are refused, naming both tokens and the name (case folded, computer with its $)", "a deployment of an ad_account token to a host is refused", "a decoy file of an smb or ssh sensor cannot name an ad_account token", "is refused with the target_invalid refusal of the route, enabled or not", "a bound token's critical report is stored as high; an unbound one is 422 token_not_assigned" |
| The `winlog` sensor reports only events naming a decoy, inert, at most 20 a second of the log for each decoy and 200 in all, with a stable event id, and reports a lost position and the records it skipped | `agent/internal/sensors/winlog_test.go`: `TestWinlogAcceptance7`, `TestWinlogMapsEveryRowOfTheTable`, `TestWinlogMatchesNamesIgnoringCaseRealmAndDomain`, `TestWinlogReportsWhatAClientTypedInert`, `TestWinlogDetailHasNoCredentialKey`, `TestWinlogSubscribesByEventIDOnly`, `TestWinlogThousandEventsInOneSecondGiveTwentyAndASummary`, `TestWinlogRateLimitIsPerDecoyWithACeiling`, `TestWinlogJunkAboutOneDecoyDoesNotHideAnother`, `TestWinlogReportsSkippedEvents`, `TestWinlogReplaysABacklogInFull`, `TestWinlogEventIDIsStablePerRecord`, `TestWinlogReportsEachLostPosition`, `TestWinlogSubscribesAgainAfterAnError`, `TestWinlogDropsOtherAccountsCheaply`, `TestWinlogAgreesWithTheSharedLists`; `winlog_event_test.go`: `TestWinlogParseDoesNotExpandEntities`, `TestWinlogParseToleratesWhatXMLRefuses`; `agent/incident_test.go`: `TestAReportOfOneRecordCarriesTheSameEventIDEachTime`; `FuzzWinlogEvent` |
| The event log binding loads only `wevtapi.dll`, takes only its six procedures, and resumes or reports a lost position | `agent/internal/winevt/guard_test.go`: `TestTheBindingReachesOnlyWevtapiAndItsSixProcedures`, `TestTheBindingGuardRefuses`, `TestTheBindingGuardRefusesWhatTheDirectoryHolds`; the Semgrep rules `winevt-no-dynamic-dll` and `winevt-only-wevtapi`; `reader_test.go`: `TestAStoredBookmarkIsUsedWhileTheLogHoldsIt`, `TestABookmarkTheLogNoLongerHoldsIsLostOnce`, `TestAStalePositionLaterInARunIsLostAndReadingGoesOn`, `TestEventsThatCannotBeRenderedAreSkippedUpToARun`. The Windows tests (`winevt_windows_test.go`, `agent/internal/sensors/winlog_windows_test.go`) run only on Windows, by hand |
| The honeypots' bounds hold | `agent/internal/sensors/shell_round5_test.go`: `TestShellSessionEndsAtItsReportCap`, `TestShellPasswordFieldIsBounded`, `TestSSHSessionsAreCappedPerSensor`, `TestReportTextIsNeverLonger`; `shell_test.go`: `TestShellOutputIsCappedAt256KiB`; `shell_round3_test.go`: `TestShellWorkBudgetEndsTheSession`; `shell_round2_test.go`: `TestShellPausesStayWithinTheBudget`; `ssh_refuse_test.go`: `TestSSHSessionsAreCappedPerConnection`, `TestSSHRefusalReportsAreCappedPerConnection`; `smb2_session_test.go`: `TestSMB2CredentialReportsAreCappedPerConnection`; `smb2_tree_test.go`: `TestSMB2CompoundReadsShareOneReadsWorth`, `TestSMB2CompoundReadsHeapIsBounded`; `decoyfs_test.go`: `TestParseDecoyFilesStopsAtSixteen` |
| A password piped to the shell's `sudo -S` goes to the vault and is masked in the command that delivered it | `agent/internal/sensors/shell_round2_test.go`: `TestShellCapturedPasswordsAreMaskedOnTheirLine`, `TestShellMaskingKeepsTheEvidence`; `shell_round5_test.go`: `TestShellMaskedValuesTravelInThePasswordField`; `shell_test.go`: `TestSSHSudoSPasswordIsNeitherACommandNorLogged` |
| Every command the shell acts on is reported: 37 ways of hiding a `wget` (aliases, `sudo bash -c`, substitutions, variables, here-documents piped to a shell, `nohup`/`time`/`timeout`, bytes that are not UTF-8, an address hidden in a masked password, a host past the 256-byte cut of its target, a value masked that its report does not carry) each either put its address in some event or are not acted on (the 3 that reach the 64-report cap and the 2 ninth targets); a file read past the cap is not shown | `agent/internal/sensors/shell_round5_test.go`: `TestShellRoutesHideNoAddress`, `TestShellNetworkCommandsCarryTheirTargets`, `TestShellFileReadPastTheCapShowsNothing`; `shell_round4_test.go`: `TestShellCutLinesReportWhatTheyRun` |
| Three real clients against a running agent: `xfreerdp3` gives `cookie_user` and a CredSSP capture whose hash is only in the vault; `smbclient` lists the share, fetches a file and is refused a `put`, each reported; OpenSSH sees the same host key after the agent restarts, each command is reported and nothing is written on the host; an open SSH session outlives a change to the rdp sensor's port, which `xfreerdp3` then reaches | `node scripts/e2e/honeypots.mjs` (self-contained; 4 of 4; needs `xfreerdp3`, `smbclient` and `ssh`, and runs in a private network namespace, see `AGENTS.md`). The Go tests `TestRDPRealClientXfreerdp`, `TestSMBRealClientSmbclient` and `TestSSHRealClientOpenSSH` run the same clients against a sensor when they are installed and are skipped otherwise |
| An older signed manifest is not applied | `agent/internal/update/update_test.go`: `TestAnOlderSignedManifestIsNotApplied` |
| A key session reveals, mints a key, opens a re-enrollment window or approves an agent only within 5 minutes of confirming its own key; a bearer is never asked; the bootstrap token is not, and an agent it enrolls receives no existing breadcrumb; the key is stored nowhere | `apps/api/src/step-up.test.ts`: "a session reveals within 5 minutes of signing in, and is asked after", "the session's own key confirms it for another 5 minutes", "another key of the same role does not confirm the session", "a session from before the upgrade (confirmed_at null) is asked at once", "a confirmation that does not parse, or one still ahead, is no confirmation", "a step-up does not lengthen the session", "a bearer key reveals at any age, never asked", "a stale admin session cannot mint a bearer key until it confirms its own", "the breadcrumb reveal asks a stale session, never a bearer", "both cloud downloads ask a stale session, never a bearer", "a stale session is asked before it opens a re-enrollment, whatever the agent holds; a bearer never is", "the bootstrap token is never asked: an agent it enrolls is new and receives no existing breadcrumb"; `authz.test.ts`: "asks for step-up on every route that reveals a credential, on minting a key, on opening a re-enrollment and on approving an agent"; `apps/web/src/lib/step-up.test.ts` (the console asks once and retries once) |
| A suppression holds back alerts only: the incident is recorded and grouped, never a `critical` one, the flood spends no throttle, a failure alerts, and every change is announced | `apps/api/src/suppressions.test.ts`: "records a suppressed hit, groups it unacknowledged, and alerts nobody", "never suppresses a critical incident: a breadcrumb's password proved from the scanner's address", "a suppressed flood consumes none of the token's alert ceiling, and no digest counts it", "holds back alerts only inside its half-open window", "matches by the time the hit was received, never by the time its event claims", "fails open: a lookup that throws leaves the incident alerting, logged once a minute by class", "a failure that ends the transaction itself fails the request and stores nothing", "a stored row that does not read back suppresses nothing", "refuses a network broader than a /16 or a /48, and windows that are not one", "starts at most 30 days from now, when created or edited", "creates one: 201, audited, announced on every channel with its network, window and reason", "edits: revision and an announcement per change; the window re-checked from its own start", "an analyst may read but not create, edit or end" |
| A failed group join never costs an incident or its alert, and the backfill groups as ingest does, once, all or nothing | `apps/api/src/incident-groups.test.ts`: "records the incident and its alert ungrouped, and a worker tick groups it later", "fails the request and writes nothing when the join ends the whole transaction; a retry records the incident and its alert", "keeps every group's unacknowledged count equal to its incident rows, whatever acknowledges them in any order"; `apps/api/src/incident-groups-backfill.test.ts`: "groups the stored incidents exactly as ingest would have, and says how long it took", "runs once: a second migrate changes nothing", "leaves neither the column nor a group when it fails part way, and the next start completes it" |
| Source labels change no severity; owner and placement leave the console in nothing it generates or sends; a review date stops nothing | `apps/api/src/known-networks.test.ts`: "never changes a severity: a medium hit from a labelled network stays medium and alerts as before", "names an agent only while its last heartbeat is at most 7 days old, with that heartbeat's time"; `apps/api/src/token-meta.test.ts`: "reach no artifact, stored file, gateway route or alert payload"; `apps/api/src/review-due.test.ts`: "no review-due alert carries the token's owner or placement", "a token past its review date still triggers and alerts" |
| An agent waiting for approval is given nothing and cannot report; approving it asks for a step-up and, when it is delivered breadcrumbs, `credentials:reveal`; a reject deletes only a pending agent; the waiting alert is bounded | `apps/api/src/enroll-approval.test.ts`: "a new agent under a required token: pending, alerted, given empty sets, refused, and not watched for silence", "Review Focus 3: a re-enrolment with delivered breadcrumbs, group rows and a queued deployment gets nothing until approved with step-up and credentials:reveal", "one planted and not yet delivered breadcrumb still asks for credentials:reveal", "rejecting a pending re-enrolment retires the agent as DELETE does; a new one is deleted", "agent_pending_approval is capped at 10 an hour across hosts: the 11th waits until the oldest is an hour old", "ingest.ts alone sets request.audit.unrecordedRefusal" |
| Existing enrollment tokens approve automatically, new ones hold their agents, and a bad `F0_ENROLL_APPROVAL` stops the start | `enroll-approval.test.ts`: "a managed token made now requires approval; PATCH switches it and is audited", "the migration marks existing tokens auto exactly once; a token made after it requires approval", "F0_ENROLL_APPROVAL: unset or empty is auto; anything but the two stops the API at start", "the bootstrap token approves automatically unless F0_ENROLL_APPROVAL=required" |
| A group carries sensors only, is refused whole when one member breaks a rule, and its rows are read-only on the agent | `apps/api/src/agent-groups.test.ts`: "is materialised into each member's rows, kept by id through a profile save, and read-only on the agent", "refuses the whole save, names each member and its reason, and changes nothing", "refuses a kind a group does not carry, and a token the agent's save would refuse, with that save's words", "a member add re-checks the profile's own tokens: one revoked since the save is not given to a new member", "a token a group's profile names is not hard-deleted, alone or in a bulk delete" |
| A group change that stops a running sensor on a member is announced and counted; a widening one is not | `apps/api/src/group-sensors-reduced.test.ts`: "emptying the profile raises one high alert to every system channel, and the audit counts what went", "disabling a sensor raises it, each time, and the audit counts the disabled and the still enabled", "a widening or neutral save raises nothing: a sensor enabled or added, a banner changed, a disabled sensor removed", "a reduction no host runs raises nothing: a group without members", "raises one high alert naming the host, and the audit names the removed member and the count", "raises nothing when the group ran nothing on it: an empty profile, or only disabled sensors" |
| A sensor save names its version and keeps each sensor's id; a port that is no port, or a clash, is refused | `apps/api/src/sensor-versions.test.ts`: "starts at 0, rises with a save, and refuses a second save from the same version", "is checked again in the save's transaction: a change between the first check and the write refuses the save", "answers a save that names no version 400 sensors_version_required, writing nothing", "keep an unchanged row's id, state and panics, and a changed row's id with its state cleared", "is refused 400 port_invalid, naming the sensor, whether the sensor is enabled or not", "refuses two ssh sensors on the default port, naming both" |
| A change restarts only the sensors it changes, an open session on another survives it, and a crashed sensor is retried with a back-off | `agent/internal/sensors/apply_test.go`: `TestApplyRestartsOnlyTheChangedSensor`, `TestApplyKeepsAnSSHSessionWhenItsNeighbourChanges`, `TestApplyStopsEverySensorBeforeItStartsAny`, `TestApplyRestartsACrashNotASensorThatStoppedItself`, `TestApplyBacksOffACrashedSensor`; `agent/main_test.go`: `TestSyncSensorsRestartsOnlyWhatChanged` |
| A captured value never reaches the agent's disk, is sent with every retry, and is marked lost after a restart; an earlier release's file is rewritten without it, or, when its value cannot be held, left and sent with it | `agent/internal/spool/held_test.go`: `TestHeldValueNeverReachesTheSpoolFile`, `TestHeldValueIsSentWithEveryRetryUntilDone`, `TestAfterARestartTheEventIsSentWithItsValueLost`, `TestTheMemoryFallbackHoldsTheValueAndSendsIt`, `TestAHeldStoreAtItsLimitMarksTheNextEntryLost`, `TestOpenRewritesAnEarlierReleasesFileAndHoldsItsValue`, `TestAnEarlierFileTheHeldValuesHaveNoRoomForIsLeftAndSentWithItsValue`; `agent/main_test.go`: `TestOpenSpoolHoldsTheCapturedFields` |
| A lost value is taken from an agent only, reveals nothing and proves nothing | `apps/api/src/vault.test.ts`: "an agent's lost entry is stored as sent, reveals nothing and names no value", "a lost entry from any other sender is dropped: the gateway, the admin token, a console key", "a lost entry longer than any report could carry is dropped, one at the limit kept"; `apps/api/src/attribution.test.ts`: "a value the agent lost proves nothing: a breadcrumb's user name is a likely link and the incident stays high" |
| Silence and sensor failures raise alerts | `agent-monitor.test.ts`: "raises agent_silent after 5 minutes without a heartbeat", "raises sensor_failed for a failed sensor and for a rise in panics" |
| Every Semgrep rule can fail | `sh scripts/ci/semgrep-test.sh` (each rule's fixture through `semgrep --test`, then for each rule a violation written into a real directory it covers must fail the scan under that rule's id; a rule with no fixture or no canary fails the script) |
| `SIGTERM` ends the API within 10 seconds with a clean database | `apps/api/src/shutdown.test.ts`: "SIGTERM ends the process within 10 seconds and leaves a clean database" |
| The alert pipeline still survives outages, crashes and bursts, and a flood forwarded in batches records each event once | `node scripts/e2e/pipeline.mjs` (self-contained; 6 of 6) |
| An enrollment goes to https or loopback only; the enrol file is refused when hostile or reachable by others; a packaged agent never updates itself and refuses `--install` and `--uninstall` | `agent/enrollserver_test.go`: `TestTheEnrolmentServerIsHTTPSOrLoopback`; `agent/enrollfile_test.go`: `TestReadEnrollFileRefusesAMalformedFile`, `TestReadEnrollFileRefusesAFileOthersMayReach`, `TestEnrollFileFlag`; `agent/main_test.go`: `TestAPackageManagedAgentNeverSelfUpdates`, `TestAPackageManagedAgentRefusesToInstallOrUninstall`; a flag given twice or an argument that is not a flag is refused, naming no value: `agent/flags_test.go`: `TestTheAgentsInvocationsParse`, `TestAFlagGivenTwiceIsRefused`, `TestAnArgumentThatIsNotAFlagIsRefused`, `TestMainRefusesARepeatedFlagOrAnExtraArgument`; `agent/enrollfile_test.go`: `TestEnrollFileFlag` (the MSI's command line enrols, and with `--install` or `--uninstall` appended is refused) |
| No package carries a token, key, server address or enrollment command line, and each holds the release binary | from `agent/`: `sh packaging/in-container.sh inspect <packages>` (CI and the release) |
| A deb and an rpm install, upgrade, remove and purge as documented, and leave the one-line installer's service alone | from `agent/`: `sh packaging/test-in-container.sh <package> "" <binary>` (CI: the amd64 deb and rpm, `systemctl` stubbed) |
| The MSI enrolls only from its token file, rolls a failed enrollment back, and refuses the one-line installer's service | CI job `agent-msi` (`.github/workflows/ci.yml`, GitHub-hosted `windows-latest`) |
| The claims above, sampled on a running stack: a password typed into a real agent's SSH sensor is in no stored event, incident read or `?q=` list, request the alert channels send (path, headers or body), MCP incident list (`list_incidents`), or database file (nor its WAL), and only an analyst's reveal returns it, audited with the operator's refusal; each stored secret (the webhook secret, the Elasticsearch password, the release key, the code-signing certificate and its passphrase, the vault value) is sealed in its own field and, but for the certificate, shown still in use (the HMAC, Basic auth, a signed manifest, reveal); the SSH banner carries one protocol prefix; an agent cannot report another's token (the alert names both) or re-enroll a host unasked; four truncated-RDP bytes neither stop the agent nor count a panic; a cross-site cookie write is refused; the API refuses to start without the master key, with its own message; `SIGTERM` exits 0 within 10 seconds; the built console raises no CSP violation, as an event or on the browser console, on every console page, a dialog and a toast; a password typed into the SSH sensor while the API is down is nowhere in the agent's state directory, spool included, and is revealed once the API is back, and after an agent restart before then the incident shows the entry lost, with the value nowhere; the OpenAPI document needs a key; the batch ingest route takes the gateway's key alone (an agent's key 401, an admin key 403, no key 401, nothing recorded) | `node scripts/e2e/security.mjs` (self-contained; 15 of 15; needs the ssh client and Chromium) |

**No automated check covers:**

- the console behind the real Caddy: `scripts/e2e/security.mjs` check 12
  and the UI suites load the built console under the same policy string,
  but the test sets that header, not Caddy;
- the containers at run time: that the services start without
  capabilities on a real daemon, and that `init-perms` re-owns the volumes
  of an existing deployment on upgrade (exercised by hand, not in CI);
- the Windows state-directory access list:
  `agent/internal/config/restrict_windows_test.go` runs only on Windows,
  and CI's one Windows job installs the MSI and runs no Go test;
- the release workflow, which has not yet run with the real signing
  secret;
- the deployment's network exposure on a real host (what answers on
  `:443` and `:8080` is checked only by validating the generated Caddy
  configuration), and the installer on a real host;
- the upgrade itself: the background conversion and the compaction on a
  large existing database;
- a cloud decoy's module applied in a live AWS account or Azure tenant,
  and an event a cloud sent ([Known limits](#known-limits));
- an `ad_account` script run against a directory, and a `winlog` sensor on
  a domain controller: CI runs no Go test on Windows and has no domain
  ([Known limits](#known-limits));
- the incident group backfill on a production-size database, and a
  suppression against a real scanner ([Known limits](#known-limits));
- a group of hundreds of members, and an agent waiting for approval, or
  restarting only what changed, on a Windows host
  ([Known limits](#known-limits)).
