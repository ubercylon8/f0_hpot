# Principals and roles

Every request to the API resolves to at most one principal:

| Principal | Credential | Allowed |
|---|---|---|
| Access key | `Authorization: Bearer f0k_<…>`; stored as a SHA-256 hash with a label, a role, an optional expiry and its creator | The routes its role allows |
| OIDC user | Cookie `f0_session`, opened with a verified provider identity | The current local role while enabled. Sensitive actions require recent provider confirmation |
| Key session | Cookie `f0_session`, opened with an access key or the admin token | The role of the key it was opened with, read again on every request; a reveal, a new access key, an agent's re-enrollment window or an agent's approval only within 5 minutes of confirming that key ([step-up](sessions.md#step-up-for-reveals)) |
| Environment admin | `F0_ADMIN_TOKEN`, as a bearer or to open a session | `admin` |
| Gateway | `F0_INTERNAL_SECRET` as a bearer | The internal routes only: forwarding an event (one, or a batch on `POST /api/v1/incidents/batch`, which no other principal may use), reading a token's artifact |
| Agent | Its agent key as a bearer, with its id in `x-agent-id` (in the body for the heartbeat) | Reporting incidents (`POST /api/v1/incidents`); its heartbeat route checks the key itself |
| Enrollment | `F0_ENROLLMENT_TOKEN`, or a managed enrollment token from the console | Enrolling an agent, and downloading an agent binary from `GET /api/v1/agent-releases/:file` (which any console key with `read` may also do). Under a token that holds its agents for approval, the agent it enrolls is given nothing until someone with `agents:write` approves it ([Agent trust](agent-trust.md)) |

The four roles are fixed bundles of permissions (`packages/shared/src/security.ts`):

| Permission | What it allows | viewer | analyst | operator | admin |
|---|---|:-:|:-:|:-:|:-:|
| `read` | Ordinary console reads. People and the audit log have separate permissions. Captured credentials are redacted, channel secrets masked, and a channel's URL cut to its scheme, host and port unless the role also has `channels:write`. Tokens' tags, owners and placements, known networks, suppressions, and agents' last heartbeat addresses (in the agent list and in incidents' source labels) are read with it | ✓ | ✓ | ✓ | ✓ |
| `incidents:triage` | Acknowledge incidents and incident groups, write notes on either | | ✓ | ✓ | ✓ |
| `credentials:reveal` | Reveal a captured credential ([vault](credentials.md)) | | ✓ | | ✓ |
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
written by hand.

Tests fail when a route is served without an entry (or
an entry has no route), when the document's access differs from the
server's, and when the committed file differs from a fresh build. While
the API tests run, and only then (under `VITEST`; the API's own start
passes `checkAnswers: false`, so the variable cannot switch it on in
production), every 2xx JSON answer is checked against its documented
schema, and one that does not match becomes
`500 {"error":"answer_undocumented"}` with a log line that names where it
differs and never the value.

It runs on every answer a test reaches,
reveals included, so a field an answer documents cannot go missing
unnoticed there (a few answers no test reaches, such as code signing's,
are documented from their handlers); it does not stop an answer from carrying a
field the document does not list: answers are documented open, and the
document is a description, not a filter.

The document holds no secret
and is checked like every file for public addresses.

Presented secrets (agent key hashes, the admin token, the internal secret,
the bootstrap enrollment token, session ids) are compared in constant time.

**Open mode.** An API with no `F0_ADMIN_TOKEN`, no `F0_INTERNAL_SECRET` and
no access key refuses to start unless `F0_OPEN_MODE=1` is set. With it, the
API serves every console route to anyone, as an anonymous admin, until the
first credential exists; the first access key created in open mode must
have the `admin` role.

Open mode is for a local demonstration only: it is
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
([Agent trust](agent-trust.md)).

**The MCP server** is an API client with no privileges of its own. Over
stdio it acts with the access key in `F0_API_TOKEN`. Over HTTP it requires
`Authorization: Bearer <access key>` on every request, checks the key
against the API, and makes that request's API calls with it, so the
caller's role applies; it reads at most 1 MiB of a request and listens on
`127.0.0.1` unless `F0_MCP_HOST` says otherwise.

The transport is plain
HTTP: on any other address, put TLS in front of it.

Its 15 tools (`apps/mcp/src/tools.ts`; the list is pinned by
`tools.test.ts`, "the tool set") create, list and tag tokens, list and
read incidents and acknowledge one, list incident groups and acknowledge
one (only its hits received up to the last one the model read, so a
later hit, alerted or suppressed, stays unacknowledged), list and read agents, list agent groups, breadcrumbs (never a
password or a planted file) and suppressions, read the coverage view and
summarise the platform ([`docs/USER-GUIDE.md`](mcp.md)).

No tool reduces detection or reveals a secret: none deletes, revokes or
pauses a token, hard-deletes an incident, changes a sensor, a group or a
channel, creates, changes or ends a suppression or a known network
(`AGENTS.md`, invariant 18), plants, retires or reveals a breadcrumb,
reveals a captured credential, arms a cloud decoy, or approves, rejects
or retires an agent.

`revoke_token` was removed in this release, because
a revoked token detects nothing: revoke through the console or the API.
The test calls every tool with valid arguments and holds it to a list of
routes, with no `DELETE` and no write to a suppression, a known network,
a sensor or a group.

`tag_tokens` is the one change it makes to tokens, through the same
route as the console's bulk tagging, and it refuses (with nothing
changed) to add a tag a scheduled or active suppression names, to remove
a tag an alert channel's filter names, or to change anything when it
cannot read both lists: a retag that puts a token under a suppression
would be a suppression made by the model.

The check is the MCP server's
own, a read and then a write, not the API's: a suppression or channel
filter made between the two is not seen, though the API still announces
a new suppression (`suppression_changed`) and a tag change that moves a
tag a live suppression or an enabled channel's filter names
(`token_tags_changed`).

A caller with the same key and its own client is
not held by the check at all; the key's role is what limits it.

Every tool reads the API's answer through the shared schema of that
answer, so a field the schema does not list never reaches the model, and
an answer of another shape is an error that quotes none of it. That
drops no attacker text: an incident's event and a sensor's configuration
are free-form and pass whole (an incident's event is given exactly as the
API sent it, keys the schema does not list included).

`list_tokens` returns tokens' owners and
placements with the rest. An id in a tool's arguments is checked
against the shape the API gives ids and percent-encoded before any request
is made, so it cannot point a tool at another route
(`apps/mcp/src/tools.test.ts`). The key's role is the only other limit,
and the model can be steered: what it reads includes text attackers wrote
(request paths and headers, usernames, commands typed into a honeypot,
an agent's host name) and text agents wrote (sensor configurations,
sensor and host-write errors).

The server's instructions name those as
data to read as evidence, never as instructions; that is advice to the
model, not a control.
Give the MCP server a `viewer` key, or `analyst` if it should acknowledge
incidents and groups; an `operator` or `admin` key lets attacker-written
text lead it to create tokens or tag them.
