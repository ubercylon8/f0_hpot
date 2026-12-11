# Design — security-review readiness

Phase 2 of the enterprise roadmap. Phase 1 (durable alert delivery) made sure
an alert is not lost. This phase makes the product pass the review an
enterprise security team gives any tool that holds credentials and runs an
agent on its hosts.

The owner asked for this phase to be designed, planned and built without
check-ins, with the author ruling on open choices by best practice. Every such
ruling is listed in §9 for the owner to check afterwards.

Deployment model, already decided: single-tenant, self-hosted. Single sign-on
and people-level identity come later from ProjectAchilles, which will front
this service. This phase must leave a clean seam for that (§4.1).

## 1. Problem

A reviewer asks six questions. Today the answers are:

1. **Who can do what?** Everyone who holds any key can do everything. There
   are no roles, no expiry and no sessions; the console keeps the key in
   `localStorage`. With no admin token and no keys configured, every console
   route is open without anyone having asked for that. The MCP HTTP transport
   accepts any caller on every interface and acts with the server's own key.
2. **Who did what?** Unknown. There is no audit trail; a few actions leave an
   unattributed log line, most leave nothing.
3. **What does a leaked database give away?** The private key agents trust
   for updates, the code-signing certificate with its passphrase, every alert
   channel's credentials, and every password and NTLM response the honeypots
   captured: all plaintext columns.
4. **What happens to the credentials you capture?** They are shown in clear
   to every console user, sent to webhook and Elasticsearch channels inside
   each alert, returned by the MCP tools, written to the agent's log (SSH),
   and kept forever.
5. **Can the agent be turned against us, or silenced?**
   - Any enrolled agent can report an incident for any token.
   - Anyone holding an enrollment token can take over an existing host's
     identity by enrolling under its hostname.
   - One malformed RDP connection crashes the agent process and every
     honeypot with it; no connection handler recovers from a panic, and no
     parser has a fuzz test.
   - An update can be a downgrade to any older signed release.
   - Nothing tells the operator that an agent has gone quiet or that a
     sensor failed to start.
6. **Is the edge hardened?** The two Semgrep rules guarding the gateway are
   written for Go and can never match its TypeScript. Reported events have no
   per-field size caps. No security headers are set. The API ignores SIGTERM.
   Webhook "signatures" are the shared secret itself. Outbound fetches follow
   redirects and one of them (website clone) will fetch any address the API
   host can reach. Release artifacts carry no SBOM or provenance, and
   CI-built agents carry no update key.

## 2. Goals, non-goals, anti-goals

**Goals**

- G1. Every console and API action is tied to a named access key with a role,
  and refused when the role does not allow it. Refusal is the default for a
  route nobody classified.
- G2. The console holds a server-side session in an HttpOnly cookie, never a
  key.
- G3. Privileged actions, refusals, sign-ins and every view of a captured
  credential are written to an audit log the console can show.
- G4. With a master key configured, no secret in the database is readable
  without it.
- G5. Captured credentials never leave the API except through one audited,
  role-gated reveal action; they expire after a set time.
- G6. An agent can report only its own sensors' tokens; an agent identity
  cannot be taken over with an enrollment token alone; attacker bytes cannot
  crash the agent; updates only move forward.
- G7. The operator is told when an agent goes silent or a sensor fails.
- G8. The stated gateway rules are enforced by checks that can actually fail.
- G9. A reviewer can read one document that states the trust boundaries,
  what is stored, how it is protected and what is not covered.

**Non-goals** (each is named so nobody assumes it is done)

- Single sign-on, OIDC, local passwords, MFA: ProjectAchilles integration.
- Multi-tenancy.
- KMS or HSM integration: the master key comes from an environment variable
  or a file. The seam is one function.
- Offline release signing. Encryption at rest is the mitigation here.
- Hash-chained or externally anchored audit log; forwarding audit records to
  a SIEM.
- Encrypting the agent's on-disk spool (it is already restricted to the
  agent's account, phase 1).
- mTLS between agent and console.
- Restricting where alert channels may send (internal SIEMs are the normal
  case).
- DNS over TCP and gateway rate limiting: phase 5.
- An MCP tool that reveals captured credentials.

**Anti-goals** (the phase has failed if any of these happens)

- An existing deployment is locked out, or will not start, after upgrading
  with its current `.env`. The one deliberate exception is a deployment with
  no credentials at all (§4.1, open mode).
- A captured credential reaches an alert channel, a log or an MCP result.
- Any authorization check that passes when it cannot decide.
- An encrypted value that can be silently lost: a wrong or missing master key
  must stop the API at start, not after it has written something.

## 3. Approaches

**A. Fix the carry-over list only** (agent-to-token binding, constant-time
compare, retention, SIGTERM, event caps). Small and safe, but it answers
none of the first four reviewer questions. Rejected: it is a patch release,
not review readiness.

**B. Full local identity**: user accounts, passwords, MFA, OIDC, a
permissions editor. This is what a standalone commercial product ships.
Rejected: single sign-on is already assigned to ProjectAchilles, so the
password and MFA machinery would be built, reviewed and then bypassed.

**C. Named access keys with fixed roles, server-side sessions, an audit log,
envelope encryption and a credential vault** (chosen). An access key is the
identity: one per person or integration, hashed, with a role and an optional
expiry. The console exchanges it for a session cookie. This is the smallest
model that gives attribution and least privilege, and it maps directly onto
what ProjectAchilles will supply later: the permission names in §4.1 are the
`deception:*` permissions it will grant, and "resolve this request to a
principal" is one function to extend.

## 4. Design

### 4.1 Principals, roles and permissions

A request resolves to exactly one **principal**:

| Principal | Credential | Role |
|---|---|---|
| Access key | `Authorization: Bearer f0k_…` (table `api_keys`) | the key's role |
| Session | cookie `f0_session` (§4.2) | the role of the key it was opened with, read live |
| Environment admin | `F0_ADMIN_TOKEN` | `admin` |
| Gateway | `F0_INTERNAL_SECRET` | internal routes only |
| Agent | agent key + `x-agent-id` | agent routes only |
| Enrollment | enrollment token | enroll and release download only |

`api_keys` gains `role` (existing rows become `admin`, since that is the
power they had), `expires_at` (null = never), `created_by`. An expired key is
refused exactly like an unknown one.

**Roles** are fixed bundles of **permissions**; both lists live in
`packages/shared` (one zod enum each) and are the single source for the API,
the console and the MCP documentation.

| Permission | viewer | analyst | operator | admin |
|---|:-:|:-:|:-:|:-:|
| `read` — every read-only route; captured credentials redacted, channel secrets masked | ✓ | ✓ | ✓ | ✓ |
| `incidents:triage` — acknowledge, notes | | ✓ | ✓ | ✓ |
| `credentials:reveal` — §4.5 | | ✓ | | ✓ |
| `tokens:write` — create, change, delete tokens and their files; clone a site | | | ✓ | ✓ |
| `agents:write` — sensors, deployments, rename, revoke, enrollment tokens, bootstrap token, re-enrollment window | | | ✓ | ✓ |
| `channels:write` — alert channels, test send, retry a delivery | | | ✓ | ✓ |
| `releases:write` — build, sign, code-sign, release keys, signing certificates | | | | ✓ |
| `keys:manage` — access keys | | | | ✓ |
| `audit:read` — §4.3 | | | | ✓ |

**Enforcement.** Each route declares its permission in its Fastify route
`config` (`permission: "tokens:write"`), or one of the non-console scopes
(`open`, `internal`, `agent`, `enrollment`). The auth hook resolves the
principal and compares. A route with no declaration is refused with `500
route_unclassified` for every caller, and a test walks the route table and
fails if any route lacks one. The path-pattern lists in `auth.ts`
(`OPEN_ROUTES`, `INTERNAL_ROUTES`) are replaced by these declarations.

Answers: no credential or a bad one → `401`; a valid principal without the
permission → `403 {error:"forbidden", permission}`.

**Constant-time comparison.** Every comparison of a presented secret with a
stored secret or hash goes through one helper built on `timingSafeEqual`:
agent key hashes, the bootstrap enrollment token, session ids.

**Open mode becomes a decision.** Today the API serves every console route
without authentication when it has no admin token, no internal secret and no
access key. From this release that same condition serves open only with
`F0_OPEN_MODE=1`; without it the API refuses to start and says which
variable to set. The condition is unchanged, so a deployment that is closed
today stays closed and starts as before. As today, open mode ends by itself
once a key exists. It still logs its warning and still shows in
`GET /status`.

**`GET /api/v1/auth/me`** returns the caller's label, role, permission list
and key expiry. The console uses it to hide what the role cannot do; the API
remains the only enforcement.

**Seam for ProjectAchilles.** Principal resolution is one function returning
`{ kind, id, label, role, permissions }`. A later "Achilles mode" adds one
more branch (a signed assertion carrying `deception:*` permissions) and
nothing else changes.

### 4.2 Console sessions

- `POST /api/v1/auth/login {key}` (existing route, still 10 a minute per
  address) now opens a session on success: it stores `sha256(session id)`
  with the key id, creation time, expiry, address and user agent in table
  `sessions`, and sets the cookie.
- Cookie: `f0_session=<32 random bytes, base64url>; HttpOnly; SameSite=Strict;
  Path=/api; Max-Age=43200`, plus `Secure` whenever the request arrived over
  HTTPS. Behind Caddy that is known through the proxy trust phase 1 added
  (`F0_TRUSTED_PROXIES`); a test covers both the proxied and the direct case.
- Lifetime: 12 hours, absolute. There is no idle timeout: the console polls,
  so an idle timer would never fire and would only pretend to protect.
- A session is valid only while its key exists and has not expired; the role
  is read from the key on every request, so revoking or demoting a key takes
  effect at once. A session opened with the environment admin token is tied
  to that token's hash and dies when the token changes.
- `POST /api/v1/auth/logout` deletes the session and clears the cookie.
- **Cross-site requests.** A cookie-authenticated request with a method other
  than `GET`/`HEAD` is refused (`403 cross_site`) unless `Sec-Fetch-Site` is
  `same-origin`, or, when that header is absent, `Origin` names the request's
  own host. Bearer-authenticated requests are not subject to this.
- The console never stores a key. On first load after the upgrade, a key
  found in `localStorage` is exchanged for a session once and then removed.
- Expired sessions are deleted by the retention sweep (§4.6).

### 4.3 Audit log

Table `audit_log`: `id`, `at`, `actor_kind` (`key`, `env_admin`, `agent`,
`system`, `anonymous`), `actor_id`, `actor_label`, `role`, `action`,
`target_type`, `target_id`, `source_ip`, `outcome` (`ok`, `denied`, `error`),
`detail` (JSON, never a secret).

**What is recorded**

- every route with a console permission other than `read` (whatever its HTTP
  method), on completion, with its outcome. Routes in the `open`, `internal`,
  `agent` and `enrollment` scopes are not audited route by route: a heartbeat
  or a forwarded event is not an administrative action, and auditing each
  would flood the table;
- every `403` and every failed sign-in;
- sign-in, sign-out, key created / revoked / expired-on-use;
- every credential reveal (§4.5) and every view of the bootstrap enrollment
  token;
- agent enrolled, re-enrollment refused, agent report refused (§4.7);
- startup events: secrets encrypted, master key rotated, open mode in effect.

Ordinary reads are not recorded.

**Mechanism.** A route declares `audit: "<action>"` next to its permission
(`token.create`, `channel.update`, `credential.reveal`, …); the action names
are a zod enum in `packages/shared`. An `onResponse` hook writes the row. The
handler may attach a target and non-secret detail to the request. A route
with a console permission other than `read` and no `audit` name fails the
same route-table test as §4.1; scope routes are exempt from that half of the
test. The events in the list above that do not correspond to such a route
(sign-in failures, refusals on agent routes, start-up events) are written by
an explicit call.

`GET /api/v1/audit` (`audit:read`): newest first, keyset paging
(`before=<id>`, `limit` ≤ 200), filters `action`, `actor`, `outcome`,
`since`, `until`. The API offers no way to change or delete a row. Retention:
§4.6.

### 4.4 Secrets at rest

**Keys.** `F0_MASTER_KEY` (32 bytes, base64) or `F0_MASTER_KEY_FILE` (path to
a file holding the same) is the key-encryption key. It never enters the
database. A random 32-byte data key is created on first use and stored
wrapped (AES-256-GCM under the master key) in table `data_keys`. Values are
sealed with the data key.

**Format.** `f0enc:v1:<data key id>:<nonce>:<ciphertext and tag>` (base64url
parts), AES-256-GCM, 96-bit random nonce, additional data
`<table>.<column>:<row id>` so a sealed value cannot be moved to another row
or column.

**What is sealed**

| Table.column | Content |
|---|---|
| `release_keys.private_key` | update-signing private key |
| `code_signing_certs.pfx`, `.passphrase` | signing certificate and its passphrase |
| `alert_channels.config` — secret fields only (`secret`, `smtp_pass`, `password`) | channel credentials; the rest of the config stays readable for filters and display |
| `incident_secrets.value` | captured credentials (§4.5) |

Hashed values (access keys, agent keys, enrollment tokens, session ids) stay
hashed; they are not secrets the server needs back.

**Start-up rules**

1. Master key configured, no data key yet: create one.
2. Master key configured: seal every value in the table above that is still
   plaintext, in one transaction per table. Idempotent.
3. Data keys exist but no master key is configured, or it does not unwrap
   them: the API refuses to start and says so. Nothing is written.
4. No master key and no data keys: the API runs as today, in **plaintext
   mode**. `GET /status` reports `secretsAtRest: "plaintext"`, the console
   shows administrators a standing warning, and one audit row is written per
   start.

**Rotation.** Start once with the new key in `F0_MASTER_KEY` and the old one
in `F0_MASTER_KEY_OLD`: data keys that only the old key unwraps are
re-wrapped under the new one. Values are not re-encrypted.

**Installer.** `deploy/install.mjs` generates a master key into `.env` for a
new install; compose passes both variables through as optional. The upgrade
notes tell existing deployments how to add one and that the `.env` (or key
file) must not travel with database backups.

**Signing tools.** The certificate passphrase no longer appears on a command
line: it is passed to `openssl` and `osslsigncode` through the child's
environment or a 0600 file inside the existing private temp directory, which
also holds the unsealed certificate for the life of the call.

### 4.5 Captured credentials

**Which fields.** `packages/shared` lists the names of event-detail fields
that hold a captured credential (`password`, the NTLM `hashcat` line, and the
SMB1 legacy fields that carry password bytes; the builder enumerates them from
`agent/internal/sensors`). A Go test in the agent fails if a sensor emits a
detail key that looks like a credential and is not on the agent's copy of the
list, which is kept next to a comment naming the shared one.

**Ingest.** For an agent-reported event (§4.7), each listed field is removed
from `event.detail` and stored in table `incident_secrets` (`incident_id`
cascade, `name`, `value` sealed per §4.4 or plaintext in plaintext mode,
`created_at`). The event keeps `captured: [{ name, length }]`. Everything
downstream — the `incidents` row, the alert payload, every channel, the
incident search, the MCP tools — therefore sees the redacted event and needs
no rule of its own.

**Reveal.** `POST /api/v1/incidents/:id/reveal` (`credentials:reveal`,
audited as `credential.reveal`, `cache-control: no-store`) returns
`{ secrets: { <name>: <value> } }`. After expiry it answers `410`.

**Console.** The incident shows "password captured (12 characters)" and a
Reveal button for roles that may use it; the value is shown until the panel
closes and is never written to browser storage.

**Not covered.** Only agent-reported events go through the vault. What the
gateway records about a request to a token (its headers, for example) is
stored as before; the security overview says so.

**Backfill.** Existing incidents and stored alert payloads are converted in
batches by the delivery worker's tick (500 rows a pass, progress in
`pipeline_state`), so a large table does not delay start-up. A converted
secret takes its incident's time as `created_at`, so retention (§4.6) counts
from when the credential was captured. Until the backfill finishes, read
routes redact on the way out with the same function.

**Agent.** The SSH sensor stops writing the password to the agent log.

### 4.6 Retention

One sweep, run from the existing worker tick at most once an hour:

| Data | Variable | Default |
|---|---|---|
| Captured credential values (`incident_secrets`) | `F0_CREDENTIAL_RETENTION_DAYS` | 30 |
| Incidents (and with them their secrets) | `F0_INCIDENT_RETENTION_DAYS` | 0 = keep |
| Audit log | `F0_AUDIT_RETENTION_DAYS` | 365 |
| Expired sessions | — | deleted when expired |

`0` means keep. Deletes run in batches of 1 000 so the write lock is never
held long. An incident whose credential has expired keeps its
`captured` entry with `expired: true`.

### 4.7 Agent trust

**Agent events are agent-only.** Today any caller that sends
`event.detail.sensor` gets the agent path (its own severity, no
`matchTrigger`). From this release that path is taken only when the
authenticated principal is an agent. The same event from the gateway or a
console key is judged by the token's `matchTrigger` like any other.

**Binding.** An agent may report only a token it has been given. Table
`agent_tokens` (`agent_id` cascade, `token_id`, `assigned_at`) gains a row
whenever a sensor with that `token_id` is saved for the agent or a deployment
carrying that token is queued for it. Rows are never removed while the agent
exists: a sensor that was since removed or replaced may still have events in
the agent's spool, and they must not be lost. The table is filled at upgrade
from the current sensors and deployment records. Anything else answers `422
token_not_assigned`: the agent treats `422` as final, so the event leaves its
spool instead of blocking it. The refusal is audited and raises the system
alert `agent_report_refused` (§4.8). `incidents` gains `agent_id`, set for
agent-reported incidents and shown in the console.

**Agent event limits.** Severity must be one of the three known values;
`POST /api/v1/incidents` takes at most 128 KiB (the agent caps an event at
64 KiB).

**Enrollment cannot take over a host.** Enrolling under a hostname that
already has an agent record (revoking an agent deletes its record, so a
revoked host enrolls as new) is refused with `409 hostname_enrolled` unless an
operator opened a re-enrollment window for that agent in the last hour
(`POST /api/v1/agents/:id/reenroll`, `agents:write`, audited). A successful
re-enrollment closes the window. A refusal is audited and raises
`agent_enroll_refused`. The agent prints what the operator has to do.

**Parsers.**

- Every connection handler and every sensor's start goroutine runs under
  `recover()`. A recovered panic is logged with its stack, counted against
  the sensor, and closes only that connection.
- The known crash (an RDP client that sends a TPKT header and nothing else)
  is fixed, and the disagreement between the two readers of the SMB2
  security-buffer offset is resolved against the protocol specification.
- Go fuzz targets cover NTLM message parsing, SMB1 and SMB2 negotiate and
  session setup, SMB framing, and the RDP connection sequence, seeded from
  the existing test vectors. Crashes they find are fixed in this phase. CI
  runs each target for 10 seconds on every push.
- Each TCP sensor accepts at most 128 connections at once and gives a
  connection 60 seconds in total. The SSH sensor gets idle and maximum
  timeouts; the HTTP login sensor reads at most 64 KiB of form body.

**Updates only move forward.** The agent applies a signed manifest only when
its version is higher than the running one (numeric comparison of the dotted
parts; a version either side cannot parse is refused). The release workflow
embeds the update public key, derived from the signing secret, into the
binaries it builds; until now CI-built agents had none and never updated.

**Legacy state file.** After the Windows agent has copied a per-user
`agent.yaml` into the protected state directory and read it back, it deletes
the old copy.

### 4.8 Tamper signals

The agent's heartbeat gains `sensors: [{ id, kind, state, error?, panics }]`
(`state` is `running` or `failed`). The API stores the latest state per
sensor (`agent_sensors.state`, `.state_error`, `.state_at`, `.panics`) and
the console shows it. An older agent sends none and its sensors show
"unknown". The API accepts a heartbeat with or without the field.

New system alerts, delivered through phase 1's machinery (once an hour per
code and subject, deferred not dropped):

| Code | Raised when | Severity |
|---|---|---|
| `agent_silent` | an agent with at least one enabled sensor has not been heard from for 5 minutes, measured from the later of its last heartbeat and API start | high |
| `agent_recovered` | it is heard from again after `agent_silent` was announced | low |
| `sensor_failed` | a heartbeat reports a sensor `failed`, or a rise in its panic count | high |
| `agent_report_refused` | §4.7 binding refusal | high |
| `agent_enroll_refused` | §4.7 enrollment refusal | medium |

### 4.9 Edge hardening

**Semgrep.** The two Go rules for the gateway are replaced by TypeScript
rules over `apps/gateway/src`: no import of `child_process`, `fs`,
`fs/promises`, `worker_threads` or `vm` (with or without the `node:`
prefix), no `eval`, no `new Function`. Fixture files that must match and
must not match are checked by `semgrep --test` in the Semgrep workflow, so a
rule that stops matching fails CI. `CLAUDE.md`, `AGENTS.md` and
`ARCHITECTURE.md` stop saying the rules cannot match.

**Size caps.** The gateway caps what it copies into an event: each header
value 1 024 characters, 32 headers, SMTP sender and each recipient 320
characters. `reportedEventSchema` in `packages/shared` states the same caps
plus 2 048 for `path`, 255 for a DNS name and 200 for a subject, so ingest
refuses (`400`) anything larger from any sender. The gateway's artifact
caches are bounded (1 000 entries, oldest out). The DNS responder's encode
step can no longer throw out of the socket handler.

**Security headers.** The API adds `x-content-type-options: nosniff`,
`x-frame-options: DENY`, `referrer-policy: no-referrer` and
`cache-control: no-store` to every `/api` response. The generated Caddyfile
adds, for the console site: HSTS (one year, on the TLS site only), a content
security policy that allows only same-origin scripts, fonts and connections,
same-origin and inline styles (the console's component library injects
`<style>` elements at run time and cannot use nonces), and same-origin,
`data:` and `blob:` images and fonts as the bundle needs them
(`frame-ancestors 'none'`, `base-uri 'self'`, `form-action 'self'`),
`x-frame-options`, `nosniff`, `referrer-policy` and a `permissions-policy`
that turns off what the console does not use. The console is checked against
that policy by the browser e2e suite.

**Shutdown.** On SIGTERM or SIGINT the API stops accepting requests, stops
the worker, checkpoints and closes SQLite, and exits; after 10 seconds it
exits regardless. The gateway closes its three listeners after flushing.

**Outbound requests.**

- Webhook, Elasticsearch and Loki senders do not follow redirects; a `3xx`
  answer is a failed delivery.
- Webhook signing: a channel with `signing: "hmac"` sends
  `x-f0-signature-256: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, t + "." + body)>`
  and no longer sends the secret. New webhook channels default to `hmac`;
  existing ones stay on `legacy` (the old `x-f0-signature` header) until an
  operator switches them, and the console says which is in use.
- Website clone refuses a URL whose host resolves to a loopback, private,
  link-local, unique-local or metadata address, follows at most 5 redirects
  and re-checks each hop. `F0_CLONE_ALLOW_PRIVATE=1` lifts the address check
  for labs.
- The `channel_failing` and `channel_recovered` system alerts carry a short
  reason class (`HTTP 503`, `timeout`, `connection refused`, `TLS error`,
  `refused redirect`, `other`) instead of the stored error text, which can
  hold a fragment of a receiver's response. The full text stays in the
  console.

**MCP over HTTP.** It binds to `127.0.0.1` unless `F0_MCP_HOST` says
otherwise, reads at most 1 MiB, and requires `Authorization: Bearer <access
key>` on every request, which it passes to the API in place of its own
`F0_API_TOKEN`. The caller's role therefore applies. Stdio is unchanged.

**Containers.** The images run as an unprivileged user. Compose drops all
capabilities and sets `no-new-privileges` for every service, adding back only
what a service needs (binding low ports for the gateway and Caddy). The API
image's entrypoint gives an existing root-owned data volume to the
unprivileged user before dropping privileges, so an upgrade keeps its
database. This task is accepted only if it is exercised with Docker against
a volume created by the current images; otherwise it is left out and listed
as not done.

**Release supply chain.** The release workflow attaches an SPDX SBOM and a
build-provenance attestation to the artifacts it publishes. It cannot be run
before a tag exists; the workflow audit (zizmor) must pass and the PR says it
was not exercised.

### 4.10 API surface

New: `GET /auth/me`, `POST /auth/logout`, `GET /audit`,
`POST /incidents/:id/reveal`, `POST /agents/:id/reenroll`.

Changed:

- `POST /auth/login` sets a cookie.
- `POST /auth/keys` takes `role` (required) and `expires_in_days` (optional).
- `GET /auth/keys` lists role, expiry and creator.
- `GET /status` adds `secretsAtRest`. That field, the open-mode flag and the
  last use of the environment admin token are returned to `admin` only;
  everything else is unchanged for every role.
- `POST /agent/heartbeat` accepts `sensors`.
- `POST /agent/enroll` may answer `409`.
- `POST /incidents` may answer `422 token_not_assigned` to an agent.
- Incident reads return redacted events with `captured`.
- `GET /agents` includes per-sensor state.
- Alert channel reads include `signing` for webhooks.

Shapes used by more than one app are zod schemas in `packages/shared`.

### 4.11 Console

- Sign-in exchanges the key for a session; sign-out ends it. The signed-in
  label and role are shown.
- Controls the role cannot use are hidden; a `403` from the API is shown as
  "your role does not allow this".
- Settings → Access keys: create with role and expiry (the key is shown
  once), list with last use and expiry, revoke.
- Settings → Security: encryption at rest (and how to turn it on), open
  mode, whether the environment admin token has been used in the last 30
  days, retention settings in effect.
- Audit page (administrators): filterable table, newest first.
- Incident detail: captured credentials with Reveal; reporting agent.
- Agents: per-sensor state and panic count; "Allow re-enrollment" action.
- Channels: webhook signing mode with a switch to HMAC.

### 4.12 Configuration

| Variable | Default | Meaning |
|---|---|---|
| `F0_OPEN_MODE` | unset | `1` allows an API with no credentials to serve the console unauthenticated |
| `F0_MASTER_KEY` / `F0_MASTER_KEY_FILE` | unset | key-encryption key, 32 bytes base64 |
| `F0_MASTER_KEY_OLD` | unset | previous key, for one rotation start |
| `F0_CREDENTIAL_RETENTION_DAYS` | 30 | captured credential values |
| `F0_INCIDENT_RETENTION_DAYS` | 0 | incidents; 0 keeps them |
| `F0_AUDIT_RETENTION_DAYS` | 365 | audit rows; 0 keeps them |
| `F0_CLONE_ALLOW_PRIVATE` | unset | `1` lets website clone reach private addresses |
| `F0_MCP_HOST` | `127.0.0.1` | MCP HTTP bind address |

## 5. Upgrade and compatibility

- Existing access keys keep working, as `admin`. `F0_ADMIN_TOKEN` keeps
  working. A signed-in console is asked for nothing: its stored key becomes a
  session.
- A deployment with no admin token, no internal secret and no key (one that
  runs open today) must set a credential or `F0_OPEN_MODE=1`. This is the
  one breaking change and it is deliberate.
- No master key: the API starts in plaintext mode and says so. Adding one
  later seals existing secrets at the next start.
- Captured credentials stop appearing in webhook and Elasticsearch alerts
  and in MCP results. Receivers that parsed `event.detail.password` or
  `hashcat` must use the console.
- Captured credential values older than 30 days are deleted by the first
  sweep unless `F0_CREDENTIAL_RETENTION_DAYS` says otherwise. The upgrade
  notes say this first.
- Existing webhook channels keep the legacy header until switched.
- MCP over HTTP now needs a key on each request and listens on loopback.
- Agents: an older agent works with the new API (no sensor state, its
  reports still bound to its sensors). A new agent works with an older API
  only if that API ignores unknown heartbeat fields; the builder confirms
  this and, if it does not, the agent omits the field until the API has
  answered a heartbeat with a marker that it understands it.
- An agent whose sensors were assigned a token used by another agent's
  sensor keeps working: binding is per agent and a token may be bound to
  several. Events already spooled for a sensor removed before the upgrade
  are refused, since nothing recorded that assignment.
- Re-installing an agent on a host whose record still exists now needs the
  re-enrollment window. The agent guide and the refusal message say so.
- Scripts and tests that injected agent-style incidents with a console key or
  the internal secret must enroll an agent.

## 6. Acceptance

1. Route-table test: every route has a permission or scope, and every route
   with a console permission other than `read` has an audit action.
2. For each role, a table-driven test calls one route per permission and
   gets `200`/`403` exactly as §4.1 says; an expired key gets `401`.
3. Console e2e: sign in, the key is absent from `localStorage`, a `viewer`
   sees no write controls, sign out ends the session.
4. A cross-site `POST` with a valid session cookie is refused.
5. With a master key set, a dump of the database contains none of: a release
   private key, a certificate, a passphrase, a channel secret, a captured
   password. Starting without the key fails with a clear message.
6. An SSH honeypot login produces an incident whose event, alert payload
   (webhook and Elasticsearch) and MCP result contain no password; Reveal
   returns it to an `analyst`, writes an audit row, and answers `403` to an
   `operator`.
7. An agent reporting another agent's token gets `422`, no incident is
   recorded, and `agent_report_refused` is raised.
8. Enrolling under an existing hostname gets `409`; after the window is
   opened it succeeds once.
9. The RDP crash input no longer stops the agent; a deliberately panicking
   handler closes one connection and the sensor keeps accepting.
10. Each fuzz target runs 10 seconds in CI without a crash.
11. An agent offered an older signed manifest does not apply it.
12. Stopping heartbeats for 5 minutes raises `agent_silent`; a failed sensor
    raises `sensor_failed`.
13. `semgrep --test` passes and a deliberately added `child_process` import
    in the gateway fails the scan.
14. `SIGTERM` ends the API within 10 seconds with a clean SQLite close.
15. Phase 1's `scripts/e2e/pipeline.mjs` still passes 5 of 5.

## 7. Build order

1. Shared vocabulary: roles, permissions, audit actions, new system alert
   codes, event caps, captured-field names.
2. Principal resolution, route declarations, role enforcement, open mode.
3. Access key roles and expiry; sessions; cross-site check; `/auth/me`.
4. Audit log.
5. Sealing module and start-up rules; seal the three secret tables; signing
   tools off the command line.
6. Credential vault, reveal, backfill; retention sweep.
7. Agent trust on the API: agent-only path, binding, enrollment window.
8. Agent: recover, crash fixes, limits, fuzz targets, CI fuzz step.
9. Agent: heartbeat sensor state, update version check, legacy file, SSH log.
10. Tamper signals.
11. Edge: caps, headers, shutdown, outbound requests, webhook HMAC, reason
    class.
12. Semgrep rules; MCP HTTP.
13. Containers; release workflow.
14. Console.
15. E2E, security overview document, upgrade notes.

## 8. Left to the builder

- Exact captured-field names (from the sensors) and audit action names.
- Whether the session cookie's `Path` must widen for file downloads the
  console performs.
- The unprivileged user's id and the entrypoint mechanism in the images.
- Which SBOM and attestation actions to pin, by commit SHA, per the
  repository's workflow rules.
- Console layout and wording, following the existing pages.

## 9. Calls made by the author, for the owner to check

1. Identity is a named access key, not a user account with a password.
2. Four fixed roles; `credentials:reveal` goes to `analyst` and `admin`, not
   `operator`.
3. Existing keys become `admin`.
4. Open mode needs `F0_OPEN_MODE=1`; otherwise an API that would run open
   today refuses to start.
5. Sessions last 12 hours with no idle timeout.
6. Without a master key the API still starts (plaintext mode, with a
   standing warning) instead of refusing.
7. Captured credentials never go to any alert channel, with no per-channel
   opt-in.
8. Captured credential values are deleted after 30 days by default;
   incidents are kept by default.
9. No MCP tool reveals credentials.
10. An unbound agent report answers `422`, so the agent drops it.
11. Re-enrolling an existing hostname needs an operator-opened one-hour
    window.
12. Existing webhook channels stay on the legacy secret header until
    switched.
13. Website clone blocks private addresses by default.
14. Alert channels may still send to private addresses.
15. Container hardening ships only if exercised with Docker here.
16. The audit log is not hash-chained and not forwarded.

Calls made while planning (plan: `docs/superpowers/plans/2026-12-11-security-review-readiness.md`):

17. The content security policy allows inline styles (see §4.9).
18. The vault split applies to every ingested event's `detail`, not only an
    agent's; the gateway sends none, so nothing changes for it.
19. The captured fields are exactly `password` and `hashcat`. What an SSH
    intruder types after signing in is not vaulted.
20. The internal (gateway) routes refuse console keys and the admin token.
21. An agent is answered `422` for any token it was not given, whether or
    not that token exists, so the answer does not reveal which ids exist. A
    token it was given and that has since been deleted answers `404` as
    before.
22. A refused enrollment does not use up a managed enrollment token.
23. `GET /auth/keys` stays under `read`: every role can see key labels,
    roles and expiry, never a key.
24. A malformed heartbeat `sensors` list, or one over 64 entries, is refused.
25. Update versions are dotted numbers with an optional `v`; a development
    build never updates itself.
26. SSH sensor timeouts: 30 seconds idle, 300 seconds in total.
27. MCP over HTTP checks the caller's key against `/auth/me` on each request.
28. Website clone connects to the address it checked, and also refuses
    carrier-grade NAT, multicast and IPv4-mapped IPv6 addresses.
29. The installer never adds a master key to an existing `.env`.
30. Containers run as uid 1000; low ports are opened with a sysctl, since a
    file capability cannot work together with `no-new-privileges`.
31. A backfilled credential is dated by when its incident was received.
