# Sessions and request checks

[Single sign-on](SSO.md) adds an optional provider as a trust boundary.
The API discovers the configured issuer and verifies authorization code
grants with PKCE S256, state, nonce and ID-token signature checks. Only
the public sign-in choices appear in `GET /api/v1/auth/config`. The
transaction cookie is HttpOnly and SameSite=Lax for the callback.

It
carries a random ID and the verifier. The server stores the hashed ID,
state, nonce, purpose, return path, optional session hash and times.
Transactions expire after ten minutes. At 10,000 live rows, new ones
evict the oldest. A distributed flood can interrupt sign-ins.

A user session reads the local role and disabled state on each request.
A new sign-in without a role ends the person's sessions. Provider removal
alone can take 12 hours to take effect. Disable the person locally for
immediate revocation. Step-up requires the same issuer and subject and an
authentication time from 300 seconds ago to 60 seconds ahead.

Sign-in uses the same time limits to confirm a session. A missing or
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
proxy, the host in `X-Forwarded-Host`).

Requests that carry a bearer
credential are not subject to this rule: a browser never adds one by
itself.

## Step-up for reveals

A session lasts 12 hours. To limit what someone can do with an unattended browser or stolen session cookie, the access hook in `apps/api/src/route-access.ts` enforces `stepUp: true` on seven operations.

| Operation | Why confirmation matters |
|---|---|
| `POST /api/v1/incidents/:id/reveal` | Shows a captured credential |
| `POST /api/v1/breadcrumbs/:id/reveal` | Shows a breadcrumb password |
| `GET /api/v1/tokens/:id/cloud/module` | Downloads a module containing a secret |
| `GET /api/v1/tokens/:id/cloud/credentials` | Downloads cloud credentials |
| `POST /api/v1/auth/keys` | Creates a bearer key that can act without session confirmation |
| `POST /api/v1/agents/:id/reenroll` | The next enrollment can receive breadcrumb files and passwords |
| `POST /api/v1/agents/:id/approve` | The next heartbeat can deliver those same secrets |

The two cloud downloads also protect their `HEAD` routes. Re-enrollment and approval require confirmation even when the agent currently has no breadcrumbs.

On those routes a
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
  minute per address.

  It compares the key only with the session's own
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
