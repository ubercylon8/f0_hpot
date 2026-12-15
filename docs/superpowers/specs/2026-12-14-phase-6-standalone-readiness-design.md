# Phase 6: standalone readiness (sign-in, console, installer, docs)

Date: 2026-12-14. Status: approved by the owner on 2026-12-14.

## Why

Phases 1 to 5 made f0_hpot durable, reviewable, broad, usable at fleet scale
and fast. Four things still stand between it and an enterprise that wants to
run it:

1. People sign in to the console by pasting an access key. There are no named
   users, so the audit log names a key, never a person.
2. The installer asks its questions at a terminal and has no upgrade path.
3. The guides are Markdown files in the repository, not a site someone can
   read and search.
4. The console has no way to say who is signed in through an identity
   provider, and no link to the rest of the f0 product family.

This phase closes those four. It also prepares the later link to
ProjectAchilles (PA, the umbrella product whose console is titled `f0_csv`),
without changing PA.

## The decision this phase rests on: linked, not merged

On 2026-12-14 the owner chose the **linked shape** for the PA integration:

- f0_hpot keeps its own console, on its own origin, with its own API, gateway
  and agent. It must run with no PA anywhere.
- PA will later get a menu group that opens f0_hpot's console. PA never
  proxies f0_hpot's API and has no write path into it.
- Both consoles sign people in through the same OpenID Connect provider, each
  as an independent client. Neither trusts the other's sessions.

Rejected: rebuilding f0_hpot's pages inside PA's console behind a PA proxy.
PA's console can run commands as SYSTEM on endpoints; f0_hpot's console
displays strings chosen by attackers. One origin for both would let a single
rendering bug in a deception page reach PA's command channel.

## Goals

- G1. A person can sign in to the console through an OIDC provider, with a
  role taken from a claim, and the audit log names that person.
- G2. Access keys and the environment admin token keep working exactly as
  today for automation, the MCP server and emergencies.
- G3. An administrator can stop a person's access at once (disable, end
  sessions), without waiting for the provider.
- G4. The installer can run with no terminal, from an answers file; it can
  upgrade an install; it can check an install and change nothing.
- G5. CI builds the container images and runs the API image, its healthcheck
  and `f0-backup` in a real container.
- G6. The guides are published as a searchable site built from the existing
  files in `docs/`, and CI fails on a broken link.
- G7. The console shows a link to `f0_csv` when the operator configures PA's
  address.

## Non-goals

- Changes to the ProjectAchilles repository (its menu group, its installer
  option). They come with the linking work, after this phase.
- Asking the provider periodically whether a person is still valid (refresh
  tokens). See "Approaches" below.
- SAML, SCIM, group sync, or f0_hpot acting as an identity provider.
- Signing in through Clerk. PA's Clerk mode and f0_hpot's OIDC sign-in are
  unrelated; an operator who uses Clerk for PA uses access keys or their own
  OIDC provider for f0_hpot.
- A rendered API reference on the docs site (the site links to
  `docs/openapi.json`).
- A visual redesign. The console's palette, fonts, sidebar width and wordmark
  recipe already equal PA's (PA adopted them from f0_hpot); nothing is
  restyled.
- A narrow-screen (mobile) layout.
- Correlating decoy hits with PA's test windows, shipping incidents to PA's
  Elasticsearch, decoy-tripping tests in `f0_library`.

## Anti-goals (a result that works but must not ship)

- A1. Any path where text sent by the identity provider (an error
  description, a claim value) reaches a page, a log line or an audit row
  unbounded or as markup.
- A2. A person with no mapped role getting any access. No default role.
- A3. Step-up that can be satisfied without a fresh authentication at the
  provider (for example by trusting `prompt=login` without checking
  `auth_time`).
- A4. An installer run that regenerates an existing secret or master key.
- A5. An upgrade that starts new containers before a backup exists.
- A6. A real domain, address or host name in any tracked file (the
  `no-identifiers` CI gate).
- A7. A weaker invariant: every item in `AGENTS.md`, "Conventions &
  invariants", holds after this phase.

## Approaches considered

### How a removed person loses access

1. **Lean (chosen).** A session lasts 12 hours, as today. The person's role is
   read from their `users` row on every request. An administrator can disable
   a person and end their sessions at once. A person removed at the provider
   keeps access for at most 12 hours unless disabled in f0_hpot.
2. **Full, as PA does it.** Store each person's refresh token (sealed) and
   exchange it with the provider every hour; a refusal ends the person's
   sessions. Bounds the gap to an hour, and roughly doubles the sign-in work:
   token storage, a claim/lease so only one process exchanges, a grace rule,
   provider outage handling.

Chosen: lean. It is the smallest correct thing, and its gap is closed by an
explicit control (G3). The hourly check is the first follow-up after this
phase.

### Where the sign-in transaction lives between redirect and callback

1. **A server-side row (chosen)**, named by the SHA-256 of a random cookie
   value, exactly as sessions are. Single use, 10 minutes, bounded in number.
   The row holds the state and the nonce; the PKCE verifier is never stored:
   it travels in the same cookie, so the database holds no secret of a
   sign-in in flight and `AGENTS.md` invariant 10 (sealed secrets) has
   nothing to seal.
   Its weakness: anyone can create rows, so a flood from several hundred
   addresses can push sign-ins in flight out of the table. Nothing else is
   affected, and keys and live sessions keep working.
2. A sealed cookie holding state, nonce and verifier, with no row at all.
   Immune to that flood, but it needs an encryption key (`F0_MASTER_KEY` may
   be unset) and new authenticated-encryption code in the sign-in path. It is
   the follow-up if the flood is ever seen.

### Step-up for a person signed in through the provider

1. **A fresh sign-in at the provider (chosen):** redirect with `prompt=login`
   and `max_age=0`, then require an `auth_time` claim no older than 5 minutes
   and the same issuer and subject as the session. Fails closed when the
   provider sends no `auth_time`.
2. A local second secret per person (PIN, TOTP). A second credential system
   to build, store and recover.

### Docs site generator

1. **Docusaurus 3 (chosen)**, the generator PA's wiki uses, so the two sites
   look alike and link to each other. It lives in its own directory with its
   own lockfile, outside the pnpm workspace, so the product's install does not
   pull it in.
2. VitePress or plain GitHub rendering. Lighter, but a second look and feel
   in the product family.

## Design

### 1. Sign-in (plan `p6-1`)

**Settings** (all `F0_*`, read by the API at start; a wrong value stops the
start with a `StartupError` that names every problem and never quotes a
secret):

| Variable | Default | Meaning |
|---|---|---|
| `F0_OIDC_ISSUER` | unset (OIDC off) | Issuer URL. `https`, or `http` only for `localhost`, `127.0.0.1`, `[::1]`. No user info, query or fragment. An Entra ID issuer must name a tenant (`common`, `organizations`, `consumers` are refused). |
| `F0_OIDC_CLIENT_ID` | none | Required when OIDC is on. |
| `F0_OIDC_CLIENT_SECRET` / `F0_OIDC_CLIENT_SECRET_FILE` | none | One of them is required when OIDC is on; both set is an error. |
| `F0_OIDC_TOKEN_AUTH_METHOD` | `basic` | `basic` or `post`: how the client secret is sent to the token endpoint. |
| `F0_OIDC_SCOPES` | `openid profile email` | Must include `openid`. |
| `F0_OIDC_ROLE_CLAIM` | `roles` | ID-token claim holding the person's provider roles or groups: a string or an array of strings. |
| `F0_OIDC_ROLE_MAP` | none | Required when OIDC is on. `role=value` pairs separated by commas, split on the first `=`; roles are `admin`, `operator`, `analyst`, `viewer`. A role may be listed several times; one provider value names one role. |
| `F0_OIDC_PROVIDER_NAME` | `your organization` | Shown on the sign-in button. At most 64 characters. |
| `F0_CONSOLE_URL` | none | The one address people open the console at (an origin). Required when OIDC is on. The redirect URI is `<F0_CONSOLE_URL>/api/v1/auth/oidc/callback`. |
| `F0_CONSOLE_KEY_SIGN_IN` | `off` when OIDC is on, else `on` | Whether an access key may open a console session. The admin token always may. Bearer use of keys is never affected. |
| `F0_ACHILLES_URL` | unset | PA's console address (`https` origin). When set, the console shows a link to `f0_csv`. |

`F0_OPEN_MODE=1` together with `F0_OIDC_ISSUER` is a start-up error.

**Roles.** A person holding several mapped values gets the first of `admin`,
`operator`, `analyst`, `viewer` that any of them maps to. The roles are not
nested (`analyst` may reveal credentials, `operator` may not), and the guide
says so. A person whose values map to nothing is refused (anti-goal A2).

**People.** Table `users`: `id` (made by the API's `newId("usr")`), `issuer`, `subject`, unique together; `email` and `name` for
display only, each cut to 256 characters; `role`; `disabled_at`;
`created_at`; `last_sign_in_at`. Identity is `(issuer, subject)` and nothing
else: never the email.

**Sessions.** `sessions` gains `user_id` (references `users`, cascade), and
its constraint becomes "exactly one of `key_id`, `admin_token_hash`,
`user_id`". The table is rebuilt in a migration that keeps existing rows. A
user session's principal has kind `user`, the person's current role, and is
refused when the person is disabled or their role no longer parses.

**Flow.** Authorization Code with PKCE (S256), state and nonce, as a
confidential client, through the `openid-client` library (version 6). Every
protocol check is the library's.

- `GET /api/v1/auth/config`: what the sign-in page needs (whether OIDC is on,
  the provider name, whether a key may sign in). Open.
- `GET /api/v1/auth/oidc/login?returnTo=`: stores a transaction, sets the
  transaction cookie, redirects to the provider.
- `GET /api/v1/auth/oidc/callback`: consumes the transaction (single use),
  exchanges the code, maps the role, upserts the person, opens the session,
  redirects to `returnTo`.
- `GET /api/v1/auth/oidc/step-up?returnTo=`: for a live user session; as
  login, with `prompt=login`, `max_age=0`, and the transaction bound to that
  session.
- `GET /api/v1/auth/users`, `POST /api/v1/auth/users/:id/disable`,
  `…/enable`, `…/sessions/end`: permission `keys:manage`.

**Rules that are easy to get wrong** (each is a test in the plan):

- The transaction cookie's value is `<id>.<verifier>`: the row is found by
  the SHA-256 of `<id>`, and `<verifier>` is the PKCE verifier, which exists
  nowhere else on the server once the redirect is sent.
- The transaction cookie is `SameSite=Lax` (the callback is a cross-site
  navigation); the session cookie stays `SameSite=Strict; Path=/api`. The
  step-up callback therefore cannot see the session cookie: the transaction
  row carries the session's id hash.
- The callback URL handed to the library is built from `F0_CONSOLE_URL` and
  the request's path and query, never from the `Host` header.
- `returnTo` is a same-origin path: starts with one `/`, has no `\`, is at
  most 512 characters; anything else becomes `/`.
- Every failure redirects to `<F0_CONSOLE_URL>/?sign_in_error=<code>` with a
  code from a fixed list. Nothing the provider sent is forwarded. The only
  provider data that ever leaves the API is a person's name and email, each
  cut to 256 characters, in authenticated answers (who is signed in, the
  People list) and as the audit actor's label.
- Transactions: 10 minutes, deleted when consumed, at most 10,000 live
  (a new one beyond that removes the oldest), expired ones removed at each
  insert. The login, callback and step-up routes are limited to 60 requests a
  minute per address: many people behind one office address sign in at the
  same time, and nothing on these routes can be guessed.
- Requests to the provider time out after 10 seconds. Discovery is done on
  first use and cached only when it succeeds.
- A session opened by a provider sign-in starts confirmed only when the same `auth_time` rule as step-up holds; otherwise it starts unconfirmed and the first sensitive action asks for confirmation.
- Step-up accepts only: same issuer and subject as the session's person,
  `auth_time` present, at most 300 seconds old and at most 60 seconds ahead.

**Audit.** Actor kind `user` (id, label, role). `auth.login`,
`auth.login_failed` (with a `reason` from the fixed list), `auth.logout`,
`auth.step_up`, `auth.step_up_failed`, and new `user.disable`,
`user.enable`, `user.sessions_end`.

### 2. Console (plan `p6-2`)

- **Sign-in page.** A "Sign in with <provider name>" button when OIDC is on.
  The key field shows when a key may sign in; otherwise it sits behind "Use
  the admin token". A `sign_in_error` code in the address becomes one fixed
  sentence and is removed from the address.
- **Step-up.** For a `user` session the dialog has no field: one button sends
  the browser to the step-up route and back to the same page, where a notice
  says the confirmation holds for 5 minutes.
- **Who is signed in.** The existing block at the foot of the sidebar shows
  the person's label (their name, else their email) and role.
- **People.** A section in Settings, shown with `keys:manage`: name, email,
  role, last sign-in, state; Disable, Enable, End sessions.
- **Product link.** Under the wordmark, a link `f0_csv` to `F0_ACHILLES_URL`
  when it is set. The address reaches the console in the authenticated status
  answer, never in an open one.
- Every string that came from the provider is rendered inert, with the
  console's existing `InertText`.

### 3. Installer (plan `p6-3`)

- **`install` (default), unattended with `--answers <file>`:** a JSON file
  holding every answer the prompts would collect. No prompt is shown; a
  missing or invalid answer stops the run before anything is written, listing
  every problem. Exit codes: `0` done, `1` failed, `2` answers refused, `3`
  deployed but DNS not yet visible.
- **`upgrade`:** needs an existing `.env`. Order: checks, backup (stop if it
  fails), rebuild, start, health checks, summary. It asks nothing, derives
  everything from the existing `.env`, never regenerates a secret, and does
  not roll back by itself: it prints the two commands that do.
- **`doctor`:** read-only checks of a running install (host, `.env`, DNS
  delegation, containers, API, gateway, OIDC discovery when configured), as a
  table or `--json`. Exit `0` when every check passes, else `1`.
- The installer asks for the OIDC settings and PA's address (optional), and
  compose passes them to the API.
- **CI job `images`:** builds every Dockerfile target; runs the API image
  until its healthcheck is healthy; runs `f0-backup` inside it and checks the
  copy opens.

### 4. Docs (plan `p6-4`)

- `site/`: Docusaurus 3.10.2, React 19, local search
  (`@easyops-cn/docusaurus-search-local`), its own `package.json` and
  lockfile, not a workspace member.
- Source: the files in `docs/`, where they are. Excluded: `docs/internal/`,
  `docs/superpowers/`, `docs/testing/`, `docs/HARDENING-LOG.md`,
  `docs/openapi.json`. Markdown is parsed as CommonMark, not MDX.
- New pages: a landing page (`docs/index.md`); "Single sign-on"
  (`docs/SSO.md`, written in plan `p6-1`); "Operations" (`docs/OPERATIONS.md`:
  backups, restore, upgrading, checking an install, unattended install,
  gathered in plan `p6-4` from `deploy/README.md`, which keeps the
  compose-specific reference and points to it); "API" (`docs/API.md`: where
  the OpenAPI document is and how to read it).
- CI job `site`: install, build, fail on a broken link or anchor.
- Workflow `site-publish.yml`: `workflow_dispatch` only, deploys to GitHub
  Pages. The owner enables Pages; until then nothing publishes.
- `README.md` rewritten: what it is, a five-minute local run, production
  install in three commands, where the guides are. Every guide is read
  against the code and corrected where Phases 1 to 5 left it stale.

## Delivery

- Four plans, in order: `p6-1` sign-in, `p6-2` console, `p6-3` installer,
  `p6-4` docs. One pull request each, into the branch `phase-6`, never into
  `master`.
- `phase-6` merges into `master` only after the owner's reviewer has read it
  against `master`.
- Working rules, verification commands and known local failures:
  `docs/superpowers/plans/2026-12-14-p6-0-handoff.md`.

## Left to the builder

File and function names inside a package where the plan gives none; the
wording of error messages not quoted in a plan; test names; the layout of the
People section; the docs site's sidebar order beyond what plan `p6-4` fixes.
