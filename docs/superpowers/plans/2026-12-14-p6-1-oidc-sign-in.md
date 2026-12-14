# OIDC sign-in implementation plan (p6-1)

> Read `docs/superpowers/plans/2026-12-14-p6-0-handoff.md` first. Work task by
> task, in order; each task ends with its tests passing and a commit. Steps
> use checkboxes so progress is visible in the pull request.

**Goal:** a person signs in to the console through an OpenID Connect provider,
gets a role from a claim, appears by name in the audit log, and can be
disabled at once by an administrator. Access keys and the admin token work as
before.

**Architecture:** OIDC is additive: `F0_OIDC_ISSUER` turns it on. The API is a
confidential OIDC client (Authorization Code, PKCE, state, nonce) through the
`openid-client` library. A sign-in in flight is a server-side row named by a
hashed cookie value, like a session. A signed-in person is a `users` row keyed
by `(issuer, subject)`; their session is an ordinary `sessions` row with a
third kind of owner.

**Tech stack:** Fastify 5, Drizzle on better-sqlite3, zod schemas in
`packages/shared`, `openid-client` ^6.9.1 (new dependency of `apps/api`),
vitest.

**Spec:** `docs/superpowers/specs/2026-12-14-phase-6-standalone-readiness-design.md`,
section "1. Sign-in". The settings table there is part of this plan; its names,
defaults and rules are exact.

## Global constraints

- Every invariant in `AGENTS.md` still holds. In particular: shared shapes
  only in `packages/shared`; a new route has a registry entry, an
  `ACCESS_TABLE` line and a regenerated `docs/openapi.json`; config through
  `F0_*` variables only.
- Identity is `(issuer, subject)`. Email and name are display text, cut to 256
  characters, never compared, never a key.
- Nothing the provider sent reaches a response body, a redirect, or a log
  line at `info` or above, except these bounded fields: the subject and
  issuer (each cut to 256 characters) in an audit row's `detail`; and a
  person's email and name (each cut to 256 characters) in the `users` row, in
  the authenticated answers that show people (`GET /api/v1/auth/me` as the
  label, `GET /api/v1/auth/users`), and as the audit actor's label. Raw
  provider responses, error texts and every other claim stay inside the API. Library errors are logged at `warn` by name and code only, never by
  message.
- No default role. A sign-in that maps to no role is refused.
- A secret (client secret, authorization code, PKCE verifier, ID token) is
  never logged, never audited, never returned, and never written to the
  database. The PKCE verifier lives only in the transaction cookie
  (`AGENTS.md` invariant 10 then has nothing to seal: do not add a sealed
  column for it).
- Fixed values, used verbatim:
  - session cookie: unchanged (`f0_session`, `HttpOnly; SameSite=Strict; Path=/api`)
  - transaction cookie: `f0_oidc_tx`, value `<id>.<verifier>` (`<id>`: 32 random bytes, base64url; `<verifier>`: the PKCE verifier the library generated), `HttpOnly; SameSite=Lax; Path=/api/v1/auth/oidc; Max-Age=600`, plus `Secure` when the request is HTTPS
  - transaction lifetime: 600,000 ms; live transactions: at most 10,000 (a new one beyond that removes the oldest)
  - provider request timeout: 10 s
  - step-up: `auth_time` at most 300 s old, at most 60 s ahead
  - `returnTo`: starts with exactly one `/`, contains no `\`, at most 512 characters; otherwise `/`
  - rate limit on the login, callback and step-up routes: 60 a minute per address (the `rateLimit` route config the key sign-in route uses, with `max: 60`)
  - sign-in error codes (the only values of `sign_in_error`): `provider_error`, `expired`, `no_role`, `disabled`, `step_up_stale`, `step_up_mismatch`
  - role order: `admin`, `operator`, `analyst`, `viewer`
- `openid-client` is imported lazily (`await import("openid-client")`) inside
  the one module that uses it, so an install without OIDC never loads it.
  Its API names below are from version 6; confirm each against the installed
  package's type definitions before use, and follow the types where they
  differ from this plan.

## Review focus

Inputs the spec implies and a person will meet. Each has a test in the task
that owns the code.

1. The role claim is a string, an array, missing, a number, an object, or an
   array of 10,000 strings: only strings count, at most 256 entries are read,
   each at most 256 characters; anything else is "no role" (Task 2).
2. The callback is opened twice, or with no cookie, or with a cookie from a
   different browser: the second and the others end in `expired`, and no
   session is opened (Task 6).
3. `returnTo` is `//evil.example.com`, `/\evil.example.com`,
   `https://evil.example.com`, or 5,000 characters: the redirect goes to `/`
   (Task 5).
4. A person is disabled, or signs in again and now maps to no role, while a
   session of theirs is live: that session stops working on its next request
   (Tasks 4 and 6).
5. The provider is down, answers after 30 s, or returns a token whose
   signature is wrong: the person lands on `sign_in_error=provider_error`
   within the timeout, and the API keeps serving (Task 6).
6. Step-up comes back with no `auth_time`, an old one, or another person's
   subject: the session is not confirmed (Task 6).

---

### Task 1: shared shapes

**Files:**
- Modify: `packages/shared/src/security.ts`, `packages/shared/src/answers.ts`
- Test: `packages/shared/src/security.test.ts` (add cases);
  `packages/shared/src/answers.test.ts` (create it: there is none yet)

**Produces** (exact names, used by every later task and by plan p6-2):

```ts
// security.ts
auditActorKindSchema  // add "user": ["key","env_admin","user","agent","system","anonymous"]
auditActionSchema     // add "user.disable", "user.enable", "user.sessions_end"
meResponseSchema.kind // add "user": ["key","env_admin","user","anonymous"]

export const signInErrorCodeSchema = z.enum([
  "provider_error", "expired", "no_role", "disabled", "step_up_stale", "step_up_mismatch",
]);
export type SignInErrorCode = z.infer<typeof signInErrorCodeSchema>;

/** GET /api/v1/auth/config */
export const authConfigResponseSchema = z.object({
  oidc: z.object({ enabled: z.boolean(), providerName: z.string().max(64).nullable() }),
  keySignIn: z.boolean(),
});

export const userRowSchema = z.object({
  id: z.string(),
  email: z.string().max(256).nullable(),
  name: z.string().max(256).nullable(),
  role: roleSchema,
  disabledAt: z.string().nullable(),
  createdAt: z.string(),
  lastSignInAt: z.string().nullable(),
});
/** GET /api/v1/auth/users: at most 500 rows, latest sign-in first. */
export const userListResponseSchema = z.object({ users: z.array(userRowSchema).max(500) });
export const userIdParamsSchema = z.object({ id: z.string().regex(/^usr_[23456789abcdefghjkmnpqrstuvwxyz]{12}$/) });

// answers.ts, serverStatusSchema: add
achillesUrl: z.string().nullable().optional(),
```

- [ ] Add the shapes and their inferred types, exported from the package
  index like their neighbours.
- [ ] Tests: each new enum member parses; `userIdParamsSchema` refuses an
  upper-case id and a 13-character one; `authConfigResponseSchema` refuses a
  65-character provider name.
- [ ] `pnpm build && pnpm typecheck` (the API and console will fail to
  typecheck where a `switch` over a kind is exhaustive: fix those in Task 4,
  not here; if the build cannot pass until then, do Tasks 1 and 4 in one
  commit and say so).
- [ ] Commit.

### Task 2: settings

**Files:**
- Create: `apps/api/src/oidc/config.ts`, `apps/api/src/oidc/config.test.ts`
- Modify: `apps/api/src/auth.ts` (`AuthContext`, `buildAuthContext`), the
  place the API assembles its start (`apps/api/src/server.ts` or its caller)
  so a `StartupError` from here stops the start like the existing ones.

**Produces:**

```ts
export interface OidcConfig {
  issuer: string;            // as written, validated
  clientId: string;
  clientSecret: string;
  tokenAuthMethod: "basic" | "post";
  scopes: string;            // space-separated, includes "openid"
  roleClaim: string;
  roleMap: ReadonlyMap<string, Role>;  // provider value -> role
  providerName: string;      // <= 64 characters
  consoleUrl: string;        // an origin, no trailing slash
  redirectUri: string;       // `${consoleUrl}/api/v1/auth/oidc/callback`
}
export interface ConsoleSettings {
  oidc: OidcConfig | null;
  keySignIn: boolean;        // may an access key open a console session
  achillesUrl: string | null;
}
/** Throws StartupError naming every problem, one per line; never quotes a secret. */
export function loadConsoleSettings(env: NodeJS.ProcessEnv, readFile?: (path: string) => string): ConsoleSettings;
export function parseRoleMap(text: string): ReadonlyMap<string, Role>;  // throws Error with the reason
/** The role for a person holding these provider values, or null. `claim` is the raw claim value. */
export function roleFor(claim: unknown, map: ReadonlyMap<string, Role>): Role | null;
```

`AuthContext` gains `console: ConsoleSettings`. `buildAuthContext()` fills it
from `process.env`; tests that build a context by hand get a helper default of
`{ oidc: null, keySignIn: true, achillesUrl: null }`.

Rules beyond the spec's table:
- OIDC is on exactly when `F0_OIDC_ISSUER` is non-empty. When it is off, every
  other `F0_OIDC_*` variable is ignored and `F0_CONSOLE_URL` is optional.
- `F0_CONSOLE_URL`: `https`, or `http` only for the loopback hosts.
  `F0_ACHILLES_URL`: `https` only, as the spec says. Both are stored as
  `new URL(x).origin`; a path other than `/`, a query or a fragment is a
  problem.
- `F0_CONSOLE_KEY_SIGN_IN`: `on` or `off`; anything else is a problem.
- `parseRoleMap`: pairs split on `,`; each split on its first `=`; left side
  is a role name; right side is the provider value, trimmed, 1 to 256
  characters; a value mapped to two different roles is an error; an empty map
  is an error.
- `roleFor`: a string is one value; an array contributes its string members,
  the first 256 only; each longer than 256 characters is skipped; the answer
  is the first role in the role order that any value maps to.

- [ ] Write the failing tests: one per rule above and per row of the spec's
  settings table (a table-driven test of `env -> problems`); the Entra
  tenantless cases (`https://login.microsoftonline.com/common/v2.0` is
  refused, a GUID tenant is accepted; that vendor host name is allowed in
  code and tests, see the hand-off); both secret variables set is a problem;
  the secret file is read through `readFile` and trimmed; `F0_OPEN_MODE=1`
  with an issuer is a problem; a problem message never contains the secret's
  value.
- [ ] Implement. Add all twelve variables of the spec's settings table to the
  `AGENTS.md` env table (the two client-secret variables share a row, as
  `F0_MASTER_KEY` / `F0_MASTER_KEY_FILE` do).
- [ ] Run `cd apps/api && npx vitest run src/oidc/config.test.ts`: pass.
- [ ] Commit.

### Task 3: tables

**Files:**
- Modify: `apps/api/src/db/index.ts` (`migrate`), `apps/api/src/db/schema.ts`
- Create: `apps/api/src/users/store.ts`, `apps/api/src/users/store.test.ts`
- Modify: `apps/api/src/sessions.ts`, `apps/api/src/sessions.test.ts`
- Test: the migration test file that covers `migrate` today (add cases)

**Schema:**

```sql
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  email TEXT,
  name TEXT,
  role TEXT NOT NULL,
  disabled_at TEXT,
  created_at TEXT NOT NULL,
  last_sign_in_at TEXT,
  UNIQUE (issuer, subject)
);

-- sessions, rebuilt: as today plus
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT sessions_one_owner CHECK (
    (key_id IS NOT NULL) + (admin_token_hash IS NOT NULL) + (user_id IS NOT NULL) = 1
  )

CREATE TABLE IF NOT EXISTS oidc_transactions (
  id_hash TEXT PRIMARY KEY,        -- SHA-256 (hex) of the <id> part of the f0_oidc_tx cookie value
  purpose TEXT NOT NULL,           -- 'sign_in' | 'step_up'
  state TEXT NOT NULL,
  nonce TEXT NOT NULL,
  -- no verifier column: the PKCE verifier is only in the cookie
  session_id_hash TEXT,            -- step_up only: the session to confirm
  return_to TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS oidc_transactions_expires_idx ON oidc_transactions (expires_at);
```

The `sessions` rebuild runs only when the table has no `user_id` column, in
one transaction: create `sessions_new` with the full new definition
(including `confirmed_at`), copy every row with `user_id` NULL, drop
`sessions`, rename, recreate `sessions_expires_idx`. A fresh database creates
the new definition directly. Both paths must end with the same
`sqlite_master` text for the table (assert it).

**Produces:**

```ts
// users/store.ts — the only module that reads or writes `users`
export interface UserRow { id: string; issuer: string; subject: string; email: string | null;
  name: string | null; role: Role; disabledAt: string | null; createdAt: string; lastSignInAt: string | null }
export function findUser(db: Db, id: string): UserRow | null;            // null when the stored role does not parse
export function findUserByIdentity(db: Db, issuer: string, subject: string): UserRow | null;
/** Insert, or update email, name, role and last_sign_in_at. Never changes disabled_at. */
export function recordSignIn(db: Db, who: { issuer: string; subject: string; email: string | null;
  name: string | null; role: Role }, now: number): UserRow;
export function listUsers(db: Db): UserRow[];                             // <= 500, last_sign_in_at DESC NULLS LAST, then id
export function setDisabled(db: Db, id: string, disabled: boolean, now: number): boolean;  // false: no such user
export function endUserSessions(db: Db, id: string): number;              // sessions deleted
export function userLabel(u: { id: string; name: string | null; email: string | null }): string; // name ?? email ?? id

// sessions.ts
export type SessionOwner = { keyId: string } | { adminTokenHash: string } | { userId: string };
export function openSession(db, who: SessionOwner, meta, now): { value: string; expiresAt: string };
export function findSession(...): { keyId; adminTokenHash; userId: string | null; idHash: string; expiresAt; confirmedAt } | null;
export function sessionIdHash(value: string): string;
/** Step-up for a session known only by its hash. False when it is gone or expired. */
export function confirmSessionByHash(db: Db, idHash: string, now: number): boolean;
```

`setDisabled(…, true, …)` also deletes the person's sessions, in the same
transaction.

- [ ] Failing tests: a database created by the previous `migrate` (build one
  with the old DDL, insert one key session and one admin-token session) keeps
  both rows after `migrate`, has `user_id`, and refuses a row with two owners
  or none; a fresh database matches; `migrate` twice changes nothing; the
  store functions, including `recordSignIn` leaving `disabled_at` alone and
  cutting nothing itself (the caller cuts); a user's deletion cascades to
  their sessions.
- [ ] Implement.
- [ ] `cd apps/api && npx vitest run src/sessions.test.ts src/users` and the
  migration tests: pass.
- [ ] Commit.

### Task 4: the `user` principal

**Files:**
- Modify: `apps/api/src/principal.ts`, `apps/api/src/route-access.ts`,
  `apps/api/src/audit.ts` (`actorOf`, and the function near line 245 that
  lists console kinds), `apps/api/src/ingest.ts` (near line 486),
  `apps/api/src/routes/auth.ts`
- Test: `principal` tests, `authz.test.ts`, `step-up.test.ts`, `auth.test.ts`

Find every place that names a console kind:
`grep -rn '"env_admin"' apps packages --include=*.ts --include=*.tsx`. Each
one decides, on purpose, what a `user` does there.

Behaviour:
- `PrincipalKind` gains `"user"`. `sessionPrincipal`: a session with
  `userId` resolves through `findUser`; no row, a disabled row, or a role that
  does not parse yields null. The principal is
  `consolePrincipal("user", user.id, userLabel(user), user.role, { via: "session", … })`.
  A `user` principal exists only through a session, never a bearer.
- `makeAuthHook`: `user` is handled exactly as `key` and `env_admin`
  (permission, cross-site check, step-up).
- A step-up route refused for a `user` session answers `401` with
  `{ error: "step_up_required", message: "Confirm with your identity provider to continue: this session last confirmed it more than 5 minutes ago." }`.
  The existing body for key sessions is unchanged.
- `actorOf`: `user` → `{ kind: "user", id, label, role }`.
- `POST /api/v1/auth/login`, when `ctx.console.keySignIn` is false: a value
  that is not the admin token is answered `403 { error: "key_sign_in_disabled" }`
  **without looking the key up** (the answer is the same for a valid key, an
  expired one and garbage), audited as `auth.login_failed` with
  `detail.reason = "key_sign_in_disabled"`. The admin token signs in as today.
- `POST /api/v1/auth/step-up` from a `user` session: `400 { error: "step_up_via_provider" }`,
  nothing confirmed.
- `GET /api/v1/auth/me`: answers for `user` (`expiresAt: null`).
- `POST /api/v1/auth/keys` by a `user`: `createdBy` is the person's label.
- `GET /api/v1/status`: `achillesUrl` from `ctx.console.achillesUrl`.

- [ ] Failing tests: a user session reads `/auth/me` as kind `user`; loses
  access on its next request after `setDisabled`; a `viewer` user gets `403`
  where a viewer key does; a user session's write without `Sec-Fetch-Site:
  same-origin` gets `403 cross_site`; a step-up route gets the `401` above;
  the audit row of a user's action has `actorKind` `user`; with
  `keySignIn: false`, a valid key and a random string get byte-identical
  `403` answers and the admin token gets `204`; `POST /auth/step-up` from a
  user session gets `400`.
- [ ] Implement.
- [ ] `cd apps/api && npx vitest run --maxWorkers=2`: pass (except the known
  code-signing test).
- [ ] Commit.

### Task 5: transactions, the provider client, the fake provider

**Files:**
- Create: `apps/api/src/oidc/transactions.ts` (+ test)
- Create: `apps/api/src/oidc/client.ts` (+ test)
- Create: `scripts/lib/fake-oidc-provider.mjs` (+ `scripts/lib/fake-oidc-provider.test.mjs`,
  and add `'scripts/lib/*.test.mjs'` to the `node --test` step in
  `.github/workflows/ci.yml`)
- Modify: `apps/api/package.json` (`openid-client` ^6.9.1; `jose` as a
  devDependency at the version `openid-client` resolves, for the fake
  provider), `pnpm-lock.yaml`

**Produces:**

```ts
// transactions.ts
export const OIDC_TX_COOKIE = "f0_oidc_tx";
export const OIDC_TX_TTL_MS = 600_000;
export const OIDC_TX_MAX = 10_000;
export function safeReturnTo(raw: unknown): string;
export interface Transaction { purpose: "sign_in" | "step_up"; state: string; nonce: string;
  verifier: string; sessionIdHash: string | null; returnTo: string }
/**
 * Removes expired rows, then the oldest rows until fewer than OIDC_TX_MAX remain, then stores
 * everything but the verifier. Returns the cookie value `<id>.<verifier>`.
 */
export function openTransaction(db: Db, tx: Transaction, now: number): string;
/**
 * Deletes and returns the live transaction a cookie value names, its verifier taken from the
 * cookie; null for a value that is not `<id>.<verifier>`, an unknown id or an expired row. Single use.
 */
export function takeTransaction(db: Db, cookieValue: string, now: number): Transaction | null;
export function txCookie(value: string, secure: boolean): string;
export function clearedTxCookie(secure: boolean): string;

// client.ts
export interface ProviderIdentity { issuer: string; subject: string; email: string | null;
  name: string | null; roleClaim: unknown; authTime: number | null /* epoch seconds */ }
export class ProviderError extends Error { readonly category: "unreachable" | "rejected" }
export interface OidcClient {
  /** The provider URL to send the browser to, and the values to remember. */
  begin(opts: { stepUp: boolean }): Promise<{ url: string; state: string; nonce: string; verifier: string }>;
  /** Exchanges the code. `callbackUrl` is built by the caller from consoleUrl + path + query. */
  complete(callbackUrl: URL, tx: { state: string; nonce: string; verifier: string }): Promise<ProviderIdentity>;
}
export function createOidcClient(config: OidcConfig, log: FastifyBaseLogger): OidcClient;
```

`client.ts` notes:
- Discovery (`discovery(new URL(issuer), clientId, undefined, ClientSecretBasic(secret) | ClientSecretPost(secret), { timeout: 10, … })`)
  runs on the first `begin` or `complete`; the resulting configuration is
  cached only on success, so a provider that was down is tried again.
- For an `http` loopback issuer pass the library's `allowInsecureRequests`
  option; for any other issuer never.
- `begin`: `randomPKCECodeVerifier`, `calculatePKCECodeChallenge`,
  `randomState`, `randomNonce`, `buildAuthorizationUrl` with `redirect_uri`,
  `scope`, `code_challenge`, `code_challenge_method: "S256"`, `state`,
  `nonce`; with `stepUp`, also `prompt: "login"` and `max_age: "0"`.
- `complete`: `authorizationCodeGrant(config, callbackUrl, { pkceCodeVerifier, expectedState, expectedNonce })`,
  then the ID token's claims: `sub` (required, a non-empty string), `iss`,
  `email` and `name` (strings or null, cut to 256), the role claim as it is,
  `auth_time` when it is a finite number.
- Any library error becomes a `ProviderError` whose message is one of two
  fixed sentences; the original is `cause` and is logged at `warn` as
  `{ name, code }` only.

The fake provider is a plain Node HTTP server on a loopback port, with no
dependency but `jose`:

```js
// scripts/lib/fake-oidc-provider.mjs
export async function startFakeProvider(opts?: { clientId, clientSecret }): Promise<{
  issuer: string,                     // http://127.0.0.1:<port>
  setUser(user: { sub, email?, name?, roles?, authTime? }): void,   // who the next authorize signs in
  fail(at: "discovery" | "token" | "bad_signature" | "hang" | null): void,
  authorizeRequests: URLSearchParams[],   // every /authorize query, for assertions
  close(): Promise<void>,
}>
```

It serves `/.well-known/openid-configuration`, `/jwks`, `/authorize` (redirects
at once to `redirect_uri` with `code` and `state`), and `/token` (checks the
client secret and the PKCE verifier against the challenge, returns an ID token
signed with a key generated at start, `aud` the client id, the nonce from the
authorize request, `auth_time` as set or now).

- [ ] Failing tests for `safeReturnTo` (the cases in Review focus 3, plus `/`,
  `/incidents?x=1#y`, a non-string) and for transactions (single use; expiry;
  no column of the stored row contains the verifier; a cookie value with no
  `.`, an empty part, or more than 512 characters yields null;
  with `OIDC_TX_MAX` live rows a new one is stored and the oldest is gone,
  tested with the limit injected as a small number; the cookie attributes
  verbatim).
- [ ] Failing tests for the client against the fake provider: a sign-in
  round trip yields the identity; `stepUp` puts `prompt=login` and
  `max_age=0` in the authorize request; a wrong state, a wrong nonce, a bad
  signature and a refused token request each throw `ProviderError`; `hang`
  rejects within 11 s; discovery failing once does not poison the next call.
- [ ] Implement all three.
- [ ] Run them: pass.
- [ ] Commit.

### Task 6: the sign-in routes

**Files:**
- Create: `apps/api/src/routes/oidc.ts`, `apps/api/src/routes/oidc.test.ts`
- Modify: where routes are registered; `apps/api/src/openapi/registry.ts`;
  `apps/api/src/authz.test.ts` (`ACCESS_TABLE`); `docs/openapi.json`
  (regenerated)

All four routes have scope `open` (they authenticate themselves) and, except
the config route, the 60-a-minute rate limit. When OIDC is off, the three
`/oidc/` routes answer `404 { error: "oidc_disabled" }`.

**`GET /api/v1/auth/config`**: `authConfigResponseSchema`.

**`GET /api/v1/auth/oidc/login?returnTo=`**: `client.begin({ stepUp: false })`;
`openTransaction`; set the transaction cookie; `302` to the provider. A `ProviderError` here →
`302` to `<consoleUrl>/?sign_in_error=provider_error`.

**`GET /api/v1/auth/oidc/step-up?returnTo=`**: needs a live `user` session
from the session cookie (else `401`). As login, with `stepUp: true`,
`purpose: "step_up"` and `sessionIdHash` of that session.

**`GET /api/v1/auth/oidc/callback`**, in this order:
1. Clear the transaction cookie on every answer.
2. `takeTransaction` from the cookie; none → redirect `expired`.
3. `client.complete(new URL(request.url, consoleUrl), tx)`; `ProviderError`
   (this includes the provider's own `error=` answer) → `provider_error`.
4. `purpose: "sign_in"`:
   - `roleFor(identity.roleClaim, roleMap)`; null → if the person has a row,
     `endUserSessions`; audit `auth.login_failed`,
     `detail { reason: "no_role", issuer, subject }` (each cut to 256);
     redirect `no_role`.
   - A row that is disabled → audit `auth.login_failed` with actor the user
     and `reason: "disabled"`; redirect `disabled`. The row is not updated.
   - Otherwise `recordSignIn`, `openSession({ userId })`, audit `auth.login`
     (before the cookie is set, as the key route does), set the session
     cookie, `302` to `<consoleUrl><returnTo>`.
5. `purpose: "step_up"`:
   - The session named by `sessionIdHash` must be live and owned by a user
     whose `issuer` and `subject` equal the identity's; else audit
     `auth.step_up_failed` and redirect `step_up_mismatch`.
   - `authTime` must be a number with `now/1000 - authTime <= 300` and
     `authTime - now/1000 <= 60`; else audit `auth.step_up_failed` and
     redirect `step_up_stale`.
   - Audit `auth.step_up`, `confirmSessionByHash`, `302` to
     `<consoleUrl><returnTo>` with `step_up=ok` added to its query.

A redirect for a failure is always `<consoleUrl>/?sign_in_error=<code>`.

- [ ] Failing tests, each against the fake provider and an in-memory API
  (follow how `auth.test.ts` builds the app): the happy sign-in ends with a
  session cookie, a `users` row, an `auth.login` audit row of kind `user`,
  and `/auth/me` answering kind `user`; Review focus 2, 4, 5 and 6, one test
  each; a second sign-in by the same subject updates the row and keeps its
  id; a role claim that maps to `admin` and `viewer` yields `admin`; the
  transaction cookie has the exact attributes and is cleared by the callback;
  the session cookie has the existing attributes; the `Location` of every
  failure matches `^<consoleUrl>/\?sign_in_error=[a-z_]+$`; a `Host` header
  of `evil.example.com` on the callback changes nothing; with OIDC off the
  three routes are `404`; the rate limit answers `429` on the 61st request within a minute.
- [ ] Implement; add the registry entries (a `302` answer with no body: if
  the registry cannot express one yet, extend it in the smallest way and keep
  the parity test covering these routes) and the `ACCESS_TABLE` lines; run
  `pnpm --filter @f0/deception-api openapi:write`.
- [ ] `cd apps/api && npx vitest run --maxWorkers=2`: pass.
- [ ] Commit.

### Task 7: people

**Files:**
- Create: `apps/api/src/routes/users.ts`, `apps/api/src/routes/users.test.ts`
- Modify: route registration, registry, `ACCESS_TABLE`, `docs/openapi.json`

| Route | Access | Audit | Answer |
|---|---|---|---|
| `GET /api/v1/auth/users` | `keys:manage` | none | `userListResponseSchema` |
| `POST /api/v1/auth/users/:id/disable` | `keys:manage` | `user.disable` | `204`; `404` unknown; `409 { error: "cannot_disable_self" }` when the caller is that user |
| `POST /api/v1/auth/users/:id/enable` | `keys:manage` | `user.enable` | `204`; `404` unknown |
| `POST /api/v1/auth/users/:id/sessions/end` | `keys:manage` | `user.sessions_end` | `{ ended: number }`; `404` unknown |

The audit row's target is `{ type: "user", id }`. The list never includes
`issuer` or `subject`.

- [ ] Failing tests: each row of the table; a disabled person's live session
  gets `401` on its next request and their next sign-in ends in `disabled`;
  after `enable` they sign in again; an `operator` gets `403` on all four.
- [ ] Implement, register, regenerate `docs/openapi.json`.
- [ ] Commit.

### Task 8: end-to-end check and documents

**Files:**
- Create: `scripts/e2e/oidc.mjs`
- Modify: `package.json` (wherever the self-starting e2e scripts are listed),
  `AGENTS.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `CLAUDE.md`,
  `docs/SECURITY-OVERVIEW.md`, `docs/USER-GUIDE.md`
- Create: `docs/SSO.md`

`scripts/e2e/oidc.mjs` starts its own API (as `scripts/e2e/pipeline.mjs` does,
through `scripts/e2e/stack.mjs`) with the fake provider's issuer in its
environment, and drives the flow with `fetch` and a hand-kept cookie jar
(`redirect: "manual"`): sign-in to `/auth/me`; a `viewer` is refused a write;
no role; disabled; step-up refused when stale and accepted when fresh,
followed by a step-up route answering; key sign-in refused while the admin
token signs in. It refuses to run outside a private network namespace unless
the same opt-out the other scripts honour is set (see `scripts/e2e/netns.mjs`).

Documents:
- `AGENTS.md`: a new invariant after the last one: people sign in through
  OIDC as `(issuer, subject)`; `users` is reached only through
  `apps/api/src/users/store.ts`; no default role; step-up for a user is a
  fresh provider sign-in checked by `auth_time`; nothing the provider sends
  is forwarded. Update the repo layout and the roadmap snapshot.
- `ARCHITECTURE.md`: one numbered decision each for: lean (no periodic
  provider check; disable is the control), server-side transactions (with the
  flood weakness and the sealed-cookie follow-up named, and the PKCE verifier
  kept in the cookie so that no secret of a sign-in is stored),
  `SameSite=Lax` for the transaction cookie only, key sign-in off by default
  under OIDC, roles not nested and the order rule.
- `CHANGELOG.md`: the feature, and an upgrade note: existing sessions survive
  the `sessions` rebuild; nothing changes until `F0_OIDC_ISSUER` is set.
- `docs/SSO.md`: what it does and does not do (the 12-hour gap and the
  Disable button, in plain words); the settings; registering the client at a
  provider (redirect URI, confidential client, the claim to emit), with a
  worked example for Microsoft Entra ID and one for Keycloak, using
  `example.com` names only; the role map; step-up and the `auth_time`
  requirement; what each `sign_in_error` means; break-glass with the admin
  token.

- [ ] Write `scripts/e2e/oidc.mjs`; run it in a namespace:
  `unshare -rn sh -c "ip link set lo up; node scripts/e2e/oidc.mjs"`.
- [ ] Write the documents.
- [ ] Run the whole verification list from the hand-off, plus
  `scripts/e2e/security.mjs`, `session-ui.mjs` and `settings-ui.mjs`.
- [ ] Commit, open the pull request into `phase-6`.
