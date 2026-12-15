# Review fixes implementation plan (p6-5)

> Read `docs/superpowers/plans/2026-12-14-p6-0-handoff.md` first: its working
> rules, branch policy and verification list apply unchanged. This plan needs
> plans p6-1 to p6-4 merged into `phase-6` (they are, at `d142d5a`). Work task
> by task; each task ends with its tests passing and a commit. One pull
> request into `phase-6`, from the branch `p6-5-review-fixes`.

**Goal:** fix what the review of `phase-6` found, so the branch can merge into
`master`: one sign-in defect, the rough edges of `upgrade` and `doctor`, one
console gap, and stale documents.

**Architecture:** no new component. Each fix lands in the module that owns the
behaviour, with a test that fails before the fix.

**Tech stack:** unchanged. No new dependency anywhere.

**Spec:** `docs/superpowers/specs/2026-12-14-phase-6-standalone-readiness-design.md`.
Task 1 adds one rule to it (the review found the rule missing; anti-goal A3
already required it).

## Global constraints

- Every constraint of plans p6-1, p6-2 and p6-3 still holds. In particular:
  no secret in terminal output, `deploy/install.log`, a JSON report or an
  error message; zero dependencies in `deploy/`; `upgrade` starts no new
  container before a checked backup exists; `doctor` writes nothing and
  starts, stops or restarts nothing.
- Sign-in error codes, cookie attributes, route paths and permissions do not
  change. No route is added, so `docs/openapi.json` must not change; if the
  freshness test says it did, something went wrong.
- Fixed values: step-up freshness is `auth_time` at most 300 s old and at
  most 60 s ahead (unchanged); the API health wait is 180 s; every other
  health probe keeps 30 s; one probe attempt is limited to 10 s; an
  interrupted upgrade exits `130`.
- Fix only what this plan names. If you find another defect, write it in the
  pull request under "Found, not fixed" and leave the code alone.

## Review focus

1. A person whose provider session is hours old signs in silently, then asks
   for a reveal: they are asked to confirm, exactly as if the session were
   older than 5 minutes (Task 1).
2. The provider sends no `auth_time` on sign-in: sign-in still works, and the
   session starts unconfirmed (Task 1).
3. The API is restarting while the sign-in page loads: the person can get the
   provider button back without reloading the page (Task 2).
4. The first start after an upgrade spends 90 s on migrations: `upgrade`
   waits and exits `0` (Task 3).
5. The operator's SSH session drops while the cold backup is being written:
   the API is started again and no partial archive is left (Task 3).
6. `.env` holds `CONSOLE_PUBLISH_IP="127.0.0.1"  # loopback` and two token
   domains: `upgrade` and `doctor` read a private console and the first
   domain, and change nothing they did not change before (Task 4).

---

### Task 1: a provider sign-in confirms the session only when it is fresh

**Why.** `openSession` stamps `confirmed_at` with the sign-in time for every
owner. For a key that is right: signing in presented the key. For a person it
is wrong: the provider may have signed them in silently. Measured on
`d142d5a`: with `auth_time` 8 hours old, `POST /api/v1/auth/keys` answers
`201` right after sign-in and `401` five minutes later.

**Files:**
- Modify: `apps/api/src/sessions.ts`, `apps/api/src/routes/oidc.ts`
- Test: `apps/api/src/routes/oidc.test.ts`, `apps/api/src/sessions.test.ts`
  (or wherever `openSession` is tested today)
- Modify: `scripts/e2e/oidc.mjs`
- Modify: the spec (one bullet, below), `AGENTS.md` invariant 20,
  `docs/SSO.md`, `docs/USER-GUIDE.md`, `docs/SECURITY-OVERVIEW.md`,
  `CHANGELOG.md`

**Interfaces:**

```ts
// sessions.ts: `confirmed` false stores confirmed_at NULL. Default true keeps
// key and admin-token sign-in exactly as they are.
export function openSession(db: Db, who: SessionOwner,
  meta: { ip: string; userAgent: string | undefined }, now: number,
  confirmed?: boolean): { value: string; expiresAt: string };

// routes/oidc.ts: the one freshness rule, used by sign-in and by step-up.
function freshAuthTime(authTime: number | null, nowMs: number): boolean;
// true only when authTime !== null, nowMs/1000 - authTime <= 300,
// and authTime - nowMs/1000 <= 60
```

- [ ] Failing tests in `routes/oidc.test.ts` (the fake provider's `setUser`
  takes `authTime`; `null` omits the claim):
  - `authTime: now/1000 - 8*3600`, sign in, then `POST /api/v1/auth/keys`
    with the session cookie, `sec-fetch-site: same-origin` and a valid body:
    `401` with `error: "step_up_required"` and the provider message; the
    session row's `confirmedAt` is `null`; `GET /api/v1/auth/me` is `200`.
  - `authTime: null`: sign-in ends `302` at the return path with a session
    cookie (it is not a failure), and the same `401` follows.
  - `authTime: now/1000 + 61`: same `401`.
  - `authTime: now/1000 - 300` and the default (now): `201`.
  - After the `401`, a step-up with a fresh `auth_time` makes the same
    request answer `201`.
- [ ] Failing test for `openSession`: `confirmed: false` stores `NULL`;
  omitted stores the sign-in time; a key sign-in through the route still
  confirms.
- [ ] Implement. The step-up branch of the callback calls `freshAuthTime`
  too, so there is one copy of the rule.
- [ ] `scripts/e2e/oidc.mjs`: sign the manager in with `authTime` 600 s old,
  assert `POST /api/v1/auth/keys` is `401`, keep the stale step-up refusal,
  then the fresh step-up, then `201`. Today the script creates the key on a
  session that sign-in had already confirmed, so it proves nothing.
- [ ] Documents:
  - Spec, "Rules that are easy to get wrong", add: "A session opened by a
    provider sign-in starts confirmed only when the same `auth_time` rule as
    step-up holds; otherwise it starts unconfirmed and the first sensitive
    action asks for confirmation."
  - `AGENTS.md` invariant 20: say the same in one sentence.
  - `docs/SSO.md`, "Confirming sensitive actions": say it, and say that a
    provider which never sends `auth_time` means every sensitive action
    after sign-in starts with a confirmation.
  - `docs/USER-GUIDE.md` lines about approving an agent and revealing
    ("asks for your key"): a key session asks for the key, a provider session
    sends you to the provider.
  - `docs/SSO.md`: add two facts the review found missing. Disabling a person
    ends their sessions but does not revoke access keys they created (the
    key list shows their user id as creator). A sign-in refused for
    `no_role` records the issuer and subject in the audit row in the
    database, and the audit answer leaves them out by design.
  - `CHANGELOG.md`, Unreleased.
- [ ] `cd apps/api && npx vitest run --maxWorkers=2`; in a private network
  namespace `node scripts/e2e/oidc.mjs` and
  `F0_E2E_OIDC=1 node scripts/e2e/run-ui.mjs oidc`: pass.
- [ ] Commit.

### Task 2: the console can ask again for its sign-in options

**Why.** `AuthConfigProvider` asks `/api/v1/auth/config` once per page load.
If that fails (the API is restarting), the sign-in view has no provider
button for the rest of the page's life, and after a key sign-in the People
card stays hidden.

**Files:**
- Modify: `apps/web/src/lib/auth-config.tsx`, `apps/web/src/App.tsx`,
  `apps/web/src/components/LoginView.tsx`
- Test: the tests beside them
- Modify: `apps/api/src/routes/status.ts`, `apps/api/src/server.ts` and the
  status route's test

**Interfaces:**

```ts
// auth-config.tsx: the context value gains reload. reload() starts a new
// request unless one is in flight; state goes "loading" then "ready" or
// "failed". An answer from an earlier request never replaces a later one.
export function useAuthConfig(): Options & { reload: () => void };
```

- [ ] Failing tests:
  - first request rejects, `reload()` then resolves: state ends `ready` and
    the provider button (`data-testid="oidc-sign-in"`) is shown;
  - two `reload()` calls while one request is in flight make one request;
  - `LoginView` in state `failed` shows the sentence "Could not read the
    sign-in options. Try again; a key or the admin token may still work." and
    a button `data-testid="sign-in-options-retry"` labelled "Try again" that
    calls `reload`; the key form stays;
  - the boot view's existing `retry` button calls `reload` as well as the
    session check;
  - when the session check succeeds while the state is `failed`, `reload` is
    called once (so People appears without a page reload).
- [ ] Implement. StrictMode's double effect must still make one request at
  boot (the existing test for that keeps passing).
- [ ] Status answer. `routes/status.ts` computes `alertThrottlePerMinute` with
  `Number(process.env…)`, which is `NaN` for a non-numeric value, `null` in
  JSON, and now refused by the console's strict parse: every status-driven
  element disappears, the open-mode banner included. Pass the number the
  throttle really uses (`positiveIntEnv("F0_MAX_ALERTS_PER_MINUTE", 1)` in
  `server.ts`) through `StatusDeps`. Test: with the variable set to `abc`
  the answer holds `1` and parses with `serverStatusSchema`.
- [ ] `cd apps/web && npx vitest run --maxWorkers=2`; the API suite: pass.
- [ ] Commit.

### Task 3: `upgrade` waits long enough, survives an interrupt, and says what failed

**Files:**
- Modify: `deploy/upgrade-lib.mjs`, `deploy/operations-lib.mjs`,
  `deploy/install.mjs`
- Test: `deploy/upgrade-lib.test.mjs`; create `deploy/operations-lib.test.mjs`
  (the module has no test today)

**Interfaces:**

```js
// operations-lib.mjs
// Calls probe(signal) every `everyMs` until it returns true or `deadlineMs`
// has passed since the first call. Each attempt gets its own 10 s limit.
// A probe that throws counts as false. Returns whether it ever returned true.
export async function retryUntil(probe, { deadlineMs, everyMs = 3000, now, sleep });

// Replaces every occurrence of each value in `secrets` (a Map of name to
// value, values of 8 characters or more only) with "[redacted:<NAME>]".
export function redactLine(line, secrets);

// The secret values of an .env text: the three tokens, the master key
// settings, F0_OIDC_CLIENT_SECRET, and any name ending in _TOKEN, _SECRET,
// _PASSWORD, _KEY or _KEY_OLD (so F0_TOKEN_DOMAINS and TOKEN_TLS_MODE are
// not secrets). Read with composeEnvValue.
export function secretsOf(envText);

// Runs a command with its stdout and stderr streamed, line by line through
// redactLine, to the log file (append, mode 0600). Nothing is buffered in
// memory, so a long build cannot hit a buffer limit. Rejects with an Error
// whose message is only `${label} failed (exit ${code})`.
export function runLogged(cwd, program, args, { label, logPath, secrets });
```

**Health wait.** `checkLaunch` (in `install.mjs`) uses `retryUntil`:
`api.status` gets `deadlineMs: 180_000`, the other probes `30_000`. Compose's
own healthcheck allows the API 120 s before its first check counts, and
nothing in the compose file waits for it, so today's 6 attempts 2 s apart give
up on a start that would have succeeded.

**Interrupt.** `runUpgrade` takes `io.onInterrupt(handler)`, which registers
`handler` for SIGINT, SIGTERM and SIGHUP and returns a function that removes
it. It is registered before `compose stop api` and removed after
`compose start api`. The handler starts the API, removes the archive being
written (`io.removeArchive(name)`), prints
`interrupted: the API was started again and the partial backup was removed`,
and exits `130`. `compose stop api` moves inside the `try`, so a stop that
fails is still followed by a start.

**What failed.** `compose build` and `compose up -d` (in `upgrade` and in
`install`'s `runTask`) run through `runLogged`. The terminal shows the step,
the label (`docker compose build`), the exit code and
`see deploy/install.log`. `runUpgrade`'s `catch` keeps swallowing the error
object (it may hold credentials) but records `result.failed = step id`.

**Summary.** After a failed run `upgrade` prints one of:

| Last step reached | Printed |
|---|---|
| `checks` or `backup` | `Nothing was changed.` If the API was stopped by this run: `The API was started again.` |
| `backup`, with no API container | `No API container exists. Start the installed version first: docker compose up -d` |
| `config` or `build` | `The running containers are still the previous version. Backup: <path>` |
| `start` or `health` | `The new containers are running but the API did not answer within 180 s. Check: docker compose logs api` then the existing restore advice |

The restore advice points to `docs/OPERATIONS.md` (Restore), not
`deploy/README.md`. It is printed only in the last row.

- [ ] Failing tests:
  - `retryUntil` with a fake clock: true on the first try; true at 90 s;
    false after 180 s; a throwing probe is retried;
  - `redactLine` and `secretsOf`: a line holding the admin token and the OIDC
    client secret comes out with both names and neither value; a 4-character
    value is not treated as a secret;
  - `runLogged` with a real child (`process.execPath -e`) that prints 3 MiB
    and a secret: resolves, the log holds the redaction, the file mode is
    `0600`; a child exiting `7` rejects with `… failed (exit 7)`;
  - `runUpgrade` with fakes: an interrupt during `archive` calls
    `compose start api`, calls `removeArchive`, and exits `130`; a failing
    `stop` is followed by `start`; each row of the summary table.
- [ ] Implement.
- [ ] `node --test 'deploy/*.test.mjs'`: pass.
- [ ] Commit.

### Task 4: `upgrade` and `doctor` read `.env` the way Compose does

**Why.** `answersFromEnv` takes `parseEnv`'s raw text. A quoted or commented
`CONSOLE_PUBLISH_IP` reads as a public console and `upgrade` rewrites the
Caddyfile to match; a quoted `CONSOLE_DOMAIN` is appended into
`F0_CONSOLE_URL` with its quotes and the API refuses to start; two token
domains (documented as comma-separated) make every DNS probe ask for a name
with a comma in it.

**Files:**
- Modify: `deploy/install-lib.mjs`, `deploy/answers-lib.mjs`,
  `deploy/upgrade-lib.mjs`, `deploy/doctor-lib.mjs`,
  `deploy/operations-lib.mjs`, `deploy/install.mjs`, `deploy/.env.example`
- Test: the tests beside them
- Modify: `.github/workflows/ci.yml` (job `images`, one step)

**Interfaces:**

```js
// install-lib.mjs: one non-secret setting as Compose reads it. The last
// assignment wins. Matching single or double quotes around the whole value
// are removed. In an unquoted value, whitespace followed by "#" starts a
// comment. Returns { value } (undefined when unset or empty) or
// { unreadable: true } when the value holds "$", a backslash, a newline
// escape or an unmatched quote: this function does not interpolate.
export function envSetting(text, name);

// answers-lib.mjs: now takes the .env text. Returns { answers } or
// { problems: ["cannot read <NAME> in .env: write it as a plain value"] }.
// tokenDomains and mailDomains are the comma-separated lists, trimmed and
// lowercased; tokenDomain and mailDomain are their first entries.
export function answersFromEnv(text);

// install-lib.mjs: the records missing at the parent zone. The body is the
// `check()` function inside phaseDns today, moved here unchanged and given
// its two lookups as arguments.
export function missingDnsRecords(answers, { dig, digAt });
```

**Rules.**
- `upgrade` and `doctor` stop before doing anything when `answersFromEnv`
  returns problems: `upgrade` exits `1` after printing them, `doctor` reports
  them in its `.env` check.
- Secrets keep going through `composeEnvValue`. `envSetting` is for
  `F0_GATEWAY_IP`, `F0_TOKEN_DOMAINS`, `F0_MAIL_DOMAINS`,
  `CONSOLE_PUBLISH_IP`, `CONSOLE_DOMAIN`, `ACME_EMAIL`, `TOKEN_TLS_MODE`,
  `F0_SMTP_PORT`, `F0_GEOIP_DB`.
- Probes: `gateway.http` uses the first token domain. `gateway.dns` runs for
  every token domain and passes when all do. The delegation check covers the
  first token domain only: the installer set up that one and cannot know the
  nameserver names of the others.
- **Doctor's delegation check** uses `missingDnsRecords`, as `install` does.
  Today it asks a public resolver for the zone's NS record; the resolver
  follows the delegation to the gateway, which answers only A records, so
  the check is expected to fail on a healthy install.
- **Caddyfile.** `upgrade` writes the Caddyfile only when the rendered text
  differs from the file. When it differs, the old file is first copied to
  `Caddyfile.before-upgrade` (mode `0644`, replaced on each run) and the
  step's detail says so.
- **Exit 3.** In `install`, when the console's own A record is among the
  missing records, the `api.status` probe cannot work (no address, no
  certificate). Replace it for that run by "the API container reports
  healthy" (the check `doctorIo` already has), with the same 180 s wait, so
  the run writes `.installed-version`, prints the finish card and exits `3`.
- **API log lines on a failed start.** Print each line that starts with
  `F0_[A-Z0-9_]+ ` as `<NAME> configuration rejected`, the fixed line
  `Set only one of F0_OIDC_CLIENT_SECRET and F0_OIDC_CLIENT_SECRET_FILE` as
  it is, and one final line `<n> other log lines hidden`. No line is printed
  as `[API log redacted]`.
- **Role map.** `validateOidc` refuses a role map in which any pair is
  invalid (today one valid pair is enough, and the API then refuses to
  start). Same rule as `parseRoleMap` in `apps/api/src/oidc/config.ts`.
- **`.env.example`.** Remove the `F0_OIDC_CLIENT_SECRET_FILE` line: the
  compose file does not pass it, so setting it there stops the API.
- **A second `install`.** When `.installed-version` exists and differs from
  the checkout's version, `install` prints
  `This install is at <old>. To move it to <new> behind a backup, run: node deploy/install.mjs upgrade`
  before phase 1 and continues as today.

- [ ] Failing tests:
  - `envSetting`: plain; double-quoted; single-quoted; trailing comment;
    `a#b` (no whitespace: not a comment); last assignment wins; empty;
    `$X`, a backslash and an unmatched quote are `unreadable`;
  - `answersFromEnv`: Review focus 6 gives `consoleMode: "private"`,
    `tokenDomain` the first domain and both in `tokenDomains`; an unreadable
    `CONSOLE_DOMAIN` gives the problem line and no answers;
  - `runUpgrade` on that `.env`: nothing is appended that already exists, the
    Caddyfile is not rewritten when unchanged, and is copied first when it
    changes;
  - `missingDnsRecords` with canned `dig` output: all present; glue missing;
    NS pointing elsewhere;
  - doctor with fakes: two token domains, one failing `gateway.dns`, fails
    the check and names the domain;
  - the log-line filter and the role-map rule, each with the cases above;
  - `install` with the console record missing: exit `3`, version file
    written.
- [ ] Implement.
- [ ] CI, job `images`: add one step that writes a `.env` through the
  installer's own `buildEnv` with an OIDC client secret of each of these
  values, runs `docker compose --env-file <file> config --format json`, and
  fails unless the `api` service's `F0_OIDC_CLIENT_SECRET` equals the value:
  `ends\`, `a'b`, `a"b`, `a$b`, `a b#c`, a value with a tab. If a value
  cannot round-trip, make `validateOidc` refuse it with a clear problem line
  rather than writing it, and say so in the pull request.
- [ ] `node --test 'deploy/*.test.mjs'`; offline `zizmor` on `ci.yml`: pass.
- [ ] Commit.

### Task 5: documents

**Files:** `docs/API.md`, `docs/INSTALL.md`, `docs/OPERATIONS.md`,
`docs/PERFORMANCE.md`, `docs/SECURITY-OVERVIEW.md`, `AGENTS.md`,
`CHANGELOG.md`, `deploy/README.md`

- [ ] The five links that name the branch `phase-6` (`docs/API.md:6`,
  `docs/INSTALL.md:249`, `docs/OPERATIONS.md:8`, `docs/PERFORMANCE.md:9` and
  `:10`) become `blob/master/`. `docs/API.md` drops "for the integration
  branch". Then `grep -rn "phase-6" docs README.md deploy site --include=*.md --include=*.ts`
  finds nothing outside `docs/superpowers/`.
- [ ] `docs/INSTALL.md`, the sensor-save example: add `"sensorsVersion": 0`
  beside `"sensors"` and one line saying a later save sends the version the
  previous answer returned. Without it the API answers
  `400 sensors_version_required`.
- [ ] `docs/SECURITY-OVERVIEW.md`: the line near the end that says incident
  searches are logged contradicts the request-log rule (query strings are
  not logged). Make it agree with the earlier section of the same file.
- [ ] `docs/OPERATIONS.md`: what Tasks 3 and 4 changed (the 180 s wait, what
  an interrupt does, the summary lines, `Caddyfile.before-upgrade`, reading
  `.env`, exit `3`); and that each upgrade leaves a
  `pre-upgrade-<time>` backup which `f0-backup --keep` does not remove.
- [ ] `AGENTS.md`, "Repo layout": add `site/` (the Docusaurus site, outside
  the workspace, its own lockfile). The plan p6-4 asked for it.
- [ ] `CHANGELOG.md`, Unreleased: the gateway DNS header change made in
  p6-3 (`AA` set and `RA` cleared on answers for its own zones) is not
  recorded; add it under Changed, with this plan's fixes.
- [ ] Every place that sends the reader to `deploy/README.md` for backup or
  restore steps (the installer's output included) points to
  `docs/OPERATIONS.md`.
- [ ] `pnpm --dir site --ignore-workspace build`: pass (broken links and
  anchors fail it).
- [ ] Commit.

## Before opening the pull request

Run the full verification list from the hand-off file, plus, each in its own
private network namespace: `node scripts/e2e/oidc.mjs`,
`node scripts/e2e/security.mjs`, and
`F0_E2E_OIDC=1 node scripts/e2e/run-ui.mjs oidc`. Run
`pnpm --filter @f0/deception-web build` after `pnpm typecheck` and before
the end-to-end suites: `security.mjs` refuses a console bundle older than
the shared package's build output.

The pull request body has the same four sections as before (What changed, How
it was verified, Not exercised, Decisions I made) and a fifth, "Found, not
fixed".

## Not in this plan

- Making the gateway answer NS and SOA for its zones.
- Showing the refused subject of a `no_role` sign-in to audit readers.
- Pruning `pre-upgrade-*` backups automatically.
- Any change to the provider client, the transaction store or the role map.
