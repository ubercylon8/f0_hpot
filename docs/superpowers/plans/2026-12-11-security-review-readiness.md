# Security-Review Readiness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every console and API action is tied to a named access key with a role, audited, and refused by default; secrets in the database are sealed; captured credentials leave the API only through one audited reveal; an agent cannot report for tokens it was not given, be taken over, crashed or downgraded; and the edge rules are enforced by checks that can fail.

**Architecture:** One function resolves a request to a principal, and every route declares the permission or scope it needs in its Fastify `config`; a route with no declaration is refused. The console trades its key for a server-side session cookie. Secrets are sealed with a data key wrapped by a master key from the environment; captured credentials are split out of agent events at ingest into a sealed table, so everything downstream sees a redacted event. The agent recovers from panics, reports sensor state in its heartbeat, and the API turns silence and failures into system alerts through phase 1's outbox.

**Tech Stack:** TypeScript (Fastify 5, Drizzle, better-sqlite3, zod 4, vitest 4), Go 1.26 (standard library, plus the modules already in `agent/go.mod`), React 19 + Vite 8, Semgrep, Docker Compose + Caddy 2, GitHub Actions. No new npm or Go dependencies.

**Spec:** `docs/superpowers/specs/2026-12-11-security-review-readiness-design.md` — read it first. Section numbers below (§4.3 etc.) refer to it.

## Global Constraints

- Work on branch `feat/security-review-readiness`. Conventional commits (`feat(api): …`, `fix(agent): …`).
- TypeScript is strict with `noUncheckedIndexedAccess`; handle `undefined` explicitly.
- A shape used by more than one app is a zod schema in `packages/shared`; after changing it run `pnpm --filter @f0/deception-shared build` before testing a dependent package. `pnpm build` precedes `pnpm typecheck` and `pnpm test`.
- Migrations are additive and hand-written in `apps/api/src/db/index.ts` (`CREATE TABLE IF NOT EXISTS`, `addColumnIfMissing`) and mirrored in `apps/api/src/db/schema.ts`.
- Configuration is `F0_*` environment variables only. The task that adds one adds its row to the env table in `AGENTS.md` and a commented line to `deploy/.env.example`. An empty value counts as unset.
- Gateway: no `exec`, no filesystem access, no database, a size cap on every input.
- No new npm or Go dependencies: cookies are parsed and written by hand, crypto is `node:crypto`, fuzzing is the Go standard library.
- New source files start with the header used in `scripts/dev/screenshots.mjs` (`Copyright 2026 The f0_hpot Authors` / `SPDX-License-Identifier: Apache-2.0`).
- The repository is public and CI runs gitleaks on every commit; it flags any high-entropy literal near words like key, token, secret or password, in tests and docs too. Test fixtures build such values at run time (`"k".repeat(40)`, `randomBytes(…)`, `newApiKey()`) or use plainly fake low-entropy text; docs use `<placeholder>` forms. Never write a realistic-looking key, token id or hash as a literal.
- CI refuses real deployment identifiers and public IPv4 literals: use `example.com`, `*.test`, and `192.0.2.x`, `198.51.100.x`, `203.0.113.x` only. Only `*.test.ts` files and `scripts/e2e/` are exempt from the address check; Go tests, scripts and documents are not.
- The API's rate limits stay as they are (300 requests a minute per address; sign-in and enroll 10 a minute; 600 a minute per agent on incident reports). Tests and e2e scripts that would exceed them pace themselves or use distinct principals.
- Known, not to be "fixed": `apps/api` `codesign.test` "signs the real Windows binary and osslsigncode verifies it" fails on this development host (OpenSSL version) and passes in CI.
- Workflow files: every action pinned by commit SHA with a `# vX.Y.Z` comment, `persist-credentials: false` on checkouts that do not push, least-privilege `permissions`. The workflow audit is a blocking gate: `uvx zizmor@1.29.0 --format=github .github/workflows/` must pass.
- After editing TypeScript, restart any running `tsx` process.
- Phase 1 must not regress: `node scripts/e2e/pipeline.mjs` still passes 5 of 5.
- Commands: `cd apps/api && npx vitest run src/<file>` (same for `apps/gateway`, `apps/mcp`, `packages/shared`). Go: `cd agent && go test ./... && go vet ./... && gofmt -l .` (the last prints nothing). `semgrep scan --config .semgrep.yml`.
- Values fixed by the spec, used verbatim:
  - Roles `viewer`, `analyst`, `operator`, `admin`. Permissions `read`, `incidents:triage`, `credentials:reveal`, `tokens:write`, `agents:write`, `channels:write`, `releases:write`, `keys:manage`, `audit:read`, granted exactly as the table in §4.1.
  - No credential or a bad one → `401`. A valid console principal without the permission → `403 {error:"forbidden", permission}`. An undeclared route → `500 route_unclassified` for every caller.
  - Cookie `f0_session=<32 random bytes, base64url>; HttpOnly; SameSite=Strict; Path=/api; Max-Age=43200`, plus `Secure` when the request arrived over HTTPS. Sessions last 12 hours, absolute, no idle timeout. Cross-site refusal is `403 cross_site`.
  - Audit actor kinds `key`, `env_admin`, `agent`, `system`, `anonymous`; outcomes `ok`, `denied`, `error`; `GET /api/v1/audit` pages with `before=<id>`, `limit` ≤ 200.
  - Sealed value `f0enc:v1:<data key id>:<nonce>:<ciphertext and tag>` (base64url parts), AES-256-GCM, 96-bit random nonce, 32-byte data key, additional data `<table>.<column>:<row id>`.
  - Retention defaults: credentials 30 days, incidents 0 (keep), audit 365 days; `0` keeps; one sweep at most once an hour; deletes in batches of 1 000. Vault backfill 500 rows a pass.
  - `POST /api/v1/incidents` takes at most 128 KiB. Re-enrollment window one hour; refusals `409 hostname_enrolled` and `422 token_not_assigned`.
  - Each TCP sensor: at most 128 connections at once, 60 seconds in total per connection. HTTP login form body at most 64 KiB. Each fuzz target runs 10 seconds in CI.
  - `agent_silent` after 5 minutes; system alerts once an hour per code and subject, deferred not dropped; severities: `agent_silent` high, `agent_recovered` low, `sensor_failed` high, `agent_report_refused` high, `agent_enroll_refused` medium.
  - Event caps: header value 1 024 characters, 32 headers, SMTP sender and each recipient 320, `path` 2 048, DNS name 255, subject 200. Gateway caches 1 000 entries, oldest out.
  - API shutdown exits after 10 seconds regardless. Website clone follows at most 5 redirects. MCP over HTTP reads at most 1 MiB and binds `127.0.0.1` by default. HSTS one year.
  - Webhook signature `x-f0-signature-256: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, t + "." + body)>`.

## Review Focus

Conditions the spec implies but its acceptance list does not test. Each has a test in the task named.

1. **A session cookie on a state-changing request that carries neither `Sec-Fetch-Site` nor `Origin`** (a script replaying a stolen cookie, an old browser). It must be refused, not waved through because nothing said "cross-site". → Task 3.
2. **A master key that is present but wrong in form**: not 32 bytes, a key file ending in a newline, both `F0_MASTER_KEY` and `F0_MASTER_KEY_FILE` set. The API must name the variable and stop before writing, and a trailing newline must not count as an error. → Task 5.
3. **A sealed value that cannot be opened**: copied to another row, truncated by a partial restore. Only that value fails; the API keeps serving and the delivery worker records a channel failure instead of crashing. → Tasks 5 and 6.
4. **A heartbeat whose `sensors` names ids that belong to another agent, repeats an id, or carries thousands of entries.** It must never write another agent's rows and must be refused past the cap. → Task 10.
5. **A captured field whose value is not a plain non-empty string** (`password: ""`, a number, a nested object). It must never be left in the stored event or the alert. → Task 7.

## File Map

| File | Responsibility |
|---|---|
| `packages/shared/src/security.ts` (new) | Roles, permissions, scopes, audit vocabulary, captured-field names, access-key and `me` shapes |
| `apps/api/src/secret-compare.ts` (new) | The one constant-time comparison of a presented secret with a stored one |
| `apps/api/src/principal.ts` (new) | `resolvePrincipal`: the seam ProjectAchilles extends |
| `apps/api/src/route-access.ts` (new) | Route `config` typing, the auth hook, the route table |
| `apps/api/src/test-helpers.ts` (new) | Keys with roles and an enrolled-agent fixture for API tests |
| `apps/api/src/sessions.ts` (new) | Cookie parsing and writing, session store, cross-site rule |
| `apps/api/src/audit.ts`, `routes/audit.ts` (new) | Audit rows, the `onResponse` hook, `GET /audit` |
| `apps/api/src/sealing.ts` (new) | Master key loading, data keys, seal and unseal, start-up rules, rotation |
| `apps/api/src/sealed-columns.ts` (new) | Which columns are sealed; sealing what is still plaintext |
| `apps/api/src/vault.ts` (new) | Splitting captured credentials out of events, reveal, backfill |
| `apps/api/src/retention.ts` (new) | The hourly retention sweep |
| `apps/api/src/alerts/agent-monitor.ts` (new) | Sensor state, agent silence, refusal alerts |
| `apps/api/src/net-guard.ts` (new) | Address check and pinned fetch for website clone |
| `apps/api/src/shutdown.ts` (new) | Graceful stop with a deadline |
| `apps/gateway/src/{event-caps,bounded-cache,shutdown}.ts` (new) | Field caps, bounded cache, closing listeners |
| `apps/mcp/src/{tools,http}.ts` (new) | Tool registration per caller key; the HTTP transport |
| `agent/internal/sensors/{guard,captured}.go` (new) | Panic recovery and sensor state; the captured-field list |
| `agent/internal/update/version.go` (new) | Forward-only version comparison |
| `apps/web/src/lib/session.tsx`, `pages/audit.tsx` (new) | `me`-driven permissions; the audit page |
| `deploy/install-lib.mjs`, `deploy/entrypoint.sh` (new) | Console site block with security headers and secret generation; privilege drop |
| `scripts/ci/semgrep-test.sh`, `scripts/ci/semgrep-fixtures/gateway.ts` (new) | Semgrep rule tests |
| `scripts/e2e/{session-ui,audit-ui}.mjs` (new) | Console sign-in, roles and audit page in a browser |
| `scripts/e2e/security.mjs` (new) | Self-contained security checks against a running stack |
| `docs/SECURITY-OVERVIEW.md` (new) | The document a reviewer reads |

Modified: most of `apps/api/src/routes/*`, `apps/api/src/{server.ts,auth.ts,rate-limit.ts,codesign.ts,release-signing.ts,db/index.ts,db/schema.ts}`, `apps/api/src/alerts/{worker.ts,pipeline.ts,health.ts,webhook.ts,siem.ts}`, `apps/gateway/src/{server.ts,http.ts,smtp.ts,dns.ts,artifacts.ts}`, `apps/mcp/src/server.ts`, `agent/{main.go,Makefile}`, `agent/internal/{api,config,sensors,spool,update}`, `apps/web/src/*`, `deploy/{install.mjs,docker-compose.yml,.env.example}`, `Dockerfile`, `.semgrep.yml`, `.github/workflows/{ci,semgrep,release}.yml`, `scripts/e2e/*`, the docs.

---

## Part 1 — Identity, sessions, audit (spec §4.1–§4.3)

### Task 1: Shared vocabulary

**Files:**
- Create: `packages/shared/src/security.ts`
- Modify: `packages/shared/src/index.ts` (add `export * from "./security.js";`), `packages/shared/src/alert.ts`, `packages/shared/src/incident.ts`, `packages/shared/src/agent.ts`
- Test: `packages/shared/src/security.test.ts`, `packages/shared/src/index.test.ts`, `packages/shared/src/alert.test.ts`

**Interfaces:**
- Produces in `security.ts` (each schema's inferred type is exported under the same name minus `Schema`, capitalised):
  - `roleSchema` — `"viewer" | "analyst" | "operator" | "admin"`.
  - `permissionSchema` — the nine permissions of Global Constraints, in that order.
  - `ROLE_PERMISSIONS: Record<Role, readonly Permission[]>` — viewer: `read`; analyst: `read`, `incidents:triage`, `credentials:reveal`; operator: `read`, `incidents:triage`, `tokens:write`, `agents:write`, `channels:write`; admin: all nine.
  - `roleHas(role: Role, permission: Permission): boolean`.
  - `routeScopeSchema` — `"open" | "internal" | "agent" | "enrollment"`.
  - `auditActionSchema` — exactly: `auth.login`, `auth.login_failed`, `auth.logout`, `auth.forbidden`, `key.create`, `key.revoke`, `key.expired_use`, `token.create`, `token.update`, `token.status`, `token.delete`, `token.bulk`, `token.reclone`, `token.image_upload`, `incident.create`, `incident.ack`, `incident.bulk_ack`, `incident.notes`, `credential.reveal`, `agent.update`, `agent.revoke`, `agent.sensors_set`, `agent.deploy`, `agent.reenroll_open`, `agent.enroll`, `agent.enroll_refused`, `agent.report_refused`, `enrollment_token.create`, `enrollment_token.delete`, `bootstrap_token.view`, `channel.create`, `channel.update`, `channel.delete`, `channel.test`, `delivery.retry`, `release.build`, `release.delete`, `release.sign`, `release.codesign`, `release_key.create`, `release_key.delete`, `codesign_cert.create`, `codesign_cert.delete`, `audit.view`, `system.open_mode`, `system.plaintext_mode`, `system.secrets_sealed`, `system.master_key_rotated`.
  - `auditActorKindSchema` — `"key" | "env_admin" | "agent" | "system" | "anonymous"`; `auditOutcomeSchema` — `"ok" | "denied" | "error"`.
  - `auditEntrySchema` — `{ id: int; at: datetime; actorKind; actorId: string | null; actorLabel: string | null; role: Role | null; action: AuditAction; targetType: string | null; targetId: string | null; sourceIp: string | null; outcome; detail: record<string, unknown> | null }`.
  - `auditPageSchema` — `{ entries: AuditEntry[]; nextBefore: int | null }`.
  - `CAPTURED_CREDENTIAL_FIELDS = ["password", "hashcat"] as const` — the event-detail keys that hold a captured credential. These are all the sensors emit today: `password` from the SSH sensor's `credential_attempt`; `hashcat` from the SMB (`ntlm_credentials`), SMB1 (`ntlm_credentials`, `legacy_credentials`) and RDP (`credssp_credentials`) sensors. The SMB1 legacy password bytes travel inside that `hashcat` line, not in a key of their own. `http_login` sends `password_len` only.
  - `capturedEntrySchema` — `{ name: string; length: int ≥ 0; expired?: boolean }`.
  - `accessKeyCreateInputSchema` — strict `{ label: string (1–128); role: Role; expires_in_days?: int (1–3650) }`.
  - `accessKeyRowSchema` — `{ id; label; role: Role; createdAt: string; lastUsedAt: string | null; expiresAt: string | null; createdBy: string | null }`.
  - `meResponseSchema` — `{ kind: "key" | "env_admin" | "anonymous"; id: string; label: string; role: Role; permissions: Permission[]; expiresAt: string | null; sessionExpiresAt: string | null }`.
  - `secretsAtRestSchema` — `"encrypted" | "plaintext"`. `webhookSigningSchema` — `"hmac" | "legacy"`.
  - `retentionStatusSchema` — `{ credentialDays: int; incidentDays: int; auditDays: int }`.
- `alert.ts`: `systemAlertCodeSchema` gains `agent_silent`, `agent_recovered`, `sensor_failed`, `agent_report_refused`, `agent_enroll_refused` (appended; existing order unchanged).
- `incident.ts`: `EVENT_CAPS = { headerValue: 1024, headers: 32, smtpAddress: 320, path: 2048, dnsName: 255, subject: 200 } as const`. `reportedEventSchema` keeps `.passthrough()` at every level and adds: `http.path` ≤ 2 048; `http.host` ≤ 255; `http.userAgent`, `http.referer`, `http.acceptLanguage` ≤ 1 024; `http.headers` a record of at most 32 entries whose values are strings ≤ 1 024; `dns.queryName` ≤ 255; `smtp.from`, `smtp.to` ≤ 320; `smtp.subject` ≤ 200. Every one of these fields stays optional. `detail` is not capped here (the 128 KiB body limit of Task 9 bounds it).
- `agent.ts`: `sensorStateSchema` — `{ id: string (1–64); kind: string (1–32); state: "running" | "failed"; error?: string (≤ 500); panics: int ≥ 0 }`; `heartbeatSensorsSchema` — array of it, at most 64; `sensorRunStateSchema` — `"running" | "failed" | "unknown"`.

- [ ] **Step 1: Write the failing tests**

```ts
it("grants exactly the table in §4.1", () => {
  const sorted = (r: Role) => [...ROLE_PERMISSIONS[r]].sort();
  expect(sorted("viewer")).toEqual(["read"]);
  expect(sorted("analyst")).toEqual(["credentials:reveal", "incidents:triage", "read"]);
  expect(sorted("operator")).toEqual(["agents:write", "channels:write", "incidents:triage", "read", "tokens:write"]);
  expect(sorted("admin")).toEqual([...permissionSchema.options].sort());
  expect(roleHas("operator", "credentials:reveal")).toBe(false);
  expect(roleHas("analyst", "credentials:reveal")).toBe(true);
});
it("names the captured credential fields", () =>
  expect([...CAPTURED_CREDENTIAL_FIELDS]).toEqual(["password", "hashcat"]));
it("requires a role when creating a key", …);     // { label: "x" } fails; { label: "x", role: "viewer" } passes; expires_in_days 0 and 3651 fail
it("refuses event fields over the caps", () => {
  // http(over) is a valid gateway http event with `over` merged into `http`
  expect(ok(http({ path: "/" + "a".repeat(2047) }))).toBe(true);
  expect(ok(http({ path: "/" + "a".repeat(2048) }))).toBe(false);
  expect(ok(http({ headers: { a: "v".repeat(1024) } }))).toBe(true);
  expect(ok(http({ headers: { a: "v".repeat(1025) } }))).toBe(false);
  expect(ok(http({ headers: Object.fromEntries(Array.from({ length: 33 }, (_, i) => [`h${i}`, "v"])) }))).toBe(false);
  expect(ok(http({ userAgent: "u".repeat(1025) }))).toBe(false);
  expect(ok(dns({ queryName: "a".repeat(256) }))).toBe(false);
  expect(ok(smtp({ from: "a".repeat(321) }))).toBe(false);
  expect(ok(smtp({ to: "a".repeat(321) }))).toBe(false);
  expect(ok(smtp({ subject: "s".repeat(201) }))).toBe(false);
});
it("still accepts what the agent's sensors send", …);   // the existing test, unchanged, still passes
it("accepts a sensor state list and caps it", () => {
  const one = { id: "sns_1", kind: "ssh", state: "running", panics: 0 };
  expect(heartbeatSensorsSchema.safeParse([one]).success).toBe(true);
  expect(heartbeatSensorsSchema.safeParse([{ ...one, state: "degraded" }]).success).toBe(false);
  expect(heartbeatSensorsSchema.safeParse(Array.from({ length: 65 }, () => one)).success).toBe(false);
  expect(heartbeatSensorsSchema.safeParse([{ ...one, error: "e".repeat(501) }]).success).toBe(false);
});
it("knows the five agent alert codes", …);              // each parses with systemAlertCodeSchema
```

- [ ] **Step 2: Run** `cd packages/shared && npx vitest run` — FAIL, module not found.
- [ ] **Step 3: Implement the schemas listed under Produces.**
- [ ] **Step 4: Run** — PASS. Then `pnpm --filter @f0/deception-shared build` and `pnpm typecheck`.
- [ ] **Step 5: Commit** `feat(shared): roles, permissions, audit vocabulary, event caps and sensor state`

### Task 2: Principals, route declarations and the open-mode rule

Every route says who may call it; the path-pattern lists in `auth.ts` go. This task also adds the `api_keys.role` column, because enforcement cannot be tested without it; Task 3 adds the API for it.

**Files:**
- Create: `apps/api/src/secret-compare.ts`, `apps/api/src/principal.ts`, `apps/api/src/route-access.ts`, `apps/api/src/test-helpers.ts`, `apps/api/vitest.config.ts`
- Modify: `apps/api/src/auth.ts`, `apps/api/src/rate-limit.ts`, `apps/api/src/server.ts`, every file in `apps/api/src/routes/`, `apps/api/src/enrollment.ts`, `apps/api/src/db/index.ts`, `apps/api/src/db/schema.ts`, `AGENTS.md`, `deploy/.env.example`
- Test: `apps/api/src/authz.test.ts`; adapt `apps/api/src/auth.test.ts`

**Interfaces:**
- Consumes: `roleSchema`, `permissionSchema`, `ROLE_PERMISSIONS`, `roleHas`, `routeScopeSchema`, `auditActionSchema` (Task 1).
- Produces:
  - `secret-compare.ts`: `secretEquals(presented: string, stored: string): boolean` — SHA-256 of each, then `timingSafeEqual`, so length is not leaked and unequal lengths never throw. `hashEquals(a: string, b: string): boolean` — two hex digests. This file is the only importer of `timingSafeEqual` in `apps/api/src`. `auth.ts`'s `timingSafeMatch` is deleted; `verifyAgentKey` uses `hashEquals`; the bootstrap enrollment comparison in `routes/agents.ts:44` (today `===`) and in `auth.ts` uses `secretEquals`.
  - `auth.ts`: `class StartupError extends Error`. `AuthContext` gains `openModeAllowed: boolean` (`F0_OPEN_MODE === "1"`). `isOpenMode(db, ctx)` is true only when `openModeAllowed` and there is no admin token, no internal secret and no row in `api_keys`. `assertStartable(db: Db, ctx: AuthContext): void` throws `StartupError` when there is no admin token, no internal secret, no key and `openModeAllowed` is false, with the message `No credentials are configured. Set F0_ADMIN_TOKEN (and F0_INTERNAL_SECRET), or set F0_OPEN_MODE=1 to serve the console without authentication.` `OPEN_ROUTES`, `INTERNAL_ROUTES`, `RELEASE_DOWNLOAD_ROUTES`, `isInternalRoute`, `isValidConsoleKey` and the old `makeAuthHook` are deleted.
  - `principal.ts`:
    ```ts
    export type PrincipalKind = "key" | "env_admin" | "gateway" | "agent" | "enrollment" | "anonymous";
    export interface Principal {
      kind: PrincipalKind;
      id: string;        // key id | "env_admin" | "gateway" | agent id | enrollment token id or "bootstrap" | "open-mode"
      label: string;
      role: Role | null; // null for gateway, agent, enrollment
      permissions: Permission[];
      via: "bearer" | "session" | "none";
      keyExpiresAt: string | null;
      sessionExpiresAt: string | null;
    }
    export function resolvePrincipal(db: Db, ctx: AuthContext, request: FastifyRequest, now: number): Principal | null;
    ```
    Order, first match wins. With a `Bearer` value: the admin token → `env_admin` (role `admin`); a value starting `f0k_` whose hash is in `api_keys` → `key` with the row's role (and `last_used_at` updated, as today); the internal secret → `gateway`; an `x-agent-id` header and a valid agent key → `agent`; the bootstrap enrollment token or a live managed one (not consumed) → `enrollment`. Otherwise, or with no bearer: in open mode → `{ kind: "anonymous", id: "open-mode", label: "open mode", role: "admin", permissions: all, via: "none" }`; else `null`. Task 3 adds the cookie branch for a request with no bearer.
  - `route-access.ts`:
    ```ts
    declare module "fastify" {
      interface FastifyContextConfig { permission?: Permission; scope?: RouteScope | readonly RouteScope[]; audit?: AuditAction }
      interface FastifyRequest { principal: Principal | null }
    }
    export interface RouteInfo { method: string; url: string; permission?: Permission; scopes: RouteScope[]; audit?: AuditAction }
    export function routeAccess(config: unknown): { permission?: Permission; scopes: RouteScope[] } | null; // null: neither key present
    export function collectRoutes(app: FastifyInstance): RouteInfo[]; // installs an onRoute hook; call before any route is registered
    export function makeAuthHook(db: Db, ctx: AuthContext, now: () => number): (request: FastifyRequest, reply: FastifyReply) => Promise<void>;
    ```
  - The hook, in this order: (1) `request.is404` → return. (2) no declaration → `reply.code(500).send({ error: "route_unclassified" })`. (3) scope `open` → return. (4) resolve the principal; `null` → `401`. (5) `anonymous` → allow. (6) `gateway`, `agent`, `enrollment` → allow only when the route's scopes include `internal`, `agent`, `enrollment` respectively; otherwise `401` (such a credential is not valid there, as today). (7) `key` and `env_admin`: allow when the route declares a permission the principal holds; otherwise `reply.code(403).send({ error: "forbidden", permission: <declared permission or null> })`. (8) set `request.principal`.
  - `buildServer` calls `assertStartable` right after `migrate`, and returns `routes: RouteInfo[]` alongside what it returns today. The entry point at the bottom of `server.ts` catches `StartupError`, prints its message to stderr and exits with status 1.
  - `rate-limit.ts`: `incidentPrincipal` reads the route's scopes through `routeAccess(request.routeOptions.config)` instead of `isInternalRoute`; behaviour is unchanged.
  - Migration: `addColumnIfMissing(client, "api_keys", "role", "role TEXT NOT NULL DEFAULT 'admin'")` — existing keys become `admin`.
  - `apps/api/vitest.config.ts`: `test.env = { F0_OPEN_MODE: "1" }`, so the many tests that build a server with no credentials keep working; tests of the rule delete the variable.
  - `test-helpers.ts`:
    ```ts
    export function makeKey(db: Db, role: Role, opts?: { label?: string; expiresAt?: string | null }): { id: string; key: string }; // key from newApiKey(), stored hashed
    export const bearer = (key: string) => ({ authorization: `Bearer ${key}` });
    export function agentEvent(tokenId: string, detail?: Record<string, unknown>, timestamp?: string, ip?: string): Record<string, unknown>;
    // → { kind: "agent", tokenHint, timestamp, sourceIp: ip, detail: { sensor: "ssh", source_ip: ip, ...detail } }
    export interface AgentFixture {
      agentId: string; agentKey: string; headers: Record<string, string>;      // bearer + x-agent-id
      assign(tokenId: string): Promise<void>;   // PUT /agents/:id/sensors with one ssh sensor per token assigned so far
      sensorToken(): Promise<string>;           // a honeypot token minted by saving an ssh sensor with no token_id
      report(body: { tokenId: string; severity?: string; eventId?: string; event: unknown }): Promise<LightMyRequestResponse>;
    }
    export function agentFixture(app: FastifyInstance, opts?: { hostname?: string; admin?: Record<string, string> }): Promise<AgentFixture>;
    ```
    `agentFixture` sets `F0_ENROLLMENT_TOKEN` to a run-time value when it is unset, enrolls through `POST /api/v1/agent/enroll`, and sends `opts.admin` headers on the console calls it makes.

**Route declarations** (`config: { permission, audit }` or `config: { scope }`; a route keeps any `rateLimit` or `bodyLimit` it has):

| Route | Declaration |
|---|---|
| `POST /auth/login`, `POST /agent/enroll`, `POST /agent/heartbeat` | scope `open` — each authenticates in its handler: the credential is in the body, and the heartbeat's `410`/`401` distinction lives there |
| `POST /internal/gateway-status`, `GET /tokens/:id/internal-config`, `…/internal-page`, `…/internal-image` | scope `internal` |
| `POST /incidents` | scope `["internal", "agent"]` and permission `tokens:write` |
| `GET /agent-releases/:file` | scope `enrollment` and permission `read` |
| every other `GET` except `GET /agent-bootstrap` | `read` |
| `GET /agent-bootstrap` | `agents:write`, `bootstrap_token.view` |
| `POST /auth/keys`, `DELETE /auth/keys/:id` | `keys:manage`; `key.create`, `key.revoke` |
| `POST /tokens`, `PATCH /tokens/:id`, `PATCH /tokens/:id/status`, `DELETE /tokens/:id`, `POST /tokens/bulk`, `POST /tokens/:id/reclone`, `POST /tokens/:id/image` | `tokens:write`; `token.create`, `token.update`, `token.status`, `token.delete`, `token.bulk`, `token.reclone`, `token.image_upload` |
| `PATCH /incidents/:id/ack`, `POST /incidents/bulk-ack`, `PATCH /incidents/:id/notes` | `incidents:triage`; `incident.ack`, `incident.bulk_ack`, `incident.notes` |
| `PATCH /agents/:id`, `DELETE /agents/:id`, `PUT /agents/:id/sensors`, `POST /agents/:id/deploy`, `POST /enrollment-tokens`, `DELETE /enrollment-tokens/:id` | `agents:write`; `agent.update`, `agent.revoke`, `agent.sensors_set`, `agent.deploy`, `enrollment_token.create`, `enrollment_token.delete` |
| `POST /alert-channels`, `PATCH /alert-channels/:id`, `DELETE /alert-channels/:id`, `POST /alert-channels/:id/test`, `POST /alert-deliveries/:id/retry` | `channels:write`; `channel.create`, `channel.update`, `channel.delete`, `channel.test`, `delivery.retry` |
| `POST /agent-releases/build`, `DELETE /agent-releases/:file`, `POST /agent-releases/sign`, `POST /agent-releases/codesign`, `POST /release-keys`, `DELETE /release-keys/:id`, `POST /codesign-certs`, `DELETE /codesign-certs/:id` | `releases:write`; `release.build`, `release.delete`, `release.sign`, `release.codesign`, `release_key.create`, `release_key.delete`, `codesign_cert.create`, `codesign_cert.delete` |

A route with both a scope and a permission admits the scope's principal or a console principal holding the permission. The `audit` names are declared now and written from Task 4 on.

- [ ] **Step 1: Write the failing tests** (`setup(env)` sets or deletes `F0_ADMIN_TOKEN`, `F0_INTERNAL_SECRET`, `F0_OPEN_MODE`, builds `buildServer({ dbPath: ":memory:" })` and restores the environment afterwards; secrets are built at run time, e.g. `"a".repeat(24)`)

```ts
it("every route is classified, and every write route names an audit action", async () => {
  const { routes } = await setup({ admin: true });
  expect(routes.length).toBeGreaterThan(50);
  for (const r of routes) {
    expect(r.permission !== undefined || r.scopes.length > 0, `${r.method} ${r.url}`).toBe(true);
    if (r.permission && r.permission !== "read" && r.scopes.length === 0)
      expect(r.audit, `${r.method} ${r.url}`).toBeDefined();
  }
});
it("an undeclared route answers 500 route_unclassified to everyone", async () => {
  // before app.ready(): app.get("/api/v1/unclassified", async () => "x")
  // no credentials → 500; admin token → 500; body { error: "route_unclassified" }
});
const MATRIX: { permission: Permission; method: string; url: string; payload?: object }[] = [
  { permission: "read", method: "GET", url: "/api/v1/tokens" },
  { permission: "incidents:triage", method: "POST", url: "/api/v1/incidents/bulk-ack", payload: { ids: ["inc_none"] } },
  { permission: "tokens:write", method: "POST", url: "/api/v1/tokens", payload: { type: "web_bug" } },
  { permission: "agents:write", method: "POST", url: "/api/v1/enrollment-tokens", payload: { label: "t" } },
  { permission: "channels:write", method: "POST", url: "/api/v1/alert-channels",
    payload: { kind: "webhook", label: "t", config: { url: "https://hook.example.com/x" } } },
  { permission: "releases:write", method: "POST", url: "/api/v1/release-keys", payload: { label: "t" } },
  { permission: "keys:manage", method: "POST", url: "/api/v1/auth/keys", payload: { label: "t", role: "viewer" } },
];  // Task 4 adds the audit:read row; Task 7 tests credentials:reveal for each role against a real incident
describe.each(roleSchema.options)("role %s", (role) => {
  it.each(MATRIX)("$permission on $method $url", async (row) => {
    const res = await call(makeKey(db, role).key, row);
    if (roleHas(role, row.permission)) expect(res.statusCode).toBeLessThan(300);
    else { expect(res.statusCode).toBe(403); expect(res.json()).toEqual({ error: "forbidden", permission: row.permission }); }
  });
});
it("no credential and an unknown key are 401", …);
it("the gateway secret opens internal routes and nothing else", …);
// POST /incidents (unknown token) → 404; GET /tokens/x/internal-config → 404; GET /tokens → 401
it("a console key cannot call a gateway-only route", …);    // admin key on POST /internal/gateway-status → 403, permission null
it("an agent key opens incident reports and nothing else", …);          // POST /incidents passes auth; GET /tokens → 401
it("an enrollment token opens the binary download and nothing else", …);
// GET /agent-releases/f0-deception-agent-linux-amd64 → not 401/403; GET /agent-releases → 401; a viewer key on the download → not 401/403
it("an unknown path is 404", …);
it("refuses to start with no credentials and no F0_OPEN_MODE", () => {
  expect(() => build({ openMode: undefined })).toThrow(/F0_OPEN_MODE=1/);
});
it("serves open with F0_OPEN_MODE=1, and closes once a key exists", …);  // GET /tokens 200; makeKey; GET /tokens 401
it("starts closed when only a key exists, and stays closed if that key is deleted", …);
// file DB with one key and no flag: build succeeds; delete the row; GET /tokens → 401, not 200
it("F0_OPEN_MODE=1 does not open an API that has an admin token", …);
it("compares secrets without leaking length", () => {
  expect(secretEquals("abc", "abc")).toBe(true);
  expect(secretEquals("abc", "abcd")).toBe(false);
  expect(secretEquals("", "abc")).toBe(false);
  expect(hashEquals("ab", "zz")).toBe(false);
});
it("timingSafeEqual is used in one file only", …);
// read every non-test .ts under apps/api/src: only secret-compare.ts mentions timingSafeEqual
```

- [ ] **Step 2: Run** `cd apps/api && npx vitest run src/authz.test.ts` — FAIL.
- [ ] **Step 3: Implement** the three modules, the helpers and the migration; register `collectRoutes` and the new hook in `server.ts` where the old hook is added; declare every route per the table.
- [ ] **Step 4: Adapt `auth.test.ts`** only where this task changes an answer: a console key or the admin token on a gateway-only route is now `403`; a key created through `POST /auth/keys` needs nothing new yet. Run `npx vitest run` in `apps/api` — all pass except the known `codesign` case.
- [ ] **Step 5: Document.** `AGENTS.md` env table: `F0_OPEN_MODE` | api | unset | `1` allows an API with no credentials to serve the console unauthenticated; without it such an API refuses to start. Change the `F0_ADMIN_TOKEN` row's default from "unset (open-mode if no keys)" to "unset". Add the commented line to `deploy/.env.example`.
- [ ] **Step 6: Commit** `feat(api): per-route permissions, principal resolution and explicit open mode`

### Task 3: Key roles and expiry, sessions, `/auth/me`

**Files:**
- Create: `apps/api/src/sessions.ts`
- Modify: `apps/api/src/principal.ts`, `apps/api/src/route-access.ts`, `apps/api/src/routes/auth.ts`, `apps/api/src/db/index.ts`, `apps/api/src/db/schema.ts`
- Test: `apps/api/src/sessions.test.ts`; adapt `apps/api/src/auth.test.ts`, `apps/api/src/authz.test.ts`

**Interfaces:**
- Consumes: `Principal`, `resolvePrincipal`, `makeAuthHook`, `secretEquals`, `hashEquals`, `makeKey`, `bearer` (Task 2); `accessKeyCreateInputSchema`, `accessKeyRowSchema`, `meResponseSchema` (Task 1).
- Migration: `api_keys` gains `expires_at TEXT` and `created_by TEXT`. New table `sessions(id_hash TEXT PRIMARY KEY, key_id TEXT REFERENCES api_keys(id) ON DELETE CASCADE, admin_token_hash TEXT, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, source_ip TEXT, user_agent TEXT)` with an index on `expires_at`. Exactly one of `key_id` and `admin_token_hash` is set.
- Produces in `sessions.ts`:
  - `SESSION_COOKIE = "f0_session"`, `SESSION_TTL_MS = 43_200_000`.
  - `parseCookies(header: string | undefined): Record<string, string>` — splits on `;`, trims, first `=` separates name and value; a header longer than 4 096 characters yields `{}`; at most 32 pairs are read.
  - `sessionCookie(value: string, secure: boolean): string` → `f0_session=<value>; HttpOnly; SameSite=Strict; Path=/api; Max-Age=43200`, with `; Secure` appended when `secure`. `clearedCookie(secure: boolean): string` → the same with an empty value and `Max-Age=0`.
  - `openSession(db: Db, who: { keyId: string } | { adminTokenHash: string }, meta: { ip: string; userAgent: string | undefined }, now: number): { value: string; expiresAt: string }` — `value` is `randomBytes(32).toString("base64url")`; only its SHA-256 is stored; `userAgent` is cut to 256 characters.
  - `findSession(db: Db, value: string, now: number): { keyId: string | null; adminTokenHash: string | null; expiresAt: string } | null` — looked up by hash, confirmed with `hashEquals`, `null` when expired.
  - `closeSession(db: Db, value: string): void`.
  - `crossSiteOk(request: FastifyRequest): boolean` — `true` when `sec-fetch-site` is `same-origin`; `false` when that header has any other value; when it is absent, `true` only if `origin` parses as a URL whose `host` equals `request.host`; `false` when both are absent.
- `resolvePrincipal` gains, for a request with no bearer: read the cookie, `findSession`; a key session resolves to that key's `Principal` with its current role (`via: "session"`), or `null` if the key is gone or expired; an admin session resolves to `env_admin` only while `hashEquals(sha256(ctx.adminToken), adminTokenHash)`. A request that carries a bearer never consults the cookie.
- A key whose `expires_at` is in the past resolves to `null`, exactly like an unknown key.
- The environment admin's last use is kept in `pipeline_state["env_admin:last_used"]` (ISO string), written when an `env_admin` principal resolves and the stored value is more than a minute old.
- `makeAuthHook` gains, after the permission check: a principal with `via: "session"` and a method other than `GET` or `HEAD` needs `crossSiteOk(request)`, else `reply.code(403).send({ error: "cross_site" })`.
- Routes:
  - `POST /api/v1/auth/login` — on a valid key or the admin token: `openSession`, `Set-Cookie`, `204`. `secure` is `request.protocol === "https"` (Fastify believes `X-Forwarded-Proto` only from `F0_TRUSTED_PROXIES`). In open mode: `204` and no cookie. Otherwise `401`, as today.
  - `POST /api/v1/auth/logout` — scope `open`; closes the session named by the cookie if there is one, sends `clearedCookie`, `204`.
  - `GET /api/v1/auth/me` — `read`; `meResponseSchema` built from `request.principal`.
  - `POST /api/v1/auth/keys` — body `accessKeyCreateInputSchema`; stores `role`, `expires_at = now + expires_in_days` (or null), `created_by = principal.label`; `201 { id, key, label, role, expiresAt }`.
  - `GET /api/v1/auth/keys` — rows of `accessKeyRowSchema`.

The cookie's `Path=/api` is enough: every console request, file downloads included, goes to `/api/v1/…`.

- [ ] **Step 1: Write the failing tests** (`login(key, headers?)` posts `/api/v1/auth/login`; `cookieOf(res)` returns `f0_session=<value>` from `Set-Cookie`; the clock is `buildServer`'s `now`)

```ts
it("login sets the session cookie", async () => {
  const res = await login(adminKey);
  expect(res.statusCode).toBe(204);
  expect(String(res.headers["set-cookie"])).toMatch(
    /^f0_session=[A-Za-z0-9_-]{43}; HttpOnly; SameSite=Strict; Path=\/api; Max-Age=43200$/);
});
it("adds Secure behind a trusted proxy that saw HTTPS, and only then", …);
// F0_TRUSTED_PROXIES=127.0.0.1, remoteAddress 127.0.0.1, x-forwarded-proto: https → ends "; Secure"
// the same header from remoteAddress 198.51.100.7 → no Secure; no header → no Secure
it("the cookie authenticates a read", …);                      // GET /tokens with cookie → 200; with a made-up value → 401
it("stores only a hash of the session id", …);                 // no sessions row contains the cookie value
it("a session lasts 12 hours, absolute", …);                   // clock +43_199_999 → 200; +43_200_001 → 401, although it was used a second before
it("the role is read on every request", …);                    // operator session; set role = 'viewer' in the table → POST /tokens 403
it("revoking the key ends its sessions", …);                   // DELETE /auth/keys/:id → cookie 401
it("an admin-token session dies when the token changes", …);   // file DB; rebuild with another F0_ADMIN_TOKEN → cookie 401
it("logout ends the session and clears the cookie", …);        // 204; Set-Cookie has Max-Age=0; the old cookie → 401
it("refuses a cross-site write made with the cookie", async () => {
  const post = (h: Record<string, string>) => inject("POST", "/api/v1/tokens", { type: "web_bug" }, { cookie, ...h });
  expect((await post({ "sec-fetch-site": "cross-site" })).statusCode).toBe(403);
  expect((await post({ "sec-fetch-site": "cross-site" })).json()).toEqual({ error: "cross_site" });
  expect((await post({ "sec-fetch-site": "same-site" })).statusCode).toBe(403);
  expect((await post({ "sec-fetch-site": "same-origin" })).statusCode).toBe(201);
  expect((await post({ origin: "https://evil.example.com" })).statusCode).toBe(403);
  expect((await post({ host: "console.example.com", origin: "https://console.example.com" })).statusCode).toBe(201);
  expect((await post({})).statusCode).toBe(403);               // neither header: Review Focus 1
});
it("does not apply the cross-site rule to reads or to bearer requests", …);
// GET /tokens with cookie and sec-fetch-site: cross-site → 200; POST /tokens with a bearer and that header → 201
it("a bearer wins over a cookie", …);                          // valid viewer bearer + an admin cookie → POST /tokens 403
it("an expired key is refused like an unknown one", async () => {
  const k = makeKey(db, "admin", { expiresAt: new Date(clock.t - 1).toISOString() });
  const a = await get("/api/v1/tokens", bearer(k.key));
  const b = await get("/api/v1/tokens", bearer(newApiKey()));
  expect(a.statusCode).toBe(401);
  expect(a.json()).toEqual(b.json());
});
it("creates a key with a role, an expiry and its creator", …); // expires_in_days 7 → expiresAt = now + 7 d; createdBy is the caller's label; no role → 400
it("me describes the caller", …);                              // analyst bearer → role analyst, three permissions, sessionExpiresAt null; via cookie → sessionExpiresAt set
it("records the admin token's last use at most once a minute", …);
it("parses cookies by hand", () => {
  expect(parseCookies("a=1; f0_session=xyz; b")).toEqual({ a: "1", f0_session: "xyz" });
  expect(parseCookies("x=" + "a".repeat(5000))).toEqual({});
  expect(parseCookies(undefined)).toEqual({});
});
it("open-mode login answers 204 without a cookie", …);
```

- [ ] **Step 2: Run** `npx vitest run src/sessions.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the full `apps/api` suite — PASS. Tests that create a key through the API now send `role`.
- [ ] **Step 5: Commit** `feat(api): key roles and expiry, console sessions and the cross-site rule`

### Task 4: Audit log

**Files:**
- Create: `apps/api/src/audit.ts`, `apps/api/src/routes/audit.ts`
- Modify: `apps/api/src/server.ts`, `apps/api/src/route-access.ts`, `apps/api/src/principal.ts`, `apps/api/src/routes/auth.ts`, `apps/api/src/routes/tokens.ts` (the ingest handler), `apps/api/src/routes/alerts.ts`, `apps/api/src/routes/enrollment.ts`, `apps/api/src/routes/releases.ts`, `apps/api/src/routes/codesign.ts`, `apps/api/src/routes/agents.ts`, `apps/api/src/routes/pipeline.ts` (each gets its `audit` declarations), `apps/api/src/db/index.ts`, `apps/api/src/db/schema.ts`
- Test: `apps/api/src/audit.test.ts`; add a row to `MATRIX` in `authz.test.ts`

**Interfaces:**
- Consumes: `Principal`, route `config.audit`, `RouteInfo` (Task 2); sessions and login (Task 3); `auditEntrySchema`, `auditPageSchema`, `auditActionSchema` (Task 1); `DbOrTx` from `alerts/outbox.ts`.
- Table: `audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor_kind TEXT NOT NULL, actor_id TEXT, actor_label TEXT, role TEXT, action TEXT NOT NULL, target_type TEXT, target_id TEXT, source_ip TEXT, outcome TEXT NOT NULL, detail TEXT)`; indexes on `at` and on `(action, id)`.
- Produces in `audit.ts`:
  - `interface AuditActor { kind: AuditActorKind; id: string | null; label: string | null; role: Role | null }`; `SYSTEM_ACTOR`; `ANONYMOUS_ACTOR`.
  - `actorOf(p: Principal | null): AuditActor` — `key` → `key`; `env_admin` → `env_admin`; `agent` → `agent`; `gateway` → `system` with id `gateway`; `enrollment` and `anonymous` → `anonymous`.
  - `recordAudit(db: DbOrTx, e: { actor: AuditActor; action: AuditAction; outcome: AuditOutcome; target?: { type: string; id: string }; sourceIp?: string | null; detail?: Record<string, unknown> }, now: Date): void`.
  - `registerAudit(app: FastifyInstance, db: Db, now: () => number): void` — decorates `request.audit: { target?: { type: string; id: string }; detail?: Record<string, unknown> }` (a fresh object per request) and adds the `onResponse` hook.
- The hook writes at most one row per request. A `403` always writes one: action `config.audit ?? "auth.forbidden"`, outcome `denied`, detail `{ method, route, reason: "permission" | "cross_site", permission }`. Otherwise a route with `config.audit` and a resolved console principal writes one: outcome `ok` below 400, `error` from 400 up. The target is `request.audit.target`, or by default `{ type: <the action's part before the dot>, id: params.id }` when the route has an `:id`. The hook never copies the request body; a handler that wants detail sets `request.audit.detail` with non-secret fields. Handlers that create something set the target to the new id (`POST /tokens`, `/alert-channels`, `/auth/keys`, `/enrollment-tokens`, `/release-keys`, `/codesign-certs`).
- Explicit rows: `auth.login` and `auth.logout`; `auth.login_failed` (anonymous actor, source address, nothing from the body); `key.expired_use` from `resolvePrincipal`, at most once an hour per key (an in-memory map); `system.open_mode` once per start when open mode is in effect; `incident.create` when a console principal posts to `POST /incidents`.
- `GET /api/v1/audit` — `audit:read`, audit `audit.view`. Query: `before?: int`, `limit: int 1–200 (default 50)`, `action?: AuditAction`, `actor?: string` (equals `actor_id` or `actor_label`), `outcome?`, `since?: datetime`, `until?: datetime`. Answers `auditPageSchema`, newest first; `nextBefore` is the last id returned when more rows remain, else `null`. There is no other route under `/api/v1/audit`.

- [ ] **Step 1: Write the failing tests** (`rows()` reads `audit_log` newest first)

```ts
it("records a write with its actor, target and outcome", async () => {
  const k = makeKey(db, "operator", { label: "ops-1" });
  const res = await post("/api/v1/tokens", { type: "web_bug" }, bearer(k.key));
  expect(rows()[0]).toMatchObject({
    actorKind: "key", actorId: k.id, actorLabel: "ops-1", role: "operator",
    action: "token.create", targetType: "token", targetId: res.json().id, outcome: "ok" });
});
it("records every 403", …);                       // viewer POST /tokens → action token.create, outcome denied, detail.permission "tokens:write"
it("records a cross-site refusal", …);            // detail.reason "cross_site"
it("records a failed write as error", …);         // POST /tokens {type:"nope"} → 400 → outcome error
it("does not record reads", …);                   // GET /tokens, GET /incidents → the reads add no row (compare the row count before and after; start-up events may already be there)
it("records sign-in, failed sign-in and sign-out", …);
// the failed row has actorKind anonymous, a source_ip, and JSON.stringify(row) does not contain the key that was tried
it("records an expired key once an hour", …);     // three uses → one key.expired_use row; clock +1 h, one more use → two
it("records open mode at start", …);              // F0_OPEN_MODE=1, no credentials → one system.open_mode row, actorKind system
it("never copies a request body into detail", …); // create a webhook channel with a secret built at run time; no audit row contains it
it("lists newest first with keyset paging", async () => {
  // 5 writes; GET /audit?limit=2 → 2 entries, nextBefore = second id; ?before=<that> → the next 2
});
it("filters by action, actor, outcome and time", …);
it("refuses a limit above 200", …);               // ?limit=201 → 400
it("only an admin reads the audit log, and reading it is recorded", …);   // operator → 403; admin → 200 and an audit.view row
it("offers no way to change or delete a row", () =>
  expect(routes.filter((r) => r.url.startsWith("/api/v1/audit")).map((r) => r.method)).toEqual(expect.not.arrayContaining(["POST", "PUT", "PATCH", "DELETE"])));
```

`MATRIX` gains `{ permission: "audit:read", method: "GET", url: "/api/v1/audit" }`.

- [ ] **Step 2: Run** `npx vitest run src/audit.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the full `apps/api` suite — PASS.
- [ ] **Step 5: Commit** `feat(api): audit log of writes, refusals and sign-ins`

---

## Part 2 — Secrets and captured credentials (spec §4.4–§4.6)

### Task 5: Sealing module and start-up rules

**Files:**
- Create: `apps/api/src/sealing.ts`, `apps/api/src/sealed-columns.ts`
- Modify: `apps/api/src/server.ts`, `apps/api/src/routes/status.ts`, `apps/api/src/db/index.ts`, `apps/api/src/db/schema.ts`, `AGENTS.md`, `deploy/.env.example`
- Test: `apps/api/src/sealing.test.ts`

**Interfaces:**
- Consumes: `StartupError` (Task 2); `recordAudit`, `SYSTEM_ACTOR` (Task 4); `pipeline_state["env_admin:last_used"]` (Task 3); `secretsAtRestSchema` (Task 1).
- Table: `data_keys(id TEXT PRIMARY KEY, wrapped TEXT NOT NULL, created_at TEXT NOT NULL)`. `wrapped` is `<nonce>:<ciphertext and tag>` (base64url), AES-256-GCM under the master key, additional data `data_keys.wrapped:<id>`. Ids come from `newId("dk")`.
- Produces in `sealing.ts`:
  ```ts
  export const SEALED_PREFIX = "f0enc:v1:";
  export class SealError extends Error {}
  export interface Sealer {
    readonly mode: "encrypted" | "plaintext";
    seal(plaintext: string, aad: string): string;   // plaintext mode: returns its input
    open(stored: string, aad: string): string;      // a value without SEALED_PREFIX is returned as it is
  }
  export const aadFor = (table: string, column: string, rowId: string) => `${table}.${column}:${rowId}`;
  export function loadMasterKeys(env: NodeJS.ProcessEnv): { current: Buffer | null; old: Buffer | null };
  export function initSealing(db: Db, env: NodeJS.ProcessEnv, now: Date): Sealer;
  ```
  - `loadMasterKeys` throws `StartupError` naming the variable when: `F0_MASTER_KEY` and `F0_MASTER_KEY_FILE` are both set; the file cannot be read; a value (after trimming surrounding whitespace, so a key file may end in a newline) is not base64 for exactly 32 bytes. `F0_MASTER_KEY_OLD` follows the same form rule.
  - `initSealing` applies the start-up rules. (1) A current key and no row in `data_keys`: create a data key. (3) Rows exist and there is no current key → `StartupError`: `This database holds encrypted secrets but F0_MASTER_KEY is not set. Set F0_MASTER_KEY or F0_MASTER_KEY_FILE to the key it was encrypted with.` Rows exist and a row is unwrapped by neither the current nor the old key → `StartupError`: `F0_MASTER_KEY does not open this database's data key. If you are rotating, start once with the previous key in F0_MASTER_KEY_OLD.` Either error is thrown before any row is written. (4) No key and no rows: a plaintext `Sealer`, and one `system.plaintext_mode` audit row. Rotation: a row only the old key unwraps is re-wrapped under the current one, in one transaction, with one `system.master_key_rotated` audit row; an old key that is set but not needed changes nothing.
  - `open` of a prefixed value in plaintext mode, with an unknown data key id, a wrong additional-data string, or damaged bytes throws `SealError`. It never returns partial output.
  - Sealing uses the newest data key; opening uses the key the value names.
- Produces in `sealed-columns.ts`:
  ```ts
  export interface SealedColumn { name: string; sealPlaintext(tx: DbOrTx, sealer: Sealer): number } // returns rows changed
  export const SEALED_COLUMNS: SealedColumn[] = [];          // Tasks 6 and 7 add the entries
  export function sealAllPlaintext(db: Db, sealer: Sealer, columns: SealedColumn[], now: Date): Record<string, number>;
  ```
  `sealAllPlaintext` (rule 2) does nothing in plaintext mode; otherwise it runs each column in its own transaction and, when any count is above zero, writes one `system.secrets_sealed` audit row whose detail is the counts.
- `buildServer`: after `assertStartable`, `const sealer = initSealing(db, process.env, new Date(now()))`, then `sealAllPlaintext(db, sealer, SEALED_COLUMNS, …)`. `sealer` is added to what `buildServer` returns.
- `GET /api/v1/status` gains `secretsAtRest: sealer.mode` and `envAdminLastUsedAt: string | null`. Those two and the existing `authOpenMode` are present only when `roleHas(principal.role, "keys:manage")`; every other field is unchanged for every role.

- [ ] **Step 1: Write the failing tests** (`key()` is `randomBytes(32).toString("base64")`; `start(env)` builds a server on a temp-file database with the given master-key variables and restores the environment)

```ts
it("seals in the documented format and opens again", () => {
  const s = sealer.seal("hunter", aadFor("t", "c", "row1"));
  expect(s).toMatch(/^f0enc:v1:dk_[A-Za-z0-9_-]+:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]+$/);
  expect(sealer.open(s, aadFor("t", "c", "row1"))).toBe("hunter");
  expect(sealer.seal("hunter", aadFor("t", "c", "row1"))).not.toBe(s);   // fresh nonce
});
it("refuses a value moved to another row or column", …);    // open(s, aadFor("t","c","row2")) and aadFor("t","d","row1") throw SealError
it("refuses a truncated or altered value", …);               // drop the last 4 characters; flip one character → SealError
it("rule 1: creates one data key, wrapped", …);              // one data_keys row; a second start adds none; the row does not hold the data key
it("rule 3: refuses to start without the key once data keys exist", async () => {
  await start({ F0_MASTER_KEY: k1 });
  const before = snapshot();                                 // rows of data_keys and audit_log
  expect(() => start({})).toThrow(/F0_MASTER_KEY is not set/);
  expect(snapshot()).toEqual(before);
});
it("rule 3: refuses a key that does not unwrap", …);         // start with another key → /does not open/; nothing written
it("rule 4: no key and no data keys runs in plaintext mode", …);
// sealer.mode "plaintext"; seal returns its input; one system.plaintext_mode row per start; status.secretsAtRest "plaintext"
it("names the variable for a malformed key", () => {
  expect(() => loadMasterKeys({ F0_MASTER_KEY: randomBytes(31).toString("base64") })).toThrow(/F0_MASTER_KEY/);
  expect(() => loadMasterKeys({ F0_MASTER_KEY: "not base64 !!" })).toThrow(/F0_MASTER_KEY/);
  expect(() => loadMasterKeys({ F0_MASTER_KEY: k1, F0_MASTER_KEY_FILE: path })).toThrow(/F0_MASTER_KEY_FILE/);
  expect(() => loadMasterKeys({ F0_MASTER_KEY_FILE: "/nonexistent/key" })).toThrow(/F0_MASTER_KEY_FILE/);
});
it("accepts a key file that ends in a newline", …);          // writeFileSync(path, k1 + "\n") → same key as F0_MASTER_KEY=k1   (Review Focus 2)
it("treats an empty variable as unset", …);                  // { F0_MASTER_KEY: "" } → current null
it("rotation re-wraps the data key and leaves values alone", async () => {
  // start k1, seal v; start { F0_MASTER_KEY: k2, F0_MASTER_KEY_OLD: k1 } → open(v) works, the sealed text is unchanged,
  // one system.master_key_rotated row; start { k2 } → works; start { k1 } → StartupError
});
it("rule 2 seals what is plaintext, once", …);
// a fixture SealedColumn over a scratch table: first call returns { fixture: 2 } and writes system.secrets_sealed;
// second call returns { fixture: 0 } and writes nothing; plaintext mode returns {} and touches nothing
it("status shows secretsAtRest, open mode and admin-token use to an admin only", …);
// admin: all three keys present; viewer: none of the three, every other key equal to the admin's
```

- [ ] **Step 2: Run** `npx vitest run src/sealing.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the full `apps/api` suite — PASS.
- [ ] **Step 5: Document.** `AGENTS.md` env table: `F0_MASTER_KEY` / `F0_MASTER_KEY_FILE` | api | unset | key-encryption key, 32 bytes base64 (or a file holding it); without one, secrets are stored in plaintext. `F0_MASTER_KEY_OLD` | api | unset | previous key, for one rotation start. Commented lines in `deploy/.env.example` with `<32 random bytes, base64>` as the value and the generating command `openssl rand -base64 32`.
- [ ] **Step 6: Commit** `feat(api): envelope encryption for stored secrets with start-up rules and rotation`

### Task 6: Seal signing keys, certificates and channel secrets

**Files:**
- Modify: `apps/api/src/sealed-columns.ts`, `apps/api/src/release-signing.ts`, `apps/api/src/codesign.ts`, `apps/api/src/routes/releases.ts`, `apps/api/src/routes/codesign.ts`, `apps/api/src/routes/alerts.ts`, `apps/api/src/alerts/worker.ts`, `apps/api/src/alerts/pipeline.ts`, `apps/api/src/server.ts`
- Test: `apps/api/src/sealed-secrets.test.ts`; adapt `apps/api/src/codesign.test.ts`

**Interfaces:**
- Consumes: `Sealer`, `SealError`, `aadFor`, `SEALED_PREFIX`, `SealedColumn`, `SEALED_COLUMNS`, `buildServer(...).sealer` (Task 5).
- Produces in `sealed-columns.ts`:
  - `CHANNEL_SECRET_FIELDS = ["secret", "smtp_pass", "password"] as const`.
  - `sealChannelConfig(sealer: Sealer, channelId: string, config: Record<string, unknown>): Record<string, unknown>` and `openChannelConfig(...)` with the same signature — only the three fields are touched, and only when they are non-empty strings; additional data `aadFor("alert_channels", "config." + field, channelId)`.
  - `SEALED_COLUMNS` entries named `release_keys.private_key`, `code_signing_certs.pfx`, `code_signing_certs.passphrase`, `alert_channels.config`, each sealing the rows whose value does not start with `SEALED_PREFIX`, with additional data `aadFor(<table>, <column>, <row id>)` — except `alert_channels.config`, which is not sealed whole: its entry seals each non-empty secret field that does not start with `SEALED_PREFIX` through `sealChannelConfig` (additional data `aadFor("alert_channels", "config." + field, id)`).
- Every reader and writer of those columns takes the `Sealer`: `generateReleaseKey`, `signManifestWithStoredKey`, `insertCert`, `generateCodeSignCert`, `storeUploadedCodeSignCert`, `signWindowsExe`, `signMachO`, `signReleaseBinaries`, and the route registrars that call them (`registerReleaseRoutes`, `registerCodeSignRoutes`, `registerAlertRoutes`). `DeliveryWorker`'s options and `AlertPipeline`'s options gain `sealer: Sealer`; `attemptChannel` and `testChannel` pass `openChannelConfig(...)` to the sender. A `SealError` there is a failed attempt with the error text `stored secret could not be opened`; it is not thrown out of the tick.
- Channel create and update seal before writing. `maskSecrets` output is unchanged (a sealed field is still shown as the mask), and a mask or empty string sent back on update still means "keep what is stored".
- A passphrase or channel secret that starts with `f0enc:` or contains a line break is refused with `400`.
- Signing tools: inside `withTempDir`, the passphrase is written to `pass.txt` (mode `0o600`, no trailing newline) and the unsealed certificate to its file as today. `openssl` gets `-passin file:<path>` / `-passout file:<path>`; `osslsigncode` gets `-readpass <path>` in place of `-pass`. No argument of any child process contains the passphrase.

- [ ] **Step 1: Write the failing tests** (`withKey()` starts a server on a temp-file database with a run-time master key; secrets are built at run time, e.g. `"hook-" + randomBytes(9).toString("hex")`)

```ts
it("a database written with a master key holds none of the secrets", async () => {
  // create: a release key; a generated code-signing cert with passphrase P; a webhook channel with secret S1;
  // an email channel with smtp_pass S2; an elasticsearch channel with password S3
  // plaintexts: P, S1, S2, S3, plus the private key and the first 64 characters of the pfx, both obtained through sealer.open
  db.$client.pragma("wal_checkpoint(TRUNCATE)");
  const bytes = readFileSync(dbPath).toString("latin1");
  for (const secret of plaintexts) expect(bytes.includes(secret)).toBe(false);
});
it("signing still works with sealed keys", …);               // sign a manifest → the signature verifies against the stored public key
it("a delivery still carries the channel's secret", …);      // recording webhook sender receives config.secret === S1
it("channel reads still mask, and an update with the mask keeps the secret", …);
it("an upgrade seals what was stored in plaintext", async () => {
  // start without a key, create the five secrets, stop; start with a key →
  // every column value starts with "f0enc:v1:", one system.secrets_sealed row with the four counts, signing and delivery still work
});
it("a secret copied to another channel fails that channel only", async () => {
  // write channel A's sealed secret into channel B's config; trigger an alert routed to both
  // A is sent; B has a failed attempt whose error is "stored secret could not be opened"; worker.tick() does not throw   (Review Focus 3)
});
it("keeps the passphrase off every command line", async () => {
  // vi.mock("node:child_process") with a pass-through that records each execFile argv
  // generate a cert with passphrase P, then call signMachO and signWindowsExe inside try/finally
  // (osslsigncode cannot start on some hosts; its argv is recorded all the same)
  for (const argv of recorded) for (const a of argv) expect(a.includes(P)).toBe(false);
  expect(recorded.some((argv) => argv.includes("-readpass"))).toBe(true);
});
it("leaves no passphrase file behind", …);                   // after signing, no directory starting "f0-codesign-" remains in os.tmpdir() from this call
it("refuses a passphrase with a line break or the sealed prefix", …);   // POST /codesign-certs → 400 for each
it("works in plaintext mode exactly as before", …);          // no key: columns hold what they held, signing and delivery work
```

- [ ] **Step 2: Run** `npx vitest run src/sealed-secrets.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the full `apps/api` suite — PASS except the known `codesign` case.
- [ ] **Step 5: Commit** `feat(api): seal signing keys, certificates and channel secrets; passphrase off the command line`

### Task 7: Credential vault

**Files:**
- Create: `apps/api/src/vault.ts`
- Modify: `apps/api/src/routes/tokens.ts`, `apps/api/src/alerts/pipeline.ts`, `apps/api/src/alerts/worker.ts`, `apps/api/src/sealed-columns.ts`, `apps/api/src/server.ts`, `apps/api/src/db/index.ts`, `apps/api/src/db/schema.ts`
- Test: `apps/api/src/vault.test.ts`

**Interfaces:**
- Consumes: `CAPTURED_CREDENTIAL_FIELDS`, `capturedEntrySchema` (Task 1); `Sealer`, `aadFor`, `SealedColumn` (Task 5); `agentFixture`, `agentEvent`, `makeKey`, `bearer` (Task 2); `request.audit` (Task 4).
- Table: `incident_secrets(id TEXT PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE, name TEXT NOT NULL, value TEXT NOT NULL, sealed INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, UNIQUE (incident_id, name))`, index on `created_at`. `sealed` says whether `value` is sealed: the value is attacker-chosen, so its own first characters cannot be trusted to say so. Additional data: `aadFor("incident_secrets", "value", id)`.
- Produces in `vault.ts`:
  ```ts
  export function splitCaptured(event: Record<string, unknown>):
    { event: Record<string, unknown>; secrets: { name: string; value: string }[] };
  export const redactEvent = (event: Record<string, unknown>) => splitCaptured(event).event;
  export function storeSecrets(tx: DbOrTx, sealer: Sealer, incidentId: string,
    secrets: { name: string; value: string }[], createdAt: string): void;
  export function revealSecrets(db: Db, sealer: Sealer, incidentId: string):
    { status: "ok"; secrets: Record<string, string> } | { status: "not_found" | "nothing_captured" | "expired" };
  export function backfillVault(db: Db, sealer: Sealer, batch?: number): { incidents: number; alerts: number; done: boolean };
  export const VAULT_BACKFILL_BATCH = 500;
  ```
  - `splitCaptured` works on a copy. When `event.detail` is a plain object, every key in `CAPTURED_CREDENTIAL_FIELDS` is deleted from it. A non-empty string becomes a secret and an entry `{ name, length }`; a number, boolean, array or object is stored as its JSON text; an empty string or `null` gives an entry with `length: 0` and no secret. `event.captured` is set to the entries (merged with entries already there, by name) only when there is at least one; a `captured` that is not an array of valid entries is dropped. An event with no listed field and no `captured` comes back equal to its input, so the function is safe to apply twice.
  - Ingest (`POST /incidents`): every accepted event is split, whoever sent it; the redacted event is what goes to `pipeline.recordIncident` and into `incidents.event`; `storeSecrets` runs in the same transaction with `createdAt` = the incident's `received_at`. A duplicate `(tokenId, eventId)` stores nothing.
  - `DeliveryWorker.attemptChannel` and `AlertPipeline.testChannel` send `{ ...payload, event: redactEvent(payload.event) }`, so an alert queued before the upgrade leaves without its credential.
  - Read routes that return an event apply `redactEvent`: `GET /incidents`, `GET /incidents/:id`, `GET /tokens/:id/incidents`. While the backfill is unfinished, a row found by `q` in `GET /incidents` is kept only if the redacted event's JSON still contains `q`.
  - `POST /api/v1/incidents/:id/reveal` — `credentials:reveal`, audit `credential.reveal`, response header `cache-control: no-store`. `200 { secrets: { <name>: <value> } }`; `404` for an unknown incident or one with no `captured` entry; `410 { error: "expired" }` when the entries exist and no value remains; `500 { error: "secret_unreadable" }` on `SealError`. `request.audit.detail = { names }` — never a value.
  - `backfillVault` walks `incidents` by `rowid`, `batch` rows a pass, then `alerts`; progress is `pipeline_state["vault:backfill"] = { incidentsAfter: number, alertsAfter: number, done: boolean }`. A row whose event holds a listed field is rewritten redacted; for an incident the secret is stored with `createdAt` = its `received_at`. It is called from the worker's `onTick` (inside the same try/catch pattern as the other hooks) and returns at once when `done`.
  - `SEALED_COLUMNS` gains `incident_secrets.value`: rows with `sealed = 0` are sealed and marked.

- [ ] **Step 1: Write the failing tests** (`pw` is built at run time, e.g. `"pw-" + randomBytes(6).toString("hex")`; `senders` passed to `buildServer` record what each channel kind is given)

```ts
it("splits listed fields out of detail", () => {
  const { event, secrets } = splitCaptured({ kind: "agent", detail: { sensor: "ssh", user: "root", password: pw } });
  expect(event.detail).toEqual({ sensor: "ssh", user: "root" });
  expect(event.captured).toEqual([{ name: "password", length: pw.length }]);
  expect(secrets).toEqual([{ name: "password", value: pw }]);
});
it("never leaves a listed field behind, whatever its type", () => {            // Review Focus 5
  for (const v of ["", null, 0, 12345, true, ["a"], { nested: pw }]) {
    const { event } = splitCaptured({ detail: { sensor: "ssh", password: v, hashcat: v } });
    expect(Object.keys(event.detail as object)).toEqual(["sensor"]);
    expect(JSON.stringify(event)).not.toContain(pw);
  }
});
it("is idempotent and leaves other events alone", …);       // split(split(e).event) adds nothing; a gateway http event is returned equal
it("drops a captured list supplied by the sender", …);      // { captured: "x" } and { captured: [{ name: 1 }] } → no captured key
it("an SSH login's password is in no stored event, alert payload or read route", async () => {
  // webhook and elasticsearch channels; `tokenId` comes from `agent.sensorToken()` so the report is for a token this agent was given; agent.report({ tokenId, event: agentEvent(tokenId, { event: "credential_attempt", user: "root", password: pw }) })
  // then worker.tick()
  expect(JSON.stringify(allRows("incidents"))).not.toContain(pw);
  expect(JSON.stringify(allRows("alerts"))).not.toContain(pw);
  expect(JSON.stringify(sent.webhook)).not.toContain(pw);
  expect(JSON.stringify(sent.elasticsearch)).not.toContain(pw);
  for (const url of ["/api/v1/incidents", `/api/v1/incidents/${id}`, `/api/v1/tokens/${tokenId}/incidents`, "/api/v1/incidents?q=" + pw])
    expect((await get(url)).body).not.toContain(pw);
  expect((await get(`/api/v1/incidents/${id}`)).json().event.captured).toEqual([{ name: "password", length: pw.length }]);
});
it.each(roleSchema.options)("reveal as %s", async (role) => {
  const res = await post(`/api/v1/incidents/${id}/reveal`, {}, bearer(makeKey(db, role).key));
  if (role === "analyst" || role === "admin") {
    expect(res.json()).toEqual({ secrets: { password: pw } });
    expect(res.headers["cache-control"]).toBe("no-store");
  } else expect(res.statusCode).toBe(403);
});
it("a reveal writes an audit row without the value", …);    // action credential.reveal, target incident id, detail { names: ["password"] }; no audit row contains pw
it("a refused reveal is audited as denied", …);
it("reveal answers 404 for no incident and for nothing captured", …);
it("with a master key the stored value is sealed", …);      // the row has sealed = 1 and a value starting "f0enc:v1:"; the database file bytes do not contain pw
it("a captured password that looks like a sealed value survives", …);
// password "f0enc:v1:x:y:z" in plaintext mode → reveal returns it; restart with a master key → reveal still returns it
it("a duplicate event stores nothing twice", …);
it("an alert queued before the upgrade is sent without its credential", …);    // insert an alerts row whose payload.event.detail.password = pw; tick → sender saw no pw
it("backfills 500 rows a pass and records progress", async () => {
  // insert 1 200 incidents directly with detail.password, and 700 alerts
  expect(backfillVault(db, sealer)).toMatchObject({ incidents: 500, done: false });
  // after 5 calls in all: done true; no incidents.event and no alerts.payload contains a password;
  // each incident has one incident_secrets row whose created_at equals the incident's received_at; a further call changes nothing
});
it("redacts on read before the backfill reaches a row", …); // insert one raw incident, do not run the backfill → GET shows captured, not the password
```

- [ ] **Step 2: Run** `npx vitest run src/vault.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the full `apps/api` suite — PASS. Existing tests that read `event.detail.password` back are changed to read `captured`.
- [ ] **Step 5: Commit** `feat(api): captured credentials are vaulted at ingest and revealed only through an audited route`

### Task 8: Retention sweep

**Files:**
- Create: `apps/api/src/retention.ts`
- Modify: `apps/api/src/server.ts`, `apps/api/src/routes/status.ts`, `AGENTS.md`, `deploy/.env.example`
- Test: `apps/api/src/retention.test.ts`

**Interfaces:**
- Consumes: `incident_secrets` and `revealSecrets` (Task 7), `audit_log` (Task 4), `sessions` (Task 3), `StartupError` (Task 2), `retentionStatusSchema` (Task 1).
- Produces:
  ```ts
  export const RETENTION_INTERVAL_MS = 3_600_000;
  export const RETENTION_BATCH = 1000;
  export interface RetentionConfig { credentialDays: number; incidentDays: number; auditDays: number }
  export function retentionConfig(env: NodeJS.ProcessEnv): RetentionConfig;   // defaults 30, 0, 365
  export interface RetentionResult { secrets: number; incidents: number; audit: number; sessions: number }
  export class RetentionSweep {
    constructor(db: Db, config: RetentionConfig);
    run(now: number): RetentionResult;
    runIfDue(now: number): RetentionResult | null;    // at most once per RETENTION_INTERVAL_MS, last run in pipeline_state["retention:last"]
  }
  ```
  - `retentionConfig` reads `F0_CREDENTIAL_RETENTION_DAYS`, `F0_INCIDENT_RETENTION_DAYS`, `F0_AUDIT_RETENTION_DAYS`; a value that is not a whole number ≥ 0 is a `StartupError` naming the variable. `0` keeps.
  - `run`: each kind is deleted in transactions of at most `RETENTION_BATCH` rows, repeated until a pass deletes fewer. Secrets by `incident_secrets.created_at`; in the same transaction each affected incident's `captured` entries get `expired: true`. Incidents by `received_at` (their secrets go by cascade). Audit rows by `at`. Sessions by `expires_at < now`, always.
  - `buildServer` builds one from `retentionConfig(process.env)` and calls `runIfDue(now)` in the worker's `onTick`, in its own try/catch.
  - `GET /status` gains `retention: RetentionConfig` for every role.

- [ ] **Step 1: Write the failing tests** (`DAY = 86_400_000`; rows are inserted directly with chosen times)

```ts
it("defaults to 30, 0 and 365 days", () =>
  expect(retentionConfig({})).toEqual({ credentialDays: 30, incidentDays: 0, auditDays: 365 }));
it("refuses a value that is not a whole number of days", () => {
  for (const v of ["abc", "-1", "1.5"])
    expect(() => retentionConfig({ F0_AUDIT_RETENTION_DAYS: v })).toThrow(/F0_AUDIT_RETENTION_DAYS/);
});
it("deletes a credential after 30 days and marks it expired", async () => {
  // secret created 30 d + 1 ms ago, another 29 d ago
  const r = sweep.run(now);
  expect(r.secrets).toBe(1);
  expect(event(oldIncident).captured).toEqual([{ name: "password", length: 9, expired: true }]);
  expect(event(newIncident).captured[0].expired).toBeUndefined();
  expect((await reveal(oldIncident)).statusCode).toBe(410);
  expect((await reveal(newIncident)).statusCode).toBe(200);
});
it("keeps incidents by default and their rows stay readable", …);       // a 400-day-old incident is still listed
it("deletes old incidents and their secrets when told to", …);          // incidentDays 7 → the incident and its incident_secrets rows are gone
it("0 keeps credentials and audit rows", …);
it("deletes audit rows after 365 days", …);                             // 366 d gone, 364 d kept
it("deletes expired sessions and keeps live ones", …);
it("removes 2 500 rows in one run", () => {
  expect(sweep.run(now).secrets).toBe(2500);
  expect(count("incident_secrets")).toBe(0);
});
it("runs at most once an hour", () => {
  expect(sweep.runIfDue(t)).not.toBeNull();
  expect(sweep.runIfDue(t + RETENTION_INTERVAL_MS - 1)).toBeNull();
  expect(sweep.runIfDue(t + RETENTION_INTERVAL_MS)).not.toBeNull();
});
it("status reports the retention in effect", …);
```

- [ ] **Step 2: Run** `npx vitest run src/retention.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the full `apps/api` suite — PASS.
- [ ] **Step 5: Document.** `AGENTS.md` env table, three rows: `F0_CREDENTIAL_RETENTION_DAYS` | api | `30` | days a captured credential value is kept; `0` keeps. `F0_INCIDENT_RETENTION_DAYS` | api | `0` | days an incident is kept; `0` keeps. `F0_AUDIT_RETENTION_DAYS` | api | `365` | days an audit row is kept; `0` keeps. Commented lines in `deploy/.env.example`.
- [ ] **Step 6: Commit** `feat(api): hourly retention sweep for credentials, incidents, audit rows and sessions`

---

## Part 3 — Agent trust on the API (spec §4.7, §4.8)

### Task 9: Agent-only event path, token binding, re-enrollment window

**Files:**
- Modify: `apps/api/src/routes/tokens.ts` (ingest), `apps/api/src/routes/agents.ts`, `apps/api/src/enrollment.ts`, `apps/api/src/db/index.ts`, `apps/api/src/db/schema.ts`, `apps/api/src/server.ts`
- Test: `apps/api/src/agent-trust.test.ts`; adapt `apps/api/src/ingest.test.ts`, `apps/api/src/alert-pipeline.test.ts`, `apps/api/src/alert-routing.test.ts`, `apps/api/src/auth.test.ts`, `apps/api/src/rate-limit.test.ts`

**Interfaces:**
- Consumes: `request.principal` (Task 2); `recordAudit`, `actorOf`, `request.audit` (Task 4); `agentFixture`, `agentEvent` (Task 2).
- Migration:
  - `agent_tokens(agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE, token_id TEXT NOT NULL, assigned_at TEXT NOT NULL, PRIMARY KEY (agent_id, token_id))`.
  - Upgrade fill, run at every start with `INSERT OR IGNORE`: one row per `agent_sensors` row whose `config.token_id` is a string, and one per `agent_deployments (agent_id, token_id)` whose agent still exists (that table has no foreign key, so orphans must be skipped).
  - `incidents.agent_id TEXT`; `agents.reenroll_until TEXT`.
- Produces:
  - `PUT /agents/:id/sensors` and `POST /agents/:id/deploy` insert `agent_tokens` rows (`INSERT OR IGNORE`) in the transaction that saves the sensor or queues the deployment. No code path deletes a row except the cascade from `agents`.
  - `POST /api/v1/incidents`: route `bodyLimit: 131_072`. The agent path (own severity, no `matchTrigger`) is taken when and only when `request.principal.kind === "agent"`; any other caller's event goes through `matchTrigger` even if it carries `detail.sensor`. For an agent, the binding is checked before the token is looked up: no `agent_tokens` row for `(agent id, tokenId)` → `422 { error: "token_not_assigned" }`, nothing recorded, and an `agent.report_refused` audit row (actor the agent, target `{ type: "token", id: tokenId }`, outcome `denied`). An accepted agent incident stores `agent_id`.
  - Each of the two refusals (report, enrollment) has exactly one call site, next to its audit call; Task 10 adds the system alert there.
  - Incident reads return `agentId: string | null`; `GET /incidents/:id` also returns `agent: { id: string; hostname: string | null } | null`.
  - `POST /api/v1/agent/enroll`: a hostname that already has an agent record is refused with `409 { error: "hostname_enrolled", message }` unless that agent's `reenroll_until` is in the future. The message is `An agent named <hostname> is already enrolled. Ask an operator to choose "Allow re-enrollment" for it in the console, then enroll again within one hour.` A refusal does not consume a managed enrollment token and writes `agent.enroll_refused` (anonymous actor, target the existing agent, source address). Inside the window the enrollment replaces the key as today, sets `reenroll_until` to `NULL`, and answers `200`. Every successful enrollment writes `agent.enroll` with detail `{ reenrolled: boolean }`.
  - `POST /api/v1/agents/:id/reenroll` — `agents:write`, audit `agent.reenroll_open`; sets `reenroll_until = now + 3_600_000`; `200 { reenrollUntil }`; `404` for an unknown agent.
  - `GET /agents` rows gain `reenrollUntil: string | null`.

- [ ] **Step 1: Write the failing tests**

```ts
it("an agent reports a token it was given", …);              // sensorToken(); report → 201; the incident has agent_id and the reported severity
it("an agent reporting another agent's token gets 422 and nothing is recorded", async () => {
  const a = await agentFixture(app, { hostname: "host-a" });
  const b = await agentFixture(app, { hostname: "host-b" });
  const tokenB = await b.sensorToken();
  const res = await a.report({ tokenId: tokenB, severity: "high", event: agentEvent(tokenB) });
  expect(res.statusCode).toBe(422);
  expect(res.json()).toEqual({ error: "token_not_assigned" });
  expect(count("incidents")).toBe(0);
  expect(count("alerts")).toBe(0);
  expect(auditRows()[0]).toMatchObject({ action: "agent.report_refused", actorKind: "agent", actorId: a.agentId, targetId: tokenB, outcome: "denied" });
});
it("an unknown token is 422 to an agent, not 404", …);       // no way to probe which token ids exist
it("a token stays bound after its sensor is removed", …);    // assign, then PUT sensors [] → a report for the old token is still accepted
it("a token may be bound to two agents", …);
it("a deployment binds its token", …);                       // POST /agents/:id/deploy → the agent may report that token
it("an agent-style event from the gateway or a console key is judged by the token's rules", async () => {
  // web_bug token; body with detail.sensor "ssh" and severity "high", posted with the internal secret and with an operator key
  // neither creates an incident with severity high and agent_id set; the same body as an http event that matches still triggers
});
it("the upgrade fill binds current sensors and deployment records, and skips orphans", …);
// build a database with agent_sensors and agent_deployments rows and no agent_tokens rows (delete them), plus a deployment whose agent is gone; migrate → rows for the first two only; a second migrate adds none
it("refuses a body over 128 KiB", …);                        // 131 073 bytes → 413; an agent event with 64 KiB of detail → 201
it("refuses a severity outside the known three", …);         // 400
it("enrolling under an existing hostname is refused", async () => {
  const first = await enroll("host-a");
  const res = await enroll("host-a");
  expect(res.statusCode).toBe(409);
  expect(res.json().error).toBe("hostname_enrolled");
  expect(res.json().message).toMatch(/Allow re-enrollment/);
  // the first agent's key still works on a heartbeat; an agent.enroll_refused audit row exists
});
it("a refused enrollment does not use up a managed enrollment token", …);
it("after the window is opened, re-enrollment succeeds once", async () => {
  await post(`/api/v1/agents/${id}/reenroll`, {}, admin);
  expect((await enroll("host-a")).statusCode).toBe(200);     // new key works, old key is 401
  expect((await enroll("host-a")).statusCode).toBe(409);     // the window closed
});
it("the window lasts one hour", …);                          // open; clock +3_600_001 → 409
it("a revoked host enrolls as new", …);                      // DELETE /agents/:id → enroll → 201
it("opening the window needs agents:write and is audited", …);   // viewer 403; operator 200 with an agent.reenroll_open row
```

- [ ] **Step 2: Run** `npx vitest run src/agent-trust.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Adapt the three existing suites.** Each defines an `agentEvent` with `detail.sensor` and posts it without an agent. Replace that with `agentFixture(app)`, `fixture.assign(tokenId)` and `fixture.report(...)`. `auth.test.ts` and `rate-limit.test.ts` post agent-style bodies only against a token that does not exist; where they assert `404` for a request made with an agent key, the answer is now `422`. Run the full `apps/api` suite — PASS.
- [ ] **Step 5: Commit** `feat(api): agent reports are bound to assigned tokens and enrollment cannot take over a host`

### Task 10: Tamper signals

**Files:**
- Create: `apps/api/src/alerts/agent-monitor.ts`
- Modify: `apps/api/src/routes/agents.ts`, `apps/api/src/routes/tokens.ts`, `apps/api/src/server.ts`, `apps/api/src/db/index.ts`, `apps/api/src/db/schema.ts`
- Test: `apps/api/src/agent-monitor.test.ts`

**Interfaces:**
- Consumes: `heartbeatSensorsSchema`, `sensorRunStateSchema`, the five alert codes (Task 1); `raiseSystemAlert(tx, { code, subject, message, severity }, now: Date, maxAgeHours): string | null` from `alerts/health.ts` (a `null` is a deferral, not a failure); the refusal call sites of Task 9; `alerts/gateway-monitor.ts` as the model for silence detection.
- Migration: `agent_sensors` gains `state TEXT`, `state_error TEXT`, `state_at TEXT`, `panics INTEGER NOT NULL DEFAULT 0`.
- Produces:
  ```ts
  export const AGENT_SILENT_MS = 300_000;
  export class AgentMonitor {
    constructor(db: Db, opts: { maxAgeHours: number; now?: () => number; onAlert?: () => void });
    check(now: number): void;                                              // from the worker's onTick, in its own try/catch
    recordSensorStates(agentId: string, hostname: string, states: SensorState[], now: number): void;
    reportRefused(agent: { id: string; hostname: string }, tokenId: string, now: number): void;
    enrollRefused(hostname: string, sourceIp: string, now: number): void;
  }
  ```
  - `check`: an agent with at least one enabled sensor whose `max(last_seen_at, API start)` is more than `AGENT_SILENT_MS` before `now` → `agent_silent`, severity `high`, subject the hostname. The announcement is remembered in `pipeline_state["agent:silent:<agent id>"]` only when `raiseSystemAlert` returned an id, so a deferral is tried again on the next tick. An agent that has such a key and has been heard from since → `agent_recovered`, severity `low`; the key is deleted once that alert is accepted. Keys of agents that no longer exist are deleted.
  - `recordSensorStates`: for each entry, `UPDATE agent_sensors … WHERE id = ? AND agent_id = ?` — an id that is not this agent's changes nothing. When an id repeats, the first entry is used. `sensor_failed` (severity `high`, subject `<hostname>/<kind>`) is raised when the state is `failed`, or when `panics` is higher than the stored count. A lower count is stored without an alert (the agent restarted).
  - `reportRefused` → `agent_report_refused`, `high`, subject the hostname; `enrollRefused` → `agent_enroll_refused`, `medium`, subject the hostname, the source address in the message. Both are called at the points where Task 9 writes the matching audit row.
  - `POST /agent/heartbeat`: the body schema gains `sensors: heartbeatSensorsSchema.optional()`. A list that fails the schema (65 entries, an unknown state) is a `400`. An absent list leaves stored state alone. Each sensor in the response gains `id`.
  - `GET /agents`: each sensor gains `state: "running" | "failed" | "unknown"` (`unknown` when nothing was reported), `stateError: string | null`, `stateAt: string | null`, `panics: number`.
  - Alert messages name the host, the sensor kind and the error text the agent sent, cut to 200 characters; they carry no key and no token secret.

`PUT /agents/:id/sensors` replaces the rows, so a save gives the sensors new ids and their state reads `unknown` until the next heartbeat. That is accepted.

- [ ] **Step 1: Write the failing tests** (`alerts(code)` lists system alerts by code; the clock is injected)

```ts
it("raises agent_silent after 5 minutes without a heartbeat", async () => {
  // agent with one enabled sensor; heartbeat at t0
  monitor.check(t0 + AGENT_SILENT_MS - 1);  expect(alerts("agent_silent")).toHaveLength(0);
  monitor.check(t0 + AGENT_SILENT_MS + 1);  expect(alerts("agent_silent")).toHaveLength(1);
  expect(alerts("agent_silent")[0]).toMatchObject({ severity: "high" });
  monitor.check(t0 + AGENT_SILENT_MS + 60_000); expect(alerts("agent_silent")).toHaveLength(1);   // announced once
});
it("measures silence from API start for an agent last heard before it", …);   // last_seen_at an hour old, API just started → nothing for 5 minutes
it("ignores an agent with no enabled sensor", …);
it("raises agent_recovered when the agent is heard again", …);                // heartbeat, check → one agent_recovered, severity low; a later silence announces again
it("a deferred alert is retried, not lost", …);
// a second agent_silent for the same subject inside the hour returns null → the state key is not written → after the hour it is raised
it("stores sensor state from a heartbeat and shows it", async () => {
  // heartbeat with sensors [{ id, kind: "ssh", state: "running", panics: 0 }] → GET /agents shows state "running", panics 0, stateAt set
  // an agent that sends no list → state "unknown"
});
it("raises sensor_failed for a failed sensor and for a rise in panics", async () => {
  await beat([{ id, kind: "ssh", state: "failed", error: "listen tcp :22: bind: address already in use", panics: 0 }]);
  expect(alerts("sensor_failed")).toHaveLength(1);
  expect(alerts("sensor_failed")[0]).toMatchObject({ severity: "high" });
  // next hour: state running, panics 2 → a second alert; then panics 2 again → none; then panics 0 → none, stored count 0
});
it("never writes another agent's sensor rows", async () => {                   // Review Focus 4
  // agent A heartbeats with agent B's sensor id, state failed → B's row is unchanged and no sensor_failed alert names B
});
it("uses the first of two entries for one id", …);
it("refuses a sensor list over 64 entries or with an unknown state", …);       // 400; stored state unchanged
it("the heartbeat response carries each sensor's id", …);
it("a refused report raises agent_report_refused", …);                         // the Task 9 scenario → one alert, severity high, subject the reporting host
it("a refused enrollment raises agent_enroll_refused", …);                     // severity medium; the message holds the source address
```

- [ ] **Step 2: Run** `npx vitest run src/agent-monitor.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the full `apps/api` suite — PASS.
- [ ] **Step 5: Commit** `feat(api): sensor state, agent silence and refusal alerts`

---

## Part 4 — Agent (spec §4.5, §4.7, §4.8)

### Task 11: Agent survives hostile input

**Files:**
- Create: `agent/internal/sensors/guard.go`, `agent/internal/sensors/limits.go`, `agent/internal/sensors/testconn_test.go`, `agent/internal/sensors/guard_test.go`, `agent/internal/sensors/limits_test.go`, `agent/internal/sensors/rdp_test.go`, `agent/internal/sensors/smb2_test.go`
- Modify: `agent/internal/sensors/sensors.go`, `tcpserver.go`, `rdp.go`, `smb.go`, `smbtransport.go`, `ssh.go`, `httplogin.go`

**Interfaces:**
- Produces in `sensors.go`: `SensorSpec` gains `ID string`. `StartAll` keeps one run record per enabled spec and puts it in the `context` it hands to `Start`.
- Produces in `guard.go`:
  ```go
  type SensorState struct {
      ID     string `json:"id"`
      Kind   string `json:"kind"`
      State  string `json:"state"`           // "running" | "failed"
      Error  string `json:"error,omitempty"` // at most 500 bytes
      Panics int    `json:"panics"`
  }
  func States() []SensorState                           // one per enabled spec of the running generation
  func guardConn(ctx context.Context, kind string, fn func()) // runs fn; a panic is logged with its stack and counted against the sensor in ctx
  ```
  - Each sensor's start goroutine in `StartAll` runs under `recover()`. A panic, or an error returned by `Start` while its context is still live, sets the state to `failed` with the error text; otherwise the state is `running`. Counts and states belong to the generation and start again at the next `StartAll`.
  - Every connection handler runs through `guardConn`: the handlers started by `serveTCPSensor`, the SSH sensor's `Handler` and `PasswordHandler`, and the HTTP login sensor's mux handler. A recovered panic closes that connection only.
- Produces in `limits.go`:
  ```go
  const maxSensorConns = 128
  const defaultConnTotal = 60 * time.Second
  var connTotal = defaultConnTotal                       // tests shorten it
  func limitListener(ln net.Listener, n int) net.Listener // Accept waits for a free slot; a connection frees its slot once, on Close
  func capConn(c net.Conn, hard time.Time) net.Conn       // every Set*Deadline is clamped to hard (a zero time becomes hard); the connection is closed at hard
  ```
- `tcpserver.go`: `serveTCPSensor` keeps its signature and now only listens and calls `serveListener(ctx, name, ln, tokenID, handle, report)`, which wraps the listener with `limitListener(ln, maxSensorConns)`, wraps each connection with `capConn(conn, now + connTotal)` and runs the handler under `guardConn`.
- SSH: the sensor listens itself and calls `server.Serve(limitListener(ln, maxSensorConns))`; `sshIdleTimeout = 30 * time.Second` and `sshMaxTimeout = 300 * time.Second` (package variables) are set as the server's `IdleTimeout` and `MaxTimeout`.
- HTTP login: served through `limitListener` and `capConn` too (the same 128-connection cap and 60 seconds in total per connection); the login handler wraps the body with `http.MaxBytesReader(w, r.Body, 64<<10)` before `ParseForm`. An over-long form is still reported as an attempt, with whatever was parsed.
- RDP: `handleRDPConn` indexes `x224[0]` after a read loop that may have read nothing. It must check the length the TPKT header announces (at least 11, at most the buffer) and that the bytes arrived, and close otherwise. The 200 ms pause before the TLS upgrade becomes `var rdpTLSPause = 200 * time.Millisecond`.
- SMB2: `smbSessionLoop` reads SecurityBufferOffset at bytes 78–80 and the length at 80–82; `truncateToFirstMessage` reads 76–78 and 78–80. MS-SMB2 2.2.5 puts them at 76 and 78 (64-byte header, then StructureSize 2, Flags 1, SecurityMode 1, Capabilities 4, Channel 4). Both callers use one new function, `smb2SecurityBuffer(msg []byte) (blob []byte, ok bool)`, which reads 76 and 78 and returns `ok == false` when the range leaves the message.
- Produces in `testconn_test.go`: `newScriptConn(input []byte) *scriptConn` — a `net.Conn` whose reads return `input` and then `io.EOF`, whose writes are kept (up to 1 MiB) in `Written()`, whose deadlines do nothing and whose `RemoteAddr` is `192.0.2.1:40000`. Task 12 uses it.

- [ ] **Step 1: Write the failing tests**

```go
func TestRDPHeaderWithNothingAfterItDoesNotPanic(t *testing.T) {
	// handleRDPConn(newScriptConn([]byte{0x03, 0x00, 0x00, 0x0b}), …) returns; no trigger is reported
}
func TestRDPShortAndOversizedTPKTLengthsAreRefused(t *testing.T) // lengths 0, 4, 10 and 0xffff with 3 bytes of body
func TestSMB2SecurityBufferFollowsTheSpecification(t *testing.T) {
	// build a SESSION_SETUP request: 64-byte header, StructureSize 25, offset 88 at byte 76, length at byte 78, an NTLM NEGOTIATE blob at 88
	// smb2SecurityBuffer returns exactly the blob; truncateToFirstMessage keeps the whole message
	// offset+length past the end → ok == false; offset below 64 → ok == false
}
func TestSMB2SessionSetupFromAConformantClientGetsAChallenge(t *testing.T) {
	// NEGOTIATE then that SESSION_SETUP through handleSMBConn on a scriptConn; Written() contains "NTLMSSP\x00" followed by message type 2
}
func TestPanickingHandlerClosesOneConnectionAndTheSensorKeepsAccepting(t *testing.T) {
	// serveListener on 127.0.0.1:0 with a handler that panics when the first byte is 'P' and otherwise echoes
	// connection 1 sends 'P': its Read returns an error or EOF; connection 2 sends 'x' and reads 'x' back; States()[0].Panics == 1
}
func TestStartPanicMarksTheSensorFailed(t *testing.T)   // a registered test sensor whose Start panics: StartAll returns, State "failed", Error contains "panic"
func TestStartErrorMarksTheSensorFailed(t *testing.T)   // Start returns errors.New("listen: address already in use"): State "failed", that text in Error
func TestRunningSensorReportsRunning(t *testing.T)
func TestStatesCarryTheSpecIDAndSkipDisabledSpecs(t *testing.T)
func TestLimitListenerHoldsTheLineAtN(t *testing.T) {
	// n = 2: two connections are handed out; a third Accept does not return until one of them is closed; closing one twice frees one slot
}
func TestTheLimitsAreTheSpecifiedOnes(t *testing.T)     // maxSensorConns == 128, defaultConnTotal == 60*time.Second
func TestAConnectionCannotOutliveItsTotal(t *testing.T) {
	// connTotal = 100 ms; a handler that loops SetReadDeadline(now + 1 h) and Read returns within a second with an error
}
func TestSSHDropsASilentConnection(t *testing.T)        // sshIdleTimeout = 200 ms; dial, send nothing: the server closes within 2 s
func TestHTTPLoginReadsAtMost64KiBOfForm(t *testing.T)  // a 1 MiB password field: the reported password_len is below 65 536; a small form still reports its username
```

- [ ] **Step 2: Run** `cd agent && go test ./internal/sensors/` — FAIL (the RDP test panics; that is the failure).
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cd agent && go test -race ./... && go vet ./... && gofmt -l .` — tests pass, `gofmt` prints nothing.
- [ ] **Step 5: Commit** `fix(agent): recover from panics, cap connections and their lifetime, fix the RDP crash and the SMB2 offset`

### Task 12: Fuzz targets

**Files:**
- Create: `agent/internal/sensors/fuzz_test.go`, `agent/internal/sensors/testdata/fuzz/<target>/…` (only for inputs that found a crash)
- Modify: whichever parser a target breaks; `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: `newScriptConn`, `rdpTLSPause`, `smb2SecurityBuffer`, `guardConn` (Task 11). The handlers are called directly, not through `guardConn`: a fuzz target must see the panic.
- Produces: five targets, each seeded with `f.Add` from the byte vectors the existing tests already build (`ntlm_challenge_test.go`, `smb1_test.go`, `persona_test.go`, Task 11's `smb2_test.go` and `rdp_test.go`):

| Target | Calls | Seeds |
|---|---|---|
| `FuzzNTLMParse` | `findNTLMBlob`, `IsNegotiate`, `IsAuthenticate`, `ParseAuthenticate`, and `HashcatLine` on what parses | NEGOTIATE and AUTHENTICATE messages, one wrapped in SPNEGO |
| `FuzzSMBFraming` | `truncateToFirstMessage` and the transport's `readHead`/`readMsg` over a `scriptConn` | a NetBIOS-framed message, a direct-TCP one, two messages in one read |
| `FuzzSMB1Conn` | `handleSMBConn` with an SMB1 conversation | SMB1 negotiate; negotiate plus NTLM session setup; negotiate plus legacy session setup |
| `FuzzSMB2Conn` | `handleSMBConn` with an SMB2 conversation | SMB2 negotiate; negotiate plus Task 11's SESSION_SETUP |
| `FuzzRDPConn` | `handleRDPConn` with `rdpTLSPause = 0` and one certificate built before the loop | an X.224 connection request with and without a cookie; the 4-byte header |

  Every target's reporter discards triggers. A target fails only by panicking or by not returning.

- [ ] **Step 1: Write the five targets and a test that keeps CI in step**

```go
func TestEveryFuzzTargetRunsInCI(t *testing.T) {
	// parse this package's _test.go files for func Fuzz…; read ../../../.github/workflows/ci.yml
	// every target name appears in the fuzz step; the step contains "-fuzztime 10s"
}
```

- [ ] **Step 2: Run each target for 30 seconds** — `cd agent && go test ./internal/sensors -run '^$' -fuzz '^FuzzRDPConn$' -fuzztime 30s`, and the same for the other four.
- [ ] **Step 3: Fix what they find.** Each crash is fixed in the parser (a bounds check, not a `recover`), and the input Go wrote under `testdata/fuzz/<target>/` is committed as a regression seed. Run the target again until 30 seconds pass clean.
- [ ] **Step 4: Add the CI step** to the `agent` job in `.github/workflows/ci.yml`, after the tests:

```yaml
      - name: Fuzz the sensor parsers (10 s per target)
        working-directory: agent
        run: |
          for target in FuzzNTLMParse FuzzSMBFraming FuzzSMB1Conn FuzzSMB2Conn FuzzRDPConn; do
            go test ./internal/sensors -run '^$' -fuzz "^${target}\$" -fuzztime 10s
          done
```

- [ ] **Step 5: Run** `cd agent && go test ./... && go vet ./... && gofmt -l .` and `uvx zizmor@1.29.0 --format=github .github/workflows/` — both clean.
- [ ] **Step 6: Commit** `test(agent): fuzz the NTLM, SMB and RDP parsers, 10 s per target in CI`

### Task 13: Agent reports its state; updates only move forward

**Files:**
- Create: `agent/internal/update/version.go`, `agent/internal/update/version_test.go`, `agent/internal/sensors/captured.go`, `agent/internal/sensors/captured_test.go`, `agent/internal/config/legacy_test.go`
- Modify: `agent/main.go`, `agent/internal/api/client.go`, `agent/internal/sensors/sensors.go`, `agent/internal/sensors/ssh.go`, `agent/internal/update/fetch.go`, `agent/internal/config/config.go`
- Test: also `agent/internal/api/enroll_test.go`, `agent/internal/api/report_test.go`, `agent/internal/update/update_test.go`

**Interfaces:**
- Consumes: `sensors.States()`, `sensors.SensorState`, `SensorSpec.ID` (Task 11). The API's contract (Tasks 9 and 10): the heartbeat response carries `id` per sensor; the heartbeat body takes `sensors: [{ id, kind, state, error?, panics }]`, at most 64; enrollment may answer `409 { error: "hostname_enrolled", message }`; an incident report may answer `422`.
- Produces:
  - `api.SensorSpec` gains `ID string` with JSON name `id`; `toSensors` in `main.go` copies it; `specsEqual` still compares kind, enabled and config only, so a change of ids alone does not restart the sensors.
  - `sensors.UpdateIDs(specs []SensorSpec)` — gives the running generation's records the ids of the newly delivered specs, matched by position among the enabled ones. `main.go` calls it when `specsEqual` holds.
  - `api.SensorState` — the wire form, field for field `sensors.SensorState` (the two packages do not import each other; `main.go` converts, as it does for specs). `Client.Heartbeat(results []DeploymentResult, states []SensorState)` — sends `sensors` holding the states that have an id, and omits the field when none has one. The field is sent to any API: the current API parses the heartbeat body with a non-strict `z.object`, which drops unknown fields, so an older API ignores it and no capability marker is needed.
  - `type EnrollRefusedError struct{ Message string }` returned by `Enroll` on `409`; `main.go` prints `Enrollment refused: <message>` and exits with status 1.
  - `ReportIncident`: `422` is final. The spool entry is removed and one line is logged: `report refused by the console (token not assigned to this agent); dropped`.
  - `update/version.go`: `func newerThan(candidate, running string) (bool, error)` — each side loses one leading `v`, then must be one to four dot-separated runs of one to nine decimal digits; missing parts count as zero; anything else is an error. `FetchAndApply` replaces its equality test: an error from `newerThan` is returned as `update: refusing version %q (running %q): %w`; `false` returns `nil, nil` before the artifact is requested.
  - `config.Load`: after the legacy state has been saved to the protected directory, it is read back and compared; only if equal is the legacy file removed (and its directory, when that leaves it empty). The legacy directory is looked up through `var legacyDir = legacyStateDir` so a test can point it elsewhere.
  - `ssh.go`: the body of `PasswordHandler` moves to `recordSSHPassword(user, password string, remote net.Addr, clientVersion, tokenID string, report Reporter)`. It logs `pass_len=%d`, never the password; the trigger's detail still carries `password`.
  - `captured.go`: `var CapturedFields = []string{"password", "hashcat"}` under the comment `// Keep in step with CAPTURED_CREDENTIAL_FIELDS in packages/shared/src/security.ts.`

- [ ] **Step 1: Write the failing tests**

```go
func TestNewerThan(t *testing.T) {
	// true:  ("1.10.0","1.9.9") ("v1.2.1","1.2") ("2","1.99.99")
	// false: ("1.2.0","1.2.0") ("v1.2.0","1.2.0") ("1.2","1.2.0") ("1.2.0","1.10.0")
	// error: ("dev","1.0.0") ("1.0.0","dev") ("1.0.0-rc1","0.9") ("1.0.0","v0.1.0-3-gabc1234") ("","1") ("1..2","1") ("1.2.3.4.5","1") ("1.0000000000","1")
}
func TestAnOlderSignedManifestIsNotApplied(t *testing.T) {
	// SetVersion("1.10.0"); a test server serves a correctly signed manifest for version "1.2.0"
	// FetchAndApply returns (nil, nil); the artifact URL was never requested; the binary on disk is unchanged
}
func TestTheSameVersionIsNotApplied(t *testing.T)
func TestANewerSignedManifestIsApplied(t *testing.T)                 // version "1.11.0" → the binary is replaced
func TestAnUnparseableRunningVersionRefusesEveryManifest(t *testing.T) // SetVersion("dev") → an error that names both versions
func TestHeartbeatSendsSensorStates(t *testing.T) {
	// a test server records the body: sensors == [{"id":"sns_1","kind":"ssh","state":"failed","error":"boom","panics":2}]
	// states without an id are left out; with none left the body has no "sensors" key
}
func TestHeartbeatReadsSensorIDs(t *testing.T)
func TestAnIDChangeAloneDoesNotRestartSensors(t *testing.T)          // specsEqual is true; after UpdateIDs, States() carries the new ids
func TestEnrollRefusedCarriesTheConsolesMessage(t *testing.T)        // 409 with a message → errors.As finds EnrollRefusedError with that message
func TestA422ReportIsDropped(t *testing.T)                           // the spool is empty afterwards and the entry is not retried
func TestLegacyStateIsDeletedAfterMigration(t *testing.T)            // Load returns the legacy identity; the new file holds it; the legacy file is gone
func TestLegacyStateIsKeptWhenTheCopyCannotBeConfirmed(t *testing.T) // the state directory is not writable → the legacy file is still there
func TestSSHPasswordIsNotLogged(t *testing.T) {
	// log.SetOutput(&buf); recordSSHPassword("root", pw, …) with pw built at run time
	// buf does not contain pw; the reported trigger's Detail["password"] == pw
}
func TestSensorsEmitNoUnlistedCredentialField(t *testing.T) {
	// parse every non-test .go file of the package (go/parser); collect string keys of map literals and of detail[...] = assignments
	// a key matching (?i)pass|secret|hash|cred|ntlm|key|token must be in CapturedFields or in the allow-list {"password_len"} (a length, not a credential)
}
func TestCapturedFieldsMatchTheSharedList(t *testing.T) {
	// read ../../../packages/shared/src/security.ts, take the array after "CAPTURED_CREDENTIAL_FIELDS = [", compare with CapturedFields
}
```

- [ ] **Step 2: Run** `cd agent && go test ./...` — FAIL.
- [ ] **Step 3: Implement.** If the scan in `TestSensorsEmitNoUnlistedCredentialField` trips on a key that is plainly not a credential, add it to the allow-list with a comment saying what it holds; a key that does hold one goes on both lists.
- [ ] **Step 4: Run** `cd agent && go test -race ./... && go vet ./... && gofmt -l .`, and `GOOS=windows go vet ./...` for the legacy-state change.
- [ ] **Step 5: Commit** `feat(agent): heartbeat sensor state, forward-only updates, and no password in the log`

---

## Part 5 — Edge hardening (spec §4.9)

### Task 14: Gateway caps, bounded caches, DNS guard, closing listeners

**Files:**
- Create: `apps/gateway/src/event-caps.ts`, `apps/gateway/src/bounded-cache.ts`, `apps/gateway/src/shutdown.ts`, and a `.test.ts` beside each
- Modify: `apps/gateway/src/http.ts`, `smtp.ts`, `dns.ts`, `artifacts.ts`, `server.ts`
- Test: also `apps/gateway/src/dns.test.ts` (new)

**Interfaces:**
- Consumes: `EVENT_CAPS`, `reportedEventSchema` (Task 1). The forward queue treats a `400` from the API as final, so an event the schema refuses is lost: the gateway must cut every capped field itself.
- Produces:
  - `event-caps.ts`: `capHeaders(headers: http.IncomingHttpHeaders): Record<string, string>` — the first 32 headers, array values joined with `", "`, each value cut to 1 024 characters. `cap(value: string | undefined, max: number): string | undefined`.
  - `http.ts` builds `event.http` with `capHeaders(req.headers)`, and cuts `userAgent`, `referer`, `acceptLanguage` to 1 024 and `host` to 255. `smtp.ts` cuts the sender and each recipient to 320 where they are parsed. `dns.ts` cuts the query name to 255.
  - `bounded-cache.ts`: `ARTIFACT_CACHE_MAX = 1000`; `class BoundedCache<V> { constructor(max?: number); get(key: string): V | undefined; set(key: string, value: V): void; readonly size: number }` — when a new key would exceed `max`, the oldest entry goes; setting an existing key makes it the newest. `artifacts.ts` uses it for `configCache` and `pageCache`.
  - `dns.ts`: `DnsServerOptions` gains `encode?: typeof packet.encode` (a test seam; default `packet.encode`). The whole `message` handler body is inside one `try`; a failure to encode drops that query and is logged at most once a minute.
  - `shutdown.ts`: `closeListeners(l: { http: http.Server; dns: dgram.Socket; smtp: net.Server }, timeoutMs: number): Promise<void>` — closes all three, also ending idle keep-alive connections, and resolves when they have closed or the time is up. `server.ts`'s `shutdown()` flushes the queue as today, then awaits `closeListeners(…, 3000)`, then exits.

- [ ] **Step 1: Write the failing tests**

```ts
it("an oversized request still makes an event the API accepts", async () => {
  // a real request to startHttpServer on port 0: 40 headers, one value of 5 000 characters, a 4 000-character path,
  // a 3 000-character user-agent, and a cookie header sent twice
  expect(reportedEventSchema.safeParse(event).success).toBe(true);
  expect(Object.keys(event.http.headers)).toHaveLength(32);
  expect(Math.max(...Object.values(event.http.headers).map((v) => v.length))).toBe(1024);
});
it("an oversized SMTP sender and recipient are cut to 320", …);      // the event passes reportedEventSchema
it("caps header values that arrive as arrays", …);
it("keeps at most 1 000 entries, oldest out", () => {
  const c = new BoundedCache<number>();
  for (let i = 0; i <= 1000; i++) c.set(`k${i}`, i);
  expect(c.size).toBe(1000);
  expect(c.get("k0")).toBeUndefined();
  expect(c.get("k1000")).toBe(1000);
});
it("setting an existing key keeps it from being the next one out", …);
it("the artifact responder's caches stop growing", …);               // 1 200 distinct token ids against a stub API → no cache above 1 000
it("an encode failure drops one query and the responder keeps answering", async () => {
  // startDnsServer on 127.0.0.1 port 0 with an encode that throws on its first call
  // the first query gets no answer and nothing is thrown; the second is answered
});
it("closes all three listeners", async () => {
  // start the three on port 0; await closeListeners(…); a TCP connect to the HTTP and SMTP ports is refused; the UDP socket is closed
});
it("gives up waiting after the timeout", …);                         // an HTTP connection held open: resolves within timeoutMs + 500
```

- [ ] **Step 2: Run** `cd apps/gateway && npx vitest run` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `npx vitest run` in `apps/gateway`, then `semgrep scan --config .semgrep.yml` — clean.
- [ ] **Step 5: Commit** `fix(gateway): cap event fields, bound the artifact caches, guard DNS encoding, close listeners on shutdown`

### Task 15: API security headers and graceful shutdown

**Files:**
- Create: `apps/api/src/shutdown.ts`
- Modify: `apps/api/src/server.ts`
- Test: `apps/api/src/shutdown.test.ts`, `apps/api/src/security-headers.test.ts`

**Interfaces:**
- Consumes: `buildServer`'s `{ app, db, worker }`.
- Produces:
  - An `onSend` hook in `buildServer` that sets, on every response, `x-content-type-options: nosniff`, `x-frame-options: DENY`, `referrer-policy: no-referrer`, `cache-control: no-store` (overriding whatever a handler set).
  - `shutdown.ts`:
    ```ts
    export const SHUTDOWN_TIMEOUT_MS = 10_000;
    export function installShutdown(parts: { app: FastifyInstance; db: Db },
      opts?: { timeoutMs?: number; exit?: (code: number) => void; signals?: NodeJS.Signals[]; on?: boolean }): (signal: string) => Promise<void>;
    ```
    On the first `SIGTERM` or `SIGINT`: start an unref'd timer that calls `exit(1)` after `timeoutMs`; `await app.close()` (which stops the worker through the existing `onClose` hook); `db.$client.pragma("wal_checkpoint(TRUNCATE)")`; `db.$client.close()`; `exit(0)`. A second signal does nothing. `opts.on === false` returns the function without registering handlers (for tests). The entry point at the bottom of `server.ts` calls it after `listen`.

- [ ] **Step 1: Write the failing tests**

```ts
it.each([
  ["a read", "GET", "/api/v1/tokens", 200],
  ["a refusal", "GET", "/api/v1/tokens", 401],              // closed server, no credential
  ["an unknown path", "GET", "/api/v1/nope", 404],
  ["a file download", "GET", "/api/v1/agent-releases/none", 404],
])("%s carries the four headers", async (_n, method, url, status) => {
  expect(res.statusCode).toBe(status);
  expect(res.headers).toMatchObject({ "x-content-type-options": "nosniff", "x-frame-options": "DENY",
    "referrer-policy": "no-referrer", "cache-control": "no-store" });
});
it("stops the server, checkpoints and closes the database, and exits 0", async () => {
  // temp-file database with some writes; const stop = installShutdown({ app, db }, { exit, on: false }); await stop("SIGTERM")
  expect(exit).toHaveBeenCalledWith(0);
  expect(db.$client.open).toBe(false);
  expect(existsSync(dbPath + "-wal") ? statSync(dbPath + "-wal").size : 0).toBe(0);
});
it("exits 1 after 10 seconds if closing hangs", …);         // app.close never resolves; fake timers advance 9 999 → not called; 10 000 → exit(1)
it("ignores a second signal", …);
it("SIGTERM ends the process within 10 seconds and leaves a clean database", async () => {
  // spawn `npx tsx src/server.ts` with F0_OPEN_MODE=1, a temp F0_DB_PATH and a free F0_API_PORT; wait until GET /api/v1/status answers
  // create a token; kill("SIGTERM"); the process exits with code 0 in under 10 000 ms
  // open the file with better-sqlite3: pragma integrity_check is "ok", the token is there, and the -wal file is absent or empty
}, 30_000);
```

- [ ] **Step 2: Run** the two test files — FAIL.
- [ ] **Step 3: Implement.** Use the database-path variable the entry point already reads (see the env table in `AGENTS.md`).
- [ ] **Step 4: Run** the full `apps/api` suite — PASS.
- [ ] **Step 5: Commit** `feat(api): security headers on every response and a bounded graceful shutdown`

### Task 16: Outbound requests

**Files:**
- Create: `apps/api/src/net-guard.ts`
- Modify: `apps/api/src/alerts/webhook.ts`, `siem.ts`, `types.ts`, `health.ts`, `worker.ts`, `apps/api/src/routes/alerts.ts`, `apps/api/src/routes/tokens.ts` (`cloneWebsiteForToken`), `apps/api/src/db/index.ts`, `db/schema.ts`, `AGENTS.md`, `deploy/.env.example`
- Test: `apps/api/src/net-guard.test.ts`, `apps/api/src/outbound.test.ts`

**Interfaces:**
- Consumes: `webhookSigningSchema` (Task 1); `openChannelConfig` (Task 6); `SendError(message, status?)` and `ChannelHealth` (phase 1).
- Produces:
  - **No redirects.** The webhook, Elasticsearch and Loki senders call `fetch` with `redirect: "manual"`; a `3xx` throws `SendError("refused redirect (HTTP <status>)", status)`.
  - **Webhook signing.** The webhook config schema gains `signing: webhookSigningSchema.optional()`. `POST /alert-channels` stores `signing: "hmac"` for a webhook unless the body says otherwise; a stored config without the field is `legacy`. Channel reads return `signing` for webhooks, always one of the two. With `hmac` and a secret the sender adds `x-f0-signature-256: t=<unix seconds>,v1=<hex>` where the MAC is HMAC-SHA256 over `` `${t}.${body}` `` with the secret, `body` being the exact bytes sent, and does not send `x-f0-signature`. With `legacy` it sends `x-f0-signature: <secret>` as today. Without a secret neither header is sent.
  - **Reason class.** `types.ts`: `failureClass(err: unknown): string` → `refused redirect` (a `SendError` with a 3xx status); `HTTP <status>` (any other `SendError` with a status); `timeout` (an abort or the worker's own timeout); `connection refused` (`ECONNREFUSED` on the error or its `cause`); `TLS error` (a code starting `ERR_TLS`, `ERR_SSL`, `CERT_`, or one of `DEPTH_ZERO_SELF_SIGNED_CERT`, `SELF_SIGNED_CERT_IN_CHAIN`, `UNABLE_TO_VERIFY_LEAF_SIGNATURE`); `other`. New column `alert_channels.last_error_class TEXT`, written wherever `last_error` is. `ChannelHealth.onResult` gains a fourth parameter `reasonClass?: string`. The `channel_failing` and `channel_recovered` messages use the class and never `lastError`; `lastError` is still returned to the console.
  - **Website clone.** `net-guard.ts`:
    ```ts
    export function isBlockedAddress(ip: string): boolean;
    export class CloneRefusedError extends Error { constructor(public reason: "private_address" | "too_many_redirects" | "bad_scheme" | "unresolvable") }
    export const CLONE_MAX_REDIRECTS = 5;
    export function guardedGet(url: string, opts: { allowPrivate: boolean; timeoutMs: number;
      resolve?: (host: string) => Promise<string[]>; blocked?: (ip: string) => boolean }):
      Promise<{ status: number; contentType: string | null; body: Buffer; url: string }>;
    ```
    `isBlockedAddress` is true for loopback, the three private ranges, link-local (which holds the cloud metadata address), unique-local and link-local IPv6, the unspecified addresses, multicast and above, the carrier-grade NAT range (first octet 100, second 64–127 — written by octet: CI refuses that range in dotted form), and the IPv4-mapped IPv6 form of any of them. `guardedGet` accepts `http:` and `https:` only; resolves the host itself and refuses if any address is blocked; connects with `node:http`/`node:https` to the address it checked (a fixed `lookup`, with `servername` set to the host name for TLS), so a second DNS answer cannot change the target; follows at most 5 redirects, checking each hop the same way. `allowPrivate` skips the address check and nothing else. `cloneWebsiteForToken` uses it with `allowPrivate: process.env.F0_CLONE_ALLOW_PRIVATE === "1"`; a `CloneRefusedError` is `400 { error: "clone_refused", reason }`.

- [ ] **Step 1: Write the failing tests** (local receivers on `127.0.0.1`; secrets built at run time)

```ts
it("a redirect is a failed delivery and is not followed", async () => {
  // receiver A answers 302 to receiver B; for webhook, elasticsearch and loki in turn
  expect(hitsB).toBe(0);
  expect(attempt.error).toMatch(/refused redirect \(HTTP 302\)/);
});
it("an hmac webhook signs the body and does not send the secret", async () => {
  const [, t, v1] = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(String(seen.headers["x-f0-signature-256"]))!;
  expect(v1).toBe(createHmac("sha256", secret).update(`${t}.${seen.body}`).digest("hex"));
  expect(Math.abs(Number(t) - Math.floor(Date.now() / 1000))).toBeLessThanOrEqual(5);
  expect(seen.headers["x-f0-signature"]).toBeUndefined();
  expect(JSON.stringify(seen.headers)).not.toContain(secret);
});
it("a new webhook channel is hmac; a stored one without the field is legacy and still sends the old header", …);
it("an operator can switch a legacy channel to hmac, and the read says which is in use", …);
it("a webhook without a secret sends neither header", …);
it("classifies failures", () => {
  expect(failureClass(new SendError("x", 503))).toBe("HTTP 503");
  expect(failureClass(new SendError("x", 302))).toBe("refused redirect");
  expect(failureClass(Object.assign(new Error("x"), { name: "AbortError" }))).toBe("timeout");
  expect(failureClass(new TypeError("fetch failed", { cause: { code: "ECONNREFUSED" } }))).toBe("connection refused");
  expect(failureClass(new TypeError("fetch failed", { cause: { code: "DEPTH_ZERO_SELF_SIGNED_CERT" } }))).toBe("TLS error");
  expect(failureClass(new Error("boom"))).toBe("other");
});
it("channel_failing carries the class, not the receiver's words", async () => {
  // the receiver answers 503 with the body "RECEIVER-BODY-MARKER"; drive the channel to failing and to recovered
  expect(systemAlert("channel_failing").system.message).toContain("HTTP 503");
  expect(JSON.stringify(allSystemAlerts())).not.toContain("RECEIVER-BODY-MARKER");
  expect((await get("/api/v1/alert-channels")).body).toContain("RECEIVER-BODY-MARKER");   // the console still shows it
});
it.each(BLOCKED)("blocks %s", …);
// BLOCKED: 127.0.0.1, 10.1.2.3, 172.16.0.1, 172.31.255.255, 192.168.1.1, 169.254.169.254, 0.0.0.0, ::1, ::, fe80::1, fc00::1,
// fd00:ec2::254, ::ffff:127.0.0.1, ::ffff:10.0.0.1, plus the first and last address of the carrier-grade NAT range and one multicast address
it.each(ALLOWED)("allows %s", …);
// ALLOWED: 203.0.113.10, 198.51.100.7, 2001:db8::1, plus the address just below and just above the carrier-grade NAT range
// and the first address above the 172.16–172.31 block (a *.test.ts file may write these in dotted form; this plan may not)
it("refuses a host that resolves to a blocked address before connecting", …);   // resolve → ["127.0.0.1"]; the local server sees no request; reason private_address
it("refuses when any one of several addresses is blocked", …);
it("refuses literal and disguised loopback URLs", …);       // http://127.0.0.1/, http://[::1]/, http://2130706433/, http://0x7f.1/
it("connects to the address it checked", …);                // resolve("pinned.test") → the local server's address, called once per hop; the fetch succeeds though the name does not exist
it("re-checks every redirect hop", …);                      // blocked = (ip) => ip === "127.0.0.2"; A redirects to a name resolving to 127.0.0.2 → private_address
it("follows 5 redirects and refuses the 6th", …);
it("refuses other schemes", …);                             // file:, ftp:, gopher: → bad_scheme
it("F0_CLONE_ALLOW_PRIVATE=1 lifts the address check only", …);   // a loopback target is cloned; 6 redirects are still refused
it("the clone route answers 400 clone_refused", …);
```

- [ ] **Step 2: Run** the two test files — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the full `apps/api` suite — PASS. Existing clone tests that fetch a loopback server set `F0_CLONE_ALLOW_PRIVATE=1` for themselves.
- [ ] **Step 5: Document.** `AGENTS.md` env table: `F0_CLONE_ALLOW_PRIVATE` | api | unset | `1` lets website clone reach loopback, private and link-local addresses (labs only). Commented line in `deploy/.env.example`.
- [ ] **Step 6: Commit** `feat(api): no redirects for senders, HMAC webhook signatures, guarded website clone, reason class in channel alerts`

### Task 17: Semgrep rules that can fail

**Files:**
- Create: `scripts/ci/semgrep-test.sh`, `scripts/ci/semgrep-fixtures/gateway.ts`
- Modify: `.semgrep.yml`, `.github/workflows/semgrep.yml`, `CLAUDE.md`, `AGENTS.md`, `ARCHITECTURE.md`, `CONTRIBUTING.md`

**Interfaces:**
- Produces in `.semgrep.yml`: the rules `gateway-no-exec` and `gateway-no-fs-from-request` (written for Go, over a TypeScript directory) are deleted and replaced by two `languages: [typescript]` rules with `paths: { include: ["/apps/gateway/src/**"] }`:
  - `gateway-no-dangerous-import` — `patterns:` of a `pattern-either` over `import $X from "$M"`, `import "$M"`, `import * as $X from "$M"`, `import { ... } from "$M"`, `require("$M")`, `import("$M")`, and a `metavariable-regex` on `$M`: `^(node:)?(child_process|fs|fs/promises|worker_threads|vm)$`.
  - `gateway-no-eval` — `pattern-either` of `eval(...)` and `new Function(...)`.
- `scripts/ci/semgrep-fixtures/gateway.ts` annotates lines with `// ruleid: <id>` and `// ok: <id>`. Must match: a named import from `node:child_process`; a default import from `fs`; a namespace import from `node:fs/promises`; `require("vm")`; `await import("node:worker_threads")`; `import type` from `node:fs`; `export … from "node:vm"`; `eval("1")`; `new Function("return 1")`. Must not match: imports of `node:http`, `node:net`, `node:dgram`, `node:crypto`; an arrow function.
- `scripts/ci/semgrep-test.sh` (POSIX `sh`, licence header, `set -eu`), run from the repository root:
  1. Copies `.semgrep.yml` to a temporary directory as `gateway.yml` beside a copy of the fixture as `gateway.ts`, and runs `semgrep --test <that directory>`. `semgrep --test` pairs a rule file with the target of the same base name in the same directory, and does not apply `paths:`; passing `--config` and a separate target path crashes the semgrep version in use.
  2. Writes `apps/gateway/src/__semgrep_canary.ts` containing an import of `child_process` (removed again by a `trap`), runs `semgrep scan --config .semgrep.yml --error --quiet apps/gateway/src`, and fails unless that exits non-zero.
  3. Runs the same scan without the canary and fails unless it exits zero.
- `.github/workflows/semgrep.yml` gains a step `run: sh scripts/ci/semgrep-test.sh` after the scan.

- [ ] **Step 1: Write the fixture and the script; run** `sh scripts/ci/semgrep-test.sh` — FAIL (no TypeScript rule matches the fixture).
- [ ] **Step 2: Replace the rules.**
- [ ] **Step 3: Run** `sh scripts/ci/semgrep-test.sh` (passes, and prints all three results), `semgrep scan --config .semgrep.yml --error` (clean: the fixture is outside `apps/gateway/src`), and `uvx zizmor@1.29.0 --format=github .github/workflows/`.
- [ ] **Step 4: Prove the rule can fail.** Change the regex to `^never$`, run the script, see step 1 and step 2 of it fail, and restore it.
- [ ] **Step 5: Fix the wording.** `CLAUDE.md` (the "Gateway:" bullet under Non-negotiables), `AGENTS.md` (invariant 5), `ARCHITECTURE.md` (Components, the paragraph on the gateway rules) and `CONTRIBUTING.md` (the same claim) all say the rules can never match. They now say: no-exec and no-filesystem are enforced by `gateway-no-dangerous-import` and `gateway-no-eval`, whose fixtures CI runs through `semgrep --test`; the size caps are enforced by `reportedEventSchema` and the gateway tests of Task 14, not by Semgrep.
- [ ] **Step 6: Commit** `ci(semgrep): TypeScript gateway rules with fixtures that CI tests`

### Task 18: MCP over HTTP

**Files:**
- Create: `apps/mcp/src/tools.ts`, `apps/mcp/src/http.ts`, `apps/mcp/src/http.test.ts`
- Modify: `apps/mcp/src/server.ts`, `apps/mcp/package.json` (the test script loses `--passWithNoTests`), `AGENTS.md`, `deploy/.env.example`

**Interfaces:**
- Consumes: `GET /api/v1/auth/me` (Task 3), which answers `401` for a bad key.
- Produces:
  - `tools.ts`: `createServer(opts: { apiBase: string; apiToken: string }): McpServer` — today's `createServer`, `registerTools` and `api` moved here, with the API token a parameter instead of a module constant. No tool reveals a captured credential, and none is added.
  - `http.ts`:
    ```ts
    export const MAX_BODY_BYTES = 1_048_576;
    export function startHttp(opts: { host: string; port: number; apiBase: string }): Promise<http.Server>;
    ```
    Per request, in this order: no `Authorization: Bearer <value>` → `401` with `www-authenticate: Bearer`, before the body is read; a body over `MAX_BODY_BYTES` (by `content-length`, or by count while reading) → `413` and the socket is destroyed; `GET <apiBase>/api/v1/auth/me` with the caller's bearer — `401` there → `401` here, unreachable → `503`; then a fresh `createServer({ apiBase, apiToken: <the caller's key> })` and transport handle the request, stateless as today. `F0_API_TOKEN` is never used in HTTP mode.
  - `server.ts` is the entry point only: stdio mode calls `createServer` with `F0_API_TOKEN` as today; HTTP mode calls `startHttp` with `host: process.env.F0_MCP_HOST || "127.0.0.1"`. Importing `tools.ts` or `http.ts` starts nothing.

- [ ] **Step 1: Write the failing tests** (a stub API on loopback records the `authorization` header of each call and answers `/auth/me` with `401` unless the bearer equals a key built at run time)

```ts
it("binds loopback unless told otherwise", async () => {
  const s = await startHttp({ host: "127.0.0.1", port: 0, apiBase });
  expect((s.address() as AddressInfo).address).toBe("127.0.0.1");
});
it("refuses a request with no bearer before reading the body", …);   // 401, www-authenticate: Bearer; the stub API saw no call
it("refuses a key the API does not accept", …);                       // 401
it("answers 503 when the API cannot be reached", …);
it("refuses a body over 1 MiB", …);                                   // content-length 1_048_577 → 413; a chunked body that passes the limit → 413
it("calls the API with the caller's key, never its own", async () => {
  process.env.F0_API_TOKEN = "t".repeat(30);
  // tools/call list_tokens with bearer K over HTTP
  expect(stub.seen.every((h) => h === `Bearer ${K}`)).toBe(true);
});
it("a tool result is what the API returned for that key", …);         // the stub's incident has event.captured and no password; so has the tool result
it("the role of the key applies", …);                                 // the stub answers 403 to a write → the tool call is an error result naming the 403
```

- [ ] **Step 2: Run** `cd apps/mcp && npx vitest run` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `npx vitest run` and `pnpm --filter @f0/deception-mcp typecheck`; start stdio mode once by hand to confirm it still lists its tools.
- [ ] **Step 5: Document.** `AGENTS.md` env table: `F0_MCP_HOST` | mcp | `127.0.0.1` | bind address of the MCP HTTP transport. Commented line in `deploy/.env.example`.
- [ ] **Step 6: Commit** `feat(mcp): HTTP transport binds loopback, caps the body and acts with the caller's key`

---

## Part 6 — Deployment and release (spec §4.4, §4.9)

### Task 19: Caddy security headers, installer master key, compose variables

**Files:**
- Create: `deploy/install-lib.mjs`, `deploy/install-lib.test.mjs`
- Modify: `deploy/install.mjs`, `deploy/docker-compose.yml`, `deploy/.env.example`, `deploy/README.md`, `.github/workflows/ci.yml`

**Interfaces:**
- Produces in `install-lib.mjs` (pure functions, no I/O, so they can be tested):
  - `CONSOLE_CSP` — exactly `default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`. `'unsafe-inline'` is for styles only: the toast and dialog libraries insert `<style>` elements at run time and a static file server cannot issue nonces. Task 22 makes the console fit the rest (no inlined font, no `blob:` image).
  - `PERMISSIONS_POLICY` — `accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()`.
  - `consoleBlock(mode: "public" | "private"): string` — the two site blocks `renderCaddyfile` builds today, each with a `header` directive setting `Content-Security-Policy`, `X-Content-Type-Options "nosniff"`, `X-Frame-Options "DENY"`, `Referrer-Policy "no-referrer"`, `Permissions-Policy`, and, in `public` mode only (the private site is plain HTTP on `:8080`), `Strict-Transport-Security "max-age=31536000"`.
  - `resolveSecrets(existing: Record<string, string> | null, random: (bytes: number) => string): { values: Record<string, string>; generated: string[]; notes: string[] }` — today's keep-or-generate rule for `F0_ADMIN_TOKEN`, `F0_INTERNAL_SECRET`, `F0_ENROLLMENT_TOKEN`, plus: a new install (`existing === null`) gets `F0_MASTER_KEY = random(32)`; an existing `.env` keeps the `F0_MASTER_KEY` it has and is never given a different one; an existing `.env` without one is left without and gets the note `No F0_MASTER_KEY in .env: stored secrets stay unencrypted. See "Encrypting secrets at rest" in CHANGELOG.md to add one.`
  - `install.mjs` uses all three; `random` is `(n) => randomBytes(n).toString("base64")`.
- `docker-compose.yml`: the `api` service's own `environment` (not the `x-env` anchor, which the gateway shares) gains `F0_MASTER_KEY: ${F0_MASTER_KEY:-}`, `F0_MASTER_KEY_FILE`, `F0_MASTER_KEY_OLD`, `F0_OPEN_MODE`, `F0_CREDENTIAL_RETENTION_DAYS`, `F0_INCIDENT_RETENTION_DAYS`, `F0_AUDIT_RETENTION_DAYS`, `F0_CLONE_ALLOW_PRIVATE`, each in the same `${VAR:-}` form.
- `.github/workflows/ci.yml`, `node` job: a step `run: node --test deploy/` after the tests.

- [ ] **Step 1: Write the failing tests** (`node:test`, `node:assert/strict`)

```js
test("a new install gets a 32-byte master key", () => {
  const r = resolveSecrets(null, (n) => randomBytes(n).toString("base64"));
  assert.equal(Buffer.from(r.values.F0_MASTER_KEY, "base64").length, 32);
  assert.ok(r.generated.includes("F0_MASTER_KEY"));
});
test("an existing master key is never replaced", …);              // existing { F0_MASTER_KEY: k } → values.F0_MASTER_KEY === k, not in generated
test("an existing install without a key is left without, with a note", …);
test("existing tokens are kept", …);
test("both console blocks carry the headers; HSTS only with TLS", () => {
  for (const mode of ["public", "private"]) {
    const b = consoleBlock(mode);
    for (const h of ["Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy"]) assert.match(b, new RegExp(h));
    assert.ok(b.includes(CONSOLE_CSP));
  }
  assert.match(consoleBlock("public"), /Strict-Transport-Security "max-age=31536000"/);
  assert.doesNotMatch(consoleBlock("private"), /Strict-Transport-Security/);
});
test("the policy allows same-origin only and no inline script", …); // no "unsafe-eval", no "data:", no "blob:", no "*"; script-src is exactly 'self'
test("Caddy accepts the rendered file", …);
// render both modes into a temp Caddyfile with the template; `docker run --rm -v <file>:/etc/caddy/Caddyfile:ro -e CONSOLE_DOMAIN=console.example.com
// -e ACME_EMAIL=ops@example.com -e API_ORIGIN=api:8443 caddy:2-alpine caddy validate --config /etc/caddy/Caddyfile` exits 0
test("the master key reaches the api service and not the gateway", …);
// `docker compose -f deploy/docker-compose.yml --env-file <temp .env with a run-time key> config --format json`:
// services.api.environment.F0_MASTER_KEY is set; services.gateway.environment and services.console.environment have no F0_MASTER_KEY*
test("every variable of spec §4.12 is in AGENTS.md and deploy/.env.example", …);   // the nine variables in the table's eight rows
```

- [ ] **Step 2: Run** `node --test deploy/` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `node --test deploy/`, then `uvx zizmor@1.29.0 --format=github .github/workflows/`. Run the installer once in a scratch copy of `deploy/` to see a fresh `.env` (mode 600) with the key and a Caddyfile with the headers.
- [ ] **Step 5: Document** in `deploy/README.md`: the installer now writes `F0_MASTER_KEY`; back the `.env` up separately from the database, because a backup that holds both protects nothing.
- [ ] **Step 6: Commit** `feat(deploy): console security headers, generated master key, new variables passed to the API`

### Task 20: Unprivileged containers (ships only if exercised)

This task changes how every service starts. It is accepted only if the upgrade is run with Docker on this machine against volumes created by the images on `master`. **If any step of the exercise cannot be run, or fails and cannot be fixed inside this task, stop, commit nothing, and report BLOCKED with the output.** Task 26 then lists container hardening as not done.

**Files:**
- Create: `deploy/entrypoint.sh`
- Modify: `Dockerfile`, `deploy/docker-compose.yml`, `deploy/install-lib.test.mjs`, `deploy/README.md`

**Interfaces:**
- Fixed choices:
  - Every service runs as uid and gid 1000 (the `node` user in the Node images).
  - `deploy/entrypoint.sh` (POSIX `sh`, licence header) is the entrypoint of the `api` and `web` images. Started as root, it gives each existing directory named in `OWN_DIRS` to 1000:1000 (`chown -R`), then replaces itself with the command running as 1000:1000 with no supplementary groups. Started as any other user, it runs the command directly. The `api` image sets `OWN_DIRS="/data /release-bin"` and drops with `setpriv`; the `web` image sets `OWN_DIRS="/data /config"` and drops with a tool installed in that image (`apk add --no-cache setpriv` or `su-exec`).
  - The `gateway` image has no volume: `USER node`, no entrypoint.
  - The Caddy binary in `caddy:2-alpine` carries a file capability; if it then refuses to start as uid 1000 (`operation not permitted`), the `web` image clears it with `setcap -r /usr/bin/caddy`.
  - Compose, every service: `cap_drop: [ALL]` and `security_opt: ["no-new-privileges:true"]`. `api` and `console` add back `CHOWN`, `SETUID`, `SETGID` (needed by the entrypoint only; the process has none after the drop). `gateway` and `console` bind low ports through `sysctls: { net.ipv4.ip_unprivileged_port_start: "0" }`. Adding `NET_BIND_SERVICE` does not work here: Docker grants a capability to a non-root process only as a file capability, and `no-new-privileges` switches those off.
- Consumes: Task 19's `deploy/install-lib.test.mjs` and compose changes.

- [ ] **Step 1: Write the failing test** in `deploy/install-lib.test.mjs`

```js
test("every service drops all capabilities and forbids new privileges", () => {
  // docker compose config --format json
  for (const [name, s] of Object.entries(services)) {
    assert.deepEqual(s.cap_drop, ["ALL"], name);
    assert.ok(s.security_opt.includes("no-new-privileges:true"), name);
  }
  assert.deepEqual([...(services.gateway.cap_add ?? [])], []);
  assert.deepEqual([...services.api.cap_add].sort(), ["CHOWN", "SETGID", "SETUID"]);
});
```

- [ ] **Step 2: Run** `node --test deploy/` — FAIL.
- [ ] **Step 3: Build the "before" stack.** In a scratch directory: `git worktree add <scratch>/old master`. Write `<scratch>/.env` (run-time secrets, `example.test` domains) and `<scratch>/ports.yml`, an override that maps the published ports to free high ports (gateway HTTP, DNS/UDP and SMTP; console). From `<scratch>/old`: `docker compose -p f0sec --env-file <scratch>/.env -f deploy/docker-compose.yml -f <scratch>/ports.yml up -d --build`. Through the console port, with the admin token: create a token, a release signing key and a webhook channel; request the token's URL on the gateway port so an incident exists; note the token id and the incident id. `docker compose -p f0sec … exec api id -u` prints `0`. Then `docker compose -p f0sec … down` (without `-v`: the volumes stay).
- [ ] **Step 4: Implement** the entrypoint, the Dockerfile changes and the compose changes.
- [ ] **Step 5: Exercise the upgrade.** From the branch: the same `up -d --build` with `-p f0sec`. Every line below must hold; paste each command's output into the task report.
  1. `exec api id -u`, `exec gateway id -u` and `exec console id -u` print `1000`.
  2. `exec api stat -c %u /data` prints `1000`, and the database files in `/data` belong to 1000.
  3. The token and the incident from Step 3 are returned by the API; the release key is still listed.
  4. A new request to the token URL on the gateway's HTTP port records a new incident (the gateway bound port 80 as a non-root user), and a DNS query to the mapped UDP port is answered.
  5. The console page loads through Caddy and carries the headers of Task 19.
  6. Signing a release manifest succeeds (the API can write the bind-mounted `/release-bin`), or, with no binaries present, the API answers as it did in Step 3 and `exec api touch /release-bin/.probe` succeeds.
  7. `exec api grep CapEff /proc/1/status` and the same for `gateway` and `console` show all zeros.
  8. `docker inspect` of each container shows `CapDrop: [ALL]` and `no-new-privileges`.
  9. `docker compose -p f0sec … restart api` — it comes back and item 3 still holds (the entrypoint is safe to run twice).
  10. `docker compose -p f0sec … logs` shows no permission error in any service.
- [ ] **Step 6: Exercise a fresh install.** `docker compose -p f0sec-new … up -d` with empty volumes: items 1, 4, 5 and 7 hold.
- [ ] **Step 7: Clean up only what this task started:** `docker compose -p f0sec … down -v`, `docker compose -p f0sec-new … down -v`, `git worktree remove <scratch>/old`.
- [ ] **Step 8: Run** `node --test deploy/` — PASS. Document in `deploy/README.md`: services run as uid 1000; the first start after the upgrade changes the owner of the data volume and of `deploy/release-bin` on the host to uid 1000.
- [ ] **Step 9: Commit** `feat(deploy): run every service unprivileged with all capabilities dropped`

### Task 21: Release workflow — embedded update key, SBOM, provenance

The workflow runs only on a tag, so it cannot be run here. The workflow audit must pass, and the PR description must say the workflow was not exercised.

**Files:**
- Modify: `.github/workflows/release.yml`, `agent/Makefile`, `agent/main.go`
- Test: `agent/version_flag_test.go` (new)

**Interfaces:**
- Consumes: `update.UpdatePublicKey` (set with `-ldflags -X`; today nothing sets it in CI, so CI-built agents never update); `newerThan` (Task 13), which needs the release version to be a plain dotted number with an optional leading `v` — the tag.
- Produces:
  - `agent/Makefile`: `UPDATE_PUBKEY ?=`; when it is not empty `LDFLAGS` gains `-X github.com/f0rt1ka/f0-deception-agent/internal/update.UpdatePublicKey=$(UPDATE_PUBKEY)`.
  - `agent/main.go`: a `--version` flag that prints two lines and exits 0: `version <version>` and `update-key <first 16 hex characters of the SHA-256 of the decoded 32 public-key bytes of the embedded key, or "none">`.
  - `release.yml`:
    - the step that derives `F0_RELEASE_PUB_B64` from `secrets.RELEASE_ED25519_KEY` moves before the build, and the build becomes `make release VERSION="$VERSION" UPDATE_PUBKEY="$F0_RELEASE_PUB_B64"` (values reach `run:` through `env:`, never by `${{ }}` inside the script);
    - a self-check step runs the linux/amd64 binary with `--version` and fails unless its `update-key` line equals the fingerprint of the derived key (the same SHA-256 of the decoded 32 public-key bytes, first 16 hex characters);
    - `anchore/sbom-action@dfcb83b97731532d72be422cbc51ee64adb6fd56 # v0.24.4` with `format: spdx-json`, the `agent` directory as its path, an output file `f0-deception-agent.spdx.json`, and its own uploads switched off; the existing publish step attaches that file;
    - `actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2` with `subject-path` covering the release binaries and the manifest;
    - job `permissions` become `contents: write`, `id-token: write`, `attestations: write`, and nothing else.
  - Before using either pin, confirm it: `git ls-remote https://github.com/<owner>/<repo> 'refs/tags/<tag>*'` must show that commit for that tag (for an annotated tag, the `^{}` line).

- [ ] **Step 1: Write the failing test**

```go
func TestVersionFlagReportsTheEmbeddedUpdateKey(t *testing.T) {
	// generate an Ed25519 key at run time; `go build -ldflags "-X …/internal/update.UpdatePublicKey=<base64 public key> -X main.version=1.2.3" -o <tmp>/agent .`
	// run `<tmp>/agent --version`: output is "version 1.2.3\nupdate-key <16 hex of sha256(public key bytes)>\n"
	// a build without the flag prints "update-key none"
}
```

- [ ] **Step 2: Run** `cd agent && go test -run TestVersionFlag .` — FAIL.
- [ ] **Step 3: Implement** the flag, the Makefile variable and the workflow changes.
- [ ] **Step 4: Run** `cd agent && go test ./... && go vet ./... && gofmt -l .`; `make build UPDATE_PUBKEY=<a run-time test key>` and `--version` by hand; `uvx zizmor@1.29.0 --format=github .github/workflows/` — clean.
- [ ] **Step 5: Commit** `ci(release): embed the update key, attach an SPDX SBOM and a build-provenance attestation`

---

## Part 7 — Console (spec §4.2, §4.11)

`apps/web` has no unit tests; its checks are `pnpm --filter @f0/deception-web typecheck`, `pnpm --filter @f0/deception-web build` and the Playwright scripts in `scripts/e2e/`, which need the demo stack running (`AGENTS.md`, Commands) and `F0_E2E_KEY` set to an admin key. Each task below writes its script first. Layout and wording follow the existing pages.

### Task 22: Sessions and a role-aware console

**Files:**
- Create: `apps/web/src/lib/session.tsx`, `scripts/e2e/session-ui.mjs`
- Modify: `apps/web/src/api.ts`, `apps/web/src/App.tsx`, `apps/web/src/components/LoginView.tsx`, `apps/web/src/components/layout/AppShell.tsx`, every file in `apps/web/src/pages/`, `apps/web/vite.config.ts`, `scripts/e2e/lib.mjs`, `scripts/e2e/seed.mjs`, `package.json` (add the script to `e2e:ui`)

**Interfaces:**
- Consumes: `POST /auth/login` (sets the cookie, `204`), `POST /auth/logout`, `GET /auth/me` → `meResponseSchema`, `403 { error: "forbidden", permission }`, `403 { error: "cross_site" }` (Tasks 2 and 3); `Permission`, `MeResponse` from `@f0/deception-shared`; the policy `CONSOLE_CSP` of Task 19, which the built console must satisfy.
- Produces:
  - `api.ts`: no request carries an `Authorization` header and nothing writes a key to storage. `getApiKey` and `setApiKey` are deleted. `login(key)` posts the key; `logout()` posts `/auth/logout`; `api.getMe(): Promise<MeResponse>`. A `403` throws `ForbiddenError` (exported), which the shared error path shows as the toast "Your role does not allow this". `fetchObjectUrl` is deleted: `AuthImage` in `pages/tokens.tsx` becomes a plain `<img src="/api/v1/…">` (the cookie authenticates it), so the console needs no `blob:` image source.
  - `takeLegacyKey(): string | null` in `api.ts` — returns the value of `localStorage["f0_api_key"]` and removes it, whatever happens next.
  - `session.tsx`: `SessionProvider`; `useSession(): { me: MeResponse | null; can(p: Permission): boolean; signOut(): Promise<void>; refresh(): Promise<void> }`; `<Can permission="…">children</Can>`, which renders nothing when the role lacks the permission.
  - `App.tsx` on load: `const legacy = takeLegacyKey(); if (legacy) await login(legacy)` (a failure is ignored), then `getMe()`; a `401` shows `LoginView`.
  - `AppShell`: shows the signed-in label and role and a "Sign out" button.
  - Every control that performs a write is wrapped in `<Can>` with the permission its route declares (the table in Task 2): token create, edit, delete, bulk and image upload (`tokens:write`); acknowledge and notes (`incidents:triage`); add agent, sensors, deploy, revoke, enrollment tokens (`agents:write`); release build, sign, signing keys, certificates (`releases:write`); channel create, edit, delete, test, retry (`channels:write`); access keys (`keys:manage`).
  - `vite.config.ts`: `build.assetsInlineLimit: 0`, so the built CSS holds no `data:` font. With that and the `AuthImage` change the built console fits `CONSOLE_CSP`; Task 25 checks it in a browser.
  - `scripts/e2e/lib.mjs`: `loginPage(browser, key = KEY)` signs in through the form; new `signedInContext(browser, key)`; new `createKey(role, label)` → `{ id, key }` through the API. `seed.mjs` sends `role: "admin"` when it creates its console key.

- [ ] **Step 1: Write `scripts/e2e/session-ui.mjs`** (same reporter and exit-code conventions as the other scripts)

```js
// 1. sign in through the form with the admin key → the dashboard loads; the shell shows the key's label and "admin"
// 2. no value in localStorage or sessionStorage contains the key; localStorage.getItem("f0_api_key") === null
// 3. context.cookies() has f0_session with httpOnly true, sameSite "Strict", path "/api"
// 4. no request the page made after sign-in carried an authorization header (page.on("request"))
// 5. upgrade path: a fresh context with localStorage.f0_api_key = <key> set before load → signed in without the form, and the key is gone from localStorage
// 6. upgrade path with a revoked key → the sign-in form is shown and the key is gone from localStorage
// 7. a viewer key: on Tokens, Incidents, Agents, Channels and Settings none of that page's create, edit, delete or acknowledge controls exists;
//    the same pages as admin show them (so the check cannot pass on an empty page)
// 8. as the viewer, POST /api/v1/tokens from page.evaluate(fetch) → 403; the toast "Your role does not allow this" appears when a write is forced
// 9. sign out → the sign-in form; GET /api/v1/auth/me from the page → 401; the cookie is gone
```

- [ ] **Step 2: Run** `node scripts/e2e/session-ui.mjs` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** typecheck and build for `@f0/deception-web`, restart the dev servers, then `node scripts/e2e/session-ui.mjs` — PASS — and `pnpm e2e:ui` (the other suites sign in through the new `loginPage`).
- [ ] **Step 5: Commit** `feat(web): cookie sessions, one-time exchange of a stored key, and controls that follow the role`

### Task 23: Access keys, Security and Audit pages

**Files:**
- Create: `apps/web/src/pages/audit.tsx`, `scripts/e2e/audit-ui.mjs`
- Modify: `apps/web/src/pages/settings.tsx`, `apps/web/src/api.ts`, `apps/web/src/App.tsx`, `apps/web/src/components/layout/AppShell.tsx`, `scripts/e2e/settings-ui.mjs`, `package.json`

**Interfaces:**
- Consumes: `useSession`, `<Can>`, `createKey` (Task 22); `POST /auth/keys` body `{ label, role, expires_in_days? }` → `{ id, key, label, role, expiresAt }`; `GET /auth/keys` → `accessKeyRowSchema[]`; `GET /status` → `secretsAtRest`, `authOpenMode`, `envAdminLastUsedAt` (admin only) and `retention`; `GET /audit` → `auditPageSchema`, with `before`, `limit`, `action`, `actor`, `outcome`, `since`, `until`.
- Produces:
  - `api.createAuthKey(input: AccessKeyCreateInput)`, `api.listAudit(query): Promise<AuditPage>`; `AuthKeyRow` and `ServerStatus` take the new fields from the shared types.
  - Settings → **Access keys** (replaces `ApiKeysCard`): create with label, role and optional expiry in days; the key is shown once with a copy button and is gone when the dialog closes; the list shows role, creator, last use and expiry; revoke asks for confirmation.
  - Settings → **Security** (new card, admins only): encryption at rest — "Encrypted" or, in plaintext mode, a warning with the two steps to turn it on (`openssl rand -base64 32`, set `F0_MASTER_KEY`, restart); open mode on or off; whether the environment admin token was used in the last 30 days, with the date; the three retention settings in effect.
  - A standing banner in `AppShell` for admins while `secretsAtRest === "plaintext"`, and another while open mode is in effect.
  - **Audit** page at `/audit`, in `NAV` only for `audit:read`: a table newest first (time, actor and role, action, target, outcome, source address), filters for action, actor, outcome and a time range, and "Load more" using `nextBefore`.

- [ ] **Step 1: Write the scripts.** Extend `scripts/e2e/settings-ui.mjs`: create an analyst key expiring in 7 days → the key is shown once, the row shows "analyst" and an expiry date, and signing in with it works; revoke it → signing in with it fails; the Security card shows the stack's encryption state and the three retention values; with the demo stack in plaintext mode the banner is visible to an admin and absent for a viewer. New `scripts/e2e/audit-ui.mjs`: an admin sees the Audit link, a viewer does not, and `/audit` typed into the address bar as a viewer shows no rows; after creating and deleting a token as a named operator key, the table's first rows are `token.delete` and `token.create` with that key's label; filtering by action `token.create` leaves only such rows; a forced `403` shows up with outcome "denied"; "Load more" appends older rows.
- [ ] **Step 2: Run** both — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** typecheck, build, both scripts — PASS.
- [ ] **Step 5: Commit** `feat(web): access keys with roles and expiry, the Security card and the audit page`

### Task 24: Reveal, reporting agent, sensor state, re-enrollment, webhook signing

**Files:**
- Modify: `apps/web/src/pages/incidents.tsx`, `agents.tsx`, `channels.tsx`, `apps/web/src/api.ts`, `scripts/e2e/lib.mjs`, `scripts/e2e/incidents-ui.mjs`, `agents-ui.mjs`, `channels-ui.mjs`

**Interfaces:**
- Consumes: incident reads with `event.captured: { name, length, expired? }[]`, `agentId`, and `agent: { id, hostname } | null`; `POST /incidents/:id/reveal` → `{ secrets }`, `410` after expiry (Task 7); `GET /agents` sensors with `state`, `stateError`, `stateAt`, `panics`, and rows with `reenrollUntil`; `POST /agents/:id/reenroll` (Tasks 9 and 10); channel reads with `signing`, and `PATCH /alert-channels/:id` accepting `config.signing` (Task 16); `useSession().can` (Task 22).
- Produces:
  - `api.revealIncident(id)`, `api.allowReenroll(agentId)`.
  - Incident detail: for each captured entry, "password captured (12 characters)" (the entry's name and length); a Reveal button only with `credentials:reveal`; the revealed value lives in component state, is cleared when the panel closes, and is never written to storage; an expired entry reads "expired" and has no button. The reporting agent's hostname, linking to the Agents page, when `agent` is set.
  - Agents: each sensor shows "running", "failed" (with the error text) or "unknown", and its panic count when above zero. An "Allow re-enrollment" action (`agents:write`) with a confirmation that explains the one-hour window; while `reenrollUntil` is in the future the row says until when.
  - Channels: a webhook shows "HMAC signature" or "Legacy secret header"; a legacy one offers "Switch to HMAC" with a note that the receiver must verify `x-f0-signature-256` first. The dialog for a new webhook has no choice: it is HMAC.
  - `scripts/e2e/lib.mjs`: `enrollAgent(hostname)` → `{ agentId, agentKey }` (reads the bootstrap token from `GET /agent-bootstrap`, enrolls through the API), `assignSensor(agentId, kind)` → token id, `agentReport(agent, tokenId, detail, severity)`, `agentHeartbeat(agent, sensors)`. Hostnames get a per-run suffix, because enrolling a name twice is now refused.

- [ ] **Step 1: Extend the three scripts.** `incidents-ui.mjs`: an agent report with a run-time password → the detail panel shows "password captured (N characters)" and the reporting host; as an analyst, Reveal shows the password; closing and reopening the panel hides it again; no storage value contains it; as an operator there is no Reveal button. `agents-ui.mjs`: a heartbeat reporting one sensor `failed` with an error and one `running` with 2 panics is shown as such; an agent that sent no states shows "unknown"; "Allow re-enrollment" → the row shows the window, and enrolling that hostname through the API then succeeds. `channels-ui.mjs`: a new webhook is labelled HMAC; a legacy channel (created through the API with `signing: "legacy"`) offers the switch and is labelled HMAC after it.
- [ ] **Step 2: Run** the three — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** typecheck, build, the three scripts — PASS.
- [ ] **Step 5: Commit** `feat(web): credential reveal, reporting agent, sensor state, re-enrollment and webhook signing mode`

---

## Part 8 — End to end, and the documents

### Task 25: E2E suites and the security script

**Files:**
- Create: `scripts/e2e/security.mjs`
- Modify: `scripts/e2e/pipeline.mjs`, `scripts/e2e/lib.mjs`, the remaining `scripts/e2e/*-ui.mjs`, `scripts/e2e/seed.mjs`, `package.json` (`"e2e": "node scripts/e2e/pipeline.mjs && node scripts/e2e/security.mjs && pnpm run e2e:ui"`)

**Interfaces:**
- Consumes: everything above. `pipeline.mjs` is the model: it starts its own API, gateway and agent on free ports with a temporary database and run-time secrets, and cleans up what it started.
- Produces:
  - The UI suites and `seed.mjs` pass against a stack with this branch: unique hostnames per run, keys created with a role, no agent-style incident posted with a console key (use `agentReport`), and at most 10 enrollments or sign-ins a minute (reuse one signed-in context per script; space the enrollments).
  - `pipeline.mjs` still reports 5 of 5. Its stack sets `F0_ADMIN_TOKEN`, so it needs no `F0_OPEN_MODE`.
  - `security.mjs` starts its own stack with a run-time `F0_MASTER_KEY`, a local HTTP receiver, a webhook channel (HMAC) and an Elasticsearch channel pointed at the receiver, MCP over HTTP on loopback, keys for the four roles, and a real agent with `ssh` and `rdp` sensors on free ports. It prints one line per check and exits non-zero if any fails:

| # | Check | Spec §6 |
|---|---|---|
| 1 | An SSH login with a run-time password (the system `ssh` client, password fed through `SSH_ASKPASS` with `SSH_ASKPASS_REQUIRE=force`; the honeypot refuses it, which is expected) produces an incident whose event has `captured` and no password | 6 |
| 2 | The webhook and Elasticsearch bodies the receiver got contain no password, and the webhook's `x-f0-signature-256` verifies | 6 |
| 3 | An MCP `tools/call` listing incidents with the analyst key contains no password; the same call without a bearer is `401` | 6 |
| 4 | Reveal returns the password to the analyst, is `403` for the operator, and `GET /audit?action=credential.reveal` shows one `ok` and one `denied` row | 6 |
| 5 | A second enrolled agent reporting the first agent's token gets `422`, the incident count is unchanged, and an `agent_report_refused` alert reaches the receiver | 7 |
| 6 | Enrolling the first agent's hostname again is `409`; after `POST /agents/:id/reenroll` it succeeds once and is `409` again | 8 |
| 7 | Four bytes `03 00 00 0b` sent to the RDP port and the connection closed: the agent process is still running, its next heartbeat arrives, and the SSH port still answers | 9 |
| 8 | A `POST` with the session cookie and `sec-fetch-site: cross-site` is `403 cross_site`; the same with `same-origin` succeeds | 4 |
| 9 | The database file and its `-wal` contain none of: the password, the webhook secret, the Elasticsearch password, a code-signing passphrase, and the base64 of the first 15 bytes of the fixed 16-byte PKCS#8 Ed25519 header (20 characters, no padding, computed in the script from its DER bytes), with which every unsealed release private key begins | 5 |
| 10 | The API started on the same database without `F0_MASTER_KEY` exits non-zero and prints a line naming `F0_MASTER_KEY` | 5 |
| 11 | `SIGTERM` to the API: exit code 0 in under 10 seconds, and it starts again on the same database | 14 |
| 12 | The built console (`apps/web/dist`), served by a small static server inside the script that sends `CONSOLE_CSP` from `deploy/install-lib.mjs` and proxies `/api` to the API: sign in and open every page, a token's detail, an incident's detail, the audit page, and raise one toast and one dialog; no `securitypolicyviolation` event and no CSP message in the browser console | §4.9 |

- [ ] **Step 1: Write `security.mjs`** with the twelve checks, and run it against the branch — every check that fails names a real defect to fix in the task that owns it, not here.
- [ ] **Step 2: Adapt the UI suites, `lib.mjs`, `seed.mjs`.**
- [ ] **Step 3: Run** `node scripts/e2e/pipeline.mjs` (5 of 5), `node scripts/e2e/security.mjs` (12 of 12), and, with the demo stack up, `pnpm e2e:ui`.
- [ ] **Step 4: Commit** `test(e2e): sessions and agent identity in the suites, and a security script for a running stack`

### Task 26: Documents

**Files:**
- Create: `docs/SECURITY-OVERVIEW.md`
- Modify: `CHANGELOG.md`, `AGENTS.md`, `ARCHITECTURE.md`, `CLAUDE.md`, `SECURITY.md`, `README.md`, `docs/AGENT-GUIDE.md`, `docs/ALERTING.md`, `docs/USER-GUIDE.md`, `docs/INSTALL.md`, `deploy/README.md`

Every example uses `example.com`, RFC 5737 addresses and `<placeholder>` values. Nothing here is a transcript of the code: say what the product does and what the operator must do.

- [ ] **Step 1: `docs/SECURITY-OVERVIEW.md`** — the document a reviewer reads first. Sections, in this order: what the product is and its trust boundaries (console users, gateway, agents, attackers reaching tokens and sensors); principals and the role table of §4.1; sessions and the cross-site rule; the audit log (what is recorded, what is not, retention); secrets at rest (what is sealed, the format, the four start-up rules, rotation, what the master key does not protect against — a host that holds both the key and the database); captured credentials (the two field names, the vault, Reveal, retention, and that SSH commands, environment variables and what the gateway records about a request are **not** vaulted); agent trust (binding, re-enrollment, forward-only updates, sensor state and the five alerts); edge rules and how each is enforced (Semgrep rule ids, the schema caps, the tests); outbound requests; containers (or "not done", with the reason, if Task 20 was blocked); release supply chain (SBOM, provenance, and that the release workflow has not been exercised before the first tag); known limits (single tenant, no user accounts, the audit log is not hash-chained or forwarded, alert channels may send to private addresses, `'unsafe-inline'` for styles in the console policy and why); how to verify each claim (the test or script that proves it, taken from the acceptance map below).
- [ ] **Step 2: `CHANGELOG.md`, under `## [Unreleased]`**, an "Upgrade notes" block in this order: (1) captured credential values older than 30 days are deleted by the first sweep — set `F0_CREDENTIAL_RETENTION_DAYS` before upgrading to keep them; (2) an API with no admin token, no internal secret and no key refuses to start unless `F0_OPEN_MODE=1`; (3) "Encrypting secrets at rest": generate a key with `openssl rand -base64 32`, set `F0_MASTER_KEY` or `F0_MASTER_KEY_FILE`, restart; from then on the API will not start without it; keep it out of database backups; rotation with `F0_MASTER_KEY_OLD`; (4) existing keys become `admin`; new keys need a role; (5) the console signs in with a session — nothing to do; (6) alerts and MCP results no longer contain `event.detail.password` or `hashcat`; use Reveal; (7) existing webhooks keep the legacy header until switched; (8) MCP over HTTP needs a bearer key on every request and listens on loopback unless `F0_MCP_HOST` is set; (9) re-installing an agent on a host whose record exists needs "Allow re-enrollment"; (10) agent events already spooled for a sensor removed before the upgrade are refused; (11) scripts that posted agent-style incidents with a console key or the internal secret must enroll an agent; (12) containers run as uid 1000 and the first start re-owns the data volume and `deploy/release-bin` (only if Task 20 shipped); (13) website clone refuses private addresses unless `F0_CLONE_ALLOW_PRIVATE=1`; (14) agents built from a non-release version (`dev`, or a commit between tags) do not self-update. Then the usual Added / Changed / Fixed / Security entries.
- [ ] **Step 3: `AGENTS.md`.** Check the env table has all nine variables (eight rows) of spec §4.12 (earlier tasks added them). Invariants: rewrite the auth invariant (every route declares a permission or scope; an undeclared route is refused; one `resolvePrincipal`); add "secrets in the database are sealed through `sealing.ts`; a new secret column is added to `SEALED_COLUMNS`", "a captured credential field is added to both lists (`packages/shared/src/security.ts` and `agent/internal/sensors/captured.go`)", "the agent event path is for agent principals only"; update the repo layout and roadmap lines. `CLAUDE.md`: the trigger-flow steps 3 and 5 gain one sentence each (vault split at ingest; token binding).
- [ ] **Step 4: `ARCHITECTURE.md`.** Component sections for principals and route declarations, sessions, audit, sealing, the vault, the agent monitor; the trigger flow gains the split and the binding check; the "why" for each of the calls 1–31 in spec §9, briefly.
- [ ] **Step 5: `docs/AGENT-GUIDE.md`.** Enrollment: the `409` and what the operator does. Sensor state and the alerts. Trigger spool: a `422` is dropped. Signed self-update: forward-only, the version form, `--version` to check the embedded key. Retirement: the legacy state file is removed after migration.
- [ ] **Step 6: `docs/ALERTING.md`.** The five new system alerts with their severities. Alert payload: `captured` replaces credential fields. Webhook signing with a verification example for a receiver, in Node:

```js
// header: x-f0-signature-256: t=<unix seconds>,v1=<hex>
const [, t, v1] = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(req.headers["x-f0-signature-256"] ?? "") ?? [];
const expected = createHmac("sha256", process.env.WEBHOOK_SECRET).update(`${t}.${rawBody}`).digest();
const ok = t !== undefined && Math.abs(Date.now() / 1000 - Number(t)) < 300 &&
  timingSafeEqual(expected, Buffer.from(v1, "hex"));   // rawBody: the bytes received, before any JSON parsing
```

  and the note that redirects are not followed and that channel alerts carry a reason class.
- [ ] **Step 7: The rest.** `docs/USER-GUIDE.md`: signing in, roles, access keys, the Security card, the Audit page, Reveal; §6 MCP server: the bearer key per request, loopback, the role applies, no tool reveals credentials. `docs/INSTALL.md`: the production checklist gains the master key (and its backup rule), a non-admin key per person, the retention settings, the security headers. `SECURITY.md` and `README.md`: one paragraph and a link to the overview. `deploy/README.md`: checked against Tasks 19 and 20.
- [ ] **Step 8: Run** `sh scripts/ci/check-identifiers.sh` (clean), `semgrep scan --config .semgrep.yml --error`, and read every changed document once against the code for a claim that is not true.
- [ ] **Step 9: Commit** `docs: security overview, upgrade notes and guides for the security-review release`

---

## Acceptance map

| Spec §6 item | Proven by |
|---|---|
| 1. Every route classified; every write route audited | Task 2, `authz.test.ts` "every route is classified, and every write route names an audit action" and "an undeclared route answers 500 route_unclassified to everyone" |
| 2. Role table; expired key `401` | Task 2, `describe.each(roles)` × `MATRIX` (+ Task 4's `audit:read` row, Task 7 "reveal as %s"); Task 3 "an expired key is refused like an unknown one" |
| 3. Console e2e | Task 22, `scripts/e2e/session-ui.mjs` checks 1–3, 7 and 9 |
| 4. Cross-site `POST` refused | Task 3 "refuses a cross-site write made with the cookie"; Task 25 check 8 |
| 5. No secret in a database dump; no start without the key | Task 6 "a database written with a master key holds none of the secrets"; Task 7 "with a master key the stored value is sealed"; Task 5 "rule 3: refuses to start without the key once data keys exist"; Task 25 checks 9 and 10 |
| 6. SSH login: no password anywhere; Reveal | Task 7 "an SSH login's password is in no stored event, alert payload or read route", "reveal as %s", "a reveal writes an audit row without the value"; Task 18 "a tool result is what the API returned for that key"; Task 25 checks 1–4 |
| 7. Another agent's token: `422`, nothing recorded, alert | Task 9 "an agent reporting another agent's token gets 422 and nothing is recorded"; Task 10 "a refused report raises agent_report_refused"; Task 25 check 5 |
| 8. Existing hostname `409`; once after the window | Task 9 "enrolling under an existing hostname is refused", "after the window is opened, re-enrollment succeeds once"; Task 25 check 6 |
| 9. RDP crash input; panicking handler | Task 11 `TestRDPHeaderWithNothingAfterItDoesNotPanic`, `TestPanickingHandlerClosesOneConnectionAndTheSensorKeepsAccepting`; Task 25 check 7 |
| 10. Fuzz targets, 10 s each in CI | Task 12, the CI step and `TestEveryFuzzTargetRunsInCI` |
| 11. Older signed manifest not applied | Task 13 `TestAnOlderSignedManifestIsNotApplied` |
| 12. `agent_silent` after 5 minutes; `sensor_failed` | Task 10 "raises agent_silent after 5 minutes without a heartbeat", "raises sensor_failed for a failed sensor and for a rise in panics" |
| 13. `semgrep --test`; an added `child_process` import fails | Task 17, `scripts/ci/semgrep-test.sh` steps 1 and 2, run by the Semgrep workflow |
| 14. `SIGTERM` within 10 seconds, clean close | Task 15 "SIGTERM ends the process within 10 seconds and leaves a clean database"; Task 25 check 11 |
| 15. `pipeline.mjs` 5 of 5 | Task 25, Step 3 (and after every API or agent task) |

