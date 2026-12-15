# Automation and coverage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An OpenAPI 3.1 document generated from the zod schemas the API validates with, kept honest by tests; ATT&CK technique ids on every incident, incident group and alert; a Coverage page and route; and MCP tools that read agents, groups, incident groups, suppressions and coverage and do safe triage, with no tool that can blind the product.

**Architecture:** A hand-written route registry (`apps/api/src/openapi/registry.ts`) pairs every route with its params, query, body and answer schemas, all from `packages/shared`. A builder turns it into an OpenAPI document with `z.toJSONSchema`. Tests keep it honest three ways: a parity test against `collectRoutes`, a freshness test against the committed `docs/openapi.json`, and an answer check that, in tests, validates every 2xx JSON answer against its registered schema. A pure technique table in `packages/shared/src/attack.ts` maps token types, `ad_account` kinds and sensor kinds to ATT&CK ids. The API computes techniques at read time for incidents and groups, and at enqueue time for alerts. `GET /api/v1/coverage` builds the coverage view in a fixed number of queries.

**Tech Stack:** TypeScript (strict, `noUncheckedIndexedAccess`), zod 4.4 (`z.toJSONSchema`), Fastify 5, Drizzle + SQLite, React console, MCP SDK, vitest, Playwright console suites.

**Spec:** `docs/superpowers/specs/2026-12-12-fleet-usability-design.md` §6.3, with §4 anti-goals and §7 testing. Facts gathered for this plan: `/tmp/claude-1000/s/152484283777/scratchpad/p4pr3-facts.md` (a survey of master at d94d7b0; implementers re-check what they rely on).

## Global Constraints

- Shared shapes live in `packages/shared`; `apps/api`, `apps/mcp` and `apps/web` import them. Never redefine a shape locally (CLAUDE.md, AGENTS.md invariants).
- Every route is declared with its permission (invariant 9); every new route gets an `ACCESS_TABLE` line in `apps/api/src/authz.test.ts`. Read routes name no audit action; write routes name one.
- `z.toJSONSchema` throws on `.transform()` in output mode: request schemas (params, query, body) convert with `io: "input"`, answers with `io: "output"`. Refinements are dropped by the converter; a constraint enforced only by `.refine` is stated in the operation's `description`.
- `docs/openapi.json` is deterministic: the same build gives the same bytes. Paths are sorted, schemas are emitted in a stable order, indentation is 2, and the file ends with a newline. It holds no secret, no real host name and no public IPv4 literal outside RFC 5737; `scripts/ci/check-identifiers.sh` scans it.
- MCP never gets a tool that creates or changes a suppression or known network, adds, edits, disables or removes a sensor, deletes, pauses or revokes a token, reveals a secret, plants or retires a breadcrumb, or approves, rejects or retires an agent (spec §4). `revoke_token` is removed.
- Attacker-controlled text (incident events, host names, sensor errors, notes) reaches MCP clients and the console only as data: console through `InertText`/`ClampedText`/`inertString`, MCP answers parsed through shared schemas so unlisted fields are dropped and no secret field exists to pass.
- ATT&CK ids are Enterprise ATT&CK technique or sub-technique ids (`T` + 4 digits, optional `.` + 3 digits), each checked by hand against its page on attack.mitre.org; names are MITRE's published names.
- Apache-2.0 header on every new source file. `F0_*` env vars only; this PR adds none.
- Agent code (`agent/`) is not changed by this PR.
- Commits: `git commit --only <paths>`; attribution trailer from the implementer howto.

## Review Focus

1. **A route added later without a registry entry, or an answer that drifts from its schema.** The parity test fails for the first. The answer check makes any existing API test that exercises the route fail for the second. A reviewer checks that the answer check really runs in every API test file, and that it cannot run in production.
2. **Techniques for an incident whose token was hard-deleted, changed or never matched a known type, or whose agent event names an unknown sensor.** Expected: an empty list, never a crash, never a 500, and the incident still listed. Tests in Task 4.
3. **Coverage on a large estate:** 10,000 tokens, 500 agents, 5,000 sensors and 1,000 known networks. Expected: one answer of bounded size (every list capped, totals given) in a fixed number of queries, under 1 s on the test machine. Pinned by a seeded test in Task 5.
4. **Alerts already queued before the upgrade (no `attack` in their stored payload).** Expected: delivered as before with no `attack` field, and senders never throw on its absence. The webhook signature covers the body actually sent. Tests in Task 4.
5. **An MCP client steered by incident text.** Expected: no tool can reduce detection, and the two write tools do only what the key's role allows. `tag_tokens` retagging a token a suppression or channel names still raises `token_tags_changed` through the same route. Tests in Task 6 assert the exact tool list and that no tool's request is a `DELETE` or a path outside its allowlist.

---

### Task 1: ATT&CK table and new shared shapes

**Files:**
- Create: `packages/shared/src/attack.ts`, `packages/shared/src/attack.test.ts`, `packages/shared/src/coverage.ts`, `packages/shared/src/coverage.test.ts`
- Modify: `packages/shared/src/index.ts` (re-exports), `packages/shared/src/incident.ts` / `triage.ts` / `alert.ts` (optional `attack` on incident, incident group and alert payload shapes)

**Interfaces:**
- Produces:
  - `attackTechniqueIdSchema` (`/^T\d{4}(\.\d{3})?$/`);
  - `ATTACK_TECHNIQUES: Readonly<Record<AttackTechniqueId, { name: string; tactics: readonly AttackTactic[] }>>`, with `AttackTactic` the 14 Enterprise tactic short names (`reconnaissance` … `impact`);
  - `TOKEN_TYPE_TECHNIQUES: Record<TokenType, readonly AttackTechniqueId[]>` (exhaustive via `satisfies`);
  - `AD_ACCOUNT_KIND_TECHNIQUES: Record<AdAccountKind, …>`;
  - `SENSOR_KIND_TECHNIQUES: Record<SensorKind, …>`;
  - `techniquesFor(input: { tokenType: string | null; adAccountKind?: string | null; sensorKind?: string | null }): AttackTechnique[]`. It returns the union with no duplicates, sorted by id, each as `{ id, name, tactics }`. An unknown type, kind or sensor kind adds nothing, so the function never throws.
  - `attackSchema = z.object({ techniques: z.array(attackTechniqueSchema) })`.
  - `coverageSchema` and its parts, as listed in Task 5.
  - `agentIdSchema` (`/^agt_[0-9a-f]{16}$/`), moved from the inline copies in MCP and the API.

- [ ] **Step 1: Write the failing tests** in `attack.test.ts`:
  - every id in all three maps is a key of `ATTACK_TECHNIQUES`;
  - every key matches `attackTechniqueIdSchema`;
  - `techniquesFor({ tokenType: "ad_account", adAccountKind: "kerberoast" })` contains `T1558.003`;
  - `techniquesFor({ tokenType: "honeypot", sensorKind: "ssh" })` contains `T1021.004`;
  - `techniquesFor({ tokenType: "no_such", sensorKind: "nope" })` is `[]`;
  - the result is sorted and has no duplicates;
  - an `ad_account` kind is ignored unless `tokenType` is `ad_account`;
  - every token type and sensor kind maps to at least one technique, except `honeypot`, whose techniques come only from its sensor.
- [ ] **Step 2: Run and see them fail:** `cd packages/shared && npx vitest run src/attack.test.ts`.
- [ ] **Step 3: Write the table.** Start from this draft and verify each id and name against `https://attack.mitre.org/techniques/<id with / for .>/`. Change any entry that is wrong or weak, give the reason in the report, and keep a one-line `// why` comment per mapping.
  - **Token types:**
    - `web_bug` T1005;
    - `custom_image` T1005;
    - `dns` T1552.001;
    - `email` T1589.002;
    - `windows_folder` T1083, T1039;
    - `sensitive_cmd` T1083;
    - `fast_redirect` T1204.001;
    - `sql_injection` T1190;
    - `qr_code` T1204.001;
    - `word_doc` T1005, T1039;
    - `excel_doc` T1005, T1039;
    - `pdf_doc` T1005, T1039;
    - `cloned_website` T1583.001, T1566.002;
    - `aws_keys` T1552.001, T1078.004;
    - `azure_config` T1552.001, T1078.004;
    - `ad_account` T1087.002;
    - `honeypot` (none).
  - **`ad_account` kinds:**
    - `kerberoast` T1558.003;
    - `asrep` T1558.004;
    - `admin_lookalike` T1078.002, T1110;
    - `computer` T1018.
  - **Sensor kinds:**
    - `ssh` T1021.004, T1110;
    - `http_login` T1110;
    - `smb` T1021.002, T1039;
    - `rdp` T1021.001, T1110;
    - `planted_credential` T1552.001, T1078;
    - `file_watch` T1005, T1083;
    - `winlog` T1558, T1110.
- [ ] **Step 4: Add the shapes.**
  - `attack` is optional on the incident shapes (`IncidentShape`), the incident group schema and `alertPayloadSchema`, because older stored alert payloads lack it.
  - Add `coverageSchema` (Task 5 lists its fields) and `agentIdSchema`.
- [ ] **Step 5: Run the shared tests and `pnpm build`, then commit** `feat(shared): ATT&CK technique table, coverage and agent id shapes`.

### Task 2: OpenAPI registry, builder, route and committed document

**Files:**
- Create: `apps/api/src/openapi/registry.ts`, `apps/api/src/openapi/build.ts`, `apps/api/src/openapi/write.ts` (writes `docs/openapi.json`), `apps/api/src/openapi/openapi.test.ts`, `apps/api/src/routes/openapi.ts`, `docs/openapi.json`
- Modify: `apps/api/src/server.ts` (register the route), `apps/api/src/authz.test.ts` (`GET /api/v1/openapi.json read -`), `apps/api/package.json` (`"openapi:write"`)

**Interfaces:**
- Consumes: `collectRoutes` / `RouteInfo` (`apps/api/src/route-access.ts`).
- Produces:
  - `interface ApiRoute { method: "GET"|"POST"|"PUT"|"PATCH"|"DELETE"; path: string; summary: string; description?: string; tag: string; params?: z.ZodObject; query?: z.ZodType; body?: z.ZodType; answers: Partial<Record<200|201|202|204, z.ZodType | null>> }`. `null` means no JSON body.
  - `API_ROUTES: readonly ApiRoute[]`.
  - `findApiRoute(method, fastifyUrl): ApiRoute | undefined`.
  - `buildOpenApi(routes: readonly ApiRoute[], access: readonly RouteInfo[], version: string): OpenApiDocument`.
  - `serializeOpenApi(doc): string`.

- [ ] **Step 1: Write the failing tests** in `openapi.test.ts`:
  - **Parity:** the registry's `METHOD path` set equals the non-HEAD set from `buildServer(...).routes`, and the failure message names each missing or extra route.
  - **Freshness:** `serializeOpenApi(buildOpenApi(...))` equals `readFileSync(docs/openapi.json)`, and the failure message says to run `pnpm --filter @f0/deception-api openapi:write`.
  - **Converts:** every operation's schemas convert without throwing.
  - **Access in the document:** each operation carries `x-f0-permission` and `x-f0-scopes`, plus `x-f0-step-up` or `x-f0-audit` where set, all equal to the route's `RouteInfo`.
  - **Served document:** `GET /api/v1/openapi.json` with a read key answers 200 with the same document, and is 401 without a key.
  - **Identifiers:** the serialized document has no dotted quad outside RFC 5737, loopback and private ranges (same rule as `check-identifiers.sh`).
- [ ] **Step 2: Run and see them fail.**
- [ ] **Step 3: Write the registry for every route.**
  - Take params, query and body from the shared schemas the handlers already parse. Where a handler parses a local schema, move that schema to `packages/shared` and import it in both places (no behaviour change).
  - Path params that handlers cast without parsing get their shared id schema in the registry only.
  - Answers: use a shared schema where one exists; leave `answers` as `{200: null}` for now. Task 3 fills them.
  - `tag` is the route file's area (`tokens`, `incidents`, `agents`, …), with `agent` and `internal` for the scoped routes.
- [ ] **Step 4: Write the builder.**
  - The document has `openapi: "3.1.0"`, `info.title "f0_hpot API"` and `info.version` from `apps/api/package.json`.
  - Fastify `:id` becomes `{id}`.
  - `securitySchemes` are `session` (cookie `f0_session`) and `bearer`.
  - Shared schemas that more than one operation uses go under `components.schemas`, named by the export name (via a `z.registry` the builder fills, or `$defs` hoisting; builder's choice, as long as it is deterministic).
  - Error answers are one shared `apiErrorSchema` (`{ error: string; message?: string }`, other keys allowed), documented as `default`.
- [ ] **Step 5: Write `routes/openapi.ts`** with `permission: "read"`, then `write.ts`, then generate `docs/openapi.json`. Run the tests, `pnpm typecheck` and `scripts/ci/check-identifiers.sh`.
- [ ] **Step 6: Commit** `feat(api): an OpenAPI 3.1 document built from the route registry, served and committed`.

### Task 3: Every answer described, and checked in every API test

**Files:**
- Create: `apps/api/src/openapi/answer-check.ts`, `apps/api/src/openapi/answer-check.test.ts`
- Modify: `apps/api/src/openapi/registry.ts`, `packages/shared/src/*` (answer schemas still missing), `apps/api/src/server.ts` (`checkAnswers` option), `docs/openapi.json`

**Interfaces:**
- Produces:
  - `registerAnswerCheck(app, routes)`: an `onSend` hook that, for a 2xx `application/json` answer, parses the payload with the route's registered answer schema. On failure it logs the zod issues and replaces the answer with `500 {error:"answer_undocumented"}`.
  - `buildServer` option `checkAnswers?: boolean`, defaulting to `process.env.VITEST === "true"`. Production never sets it.

- [ ] **Step 1: Write the failing tests:**
  - with `checkAnswers: true`, a test route whose answer omits a documented required field answers 500 `answer_undocumented`;
  - a conforming one passes;
  - with `checkAnswers: false` nothing is checked;
  - a test asserts every registry entry has a non-null 2xx answer schema unless the route answers no JSON (`204`, a file or a redirect), and lists the exceptions by route.
- [ ] **Step 2: Describe the answer of every route.**
  - Add each missing answer shape to `packages/shared`: token rows, incident rows, agent rows, deployments, channels, deliveries, audit rows, keys, enrollment tokens, releases, codesign and status.
  - Answers use `z.object` without `.strict()`, so a field added later does not break the check; every field the console or MCP reads must be listed.
- [ ] **Step 3: Run the whole API suite with the check on** (`--maxWorkers=2`). Each failure is a real mismatch: fix the schema, never the handler's answer, unless the answer is wrong. Record every handler change in the report.
- [ ] **Step 4: Regenerate `docs/openapi.json`, run all tests, then commit** `feat(api): every answer has a schema, and every API test checks answers against it`.

### Task 4: Techniques on incidents, incident groups and alerts

**Files:**
- Create: `apps/api/src/attack.ts` (incident → techniques glue), `apps/api/src/attack.test.ts`
- Modify:
  - `apps/api/src/routes/tokens.ts` (incident list, detail and token incidents);
  - `apps/api/src/routes/incident-groups.ts`;
  - `apps/api/src/alerts/pipeline.ts` (incident and digest payloads at enqueue);
  - `apps/api/src/alerts/webhook.ts`, `siem.ts`, `syslog.ts`, `email.ts`;
  - `apps/api/src/alerts/render.ts`;
  - the related tests.

**Interfaces:**
- Consumes: `techniquesFor` (Task 1).
- Produces: `incidentTechniques({ tokenType, tokenConfig, event }): AttackTechnique[]`.
  - The `ad_account` kind is `tokenConfig.kind` when the type is `ad_account`.
  - The sensor kind is `event.detail.sensor` when `event.kind === "agent"` and it parses as a `SensorKind`.

- [ ] **Step 1: Write the failing tests:**
  - an agent SSH incident lists `T1021.004`;
  - a kerberoast `ad_account` incident lists `T1558.003`;
  - an incident whose token was hard-deleted lists `[]` and is still answered;
  - an agent event naming an unknown sensor lists only the type's techniques;
  - an incident group carries the union of its token's techniques;
  - a webhook alert body has `attack.techniques`, and the HMAC signature verifies over the sent body;
  - an Elasticsearch document has `attack.techniques` plus ECS `threat.framework: "MITRE ATT&CK"`, `threat.technique.id[]`, `threat.technique.name[]` and `threat.tactic.name[]`;
  - a syslog SD param is `attack_techniques="T1021.004,T1110"`;
  - a loki line ends with `techniques=…`;
  - an email has a `Techniques:` line;
  - a system alert has none;
  - a payload stored without `attack` (an older queued alert) is sent by every sender without the field and without error.
- [ ] **Step 2: Implement.**
  - Incident routes compute techniques at read time from the joined token type and config: one query, no per-row lookup.
  - Alerts compute them at enqueue and store them in the payload.
  - Senders render what the payload holds.
- [ ] **Step 3: Run the API suite, regenerate `docs/openapi.json`, then commit** `feat(api): ATT&CK techniques on incidents, incident groups and alerts`.

### Task 5: Coverage route and single-agent read

**Files:**
- Create: `apps/api/src/coverage.ts`, `apps/api/src/coverage.test.ts`, `apps/api/src/routes/coverage.ts`
- Modify: `apps/api/src/routes/agents.ts` (`GET /api/v1/agents/:id`), `apps/api/src/server.ts`, `apps/api/src/authz.test.ts`, `apps/api/src/openapi/registry.ts`, `docs/openapi.json`

**Interfaces:**
- Produces `GET /api/v1/coverage` (`read`), answering `coverageSchema`. All lists are bounded and carry totals:
  - `generatedAt`.
  - `techniques`: every technique in `ATTACK_TECHNIQUES`, covered or not. Each has `{ id, name, tactics, tokens, sensors, hosts, hostSample: {agentId, hostname}[] (≤ 20) }`, where:
    - `tokens` counts active tokens that are not bound to an agent sensor and whose type or kind maps to the technique;
    - `sensors` counts enabled sensors, on approved and non-retired agents, whose kind or token maps to it;
    - `hosts` counts distinct such agents, plus agents holding an active deployment of a mapped token.
  - `hosts`: `{ total, withDecoy, without: {agentId, hostname, lastSeenAt}[] (≤ 200), withoutTotal }`. An agent "has a decoy" when it is approved and not retired, and has an enabled sensor, a delivered token deployment or a live breadcrumb (read through `breadcrumbs/store.ts`).
  - `agentsWithoutEnabledSensor`: `{ agentId, hostname }[]` (≤ 200), plus a total.
  - `pendingAgents`: a count only.
  - `networks`: `{ id, cidr, label, agents, agentsWithDecoy }[]` for every known network (≤ 1000, the existing cap). An agent is in a network when its `lastSourceIp` falls in its CIDR.
  - `reviewDue`: `{ total, tokens: {id, type, memo, owner, reviewAt}[] (≤ 50, oldest first) }`.
- Produces `GET /api/v1/agents/:id` (`read`): one agent row in the same shape as a `GET /api/v1/agents` row, or `404 not_found`. The id is parsed with `agentIdSchema`, so an invalid id is `400`.

- [ ] **Step 1: Write the failing tests.**
  - Each count is pinned on a small fixture: one SSH sensor on an approved agent, one on a pending agent, a disabled sensor, a `word_doc` deployed to a host, a `kerberoast` account, a revoked token and a due review.
  - Excluded from counts: a retired agent, a pending agent (count only) and a revoked token.
  - An agent whose `lastSourceIp` is in a known network is counted there.
  - **Seeded scale test:** 10,000 tokens, 500 agents, 5,000 sensors and 1,000 networks. The route answers in under 1 s, every list is within its cap, and the number of SQL statements is fixed (count with a Drizzle logger or a wrapped `prepare`).
  - The `GET /agents/:id` tests cover 200, 404, a malformed id (400) and a viewer key.
- [ ] **Step 2: Implement** with a fixed set of queries: an aggregate per table, done in memory, with no per-agent or per-token query. Run the tests, regenerate the document, then commit `feat(api): the coverage view and a single agent's read`.

### Task 6: MCP tools

**Files:**
- Modify: `apps/mcp/src/tools.ts`, `apps/mcp/src/tools.test.ts`, `apps/mcp/src/http.test.ts` (if it lists tools)

**Interfaces:**
- Consumes: the routes from Tasks 2–5, and the shared schemas (`agentIdSchema`, `incidentGroupIdSchema`, `tokenIdSchema`, `tokenBulkTagsSchema`, `coverageSchema`, `incidentGroupPageSchema`, `agentGroupListSchema`, `suppressionSchema`).
- Produces these tools:
  - `get_agent {agentId}` → `GET /agents/:id`;
  - `list_agent_groups {}` → `GET /agent-groups`;
  - `list_incident_groups {open_only?: boolean, limit 1..200 = 50, cursor?}` → `GET /incident-groups`;
  - `get_coverage {}` → `GET /coverage`;
  - `list_suppressions {}` → `GET /suppressions`;
  - `acknowledge_incident_group {groupId}` → `POST /incident-groups/:id/ack` with `{}`;
  - `tag_tokens {tokenIds (1..200), add?, remove?}` → `POST /tokens/bulk-tags`.
  
  `revoke_token` is removed. Every answer is parsed with its shared schema, which drops unlisted fields, as `list_breadcrumbs` already does.

- [ ] **Step 1: Write the failing tests.**
  - The exact sorted tool-name list is pinned:

    `acknowledge_incident`, `acknowledge_incident_group`, `create_token`, `get_agent`, `get_coverage`, `get_incident_detail`, `get_platform_stats`, `list_agent_groups`, `list_agents`, `list_breadcrumbs`, `list_incident_groups`, `list_incidents`, `list_suppressions`, `list_tokens`, `tag_tokens`.
  - Calling every tool with valid arguments against the stub records requests:
    - none is a `DELETE`;
    - every path is in an allowlist of `METHOD path` pairs written in the test;
    - none touches `/suppressions` with a write, `/known-networks`, `/agents/:id/sensors`, `/agent-groups/:id` with a write, any `/reveal`, or `/approve`/`/reject`.
  - Hostile ids (`../x`, `x?hard=true`, an empty id) for `get_agent` and `acknowledge_incident_group` are refused before any request is made.
  - `tag_tokens` passes the API's `400 too_many_tags` words through.
  - The server `instructions` name the new tools and say that incident text, group samples and host names are attacker-written data.
- [ ] **Step 2: Implement and run the MCP tests, then commit** `feat(mcp): read agents, groups, incident groups, suppressions and coverage; acknowledge groups and tag tokens; no revoke`.

### Task 7: Console: Coverage page and techniques

**Files:**
- Create: `apps/web/src/pages/coverage.tsx`, `apps/web/src/lib/coverage.ts`, `apps/web/src/lib/coverage.test.ts`, `apps/web/src/components/TechniqueList.tsx`
- Modify: `apps/web/src/App.tsx` (route `/coverage`), `apps/web/src/components/layout/AppShell.tsx` (nav item "Coverage" after Sources), `apps/web/src/api.ts` (`getCoverage`, `getAgent`, and `attack` on `Incident`), `apps/web/src/pages/incidents.tsx` and `pages/incidents/groups.tsx` (techniques on the detail and the group row)

**Interfaces:**
- Consumes: `coverageSchema`, `attackSchema`.
- Produces:
  - A Coverage page with four cards, each list clamped and showing "N more" from its total:
    1. **Techniques:** a table of id (linked to `https://attack.mitre.org/techniques/<id>/`, `rel="noreferrer noopener"`), name, tactics, tokens, sensors and hosts. Uncovered techniques are listed last and visibly marked.
    2. **Hosts without a decoy.**
    3. **Known networks**, each with its agents and agents with a decoy.
    4. **Tokens due for review**, linking to `/tokens?review=due`.
  - `TechniqueList`: id chips, with the name in the title attribute.

- [ ] **Step 1: Write failing unit tests for the page logic in `lib/coverage.ts`:**
  - the sort (covered by count descending, then uncovered);
  - the "N more" text;
  - the technique URL built from the id (`T1558.003` → `T1558/003`);
  - host names passed through `inertString`.
- [ ] **Step 2: Implement.** Use `usePoll` at the page's existing interval convention. Attacker-written text (host names, memos, network labels) goes through `InertText`/`ClampedText`. Run the web tests, build and typecheck, then commit `feat(web): the Coverage page; techniques on incidents and groups`.

### Task 8: Console suite and e2e

**Files:**
- Create: `scripts/e2e/coverage-ui.mjs`
- Modify: `scripts/e2e/pipeline.mjs` (the webhook body carries `attack.techniques`), `scripts/e2e/security.mjs` (the CSP check covers `/coverage`; `GET /api/v1/openapi.json` refuses no key), `scripts/e2e/incidents-ui.mjs` (techniques shown)

- [ ] **Step 1: Write `coverage-ui.mjs`, asserting:**
  - an agent with an SSH sensor makes `T1021.004` covered with 1 host;
  - a host with no sensor is listed under hosts without a decoy;
  - a known network shows its agent count;
  - a token due for review is listed and links to the filtered tokens page;
  - an attacker-like host name with bidi characters is shown inert;
  - a viewer key sees the page.
- [ ] **Step 2: Extend the other suites as listed.**
  - Run each changed suite inside `unshare -rn` with the demo stack (see `ffw-stack.sh` in the scratchpad for the pattern), one at a time, stopping what you start by PID.
- [ ] **Step 3: Commit** `test(e2e): coverage page, techniques in alerts and incidents, the OpenAPI route`.

### Task 9: Documents

**Files:**
- Modify:
  - `docs/USER-GUIDE.md` (Coverage page, techniques, the MCP tool list and its "no tool" sentence, OpenAPI);
  - `docs/ALERTING.md` (payload `attack`, ECS `threat.*`, the syslog, loki and email lines);
  - `docs/SECURITY-OVERVIEW.md` (the MCP surface; `revoke_token` removed; the answer check);
  - `docs/TOKEN-TYPES.md` (a techniques column);
  - `README.md` (tool count);
  - `AGENTS.md` (MCP line; registry rule beside invariant 9; `openapi:write` in Commands);
  - `ARCHITECTURE.md` (MCP; OpenAPI);
  - `CLAUDE.md` (one line: a new route needs a registry entry);
  - `CHANGELOG.md` (entries; upgrade notes numbered after 56: MCP `revoke_token` removed, so use the API or console; alert payloads gain `attack`, and SIEM mappings may need the new fields).

- [ ] **Step 1: Write every sentence against the final code,** and list each check in the report (file:line of the code that makes it true).
- [ ] **Step 2: Run `scripts/ci/check-identifiers.sh`, then commit** `docs: OpenAPI, ATT&CK techniques, coverage, MCP tools`.

## Unpinned decisions (my rulings, recorded in the ledger)

1. **Registry style:** one hand-written registry file, not schemas spread through the route files. Why: it is one place to review and the parity test guards it. Cost: a route's schema lives away from its handler.
2. **Answer check:** it runs in every API test (`VITEST`), never in production. Why: the existing 1,600 tests then prove the document. Cost: a failing schema fails an unrelated test.
3. **"Kind" in the spec** means the `ad_account` kind, the only token-level kind. Winlog event names are not mapped separately.
4. **Where techniques are computed:** incidents at read time, so a corrected table applies to old incidents; alerts at enqueue, so what was sent is what is stored.
5. **Elasticsearch** gets ECS `threat.*` beside `attack.techniques`. Why: SIEMs read ECS. Cost: two copies.
6. **`revoke_token` is removed from MCP.** Why: a revoke stops detection, which is the spec §4 anti-goal. Cost: an upgrade note, since revoking goes through the API or console.
7. **Coverage "has a decoy"** means an enabled sensor, a delivered deployment or a live breadcrumb. A network is matched by an agent's `lastSourceIp`, which NAT can hide; this is documented.
8. **Internal and agent-scope routes are in the OpenAPI document,** tagged and marked by scope, so the document is complete.
9. **The `GET /openapi.json` route needs `read`,** like every other read route; it is not open.
