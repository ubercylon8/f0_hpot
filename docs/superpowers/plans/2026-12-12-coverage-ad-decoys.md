# Coverage: Active Directory decoys Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A decoy account in Active Directory (token type `ad_account`, created by a script the operator runs) is watched by a Windows-only agent sensor `winlog` that reports Kerberos ticket requests, failed logons and successful logons naming it.

**Architecture:** `ad_account` is an agent-group token whose `generate()` returns two PowerShell files (create, remove); the product never talks to the domain. `winlog` is a sensor in `agent/internal/sensors` made of platform-neutral code (XML parsing, account filter, event mapping, rate limit, bookmark through the key store) over a small new package `agent/internal/winevt` that is the only code calling `wevtapi.dll`. The API refuses an enabled `winlog` on a non-Windows agent, validates the listed tokens and binds them to the agent.

**Tech Stack:** TypeScript (zod, Fastify, React), Go 1.26 (`encoding/xml`, `golang.org/x/sys/windows` in `internal/winevt` only), Semgrep.

**Spec:** `docs/superpowers/specs/2026-12-11-coverage-design.md` section 6.5, constraints section 7, acceptance 7 and 8.

## Global Constraints

- The product never authenticates to a domain, never holds a domain credential, and the scripts never print or store the password they set.
- No sensor runs a process or opens an outbound connection; nothing read from an event is executed. `internal/winevt` loads only `wevtapi.dll` through `windows.NewLazySystemDLL` and calls only `EvtSubscribe`, `EvtNext`, `EvtRender`, `EvtClose`, `EvtCreateBookmark`, `EvtUpdateBookmark`.
- `agent/internal/sensors` still imports neither `golang.org/x/sys` nor `syscall` beyond what its guard tests allow today.
- An agent's report is at most `high`; nothing in this plan makes an incident `critical` (spec 6.5 says "critical" for 4624: overruled by AGENTS.md invariant 12 and the two-proofs rule).
- Shared shapes live in `packages/shared`; the sensor kind list and the token type list are the shared ones. Config through `agent_sensors`, never env vars.
- A decoy object or script must not be recognisable as this product: no product name, no fixed description, no fixed string in any attribute; file names are generic.
- Every string taken from operator config that reaches a PowerShell script is validated by a strict schema AND written as a single-quoted literal with `'` doubled.
- Every string taken from an event is bounded and passed through `reportText`/`reportName` before it is reported.
- TypeScript strict with `noUncheckedIndexedAccess`; Apache-2.0 headers on new files; no real domain, host name or address (use `example.test`, `CORP`, RFC 5737).
- Commits: `git add <new files>` then `git commit --only <paths>`; never `git stash`; anything started binds 127.0.0.1; vitest `--maxWorkers=2`; `free -g` available ≥ 6 GB before a suite.

## Review Focus

1. An account name chosen by an attacker (4768/4625 carry the name the client typed: quotes, control characters, 256+ characters, `name@REALM`, different letter case) must be matched case-insensitively against the decoy, never break the parser, and be reported inert. Test in Task 3.
2. A busy domain controller writes thousands of 4624/4769 a second for other accounts: the sensor must drop non-matching events cheaply and report at most 20 a second with one summary for the rest. Test in Task 3.
3. A restart, a crash between report and bookmark save, and a cleared Security log: no event lost on a clean restart, a replay after a crash is recognised as a duplicate by the API (stable `eventId`), a lost bookmark is itself reported. Tests in Tasks 3 and 4.
4. An operator pastes a hostile-looking `sam_account_name`, `spn` or `description` (quotes, `$(`, backticks, newlines): refused by the schema; and what passes cannot leave its single-quoted literal. Test in Task 1.
5. A `winlog` sensor saved for a Linux agent, or listing a token that is not an active `ad_account`: refused with words, no failed-sensor alert. Test in Task 2.

---

### Task 1: `ad_account` token type and shared shapes

**Files:**
- Create: `packages/tokens-core/src/directory-tokens.ts`, `packages/tokens-core/src/directory-tokens.test.ts`, `packages/shared/src/directory.ts`, `packages/shared/src/directory.test.ts`
- Modify: `packages/shared/src/token.ts` (`tokenTypeSchema` + `"ad_account"`, placed before `honeypot`), `packages/shared/src/agent.ts` (`sensorKindSchema` + `"winlog"` last), `packages/shared/src/index.ts`, `packages/shared/src/index.test.ts`, `packages/tokens-core/src/registry.ts`, `packages/tokens-core/src/index.ts`

**Interfaces — Produces (shared `directory.ts`):**
- `adAccountKindSchema = z.enum(["kerberoast","asrep","admin_lookalike","computer"])`
- `adSamAccountNameSchema`: `^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$`, not ending in `.`; for kind `computer` at most 15 characters (the script appends `$`).
- `adSpnSchema`: `^[A-Za-z][A-Za-z0-9]{0,31}/[A-Za-z0-9]([A-Za-z0-9.-]{0,253}[A-Za-z0-9])?(:[0-9]{1,5})?$`
- `adDescriptionSchema`: 0–200 characters of `[A-Za-z0-9 .,()/_:-]`.
- `adDnsHostNameSchema`: a DNS name, ≤ 253.
- `adAccountConfigSchema = z.object({ sam_account_name, kind, description (optional), spn (required for kerberoast, refused otherwise), dns_host_name (required for computer, refused otherwise) }).strict()`
- `WINLOG_EVENT_IDS = [4768, 4769, 4771, 4625, 4624] as const`
- `WINLOG_MAX_ACCOUNTS = 64`
- `winlogAccountSchema = z.object({ token_id: tokenIdSchema, sam: string, kind: adAccountKindSchema })`
- `winlogConfigInputSchema = z.object({ tokens: z.array(tokenIdSchema).min(1).max(WINLOG_MAX_ACCOUNTS) })` (what the console sends), `winlogConfigStoredSchema` adds `accounts: winlogAccountSchema[]` (what the API stores and the agent reads).
- `WINLOG_EVENTS = ["asrep_roast","tgt_requested","tgt_request_failed","service_ticket_requested","preauth_failed","logon_failed","logon_succeeded","events_truncated","bookmark_lost"] as const`
- `isDirectoryTokenType(type: string): boolean`

**Interfaces — Produces (tokens-core):** `adAccountToken: TokenTypeDefinition` with `id: "ad_account"`, `group: "agent"`, `configSchema: adAccountConfigSchema`, `matchTrigger` always `{ matched: false }`, `generate()` deterministic, returning exactly two `file_download` artifacts: index 0 `create-account.ps1`, index 1 `remove-account.ps1` (`contentType: "text/plain"`). Exported helper `psLiteral(s: string): string` (single quotes, `'` doubled).

- [ ] **Step 1: failing tests.** shared: every schema accepts its valid examples and refuses `a'b`, `a b`, `a$(x)`, a 21-character name, a 16-character computer name, an SPN with a space or quote, a description with `'`, `"`, a backtick, `$` or a newline; `kerberoast` without `spn` and `asrep` with `spn` are refused; `sensorKindSchema.options` ends with `"winlog"`. tokens-core: for each kind, the create script (a) contains the sam name only inside a single-quoted literal, (b) contains no `Write-Host`/`Write-Output` of the password variable and no literal password, (c) draws the password with `[System.Security.Cryptography.RandomNumberGenerator]`, (d) has `[CmdletBinding(SupportsShouldProcess)]`, a `-Path` parameter (the OU; optional) and `Import-Module ActiveDirectory`, (e) kind specifics: `kerberoast` → `New-ADUser` with `-ServicePrincipalNames @{Add=<literal spn>}`; `asrep` → `Set-ADAccountControl -DoesNotRequirePreAuth $true`; `admin_lookalike` → `-Enabled $false`; `computer` → `New-ADComputer` with `-DNSHostName`, (f) prints the new object's `ObjectGUID` and nothing secret, (g) contains none of `f0`, `hpot`, `deception`, `honeypot`, `decoy`, `canary` in any letter case, and the token id nowhere. The remove script takes a mandatory `-ObjectGuid`, reads the object by GUID, stops unless its `sAMAccountName` equals the literal (with `$` for computer), then removes it with `-Confirm`. `generate()` twice gives identical bytes. `psLiteral("a'b")` is `'a''b'`. The registry test (enum equals registry) passes with 17 types.
- [ ] **Step 2: run, see them fail.** `pnpm --filter @f0/deception-shared test`, `pnpm --filter @f0/deception-tokens-core test`
- [ ] **Step 3: implement.** Scripts are built from an array of lines; every config value goes through `psLiteral`; a description that is absent stays absent (no default text).
- [ ] **Step 4: tests pass;** `pnpm build && pnpm typecheck` — other packages may now fail on exhaustive maps over the kind or type lists (web `SENSOR_FIELDS`, `TOKEN_TYPES`): add the minimal entry needed to compile and say so in the report; Task 5 finishes them.
- [ ] **Step 5: commit.**

### Task 2: API — token rules and the `winlog` sensor save

**Files:**
- Modify: `apps/api/src/routes/agents.ts` (sensor save; deploy refusal), `apps/api/src/routes/breadcrumbs.ts` (`plantCloud`: render inside the transaction, see carry-over below), tests `apps/api/src/fleet.test.ts`, `apps/api/src/sensor-config.test.ts`
- Create: `apps/api/src/winlog-sensor.test.ts`

**Interfaces — Consumes:** Task 1's schemas. **Produces:** stored sensor config `{ tokens, accounts, token_id }` where `token_id` is the sensor's own auto-provisioned `honeypot` token (used by the agent for `events_truncated` and `bookmark_lost`), and every listed token bound with `bindToken`.

Rules, in the order of the existing validation steps:
- kind `winlog`, `enabled: true`, agent platform not Windows (`hostPlatformOf(agent.platform) !== "windows"`) → `400 { error: "winlog_windows_only", message }`. A disabled `winlog` is accepted on any platform.
- config must parse `winlogConfigInputSchema` (a disabled sensor may have `tokens: []`: relax `min(1)` for disabled only) → else 400 through `describeIssues`.
- inside the transaction: every listed token exists, is `ad_account`, is `active` → else `400 { error: "winlog_token_invalid", message naming the token id and why }`; no duplicate ids; `accounts` is built from each token's config (`sam` gets `$` appended for kind `computer`); each is bound.
- any sensor of another kind naming an `ad_account` token as its `token_id` → `400 winlog_token_invalid` (an `ad_account` token reports only through `winlog`).
- a deployment of an `ad_account` token to a host → `400` beside the `honeypot` refusal, code `directory_token_not_deployable`.
- at most one enabled `winlog` sensor per agent → `400 winlog_one_per_agent` (two subscriptions would report every event twice).
- Carry-over from PR #28's review: in `plantCloud`, call `renderCloudBreadcrumb` inside the `db.transaction` that reserves the token (a `SealError` still answers `500 secret_unreadable` and leaves nothing written). Test: the existing cloud-breadcrumbs suite stays green plus one test that a `SealError` inside the transaction inserts no row.

- [ ] **Step 1: failing tests** for each rule above, plus: an agent-reported incident on a bound `ad_account` token with `detail.event: "logon_succeeded"` and severity `critical` is stored as `high`; on an unbound one `422 token_not_assigned`; `fleet.test.ts`'s "every kind saves disabled on linux" still passes with `winlog`.
- [ ] **Step 2: run, fail.** `cd apps/api && npx vitest run src/winlog-sensor.test.ts --maxWorkers=2`
- [ ] **Step 3: implement.**
- [ ] **Step 4: full API suite once** (`--maxWorkers=2`; the known local failure is `codesign.test.ts`), typecheck.
- [ ] **Step 5: commit.**

### Task 3: agent — the `winlog` sensor, platform-neutral part

**Files:**
- Create: `agent/internal/sensors/winlog.go` (sensor, `Name()`), `winlog_event.go` (XML → event), `winlog_map.go` (event → trigger), `winlog_test.go`, `winlog_event_test.go`, `agent/internal/sensors/testdata/winlog/*.xml`, `agent/internal/winevt/winevt.go` (the platform-neutral contract only; Task 4 adds the Windows file)
- Modify: `agent/internal/sensors/fuzz_test.go` (`FuzzWinlogEvent`), `.github/workflows/ci.yml` (append the target to the `for target in` line), `agent/main.go` (register), `agent/internal/sensors/sensors.go` and `agent/main.go` only if `Trigger` needs an `EventID` (below)

**Interfaces — Produces (`internal/winevt/winevt.go`, no build tag, standard library only):**
```go
const MaxEventXML = 64 << 10
var ErrUnsupported = errors.New("the Windows event log is not available on this platform")
type Options struct {
    Channel  string                 // "Security"
    Query    string                 // XPath, built by the sensor from event ids only
    Bookmark string                 // "" = start with events written from now on
    Save     func(bookmark string)  // called after events were handled; at most once a second, and once at the end
    Lost     func()                 // the stored bookmark could not be used; the subscription continued from now
}
// Subscribe blocks until ctx is done (returns nil) or the subscription fails.
// handle is called once per event, in order, with its rendered XML (events larger than MaxEventXML are skipped and counted through Skipped).
type Subscribe func(ctx context.Context, o Options, handle func(xml []byte)) error
```
and `func Open() Subscribe` declared per platform (Task 3 adds `winevt_other.go` with `//go:build !windows` returning a function that returns `ErrUnsupported`; Task 4 adds `winevt_windows.go`).

**Sensor behaviour (`WinlogSensor{}`; `Name()` returns `"winlog"`, declared once in `winlog.go`):**
- Config: `accounts` (list of `{token_id, sam, kind}`, 1–64), `token_id` (the sensor's own). A missing or empty list is a config error.
- Query: `*[System[(EventID=4768 or EventID=4769 or EventID=4771 or EventID=4625 or EventID=4624)]]` — event ids only; account names are never put into the query (a name is matched in Go, case-insensitively, after stripping `@REALM` and a `DOMAIN\` prefix).
- Parsing (`parseWinlogEvent(xml []byte) (winlogEvent, bool)`): `encoding/xml` decoder over at most `MaxEventXML` bytes; reads `System/EventID`, `System/EventRecordID`, `System/TimeCreated@SystemTime`, `System/Computer`, and `EventData/Data@Name` values, each cut to 256 bytes; unknown elements ignored; anything malformed → `false`.
- Which field names the decoy: 4769 → `ServiceName`; 4768, 4771, 4625, 4624 → `TargetUserName`.
- Mapping (all through `reportText`; severity never above `high`):

| Event | Condition | `event` | Severity |
|---|---|---|---|
| 4768 | `Status` 0x0 and `PreAuthType` 0 | `asrep_roast` | high |
| 4768 | `Status` 0x0, other pre-auth | `tgt_requested` | high |
| 4768 | `Status` not 0x0 | `tgt_request_failed` | medium |
| 4769 | service is the decoy | `service_ticket_requested` | high |
| 4771 | | `preauth_failed` | medium |
| 4625 | | `logon_failed` | medium |
| 4624 | | `logon_succeeded` | high |

- Reported detail keys: `event`, `event_id`, `record_id`, `account` (the decoy as configured), `account_as_typed`, `requester` (4769 `TargetUserName`), `source_ip` (from `IpAddress`: `::ffff:` prefix removed; `-`, empty and anything that is not an IP literal become absent), `source_port`, `workstation`, `etype` (hex as logged), `weak_etype` (true for 0x1, 0x3, 0x17, 0x18), `pre_auth_type`, `failure_code` (`Status`, and `SubStatus` as `failure_sub_code`), `logon_type`, `computer`. Never a key named `user`, `username`, `password` or `hashcat`.
- `SeenAt` is the event's `SystemTime`.
- A stable event id per report so a replay is a duplicate at the API: sha-256 of `computer|record_id|event_id`, hex, first 32 characters. Find how the agent sets `eventId` today (`main.go` report path, `internal/spool`, `internal/api`); if `Trigger` has no field for it add `EventID string` (empty = today's behaviour) and carry it to the incident's `eventId`; test that two reports of one record carry the same id and that other sensors' ids are unchanged.
- Rate: at most 20 reports in any one-second window; further matching events in that window are counted, and when a window with a non-zero count closes one `events_truncated` report (`low`, on the sensor's own `token_id`, with `count` and the event ids seen) is sent. The limiter takes a clock so tests do not sleep.
- Bookmark: key-store name `winlog-bookmark`; loaded at Start (`LoadOrCreate` with an empty create), passed as `Options.Bookmark`; `Options.Save` writes it with `Replace` (values over the key store's `MaxValue` are not written and the sensor is marked failed). `Options.Lost` sends one `bookmark_lost` report (`medium`, sensor's own token): a cleared Security log is worth knowing.
- `winevt.ErrUnsupported` from the source → Start returns an error whose text is `winlog runs on Windows only` (the API refuses this configuration first; this is the backstop).
- The sensor holds the source in a field (`source winevt.Subscribe`, nil = `winevt.Open()`), so tests inject a fake.

- [ ] **Step 1: fixtures and failing tests.** One XML fixture per event id written from Microsoft's documentation of the event (field names exactly as documented; values `CORP`, `dc01.corp.example.test`, RFC 5737 addresses), plus: 4768 with pre-auth 0, 4769 with etype 0x17, 4624 for the decoy, 4624 for another account, a name typed as `SVC_SQL@CORP.EXAMPLE.TEST`, a name with control characters, a 70 KiB event, truncated XML, an entity bomb (must not expand: `encoding/xml` has no DTD entities; assert bounded time and `false`), `IpAddress` of `-`. Tests: acceptance 7 (the three reports with the documented fields; another account produces none); every row of the mapping table; case and realm matching; the detail never has the forbidden keys; 1,000 matching events in one window give 20 reports and one `events_truncated` with `count: 980`; 100,000 non-matching events are handled with no report (assert no allocation growth beyond a bound with `testing.AllocsPerRun` on the filter path, or a time bound); bookmark saved, reloaded and passed on the next Start; `Lost` gives exactly one `bookmark_lost`; `ErrUnsupported` gives the stated error; `TestSensorsRunNoProcessAndDialNothing` and the write guard stay green (the sensor imports `internal/winevt`, never `x/sys`).
- [ ] **Step 2: run, fail.** `cd agent && go test ./internal/sensors -run Winlog`
- [ ] **Step 3: implement.**
- [ ] **Step 4:** `FuzzWinlogEvent` over `parseWinlogEvent` + mapping (seeded with the fixtures; must never panic, never return a string over its cap); `go test ./internal/sensors -run '^$' -fuzz '^FuzzWinlogEvent$' -fuzztime 30s`; add it to `ci.yml`; `TestEveryFuzzTargetRunsInCI` green; `gofmt -l .`, `go vet` for linux, windows, darwin; `go test -race ./...`.
- [ ] **Step 5: commit.**

### Task 4: agent — `internal/winevt` on Windows and its guards

**Files:**
- Create: `agent/internal/winevt/winevt_windows.go`, `agent/internal/winevt/guard_test.go`, `agent/internal/winevt/winevt_windows_test.go` (runs only on Windows, skipped unless it can open the Security log)
- Modify: `.semgrep.yml`, `scripts/ci/semgrep-fixtures/sensors.go`, `scripts/ci/semgrep-test.sh` (canary for the new directory), `agent/writeguard_test.go` only if it must name the new package as the one place allowed

**Behaviour (`Open()` on Windows returns a pull subscription):** `EvtSubscribe` with a signal event (`windows.CreateEvent`), flags `EvtSubscribeStartAfterBookmark` when a bookmark is given (without `EvtSubscribeStrict`; if the call fails with the bookmark, retry with `EvtSubscribeToFutureEvents` and call `Lost` once), else `EvtSubscribeToFutureEvents`; loop: `windows.WaitForSingleObject` (1 s) → `EvtNext` (batches of 16) → `EvtRender(EvtRenderEventXml)` into a reused buffer capped at `MaxEventXML` (larger: skip) → `handle` → `EvtUpdateBookmark`; `Save` with `EvtRender(EvtRenderBookmark)` at most once a second and at the end; every handle closed with `EvtClose`; UTF-16 converted with `windows.UTF16ToString`/`UTF16PtrFromString`. Calls go through `LazyProc.Call` only.

**Guards:**
- `.semgrep.yml`: the four `sensors-no-*` rules also include `/agent/internal/winevt/**`; `sensors-no-dynamic-dll` gains one `pattern-not-inside` per allowed procedure name (the six in Global Constraints), and a new rule `winevt-only-wevtapi` (paths: `/agent/internal/winevt/**`): `windows.NewLazySystemDLL($X)` is refused unless `$X` is the literal `"wevtapi.dll"`. Fixture lines (ok and ruleid) for each; a canary in `semgrep-test.sh` proving `NewProc("WinExec")` and `NewLazySystemDLL("kernel32.dll")` in the real directory fail the scan.
- `guard_test.go` (runs on every platform, parses all files ignoring build tags): the package imports only the standard library and `golang.org/x/sys/windows`; no `os/exec`, `net`, `net/http`, `plugin`, `unsafe` outside `winevt_windows.go`; the set of `NewProc` string arguments equals the six names; the only DLL name is `wevtapi.dll`.
- The sensors package's guards are unchanged and still pass.

- [ ] **Step 1: failing guard test and fixtures.**
- [ ] **Step 2: implement;** `GOOS=windows go vet ./...` and `GOOS=windows go build ./...`; `make release`.
- [ ] **Step 3:** `semgrep scan --config .semgrep.yml --error` and `scripts/ci/semgrep-test.sh` (alone).
- [ ] **Step 4: Windows test** `TestSubscribeSeesANewLogon` (`//go:build windows`): opens the Security log (skip with a message if access is denied), subscribes from now, waits up to 20 s for any 4624 or 4625 whose XML parses, checks a non-empty bookmark was saved, cancels, subscribes again with that bookmark and checks the same record is not delivered twice. Cross-compile the test binary (`GOOS=windows go test -c ./internal/winevt`); the controller runs it by hand on an isolated Windows machine.
- [ ] **Step 5: commit.**

### Task 5: console and MCP

**Files:**
- Modify: `apps/web/src/lib/token-types.ts`, `apps/web/src/pages/tokens.tsx`, `apps/web/src/pages/agents/sensor-form.ts`, `apps/web/src/pages/agents/sensor-editor.tsx`, `apps/web/src/lib/incident.ts`, `apps/mcp/src/tools.ts`, their tests; `scripts/e2e/tokens-ui.mjs`, `scripts/e2e/agents-ui.mjs` (one check each)
- Create: `apps/web/src/lib/directory.ts`, `apps/web/src/lib/directory.test.ts`

- Create dialog: for `ad_account`, fields kind, account name, SPN (kerberoast only), DNS host name (computer only), description (optional); validation words from the shared schemas; a sentence that the operator runs the script on a machine with the ActiveDirectory module and that the product never contacts the domain.
- Token drawer: a card with the two script downloads (existing file download route), the object GUID note ("keep the GUID the script prints: the remove script asks for it"), and "Watched by": the agents whose `winlog` sensor lists this token (from the agents list the page already has, or `—` with "no agent watches this account yet").
- Sensor form: kind `winlog` shows a multi-select of active `ad_account` tokens (with "select all"), is offered only for a Windows agent (on others the kind is listed disabled with the reason), and shows the API's words for `winlog_windows_only`, `winlog_token_invalid`, `winlog_one_per_agent`.
- Incident labels for every name in `WINLOG_EVENTS` (an exhaustive map typed on the shared list), e.g. `asrep_roast` → "AS-REP roast: a ticket was requested for <account> without pre-authentication"; never the word "critical".
- MCP: token count text 16 → 17; `create_token` config description mentions `ad_account`; instructions gain two sentences (what an `ad_account` hit means; the product never contacts the domain).

- [ ] Steps: failing unit tests (words for every event and refusal code; form state per kind and platform) → implement → `pnpm --filter @f0/deception-web test`, mcp tests, typecheck, build → the two console suites in a private network namespace → commit.

### Task 6: documents

**Files:** `docs/TOKEN-TYPES.md` (new `### ad_account` under Agent; table; count 17), `docs/AGENT-GUIDE.md` (seven sensor kinds; `### winlog`; events table; state directory `winlog-bookmark`), `docs/SECURITY-OVERVIEW.md` (agent trust: the new package and its guards; known limits; "Not exercised"; verify table), `docs/USER-GUIDE.md`, `docs/INSTALL.md` (per-type local note; audit policy prerequisites), `ARCHITECTURE.md`, `AGENTS.md` (invariant 13: the six procedure names and `internal/winevt`; roadmap), `CLAUDE.md` (17 types; `directory-tokens.ts`; sensor guard sentence), `README.md` (counts), `CHANGELOG.md` (Unreleased paragraph, Added, Security, upgrade note 51 only if an upgrade needs action)

Must say: what each event means and its limits (4769 is logged for every service ticket: only the decoy's SPN is reported; a Kerberoast with AES is still reported, `weak_etype` marks RC4); the audit policy the domain controllers need ("Audit Kerberos Authentication Service", "Audit Kerberos Service Ticket Operations", "Audit Logon": success and failure) and that without it nothing is logged and nothing is reported; the agent must run on every domain controller that can answer (an event is logged only on the DC that handled the request); the script is read and run by the operator, sets a password nobody knows, and the remove script deletes only the object whose GUID and name both match; a successful logon is `high`, not `critical`, and why; 4776, 4662, 5136 and LDAP reconnaissance are not covered; the sensor reads every 4624/4769 on the controller (cost not measured on a real DC). "Not exercised": no domain controller, no domain, no run of either script against a directory, no Kerberos event from a real KDC (fixtures are written from Microsoft's documentation), event volume on a real controller; what the Windows hand test did cover.

- [ ] Steps: write → check every sentence against code (list them in the report) → `scripts/ci/check-identifiers.sh`, link check, gitleaks → commit by path.
