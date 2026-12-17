# Deception coverage tracker

The [dated comparison](2026-12-16-canarytokens-gap.md#capability-register) records the baseline at `c3690d0`. Nine of 43 events matched, four overlapped, two had different semantics and 28 were missing. The registry then had 17 types.

## Phase 7 results · 2026-12-16

[PR #81](https://github.com/ubercylon8/f0_hpot/pull/81) brings the registry to 19 types. C19 and C21 cover two previously missing events. C30 remains partial. The retrieval document uses an existing Web Bug. Count each event once.

- **7.0** corrected three labels and the [operator guide](../../playbook.md). The [browser suite](../../../scripts/e2e/tokens-ui.mjs) passed 28 checks on a seeded, isolated stack. AWS and Azure ran the HTTP-origin refusal path.
- **7.1 and 7.2** added [MCP Configuration and API Bearer](../../../packages/tokens-core/src/developer-tokens.ts). Run `node scripts/e2e/developer.mjs` after the workspace build. MCP SDK 1.32.2 exercised initialization, listing and a simulated call. The [gateway tests](../../../apps/gateway/src/developer.test.ts) cover input limits and privacy. The integration test checks wrong and matching markers, event redaction, console refusal and pause. Windows 11 and Debian curl clients repeated the HTTP cases through temporary SSH loopback forwards to the test gateway. The API ran in memory. No live AI provider was used.
- **7.3** added a Markdown retrieval fixture and JSON client settings. Chromium verified the document download and unique link. A fetch produced a medium incident. Production indexing behavior and background noise remain unmeasured.
- **7.4** added an SMB preset. Chromium verified saving Inventory on port 445. Windows and Debian ran the sensor's SMB2 tests. `node scripts/e2e/honeypots.mjs 2` verified listing, reading and refused writes using smbclient in a private local network namespace. Native drive mapping and monitoring of existing shares remain outside this evidence.

## Phases 8–11 · phase-8-11-coverage

The registry now has 21 types. C22 adds one covered event. The eight audit sources share one token type. Their [fixture tests](../../../packages/shared/src/watch.test.ts) verify record matching only. See the [operator guide](../../playbook.md#import-audit-activity).

- **8** Guided deployment, configurable discovery severity, source correlation and verification history. TypeScript MCP 1.32.2 and Python MCP 2.3.0 each initialized, listed and called a simulated tool. The [client matrix](../../../scripts/e2e/client-matrix.mjs) separated SQLite FTS5 indexing and retrieval from an explicit link fetch. Measure real assistant startup and notification volume in the pilot.
- **9** Local Kubernetes Python 37.0.3 used a generated configuration over TLS. Windows 11 and Debian repeated the gateway cases via curl. The isolated SMB test and seven cloud fixture checks passed. Templates and verification support operator-managed deployment. Native drive mapping, S3 delivery and provider provisioning remain unverified.
- **10** Entra user and SAML app sign-ins, Microsoft 365 files, Google Drive and Slack file activity use operator-supplied exports. No live tenant validated. These leave C17, C24 and C33 open. No cloned login, Slack API key or mail-open coverage claimed.
- **11** Search, prerequisites, recent results and coverage reporting passed 29 browser checks plus a narrow keyboard smoke test. LibreOffice 26.8.3.1 headless Writer and Calc conversion and pdftotext 26.11.0 extraction produced no fetch. Desktop Office and interactive PDF behavior remain open.

## Next decisions

Run the assistant pilot and verify successful share access and mapped-drive presence separately in a Windows lab. Assign an owner and cleanup plan before each live export trial.

## First AI pilot

Give one team a unique, removable remote MCP configuration per test workspace. Keep it separate from management MCP, real credentials and production tools. Offer a harmless simulated tool with a fixed response. Never execute inputs. Retain only placement ID, time, event stage and an allowlisted tool identifier for the pilot. Exclude prompts, arguments, headers and raw bodies from storage, logs, alerts and management MCP output.

| Observation | Operator response |
|---|---|
| Generic URL fetch | Treat as a probe. Check for scanners. |
| Initialization or tool listing | Group repeated discovery by placement. Check whether the client connects automatically. |
| Simulated tool call requested | Investigate the workspace and correlate with authorized activity. The request alone establishes neither human intent nor successful execution. |

Before a production rollout, record client versions and compare an unused configuration, startup, discovery, explicit invocation, repeated requests and removal in two representative clients. Verify event grouping, redaction and retirement end to end. Record unexpected notifications per workspace per day and have the responder agree on a tolerable rate. If startup alone produces call alerts, revise the alert policy before rollout.

## Product work outside the comparison

| ID | State | Exit evidence |
|---|---|---|
| UX1 | Covered | 2026-12-16 · Commit `ed93f9a`. [Console tests](../../../apps/web/src/pages/creation.test.ts), [request tests](../../../packages/tokens-core/src/registry.test.ts) and [playbook](../../playbook.md) cover Excel Workbook Link, Decoy Command Output and Decoy Website. IDs unchanged. Native Excel behavior remains unverified. |
| UX2 | Partial | Headless conversion and extraction tested. Desktop applications pending. |
| UX3 | Partial | Cloud lifecycle and verification guidance added. Live provisioning pending. |
| UX4 | Covered | Search, prerequisites, checks and keyboard flow tested. |
| AI1 | In progress | MCP stages and redaction verified. Measure startup noise with pilot clients. |
| AI2 | Partial | FTS5 indexing and retrieval isolated from fetch. Production pilot pending. |
| AI3 | Covered | Synthetic client configuration verified at the decoy endpoint. Counted under C19. |

## Capability ledger

Keep the baseline fixed. Update state and evidence in the same change as delivery. Use Next, Planned, Deferred, Hold, In progress, Partial or Covered. For new coverage record the date, PR or commit, positive and negative test evidence, operator guide and remaining limits. Reopen regressions. Baseline coverage follows the source review alone. A wording fix closes UX1 and leaves the corresponding detection gap open.

| ID | Capability | Baseline | State | Evidence or dependency |
|---|---|---|---|---|
| C01 | DNS | Match | Covered | `dns` |
| C02 | HTTP | Match | Covered | `web_bug` |
| C03 | Web Image | Match | Covered | `custom_image` |
| C04 | QR Code | Match | Covered | `qr_code` |
| C05 | Fast Redirect | Match | Covered | `fast_redirect` |
| C06 | Unique email address | Match | Covered | `email` |
| C07 | Windows Directory | Match | Covered | `windows_folder` |
| C08 | MS Word | Match | Covered | `word_doc` |
| C09 | Active Directory Login | Match | Covered | `ad_account` |
| C10 | MS Excel | Partial | Partial | `excel_doc` |
| C11 | Adobe PDF | Partial | Partial | `pdf_doc` |
| C12 | AWS API Keys | Partial | Partial | `aws_keys` |
| C13 | Azure Login Certificate | Partial | Partial | `azure_config` |
| C14 | Sensitive Command | Different | Deferred | `sensitive_cmd` |
| C15 | Cloned Website | Different | Deferred | `cloned_website` |
| C16 | CSS Cloned Website | Missing | Deferred | — |
| C17 | Azure Entra ID login token | Missing | Deferred | — |
| C18 | Fake IdP SAML App | Missing | Partial | Dedicated SAML app sign-in export only. |
| C19 | API Bearer | Missing | Covered | 7.2 · `api_bearer` only observes its own URL. |
| C20 | Browser Cookie | Missing | Deferred | — |
| C21 | MCP Configuration | Missing | Covered | 7.1 · `mcp_config` simulates one tool over HTTP. |
| C22 | Kubeconfig Token | Missing | Covered | 9 · Synthetic HTTPS endpoint and local SDK. |
| C23 | CrowdStrike Client Credential | Missing | Deferred | — |
| C24 | Slack API key | Missing | Deferred | — |
| C25 | WireGuard | Missing | Deferred | — |
| C26 | AWS S3 Bucket | Missing | Partial | CloudTrail GetObject export by bucket. |
| C27 | AWS Infrastructure | Missing | Deferred | — |
| C28 | MySQL Dump | Missing | Deferred | — |
| C29 | SQL Server | Missing | Deferred | — |
| C30 | Network Folder | Missing | Partial | SMB preset, 5140 access and connected drive snapshot fixtures. |
| C31 | Google Docs | Missing | Partial | Drive view or download export. |
| C32 | Google Sheets | Missing | Partial | Drive view or download export. |
| C33 | Office 365 Mail Bug | Missing | Deferred | — |
| C34 | Gmail | Missing | Deferred | — |
| C35 | MS Word Macro | Missing | Hold | — |
| C36 | MS Excel Macro | Missing | Hold | — |
| C37 | Slow Redirect | Missing | Hold | — |
| C38 | SVG | Missing | Deferred | — |
| C39 | SVN | Missing | Hold | — |
| C40 | Fake App | Missing | Hold | — |
| C41 | Custom EXE | Missing | Hold | — |
| C42 | Credit Card | Missing | Hold | — |
| C43 | Log4shell | Missing | Hold | — |

## Phase 12A · validation matrix · 2026-12-17

| Client | Empty profile | Configured discovery | Explicit invocation | Removed |
|---|---|---|---|---|
| Claude Code 2.1.351, mcp list | quiet | probe, initialize, tools_list | untested | quiet |
| Codex CLI 0.178.0, app-server status | quiet | probes, initialize, tools_list | operator tool_call, high | quiet |
| Local TypeScript SDK | quiet | initialize, tools_list | tool_call | paused token refused |
| Cursor, VS Code with Copilot, Claude Desktop | pending | pending | pending | pending |

Run `unshare -rnmu bash -c 'ip link set lo up && node scripts/e2e/assistants.mjs'` on Linux with the two CLI binaries in /usr/bin after building. Disposable profiles, short observation windows, no model or account. Neither discovery test triggered a call. Long idle periods and assistant-driven invocation remain unverified. Windows and Debian repeated the simulated HTTP call through loopback forwards and passed the new fixture check.

For a controlled test set F0_API_BASE_URL and F0_API_TOKEN (tokens:write), then run `node scripts/ops/verify.mjs TOKEN_ID tool_call high "lab v1" CHANNEL_ID`. Trigger once after the ready message. Use a unique token and client label per scenario. Substitute the exact event stage (or event kind when no stage exists) and severity. A 30-second poll compares new incidents and records fixture or missed. It flags loss of a previously successful check under the same label. Latency measures wall time from readiness to observation including operator delay. Clocks must agree. The last 200 token incidents and 100 channel deliveries bound the search. Without a channel, delivery is unchecked. Sent indicates pipeline success only. Keep the JSON output for comparison. A failed delivery exits nonzero independently of detection.

## Phase 12B · AI packs and investigations

On Tokens, expand AI packs and investigations. Choose a pack, owner and placement, review the types, then create. The random tag groups the writes. Keep that tag, inspect partial results before retrying and review any suppressions. Download individual files to the authorized test workspace. A Web Bug supplies the Markdown fixture. Retire each artifact and pause its token after testing.

Investigate an exact tag. The timeline uses current placement metadata and receipt times. Overlap requires separate tokens at one named placement within 15 minutes. It cannot identify an actor. Client claims are untrusted. Exported JSON includes addresses and client labels and should stay with the incident. The browser suite creates the workstation pack, triggers the simulated call and link and exports the timeline. The API retains its individual severity judgments.

## Phase 12C · collector and native lab evidence

The [collector runbook](../../../scripts/ops/README.md) covers a separate scheduled process, encrypted service credentials, restart checkpoints, bounded retries, minimal projections and credential rotation. Graph, Microsoft 365, Drive and Slack pagination and CloudTrail gzip intake passed with local fixtures. S3 requires an existing export delivery job. No provider credentials were used or tenant polling verified. Provider gaps stay partial.

- C30 now has Windows 11 evidence for a native nonpersistent mapping, enumeration, read, exporter snapshot and removal using an isolated current-user share. The mapping recovery test simulates a failed submit, restart, unchanged presence and reconnection. File Share auditing was disabled. No change to policy, 5140 live confirmation or reboot persistence test.
- UX2 remains partial. Windows Office 16.0.20625.20232 via noninteractive automation with macros disabled returned no document handle in Word and failed the Excel open. Neither proves a blocked fetch. Debian pdftotext 25.03.0 extracted the generated PDF. Interactive desktop sessions are outstanding.

## Phase 12D · campaigns and health

The [campaign runbook](../../../scripts/ops/README.md#campaigns) describes preview, explicit approval, the private journal, expiry scheduling, JSON and CSV results and retirement. The [health dashboard](../../coverage.md#detection-health) shows fleet files, bounded incident and delivery samples and locally imported collector snapshots.

Real Windows 11 and Debian agents connected to a disposable API over SSH loopback forwarding. Both refused the original destination inside the agent installation. With separate destinations both deployed MCP, synthetic API and Markdown artifacts, reported three active files, paused all tokens on retirement and removed all files. Both target directories were empty and active counts returned to zero. API tests cover changed files, unowned files, missing files, refusal and agent scoping. No production resources were provisioned.

Remaining evidence includes production assistant idle noise and client-driven invocation, Cursor, Copilot, Claude Desktop, provider tenants, Windows audit success, persistent mappings across reboot and interactive document viewers. Collector state is imported manually into Coverage. Campaign expiry requires the scheduled operator job.

A second Windows and Debian run edited the generated Markdown before retirement. Each agent preserved the edit, reported refusal and removed the other two files. An isolated Entra fixture reached the real API and local webhook worker. The check matched its own delivery and a subsequent missed check flagged regression.

## Phase 13.1 and 13.2 · onboarding and campaigns

[First campaign](../../coverage.md#first-campaign) connects readiness, scope preview, approval, delivery and verification. The browser suite exercises a generated Markdown file with an enrolled test agent and retirement. API coverage checks the immutable target, duplicate queue refusal, scheduled expiry, repeated runs and isolation from unrelated tagged tokens. Server scheduling applies to console placements. Phase 12 CLI journals remain independent. The 15-minute first-deployment goal still requires timing with a new operator.

## Phase 13.3 · AI client validation

[Client evidence](../../client-evidence.md) groups the latest 200 incidents per placement by action and connects checks by incident ID. Codex app-server emitted one simulated call under explicit operator control. Claude Code discovery stayed separate. SQLite full-text indexing and retrieval generated no callback until a deliberate fetch. Windows and Debian repeated initialization, listing, invocation and document requests through isolated HTTP fixtures. The browser suite checks a campaign document request before retirement. Desktop assistants, model-selected calls and long idle tests remain open.

## Phase 14 · guided production pilot

[Assessment](../../pilot.md) · [Placement plan](../../pilot-placements.md) · [Scorecard](../../pilot-scorecard.md) · [Reports](../../pilot-tracker.md)

Planning only. Keep the working register private. Lab checks through Phase 13.3 do not establish production coverage. Track the 14.1 readiness decision, 14.2 endpoint controls, 14.3 share and sensor evidence, 14.4 client comparisons and 14.5 closeout separately. C30 and AI retrieval remain partial until their specific objectives have supporting evidence. Add only sanitized aggregate findings here.
