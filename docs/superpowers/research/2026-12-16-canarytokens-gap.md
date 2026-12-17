# Thinkst Canarytokens and f0_hpot — research handoff

**Baseline** 16 December 2026 · f0_hpot `d3e600d` · product and engineering planning

Track current priorities and delivery in the [coverage tracker](coverage-tracker.md).

## Decision for the next session

Start with the accuracy of Guided setup. A person who expects an Excel open alert can miss an incident if the workbook only reports a click. Two more names make it easy to assume process execution or site impersonation was observed. Fix these expectations before adding new catalog entries. Then evaluate developer, cloud and identity coverage against the target organization's actual estate.

This document records a comparison and a proposed backlog. It grants no authorization to implement, test on live systems, contact customers or deploy. For an organization rolling out the shipped version, use the [deployment guide](../../enterprise-deployment.md).

## What was compared

The unit is a documented decoy capability and the event it observes. A management endpoint, transport, integration or sensor can support a token without being an additional token type. The comparison covers Canarytokens. A comparison of the entire commercial Canary appliance platform would require separate research.

| Evidence set | Entries | Match | Partial | Different | Missing |
|---|---:|---:|---:|---:|---:|
| Public guide | 32 | 8 | 4 | 2 | 18 |
| Commercial API example after normalization | 30 | 8 | 4 | 2 | 16 |
| Combined evidence including support articles | 43 | 9 | 4 | 2 | 28 |

- The [public guide](https://docs.canarytokens.org/guide/) lists examples. The [commercial API example](https://docs.canary.tools/canarytokens/actions.html) lists 32 kind identifiers. Fold `autoreg-google-docs` and `autoreg-google-sheets` into the corresponding Google editors. The two lists share 21 capabilities.
- [Support articles](https://help.canary.tools/hc/en-gb/sections/360001772417-Canarytokens?page=1) add API Bearer and Browser Cookie beyond that union. Fake SAML IdP and CrowdStrike are already in the public guide. Count standalone S3 monitoring separately from multi-resource AWS provisioning. Count Word and Excel macro variants separately, as the API does.
- The rows are a dated inventory of public evidence. Availability, licensing, quotas, region, token defaults and the exact list returned by a particular console remain unverified. A blank source column means absent from that example only. No live competitor environment was tested.
- The [f0 registry](../../../packages/tokens-core/src/registry.ts), [shared enum](../../../packages/shared/src/token.ts), [creation catalog](../../../apps/web/src/lib/token-types.ts) and [operator reference](../../TOKEN-TYPES.md) describe 17 types. Fifteen appear in this crosswalk. The remaining two are `sql_injection` and `honeypot`, a decoy web endpoint and a sensor reference respectively.
- A **Match** shares the core observed event. **Partial** indicates an adjacent detection with material differences in trigger, artifact or provisioning. **Different** flags a look-alike name with a different event. **Missing** means no dedicated equivalent found. The 13 matches plus partials represent 30.2% of this inventory. This fraction cannot predict security effectiveness, prevalence, or detection rates.

## Close the expectation gaps first

| Existing type | User-facing change | Acceptance evidence |
|---|---|---|
| `excel_doc` | Label it as a workbook link. Correct the ambiguous summary in TOKEN-TYPES and any catalog copy. | Open without following the link, then separately follow it. Record network requests and distinguish previews from user actions. |
| `sensitive_cmd` | Propose **Decoy Command Output**. Explain what a page fetch proves. | A request creates a page event. The UI makes no Windows execution claim. |
| `cloned_website` | Propose **Decoy Website**. Explain that f0 hosts a copy. | A visit creates a hosted-page event. No claim that an unrelated domain copied anything. |
| `pdf_doc` and `word_doc` | Distinguish a viewer request, a user click and an endpoint read. | Capture app version, platform, network, policy, prompts, controls and incident IDs. Mark blocked or unobservable actions as such. |
| `aws_keys` and `azure_config` | State tenant ownership, required permissions, provisioning, cost and cleanup before creation. | Distinguish created, armed and verified. Demonstrate a verified provider event in an approved fixture and document the limits of fixture testing. |

Keep machine IDs, saved records, templates, API and MCP compatibility intact for copy-only changes. Trace the actual [document generators](../../../packages/tokens-core/src/document-tokens.ts), [PDF and clone rules](../../../packages/tokens-core/src/pdf-clone-tokens.ts), [network rules](../../../packages/tokens-core/src/network-tokens.ts) and [cloud trust boundary](../../cloud-trust.md). Do not infer native application results from a direct request to an artifact URL.

## Capability register

Each name links to Thinkst documentation. The public column indicates guide inclusion. The API column records a kind in the published commercial example. A dash does not establish absence from a paid tenant.

| Capability | Assessment | f0 type | Public | API kind | Evidence and limitation |
|---|---|---|---|---|---|
| [DNS](https://docs.canarytokens.org/guide/dns-token) | Match | `dns` | Yes | `dns` | DNS lookup on a unique name. Resolver caching affects repeat events. |
| [HTTP](https://docs.canarytokens.org/guide/http-token) | Match | `web_bug` | Yes | `http` | A request to the generated pixel URL. Automated fetches can also trigger it. |
| [Web Image](https://docs.canarytokens.org/guide/web-image-token) | Match | `custom_image` | Yes | `web-image` | Request for an operator-supplied image. |
| [QR Code](https://docs.canarytokens.org/guide/qr-code-token) | Match | `qr_code` | Yes | `qr-code` | Fetching the encoded URL triggers detection. Thinkst also offers redirect options. |
| [Fast Redirect](https://docs.canarytokens.org/guide/fast-redirect-token) | Match | `fast_redirect` | Yes | `fast-redirect` | A link records a request and redirects the browser. |
| [Unique email address](https://docs.canarytokens.org/guide/unique-email-token) | Match | `email` | Yes | — | Inbound mail to a unique address requires working SMTP routing. A delegated token zone can use implicit MX. |
| [Windows Directory](https://docs.canarytokens.org/guide/windows-directory-token) | Match | `windows_folder` | Yes | `windows-dir` | Folder browsing can cause a DNS lookup for the icon. Explorer behavior matters. |
| [MS Word](https://docs.canarytokens.org/guide/ms-word-token) | Match | `word_doc` | Yes | `doc-msword` | A linked image can load on document open. External content policy affects reliability. |
| [Active Directory Login](https://help.canary.tools/hc/en-gb/articles/11856126550557-Active-Directory-Login-Canarytoken) | Match | `ad_account` | — | `active-directory-login` | Detect use of a watched AD identity. f0 uses a real decoy account and a domain controller agent. |
| [MS Excel](https://docs.canarytokens.org/guide/ms-excel-token) | Partial | `excel_doc` | Yes | `doc-msexcel` | Thinkst targets workbook open. f0 requires following a hyperlink. A click does not measure opens. |
| [Adobe PDF](https://docs.canarytokens.org/guide/adobe-pdf-token) | Partial | `pdf_doc` | Yes | `pdf-acrobat-reader` | Thinkst documents DNS on open. f0 uses an HTTP open action or explicit link. Viewer behavior differs. |
| [AWS API Keys](https://docs.canarytokens.org/guide/aws-keys-token) | Partial | `aws_keys` | Yes | `aws-id` | Both detect key use. f0 requires the operator’s AWS account, Terraform and event delivery. Thinkst supplies hosted credentials. |
| [Azure Login Certificate](https://docs.canarytokens.org/guide/azure-login-certificate-token) | Partial | `azure_config` | Yes | `azure-id` | f0 detects service principal secret use in an operator tenant. Thinkst supplies a certificate and configuration. |
| [Sensitive Command](https://docs.canarytokens.org/guide/sensitive-cmd-token) | Different | `sensitive_cmd` | Yes | `sensitive-cmd` | Thinkst observes execution on Windows. f0 records a request for a decoy output page. |
| [Cloned Website](https://docs.canarytokens.org/guide/cloned-web-token) | Different | `cloned_website` | Yes | `cloned-web` | Thinkst detects copied content on an unexpected domain. f0 hosts a copy and alerts on visits. |
| [CSS Cloned Website](https://docs.canarytokens.org/guide/css-cloned-site-token) | Missing | — | Yes | `cloned-css` | Detect a stylesheet loaded from an unexpected site. |
| [Azure Entra ID login token](https://docs.canarytokens.org/guide/entraid-token) | Missing | — | Yes | `azure-entra-login` | Detect a sign-in page served from an unexpected origin via tenant branding. Separate from cloud key use. |
| [Fake IdP SAML App](https://docs.canarytokens.org/guide/idp-app-token) | Missing | — | Yes | — | Detect an unexpected launch of a decoy application in an identity portal. |
| [API Bearer](https://help.canary.tools/hc/en-gb/articles/41370290048541-How-do-I-create-an-API-Bearer-Canarytoken) | Missing | — | — | — | Detect use of a decoy API bearer credential. Console access keys provide real access and are unsuitable. |
| [Browser Cookie](https://help.canary.tools/hc/en-gb/articles/37224645211293-How-do-I-create-a-Browser-Cookie-Canarytoken) | Missing | — | — | — | Detect use of a decoy browser cookie. |
| [MCP Configuration](https://docs.canarytokens.org/guide/mcp-token) | Missing | — | Yes | — | Detect a client connection or tool request to a decoy MCP service. f0’s management MCP is a real integration. |
| [Kubeconfig Token](https://docs.canarytokens.org/guide/kubeconfig-token) | Missing | — | Yes | — | Detect use of a decoy Kubernetes configuration. |
| [CrowdStrike Client Credential](https://docs.canarytokens.org/guide/crowdstrike-cc-token) | Missing | — | Yes | — | Detect use of a decoy Falcon API credential. |
| [Slack API key](https://help.canary.tools/hc/en-gb/articles/10905485310109-Canarytoken-Overview-and-Use-Cases) | Missing | — | — | `slack-api` | Detect Slack decoy credential use. Outgoing Slack notifications cover a different use case. |
| [WireGuard](https://docs.canarytokens.org/guide/wireguard-token) | Missing | — | Yes | `wireguard` | Detect use of a decoy VPN profile. |
| [AWS S3 Bucket](https://help.canary.tools/hc/en-gb/articles/10905485310109-Canarytoken-Overview-and-Use-Cases) | Missing | — | — | `aws-s3` | Monitor access to a chosen bucket. Counted separately from generating multiple decoy resources. |
| [AWS Infrastructure](https://docs.canarytokens.org/guide/aws-infra-token) | Missing | — | Yes | — | Generate and monitor a decoy AWS estate spanning multiple resource types, including S3. |
| [MySQL Dump](https://docs.canarytokens.org/guide/mysql-dump-token) | Missing | — | Yes | `mysql-dump` | Detect restoration of a database dump. |
| [SQL Server](https://docs.canarytokens.org/guide/sql-server-token) | Missing | — | Yes | — | Detect operations on a monitored table. f0 sql_injection observes requests to a decoy web endpoint. |
| [Network Folder](https://docs.canarytokens.org/guide/network-folder-token) | Missing | — | Yes | — | Detect mapped drive access. f0 SMB sensors see connections to a decoy service and file_watch observes individual files. |
| [Google Docs](https://help.canary.tools/hc/en-gb/articles/10905485310109-Canarytoken-Overview-and-Use-Cases) | Missing | — | — | `google-docs` | Detect access to a cloud document. |
| [Google Sheets](https://help.canary.tools/hc/en-gb/articles/10905485310109-Canarytoken-Overview-and-Use-Cases) | Missing | — | — | `google-sheets` | Detect access to a cloud spreadsheet. |
| [Office 365 Mail Bug](https://help.canary.tools/hc/en-gb/articles/10905485310109-Canarytoken-Overview-and-Use-Cases) | Missing | — | — | `office365mail` | Plant and track a link in a Microsoft mailbox. Inbound email detection is a separate event. |
| [Gmail](https://help.canary.tools/hc/en-gb/articles/10905485310109-Canarytoken-Overview-and-Use-Cases) | Missing | — | — | `gmail` | Plant and track a link in a Gmail mailbox. |
| [MS Word Macro](https://help.canary.tools/hc/en-gb/articles/10905485310109-Canarytoken-Overview-and-Use-Cases) | Missing | — | — | `msword-macro` | No dedicated macro-enabled Word format. |
| [MS Excel Macro](https://help.canary.tools/hc/en-gb/articles/10905485310109-Canarytoken-Overview-and-Use-Cases) | Missing | — | — | `msexcel-macro` | No dedicated macro-enabled Excel format. |
| [Slow Redirect](https://docs.canarytokens.org/guide/slow-redirect-token) | Missing | — | Yes | `slow-redirect` | No dedicated delayed redirect with additional browser context. |
| [SVG](https://docs.canarytokens.org/guide/svg-token) | Missing | — | Yes | — | No generated SVG with an external resource to signal rendering. |
| [SVN](https://docs.canarytokens.org/guide/svn-token) | Missing | — | Yes | — | No dedicated repository checkout signal. |
| [Fake App](https://docs.canarytokens.org/guide/fake-app-token) | Missing | — | Yes | `pwa` | No installable decoy web application that reports launches. |
| [Custom EXE](https://docs.canarytokens.org/guide/custom-exe-token) | Missing | — | Yes | `signed-exe` | No binary signing and execution signal. |
| [Credit Card](https://docs.canarytokens.org/guide/credit-card-token) | Missing | — | Yes | `credit-card` | No payment transaction alerting for a decoy card. |
| [Log4shell](https://docs.canarytokens.org/guide/log4shell-token) | Missing | — | Yes | — | No dedicated Log4j-specific token. A generic DNS token is a different product capability. |

## Proposed sequencing

These priorities are judgments. Reorder them using the number of exposed assets, business impact, attainable detection quality, provider dependency, implementation cost and ability to remove the decoy. Ask owners what they would do on the first alert. Defer a candidate without a credible response.

| Wave | Work | Dependencies and exit decision |
|---|---|---|
| A · Confidence | Fix the six rows above, add catalog search, categories, prerequisites, detection wording and validation history. Improve QR option clarity. | Test quick form and Guided setup on phones, keyboard and desktop. Readers should predict exactly what event each card can report. |
| B · Infrastructure | Evaluate API Bearer, kubeconfig, MCP configuration, network folder, S3 and SVG. | Prioritize the first three where developer or AI assets are material. Require isolation from production credentials, management APIs and real clusters. Include an explicit data handling review. |
| C · Identity and cloud | Evaluate Entra branding, SAML application, Microsoft 365, copied-site monitoring including CSS, AWS infrastructure and SQL Server. | Obtain tenant owner approval, establish provider limits and costs, minimize permissions, document expected automation and demonstrate removal. |
| D · Selective integrations | Assess Google editors, Gmail, Slack, CrowdStrike, WireGuard, MySQL dumps and browser cookies. | Demand a named use case, a supported provider relationship, test environment and reliable attribution before scheduling. |
| Hold | Macro formats, binary signaling, payment cards, SVN, slow redirect, PWA and Log4Shell. | Revisit only for a specific business need and after security, privacy and maintenance review. Never require weakened client protections. |

### Product choices to preserve

- Keep management MCP, real console keys and service credentials out of decoys. A management integration is not evidence of deception coverage. The [MCP configuration reference](https://docs.canarytokens.org/guide/mcp-token) distinguishes a connection from tool use.
- Maintain the distinction between sensor contact, attempted access, likely association and verified use. Preserve [credential handling](../../credentials.md), [breadcrumb attribution](../../breadcrumb-trust.md) and critical severity rules. An unfamiliar high-value token does not automatically merit critical severity.
- Preserve self-hosted operation. State when a provider account, reachable callback or agent is required. Allow administrators to understand what leaves their environment. Avoid silently introducing vendor dependencies.
- Keep agent-managed placement, read-only decoy services, breadcrumb attribution, coverage, triage, audit and reports in the evaluation. They are f0 strengths outside the token count. They do not establish superiority to another full platform.

### Suggested catalog card

For each type show the observed event, a plain-language non-trigger, compatible clients, required connectivity, agent or provider dependency, security impact, owner, verification procedure and removal path. Separate capability test results by app and platform from the last successful validation of an individual placement. Unknown should remain visible. Preserve **Quick form** for frequent users.

## Engineering checklist for one selected item

1. Read the current repository instructions and architecture. Compare HEAD with the baseline and list changes to the enum, registry, agent, gateway, console and docs. Check existing issues and PRs before opening work.
2. Write a one-page decision with owner, user story, exact trigger, exclusions, trust assumptions, dependencies, data collected, retention, expected volume, failure modes and removal. Specify what rules out a false positive. Define measurable stop conditions.
3. For a new type, start with shared validation, artifact contract and registry tests. Review the gateway path, size bounds, event redaction, secret storage, agent ownership and authorization. Treat scope changes as separate design decisions. Preserve the no-execution and create-only invariants.
4. Check role permissions, audit coverage, API schema and examples, MCP exposure, console flow, alert rendering, coverage and operator docs. Follow [the repository rules](../../../AGENTS.md) for OpenAPI regeneration and frontend tests.
5. Run positive and negative controls, duplicates, ordinary scanning, offline delivery, permission denial, redaction, expiry and cleanup. Use disposable systems. Record raw event counts separately from notifications and verify no live secrets in logs, reports or examples.
6. Record the tested revision, supported platforms, unresolved limitations and rollback procedure. Have a second reviewer compare displayed claims with actual events. Follow current release instructions for CI and deployment.

## Refresh and handoff

Run these read-only checks from the repository root. If a shallow checkout lacks the baseline, use the recorded commit link or fetch the necessary history.

```sh
git status --short --branch
git rev-parse HEAD
git diff --stat d3e600d..HEAD -- packages/tokens-core packages/shared apps/web/src apps/gateway apps/api agent docs
```

Revisit the linked guide, commercial API example and support index. If an authorized commercial console is available, record its kind list separately with date and plan. Preserve aliases and explain any change to the denominator. Keep one row per capability, add the exact source, and recompute the three totals. Mark retired, newly documented and unverified features separately. Keep the dated snapshot for comparison.

**Suggested next-session prompt**

> Read the dated Canarytokens research handoff and current AGENTS.md. Reconcile the registry and evidence with HEAD. Start with the Wave A discrepancy table. Propose the smallest backward-compatible copy and test changes and identify any decisions requiring organization-specific input. Keep proposed future features separate from shipped behavior.

**Open questions** include whether production customers need hosted cloud credentials, which identity provider matters most, which native document clients have current test evidence, and what incident volume the on-call team can support. The research alone cannot settle these.
