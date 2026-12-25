# Place tokens and manage scanner noise

Use this procedure after [installing the service and verifying alert delivery](enterprise-deployment.md). Operators manage placements and suppressions. Analysts investigate events. Coordinate changes with asset owners and vulnerability management.

## Build a placement register

Choose a place that an unauthorized visitor could encounter but ordinary work rarely touches. Ask the owner to walk through search indexing, file previews, backups, onboarding, vulnerability scans and disaster recovery first. Keep the first pilot small enough that someone can investigate every event.

1. List priority zones from the asset inventory. Include user endpoints, file services, application systems, identity, cloud and administrative networks where permitted. Include remote users and networks with restricted egress.
2. Give each placement a unique token. Separate production from validation and avoid reusing a single URL across unrelated shares. Record each copy of an artifact and its removal owner. A token copied into a template or image can create a fleet of indistinguishable hits.
3. Set **owner**, **placement**, **tags** and **review date** in the creation dialog or the token's **Organisation** card. Anyone with read access can see these fields. Use asset aliases, synthetic content and an inventory reference. Keep exact sensitive paths in a separate restricted record.
4. Use consistent tags such as `env-prod`, `zone-finance`, `site-west`, `wave-01` and `validation`. Check channel and suppression filters before changing a tag. A tag can change who is alerted.
5. Track the last verified date, test evidence, quiet periods, expected automation and cleanup ticket in your change system. Treat a placement as unverified until its intended client has produced an incident and the right team has received it.

| Example register field | Example value |
|---|---|
| Placement ID, owner and zone | FIN-07 · Finance IT · west file services |
| Type and location | Word Document · restricted archive · inventory entry 281 |
| Expected signal | Linked resource requested by an approved Word build |
| Routine readers | Nightly backup, search indexer, monthly DLP review |
| Validation and response | Test case FIN-07-A · SOC queue · incident record in restricted register |
| Next action | Review after endpoint policy changes or within 90 days, whichever is sooner |

An illustration for a 200-endpoint organization could start with two representative endpoints per supported OS, two quiet share locations, one application archive, one isolated sensor host per participating segment and one independent validation token. Choose these from actual business exposure. Count **verified zones and workflows**, not a target number of tokens per employee.

## Choose the event you need

These placement suggestions cover 17 of the [21 shipped types](TOKEN-TYPES.md). For `mcp_config`, `api_bearer`, `kubeconfig` and `audit_watch`, see the [token playbook](playbook.md). Verify each proposed action against the actual client and gateway. Never infer a human identity from a request alone.

| Type | Suggested location | What to verify |
|---|---|---|
| `web_bug` | Restricted, otherwise unused internal reference page | The pixel request reaches the gateway. Page previews may fetch it. |
| `custom_image` | Synthetic archival page with an approved image | Upload the image after creation. Caches and image proxies can hide repeat views or the original client. |
| `dns` | Inert example configuration in a controlled archive | A unique hostname resolves through the intended network. Expect a recursive resolver or security service as source. |
| `email` | Retired contact entry in a synthetic record | A controlled incoming message reaches the token address. Mail sent by the alert channel tests a different path. |
| `windows_folder` | Dedicated unused folder on an approved Windows share | Explorer can request the icon hostname. Test DNS egress and icon behavior without relaxing SMB policy. |
| `fast_redirect` | Restricted reference link to an approved benign destination | Opening the link reaches the gateway and leads to the intended destination. Check automatic URL inspection. |
| `qr_code` | Controlled inventory label in an approved storage area | The encoded URL must be fetched. Reading the code offline may do nothing. Log where printed copies went. |
| `word_doc` | Synthetic archive on a restricted share | Word must request a linked image. Record app build, protected view, download origin and external content policy. |
| `excel_doc` | Inactive workbook with a reference link | Opening alone is insufficient. Test the deliberate link action separately. |
| `pdf_doc` | Archived procedure outside normal circulation | Compare reader open, explicit link and preview behavior. Some readers ignore or prompt for remote actions. |
| `sensitive_cmd` | Reference to a simulated output page in a retired runbook | The event proves an HTTP request. It cannot establish process execution. |
| `cloned_website` | Approved, synthetic, isolated copy of an owned page | Creation fetches a target. Visits to the hosted copy generate signals. This does not monitor third-party impersonation. |
| `sql_injection` | Owned, isolated decoy web service | Validate only the documented decoy endpoint using a controlled fixture. No production database query visibility is implied. |
| `aws_keys` | Dedicated, restricted cloud exercise environment | Apply and review the Terraform plan, arm the token and verify CloudTrail and EventBridge delivery. Track cost and teardown. |
| `azure_config` | Separate approved cloud exercise tenant or scope | Verify the decoy service principal, arming and Azure Monitor delivery. A generic HTTP request is insufficient proof. |
| `ad_account` | Dedicated, reviewed directory decoy scope | Directory owner runs the reviewed setup. Check audit policy and an approved Windows sensor on every relevant domain controller. |
| `honeypot` | Agent sensor on an isolated host | Normally created by saving the sensor. Verify the actual listener and its bound report. The reference alone has no trigger. |

For an endpoint without permitted external callbacks, test an approved internal agent path. Record a remaining blind spot if neither path is supported. Keep endpoint protections, link scanning, protected view and signed SMB requirements intact. Use [application-specific behavior](documents.md) and [trigger rules](trigger-rules.md) when explaining failures.

## Place agents and breadcrumbs safely

1. Choose a dedicated host in the segment where unexpected contact matters. Document the reachable interfaces, existing listeners, allowed client ranges and egress to the console. Avoid placing decoy services on a production host that already owns the port. Restrict inbound reach as narrowly as the test permits.
2. Follow [package installation](packages.md) and [enrollment](enrollment.md). Use a managed enrollment token with approval enabled. Verify the expected host through inventory before approval. Remove unused enrollment access when the cohort finishes.
3. Start one [sensor](sensors.md) at a time. Verify the next heartbeat, the listener's reported state and a controlled connection from an approved client. Check **Incidents** for the intended agent and token. Repeat from a separate segment where policy allows. A heartbeat proves agent contact only.
4. For SSH, SMB, RDP and HTTP login emulation, serve synthetic data only. SMB can expose configured files to guests. Verify client negotiation in advance. Record an unsupported client if signing or encryption policy blocks it. See [service limits](limits.md).
5. Test [file watch](AGENT-GUIDE.md) with the real filesystem and access-time policy. On many Windows systems reads do not advance the timestamp. The planted credential sensor probes for this limitation. File watch does not. Keep file-read evidence separate from subsequent credential use.
6. For a [breadcrumb](breadcrumbs.md), distinguish the planting host from the receiving sensor. Record both, validate attribution with an approved disposable example and check the expected owner. Never use a production password. Verify [host-write status](host-files.md) before considering a deployment successful.

Real cloud and directory resources need named provider owners. Require least privilege, no operational roles or production dependencies, an inventory and a tested removal plan. Review [cloud trust](cloud-trust.md), [directory trust](directory-trust.md) and [Windows audit requirements](winlog.md). Keep any setup secrets out of source control and tickets.

## Run a scanner pilot

A scanner hit may be an accurate detection of authorized automation. A scanner address can also be shared, misclassified or compromised. Preserve the underlying evidence. [Thinkst documents scanner alerts](https://help.canary.tools/hc/en-gb/articles/36283101739421-Vulnerability-scanner-alerts). In f0_hpot the first step is to label a source and observe it.

### Before the first scheduled scan

1. Obtain the change ID, owner, authenticated or unauthenticated mode, target groups, engine addresses, actual egress addresses, UTC start and end, concurrency, stop contact and expected checks. Include cloud engines and IPv6. Ask for the scan job log after completion.
2. Identify the address that f0 actually sees. A gateway may see a proxy, resolver, NAT or link checker. An agent may see an internal engine directly. In **Sources → Add network**, label verified addresses. A label adds context only.
3. Select a small authorized cohort with a validation token outside any proposed suppression. Keep alerts active. Record baseline hit rate, queue depth, CPU, memory, disk latency, channel backlog and end-to-end notification time.
4. Ask the scanner owner to use an approved low-concurrency profile in the pilot. Increase one dimension at a time. [Tenable's scan settings](https://docs.tenable.com/nessus/Content/AdvancedScanSettings.htm) illustrate separate host, check and TCP session controls. Use your product's equivalent. Keep the underlying hosts and management services within the vulnerability program.
5. Compare results with the job log. Record expected token types, observed sources, timing, volume, repeated connections and endpoint load. Independently trigger the control during the scan. Stop the test if events drop, the control misses its target, a client degrades or the scan leaves approved scope.

### Choose a response to noise

| Observation | Operating decision |
|---|---|
| Few expected events | Label and annotate. Keep alerting unchanged. |
| Repeated hits from one verified source | Check [throttling and digests](throttle.md) before changing policy. A digest reduces notifications while incidents continue accumulating. |
| Predictable high volume from a dedicated engine | Consider a short suppression limited to the verified source and affected token set. Maintain independent control alerts. |
| Shared NAT, DNS resolver, proxy, variable SaaS egress or uncertain identity | Keep detection and paging active. Correlate upstream logs, reconsider placement or route routine events to a staffed queue with a separate critical path. |
| Load threatens service health | Reduce scanner concurrency or stagger authorized jobs. Suppression does not remove ingestion, storage or grouping work. |
| Apparent vulnerability on an emulated service | Confirm the owning process and affected component with the host owner. Keep real OS, libraries and control plane findings open until independently resolved. Document any narrow finding exception with expiry. |
| A verified credential use, unexpected protocol, new location or activity outside the approved window | Escalate immediately. Retain evidence and involve the scanner owner. |

### Example of a bounded suppression

An engine at the documentation address `192.0.2.24` scans a small sensor cohort on Wednesday from 02:00 to 02:30 UTC. The engine has dedicated egress. Its scheduled contact with those listeners was confirmed on an earlier run.

1. Have an operator check that tag `scan-wave-a` identifies exactly the intended sensor tokens. Verify every matching token, including any that share bindings. Ensure at least one staffed channel receives system alerts.
2. Choose **Sources → New suppression**. Use `192.0.2.24/32`, the single cohort tag, the actual dated window and a reason such as `CHG-1842 approved scan, network operations`. Confirm the displayed timezone. Prefer a single host, including /128 for dedicated IPv6.
3. Verify the audit entry and system notification. During the scan, confirm expected instances are marked suppressed in **Incidents**. Validate an independent out-of-scope event still alerts. Keep test credentials out of the production scan.
4. End the suppression when scanning finishes. Verify expiry and delivery with a fresh authorized control on the affected path. Review and acknowledge the recorded events. Attach counts and exceptions to the change. Reapprove future windows.

[Suppression limits](sources.md) allow networks no wider than /16 for IPv4 or /48 for IPv6, starts up to 30 days ahead and durations up to 90 days. These are maximums. Suppressed incidents remain recorded and grouped and do not enter the throttle. Critical incidents bypass suppression. Channel routing, throttling and receiver health still determine actual delivery.

### Other automated readers

| Source | How to distinguish it |
|---|---|
| Email protection, chat previews and URL inspection | Compare delivery, preview and click timestamps with provider logs. [Microsoft Safe Links](https://learn.microsoft.com/en-us/defender-office-365/safe-links-about) can examine URLs during mail processing and at click time. |
| EDR, antivirus, DLP and secret scanners | Compare the event with the product's scheduled job and verification logs. Investigate a verified decoy key use even if it coincides with scanning. |
| Backup, restore, search indexing and sync | Compare read times and service accounts with job history. A copied file can trigger from its new location long after backup. |
| Monitoring and asset discovery | Identify health probes, discovery ranges and polling intervals. Agree on a dedicated service health check instead of polling planted artifacts. |

Repeat this review after scanner engine changes, network redesigns, any rule change, and a representative weekend or month-end cycle. Continue with [capacity, operations and recovery](deployment-operations.md).
