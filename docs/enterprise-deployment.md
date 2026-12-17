# Deploy f0_hpot across an organization

Use this guide to go from an empty inventory to a monitored, recoverable deployment. It applies to the self-hosted Compose release reviewed on 16 December 2026. The rollout sizes, thresholds and review intervals below are suggested starting points. Measure them in your environment before adopting them.

1. **Security lead and infrastructure team** — agree on scope, install the service and verify delivery below.
2. **Asset owners and operators** — [choose placements and control scanner noise](placement-and-scanners.md).
3. **SOC and platform team** — [size the service, run acceptance tests and practice recovery](deployment-operations.md).

For a staged first rollout, use the [guided network pilot](pilot.md). It includes a readiness assessment, a placement plan and reports for each wave.

## Decide what should trigger an investigation

Begin with two or three business questions. For example, is someone using a retired share, touching an otherwise unused directory identity or retrieving a document outside an approved workflow? For each question, identify a place with no expected routine human use and a team that can explain every hit.

This follows the [MITRE D3FEND decoy object model](https://d3fend.mitre.org/technique/d3f%3ADecoyObject/). Keep decoys separate from operational dependencies. An unobserved event can reflect blocked egress or a quiet asset. Prove the signal before counting the placement.

| Decision | Record before planting |
|---|---|
| Authority and scope | Sponsor, approved tenants, zones, endpoint groups, exclusions, change ticket and emergency stop contact |
| Ownership | Asset owner, detection engineer, on-call responder, scanner owner, backup custodian and deputies |
| Detection objective | Asset, expected event, benign explanations, independent corroboration and expected action |
| Privacy | Approved evidence fields, captured credential policy, access reviewers, storage region, deletion schedule and backup expiry |
| Service objectives | Maximum acceptable event loss, notification delay, recovery point and recovery time |
| Removal | How to remove each artifact, retire provider resources and verify cleanup on offline hosts |

Get privacy and workforce approval where required. Sensors can receive real credentials, personal identifiers and attacker-controlled text. Use synthetic data. Keep decoy content out of employee decisions, customer records, executable search paths, production configuration, safety systems and live payment processes. Treat events as leads requiring investigation.

## Design the boundary

A deployment serves **one trust domain**. Anyone with read access can see ordinary inventory and incidents across it. Use separate installations and credentials where organizations, legal entities or trust boundaries require isolation. Network labels, tags and agent groups cannot provide tenant separation.

| From | To | Decision and verification |
|---|---|---|
| Authorized browsers, integrations and agents | Console name on TCP 443 | Use a trusted certificate and approved network path. With a private loopback console, provide protected reachability for remote clients before enrollment. |
| Token clients and recursive resolvers | Delegated token domain | Public HTTP goes directly to the gateway on TCP 80. For HTTPS use TCP 443 through the shipped Caddy configuration. The authoritative DNS listener uses UDP 53. Verify from each participating network. |
| Sending mail systems | Mail domain | Inbound email needs reachable SMTP on TCP 25 or a relay forwarding to the configured gateway listener. The default listener is 2525. Outbound alert mail is a separate connection. |
| Sensor clients | Approved agent interfaces | Allow only intended networks and configured listener ports. Check real services for conflicts first. Keep decoys out of production load balancers. |
| API | Identity provider and alert destinations | Approve required egress and restrict destinations. Test TLS and receiver authentication. Limit access to internal systems from the API host. |
| Gateway and console proxy | Internal API | Keep the API, reader, database, volumes, Docker control socket and management services private. Do not expose port 8443 directly. |

Use separate names such as `console.example.com` and `tokens.example.com`. Delegate the token zone using NS records and required glue. An A record alone cannot serve unique names at arbitrary depth. For a mail domain in the delegated zone, implicit MX can work. For a separate domain, configure its MX. Check [TLS, DNS and mail](networking.md) for exact records and routing.

Prefer HTTPS for new artifacts. A base-name ACME certificate covers that name only. Verify the actual hostname in every artifact, especially subdomains. A wildcard covers one label. Previously generated files can retain old HTTP links after migration. Replace and retest those files. Preserve the source IP through the supported path and trust only known proxies.

## Install and prove the control plane

Use a dedicated supported Linux server with local persistent storage. Confirm the [production prerequisites](production.md), approved release, available ports, DNS control, clock synchronization and backup destination. Review the [deployment checklist](checklist.md) and [known limits](limits.md) first. The installer can change the host and start services. Keep its configuration and logs private.

From a new checkout, select the organization's reviewed release before starting the installer. The example pins the revision assessed by this guide. Check for later security fixes before adopting a historical revision.

```sh
git clone https://github.com/ubercylon8/f0_hpot
cd f0_hpot
git switch --detach d3e600d
node --version
node deploy/install.mjs
node deploy/install.mjs doctor --json
docker compose -f deploy/docker-compose.yml ps
```

1. Use Node.js 20 or newer on the installer host. Choose console exposure, token TLS, DNS and mail routing from the approved design. Do not enable demo open mode.
2. Review the generated [environment settings](environment.md). Require a master key and verify encryption status before collecting evidence. Restrict file access. Escrow the matching configuration and key separately from database backups. Never paste them into tickets.
3. Inspect doctor results, service health and DNS delegation. Test the console from an authorized workstation and the gateway from a representative client. Validate exclusions from unauthorized networks through the network team's approved checks.
4. If a check fails, stop rollout. Use [doctor](doctor.md) and [troubleshooting](troubleshooting.md) before planting. Use the [upgrade procedure](upgrade.md) on an existing server.

## Set access and retention

| Role | Suggested assignment | Important consequence |
|---|---|---|
| Viewer | Inventory reviewers or read-only monitoring | Ordinary read access exposes placement context. Protect machine keys accordingly. |
| Analyst | Authorized incident responders | Can triage and reveal captured credentials. Do not grant solely for dashboard access. |
| Operator | Deployment and channel administrators | Can change agents, tokens, channels and suppressions. Cannot reveal captured credentials. |
| Admin | Small named administration team | Controls identity, access keys and audit access. Keep a protected recovery method. |

Use [OIDC](SSO.md) with MFA at the provider and test a recovery login. Use individual identities and separate keys per integration. Establish a revocation test and review [roles](roles.md) and [session behavior](sessions.md). Disable departing users locally and revoke separate keys. Provider removal alone may leave an active session. Keep the environment admin token for recovery.

Set retention deliberately. The defaults retain incidents indefinitely, captured credential values for 30 days and audit records for 365 days. Review `F0_INCIDENT_RETENTION_DAYS`, `F0_CREDENTIAL_RETENTION_DAYS` and `F0_AUDIT_RETENTION_DAYS` against organizational policy. Account for replicas in backups, exports, mail and SIEM storage. Restrict and monitor [credential reveals](credentials.md). Keep a protected external audit record if independent tamper evidence is required.

Before shortening retention, approve the deletion scope and test recovery. A value of zero keeps the corresponding data indefinitely. A restart applies the new settings and the first sweep can remove overdue data immediately. See [retention behavior](credentials.md#retention).

## Establish alert delivery before planting

1. In **Alert Channels**, configure a monitored destination and an independent fallback. Use a protected integration for detailed events. Minimize email contents and recipients. Test [webhook signatures](signatures.md) where applicable.
2. Ensure a destination receives critical events across all tokens, including untagged ones. Ensure system alerts reach a staffed destination even when the primary receiver fails. Review [routing](routing.md) with an operator and an analyst.
3. Test each channel with the receiver owner's agreement. Confirm actual receipt. A successful test send cannot validate the token path, so follow it with a real controlled event.
4. In **Tokens → New token → Guided setup**, select **Web Bug**, choose **Configure token**, set a synthetic memo, owner, placement, pilot tag and review date. Review the artifact and create it.
5. From a designated test client, fetch that pilot pixel once. Record UTC time, test ID, observed source, incident ID, receiver time and responder acknowledgement. Check **Incidents → Single incidents** and **Groups**. Verify the fallback separately in staging.
6. Repeat from another intended network with a fresh test token. Check that a quiet control remains quiet. Remove the temporary placement and revoke its token after the test. Keep the evidence per policy.

### Design two delivery paths

For a human pager, start with throttled high and critical events and an explicit route for system alerts. For a SIEM that can absorb the measured rate, use an unthrottled channel for every matching unsuppressed incident. Test a tagged and an untagged token. Distinct filter fields combine with AND. The tags filter accepts any listed tag. Only the system switch controls system alerts.

On throttled channels, expect the first event for a token and source to alert, then repeated activity to produce digests over progressively longer windows. The default per-token ceiling is ten immediate alerts per minute across sources, with severity and verified-use exceptions. Repeated critical events can still arrive in a digest up to an hour later. Review [throttle rules](throttle.md) before promising a notification deadline. Verify that an independent receiver can handle every critical event if that is a requirement.

## Stage the rollout

| Stage | Example scope | Exit evidence |
|---|---|---|
| Isolated lab | One Windows and one Linux host, synthetic files, test receiver | Positive and negative controls, approved network paths, restart and cleanup verified |
| Pilot | Two business zones, one owner per zone, several distinct placements | At least one ordinary scanner, backup and indexing cycle observed. All noise attributed or investigated. |
| Department | One additional application or site per change | Capacity and alert delays remain within local objectives. On-call staff can validate and retire placements. |
| Wider rollout | Expand in cohorts by trust boundary | All critical zones have a verified detection path, owner, review date and recovery evidence. |

Stop expansion for an unexplained critical event, a real service conflict, exposure of sensitive data, unexpected scanner impact, lost events, failed notification path or failed restore. Preserve evidence and follow the response plan. Roll back only the affected cohort after incident review.

Continue with [placement and scanner management](placement-and-scanners.md) and [operations and recovery](deployment-operations.md).
