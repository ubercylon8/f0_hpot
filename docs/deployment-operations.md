# Size, monitor and recover the deployment

Use this runbook after [initial setup](enterprise-deployment.md) and [placement testing](placement-and-scanners.md). Infrastructure owns service health and recovery. The SOC owns alert handling. Asset owners validate whether each placement remains useful.

## Model demand before choosing hardware

Start with a single installation per trust domain, local SSD storage, a supported Linux host and measured spare CPU, memory and disk capacity. The API uses SQLite in WAL mode. Keep the database on local storage with a single managed writer deployment. [SQLite documents the same-host requirement](https://sqlite.org/wal.html). Avoid sharing a database over a network filesystem or running independent active writers against a copied volume.

Use an isolated copy of the architecture and synthetic data to measure your expected clients, not just the total number of tokens. Run the service through warm-up, normal load, a scheduled scan, a backup during traffic and an outage followed by backlog recovery. Record application revision, CPU, RAM, storage, configuration and sample size with each result.

| Demand | Starting estimate | What to measure |
|---|---|---|
| Agents | Online agents divided by poll seconds. At the default 60 seconds, 1,000 online agents average 16.7 heartbeats per second. | Simultaneous restarts, large file delivery, missed beats, peak memory and API latency |
| Incidents | Daily ordinary events plus scan and automation events, including suppressed hits | Peak per second, per-token concentration, recorded events, duplicate reports and drops |
| Notifications | Routed alerts and digests multiplied by matching destinations, plus retries | Time from action to receipt, oldest pending age and dead deliveries per destination |
| Analysts and automation | Concurrent console queries, dashboards, exports and integrations | Read latency under ingestion, slow exports and queue growth |
| Disk | Database, files, retained backups, WAL, temporary maintenance space, logs, images and headroom | Allocated size, daily growth, free bytes, write latency and backup duration |

### Worked storage estimate

Use the [measured sizing model](sizing.md) as an initial estimate. It assumes a historical event mix and seven days of alert rows. For a steady rate over at least seven days, multiply incidents per day by the sum of retained days times 1,158 bytes and seven times 2,232 bytes. With indefinite retention choose a planning horizon and repeat the calculation as the estate grows.

| Incidents each day | 90 days of incidents | One year of incidents |
|---:|---:|---:|
| 100 | 12 MB | 44 MB |
| 1,000 | 120 MB | 438 MB |
| 10,000 | 1.2 GB | 4.4 GB |

These decimal estimates cover the event model only. At 10,000 events a day with 90-day retention, a live copy and seven full backup copies of that component alone take about 9.6 GB. Include the largest actual database file in every full copy. Add uploaded artifacts, evidence, vault, audit, WAL, upgrade archives, other volumes and temporary space separately. A small number of large files can dominate storage.

Retention frees pages for reuse. It need not reduce file size. Budget for backup growth during active writes and up to roughly twice the database size for the documented initial encryption compaction. The backup utility checks for room for another database copy plus 10 percent and 64 MiB. Set a free-space warning **before** that point and forecast exhaustion from the last representative scan cycle.

### What the performance evidence supports

The [historical benchmark](results.md) used a seeded estate of 10,000 tokens, 1,000 agents and one million incidents on the documented test system. The worst of three sustained-ingest results was 600 events per second. At a steady 100 per second, the worst reported ingest p95 was 28.6 ms. These are historical observations. They do not specify a supported production ceiling or inbox delivery time.

The scanner runs recorded all 13,201 intended events per run. One run reached 222.4 ms p95 for reads against a 200 ms budget. Flood reads reached 828 ms p95. The largest decoy answer increased agent memory by up to 48.6 MiB in those tests. Review [batching](batching.md) and [agent memory](memory.md) before extrapolating. Retest the deployed revision on comparable hardware with representative clients.

### Decide when to grow

1. Establish steady-state and worst scheduled load for each site. Compare CPU saturation, memory pressure, disk latency, agent health, gateway drops, outbox age and operator response time.
2. Stagger agent restarts, artifact downloads, backups and scans first. Investigate failing receivers and hot tokens. Increase local storage performance, CPU or memory according to measured saturation. Repeat the same workload and compare.
3. If one installation cannot meet objectives with headroom, consider independent deployments by region or legal boundary. Give each its own DNS, identities, keys, data, agents, backups and on-call owner. Correlate approved metadata in a central SIEM using deployment ID and incident ID. Plan cross-installation reporting separately.
4. If recovery objectives require automatic failover, treat that as an architecture decision. Prove a supported recovery design before promising availability. A second container or a volume snapshot alone cannot establish continuous delivery.

### Example change approval

A team with a 15-minute notification objective and a four-hour recovery time cannot rely on recovering the same server to deliver an outage alert. Put the availability check on separate infrastructure with a separate notification route. For a one-hour recovery point, a daily backup is insufficient. Schedule copies often enough to include transfer and verification time. Measure the age of the most recent **recoverable off-host copy**.

## Follow an event through the queues

| Stage | Current behavior | What the operator should do |
|---|---|---|
| Gateway to API | In memory. Default `F0_GATEWAY_QUEUE_MAX` is 10,000 events. Also bounded by 16 MiB, 200 per token and one hour of age. Restart loses queued events. | Record queued and dropped counts before maintenance. Repair API connectivity first. Investigate every increase in drops. |
| Agent to API | Normal disk spool has limits of 10,000 files, 20 MiB, seven days and 64 KiB per event. New arrivals can be dropped at capacity. Captured values are held separately in memory and may be lost on restart. | Check disk access, fallback warnings, overflow and reconnect behavior. Review [offline delivery](spool.md) for exact semantics. |
| API to receiver | Durable outbox. One in-flight send per channel. Three consecutive failures mark a channel failing. Default expiry is 24 hours. | Monitor [channel health](health.md), confirm receiver authentication and inspect the oldest delivery. Verify recovery and reconcile dead records. |

For a single hot token producing 20 queued events per second during a complete API outage, 200 events represent about ten seconds before the per-token cap binds. Larger events can exhaust the byte cap sooner. Increasing the global count cannot fix that bottleneck. For any buffer change, compare identical staging runs for memory, drops, queue age, unaffected-token latency and recovery time.

**External monitoring.** Poll `GET /api/v1/status` with a dedicated protected read key. Watch `pipeline.gateway` fields `state`, `lastSeenAt`, `queued` and `dropped`, plus `pipeline.outbox` fields `pending`, `oldestPendingAgeSec` and `dead24h`. Alert separately when the status request itself fails. Account for restarts when comparing counters. Include DNS, certificate expiry and an end-to-end test from a representative site. See [system alerts](system.md).

## Acceptance tests and stop conditions

Agree local targets before rollout. Example pilot criteria are zero unexplained loss of controlled events, every intended critical route verified in staging, no continuously growing backlog and 95 percent of ordinary immediate test notifications received within 60 seconds. Record sample size and maximum delay. Time digests separately. Use distinct control tokens to avoid accidental throttling.

| Test | Evidence required before expansion |
|---|---|
| Ordinary and negative controls | Approved action produces the predicted event. Quiet control stays quiet. Capture client version, zone and UTC times. |
| Actual productivity clients | Record opens, link actions, automatic previews and blocked requests separately. Mark untested clients explicitly. |
| Sensor and endpoint | Agent heartbeat, sensor status, expected event attribution, no collisions, no altered pre-existing files. |
| Routine scanner and backup window | Authorized activity reconciled with job logs, suppressed hits still visible, out-of-scope control delivered and expiry verified. |
| Receiver outage in staging | Queue grows, independent health path works, receiver recovers, duplicates reconciled and backlog drains. |
| Agent disconnection in staging | Offline state observed after missed heartbeats, spool drains after reconnection and any missing values documented. |
| Privilege and privacy checks | Viewer cannot change a token or reveal credentials. Alert samples and ordinary exports contain no captured secrets. |
| Recovery drill | Isolated restore opens with the original key, inventory matches the snapshot, synthetic delivery works and elapsed time is recorded. |

For each test record the placement, change ID, actor, UTC action time, incident ID, alert or digest ID, destination receipt time, disposition and next review. Separate a missing observation from a failed notification. If expected ingestion or delivery cannot be demonstrated, pause the affected wave and assign a remediation owner.

## Respond to a hit

Use the organization's incident process. [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) places preparation, detection, response, recovery and improvement within ongoing risk management.

1. **Verify and assign.** Open **Incidents → Groups**. Review the token, placement, owner, UTC times, observed source, suppression and repetition. Check **Single incidents** for the event. Set **Assigned to**, **Investigating** and **Analyst notes**, then **Save investigation**. Assignment is a label. Contact the responder through the actual paging system.
2. **Assess evidence.** Treat verified planted credential or cloud key use as critical. Follow the [critical incident procedure](breadcrumbs.md#after-a-critical-incident). A name-only association is weaker evidence. Correlate directory, provider, endpoint, proxy and scanner records before attributing the activity. Treat submitted text and URLs as untrusted.
3. **Preserve and escalate.** Store IDs, original timestamps and relevant protected evidence in the approved case system. Never paste captured values into tickets or open live token URLs during triage. Follow incident authority for containment, provider revocation and preservation. Investigate unexpected access even from a labeled network.
4. **Acknowledge and resolve separately.** Acknowledge reviewed hits. Select **Resolved** and a reason only after documenting findings and follow-up. Additional hits can require another review. See [incident workflow](incidents.md).
5. **Improve coverage.** Replace exposed artifacts where appropriate. Correct misleading placements, record business impact and retest the path. Update the scanner change record for authorized automation.

## Maintain and recover

| Interval to start with | Work and owner |
|---|---|
| Each shift | SOC reviews unassigned investigations, critical events, delivery failures, offline sensors and recent suppressions. |
| Daily | Platform team checks external monitoring, backup freshness, gateway drops, free space and receiver backlog. |
| Weekly | Detection engineer exercises a rotating validation token, reconciles scan noise and reviews unverified placements. |
| Monthly | Owners review **Coverage**, stale placements, privileged access, expiring certificates, fleet versions, capacity trend and open actions. |
| Quarterly and after material changes | Restore in isolation, rehearse a missed notification and review retention, permissions, integration keys and network paths. |

Calculate verified coverage as priority zones with a passing in-date test divided by all in-scope priority zones. Keep untested zones in the denominator. Track time to first human review, action-to-receipt p95, unexplained test failures, dropped events, scanner-related groups, overdue reviews and restore time. Use [Coverage](coverage.md) as inventory evidence. A mapped technique alone does not prove successful detection.

### Protect the database

Run from the repository root on the installation host. Review [backup retention and file naming](backup.md) before scheduling cleanup.

```sh
node deploy/install.mjs doctor --json
docker compose -f deploy/docker-compose.yml exec -T api f0-backup
```

Schedule consistent online backups frequently enough for the approved recovery point. Verify success and integrity, copy off-host with encryption and restrict deletion access. Keep an independently recoverable copy and test it. Follow [NCSC backup guidance](https://www.ncsc.gov.uk/collection/small-organisations-guide-to-cyber-security/1-backing-up-your-data). Escrow the matching master key and configuration separately. Preserve release identifiers and a recovery inventory for DNS, TLS, agents and provider resources. Never copy a live SQLite file alone.

### Practice recovery and upgrades

1. Restore a trusted backup in an isolated environment with outbound notifications and production agent connections blocked. Use the matching release and key. Follow the specific [online backup or cold archive restore procedure](backup.md#restore). Never overwrite the only current volume.
2. Compare inventory counts, known non-sensitive records, role access and sample settings with the snapshot. Validate decryption using a controlled test integration. Direct delivery only to a disposable receiver. Record backup age, elapsed recovery time and evidence gaps.
3. Reconcile keys, user disables, suppressions, token revocations, agents, off-host artifacts and cloud resources changed after the snapshot. An older copy can restore previously revoked access. Review pending deliveries before reconnecting destinations. Keep one authoritative active installation.
4. Before upgrades, check the approved revision, disk, backup, rollback image and on-call coverage. Follow [server upgrade](upgrade.md) using `node deploy/install.mjs upgrade` from the selected release. Verify doctor, service versions and a fresh control. Upgrade [agent cohorts](fleet-upgrade.md) after the console. On failure preserve evidence and use the compatible restore plan.
5. When retiring a placement, remove breadcrumbs and confirm removal before [retiring its agent](retirement.md). Reconcile offline or changed files manually, remove copied artifacts and provider resources, and revoke affected tokens. Uninstall the agent locally when required. A console retirement alone does not uninstall software.

## Troubleshoot in order

| Symptom | First distinction | Next action |
|---|---|---|
| No incident | Did the intended app issue a request or did the sensor report? | Check client policy, DNS, route, TLS, agent status and token state. Compare with a fresh control. |
| Incident without a page | Suppressed, throttled, unmatched or queued? | Check group details, channel filters, [digest timing](throttle.md), [delivery retries](delivery.md) and receiver logs. |
| Many hits from one source | Shared infrastructure or single device? | Compare DNS, proxy, scanner and job timestamps. Avoid broad exclusions. |
| Stale or slow console | Gateway backlog, API storage or slow receiver? | Compare external status, disk latency, outbox age and independent control delay before changing limits. |
| Healthy agent without reads | Did the filesystem advance access time? | Test a disposable file and consult [agent limitations](AGENT-GUIDE.md). Remove the coverage claim if unsupported. |
| Restored service behaves differently | Which changes followed the snapshot? | Keep it isolated, verify matching configuration, reconcile access and retest before cutover. |
