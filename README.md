# f0_hpot

<div align="center">

**Self-hosted deception for security teams**

[![CI](https://github.com/ubercylon8/f0_hpot/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/ubercylon8/f0_hpot/actions/workflows/ci.yml)
[![CodeQL](https://github.com/ubercylon8/f0_hpot/actions/workflows/codeql.yml/badge.svg?branch=master)](https://github.com/ubercylon8/f0_hpot/actions/workflows/codeql.yml)
[![Latest release](https://img.shields.io/github/v/release/ubercylon8/f0_hpot?color=2563eb)](https://github.com/ubercylon8/f0_hpot/releases/latest)
[![License Apache 2.0](https://img.shields.io/badge/license-Apache_2.0-166534)](LICENSE)

[Try the demo](#try-it-in-five-minutes) · [Install](#install-for-real) · [Explore the console](#console-tour) · [Read the guides](#documentation) · [Contribute](CONTRIBUTING.md)

</div>

**An intruder with a stolen password looks like any other user, so f0_hpot
plants decoys that nobody has a reason to touch and tells you when
someone does.**

- **Decoys that report when they are used:** Office files, PDFs, links, DNS names, email addresses, cloud keys and Active Directory accounts, among [21 token types](docs/TOKEN-TYPES.md).
- **Fake services on your own hosts:** a Go agent runs SSH, SMB, RDP and HTTP login [honeypots](docs/honeypots.md) that never run what a visitor types.
- **A decoy password that names its source:** plant a fake credential on one machine. If its password is tried on an SSH, SMB or RDP honeypot, [one critical incident](docs/breadcrumbs.md) names both hosts.
- **Decoys for AI clients:** a simulated MCP service, a fake API token and linked documents show [what a client requested](docs/client-evidence.md).
- **Alerts where you already work:** [email, webhooks, syslog, Elasticsearch or Loki](docs/ALERTING.md), with repeat hits grouped and mapped to ATT&CK.
- **You run it and keep the evidence:** the incident database sits on your server, and [roles](docs/roles.md) decide who can reveal a captured password.

[![Console dashboard showing incident trends, severity and agent health](docs/img/console-dashboard.png)](docs/img/console-dashboard.png)

## What deception is, and why now

In security, deception means planting things that look valuable but have
no real use, such as a password file, a file share or a cloud key. People
doing their jobs have no reason to touch them, so a single hit is worth
checking. Backups and scanners can set one off too, so
[choose each place with care](docs/placement-and-scanners.md).

**Why now:** attackers have started using agentic offensive frameworks
(AOFs), software in which AI agents plan and carry out the steps of an
intrusion. Google reported [AOFs in real intrusions](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)
in October 2026, several of them started with stolen credentials. The
techniques are familiar, but they run much faster, which leaves defenders
less time to notice.

**Why decoys help:** an agent that tries what it finds will try the fakes
too. In [one lab study](https://arxiv.org/abs/2612.32096), AI agents used a
planted credentials file in 24 of 54 runs, including 11 where they also
recognized it as fake. False secrets placed beside a real one were used in
only 10 of 54. Using a fake is what sets off the alert.

**What decoys don't do:** they warn you, but they don't stop an attack. In
the same study, most agents still reached their goal. In [another](https://arxiv.org/abs/2609.26555),
agents taught the signs of common honeypots identified them 97% of the
time, up from 19%. Use decoys alongside patching, strong sign-in and
monitoring.

## Choose a starting point

| I want to… | Start with | What to look for |
|---|---|---|
| Plan a real network pilot | [Guided assessment](docs/pilot.md) | Review scope, test one endpoint and [score each wave](docs/pilot-scorecard.md). |
| Validate an AI workflow | [AI client checks](docs/client-evidence.md) | Separate automatic MCP discovery, simulated tool calls and document requests. |
| Deploy to a group | [First campaign](docs/coverage.md#first-campaign) | Preview hosts and files, confirm delivery and schedule retirement. |
| Check a document or link | [Agentless tokens](docs/TOKEN-TYPES.md) | An HTTP or DNS request when the client loads the remote resource. |
| Detect a connection to a decoy service | [Endpoint agents](docs/AGENT-GUIDE.md) | The reporting host, sensor and observed source address. |
| Trace use of a planted credential | [Breadcrumbs](docs/breadcrumbs.md) | A verified password match links the planting host. A username alone is weaker evidence. |
| Monitor a cloud decoy | [Cloud keys](docs/cloud.md) | A verified provider notification distinguishes key use from a probe. |
| Investigate repeated activity | [Incident groups](docs/USER-GUIDE.md) | Hits grouped by token and source, with evidence and acknowledgement history. |

A callback proves the resource was requested. A preview service or scanner
can request it too, and a client that blocks external images may never
contact the gateway. Check the evidence before attributing a hit to a person.

## How it works

The gateway forwards callbacks to the API. Optional agents report directly
to the same API, which records incidents in SQLite and queues alerts.

```mermaid
flowchart LR
  T[Agentless tokens] -->|HTTP, DNS, SMTP| G[Gateway]
  H[Endpoint sensors] -->|Agent reports| A[API]
  G --> A
  A --- D[(SQLite)]
  A --> N[Alert channels]
  C[Web console] --> A
  M[MCP tools] --> A
```

- **Campaigns** place a set of decoy files on chosen hosts. Preview the placements, compare client activity and retire the files on a schedule.
- **Agents** also watch files and monitor decoy accounts through the Windows Security log. The console handles enrollment and sensor configuration.
- **Triage** shows source networks and delivery status beside each incident. Timed suppressions preserve incidents and never silence critical hits.
- **Access and automation** use OpenID Connect, individual access keys and an audit log. The [MCP server](docs/mcp.md) exposes 15 tools over stdio or streamable HTTP. They cannot reveal captured credentials or delete tokens.

[Explore the architecture](docs/architecture.md) · [Review trust boundaries](docs/SECURITY-OVERVIEW.md) · [Plan capacity](docs/sizing.md)

## Try it in five minutes

You need Node.js 22 or newer and pnpm 11.23.0. No agent or public DNS
is needed for this exercise.

```sh
git clone https://github.com/ubercylon8/f0_hpot.git
cd f0_hpot
```

**Use an isolated machine.** The API and gateway listen on all interfaces.
This disposable demo enables unauthenticated admin access and keeps the
database in memory. Stop the three processes with Ctrl+C when finished.

From the repository root, build once and start the API.

```sh
pnpm install && pnpm build
F0_OPEN_MODE=1 F0_DB_PATH=:memory: F0_API_PORT=18443 \
  F0_TOKEN_DOMAINS=localhost F0_GATEWAY_ORIGIN=http://localhost:18080 \
  node apps/api/dist/server.js
```

Start the gateway in a second terminal from the same directory.

```sh
F0_API_BASE_URL=http://127.0.0.1:18443 F0_TOKEN_DOMAINS=localhost \
  F0_HTTP_PORT=18080 F0_DNS_PORT=15353 F0_SMTP_PORT=12525 \
  node apps/gateway/dist/server.js
```

Start the console in a third terminal. Its proxy uses the API port above.

```sh
F0_API_PORT=18443 pnpm --filter @f0/deception-web dev
```

Open `http://localhost:5173` and choose **Tokens → New token**. Keep
**Web Bug**, enter a memo and choose **Create token**. Copy the tracking
pixel URL and open it in another tab. The image is one pixel wide.
In **Incidents**, expand the new group to see the request and its
`medium` severity. The gateway forwards the request and the API checks
the token's rules before recording the hit.

**Verify the result.** Acknowledge the group, then reload the pixel URL
with the browser cache disabled. The new hit should need review. If the list stays empty, check
[the gateway address and delivery path](docs/troubleshooting.md).

## Console tour

The [dashboard](docs/dashboard.md) opens in **Triage** with the highest
priority incidents first. Switch to **Overview** to compare daily activity
with the previous week. Find the world map under **Sources**.

<details>
<summary><strong>On a phone</strong> · See trends and reach incident and fleet views</summary>

![Mobile overview with incident trends](docs/img/dashboard-mobile-overview.png)

</details>

<details>
<summary><strong>Tokens</strong> · Find a decoy by its memo and check its state</summary>

![Tokens with type, memo and status](docs/img/console-tokens.png)

[Create a first token](docs/first-incident.md)

</details>

<details>
<summary><strong>Incidents</strong> · Review grouped activity and open individual events</summary>

![Incident groups with severity and unacknowledged counts](docs/img/console-incidents.png)

[Understand alert routing](docs/routing.md) · [Check delivery attempts](docs/health.md)

</details>

<details>
<summary><strong>Agents</strong> · Check which hosts are reporting</summary>

![Endpoint agents and their status](docs/img/console-agents.png)

[Enroll a host](docs/enrollment.md) · [Run a local lab](docs/local-lab.md)

</details>

## Install for real

For a persistent installation, prepare a Linux host, Docker Compose,
Node.js 20 or newer for the installer and a delegated token domain.
Review the [production prerequisites](docs/production.md) and
[TLS, mail and DNS](docs/networking.md) before exposing any listener.
Run these commands from the repository root on that host.

1. Run `node deploy/install.mjs` in a terminal to configure the deployment and launch the Compose services.
2. Run `node deploy/install.mjs doctor` to check the host, configuration, services, DNS and backup status without changing the installation.
3. For a later release, follow [Operations](docs/OPERATIONS.md) and run `node deploy/install.mjs upgrade` to verify a backup before rebuilding.

Keep a secure copy of your master key separate from the database backups.
Use the admin token for initial access and recovery. Set up single sign-on
or issue individual access keys with the least privilege each person needs.

Before rollout, follow the [production checklist](docs/checklist.md).
Practice a [backup and restore](docs/backup.md) and check the
[upgrade procedure](docs/upgrade.md) for your release.

## Documentation

Start with the [published guides](https://ubercylon8.github.io/f0_hpot/) or use the links below for this checkout.

| Guide | Start here to |
|---|---|
| [Overview](docs/index.md) | Follow a trigger from a decoy to an incident. |
| [Architecture](docs/architecture.md) | Trace the gateway and agent paths through the API. |
| [First incident](docs/first-incident.md) | Verify a local Web Bug trigger. |
| [Install](docs/INSTALL.md) | Try an agent locally or prepare a production host and DNS. |
| [Operations](docs/OPERATIONS.md) | Automate installation, back up, restore, upgrade and diagnose a deployment. |
| [User guide](docs/USER-GUIDE.md) | Plant tokens, investigate groups and manage known networks and suppressions. |
| [Token types](docs/TOKEN-TYPES.md) | Choose an artifact and check its trigger rules. |
| [Agents](docs/AGENT-GUIDE.md) | Enroll hosts, approve agents and configure sensors. |
| [Alerting](docs/ALERTING.md) | Route notifications and verify webhook signatures. |
| [Single sign-on](docs/SSO.md) | Register a provider, map roles and manage access. |
| [Security](docs/SECURITY-OVERVIEW.md) | Review trust boundaries, data retention and known limits. |
| [Performance](docs/PERFORMANCE.md) | Interpret the benchmarks and plan capacity. |
| [API](docs/API.md) | Authenticate scripts and find the OpenAPI document. |

## How it compares

When comparing f0_hpot with a hosted canary service or commercial appliance,
decide who should operate the gateway and hold the evidence. With f0_hpot
you choose the token domain, run the endpoint fleet and control where
alerts go. You also maintain DNS, certificates, updates, storage and
backups. For a single document token, a hosted service can save you
the work of running a public listener. For a fleet, consider whether
you need agentless tokens and endpoint detections in the same incident
feed.

## Responsible use

This software runs honeypots that capture credentials supplied by whoever
touches them. Deploy it only on infrastructure you control, and read
[SECURITY.md](SECURITY.md) before you do.

## Contributing

See [Contributing](CONTRIBUTING.md) for the development setup and checks.
Read the [changelog](CHANGELOG.md) for release history. Report security
issues through the [private reporting process](SECURITY.md).

## License

Apache-2.0 — see [LICENSE](LICENSE).
