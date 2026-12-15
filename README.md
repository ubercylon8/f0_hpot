# f0_hpot

f0_hpot is a self-hosted deception platform for defenders who want to know
when someone opens a decoy document, uses a planted credential or connects
to an emulated service. You run the gateway and keep the incident database
on your own infrastructure. The console shows which decoy fired, where it
was planted and what evidence came back.

## What ships

| Component | What it does |
|---|---|
| Gateway and token library | Catch HTTP, DNS and SMTP traffic for decoys. The 17 token types include tracking pixels, documents, cloud keys and directory accounts. |
| Endpoint agent | Run SSH, SMB, RDP and HTTP login honeypots, watch files, plant credentials and monitor decoy accounts through the Windows Security log. Manage sensors from the console. |
| API | Check triggers, store incidents in SQLite and audit changes. Use OpenID Connect for people and role-scoped bearer keys for integrations. |
| Console | Group repeated hits by token and source, review evidence, approve agents and see which hosts and networks have coverage. |
| Alert delivery | Route alerts to webhooks, syslog, email, Elasticsearch or Loki. A timed suppression can silence scanner noise while preserving incidents. Critical hits always bypass suppression. |
| MCP server | Use 15 management and triage tools over stdio or streamable HTTP. The tools cannot reveal captured credentials or delete tokens. |

A breadcrumb connects two hosts. Plant a file on one host containing a
unique credential for a honeypot on another. When someone uses the matching
password there, the resulting critical incident identifies the planting
host. An analyst can reveal a captured value through an audited action.
Alert messages omit the value.

![Dashboard with incident trends, severity and agent status](docs/img/console-dashboard.png)

## Try it in five minutes

Use Node.js 22 or newer and pnpm 11.23.0 in a checkout of this repository.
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

## Install for real

Prepare a host and DNS delegation using [Install](docs/INSTALL.md).
Run these commands from the repository root on that host.

1. Run `node deploy/install.mjs` in a terminal to configure the deployment and launch the Compose services.
2. Run `node deploy/install.mjs doctor` to check the host, configuration, services, DNS and backup status without changing the installation.
3. For a later release, follow [Operations](docs/OPERATIONS.md) and run `node deploy/install.mjs upgrade` to verify a backup before rebuilding.

Keep a secure copy of your master key separate from the database backups.
Use the admin token for initial access and recovery. Set up single sign-on
or issue individual access keys with the least privilege each person needs.

## Documentation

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

## License

Apache-2.0 — see [LICENSE](LICENSE).
