# Security overview

## Trust boundaries

The API checks each caller at the boundary. The gateway and agent have separate credentials. Console permissions depend on the signed-in principal.

```mermaid
flowchart TD
  Gateway -->|Internal| API
  Agent -->|Agent key| API
  Console -->|Session| API
  API --> DB[(Private database)]
```

## Review scope

This document is for a security reviewer deciding whether to deploy
f0_hpot. It states what the product trusts, what it stores and how that is
protected, what is recorded, and what is not protected. The main claims
name the test or file that shows them; [How to verify](verification.md)
collects those, and lists what no automated check covers.
[Architecture](architecture.md) explains the design behind these rules.

## What the product is and where its trust boundaries lie

f0_hpot is a self-hosted, single-tenant deception platform. It plants decoy
artifacts (a pixel URL in a document, a DNS name in a config file) whose
use reaches back over the internet, and it runs honeypot services (SSH,
SMB, RDP, an HTTP login page), file sensors and a reader of a domain
controller's Security log, which watches decoy accounts in Active
Directory, on hosts you control through an endpoint agent.

A contact the
API accepts becomes an incident,
and an alert or a line in a digest.
The honeypots capture credentials that attackers type: that is their
purpose, and it is why the product holds sensitive data.

Six parties meet at these boundaries:

| Party | Reaches | Trusted with |
|---|---|---|
| Console users and integrations | The API through the console (Caddy), or the MCP server | What their role allows |
| The gateway (`apps/gateway`) | The internet on ports 80, 53/udp and an SMTP port; the API on its internal routes | Forwarding candidate events and reading token artifacts, with `F0_INTERNAL_SECRET`. It decides nothing: the API judges every event |
| Caddy (the compose `console` service) | The internet on `:443` and, in the private console mode, loopback `:8080` (see below); the API and the gateway inside the compose network | Terminating TLS and proxying: the console and `/api/*` to the API, and with `acme` or `import` token TLS the token domain to the gateway. It holds the private keys for the sites it serves |
| Agents (`agent/`) | The API: enroll, heartbeat, report | Reporting incidents for the tokens it was given, with its own key |
| Attackers | The gateway, Caddy's `:443`, the honeypot ports an agent opens, a domain controller whose Security log a `winlog` sensor reads (the account name a client sends is logged as sent), and in the public console mode the API's sign-in, enrollment and heartbeat routes | Nothing. Their input is parsed by design and is capped in size |
| The host operator | The host, Docker, `deploy/.env`, the database volume | Everything. A host administrator can read every secret (see [Secrets at rest](secrets.md)) |

In the deployment that `deploy/install.mjs` builds:

- The gateway publishes ports 80, 53/udp and the SMTP port on the host's
  public address.
- The compose file publishes two Caddy ports in every mode: `:443` on the
  host's public address, and `:8080` on `CONSOLE_PUBLISH_IP`, which the
  installer sets to `127.0.0.1` in the private console mode and to the
  public address in the public one. What answers depends on the two
  choices the installer asks for:

  | Console mode | Token TLS | Public `:443` | `:8080` |
  |---|---|---|---|
  | private (default) | `http` (default) | Published, but no site listens on it | `127.0.0.1:8080`: the console and `/api/*`, plain HTTP |
  | private | `acme` | The exact token domain with an ACME certificate, proxied to the gateway | `127.0.0.1:8080`: the console and `/api/*`, plain HTTP |
  | private | `import` | The token domain and the names one label under it, with the imported wildcard certificate, proxied to the gateway | `127.0.0.1:8080`: the console and `/api/*`, plain HTTP |
  | public | `http` | The console domain: the console and `/api/*`, with a certificate from the ACME TLS-ALPN challenge | Published on the public address, but no site listens on it |
  | public | `acme` | The console domain as above, and the exact token domain with an ACME certificate, proxied to the gateway | Published on the public address, but no site listens on it |
  | public | `import` | The console domain as above, and the token domain and the names one label under it, proxied to the gateway | Published on the public address, but no site listens on it |

  A TLS handshake for any other name on `:443` fails: Caddy has no
  certificate for it and never requests one. With token TLS `http`, web
  token hits reach the gateway on port 80 only.
- The API has no published port. In the private console mode Caddy's
  `127.0.0.1:8080` is reached over an SSH tunnel. An agent on another
  network then has no route to the API: the installer's agent command
  points at `http://localhost:8080`, which works on the deployment host
  itself, and an agent elsewhere needs a path the operator provides: the
  public mode, or a tunnel whose end is on the agent's host's own loopback
  address (`ssh -L`), since an agent enrolls over plain http only to its
  loopback address ([Agent trust](agent-trust.md)).

  In the public console
  mode the console domain on `:443` serves `/api/*` to the internet, and
  agents anywhere reach the API there: the routes that authenticate in
  their handler (sign-in, sign-out, enrollment, heartbeat) and the public
  sign-in configuration are open to
  anyone who can reach the address, and every other route sits behind
  its credential check.
- The MCP server is not part of that deployment; its HTTP transport
  listens on loopback unless `F0_MCP_HOST` says otherwise.

The API never connects to an agent. Agents dial out to the API, and their
sensor configuration travels back on the heartbeat answer.

## In this guide

- [Principals and roles](roles.md)
- [Sessions and request checks](sessions.md)
- [Audit log](audit.md)
- [Secrets at rest](secrets.md)
- [Captured credentials](credentials.md)
- [Breadcrumb attribution](breadcrumb-trust.md)
- [Cloud verification](cloud-trust.md)
- [Directory decoys](directory-trust.md)
- [Agent trust](agent-trust.md)
- [Host write rules](writes.md)
- [Edge rules and limits](edge.md)
- [Outbound requests](outbound.md)
- [Container isolation](containers.md)
- [Release integrity](releases.md)
- [Known limits](limits.md)
- [Verify the security claims](verification.md)
