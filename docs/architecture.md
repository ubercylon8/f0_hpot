# Architecture

The public gateway receives token requests. Agents on enrolled hosts send reports directly to the API. Only the API writes to the incident database. The console and MCP server read through that same API.

```mermaid
flowchart TB
  Internet[Public token traffic] --> Gateway
  Gateway --> API
  Agent[Endpoint agent] --> API
  Console --> API
  MCP[MCP server] --> API
  API --> DB[(SQLite)]
  API --> Channels[Alert destinations]
```

## Choose a detection path

| | Agentless token | Endpoint sensor |
|---|---|---|
| Example | Pixel in a document | Emulated SSH service |
| First receiver | Gateway | Agent on an enrolled host |
| While the API is down | Bounded queue in memory | [On-disk spool](spool.md) with captured values held in memory |
| API decision | Check token rules | Verify agent identity and token binding |

```mermaid
flowchart LR
  Pixel --> Gateway --> Rules[Token rules]
  Sensor --> Agent --> Binding[Assignment check]
  Rules --> Incident
  Binding --> Incident
```

These paths show accepted events. A request for an unknown token does not create an incident. A sensor cannot report an arbitrary token.

## From detection to review

```mermaid
flowchart TB
  Hit[Accepted event] --> Record[Record incident]
  Record --> Review[Group and investigate]
  Record --> Decision{Suppressed?}
  Decision -->|No| Route[Apply alert rules]
  Decision -->|Yes| Quiet[Keep evidence without alerting]
```

A recorded incident remains available for review even if no channel matches. Critical incidents bypass suppression.

[Follow a worked example](how-it-works.mdx), [review trust boundaries](SECURITY-OVERVIEW.md) or inspect the [engineering diagrams and decisions](https://github.com/ubercylon8/f0_hpot/blob/master/ARCHITECTURE.md).
