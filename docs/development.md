# Develop locally

Use the [quick start](quick-start.md) for an isolated checkout. Add Go at the version in [agent/go.mod](https://github.com/ubercylon8/f0_hpot/blob/master/agent/go.mod) if you work on the agent.

## Find the owning component

| Directory | Responsibility |
|---|---|
| `apps/gateway` | Public protocol listeners and bounded forwarding |
| `apps/api` | Access control, incident decisions, SQLite and delivery |
| `apps/web` | React console |
| `apps/mcp` | Management and triage tools |
| `packages/shared` | Shared validation schemas |
| `packages/tokens-core` | Token generation and matching rules |
| `agent` | Go agent, sensors and local state |

## Check a change

From the repository root, run the checks relevant to your change.

```sh
pnpm build
pnpm typecheck
pnpm test
(cd agent && go test ./...)
```

After editing an API route or its schemas, regenerate the contract with `pnpm --filter @f0/deception-api openapi:write` before testing.

## Contribute

Review the [project invariants and test prerequisites](https://github.com/ubercylon8/f0_hpot/blob/master/AGENTS.md). Include the behavior you verified and any checks you skipped in your pull request. For documentation work, see [maintaining the guides](maintaining-guides.md).
