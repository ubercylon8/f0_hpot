# Validate AI client activity

Use one test workspace per client version. Compare what happens when the
client starts, when it discovers tools and when an operator requests an
action. A scanner can produce the same traffic. Use endpoint logs to
confirm who initiated a request.

## Run a controlled check

1. As an operator or administrator, follow [First campaign](coverage.md#first-campaign).
   Use **Knowledge base** for a document or **Developer workstation** for a
   document, a simulated MCP service and a synthetic API marker. Confirm
   that the alert recipients expect the test.
2. Wait for **done**. In **Campaigns**, choose **Review client evidence**
   on the relevant file. Note the time and any existing incidents.
3. Start with an empty disposable profile. Keep live accounts and secrets
   out of the test. Record the client version and how long you watched it.
4. Change one thing at a time. For a document, index it, retrieve it, then
   follow the link once. For MCP, configure the generated URL in the test
   profile, list tools, then explicitly request the simulated
   `inventory_status` tool. Deployment alone does not configure a client.
5. Choose **Refresh evidence** after each step. Open an incident by its
   receipt time. Compare the host logs and timing with the planned action.
   On the token, record a controlled result as a **fixture** and select the
   matching incident. Check delivery separately. A sent email means the
   channel accepted it.
6. Remove the test profile and repeat the baseline. Use **Retire campaign**
   when finished. Confirm removal on the next agent check-ins. Review
   changed or preserved files with the owner.

## Interpret the results

| Evidence | What it establishes |
|---|---|
| Endpoint probe | A request reached the service. |
| MCP initialization or tool list | A client requested discovery. Startup can do this automatically. |
| MCP inventory tool call | A request named the simulated tool. An operator or software could have sent it. |
| Synthetic marker match | The submitted marker matched this token. |
| Document link requested | A client fetched the remote reference. Indexing and reading can leave no trace. |

The view counts requests within the latest 200 incidents by event time for
one token. It displays them by API receipt time. Several requests can
belong to one session. A linked check belongs to that exact incident.
Blocked and missed checks appear separately. **Unverified** means no
matching check is present in the available history.

If the list stays empty, confirm the token is active and the test client
can reach the gateway. Follow the link manually from the same workspace.
If only the manual request appears, inspect preview and network policies.
For missing notifications, check [delivery](delivery.md) and channel filters.

## Reproduce the local comparison

On Linux, build with `pnpm build`. Use Node with SQLite FTS5, user
namespaces, iproute2 and both CLIs installed under `/usr/bin`. Run from
the repository root. The harness creates temporary profiles and uses
loopback only. It requires no model account.

```sh
unshare -rnmu bash -c 'ip link set lo up && node scripts/e2e/assistants.mjs'
```

| Tested client | Result in the isolated lab |
|---|---|
| Claude Code 2.1.351 | Listing servers caused discovery. Explicit invocation remains untested. |
| Codex CLI 0.178.0 | Status caused discovery. An operator request through the app server produced one high-severity tool call. |
| SQLite FTS5 | Indexing and retrieval stayed quiet. Following the retrieved link produced one medium-severity incident. |

Both CLIs were quiet during short empty-profile and removal checks.
These results cover the tested versions and actions. Autonomous model
decisions, desktop clients and long idle periods remain unverified.
