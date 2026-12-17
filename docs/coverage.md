# Coverage

Open **Coverage** to find gaps across ATT&CK techniques, hosts and known networks. Every role can view this page. It refreshes every 30 seconds or when you choose refresh.

![Technique coverage with counts of tokens, sensors and hosts](img/doc-coverage.png)

## Read the coverage cards

Check active tokens by their latest validation result. Results older than 90 days are stale. Each token keeps its last 20 checks. Record the client and distinguish a controlled fixture from observed activity. Link a successful check to a qualifying incident from the last 24 hours. Record blocked or missed checks separately. Only a recent observed check counts an audit watch toward technique coverage. A check records operator evidence and cannot guarantee continued delivery.

- **ATT&CK techniques**: every technique a token type, `ad_account`
  kind or sensor kind maps to ([Techniques](techniques.md)), with
  its tactics; **Tokens**, the covering tokens of a mapped type or kind
  that no agent sensor names; **Sensors**, the covering sensors whose
  kind, or a covering token they name, maps to it; **Hosts**, how many
  agents run such a sensor or hold such a token as a delivered
  deployment, with up to three named (each a link to the agent; the
  tooltip names up to 20).

  A technique with no token and no sensor is
  listed last, marked **no decoy**. The page counts only what would
  raise an incident now:
  - a token covers while it is **active** (a paused or revoked token's
    hits are not recorded); an `aws_keys` or `azure_config` token only
    once its key is **armed** (before that there is no key to use); an
    `ad_account` token only through an enabled `winlog` sensor that
    lists it, since nothing else reports one: a decoy account on no
    domain controller's sensor counts nowhere;
  - a token a sensor names (a honeypot's own token, an account a
    `winlog` sensor lists) counts with its sensor, never on its own and
    never twice, even while that sensor is disabled: a token named only
    by a disabled sensor counts nowhere;
  - a sensor covers while it is **enabled**, its agent has not reported
    it **failed** (the port taken, say; a sensor just saved, with no
    state yet, counts), a token it reports against is active (its own
    token, or for a `winlog` sensor one of its accounts), and its agent
    is approved and **seen within the last 24 hours**;
  - an agent not seen for more than 24 hours (its last heartbeat, or
    its enrolment before one) covers nothing: its sensors, delivered
    deployments and breadcrumbs count for no technique and give it no
    decoy, because a stopped agent or a dead host would raise nothing.

    A host down for less than a day still shows covered, so a short
    outage does not make coverage flap.
- **Hosts without a decoy**: how many approved agents have a decoy, and
  the ones without (up to 200 listed, with when each was last seen). A
  host has a decoy when its agent was seen within the last 24 hours and
  runs a covering sensor (above), holds a delivered deployment of a
  covering token, or has a planted breadcrumb (its file on the host, as
  the agent last reported).

  A host not seen for more than 24 hours is
  listed with a **stale** mark, and the card says how many are stale.
  Agents waiting for approval are not among the hosts: the card says
  how many wait. Below it, **Agents with no enabled sensor** (up to
  200): they may still hold a token or a breadcrumb, but run no
  honeypot or watcher; a stale agent's or a failed sensor still counts
  as enabled here, since the agent was told to run it.
- **Known networks**: for each network on the Sources page, the agents
  whose last heartbeat came from inside it and how many of them have a
  decoy (highlighted when fewer). A network is matched by the
  address the API saw the heartbeat come from, so hosts behind a NAT
  are counted in the network of its outside address, not their own.
- **Tokens due for review**: active tokens whose review date has come,
  oldest first (up to 50 named, with the total), each linking to the
  token; **show on the Tokens page** opens the token list filtered to
  **review due**.

A list longer than the card shows ends in "N more", which opens the
rest the page holds; past what the API sends, it reads "N more, not
listed here". Host names, labels, memos and owners are shown as inert
text: an agent's host name is whatever the host says it is.

## Detection health

Active files count completed deployments on active tokens with an agent and no pre-existing-file note. They reflect the last report. MCP discovery counts initialization and listing separately. Calls count simulated tool requests. Delay is the mean difference between event time and receipt, excluding missing or negative samples. Source clocks can be wrong. Delivery rows include pending and failed work. Each sample covers at most the last 500 inserted rows.

Under **Check collector snapshots**, select local checkpoint JSON files to inspect collection times and counts. Results stay in the browser. Check again after the next scheduled run. A recent checkpoint with zero matches can mean a quiet source or missing upstream logging.

On **Tokens**, use **AI packs and investigations** to create a set for one placement. Enter the exact tag to review or export a timeline. For a fleet, use the campaign commands in scripts/ops/README.md. Only campaign deployments support queued retirement by deployment ID.

## First campaign

Use [client evidence](client-evidence.md) to compare discovery, link requests and tool calls for each deployed file.

The Dashboard links each setup step to its console page. Check gateway status, enable an alert channel, then enroll and approve a Windows or Linux agent. Confirm a recent heartbeat and available host writer. Use **Campaigns** to select one host or add all members of a group. The selection is a snapshot. New group members do not automatically receive files.

1. Start with **Knowledge base** for one Markdown reference per host. Supply an owner and future expiry in local time. Enter an existing alert tag if the channel filters by tag. Check the channel's severity, token type, throttling and suppression rules separately.
2. Select authorized hosts and enter an absolute directory for each. Use a dedicated location outside the agent installation. Preview checks online state, approval, capacity and path rules. The agent makes the final decision after resolving the destination. Verify the listed hosts and file count, then approve.
3. Wait for **done**. Each file has its own token. A failed operation can leave a partial campaign. Inspect the rows before retrying. An unqueued token can be retired with the campaign.
4. Follow the document's link once from the test host. Confirm the latest incident and delivery. Open the token and record the matching controlled check as a fixture. The last checklist step requires a recorded successful check and a sent incident delivery for the same latest incident on one deployed token. Sent confirms channel acceptance. Later events, delivery retention and check history can change this result.

**Retire campaign** asks for confirmation before pausing its active tokens and requesting removal. The server checks expiry every 30 seconds while its worker runs. Browser sessions and operator cron jobs are unnecessary for console campaigns. The original expiry and placement stay fixed even if someone later edits review metadata. Unrelated tokens sharing a tag remain unchanged. A disconnected agent must reconnect to remove a file. Changed and unowned files stay in place. Review refusals before declaring cleanup complete. Campaign history shows up to 1,000 placements with open campaigns first.

The CLI workflow in scripts/ops/README.md still uses its own journal and scheduled expiry. Campaign creation never provisions live cloud accounts or alters active client configuration.

Campaigns support up to 100 selected hosts and 300 placements. Operators and administrators have both token and agent write permissions. The console records manual retirement under the operator and scheduled expiry under the system. A failed deployment cannot be requeued under the original assignment. Retire it, resolve the refusal and preview a fresh campaign. Deleting a token leaves the assignment for cleanup and reserves its campaign tag.
