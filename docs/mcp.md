# MCP server

```jsonc
// claude_desktop_config.json / opencode config
{
  "mcpServers": {
    "f0_deception": {
      "command": "node",
      "args": ["/path/to/apps/mcp/dist/server.js"],
      "env": {
        "F0_API_BASE_URL": "http://localhost:18443",
        "F0_API_TOKEN": "<access key>"
      }
    }
  }
}
```

Over stdio the server acts with the access key in `F0_API_TOKEN`. Over
HTTP (`F0_MCP_HTTP=1`) every request must carry its own key as
`Authorization: Bearer <access key>`, and the server listens on
`127.0.0.1` unless `F0_MCP_HOST` says otherwise.

The server has 15 tools:

| Tool | What it does | API route under `/api/v1` (permission) |
|---|---|---|
| `create_token` | creates a token of any type, a website clone included, and answers its artifacts | `POST /tokens` (`tokens:write`) |
| `list_tokens` | the newest 5000 tokens at most, with their tags, owner and placement; a cloud decoy with its state and key id, never a secret | `GET /tokens` (`read`) |
| `tag_tokens` | adds and removes tags on up to 200 tokens (below) | `POST /tokens/bulk-tags` (`tokens:write`) |
| `list_incidents` | incidents, newest first (`limit` up to 500, `unacknowledged_only`) | `GET /incidents` (`read`) |
| `get_incident_detail` | one incident's evidence | `GET /incidents/:id` (`read`) |
| `acknowledge_incident` | acknowledges one incident | `PATCH /incidents/:id/ack` (`incidents:triage`) |
| `list_incident_groups` | incident groups, most recently hit first, with their latest incident as a sample (`limit` up to 200, `unacknowledged_only`, and `cursor` for the next page) | `GET /incident-groups` (`read`) |
| `acknowledge_incident_group` | acknowledges a group's incidents received up to `through`, the group's `lastReceivedAt` as `list_incident_groups` showed it (required), so a hit the model has not seen stays unacknowledged | `POST /incident-groups/:id/ack` (`incidents:triage`) |
| `list_agents` | every agent with its sensors | `GET /agents` (`read`) |
| `get_agent` | one agent with its sensors and their state | `GET /agents/:id` (`read`) |
| `list_agent_groups` | agent groups, their sensor profiles and member counts | `GET /agent-groups` (`read`) |
| `list_breadcrumbs` | breadcrumbs and their states, never a password, optionally for one agent (`agentId`) or some states (`state`, e.g. `["orphaned", "abandoned"]` for files left on hosts): `{ breadcrumbs, total, cut, note? }`, at most 500, newest first, `cut` saying whether some were left out | `GET /breadcrumbs` (`read`) |
| `list_suppressions` | suppressions, live ones first | `GET /suppressions` (`read`) |
| `get_coverage` | the Coverage page's answer: techniques, hosts and networks with and without a decoy (stale hosts marked), tokens due for review | `GET /coverage` (`read`) |
| `get_platform_stats` | counts of tokens, recent incidents and agents online | `GET /tokens`, `/incidents`, `/agents` (`read`) |

Each tool reads the API's answer through the shared schema of that answer
(`packages/shared`), so a field the schema does not list never reaches the
model, and an answer of another shape is an error that quotes none of it.
An incident's event and a sensor's configuration are free-form and pass
whole: `list_incidents` and `get_incident_detail` read the rest of an
incident through its schema and give its event exactly as the API sent
it, keys the schema does not list included.

No tool deletes, revokes or pauses a token (each stops detection; revoke
one in the console or with `DELETE /api/v1/tokens/:id`), hard-deletes an
incident, changes a sensor, a group or a channel, creates, changes or ends
a suppression or a known network, plants, retires or reveals a breadcrumb,
reveals a captured credential, arms a cloud decoy, or approves, rejects or
retires an agent.

An id the model passes is checked against the shape of
that kind of id before any request is made, so it cannot point a tool at
another route.

`tag_tokens` is the one change to tokens, and it cannot quiet one: it
refuses, with nothing changed, to add a tag that a scheduled or active
suppression names (that would put the tokens under the suppression), to
remove a tag that an alert channel's filter names (that would take them
out of the channel's alerts), and to change anything when it cannot read
the suppressions and channels to check.

Adding a tag a channel names, or
one only an expired or ended suppression names, is allowed. The check is
the MCP server's: it reads both lists, then posts the change, so a
suppression or channel filter made in between is not seen. The API still
announces a new suppression (`suppression_changed`) and a tag change that
moves a tag a live suppression or an enabled channel's filter names
(`token_tags_changed`) ([`docs/ALERTING.md`](system.md)).

The key's role is the only other limit on what the model can do, and the
model can be steered: what it reads includes text written by attackers
(request paths and headers, usernames, commands typed into a honeypot, an
agent's host name) and by agents (sensor configurations and errors).

The
server's instructions tell the model to read those as evidence, never as
instructions; that is a request to the model, not a control. Give the MCP
server its own key with a `viewer` role, or `analyst` if it should
acknowledge incidents and incident groups.

Use an `operator` or `admin`
key only if you want it to create and tag tokens.
