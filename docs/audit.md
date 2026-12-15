# Audit log

The audit log is a table in the API's database. Each row holds the time,
the actor (kind `key`, `env_admin`, `agent`, `system` or `anonymous`, with
its id, label and role), the action, the target, the source address, the
outcome (`ok`, `denied`, `error`) and a detail object.

A detail whose JSON
is over 4 KiB is stored as `{"truncated": true, "bytes": <size>}`, so no
request can grow the table by more than that a row.

**Recorded:**

- every request a console principal (an access key, a session, the admin
  token, or open mode's anonymous admin) makes to a route that needs a
  permission other than `read`, whatever the method, with its outcome;
  `POST /api/v1/incidents` writes its own rows instead (below);
- every `403`, including refusal of access-key sign-in when disabled;
- sign-in, failed sign-in (including a fixed reason for OIDC), sign-out, key created, key
  revoked, and a use of an expired key (once an hour per key);
- every credential reveal (the names revealed, never a value), every view
  of the bootstrap enrollment token, and every read of the audit log
  itself. A reveal's row is written before the values are sent: when it
  cannot be written, the reveal answers `500 audit_unavailable` and sends
  no value;
- a channel edit, with the names of the config fields that changed (never
  a value) and whether the destination changed;
- user listing, disable, enable and ending sessions. Unmapped sign-in
  details retain up to 256 characters each of issuer and subject locally.
  The audit API exposes only the reason from these details.
- an incident posted by hand with a user session, console key or the admin token;
- an agent enrolled (with whether it waits for approval), an enrollment
  refused, an agent report refused (but for `403 agent_pending`, below),
  an agent approved or rejected (`agent.approve`, with its enrollment
  token, whether it re-enrolled and the breadcrumbs its approval sends;
  `agent.reject`, and an agent retired, `agent.revoke`, each with the
  host's name, the enrollment token it came in with and the breadcrumbs
  it orphaned), and an enrollment
  token's approval switched (`enrollment_token.update`, from and to);
- an agent's sensors saved, with the version saved from and to and how
  many sensors were kept, changed, added and removed, and an agent group
  created, changed, deleted, or its members added or removed
  (`agent_group.create`, `.update`, `.delete`, `.members_add`,
  `.member_remove`: the sensors' count, how many are enabled, kinds and
  token ids, the version, for a save how many profile sensors it removed
  and disabled, how many members changed and up to 64 of their ids, for a
  member removal the member and how many of its rows went, never a
  file's content);
- a breadcrumb planted, retired, abandoned or its password revealed
  (`breadcrumb.plant`, `.retire`, `.abandon`, `.reveal`; a reveal's row,
  written first as for a credential reveal, never holds the password),
  and each change of a breadcrumb's state that its agent reports
  (`breadcrumb.state`, below);
- a token's tags, owner, placement or review date changed
  (`token.update`, naming the fields that changed and the tags added and
  removed, never the owner or placement text) and tags changed on many at
  once (`token.bulk_tags`, the count and the tags);
- an incident group acknowledged (`incident_group.ack`,
  `incident_group.bulk_ack`, with the count acknowledged and the `through`
  bound) or its notes written (`incident_group.notes`);
- a known network created, changed or deleted (`known_network.create`,
  `.update`, `.delete`, with its network and label; an edit that changes
  nothing writes no row), and a suppression created, changed or ended
  (`suppression.create`, `.update`, `.end`, with its network, its window
  on a create, and the fields changed and its end on an edit; every edit
  is a change, recorded and announced);
- a step-up (`auth.step_up`), a refused one (`auth.step_up_failed`), and a
  request refused with `401 step_up_required` (the route's own action,
  outcome `denied`, reason `step_up`); none holds the key;
- start-up events: open mode in effect, plaintext mode in effect, secrets
  sealed, master key rotated, breadcrumb passwords keyed again
  (`system.breadcrumb_keys_rekeyed`); and each retention run that deleted
  anything.

## What the log omits

Audit rows never contain a request body or secret. The following activity stays outside the audit log.

- Other reads and incidents posted in open mode.
- Most `401` refusals. Exceptions include failed sign-ins, use of an expired key once per hour and refused or required step-up checks.
- Individual gateway events, agent reports and heartbeats. Recording each would flood the log.
- A pending agent’s report. This is the only unrecorded `403` response (`agent_pending`). The API logs a count at most once per minute. The agent retries after approval.

Refusals that a caller can repeat at will are bounded so they cannot flood
the table: a refused agent report writes at most one row a minute per
agent and token, and five a minute per agent; a refused enrollment at most
one a minute per address and hostname, and five a minute per address.

The
next row written carries `suppressed: <n>`, the number of refusals that
got none. An agent drives a breadcrumb's state, so `breadcrumb.state` is
bounded the same way: a change of state gets a row when none was written
for that breadcrumb in the last minute, a change of its error text alone
when none was in the last 10 minutes, and each row counts the changes it
stands for (`suppressed`, `errorSuppressed`).

A change held back is kept
in memory and written later (by the next heartbeat, a timer, or a clean
shutdown), so the last state reached is in the log unless the API is
killed before then (`apps/api/src/breadcrumbs/deliver.ts`).

`GET /api/v1/audit` (`audit:read`) returns rows newest first, 50 by
default and at most 200 a page, paged with `before=<id>`, filtered by
`action`, `actor`, `outcome`, `since` and `until`. The console's Audit page
shows the same. No route changes or deletes a row. Rows older than
`F0_AUDIT_RETENTION_DAYS` (default 365, `0` keeps) are deleted by the
retention sweep.

The log protects against a console user covering their tracks through the
product. It does not protect against someone with write access to the
database file: rows are not hash-chained and not forwarded anywhere.
