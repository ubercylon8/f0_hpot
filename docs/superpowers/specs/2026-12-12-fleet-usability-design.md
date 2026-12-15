# Fleet usability: organised decoys, grouped incidents, fleet policy, automation, packages

Date: 2026-12-12. Status: approved by the maintainer's standing instruction
(phases 2 to 5 run on the author's rulings). Phase 4 of the roadmap.

## 1. Why

f0_hpot works for one operator watching a handful of decoys. A survey of
`master` (after Phase 3) found where it stops working at the size of an
enterprise fleet: hundreds of tokens, dozens of agents, several people.

1. **Decoys cannot be organised.** A token has a type, a status and a
   500-character memo. There are no tags, no owner, no record of where it
   was planted, no review date. The token list takes no filter and no page:
   it returns every token, counting each one's incidents in its own query.
2. **Triage is one row per hit.** A scanner that touches one honeypot a
   thousand times makes a thousand rows. There is no way to say "this
   address is our vulnerability scanner", and an internal source address is
   shown as a bare number even when it is one of our own enrolled hosts.
3. **Alert routing cannot follow organisation.** A channel filters on
   severity, token type and token id; a team cannot receive only the alerts
   for the decoys it owns.
4. **Fleet configuration is per agent and racy.** Each agent's sensors are
   edited one agent at a time; two people saving the same agent overwrite
   each other without warning; any change restarts every sensor on the host
   and drops open honeypot sessions. Anyone who holds an enrolment token
   and enrols first receives the agent's planted breadcrumbs.
5. **No machine-readable API description**, and the MCP server cannot see
   sensors, groups or coverage.
6. **No packages.** Agents are installed by a one-line command; there is
   nothing a software-distribution tool (Intune, GPO, Ansible, a Linux
   package repository) can install.
7. **No coverage view.** Nobody can answer "which techniques and which
   hosts does our deception cover?"

## 2. Goals

- An operator can tag, own, place and date every token, find any token by
  those fields in a list that pages on the server, and route alerts by tag.
- Repeated hits from one source on one decoy are one incident group that is
  acknowledged once; known internal addresses carry a name; an authorised
  scanner's hits are recorded and labelled but do not page.
- A sensor profile is defined once for a group of agents and applied to
  every member; concurrent edits are refused, not lost; a change restarts
  only the sensors it changed; an enrolment can be held for approval.
- The API is described by an OpenAPI document generated from the same zod
  schemas that validate it; MCP can read agents, sensors, groups and
  coverage and do safe triage.
- deb and rpm packages, and a Windows MSI if it can be built and checked
  reproducibly in CI, install the agent and enrol it from a configuration
  file.
- A coverage page shows which ATT&CK techniques, hosts and networks have a
  decoy.

## 3. Non-goals

- Multi-tenancy, SSO, an organisation model: ProjectAchilles brings those
  (integration spec, after Phase 5).
- Performance work beyond removing the obvious N+1 on the routes this phase
  touches; benchmarks and budgets are Phase 5.
- New token types or sensor kinds.
- A ticketing system: an incident group has an acknowledged state and notes,
  not assignment, SLA or workflow.

## 4. Anti-goals

- **Suppression that blinds.** A suppression must never delete or hide an
  incident, never apply to a `critical` incident (proof of credential or
  cloud-key use), never be open-ended, and its creation must itself raise a
  system alert, so a stolen operator session cannot silence the product
  quietly.
- **An LLM that can blind the product.** Incident text is attacker
  controlled and reaches the MCP client's model. MCP gets no tool that
  creates a suppression, disables or removes a sensor, deletes a token or
  reveals a secret.
- **Fleet policy that widens the console's power over hosts.** A group
  profile carries sensors only. Deployments, planted files, breadcrumbs and
  `winlog` token lists stay per agent, behind the rules Phase 3 set.
- **A package that enrols silently with a secret baked in.** Packages carry
  no enrolment token; enrolment reads a file the operator's tooling writes.

## 5. Approaches considered

**Group profiles: materialised (chosen) vs. resolved at delivery.** A
profile could be merged into each heartbeat answer at delivery time, but
sensor state, token bindings and every rule from Phases 2 and 3 are keyed on
`agent_sensors` rows. Materialising a profile into each member's rows (marked
as owned by the group, read-only per agent) reuses all of it; the cost is a
write per member on each profile save, small at fleet sizes of hundreds.

**Incident grouping: stored groups (chosen) vs. a query-time `GROUP BY`.**
Query-time grouping cannot carry an acknowledged state or notes and
re-groups on every page. A stored group keyed on token and source, opened by
the first hit and closed after 24 hours without one, matches the alert
throttle's key, so a digest and a group describe the same hits.

**Token expiry: review date (chosen) vs. automatic revoke.** A decoy that
stops alerting on a date nobody remembers is the worst failure a deception
product can have. Expiry marks the token as due for review, alerts once,
and changes nothing about detection.

**OpenAPI: generated from route metadata (chosen) vs. hand-written.** zod 4
has `z.toJSONSchema`; each route already declares its permission. A
registry of route schemas produces the document, a test fails when a route
has no entry, and CI fails when the committed document is stale.

**Packages: nfpm for deb/rpm, wixl for MSI (chosen) vs. platform-native
builders.** Both run on the Linux release runner and are pinned; the MSI is
dropped from this phase if wixl cannot produce a package that installs the
service, and the reason is documented.

## 6. Design

Delivered as four pull requests, each merged before the next starts.

### 6.1 PR 1: organisation and triage

**Token metadata.** New columns on `tokens`: `tags` (JSON array, at most 16,
each `[a-z0-9][a-z0-9._-]{0,31}`, stored sorted and unique), `owner` (text,
at most 120), `placement` (text, at most 500: where and how it was planted),
`review_at` (time, optional). Schemas in `packages/shared`. Set on create,
edited by `PATCH /tokens/:id` (`tokens:write`), audited. A bulk route adds
or removes tags on up to 1000 tokens. Placement and owner never reach a
generated artifact.

**Token list.** `GET /tokens` gains filters (`type`, `status`, `tag`
(repeatable, all must match), `owner`, `q` over id, memo, owner and
placement, `review` = `due`), keyset paging (`limit` ≤ 500, `cursor`), and
returns hit counts from one grouped query. Without parameters it keeps its
old answer shape for older consoles up to a cap, stated in the changelog.

**Review date.** A periodic job marks a token due when `review_at` passes
and raises one `system` alert per token ("token due for review"); the token
keeps detecting. The console shows due tokens and a filter for them.

**Alert routing by tag.** `alertChannelFilterSchema` gains `tags` (any of,
at most 32). System alerts carry no tags.

**Incident groups.** New table `incident_groups`: id, token id, source key
(the source address, or the agent id and sensor for an agent event without
one, or `-`), first and last seen, count, highest severity, unacknowledged
count, suppressed count, notes. Every new incident joins the open group for
its token and source key, or opens one; a group closes 24 hours after its
last hit. Acknowledging a group acknowledges its incidents; a new hit makes
it unacknowledged again. `GET /incident-groups` with the incident list's
filters and keyset paging; the incidents page shows groups by default and
the single incidents of a group on expand. Existing incidents are grouped
once by a migration.

**Known hosts.** New table `known_networks`: CIDR (IPv4 or IPv6, at most
1,000 entries), label (at most 80), note. Each enrolled agent's last
heartbeat source address is recorded. An incident's source address is
annotated, at read time, with the most specific matching network label and
with the agent whose last address it is. Annotations are shown as labels,
never trusted for severity.

**Suppressions.** New table `suppressions`: source CIDR (required), optional
token tags and token types, start and end (end required, at most 90 days
after start), reason (required), creator. An incident that matches an
active suppression is recorded with `suppressed_by` set, joins its group,
and sends no alert; a `critical` incident is never suppressed. Creating,
editing or ending a suppression needs `channels:write`, is audited, and
sends a `system` alert to every channel that accepts system alerts. The
incidents page shows suppressed incidents with their label and can filter
them out.

**Step-up for reveals.** A secret reveal (incident secrets, breadcrumb
passwords) through a console session requires the session to have been
confirmed with its key within the last 5 minutes; otherwise it answers
`401 step_up_required` and the console asks for the key again. API-key
callers are unchanged.

### 6.2 PR 2: fleet policy

**Agent groups.** New table `agent_groups` (name, description, a sensor
profile). An agent is in at most one group. A profile holds sensors of the
kinds `ssh`, `smb`, `rdp`, `http`, `file_watch` and their decoy files; not
`winlog`, breadcrumbs or deployments. Saving a profile, adding or removing
a member writes each member's group-owned `agent_sensors` rows in one
transaction and refuses the whole save if any member would break a rule
(port clash with its own sensors, platform, the 64-sensor cap). Group-owned
rows are read-only on the agent's own sensor editor.

**No lost edits.** `agents.sensors_version` increases with every change to
an agent's sensors; `PUT /agents/:id/sensors` and the group save require the
version they were edited from and answer `409 sensors_changed` otherwise.

**Restart only what changed.** The agent compares each delivered sensor with
the running one by id and configuration; it stops removed and changed
sensors, starts new and changed ones, and leaves the rest running with their
sessions.

**Enrolment approval.** A managed enrolment token has `approval` `required`
or `auto` (new tokens default to `required`; existing tokens are migrated as
`auto`; the bootstrap token follows `F0_ENROLL_APPROVAL`, default `auto`).
An agent enrolled with approval required is `pending`: its heartbeats are
answered with no sensors, deployments or files until an `agents:write`
principal approves it (audited); rejection deletes it. Re-enrolment follows
the same rule.

**Lighter polling.** `GET /agents?view=summary` without sensors and
configurations; the dashboard and the breadcrumb page use it.

**Persona warning.** The sensor editor and the group editor warn when one
host would present two operating systems (an Ubuntu SSH shell beside a
Windows SMB or RDP identity).

**Captured credentials stay off the agent's disk.** The spool keeps a
captured value's name and length only; the value is held in memory under the
event id and sent with the event. After an agent restart an unsent event is
sent without the value.

### 6.3 PR 3: automation and coverage

**OpenAPI.** A route registry pairs every route with its body, query and
answer schemas and permission; `GET /api/v1/openapi.json` (`read`) serves an
OpenAPI 3.1 document built with `z.toJSONSchema`; `docs/openapi.json` is
committed; a test fails for a route missing from the registry, and CI fails
when the committed document differs from a fresh build.

**ATT&CK mapping.** A table in `packages/shared` maps each token type, kind
and sensor kind to ATT&CK technique ids. Alerts' structured payloads (SIEM,
webhook) carry `attack.techniques`; incidents show them.

**Coverage page.** Techniques covered, by how many active decoys and on
which hosts; hosts and known networks with and without a decoy; agents with
no enabled sensor; tokens due for review.

**MCP.** New read tools: `get_agent`, `list_agent_groups`,
`list_incident_groups`, `get_coverage`, `list_suppressions`. New write
tools within the key's permissions: `acknowledge_incident_group`,
`tag_tokens`. Nothing that creates a suppression, edits or disables a
sensor, deletes a token or reveals a secret (section 4).

### 6.4 PR 4: packages

`nfpm`-built `.deb` and `.rpm` for amd64 and arm64: the binary in
`/usr/bin`, a systemd unit, a postinstall that enrols only if
`/etc/f0-deception-agent/enroll.env` exists (server URL and token; read,
used, then removed) and otherwise leaves the service disabled; removal stops
and unregisters the service and keeps the state directory unless purged.
An MSI (if `wixl` can build one that registers the service) that takes
`SERVER` and `ENROLL_TOKEN_FILE` properties for Intune and GPO. Packages
are built and checksummed in the release workflow, included in the signed
manifest and the SBOM, and inspected in CI (`dpkg-deb`, `rpm -qp`).

## 7. Testing

Every route rule has an API test, including the refusals; the grouping and
suppression rules have tests at their boundaries (24 hours, 90 days,
`critical`); the agent's partial restart has a test that an unchanged
honeypot keeps its session; console words have unit tests; the console
suites cover each new page; the packages are inspected and, for deb, installed
in a container in CI.

## 8. What is left to the builder

Column and index names, page layouts and wording within the existing
console's voice, the job interval for review dates, and the exact ATT&CK
table, which must be checked against MITRE's published technique ids.
