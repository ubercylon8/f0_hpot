# Breadcrumb attribution

A breadcrumb is a file planted on an enrolled host that names a honeypot
and carries a credential made for that breadcrumb alone. Someone with
`agents:write` plants one (`POST /api/v1/agents/:id/breadcrumbs`): one of
four kinds (`ssh_config`, `rdp_file`, `credentials_note`, `script`), a
path on the planting agent's host, and a target, which is a honeypot
sensor of an enrolled agent named by the sensor's token id.

The request
has no password field: the API draws the password (`crypto.randomInt`;
every password style carries at least 64 bits, which a test holds it to)
and renders the file once, at plant time. The file is stored with the
password (`breadcrumbs.content`), both sealed when a master key is set
and in clear otherwise, and delivery sends those bytes and
never renders again.

An `.rdp` file carries no password: it names the
target and the user name only. Among breadcrumbs that are not final, a
target has each user name once. Two more kinds, `aws_profile` and
`azure_profile`, carry a cloud decoy's key instead, point at no honeypot,
and are linked by the cloud's own report of the key's use, not by a
password ([Cloud decoys](cloud-trust.md)); what follows is about the four
sensor kinds unless it says otherwise.

**Attribution.** At ingest, after the vault split and with the captured
values still in memory, the API asks which breadcrumb a captured
credential came from (`apps/api/src/breadcrumbs/attribute.ts`). It asks
only for an event posted with an agent key: a console key or the gateway
gets no attribution, so neither can use ingest to test a guess against
the breadcrumbs' passwords.

The link is by proof of the password, never
by what the client claims:

1. A clear-text password (an SSH login, a password given to the shell's
   `sudo`): one HMAC and one indexed lookup, against breadcrumbs in any
   state.
2. An NTLM response (SMB, RDP): the breadcrumbs planted with the user name
   the client sent, at most 16: those planted for this honeypot first,
   then those not in a final state, then the newest; each one's password
   is opened inside the store and the response checked against it.

   When
   the name could be a breadcrumb's, exactly 16 checks are made, however
   many breadcrumbs have it.
3. Otherwise, a user name the client sent, on this incident's own token:
   the breadcrumb planted for that target under that name, a `likely`
   link.

A proof (1 or 2) makes the incident `critical`, whichever honeypot it
was used on (`onTarget` says whether it was the breadcrumb's target). A
user name alone leaves the sensor's severity. A value the agent captured
but lost before sending it (an entry marked `lost`, above) is no proof:
nothing is compared, and the user name gives at most a `likely` link,
whose `passwordCheck` says nothing was captured.

The link is stored with
the incident (`breadcrumb`: the breadcrumb's id, kind and planting host,
`match`, `proof`, `confidence`, `ambiguous`, its state, `onTarget`, and
for a user-name link `passwordCheck`: whether a captured password was
compared with the breadcrumb's and did not match, nothing was captured,
or it could not be compared) and carried by every alert; it never holds a password, a hash line or an
HMAC.

The first proof of a breadcrumb's password on a token in an hour
alerts whatever the throttle holds; a user-name link is throttled like
any other hit, so a spray of common names cannot page the operator with
the planting host's name. A cloud breadcrumb is never a candidate for
any of the three: its row holds a generated password that appears in no
file, and its profile name is no user name a honeypot is sent.

**Who can read a breadcrumb's password.** In the console, only through
`POST /api/v1/breadcrumbs/:id/reveal` (`credentials:reveal`), which is
audited before the value is sent (`500 audit_unavailable` and nothing
when it cannot be), answered with `cache-control: no-store`, and limited
to 30 a minute per principal together with the incident reveal; like it,
it asks a console session to have been confirmed within the last 5
minutes ("Step-up for reveals").

For a cloud breadcrumb the reveal
answers the cloud key's secret in the same field, read from the cloud
decoy's sealed row. No list,
plant answer, MCP tool or alert carries it. The breadcrumbs table is
defined, read and written only in `apps/api/src/breadcrumbs/store.ts`; its
readers return no password, HMAC, key id or file, except the reveal's
read and the heartbeat's delivery of an agent's own files, and a test
holds those to their one caller each.

On the host the file holds the
password in clear, by design, and it travels to the planting agent in
its heartbeat answers: whoever holds that agent's key receives it.
Opening the re-enrollment window of an agent that is delivered
breadcrumbs therefore needs `credentials:reveal` as well
(`403 breadcrumbs_delivered` otherwise), opening any agent's window asks a
console session for a step-up, and a plant is refused while a window is
open (`409 reenroll_open`).

Approving an agent that waits for approval
(enrolled or re-enrolled with a token that holds its agents) is the same
kind of act and has the same two rules: a step-up for a console session,
and `credentials:reveal` when the agent is delivered breadcrumbs
(`403 breadcrumbs_delivered`); a breadcrumb is not planted on an agent
that waits (`409 agent_pending`). What that does not cover:

- After someone with `credentials:reveal` opens a window, whoever enrolls
  first under that host name within the hour receives the files: anyone
  holding an enrollment token that approves automatically. Under one that
  holds its agents, the files go only once someone approves that
  enrollment, so the approver, not the window, decides who receives them.
- Someone who re-enrolls an agent before anything is planted on it holds
  its key, and receives what is planted on that agent later (once
  approved, under a token that holds its agents).
- Someone with `agents:write` who can also enroll an agent can plant on
  an agent of their own and read those files.

Whoever can enroll or re-enroll agents is trusted with the content of
what is planted on them, as with the hosts themselves.

**Lifecycle.** Retiring a breadcrumb sends its agent a removal; the agent
removes the file only when it created it and it is unchanged
([What the console can make an agent write](writes.md)).
A removal the agent refuses leaves the breadcrumb `retire_refused`, which
an operator may abandon: the file stays on the host.

A `retiring` one may
be abandoned too, for an agent that will never answer (a host that is
gone): the file may still be on the host, and a removal result that comes
later is ignored. Deleting the planting
agent leaves its breadcrumbs `orphaned`: their files stay on the host, no
agent can remove them, and they still attribute.

Each breadcrumb reports
reads of its file on a reference token of its own (type `honeypot`),
bound to the planting agent.
