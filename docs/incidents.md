# Investigate incidents

Open **Incidents → Groups** to see repeated hits together. Choose **Single incidents** to inspect one event per row. Dashboard links to individual incidents open this view.

Filter either view by severity, token type or acknowledgement. Free-text search checks the raw event.

## How groups work

Each group covers one token and one source address. For an agent event without an address, the reporting agent identifies the source.

Hits join it while each arrives less than 24 hours
after the last, measured by when the API received them; a hit 24 hours or
more after the last opens a new group, and a group with no hit for 24
hours shows "quiet since".

A group card shows the highest severity, the
token, its latest incident, the source with its label, "N hits, M
unacknowledged, K suppressed", its first and last time and any
"suppressed: `<reason>`" badges (at most three per group); click it for its
incidents (the 200 most recent) and its notes.

## Manage an investigation

Open **Incidents → Groups** and expand a group. Anyone who can read incidents
can see its investigation. Users with `incidents:triage` can update it.

1. Enter an analyst or team in **Assigned to**. Use a consistent spelling so
   teammates can filter by the exact name. Clear the field to unassign the
   group. This label grants no access and sends no notification.
2. Change **Investigation status** from **New** to **Investigating**.
   Record findings and next steps in **Analyst notes**. Keep secrets out of
   the notes. Select **Save investigation** before leaving the group.
3. To close the investigation, choose **Resolved**, pick a **Resolution
   reason** and save. To reopen it manually, choose **Investigating** and save.

Use the investigation status filter to find outstanding work. Select
**Unassigned** to find groups without an owner, or enter an exact name and
select **Apply**. These filters apply to groups only.

Resolution and acknowledgement are independent. Resolving a group leaves
its alerts and unacknowledged count unchanged. A new hit in a resolved group
returns it to **Investigating**, clears its reason and keeps the assignee
and notes. After the 24-hour grouping window a hit starts a new, unassigned
investigation. Existing groups start as **New** when you upgrade.

If someone edits the investigation while you are working, or a hit arrives
before you resolve it, the console refuses the stale save. Copy any unsaved
notes, choose **Discard draft**, review the latest group and reapply your
changes. The audit log records who updated the group. Group notes are one
shared field, so saving replaces the previous text.

## Acknowledge a group

**ack** on a card
acknowledges what the API received up to the newest hit the card shows,
and **ack n selected groups** does the same for the selected cards, up to
the newest hit shown among them: a hit that arrives after the page was
read stays unacknowledged, and makes its group unacknowledged again.

**hide suppressed** hides the groups whose every hit was suppressed.
A suppressed incident counts as unacknowledged until someone acknowledges
it, on the dashboard too.

## Search older incidents

The single view shows the 100 most recent
incidents under the filters, and **load more** reads the next 100 after
the last one shown (by the list's cursor, so an incident that arrives
meanwhile is neither repeated nor makes an older one skipped), as far
back as there are incidents.

Every 15 s (and when you acknowledge or
note something) the list reads again as many rows as it shows, up to
500, so an incident someone acknowledged elsewhere shows as acknowledged
within one refresh; a list of more than 500 is cut back to the newest
500, and **load more** goes on from there.

A search (the text filter)
reads at most 50,000 incidents at a time, newest first: when it stops
there before it fills the page, the list says how many it found among
the newest incidents searched so far, and **search older incidents**
goes on into older ones (it may find none in a step, and still go on);
the refresh reads the newest 250,000 incidents of a search again and
keeps what it found further back.

## Review evidence

In **Single incidents**, select a row or focus it and press Enter.
**Source and decoy** shows the address, available GeoIP and network
information, and any reported client. A client can supply its own name.

**Timeline** orders the observation, receipt and recorded alert sends
in UTC. Expand a time to see it in your local time zone. Check **Alerts**
for retries and delivery status.

Under **Related incidents**, choose **Same IP** or **Same decoy** to see
up to five recent matches. Open a match in a new tab to keep your notes
in view. Several devices can share an IP address. **Same IP** is
unavailable when the console has no source address.

Expand **Raw event JSON** for the underlying event. Operators with triage
access can save notes and acknowledge incidents. For bulk review, select
multiple unacknowledged incidents and choose **ack n selected**.

A source address inside a known network carries the label
of the most specific one, "`<label>` (`<network>`)"; an address an
enrolled agent's last heartbeat came from names that agent (up to five,
then "and N more"), and the tooltip reads "agent `<host>`: last heartbeat
from this address `<time>`".

That says where the agent's heartbeat came
from, not that the agent did anything: several hosts behind one NAT
share an address, and an agent is named only if it was heard from in
the last 7 days. The agent's address is the one the API sees, through
`F0_TRUSTED_PROXIES` like every client address.

Labels are shown, never
used: they change no severity and no alert. Severity colors: solid red = critical (a planted
credential used against a honeypot, or a cloud decoy's key used; only
the API sets it), red = high,
amber = medium, blue = low.

An incident linked to a breadcrumb carries
a mark, "breadcrumb: confirmed" or "breadcrumb: likely", and its detail
says which breadcrumb ([What an incident shows](breadcrumbs.md)).
An incident's panel lists its **ATT&CK techniques**, and a group card
its group's, each id linking to its page on attack.mitre.org
([Techniques](techniques.md)).

An incident reported by an agent names the reporting host, with a link
to it on the Agents page.

## Handle captured credentials

A captured password or NTLM hash is not shown:
the event says "password captured (N characters)", and an analyst or
admin can press **Reveal** to see the value (confirming your identity first
when the [session asks](sign-in.md)).

Every reveal is recorded in
the audit log. Copying a revealed value puts it on your clipboard, and
the console does not clear it: when the value is hidden, it says the
clipboard still holds it. Values are deleted after 30 days by default;
after that the incident shows them as expired.

![Incident groups with severity, source address and unacknowledged hits](img/console-incidents.png)
