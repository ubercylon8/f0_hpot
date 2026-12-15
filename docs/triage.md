# Triage workflow

1. An alert arrives (console / SIEM / LLM ping). Open **Incidents**: it
   shows incident groups, newest activity first, so a scanner that hit one
   decoy a thousand times is one card, not a thousand rows. Filter to
   **unacknowledged**.
2. Read the card: the token and its type, the latest incident, the
   source and its label, how many hits and since when, and whether the
   group is still active. Look at `critical` groups (a planted credential
   or a cloud key used; filter severity `critical`) before the rest, and
   follow [After a critical incident](breadcrumbs.md#after-a-critical-incident).
3. Assess the source. A known network's label tells you whose range it
   is; an agent named beside the address tells you an enrolled host's last
   heartbeat came from there, not that it acted (check the host). An
   internal address you do not know means a possible compromise to walk
   back; an outside one is often a scan.
4. Expand the group for its incidents: open one for the source IP, user
   agent, exact request or DNS query, and the captured evidence. Write what
   you found in the group's notes (or an incident's notes).
5. Acknowledge the group with **ack** (or several with **ack n selected
   groups**). Only what the page showed is acknowledged: a later hit from
   the same source makes the group unacknowledged again (or, 24 hours or
   more after its last, opens a new one), so a source that comes back is
   seen again. Escalate through your normal IR process if warranted.
6. A source you expect, such as a scheduled authorised scan, belongs on
   **Sources**: name its network as a known network, and, for the time the
   scan runs, add a suppression with the reason. Its incidents are still
   recorded and shown, marked "suppressed: `<reason>`", and still need
   acknowledging, but page nobody; a `critical` one still does.

   Prefer a
   narrow network and a short window, and end the suppression when the
   scan is over.
