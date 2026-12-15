# Known networks and suppressions

## Label a network

Choose **Add network**. You can name up to 1,000 networks. Give each a label of up to 80 characters and an optional note. Incidents from that network show the label.

![Known networks and the New suppression control](img/doc-sources.png)

 A network is written as `10.20.0.0/16`,
`2001:db8::/32` or one address; one with host bits set is refused with
the network meant ("did you mean 10.0.0.0/8?").

## Schedule a suppression

Choose **New suppression** to hold back alerts during an authorized scan. A suppression names a network no wider than a /16
(IPv4) or a /48 (IPv6), optionally only tokens with one of some tags or
of some types, a start (empty for now, at most 30 days ahead), an end
(required, at most 90 days after the start; quick picks of 1, 7, 30 and
90 days) and a reason.

While it is active, matching incidents are
recorded, grouped and shown with "suppressed: `<reason>`", count as
unacknowledged, and count in hit counts, but send no alert and no
digest. A `critical` incident (a breadcrumb's password or a cloud key
used) is never suppressed, so an intruder who uses a planted credential
from the scanner's own network still pages.

Every create, change and end
is recorded in the audit log and sent as a `suppression_changed` system
alert to every channel that takes system alerts; if none does, the page
says "No channel receives system alerts: nobody was told about this
change." A suppression ends at its end time or when you **end** it, and
is then kept, never deleted; its start cannot change once it has begun.

At most 100 can be scheduled or active at once. Every role can see this
page; changing it needs `channels:write` (operator or admin).
