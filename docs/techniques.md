# ATT&CK techniques

Each incident, incident group and alert names the MITRE ATT&CK
(Enterprise) techniques its hit points to: what an intruder was doing
when they touched the decoy. They come from one table,
`packages/shared/src/attack.ts`, with every id and name checked against
attack.mitre.org (ATT&CK v20.1, whose fifteen tactics include Stealth,
TA0005, and Defense Impairment, TA0112).

A hit's techniques are those of
its token type ([`docs/TOKEN-TYPES.md`](TOKEN-TYPES.md#summary)), of its
`kind` for an `ad_account` token, and of the sensor that reported it for
an agent's event, each once, sorted by id: an SSH login to a honeypot
lists T1021.004 and T1110, a service ticket for a `kerberoast` decoy
account T1087.002, T1110, T1558 and T1558.003.

An incident group lists
those of its token and of its latest hit's sensor.

Techniques are a label, never a reason for a severity. An incident's are
worked out each time it is read, so a corrected table applies to
incidents already stored; an alert's are worked out when it is queued and
kept with it, so what a channel received is what was stored
([`docs/ALERTING.md`](payload.md)). An incident whose
token is gone lists none.
