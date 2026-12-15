# Test and tune alerts

Configure channels under **Alert Channels**, then press **test** on the
card, or use the API:

```sh
curl -X POST -H "authorization: Bearer $F0_KEY" $F0/api/v1/alert-channels/<id>/test
```

Throttling: one immediate alert per (token, source IP) by default
(`F0_MAX_ALERTS_PER_MINUTE`), then digests of the further hits. Incidents
are ALWAYS recorded even when alerts are throttled, and when a
suppression holds their alerts back. A suppressed incident never reaches
the throttle, so a suppressed scanner's flood cannot use up a token's
alerts.

A channel can be limited to tokens with some tags. `docs/ALERTING.md`
has the details, and the system alerts about failing channels, gateways,
silent agents, failed sensors, tokens due for review and suppression
changes.

No alert carries a captured password or NTLM hash; it says only that one
was captured and how long it is.

Incident and digest alerts name their ATT&CK techniques
([Techniques](techniques.md)): `attack` in the webhook JSON,
`attack` and the ECS `threat.*` fields in Elasticsearch, and an
`attack_techniques` parameter, a `techniques=` field or a `Techniques:`
line in syslog, Loki and email (`docs/ALERTING.md`, "Alert payload").

Channel notes:
- **webhook**: JSON POST of the whole alert, signed with HMAC-SHA256 in
  `x-f0-signature-256` when it has a secret (`docs/ALERTING.md`, "Webhook
  signatures"); a webhook created before this signing existed sends the
  secret itself in `x-f0-signature` until switched
- **syslog**: UDP RFC5424, severity-mapped (critical→alert, high→critical)
- **elasticsearch**: indexes to `<url>/<index>/_doc`
- **loki**: pushes log lines with labels `{app="f0_deception", severity=…}`
