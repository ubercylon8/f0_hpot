# Alerting Guide

The API checks gateway events against the token's `matchTrigger` rules.
For agent reports it checks the agent's token binding. A recorded incident
appears in the console even when a suppression prevents an alert.
The API records the incident and decides whether to alert in the
same transaction.

It queues one delivery per matching enabled channel. A worker in the API
sends the deliveries and retries them until they succeed or expire
(`apps/api/src/alerts/`).

Start with [channel setup](channels.md). Check [routing](routing.md) if an incident appears without a notification. For an unhealthy destination, review [delivery attempts](health.md).

No alert carries a credential a honeypot captured: those stay in the
console's vault, and an alert says only that one was captured
([Alert payload](payload.md)).

## Integration status — read this before you pick a channel

| Channel | Status |
|---|---|
| `webhook` | Exercised with a local receiver in `scripts/e2e/channels-ui.mjs`. |
| `syslog` | Exercised with a local receiver in `scripts/e2e/channels-ui.mjs`. |
| `email` | Config validation and delivery are exercised against a local test SMTP sink in the e2e suite. Sending a real alert needs an SMTP relay you supply — host, port, and (usually) credentials; nothing is bundled. |
| `elasticsearch` | Wire format only — method, path, request body, and the Basic-auth header have been asserted against a local mock sink, not against a real Elasticsearch cluster. Expect to work through index-mapping conflicts on the dynamic `event` object and any TLS/auth specifics of your deployment. |
| `loki` | Wire format only, same caveat as `elasticsearch` — asserted against a local mock sink (push endpoint, labels, the `X-Scope-OrgID` tenant header), not a real Loki instance. Expect label-cardinality tuning on a real deployment. |

The webhook sender (`apps/api/src/alerts/webhook.ts`) posts f0_hpot's
[alert payload](payload.md) as JSON to every destination. For Slack
or Microsoft Teams, point the channel at a relay that converts this
`AlertPayload` JSON into the message format your receiver expects.

## In this guide

- [Channel settings](channel-config.md)
- [Delivery and retries](delivery.md)
- [Channel health](health.md)
- [Throttle and digests](throttle.md)
- [Routing filters](routing.md)
- [System alerts](system.md)
- [Alert payload](payload.md)
- [Webhook signatures](signatures.md)
- [Edit channel secrets](editing.md)
