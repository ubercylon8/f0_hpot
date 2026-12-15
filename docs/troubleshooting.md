# Troubleshooting

| Symptom | Fix |
|---|---|
| No incidents but curl works | gateway's `F0_API_BASE_URL` must point at the API |
| DNS token silent | check :53/:15353 listener + NS/A records; test with `dig -p PORT @host name` |
| Agent shows offline | heartbeat every 60s — check `~/.f0-deception/agent.yaml` server URL matches |
| "sensor not available in this build" | rebuild the agent binary |
| Email token silent | MX record + the gateway's actual SMTP ingest port (`F0_SMTP_PORT`, default `2525` — not 25 unless you chose that) reachable from the sender; spam filters may block first |
| Word doc doesn't alert | viewer blocked external content; PDF viewers vary — prefer web bugs for reliability |

## Installation and sign-in

Run [doctor](doctor.md) on the installation host. Start with the first failed check. For provider errors, compare the issuer and callback with [single sign-on troubleshooting](SSO.md#troubleshooting).

## An incident appears without a notification

1. Check the group for a suppression reason.
2. Compare the token tags with the [channel filters](routing.md).
3. Use the channel’s **test** button and check [channel health](health.md). A successful test confirms delivery to the destination. A real incident must also match the routing rules.
