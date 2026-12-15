# Configuration reference

Use [the installer](production.md) to generate `deploy/.env`. Keep this file private. The [environment template](https://github.com/ubercylon8/f0_hpot/blob/master/deploy/.env.example) documents the full set of variables.

| Setting | What to check |
|---|---|
| `F0_TOKEN_DOMAINS` | Put the domain used to generate artifacts first. |
| `F0_GATEWAY_ORIGIN` | Use the public origin that clients can reach. |
| `F0_GATEWAY_IP` | Check the address returned by authoritative DNS. |
| `F0_MAIL_DOMAINS`, `F0_SMTP_PORT` | Match mail routing to the gateway listener. |
| `F0_MASTER_KEY` or `F0_MASTER_KEY_FILE` | Protect the key separately from database backups. |
| `F0_ENROLL_APPROVAL` | Check whether bootstrap enrollments need manual approval. |
| `F0_CREDENTIAL_RETENTION_DAYS` | Review the retention period for captured credentials. |

Review [identity provider settings](SSO.md), then [check the installation](doctor.md).
