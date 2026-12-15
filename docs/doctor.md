# Check an installation

Run the commands from the repository root.

Run `node deploy/install.mjs doctor` for a table or append `--json` for
`{ ok, checks }`. Each check has a ten-second limit. The command makes
no changes. Failures give exit 1. Warnings alone leave exit 0.

| Check | Meaning |
|---|---|
| `host.docker` | Docker and Compose respond |
| `host.disk` | Warn below 2 GiB of free space |
| `env.present` | The environment exists and passes the installer guards |
| `env.mode` | Warn unless permissions are 0600 |
| `env.placeholders` | No credential still starts with change-me |
| `env.master_key` | Warn when neither a key nor its file is configured |
| `containers.running` | API, console and gateway run and init-perms exited successfully |
| `api.health` | Docker reports the API healthy |
| `api.status` | Authenticated status through the console works |
| `gateway.http` | HTTP probe uses the first token domain |
| `gateway.https` | In `acme` mode, verifies the token domain certificate over TCP 443 at the configured gateway IP |
| `gateway.dns` | The gateway answers authoritatively with the expected address for every token domain |
| `dns.delegation` | The parent zone supplies the first token domain’s NS referral and glue. Applicable console and mail records are checked too |
| `oidc.discovery` | Discovery reports the configured issuer, or sign-in is unconfigured |
| `backup.recent` | Warn if the API backup directory has no database newer than seven days |
