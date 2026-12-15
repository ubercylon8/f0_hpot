# API

For the exact routes, parameters and response schemas, use the OpenAPI 3.1
document for your installed version. Fetch it with `GET /api/v1/openapi.json`
through the console origin. This requires `read`. The repository also holds
[docs/openapi.json](https://github.com/ubercylon8/f0_hpot/blob/master/docs/openapi.json).

## Authenticate a script

Have an administrator create a dedicated access key in **Settings → Access
keys**. Choose the least privileged role that covers the script's operations
and set an expiry. Send the key over HTTPS in the `Authorization` header
as `Bearer <access key>`. Keep it out of URLs and logs.

A person's session
cookie is for the console. Turning off access-key sign-in in the console
leaves bearer authentication available to integrations.

## Choose a role

The shared `ROLE_PERMISSIONS` table defines these grants. An operator cannot
reveal captured credentials. An analyst can, but cannot modify tokens.

| Role | Permissions |
|---|---|
| `viewer` | `read` |
| `analyst` | `read`, `incidents:triage`, `credentials:reveal` |
| `operator` | `read`, `incidents:triage`, `tokens:write`, `agents:write`, `channels:write` |
| `admin` | All permissions, including `releases:write`, `keys:manage` and `audit:read` |

Check the operation's `x-f0-permission` and `x-f0-scopes` before calling it.
Even an admin key cannot substitute for an agent or gateway credential on
a route restricted to that caller. See [Security](SECURITY-OVERVIEW.md)
for access checks and auditing.

## Explore integrations

- [Browse operations and schemas](reference.mdx)
- [Use the API from a script](scripts.md)
- [Connect an MCP client](mcp.md)
