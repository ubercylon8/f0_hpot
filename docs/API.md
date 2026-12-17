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

## Developer & Integrations

Open **Developers** in the console. The explorer searches your installed contract by
method, path, operation ID, permission or text. Choose **Swagger UI** for the
request and response schemas. The reference loads locally. **Run GET** uses your
console session for the dashboard statistics, coverage and executive summary.
Write examples are for review and use in your own integration.

Select **Postman** to download the collection for routes that accept console
access keys. Set `baseUrl` to the trusted HTTPS console origin and supply
`apiKey` privately. Never share a populated collection. Set the path variables
and replace empty request bodies using the schema before sending a request.
Review each operation individually. Running the whole collection can modify
or delete data. The OpenAPI export also includes agent, gateway and sign-in flows.

Under **Access keys**, bearer uses count successful authentications by named key
in the Authorization header since the counter was installed. This includes a
request denied at the permission check. Sign-in and cookie requests affect
the last-used time only. Reader counts update asynchronously. Revoking the key
removes its counter. Use the audit log for administrative actions.

**Webhooks** lists configured webhook destinations. Operators and administrators
can confirm a real test delivery to an enabled destination. Check the
[signature instructions](signatures.md) before consuming alerts.

## Automate executive reports

Both endpoints require `read`. The JSON snapshot includes daily totals and four
weeks of activity through yesterday UTC. The PDF summarizes those weeks.
The current open counts include all retained unacknowledged incidents.
Neither format contains evidence, names, IP addresses, credentials or notes.
Dashboard snapshots can be cached for up to five seconds.

```sh
curl --fail --silent --show-error -H "Authorization: Bearer $F0_API_KEY" \
  "$F0_BASE_URL/api/v1/reports/executive" -o executive.json
curl --fail --silent --show-error -H "Authorization: Bearer $F0_API_KEY" \
  "$F0_BASE_URL/api/v1/reports/executive.pdf" -o executive.pdf
```

## Compatibility policy

The major version is the URL prefix, currently `/api/v1`. Read the installed
specification before upgrading a client. Expect additive response fields,
new enum members and optional inputs. Ignore unknown response fields and
handle unknown values conservatively. Breaking contract changes require a
new major version. Deprecations appear in release notes before removal.
Urgent security fixes may restrict behavior immediately.

## Review campaign evidence

With read access, list console placements using `GET /api/v1/campaigns`.
Use the placement's token ID with `GET /api/v1/tokens/{id}/incidents`
and compare incident IDs with checks from `GET /api/v1/tokens/{id}`.
The list covers up to 200 incidents per token. A campaign row reports
verification and delivery for its latest incident. See
[client evidence](client-evidence.md) for the meaning of each request.
