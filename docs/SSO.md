# Single sign-on

## Sign-in flow

The browser visits the provider. The API validates the response, applies the role mapping and issues a console session.

```mermaid
flowchart TD
  Console --> Provider --> Callback[API callback] --> Role[Role check] --> Session
```

## Identity and session lifetime

The API can sign people in through one OpenID Connect (OIDC) provider.
It identifies each person by the issuer and subject in a verified ID token.
An email address or display name can change without changing the account.
Two subjects with the same email are different people.

**Removing someone at the provider can leave them signed in for up to
12 hours.** The API does not periodically contact the provider or retain
refresh tokens. For immediate removal, use **Disable** under **Settings → People**,
or call the disable endpoint below. This ends all of the
person's sessions and blocks another sign-in. Revoke any separate access
keys they hold as well.

Use the [installer](OPERATIONS.md#unattended-install) or configure
the API process directly. The installer reads a host secret file and
passes the value to the API through Compose.

## What you see

Select **Sign in with** followed by the provider name. After sign-in, check
your name or email and role at the foot of the sidebar. If sign-in fails,
the console shows a message and removes the error code from the address.
If the console cannot load the sign-in options, choose **Try again** to
restore the provider button.

The key form stays available after a failure.
The console retries failed options once after a successful session check.
The API still enforces the sign-in policy.

With access-key sign-in off, **Use the admin token** opens the emergency
form. When access-key sign-in is on, the key field is already visible.

For a sensitive action, choose **Confirm** and sign in again with the same
account. The console returns to the page you left. When you see
“Confirmed. You can repeat the action for the next 5 minutes.”, repeat
the action yourself. **Cancel** leaves the action undone.

Administrators can open **Settings → People** to see the latest sign-ins.
Your own row says **you**. Select an action twice to confirm it.
**End sessions** reports how many sessions ended and allows the person
to sign in again. **Disable** also blocks future sign-ins. **Enable**
allows a new sign-in and leaves old sessions closed.

If the operator configured ProjectAchilles, **f0_csv** under the wordmark
opens its console in a new tab.

## Register the client

1. Choose the exact origin people use to open the console, for example
   `https://console.example.com`. Register a confidential web client with
   authorization code flow and PKCE S256. Allow exactly this redirect URI
   (replace the example origin with yours).

   ```text
   https://console.example.com/api/v1/auth/oidc/callback
   ```

2. Set the provider to emit the selected role or group claim in the **ID
   token** as a string or an array of strings. A claim available only from
   UserInfo or in an access token will not work. Require fresh authentication
   for confirmation and include `auth_time` in seconds since the Unix epoch.
3. Supply the settings below to the API. Keep the client secret outside
   version control. Protect the secret file so only the API can read it.
   Keep an emergency admin token available before switching sign-in methods.
4. Restart the API. Open `/api/v1/auth/oidc/login` on the console origin,
   then check `/api/v1/auth/me` in the same browser. Expect kind `user`
   and the intended role. Try an unmapped account and verify refusal.

## API settings

| Variable | Meaning |
|---|---|
| `F0_OIDC_ISSUER` | Unset or empty turns OIDC off and ignores other `F0_OIDC_*` settings. Otherwise use the exact HTTPS issuer, without credentials, query or fragment. Entra requires a tenant. |
| `F0_OIDC_CLIENT_ID` | Required client ID when enabled. |
| `F0_OIDC_CLIENT_SECRET` / `F0_OIDC_CLIENT_SECRET_FILE` | Set exactly one when enabled. The file contains the secret alone. Surrounding whitespace is trimmed from file contents. |
| `F0_OIDC_TOKEN_AUTH_METHOD` | `basic` (default) or `post`, matching the client's token endpoint authentication method. |
| `F0_OIDC_SCOPES` | Space-separated, default `openid profile email`. Must include `openid`. |
| `F0_OIDC_ROLE_CLAIM` | ID-token claim name, default `roles`. |
| `F0_OIDC_ROLE_MAP` | Required comma-separated `role=value` pairs when enabled. |
| `F0_OIDC_PROVIDER_NAME` | Sign-in button name, default `your organization`, maximum 64 characters. |
| `F0_CONSOLE_URL` | Required when enabled. HTTPS origin with no path, query or fragment. |
| `F0_CONSOLE_KEY_SIGN_IN` | `on` or `off`. Defaults to `off` with OIDC and `on` otherwise. Controls access-key sign-in only. |
| `F0_ACHILLES_URL` | Optional HTTPS origin of the f0_csv console. Supplied in authenticated status only. |

For local testing, the issuer and console URL also accept HTTP on
`localhost`, `127.0.0.1` or `[::1]`. Do not set `F0_OPEN_MODE=1` with an
issuer. Invalid settings stop startup. Provider discovery happens on first
use and retries after failure. Each provider request times out after ten
seconds. Restart the API after changing settings.

### Microsoft Entra ID

Register a single-tenant Web application. Use the tenant GUID in the issuer,
replacing the example GUID below. The shared `common`, `organizations`
and `consumers` endpoints are refused. Define app roles with values
`Console.Admin` and `Console.Read` and assign them to the intended people
or groups. Use the application ID as the client ID and put the secret
**value** in the file.

```sh
F0_CONSOLE_URL=https://console.example.com
F0_OIDC_ISSUER=https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/v2.0
F0_OIDC_CLIENT_ID=00000000-0000-0000-0000-000000000002
F0_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc
F0_OIDC_TOKEN_AUTH_METHOD=post
F0_OIDC_ROLE_CLAIM=roles
F0_OIDC_ROLE_MAP=admin=Console.Admin,viewer=Console.Read
```

### Keycloak

In the example realm `security`, create an OpenID Connect client named
`console`. Enable client authentication and standard flow. Set the valid
redirect URI to the exact callback above. Add a Group Membership mapper
to the client's default scope, set the token claim name to `groups`,
include it in the ID token and enable full group paths.

```sh
F0_CONSOLE_URL=https://console.example.com
F0_OIDC_ISSUER=https://id.example.com/realms/security
F0_OIDC_CLIENT_ID=console
F0_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc
F0_OIDC_ROLE_CLAIM=groups
F0_OIDC_ROLE_MAP=analyst=/response,operator=/operations,viewer=/readers
```

## Role selection

Each pair splits at its first equals sign. Values are trimmed, case-sensitive
and 1 to 256 characters long. Several values may map to one role. Mapping
one value to different roles stops startup. Only strings of at most 256
characters among the first 256 entries count.

The first matching role wins in this order: `admin`, `operator`, `analyst`,
`viewer`. Roles are **not nested**. An analyst can reveal captured
credentials. An operator can manage sensors but cannot reveal credentials.
A person with both gets only operator privileges. There is no default role.

Signing in again with no mapped value ends existing sessions. A successful
sign-in updates the role used by all that person's sessions.

## Confirming sensitive actions

A provider session starts confirmed only when sign-in meets the same
`auth_time` limits as confirmation. An older, future-dated beyond the
limit or missing claim still allows sign-in. If the provider never sends
`auth_time`, every sensitive action asks for confirmation and the provider
cannot complete it.

The **Confirm** button opens `/api/v1/auth/oidc/step-up` from the console.
Both browser entry paths accept a URL-encoded `returnTo` such as
`%2Fincidents`. Invalid paths fall back to the console root.
The provider receives `prompt=login` and `max_age=0`. The same issuer and
subject must authenticate, and `auth_time` must be present, at most 300
seconds old and no more than 60 seconds ahead.

Success adds `step_up=ok`
to the return URL. Confirmation lasts five minutes and leaves the original
session expiry unchanged.

## Managing access

Disabling someone ends their sessions. Access keys they created remain
valid until revoked or expired. The key list shows the creator's user ID.
When sign-in fails with `no_role`, the database audit row records the
issuer and subject. The audit API deliberately omits both.

With `keys:manage`, use `GET /api/v1/auth/users` to find the ID among the
500 most recent sign-ins. These actions are audited. Replace `:id` with the
person's ID.

- `POST /api/v1/auth/users/:id/disable` blocks sign-in and ends all sessions.
  You cannot disable yourself.
- `POST /api/v1/auth/users/:id/enable` permits a new sign-in. Old sessions stay closed.
- `POST /api/v1/auth/users/:id/sessions/end` returns the count ended. The person can sign in again.

## Troubleshooting

| sign_in_error | What to do |
|---|---|
| `provider_error` | Check connectivity, issuer, registration, secret, signing keys and redirect URI. A cancelled sign-in also returns this code. |
| `expired` | Restart sign-in in one browser tab. The transaction was missing, mismatched, used or older than ten minutes. |
| `no_role` | Check the ID-token claim and exact role map values. |
| `disabled` | Ask an administrator to review the local account state. |
| `step_up_stale` | Check clock synchronization and whether the provider issues a fresh `auth_time`. |
| `step_up_mismatch` | Sign in again with the same account. The session ended or the identity changed. |

**Emergency access.** The environment admin token can still open a console
session through `POST /api/v1/auth/login` when key sign-in is off or the
provider is unavailable. Use the key field with that token. Keep it in a
secure recovery location. Automation and MCP continue using bearer keys.
