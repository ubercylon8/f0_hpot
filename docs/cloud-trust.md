# Cloud verification

An `aws_keys` or `azure_config` token is a real key, made in the
operator's own AWS account or Entra ID tenant, that may do nothing, and
whose use the cloud itself reports. The product creates nothing in a
cloud, holds no credential of the account or tenant, and makes no request
to a cloud provider: it writes a Terraform module, the operator applies it
with their own credentials, and pastes back the key it made.

Until then
the decoy is `not_armed` and has no key to plant
(`apps/api/src/routes/cloud.ts`, `packages/tokens-core/src/cloud-modules.ts`).

**Setting one up.**

- `GET /api/v1/tokens/:id/cloud/module` answers the module (`main.tf`).
  The first fetch draws the token's ingest secret (32 bytes from the
  CSPRNG, base64url), which the module carries: AWS in the EventBridge
  connection's `x-api-key` header, Azure as the last path segment of the
  action group's webhook.

  It is refused `409 gateway_origin_not_https`
  unless `F0_GATEWAY_ORIGIN` is a bare `https` origin, with no path, query
  or credentials (EventBridge and Azure Monitor post to `https` only, and a
  gateway behind a path prefix is not supported), and `409
  gateway_origin_not_token_domain` unless that origin's host is one of
  `F0_TOKEN_DOMAINS` exactly: the gateway answers a cloud path only there
  (a name below a token domain is taken for a token id, any other host is
  answered `421`), and the cloud retries neither answer, so every event
  would be lost.
- `POST /api/v1/tokens/:id/cloud/arm` stores the key the module output
  (AWS access key id and secret; Azure tenant id, client id and client
  secret). The key is checked by its shape alone (`400 invalid_key` names
  the field and the shape, never the value); nothing contacts the
  provider.

  Arming is refused, as the module is, unless the gateway origin
  is a bare `https` origin on a token domain. Re-arming replaces the key,
  and is refused `409 key_in_use` while a breadcrumb holds the token (One
  key, one place, below).
- `GET /api/v1/tokens/:id/cloud/credentials` answers the armed key's
  credentials file (`credentials` or `.env`), `409 not_armed` before
  arming.

Each answers `400 not_cloud_token` for a token of another type.

The two downloads carry a secret and need `credentials:reveal` and
`tokens:write`; arming needs `tokens:write`. The downloads are answered
with `cache-control: no-store`, are limited to 30 a minute per principal
together with the reveals, and are audited before they are sent
(`token.cloud_module`, `token.cloud_credentials`; `500 audit_unavailable`
and nothing when the row cannot be written).

Arming is audited as
`token.cloud_arm` with the provider, the key id and whether it was a
re-arm. No audit row holds a secret. A revoked token is refused all three
(`409 token_inactive`); a paused one is not. A token's answers carry
`cloud`: the provider, `not_armed` or `armed`, the key id, when it was
armed and the breadcrumb that carries it, never a secret.

## What each module makes

AWS (provider 5.27 or later, the `aws`
partition only): an IAM user whose one inline policy denies every action
on every resource, its access key, and EventBridge rules in state
`ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` that match the user's
CloudTrail events, by its ARN or its key id, in the module's region and,
unless that is `us-east-1`, a second set in `us-east-1`, where CloudTrail
records IAM calls and calls to STS's global endpoint; an API destination
posts each match to `<gateway>/<token id>/aws` at most 5 times a second.

It needs a CloudTrail trail that logs read and write management events in
every region, global service events included. Azure (`azurerm` 4.11 or
later, `azuread` 3.0 or later): an application and service principal with
no role and no API permission and a client secret valid until 2099, a Log
Analytics workspace that receives the tenant's service principal sign-in
logs through a diagnostic setting, and a scheduled query alert, every five
minutes, on sign-ins of that application, whose action group posts to
`<gateway>/<token id>/azure/<ingest secret>`.

It needs Entra ID P1 or P2,
the Security Administrator role for the tenant's diagnostic setting, and
Contributor on the subscription. Each module's header states what it
reports, what it costs and what its state file holds.

## What reaches the gateway

The gateway reads a request body on these
two paths alone ([Edge rules](edge.md)),
takes a fixed list of fields from it, and forwards the presented secret
in `detail.cloud_secret`, never in the path or the headers.
`detail.cloud.body` says what became of the body: `read`; `none`, no body
was read (a `GET`); `too_large`, over 256 KiB; `not_json`; `incomplete`,
it did not arrive whole in time, or was not read because the gateway was
reading as many as it may.

Any path whose second segment is `aws` or `azure` is
forwarded cut to its first two segments, so a mis-shaped URL does not put
the secret in `http.path`.

**What ingest decides.**

- The secret is compared with the token's ingest secret inside
  `apps/api/src/cloud/store.ts`, in constant time, and only for an event
  posted by the gateway; for any other caller (a console key, an agent,
  open mode) it is `not_checked`. A token whose module was never fetched
  has no secret to match.
- A matched secret makes the incident `critical`, `event: key_used`; any
  other request on those paths is a `low` `probe`. `detail.secret` says
  which: `matched`; `wrong`, a secret was presented and it is not this
  token's; `absent`, no secret was presented; `not_checked`, only the
  gateway's own events are checked.

  An agent's event on a cloud token is
  never a `key_used`: it keeps the agent's severity, up to `high`.
- `detail.cloud_secret`, and an `x-api-key` header in any letter case, are
  dropped from every event, whatever its token or sender, before it is
  stored: they are not vaulted, not listed in `captured`, and redacted in
  an older stored event on read and in the search.
- On a `key_used` the source is the caller's address the cloud event
  states (CloudTrail `sourceIPAddress`, the sign-in's `IPAddress`) when it
  is an IP literal with no zone id, and otherwise none; the gateway's
  address is kept as `detail.cloud.forwarder`. The incident's time is the
  event's own, within the window ingest trusts (7 days back, 5 minutes
  ahead).

  `keyMatches` says whether the event named the armed key id;
  `false` is the case of temporary credentials the key obtained
  (`sts:GetSessionToken`), not of another key.
- A verified event the cloud delivers again is recorded once: AWS by the
  CloudTrail `eventID`, Azure by the sign-in's application id, time,
  address and result (`200 duplicate`, `cloud_event_keys`, a SHA-256 of
  those fields). A probe is never de-duplicated on these fields, and a
  verified event without them is always recorded.
- A probe's `detail.cloud` fields are what the sender wrote, never
  established. A `key_used` with `secret: matched` was presented with the
  token's ingest secret: the provider's event, or a forgery by whoever
  holds that secret ([Known limits](limits.md)). The MCP server's
  instructions say a probe's cloud fields are only claimed.

## Alerts

A `key_used` alerts whatever the throttle holds, once per
source (an IPv6 address counts by its /64; an event with no stated
address is one source) per hour, for at most
`KEY_USED_FORCED_PER_HOUR` (10) per token in an hour, counted by when
the uses were received.

Past that, a use is throttled like any other hit
and reported in the token's digest, whose top sources are ranked by
severity before count (`apps/api/src/alerts/pipeline.ts`).

The email,
syslog and Loki text of a cloud token's incident carries one line,
`Cloud event: …`, and the Elasticsearch document a `cloud_summary` field:
for a `key_used` the call (AWS `eventName` on `eventSource`; the Azure
resource signed in to), the caller's address or "not stated", and whether
the key id was the armed one; for a probe a fixed sentence, nothing taken
from what the request carries (`apps/api/src/alerts/render.ts`,
`cloudSummary`). A missing source address reads "not stated" in every
text channel ([`docs/ALERTING.md`](ALERTING.md)).

## Cloud breadcrumbs

An `aws_profile` or `azure_profile` breadcrumb
plants an armed cloud token's credentials file on an enrolled host, as
any breadcrumb's file is planted (create-only, through the host writer).
The plant names the cloud token (`cloudTokenId`), which must exist, be of
the kind's provider and be active (`400 cloud_token_invalid`), and be
armed (`409 cloud_not_armed`).

The
profile is never `default`, in any letter case, for any caller: an AWS or
Azure command-line tool or SDK on that host would use it without being
asked, and a real user's own calls would raise `key_used`.

A file named
`config` directly in a `.aws` directory is refused for every file the
console writes, since a `credential_process` line there names a command
the AWS tools run, and so is anything in `.aws/cli` (a `!` alias runs a
shell command, and plugins load code), `.azure/cliextensions` (Python
the Azure CLI loads), or a file named `config` directly in a `.azure`
directory (its `[extension] dev_sources` names more directories the Azure
CLI loads extensions from): each would run code or a command on the next
call of that tool.

A planted `aws_profile` file always carries a `region` line
naming the module's region, which steers a thief's calls into the region
the module watches. The first path the console suggests is
`~/.aws/credentials`, which is refused `exists_not_ours` (nothing written)
where a file is already there.

A `key_used` on a token a breadcrumb
holds is linked to that breadcrumb (`match: key`, `proof: cloud_key`),
in whatever state it is, and the alert names the planting host. The
breadcrumbs list shows a cloud breadcrumb with no target and with its
cloud token's status: `active`, `paused`, `revoked`, or `missing` once the
token was deleted.

## One key, one place

One armed key is never both served as a decoy
file and carried by a breadcrumb, so that the link names the only host the
key was put on.

Refused `409 cloud_token_in_use`, each with its own
message: saving a sensor whose decoy file names a token a breadcrumb
holds; planting a breadcrumb on a token any agent's sensor names as a
decoy file; and planting one on a token whose armed key a decoy file was
ever served with (a heartbeat answer carried the file's bytes to an agent),
even after that file was removed, until the token is armed with a new
key.

Re-arming with the same key id and secret keeps the key held. The link
goes by the cloud token, not by the key id: after a new key is armed, a
use of the earlier key (if it still works in the cloud account) is linked
to the token's breadcrumb, if it has one, and says the call was made with
another key id.

Deactivate or delete a replaced key in the cloud
account. A token
saved in a sensor and never delivered (not armed, or never fetched) was
not served. Each check runs in the transaction of the write it guards. A breadcrumb holds its cloud token from the plant on, and while it
does, another plant on the token is refused `409 cloud_token_in_use` and
re-arming it `409 key_in_use`.

A breadcrumb whose file was written, or was
delivered to the agent and never answered, holds its token for good,
whatever state it ends in; so does one whose refusal text is long enough
to have been cut by the agent (at 500 bytes), since a cut text no longer
proves that nothing was written.

One that reached a final state with its file never written
(the agent refused it before writing, or it ended before it was sent)
releases its token for a new plant on any agent or a decoy file: it is
never linked to a use, and its reveal answers `404`.

A cloud breadcrumb
not yet planted is not delivered while its cloud token is paused or
revoked (the list says so); a file already planted stays planted and
watched. While a breadcrumb that is not retired, orphaned or abandoned
carries a cloud token, the token's hard delete, alone or in bulk, is
refused `409 cloud_token_planted` (deleting it would leave the key planted
with nothing watching it); a soft revoke is allowed.

A hard delete removes
the decoy's row, and both secrets with it, and clears the stored file of
the token's ended breadcrumbs, in the same transaction.

## Not deployed, served once armed

Deploying a cloud token to an agent
is refused `409 cloud_token_not_deployable`: a deployment's file is
stored in clear, and a breadcrumb keeps the key sealed. A cloud token
named as a decoy file on a share or in the shell is served as its
credentials file once armed; until then it is left out as `not_armed`,
when revoked or paused as `token_inactive`, and when its stored key does
not open as `no_file`, with one warning per token in the API log.

## Who can obtain a key

The `cloud_decoys` table is defined, read and
written only in `apps/api/src/cloud/store.ts`; its readers return no
secret except three: the module download's (the ingest secret), the
credentials file's (for the credentials download, the decoy files and the
breadcrumb plant) and the breadcrumb reveal's (the key's secret).

A
fourth, ingest's comparison, opens the ingest secret and returns only the
verdict. A test holds each of the four to its callers. Through those
routes:

- an analyst with `credentials:reveal` reads a cloud key through the
  breadcrumb reveal, without `tokens:write`;
- whoever has `agents:write` can obtain an armed key without
  `credentials:reveal`, by naming the token as a decoy file on a share (if
  no breadcrumb holds it) or planting it on an agent they enrolled, and
  reading it from there.

Using the key raises `key_used` either way. No MCP tool arms a decoy,
fetches a module, downloads a credentials file or reveals a key;
`list_tokens` shows the cloud status only.
