# Cloud decoys

**A cloud decoy is a real key in your own cloud, and reports nothing until
its module is applied.** An `aws_keys` or `azure_config` token is set up in
two steps from its page: download its Terraform module and apply it, with
your own credentials, in the AWS account or Entra ID tenant to watch; then
paste back the key the module output.

Until then the token is `not_armed`:
it has no key to plant or download (the credentials download answers
`409 not_armed`), and nothing to report. Once the key is pasted back it is
`armed`, with the key id and when. A key of the wrong shape is refused
`400 invalid_key`, which names the field and the shape it needs, never the
value.

The platform
creates nothing in your cloud, holds no credential of it, and makes no
request to a cloud provider: the key is checked by its shape alone, and
your cloud posts each use of it to the gateway. The permissions, refusals
and audit of each step are in
[`docs/SECURITY-OVERVIEW.md`](cloud-trust.md).

**Artifacts:** the token's address, `<gateway>/<tokenId>/aws` or
`<gateway>/<tokenId>/azure`, and a readme with the two steps. No config.
The module (`main.tf`) and, once the token is armed, the credentials file
are downloaded from the token's page, each with `credentials:reveal` and
`tokens:write`. The module, and arming, are refused while the gateway's
origin (`F0_GATEWAY_ORIGIN`) is not a bare `https` origin (`409
gateway_origin_not_https`: the cloud posts to `https` only) or its host is
not one of `F0_TOKEN_DOMAINS` (`409 gateway_origin_not_token_domain`: the
gateway answers a cloud path only on a token domain, and the cloud would
not retry, so every event would be lost).

**Trigger:** the API decides from the token's ingest secret, a secret the
module gives your cloud to present with each event. An event the gateway
forwards from the token's address with that secret is `key_used`, severity
**critical**, with the caller's address and the time the cloud event
states: your cloud's event, or a forgery by whoever holds that secret
([who can](limits.md)).

Any other request to the address (without the secret, with a
wrong one, or from a console key or an agent, whatever it sends) is a
`probe`, severity **low**, and its cloud fields are only what the sender
wrote. A verified event your cloud delivers twice is recorded once.

**Plant it:** as an `aws_profile` or `azure_profile` breadcrumb on an
enrolled host
([`docs/AGENT-GUIDE.md`](host-files.md#breadcrumbs)), which links a use
of the key to the host it was planted on, or as a decoy file on an `smb`
or `ssh` sensor
([`docs/AGENT-GUIDE.md`](decoys.md)), never both:
a key served as a decoy file cannot be planted, even after the file is
removed, until the token is armed with a new key, and a key a breadcrumb
holds cannot be served (`409 cloud_token_in_use`).

A token's key is
planted by one breadcrumb, for good once its file was written. A cloud
token cannot be deployed (`409 cloud_token_not_deployable`): a
deployment's file is stored in clear, where a breadcrumb keeps the key
sealed.

- A breadcrumb's profile is never `default`, in any letter case: an AWS
  or Azure command-line tool or SDK on that host would use it without
  being asked, and a real user's own calls would raise `key_used`.
- A tool that reads the fixed path, `~/.aws/credentials`, finds the file
  only there; a backup-style name (`credentials.bak`, `sp-old.json`) is
  found by a person, or by a tool that copies whole folders. The first
  path the console suggests for an `aws_profile` is `~/.aws/credentials`;
  where that file already exists, the plant is refused (`exists_not_ours`)
  and the file is left as it is.
- `~/.aws/config`, `~/.azure/config`, anything in `~/.aws/cli` and
  anything in `~/.azure/cliextensions` are never written, for any file
  the console writes: each runs code or a command on the next call of
  the tool (a `credential_process` line, a `!` alias or a plugin, an
  extension or a directory extensions are loaded from).

**Pausing or revoking it:** a cloud breadcrumb not yet planted is not
delivered while its token is paused or revoked; a file already planted
stays planted, and watched.

**Deleting it:** run `terraform destroy` with the token's module as well;
deleting the token removes nothing from your cloud. A token whose key a
breadcrumb that is not retired, orphaned or abandoned carries cannot be
hard-deleted (`409 cloud_token_planted`): retire the breadcrumb first. A
hard delete also clears the key from the stored files of the token's
ended breadcrumbs.

## `aws_keys`

**What the module makes:** an IAM user whose one policy denies every
action on every resource, its access key (no end date), and EventBridge
rules that post each of the user's CloudTrail events to
`<gateway>/<tokenId>/aws`, with the ingest secret in the `x-api-key`
header, at most 5 a second.

**What it needs:** the Terraform AWS provider 5.27 or later; a CloudTrail
trail with logging on, multi-Region, logging read and write management
events and global service events; the `aws` partition (GovCloud and China
are not supported).

**What it reports:** each management call made with the key, read-only
or not, in the module's region; IAM calls and calls to STS's global
endpoint, which CloudTrail records in `us-east-1` (the module adds rules
there when its region is another); and calls made with temporary
credentials the key obtained from `sts:GetSessionToken`.

`keyMatches` says
whether the event named the armed key id: `false` for such temporary
credentials, whose key id is another, and `null` when the event did not
state a key. **Not reported:** calls in any other
region; data events (S3 object reads and writes, for example) your trail
does not log; a key that is only tested offline.

Whether a call AWS denied
reaches EventBridge, AWS's documentation does not say. Events over 5 a
second arrive late: EventBridge retries them for up to 24 hours, then
drops them; the module sets no dead-letter queue.

**Who can read the secret:** besides the module's Terraform state,
EventBridge keeps the ingest secret in a Secrets Manager secret in the
account; anyone who can read it can post events the console records as
`key_used`.

**The file:** a `credentials` file in the AWS format, one section named
after the profile, with the key and a `region` line naming the module's
region. Every file has the region line: it steers a thief's calls into
the region the module watches.

## `azure_config`

**What the module makes:** an Entra ID application and service principal
with no role and no API permission, a client secret valid until 2099, a
Log Analytics workspace (billed per GB, kept 30 days) that receives the
tenant's service principal sign-in logs through a diagnostic setting, and
an alert that every five minutes posts each sign-in of the application to
`<gateway>/<tokenId>/azure/<ingest secret>`.

**What it needs:** Microsoft Entra ID P1 or P2; at least the Security
Administrator role in Entra ID, for the tenant's diagnostic setting, and
Contributor on the subscription; a free diagnostic setting (Azure Monitor
allows five per resource); `azurerm` 4.11 or later and `azuread` 3.0 or
later, with `ARM_SUBSCRIPTION_ID` set.

**What it reports:** sign-ins of the decoy application, minutes after
Entra ID logs them; a new diagnostic setting can take up to three days to
send its first logs. The alert posts each sign-in twice by design; the
console records one incident when the alert carries the sign-in's time as
a dimension (not exercised).

**Not reported:** anything but this
application's sign-ins; rows a run delayed by more than five minutes
misses; sign-ins beyond 6,000 in one run.

**What it costs:** the diagnostic setting sends every service principal
sign-in of the tenant to the workspace, not only this application's, and
each sign-in is an alert, billed as one.

**Who can read the secret:** the webhook address ends with the ingest
secret and is readable by anyone with Reader on the module's resource
group or above, who can then post events the console records as
`key_used`. Apply it where only the people who may see this decoy hold
Reader.

**The file:** the three variables the Azure SDKs read (`AZURE_TENANT_ID`,
`AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`), or the JSON `az ad sp
create-for-rbac` prints. The download is the variables (`.env`). A
breadcrumb's file name decides (`.json`; `.env`, or a name starting
`.env`), and otherwise its seed.

---
