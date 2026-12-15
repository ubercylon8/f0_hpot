# Honeypot and trigger rules

## On a honeypot

A token that has a file to plant (a document, a cloud token's
credentials) can also be served by an agent's honeypot: name it in the
`files` of an `smb` sensor with a `share`, which puts it on the share, or of an `ssh`
sensor, which puts it in the emulated shell's home directory
([`docs/AGENT-GUIDE.md`](decoys.md)).

The file
served is the one a deployment writes; for `aws_keys` and `azure_config`,
which are never deployed, it is the armed key's credentials file, not the
readme, and until the token is armed it is left out (`not_armed`). A
sensor naming a cloud token that a breadcrumb holds is not saved (`409
cloud_token_in_use`), and one naming an `ad_account` token is refused
(`400 winlog_token_invalid`): that token is an account in the directory,
and its files are the scripts that make and remove it.

A read
of it on the honeypot is reported by the sensor, on the sensor's own
token, with the file's token as `artifact_of`. The file's own token fires
as it does anywhere else: a document when it is opened, which needs the
machine that opens it to reach the gateway; a cloud token's key when it is
used, as its cloud reports it.

---

## Where the trigger rules live

Every `matchTrigger` above mirrors a path the gateway actually serves in
`apps/gateway/src/artifacts.ts` (`pixel.gif`, `image`, `r`, `qr`,
`cmd/:name`, `site`, `sqli`, `azure`, `aws`) or an event kind it forwards
(`dns`, `smtp`). If you add a new token type, its `matchTrigger` rules and
the gateway's `artifactResponder` need to move together — a type that
matches a path the gateway never serves can never trigger, and one where
the gateway serves a path nothing matches leaks a working artifact with no
alert behind it.
